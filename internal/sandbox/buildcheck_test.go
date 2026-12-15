package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/middle-systems/kennel/internal/compose"
	"github.com/middle-systems/kennel/internal/gatewayimage"
	"github.com/middle-systems/kennel/internal/version"
)

// imageRunner fakes the two docker calls the build check makes.
type imageRunner struct {
	id    string
	build version.Info
	runs  int // `docker run ... version --json` calls
}

func (r *imageRunner) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	switch {
	case len(args) > 1 && args[0] == "image" && args[1] == "inspect":
		return []byte(r.id + "\n"), nil
	case len(args) > 0 && args[0] == "run":
		r.runs++
		return json.Marshal(r.build)
	case len(args) > 0 && args[0] == "info":
		return []byte("x86_64\n"), nil
	}
	return nil, errors.New("unexpected: " + strings.Join(args, " "))
}

func withCLIBuild(t *testing.T, b version.Info) {
	t.Helper()
	old := cliBuild
	cliBuild = func() version.Info { return b }
	t.Cleanup(func() { cliBuild = old })
}

func TestGatewayBuildCheck(t *testing.T) {
	cli := version.Info{Commit: "abc1234"}
	cases := []struct {
		name    string
		cli     version.Info
		image   version.Info
		goos    string
		wantErr string // "" = must pass
		hint    string
	}{
		{"same commit", cli, version.Info{Commit: "abc1234"}, "windows", "", ""},
		{"same dirty build", version.Info{Commit: "abc1234", Dirty: true}, version.Info{Commit: "abc1234", Dirty: true}, "windows", "", ""},
		{"different commit", cli, version.Info{Commit: "def4567"}, "windows", "holds kennel def4567, this kennel is abc1234", "MSYS_NO_PATHCONV=1 docker build"},
		{"short and long form of one commit", cli, version.Info{Commit: "abc1234ffff99"}, "windows", "", ""},
		{"dirty vs clean", cli, version.Info{Commit: "abc1234", Dirty: true}, "darwin", "abc1234-dirty", "GOARCH=amd64"},
		{"image predates the check", cli, version.Info{Commit: "none"}, "windows", "an older kennel that does not record its commit", "go build"},
		{"linux rebuilds itself", cli, version.Info{Commit: "def4567"}, "linux", "different sources", "docker rmi kennel-gateway:local"},
		{"unknown CLI is not checked", version.Info{Commit: "none"}, version.Info{Commit: "def4567"}, "windows", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withCLIBuild(t, tc.cli)
			r := &imageRunner{id: "sha256:1", build: tc.image}
			err := checkGatewayBuild(context.Background(), Env{Runner: r, GOOS: tc.goos}, t.TempDir(), gatewayimage.Tag)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("want no error, got %v", err)
				}
				return
			}
			if err == nil || !errors.Is(err, ErrBuildMismatch) || !strings.Contains(err.Error(), tc.wantErr) || !strings.Contains(err.Error(), tc.hint) {
				t.Fatalf("want a mismatch naming %q with hint %q, got %v", tc.wantErr, tc.hint, err)
			}
		})
	}
}

func TestGatewayBuildCheckCachesPerImageAndSkipsOtherImages(t *testing.T) {
	withCLIBuild(t, version.Info{Commit: "abc1234"})
	root := t.TempDir()
	r := &imageRunner{id: "sha256:1", build: version.Info{Commit: "abc1234"}}
	e := Env{Runner: r, GOOS: "windows"}
	for i := 0; i < 3; i++ {
		if err := checkGatewayBuild(context.Background(), e, root, gatewayimage.Tag); err != nil {
			t.Fatal(err)
		}
	}
	if r.runs != 1 {
		t.Errorf("the image was asked %d times; the answer must be cached per image ID", r.runs)
	}
	r.id, r.build = "sha256:2", version.Info{Commit: "def4567"} // a rebuilt image is asked again
	if err := checkGatewayBuild(context.Background(), e, root, gatewayimage.Tag); err == nil || r.runs != 2 {
		t.Errorf("a new image ID must be checked afresh: err=%v runs=%d", err, r.runs)
	}
	if err := checkGatewayBuild(context.Background(), e, root, "ghcr.io/x/kennel-gateway@sha256:abc"); err != nil {
		t.Errorf("a pinned (release) image is a deliberate choice and is not checked: %v", err)
	}
}

func TestAuditPermissionHintReadsTheProjectsLayout(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) *compose.Project {
		p := filepath.Join(dir, "compose.yaml")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return &compose.Project{Name: "kennel-print-me-this", Files: []string{p}}
	}
	bind := write("      - type: bind\n        source: ${KENNEL_STATE:-../.kennel/state}/audit\n        target: /var/log/kennel\n")
	if h := auditPermissionHint(bind, Env{GOOS: "windows"}); !strings.Contains(h, "kennel init") || strings.Contains(h, "chown") {
		t.Errorf("a host-folder layout needs `kennel init`, got %q", h)
	}
	vol := write("      - type: volume\n        source: audit\n        target: /var/log/kennel\n")
	h := auditPermissionHint(vol, Env{GOOS: "windows"})
	if !strings.Contains(h, "MSYS_NO_PATHCONV=1 docker run --rm -v kennel-print-me-this_audit:/v") || strings.Contains(h, "<project>") {
		t.Errorf("a volume layout must name this project's volume, got %q", h)
	}
}
