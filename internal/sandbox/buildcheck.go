package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/middle-systems/kennel/internal/gatewayimage"
	"github.com/middle-systems/kennel/internal/gen"
	"github.com/middle-systems/kennel/internal/safefs"
	"github.com/middle-systems/kennel/internal/version"
)

// The generated compose file runs commands of this kennel (`mcp-proxy`, `audit-follow`, ...) inside
// the gateway image and mounts what this kennel expects there. A source build of kennel on macOS or
// Windows cannot rebuild the image itself, so the CLI and the image can silently come from
// different commits: containers then fail with `unknown command` or `permission denied`, far from
// the cause. `kennel up` therefore asks the image which build it is, and refuses a mismatch.

// imageBuildCache remembers the build of an image ID so the check costs one `docker run` per
// image, not per `kennel up`.
type imageBuildCache struct {
	ImageID string       `json:"image_id"`
	Build   version.Info `json:"build"`
}

const imageBuildCacheRel = gen.StateDirRel + "/gateway-build.json"

// cliBuild is this binary's build; tests replace it (test binaries carry no VCS stamp).
var cliBuild = version.Get

// ErrBuildMismatch means the gateway image was not built from the same source as this CLI.
var ErrBuildMismatch = errors.New("the gateway image and this kennel were built from different sources")

// checkGatewayBuild compares this CLI's build with the build inside the gateway image. Only the
// locally built tag is checked: any other reference (a release digest) is a deliberate choice.
func checkGatewayBuild(ctx context.Context, e Env, root, image string) error {
	if image != gatewayimage.Tag {
		return nil
	}
	cli := cliBuild()
	if !cli.Known() {
		_, _ = fmt.Fprintln(e.logw(), "note: this kennel does not know which commit it was built from (built outside a git checkout?), so it cannot check that the gateway image matches it")
		return nil
	}
	img, err := imageBuild(ctx, e, root, image)
	if err != nil {
		return err
	}
	if img.Same(cli) {
		return nil
	}
	have := img.ID()
	if !img.Known() {
		have = "an older kennel that does not record its commit"
	}
	return fmt.Errorf("%w: %s holds kennel %s, this kennel is %s.\n%s", ErrBuildMismatch, image, have, cli.ID(), rebuildHint(ctx, e))
}

func imageBuild(ctx context.Context, e Env, root, image string) (version.Info, error) {
	out, err := e.Runner.Run(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", image)
	if err != nil {
		return version.Info{}, fmt.Errorf("could not inspect the gateway image %s: %s", image, Brief(err))
	}
	id := strings.TrimSpace(string(out))
	cachePath := filepath.Join(root, filepath.FromSlash(imageBuildCacheRel))
	if b, err := os.ReadFile(cachePath); err == nil { //nolint:gosec // project-relative state file
		var c imageBuildCache
		if json.Unmarshal(b, &c) == nil && c.ImageID == id {
			return c.Build, nil
		}
	}
	out, err = e.Runner.Run(ctx, "docker", "run", "--rm", "--network", "none", "--entrypoint", "/kennel", image, "version", "--json")
	if err != nil {
		return version.Info{}, fmt.Errorf("could not ask the gateway image %s which kennel it holds: %s", image, Brief(err))
	}
	var info version.Info
	if err := json.Unmarshal(out, &info); err != nil {
		return version.Info{}, fmt.Errorf("the gateway image %s answered `kennel version --json` with something unreadable: %q", image, truncateLine(string(out)))
	}
	if b, err := json.Marshal(imageBuildCache{ImageID: id, Build: info}); err == nil {
		_, _ = safefs.WriteIfChanged(cachePath, append(b, '\n'), 0o644)
	}
	return info, nil
}

// rebuildHint is the fix for a mismatch, for the host this kennel runs on. The commands build the
// image from the checkout this kennel was built from; they cannot know where that is, so they say so.
func rebuildHint(ctx context.Context, e Env) string {
	if goos(e) == "linux" {
		return "  next: `docker rmi " + gatewayimage.Tag + "`, then `kennel up` rebuilds it from this kennel binary"
	}
	arch := "amd64"
	if out, err := e.Runner.Run(ctx, "docker", "info", "--format", "{{.Architecture}}"); err == nil {
		if a := strings.TrimSpace(string(out)); a == "aarch64" || a == "arm64" {
			arch = "arm64"
		}
	}
	prefix := ""
	if goos(e) == "windows" {
		prefix = "MSYS_NO_PATHCONV=1 " // Git Bash would rewrite the Linux paths
	}
	return "  next: rebuild the image from the kennel checkout this kennel was built from (in Git Bash on Windows):\n" +
		"    CGO_ENABLED=0 GOOS=linux GOARCH=" + arch + " go build -trimpath -o dist/kennel-linux ./cmd/kennel\n" +
		"    " + prefix + "docker build -f internal/gatewayimage/Dockerfile --build-arg BINARY=kennel-linux -t " + gatewayimage.Tag + " dist\n" +
		"  then run `kennel up` again. (Or rebuild kennel itself if it is the older of the two: `go install ./cmd/kennel` in that checkout.)"
}

func goos(e Env) string {
	if e.GOOS != "" {
		return e.GOOS
	}
	return runtime.GOOS
}

func truncateLine(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 120 {
		return s[:120] + "…"
	}
	return s
}
