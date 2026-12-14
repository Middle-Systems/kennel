//go:build !windows

package mcpgw

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type chownCall struct {
	path     string
	uid, gid int
}

func stageFixture(t *testing.T, files map[string]string) (from, to string, calls *[]chownCall, o StageOptions) {
	t.Helper()
	from, to = t.TempDir(), t.TempDir()
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(from, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	calls = &[]chownCall{}
	o = StageOptions{From: from, To: to, UID: 61001, GID: 61001, chown: func(p string, uid, gid int) error {
		*calls = append(*calls, chownCall{filepath.Base(p), uid, gid})
		return nil
	}}
	return from, to, calls, o
}

func TestStageSecretsCopiesAndHandsOver(t *testing.T) {
	_, to, calls, o := stageFixture(t, map[string]string{"moonraker_api_key": "k1\n", "ca.pem": "PEM"})
	if err := os.WriteFile(filepath.Join(to, "stale"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	names, err := StageSecrets(o)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "ca.pem,moonraker_api_key" {
		t.Errorf("staged %v", names)
	}
	if _, err := os.Stat(filepath.Join(to, "stale")); !os.IsNotExist(err) {
		t.Error("stale files must be removed")
	}
	b, err := os.ReadFile(filepath.Join(to, "moonraker_api_key"))
	if err != nil || string(b) != "k1\n" {
		t.Errorf("content: %q %v", b, err)
	}
	for _, n := range names {
		fi, _ := os.Lstat(filepath.Join(to, n))
		if fi.Mode().Perm() != 0o400 {
			t.Errorf("%s mode %v, want 0400", n, fi.Mode().Perm())
		}
	}
	if fi, _ := os.Stat(to); fi.Mode().Perm() != 0o500 {
		t.Errorf("dir mode %v, want 0500", fi.Mode().Perm())
	}
	// The directory is taken back first and handed to the reader last; every file goes to the reader.
	c := *calls
	if c[0] != (chownCall{filepath.Base(to), 0, 0}) || c[len(c)-1] != (chownCall{filepath.Base(to), 61001, 61001}) {
		t.Errorf("chown order: %v", c)
	}
	for _, n := range names {
		found := false
		for _, x := range c {
			found = found || x == (chownCall{n, 61001, 61001})
		}
		if !found {
			t.Errorf("%s was not handed to the reader: %v", n, c)
		}
	}
	_ = os.Chmod(to, 0o700) // let t.TempDir clean up
}

func TestStageSecretsRefuses(t *testing.T) {
	t.Run("root reader", func(t *testing.T) {
		_, _, _, o := stageFixture(t, nil)
		o.UID = 0
		if _, err := StageSecrets(o); err == nil {
			t.Error("a root reader must be refused")
		}
	})
	t.Run("symlink", func(t *testing.T) {
		from, _, _, o := stageFixture(t, nil)
		if err := os.Symlink("/etc/passwd", filepath.Join(from, "token")); err != nil {
			t.Fatal(err)
		}
		if _, err := StageSecrets(o); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("symlink: %v", err)
		}
	})
	t.Run("oversized", func(t *testing.T) {
		_, _, _, o := stageFixture(t, map[string]string{"big": strings.Repeat("x", MaxStagedBytes+1)})
		_, err := StageSecrets(o)
		if err == nil || strings.Contains(err.Error(), "xxxx") {
			t.Errorf("oversized: %v", err)
		}
	})
	t.Run("unexpected name", func(t *testing.T) {
		_, _, _, o := stageFixture(t, map[string]string{"Bad-Name.txt": "a"})
		if _, err := StageSecrets(o); err == nil {
			t.Error("an unexpected name must be refused")
		}
	})
}

func TestCheckStaged(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "k"), []byte("v"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := CheckStaged(dir, uid, gid); err == nil {
		t.Error("a 0700 directory is not ready")
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	if err := CheckStaged(dir, uid, gid); err != nil {
		t.Errorf("ready directory: %v", err)
	}
	if err := CheckStaged(dir, uid+1, gid); err == nil {
		t.Error("wrong owner must not be ready")
	}
}
