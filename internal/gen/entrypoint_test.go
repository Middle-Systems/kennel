package gen

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The agent's entrypoint exports declared secrets from their mounted files. An optional secret
// ("?name") the person does not have is skipped; a required one that is missing stops the start.
func TestEntrypointSecrets(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	b, err := templatesFS.ReadFile("templates/entrypoint.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "entrypoint.sh")
	if err := os.WriteFile(script, b, 0o755); err != nil {
		t.Fatal(err)
	}
	secrets := filepath.Join(dir, "secrets")
	_ = os.MkdirAll(secrets, 0o755)
	if err := os.WriteFile(filepath.Join(secrets, "github_token"), []byte("tok-123"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(spec string) (string, error) {
		cmd := exec.Command("sh", script, "sh", "-c", `printf '%s|%s' "${GH_TOKEN-unset}" "${NPM_TOKEN-unset}"`)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "KENNEL_SECRETS_DIR=" + secrets, "KENNEL_SECRETS_ENV=" + spec}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("github_token:GH_TOKEN;?npm_token:NPM_TOKEN"); err != nil || out != "tok-123|unset" {
		t.Errorf("an absent optional secret must be skipped: %q %v", out, err)
	}
	if out, err := run("?github_token:GH_TOKEN"); err != nil || out != "tok-123|unset" {
		t.Errorf("a present optional secret must be exported: %q %v", out, err)
	}
	if out, err := run("npm_token:NPM_TOKEN"); err == nil || !strings.Contains(out, "npm_token") {
		t.Errorf("a missing required secret must stop the start: %q %v", out, err)
	}
}
