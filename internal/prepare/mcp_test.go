package prepare

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/middle-systems/kennel/internal/config"
)

const testDigest = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// withMCPConfig appends an mcp block to the project config, with secret files under dir.
func withMCPConfig(t *testing.T, root, secretDir string, remote bool) {
	t.Helper()
	for _, n := range []string{"moonraker_api_key", "bridge_token"} {
		if err := os.WriteFile(filepath.Join(secretDir, n), []byte("s3cr3t-"+n+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	block := "\nmcp:\n  servers:\n" +
		"    - name: printer\n" +
		"      image: \"ghcr.io/x/bridge:1" + testDigest + "\"\n" +
		"      port: 8080\n" +
		"      egress: [{name: moonraker, target: \"192.168.1.245:7125\"}]\n" +
		"      secrets: [{name: moonraker_api_key, source_file: \"" + filepath.ToSlash(filepath.Join(secretDir, "moonraker_api_key")) + "\"}]\n"
	if remote {
		block += "    - name: printer-remote\n" +
			"      remote: \"http://192.168.1.245:8765/mcp\"\n" +
			"      auth: {header: Authorization, prefix: \"Bearer \", secret: bridge_token}\n" +
			"      secrets: [{name: bridge_token, source_file: \"" + filepath.ToSlash(filepath.Join(secretDir, "bridge_token")) + "\"}]\n"
	}
	cfgPath := filepath.Join(root, ".kennel", "config.yaml")
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	// Replace any earlier mcp block.
	s := string(b)
	if i := strings.Index(s, "\nmcp:\n"); i >= 0 {
		s = s[:i]
	}
	if err := os.WriteFile(cfgPath, []byte(s+block), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestPrepareWritesMCPStateAndKeepsSecretsOut(t *testing.T) {
	root := initialised(t, "go-http")
	secrets := t.TempDir()
	withMCPConfig(t, root, secrets, true)
	reinit(t, root)

	res, err := Run(Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{
		".kennel/state/mcp/agent/mcp.json",
		".kennel/state/mcp/printer/proxy.json",
		".kennel/state/mcp/printer/egress.json",
		".kennel/state/mcp/printer-remote/proxy.json",
	} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Errorf("%s not written: %v", rel, err)
		}
	}
	if len(res.MCP) != 2 || res.MCP[0].URL != "http://printer:8080/mcp" || res.MCP[0].Reach[0] != "moonraker:7125 -> 192.168.1.245:7125" {
		t.Errorf("summary: %+v", res.MCP)
	}
	if !strings.Contains(strings.Join(res.Relaxations, "\n"), "over plain HTTP") {
		t.Errorf("plain-HTTP auth must be a relaxation: %v", res.Relaxations)
	}

	// No state file and no generated file may contain a secret VALUE (kennel never reads them).
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := os.ReadFile(p)
		if strings.Contains(string(b), "s3cr3t-") {
			t.Errorf("%s contains a secret value", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	override := read(t, root, ".kennel/state/compose.override.yaml")
	i := strings.Index(override, "\n  # Your MCP secret files")
	if i < 0 {
		t.Fatal("no staging section in the override, so the agent section cannot be isolated")
	}
	agentPart := override[:i]
	if strings.Contains(agentPart, "moonraker_api_key") || strings.Contains(agentPart, "bridge_token") {
		t.Errorf("an MCP secret is mounted into the agent:\n%s", agentPart)
	}
	if !strings.Contains(override, `target: "/etc/kennel/mcp"`) {
		t.Error("the agent's MCP client configuration is not mounted")
	}
}

func TestPrepareRemovesUndeclaredMCPState(t *testing.T) {
	root := initialised(t, "go-http")
	secrets := t.TempDir()
	withMCPConfig(t, root, secrets, true)
	reinit(t, root)
	if _, err := Run(Options{Root: root}); err != nil {
		t.Fatal(err)
	}

	withMCPConfig(t, root, secrets, false) // printer-remote removed
	reinit(t, root)
	res, err := Run(Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, ".kennel/state/mcp/printer-remote")); !os.IsNotExist(err) {
		t.Error("a removed server's configuration must be deleted")
	}
	if client := read(t, root, ".kennel/state/mcp/agent/mcp.json"); strings.Contains(client, "printer-remote") {
		t.Errorf("the client configuration still lists the removed server:\n%s", client)
	}
	if !strings.Contains(strings.Join(res.Notes, "\n"), `"printer-remote" is no longer declared`) {
		t.Errorf("removal must be reported: %v", res.Notes)
	}
	if strings.Contains(read(t, root, ".devcontainer/compose.yaml"), "printer-remote") {
		t.Error("compose.yaml still has the removed server's services")
	}
}

func TestPrepareRefusesMissingMCPSecret(t *testing.T) {
	root := initialised(t, "go-http")
	secrets := t.TempDir()
	withMCPConfig(t, root, secrets, false)
	if err := os.Remove(filepath.Join(secrets, "moonraker_api_key")); err != nil {
		t.Fatal(err)
	}
	_, err := Run(Options{Root: root})
	if err == nil || !strings.Contains(err.Error(), `mcp server "printer": secret "moonraker_api_key"`) {
		t.Fatalf("want a clear missing-secret error, got %v", err)
	}
}

// mcpOnlyConfig is a validated default config with one local server; extra is added to it.
func mcpOnlyConfig(t *testing.T, extra string) *config.Config {
	t.Helper()
	src := "version: 1\nproject: demo\nmcp:\n  servers:\n    - name: p\n      image: \"x/y:1" + testDigest + "\"\n      port: 8080\n      " + extra + "\n"
	c, err := config.Parse("c.yaml", []byte(src), config.LayerProject, config.Default())
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

// Restored: this lived in acl_linux_test.go and was lost when that file was deleted (ADR 0012).
func TestCheckMCPUIDsRefusesYourUID(t *testing.T) {
	c := mcpOnlyConfig(t, `user: "1000"`)
	if err := checkMCPUIDs(c, 1000); err == nil {
		t.Error("a server running as the sandbox user's uid must be refused")
	}
	if err := checkMCPUIDs(c, 1001); err != nil {
		t.Error(err)
	}
	// The default uid (61001) must be refused too if it happens to be yours.
	if err := checkMCPUIDs(mcpOnlyConfig(t, ""), 61001); err == nil {
		t.Error("a default server uid equal to yours must be refused")
	}
}

// prepare tells the sandbox what it should be running (decisions/0013): status.json for
// kennel-status, the same identities in compose.env for a container to record at start, and a
// read-only mount of the status directory.
func TestPrepareWritesAgentStatus(t *testing.T) {
	root := initialised(t, "go-http")
	secrets := t.TempDir()
	withMCPConfig(t, root, secrets, false)
	reinit(t, root)
	if _, err := Run(Options{Root: root}); err != nil {
		t.Fatal(err)
	}
	var st struct {
		Kennel, AgentImage, Context string
	}
	b := read(t, root, ".kennel/state/agent/status.json")
	if err := json.Unmarshal([]byte(b), &st); err != nil {
		t.Fatal(err)
	}
	var raw map[string]string
	_ = json.Unmarshal([]byte(b), &raw)
	if raw["agent_image"] == "" || len(raw["agent_image"]) != 16 {
		t.Errorf("agent_image: %q", raw["agent_image"])
	}
	for _, want := range []string{"inside kennel", "not a bug to work around", "do not ask the user to", "commit your work; do not push", `MCP server "printer" at http://printer:8080/mcp`, "Read-only by design"} {
		if !strings.Contains(raw["context"], want) {
			t.Errorf("context lacks %q:\n%s", want, raw["context"])
		}
	}
	if strings.Contains(raw["context"], "kennel allow") {
		t.Errorf("the briefing hands the agent the command that widens the sandbox (ADR 0015):\n%s", raw["context"])
	}
	env := read(t, root, ".kennel/state/compose.env")
	if !strings.Contains(env, "KENNEL_AGENT_IMAGE="+raw["agent_image"]) || !strings.Contains(env, "KENNEL_BUILD="+raw["kennel"]) {
		t.Errorf("compose.env must carry the same identities:\n%s", env)
	}
	if ov := read(t, root, ".kennel/state/compose.override.yaml"); !strings.Contains(ov, `target: "/etc/kennel/status"`) {
		t.Error("the status directory is not mounted into the agent")
	}
}

func TestPrepareLocksClaudeCodeToTheDeclaredMCPServers(t *testing.T) {
	type managed struct {
		OnlyManaged *bool `json:"allowManagedMcpServersOnly"`
		Allowed     *[]struct {
			ServerURL string `json:"serverUrl"`
		} `json:"allowedMcpServers"`
	}
	load := func(root string) managed {
		t.Helper()
		var m managed
		if err := json.Unmarshal([]byte(read(t, root, ".kennel/state/claude-code/managed-settings.json")), &m); err != nil {
			t.Fatal(err)
		}
		if m.OnlyManaged == nil || !*m.OnlyManaged || m.Allowed == nil {
			t.Fatalf("the allowlist must be managed-only and present (absent means every server): %+v", m)
		}
		if ov := read(t, root, ".kennel/state/compose.override.yaml"); !strings.Contains(ov, "target: \"/etc/claude-code\"\n        read_only: true") {
			t.Fatalf("managed settings are not mounted read-only at /etc/claude-code:\n%s", ov)
		}
		return m
	}

	// No servers declared: an empty allowlist, which allows none of the agent's own.
	root := initialised(t, "go-http")
	if _, err := Run(Options{Root: root}); err != nil {
		t.Fatal(err)
	}
	if m := load(root); len(*m.Allowed) != 0 {
		t.Errorf("no servers are declared, yet the allowlist has %+v", *m.Allowed)
	}

	// Declared servers: exactly their URLs, the ones the agent's --mcp-config points at.
	withMCPConfig(t, root, t.TempDir(), true)
	reinit(t, root)
	if _, err := Run(Options{Root: root}); err != nil {
		t.Fatal(err)
	}
	var client struct {
		MCPServers map[string]struct{ URL string } `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(read(t, root, ".kennel/state/mcp/agent/mcp.json")), &client); err != nil {
		t.Fatal(err)
	}
	m := load(root)
	got := map[string]bool{}
	for _, a := range *m.Allowed {
		got[a.ServerURL] = true
	}
	if len(got) != len(client.MCPServers) || len(got) != 2 {
		t.Errorf("allowlist %v does not match the declared servers %v", got, client.MCPServers)
	}
	for name, s := range client.MCPServers {
		if !got[s.URL] {
			t.Errorf("declared server %s (%s) is not allowed: it would vanish from the agent", name, s.URL)
		}
	}
}

func TestPrepareWithTheBrowser(t *testing.T) {
	root := initialised(t, "go-http")
	cfgPath := filepath.Join(root, ".kennel", "config.yaml")
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(b, []byte("\nbrowser:\n  ports: [5173]\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	reinit(t, root)
	if _, err := Run(Options{Root: root}); err != nil {
		t.Fatal(err)
	}
	var st struct {
		Context string
		Addons  []struct{ Name, Kind string }
	}
	if err := json.Unmarshal([]byte(read(t, root, ".kennel/state/agent/status.json")), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Addons) != 1 || st.Addons[0].Name != "browser" || st.Addons[0].Kind != "browser" {
		t.Errorf("status.json add-ons: %+v", st.Addons)
	}
	for _, want := range []string{"A browser", "http://browser:8931/mcp", "http://localhost:5173", "reaches nothing else", "rather than installing a browser"} {
		if !strings.Contains(st.Context, want) {
			t.Errorf("briefing lacks %q:\n%s", want, st.Context)
		}
	}
	if m := read(t, root, ".kennel/state/claude-code/managed-settings.json"); !strings.Contains(m, `"serverUrl": "http://browser:8931/mcp"`) {
		t.Errorf("the browser is not in the managed MCP allowlist:\n%s", m)
	}
	if p := read(t, root, ".kennel/state/mcp/browser/proxy.json"); !strings.Contains(p, "browser_run_code_unsafe") || !strings.Contains(p, "http://mcp-browser:8931/mcp") {
		t.Errorf("browser proxy config:\n%s", p)
	}
	if e := read(t, root, ".kennel/state/mcp/browser/egress.json"); !strings.Contains(e, `"agent:5173"`) || strings.Contains(e, "192.168") {
		t.Errorf("browser egress config:\n%s", e)
	}
	for _, f := range []string{"Dockerfile", "package-lock.json", "relay.mjs", "config.json"} {
		if read(t, root, ".devcontainer/browser/"+f) == "" {
			t.Errorf("init did not write .devcontainer/browser/%s", f)
		}
	}
}
