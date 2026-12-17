package config

import (
	"strings"
	"testing"
)

func TestBrowserConfig(t *testing.T) {
	c := mustParse(t, "version: 1\nbrowser:\n  ports: [5173, 3000]\n  tools: {deny: [browser_file_upload]}\n", LayerProject)
	if err := c.Validate(); err != nil {
		t.Fatalf("valid browser config rejected: %v", err)
	}
	var b *MCPServer
	for _, s := range c.Servers() {
		if s.Builtin == BrowserName {
			s := s
			b = &s
		}
	}
	if b == nil {
		t.Fatal("Servers() lacks the browser")
	}
	if b.Name != "browser" || b.Port != BrowserPort || b.IsRemote() || b.URL() != "http://browser:8931/mcp" {
		t.Errorf("browser server: %+v", b)
	}
	if len(b.Egress) != 2 || b.Egress[0].Target != "agent:3000" || b.Egress[0].Name != "preview-3000" || b.Egress[1].Target != "agent:5173" {
		t.Errorf("the browser must reach exactly the agent's listed ports, sorted: %+v", b.Egress)
	}
	if strings.Join(b.Tools.Deny, ",") != "browser_run_code_unsafe,browser_file_upload" {
		t.Errorf("deny list: %v", b.Tools.Deny)
	}
	if id := c.MCPServerIDs()[BrowserName]; id != [2]int{61000, 61000} {
		t.Errorf("the browser's uid: %v", id)
	}
	if len(c.MCP.Servers) != 0 {
		t.Error("the browser must not be written into the declared servers")
	}
	// Off by default.
	if d := Default(); d.Browser != nil || len(d.Servers()) != 0 {
		t.Error("the browser must be off unless configured")
	}
}

func TestBrowserAddsNoUIDChurn(t *testing.T) {
	src := mcpValid + "browser: {ports: [5173]}\n"
	with := mustParse(t, src, LayerProject)
	without := mustParse(t, mcpValid, LayerProject)
	if with.MCPServerIDs()["printer"] != without.MCPServerIDs()["printer"] {
		t.Error("enabling the browser renumbered a declared server's uid")
	}
}

func TestBrowserRejects(t *testing.T) {
	cases := []struct{ name, src, want string }{
		{"no ports", "version: 1\nbrowser: {ports: []}\n", "browser.ports"},
		{"too many ports", "version: 1\nbrowser: {ports: [1,2,3,4,5,6,7,8,9]}\n", "browser.ports"},
		{"its own port", "version: 1\nbrowser: {ports: [8931]}\n", "the browser's own MCP port"},
		{"duplicate", "version: 1\nbrowser: {ports: [5173, 5173]}\n", "listed twice"},
		{"bad tool", "version: 1\nbrowser: {ports: [5173], tools: {deny: [\"a b\"]}}\n", "not a valid tool name"},
		{"a server named browser", "version: 1\nmcp:\n  servers:\n    - name: browser\n      image: x/y:1" + mcpDigest + "\n      port: 8080\n", "reserved"},
		{"a server with the browser's uid", "version: 1\nbrowser: {ports: [5173]}\nmcp:\n  servers:\n    - name: p\n      image: x/y:1" + mcpDigest + "\n      port: 8080\n      user: \"61000\"\n", "browser's uid"},
		{"unknown key", "version: 1\nbrowser: {ports: [5173], internet: true}\n", "internet"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := Parse("c.yaml", []byte(c.src), LayerProject, Default())
			if err == nil {
				err = cfg.Validate()
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("want an error mentioning %q, got %v", c.want, err)
			}
		})
	}
	if _, err := Parse("g.yaml", []byte("version: 1\nbrowser: {ports: [5173]}\n"), LayerUserGlobal, Default()); err == nil || !strings.Contains(err.Error(), `"browser" cannot be set in the user-global config`) {
		t.Errorf("browser must be project-only: %v", err)
	}
}

func TestPushCredentialsAreFlagged(t *testing.T) {
	c := mustParse(t, `version: 1
secrets:
  - {name: github_token, source_file: ~/a, env: GH_TOKEN}
  - {name: deploy, source_file: ~/b, env: GITLAB_TOKEN}
  - {name: gh_pat, source_file: ~/c}
  - {name: registry_read_token, source_file: ~/d, env: REGISTRY_TOKEN}
  - {name: openai_key, source_file: ~/e, env: OPENAI_API_KEY}
`, LayerProject)
	got := strings.Join(c.PushCredentialWarnings(), "\n")
	for _, want := range []string{`"github_token"`, `"deploy"`, `"gh_pat"`} {
		if !strings.Contains(got, want) {
			t.Errorf("%s not flagged:\n%s", want, got)
		}
	}
	for _, not := range []string{"registry_read_token", "openai_key"} {
		if strings.Contains(got, not) {
			t.Errorf("%s flagged:\n%s", not, got)
		}
	}
}
