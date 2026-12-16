package gen

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/middle-systems/kennel/internal/config"
	"github.com/middle-systems/kennel/internal/pins"
)

func withBrowser(c *config.Config) {
	withMCP(c)
	c.Browser = &config.Browser{Ports: []int{5173, 3000}}
}

// The browser is an MCP server kennel declares (decisions/0015): the structure that keeps it from
// reaching anything but the agent's listed ports is checked here, not just its presence.
func TestBrowserTopology(t *testing.T) {
	in, presets := inputsFor(t, "go-http", withBrowser)
	files, err := Committed(in, presets)
	if err != nil {
		t.Fatal(err)
	}
	var doc composeDoc
	if err := yaml.Unmarshal([]byte(contentOf(t, files, ".devcontainer/compose.yaml")), &doc); err != nil {
		t.Fatal(err)
	}
	nets := func(svc string) map[string][]string {
		s, ok := doc.Services[svc]
		if !ok {
			t.Fatalf("no service %s", svc)
		}
		return networksOf(t, s.Networks)
	}

	// The browser: its own internal network only, as its reserved uid, hardened.
	if got := nets("mcp-browser"); len(got) != 1 {
		t.Errorf("the browser must be on mcp-browser only, got %v", got)
	} else if _, ok := got["mcp-browser"]; !ok {
		t.Errorf("the browser must be on mcp-browser, got %v", got)
	}
	if !doc.Networks["mcp-browser"].Internal {
		t.Error("the browser's network must be internal")
	}
	b := doc.Services["mcp-browser"]
	if b.User != "61000:61000" || !b.ReadOnly || !contains(b.CapDrop, "ALL") || !contains(b.SecurityOpt, "no-new-privileges:true") {
		t.Errorf("the browser must run as 61000, read-only, without capabilities: %+v", b)
	}
	if !strings.HasPrefix(b.Image, "kennel-go-http-browser:local") {
		t.Errorf("image %q", b.Image)
	}
	// Its forwarder dials the agent's ports on sandbox, listens under the forward names on the
	// browser's network, and is never on the shared egress bridge (no internet, no LAN).
	en := nets("mcpegress-browser")
	if _, ok := en["egress"]; ok {
		t.Error("the browser's forwarder must not be on the egress bridge")
	}
	if _, ok := en["sandbox"]; !ok || len(en) != 2 {
		t.Errorf("the browser's forwarder: want mcp-browser + sandbox, got %v", en)
	}
	if !contains(en["mcp-browser"], "preview-5173") || !contains(en["mcp-browser"], "preview-3000") {
		t.Errorf("forward names missing: %v", en)
	}
	// The other servers' forwarders are unchanged.
	if _, ok := nets("mcpegress-printer")["egress"]; !ok {
		t.Error("an ordinary server's forwarder must still use the egress bridge")
	}
	// The agent reaches the browser by name through kennel's proxy, not its proxy settings.
	if np := doc.Services["agent"].Environment["NO_PROXY"]; !strings.Contains(np, "browser") {
		t.Errorf("NO_PROXY lacks the browser: %q", np)
	}
	if !contains(nets("mcpproxy-browser")["sandbox"], "browser") {
		t.Error("the agent reaches the browser only through mcpproxy-browser, aliased browser on sandbox")
	}

	// Build context and the forwarder's targets, from the raw YAML.
	var raw struct {
		Services map[string]map[string]any `yaml:"services"`
	}
	compose := contentOf(t, files, ".devcontainer/compose.yaml")
	if err := yaml.Unmarshal([]byte(compose), &raw); err != nil {
		t.Fatal(err)
	}
	if build, _ := raw.Services["mcp-browser"]["build"].(map[string]any); build["context"] != "./browser" {
		t.Errorf("build: %v", raw.Services["mcp-browser"]["build"])
	}
	for _, want := range []string{"preview-5173:5173 -> agent:5173", "preview-3000:3000 -> agent:3000", "size=1g"} {
		if !strings.Contains(compose, want) {
			t.Errorf("compose lacks %q", want)
		}
	}
}

func TestBrowserImageFiles(t *testing.T) {
	in, presets := inputsFor(t, "go-http", withBrowser)
	files, err := Committed(in, presets)
	if err != nil {
		t.Fatal(err)
	}
	df := contentOf(t, files, ".devcontainer/browser/Dockerfile")
	for _, want := range []string{
		"FROM " + pins.Node,
		"npm ci",
		"--allowed-hosts mcp-browser:8931",
		"--allowed-origins 'http://localhost:3000;http://localhost:5173'",
		`KENNEL_BROWSER_FORWARDS="3000=preview-3000,5173=preview-5173"`,
		"--no-sandbox",
	} {
		if !strings.Contains(df, want) {
			t.Errorf("Dockerfile lacks %q:\n%s", want, df)
		}
	}
	pkg, lock := pins.BrowserLock()
	if contentOf(t, files, ".devcontainer/browser/package.json") != string(pkg) || contentOf(t, files, ".devcontainer/browser/package-lock.json") != string(lock) {
		t.Error("the image must be built from kennel's pinned lockfile, byte for byte")
	}
	if c := contentOf(t, files, ".devcontainer/browser/config.json"); !strings.Contains(c, "--use-angle=swiftshader") || !strings.Contains(c, `"chromiumSandbox": false`) {
		t.Errorf("config.json: %s", c)
	}
	contentOf(t, files, ".devcontainer/browser/relay.mjs")

	// Without browser: no browser files and no browser services.
	in, presets = inputsFor(t, "go-http", withMCP)
	files, err = Committed(in, presets)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.Contains(f.Path, "/browser/") {
			t.Errorf("%s generated without browser:", f.Path)
		}
	}
	if strings.Contains(contentOf(t, files, ".devcontainer/compose.yaml"), "mcp-browser") {
		t.Error("compose has the browser without browser:")
	}
}

func TestBrowserIsInTheManagedMCPAllowlistAndDeniesUnsafeCode(t *testing.T) {
	c := config.Default()
	c.Browser = &config.Browser{Ports: []int{5173}}
	if urls := ClaudeManagedURLs(c); len(urls) != 1 || urls[0] != "http://browser:8931/mcp" {
		t.Errorf("managed allowlist: %v", urls)
	}
	files, err := MCPStateFiles(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Path == MCPStateRel+"/browser/proxy.json" && !strings.Contains(string(f.Content), "browser_run_code_unsafe") {
			t.Errorf("the proxy must deny browser_run_code_unsafe:\n%s", f.Content)
		}
		if f.Path == MCPStateRel+"/browser/egress.json" && !strings.Contains(string(f.Content), `"agent:5173"`) {
			t.Errorf("egress: %s", f.Content)
		}
	}
}
