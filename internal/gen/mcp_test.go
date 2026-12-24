package gen

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/middle-systems/kennel/internal/config"
	"github.com/middle-systems/kennel/internal/mcpgw"
)

const testDigest = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func withMCP(c *config.Config) {
	c.MCP.Servers = []config.MCPServer{
		{
			Name: "printer", Image: "ghcr.io/middlesystems/print-bridge:1.0" + testDigest, Port: 8080,
			Env: map[string]string{"LOG_LEVEL": "info"},
			Egress: []config.MCPEgress{
				{Name: "moonraker", Target: "192.168.1.245:7125", Note: "Moonraker API"},
				{Name: "webcam", Target: "192.168.1.245:80"},
			},
			Secrets: []config.MCPSecret{{Name: "moonraker_api_key", SourceFile: "~/.config/kennel/moonraker_api_key", PathEnv: "MOONRAKER_API_KEY_FILE"}},
			Tools:   config.MCPTools{Deny: []string{"firmware_restart"}},
		},
		{
			Name: "printer-remote", Remote: "http://192.168.1.245:8765/mcp",
			Auth:    &config.MCPAuth{Header: "Authorization", Prefix: "Bearer ", Secret: "bridge_token"},
			Secrets: []config.MCPSecret{{Name: "bridge_token", SourceFile: "~/.config/kennel/bridge_token"}},
		},
	}
}

// TestGoldenMCP pins the compose file for a project with one local and one remote MCP server.
func TestGoldenMCP(t *testing.T) {
	in, presets := inputsFor(t, "go-http", withMCP)
	files, err := Committed(in, presets)
	if err != nil {
		t.Fatal(err)
	}
	compose := []byte(contentOf(t, files, ".devcontainer/compose.yaml"))
	p := filepath.Join(goldenRoot("go-http-mcp"), "compose.yaml")
	if *update {
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, compose, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(got, compose) {
		t.Errorf("compose.yaml differs from golden (run: go test ./internal/gen -update, then review the diff): %v", err)
	}
}

type composeDoc struct {
	Networks map[string]struct {
		Internal bool `yaml:"internal"`
	} `yaml:"networks"`
	Services map[string]struct {
		Image       string         `yaml:"image"`
		User        string         `yaml:"user"`
		NetworkMode string         `yaml:"network_mode"`
		CapAdd      []string       `yaml:"cap_add"`
		Networks    yaml.Node      `yaml:"networks"`
		CapDrop     []string       `yaml:"cap_drop"`
		ReadOnly    bool           `yaml:"read_only"`
		SecurityOpt []string       `yaml:"security_opt"`
		DependsOn   map[string]any `yaml:"depends_on"`
		Environment map[string]string
		Volumes     []struct {
			Source, Target string
		} `yaml:"volumes"`
	} `yaml:"services"`
}

// networksOf returns a service's networks and, per network, its aliases.
func networksOf(t *testing.T, n yaml.Node) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	switch n.Kind {
	case yaml.SequenceNode:
		for _, c := range n.Content {
			out[c.Value] = nil
		}
	case yaml.MappingNode:
		var m map[string]struct {
			Aliases []string `yaml:"aliases"`
		}
		if err := n.Decode(&m); err != nil {
			t.Fatal(err)
		}
		for k, v := range m {
			out[k] = v.Aliases
		}
	}
	return out
}

// TestMCPTopology checks the isolation properties of the generated topology structurally, so a
// template change cannot quietly put the agent next to an MCP server or give a server a way out.
func TestMCPTopology(t *testing.T) {
	in, presets := inputsFor(t, "go-http", withMCP)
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
	if got := nets("agent"); len(got) != 1 {
		t.Errorf("agent must be on sandbox only, got %v", got)
	} else if _, ok := got["sandbox"]; !ok {
		t.Errorf("agent must be on sandbox, got %v", got)
	}
	if !doc.Networks["mcp-printer"].Internal {
		t.Error("a local server's network must be internal")
	}
	if _, ok := doc.Networks["mcp-printer-remote"]; ok {
		t.Error("a remote server needs no network of its own")
	}
	// The server: its own network only.
	if got := nets("mcp-printer"); len(got) != 1 {
		t.Errorf("mcp-printer must be on mcp-printer only, got %v", got)
	} else if _, ok := got["mcp-printer"]; !ok {
		t.Errorf("mcp-printer must be on mcp-printer, got %v", got)
	}
	// The proxy: sandbox (aliased to the server name) and the server's network.
	pn := nets("mcpproxy-printer")
	if len(pn) != 2 || !contains(pn["sandbox"], "printer") {
		t.Errorf("mcpproxy-printer: want sandbox (alias printer) + mcp-printer, got %v", pn)
	}
	if _, ok := pn["egress"]; ok {
		t.Error("a local server's proxy must not be on egress")
	}
	// The egress forwarder: the server's network (aliased to the egress names) and egress, never sandbox.
	en := nets("mcpegress-printer")
	if _, ok := en["sandbox"]; ok {
		t.Error("the egress forwarder must never be on the agent's network")
	}
	if !contains(en["mcp-printer"], "moonraker") || !contains(en["mcp-printer"], "webcam") {
		t.Errorf("egress aliases missing: %v", en)
	}
	// The remote proxy: sandbox + egress.
	rn := nets("mcpproxy-printer-remote")
	if _, ok := rn["egress"]; !ok || !contains(rn["sandbox"], "printer-remote") || len(rn) != 2 {
		t.Errorf("mcpproxy-printer-remote: want sandbox (alias) + egress, got %v", rn)
	}
	// Who runs as whom (ADR 0011): the server as its own reserved uid, kennel's containers as
	// 65532, nothing as the user's uid except the agent, and root only in the staging container,
	// with no network and exactly the two capabilities it needs.
	if u := doc.Services["mcp-printer"].User; u != "61001:61001" {
		t.Errorf("the server must run as its reserved uid, got %q", u)
	}
	for _, svc := range []string{"gateway", "mcpproxy-printer", "mcpegress-printer", "mcpproxy-printer-remote"} {
		if u := doc.Services[svc].User; u != "65532:65532" {
			t.Errorf("%s must run as kennel's uid 65532, got %q", svc, u)
		}
	}
	for name, s := range doc.Services {
		if name != "agent" && strings.Contains(s.User, "KENNEL_UID") {
			t.Errorf("%s runs as your uid (%q)", name, s.User)
		}
		if strings.HasPrefix(s.User, "0") && !strings.HasPrefix(name, "mcpsecrets-") {
			t.Errorf("%s runs as root", name)
		}
	}
	for _, svc := range []string{"mcpsecrets-printer", "mcpsecrets-printer-remote"} {
		s, ok := doc.Services[svc]
		if !ok {
			t.Fatalf("no %s", svc)
		}
		if s.NetworkMode != "none" || len(s.CapAdd) != 2 || !contains(s.CapAdd, "CHOWN") || !contains(s.CapAdd, "DAC_READ_SEARCH") {
			t.Errorf("%s: network_mode=%q cap_add=%v", svc, s.NetworkMode, s.CapAdd)
		}
	}
	if _, ok := doc.Services["mcp-printer"].DependsOn["mcpsecrets-printer"]; !ok {
		t.Error("the server must wait for its secrets to be staged")
	}
	if _, ok := doc.Services["mcpproxy-printer-remote"].DependsOn["mcpsecrets-printer-remote"]; !ok {
		t.Error("the remote proxy must wait for its auth secret to be staged")
	}
	// No kennel container writes to a host directory: every audit log is a named volume, so it
	// works on every host OS whatever the host's file ownership rules (ADR 0012).
	type volMount struct {
		Type     string `yaml:"type"`
		Source   string `yaml:"source"`
		Target   string `yaml:"target"`
		ReadOnly bool   `yaml:"read_only"`
	}
	var raw struct {
		Services map[string]struct {
			Volumes []volMount `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(contentOf(t, files, ".devcontainer/compose.yaml")), &raw); err != nil {
		t.Fatal(err)
	}
	for _, svc := range []string{"gateway", "mcpproxy-printer", "mcpegress-printer", "mcpproxy-printer-remote"} {
		var audit *volMount
		for i, v := range raw.Services[svc].Volumes {
			if v.Type == "bind" && !v.ReadOnly {
				t.Errorf("%s has a writable host bind mount %s -> %s", svc, v.Source, v.Target)
			}
			if v.Target == "/var/log/kennel" {
				audit = &raw.Services[svc].Volumes[i]
			}
		}
		if audit == nil || audit.Type != "volume" || audit.Source != "audit"+map[bool]string{true: "", false: "-" + svc}[svc == "gateway"] {
			t.Errorf("%s: the audit log must be the named volume for that service, got %+v", svc, audit)
		}
	}
	// Hardening on every MCP container.
	for name, s := range doc.Services {
		if !strings.HasPrefix(name, "mcp") {
			continue
		}
		if !contains(s.CapDrop, "ALL") || !s.ReadOnly || !contains(s.SecurityOpt, "no-new-privileges:true") {
			t.Errorf("%s lacks hardening: cap_drop=%v read_only=%v security_opt=%v", name, s.CapDrop, s.ReadOnly, s.SecurityOpt)
		}
	}
	for _, dep := range []string{"gateway", "mcpproxy-printer", "mcpproxy-printer-remote"} {
		if _, ok := doc.Services["agent"].DependsOn[dep]; !ok {
			t.Errorf("agent must depend on %s", dep)
		}
	}
	if !strings.Contains(doc.Services["mcp-printer"].Image, testDigest) {
		t.Error("the server image must be the digest-pinned reference")
	}
	if env := doc.Services["mcp-printer"].Environment; env["MOONRAKER_API_KEY_FILE"] != "/run/secrets/moonraker_api_key" || env["LOG_LEVEL"] != "info" {
		t.Errorf("server environment: %v", env)
	}
	agentEnv := doc.Services["agent"].Environment
	if agentEnv["NO_PROXY"] != "gateway,localhost,127.0.0.1,printer,printer-remote" {
		t.Errorf("agent NO_PROXY must list the MCP servers: %q", agentEnv["NO_PROXY"])
	}
	for k, v := range agentEnv {
		if strings.Contains(k, "MOONRAKER") || strings.Contains(v, "bridge_token") || strings.Contains(v, "moonraker_api_key") {
			t.Errorf("MCP secret leaked into the agent environment: %s=%s", k, v)
		}
	}
}

func TestMCPStateFiles(t *testing.T) {
	c := config.Default()
	c.Project = "demo"
	withMCP(c)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	files, err := MCPStateFiles(c)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string][]byte{}
	for _, f := range files {
		byPath[f.Path] = f.Content
	}
	want := []string{
		".kennel/state/mcp/agent/mcp.json",
		".kennel/state/mcp/printer-remote/proxy.json",
		".kennel/state/mcp/printer/egress.json",
		".kennel/state/mcp/printer/proxy.json",
	}
	if len(files) != len(want) {
		t.Fatalf("files: got %d, want %v", len(files), want)
	}
	for _, p := range want {
		if byPath[p] == nil {
			t.Errorf("missing %s", p)
		}
	}

	var local mcpgw.ProxyConfig
	mustJSON(t, byPath[".kennel/state/mcp/printer/proxy.json"], &local)
	if local.Upstream != "http://mcp-printer:8080/mcp" || local.Listen != ":8080" || local.Path != "/mcp" || local.Auth != nil {
		t.Errorf("local proxy config: %+v", local)
	}
	if local.Tools.Permits("firmware_restart") || !local.Tools.Permits("status") {
		t.Error("tool filter not carried over")
	}

	var remote mcpgw.ProxyConfig
	mustJSON(t, byPath[".kennel/state/mcp/printer-remote/proxy.json"], &remote)
	if remote.Upstream != "http://192.168.1.245:8765/mcp" || remote.Auth == nil || remote.Auth.SecretFile != "/run/secrets/bridge_token" || remote.Auth.Prefix != "Bearer " {
		t.Errorf("remote proxy config: %+v", remote)
	}

	var eg mcpgw.EgressConfig
	mustJSON(t, byPath[".kennel/state/mcp/printer/egress.json"], &eg)
	if len(eg.Forwards) != 2 || eg.Forwards[0].Target != "192.168.1.245:7125" || eg.Forwards[0].Listen != 7125 || eg.Forwards[1].Listen != 80 {
		t.Errorf("egress config: %+v", eg)
	}

	client := string(byPath[".kennel/state/mcp/agent/mcp.json"])
	for _, w := range []string{`"url": "http://printer:8080/mcp"`, `"url": "http://printer-remote:8080/mcp"`, `"type": "http"`} {
		if !strings.Contains(client, w) {
			t.Errorf("client config lacks %s:\n%s", w, client)
		}
	}
	for p, b := range byPath {
		if bytes.Contains(b, []byte("~/.config")) {
			t.Errorf("%s mentions a host secret path; state files hold only in-container paths", p)
		}
	}
}

func TestMCPOverrideMountsSecretsIntoOneContainerOnly(t *testing.T) {
	c := config.Default()
	c.Project = "demo"
	withMCP(c)
	f, err := Override(OverrideInputs{
		Config:       c,
		MCPClientDir: "${KENNEL_STATE}/mcp/agent",
		MCPSources: map[string]string{
			"printer/moonraker_api_key":   "/home/u/.config/kennel/moonraker_api_key",
			"printer-remote/bridge_token": "/home/u/.config/kennel/bridge_token",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var doc composeDoc
	if err := yaml.Unmarshal(f.Content, &doc); err != nil {
		t.Fatalf("override is not valid YAML: %v\n%s", err, f.Content)
	}
	mounts := func(svc string) map[string]string {
		out := map[string]string{}
		for _, v := range doc.Services[svc].Volumes {
			out[v.Target] = v.Source
		}
		return out
	}
	// Your files are mounted only into the staging containers, never into the server or proxy.
	if got := mounts("mcpsecrets-printer")["/in/moonraker_api_key"]; got != "/home/u/.config/kennel/moonraker_api_key" {
		t.Errorf("local server's staging mount: %q", got)
	}
	if got := mounts("mcpsecrets-printer-remote")["/in/bridge_token"]; got == "" {
		t.Error("the remote server's staging container must get the auth secret")
	}
	// They appear only with their config-hash label: never with a volume.
	for _, svc := range []string{"mcp-printer", "mcpproxy-printer", "mcpproxy-printer-remote", "mcpegress-printer"} {
		if s, ok := doc.Services[svc]; ok && len(s.Volumes) > 0 {
			t.Errorf("%s must not bind-mount any host secret file", svc)
		}
	}
	for target, src := range mounts("agent") {
		if strings.Contains(src, "moonraker") || strings.Contains(src, "bridge_token") {
			t.Errorf("MCP secret mounted into the agent at %s", target)
		}
	}
	if mounts("agent")[MCPClientDir] == "" {
		t.Error("the agent must get the MCP client configuration")
	}
	if _, err := Override(OverrideInputs{Config: c}); err == nil {
		t.Error("a declared MCP secret without a resolved source must be an error")
	}
}

func mustJSON(t *testing.T, b []byte, v any) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// A remote server with mutual TLS: the proxy config points at the staged files, and the staging
// container (never the agent, never the proxy directly) mounts the host files.
func TestMCPStateFilesMutualTLS(t *testing.T) {
	c := config.Default()
	c.Project = "demo"
	c.MCP.Servers = []config.MCPServer{{
		Name: "printer", Remote: "https://192.168.1.50:8765/mcp",
		TLS: &config.MCPTLS{CA: "bridge_ca", ClientCert: "bridge_agent_cert", ClientKey: "bridge_agent_key", ServerName: "printer"},
		Secrets: []config.MCPSecret{
			{Name: "bridge_ca", SourceFile: "~/b/ca.pem"},
			{Name: "bridge_agent_cert", SourceFile: "~/b/agent.pem"},
			{Name: "bridge_agent_key", SourceFile: "~/b/agent-key.pem"},
		},
	}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	files, err := MCPStateFiles(c)
	if err != nil {
		t.Fatal(err)
	}
	var p mcpgw.ProxyConfig
	for _, f := range files {
		if f.Path == ".kennel/state/mcp/printer/proxy.json" {
			mustJSON(t, f.Content, &p)
		}
	}
	if p.CAFile != "/run/secrets/bridge_ca" || p.ClientCert != "/run/secrets/bridge_agent_cert" || p.ClientKey != "/run/secrets/bridge_agent_key" || p.ServerName != "printer" {
		t.Errorf("proxy TLS config: %+v", p)
	}
	ov, err := Override(OverrideInputs{Config: c, MCPClientDir: "${KENNEL_STATE}/mcp/agent", MCPSources: map[string]string{
		"printer/bridge_ca": "/h/ca.pem", "printer/bridge_agent_cert": "/h/agent.pem", "printer/bridge_agent_key": "/h/agent-key.pem",
	}})
	if err != nil {
		t.Fatal(err)
	}
	body := string(ov.Content)
	i := strings.Index(body, "mcpsecrets-printer:")
	if i < 0 || !strings.Contains(body[i:], `target: "/in/bridge_agent_key"`) {
		t.Errorf("the client key must be staged by mcpsecrets-printer:\n%s", body)
	}
	if strings.Contains(body[:max(i, 0)], "agent-key.pem") {
		t.Error("the client key must not be mounted anywhere else")
	}
}

func TestMCPStateFilesRoutes(t *testing.T) {
	c := config.Default()
	c.Project = "demo"
	c.MCP.Servers = []config.MCPServer{{Name: "printer", Remote: "http://10.0.0.5:8765/mcp",
		Routes: []config.MCPRoute{{Path: "/agent/files/", Methods: []string{"PUT"}, MaxBody: "150m"}}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	files, err := MCPStateFiles(c)
	if err != nil {
		t.Fatal(err)
	}
	var p mcpgw.ProxyConfig
	for _, f := range files {
		if f.Path == ".kennel/state/mcp/printer/proxy.json" {
			mustJSON(t, f.Content, &p)
		}
	}
	if len(p.Routes) != 1 || p.Routes[0].Path != "/agent/files/" || p.Routes[0].MaxBodyBytes != 150<<20 || p.Routes[0].Methods[0] != "PUT" {
		t.Errorf("routes: %+v", p.Routes)
	}
}

// A proxy or forwarder reads its config only at start, and compose recreates a container only when
// its definition changes. Found live: a corrected remote address was written to proxy.json but the
// running proxy kept dialing the old one. The override's label carries the config's hash.
func TestMCPConfigChangeRecreatesItsContainers(t *testing.T) {
	labels := func(c *config.Config) map[string]string {
		t.Helper()
		f, err := Override(OverrideInputs{Config: c, MCPClientDir: "${KENNEL_STATE}/mcp/agent", MCPSources: map[string]string{
			"printer/moonraker_api_key": "/k/a", "printer-remote/bridge_token": "/k/b",
		}})
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Services map[string]struct {
				Labels map[string]string `yaml:"labels"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal(f.Content, &doc); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for svc, s := range doc.Services {
			if v := s.Labels["dev.kennel.config"]; v != "" {
				out[svc] = v
			}
		}
		return out
	}
	c := config.Default()
	withMCP(c)
	before := labels(c)
	for _, svc := range []string{"mcpproxy-printer", "mcpproxy-printer-remote", "mcpegress-printer"} {
		if before[svc] == "" {
			t.Errorf("%s has no config-hash label: %v", svc, before)
		}
	}
	c.MCP.Servers[1].Remote = "http://192.168.1.207:8765/mcp"
	after := labels(c)
	if after["mcpproxy-printer-remote"] == before["mcpproxy-printer-remote"] {
		t.Error("a new remote address must change the remote proxy's label, so `kennel up` recreates it")
	}
	if after["mcpproxy-printer"] != before["mcpproxy-printer"] || after["mcpegress-printer"] != before["mcpegress-printer"] {
		t.Error("an unrelated server's containers must not be recreated")
	}
}

// A remote server on the machine running Docker, declared portably: only its proxy can resolve the
// name (on Linux Docker Engine it needs host-gateway; Docker Desktop has it built in).
func TestRemoteOnTheDockerHostIsPortable(t *testing.T) {
	in, presets := inputsFor(t, "go-http", func(c *config.Config) {
		withMCP(c)
		c.MCP.Servers[1].Remote = "https://host.docker.internal:8766/mcp"
		c.MCP.Servers[1].Auth = nil
		c.MCP.Servers[1].Secrets = []config.MCPSecret{{Name: "app_ca", SourceFile: "~/ca.crt"}}
		c.MCP.Servers[1].TLS = &config.MCPTLS{CA: "app_ca", ServerName: "partsmith"}
	})
	files, err := Committed(in, presets)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Services map[string]map[string]any `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(contentOf(t, files, ".devcontainer/compose.yaml")), &raw); err != nil {
		t.Fatal(err)
	}
	for svc, s := range raw.Services {
		hosts, _ := s["extra_hosts"].([]any)
		want := svc == "mcpproxy-printer-remote"
		if got := len(hosts) == 1 && hosts[0] == "host.docker.internal:host-gateway"; got != want {
			t.Errorf("%s: extra_hosts %v (want host-gateway: %v)", svc, s["extra_hosts"], want)
		}
	}
	if err := in.Config.Validate(); err != nil {
		t.Errorf("a host.docker.internal remote must be valid: %v", err)
	}
}
