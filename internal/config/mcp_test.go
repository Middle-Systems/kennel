package config

import (
	"strings"
	"testing"
)

const mcpDigest = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

const mcpValid = `version: 1
project: demo
mcp:
  servers:
    - name: printer
      image: ghcr.io/middlesystems/print-bridge:1.0` + mcpDigest + `
      port: 8080
      env: {LOG_LEVEL: info}
      egress:
        - name: moonraker
          target: 192.168.1.245:7125
          note: Moonraker API
        - name: webcam
          target: 192.168.1.245:80
      secrets:
        - name: moonraker_api_key
          source_file: ~/.config/kennel/moonraker_api_key
          path_env: MOONRAKER_API_KEY_FILE
      tools: {deny: [firmware_restart]}
    - name: printer-remote
      remote: http://192.168.1.245:8765/mcp
      auth: {header: Authorization, prefix: "Bearer ", secret: bridge_token}
      secrets:
        - name: bridge_token
          source_file: ~/.config/kennel/bridge_token
`

func TestMCPValidConfig(t *testing.T) {
	c := mustParse(t, mcpValid, LayerProject)
	if err := c.Validate(); err != nil {
		t.Fatalf("valid mcp config rejected: %v", err)
	}
	local, remote := c.MCP.Servers[0], c.MCP.Servers[1]
	if local.URL() != "http://printer:8080/mcp" {
		t.Errorf("local URL = %q", local.URL())
	}
	if remote.URL() != "http://printer-remote:8080/mcp" || !remote.IsRemote() {
		t.Errorf("remote URL = %q", remote.URL())
	}
	if local.Egress[0].ListenPort() != 7125 || local.Egress[1].ListenPort() != 80 {
		t.Errorf("egress listen ports default to the target's: %d %d", local.Egress[0].ListenPort(), local.Egress[1].ListenPort())
	}
	if local.EffectiveMemory() != DefaultMCPMemory || local.EffectivePids() != DefaultMCPPids {
		t.Error("container limits default")
	}
	rel := strings.Join(c.Relaxations(), "\n")
	if !strings.Contains(rel, "bridge_token secret is sent to http://192.168.1.245:8765/mcp over plain HTTP") {
		t.Errorf("an auth token over plain HTTP must be reported as a relaxation, got:\n%s", rel)
	}
	if strings.Contains(rel, "moonraker") {
		t.Errorf("a private egress target is declared reach, not a relaxation:\n%s", rel)
	}
}

func TestMCPPublicEgressIsReported(t *testing.T) {
	src := "version: 1\nmcp:\n  servers:\n    - name: db\n      image: x/y:1" + mcpDigest + "\n      port: 9000\n      egress: [{name: api, target: api.example.com:443}]\n"
	c := mustParse(t, src, LayerProject)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if rel := strings.Join(c.Relaxations(), "\n"); !strings.Contains(rel, "api.example.com:443") {
		t.Errorf("egress to a name (possibly public) must be listed: %q", rel)
	}
}

func TestMCPCannotBeSetUserGlobal(t *testing.T) {
	_, err := Parse("g.yaml", []byte("version: 1\nmcp: {servers: []}\n"), LayerUserGlobal, Default())
	if err == nil || !strings.Contains(err.Error(), `"mcp" cannot be set in the user-global config`) {
		t.Fatalf("mcp must be project-only, got %v", err)
	}
}

func TestMCPRejects(t *testing.T) {
	local := func(extra string) string {
		return "version: 1\nmcp:\n  servers:\n    - name: p\n      image: x/y:1" + mcpDigest + "\n      port: 8080\n" + extra
	}
	remote := func(url, extra string) string {
		return "version: 1\nmcp:\n  servers:\n    - name: r\n      remote: " + url + "\n" + extra
	}
	cases := []struct{ name, src, want string }{
		{"no mode", "version: 1\nmcp: {servers: [{name: p}]}\n", "needs image"},
		{"both modes", local("      remote: http://10.0.0.1/mcp\n"), "not both"},
		{"unpinned image", "version: 1\nmcp: {servers: [{name: p, image: \"x/y:1\", port: 1}]}\n", "pinned by digest"},
		{"no port", "version: 1\nmcp: {servers: [{name: p, image: \"x/y:1" + mcpDigest + "\"}]}\n", "port: is required"},
		{"reserved name", "version: 1\nmcp: {servers: [{name: gateway, remote: \"http://10.0.0.1/\"}]}\n", "reserved"},
		{"bad name", "version: 1\nmcp: {servers: [{name: Printer, remote: \"http://10.0.0.1/\"}]}\n", "lowercase"},
		{"admin port", local("")[:0] + "version: 1\nmcp: {servers: [{name: p, remote: \"http://10.0.0.1/\", port: 3129}]}\n", "admin port"},
		{"loopback egress", local("      egress: [{name: h, target: 127.0.0.1:22}]\n"), "loopback address"},
		{"metadata egress", local("      egress: [{name: h, target: 169.254.169.254:80}]\n"), "cloud-metadata"},
		{"egress no port", local("      egress: [{name: h, target: 10.0.0.1}]\n"), "must be host:port"},
		{"egress dup port", local("      egress: [{name: a, target: 10.0.0.1:80}, {name: b, target: 10.0.0.2:80}]\n"), "used by another egress entry"},
		{"egress clashes", local("      egress: [{name: mcp-p, target: 10.0.0.1:80}]\n"), "clashes"},
		{"proxy env", local("      env: {HTTPS_PROXY: x}\n"), "reserved"},
		{"loader env", local("      env: {LD_PRELOAD: x}\n"), "reserved"},
		{"secret in repo", local("      secrets: [{name: k, source_file: secrets/k}]\n"), "must be absolute"},
		{"auth on local", local("      auth: {header: X, secret: k}\n"), "remote servers only"},
		{"bad path", local("      path: /a/../b\n"), "path"},
		{"remote scheme", remote("ftp://10.0.0.1/", ""), "http:// or https://"},
		{"remote creds", remote("http://u:p@10.0.0.1/", ""), "no credentials"},
		{"remote loopback", remote("http://127.0.0.1:8765/mcp", ""), "loopback"},
		{"remote metadata", remote("http://169.254.169.254/", ""), "cloud-metadata"},
		{"https needs ca", remote("https://10.0.0.1/mcp", ""), "tls.ca: is required for an https remote"},
		{"tls on http", remote("http://10.0.0.1/mcp", "      tls: {server_name: printer}\n"), "https remote only"},
		{"tls ca and ca_file", remote("https://10.0.0.1/mcp", "      ca_file: ~/ca.pem\n      tls: {ca: c}\n      secrets: [{name: c, source_file: ~/c}]\n"), "not both"},
		{"tls cert without key", remote("https://10.0.0.1/mcp", "      tls: {ca: c, client_cert: k}\n      secrets: [{name: c, source_file: ~/c}, {name: k, source_file: ~/k}]\n"), "go together"},
		{"tls unknown secret", remote("https://10.0.0.1/mcp", "      tls: {ca: nope}\n"), "tls.ca: \"nope\" is not one of this server"},
		{"tls bad server name", remote("https://10.0.0.1/mcp", "      tls: {ca: c, server_name: \"a b\"}\n      secrets: [{name: c, source_file: ~/c}]\n"), "not a valid host name"},
		{"tls on local", local("      tls: {server_name: printer}\n"), "remote servers only"},
		{"route covers mcp", local("      routes: [{path: /mcp, methods: [PUT]}]\n"), "covers the MCP path"},
		{"route under mcp", local("      routes: [{path: /mcp/x/, methods: [PUT]}]\n"), "covers the MCP path"},
		{"route root", local("      routes: [{path: /, methods: [PUT]}]\n"), "not be '/'"},
		{"route method", local("      routes: [{path: /up/, methods: [put]}]\n"), "uppercase"},
		{"route no method", local("      routes: [{path: /up/, methods: []}]\n"), "at least one method"},
		{"route too big", local("      routes: [{path: /up/, methods: [PUT], max_body: 5g}]\n"), "above the limit"},
		{"route traversal", local("      routes: [{path: /up/../x/, methods: [PUT]}]\n"), "must start with"},
		{"auth unknown secret", remote("http://10.0.0.1/", "      auth: {header: Authorization, secret: nope}\n"), "not one of this server's secrets"},
		{"unused remote secret", remote("http://10.0.0.1/", "      secrets: [{name: k, source_file: ~/k}]\n"), "unused"},
		{"remote egress", remote("http://10.0.0.1/", "      egress: [{name: a, target: 10.0.0.2:1}]\n"), "local servers only"},
		{"bad header", remote("http://10.0.0.1/", "      auth: {header: \"X Y\", secret: k}\n      secrets: [{name: k, source_file: ~/k}]\n"), "valid header"},
		{"bad tool", local("      tools: {allow: [\"rm -rf\"]}\n"), "valid tool name"},
		{"root user", local("      user: \"0\"\n"), "never root"},
		{"root gid", local("      user: \"1000:0\"\n"), "never root"},
		{"named user", local("      user: node\n"), "must be a number"},
		{"kennel uid", local("      user: \"65532\"\n"), "reserved for kennel"},
		{"user on remote", remote("http://10.0.0.1/", "      user: \"1000\"\n"), "local servers only"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := problems(t, tc.src)
			if !strings.Contains(got, tc.want) {
				t.Errorf("want a problem containing %q, got %q", tc.want, got)
			}
		})
	}
}

func TestMCPCloneDoesNotAlias(t *testing.T) {
	base := mustParse(t, mcpValid, LayerProject)
	cp, err := clone(base)
	if err != nil {
		t.Fatal(err)
	}
	cp.MCP.Servers[0].Egress[0].Target = "changed"
	cp.MCP.Servers[0].Env["LOG_LEVEL"] = "debug"
	cp.MCP.Servers[1].Auth.Header = "X"
	if base.MCP.Servers[0].Egress[0].Target == "changed" || base.MCP.Servers[0].Env["LOG_LEVEL"] != "info" || base.MCP.Servers[1].Auth.Header != "Authorization" {
		t.Error("clone must deep-copy mcp servers")
	}
}

func TestMCPServerIDs(t *testing.T) {
	src := "version: 1\nmcp:\n  servers:\n" +
		"    - {name: zeta, image: \"x/y:1" + mcpDigest + "\", port: 1}\n" +
		"    - {name: alpha, image: \"x/y:1" + mcpDigest + "\", port: 1}\n" +
		"    - {name: custom, image: \"x/y:1" + mcpDigest + "\", port: 1, user: \"5000:6000\"}\n" +
		"    - {name: rem, remote: \"http://10.0.0.1/\"}\n"
	c := mustParse(t, src, LayerProject)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	ids := c.MCPServerIDs()
	// Name order: alpha, custom, zeta. custom keeps its own ids; the others take 61001 and 61003.
	if ids["alpha"] != [2]int{61001, 61001} || ids["zeta"] != [2]int{61003, 61003} || ids["custom"] != [2]int{5000, 6000} {
		t.Errorf("ids: %v", ids)
	}
	if _, ok := ids["rem"]; ok {
		t.Error("a remote server has no container of its own, so no uid")
	}

	dup := "version: 1\nmcp:\n  servers:\n" +
		"    - {name: alpha, image: \"x/y:1" + mcpDigest + "\", port: 1}\n" +
		"    - {name: beta, image: \"x/y:1" + mcpDigest + "\", port: 1, user: \"61001\"}\n"
	if got := problems(t, dup); !strings.Contains(got, "same uid 61001") {
		t.Errorf("two servers sharing a uid must be refused: %q", got)
	}
}

func TestMCPRemoteMutualTLSIsValid(t *testing.T) {
	src := "version: 1\nmcp:\n  servers:\n    - name: printer\n      remote: \"https://192.168.1.50:8765/mcp\"\n" +
		"      tls: {ca: bridge_ca, client_cert: bridge_agent_cert, client_key: bridge_agent_key, server_name: printer}\n" +
		"      auth: {header: Authorization, prefix: \"Bearer \", secret: bridge_token}\n" +
		"      secrets:\n" +
		"        - {name: bridge_ca, source_file: ~/.config/kennel/bridge/ca.pem}\n" +
		"        - {name: bridge_agent_cert, source_file: ~/.config/kennel/bridge/agent.pem}\n" +
		"        - {name: bridge_agent_key, source_file: ~/.config/kennel/bridge/agent-key.pem}\n" +
		"        - {name: bridge_token, source_file: ~/.config/kennel/bridge/token}\n"
	if got := problems(t, src); got != "" {
		t.Fatalf("mTLS plus a header must be valid: %s", got)
	}
}

func TestMCPRoutesValid(t *testing.T) {
	src := "version: 1\nmcp:\n  servers:\n    - name: printer\n      remote: \"http://10.0.0.5:8765/mcp\"\n" +
		"      routes:\n        - {path: /agent/files/, methods: [PUT], max_body: 150m}\n"
	c := mustParse(t, src, LayerProject)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.MCP.Servers[0].Routes[0].RouteMaxBody(); got != 150<<20 {
		t.Errorf("max_body: %d", got)
	}
}
