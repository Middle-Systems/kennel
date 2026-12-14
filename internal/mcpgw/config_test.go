package mcpgw

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func validProxy() ProxyConfig {
	return ProxyConfig{Version: 1, Name: "printer", Listen: ":8080", Path: "/mcp", Upstream: "http://mcp-printer:8080/mcp"}
}

func TestProxyConfigValidate(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*ProxyConfig)
		want string // substring of the error; "" = valid
	}{
		{"valid", func(*ProxyConfig) {}, ""},
		{"remote ip", func(c *ProxyConfig) { c.Upstream = "http://192.168.1.245:8765/mcp" }, ""},
		{"no upstream path", func(c *ProxyConfig) { c.Upstream = "http://bridge:8765" }, ""},
		{"https with ca", func(c *ProxyConfig) { c.Upstream = "https://bridge/mcp"; c.CAFile = "/ca.pem" }, ""},
		{"auth", func(c *ProxyConfig) {
			c.Auth = &Auth{Header: "Authorization", Prefix: "Bearer ", SecretFile: "/run/secrets/t"}
		}, ""},
		{"version", func(c *ProxyConfig) { c.Version = 2 }, "version"},
		{"name", func(c *ProxyConfig) { c.Name = "Printer!" }, "name"},
		{"listen", func(c *ProxyConfig) { c.Listen = "8080" }, "listen"},
		{"path relative", func(c *ProxyConfig) { c.Path = "mcp" }, "path"},
		{"path dotdot", func(c *ProxyConfig) { c.Path = "/a/../mcp" }, "path"},
		{"path query", func(c *ProxyConfig) { c.Path = "/mcp?x=1" }, "path"},
		{"scheme", func(c *ProxyConfig) { c.Upstream = "ftp://x/mcp" }, "http:// or https://"},
		{"userinfo", func(c *ProxyConfig) { c.Upstream = "http://u:p@x/mcp" }, "credentials"},
		{"query", func(c *ProxyConfig) { c.Upstream = "http://x/mcp?token=1" }, "query"},
		{"no host", func(c *ProxyConfig) { c.Upstream = "http:///mcp" }, "upstream"},
		{"https without ca", func(c *ProxyConfig) { c.Upstream = "https://bridge/mcp" }, "ca_file"},
		{"header", func(c *ProxyConfig) { c.Auth = &Auth{Header: "Bad Header", SecretFile: "/x"} }, "auth.header"},
		{"header crlf", func(c *ProxyConfig) { c.Auth = &Auth{Header: "X\r\nY", SecretFile: "/x"} }, "auth.header"},
		{"no secret", func(c *ProxyConfig) { c.Auth = &Auth{Header: "Authorization"} }, "secret_file"},
		{"prefix crlf", func(c *ProxyConfig) { c.Auth = &Auth{Header: "A", Prefix: "x\n", SecretFile: "/x"} }, "prefix"},
		{"tool name", func(c *ProxyConfig) { c.Tools.Allow = []string{"bad tool"} }, "tool name"},
		{"body", func(c *ProxyConfig) { c.MaxBodyBytes = -1 }, "max_body_bytes"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validProxy()
			tc.mut(&c)
			err := c.Validate()
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestEgressConfigValidate(t *testing.T) {
	ok := func() EgressConfig {
		return EgressConfig{Version: 1, Name: "printer", Forwards: []Forward{{Name: "moonraker", Listen: 7125, Target: "192.168.1.245:7125"}}}
	}
	cases := []struct {
		name string
		mut  func(*EgressConfig)
		want string
	}{
		{"valid", func(*EgressConfig) {}, ""},
		{"dns target", func(c *EgressConfig) { c.Forwards[0].Target = "printer.lan:80" }, ""},
		{"v6 target", func(c *EgressConfig) { c.Forwards[0].Target = "[fd00::5]:80" }, ""},
		{"none", func(c *EgressConfig) { c.Forwards = nil }, "forwards"},
		{"dup name", func(c *EgressConfig) {
			c.Forwards = append(c.Forwards, Forward{Name: "moonraker", Listen: 80, Target: "a:1"})
		}, "name"},
		{"dup port", func(c *EgressConfig) {
			c.Forwards = append(c.Forwards, Forward{Name: "cam", Listen: 7125, Target: "a:1"})
		}, "listen"},
		{"port 0", func(c *EgressConfig) { c.Forwards[0].Listen = 0 }, "listen"},
		{"no port", func(c *EgressConfig) { c.Forwards[0].Target = "192.168.1.245" }, "host:port"},
		{"bad port", func(c *EgressConfig) { c.Forwards[0].Target = "a:99999" }, "port"},
		{"url", func(c *EgressConfig) { c.Forwards[0].Target = "http://a:80" }, "target"},
		{"userinfo", func(c *EgressConfig) { c.Forwards[0].Target = "u@a:80" }, "host"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := ok()
			tc.mut(&c)
			err := c.Validate()
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestToolFilterPermits(t *testing.T) {
	f := ToolFilter{Allow: []string{"a", "b"}, Deny: []string{"b"}}
	if !f.Permits("a") || f.Permits("b") || f.Permits("c") || f.Permits("") {
		t.Fatal("allow/deny semantics")
	}
	if !(ToolFilter{}).Permits("anything") || (ToolFilter{Deny: []string{"x"}}).Permits("x") {
		t.Fatal("empty allow means everything not denied")
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	p := filepath.Join(t.TempDir(), "proxy.json")
	_ = os.WriteFile(p, []byte(`{"version":1,"name":"p","listen":":1","path":"/mcp","upstream":"http://a/mcp","allow_everything":true}`), 0o600)
	if _, err := LoadProxy(p); err == nil || !strings.Contains(err.Error(), "allow_everything") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidateAdminAddr(t *testing.T) {
	for _, a := range []string{"127.0.0.1:3129", "[::1]:3129"} {
		if err := ValidateAdminAddr(a); err != nil {
			t.Errorf("%s: %v", a, err)
		}
	}
	for _, a := range []string{":3129", "0.0.0.0:3129", "localhost:3129", "10.0.0.1:3129"} {
		if ValidateAdminAddr(a) == nil {
			t.Errorf("%s accepted", a)
		}
	}
}

// RunProxy end to end: config file in, MCP listener and loopback health endpoint up, audit file
// written, clean shutdown.
func TestRunProxyAndHealthcheck(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "proxy.json")
	_ = os.WriteFile(cfgPath, []byte(`{"version":1,"name":"printer","listen":"127.0.0.1:`+itoa(freePort(t))+`","path":"/mcp","upstream":"http://mcp-printer:8080/mcp"}`), 0o600)
	auditDir := filepath.Join(dir, "audit")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan [2]net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- RunProxy(ctx, RunOptions{ConfigPath: cfgPath, AuditDir: auditDir, Admin: "127.0.0.1:0",
			OnListening: func(m, a net.Addr) { ready <- [2]net.Addr{m, a} }})
	}()
	var addrs [2]net.Addr
	select {
	case addrs = <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("not listening")
	}
	if err := Healthcheck(ctx, addrs[1].String()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get("http://" + addrs[0].String() + "/nope")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(auditDir, "audit.jsonl"))
	if err != nil || !strings.Contains(string(b), `"reason":"path"`) || !strings.Contains(string(b), `"event":"mcp"`) {
		t.Fatalf("audit: %s %v", b, err)
	}
}

func TestProxyConfigRefusesUpstreamPortOutOfRange(t *testing.T) {
	for _, up := range []string{"http://10.0.0.1:99999/mcp", "http://10.0.0.1:0/mcp", "http://10.0.0.1:65536/"} {
		c := ProxyConfig{Version: Version, Name: "p", Listen: ":8080", Path: "/mcp", Upstream: up}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "invalid port") {
			t.Errorf("%s: %v", up, err)
		}
	}
}
