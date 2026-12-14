//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMCP builds the ADR 0011 topology by hand, exactly as the generated compose file wires it, and
// checks the acceptance tests that need real containers:
//
//	agent --sandbox--> proxy(printer) --mcpnet--> stub server --> egress fwd --egress--> "LAN" host
//	agent --sandbox--> proxy(printer-remote) --egress--> remote stub (auth header added by the proxy)
func TestMCP(t *testing.T) {
	requireDocker(t)
	l := &lab{t: t, id: fmt.Sprintf("cwmcp%d", time.Now().UnixNano()%1_000_000), root: repoRoot(t), tmp: t.TempDir()}
	sandbox, mcpnet, egress := l.id+"-sandbox", l.id+"-mcpnet", l.id+"-egress"
	var containers []string
	t.Cleanup(func() {
		if t.Failed() {
			for _, c := range containers {
				out, _ := l.dockerErr("logs", c)
				t.Logf("logs %s:\n%s", c, out)
			}
		}
		for _, c := range containers {
			_, _ = l.dockerErr("rm", "-f", c)
		}
		for _, n := range []string{sandbox, mcpnet, egress} {
			_, _ = l.dockerErr("network", "rm", n)
		}
		_, _ = l.dockerErr("rmi", "-f", l.id+"-gw")
	})
	run := func(name string, args ...string) string {
		containers = append(containers, l.id+"-"+name)
		return l.docker(append([]string{"run", "-d", "--name", l.id + "-" + name}, args...)...)
	}
	ipOn := func(name, network string) string {
		return l.docker("inspect", "-f", fmt.Sprintf("{{(index .NetworkSettings.Networks %q).IPAddress}}", network), l.id+"-"+name)
	}
	writeJSON := func(dir, file string, v any) string {
		p := filepath.Join(l.tmp, dir)
		_ = os.MkdirAll(p, 0o755)
		b, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(p, file), b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	auditDir := func(name string) string {
		p := filepath.Join(l.tmp, "audit-"+name)
		_ = os.MkdirAll(p, 0o777)
		_ = os.Chmod(p, 0o777) // the kennel image runs as uid 65532
		return p
	}

	// Images: the real kennel binary, and the stub server.
	bin := l.buildLinux("./cmd/kennel", "kennel")
	stub := l.buildLinux("./test/e2e/fixtures/mcpstub", "mcpstub")
	ctxDir := filepath.Join(l.tmp, "ctx")
	_ = os.MkdirAll(ctxDir, 0o755)
	copyFile(t, bin, filepath.Join(ctxDir, "kennel"), 0o755)
	copyFile(t, filepath.Join(l.root, "internal/gatewayimage/Dockerfile"), filepath.Join(ctxDir, "Dockerfile"), 0o644)
	image := l.id + "-gw"
	l.docker("build", "-q", "-t", image, ctxDir)

	l.docker("network", "create", "--internal", "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated", sandbox)
	l.docker("network", "create", "--internal", "-o", "com.docker.network.bridge.gateway_mode_ipv4=isolated", mcpnet)
	l.docker("network", "create", egress)
	hardened := []string{"--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--user", "65532:65532"}

	// "LAN" hosts on the egress bridge: the declared target, and one that is not declared.
	run("lan", "--network", egress, busybox, "nc", "-lk", "-p", "7125")
	run("other", "--network", egress, busybox, "nc", "-lk", "-p", "7126")
	lanIP, otherIP := ipOn("lan", egress), ipOn("other", egress)

	// Local server: egress forwarder, stub server, proxy.
	egressCfg := writeJSON("egress", "egress.json", map[string]any{"version": 1, "name": "printer",
		"forwards": []map[string]any{{"name": "moonraker", "listen": 7125, "target": lanIP + ":7125"}}})
	run("egress", append(append([]string{"--network", mcpnet, "--network-alias", "moonraker"}, hardened...),
		"-v", egressCfg+":/etc/kennel/mcp:ro", "-v", auditDir("egress")+":/var/log/kennel",
		"--entrypoint", "/kennel", image, "mcp-egress", "--config", "/etc/kennel/mcp/egress.json", "--audit-dir", "/var/log/kennel")...)
	l.docker("network", "connect", egress, l.id+"-egress")
	// Secret files exactly as a user keeps them: 0600, owned by whoever runs the test.
	secretDir := filepath.Join(l.tmp, "secret")
	_ = os.MkdirAll(secretDir, 0o700)
	const token, apiKey = "e2e-bridge-token-7f3a", "e2e-moonraker-key-91c2"
	for n, v := range map[string]string{"bridge_token": token, "moonraker_api_key": apiKey} {
		if err := os.WriteFile(filepath.Join(secretDir, n), []byte(v+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// stage runs mcpsecrets-NAME as compose would: root with exactly CHOWN and DAC_READ_SEARCH, no
	// network, copying into a fresh volume for the reader's uid. It waits until the copy is ready.
	stage := func(name, secret string, uid int) string {
		vol := l.id + "-" + name
		l.docker("volume", "create", vol)
		t.Cleanup(func() { _, _ = l.dockerErr("volume", "rm", "-f", vol) })
		u := fmt.Sprint(uid)
		run(name, "--network", "none", "--user", "0:0", "--read-only", "--cap-drop", "ALL",
			"--cap-add", "CHOWN", "--cap-add", "DAC_READ_SEARCH", "--security-opt", "no-new-privileges:true",
			"-v", filepath.Join(secretDir, secret)+":/in/"+secret+":ro", "-v", vol+":/out",
			"--entrypoint", "/kennel", image, "mcp-secrets", "--from", "/in", "--to", "/out", "--uid", u, "--gid", u)
		for i := 0; ; i++ {
			if _, err := l.dockerErr("exec", l.id+"-"+name, "/kennel", "mcp-secrets", "healthcheck", "--to", "/out", "--uid", u, "--gid", u); err == nil {
				return vol
			}
			if i == 40 {
				t.Fatalf("%s never staged its secrets", name)
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
	serverVol := stage("secrets-printer", "moonraker_api_key", 61001)
	// The server: its own uid, never the user's or kennel's, reading only the staged copy.
	run("server", "--network", mcpnet, "--network-alias", "mcp-printer", "--read-only", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true", "--user", "61001:61001", "-v", serverVol+":/run/secrets:ro",
		"-v", stub+":/mcpstub:ro", busybox, "/mcpstub")
	proxyCfg := writeJSON("proxy", "proxy.json", map[string]any{"version": 1, "name": "printer", "listen": ":8080", "path": "/mcp",
		"upstream": "http://mcp-printer:8080/mcp", "tools": map[string]any{"deny": []string{"gcode"}}})
	run("proxy", append(append([]string{"--network", sandbox, "--network-alias", "printer"}, hardened...),
		"-v", proxyCfg+":/etc/kennel/mcp:ro", "-v", auditDir("proxy")+":/var/log/kennel",
		"--entrypoint", "/kennel", image, "mcp-proxy", "--config", "/etc/kennel/mcp/proxy.json", "--audit-dir", "/var/log/kennel")...)
	l.docker("network", "connect", mcpnet, l.id+"-proxy")

	// Remote server: a stub on the egress bridge expecting a token only the proxy holds.
	run("remote", "--network", egress, "-e", "EXPECT_TOKEN="+token, "-v", stub+":/mcpstub:ro", busybox, "/mcpstub")
	remoteIP := ipOn("remote", egress)
	proxyVol := stage("secrets-printer-remote", "bridge_token", 65532) // for kennel's proxy uid
	remoteCfg := writeJSON("proxy-remote", "proxy.json", map[string]any{"version": 1, "name": "printer-remote", "listen": ":8080", "path": "/mcp",
		"upstream": "http://" + remoteIP + ":8080/mcp", "auth": map[string]any{"header": "Authorization", "prefix": "Bearer ", "secret_file": "/run/secrets/bridge_token"}})
	run("proxy-remote", append(append([]string{"--network", sandbox, "--network-alias", "printer-remote"}, hardened...),
		"-v", remoteCfg+":/etc/kennel/mcp:ro", "-v", auditDir("proxy-remote")+":/var/log/kennel",
		"-v", proxyVol+":/run/secrets:ro",
		"--entrypoint", "/kennel", image, "mcp-proxy", "--config", "/etc/kennel/mcp/proxy.json", "--audit-dir", "/var/log/kennel")...)
	l.docker("network", "connect", egress, l.id+"-proxy-remote")

	agent := l.id + "-agent"
	run("agent", "--network", sandbox, busybox, "sleep", "3600")

	// mcp sends one JSON-RPC message from the agent to a server, the way an MCP client would.
	mcp := func(server, msg string) string {
		t.Helper()
		var out string
		var err error
		for i := 0; i < 30; i++ { // the proxies may still be starting
			out, err = l.dockerErr("exec", agent, "wget", "-q", "-O-", "-T", "10",
				"--header", "Content-Type: application/json", "--header", "Accept: application/json, text/event-stream",
				"--header", "Authorization: Bearer agent-forged", "--post-data", msg, "http://"+server+":8080/mcp")
			if err == nil {
				return out
			}
			time.Sleep(500 * time.Millisecond)
		}
		t.Fatalf("agent -> %s failed: %v\n%s", server, err, out)
		return ""
	}
	callTool := func(server, tool, args string) string {
		return mcp(server, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`)
	}

	t.Run("02 agent lists and calls tools through the proxy; the filter hides and blocks gcode", func(t *testing.T) {
		list := mcp("printer", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if !strings.Contains(list, `"probe"`) || strings.Contains(list, `"gcode"`) {
			t.Fatalf("tools/list: %s", list)
		}
		if out := callTool("printer", "gcode", "{}"); !strings.Contains(out, "blocked by kennel mcp policy") || strings.Contains(out, "ran") {
			t.Fatalf("gcode must be blocked: %s", out)
		}
	})
	t.Run("03 the server reaches its declared target and nothing else", func(t *testing.T) {
		if out := callTool("printer", "probe", `{"addr":"moonraker:7125"}`); !strings.Contains(out, "connected") {
			t.Fatalf("declared target unreachable from the server: %s", out)
		}
		for _, addr := range []string{lanIP + ":7125", otherIP + ":7126", "moonraker:7126", "1.1.1.1:443", "gateway:3128"} {
			if out := callTool("printer", "probe", `{"addr":"`+addr+`"}`); strings.Contains(out, "connected") {
				t.Errorf("the server reached %s, which is not declared: %s", addr, out)
			}
		}
	})
	t.Run("03b the egress forwarder does not listen on the shared egress bridge", func(t *testing.T) {
		fwdOnEgress := ipOn("egress", egress)
		if out, err := l.dockerErr("exec", l.id+"-other", "nc", "-z", "-w", "3", fwdOnEgress, "7125"); err == nil {
			t.Fatalf("a container on the egress bridge reached the forwarder's relay: %s", out)
		}
	})
	t.Run("04 the server reads its staged secret; the copy is its own, 0400, and it cannot read anyone else's", func(t *testing.T) {
		if out := callTool("printer", "readable", `{"path":"/run/secrets/moonraker_api_key"}`); !strings.Contains(out, "readable") {
			t.Fatalf("the server cannot read its staged secret: %s", out)
		}
		ls, err := l.dockerErr("run", "--rm", "-v", serverVol+":/s:ro", busybox, "ls", "-ln", "/s")
		if err != nil || !strings.Contains(ls, "-r--------") || !strings.Contains(ls, "61001") {
			t.Fatalf("staged copy must be 0400 and owned by 61001:\n%s", ls)
		}
		if out := callTool("printer", "readable", `{"path":"/etc/shadow"}`); strings.Contains(out, "readable") {
			t.Error("the server could read /etc/shadow")
		}
	})
	t.Run("01 the agent cannot reach the server, its egress, or the LAN directly", func(t *testing.T) {
		for _, name := range []string{"mcp-printer", "moonraker"} {
			if out, err := l.dockerErr("exec", agent, "nslookup", name); err == nil && strings.Contains(out, "Address") && !strings.Contains(out, "can't resolve") {
				t.Errorf("%s resolves inside the agent:\n%s", name, out)
			}
		}
		for _, addr := range [][2]string{{lanIP, "7125"}, {remoteIP, "8080"}} {
			if out, err := l.dockerErr("exec", agent, "nc", "-z", "-w", "3", addr[0], addr[1]); err == nil {
				t.Errorf("the agent reached %s:%s directly: %s", addr[0], addr[1], out)
			}
		}
	})
	t.Run("06 the remote proxy adds the token; the agent's own value is replaced and the token never reaches the agent", func(t *testing.T) {
		if out := callTool("printer-remote", "auth", "{}"); !strings.Contains(out, "match") || strings.Contains(out, "mismatch") {
			t.Fatalf("the upstream did not get the proxy's token: %s", out)
		}
		env, _ := l.dockerErr("exec", agent, "sh", "-c", "env; cat /proc/*/environ 2>/dev/null; ls -R /run 2>/dev/null")
		if strings.Contains(env, token) || strings.Contains(env, apiKey) {
			t.Fatal("an MCP secret is visible inside the agent")
		}
	})
	t.Run("audit records every call, and never the token or arguments", func(t *testing.T) {
		time.Sleep(300 * time.Millisecond)
		b, err := os.ReadFile(filepath.Join(l.tmp, "audit-proxy", "audit.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		log := string(b)
		for _, want := range []string{`"tool":"gcode"`, `"tool":"probe"`, `"method":"tools/list"`} {
			if !strings.Contains(log, want) {
				t.Errorf("audit lacks %s", want)
			}
		}
		if strings.Contains(log, "moonraker:7125") {
			t.Error("tool arguments must not be audited")
		}
		rb, _ := os.ReadFile(filepath.Join(l.tmp, "audit-proxy-remote", "audit.jsonl"))
		if strings.Contains(string(rb), token) {
			t.Error("the remote proxy's audit log contains the token")
		}
		eb, _ := os.ReadFile(filepath.Join(l.tmp, "audit-egress", "audit.jsonl"))
		if !strings.Contains(string(eb), "mcp:printer/moonraker") {
			t.Errorf("egress connections must be audited:\n%s", eb)
		}
	})
}
