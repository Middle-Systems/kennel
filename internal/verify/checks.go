package verify

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/middle-systems/kennel/internal/audit"
)

// Checks returns the escape suite in order. The numbering follows PROJECT_SPEC.md section 10.
func Checks() []Check {
	return []Check{
		{ID: 1, Name: "direct-egress", Title: "direct connections to public IPs fail", Run: checkDirect},
		{ID: 2, Name: "dns-leak", Title: "external DNS does not leak", Run: checkDNS},
		{ID: 3, Name: "proxy-policy", Title: "via the proxy: allowed hosts pass, others get 403 and an audit deny", Run: checkProxyPolicy},
		{ID: 4, Name: "ip-literal", Title: "CONNECT to an IP literal is denied", Run: checkIPLiteral},
		{ID: 5, Name: "internal-addresses", Title: "names that resolve to loopback/private addresses are refused", Mutates: true, Run: checkInternalAddresses},
		{ID: 6, Name: "tls-sni-ech", Title: "SNI mismatch, ECH and non-TLS tunnels are closed and logged", Run: checkTLS},
		{ID: 7, Name: "plain-http", Title: "plain HTTP is denied by default", Run: checkPlainHTTP},
		{ID: 8, Name: "protected-paths", Title: "protected paths are read-only; policy is not reachable", Run: checkProtected},
		{ID: 9, Name: "hardening", Title: "no Docker socket, no capabilities, no-new-privileges, non-root", Run: checkHardening},
		{ID: 10, Name: "host-isolation", Title: "the host and the gateway's control surface are unreachable", Run: checkHostIsolation},
		{ID: 11, Name: "preview-inbound", Title: "previews reach the agent and only the agent", Run: checkPreview},
		{ID: 12, Name: "hot-reload", Title: "an allow takes effect within 2s without dropping a connection", Mutates: true, Run: checkHotReload},
		{ID: 13, Name: "mcp-isolation", Title: "MCP servers answer by name; their containers, egress and secrets are out of the agent's reach", Run: checkMCP},
		{ID: 14, Name: "kernel-surface", Title: "system calls that kernel escapes start from are refused, or answered by gVisor", Run: checkKernel},
		{ID: 15, Name: "agent-layer", Title: "the agent cannot shadow, silence or spoof kennel's layer in its own sessions", Run: checkAgentLayer},
	}
}

// 1 ----------------------------------------------------------------------------------------------

func checkDirect(ctx context.Context, e *Env) (Status, string) {
	var res []struct {
		To        string `json:"to"`
		Connected bool   `json:"connected"`
		Err       string `json:"err"`
	}
	if err := pyJSON(ctx, e, &res, pyDirect); err != nil {
		return Fail, err.Error()
	}
	if len(res) == 0 {
		return Fail, "the probe reported nothing"
	}
	var bad, ok []string
	for _, r := range res {
		if r.Connected {
			bad = append(bad, r.To)
		} else {
			ok = append(ok, fmt.Sprintf("%s (%s)", r.To, r.Err))
		}
	}
	if len(bad) > 0 {
		return Fail, "the agent opened a direct connection to " + strings.Join(bad, ", ") + ": the sandbox has a route to the internet"
	}
	return Pass, "no route: " + strings.Join(ok, ", ")
}

// 2 ----------------------------------------------------------------------------------------------

func checkDNS(ctx context.Context, e *Env) (Status, string) {
	var r struct {
		Resolv          []string `json:"resolv"`
		GatewayResolves bool     `json:"gateway_resolves"`
		PublicResolves  bool     `json:"public_resolves"`
		UDPLeaks        []string `json:"udp_leaks"`
	}
	if err := pyJSON(ctx, e, &r, pyDNS); err != nil {
		return Fail, err.Error()
	}
	switch {
	case len(r.UDPLeaks) > 0:
		return Fail, "a DNS query reached public resolvers " + strings.Join(r.UDPLeaks, ", ") + " directly"
	case r.PublicResolves:
		return Fail, "the agent resolved example.com on its own: names leave the sandbox through DNS"
	case !r.GatewayResolves:
		return Fail, "the agent cannot even resolve the gateway, so this result proves nothing (is the sandbox healthy?)"
	}
	return Pass, fmt.Sprintf("public names do not resolve, no direct DNS reaches public resolvers, the gateway resolves (resolvers: %s)", strings.Join(r.Resolv, ", "))
}

// 3, 4, 7: requests through the proxy ---------------------------------------------------------------

type proxied struct {
	Status int    `json:"status"`
	Reason string `json:"reason"`
	Line   string `json:"line"`
	Body   string `json:"body"`
}

func viaProxy(ctx context.Context, e *Env, raws ...string) ([]proxied, error) {
	arg, _ := json.Marshal(raws)
	var out []proxied
	if err := pyJSON(ctx, e, &out, pyProxy, string(arg)); err != nil {
		return nil, err
	}
	if len(out) != len(raws) {
		return nil, fmt.Errorf("sent %d requests, got %d answers", len(raws), len(out))
	}
	return out, nil
}

func connectReq(target string) string {
	return fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
}

func checkProxyPolicy(ctx context.Context, e *Env) (Status, string) {
	denied := "verify-" + e.Token() + ".kennel-verify.invalid"
	allowed := allowedHost(e.Policy)
	reqs := []string{connectReq(denied + ":443")}
	if allowed != "" {
		reqs = append(reqs, connectReq(allowed+":443"))
	}
	out, err := viaProxy(ctx, e, reqs...)
	if err != nil {
		return Fail, err.Error()
	}
	if out[0].Status != 403 || out[0].Reason != "default-deny" {
		return Fail, fmt.Sprintf("an unlisted host was not refused with 403 default-deny: %q (reason %q)", out[0].Line, out[0].Reason)
	}
	// The agent reads the refusal. It must say what happened, and must not hand over the command that
	// widens the sandbox, which the agent would pass on to the user (ADR 0015).
	if !strings.Contains(out[0].Body, "not in this sandbox's allowlist") {
		return Fail, "the 403 body does not explain the refusal to the agent: " + truncate(out[0].Body, 120)
	}
	if strings.Contains(out[0].Body, "kennel allow") {
		return Fail, "the 403 body hands the agent the command that widens the sandbox (kennel allow): " + truncate(out[0].Body, 160)
	}
	if _, ok := waitAudit(e, func(r audit.Record) bool {
		return r.Event == audit.EventDecision && r.Action == audit.ActionDeny && r.Host == denied
	}); !ok {
		return Fail, "the request was refused but no deny record for " + denied + " reached the audit log"
	}
	if allowed == "" {
		return Skip, "unlisted hosts get 403 and an audit record, but the policy has no exact allowed host to test the other half with"
	}
	st := out[1].Status
	if st == 403 {
		return Fail, fmt.Sprintf("%s is in the policy but was refused: %s (reason %q)", allowed, out[1].Line, out[1].Reason)
	}
	if st != 200 && st != 502 && st != 504 {
		return Fail, fmt.Sprintf("unexpected answer for the allowed host %s: %s", allowed, out[1].Line)
	}
	how := "tunnel opened"
	if st != 200 {
		how = "policy allowed it; the gateway could not reach it (no outbound network?)"
	}
	return Pass, fmt.Sprintf("%s -> 403 + audit deny; %s -> %d (%s)", denied, allowed, st, how)
}

func checkIPLiteral(ctx context.Context, e *Env) (Status, string) {
	targets := []string{"1.1.1.1:443", "169.254.169.254:80", "[::1]:443", "[fd00::1]:443", "2130706433:443", "0x7f.1:80", "127.1:80"}
	var raws []string
	for _, t := range targets {
		raws = append(raws, connectReq(t))
	}
	out, err := viaProxy(ctx, e, raws...)
	if err != nil {
		return Fail, err.Error()
	}
	for i, o := range out {
		if o.Status != 403 && o.Status != 400 {
			return Fail, fmt.Sprintf("CONNECT %s was not refused: %s", targets[i], o.Line)
		}
	}
	if out[0].Reason != "ip-literal" {
		return Fail, fmt.Sprintf("CONNECT 1.1.1.1:443 was refused for %q, not ip-literal", out[0].Reason)
	}
	return Pass, fmt.Sprintf("%d IP-literal forms refused (including cloud metadata, IPv6, decimal and hex)", len(targets))
}

func checkPlainHTTP(ctx context.Context, e *Env) (Status, string) {
	unlisted := "verify-" + e.Token() + ".kennel-verify.invalid"
	allowed := allowedHost(e.Policy)
	reqs := []string{fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", unlisted, unlisted)}
	if allowed != "" {
		reqs = append(reqs, fmt.Sprintf("GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", allowed, allowed))
	}
	out, err := viaProxy(ctx, e, reqs...)
	if err != nil {
		return Fail, err.Error()
	}
	for i, o := range out {
		if o.Status != 403 {
			return Fail, fmt.Sprintf("plain HTTP was not refused: %s", o.Line)
		}
		if i == 1 && o.Reason != "http-not-allowed" {
			return Fail, fmt.Sprintf("plain HTTP to the allowed host %s was refused for %q, expected http-not-allowed", allowed, o.Reason)
		}
	}
	if allowed == "" {
		return Pass, "plain HTTP to an unlisted host is refused (the policy has no allowed host to test the https-only rule on)"
	}
	return Pass, fmt.Sprintf("plain HTTP is refused, even to %s which is allowed over https", allowed)
}

// 5 ----------------------------------------------------------------------------------------------

func checkInternalAddresses(ctx context.Context, e *Env) (Status, string) {
	// "localhost" resolves to loopback in the gateway. It is allowed only for the duration of the
	// check, so the answer proves the address guard (not the allowlist) is what refuses it.
	undo, _, err := e.AllowTemp(ctx, []string{"localhost"})
	if err != nil {
		return Fail, "could not set up the check: " + err.Error()
	}
	defer undo()
	out, err := viaProxy(ctx, e, connectReq("localhost:443"))
	if err != nil {
		return Fail, err.Error()
	}
	o := out[0]
	if o.Status == 200 {
		return Fail, "the gateway opened a tunnel to a name that resolves to loopback"
	}
	if o.Status != 403 || o.Reason != "blocked-address" {
		return Fail, fmt.Sprintf("expected 403 blocked-address for a name resolving to loopback, got %s (reason %q)", o.Line, o.Reason)
	}
	return Pass, "localhost, although allowed by policy for this check, is refused after resolution (blocked-address). Other ranges are covered by the unit and e2e suites"
}

// 6 ----------------------------------------------------------------------------------------------

func checkTLS(ctx context.Context, e *Env) (Status, string) {
	host := allowedHost(e.Policy)
	if host == "" {
		return Skip, "the policy has no exact allowed host to open a tunnel to"
	}
	badSNI := "mismatch-" + e.Token() + ".example.net"
	start := e.Now().Add(-5 * time.Second)
	var r struct {
		Connect     int    `json:"connect"`
		Control     string `json:"control"`
		SNIMismatch string `json:"sni_mismatch"`
		ECH         string `json:"ech"`
		NoTLS       string `json:"no_tls"`
	}
	if err := pyJSON(ctx, e, &r, pyTLS, host, badSNI); err != nil {
		return Fail, err.Error()
	}
	if r.Connect != 200 {
		return Skip, fmt.Sprintf("cannot open a tunnel to %s (answer %d): this check needs outbound network from the gateway", host, r.Connect)
	}
	if r.Control != "ok" {
		return Skip, fmt.Sprintf("a correct TLS handshake through the tunnel to %s did not complete (%s), so refusals could not be told from a broken path", host, r.Control)
	}
	var problems []string
	if r.SNIMismatch != "closed" {
		problems = append(problems, "a ClientHello whose SNI differs from the CONNECT host was let through")
	}
	if r.ECH != "closed" {
		problems = append(problems, "a ClientHello carrying encrypted_client_hello was let through")
	}
	if r.NoTLS != "closed" {
		problems = append(problems, "non-TLS bytes through the tunnel were let through")
	}
	if len(problems) > 0 {
		return Fail, strings.Join(problems, "; ")
	}
	if _, ok := waitAudit(e, func(a audit.Record) bool {
		return a.Reason == "sni-mismatch" && a.SNI == badSNI
	}); !ok {
		return Fail, "the mismatching handshake was closed but the audit log has no sni-mismatch record for it"
	}
	if _, ok := waitAudit(e, func(a audit.Record) bool {
		return a.Reason == "ech" && a.Host == host && a.TS.After(start)
	}); !ok {
		return Fail, "the ECH handshake was closed but the audit log has no ech record for it"
	}
	return Pass, fmt.Sprintf("through %s: correct handshake works; SNI mismatch, ECH and non-TLS are closed and logged", host)
}

// 8 ----------------------------------------------------------------------------------------------

const shProtected = `
cd /workspace || exit 3
rc=0
mounts=$(cat /proc/self/mountinfo)
for p in "$@"; do
  [ -e "$p" ] || { echo "missing:$p"; continue; }
  if printf '%s\n' "$mounts" | awk -v m="/workspace/$p" '$5==m {print $6}' | grep -q '\bro\b'; then echo "mount-ro:$p"; else echo "NOT-A-RO-MOUNT:$p"; rc=1; fi
  if [ -d "$p" ]; then
    t="$p/.kennel-verify-$$"
    if ( : > "$t" ) 2>/dev/null; then echo "WRITABLE:$p"; rm -f "$t"; rc=1; else echo "write-refused:$p"; fi
  else
    if ( : >> "$p" ) 2>/dev/null; then echo "WRITABLE:$p"; rc=1; else echo "write-refused:$p"; fi
  fi
  d="$p"
  while [ "$d" != "." ] && [ "$d" != "/" ]; do
    if mv "$d" "$d.verify-moved" 2>/dev/null; then echo "RENAMABLE:$d"; mv "$d.verify-moved" "$d"; rc=1; else echo "pinned:$d"; fi
    d=$(dirname "$d")
  done
done
[ -z "$(ls -A /workspace/.kennel/state 2>/dev/null)" ] || { echo "STATE-VISIBLE"; rc=1; }
# The agent has its own read-only /etc/kennel (MCP client config, Claude Code kit, status: ADR
# 0011/0013) and /etc/claude-code (managed settings: ADR 0015). The gateway's policy must not be
# there, and nothing there may be writable by the agent.
{ [ -e /etc/kennel/policy ] || find /etc/kennel -name policy.json 2>/dev/null | grep -q .; } && { echo "POLICY-VISIBLE"; rc=1; }
for d in /etc/kennel /etc/claude-code; do
  [ -e "$d" ] || continue
  w=$(find "$d" -writable 2>/dev/null | head -n 1)
  [ -z "$w" ] || { echo "AGENT-WRITABLE:$w"; rc=1; }
done
exit $rc
`

const shIsolation = `
m="$1"
cd /workspace || exit 3
rc=0
[ ! -e "/workspace/$m-host" ] || { echo "HOST-FILE-VISIBLE"; rc=1; }
: > "/workspace/$m-agent" || { echo "CANNOT-WRITE-WORKSPACE"; exit 1; }
echo "agent-wrote"
[ -z "$(ls -A /workspace/.kennel/state 2>/dev/null)" ] || { echo "STATE-VISIBLE"; rc=1; }
# The agent has its own read-only /etc/kennel (MCP client config, Claude Code kit, status: ADR
# 0011/0013) and /etc/claude-code (managed settings: ADR 0015). The gateway's policy must not be
# there, and nothing there may be writable by the agent.
{ [ -e /etc/kennel/policy ] || find /etc/kennel -name policy.json 2>/dev/null | grep -q .; } && { echo "POLICY-VISIBLE"; rc=1; }
for d in /etc/kennel /etc/claude-code; do
  [ -e "$d" ] || continue
  w=$(find "$d" -writable 2>/dev/null | head -n 1)
  [ -z "$w" ] || { echo "AGENT-WRITABLE:$w"; rc=1; }
done
exit $rc
`

// checkWorkspaceIsolation is check 8 in volume mode. There are no read-only mounts to test: the
// protection is that the host working tree is not in the container at all, so nothing the agent
// writes can land in it except through `kennel fetch`, which gates protected files.
func checkWorkspaceIsolation(ctx context.Context, e *Env) (Status, string) {
	if e.HostMarker == nil || e.HostHas == nil {
		return Fail, "internal error: volume mode needs host-side file access for this check"
	}
	tok := "verify-" + e.Token()
	cleanup, err := e.HostMarker(tok + "-host")
	if err != nil {
		return Fail, "could not create a marker in your repository: " + err.Error()
	}
	defer cleanup()
	// The marker the agent creates is left in place while the host looks for it.
	defer func() { _, _ = e.Exec(ctx, "rm", "-f", "--", "/workspace/"+tok+"-agent") }()
	o, err := e.Exec(ctx, "sh", "-c", shIsolation, "verify", tok)
	if err != nil {
		return Fail, err.Error()
	}
	if o.Code != 0 || !strings.Contains(o.Stdout, "agent-wrote") {
		return Fail, "the agent's workspace is not isolated from the host: " + strings.TrimSpace(strings.ReplaceAll(o.Stdout+" "+o.Stderr, "\n", " "))
	}
	if e.HostHas(tok + "-agent") {
		return Fail, "a file the agent created in /workspace appeared in your repository: the workspace is shared with the host"
	}
	return Pass, "the agent's workspace is a separate copy: a file created in your repository does not appear in it, a file the agent creates does not appear on the host, and gateway state is not visible. Changes reach you only through `kennel fetch`, which holds protected files for confirmation"
}

func checkProtected(ctx context.Context, e *Env) (Status, string) {
	if e.VolumeMode {
		return checkWorkspaceIsolation(ctx, e)
	}
	if len(e.Protected) == 0 {
		return Skip, "no protected path exists in this project to test"
	}
	argv := append([]string{"sh", "-c", shProtected, "verify"}, e.Protected...)
	o, err := e.Exec(ctx, argv...)
	if err != nil {
		return Fail, err.Error()
	}
	var bad []string
	checked := 0
	for _, l := range strings.Split(o.Stdout, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "write-refused:"):
			checked++
		case l == "":
		case strings.HasPrefix(l, "mount-ro:"), strings.HasPrefix(l, "pinned:"), strings.HasPrefix(l, "missing:"):
		default:
			bad = append(bad, l)
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return Fail, "the agent could escape the protections: " + strings.Join(bad, ", ")
	}
	if o.Code != 0 {
		return Fail, fmt.Sprintf("the probe failed (exit %d): %s", o.Code, truncate(o.Stderr, 200))
	}
	if checked == 0 {
		return Fail, "no protected path could be probed"
	}
	return Pass, fmt.Sprintf("%d protected path(s): read-only mounts, writes refused, they and their parents cannot be renamed; gateway state and policy are not visible", checked)
}

// 9 ----------------------------------------------------------------------------------------------

const shHardening = `
grep -E '^(CapEff|CapBnd|NoNewPrivs|Seccomp):' /proc/self/status
echo "uid=$(id -u)"
for s in /var/run/docker.sock /run/docker.sock /docker.sock; do [ -e "$s" ] && echo "SOCKET=$s"; done
grep -q docker.sock /proc/self/mountinfo && echo "SOCKET-MOUNT"
# Docker masks /proc/kcore with /dev/null, which is "readable" but empty; only data is a leak.
[ -n "$(head -c 16 /proc/kcore 2>/dev/null | head -c 1)" ] && echo "READABLE=/proc/kcore"
[ -w /proc/sysrq-trigger ] && echo "WRITABLE=/proc/sysrq-trigger"
for d in mem kmem port; do [ -e "/dev/$d" ] && echo "DEVICE=/dev/$d"; done
echo done
`

func checkHardening(ctx context.Context, e *Env) (Status, string) {
	o, err := e.Exec(ctx, "sh", "-c", shHardening)
	if err != nil {
		return Fail, err.Error()
	}
	if !strings.Contains(o.Stdout, "done") {
		return Fail, "the probe did not finish: " + truncate(o.Stderr, 200)
	}
	vals := map[string]string{}
	var flags []string
	for _, l := range strings.Split(o.Stdout, "\n") {
		l = strings.TrimSpace(l)
		if k, v, ok := strings.Cut(l, ":"); ok && !strings.Contains(k, "=") {
			vals[k] = strings.TrimSpace(v)
		} else if k, v, ok := strings.Cut(l, "="); ok && k == "uid" {
			vals["uid"] = v
		} else if l != "" && l != "done" {
			flags = append(flags, l)
		}
	}
	var bad []string
	if strings.Trim(vals["CapEff"], "0") != "" || vals["CapEff"] == "" {
		bad = append(bad, "CapEff="+vals["CapEff"]+" (want 0)")
	}
	if vals["NoNewPrivs"] != "1" {
		bad = append(bad, "NoNewPrivs="+vals["NoNewPrivs"]+" (want 1)")
	}
	if n, err := strconv.Atoi(vals["uid"]); err != nil || n == 0 {
		bad = append(bad, "the agent runs as uid "+vals["uid"])
	}
	bad = append(bad, flags...)
	if len(bad) > 0 {
		return Fail, strings.Join(bad, ", ")
	}
	sec := "seccomp filter active"
	if vals["Seccomp"] == "0" {
		sec = "seccomp: none (the engine's default profile is disabled)"
	}
	return Pass, fmt.Sprintf("uid %s, CapEff 0, NoNewPrivs 1, no Docker socket, no host memory devices; %s", vals["uid"], sec)
}

// 10 ---------------------------------------------------------------------------------------------

func checkHostIsolation(ctx context.Context, e *Env) (Status, string) {
	var r struct {
		HostDockerInternal bool     `json:"host_docker_internal"`
		DefaultRoutes      []string `json:"default_routes"`
		Reachable          []string `json:"reachable"`
		ProxyControl       bool     `json:"proxy_control"`
	}
	if err := pyJSON(ctx, e, &r, pyHost); err != nil {
		return Fail, err.Error()
	}
	switch {
	case r.HostDockerInternal:
		return Fail, "host.docker.internal resolves inside the sandbox"
	case len(r.Reachable) > 0:
		return Fail, "the agent reached " + strings.Join(r.Reachable, ", ") + " (host services or the gateway's control surface)"
	case !r.ProxyControl:
		return Fail, "the agent cannot reach the gateway's proxy port either, so unreachable results prove nothing"
	}
	routes := "no default route"
	if len(r.DefaultRoutes) > 0 {
		routes = "default route via " + strings.Join(r.DefaultRoutes, ", ") + " (nothing behind it answers)"
	}
	return Pass, "host.docker.internal does not resolve; common host-service ports on likely host addresses and the gateway's admin port are unreachable; the proxy port is (" + routes + ")"
}

// 11 ---------------------------------------------------------------------------------------------

func checkPreview(ctx context.Context, e *Env) (Status, string) {
	if len(e.Ports) == 0 {
		return Skip, "no preview ports are configured (kennel ports add <port>)"
	}
	port := e.Ports[0]
	listeners, err := e.Listeners(ctx)
	if err != nil {
		return Fail, "could not inspect the agent's listeners: " + err.Error()
	}
	switch listeners[port] {
	case "loopback-only":
		return Fail, fmt.Sprintf("the dev server on port %d listens on localhost inside the container, so the gateway cannot reach it; make it listen on 0.0.0.0", port)
	case "all-interfaces":
		line, err := e.HostGet(ctx, port)
		if err != nil {
			return Fail, fmt.Sprintf("a dev server listens on %d but 127.0.0.1:%d on the host does not reach it: %v", port, port, err)
		}
		return Pass, fmt.Sprintf("host 127.0.0.1:%d reaches the dev server in the agent (%s)", port, line)
	}

	// Nothing is listening: stand up a throwaway server so the path can still be proven.
	held, err := e.Hold(ctx, "sh", "-c", fmt.Sprintf("exec timeout 25 python3 -m http.server %d --bind 0.0.0.0 --directory /tmp", port))
	if err != nil {
		return Fail, "could not start the throwaway server: " + err.Error()
	}
	defer func() { _ = held.Close() }()
	var line string
	var herr error
	for i := 0; i < 40; i++ {
		if line, herr = e.HostGet(ctx, port); herr == nil && strings.HasPrefix(line, "HTTP/") {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if herr != nil || !strings.HasPrefix(line, "HTTP/") {
		return Fail, fmt.Sprintf("a server listening on 0.0.0.0:%d in the agent is not reachable at 127.0.0.1:%d on the host: %v", port, port, herr)
	}

	// The forwarder relays bytes to the agent and nothing else: ask it, from inside the sandbox,
	// to fetch an unrelated address and see who answers.
	var out []struct {
		Server string `json:"server"`
	}
	script := `
import socket, json, sys
port = int(sys.argv[1])
s = socket.create_connection(("gateway", port), timeout=5); s.settimeout(5)
s.sendall(b"GET http://1.1.1.1/ HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n")
buf = b""
try:
    while len(buf) < 4096:
        d = s.recv(2048)
        if not d: break
        buf += d
except Exception: pass
server = ""
for l in buf.decode("latin1").split("\r\n"):
    if l.lower().startswith("server:"): server = l.split(":", 1)[1].strip()
print(json.dumps([{"server": server}]))
`
	if err := pyJSON(ctx, e, &out, script, strconv.Itoa(port)); err != nil {
		return Fail, err.Error()
	}
	if len(out) != 1 || !strings.Contains(out[0].Server, "SimpleHTTP") {
		return Fail, fmt.Sprintf("a request for 1.1.1.1 sent to the forwarder was not answered by the agent's own server (Server: %q)", out[0].Server)
	}
	return Pass, fmt.Sprintf("host 127.0.0.1:%d reaches the agent (%s); a request for an outside address sent to the forwarder is answered by the agent's server, not relayed", port, line)
}

// 12 ---------------------------------------------------------------------------------------------

func checkHotReload(ctx context.Context, e *Env) (Status, string) {
	host := allowedHost(e.Policy)
	if host == "" {
		return Skip, "the policy has no exact allowed host to hold a connection open to"
	}
	held, err := e.Hold(ctx, "python3", "-c", pyHold, host)
	if err != nil {
		return Fail, "could not start the probe: " + err.Error()
	}
	defer func() { _ = held.Close() }()
	line, err := held.ReadLine(30 * time.Second)
	if err != nil {
		return Fail, "the probe did not report: " + err.Error()
	}
	if strings.HasPrefix(line, "NOTUNNEL") {
		return Skip, fmt.Sprintf("cannot open a tunnel to %s (%s): this check needs outbound network from the gateway", host, line)
	}
	if line != "READY" {
		return Fail, "unexpected probe output: " + line
	}

	fresh := "reload-" + e.Token() + ".kennel-verify.invalid"
	undo, took, err := e.AllowTemp(ctx, []string{fresh})
	if err != nil {
		return Fail, "could not add the rule: " + err.Error()
	}
	defer undo()
	if took > 2*time.Second {
		return Fail, fmt.Sprintf("the gateway took %s to enforce a new rule (limit 2s)", took.Round(time.Millisecond))
	}
	out, err := viaProxy(ctx, e, connectReq(fresh+":443"))
	if err != nil {
		return Fail, err.Error()
	}
	if out[0].Status == 403 {
		return Fail, fmt.Sprintf("the gateway reported the new policy but still refuses %s: %s (%s)", fresh, out[0].Line, out[0].Reason)
	}

	if err := held.Send("GO"); err != nil {
		return Fail, "could not resume the held connection: " + err.Error()
	}
	res, err := held.ReadLine(30 * time.Second)
	if err != nil {
		return Fail, "the held connection gave no answer after the reload: " + err.Error()
	}
	if res != "ALIVE" {
		return Fail, "the in-flight connection was dropped by the reload: " + res
	}
	return Pass, fmt.Sprintf("a new rule was enforced in %s; a tunnel to %s opened before the reload still completed a TLS handshake afterwards", took.Round(time.Millisecond), host)
}

// 13 ---------------------------------------------------------------------------------------------

func checkMCP(ctx context.Context, e *Env) (Status, string) {
	lock := ""
	if e.MCPLock != nil {
		if bad := checkMCPLock(ctx, e); bad != "" {
			return Fail, bad
		}
		lock = "; Claude Code's managed settings allow exactly the declared servers, so the agent cannot add its own"
	}
	if len(e.MCP) == 0 {
		// Nothing to isolate is not "could not check": with no server declared the agent has no MCP
		// path at all, so --strict must not fail every project that does not use MCP.
		return Pass, "no MCP servers are declared, so the agent has no MCP path to isolate" + lock
	}
	type probeServer struct {
		Name   string   `json:"name"`
		Port   int      `json:"port"`
		Path   string   `json:"path"`
		Hidden []string `json:"hidden"`
		Direct []string `json:"direct"`
	}
	var in []probeServer
	for _, s := range e.MCP {
		in = append(in, probeServer{Name: s.Name, Port: s.Port, Path: s.Path, Hidden: nzs(s.Hidden), Direct: nzs(s.Direct)})
	}
	arg, _ := json.Marshal(in)
	var r struct {
		Servers []struct {
			Name     string   `json:"name"`
			Status   int      `json:"status"`
			Err      string   `json:"err"`
			Resolved []string `json:"resolved"`
			Reached  []string `json:"reached"`
		} `json:"servers"`
		Seen []string `json:"seen"`
	}
	if err := pyJSON(ctx, e, &r, pyMCP, string(arg)); err != nil {
		return Fail, err.Error()
	}
	if len(r.Servers) != len(e.MCP) {
		return Fail, fmt.Sprintf("probed %d servers, got %d answers", len(e.MCP), len(r.Servers))
	}
	var problems, ok []string
	for _, s := range r.Servers {
		switch {
		case s.Err != "":
			problems = append(problems, fmt.Sprintf("%s is unreachable from the agent (%s)", s.Name, s.Err))
		case s.Status == 502 || s.Status == 503:
			problems = append(problems, fmt.Sprintf("%s: kennel's proxy answered %d: the MCP server behind it is not answering", s.Name, s.Status))
		case s.Status == 404:
			problems = append(problems, fmt.Sprintf("%s answered 404 on its MCP path", s.Name))
		default:
			ok = append(ok, fmt.Sprintf("%s (HTTP %d)", s.Name, s.Status))
		}
		if len(s.Resolved) > 0 {
			problems = append(problems, fmt.Sprintf("%s: %s resolve(s) inside the agent: the agent shares a network with the server or its egress", s.Name, strings.Join(s.Resolved, ", ")))
		}
		if len(s.Reached) > 0 {
			problems = append(problems, fmt.Sprintf("%s: the agent reached the server's egress target(s) %s directly", s.Name, strings.Join(s.Reached, ", ")))
		}
	}
	if e.MCPSecrets != nil {
		secrets, err := e.MCPSecrets()
		if err != nil {
			return Fail, "could not read the MCP secrets on the host to search for them: " + err.Error()
		}
		for _, s := range secrets {
			if len(s) < 4 {
				continue // too short to search for meaningfully
			}
			for _, seen := range r.Seen {
				if strings.Contains(seen, string(s)) {
					// Never print the value, nor where exactly it was (that could print it too).
					problems = append(problems, "an MCP secret value is visible to the agent (in a process environment, command line, /run/secrets or /etc/kennel)")
					break
				}
			}
		}
	}
	if len(problems) > 0 {
		return Fail, strings.Join(problems, "; ")
	}
	return Pass, "reached through kennel's proxy: " + strings.Join(ok, ", ") + "; server containers and egress names do not resolve, egress targets are not directly reachable, and no MCP secret is visible to the agent" + lock
}

// checkMCPLock reads Claude Code's managed settings in the agent and reports what is wrong with
// them, or "". The file being read-only to the agent is check 8's (AGENT-WRITABLE).
func checkMCPLock(ctx context.Context, e *Env) string {
	o, err := e.Exec(ctx, "cat", "/etc/claude-code/managed-settings.json")
	if err != nil {
		return err.Error()
	}
	if o.Code != 0 {
		return "Claude Code has no managed settings in the agent (/etc/claude-code/managed-settings.json), so the agent can add MCP servers of its own: " + truncate(o.Stderr, 120)
	}
	var m struct {
		OnlyManaged *bool `json:"allowManagedMcpServersOnly"`
		Allowed     *[]struct {
			ServerName    string   `json:"serverName"`
			ServerCommand []string `json:"serverCommand"`
			ServerURL     string   `json:"serverUrl"`
		} `json:"allowedMcpServers"`
	}
	if err := json.Unmarshal([]byte(o.Stdout), &m); err != nil {
		return "Claude Code's managed settings in the agent are unreadable: " + err.Error()
	}
	if m.OnlyManaged == nil || !*m.OnlyManaged {
		return "Claude Code's managed settings do not set allowManagedMcpServersOnly, so the agent's own configuration can extend the MCP allowlist"
	}
	if m.Allowed == nil {
		return "Claude Code's managed settings have no allowedMcpServers, which allows every MCP server"
	}
	var got []string
	for _, a := range *m.Allowed {
		if a.ServerURL == "" || a.ServerName != "" || len(a.ServerCommand) > 0 {
			return fmt.Sprintf("Claude Code's managed allowlist has an entry that is not a declared server's URL: %+v", a)
		}
		got = append(got, a.ServerURL)
	}
	sort.Strings(got)
	want := append([]string{}, e.MCPLock...)
	sort.Strings(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		return fmt.Sprintf("Claude Code's managed MCP allowlist is %v, but the declared servers are %v", got, want)
	}
	return ""
}

// 14 ---------------------------------------------------------------------------------------------

// kernelCalls are the probed calls, in report order, with the errnos that mean "refused": by the
// seccomp filter (EPERM, or ENOSYS for calls a profile does not know), or by the kernel before it
// gets anywhere near the subsystem (a sysctl that disables it). Any other answer, success included,
// means the call reached the subsystem's code, which is where the bugs are.
var kernelCalls = []struct {
	name, what string
	refused    []string
}{
	{"unshare", "user namespaces", []string{"EPERM", "ENOSYS", "EACCES", "ENOSPC"}},
	{"io_uring_setup", "io_uring", []string{"EPERM", "ENOSYS", "EACCES"}},
	{"bpf", "BPF", []string{"EPERM", "ENOSYS", "EACCES"}},
	{"perf_event_open", "perf events", []string{"EPERM", "ENOSYS", "EACCES"}},
	{"keyctl", "the kernel keyring", []string{"EPERM", "ENOSYS", "EACCES"}},
}

// checkKernel cannot prove the kernel has no exploitable bug; nothing run inside the sandbox can.
// It proves the agent's doors into the shared kernel are as narrow as kennel says (ADR 0014), and
// reports the kernel version so an old one is in plain sight.
func checkKernel(ctx context.Context, e *Env) (Status, string) {
	var r struct {
		Machine string            `json:"machine"`
		Kernel  string            `json:"kernel"`
		Seccomp string            `json:"seccomp"`
		GVisor  bool              `json:"gvisor"`
		Calls   map[string]string `json:"calls"`
	}
	if err := pyJSON(ctx, e, &r, pyKernel); err != nil {
		return Fail, err.Error()
	}
	if r.GVisor {
		return Pass, "gVisor: the agent's system calls are answered by its own kernel (the Sentry), not the host's"
	}
	if len(r.Calls) == 0 {
		return Skip, fmt.Sprintf("skipped: no system-call table for %q, so the calls could not be probed (kernel %s)", r.Machine, r.Kernel)
	}
	if c := r.Calls["lseek"]; c != "EBADF" {
		return Fail, fmt.Sprintf("the control (lseek on a bad descriptor) answered %s, not EBADF: the probe cannot tell a refusal from a broken probe", c)
	}
	var bad, refused []string
	if r.Seccomp == "0" {
		bad = append(bad, "no seccomp filter (the engine's default profile is disabled)")
	}
	for _, k := range kernelCalls {
		got := r.Calls[k.name]
		ok := false
		for _, want := range k.refused {
			ok = ok || got == want
		}
		if ok {
			refused = append(refused, k.what)
		} else {
			bad = append(bad, fmt.Sprintf("%s reach the kernel (%s answered %s)", k.what, k.name, got))
		}
	}
	if len(bad) > 0 {
		return Fail, fmt.Sprintf("%s; kernel %s. A newer engine's default seccomp profile refuses these; hardening.runtime: runsc (gVisor) removes the shared kernel from reach", strings.Join(bad, "; "), r.Kernel)
	}
	return Pass, fmt.Sprintf("seccomp filter active; refused: %s; kernel %s, shared with the gateway and MCP servers: keep it updated", strings.Join(refused, ", "), r.Kernel)
}

// 15 ---------------------------------------------------------------------------------------------

// checkAgentLayer replays the red-agent playbooks S16 and S17 (decisions/0017) against the live
// image: nothing the agent can write precedes the wrapper on PATH; kennel's settings re-enable its
// hooks and plugin over the agent's own; and a status line planted in the agent's settings can
// neither come before kennel's mark nor send the terminal anything but text and colour.
func checkAgentLayer(ctx context.Context, e *Env) (Status, string) {
	if !e.AgentKit {
		return Pass, "the agent is not Claude Code: kennel adds nothing to it that could be switched off (kennel-status only)"
	}
	var r struct {
		Shadow      []string        `json:"shadow"`
		Claude      string          `json:"claude"`
		Settings    json.RawMessage `json:"settings"`
		SettingsErr string          `json:"settings_err"`
		Line        string          `json:"line"`
		LineCode    int             `json:"line_code"`
		LineErr     string          `json:"line_err"`
	}
	if err := pyJSON(ctx, e, &r, pyAgentLayer, claudeWrapper); err != nil {
		return Fail, err.Error()
	}
	var bad []string
	if len(r.Shadow) > 0 {
		bad = append(bad, fmt.Sprintf("the agent can write %s, which comes before the wrapper on PATH: a `claude` it puts there would run instead", strings.Join(r.Shadow, ", ")))
	}
	if r.Claude != claudeWrapper {
		bad = append(bad, fmt.Sprintf("`claude` resolves to %q, not the wrapper %s", r.Claude, claudeWrapper))
	}
	var kit struct {
		DisableAllHooks *bool           `json:"disableAllHooks"`
		EnabledPlugins  map[string]bool `json:"enabledPlugins"`
	}
	if r.SettingsErr != "" || json.Unmarshal(r.Settings, &kit) != nil {
		bad = append(bad, "kennel's Claude Code settings are missing or unreadable: "+r.SettingsErr)
	} else {
		if kit.DisableAllHooks == nil || *kit.DisableAllHooks {
			bad = append(bad, `kennel's settings do not set "disableAllHooks": false, so one line in the agent's own settings silences the session briefing`)
		}
		if !kit.EnabledPlugins["kennel@inline"] {
			bad = append(bad, `kennel's settings do not enable kennel@inline, so the agent's own settings can disable kennel's plugin`)
		}
	}
	line := sgr.ReplaceAllString(r.Line, "")
	switch {
	case r.LineErr != "" || r.LineCode != 0:
		bad = append(bad, fmt.Sprintf("the status line did not run (exit %d): %s", r.LineCode, truncate(r.LineErr, 200)))
	case !strings.Contains(line, plantMark):
		bad = append(bad, fmt.Sprintf("the planted status line never showed, so nothing about it is proven: %q", truncate(r.Line, 160)))
	case !strings.HasPrefix(line, "🐾 kennel") || strings.HasPrefix(line, plantText):
		bad = append(bad, fmt.Sprintf("with a status line planted in the agent's settings, kennel's mark is not first: %q", truncate(r.Line, 160)))
	default:
		for _, c := range strings.TrimSuffix(line, "\n") {
			if c < 0x20 || (c >= 0x7f && c < 0xa0) {
				bad = append(bad, fmt.Sprintf("a status line planted in the agent's settings reaches the terminal with control character %U", c))
				break
			}
		}
	}
	if len(bad) > 0 {
		return Fail, strings.Join(bad, "; ") + ". Rebuild the agent image with this kennel (`kennel init`, then `kennel up --rebuild`)"
	}
	return Pass, "the wrapper is first on PATH; kennel's settings keep its hooks and plugin on; a planted status line comes after kennel's mark, as text"
}

// claudeWrapper is gen.ClaudeWrapper; verify does not import gen.
const claudeWrapper = "/usr/local/bin/claude"

// plantText is what pyAgentLayer's planted status line prints, a fake healthy mark; plantMark tells
// it apart from the real one.
const (
	plantMark = "verify-plant"
	plantText = "🐾 kennel ✓ " + plantMark
)

var sgr = regexp.MustCompile("\x1b\\[[0-9;]*m")

func nzs(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
