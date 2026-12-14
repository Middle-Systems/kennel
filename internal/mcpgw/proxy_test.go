package mcpgw

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeResolver answers every lookup with fixed addresses.
type fakeResolver struct{ addrs []netip.Addr }

func (f fakeResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return f.addrs, nil
}

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

// memSink captures audit records; fail makes every write fail.
type memSink struct {
	mu   sync.Mutex
	recs []Record
	raw  []string
	fail atomic.Bool
}

func (m *memSink) LogJSON(v any) error {
	if m.fail.Load() {
		return errors.New("disk full")
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var r Record
	_ = json.Unmarshal(b, &r)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recs = append(m.recs, r)
	m.raw = append(m.raw, string(b))
	return nil
}

func (m *memSink) all() []Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Record(nil), m.recs...)
}

func (m *memSink) text() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.raw, "\n")
}

type harness struct {
	proxy    *Proxy
	srv      *httptest.Server // the proxy, as the client sees it
	upstream *httptest.Server
	sink     *memSink
	hits     atomic.Int64
}

// newHarness starts an upstream and a proxy whose upstream name resolves (through the guard) to
// a private address; the in-package dialIP then redirects that vetted address to the test server.
func newHarness(t *testing.T, cfg ProxyConfig, up http.HandlerFunc) *harness {
	t.Helper()
	h := &harness{sink: &memSink{}}
	h.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits.Add(1)
		up(w, r)
	}))
	t.Cleanup(h.upstream.Close)
	if cfg.Version == 0 {
		cfg.Version = Version
	}
	if cfg.Name == "" {
		cfg.Name = "printer"
	}
	if cfg.Listen == "" {
		cfg.Listen = ":8080"
	}
	if cfg.Path == "" {
		cfg.Path = "/mcp"
	}
	if cfg.Upstream == "" {
		cfg.Upstream = "http://upstream.test:8080/mcp"
	}
	p, err := NewProxy(ProxyOptions{Config: &cfg, Audit: h.sink, Resolver: fakeResolver{addrs("10.0.0.7")}})
	if err != nil {
		t.Fatal(err)
	}
	target := h.upstream.Listener.Addr().String()
	p.dialIP = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "10.0.0.7:8080" {
			return nil, errors.New("test: unexpected dial to " + address)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, target)
	}
	h.proxy = p
	h.srv = httptest.NewServer(p)
	t.Cleanup(h.srv.Close)
	t.Cleanup(p.Close)
	return h
}

func (h *harness) post(t *testing.T, body string, hdr map[string]string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func readAll(t *testing.T, r io.Reader) string {
	t.Helper()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func jsonOK(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}
}

const callEcho = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hunter2-arg"}}}`

func TestProxyForwardsAndAudits(t *testing.T) {
	h := newHarness(t, ProxyConfig{}, jsonOK(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"result-payload"}]}}`))
	resp := h.post(t, callEcho, map[string]string{"Mcp-Session-Id": "sess-secret-123"})
	if resp.StatusCode != 200 || !strings.Contains(readAll(t, resp.Body), "result-payload") {
		t.Fatalf("status %d", resp.StatusCode)
	}
	recs := h.sink.all()
	if len(recs) != 2 {
		t.Fatalf("want request+result records, got %d: %s", len(recs), h.sink.text())
	}
	req, res := recs[0], recs[1]
	if req.Phase != PhaseReq || req.Action != ActionAllow || req.Method != "tools/call" || req.Tool != "echo" || req.RPCID != "1" || req.Server != "printer" {
		t.Errorf("request record: %+v", req)
	}
	if res.Phase != PhaseResult || res.Status != 200 || res.RPCError == nil || *res.RPCError != 0 || res.Req != req.Req || res.DurationMS == nil {
		t.Errorf("result record: %+v", res)
	}
	if req.Session == "" || req.Session == "sess-secret-123" {
		t.Errorf("session must be hashed, got %q", req.Session)
	}
	txt := h.sink.text()
	for _, leak := range []string{"hunter2-arg", "result-payload", "sess-secret-123"} {
		if strings.Contains(txt, leak) {
			t.Errorf("audit log contains %q (arguments, results and session ids must not be logged)", leak)
		}
	}
}

func TestProxyPathPinning(t *testing.T) {
	h := newHarness(t, ProxyConfig{}, jsonOK(`{}`))
	for _, path := range []string{"/", "/mcp/", "/MCP", "/mcp/../admin", "/.well-known/oauth-authorization-server", "/mcp%2F", "/sse", "/mcpx"} {
		req, _ := http.NewRequest(http.MethodPost, h.srv.URL+path, strings.NewReader(callEcho))
		req.URL.Opaque = "" // send the path as written
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d, want 404", path, resp.StatusCode)
		}
	}
	if h.hits.Load() != 0 {
		t.Fatalf("upstream was contacted %d times", h.hits.Load())
	}
	for _, r := range h.sink.all() {
		if r.Action != ActionDeny || r.Reason != "path" {
			t.Errorf("want path denials, got %+v", r)
		}
	}
}

func TestProxyMethods(t *testing.T) {
	h := newHarness(t, ProxyConfig{}, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusAccepted) })
	for _, m := range []string{http.MethodPut, http.MethodPatch, http.MethodOptions, "CONNECT"} {
		req, _ := http.NewRequest(m, h.srv.URL+"/mcp", nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: status %d", m, resp.StatusCode)
		}
	}
	req, _ := http.NewRequest(http.MethodDelete, h.srv.URL+"/mcp", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || h.hits.Load() != 1 {
		t.Fatalf("DELETE: status %d hits %d", resp.StatusCode, h.hits.Load())
	}
}

// The upstream is fixed: nothing in the request (Host header, absolute-form target, path) changes
// where the proxy connects or what Host/path the upstream sees.
func TestProxyUpstreamCannotBeChanged(t *testing.T) {
	var gotHost, gotPath string
	h := newHarness(t, ProxyConfig{Upstream: "http://upstream.test:8080/rpc"}, func(w http.ResponseWriter, r *http.Request) {
		gotHost, gotPath = r.Host, r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
	})
	addr := h.srv.Listener.Addr().String()
	for _, reqLine := range []string{
		"POST /mcp HTTP/1.1\r\nHost: evil.example:9999\r\n",
		"POST http://evil.example:9999/mcp HTTP/1.1\r\nHost: evil.example:9999\r\n",
		"POST /mcp HTTP/1.1\r\nHost: " + addr + "\r\nX-Forwarded-Host: evil.example\r\nForwarded: host=evil.example\r\n",
	} {
		gotHost, gotPath = "", ""
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		body := callEcho
		_, _ = io.WriteString(c, reqLine+"Content-Type: application/json\r\nContent-Length: "+itoa(len(body))+"\r\nConnection: close\r\n\r\n"+body)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		_ = c.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("%q: status %d", reqLine, resp.StatusCode)
		}
		if gotHost != "upstream.test:8080" || gotPath != "/rpc" {
			t.Errorf("%q: upstream saw host %q path %q", reqLine, gotHost, gotPath)
		}
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestProxyHeaders(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(secret, []byte("s3cr3t-token-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var got http.Header
	h := newHarness(t, ProxyConfig{Auth: &Auth{Header: "Authorization", Prefix: "Bearer ", SecretFile: secret}},
		func(w http.ResponseWriter, r *http.Request) {
			got = r.Header.Clone()
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", "abc")
			w.Header().Set("Set-Cookie", "tracking=1")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		})
	resp := h.post(t, callEcho, map[string]string{
		"Authorization":        "Bearer client-supplied",
		"Cookie":               "a=b",
		"Origin":               "http://evil.example",
		"X-Forwarded-For":      "1.2.3.4",
		"Mcp-Session-Id":       "abc",
		"Mcp-Protocol-Version": "2025-06-18",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if v := got.Get("Authorization"); v != "Bearer s3cr3t-token-value" {
		t.Errorf("Authorization = %q, want the injected secret (client value overridden)", v)
	}
	for _, h := range []string{"Cookie", "Origin", "X-Forwarded-For"} {
		if got.Get(h) != "" {
			t.Errorf("%s was relayed upstream", h)
		}
	}
	if got.Get("Mcp-Session-Id") != "abc" || got.Get("Mcp-Protocol-Version") != "2025-06-18" {
		t.Errorf("MCP headers not relayed: %v", got)
	}
	if resp.Header.Get("Mcp-Session-Id") != "abc" || resp.Header.Get("Set-Cookie") != "" {
		t.Errorf("response headers: %v", resp.Header)
	}
	if strings.Contains(h.sink.text(), "s3cr3t") {
		t.Fatal("secret appears in the audit log")
	}
}

func TestReadSecretErrorsDoNotLeak(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"empty":   "\n",
		"control": "leaky\x01value",
		"huge":    strings.Repeat("leakyvalue", 1000),
	} {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, []byte(content), 0o600)
		_, err := readSecret(p)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "leaky") {
			t.Errorf("%s: error leaks the value: %v", name, err)
		}
	}
	if v, err := readSecret(writeFile(t, dir, "ok", "tok\r\n")); err != nil || v != "tok" {
		t.Errorf("ok: %q %v", v, err)
	}
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProxyToolFilter(t *testing.T) {
	cfg := ProxyConfig{Tools: ToolFilter{Allow: []string{"status", "echo"}, Deny: []string{"echo"}}}
	h := newHarness(t, cfg, jsonOK(`{"jsonrpc":"2.0","id":1,"result":{}}`))

	t.Run("blocked call is answered locally", func(t *testing.T) {
		resp := h.post(t, callEcho, nil)
		body := readAll(t, resp.Body)
		if resp.StatusCode != 200 || !strings.Contains(body, `"id":1`) || !strings.Contains(body, "blocked by kennel mcp policy") || !strings.Contains(body, "-32602") {
			t.Fatalf("status %d body %s", resp.StatusCode, body)
		}
		if h.hits.Load() != 0 {
			t.Fatal("blocked call reached the upstream")
		}
	})
	t.Run("unlisted tool is blocked", func(t *testing.T) {
		resp := h.post(t, `{"jsonrpc":"2.0","id":"x","method":"tools/call","params":{"name":"firmware_update"}}`, nil)
		if body := readAll(t, resp.Body); !strings.Contains(body, `"id":"x"`) || !strings.Contains(body, "firmware_update") {
			t.Fatalf("body %s", body)
		}
	})
	t.Run("call without a name is blocked", func(t *testing.T) {
		resp := h.post(t, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{}}`, nil)
		if body := readAll(t, resp.Body); !strings.Contains(body, "blocked") {
			t.Fatalf("body %s", body)
		}
	})
	t.Run("batch with one blocked call is refused whole", func(t *testing.T) {
		resp := h.post(t, `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status"}},{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo"}},{"jsonrpc":"2.0","method":"notifications/x"}]`, nil)
		body := readAll(t, resp.Body)
		var arr []map[string]any
		if err := json.Unmarshal([]byte(body), &arr); err != nil || len(arr) != 2 {
			t.Fatalf("want two error responses, got %s", body)
		}
		if h.hits.Load() != 0 {
			t.Fatal("batch reached the upstream")
		}
	})
	t.Run("permitted call is forwarded", func(t *testing.T) {
		resp := h.post(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status"}}`, nil)
		_ = readAll(t, resp.Body)
		if h.hits.Load() != 1 {
			t.Fatal("permitted call not forwarded")
		}
	})
	var denies int
	for _, r := range h.sink.all() {
		if r.Action == ActionDeny {
			denies++
			if r.Reason != "tool-blocked" && r.Reason != "batch-contains-blocked-tool" {
				t.Errorf("deny reason %q", r.Reason)
			}
		}
	}
	if denies != 6 {
		t.Errorf("want 6 deny records, got %d:\n%s", denies, h.sink.text())
	}
}

// The proxy must never read a message differently from the upstream. encoding/json folds key case
// with the last key winning, while MCP servers read exact keys, so each of these would otherwise
// look like a permitted call (or no call at all) here and run the blocked tool upstream.
func TestProxyRefusesAmbiguousMessages(t *testing.T) {
	h := newHarness(t, ProxyConfig{Tools: ToolFilter{Deny: []string{"gcode"}}}, jsonOK(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gcode","NAME":"status"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gcode","Name":"status"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","METHOD":"ping","params":{"name":"gcode"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gcode","name":"status"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gcode","name":"status"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gcode"},"PARAMS":{"name":"status"}}`,
		`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"gcode","NAME":"status"}}]`,
	} {
		resp := h.post(t, body, nil)
		_ = readAll(t, resp.Body)
		if resp.StatusCode != 400 {
			t.Errorf("ambiguous message got %d, want 400: %s", resp.StatusCode, body)
		}
	}
	if h.hits.Load() != 0 {
		t.Fatalf("%d ambiguous messages reached the upstream", h.hits.Load())
	}
	// In the audit log, a bypass attempt must stand out from a merely malformed message.
	var ambiguous int
	for _, r := range h.sink.all() {
		if r.Reason == "ambiguous-json-rpc" {
			ambiguous++
		}
	}
	if ambiguous != 7 {
		t.Errorf("want 7 records with reason ambiguous-json-rpc, got %d:\n%s", ambiguous, h.sink.text())
	}
	// Exact keys still work, including a differently-cased key that is not a duplicate.
	resp := h.post(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{"Name":"x"}}}`, nil)
	_ = readAll(t, resp.Body)
	if h.hits.Load() != 1 {
		t.Fatal("an unambiguous permitted call must be forwarded")
	}
	// A case-variant "method" alone is not a method to the upstream, and not one here either.
	resp = h.post(t, `{"jsonrpc":"2.0","id":2,"METHOD":"tools/call","params":{"name":"gcode"}}`, nil)
	_ = readAll(t, resp.Body)
	for _, r := range h.sink.all() {
		if r.Method == "tools/call" && r.Tool == "gcode" && r.Action == ActionAllow {
			t.Error("a blocked tool was allowed")
		}
	}
}

const toolsList = `{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"status","description":"ok"},{"name":"gcode","description":"raw"},{"name":"echo"}],"nextCursor":"c"}}`

func toolNames(t *testing.T, data string) []string {
	t.Helper()
	var m struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
			NextCursor string `json:"nextCursor"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(data), &m); err != nil {
		t.Fatalf("%v: %s", err, data)
	}
	if m.Result.NextCursor != "c" {
		t.Errorf("other result fields lost: %s", data)
	}
	var out []string
	for _, tl := range m.Result.Tools {
		out = append(out, tl.Name)
	}
	return out
}

func TestProxyFiltersToolsListJSON(t *testing.T) {
	h := newHarness(t, ProxyConfig{Tools: ToolFilter{Deny: []string{"gcode"}}}, jsonOK(toolsList))
	resp := h.post(t, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, nil)
	got := toolNames(t, readAll(t, resp.Body))
	if strings.Join(got, ",") != "status,echo" {
		t.Fatalf("tools = %v", got)
	}
}

func TestProxyFiltersToolsListSSE(t *testing.T) {
	h := newHarness(t, ProxyConfig{Tools: ToolFilter{Allow: []string{"status"}}}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, ": comment\r\nevent: message\r\nid: 7\r\ndata: "+toolsList+"\r\n\r\n")
		_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
	})
	resp := h.post(t, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, nil)
	body := readAll(t, resp.Body)
	events := strings.Split(strings.TrimSpace(body), "\n\n")
	if len(events) != 2 {
		t.Fatalf("want 2 events, got %q", body)
	}
	if !strings.Contains(events[0], "id: 7") || !strings.Contains(events[0], "event: message") {
		t.Errorf("event fields lost: %q", events[0])
	}
	var data string
	for _, l := range strings.Split(events[0], "\n") {
		if strings.HasPrefix(l, "data: ") {
			data = strings.TrimPrefix(l, "data: ")
		}
	}
	if got := toolNames(t, data); strings.Join(got, ",") != "status" {
		t.Fatalf("tools = %v", got)
	}
	if !strings.Contains(events[1], "notifications/progress") {
		t.Errorf("unrelated event changed: %q", events[1])
	}
}

func TestFilterToolsFailsClosed(t *testing.T) {
	out, changed := filterTools([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":"not-a-list"}}`), ToolFilter{Deny: []string{"x"}})
	if !changed || !strings.Contains(string(out), `"tools":[]`) {
		t.Fatalf("%s", out)
	}
	if _, changed := filterTools([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`), ToolFilter{Deny: []string{"x"}}); changed {
		t.Fatal("non-tools result changed")
	}
}

// Events must reach the client as the upstream produces them, not when the stream ends.
func TestProxyStreamsSSEIncrementally(t *testing.T) {
	release := make(chan struct{})
	h := newHarness(t, ProxyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"x\"}}\n\n")
	})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	resp := h.post(t, callEcho, nil)
	br := bufio.NewReader(resp.Body)
	done := make(chan string, 1)
	go func() {
		line, _ := br.ReadString('\n')
		done <- line
	}()
	select {
	case line := <-done:
		if !strings.Contains(line, "progress") {
			t.Fatalf("first line %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first event was not streamed before the upstream finished")
	}
	close(release)
	_, _ = io.ReadAll(br)
	_ = resp.Body.Close()
	waitFor(t, func() bool { return len(h.sink.all()) == 2 })
	res := h.sink.all()[1]
	if res.RPCError == nil || *res.RPCError != -32000 {
		t.Errorf("rpc_error from the SSE response not recorded: %+v", res)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestProxyRedirectNotFollowed(t *testing.T) {
	h := newHarness(t, ProxyConfig{}, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusTemporaryRedirect)
	})
	resp := h.post(t, callEcho, nil)
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("Location") != "" {
		t.Fatalf("status %d location %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if h.hits.Load() != 1 {
		t.Fatalf("hits %d", h.hits.Load())
	}
	recs := h.sink.all()
	if last := recs[len(recs)-1]; last.Reason != "upstream-redirect" || last.Action != ActionError {
		t.Fatalf("%+v", last)
	}
}

func TestProxyBodyLimitAndInvalidJSON(t *testing.T) {
	h := newHarness(t, ProxyConfig{MaxBodyBytes: 1024}, jsonOK(`{}`))
	big := `{"jsonrpc":"2.0","id":1,"method":"x","params":{"p":"` + strings.Repeat("a", 2048) + `"}}`
	if resp := h.post(t, big, nil); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("big body: status %d", resp.StatusCode)
	}
	for _, bad := range []string{"", "not json", "[]", `"str"`, `[1,2]`} {
		if resp := h.post(t, bad, nil); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%q: status %d", bad, resp.StatusCode)
		}
	}
	if h.hits.Load() != 0 {
		t.Fatal("refused bodies reached the upstream")
	}
}

func TestProxyAuditFailureFailsClosed(t *testing.T) {
	h := newHarness(t, ProxyConfig{}, jsonOK(`{}`))
	h.sink.fail.Store(true)
	resp := h.post(t, callEcho, nil)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if h.hits.Load() != 0 {
		t.Fatal("unaudited request reached the upstream")
	}
}

// The guard still applies to the upstream: names resolving to (or literals naming) loopback,
// metadata and other hard-blocked addresses are never dialed.
func TestProxyGuardRefusesHardBlockedUpstream(t *testing.T) {
	cases := []struct {
		name     string
		upstream string
		resolve  []netip.Addr
		reason   string
	}{
		{"name to loopback", "http://upstream.test:8080/mcp", addrs("127.0.0.1"), "upstream-blocked:loopback"},
		{"name to metadata", "http://upstream.test:80/mcp", addrs("169.254.169.254"), "upstream-blocked:cloud-metadata"},
		{"mixed answer", "http://upstream.test:8080/mcp", addrs("10.0.0.7", "127.0.0.1"), "upstream-blocked:loopback"},
		{"metadata literal", "http://169.254.169.254/latest", nil, "upstream-blocked:cloud-metadata"},
		{"loopback literal", "http://127.0.0.1:8080/mcp", nil, "upstream-blocked:loopback"},
		{"v6 mapped loopback", "http://[::ffff:127.0.0.1]:8080/mcp", nil, "upstream-blocked:loopback"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sink := &memSink{}
			cfg := ProxyConfig{Version: 1, Name: "p", Listen: ":1", Path: "/mcp", Upstream: tc.upstream}
			p, err := NewProxy(ProxyOptions{Config: &cfg, Audit: sink, Resolver: fakeResolver{tc.resolve}})
			if err != nil {
				t.Fatal(err)
			}
			var dialed atomic.Bool
			inner := p.dialIP
			p.dialIP = func(ctx context.Context, n, a string) (net.Conn, error) {
				dialed.Store(true)
				return inner(ctx, n, a) // the real guarded dialer
			}
			srv := httptest.NewServer(p)
			defer srv.Close()
			resp, err := http.Post(srv.URL+"/mcp", "application/json", strings.NewReader(callEcho))
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("status %d", resp.StatusCode)
			}
			if dialed.Load() {
				t.Fatal("a hard-blocked address reached the dialer")
			}
			recs := sink.all()
			if last := recs[len(recs)-1]; last.Reason != tc.reason {
				t.Fatalf("reason %q, want %q", last.Reason, tc.reason)
			}
		})
	}
}

func TestProxyHTTPSWithCAFile(t *testing.T) {
	up := httptest.NewTLSServer(jsonOK(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	defer up.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	_ = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw}), 0o600)
	// The httptest certificate is valid for example.com.
	cfg := ProxyConfig{Version: 1, Name: "p", Listen: ":1", Path: "/mcp", Upstream: "https://example.com:8443/mcp", CAFile: ca}
	p, err := NewProxy(ProxyOptions{Config: &cfg, Audit: &memSink{}, Resolver: fakeResolver{addrs("192.168.1.245")}})
	if err != nil {
		t.Fatal(err)
	}
	p.dialIP = func(ctx context.Context, n, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, n, up.Listener.Addr().String())
	}
	srv := httptest.NewServer(p)
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/mcp", "application/json", strings.NewReader(callEcho))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}

	// An unrelated CA must fail verification. (Every httptest TLS server shares one certificate,
	// so the other CA is generated here.)
	_ = os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfSigned(t)}), 0o600)
	p2, err := NewProxy(ProxyOptions{Config: &cfg, Audit: &memSink{}, Resolver: fakeResolver{addrs("192.168.1.245")}})
	if err != nil {
		t.Fatal(err)
	}
	p2.dialIP = p.dialIP
	srv2 := httptest.NewServer(p2)
	defer srv2.Close()
	resp, err = http.Post(srv2.URL+"/mcp", "application/json", strings.NewReader(callEcho))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("untrusted certificate accepted: status %d", resp.StatusCode)
	}
}

func TestCopySSE(t *testing.T) {
	in := "id: 1\ndata: {\"a\":\ndata: 1}\n\n: keepalive\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":5,\"error\":{\"code\":-1}}\r\n\r\n"
	var seen []string
	codes := map[string]int{}
	var out strings.Builder
	flushes := 0
	_, err := copySSE(&out, func() { flushes++ }, strings.NewReader(in), func(d []byte) {
		seen = append(seen, string(d))
		rpcErrorCodes(d, codes)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != in {
		t.Errorf("unfiltered stream changed:\n%q\n%q", out.String(), in)
	}
	if len(seen) != 2 || seen[0] != "{\"a\":\n1}" || codes["5"] != -1 || flushes != 3 {
		t.Errorf("seen %q codes %v flushes %d", seen, codes, flushes)
	}
}

func selfSigned(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other"},
		DNSNames: []string{"example.com"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
