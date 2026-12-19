package mcpgw

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// upload is what the fake bridge saw.
type upload struct {
	method, path, auth string
	n                  int64
	sum                [32]byte
}

func routeHarness(t *testing.T, routes []Route) (*harness, func() []upload) {
	t.Helper()
	var mu sync.Mutex
	var seen []upload
	secret := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(secret, []byte("bridge-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := ProxyConfig{Routes: routes, Auth: &Auth{Header: "Authorization", Prefix: "Bearer ", SecretFile: secret}}
	h := newHarness(t, cfg, func(w http.ResponseWriter, r *http.Request) {
		hash := sha256.New()
		n, _ := io.Copy(hash, r.Body)
		var sum [32]byte
		copy(sum[:], hash.Sum(nil))
		mu.Lock()
		seen = append(seen, upload{r.Method, r.URL.Path, r.Header.Get("Authorization"), n, sum})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "bad.gcode") {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"error":"bed temperature above limit"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	return h, func() []upload { mu.Lock(); defer mu.Unlock(); return append([]upload(nil), seen...) }
}

var filesRoute = []Route{{Path: "/agent/files/", Methods: []string{"PUT"}, MaxBodyBytes: 8 << 20}}

func put(t *testing.T, h *harness, p string, body io.Reader, size int64) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, h.srv.URL+p, body)
	req.ContentLength = size
	req.Header.Set("Authorization", "Bearer agent-forged")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func TestRouteForwardsUploadsStreamedWithAuthAndAudit(t *testing.T) {
	h, seen := routeHarness(t, filesRoute)
	data := bytes.Repeat([]byte("G1 X10 Y10 F3000\n"), 300_000) // ~5 MB
	resp := put(t, h, "/agent/files/jobs/part.gcode", bytes.NewReader(data), int64(len(data)))
	if b := readAll(t, resp.Body); resp.StatusCode != 200 || b != `{"ok":true}` {
		t.Fatalf("status %d body %s", resp.StatusCode, b)
	}
	s := seen()
	if len(s) != 1 || s[0].path != "/agent/files/jobs/part.gcode" || s[0].n != int64(len(data)) || s[0].sum != sha256.Sum256(data) {
		t.Fatalf("upstream saw %+v", s)
	}
	if s[0].auth != "Bearer bridge-token" {
		t.Errorf("the proxy's auth header must replace the client's, upstream saw %q", s[0].auth)
	}
	// The bridge's refusal reaches the agent as it is.
	resp = put(t, h, "/agent/files/jobs/bad.gcode", strings.NewReader("G1"), 2)
	if b := readAll(t, resp.Body); resp.StatusCode != 422 || !strings.Contains(b, "bed temperature") {
		t.Errorf("422 not relayed: %d %s", resp.StatusCode, b)
	}
	// Audit: path, method, bytes, status; never the content.
	var result Record
	for _, r := range h.sink.all() {
		if r.Phase == PhaseResult && r.Path == "/agent/files/jobs/part.gcode" {
			result = r
		}
	}
	if result.Status != 200 || result.BytesUp == nil || *result.BytesUp != int64(len(data)) || result.HTTPMethod != "PUT" {
		t.Errorf("result record: %+v", result)
	}
	if strings.Contains(h.sink.text(), "G1 X10") {
		t.Error("upload content must never be audited")
	}
}

func TestRouteRefusesWhatIsNotDeclared(t *testing.T) {
	h, seen := routeHarness(t, filesRoute)
	t.Run("wrong method", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, h.srv.URL+"/agent/files/a.gcode", strings.NewReader("x"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "PUT" {
			t.Errorf("status %d allow %q", resp.StatusCode, resp.Header.Get("Allow"))
		}
	})
	t.Run("too large, declared", func(t *testing.T) {
		resp := put(t, h, "/agent/files/big.gcode", strings.NewReader(strings.Repeat("x", 9<<20)), 9<<20)
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Errorf("status %d", resp.StatusCode)
		}
	})
	t.Run("too large, chunked", func(t *testing.T) {
		resp := put(t, h, "/agent/files/big2.gcode", io.LimitReader(zeros{}, 9<<20), -1)
		if resp.StatusCode != http.StatusRequestEntityTooLarge && resp.StatusCode != http.StatusBadGateway {
			t.Errorf("status %d", resp.StatusCode)
		}
		for _, u := range seen() {
			if u.path == "/agent/files/big2.gcode" && u.n > 8<<20 {
				t.Errorf("the upstream received %d bytes, more than the limit", u.n)
			}
		}
	})
	// Raw requests, so no client library cleans the path first.
	for _, target := range []string{
		"/agent/files/",              // the prefix itself
		"/agent/files",               // without the slash
		"/agent/filesX/a.gcode",      // a different prefix
		"/agent/files/../admin",      // traversal
		"/agent/files/a/../../admin", // traversal, deeper
		"/agent/files/%2E%2E/admin",  // encoded dots
		"/agent/files%2F..%2Fadmin",  // encoded slashes
		"/agent/files//etc/passwd",   // empty segment
		"/agent/files/./a.gcode",     // dot segment
		"/admin",                     // anything else
	} {
		if got := rawStatus(t, h, "PUT "+target); got != http.StatusNotFound {
			t.Errorf("PUT %s: got %d, want 404", target, got)
		}
	}
	for _, u := range seen() {
		if u.path != "/agent/files/big2.gcode" {
			t.Errorf("forwarded something it must not: %+v", u)
		}
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = '0'
	}
	return len(b), nil
}

func rawStatus(t *testing.T, h *harness, line string) int {
	t.Helper()
	c, err := net.Dial("tcp", strings.TrimPrefix(h.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, line+" HTTP/1.1\r\nHost: printer\r\nContent-Length: 1\r\nConnection: close\r\n\r\nx")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("%s: %v", line, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestRouteConfigValidation(t *testing.T) {
	base := ProxyConfig{Version: Version, Name: "p", Listen: ":8080", Path: "/mcp", Upstream: "http://10.0.0.1:8765/mcp"}
	cases := []struct {
		routes []Route
		want   string
	}{
		{[]Route{{Path: "/", Methods: []string{"PUT"}}}, "not be '/'"},
		{[]Route{{Path: "/mcp", Methods: []string{"PUT"}}}, "covers the MCP path"},
		{[]Route{{Path: "/mcp/", Methods: []string{"PUT"}}}, "covers the MCP path"},
		{[]Route{{Path: "/mcp/upload/", Methods: []string{"PUT"}}}, "covers the MCP path"},
		{[]Route{{Path: "/a/", Methods: []string{"PATCH"}}}, "not one of"},
		{[]Route{{Path: "/a/", Methods: nil}}, "at least one method"},
		{[]Route{{Path: "/a/", Methods: []string{"PUT"}}, {Path: "/a/", Methods: []string{"GET"}}}, "repeats"},
		{[]Route{{Path: "/a/../b/", Methods: []string{"PUT"}}}, "must start with"},
		{[]Route{{Path: "/a/", Methods: []string{"PUT"}, MaxBodyBytes: MaxRouteBodyBytes + 1}}, "max_body_bytes"},
	}
	for _, tc := range cases {
		c := base
		c.Routes = tc.routes
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: want %q, got %v", tc.routes, tc.want, err)
		}
	}
	ok := base
	ok.Routes = []Route{{Path: "/agent/files/", Methods: []string{"PUT"}, MaxBodyBytes: 150 << 20}, {Path: "/m", Methods: []string{"GET"}}}
	if err := ok.Validate(); err != nil {
		t.Errorf("valid routes refused: %v", err)
	}
}
