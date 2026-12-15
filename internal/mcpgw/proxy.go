package mcpgw

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/middle-systems/kennel/internal/proxy"
)

// Defaults for the proxy.
const (
	DefaultMaxBodyBytes = 4 << 20
	// maxJSONResponse bounds a buffered application/json response (only buffered when tools are
	// filtered); a larger one is refused rather than passed through unfiltered.
	maxJSONResponse = 16 << 20
	// auditPeek bounds how much of an unfiltered JSON response is kept to read error codes from.
	auditPeek    = 1 << 20
	maxSecretLen = 8 << 10
	maxInFlight  = 256
)

// Sink receives audit records. kennel's audit.Logger satisfies it. A write error refuses the
// request (fail closed, as the gateway does: docs/decisions/0005).
type Sink interface {
	LogJSON(v any) error
}

// Record is one line of the MCP audit log.
//
// Every JSON-RPC message a client sends produces a "request" record written BEFORE the message is
// forwarded (so there is no unaudited call) and, if it was forwarded, a "result" record when the
// HTTP exchange ends. A GET (server stream) or DELETE (end session) produces one of each with no
// method. Arguments and results are never recorded: they can contain credentials, file contents
// or personal data, and an audit log is copied around more freely than the data it describes.
type Record struct {
	TS    time.Time `json:"ts"`
	Event string    `json:"event"` // always "mcp"
	Phase string    `json:"phase"` // "request" or "result"
	// Server is the MCP server's configured name.
	Server string `json:"server"`
	// Req correlates the records of one HTTP exchange.
	Req        string `json:"req"`
	HTTPMethod string `json:"http_method"`
	Src        string `json:"src,omitempty"`
	// Session is a short hash of the Mcp-Session-Id header, never the raw value (it is a bearer
	// credential for the session).
	Session string `json:"session,omitempty"`
	RPCID   string `json:"rpc_id,omitempty"`
	Method  string `json:"method,omitempty"`
	Tool    string `json:"tool,omitempty"`
	// Path is the request path of a declared route (not set for MCP calls).
	Path string `json:"path,omitempty"`
	// Action is allow or deny (request phase) and allow or error (result phase).
	Action string `json:"action"`
	Reason string `json:"reason,omitempty"`
	Status int    `json:"status,omitempty"`
	// RPCError is the JSON-RPC error code of the matching response (0 = success), when the proxy
	// saw it: in an application/json response, or in the matching event of the POST's own SSE
	// stream. Responses that arrive later on another stream are not matched.
	RPCError   *int   `json:"rpc_error,omitempty"`
	DurationMS *int64 `json:"duration_ms,omitempty"`
	BytesUp    *int64 `json:"bytes_up,omitempty"`
	BytesDown  *int64 `json:"bytes_down,omitempty"`
}

// Audit actions and phases.
const (
	ActionAllow = "allow"
	ActionDeny  = "deny"
	ActionError = "error"
	PhaseReq    = "request"
	PhaseResult = "result"
)

// ProxyOptions configures NewProxy.
type ProxyOptions struct {
	Config *ProxyConfig
	Audit  Sink
	Logger *slog.Logger
	// Resolver resolves the upstream host; nil uses the system resolver. Every address it returns
	// is still vetted by the guard.
	Resolver proxy.Resolver
	Now      func() time.Time
}

// Proxy serves one MCP endpoint and relays it to one fixed upstream.
type Proxy struct {
	cfg      ProxyConfig
	up       *url.URL
	upHost   string
	upPort   int
	auth     string // header value; never logged
	audit    Sink
	log      *slog.Logger
	now      func() time.Time
	resolver proxy.Resolver
	tr       *http.Transport
	sem      chan struct{}
	// dialIP connects to a vetted address. Unexported so only in-package tests can redirect it;
	// there is no way to configure the guard away.
	dialIP proxy.DialFunc
}

// NewProxy validates the configuration, reads the auth secret and CA file, and builds the proxy.
func NewProxy(o ProxyOptions) (*Proxy, error) {
	if o.Config == nil {
		return nil, errors.New("mcpgw: config is required")
	}
	if err := o.Config.Validate(); err != nil {
		return nil, fmt.Errorf("mcpgw: %w", err)
	}
	if o.Audit == nil {
		return nil, errors.New("mcpgw: an audit sink is required")
	}
	p := &Proxy{cfg: *o.Config, audit: o.Audit, log: o.Logger, now: o.Now, resolver: o.Resolver,
		sem: make(chan struct{}, maxInFlight), dialIP: proxy.NewDialFunc(allowPrivate)}
	if p.log == nil {
		p.log = slog.Default()
	}
	if p.now == nil {
		p.now = time.Now
	}
	if p.resolver == nil {
		p.resolver = net.DefaultResolver
	}
	if p.cfg.MaxBodyBytes == 0 {
		p.cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	u, _ := url.Parse(p.cfg.Upstream) // validated
	if u.Path == "" {
		u.Path = "/"
	}
	p.up = u
	p.upHost = u.Hostname()
	p.upPort = 80
	if u.Scheme == "https" {
		p.upPort = 443
	}
	if ps := u.Port(); ps != "" {
		n, _ := strconv.ParseUint(ps, 10, 16) // validated 1-65535 by ProxyConfig.Validate
		p.upPort = int(n)
	}

	var tlsCfg *tls.Config
	if u.Scheme == "https" {
		pem, err := os.ReadFile(p.cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("mcpgw: read ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("mcpgw: ca_file %s holds no PEM certificates", p.cfg.CAFile)
		}
		serverName := p.upHost
		if p.cfg.ServerName != "" {
			serverName = p.cfg.ServerName // the upstream is reached by an address its certificate does not name
		}
		tlsCfg = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12, ServerName: serverName}
		if p.cfg.ClientCert != "" {
			// Mutual TLS: the proxy, not the agent, holds the client key (ADR 0011).
			cert, err := tls.LoadX509KeyPair(p.cfg.ClientCert, p.cfg.ClientKey)
			if err != nil {
				return nil, fmt.Errorf("mcpgw: client certificate: %w", err)
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
	}
	if a := p.cfg.Auth; a != nil {
		v, err := readSecret(a.SecretFile)
		if err != nil {
			return nil, err
		}
		p.auth = a.Prefix + v
	}
	p.tr = &http.Transport{
		Proxy: nil, // never an environment proxy: the upstream is reached directly or not at all
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			// The address argument is ignored on purpose: the only destination is the configured one.
			c, _, err := dialTarget(ctx, p.resolver, p.dialIP, p.upHost, p.upPort, DefaultDialTimeout)
			return c, err
		},
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        16,
		IdleConnTimeout:     90 * time.Second,
	}
	return p, nil
}

// readSecret reads an auth secret. Errors never include the value.
func readSecret(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-configured secret mount
	if err != nil {
		return "", fmt.Errorf("mcpgw: auth secret: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxSecretLen+1))
	if err != nil {
		return "", fmt.Errorf("mcpgw: auth secret %s: read failed", path)
	}
	if len(b) > maxSecretLen {
		return "", fmt.Errorf("mcpgw: auth secret %s is larger than %d bytes", path, maxSecretLen)
	}
	v := strings.TrimRight(string(b), "\r\n")
	if v == "" {
		return "", fmt.Errorf("mcpgw: auth secret %s is empty", path)
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("mcpgw: auth secret %s contains control characters", path)
		}
	}
	return v, nil
}

// Close releases idle upstream connections.
func (p *Proxy) Close() { p.tr.CloseIdleConnections() }

// Request headers relayed to the upstream. Everything else (cookies, Origin, Forwarded,
// X-Forwarded-*, hop-by-hop headers, Accept-Encoding) is dropped: the upstream sees a plain,
// non-browser client. Origin in particular is dropped rather than forged, so an upstream's DNS
// rebinding check (which rejects foreign Origins) still passes without the proxy claiming one.
var requestHeaders = []string{"Accept", "Content-Type", "Mcp-Session-Id", "Mcp-Protocol-Version", "Last-Event-Id", "Authorization"}

// Response headers relayed to the client.
var responseHeaders = []string{"Content-Type", "Mcp-Session-Id", "Mcp-Protocol-Version", "Cache-Control", "Retry-After"}

// ServeHTTP implements http.Handler.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := p.now()
	base := Record{Event: "mcp", Phase: PhaseReq, Server: p.cfg.Name, Req: newID(), HTTPMethod: r.Method,
		Src: r.RemoteAddr, Session: hashSession(r.Header.Get("Mcp-Session-Id"))}
	deny := func(status int, reason, msg string) {
		rec := base
		rec.Action, rec.Reason, rec.Status = ActionDeny, reason, status
		_ = p.write(rec) // the request is refused either way
		http.Error(w, "kennel mcp-proxy: "+msg, status)
	}

	// Only the configured path, matched exactly, is served. The upstream is never derived from the
	// request: not from Host, not from an absolute-form URI, not from the path.
	if r.URL.Path != p.cfg.Path || r.URL.RawPath != "" {
		// Not the MCP endpoint: a declared route, or nothing. Encoded characters (RawPath) and any
		// path that is not already clean (.., //, a trailing /.) are refused outright, so a route
		// prefix can only ever match the path the upstream will see.
		if r.URL.RawPath == "" && path.Clean(r.URL.Path) == r.URL.Path {
			for _, rt := range p.cfg.Routes {
				if rt.Matches(r.URL.Path) {
					p.serveRoute(w, r, rt, base, start)
					return
				}
			}
		}
		deny(http.StatusNotFound, "path", "not found")
		return
	}
	switch r.Method {
	case http.MethodPost, http.MethodGet, http.MethodDelete:
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		deny(http.StatusMethodNotAllowed, "method", "method not allowed")
		return
	}
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	default:
		deny(http.StatusServiceUnavailable, "capacity", "too many requests in flight")
		return
	}

	var body []byte
	var msgs []message
	var batch bool
	if r.Method == http.MethodPost {
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, p.cfg.MaxBodyBytes))
		if err != nil {
			var mbe *http.MaxBytesError
			if errors.As(err, &mbe) {
				deny(http.StatusRequestEntityTooLarge, "body-too-large", "request body too large")
			} else {
				deny(http.StatusBadRequest, "body-read", "could not read request body")
			}
			return
		}
		if msgs, batch, err = parseMessages(body); err != nil {
			// What cannot be parsed cannot be audited or filtered, so it is not forwarded.
			// A repeated key is not a broken client but an attempt to make the proxy and the server read
			// one message two ways (a filter bypass), so it gets its own reason in the audit log.
			reason := "invalid-json-rpc"
			if errors.Is(err, errAmbiguous) {
				reason = "ambiguous-json-rpc"
			}
			deny(http.StatusBadRequest, reason, err.Error())
			return
		}
	}

	// Decide and audit each message before anything is forwarded.
	blockedAny := false
	for _, m := range msgs {
		if m.Method == "tools/call" && !p.cfg.Tools.Permits(m.Tool) {
			blockedAny = true
		}
	}
	reqRecs := make([]Record, 0, max(1, len(msgs)))
	if len(msgs) == 0 {
		rec := base
		rec.Action = ActionAllow
		reqRecs = append(reqRecs, rec)
	}
	for _, m := range msgs {
		rec := base
		rec.RPCID, rec.Method, rec.Tool = clip(m.ID, maxIDLen), m.Method, clip(m.Tool, maxToolLen)
		rec.Action = ActionAllow
		if blockedAny {
			rec.Action = ActionDeny
			rec.Reason = "batch-contains-blocked-tool"
			if m.Method == "tools/call" && !p.cfg.Tools.Permits(m.Tool) {
				rec.Reason = "tool-blocked"
			}
		}
		reqRecs = append(reqRecs, rec)
	}
	for _, rec := range reqRecs {
		if err := p.write(rec); err != nil {
			p.log.Error("mcp-proxy: audit write failed, refusing request", slog.Any("err", err))
			http.Error(w, "kennel mcp-proxy: audit log unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	if blockedAny {
		p.writeBlocked(w, msgs, batch)
		return
	}

	status, down, codes, reason := p.forward(w, r, body)
	action := ActionAllow
	if reason != "" {
		action = ActionError
	}
	dur := p.now().Sub(start).Milliseconds()
	for i, rec := range reqRecs {
		rec.Phase, rec.Action, rec.Reason, rec.Status = PhaseResult, action, reason, status
		rec.DurationMS = &dur
		if i == 0 {
			up := int64(len(body))
			rec.BytesUp, rec.BytesDown = &up, &down
		}
		if i < len(msgs) && msgs[i].ID != "" {
			if c, ok := codes[msgs[i].ID]; ok {
				c := c
				rec.RPCError = &c
			}
		}
		if err := p.write(rec); err != nil {
			p.log.Error("mcp-proxy: audit write failed for a completed request", slog.Any("err", err))
		}
	}
}

// writeBlocked answers a POST containing a refused tool call without contacting the upstream.
// A batch is refused as a whole: forwarding part of it would make the batch's effects depend on
// which element the filter caught, which is harder to reason about than "nothing ran".
func (p *Proxy) writeBlocked(w http.ResponseWriter, msgs []message, batch bool) {
	var out []byte
	var resps [][]byte
	for _, m := range msgs {
		if m.ID == "" || m.Method == "" {
			continue // notifications and client responses get no reply
		}
		reason := "batch refused by kennel mcp policy: it contains a call to a blocked tool"
		if m.Method == "tools/call" && !p.cfg.Tools.Permits(m.Tool) {
			reason = fmt.Sprintf("tool %q is blocked by kennel mcp policy", clip(m.Tool, maxToolLen))
		}
		resps = append(resps, blockedResponse(m.ID, reason))
	}
	switch {
	case len(resps) == 0:
		w.WriteHeader(http.StatusAccepted)
		return
	case batch:
		out = append([]byte("["), bytes.Join(resps, []byte(","))...)
		out = append(out, ']')
	default:
		out = resps[0]
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

// forward relays the request and streams the response. It returns the status sent to the client,
// the response bytes written, the JSON-RPC error codes seen by response id, and a non-empty
// reason if the exchange failed.
func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, body []byte) (int, int64, map[string]int, string) {
	codes := map[string]int{}
	var rdr io.Reader
	if r.Method == http.MethodPost {
		rdr = bytes.NewReader(body)
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, p.up.String(), rdr)
	if err != nil {
		http.Error(w, "kennel mcp-proxy: internal error", http.StatusInternalServerError)
		return http.StatusInternalServerError, 0, codes, "internal"
	}
	for _, h := range requestHeaders {
		for _, v := range r.Header.Values(h) {
			out.Header.Add(h, v)
		}
	}
	out.Header.Set("User-Agent", "kennel-mcp-proxy")
	if p.cfg.Auth != nil {
		out.Header.Set(p.cfg.Auth.Header, p.auth)
	}
	out.Host = p.up.Host

	resp, err := p.tr.RoundTrip(out)
	if err != nil {
		reason := "upstream-unavailable"
		var be *proxy.BlockedError
		if errors.As(err, &be) {
			reason = "upstream-blocked:" + be.Reason
		}
		if r.Context().Err() != nil {
			reason = "client-gone"
		}
		p.log.Warn("mcp-proxy: upstream request failed", slog.String("server", p.cfg.Name), slog.Any("err", err))
		http.Error(w, "kennel mcp-proxy: upstream unavailable", http.StatusBadGateway)
		return http.StatusBadGateway, 0, codes, reason
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		// Redirects are never followed or relayed: either could point the client somewhere else.
		http.Error(w, "kennel mcp-proxy: upstream answered with a redirect, which is not followed", http.StatusBadGateway)
		return http.StatusBadGateway, 0, codes, "upstream-redirect"
	}

	for _, h := range responseHeaders {
		for _, v := range resp.Header.Values(h) {
			w.Header().Add(h, v)
		}
	}
	rc := http.NewResponseController(w)
	flush := func() { _ = rc.Flush() }
	filtering := len(p.cfg.Tools.Allow) > 0 || len(p.cfg.Tools.Deny) > 0
	var rewrite func([]byte) ([]byte, bool)
	if filtering {
		rewrite = func(b []byte) ([]byte, bool) { return filterTools(b, p.cfg.Tools) }
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))

	switch {
	case ct == "text/event-stream":
		w.WriteHeader(resp.StatusCode)
		flush()
		n, err := copySSE(w, flush, resp.Body, func(d []byte) { rpcErrorCodes(d, codes) }, rewrite)
		if err != nil && r.Context().Err() == nil {
			return resp.StatusCode, n, codes, "stream-error"
		}
		return resp.StatusCode, n, codes, ""

	case ct == "application/json" && filtering:
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONResponse+1))
		if err != nil || len(data) > maxJSONResponse {
			http.Error(w, "kennel mcp-proxy: upstream response could not be read or was too large to filter", http.StatusBadGateway)
			return http.StatusBadGateway, 0, codes, "response-too-large"
		}
		data, _ = filterTools(data, p.cfg.Tools)
		rpcErrorCodes(data, codes)
		w.WriteHeader(resp.StatusCode)
		n, _ := w.Write(data)
		return resp.StatusCode, int64(n), codes, ""

	default:
		w.WriteHeader(resp.StatusCode)
		var peek bytes.Buffer
		dst := io.Writer(w)
		if ct == "application/json" {
			dst = io.MultiWriter(w, &capped{buf: &peek, max: auditPeek})
		}
		n, err := io.Copy(dst, resp.Body)
		if ct == "application/json" && peek.Len() < auditPeek {
			rpcErrorCodes(peek.Bytes(), codes)
		}
		if err != nil && r.Context().Err() == nil {
			return resp.StatusCode, n, codes, "stream-error"
		}
		return resp.StatusCode, n, codes, ""
	}
}

func (p *Proxy) write(rec Record) error {
	rec.TS = p.now().UTC()
	return p.audit.LogJSON(&rec)
}

// capped keeps the first max bytes written and silently discards the rest (marking itself full).
type capped struct {
	buf *bytes.Buffer
	max int
}

func (c *capped) Write(b []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(b) > room {
			c.buf.Write(b[:room])
			c.buf.WriteByte(0) // over the cap: Len() now equals max+1 and the peek is not parsed
		} else {
			c.buf.Write(b)
		}
	}
	return len(b), nil
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// hashSession returns a short, stable, non-reversible label for a session id.
func hashSession(id string) string {
	if id == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:6])
}
