package mcpgw

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/middle-systems/kennel/internal/proxy"
)

// serveRoute forwards one request of a declared route (an upload, say) to the same upstream as the
// MCP endpoint, over the same TLS client and with the same auth header. The body is streamed and
// bounded, never buffered; the request is audited before it is forwarded, without its content.
func (p *Proxy) serveRoute(w http.ResponseWriter, r *http.Request, rt Route, base Record, start time.Time) {
	rec := base
	rec.Path = clip(r.URL.Path, 256)
	deny := func(status int, reason, msg string) {
		d := rec
		d.Action, d.Reason, d.Status = ActionDeny, reason, status
		_ = p.write(d)
		http.Error(w, "kennel mcp-proxy: "+msg, status)
	}
	if !rt.Allows(r.Method) {
		w.Header().Set("Allow", strings.Join(rt.Methods, ", "))
		deny(http.StatusMethodNotAllowed, "method", "method not allowed on this route")
		return
	}
	limit := rt.MaxBodyBytes
	if limit == 0 {
		limit = DefaultMaxBodyBytes
	}
	if r.ContentLength > limit {
		deny(http.StatusRequestEntityTooLarge, "body-too-large", "request body too large for this route")
		return
	}
	select {
	case p.sem <- struct{}{}:
		defer func() { <-p.sem }()
	default:
		deny(http.StatusServiceUnavailable, "capacity", "too many requests in flight")
		return
	}
	rec.Action = ActionAllow
	if err := p.write(rec); err != nil {
		p.log.Error("mcp-proxy: audit write failed, refusing request", slog.Any("err", err))
		http.Error(w, "kennel mcp-proxy: audit log unavailable", http.StatusServiceUnavailable)
		return
	}

	// The upstream is the MCP endpoint's scheme and host with this request's (clean, matched) path.
	target := url.URL{Scheme: p.up.Scheme, Host: p.up.Host, Path: r.URL.Path, RawQuery: r.URL.RawQuery}
	body := &countingBody{r: http.MaxBytesReader(w, r.Body, limit)}
	var rdr io.Reader = body
	if r.ContentLength == 0 && r.Method != http.MethodPut && r.Method != http.MethodPost {
		rdr = nil
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), rdr)
	if err != nil {
		http.Error(w, "kennel mcp-proxy: internal error", http.StatusInternalServerError)
		return
	}
	out.ContentLength = r.ContentLength // -1 (chunked) stays streamed
	for _, h := range []string{"Accept", "Content-Type", "Authorization"} {
		for _, v := range r.Header.Values(h) {
			out.Header.Add(h, v)
		}
	}
	out.Header.Set("User-Agent", "kennel-mcp-proxy")
	if p.cfg.Auth != nil {
		out.Header.Set(p.cfg.Auth.Header, p.auth)
	}
	out.Host = p.up.Host

	status, down, reason := p.relayRoute(w, r, out, body)
	res := rec
	res.Phase, res.Status = PhaseResult, status
	res.Action = ActionAllow
	if reason != "" {
		res.Action, res.Reason = ActionError, reason
	}
	dur, up := time.Since(start).Milliseconds(), body.n
	res.DurationMS, res.BytesUp, res.BytesDown = &dur, &up, &down
	if err := p.write(res); err != nil {
		p.log.Error("mcp-proxy: audit write failed for a completed request", slog.Any("err", err))
	}
}

func (p *Proxy) relayRoute(w http.ResponseWriter, r *http.Request, out *http.Request, body *countingBody) (int, int64, string) {
	resp, err := p.tr.RoundTrip(out)
	if err != nil {
		var mbe *http.MaxBytesError
		var be *proxy.BlockedError
		switch {
		case errors.As(err, &mbe) || body.tooLarge:
			http.Error(w, "kennel mcp-proxy: request body too large for this route", http.StatusRequestEntityTooLarge)
			return http.StatusRequestEntityTooLarge, 0, "body-too-large"
		case errors.As(err, &be):
			http.Error(w, "kennel mcp-proxy: upstream unavailable", http.StatusBadGateway)
			return http.StatusBadGateway, 0, "upstream-blocked:" + be.Reason
		case r.Context().Err() != nil:
			return http.StatusBadGateway, 0, "client-gone"
		}
		p.log.Warn("mcp-proxy: route request failed", slog.String("server", p.cfg.Name), slog.Any("err", err))
		http.Error(w, "kennel mcp-proxy: upstream unavailable", http.StatusBadGateway)
		return http.StatusBadGateway, 0, "upstream-unavailable"
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		http.Error(w, "kennel mcp-proxy: upstream answered with a redirect, which is not followed", http.StatusBadGateway)
		return http.StatusBadGateway, 0, "upstream-redirect"
	}
	// No Location: like redirects, it could point the client somewhere else.
	for _, h := range []string{"Content-Type", "Content-Length", "Cache-Control", "Retry-After"} {
		for _, v := range resp.Header.Values(h) {
			w.Header().Add(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	n, err := io.Copy(w, resp.Body)
	if err != nil && r.Context().Err() == nil {
		return resp.StatusCode, n, "stream-error"
	}
	return resp.StatusCode, n, ""
}

// countingBody counts what was read from a request body and remembers whether the limit was hit.
type countingBody struct {
	r        io.Reader
	n        int64
	tooLarge bool
}

func (c *countingBody) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += int64(n)
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		c.tooLarge = true
	}
	return n, err
}
