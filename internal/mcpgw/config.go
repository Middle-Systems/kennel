// Package mcpgw is kennel's MCP gateway: the only path from the agent to an MCP server, and the
// only path from a local MCP server to anything outside its own network (docs/decisions/0011).
//
// It runs as two small processes, each in its own container built from the kennel image:
//
//   - the proxy (`kennel mcp-proxy`) is a reverse proxy pinned to ONE upstream MCP endpoint. It
//     serves the Streamable HTTP transport on one path, writes an audit record for every JSON-RPC
//     message, enforces an optional tool allow/deny list the client cannot bypass, and can add an
//     auth header read from a secret file so the client never holds the token.
//   - the egress forwarder (`kennel mcp-egress`) relays fixed TCP ports to fixed, declared
//     host:port targets. Nothing a client sends can change a target.
//
// The package is meant to be extractable into its own project (ADR 0011): it is configured only
// through the versioned JSON documents below, and depends on kennel only for the address guard
// (internal/proxy) and the rotating JSONL writer (internal/audit).
package mcpgw

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// Version is the only supported config schema version.
const Version = 1

// Limits on what one config may declare.
const (
	MaxForwards  = 16
	MaxToolNames = 256
)

var (
	nameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	toolRe = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)
)

// ProxyConfig configures one `mcp-proxy` process. It is written by the host (`kennel prepare`)
// and mounted read-only; it holds no secret values, only paths to secret files.
type ProxyConfig struct {
	Version int    `json:"version"`
	Name    string `json:"name"`   // server name, recorded in every audit line
	Listen  string `json:"listen"` // e.g. ":8080"
	Path    string `json:"path"`   // the one path served to clients, e.g. "/mcp"
	// Upstream is the fixed MCP endpoint, e.g. "http://mcp-printer:8080/mcp". Only its scheme,
	// host, port and path are used; nothing in a request can change them.
	Upstream string `json:"upstream"`
	// CAFile verifies an https upstream (the image has no CA bundle). Required for https.
	CAFile string `json:"ca_file,omitempty"`
	// ClientCert and ClientKey (PEM files) are presented to an https upstream that asks for a client
	// certificate (mutual TLS). Both or neither. The key never leaves this proxy.
	ClientCert string `json:"client_cert,omitempty"`
	ClientKey  string `json:"client_key,omitempty"`
	// ServerName is the name the upstream certificate must carry, when the upstream is reached by an
	// address that is not in its certificate (an IP, say). Default: the upstream host.
	ServerName string `json:"server_name,omitempty"`
	// Auth, when set, replaces any client-supplied value of Header with Prefix + the contents of
	// SecretFile (trailing newline trimmed). The file is read at start-up.
	Auth  *Auth      `json:"auth,omitempty"`
	Tools ToolFilter `json:"tools,omitempty"`
	// MaxBodyBytes bounds a client request body (default 4 MiB).
	MaxBodyBytes int64 `json:"max_body_bytes,omitempty"`
	// Routes are extra HTTP endpoints of the same upstream, forwarded as they are (uploads, for
	// example). They are not MCP: the tool filter does not apply, but every request is audited and
	// bounded. Nothing else besides Path is ever forwarded.
	Routes []Route `json:"routes,omitempty"`
}

// Auth is a header the proxy adds to every upstream request.
type Auth struct {
	Header     string `json:"header"`
	Prefix     string `json:"prefix,omitempty"` // e.g. "Bearer "
	SecretFile string `json:"secret_file"`
}

// ToolFilter restricts which tools a client may see (tools/list) and call (tools/call). An empty
// Allow means every tool not in Deny. Deny always wins.
type ToolFilter struct {
	Allow []string `json:"allow,omitempty"`
	Deny  []string `json:"deny,omitempty"`
}

// Permits reports whether a tool may be listed and called.
func (f ToolFilter) Permits(tool string) bool {
	for _, d := range f.Deny {
		if d == tool {
			return false
		}
	}
	if len(f.Allow) == 0 {
		return true
	}
	for _, a := range f.Allow {
		if a == tool {
			return true
		}
	}
	return false
}

// EgressConfig configures one `mcp-egress` process.
type EgressConfig struct {
	Version  int       `json:"version"`
	Name     string    `json:"name"` // the MCP server this egress belongs to
	Forwards []Forward `json:"forwards"`
}

// Forward relays connections on Listen to Target.
type Forward struct {
	Name   string `json:"name"`   // the alias the MCP server dials, e.g. "moonraker"
	Listen int    `json:"listen"` // port inside the egress container
	// Target is "host:port". The host may be an IP literal or a DNS name; every address it
	// resolves to is checked by the guard, with private addresses permitted (they were declared)
	// and loopback, metadata, multicast and reserved ranges always refused.
	Target string `json:"target"`
	Note   string `json:"note,omitempty"`
}

// LoadProxy reads and validates a proxy config file.
func LoadProxy(path string) (*ProxyConfig, error) {
	var c ProxyConfig
	if err := loadJSON(path, &c); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// LoadEgress reads and validates an egress config file.
func LoadEgress(path string) (*EgressConfig, error) {
	var c EgressConfig
	if err := loadJSON(path, &c); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func loadJSON(path string, v any) error {
	b, err := os.ReadFile(path) // #nosec G304 -- operator-supplied config path
	if err != nil {
		return err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// Validate checks a proxy config.
func (c *ProxyConfig) Validate() error {
	var p []string
	bad := func(format string, args ...any) { p = append(p, fmt.Sprintf(format, args...)) }
	if c.Version != Version {
		bad("version must be %d (got %d)", Version, c.Version)
	}
	if !nameRe.MatchString(c.Name) {
		bad("name %q must be 1-31 lowercase letters, digits or '-', starting with a letter", c.Name)
	}
	if _, port, err := net.SplitHostPort(c.Listen); err != nil || !validPort(port) {
		bad("listen %q must be host:port", c.Listen)
	}
	if !validPath(c.Path) {
		bad("path %q must start with '/' and contain no query, fragment or '..'", c.Path)
	}
	u, err := url.Parse(c.Upstream)
	switch {
	case err != nil:
		bad("upstream %q: %v", c.Upstream, err)
	case u.Scheme != "http" && u.Scheme != "https":
		bad("upstream %q must be http:// or https://", c.Upstream)
	case u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "":
		bad("upstream %q must be scheme://host[:port]/path with no credentials, query or fragment", c.Upstream)
	case u.Path != "" && !validPath(u.Path):
		bad("upstream path %q is not valid", u.Path)
	case u.Scheme == "https" && c.CAFile == "":
		bad("upstream %q is https, so ca_file is required (the image carries no CA bundle)", c.Upstream)
	}
	if u != nil && u.Port() != "" && !validPort(u.Port()) {
		bad("upstream %q has an invalid port (must be 1-65535)", c.Upstream)
	}
	if (c.ClientCert == "") != (c.ClientKey == "") {
		bad("client_cert and client_key go together")
	}
	if (c.ClientCert != "" || c.ServerName != "") && (u == nil || u.Scheme != "https") {
		bad("client_cert, client_key and server_name apply to an https upstream only")
	}
	if c.ServerName != "" && !hostnameRe.MatchString(c.ServerName) {
		bad("server_name %q is not a valid host name", c.ServerName)
	}
	if c.Auth != nil {
		if !headerRe.MatchString(c.Auth.Header) {
			bad("auth.header %q is not a valid header name", c.Auth.Header)
		}
		if c.Auth.SecretFile == "" {
			bad("auth.secret_file is required")
		}
		if strings.ContainsAny(c.Auth.Prefix, "\r\n\x00") {
			bad("auth.prefix contains control characters")
		}
	}
	if n := len(c.Tools.Allow) + len(c.Tools.Deny); n > MaxToolNames {
		bad("at most %d tool names", MaxToolNames)
	}
	for _, t := range append(append([]string(nil), c.Tools.Allow...), c.Tools.Deny...) {
		if !toolRe.MatchString(t) {
			bad("tool name %q is not valid", t)
		}
	}
	if c.MaxBodyBytes < 0 {
		bad("max_body_bytes must not be negative")
	}
	c.validateRoutes(bad)
	return joinProblems(p)
}

var headerRe = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// hostnameRe is a DNS name (labels of letters, digits and hyphens).
var hostnameRe = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// Validate checks an egress config.
func (c *EgressConfig) Validate() error {
	var p []string
	bad := func(format string, args ...any) { p = append(p, fmt.Sprintf(format, args...)) }
	if c.Version != Version {
		bad("version must be %d (got %d)", Version, c.Version)
	}
	if !nameRe.MatchString(c.Name) {
		bad("name %q is not valid", c.Name)
	}
	if len(c.Forwards) == 0 || len(c.Forwards) > MaxForwards {
		bad("must declare 1-%d forwards", MaxForwards)
	}
	names, ports := map[string]bool{}, map[int]bool{}
	for i, f := range c.Forwards {
		if !nameRe.MatchString(f.Name) || names[f.Name] {
			bad("forwards[%d].name %q is invalid or duplicated", i, f.Name)
		}
		names[f.Name] = true
		if f.Listen < 1 || f.Listen > 65535 || ports[f.Listen] {
			bad("forwards[%d].listen %d is invalid or duplicated", i, f.Listen)
		}
		ports[f.Listen] = true
		if _, _, err := SplitTarget(f.Target); err != nil {
			bad("forwards[%d].target: %v", i, err)
		}
	}
	return joinProblems(p)
}

// SplitTarget parses "host:port" (IPv6 literals in brackets).
func SplitTarget(t string) (string, int, error) {
	host, port, err := net.SplitHostPort(t)
	if err != nil {
		return "", 0, fmt.Errorf("%q must be host:port", t)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, fmt.Errorf("%q has an invalid port", t)
	}
	if host == "" || strings.ContainsAny(host, "/@ \t\r\n\x00") || len(host) > 253 {
		return "", 0, fmt.Errorf("%q has an invalid host", t)
	}
	return host, n, nil
}

func validPort(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

func validPath(s string) bool {
	return strings.HasPrefix(s, "/") && len(s) <= 256 && !strings.ContainsAny(s, "?#\\ \t\r\n\x00") &&
		!strings.Contains(s, "..") && !strings.Contains(s, "//")
}

func joinProblems(p []string) error {
	switch len(p) {
	case 0:
		return nil
	case 1:
		return errors.New(p[0])
	}
	return errors.New(strings.Join(p, "; "))
}

// Route is one extra endpoint the proxy forwards to the same upstream.
type Route struct {
	// Path is an exact path, or a prefix when it ends in "/" (which then matches only longer paths).
	Path    string   `json:"path"`
	Methods []string `json:"methods"`
	// MaxBodyBytes bounds one request body; bodies are streamed, never buffered.
	MaxBodyBytes int64 `json:"max_body_bytes"`
}

// Route limits.
const (
	MaxRoutes         = 8
	MaxRouteBodyBytes = int64(4) << 30 // 4 GiB
)

var routeMethods = map[string]bool{"GET": true, "HEAD": true, "PUT": true, "POST": true, "DELETE": true}

// Matches reports whether a cleaned request path is this route's.
func (r Route) Matches(p string) bool {
	if strings.HasSuffix(r.Path, "/") {
		return len(p) > len(r.Path) && strings.HasPrefix(p, r.Path)
	}
	return p == r.Path
}

// Allows reports whether the route accepts a method.
func (r Route) Allows(method string) bool {
	for _, m := range r.Methods {
		if m == method {
			return true
		}
	}
	return false
}

func (c *ProxyConfig) validateRoutes(bad func(string, ...any)) {
	if len(c.Routes) > MaxRoutes {
		bad("at most %d routes", MaxRoutes)
	}
	for i, r := range c.Routes {
		if !validPath(r.Path) || r.Path == "/" {
			bad("routes[%d].path %q must start with '/', not be '/', and contain no query, fragment or '..'", i, r.Path)
			continue
		}
		// A route must never reach the MCP endpoint: that would bypass the tool filter and the
		// per-call audit.
		if r.Path == c.Path || r.Matches(c.Path) || strings.HasPrefix(r.Path, c.Path+"/") {
			bad("routes[%d].path %q covers the MCP path %q", i, r.Path, c.Path)
		}
		for j, o := range c.Routes[:i] {
			if o.Path == r.Path {
				bad("routes[%d].path %q repeats routes[%d]", i, r.Path, j)
			}
		}
		if len(r.Methods) == 0 {
			bad("routes[%d].methods must list at least one method", i)
		}
		for _, m := range r.Methods {
			if !routeMethods[m] {
				bad("routes[%d].methods: %q is not one of GET, HEAD, PUT, POST, DELETE", i, m)
			}
		}
		if r.MaxBodyBytes < 0 || r.MaxBodyBytes > MaxRouteBodyBytes {
			bad("routes[%d].max_body_bytes must be 0-%d", i, MaxRouteBodyBytes)
		}
	}
}
