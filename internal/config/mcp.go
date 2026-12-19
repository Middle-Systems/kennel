package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/middle-systems/kennel/internal/proxy"
)

// HostDockerInternal is Docker's name for the machine running Docker. A remote MCP server on that
// machine can be declared with it instead of a LAN address that differs per person and per DHCP
// lease; kennel gives that server's proxy, and nothing else, the name on every engine.
const HostDockerInternal = "host.docker.internal"

// MCP limits and defaults (ADR 0011).
const (
	MaxMCPServers       = 8
	MaxMCPEgress        = 16
	MaxMCPTools         = 256
	DefaultMCPPath      = "/mcp"
	DefaultMCPProxyPort = 8080 // what the agent dials for a remote server when `port` is not set
	DefaultMCPMemory    = "512m"
	DefaultMCPPids      = 256
)

var (
	// MCP server and egress names become DNS aliases and parts of compose service names.
	mcpNameRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
	mcpToolRe   = regexp.MustCompile(`^[A-Za-z0-9_.:/-]{1,128}$`)
	headerRe    = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)
	reservedMCP = map[string]bool{"agent": true, "gateway": true, "localhost": true, BrowserName: true}
)

// EndpointPath is the path the agent uses: Path (default /mcp) for a local server, the remote
// URL's path for a remote one.
func (s MCPServer) EndpointPath() string {
	if s.IsRemote() {
		if u, err := url.Parse(s.Remote); err == nil && u.Path != "" {
			return u.Path
		}
		return "/"
	}
	if s.Path == "" {
		return DefaultMCPPath
	}
	return s.Path
}

// ProxyPort is the port the agent dials: the image's port for a local server, `port` (default
// 8080) for a remote one.
func (s MCPServer) ProxyPort() int {
	if s.Port == 0 && s.IsRemote() {
		return DefaultMCPProxyPort
	}
	return s.Port
}

// URL is what the agent's MCP client is configured with.
func (s MCPServer) URL() string {
	return "http://" + s.Name + ":" + strconv.Itoa(s.ProxyPort()) + s.EndpointPath()
}

// EffectiveMemory and EffectivePids apply the defaults for the server container.
func (s MCPServer) EffectiveMemory() string {
	if s.Memory == "" {
		return DefaultMCPMemory
	}
	return s.Memory
}

// EffectivePids is the server container's process limit.
func (s MCPServer) EffectivePids() int {
	if s.PidsLimit == 0 {
		return DefaultMCPPids
	}
	return s.PidsLimit
}

// ListenPort is the port the server dials for this egress entry (and the forwarder listens on).
func (e MCPEgress) ListenPort() int {
	if e.Port != 0 {
		return e.Port
	}
	if _, p, err := splitTarget(e.Target); err == nil {
		return p
	}
	return 0
}

// MCPNames lists the declared server names, in config order.
func (c *Config) MCPNames() []string {
	out := make([]string, 0, len(c.MCP.Servers))
	for _, s := range c.MCP.Servers {
		out = append(out, s.Name)
	}
	return out
}

// validateMCP appends problems with the mcp block.
func (c *Config) validateMCP(bad func(key, format string, args ...any)) {
	if len(c.MCP.Servers) > MaxMCPServers {
		bad("mcp.servers", "at most %d servers", MaxMCPServers)
	}
	seen := map[string]bool{}
	for i, s := range c.MCP.Servers {
		key := fmt.Sprintf("mcp.servers[%d]", i)
		switch {
		case !mcpNameRe.MatchString(s.Name):
			bad(key+".name", "%q must be 1-31 lowercase letters, digits or '-', starting with a letter", s.Name)
		case reservedMCP[s.Name]:
			bad(key+".name", "%q is reserved", s.Name)
		case seen[s.Name]:
			bad(key+".name", "%q is declared twice", s.Name)
		}
		seen[s.Name] = true
		if s.Port != 0 && (s.Port < 1 || s.Port > 65535) {
			bad(key+".port", "%d must be 1-65535", s.Port)
		}
		if s.Port == GatewayAdminPort {
			bad(key+".port", "%d is kennel's admin port", s.Port)
		}
		switch {
		case s.Image != "" && s.Remote != "":
			bad(key, "set either image (a server kennel runs) or remote (one that already runs elsewhere), not both")
		case s.Image == "" && s.Remote == "":
			bad(key, "needs image (a server kennel runs) or remote (one that already runs elsewhere)")
		case s.IsRemote():
			c.validateMCPRemote(key, s, bad)
		default:
			c.validateMCPLocal(key, s, bad)
		}
		c.validateMCPSecrets(key, s, bad)
		c.validateMCPRoutes(key, s, bad)
		if n := len(s.Tools.Allow) + len(s.Tools.Deny); n > MaxMCPTools {
			bad(key+".tools", "at most %d tool names", MaxMCPTools)
		}
		for _, t := range append(append([]string(nil), s.Tools.Allow...), s.Tools.Deny...) {
			if !mcpToolRe.MatchString(t) {
				bad(key+".tools", "%q is not a valid tool name", t)
			}
		}
	}
	// Each server gets its own uid, so one compromised server cannot read another's files.
	byUID := map[int]string{}
	ids := c.MCPServerIDs()
	for _, s := range c.MCP.Servers {
		id, ok := ids[s.Name]
		if !ok {
			continue
		}
		if other, dup := byUID[id[0]]; dup {
			bad("mcp.servers", "%q and %q would run as the same uid %d; give each its own `user`", other, s.Name, id[0])
		}
		byUID[id[0]] = s.Name
	}
}

func (c *Config) validateMCPLocal(key string, s MCPServer, bad func(key, format string, args ...any)) {
	switch {
	case !imageRe.MatchString(s.Image):
		bad(key+".image", "%q is not a valid image reference", s.Image)
	case !digestInRef.MatchString(s.Image):
		bad(key+".image", "%q must be pinned by digest (repo:tag@sha256:...)", s.Image)
	}
	if s.Port == 0 {
		bad(key+".port", "is required: the port the server listens on inside its container")
	}
	if s.Path != "" && !validURLPath(s.Path) {
		bad(key+".path", "%q must start with '/' and contain no query, fragment, spaces or '..'", s.Path)
	}
	if s.CAFile != "" || s.Auth != nil || s.TLS != nil {
		bad(key, "ca_file, auth and tls apply to remote servers only (a local server gets its secrets as files)")
	}
	if s.Memory != "" {
		checkMemFn(bad, key+".memory", s.Memory, 32<<20)
	}
	if s.User != "" {
		if _, _, err := ParseMCPUser(s.User); err != nil {
			bad(key+".user", "%v", err)
		}
	}
	if s.PidsLimit != 0 && (s.PidsLimit < 16 || s.PidsLimit > 10000) {
		bad(key+".pids_limit", "must be 16-10000 (got %d)", s.PidsLimit)
	}
	for k, v := range s.Env {
		switch {
		case !envNameRe.MatchString(k):
			bad(key+".env", "%q is not a valid variable name", k)
		case reservedEnv(k):
			bad(key+".env", "%q is reserved (proxy, loader, search-path and kennel variables cannot be set)", k)
		case strings.ContainsAny(v, "\x00\n\r"):
			bad(key+".env", "value of %q contains control characters", k)
		}
	}
	if len(s.Egress) > MaxMCPEgress {
		bad(key+".egress", "at most %d entries", MaxMCPEgress)
	}
	names, ports := map[string]bool{}, map[int]bool{}
	for j, e := range s.Egress {
		ek := fmt.Sprintf("%s.egress[%d]", key, j)
		switch {
		case !mcpNameRe.MatchString(e.Name):
			bad(ek+".name", "%q must be 1-31 lowercase letters, digits or '-', starting with a letter", e.Name)
		case names[e.Name]:
			bad(ek+".name", "%q is declared twice", e.Name)
		case e.Name == "mcp-"+s.Name || e.Name == s.Name || reservedMCP[e.Name]:
			bad(ek+".name", "%q clashes with a name kennel uses", e.Name)
		}
		names[e.Name] = true
		host, _, err := splitTarget(e.Target)
		if err != nil {
			bad(ek+".target", "%v", err)
			continue
		}
		if reason := hardBlocked(host); reason != "" {
			bad(ek+".target", "%q is a %s address, which is never reachable", e.Target, reason)
		}
		if e.Port != 0 && (e.Port < 1 || e.Port > 65535) {
			bad(ek+".port", "%d must be 1-65535", e.Port)
		}
		lp := e.ListenPort()
		if ports[lp] {
			bad(ek+".port", "%d is used by another egress entry of this server; set a different port", lp)
		}
		ports[lp] = true
		if len(e.Note) > 200 || strings.ContainsAny(e.Note, "\x00\n\r") {
			bad(ek+".note", "must be at most 200 characters with no control characters")
		}
	}
}

func (c *Config) validateMCPRemote(key string, s MCPServer, bad func(key, format string, args ...any)) {
	if s.Path != "" || len(s.Env) > 0 || len(s.Egress) > 0 || s.Memory != "" || s.PidsLimit != 0 || s.User != "" {
		bad(key, "path, env, egress, memory, pids_limit and user apply to local servers only (a remote server's path is part of remote)")
	}
	u, err := url.Parse(s.Remote)
	switch {
	case err != nil:
		bad(key+".remote", "%q: %v", s.Remote, err)
		return
	case u.Scheme != "http" && u.Scheme != "https":
		bad(key+".remote", "%q must be http:// or https://", s.Remote)
		return
	case u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "":
		bad(key+".remote", "%q must be scheme://host[:port]/path with no credentials, query or fragment", s.Remote)
		return
	case u.Path != "" && !validURLPath(u.Path):
		bad(key+".remote", "path %q must contain no spaces or '..'", u.Path)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			bad(key+".remote", "%q has an invalid port", s.Remote)
		}
	}
	if reason := hardBlocked(u.Hostname()); reason != "" {
		bad(key+".remote", "%q is a %s address, which is never reachable", u.Hostname(), reason)
	}
	tlsCA := s.TLS != nil && s.TLS.CA != ""
	switch {
	case u.Scheme == "https" && s.CAFile == "" && !tlsCA:
		bad(key+".tls.ca", "is required for an https remote (or ca_file): kennel's image carries no CA bundle")
	case s.CAFile != "" && tlsCA:
		bad(key+".tls.ca", "set tls.ca or ca_file, not both")
	case u.Scheme == "http" && (s.CAFile != "" || s.TLS != nil):
		bad(key+".tls", "ca_file and tls apply to an https remote only")
	}
	// Secrets a remote server may declare: the auth header's and the TLS files.
	used := map[string]bool{}
	if t := s.TLS; t != nil {
		if (t.ClientCert == "") != (t.ClientKey == "") {
			bad(key+".tls", "client_cert and client_key go together")
		}
		for _, f := range []struct{ field, name string }{{"ca", t.CA}, {"client_cert", t.ClientCert}, {"client_key", t.ClientKey}} {
			if f.name == "" {
				continue
			}
			used[f.name] = true
			if !hasSecret(s, f.name) {
				bad(key+".tls."+f.field, "%q is not one of this server's secrets", f.name)
			}
		}
		if t.ServerName != "" && !hostnameRe.MatchString(t.ServerName) {
			bad(key+".tls.server_name", "%q is not a valid host name", t.ServerName)
		}
	}
	if s.CAFile != "" && !hostAbsPath(s.CAFile) {
		bad(key+".ca_file", "%q must be absolute or start with ~/", s.CAFile)
	}
	if a := s.Auth; a != nil {
		if !headerRe.MatchString(a.Header) {
			bad(key+".auth.header", "%q is not a valid header name", a.Header)
		}
		if len(a.Prefix) > 64 || strings.ContainsAny(a.Prefix, "\x00\n\r") {
			bad(key+".auth.prefix", "must be at most 64 characters with no control characters")
		}
		used[a.Secret] = true
		if !hasSecret(s, a.Secret) {
			bad(key+".auth.secret", "%q is not one of this server's secrets", a.Secret)
		}
	}
	for j, sec := range s.Secrets {
		if !used[sec.Name] {
			bad(fmt.Sprintf("%s.secrets[%d]", key, j), "%q is unused: a remote server's secrets are only for auth and tls", sec.Name)
		}
		if sec.PathEnv != "" {
			bad(fmt.Sprintf("%s.secrets[%d].path_env", key, j), "applies to local servers only")
		}
	}
}

func (c *Config) validateMCPSecrets(key string, s MCPServer, bad func(key, format string, args ...any)) {
	seen, seenEnv := map[string]bool{}, map[string]bool{}
	for j, sec := range s.Secrets {
		sk := fmt.Sprintf("%s.secrets[%d]", key, j)
		switch {
		case !secretRe.MatchString(sec.Name):
			bad(sk+".name", "%q must be lowercase letters, digits and '_', starting with a letter", sec.Name)
		case seen[sec.Name]:
			bad(sk+".name", "%q is declared twice", sec.Name)
		}
		seen[sec.Name] = true
		if !hostAbsPath(sec.SourceFile) {
			bad(sk+".source_file", "%q must be absolute or start with ~/ (a path inside the repository would put a secret in version control)", sec.SourceFile)
		}
		if sec.PathEnv != "" {
			switch {
			case !envNameRe.MatchString(sec.PathEnv):
				bad(sk+".path_env", "%q is not a valid variable name", sec.PathEnv)
			case seenEnv[sec.PathEnv]:
				bad(sk+".path_env", "%q is set by two secrets", sec.PathEnv)
			}
			if _, clash := s.Env[sec.PathEnv]; clash {
				bad(sk+".path_env", "%q is also set in env", sec.PathEnv)
			}
			seenEnv[sec.PathEnv] = true
		}
	}
}

// mcpRelaxations lists what the mcp block does that weakens the sandbox (ADR 0003, 0011).
func (c *Config) mcpRelaxations() []string {
	var out []string
	for _, s := range c.MCP.Servers {
		if s.IsRemote() && s.Auth != nil && strings.HasPrefix(s.Remote, "http://") {
			out = append(out, fmt.Sprintf("mcp.servers[%s]: the %s secret is sent to %s over plain HTTP, readable by anything on that network", s.Name, s.Auth.Secret, s.Remote))
		}
		for _, e := range s.Egress {
			host, _, err := splitTarget(e.Target)
			if err != nil {
				continue
			}
			if a, err := netip.ParseAddr(host); err != nil || proxy.Classify(a).Class == proxy.ClassPublic {
				out = append(out, fmt.Sprintf("mcp.servers[%s].egress[%s]: the server can reach %s, which may be on the internet (not checked by the gateway's policy)", s.Name, e.Name, e.Target))
			}
		}
	}
	return out
}

// splitTarget parses "host:port" (IPv6 literals in brackets).
func splitTarget(t string) (string, int, error) {
	host, port, err := net.SplitHostPort(t)
	if err != nil {
		return "", 0, fmt.Errorf("%q must be host:port", t)
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", 0, fmt.Errorf("%q has an invalid port", t)
	}
	if host == "" || len(host) > 253 || strings.ContainsAny(host, "/@ \t\r\n\x00") {
		return "", 0, fmt.Errorf("%q has an invalid host", t)
	}
	return host, n, nil
}

// hardBlocked returns the guard's reason when host is an IP literal no rule can ever reach
// (loopback, metadata, multicast, reserved...). Names are checked at connect time instead.
func hardBlocked(host string) string {
	a, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	if v := proxy.Classify(a); v.Class == proxy.ClassHard {
		return v.Reason
	}
	return ""
}

func validURLPath(s string) bool {
	return strings.HasPrefix(s, "/") && len(s) <= 256 && !strings.ContainsAny(s, "?#\\ \t\r\n\x00") &&
		!strings.Contains(s, "..") && !strings.Contains(s, "//")
}

func hostAbsPath(s string) bool {
	if strings.ContainsAny(s, "\x00\n\r") {
		return false
	}
	return strings.HasPrefix(s, "~/") || path.IsAbs(filepath.ToSlash(s)) || isWindowsAbs(s)
}

func checkMemFn(bad func(key, format string, args ...any), key, v string, minBytes int64) {
	var p []string
	checkMem(&p, key, v, minBytes)
	for _, msg := range p {
		bad(key, "%s", strings.TrimPrefix(msg, key+": "))
	}
}

// Reserved uids (ADR 0011). kennel's own containers run as KennelUID; MCP servers get
// MCPUIDBase+1, +2, ... in name order unless `user` is set.
const (
	KennelUID  = 65532
	MCPUIDBase = 61000
)

// ParseMCPUser parses "uid" or "uid:gid" (gid defaults to uid). Both must be numeric and positive:
// a name would be resolved by the image's /etc/passwd, which the image controls.
func ParseMCPUser(s string) (uid, gid int, err error) {
	u, g, hasGID := strings.Cut(s, ":")
	uid, err = strconv.Atoi(u)
	if err != nil {
		return 0, 0, fmt.Errorf("%q: uid must be a number", s)
	}
	gid = uid
	if hasGID {
		if gid, err = strconv.Atoi(g); err != nil {
			return 0, 0, fmt.Errorf("%q: gid must be a number", s)
		}
	}
	if uid <= 0 || gid <= 0 || uid > 1<<31-2 || gid > 1<<31-2 {
		return 0, 0, fmt.Errorf("%q: uid and gid must be positive (never root)", s)
	}
	if uid == KennelUID {
		return 0, 0, fmt.Errorf("%q: uid %d is reserved for kennel's own containers", s, KennelUID)
	}
	return uid, gid, nil
}

// MCPServerIDs returns each local server's effective uid and gid: its `user`, or MCPUIDBase plus
// its position in name order. Remote servers have no container of their own and are omitted.
func (c *Config) MCPServerIDs() map[string][2]int {
	var names []string
	for _, s := range c.MCP.Servers {
		if !s.IsRemote() {
			names = append(names, s.Name)
		}
	}
	sort.Strings(names)
	out := map[string][2]int{}
	for i, n := range names {
		for _, s := range c.MCP.Servers {
			if s.Name != n {
				continue
			}
			uid, gid := MCPUIDBase+i+1, MCPUIDBase+i+1
			if s.User != "" {
				if u, g, err := ParseMCPUser(s.User); err == nil {
					uid, gid = u, g
				}
			}
			out[n] = [2]int{uid, gid}
		}
	}
	if c.Browser != nil {
		out[BrowserName] = [2]int{BrowserUID, BrowserUID}
	}
	return out
}

// hostnameRe is a DNS name (labels of letters, digits and hyphens).
var hostnameRe = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func hasSecret(s MCPServer, name string) bool {
	for _, sec := range s.Secrets {
		if sec.Name == name {
			return true
		}
	}
	return false
}

// MaxMCPRoutes bounds a server's routes; MaxMCPRouteBody bounds one route's request body.
const (
	MaxMCPRoutes    = 8
	MaxMCPRouteBody = int64(4) << 30
)

var mcpRouteMethods = map[string]bool{"GET": true, "HEAD": true, "PUT": true, "POST": true, "DELETE": true}

// RouteMaxBody is a route's body limit in bytes (0: the proxy's default).
func (r MCPRoute) RouteMaxBody() int64 {
	if r.MaxBody == "" {
		return 0
	}
	n, _ := ParseMemory(r.MaxBody)
	return n
}

func (c *Config) validateMCPRoutes(key string, s MCPServer, bad func(key, format string, args ...any)) {
	if len(s.Routes) > MaxMCPRoutes {
		bad(key+".routes", "at most %d routes", MaxMCPRoutes)
	}
	endpoint := s.EndpointPath()
	seen := map[string]bool{}
	for j, r := range s.Routes {
		rk := fmt.Sprintf("%s.routes[%d]", key, j)
		switch {
		case !validURLPath(r.Path) || r.Path == "/":
			bad(rk+".path", "%q must start with '/', not be '/', and contain no query, fragment, spaces or '..' (end it with '/' for a prefix)", r.Path)
		case r.Path == endpoint || strings.HasPrefix(endpoint, r.Path) && strings.HasSuffix(r.Path, "/") || strings.HasPrefix(r.Path, endpoint+"/"):
			// A route must never reach the MCP endpoint: that would bypass the tool filter.
			bad(rk+".path", "%q covers the MCP path %q", r.Path, endpoint)
		case seen[r.Path]:
			bad(rk+".path", "%q is declared twice", r.Path)
		}
		seen[r.Path] = true
		if len(r.Methods) == 0 {
			bad(rk+".methods", "must list at least one method")
		}
		for _, m := range r.Methods {
			if !mcpRouteMethods[m] {
				bad(rk+".methods", "%q is not one of GET, HEAD, PUT, POST, DELETE (uppercase)", m)
			}
		}
		if r.MaxBody != "" {
			n, err := ParseMemory(r.MaxBody)
			switch {
			case err != nil:
				bad(rk+".max_body", "%v", err)
			case n > MaxMCPRouteBody:
				bad(rk+".max_body", "%s is above the limit of 4g", r.MaxBody)
			}
		}
	}
}
