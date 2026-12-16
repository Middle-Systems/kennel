package gen

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"

	"github.com/middle-systems/kennel/internal/config"
	"github.com/middle-systems/kennel/internal/mcpgw"
)

// Paths inside containers that the MCP files refer to (ADR 0011).
const (
	// MCPClientDir is where the agent sees its MCP client configuration (read-only).
	MCPClientDir = "/etc/kennel/mcp"
	// MCPClientFile is what `kennel run` passes to Claude Code as --mcp-config.
	MCPClientFile = MCPClientDir + "/mcp.json"
	mcpCAPath     = "/run/secrets/ca.pem" // staged with the secrets; "." keeps it apart from secret names
)

// MCPStateRel is the state subdirectory for MCP files, relative to the project root.
const MCPStateRel = StateDirRel + "/mcp"

// MCPClientDirRel is the state directory mounted into the agent at MCPClientDir.
const MCPClientDirRel = MCPStateRel + "/agent"

// MCPStateFiles renders the per-session MCP files: each server's proxy (and egress) config and the
// agent's MCP client configuration. None holds a secret value, only in-container paths.
func MCPStateFiles(c *config.Config) ([]File, error) {
	if len(c.MCP.Servers) == 0 {
		return nil, nil
	}
	var files []File
	add := func(rel string, v any) error {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return err
		}
		files = append(files, File{Path: rel, Content: append(b, '\n'), Mode: 0o644, Kind: Generated})
		return nil
	}
	type clientEntry struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	}
	client := map[string]clientEntry{}
	for _, s := range c.MCP.Servers {
		p := mcpgw.ProxyConfig{
			Version: mcpgw.Version,
			Name:    s.Name,
			Listen:  ":" + strconv.Itoa(s.ProxyPort()),
			Path:    s.EndpointPath(),
			Tools:   mcpgw.ToolFilter{Allow: s.Tools.Allow, Deny: s.Tools.Deny},
		}
		for _, r := range s.Routes {
			p.Routes = append(p.Routes, mcpgw.Route{Path: r.Path, Methods: r.Methods, MaxBodyBytes: r.RouteMaxBody()})
		}
		if s.IsRemote() {
			p.Upstream = s.Remote
			if s.CAFile != "" {
				p.CAFile = mcpCAPath
			}
			if s.Auth != nil {
				p.Auth = &mcpgw.Auth{Header: s.Auth.Header, Prefix: s.Auth.Prefix, SecretFile: "/run/secrets/" + s.Auth.Secret}
			}
			if t := s.TLS; t != nil {
				// The TLS files are secrets of this server, staged for the proxy like the auth secret.
				if t.CA != "" {
					p.CAFile = "/run/secrets/" + t.CA
				}
				if t.ClientCert != "" {
					p.ClientCert, p.ClientKey = "/run/secrets/"+t.ClientCert, "/run/secrets/"+t.ClientKey
				}
				p.ServerName = t.ServerName
			}
		} else {
			p.Upstream = fmt.Sprintf("http://mcp-%s:%d%s", s.Name, s.Port, s.EndpointPath())
		}
		if err := p.Validate(); err != nil {
			return nil, fmt.Errorf("mcp server %q: internal error: generated proxy config is invalid: %w", s.Name, err)
		}
		dir := MCPStateRel + "/" + s.Name
		if err := add(dir+"/proxy.json", p); err != nil {
			return nil, err
		}
		if len(s.Egress) > 0 {
			e := mcpgw.EgressConfig{Version: mcpgw.Version, Name: s.Name}
			for _, eg := range s.Egress {
				e.Forwards = append(e.Forwards, mcpgw.Forward{Name: eg.Name, Listen: eg.ListenPort(), Target: eg.Target, Note: eg.Note})
			}
			if err := e.Validate(); err != nil {
				return nil, fmt.Errorf("mcp server %q: internal error: generated egress config is invalid: %w", s.Name, err)
			}
			if err := add(dir+"/egress.json", e); err != nil {
				return nil, err
			}
		}
		client[s.Name] = clientEntry{Type: "http", URL: s.URL()}
	}
	// encoding/json sorts map keys, so the client file is deterministic.
	if err := add(MCPClientDirRel+"/mcp.json", map[string]any{"mcpServers": client}); err != nil {
		return nil, err
	}
	sort.SliceStable(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

// MCPServiceMounts is the read-only file mounts for one MCP container.
type MCPServiceMounts struct {
	Service string
	Mounts  []SecretMount
}

// mcpMounts maps each server's secrets (and CA file) into its staging container, mcpsecrets-NAME,
// under /in. Only that container ever mounts your files; it copies them for the reader's uid
// (ADR 0011). sources is keyed "<server>/<secret>" and "<server>/ca_file", with ~ expanded.
func mcpMounts(c *config.Config, sources map[string]string) ([]MCPServiceMounts, error) {
	var out []MCPServiceMounts
	for _, s := range c.MCP.Servers {
		m := MCPServiceMounts{Service: "mcpsecrets-" + s.Name}
		for _, sec := range s.Secrets {
			src, ok := sources[s.Name+"/"+sec.Name]
			if !ok {
				return nil, fmt.Errorf("mcp server %q: secret %q has no resolved source file", s.Name, sec.Name)
			}
			m.Mounts = append(m.Mounts, SecretMount{Source: src, Target: "/in/" + sec.Name})
		}
		if s.CAFile != "" {
			src, ok := sources[s.Name+"/ca_file"]
			if !ok {
				return nil, fmt.Errorf("mcp server %q: ca_file has no resolved source", s.Name)
			}
			m.Mounts = append(m.Mounts, SecretMount{Source: src, Target: "/in/ca.pem"})
		}
		if len(m.Mounts) > 0 {
			sort.Slice(m.Mounts, func(i, j int) bool { return m.Mounts[i].Target < m.Mounts[j].Target })
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Service < out[j].Service })
	return out, nil
}

// Claude Code's managed settings (decisions/0015): the agent may use the declared MCP servers and no
// others, whatever it or the user adds to its own configuration. Mounted read-only; the agent cannot
// change managed settings, which take precedence over every other source.
const (
	// ClaudeManagedDir is where Claude Code reads managed settings on Linux.
	ClaudeManagedDir = "/etc/claude-code"
	// ClaudeManagedRel is the state directory mounted there, relative to the project root.
	ClaudeManagedRel = StateDirRel + "/claude-code"
)

// ClaudeManagedURLs lists the MCP server URLs the agent may use, sorted: exactly the declared ones.
// Never nil: an empty allowlist means "no servers of the user's own", while a missing one would
// mean "any server".
func ClaudeManagedURLs(c *config.Config) []string {
	urls := []string{}
	for _, s := range c.MCP.Servers {
		urls = append(urls, s.URL())
	}
	sort.Strings(urls)
	return urls
}

// ClaudeManagedSettings renders managed-settings.json. Not managed-mcp.json: that takes exclusive
// control of MCP servers and ignores --mcp-config, which is how kennel's servers reach the agent.
func ClaudeManagedSettings(c *config.Config) ([]byte, error) {
	type entry struct {
		ServerURL string `json:"serverUrl"`
	}
	allowed := []entry{}
	for _, u := range ClaudeManagedURLs(c) {
		allowed = append(allowed, entry{ServerURL: u})
	}
	b, err := json.MarshalIndent(struct {
		OnlyManaged bool    `json:"allowManagedMcpServersOnly"`
		Allowed     []entry `json:"allowedMcpServers"`
	}{true, allowed}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
