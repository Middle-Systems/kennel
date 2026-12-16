package prepare

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/middle-systems/kennel/internal/config"
	"github.com/middle-systems/kennel/internal/gen"
)

// MCPServer summarises one declared MCP server for `prepare` and `status` (ADR 0011): what the
// agent dials, and everything the server itself can reach.
type MCPServer struct {
	Name   string   `json:"name"`
	URL    string   `json:"url"`              // what the agent uses
	Mode   string   `json:"mode"`             // "local" or "remote"
	Image  string   `json:"image,omitempty"`  // local
	Remote string   `json:"remote,omitempty"` // remote: the one endpoint kennel's proxy dials
	Reach  []string `json:"reach"`            // local: "name:port -> target", empty means nothing
	Auth   string   `json:"auth,omitempty"`   // "Authorization from secret bridge_token"
	TLS    string   `json:"tls,omitempty"`    // "mutual TLS (client cert bridge_agent_cert), server name printer"
	Routes []string `json:"routes,omitempty"` // "PUT /agent/files/* (up to 150m)"
	Tools  string   `json:"tools"`            // human summary of the tool filter
}

// MCPSummary describes the declared servers in config order.
func MCPSummary(c *config.Config) []MCPServer {
	var out []MCPServer
	for _, s := range c.Servers() {
		m := MCPServer{Name: s.Name, URL: s.URL(), Mode: "local", Image: s.Image, Reach: []string{}, Tools: "all tools"}
		if s.Builtin == config.BrowserName {
			m.Mode, m.Image = "browser", "built by kennel (decisions/0015)"
		}
		if s.IsRemote() {
			m.Mode, m.Image, m.Remote = "remote", "", s.Remote
		}
		for _, e := range s.Egress {
			line := fmt.Sprintf("%s:%d -> %s", e.Name, e.ListenPort(), e.Target)
			if e.Note != "" {
				line += "  (" + e.Note + ")"
			}
			m.Reach = append(m.Reach, line)
		}
		if s.Auth != nil {
			m.Auth = fmt.Sprintf("%s header from secret %s", s.Auth.Header, s.Auth.Secret)
		}
		for _, r := range s.Routes {
			p := r.Path
			if strings.HasSuffix(p, "/") {
				p += "*"
			}
			limit := r.MaxBody
			if limit == "" {
				limit = "4m"
			}
			m.Routes = append(m.Routes, fmt.Sprintf("%s %s (bodies up to %s)", strings.Join(r.Methods, ","), p, limit))
		}
		if t := s.TLS; t != nil {
			parts := []string{}
			if t.ClientCert != "" {
				parts = append(parts, "mutual TLS (client certificate from secret "+t.ClientCert+")")
			}
			if t.CA != "" {
				parts = append(parts, "server verified with CA from secret "+t.CA)
			}
			if t.ServerName != "" {
				parts = append(parts, "as \""+t.ServerName+"\"")
			}
			m.TLS = strings.Join(parts, ", ")
		}
		switch {
		case len(s.Tools.Allow) > 0 && len(s.Tools.Deny) > 0:
			m.Tools = fmt.Sprintf("only %v, never %v", s.Tools.Allow, s.Tools.Deny)
		case len(s.Tools.Allow) > 0:
			m.Tools = fmt.Sprintf("only %v", s.Tools.Allow)
		case len(s.Tools.Deny) > 0:
			m.Tools = fmt.Sprintf("all except %v", s.Tools.Deny)
		}
		out = append(out, m)
	}
	return out
}

// writeMCPState writes each server's proxy/egress configuration and the agent's MCP client file,
// creates the audit directories the MCP containers write to, and removes the configuration of
// servers that are no longer declared (their audit logs are kept).
func (r *Result) writeMCPState(root, stateDir string, cfg *config.Config, uid, gid int) error {
	if err := checkMCPUIDs(cfg, uid); err != nil {
		return err
	}
	r.MCP = MCPSummary(cfg)
	files, err := gen.MCPStateFiles(cfg)
	if err != nil {
		return err
	}
	for _, f := range files {
		abs := filepath.Join(root, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil { //nolint:gosec // read by the MCP containers' (different) user
			return err
		}
		r.record(root, writeIf(abs, f.Content))
	}

	// Stale servers: a directory under state/mcp that is neither declared nor the agent's.
	keep := map[string]bool{}
	for _, s := range cfg.Servers() {
		keep[s.Name] = true
	}
	if len(cfg.Servers()) > 0 {
		keep["agent"] = true
	}
	mcpDir := filepath.Join(stateDir, "mcp")
	entries, err := os.ReadDir(mcpDir)
	if err != nil {
		return nil //nolint:nilerr // no MCP state yet: nothing to clean up
	}
	var removed []string
	for _, e := range entries {
		if keep[e.Name()] {
			continue
		}
		if err := os.RemoveAll(filepath.Join(mcpDir, e.Name())); err != nil {
			r.Warnings = append(r.Warnings, fmt.Sprintf("could not remove stale MCP state %s: %v", e.Name(), err))
			continue
		}
		removed = append(removed, e.Name())
	}
	sort.Strings(removed)
	for _, n := range removed {
		if n == "agent" {
			r.Notes = append(r.Notes, "no MCP servers are declared any more: the agent's MCP client configuration was removed")
			continue
		}
		r.Notes = append(r.Notes, fmt.Sprintf("MCP server %q is no longer declared: its configuration was removed (its audit logs are kept in its Docker volume)", n))
	}
	if len(cfg.Servers()) > 0 && cfg.Agent.Preset != "claude" {
		r.Warnings = append(r.Warnings, fmt.Sprintf("mcp.servers: agent.preset is %q, so kennel does not pass the MCP servers to the agent; point your agent at %s (read-only in the container)", cfg.Agent.Preset, gen.MCPClientFile))
	}
	return nil
}

// checkMCPUIDs refuses an MCP server uid that equals the sandbox user's: the whole point of a
// server uid is that an escape does not land as you.
func checkMCPUIDs(cfg *config.Config, uid int) error {
	for name, id := range cfg.MCPServerIDs() {
		if id[0] == uid {
			return fmt.Errorf("mcp server %q would run as uid %d, which is yours: set a different `user` for it in .kennel/config.yaml", name, uid)
		}
	}
	return nil
}
