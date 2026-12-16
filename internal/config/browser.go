package config

import (
	"fmt"
	"sort"
)

// Browser is the browser capability (decisions/0015): a kennel-built Chromium with Playwright MCP
// that the agent drives through kennel's MCP proxy, and that reaches the listed ports of the agent's
// own container and nothing else: no internet, no host, no other container.
type Browser struct {
	// Ports are the agent's ports the browser may open, as http://localhost:<port>.
	Ports []int `yaml:"ports" json:"ports"`
	// Tools restricts the browser's MCP tools further, like an MCP server's (BrowserDeniedTools
	// are denied whatever this says).
	Tools MCPTools `yaml:"tools,omitempty" json:"tools"`
	// Memory bounds the browser container (default 2g: Chromium with software WebGL).
	Memory string `yaml:"memory,omitempty" json:"memory"`
}

// Browser constants. The browser is an MCP server kennel declares itself, named BrowserName.
const (
	BrowserName          = "browser"
	BrowserPort          = 8931
	MaxBrowserPorts      = 8
	DefaultBrowserMemory = "2g"
	DefaultBrowserPids   = 512
	// BrowserUID is the uid the browser runs as: the base of the MCP range, which no declared server
	// gets (they start at MCPUIDBase+1), so adding the browser never renumbers them.
	BrowserUID = MCPUIDBase
)

// BrowserDeniedTools are never offered to the agent. browser_run_code_unsafe runs arbitrary code in
// the Playwright MCP server's own process: it could reach no further than the browser's isolated
// container, but it is far more than driving a browser (browser_evaluate stays, for page checks).
var BrowserDeniedTools = []string{"browser_run_code_unsafe"}

// BrowserForwardName is the name the browser's relay dials for an agent port.
func BrowserForwardName(port int) string { return fmt.Sprintf("preview-%d", port) }

// Servers is every MCP server the agent gets: the declared ones, then the browser if enabled. Code
// that generates, prepares or verifies servers uses this; validation of what the user wrote uses
// MCP.Servers.
func (c *Config) Servers() []MCPServer {
	if c.Browser == nil {
		return c.MCP.Servers
	}
	return append(append([]MCPServer(nil), c.MCP.Servers...), c.browserServer())
}

func (c *Config) browserServer() MCPServer {
	b := c.Browser
	s := MCPServer{Name: BrowserName, Port: BrowserPort, Memory: b.Memory, PidsLimit: DefaultBrowserPids, Builtin: BrowserName}
	if s.Memory == "" {
		s.Memory = DefaultBrowserMemory
	}
	ports := append([]int(nil), b.Ports...)
	sort.Ints(ports)
	for _, p := range ports {
		s.Egress = append(s.Egress, MCPEgress{Name: BrowserForwardName(p), Target: fmt.Sprintf("agent:%d", p),
			Note: "the agent's own port, opened by the browser as http://localhost:" + fmt.Sprint(p)})
	}
	s.Tools.Allow = append([]string(nil), b.Tools.Allow...)
	s.Tools.Deny = append(append([]string(nil), BrowserDeniedTools...), b.Tools.Deny...)
	return s
}

func (c *Config) validateBrowser(bad func(key, format string, args ...any)) {
	b := c.Browser
	if b == nil {
		return
	}
	if len(b.Ports) == 0 || len(b.Ports) > MaxBrowserPorts {
		bad("browser.ports", "list 1-%d of the agent's ports the browser may open (e.g. [5173])", MaxBrowserPorts)
	}
	seen := map[int]bool{}
	for _, p := range b.Ports {
		switch {
		case p < 1 || p > 65535:
			bad("browser.ports", "%d must be 1-65535", p)
		case p == BrowserPort:
			bad("browser.ports", "%d is the browser's own MCP port", p)
		case seen[p]:
			bad("browser.ports", "%d is listed twice", p)
		}
		seen[p] = true
	}
	if n := len(b.Tools.Allow) + len(b.Tools.Deny); n > MaxMCPTools {
		bad("browser.tools", "at most %d tool names", MaxMCPTools)
	}
	for _, t := range append(append([]string(nil), b.Tools.Allow...), b.Tools.Deny...) {
		if !mcpToolRe.MatchString(t) {
			bad("browser.tools", "%q is not a valid tool name", t)
		}
	}
	if b.Memory != "" {
		checkMemFn(bad, "browser.memory", b.Memory, 256<<20)
	}
	for i, s := range c.MCP.Servers {
		if s.User == "" {
			continue
		}
		if uid, _, err := ParseMCPUser(s.User); err == nil && uid == BrowserUID {
			bad(fmt.Sprintf("mcp.servers[%d].user", i), "%d is the browser's uid", uid)
		}
	}
}
