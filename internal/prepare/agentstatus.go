package prepare

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/middle-systems/kennel/internal/config"
	"github.com/middle-systems/kennel/internal/gen"
	"github.com/middle-systems/kennel/internal/version"
)

// AgentStatusRel holds status.json, mounted read-only at /etc/kennel/status in the agent.
const AgentStatusRel = gen.StateDirRel + "/agent"

// agentStatus is what kennel-status reads inside the sandbox (decisions/0013). It holds identities
// and guidance, never a secret.
type agentStatus struct {
	Version int `json:"version"`
	// Kennel is the build of the kennel that last prepared the sandbox; AgentImage identifies the
	// agent image definition (the generated Dockerfile). A started container records both; when
	// they differ from these, a restart is due.
	Kennel     string `json:"kennel"`
	AgentImage string `json:"agent_image"`
	// Context is what the agent is told at the start of a session.
	Context string `json:"context"`
	// Addons are what kennel adds to the agent (its MCP servers, the browser), for the status line.
	Addons []agentAddon `json:"addons"`
	// Weakened lists every active relaxation (ADR 0003), the same lines `kennel up` prints; the
	// status line and the session-start notice show them to the user inside the agent.
	Weakened []string `json:"weakened"`
}

type agentAddon struct {
	Name string `json:"name"`
	Kind string `json:"kind"` // "mcp" or "browser"
}

// agentImageID identifies the agent image definition: a short hash of the generated Dockerfile.
func agentImageID(root string, cfg *config.Config) string {
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(gen.LayoutFor(cfg).Dir), "Dockerfile")) //nolint:gosec // project-relative
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])[:16]
}

// RefreshAgentStatus rewrites status.json, so a running sandbox learns at once that it is out of
// date (`kennel init` calls it after regenerating the Dockerfile). It returns the identities written.
// weakened is the current list of relaxations; nil keeps the list already there (init does not
// compute it; the next prepare does).
func RefreshAgentStatus(root string, cfg *config.Config, weakened []string) (kennelBuild, agentImage string, err error) {
	st := agentStatus{Version: 1, Kennel: version.Get().ID(), AgentImage: agentImageID(root, cfg), Context: agentContext(cfg),
		Addons: []agentAddon{}, Weakened: weakened}
	for _, s := range cfg.Servers() {
		kind := "mcp"
		if s.Builtin == config.BrowserName {
			kind = "browser"
		}
		st.Addons = append(st.Addons, agentAddon{Name: s.Name, Kind: kind})
	}
	dir := filepath.Join(root, filepath.FromSlash(AgentStatusRel))
	if st.Weakened == nil {
		var prev agentStatus
		if b, err := os.ReadFile(filepath.Join(dir, "status.json")); err == nil && json.Unmarshal(b, &prev) == nil { //nolint:gosec // project state
			st.Weakened = prev.Weakened
		}
		if st.Weakened == nil {
			st.Weakened = []string{}
		}
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return "", "", err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // read by the agent's (different) user
		return "", "", err
	}
	if w := writeIf(filepath.Join(dir, "status.json"), append(b, '\n')); w.err != nil {
		return "", "", w.err
	}
	return st.Kennel, st.AgentImage, nil
}

// agentContext is the session-start briefing for the agent: where it runs and what that means for
// what it is about to do. Short on purpose: it is added to every session's context.
func agentContext(cfg *config.Config) string {
	var b strings.Builder
	b.WriteString("You are running inside kennel, a sandbox for coding agents.\n")
	b.WriteString("- Network: only allowlisted hosts are reachable, through kennel's gateway proxy. A request refused with HTTP 403 and an X-Kennel-Reason header is the policy working, not a bug to work around.\n")
	b.WriteString("- Do not try to widen the sandbox, and do not ask the user to: no allowlist entries, MCP servers, .mcp.json or settings changes, system packages, or tools that download browsers or binaries at run time. Each one weakens it for every later session. If a task cannot be done with what is here, stop and tell the user what you were doing and what was missing; they decide on their own machine.\n")
	b.WriteString("- The user's machine, its local services and the local network are unreachable by design.\n")
	b.WriteString("- Git: commit your work; do not push. The user pushes from their own machine with their own credentials, so none are in this sandbox: do not ask for a token, add a remote or set up credentials to push (decisions/0016).\n")
	if cfg.Workspace.Mode == "volume" {
		b.WriteString("- You work on your own copy of the repository. The user brings your work back with `kennel fetch`, which takes commits only: commit what should leave the sandbox.\n")
	} else {
		fmt.Fprintf(&b, "- Read-only by design (writes fail): %s.\n", strings.Join(cfg.ProtectedSet(), ", "))
	}
	for _, s := range cfg.Servers() {
		if s.Builtin == config.BrowserName {
			var urls []string
			for _, e := range s.Egress {
				urls = append(urls, "http://localhost:"+strings.TrimPrefix(e.Target, "agent:"))
			}
			fmt.Fprintf(&b, "- A browser (Chromium; WebGL works, by software rendering) is the MCP server %q at %s: screenshots, clicks, page checks. It opens %s, which are your own dev servers in this container (they must listen on all interfaces, e.g. `vite --host`), and reaches nothing else: no internet, no host. Use it rather than installing a browser.\n", s.Name, s.URL(), strings.Join(urls, ", "))
			continue
		}
		fmt.Fprintf(&b, "- MCP server %q at %s, through kennel's proxy (calls are audited", s.Name, s.URL())
		if len(s.Tools.Allow) > 0 || len(s.Tools.Deny) > 0 {
			b.WriteString("; some tools are blocked by policy")
		}
		b.WriteString(")")
		for _, r := range s.Routes {
			p := r.Path
			if strings.HasSuffix(p, "/") {
				p += "<name>"
			}
			fmt.Fprintf(&b, "; it also accepts %s http://%s:%d%s for data too large for a tool call (e.g. curl -T)", strings.Join(r.Methods, "/"), s.Name, s.ProxyPort(), p)
		}
		b.WriteString(".\n")
	}
	b.WriteString("- `kennel-status` shows whether the sandbox needs a restart.")
	return b.String()
}
