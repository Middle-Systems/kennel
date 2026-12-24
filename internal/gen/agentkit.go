package gen

import (
	"fmt"
	"strings"
)

// KitFile is one file kennel bakes into the agent image (decisions/0013): root-owned, so the agent
// cannot change what reports to the user or what starts Claude Code.
type KitFile struct {
	ID      string // heredoc delimiter suffix
	Path    string // in the image
	Mode    string // e.g. "0755"
	Content string // ends with a newline
}

// HeredocEnd is the line that ends a kit file's heredoc in the Dockerfile.
func (k KitFile) HeredocEnd() string { return "KENNEL_EOF_" + k.ID }

// ClaudeWrapper is where the image's `claude` wrapper lives; `kennel run` starts it by this path.
const ClaudeWrapper = "/usr/local/bin/claude"

// agentKit lists the files for this configuration: kennel-status always (any agent can use it in a
// prompt), Claude Code's wrapper, settings and plugin only with the claude preset.
func agentKit(claude bool) ([]KitFile, error) {
	type spec struct{ id, src, path, mode string }
	specs := []spec{{"STATUS", "kennel-status.sh", "/usr/local/bin/kennel-status", "0755"}}
	if claude {
		specs = append(specs,
			spec{"CLAUDE", "claude-wrapper.sh", ClaudeWrapper, "0755"},
			spec{"SETTINGS", "settings.json", "/etc/kennel/claude/settings.json", "0644"},
			spec{"PLUGIN", "plugin.json", "/etc/kennel/claude/plugin/.claude-plugin/plugin.json", "0644"},
			spec{"HOOKS", "hooks.json", "/etc/kennel/claude/plugin/hooks/hooks.json", "0644"},
		)
	}
	var out []KitFile
	for _, s := range specs {
		b, err := templatesFS.ReadFile("templates/agentkit/" + s.src)
		if err != nil {
			return nil, err
		}
		k := KitFile{ID: s.id, Path: s.path, Mode: s.mode, Content: string(b)}
		if !strings.HasSuffix(k.Content, "\n") {
			k.Content += "\n"
		}
		if strings.Contains(k.Content, k.HeredocEnd()) {
			return nil, fmt.Errorf("gen: kit file %s contains its own heredoc delimiter", s.src)
		}
		out = append(out, k)
	}
	return out, nil
}
