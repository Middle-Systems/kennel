package cli

import (
	"reflect"
	"testing"

	"github.com/middle-systems/kennel/internal/config"
)

// kennel run passes agent.command and the user's arguments, nothing else: kennel's MCP servers,
// status line and session context come from the `claude` wrapper in the image (decisions/0013), so
// they also apply when Claude Code is started some other way.
func TestAgentArgvIsCommandPlusArguments(t *testing.T) {
	c := config.Default()
	c.MCP.Servers = []config.MCPServer{{Name: "printer", Remote: "http://10.0.0.1/mcp"}}
	if got := agentArgv(c, []string{"-p", "hi"}); !reflect.DeepEqual(got, []string{"/usr/local/bin/claude", "-p", "hi"}) {
		t.Errorf("got %v", got)
	}
	// Bring-your-own agents and other commands are left as they are.
	c.Agent.Preset, c.Agent.Command = "none", []string{"claude"}
	if got := agentArgv(c, nil); !reflect.DeepEqual(got, []string{"claude"}) {
		t.Errorf("preset none: %v", got)
	}
	c.Agent.Preset, c.Agent.Command = "claude", []string{"bash"}
	if got := agentArgv(c, nil); !reflect.DeepEqual(got, []string{"bash"}) {
		t.Errorf("other command: %v", got)
	}
}
