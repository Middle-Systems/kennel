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
	if got := agentArgv(c, []string{"-p", "hi"}); !reflect.DeepEqual(got, []string{"claude", "-p", "hi"}) {
		t.Errorf("got %v", got)
	}
}
