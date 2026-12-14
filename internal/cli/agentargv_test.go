package cli

import (
	"reflect"
	"testing"

	"github.com/middle-systems/kennel/internal/config"
)

func TestAgentArgvAddsMCPConfigForClaudeOnly(t *testing.T) {
	c := config.Default()
	if got := agentArgv(c, []string{"-p", "hi"}); !reflect.DeepEqual(got, []string{"claude", "-p", "hi"}) {
		t.Errorf("no MCP servers: %v", got)
	}
	c.MCP.Servers = []config.MCPServer{{Name: "printer", Remote: "http://10.0.0.1/mcp"}}
	want := []string{"claude", "--mcp-config", "/etc/kennel/mcp/mcp.json", "-p", "hi"}
	if got := agentArgv(c, []string{"-p", "hi"}); !reflect.DeepEqual(got, want) {
		t.Errorf("with MCP servers: got %v, want %v", got, want)
	}
	c.Agent.Command = []string{"bash"}
	if got := agentArgv(c, nil); !reflect.DeepEqual(got, []string{"bash"}) {
		t.Errorf("a non-claude command must be left alone: %v", got)
	}
	c.Agent.Command, c.Agent.Preset = []string{"claude"}, "none"
	if got := agentArgv(c, nil); !reflect.DeepEqual(got, []string{"claude"}) {
		t.Errorf("preset none must be left alone: %v", got)
	}
}
