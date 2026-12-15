//go:build !windows

package gen

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The kit is written into the Dockerfile as quoted heredocs. Without a backslash in it, how the
// Dockerfile frontend treats escapes inside a heredoc cannot change what lands in the image.
func TestAgentKitIsHeredocSafe(t *testing.T) {
	kit, err := agentKit(true)
	if err != nil {
		t.Fatal(err)
	}
	if len(kit) != 5 {
		t.Fatalf("want 5 kit files with claude, got %d", len(kit))
	}
	for _, k := range kit {
		if strings.Contains(k.Content, `\`) {
			t.Errorf("%s contains a backslash", k.Path)
		}
		if strings.HasSuffix(k.Path, ".json") && !json.Valid([]byte(k.Content)) {
			t.Errorf("%s is not valid JSON", k.Path)
		}
	}
	if kit, _ := agentKit(false); len(kit) != 1 || kit[0].Path != "/usr/local/bin/kennel-status" {
		t.Errorf("without claude only kennel-status is installed: %+v", kit)
	}
}

type kitEnv struct {
	dir, status, mcp, home string
}

func newKitEnv(t *testing.T) kitEnv {
	t.Helper()
	for _, tool := range []string{"sh", "jq", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
	d := t.TempDir()
	e := kitEnv{dir: d, status: filepath.Join(d, "status.json"), mcp: filepath.Join(d, "mcp.json"), home: filepath.Join(d, "home")}
	kit, err := agentKit(true)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range kit {
		if err := os.WriteFile(filepath.Join(d, filepath.Base(k.Path)), []byte(k.Content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.MkdirAll(e.home, 0o755)
	write(t, e.status, `{"version":1,"kennel":"abc1234","agent_image":"img1","context":"You are running inside kennel."}`)
	write(t, e.mcp, `{"mcpServers":{"printer":{"type":"http","url":"http://printer:8080/mcp"}}}`)
	return e
}

func write(t *testing.T, p, s string) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// run runs kennel-status with the given arguments, stdin and started-with identities.
func (e kitEnv) run(t *testing.T, startedKennel, startedImage, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("sh", append([]string{filepath.Join(e.dir, "kennel-status")}, args...)...)
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + e.home, "KENNEL_STATUS_FILE=" + e.status, "KENNEL_MCP_FILE=" + e.mcp,
		"KENNEL_SESSION_DIR=" + filepath.Join(e.dir, "sessions"), "KENNEL_STARTED_KENNEL=" + startedKennel, "KENNEL_STARTED_IMAGE=" + startedImage}
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("kennel-status %v: %v\n%s", args, err, out)
	}
	return string(out)
}

const statusInput = `{"session_id":"s1","model":{"display_name":"Opus"},"context_window":{"used_percentage":42.6},"workspace":{"project_dir":"/nonexistent"}}`

func TestKennelStatusNotices(t *testing.T) {
	e := newKitEnv(t)
	if out := e.run(t, "abc1234", "img1", ""); out != "" {
		t.Errorf("up to date: want no notice, got %q", out)
	}
	if out := e.run(t, "old0000", "img1", ""); !strings.Contains(out, "kennel was updated") || !strings.Contains(out, "kennel up") {
		t.Errorf("kennel changed: %q", out)
	}
	if out := e.run(t, "abc1234", "img0", ""); !strings.Contains(out, "agent image changed") {
		t.Errorf("image changed: %q", out)
	}
	if out := e.run(t, "", "", ""); out != "" {
		t.Errorf("a container that recorded nothing must not claim a restart: %q", out)
	}
}

func TestKennelStatusLine(t *testing.T) {
	e := newKitEnv(t)
	if out := e.run(t, "abc1234", "img1", statusInput, "--statusline"); out != "Opus  ctx ████░░░░░░ 42%\n" {
		t.Errorf("default line: %q", out)
	}
	if out := e.run(t, "old0000", "img1", statusInput, "--statusline"); !strings.HasPrefix(out, "Opus  ctx") || !strings.Contains(out, "⟳ kennel was updated") {
		t.Errorf("line with notice: %q", out)
	}
	// The user's own status line is kept, with kennel's notice after it (S12: kennel's replaces it).
	write(t, filepath.Join(e.home, ".claude", "settings.json"), `{"statusLine":{"type":"command","command":"jq -r '.model.display_name + \" mine\"'"}}`)
	if out := e.run(t, "old0000", "img1", statusInput, "--statusline"); !strings.HasPrefix(out, "Opus mine") || !strings.Contains(out, "⟳ kennel was updated") {
		t.Errorf("wrapped user line: %q", out)
	}
	// A user status line that points at kennel-status itself must not recurse.
	write(t, filepath.Join(e.home, ".claude", "settings.json"), `{"statusLine":{"type":"command","command":"kennel-status --statusline"}}`)
	if out := e.run(t, "abc1234", "img1", statusInput, "--statusline"); !strings.HasPrefix(out, "Opus  ctx") {
		t.Errorf("self-reference: %q", out)
	}
}

func TestKennelStatusSessionStart(t *testing.T) {
	e := newKitEnv(t)
	var hook struct {
		Out struct {
			Event   string `json:"hookEventName"`
			Context string `json:"additionalContext"`
		} `json:"hookSpecificOutput"`
		Msg string `json:"systemMessage"`
	}
	out := e.run(t, "old0000", "img1", `{"session_id":"s1"}`, "--session-start")
	if err := json.Unmarshal([]byte(out), &hook); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if hook.Out.Event != "SessionStart" || hook.Out.Context != "You are running inside kennel." || !strings.Contains(hook.Msg, "kennel: kennel was updated") {
		t.Errorf("hook output: %+v", hook)
	}
	// The session recorded its MCP servers; a change afterwards asks for a claude restart.
	if out := e.run(t, "abc1234", "img1", statusInput, "--statusline"); strings.Contains(out, "MCP") {
		t.Errorf("unchanged MCP servers: %q", out)
	}
	write(t, e.mcp, `{"mcpServers":{}}`)
	if out := e.run(t, "abc1234", "img1", statusInput, "--statusline"); !strings.Contains(out, "MCP servers changed: restart claude") {
		t.Errorf("changed MCP servers: %q", out)
	}
}

// The wrapper adds kennel's flags to sessions and leaves subcommands alone.
func TestClaudeWrapper(t *testing.T) {
	e := newKitEnv(t)
	fake := filepath.Join(e.dir, "real-claude")
	write(t, fake, "#!/bin/sh\nfor a in \"$@\"; do echo \"$a\"; done\n")
	_ = os.Chmod(fake, 0o755)
	run := func(withMCP bool, args ...string) []string {
		t.Helper()
		cmd := exec.Command("sh", append([]string{filepath.Join(e.dir, "claude")}, args...)...)
		mcp := e.mcp
		if !withMCP {
			mcp = filepath.Join(e.dir, "absent.json")
		}
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "KENNEL_CLAUDE_REAL=" + fake, "KENNEL_CLAUDE_KIT=/kit", "KENNEL_MCP_FILE=" + mcp}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("wrapper %v: %v", args, err)
		}
		return strings.Fields(string(out))
	}
	got := strings.Join(run(true, "-p", "hi"), " ")
	if got != "--settings /kit/settings.json --plugin-dir /kit/plugin --mcp-config "+e.mcp+" -p hi" {
		t.Errorf("session: %s", got)
	}
	if got := strings.Join(run(false), " "); got != "--settings /kit/settings.json --plugin-dir /kit/plugin" {
		t.Errorf("no MCP servers: %s", got)
	}
	for _, sub := range [][]string{{"mcp", "list"}, {"--version"}, {"update"}, {"doctor"}} {
		if got := run(true, sub...); strings.Join(got, " ") != strings.Join(sub, " ") {
			t.Errorf("%v must pass through untouched, got %v", sub, got)
		}
	}
}
