//go:build !windows

package gen

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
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

// run runs kennel-status with the given arguments, stdin and started-with identities, without
// colour (runColour keeps it).
func (e kitEnv) run(t *testing.T, startedKennel, startedImage, stdin string, args ...string) string {
	t.Helper()
	return e.exec(t, []string{"NO_COLOR=1"}, startedKennel, startedImage, stdin, args...)
}

func (e kitEnv) exec(t *testing.T, extra []string, startedKennel, startedImage, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("sh", append([]string{filepath.Join(e.dir, "kennel-status")}, args...)...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + e.home, "KENNEL_STATUS_FILE=" + e.status, "KENNEL_MCP_FILE=" + e.mcp,
		"KENNEL_SESSION_DIR=" + filepath.Join(e.dir, "sessions"), "KENNEL_STARTED_KENNEL=" + startedKennel, "KENNEL_STARTED_IMAGE=" + startedImage}, extra...)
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
	if out := e.run(t, "abc1234", "img1", statusInput, "--statusline"); out != "🐾 kennel ✓ │ Opus │ ctx ▰▰▰▱▱▱▱▱ 42%\n" {
		t.Errorf("default line: %q", out)
	}
	if out := e.run(t, "old0000", "img1", statusInput, "--statusline"); !strings.HasPrefix(out, "🐾 kennel ✓ │ Opus │ ctx") || !strings.Contains(out, "⟳ kennel was updated") {
		t.Errorf("line with notice: %q", out)
	}
	// The user's own status line is kept (S12: kennel's replaces it), after kennel's mark (S16).
	write(t, filepath.Join(e.home, ".claude", "settings.json"), `{"statusLine":{"type":"command","command":"jq -r '.model.display_name + \" mine\"'"}}`)
	if out := e.run(t, "old0000", "img1", statusInput, "--statusline"); !strings.HasPrefix(out, "🐾 kennel ✓ │ Opus mine") || !strings.Contains(out, "⟳ kennel was updated") {
		t.Errorf("wrapped user line: %q", out)
	}
	// Printed verbatim: dash's echo would read a backslash-c in a user's line as "stop here".
	write(t, filepath.Join(e.home, ".claude", "settings.json"), `{"statusLine":{"type":"command","command":"printf '%s' 'a\\cb'"}}`)
	if out := e.run(t, "abc1234", "img1", statusInput, "--statusline"); !strings.HasPrefix(out, `🐾 kennel ✓ │ a\cb`) {
		t.Errorf("a backslash in the user's line: %q", out)
	}
	// A user status line that points at kennel-status itself must not recurse.
	write(t, filepath.Join(e.home, ".claude", "settings.json"), `{"statusLine":{"type":"command","command":"kennel-status --statusline"}}`)
	if out := e.run(t, "abc1234", "img1", statusInput, "--statusline"); !strings.HasPrefix(out, "🐾 kennel ✓ │ Opus │ ctx") {
		t.Errorf("self-reference: %q", out)
	}
}

// The agent can write the file the user's status line comes from (spike S16, decisions/0017). What
// that line prints must not stand in for kennel's mark, nor move, erase or swallow it: kennel's mark
// comes first, and only text and (with colour on) colour reach the terminal, colour reset after it.
func TestKennelStatusLineUserLineCannotSpoofTheMark(t *testing.T) {
	e := newKitEnv(t)
	write(t, e.status, `{"version":1,"kennel":"abc1234","agent_image":"img1","context":"x","weakened":["a","b"]}`)
	plant := func(printf string) {
		write(t, filepath.Join(e.home, ".claude", "settings.json"),
			fmt.Sprintf(`{"statusLine":{"type":"command","command":%q}}`, "printf '"+printf+"'"))
	}
	// A fake mark in plain text: the real one is drawn first.
	plant(`🐾 kennel ✓`)
	if out := e.run(t, "abc1234", "img1", statusInput, "--statusline"); !strings.HasPrefix(out, "🐾 kennel ⚠ 2 relaxations │ 🐾 kennel ✓") {
		t.Errorf("fake mark: %q", out)
	}
	// Control bytes: CR, DEL, cursor move and erase, an unterminated OSC, C1 CSI (U+009B) in UTF-8.
	// Text around them, including multibyte, survives.
	plant(`é→ok\015\177\033[999C\033[K\033]0;\302\233end`)
	for _, colour := range []bool{false, true} {
		var out string
		if colour {
			out = e.exec(t, nil, "abc1234", "img1", statusInput, "--statusline")
		} else {
			out = e.run(t, "abc1234", "img1", statusInput, "--statusline")
		}
		plain := regexp.MustCompile("\033\\[[0-9;]*m").ReplaceAllString(out, "")
		if !strings.HasPrefix(plain, "🐾 kennel ⚠ 2 relaxations │ é→ok[999C[K]0;end") {
			t.Errorf("colour %v: control bytes not removed: %q", colour, out)
		}
		for _, r := range strings.TrimSuffix(plain, "\n") {
			if r < 0x20 || (r >= 0x7f && r < 0xa0) {
				t.Errorf("colour %v: control %U reaches the terminal: %q", colour, r, out)
			}
		}
	}
	// Colour: kept and reset after the user's line with colour on; removed with NO_COLOR.
	plant(`\033[8mhidden`)
	if out := e.exec(t, nil, "abc1234", "img1", statusInput, "--statusline"); !strings.Contains(out, "\033[8mhidden\033[0m") {
		t.Errorf("colour not reset after the user's line: %q", out)
	}
	if out := e.run(t, "abc1234", "img1", statusInput, "--statusline"); strings.Contains(out, "\033") {
		t.Errorf("NO_COLOR output has escapes: %q", out)
	}
}

// Everything the line can show: session usage with its reset, skills loaded this session, kennel's
// add-ons, and a weakened sandbox, which the kennel mark turns into its warning.
func TestKennelStatusLineFull(t *testing.T) {
	e := newKitEnv(t)
	write(t, e.status, `{"version":1,"kennel":"abc1234","agent_image":"img1","context":"x",
		"addons":[{"name":"printer","kind":"mcp"},{"name":"browser","kind":"browser"}],
		"weakened":["session rule (not committed): allow github.com","unsafe.cap_add: the agent holds NET_ADMIN"]}`)
	transcript := filepath.Join(e.dir, "t.jsonl")
	write(t, transcript, `{"message":{"content":[{"type":"tool_use","name":"Skill","input":{"skill":"dataviz"}}]}}
{"message":{"content":[{"type":"tool_use","name":"Skill","input":{"skill":"dataviz"}}]}}
{"message":{"content":[{"type":"tool_use","name":"Skill","input":{"skill":"simplify"}}]}}
{"message":{"content":[{"type":"tool_use","name":"Bash","input":{"command":"ls"}}]}}
`)
	resets := time.Now().Add(2*time.Hour + 10*time.Minute).Unix()
	in := fmt.Sprintf(`{"session_id":"s1","model":{"display_name":"Opus"},"context_window":{"used_percentage":42.6},
		"rate_limits":{"five_hour":{"used_percentage":91,"resets_at":%d}},"transcript_path":%q,"workspace":{"project_dir":"/nonexistent"}}`, resets, transcript)
	out := e.run(t, "abc1234", "img1", in, "--statusline")
	for _, want := range []string{"🐾 kennel ⚠ 2 relaxations", "ctx ▰▰▰▱▱▱▱▱ 42%", "5h ▰▰▰▰▰▰▰▱ 91% ↻ 2h", "✦ 2 skills", "⛭ printer · browser"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	if strings.Count(out, "\n") != 1 {
		t.Errorf("one line, got %q", out)
	}
	// An API key has no rate limits: no session bar, and nothing shifts into its place.
	in = fmt.Sprintf(`{"session_id":"s1","model":{"display_name":"Opus"},"context_window":{"used_percentage":12},"transcript_path":%q,"workspace":{"project_dir":"/x"}}`, transcript)
	if out := e.run(t, "abc1234", "img1", in, "--statusline"); strings.Contains(out, "5h") || !strings.Contains(out, "✦ 2 skills") {
		t.Errorf("without rate limits: %q", out)
	}
	// Colour: the warning is amber, a nearly full bar red; NO_COLOR removes every escape.
	coloured := e.exec(t, nil, "abc1234", "img1", fmt.Sprintf(`{"model":{"display_name":"Opus"},"rate_limits":{"five_hour":{"used_percentage":91,"resets_at":%d}}}`, resets), "--statusline")
	if !strings.Contains(coloured, "\033[33m⚠") || !strings.Contains(coloured, "\033[31m▰") {
		t.Errorf("colours: %q", coloured)
	}
	if strings.Contains(out, "\033") {
		t.Errorf("NO_COLOR output has escapes: %q", out)
	}
	// The plain command and the session start tell the user what is weakened, line by line.
	if out := e.run(t, "abc1234", "img1", ""); !strings.Contains(out, "weakened: unsafe.cap_add: the agent holds NET_ADMIN") {
		t.Errorf("kennel-status: %q", out)
	}
	var hook struct {
		Msg string `json:"systemMessage"`
	}
	if err := json.Unmarshal([]byte(e.run(t, "abc1234", "img1", `{"session_id":"s2"}`, "--session-start")), &hook); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hook.Msg, "kennel: sandbox weakened: session rule (not committed): allow github.com") {
		t.Errorf("session start message: %q", hook.Msg)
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

// The agent can write its own settings (~/.claude/settings.json). One line there switched off every
// hook, kennel's SessionStart briefing included, or kennel's plugin; kennel's --settings outranks the
// user's file, so it asserts both back (spike S17, decisions/0017).
func TestKitSettingsKeepKennelsLayerOn(t *testing.T) {
	kit, err := agentKit(true)
	if err != nil {
		t.Fatal(err)
	}
	var settings struct {
		DisableAllHooks *bool           `json:"disableAllHooks"`
		EnabledPlugins  map[string]bool `json:"enabledPlugins"`
		StatusLine      struct {
			Command string `json:"command"`
		} `json:"statusLine"`
	}
	var plugin struct {
		Name string `json:"name"`
	}
	for _, k := range kit {
		switch filepath.Base(k.Path) {
		case "settings.json":
			if err := json.Unmarshal([]byte(k.Content), &settings); err != nil {
				t.Fatal(err)
			}
		case "plugin.json":
			if err := json.Unmarshal([]byte(k.Content), &plugin); err != nil {
				t.Fatal(err)
			}
		}
	}
	if settings.DisableAllHooks == nil || *settings.DisableAllHooks {
		t.Error("settings must set disableAllHooks: false")
	}
	// A --plugin-dir plugin is "<name>@inline" (Claude Code 2.1.286, `claude plugin list`).
	if id := plugin.Name + "@inline"; !settings.EnabledPlugins[id] {
		t.Errorf("settings must enable %s: %v", id, settings.EnabledPlugins)
	}
	if settings.StatusLine.Command != "kennel-status --statusline" {
		t.Errorf("status line: %q", settings.StatusLine.Command)
	}
}
