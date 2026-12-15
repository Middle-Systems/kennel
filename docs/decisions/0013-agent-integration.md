# 0013: Agent integration: status line, restart notices, sandbox context

Status: proposed; spike S12 done (GO). Verified against Claude Code 2.1.286, the version
kennel pins, by reading its CLI help and the documentation embedded in its binary.

## Goal

Tell the user, inside the agent's UI, when the sandbox needs a restart or an update (kennel, the
agent, the base image, packages, MCP servers), and give the agent itself the context of where it
runs, without the user wiring any of it up and without anything the agent could rewrite.

## What Claude Code offers (verified in 2.1.286)

- `--settings <file>` loads an extra settings file for the session; settings carry `statusLine`
  and `hooks`. `--plugin-dir <dir>` loads a plugin for the session only; plugins carry hooks,
  commands, skills, agents and MCP servers. Both sit beside `--mcp-config`, which kennel already
  passes.
- A `statusLine` command gets JSON on stdin: model, workspace, version, `context_window`
  (`used_percentage`, `remaining_percentage`, sizes and token counts), effort, `rate_limits`
  (5-hour/7-day/spend). That is what "context bar" status lines are built from.
- Hooks include `SessionStart`; a hook's JSON output can carry `additionalContext` (added to the
  model's context) and `systemMessage` (shown to the user).

Spike S12 (docs/spikes.md) confirmed live: hooks from `--settings` and `--plugin-dir` run on
`SessionStart`, `additionalContext` reaches the model, `systemMessage` reaches the user, and a
`--settings` status line **replaces** the user's own. So item 2 below (wrap, never replace) is required,
not a nicety. Refresh cadence is event-driven (no timer setting in this version).

## Proposed design

1. **A `claude` wrapper in the agent image.** `/usr/local/bin/claude` becomes a root-owned script
   that execs the real CLI with kennel's `--settings`, `--plugin-dir` and (when MCP servers are
   declared) `--mcp-config`. Every launch path then behaves the same: `kennel run`, `kennel shell`,
   a VS Code terminal. This replaces the special case in `kennel run` and removes the caveat that a
   hand-started `claude` lacks kennel's MCP servers.
2. **Status line.** `/etc/kennel/claude/statusline` prints model, a context bar from
   `context_window.used_percentage`, and kennel's notices. If the user has their own `statusLine`
   in `~/.claude/settings.json`, it runs that and appends kennel's segment: it never replaces it.
3. **Notices come from the host.** `prepare` (also run by `up`, `allow`, `deny`, `ports`, and from
   now on `init`) writes `.kennel/state/agent/status.json`, mounted read-only at
   `/etc/kennel/status`. The container records the fingerprint it started with (environment from
   `compose.env`); the status line compares the two and names what changed:
   - kennel itself (the build check of ADR 0012's follow-up), the agent image definition (agent
     version, base-image pins, toolchains, `apt_packages`), the compose file, the MCP servers:
     "restart: `kennel up`, then restart claude";
   - available updates, checked by the **host** (never the sandbox, so no new allowlist): a newer
     Claude Code on npm ("set agent.version"), a newer kennel release, an agent image older than 30
     days ("`kennel up --rebuild` for package updates"). At most daily, cached, `agent.update_checks:
     false` turns them off.
   Policy changes are hot-reloaded and need no notice.
4. **Session context for the agent** (`SessionStart` hook): you are in kennel; a blocked host is not
   a bug, ask the user to `kennel allow <host>`; these MCP servers exist; these paths are read-only;
   plus any pending restart notice as a `systemMessage` for the user.
5. **Other agents.** The same `status.json` and a `kennel-status` command (POSIX sh + jq, both in
   the image) for a shell prompt or the `kennel shell` banner.

Everything the agent runs is either baked into the image (root-owned) or mounted read-only; the
status file holds fingerprints and versions, never a secret. A rewritten client-side setting cannot
widen what the sandbox reaches (ADR 0011), so the worst an agent could do is hide a notice.

## Spike S12 before building

`--settings` precedence against a user `statusLine`; `--plugin-dir` hooks firing on `SessionStart`;
status-line refresh cadence; that the wrapper keeps `claude update`/`doctor` subcommands working.
