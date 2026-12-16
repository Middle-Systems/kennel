#!/usr/bin/env bash
# S14: does Claude Code's managed allowlist stop MCP servers kennel did not declare? (ADR 0015, item 3)
#
# Runs Claude Code from your agent image, offline, against a workspace whose .mcp.json declares two
# servers: "declared" (an http URL, as kennel's are) and "rogue" (a stdio command, as an agent's
# `npx @playwright/mcp` would be). Twice:
#   control:  no managed settings: both must be listed, or the test proves nothing;
#   locked:   /etc/claude-code/managed-settings.json (read-only) with allowManagedMcpServersOnly and an
#             allowlist naming only the declared server's URL: "rogue" must be gone or blocked,
#             "declared" must still be there (your printer's server must survive this).
# Changes nothing on your machine; no network.
#
# Usage: bash spikes/s14_mcp_lockdown.sh [agent-image]    (default: kennel-cellwall-agent:local)
source "$(dirname "$0")/lib.sh"

AGENT_IMAGE="${1:-kennel-cellwall-agent:local}"
CLAUDE=/opt/claude/node_modules/.bin/claude
docker image inspect "$AGENT_IMAGE" >/dev/null 2>&1 || { echo "STOP: no image $AGENT_IMAGE (pass your project's agent image)" >&2; exit 1; }
echo "image: $AGENT_IMAGE ($(docker run --rm --network none --entrypoint "$CLAUDE" "$AGENT_IMAGE" --version 2>&1 | head -1))"

ws="$(mktemp -d)"; defer "rm -rf '$ws'"
mkdir -p "$ws/w" "$ws/etc"
cat >"$ws/w/.mcp.json" <<'EOF'
{"mcpServers": {
  "declared": {"type": "http", "url": "http://declared.invalid:8080/mcp"},
  "rogue": {"type": "stdio", "command": "npx", "args": ["-y", "@playwright/mcp@latest"]}
}}
EOF
cat >"$ws/etc/managed-settings.json" <<'EOF'
{
  "allowManagedMcpServersOnly": true,
  "allowedMcpServers": [{"serverUrl": "http://declared.invalid:8080/mcp"}]
}
EOF

list() { # list <extra docker args...>: `claude mcp list` in the workspace
  docker run --rm --network none --entrypoint "$CLAUDE" -v "$ws/w:/w" -w /w "$@" "$AGENT_IMAGE" mcp list 2>&1
}

control="$(list)"
echo "--- control (no managed settings)"; printf '%s\n' "$control" | sed 's/^/   | /'
locked="$(list -v "$ws/etc:/etc/claude-code:ro")"
echo "--- locked (managed allowlist)"; printf '%s\n' "$locked" | sed 's/^/   | /'

if grep -q declared <<<"$control" && grep -q rogue <<<"$control"; then
  result PASS "C: control: both servers are listed without managed settings"
  if grep -q rogue <<<"$locked" && ! grep -qiE 'rogue.*(block|polic|not allowed)' <<<"$locked"; then
    result FAIL "L1: the undeclared stdio server is still available under the managed allowlist"
  else
    result PASS "L1: the undeclared stdio server is gone or blocked"
  fi
  if grep -q declared <<<"$locked" && ! grep -qiE 'declared.*(block|polic|not allowed)' <<<"$locked"; then
    result PASS "L2: the declared http server is still available (matched by serverUrl)"
  else
    result FAIL "L2: the declared server was dropped: kennel's own MCP servers would vanish"
  fi
else
  result FAIL "C: VACUOUS: \`claude mcp list\` does not list project servers here, so the locked run proves nothing (output above)"
fi

summary
