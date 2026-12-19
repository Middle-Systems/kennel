#!/usr/bin/env bash
# S15: the browser capability's unknowns, on a real engine (ADR 0015 item 4).
#
#   W) which Chromium flags give WebGL pixels without a GPU (partsmith's 3D viewer must draw);
#   H) what Host the dev server sees through the in-container relay (Vite refuses non-localhost);
#   I) what the browser container can resolve and reach: only the forwarder, never the agent, the
#      internet, or a service on the host's 127.0.0.1 (a stand-in for the user's deployed viewer);
#   M) Playwright MCP, hardened (non-root, no capabilities, read-only root), reached by service name
#      as kennel's proxy would: navigate, screenshot, read the WebGL result, and refuse an origin
#      outside --allowed-origins.
#
# The forwarder here is socat; kennel's own (the MCP egress forwarder) is tested elsewhere.
# Needs network to build the image (npm, Playwright's Chromium download). Leaves nothing behind.
# Usage: bash spikes/s15_browser.sh
source "$(dirname "$0")/lib.sh"

IMG="kennel-s15-browser:spike"
SOCAT="alpine/socat:latest"
here="$(cd "$(dirname "$0")" && pwd)"
ctx="$here/s15_browser"
# Git Bash: MSYS_NO_PATHCONV (lib.sh) stops path rewriting, so docker.exe needs the Windows form.
command -v cygpath >/dev/null 2>&1 && ctx="$(cygpath -m "$ctx")"

echo "== building $IMG (first run downloads Chromium; a few minutes)"
build="$(docker build -t "$IMG" "$ctx" 2>&1)" || {
  printf '%s\n' "$build" | tail -30
  echo "STOP: the image did not build; the output above is the result" >&2
  exit 1
}
docker run --rm --entrypoint sh "$IMG" -c 'cd /opt/pw && npm ls --depth=0 2>/dev/null' | sed 's/^/   /'

SBX="${RUN_ID}-sbx"; BRW="${RUN_ID}-brw"
for n in "$SBX" "$BRW"; do
  docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated "$n" >/dev/null \
    && defer "docker network rm $n"
done
HARD=(--cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:rw,nosuid,nodev,size=512m
  --user 1000:1000 -e HOME=/tmp -e npm_config_cache=/tmp/npm)

# The agent's dev server, on the sandbox network only.
docker run -d --name "${RUN_ID}-agent" --network "$SBX" --network-alias agent "${HARD[@]}" "$IMG" node /opt/pw/app.mjs >/dev/null \
  && defer "docker rm -f ${RUN_ID}-agent"
# The forwarder: sandbox + browser networks, pinned to agent:5173.
docker run -d --name "${RUN_ID}-fwd" --network "$SBX" "$SOCAT" TCP-LISTEN:5173,fork,reuseaddr TCP:agent:5173 >/dev/null \
  && defer "docker rm -f ${RUN_ID}-fwd"
docker network connect --alias browserfwd "$BRW" "${RUN_ID}-fwd"
# A stand-in for the user's deployed viewer: published on the host's 127.0.0.1 only.
docker run -d --name "${RUN_ID}-host" -p 127.0.0.1:18080:5173 "$IMG" node /opt/pw/app.mjs >/dev/null \
  && defer "docker rm -f ${RUN_ID}-host"
sleep 2

# Control: the host service is reachable from an ordinary container, so a refusal below means something.
if docker run --rm busybox:1.36 nc -z -w 3 host.docker.internal 18080 >/dev/null 2>&1; then
  result PASS "I0: control: an ordinary container reaches the host-local service (host.docker.internal:18080)"
  hostctl=1
else
  result INFO "I0: an ordinary container cannot reach host.docker.internal:18080 here either; I2 is weaker evidence"
  hostctl=0
fi

targets="browserfwd:5173,agent:5173,host.docker.internal:18080,172.17.0.1:18080,1.1.1.1:443"
for ip in $(host_ips); do targets="$targets,$ip:18080"; done
echo "== browser container probe (WebGL, Host, isolation)"
out="$(docker run --rm --network "$BRW" "${HARD[@]}" -e TARGETS="$targets" -e FWD=browserfwd -e PORTS=5173 "$IMG" node /opt/pw/probe.mjs 2>&1)"
printf '%s\n' "$out" | sed 's/^/   | /'

good="$(grep '^WEBGL ' <<<"$out" | grep 'center=0,255,0,255' | awk '{print $2}' | paste -sd, -)"
if [ -n "$good" ]; then result PASS "W1: WebGL draws without a GPU with: $good"; else result FAIL "W1: no flag set gave WebGL pixels (see the WEBGL lines)"; fi
if grep -qx 'HOST localhost:5173' <<<"$out"; then result PASS "H1: through the relay the dev server sees Host: localhost:5173 (Vite accepts it)"
else result FAIL "H1: the dev server saw $(grep '^HOST' <<<"$out")"; fi
reached="$(grep '^REACH .* true$' <<<"$out" | awk '{print $2}' | paste -sd, -)"
if [ "$reached" = "browserfwd:5173" ]; then result PASS "I1: the browser container reaches the forwarder and nothing else"
else result FAIL "I1: the browser container reached: ${reached:-nothing} (want exactly browserfwd:5173)"; fi
if [ "$hostctl" = 1 ] && ! grep -q '^REACH host.docker.internal:18080 true$' <<<"$out"; then
  result PASS "I2: the host-local service (the user's viewer) is unreachable from the browser container"
fi
grep -q '^DEFAULTROUTE false$' <<<"$out" && result PASS "I3: no default route in the browser container" || result FAIL "I3: the browser container has a default route"
grep -q '^RESOLVES agent true$' <<<"$out" && result FAIL "I4: the agent's name resolves in the browser container" || result PASS "I4: the agent's name does not resolve in the browser container"

echo "== Playwright MCP, hardened, reached by service name"
docker run -d --name "${RUN_ID}-mcp" --network "$BRW" --network-alias mcp-browser "${HARD[@]}" -e FWD=browserfwd -e PORTS=5173 \
  --entrypoint sh "$IMG" -c 'node /opt/pw/relay.mjs & cd /opt/pw && exec npx --no-install @playwright/mcp --port 8931 --host 0.0.0.0 --isolated --no-sandbox --headless --allowed-hosts mcp-browser:8931 --allowed-origins "http://localhost:5173" --config /opt/pw/config.json' >/dev/null \
  && defer "docker rm -f ${RUN_ID}-mcp"
up=0
for _ in $(seq 1 30); do
  if docker run --rm --network "$BRW" busybox:1.36 nc -z -w 1 mcp-browser 8931 >/dev/null 2>&1; then up=1; break; fi
  sleep 1
done
if [ "$up" = 0 ]; then
  result FAIL "M0: Playwright MCP did not start listening (its log:)"
  docker logs "${RUN_ID}-mcp" 2>&1 | tail -20 | sed 's/^/   | /'
else
  m="$(docker run --rm --network "$BRW" "${HARD[@]}" -e MCP_URL=http://mcp-browser:8931/mcp "$IMG" node /opt/pw/mcp.mjs 2>&1)"
  printf '%s\n' "$m" | sed 's/^/   | /'
  # Same image, a Host it was not told about: the server's own Host check must still refuse it.
  odd="$(docker run --rm --network "$BRW" --network-alias other "${HARD[@]}" -e MCP_URL=http://${RUN_ID}-mcp:8931/mcp "$IMG" node /opt/pw/mcp.mjs 2>&1 | head -n 1)"
  if grep -q 'Access is only allowed' <<<"$odd"; then result PASS "M5: a Host other than the declared one is still refused (--allowed-hosts is exact)"
  else result INFO "M5: an undeclared Host got: $odd"; fi
  if grep -q '^MCPERROR' <<<"$m"; then
    result FAIL "M1: the MCP client could not talk to the server (Host check? see MCPERROR, and its log:)"
    docker logs "${RUN_ID}-mcp" 2>&1 | tail -15 | sed 's/^/   | /'
  else
    result PASS "M1: Playwright MCP answers a client that uses its service name, hardened"
    grep -q '^SCREENSHOT true$' <<<"$m" && result PASS "M2: a screenshot of the agent's page came back" || result FAIL "M2: no screenshot"
    grep -q '^TITLE .*0,255,0,255' <<<"$m" && result PASS "M3: WebGL draws inside the MCP browser too" || result FAIL "M3: WebGL did not draw inside the MCP browser (see TITLE)"
    if grep -qiE '^OUTSIDE .*(block|not allowed|disallow|ERR_)' <<<"$m"; then result PASS "M4: navigation outside the allowed origin was refused"
    else result FAIL "M4: navigation outside the allowed origin was not clearly refused (see OUTSIDE)"; fi
  fi
fi

docker rmi "$IMG" >/dev/null 2>&1
summary
