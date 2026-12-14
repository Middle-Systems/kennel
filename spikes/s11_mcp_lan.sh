#!/usr/bin/env bash
# S11: the facts ADR 0011 (MCP servers) builds on that only a real engine can show.
#
#   A) a container on a user-defined bridge (where kennel's MCP egress forwarder sits) reaches a
#      host on your LAN, and a container on an internal network (where the MCP server sits) does not;
#   B) a non-root process with every capability dropped can listen below 1024 (forwarders listen on
#      the target's port, e.g. 80 for a webcam).
#
# Usage: S11_LAN_TARGET=192.168.1.245:7125 spikes/s11_mcp_lan.sh
# The target must be a host:port on your LAN that accepts TCP (the printer's Moonraker, a router's
# web UI, ...). Without it, A is skipped. Claude Code's side (NO_PROXY, --mcp-config without an
# approval prompt) is checked by hand: see docs/spikes.md S11.
source "$(dirname "$0")/lib.sh"

INTERNAL="${RUN_ID}-mcp"; EGRESS="${RUN_ID}-egress"
docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated "$INTERNAL" >/dev/null \
  && defer "docker network rm $INTERNAL"
docker network create "$EGRESS" >/dev/null && defer "docker network rm $EGRESS"

# A) LAN reachability ------------------------------------------------------------------------------
if [ -n "${S11_LAN_TARGET:-}" ]; then
  host="${S11_LAN_TARGET%:*}"; port="${S11_LAN_TARGET##*:}"
  if tcp_open "$host" "$port"; then
    result PASS "A0: control: the host itself reaches $S11_LAN_TARGET"
  else
    result FAIL "A0: control: the host cannot reach $S11_LAN_TARGET, so A1/A2 prove nothing"
  fi
  expect_ok "A1: a container on a normal bridge reaches $S11_LAN_TARGET (the egress forwarder's path)" \
    docker run --rm --network "$EGRESS" "$IMAGE" nc -z -w 3 "$host" "$port"
  expect_fail "A2: a container on the internal network does NOT reach $S11_LAN_TARGET (the MCP server's position)" \
    docker run --rm --network "$INTERNAL" "$IMAGE" nc -z -w 3 "$host" "$port"
else
  result INFO "A: skipped (set S11_LAN_TARGET=host:port to a LAN service)"
fi

# B) unprivileged low-port bind --------------------------------------------------------------------
docker run -d --name "${RUN_ID}-low" --network "$INTERNAL" --network-alias low \
  --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges:true --read-only \
  "$IMAGE" nc -lk -p 80 >/dev/null && defer "docker rm -f ${RUN_ID}-low"
sleep 1
expect_ok "B1: uid 65532 with no capabilities listens on port 80" \
  docker run --rm --network "$INTERNAL" "$IMAGE" nc -z -w 3 low 80
docker exec "${RUN_ID}-low" cat /proc/sys/net/ipv4/ip_unprivileged_port_start 2>/dev/null \
  | sed 's/^/   ip_unprivileged_port_start: /'

summary
