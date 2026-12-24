#!/usr/bin/env bash
# S13: can kennel's agent container run under gVisor (runsc), and what does it cost? (ADR 0014, step 2)
#
#   A) runsc runs a container with kennel's agent flags (read-only root, no capabilities,
#      no-new-privileges, limits, non-root, internal isolated network);
#   B) verify check 14's probe recognises gVisor from inside, as the agent's uid;
#   C) protected-path pinning holds: a ro nested mount refuses writes and its rw-pinned parent cannot
#      be renamed (ADR 0002), compared with runc;
#   D) file-change events in a bind mount, from inside and from the host (dev-server hot reload),
#      compared with runc;
#   E) cost: npm install and 20,000 small files, runc against runsc;
#   F) optional, the real thing: a throwaway node project with hardening.runtime: runsc,
#      `kennel up`, `kennel verify --strict`, node, npm and claude inside, `kennel down`.
#
# Setup first: bash spikes/s13_gvisor_setup.sh (stages runsc and prints the config change).
# Usage:       bash spikes/s13_gvisor.sh
#              S13_KENNEL="$(go env GOPATH)/bin/kennel.exe" bash spikes/s13_gvisor.sh   # with F
# F needs a kennel built from this checkout and its gateway image: bash scripts/dev-update.sh
source "$(dirname "$0")/lib.sh"

RT="${S13_RUNTIME:-runsc}"
PY="python:3.12-slim"
NODE="node:22-slim"
here="$(cd "$(dirname "$0")/.." && pwd)"

echo "engine: $(docker info --format '{{.OperatingSystem}}, kernel {{.KernelVersion}}, cgroup v{{.CgroupVersion}}')"
if ! docker info --format '{{json .Runtimes}}' | grep -q "\"$RT\""; then
  echo "STOP: the daemon has no runtime named $RT. Run: bash spikes/s13_gvisor_setup.sh" >&2
  exit 1
fi
hello="$(docker run --rm --runtime="$RT" "$IMAGE" echo hello 2>&1)"
if [ "$hello" != "hello" ]; then
  result FAIL "A0: a plain container under $RT"
  printf '%s\n' "$hello" | head -20 | sed 's/^/        | /'
  echo "STOP: nothing else can run; the error above is the result." >&2
  summary; exit 1
fi
result PASS "A0: a plain container under $RT"
docker run --rm --runtime="$RT" "$IMAGE" dmesg 2>&1 | head -2 | sed 's/^/   runsc dmesg (root): /'

# A) kennel's agent flags ---------------------------------------------------------------------------
NET="${RUN_ID}-sandbox"
docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated "$NET" >/dev/null \
  && defer "docker network rm $NET"
AGENT=(--runtime="$RT" --network "$NET" --read-only --tmpfs /tmp:rw,nosuid,nodev,size=1g,mode=1777
  --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 512 --memory 4g --cpus 2 --init --user 1000:1000)
out="$(docker run --rm "${AGENT[@]}" "$IMAGE" sh -c 'id -u; grep -E "^(CapEff|NoNewPrivs|Seccomp):" /proc/self/status; touch /tmp/ok && echo tmp-ok; touch /rootfs-write 2>&1 || true' 2>&1)"
printf '%s\n' "$out" | sed 's/^/   /'
if grep -q '^1000$' <<<"$out" && grep -q 'tmp-ok' <<<"$out" && grep -qi 'read-only' <<<"$out" && grep -q 'NoNewPrivs:.*1' <<<"$out"; then
  result PASS "A1: kennel's agent flags under $RT (uid 1000, /tmp writable, root filesystem read-only, NoNewPrivs)"
else
  result FAIL "A1: kennel's agent flags under $RT (output above)"
fi

# B) check 14 under runsc, as the agent's uid ------------------------------------------------------
probe="$(sed -n '/^const pyKernel = `/,/^`$/p' "$here/internal/verify/probes.go" | sed '1d;$d')"
if [ -z "$probe" ]; then
  result FAIL "B: could not extract pyKernel from internal/verify/probes.go"
else
  for rt in runc "$RT"; do
    j="$(printf '%s\n' "$probe" | docker run --rm -i --runtime="$rt" --cap-drop ALL --security-opt no-new-privileges:true --user 1000:1000 "$PY" python3 - 2>&1 | tail -1)"
    echo "   $rt: $j"
    [ "$rt" = "$RT" ] && jr="$j"
  done
  docker run --rm --runtime="$RT" --user 1000:1000 "$IMAGE" sh -c 'dmesg 2>&1 | head -2; uname -r; cat /proc/version' | sed 's/^/   runsc as uid 1000: /'
  if grep -q '"gvisor": true' <<<"$jr"; then
    result PASS "B1: check 14 recognises gVisor as uid 1000"
  else
    result FAIL "B1: check 14 does not recognise gVisor as uid 1000 (see the dmesg/version lines: detection needs another signal)"
  fi
fi

# C) protected-path pinning ------------------------------------------------------------------------
ws="$(mktemp -d)"; defer "rm -rf '$ws'"
mkdir -p "$ws/.git/hooks"; echo original >"$ws/.git/hooks/pre-commit"
pin() { # pin <runtime>: prints one line per fact
  docker run --rm --runtime="$1" \
    --mount "type=bind,src=$ws,dst=/w" \
    --mount "type=bind,src=$ws/.git,dst=/w/.git" \
    --mount "type=bind,src=$ws/.git/hooks,dst=/w/.git/hooks,readonly" \
    -i "$IMAGE" sh -s <<'SH'
echo planted > /w/.git/hooks/pre-commit 2>/dev/null && echo HOOK-WRITTEN || echo hook-refused
mv /w/.git /w/.git-moved 2>/dev/null && echo PARENT-RENAMED || echo parent-pinned
echo ok > /w/control 2>/dev/null && echo control-ok || echo CONTROL-FAILED
SH
}
for rt in runc "$RT"; do
  r="$(pin "$rt" 2>&1 | tr '\n' ' ')"
  echo "   $rt: $r"
  [ -d "$ws/.git-moved" ] && mv "$ws/.git-moved" "$ws/.git"
  rm -f "$ws/control"
  echo original >"$ws/.git/hooks/pre-commit" 2>/dev/null
  [ "$rt" = "$RT" ] && cr="$r"
done
case "$cr" in
  *hook-refused*parent-pinned*control-ok*) result PASS "C1: under $RT a protected hook cannot be written and its parent cannot be renamed" ;;
  *) result FAIL "C1: protected-path pinning under $RT: $cr" ;;
esac

# D) file-change events in a bind mount ------------------------------------------------------------
watch() { # watch <runtime>: which changes a watcher in the container sees
  local c="${RUN_ID}-watch-$1"
  docker run -d --name "$c" --runtime="$1" -v "$ws:/w" "$IMAGE" inotifyd - /w >/dev/null || return
  sleep 2
  docker exec "$c" sh -c 'echo x > /w/from-inside'
  echo x >"$ws/from-host"
  sleep 3
  local seen; seen="$(docker logs "$c" 2>&1)"
  docker rm -f "$c" >/dev/null
  rm -f "$ws/from-inside" "$ws/from-host"
  grep -q from-inside <<<"$seen" && printf 'inside:seen ' || printf 'inside:MISSED '
  grep -q from-host <<<"$seen" && printf 'host:seen' || printf 'host:MISSED'
}
wr="$(watch runc)"; ws_="$(watch "$RT")"
echo "   runc: $wr"; echo "   $RT: $ws_"
[[ "$ws_" == inside:seen* ]] && result PASS "D1: a watcher under $RT sees changes made inside the sandbox (volume mode, agent edits)" \
  || result FAIL "D1: a watcher under $RT misses changes made inside the sandbox"
if [[ "$wr" == *host:seen ]]; then
  [[ "$ws_" == *host:seen ]] && result PASS "D2: host edits reach a watcher under $RT, as under runc (bind mode hot reload)" \
    || result FAIL "D2: host edits reach a watcher under runc but not under $RT (bind mode hot reload breaks)"
else
  result INFO "D2: host edits do not reach a watcher even under runc here, so $RT changes nothing"
fi

# E) cost ------------------------------------------------------------------------------------------
now() { date +%s.%N; }
cost() { # cost <runtime> <script>: seconds
  local t0 t1
  t0="$(now)"
  printf '%s\n' "$2" | docker run --rm -i --runtime="$1" -w /app "$NODE" sh -s >/dev/null 2>&1 || { echo FAILED; return; }
  t1="$(now)"
  awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f", b-a}'
}
docker pull -q "$NODE" >/dev/null
NPM='npm init -y >/dev/null && npm install --no-audit --no-fund --loglevel=error express@4 typescript@5 vite@5 eslint@9'
FILES="$(cat <<'JS'
node -e 'const fs=require("fs");fs.mkdirSync("d");for(let i=0;i<20000;i++)fs.writeFileSync("d/f"+i,"x");let n=0;for(const f of fs.readdirSync("d"))n+=fs.statSync("d/"+f).size;console.log(n)'
JS
)"
for w in NPM FILES; do
  a="$(cost runc "${!w}")"; b="$(cost "$RT" "${!w}")"
  ratio="$(awk -v a="$a" -v b="$b" 'BEGIN{ if (a>0 && b>0) printf "%.1fx", b/a; else print "n/a" }')"
  result INFO "E: $w: runc ${a}s, $RT ${b}s ($ratio)"
done

# F) the real sandbox ------------------------------------------------------------------------------
K="${S13_KENNEL:-}"
if [ -z "$K" ]; then
  result INFO "F: skipped (set S13_KENNEL to the kennel binary built by scripts/dev-update.sh)"
else
  "$K" version | head -1 | sed 's/^/   /'
  proj="$(mktemp -d)/s13gvisor$$"; mkdir -p "$proj"; defer "rm -rf '$(dirname "$proj")'"
  printf '{"name":"s13","private":true,"scripts":{"dev":"vite --host"},"devDependencies":{"vite":"^5"}}\n' >"$proj/package.json"
  git -C "$proj" init -q && git -C "$proj" add -A && git -C "$proj" -c user.name=s13 -c user.email=s13@invalid commit -qm s13
  if "$K" --project-dir "$proj" init >/dev/null; then
    sed -i 's/^\(  runtime:\).*/\1 "runsc"/' "$proj/.kennel/config.yaml"
    grep -n '^  runtime:' "$proj/.kennel/config.yaml" | sed 's/^/   config: /'
    defer "'$K' --project-dir '$proj' down --volumes --yes"
    if "$K" --project-dir "$proj" up; then
      cid="$(docker ps -q --filter label=com.docker.compose.project="kennel-s13gvisor$$" --filter label=com.docker.compose.service=agent)"
      rt="$(docker inspect --format '{{.HostConfig.Runtime}}' "$cid" 2>/dev/null)"
      [ "$rt" = "$RT" ] && result PASS "F1: the agent container runs under $RT" || result FAIL "F1: the agent container runs under '$rt'"
      "$K" --project-dir "$proj" verify --strict; rc=$?
      [ "$rc" -eq 0 ] && result PASS "F2: kennel verify --strict passes under $RT" || result FAIL "F2: kennel verify --strict (exit $rc; output above)"
      "$K" --project-dir "$proj" run --no-tty -- sh -c 'node --version && claude --version && cd /workspace && npm install --no-audit --no-fund --loglevel=error && echo NPM-OK'
      [ $? -eq 0 ] && result PASS "F3: node, claude and npm install work in the agent under $RT" || result FAIL "F3: node/claude/npm in the agent (output above)"
    else
      result FAIL "F: kennel up failed under $RT (output above)"
    fi
  else
    result FAIL "F: kennel init failed"
  fi
fi

summary
