#!/usr/bin/env bash
# S13 setup: put gVisor's runsc where your Docker daemon can run it, and print the one config
# change that registers it. It changes nothing in your engine's configuration itself.
#
#   bash spikes/s13_gvisor_setup.sh          # stage runsc, print the daemon.json change
#   bash spikes/s13_gvisor_setup.sh --undo   # remove the staged copy (then remove the config entry)
#
# Works the same on Docker Desktop (Windows, macOS) and Docker Engine (Linux): runsc is downloaded,
# checked against its published SHA-512, and copied into the daemon's own data directory by a
# throwaway container, because on Docker Desktop that directory lives in Docker's VM, the only
# filesystem the daemon can execute from, and it survives VM restarts. Run it as a script (not
# pasted), so a failure stops it without closing your terminal.
source "$(dirname "$0")/lib.sh"

stop() { printf '\nSTOP: %s\n' "$*" >&2; exit 1; }
DL="alpine:3.20"
root="$(docker info --format '{{.DockerRootDir}}' 2>/dev/null)" || stop "docker info failed: is Docker running?"
[ -n "$root" ] || stop "docker info did not report DockerRootDir"
arch="$(docker info --format '{{.Architecture}}')"
case "$arch" in
  x86_64|amd64) arch=x86_64 ;;
  aarch64|arm64) arch=aarch64 ;;
  *) stop "no gVisor release for architecture $arch" ;;
esac
dir="$root/kennel-gvisor"
echo "engine:      $(docker info --format '{{.OperatingSystem}}, kernel {{.KernelVersion}}')"
echo "data root:   $root (inside the engine's VM on Docker Desktop)"
echo "staging dir: $dir"

if [ "${1:-}" = "--undo" ]; then
  docker run --rm -v "$root:/vld" "$DL" rm -rf /vld/kennel-gvisor || stop "could not remove $dir"
  echo "removed $dir. Now delete the \"runsc\" entry under \"runtimes\" in the daemon configuration"
  echo "(Docker Desktop: Settings > Docker Engine; Linux: /etc/docker/daemon.json) and restart Docker."
  exit 0
fi

# Prove the bind mount is the daemon's own data root, not a same-named directory somewhere else: the
# helper container must find its own directory under containers/.
probe="$(docker run --rm -v "$root:/vld" "$DL" sh -c 'ls /vld/containers | grep -c "^$(hostname)"')"
[ "$probe" = "1" ] || stop "$root as seen by containers is not the daemon's data root (found $probe matches); staging there would prove nothing"
echo "check:       $root is the daemon's data root (a container found itself in containers/)"

# Where runsc lives has moved before (releases/release/latest/<arch>/ returned 404 in December
# 2026), so ask the bucket instead of guessing: list the objects under latest/, then under the newest
# dated release, and take the runsc built for this architecture. The checksum below still decides.
# S13_GVISOR_URL (the directory holding runsc and runsc.sha512) skips the discovery.
if [ -n "${S13_GVISOR_URL:-}" ]; then
  base="$S13_GVISOR_URL"
else
  found="$(docker run --rm -i -e ARCH="$arch" "$DL" sh -s <<'SH'
B=https://storage.googleapis.com/gvisor
case "$ARCH" in x86_64) ALT=amd64 ;; aarch64) ALT=arm64 ;; esac
keys() { wget -q -O- "$B?prefix=$1" | tr '<' '\n' | sed -n 's/^Key>//p'; }
newest=$(wget -q -O- "$B?prefix=releases/release/&delimiter=/" | tr '<' '\n' | sed -n 's/^Prefix>//p' \
  | grep -E '^releases/release/[0-9]{8}(\.[0-9]+)?/$' | sed 's|/$||' | sort | tail -n 1)
[ -z "$newest" ] || newest="$newest/"
for p in releases/release/latest/ $newest; do
  all=$(keys "$p")
  echo "$all" | grep -E '/runsc$' | sed 's/^/  candidate: /' >&2
  k=$(echo "$all" | grep -E "(^|/)($ARCH|$ALT)/(.*/)?runsc$" | head -n 1)
  if [ -n "$k" ] && echo "$all" | grep -qx "$k.sha512"; then echo "BASE=$B/${k%/runsc}"; exit 0; fi
done
echo "no runsc for $ARCH (or $ALT) with a .sha512 beside it under releases/release/latest/ or $newest" >&2
exit 1
SH
)" || stop "could not find runsc in the gVisor bucket (candidates above); set S13_GVISOR_URL to its directory"
  base="${found#BASE=}"
fi
echo "download:    $base"
docker run --rm -v "$root:/vld" "$DL" sh -c "
  set -e
  mkdir -p /vld/kennel-gvisor.new && cd /vld/kennel-gvisor.new
  wget -q '$base/runsc' '$base/runsc.sha512'
  sha512sum -c runsc.sha512
  chmod 0755 runsc
  ./runsc --version
  rm -rf /vld/kennel-gvisor && mv /vld/kennel-gvisor.new /vld/kennel-gvisor
" || {
  docker run --rm -v "$root:/vld" "$DL" rm -rf /vld/kennel-gvisor.new
  # Say which file failed and what the bucket really holds, so the next run can use the right URL.
  echo
  echo "diagnosis:"
  docker run --rm "$DL" sh -c "
    for u in '$base/runsc' '$base/runsc.sha512'; do
      printf '  %s -> ' \"\$u\"; wget -q --spider \"\$u\" 2>&1 && echo found || echo 'not found'
    done
    echo '  what exists under gvisor/releases/ (first entries):'
    wget -q -O- 'https://storage.googleapis.com/gvisor?prefix=releases/&delimiter=/' \
      | tr '<' '\\n' | sed -n 's/^Prefix>//p' | head -20 | sed 's/^/    /'
    echo '  and under releases/release/ (newest last):'
    wget -q -O- 'https://storage.googleapis.com/gvisor?prefix=releases/release/&delimiter=/' \
      | tr '<' '\\n' | sed -n 's/^Prefix>//p' | tail -5 | sed 's/^/    /'
  "
  stop "download or checksum failed; nothing was staged (paste the diagnosis above)"
}

cat <<EOF

runsc is staged at $dir/runsc (checksum verified).

Register it with the daemon. Add this to the daemon configuration, keeping what is already there:

  "runtimes": {
    "runsc": { "path": "$dir/runsc" }
  }

  Docker Desktop: Settings > Docker Engine, edit the JSON, "Apply & restart".
  Linux:          sudo editor /etc/docker/daemon.json, then: sudo systemctl restart docker

Then run:  bash spikes/s13_gvisor.sh
To undo:   bash spikes/s13_gvisor_setup.sh --undo   (and remove the entry)
EOF
