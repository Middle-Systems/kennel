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

# gVisor publishes each release as a tarball per architecture with a .sha512 beside it
# (releases/release/<version|latest>/<arch>/gvisor.tar.bz2, seen in the bucket listing in December
# 2026; the older releases/release/latest/<arch>/runsc is gone). The tarball's checksum is checked
# before anything is unpacked, and only runsc is kept. S13_GVISOR_TARBALL overrides the URL, e.g. to
# pin a dated release instead of latest.
tarball="${S13_GVISOR_TARBALL:-https://storage.googleapis.com/gvisor/releases/release/latest/$arch/gvisor.tar.bz2}"
echo "download:    $tarball"
docker run --rm -i -v "$root:/vld" -e URL="$tarball" "$DL" sh -s <<'SH' || stop "nothing was staged (the reason is above)"
set -e
rm -rf /vld/kennel-gvisor.new && mkdir -p /vld/kennel-gvisor.new && cd /vld/kennel-gvisor.new
trap 'cd /; rm -rf /vld/kennel-gvisor.new' EXIT
wget -q -O release.tar.bz2 "$URL" || { echo "could not download $URL"; exit 1; }
wget -q -O release.sha512 "$URL.sha512" || { echo "could not download $URL.sha512"; exit 1; }
want=$(head -n 1 release.sha512 | cut -d' ' -f1)
got=$(sha512sum release.tar.bz2 | cut -d' ' -f1)
[ -n "$want" ] && [ "$want" = "$got" ] || { echo "checksum mismatch: published ${want:-nothing}, downloaded $got"; exit 1; }
echo "checksum:    SHA-512 matches the published one"
mkdir x && tar -xjf release.tar.bz2 -C x || { echo "could not unpack the tarball; it holds:"; tar -tjf release.tar.bz2 | head -40; exit 1; }
r=$(find x -type f -name runsc | head -n 1)
[ -n "$r" ] || { echo "no runsc in the tarball; it holds:"; find x -type f | head -40; exit 1; }
echo "found:       ${r#x/} (other files in the tarball are not kept)"
mv "$r" ./runsc && chmod 0755 runsc && rm -rf x release.tar.bz2 release.sha512
./runsc --version
trap - EXIT
cd / && rm -rf /vld/kennel-gvisor && mv /vld/kennel-gvisor.new /vld/kennel-gvisor
SH

cat <<EOF

runsc is staged at $dir/runsc (from a checksum-verified release tarball).

Register it with the daemon. Add this to the daemon configuration, keeping what is already there:

  "runtimes": {
    "runsc": { "path": "$dir/runsc" }
  }

  Docker Desktop: Settings > Docker Engine, edit the JSON, "Apply & restart".
  Linux:          sudo editor /etc/docker/daemon.json, then: sudo systemctl restart docker

Then run:  bash spikes/s13_gvisor.sh
To undo:   bash spikes/s13_gvisor_setup.sh --undo   (and remove the entry)
EOF
