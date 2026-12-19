#!/usr/bin/env bash
# Rebuild kennel from this checkout, its gateway image to match, and optionally apply it to a project.
# For source builds (macOS, Windows/Git Bash, Linux); release installs do all of this themselves.
#
#   bash scripts/dev-update.sh                     # rebuild the CLI and the gateway image
#   bash scripts/dev-update.sh ../print-me-this    # ...then `kennel init` and `kennel up` there
#
# Run it as a script (not pasted), so a failure stops it without closing your terminal.
set -euo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' # Git Bash: do not rewrite Linux paths for docker

repo="$(cd "$(dirname "$0")/.." && pwd)"
project="${1:-}"
step() { printf '\n== %s\n' "$*"; }
fail() { printf '\nSTOP: %s\n' "$*" >&2; exit 1; }

cd "$repo"
head="$(git rev-parse --short=7 HEAD)"
step "kennel source: $repo at $head"

step "building the kennel CLI"
bin="$(go env GOPATH)/bin/kennel$(go env GOEXE)"
mkdir -p "$(dirname "$bin")"
# Build beside it, then swap: Windows cannot overwrite a running kennel.exe (a `kennel run` session
# holds it open), but it can rename it.
go build -o "$bin.new" ./cmd/kennel
if [ -e "$bin" ]; then
  rm -f "$bin.old" 2>/dev/null || true
  mv -f "$bin" "$bin.old"
fi
mv -f "$bin.new" "$bin"
"$bin" version
"$bin" version | grep -q "commit $head" || fail "$bin does not report commit $head"
onpath="$(command -v kennel || true)"
if [ -n "$onpath" ] && ! kennel version | grep -q "commit $head"; then
  printf 'note: `kennel` on your PATH (%s) is a different build; this script uses %s.\n' "$onpath" "$bin"
  printf '      Put %s first in PATH (or delete the other one) so plain `kennel` matches.\n' "$(dirname "$bin")"
fi

step "building the gateway image kennel-gateway:local"
case "$(docker info --format '{{.Architecture}}')" in
  aarch64 | arm64) arch=arm64 ;;
  *) arch=amd64 ;;
esac
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -o dist/kennel-linux ./cmd/kennel
docker build -q -f internal/gatewayimage/Dockerfile --build-arg BINARY=kennel-linux -t kennel-gateway:local dist

if [ -n "$project" ]; then
  [ -d "$project/.kennel" ] || fail "$project has no .kennel directory"
  step "applying to $project"
  cd "$project"
  "$bin" init
  "$bin" up
fi
step "done: kennel $head"
