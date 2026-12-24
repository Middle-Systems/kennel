#!/usr/bin/env bash
# Pin OpenSpec, which every agent image carries: resolve @fission-ai/openspec at VERSION (default:
# the registry's latest, printed below) into a package-lock.json whose integrity hashes make `npm ci`
# refuse different bytes, using the Node image kennel already pins. Nothing is executed from the
# packages (--ignore-scripts). Set OpenSpecVersion in internal/pins/pins.go to the version printed.
#
#   bash scripts/update-openspec-lock.sh                 # write internal/pins/openspec/ here
#   bash scripts/update-openspec-lock.sh --into-sandbox  # write it into the running kennel sandbox
#                                                        # of this repository (for the agent to review)
#
# Run it as a script (not pasted), so a failure stops it without closing your terminal.
set -euo pipefail
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' # Git Bash: do not rewrite Linux paths for docker

repo="$(cd "$(dirname "$0")/.." && pwd)"
node="$(sed -n 's/^[[:space:]]*Node = "\(.*\)"$/\1/p' "$repo/internal/pins/pins.go")"
[ -n "$node" ] || { echo "STOP: could not read the pinned Node image from internal/pins/pins.go" >&2; exit 1; }
VERSION="${OPENSPEC_VERSION:-$(docker run --rm "$node" npm view @fission-ai/openspec version --loglevel=error)}"
[ -n "$VERSION" ] || { echo "STOP: could not resolve the latest @fission-ai/openspec version" >&2; exit 1; }
echo "node image:  $node"
echo "package:     @fission-ai/openspec@$VERSION"

# package.json in, a tar of package.json + package-lock.json out: no host paths cross into docker.
lock() {
  printf '{\n  "name": "kennel-openspec",\n  "version": "0.0.0",\n  "private": true,\n  "dependencies": {\n    "@fission-ai/openspec": "%s"\n  }\n}\n' "$VERSION" |
    docker run --rm -i "$node" sh -c '
      set -e; mkdir /w && cd /w && cat > package.json
      npm install --package-lock-only --ignore-scripts --no-audit --no-fund --loglevel=error >&2
      tar -cf - package.json package-lock.json'
}

if [ "${1:-}" = "--into-sandbox" ]; then
  project="kennel-$(basename "$repo" | tr 'A-Z' 'a-z' | sed 's/[^a-z0-9_-]\{1,\}/-/g; s/^[-_]*//; s/[-_]*$//')"
  agent="$(docker ps -q --filter "label=com.docker.compose.project=$project" --filter label=com.docker.compose.service=agent)"
  [ -n "$agent" ] || { echo "STOP: no running agent container for compose project $project (run kennel up)" >&2; exit 1; }
  lock | docker exec -i "$agent" sh -c 'd=/workspace/internal/pins/openspec; mkdir -p "$d" && tar -xf - -C "$d" && wc -l "$d"/package.json "$d"/package-lock.json'
  echo "written into the sandbox ($project); the agent reviews and commits it"
else
  mkdir -p "$repo/internal/pins/openspec"
  lock | tar -xf - -C "$repo/internal/pins/openspec"
  wc -l "$repo/internal/pins/openspec/package.json" "$repo/internal/pins/openspec/package-lock.json"
fi
echo "OpenSpecVersion = \"$VERSION\"  (set this in internal/pins/pins.go)"
