#!/usr/bin/env bash
# Resolve kennel's pinned images (internal/pins/pins.go) to digests and read the versions inside them.
# Run on a machine with Docker and registry access, never in the sandbox. Changes nothing: it prints
# the const blocks for pins.go, which are then reviewed like any other dependency change.
#
# For each image: the tag is resolved to its digest, the image is pulled by that digest, and the
# Debian release and toolchain version are read from inside it. A tag that does not exist, or an
# image on another Debian release than the base, is reported as FAIL and nothing is printed for it.
#
# dotnet is the exception: the agent image copies only /usr/share/dotnet out of it (a portable SDK
# build), so its own distro does not matter, and Microsoft publishes .NET 10 for Ubuntu, not trixie.
# What matters is that the copy runs on the new base with the packages kennel installs for it, so
# that is what is checked: a throwaway image of exactly that creates, builds and runs a console app.
#
# Usage: bash scripts/update-pins.sh [release]    (default: trixie)
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' # Git Bash: keep /etc/... paths as they are

release="${1:-trixie}"
docker="$(command -v docker)"
if [ -z "$docker" ]; then echo "STOP: docker not found on PATH" >&2; exit 1; fi

# name | candidate tags, first that exists wins | command printing the toolchain version
# Node stays on 24 (LTS to 2028-04): from 25 on, Node no longer ships corepack, which the agent
# image uses to provide pnpm and yarn (`corepack enable`); the check below refuses an image without it.
images=(
  "debian|debian:$release-slim|true"
  "node|node:24-$release-slim|node --version"
  "golang|golang:$release|go version"
  "rust|rust:slim-$release|rustc --version"
  "dotnet|mcr.microsoft.com/dotnet/sdk:10.0-$release-slim mcr.microsoft.com/dotnet/sdk:10.0-$release mcr.microsoft.com/dotnet/sdk:10.0-noble|dotnet --version"
)

# The packages the agent image installs for dotnet (internal/gen/model.go, "dotnet").
dotnet_apt="libicu76 libssl3t64 zlib1g libgcc-s1 libstdc++6"

# dotnet_on_base <base ref> <dotnet ref>: build the base with dotnet copied in, then a console app.
# No build context (the Dockerfile comes on stdin); the build's output is printed only on failure.
dotnet_on_base() {
  "$docker" build --progress=plain --no-cache - 2>&1 <<EOF
FROM $2 AS sdk
FROM $1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates $dotnet_apt
COPY --from=sdk /usr/share/dotnet /usr/share/dotnet
ENV DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
RUN /usr/share/dotnet/dotnet new console -o /tmp/app && /usr/share/dotnet/dotnet run --project /tmp/app
EOF
}

fail=0
base_ref=""
consts=""
versions=""
want_debian=""
for entry in "${images[@]}"; do
  IFS='|' read -r name tags vcmd <<<"$entry"
  ref=""
  for tag in $tags; do
    digest="$("$docker" buildx imagetools inspect "$tag" --format '{{.Manifest.Digest}}' 2>/dev/null)"
    if [ -n "$digest" ]; then ref="$tag@$digest"; break; fi
  done
  if [ -z "$ref" ]; then
    echo "FAIL  $name: none of these tags exists: $tags"; fail=1; continue
  fi
  if ! "$docker" pull -q "$ref" >/dev/null 2>&1; then
    echo "FAIL  $name: could not pull $ref"; fail=1; continue
  fi
  out="$("$docker" run --rm --network none --entrypoint sh "$ref" -c "cat /etc/debian_version; $vcmd" 2>&1)"
  deb="$(printf '%s\n' "$out" | head -n 1)"
  ver="$(printf '%s\n' "$out" | sed -n 2p)"
  [ -z "$want_debian" ] && want_debian="${deb%%.*}" base_ref="$ref"
  if [ "$name" = dotnet ]; then
    os="$("$docker" run --rm --network none --entrypoint sh "$ref" -c '. /etc/os-release; echo "$PRETTY_NAME"' 2>&1)"
    if ! log="$(dotnet_on_base "$base_ref" "$ref")"; then
      echo "FAIL  $name: the SDK from $os does not build a console app on Debian $want_debian with: $dotnet_apt"
      printf '%s\n' "$log" | tail -n 25 | sed 's/^/        | /'
      fail=1; continue
    fi
    deb="$want_debian (SDK copied from $os, console app built and run)"
  elif [ "$name" = node ] && ! "$docker" run --rm --network none --entrypoint sh "$ref" -c 'command -v corepack' >/dev/null 2>&1; then
    echo "FAIL  $name: no corepack in $ref (the agent image runs \`corepack enable\` for pnpm and yarn)"; fail=1; continue
  elif [ "${deb%%.*}" != "$want_debian" ]; then
    echo "FAIL  $name: Debian $deb, but the base is Debian $want_debian ($ref)"; fail=1; continue
  fi
  echo "PASS  $name: Debian $deb${ver:+, $ver}"
  consts="$consts	$name = \"$ref\""$'\n'
  [ -n "$ver" ] && versions="$versions	$name: $ver"$'\n'
done

echo
echo "---- paste everything below this line back (pins.go names: Debian, Node, Golang, Rust, Dotnet)"
printf '%s' "$consts"
echo "---- toolchain versions"
printf '%s' "$versions"
if [ "$fail" -ne 0 ]; then echo "---- INCOMPLETE: see FAIL lines above"; fi
