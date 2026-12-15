# Troubleshooting

Start with `kennel doctor`; it checks the engine, its version and the network features kennel
relies on, and prints the next command for anything it finds.

| Symptom | Cause | Fix |
|---|---|---|
| `the gateway image ... does not exist, and this ... build of kennel cannot make one` | A development build on macOS/Windows has no embedded gateway. | Install a release build, or pass `--gateway-image <ref>`. |
| `docker engine too old` / isolated network unsupported | `gateway_mode_ipv4: isolated` needs Docker 28+. | Upgrade Docker (`kennel doctor`). |
| A host is refused with 403 | Not in the policy. | `kennel logs --denied`, then `kennel allow <host>` (add `--save` to keep it). |
| `fetch` says nothing to fetch | The agent has not committed. | Commit inside the sandbox (`kennel shell`), then fetch again. |
| `fetch --apply` stops at protected files | The agent changed files that can run code on your machine (hooks, `.gitattributes`, CI). | Review with `kennel fetch`, then `--allow-protected` if you accept them. |
| Files missing in the sandbox | Volume mode copies tracked and untracked-but-not-ignored files only. | Commit or `git add` them, or use `--workspace bind`. |
| Slow file access on macOS/Windows | Bind mount across the VM. | Use volume mode (the default there). |

## Containers fail with `unknown command "mcp-proxy"` (or another kennel command)

The gateway image (`kennel-gateway:local`) holds a different `kennel` than the one you are running.
Official releases carry the matching Linux binary and rebuild the image themselves; a kennel built
from source on macOS or Windows cannot. `kennel up` now checks this (it asks the image which commit
it was built from, see `kennel version`) and refuses a mismatch with these commands. Rebuild the image
from the same checkout as your kennel, then `kennel up`:

    # Linux, or anywhere with make and sha256sum
    make gateway-image

    # Windows (Git Bash) or macOS without make: match the engine's architecture
    docker info --format '{{.Architecture}}'      # x86_64 -> amd64, aarch64 -> arm64
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/kennel-linux ./cmd/kennel
    MSYS_NO_PATHCONV=1 docker build -f internal/gatewayimage/Dockerfile --build-arg BINARY=kennel-linux -t kennel-gateway:local dist

## The gateway or an MCP proxy exits with `audit: open log: permission denied`

kennel's containers run as uid 65532 and write their audit logs to Docker volumes that take their
ownership from the image's `/var/log/kennel` when first created (ADR 0012). A volume first created
from an older image (one without that directory) is root-owned. Rebuild the image (above), then
remove the stale volume and start again:

    kennel down
    docker volume ls | grep audit          # e.g. kennel-myproject_audit
    docker volume rm kennel-myproject_audit
    kennel up

Logs from before ADR 0012 stay in `.kennel/state/audit` on the host; kennel no longer writes there.

## `kennel up` refuses: "generated files differ from what this kennel generates"

`.devcontainer/` (or `.devcontainer/kennel/`) was generated for another configuration or by another
kennel version. Starting from it would run a sandbox that does not match the kennel you are using,
which fails in confusing ways (a gateway that cannot write its log, unknown commands). Run
`kennel init`: the listed files are unmodified kennel files, so nothing of yours is overwritten. If
`init` keeps a file because you edited it, `kennel init --force` regenerates it.

## Which kennel is this?

`kennel version` prints the commit a build came from, also for `go build`/`go install` source
builds (`-dirty` when the checkout had uncommitted changes). If it disagrees with what you expect,
another `kennel` is earlier on your PATH: `which -a kennel` lists them all.

## Updating a source build (kennel developers)

After pulling new kennel commits (`kennel fetch --apply` inside a kennel-managed checkout), rebuild
the CLI and the matching gateway image in one go, and optionally apply them to a project:

    bash scripts/dev-update.sh ../my-project

It stops at the first problem (without closing your terminal) and says what it was.
