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

The gateway image (`kennel-gateway:local`) holds an older `kennel` than the one that generated
your compose file. Official releases carry the matching Linux binary and rebuild the image
themselves; a kennel built from source on macOS or Windows cannot, and reuses whatever image
exists (`kennel up` warns about this). Rebuild it from the same source, then `kennel up`:

    # Linux, or anywhere with make and sha256sum
    make gateway-image

    # Windows (Git Bash) or macOS without make: match the engine's architecture
    docker info --format '{{.Architecture}}'      # x86_64 -> amd64, aarch64 -> arm64
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/kennel-linux ./cmd/kennel
    MSYS_NO_PATHCONV=1 docker build -f internal/gatewayimage/Dockerfile --build-arg BINARY=kennel-linux -t kennel-gateway:local dist
