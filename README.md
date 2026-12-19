# kennel

**A hardened sandbox for coding agents.** kennel runs your agent in a dev container that has no
network path of its own: every request leaves through a policy-enforcing gateway in a separate
container the agent cannot modify, and every request is audited.

> **Status: pre-release (milestone M5, cross-platform and releases).** Verified in CI on Linux with
> Docker Engine; macOS and Windows results are tracked in [docs/platforms.md](docs/platforms.md).
> There are no tagged releases yet.

---

## Why kennel

A coding agent runs commands it wrote itself, with your files and often your credentials. kennel
gives it a full toolchain and keeps the blast radius small:

- **Deny-by-default egress.** The agent reaches only the hosts your policy allows, by name. IP
  literals, internal and cloud-metadata addresses are refused, and TLS SNI must match the host.
- **No credentials to steal.** Secrets are mounted as files you choose; no push credential is ever
  in the sandbox. You review and push the agent's work yourself
  ([ADR 0016](docs/decisions/0016-no-push-credentials-in-the-sandbox.md)).
- **Checkable claims.** `kennel verify` runs 15 escape attempts against the live sandbox and
  reports each one PASS, FAIL or SKIP, never a silent pass.
- **The secure path is the easy path.** Previews, tools, a browser and local systems are provided
  as scoped capabilities, so nobody needs to widen the sandbox to get work done
  ([ADR 0015](docs/decisions/0015-secure-path-of-least-resistance.md)).

## Features

| | |
|---|---|
| **Stack detection** | `kennel init` detects Node, Python, Go, Rust, Java, .NET, Ruby, PHP and polyglot repositories and generates a digest-pinned dev container. |
| **Agent integration** | Claude Code and the OpenSpec CLI are installed from integrity-pinned lockfiles, with a status line showing sandbox health ([ADR 0013](docs/decisions/0013-agent-integration.md)). |
| **Live policy** | `kennel allow` / `deny` take effect immediately and are confirmed against the running gateway; `kennel logs --denied` shows what was blocked. |
| **Previews** | `kennel ports add 5173` publishes a dev server on `127.0.0.1` through a fixed-upstream forwarder; hot reload works ([ADR 0008](docs/decisions/0008-previews-and-verify.md)). |
| **MCP servers** | Tools and local systems (a database, a printer) behind a per-server audit proxy with a tool filter, reaching only the targets you declare ([guide](docs/mcp.md)). |
| **Browser** | Chromium with Playwright MCP in its own container, limited to the agent's own dev servers ([ADR 0015](docs/decisions/0015-secure-path-of-least-resistance.md)). |
| **Volume mode** | On macOS and Windows the agent works on its own copy; `kennel fetch` imports its commits for review ([ADR 0009](docs/decisions/0009-volume-mode-and-fetch.md)). |
| **Protected paths** | Read-only mounts that the agent cannot rename around ([ADR 0002](docs/decisions/0002-protected-path-pinning.md)). |
| **Small gateway** | A 3 MB `FROM scratch` image that hot-reloads its policy and keeps the last good one. |

## How it works

    docker
     ├─ network `sandbox`   internal, isolated gateway mode
     │     agent ──HTTP(S)_PROXY──▶ gateway:3128
     └─ network `egress`    normal bridge
           gateway ──▶ internet   (only connections the policy allows)

- **agent**: your toolchain image, non-root, all capabilities dropped, on the `sandbox` network only.
- **gateway**: the `kennel` binary. It matches the policy on the host name, vets the resolved
  address, writes an audit record, then dials the vetted IP.

Details in [docs/architecture.md](docs/architecture.md); what is and is not protected in
[docs/threat-model.md](docs/threat-model.md).

## Requirements

- Docker Engine on Linux, or Docker Desktop / OrbStack on macOS, or Docker Desktop (WSL2) on Windows 11
- Go 1.26 or later, to build from source

## Installation

Build from source:

    git clone https://github.com/middle-systems/kennel.git
    cd kennel
    make build gateway-image     # writes dist/kennel

Once releases are published, `scripts/install.sh` installs one after verifying its checksum and
Sigstore signature (needs `cosign`); see [docs/releasing.md](docs/releasing.md).

## Quick start

In the repository you want the agent to work on:

    kennel init                  # detect the stack, write .kennel/ and .devcontainer/
    kennel run                   # start the sandbox if needed and open the agent in it
    kennel verify                # run the escape suite against the live sandbox

`kennel init` never overwrites a file it did not generate or that you edited, writes nothing if
anything conflicts, and a second run changes nothing. Use `--merge` beside an existing
devcontainer setup.

## Usage

| Command | Purpose |
|---|---|
| `kennel run [-- ARGS]` | Start the sandbox if needed and run the agent, e.g. `kennel run -- -p "fix the failing test"` |
| `kennel up` / `down [--volumes]` | Start or stop the sandbox |
| `kennel status` | Containers, network isolation, active policy and relaxations |
| `kennel shell` | A shell in the agent container |
| `kennel logs --denied` | What the policy blocked, grouped, with the command to allow it |
| `kennel allow HOST [--save]` | Allow a host for this session, or also write it to `.kennel/policy.yaml` |
| `kennel deny HOST` | Deny a host |
| `kennel ports ls` / `add` / `rm` | Manage dev-server previews on `localhost` |
| `kennel fetch [--apply]` | Volume mode: import the agent's commits, then fast-forward |
| `kennel verify [--strict]` | Escape suite against the live sandbox (`--strict` for CI) |
| `kennel policy lint` | Dangerous wildcards, private-range allows, weakened controls |
| `kennel doctor` / `version` | Check the host setup; print the version |

## Configuration

`kennel init` writes two files that are yours to edit and commit:

- `.kennel/config.yaml`: stacks, agent, workspace mode, secrets, ports, MCP servers, browser
- `.kennel/policy.yaml`: the egress policy ([format](docs/policy.md))

`.devcontainer/` is generated and digest-pinned; change it through the config and re-run
`kennel init`.

## Documentation

| | |
|---|---|
| [Architecture](docs/architecture.md) | Components, networks and the flow of a change |
| [Threat model](docs/threat-model.md) | What kennel protects against, and what it does not |
| [Policy](docs/policy.md) | The egress policy format |
| [MCP servers](docs/mcp.md) | Connecting tools and local systems |
| [Platforms](docs/platforms.md) | Linux, macOS and Windows differences and test results |
| [Troubleshooting](docs/troubleshooting.md) | Common problems and fixes |
| [Performance](docs/performance.md) | Proxy overhead and the regression gate |
| [Spikes](docs/spikes.md) | The experiments the design rests on |
| [Decisions](docs/decisions/) | Architecture decision records |

The spikes have changed the design more than once: a plain `internal` Docker network still lets
the agent reach host services on `0.0.0.0`; read-only mounts can be bypassed by renaming a parent
directory; a single-file bind mount never sees an atomically replaced policy. Each has a recorded
mitigation.

## Development

    make build gateway-image
    make test lint        # unit tests with the race detector, linters
    make e2e              # needs Docker: real containers, attacked from the agent
    make fuzz             # short fuzzing pass over the parsers and matcher
    make spikes           # the Docker-behaviour spikes behind the design

On macOS and Windows a development build needs `--gateway-image`, or `make gateway-image` on Linux.

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first: kennel is a
clean-room design, and security-relevant behaviour needs a test.

## Security

Please report vulnerabilities privately, not in a public issue; see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
