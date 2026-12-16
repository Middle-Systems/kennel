# Changelog

## Unreleased

- Initial development; see PROJECT_SPEC.md milestones M0-M5.
- Renamed from the working name `cellwall` to Kennel (`kennel`, `.kennel/`, `KENNEL_*`); MIT licence.
- MCP servers (`mcp.servers`): local images or remote endpoints behind a per-server audit proxy with a tool filter; fixed-target egress for local servers; `verify` check 13 (ADR 0011).
- `kennel up` now removes containers of services no longer in the compose file (`--remove-orphans`).
- Go 1.26.12 (from 1.26.10): fixes GO-2026-7052, -7051, -7049 and -6859 in net/http, which govulncheck reports as reachable from the gateway and the MCP proxy.
- `kennel version` shows the source commit for source builds too; `kennel up` refuses a gateway image built from a different commit than the CLI, and generated files this kennel would not generate (it used to warn and start anyway). Gateway failures show each log line once and diagnose an unwritable audit log for the project at hand.
- Agent integration (ADR 0013): a `claude` wrapper in the image starts Claude Code with kennel's status line (your own status line kept, plus a context bar and restart notices), a session briefing for the model, and the project's MCP servers, for every launch path; `kennel-status` prints the same notices for any agent.
- MCP servers can declare extra HTTP routes kennel's proxy forwards (uploads: `routes: [{path: /agent/files/, methods: [PUT], max_body: 150m}]`), streamed, bounded and audited; never the MCP path.
- MCP remote servers over https can authenticate kennel with a client certificate (mutual TLS) and name the server certificate's host (`tls: {ca, client_cert, client_key, server_name}`, all secrets); the key stays in kennel's proxy. New guide: docs/mcp.md.
- `verify` check 14, `kernel-surface` (ADR 0014): the seccomp filter is on and user namespaces, io_uring, BPF, perf events and the kernel keyring are refused, with a control call proving the probe reaches the kernel; reports the kernel version. The threat model now says what a kernel escape costs.
- The secure path is the easy path (ADR 0015): a refused request now tells the agent to report the need and not to route around it or ask you to widen the sandbox, instead of handing it `kennel allow` (`verify` check 3 now fails if the 403 body contains it); the session briefing says the same. `policy lint` and `kennel allow` warn on hosts that receive data (`receives-data`: forges, paste and file-drop sites, webhooks, cloud storage APIs).
- Claude Code in the agent uses the declared MCP servers and no others (ADR 0015, spike S14): `prepare` writes managed settings (`allowManagedMcpServersOnly`, exactly the declared URLs, an empty list when none) mounted read-only at `/etc/claude-code`; `verify` check 13 checks them in the agent.
- `verify` check 8 failed on every sandbox since ADR 0013 (it refused any `/etc/kennel` in the agent, which now legitimately holds kennel's read-only files); it now checks that the gateway's policy is not there and that nothing under `/etc/kennel` or `/etc/claude-code` is writable by the agent. `kennel init` no longer warns that volume mode is not ready.
- Spike S13: gVisor cannot be used on Docker Desktop (4.92 stores a custom `runtimes` entry but its daemon never registers it); recorded in ADR 0014. The S13 setup script follows gVisor's release tarballs.
- `kennel up` checks that the engine has the runtime `hardening.runtime` names before building, and explains a missing one (on Docker Desktop: custom runtimes are not registered, spike S13) instead of failing inside `compose up`.
- Every agent image now installs python3: `kennel verify` needs it for its probes, and Go-only (and other) projects failed every check without it.
- Containers no longer run as your uid (ADR 0012): the gateway and MCP proxies/forwarders run as 65532 and write their audit logs to Docker volumes it owns (read with `kennel logs`, now also `--mcp NAME [--egress]`; `.kennel/state/audit` is no longer written), each MCP server as its own uid (61001, ... or `user:`), and MCP secrets are staged for the reader by a network-less `mcpsecrets-NAME` step instead of mounted.
