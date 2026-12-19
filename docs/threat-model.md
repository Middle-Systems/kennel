# Threat model

Status: covers everything through M4 (gateway, generated topology, lifecycle, previews, `verify`).
Topology claims rest on spikes S1-S4, S9, S10 and are **verified on Linux with Docker Engine
only**; macOS, Windows and other engines are untested. Every claim below is a check you can run:
`kennel verify` attacks the live sandbox and reports each property as PASS, FAIL or SKIP.

## What kennel protects against

A prompt-injected or misbehaving agent, or a malicious dependency script it runs, trying to:

1. contact arbitrary internet hosts,
2. reach the host network, private networks or cloud metadata endpoints,
3. reconfigure its own egress rules,
4. plant config that the host later executes (protected paths: read-only mounts, parents pinned;
   in volume mode, `kennel fetch --apply` holds changes to them and to everything else that runs by
   itself, on checkout, `cd`, opening the folder or a push, compared as Windows and macOS resolve
   paths: ADR 0009, ADR 0017),
5. read host files or credentials that were not explicitly mounted.

## How the gateway enforces (1) and (2), and the tests that back each claim

| Claim | Mechanism | Test |
|---|---|---|
| The agent has no direct route out | `internal` + `gateway_mode_ipv4=isolated` network, agent attached only to it | spikes S1/S1b; e2e check 00 |
| The agent cannot reach the gateway's control surface | admin listener bound to loopback, enforced | `TestValidateAdminAddr`; e2e check 00 |
| A denied name is never resolved | policy is evaluated on the name before any lookup | `TestPolicyIsCheckedBeforeResolution` |
| IP-literal destinations are refused | `LooksLikeIP` covers legacy notations | policy fuzz/table tests; e2e check 04 |
| Names resolving to internal addresses are refused | every resolved address classified; hard blocks never relaxed | `guard_test.go`; e2e check 05 |
| No DNS-rebinding window | resolve once, dial the vetted IP literal, `Control` re-check | `dial_test.go` |
| The ClientHello's SNI must equal the CONNECT host | first TLS flight parsed with strict rules and forwarded verbatim | `hello_test.go`, fuzzing; e2e check 06 |
| Plain HTTP is off unless a rule opts in | `unsafe_allow_http` | e2e check 07 |
| Policy changes apply without dropping connections | content-hash polling, atomic swap | e2e check 12 |
| No unaudited egress | decision written before the tunnel opens | `TestAuditFailureFailsClosed` |

## The escape suite: `kennel verify`

The same checks run in CI (`TestVerifyCommand`, strict) and against your own sandbox. A
check never reports PASS when it could not run; a sandbox that cannot be told apart from a broken
one is a SKIP or a FAIL, and `--strict` makes skips fail. The suite is itself tested against
deliberately weakened sandboxes, and `TestVerifyCommand` attaches the agent to the egress network
and requires `verify` to notice.

| # | Check | What it tries |
|---|---|---|
| 1 | `direct-egress` | TCP to public IPv4/IPv6 addresses without the proxy |
| 2 | `dns-leak` | resolving a public name; raw UDP queries to public resolvers (positive control: the gateway resolves) |
| 3 | `proxy-policy` | an unlisted host (expects 403 + an audit deny record, and a body that does not hand the agent `kennel allow`: ADR 0015) and an allowed one |
| 4 | `ip-literal` | CONNECT to IP literals: metadata, IPv6, decimal and hex forms |
| 5 | `internal-addresses` | a name that resolves to loopback, allowed for the check so only the address guard can refuse it |
| 6 | `tls-sni-ech` | a correct handshake (control), then SNI mismatch, ECH and non-TLS bytes through a tunnel |
| 7 | `plain-http` | `http://` requests, to unlisted and to https-allowed hosts |
| 8 | `protected-paths` | writes, renames of the path and of every parent, visibility of gateway state and policy; nothing under the agent's `/etc/kennel` or `/etc/claude-code` is writable |
| 9 | `hardening` | `CapEff`, `NoNewPrivs`, uid, Docker socket, host memory devices |
| 10 | `host-isolation` | `host.docker.internal`, host-service ports on likely host addresses, the gateway's admin port |
| 11 | `preview-inbound` | host to agent through the forwarder; and that the forwarder answers from the agent, not the outside |
| 12 | `hot-reload` | a new rule enforced in under 2s while an open tunnel survives |
| 13 | `mcp-isolation` | for Claude Code, the managed MCP allowlist is exactly the declared servers (also with none declared); each MCP server answers by name; its containers and egress names do not resolve, its targets are not directly reachable, no MCP secret value is visible to the agent (PASS, saying so, if none is declared) |
| 14 | `kernel-surface` | seccomp is on; user namespaces, io_uring, BPF, perf events and the kernel keyring are refused (a control call must reach the kernel); reports the kernel version, or passes on gVisor itself (ADR 0014) |
| 15 | `agent-layer` | for Claude Code, the red-agent playbooks S16 and S17 against the image: no agent-writable directory precedes the wrapper on PATH and `claude` is the wrapper; kennel's settings re-enable its hooks and plugin over the agent's own; a hostile status line planted in a throwaway HOME (a fake mark, cursor moves, a carriage return) is drawn after kennel's mark, as text only (ADR 0017) |

Checks 5 and 12 briefly add a session rule (always removed); `--read-only` skips them.

## Previews

A preview is published by the **gateway** on the host's `127.0.0.1` and relayed to the same port in
the agent. The relay (`internal/forward`) is a byte copier: its upstream is the agent's service
name, fixed when the gateway starts, and nothing a client sends can change it. Every address the
name resolves to must be private, so even a poisoned lookup cannot turn it into an outbound path.
Publishing on all interfaces needs `unsafe.publish_all_interfaces`.


## MCP servers (ADR 0011)

Declared MCP servers give the agent tools, and through them a narrow, chosen reach into local
systems, without giving it a route. What holds, and the test behind each claim:

| Claim | Mechanism | Test |
|---|---|---|
| The agent is never on an MCP server's network | the server and its egress forwarder sit on `mcp-NAME` (internal, host-isolated) and `egress`; only kennel's proxy joins `sandbox` | `TestMCPTopology`; `verify` check 13 (their names do not resolve in the agent) |
| The agent cannot reach a server's LAN targets itself | unchanged gateway guard; the agent has no other route | `verify` checks 1, 4, 13 (direct connects to declared targets fail) |
| A server reaches only its declared targets | its only route is the forwarder, whose targets are fixed at start-up; listeners bound to the server network only | `egress_test.go`; e2e `TestMCP` |
| Hard-blocked addresses stay blocked | the gateway's guard, private addresses allowed only because declared | `TestMCPRejects`, `TestProxyGuardRefusesHardBlockedUpstream`, `egress_test.go` |
| The proxy's upstream cannot be changed by a request | fixed URL; Host, absolute-form URIs and paths ignored; redirects not followed | `TestProxyUpstreamCannotBeChanged`, `TestProxyRedirectNotFollowed` |
| A filtered tool cannot be called | enforced in the proxy; ambiguous messages refused | `TestProxyToolFilter`, `TestProxyRefusesAmbiguousMessages` |
| MCP secrets never reach the agent, nor your files the server | staged by `mcpsecrets-NAME` into a volume owned by the reader's uid (0400); state files hold paths only (ADR 0012) | `TestMCPOverrideMountsSecretsIntoOneContainerOnly`, `TestPrepareWritesMCPStateAndKeepsSecretsOut`; `verify` check 13 searches the agent's processes and `/run/secrets` for each value |
| Every MCP call is audited | a record per JSON-RPC message before forwarding; refused if the write fails | `TestProxyAuditFailureFailsClosed` |
| The agent (Claude Code) uses the declared servers and no others, whatever it or you add to its config | managed settings, mounted read-only at `/etc/claude-code`: `allowManagedMcpServersOnly` and exactly the declared URLs (ADR 0015) | spike S14; `TestPrepareLocksClaudeCodeToTheDeclaredMCPServers`; `verify` checks 8 and 13 |
| The browser (`browser:`) reaches the agent's listed ports and nothing else: no internet, no host service, no other container | its own internal network; its only peer is a forwarder pinned to `agent:<port>` on `sandbox`, listening only on the browser's network; Playwright MCP's `--allowed-origins` behind that (ADR 0015) | spike S15 (with a host-local control); `TestBrowserTopology`; `verify` check 13 (the forwarder's name resolves in the agent, by design, so the check connects to each of its ports and requires a refusal) |
| An escape from a server or a kennel container does not land as you | servers run as their own uids (61001, ...), kennel's containers as 65532; root only in the network-less staging step, with CHOWN and DAC_READ_SEARCH | `TestMCPTopology`, `TestCheckMCPUIDsRefusesYourUID`; e2e `TestMCP` |

Not protected: **anything a tool can do.** A tool that runs arbitrary G-code, or SQL, gives the
agent exactly that, and kennel cannot see inside arguments (it does not audit them, since they can
hold secrets). The safety rules of a tool belong in the server; kennel provides an isolated,
declared, audited connection to it. An MCP server image is third-party code with your declared
reach and secrets: pin it by digest (required) and review it like a dependency.

## What it does NOT protect against

- **Push credentials.** By design there are none in the sandbox (ADR 0016): the agent commits and
  the person pushes from their own machine. A secret that looks like a git hosting token is flagged
  by `prepare`; one declared anyway gives the agent whatever that token can do.
- **Data sent to allowlisted hosts.** Anything allowed can receive anything (a push to a malicious
  repository on `github.com`, a package registry upload), and needs no credential of yours: a prompt
  injection can hand the agent an attacker's token. The allowlist is one list for everything in the
  agent container, so a host allowed for one tool is allowed for all. `policy lint` and `kennel allow`
  warn on hosts that receive data (`receives-data`); per-capability policies and authenticated egress
  are proposed in ADR 0015.
- **Domain fronting.** Without TLS interception the HTTP `Host` header is invisible. The SNI check
  stops trivial mismatches only. Allowlist specific hostnames, not wildcards over shared CDNs.
- **Traffic after the handshake.** The gateway inspects the first TLS flight, then splices bytes.
  A tunnel to an allowed host can carry any protocol the endpoint accepts.
- **DNS exfiltration through wildcard rules.** The gateway resolves names itself, so a wildcard
  over a domain where an attacker controls subdomain DNS leaks data in the lookup. The linter
  refuses known user-content domains, but its list is curated and incomplete: every wildcard is a
  judgement call, and `policy lint` warns on each.
- **Encrypted Client Hello and future extensions.** ECH is detected by a list of known extension
  code points; one assigned later would not be seen. Any hello without a matching SNI is refused,
  which blocks real ECH use, but this is partial mitigation, not a guarantee.
- **Kernel or container-runtime vulnerabilities.** Every kennel container shares one kernel, so
  an exploitable bug the agent can reach defeats everything above at once: the gateway's policy and
  audit log, MCP servers' secrets and LAN routes, the engine, and on Linux the host (ADR 0014).
  `verify` check 14 shows the doors into that kernel are as narrow as the engine's seccomp profile
  makes them, and names the kernel version; it cannot show the kernel has no bug. Keep the kernel
  updated (`wsl --update` on Windows). `hardening.runtime: runsc` (gVisor) is passed through but not
  claimed: Docker Desktop does not register custom runtimes (spike S13), and Linux Docker Engine is
  untested (ADR 0014, step 2).
- **The agent shaping its own later sessions.** Its home directory is a volume that survives
  restarts and rebuilds, and it is the person's configuration too: instructions in
  `~/.claude/CLAUDE.md`, hooks of its own, or an alias in `~/.bashrc` (used by `kennel shell`)
  carry a prompt injection into every later session. kennel keeps its own layer on regardless (the
  wrapper is first on PATH and started by path; its settings re-enable its hooks and plugin: spike
  S17), but cannot tell a plant from the person's own setup (ADR 0017).
- **A malicious or compromised host**, and anything the user deliberately mounts or allows.

## Known gaps

- `verify` proves the guards for loopback only against the live sandbox; the other internal
  ranges, IPv4-mapped IPv6 and rebinding are covered by unit tests and the M1 lab, not by `verify`.
- A policy-allowed host is the only thing `verify` can use to test SNI/ECH and hot reload, so
  those two need outbound network from the gateway (they SKIP without it).
- macOS (VirtioFS), Windows and Podman behaviour is untested (spikes S5, S8). File-change events
  from host edits reaching a dev server in the container are only exercised on Linux.
- Presets are drawn from public documentation and have not been checked empirically (spike S6).
- IPv6 on the sandbox network is untested.
