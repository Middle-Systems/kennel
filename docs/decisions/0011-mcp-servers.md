# 0011: MCP servers as the path to tools and local systems

Status: accepted (topology assumptions confirmed on Docker Desktop; the full stack not yet run live: see "Evidence").

## Context

The gateway is the agent's only way out, and it deliberately refuses private, loopback,
link-local and metadata addresses and IP literals. That is right for web egress, but leaves no
safe way to use local systems. The trigger: a project needs the agent to drive a Klipper/Moonraker
printer at 192.168.1.245. A gateway rule with `unsafe_allow_private` would hand the agent the whole
Moonraker API (raw G-code, firmware, heater limits); what is wanted is a narrow set of tools.

Invariant kept: **the agent has no route out except through components it cannot modify**, each
with a narrow, declared purpose.

## Decision

`mcp.servers` in `.kennel/config.yaml` (project file only, like `secrets` and `unsafe`) declares
MCP servers. Each is either:

- **local** (`image`, pinned by digest): kennel runs it, or
- **remote** (`remote: http(s)://host:port/path`): it already runs elsewhere (for example an
  always-on bridge on the printer's Raspberry Pi, whose safety rules must outlive the session).

Per server, kennel generates (all from the kennel image, which already ships one static binary):

```
agent --sandbox--> mcpproxy-NAME --mcp-NAME (internal)--> mcp-NAME --> mcpegress-NAME --egress--> declared targets
agent --sandbox--> mcpproxy-NAME --egress--> the one declared remote endpoint                 (remote)
```

- **`mcpproxy-NAME`** (`kennel mcp-proxy`) is the agent's only way in. It is on `sandbox` with the
  network alias `NAME`, so the agent uses `http://NAME:PORT/PATH`. It serves the MCP Streamable
  HTTP transport on exactly one path, is pinned to one upstream that no request can change, writes
  an audit record per JSON-RPC message *before* forwarding (fail closed), enforces an optional
  tool allow/deny list, and (remote servers) adds an auth header from a secret the agent never
  sees.
- **`mcp-NAME`** (local only) is on its own internal, host-isolated network and nothing else: it
  can reach only kennel's proxy and egress forwarder. It runs as a uid of its own (never root,
  never yours: ADR 0012) with every capability dropped, a read-only root filesystem and
  `no-new-privileges`.
- **`mcpegress-NAME`** (local, only if `egress` is declared) relays fixed ports to fixed
  `host:port` targets. The server dials `moonraker:7125`; the forwarder connects to
  `192.168.1.245:7125` and nowhere else. It listens only on its address on `mcp-NAME` (never on
  the shared `egress` bridge), and every connection is audited in the gateway's format.

### Why these choices

- **Named fixed forwarders, not a firewall, for server egress.** No `NET_ADMIN`, no iptables, the
  same on Docker Desktop, and it works with clients that ignore `HTTP_PROXY` (Node's `fetch`). The
  address guard is the gateway's: private addresses are allowed (they were declared), loopback,
  metadata, multicast and reserved ranges never are, and IP-literal targets in those ranges are
  refused when the config is validated.
- **One proxy per server, not one shared MCP gateway.** A shared process on every server's network
  would expose all of its listeners on all of them; isolation would rest on source-address checks.
  Separate containers make "the agent is never on a server's network" a property of the topology,
  which the generator test checks structurally.
- **Client configuration is not the boundary, so it is not `.mcp.json`.** kennel does not write
  the repository's `.mcp.json` (a user-owned, committed file: ADR 0006, and in volume mode it is
  writable by the agent anyway). It writes `.kennel/state/mcp/agent/mcp.json`, mounted read-only
  at `/etc/kennel/mcp/mcp.json`, and Claude Code is started with it (`--mcp-config`; since ADR 0013 by
  the `claude` wrapper in the image, so for every launch path, not only `kennel run`),
  which adds to the project's own servers. A rewritten client config could only point at things
  already on the sandbox network.
- **Secrets are files, staged for the reader.** kennel never reads a secret on the host, and cannot
  wrap an arbitrary image's entrypoint, so a local server gets `/run/secrets/<name>` (plus,
  optionally, a variable holding that *path*). Those are copies made by `mcpsecrets-NAME` for the
  server's uid; your files are never mounted into the server (ADR 0012). A remote server's auth
  secret is staged the same way for kennel's proxy, which reads it at start-up. Neither ever
  reaches the agent.
- **Tool filtering lives in the proxy**, where the agent cannot bypass it, rather than in Claude
  Code permissions. A message the proxy might read differently from the server (a repeated key,
  exactly or up to case) is refused outright: `encoding/json` folds key case with the last key
  winning, while servers read exact keys, which would otherwise let `{"name":"blocked",
  "NAME":"allowed"}` past the filter.
- **Arguments and results are never audited.** They can carry secrets and file contents. The audit
  record holds server, method, tool, rpc id, hashed session, action, status, JSON-RPC error code
  (best effort), duration and bytes.

### Relaxations and reporting

`prepare` lists every server: the URL the agent uses, the image or remote endpoint, everything it
can reach, its auth header and tool filter. Listed as relaxations: an auth secret sent over plain
`http://` (readable by anything on that network), and an egress target that is a name or public
address (possibly the internet; not checked by the gateway's policy).

## Evidence (spike S11, `spikes/s11_mcp_lan.sh`)

Items 1 and 2 pass on Windows / Docker Desktop (WSL2), 2026-12-14 (docs/spikes.md); Linux Docker
Engine and item 3 are still to run.

1. A container on a user-defined bridge reaches a LAN host on Docker Desktop/WSL2 and macOS (it
   does on Linux Docker Engine by NAT; unverified elsewhere).
2. Unprivileged binds below 1024 inside the kennel image (forwarders listen on the target's port,
   e.g. 80 for a webcam): relies on Docker's default `net.ipv4.ip_unprivileged_port_start=0`.
3. Claude Code reaches `http://NAME:PORT/PATH` directly (honours `NO_PROXY`, which lists the
   servers) and loads `--mcp-config` HTTP servers without an approval prompt.

## Not done (yet)

- Stdio-only MCP servers: wrap them in an HTTP adapter image (the image author's job for now).
- The legacy HTTP+SSE transport.
- Hot reload of the tool filter (a restart applies it).
- Spinning `internal/mcpgw` out as its own project. It is built to make that cheap: configured
  only by its versioned JSON documents, depending on kennel only for the address guard and the
  audit writer. Extract when the config has been stable in real use, a second consumer exists, and
  no existing project covers it.

## Addendum (2026-12-15): mutual TLS to remote servers

A remote `https` server can require a client certificate. `tls: {ca, client_cert, client_key,
server_name}` names secrets of that server; they are staged for kennel's proxy like the auth secret,
the proxy presents the certificate and verifies the server against the CA (as `server_name` when the
server is reached by an address its certificate does not name). The client key therefore lives only
in the proxy: better than a client certificate in the agent's environment, which the agent could read.
Tests: `TestProxyMutualTLS` (accepted with the right certificate; refused without one, with one from
another CA, and without `server_name` against an IP), `TestMCPRemoteMutualTLSIsValid`,
`TestMCPStateFilesMutualTLS`.

## Addendum (2026-12-15): declared extra routes

A server can need data that does not fit in a JSON-RPC call (uploading a 100 MB G-code file: the
model would have to carry it in its context). `routes: [{path, methods, max_body}]` lets the proxy
forward exactly those paths to the same upstream, over the same TLS client and with the same auth
header. Not "all paths": that would turn the proxy into a general tunnel past the tool filter and
the per-call audit. Requests are matched only on clean, unencoded paths; bodies are streamed and
bounded; each request is audited (method, path, bytes, status, duration; never content); a route may
never cover the MCP path; `prepare` lists routes as outside the tool filter. Tests:
`TestRouteForwardsUploadsStreamedWithAuthAndAudit`, `TestRouteRefusesWhatIsNotDeclared` (ten
traversal and prefix variants over raw HTTP), `TestRouteConfigValidation`, `TestMCPRoutesValid`.
