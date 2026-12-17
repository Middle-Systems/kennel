# MCP servers

MCP servers give the agent tools, and through them a narrow, declared reach into local systems (a
printer, a database), without giving it a network route. Design: `decisions/0011-mcp-servers.md`.

Everything below is edited **on the host**: `.kennel/config.yaml` is read-only inside the sandbox.
After a change, run `kennel init && kennel up`, then restart the agent: Claude Code reads MCP servers
when it starts. `kennel up` lists every server and what it can reach.

## A server that already runs somewhere (`remote`)

The simplest case, and the right one while you develop a server on your machine or run it on another
device (a Raspberry Pi next to a printer):

```yaml
mcp:
  servers:
    - name: printer                       # the agent uses http://printer:8080/mcp
      remote: "http://192.168.1.50:8765/mcp"
      tools: {deny: [firmware_restart]}   # optional; enforced by kennel's proxy
```

Use the machine's LAN address, never `localhost`: kennel never connects to loopback addresses. The
server must speak MCP's Streamable HTTP transport and listen on `0.0.0.0`.

### Authenticating kennel to the server

The agent never holds these credentials: kennel's proxy adds them, from secret files on the host.

A header (a bearer token, an API key):

```yaml
      auth: {header: Authorization, prefix: "Bearer ", secret: bridge_token}
      secrets:
        - {name: bridge_token, source_file: ~/.config/kennel/bridge/token}
```

Over `http://` the token crosses your network in clear text; `kennel up` lists that as a relaxation.

HTTPS, optionally with a client certificate (mutual TLS):

```yaml
      remote: "https://192.168.1.50:8765/mcp"
      tls:
        ca: bridge_ca                     # verifies the server (required for https)
        client_cert: bridge_agent_cert    # optional: presented to the server
        client_key: bridge_agent_key
        server_name: printer              # the name in the server's certificate, if not the address
      secrets:
        - {name: bridge_ca, source_file: ~/.config/kennel/bridge/ca.pem}
        - {name: bridge_agent_cert, source_file: ~/.config/kennel/bridge/agent.pem}
        - {name: bridge_agent_key, source_file: ~/.config/kennel/bridge/agent-key.pem}
```

kennel's image carries no CA bundle, so an `https` server always needs its CA. `tls` and `auth` can
be combined. The hop between the agent and kennel's proxy is plain HTTP on the sandbox's internal
network; TLS runs from the proxy to the server.

### A server on your own machine

If the server runs on the machine that runs Docker (in its own compose project, say), don't commit
that machine's LAN address: it differs per person and per DHCP lease. Use Docker's name for it:

```yaml
mcp:
  servers:
    - name: partsmith
      remote: "https://host.docker.internal:8766/mcp"
      tls: {ca: app_ca, client_cert: app_agent_cert, client_key: app_agent_key, server_name: partsmith}
      secrets: [...]
```

Docker Desktop (Windows, macOS) resolves `host.docker.internal` for every container and reaches
services the host has on 127.0.0.1. On Linux Docker Engine the name exists only in containers given
`host-gateway`, which kennel gives that server's proxy and nothing else. It then reaches the host's
Docker bridge address, so there the server must listen on more than 127.0.0.1 (a port published as
`8766:8766`, not `127.0.0.1:8766:8766`). Either way the agent itself still cannot resolve or reach
the host (`verify` check 10). The certificate does not have to name the address: `server_name` is
what kennel checks it against.

## A server kennel runs (`image`)

```yaml
    - name: printer
      image: "ghcr.io/example/print-bridge:0.1@sha256:..."   # pinned by digest: required
      port: 8765
      path: /mcp
      env: {MOONRAKER_URL: "http://moonraker:7125"}
      egress:                             # everything it may reach; nothing else is reachable
        - {name: moonraker, target: "192.168.1.245:7125", note: "Moonraker API"}
      secrets:
        - {name: moonraker_api_key, source_file: ~/.config/kennel/moonraker_api_key, path_env: MOONRAKER_API_KEY_FILE}
```

- The server runs on its own network, as a uid of its own (never root, never yours), with a
  read-only root filesystem and a writable `/tmp`; `HOME` is `/tmp`.
- It reaches each `egress` target by its `name` (`moonraker:7125`), never by address.
- Secrets arrive as files under `/run/secrets/<name>` (copies owned by the server's uid);
  `path_env` names a variable holding that path. Read secrets from the file, not from a variable.
- Images must be pinned by digest, so they must come from a registry. A locally built image cannot
  be used yet: during development, run it yourself and declare it as `remote`.

## Checking it

- `kennel logs --mcp printer` shows every call (`--denied` for refusals; `--egress` for the
  server's outbound connections).
- `kennel verify --only mcp-isolation` checks the agent cannot get around the proxy.

## Limits

Streamable HTTP only (no stdio, no legacy SSE transport). Arguments and results are never logged.

## Extra endpoints: uploads and the like (`routes`)

Some servers take data that does not fit in a tool call (a 100 MB G-code file cannot pass through
the model's context). Declare those endpoints; kennel's proxy forwards exactly them, to the same
server, with the same TLS client certificate and auth header:

```yaml
      routes:
        - {path: /agent/files/, methods: [PUT], max_body: 150m}   # a prefix: ends in "/"
```

The agent then uploads with, for example, `curl -T part.gcode http://printer:8080/agent/files/jobs/part.gcode`
and calls a tool to use it. Anything not declared stays 404. Paths are matched after refusing
encoded characters and anything not already clean (`..`, `//`), bodies are streamed and cut off at
`max_body` (default 4m, at most 4g), and every request is audited with its path, size and status,
never its content (`kennel logs --mcp printer`). Routes are not MCP calls: the tool filter does not
apply to them, so the server's own checks must (`kennel up` says so next to each route). A route may
never cover the MCP path.
