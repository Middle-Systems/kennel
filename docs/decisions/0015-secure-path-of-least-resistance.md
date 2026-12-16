# 0015: The secure path is the path of least resistance; capabilities are kennel's, not the agent's

Status: accepted. Items 1 and 2 built (2026-12-15), item 3 built after spike S14 passed (2026-12-16);
item 4 built after spike S15 passed (2026-12-16; not yet run live as a kennel sandbox); item 5
proposed.

## Context

An agent doing frontend work needed a browser. It proposed four ways to get one: a `.mcp.json`
running `npx @playwright/mcp`, `playwright` as a devDependency (whose browser download needs its
host allowlisted), `chromium` in `agent.apt_packages`, and a request for kennel to support it. Each
one the agent cannot do itself ends with a human doing it: the walls hold, so a blocked agent asks
the person who can open them.

**The user is as much a way in as the agent.** An agent that cannot install something asks the user;
the user, who does not know better, does it; and the sandbox is weaker from then on, for every
later session. A prompt-injected agent is a persuasive assistant aimed at exactly that approval
step. `kennel verify` and CI are a verification of the sandbox as configured, not a test of whether
the configuration is wise, so they will not catch this.

Hence the principle: **kennel must make the secure, sandboxed path the easiest one.** Warnings are a
backstop. Only when the safe path is the easy path can a user who leaves it be held responsible.

Two facts made the gap concrete:

- **kennel itself steered toward widening, in three places.** The gateway's 403 body handed the
  agent `kennel allow <host>` and `--save`; the session briefing told it to ask the user to run
  `kennel allow <host>`; and `verify` check 3 *failed* if the 403 body did not contain the command.
- **The allowlist is one list for everything in the agent container.** Allowing `github.com` so a
  browser can load one asset allows it for `curl`, `git push` and every dependency's install script.
  A hostname allowlist cannot stop sending data to any host that takes authenticated uploads,
  because the attacker can supply the credential (an injected personal access token makes an
  allowed `github.com` a drop box; `registry.npmjs.org` takes `npm publish`).

## Decision

1. **Refusals report, they do not hand over a way around** (built). The 403 body says what was
   refused and that it is the policy, tells the agent not to route around it nor ask the user to
   widen the allowlist or install anything, and to stop and report what it was doing. It names
   `kennel logs --denied`, the user's own review on their machine, where the allow command still
   appears. The session briefing says the same, and lists what not to propose (allowlist entries, MCP
   servers, `.mcp.json` or settings changes, system packages, tools that download browsers or
   binaries at run time). `verify` check 3 now fails if the 403 body contains `kennel allow`.

2. **Hosts that receive data are named as such** (built). `policy lint` and `kennel allow` warn
   (`receives-data`) on forges, paste and file-drop sites, webhook catchers, chat webhooks and cloud
   storage APIs, and on wildcards that cover one, with what allowing it grants. Exact matching for
   exact rules: `codeload.github.com` (downloads) is not `github.com`. A warning, not an error: some
   tasks need one. Package registries are left out on purpose: every project needs one, and a
   warning that always fires is not read. The opt-in `github` preset carries the warning to whoever
   enables it; whether it should exist at all is open.

3. **The agent's MCP servers are kennel's declared ones** (built). Claude Code 2.1.286
   (checked in its binary) has managed settings that govern servers from every source (user,
   project and local config, `--mcp-config`, plugins, connectors): `allowManagedMcpServersOnly`
   makes `allowedMcpServers` readable only from managed settings, and an entry matches by exactly one
   of `serverName`, `serverCommand` (exact array) or `serverUrl` (wildcards allowed). kennel would
   generate `managed-settings.json` per session, allowing exactly the declared servers' URLs, and
   mount its directory read-only at `/etc/claude-code`. Not `managed-mcp.json`: it takes exclusive
   control and ignores `--mcp-config`, which is how kennel's servers reach the agent. Not
   `disableSideloadFlags`, for the same reason. **Limit:** this narrows the agent's tool surface, not
   what it can execute; it can still run Playwright from Bash. What it removes is a self-configured,
   unaudited, persistent tool channel, and the "add this to your MCP config" request. Spike S14
   (`spikes/s14_mcp_lockdown.sh`) must show, from the real agent image, that an undeclared stdio
   server is dropped and a declared http server survives, before this is generated. It did, on Docker
   Desktop with Claude Code 2.1.286: without managed settings `claude mcp list` showed both servers,
   with them only the declared one. An empty `allowedMcpServers` means "no servers of the user's
   own" (embedded documentation), so a project without MCP servers gets an empty list, never none.
   `prepare` writes `.kennel/state/claude-code/managed-settings.json` for the `claude` preset; the
   override mounts the directory read-only at `/etc/claude-code`; `verify` check 13 reads it in the
   agent and requires exactly the declared URLs, and check 8 that nothing under it is writable.

4. **A browser is a kennel capability** (built; spike S15). First user: partsmith's viewer (React,
   react-three-fiber) on the agent's port 5173, which the agent must screenshot, click through, and
   check that the 3D model and G-code preview draw. It loads nothing from outside.

   **First version: no internet at all.** `browser: {ports: [5173]}` in `.kennel/config.yaml` is
   the whole setup, which makes it the easiest of the routes above:
   - a kennel-owned image (Chromium + Playwright MCP, versions pinned) in its own container: its own
     uid, no capabilities, read-only root, `no-new-privileges`, like an MCP server (ADR 0011/0012).
     Chromium runs with its own sandbox off (`--no-sandbox`), because that sandbox needs user
     namespaces, which kennel refuses (ADR 0014, check 14); kennel never relaxes that for a browser;
   - **WebGL without a GPU**: software rendering (SwiftShader through ANGLE) baked into the image's
     launch flags, where nothing the agent does can remove them. Without it the most useful check,
     "does the model render", shows a blank canvas. Which flags actually produce pixels is measured
     by the spike, not assumed;
   - the agent drives it only through `mcpproxy-browser` (audited, tool filter, ADR 0011), declared
     in the managed MCP allowlist like any other server; it is not on the agent's network, so the
     agent cannot reach Chromium's debugging port;
   - **it reaches the declared ports of the agent and nothing else.** The browser sits on its own
     internal, host-isolated network with no gateway. Its only peer is `browserfwd`, a forwarder
     pinned at start-up to `agent:<browser.ports>` (the same fixed forwarder as an MCP server's
     egress). The user's own services, such as partsmith's deployed viewer on the host's
     127.0.0.1:8080 where prints are started, are not blocked by a rule: there is no route to them.
     A browser the agent drives must never be able to approve its own print request;
   - the agent opens `http://localhost:<port>`, as a developer would: a relay inside the browser
     container listens on 127.0.0.1 and passes connections to `browserfwd`. Vite's dev server
     refuses requests whose Host is not localhost or an IP, so `http://agent:5173` would be refused;
     through the relay it sees `Host: localhost:5173` and nobody edits `vite.config`;
   - Playwright MCP's own `--allowed-origins` limited to those origins, as a second layer behind the
     topology, and `--allowed-hosts` set to exactly the service name kennel's proxy uses (it serves
     only `localhost` otherwise), inside the image where the agent cannot change them;
   - `browser_run_code_unsafe` (arbitrary code in the server's Node process) denied by default in
     the proxy's tool filter. It could reach no further than the isolated browser container, but it
     is a far larger capability than driving a browser; `browser_evaluate` stays for page checks;
   - pinned like Claude Code: `@playwright/mcp` by an embedded `package-lock.json` (integrity
     hashes; `scripts/update-browser-lock.sh`), Node by image digest, Chromium as the build that
     exact Playwright release downloads. That download is over HTTPS but not hash-checked by
     Playwright: a known gap, recorded rather than hidden.

   Spike S15 (2026-12-16) confirmed every point above on Docker Desktop, including that a service on
   the host's 127.0.0.1 is unreachable from the browser while an ordinary container reaches it.

   **How it is built.** The browser is an MCP server kennel declares itself (`Config.Servers()`
   adds it to the declared ones; validation still sees only what the user wrote), so it gets the
   ADR 0011 machinery unchanged: `mcpproxy-browser` (audit, tool filter), the managed allowlist
   entry, `verify` check 13, its own internal network. What differs: the image is built by `kennel
   up` from `.devcontainer/browser/` (generated: Dockerfile on the pinned Node image, the embedded
   lockfile, the relay, Chromium's launch flags); its forwarder `mcpegress-browser` joins `sandbox`
   instead of the egress bridge, to dial `agent:<port>` (it listens only on `mcp-browser`, where its
   names are aliases); it runs as uid 61000, the base of the MCP range that no declared server gets,
   so enabling it renumbers nothing; `/tmp` is 1g. `browser` is a reserved MCP server name, and
   `browser:` is project-only, like `mcp:`. The agent's briefing names it and says to use it rather
   than install a browser. Not yet tested: more than one port (Playwright MCP's `--allowed-origins`
   list separator).

   **First live run (print-me-this / partsmith, Docker Desktop, 2026-12-16):** the agent drove the
   viewer on 5173 through it, and `verify` passed 13 of 14. Check 13 failed: `mcpegress-browser`
   resolved inside the agent. That is by design (the forwarder joins `sandbox` to dial the agent,
   and Docker gives a container its name on every network it is on), but check 13 had it on the
   "must not resolve" list. The property that matters is that the agent cannot use it, so for the
   browser check 13 now connects from the agent to `mcpegress-browser:<each forward port>` and
   requires a refusal (it listens on `mcp-browser` only); `mcp-browser` and the `preview-*` names
   must still not resolve.

   **Later: pages that need outside assets** get the browser's own gateway with its own policy
   (`browser.allow`), so a font host or CDN allowed for the browser grants the agent nothing. Once
   the capability exists, browser packages in `apt_packages` and browser download hosts in the
   policy get a lint finding that points at `browser:`. Declined meanwhile: generating Chromium
   configuration for a `chromium` in `apt_packages` (requested by an agent): it would make the
   agent's own container the supported place for a browser.

5. **Authenticated egress for hosts that accept writes** (proposed; own ADR). For a host the task
   must write to (`git push` to `github.com`), the gateway terminates TLS for that host only, adds a
   credential kennel holds (as the MCP remote forwarder does), and refuses any credential the agent
   supplies. That is the only way an allowed write host stops being a drop box for an attacker's
   token, and it also answers ADR 0014's open item (the agent's own credential lives in the sandbox).

## What the user is responsible for

What sits under `unsafe:`, `unsafe_*` rule fields, a waived lint error, or a `receives-data` host
allowed despite the warning: each is visible in `policy lint`, `status` or the gateway banner. The
goal of items 3-5 is that a user never has to go there to get ordinary work done.
