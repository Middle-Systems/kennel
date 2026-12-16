# 0015: The secure path is the path of least resistance; capabilities are kennel's, not the agent's

Status: accepted. Items 1 and 2 built (2026-12-15), item 3 built after spike S14 passed (2026-12-16);
items 4 and 5 proposed.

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

4. **A browser is a kennel capability, with its own policy** (proposed; spike). `browser:` in
   `.kennel/config.yaml` turns it on; nothing else is needed, which makes it the easiest of the
   routes above:
   - a kennel-owned, digest-pinned image (Playwright MCP + Chromium) in its own container, as its
     own uid, no capabilities, read-only root, the same hardening as an MCP server (ADR 0011/0012);
   - the agent reaches it only through `mcpproxy-browser` (audited, tool filter); it is not on the
     agent's network, so the agent cannot drive Chromium's debugging port directly;
   - its egress goes through a **gateway of its own with its own policy** (`.kennel/browser-policy.yaml`
     or a `browser:` rules list). A font host or CDN allowed for the browser grants the agent nothing,
     and `logs --denied` can say which one asked. Separate containers make that a property of the
     topology, the same choice as one proxy per MCP server;
   - it reaches the agent's previews through a forwarder pinned to `agent:<preview ports>`, as the
     host's previews do (ADR 0008);
   - top-level navigation limited to the preview origins by Chromium's own enterprise policies,
     baked into the image where neither the agent nor the page can change them. To verify in the
     spike: that those policies restrict navigation without breaking the page's own subresources;
   - Chromium runs with its own sandbox off (`--no-sandbox`), because that sandbox needs user
     namespaces, which kennel refuses (ADR 0014, check 14). kennel never relaxes that for a browser.
   Once it exists, browser packages in `apt_packages` and browser download hosts in the policy get
   a lint finding that points at `browser:`.

5. **Authenticated egress for hosts that accept writes** (proposed; own ADR). For a host the task
   must write to (`git push` to `github.com`), the gateway terminates TLS for that host only, adds a
   credential kennel holds (as the MCP remote forwarder does), and refuses any credential the agent
   supplies. That is the only way an allowed write host stops being a drop box for an attacker's
   token, and it also answers ADR 0014's open item (the agent's own credential lives in the sandbox).

## What the user is responsible for

What sits under `unsafe:`, `unsafe_*` rule fields, a waived lint error, or a `receives-data` host
allowed despite the warning: each is visible in `policy lint`, `status` or the gateway banner. The
goal of items 3-5 is that a user never has to go there to get ordinary work done.
