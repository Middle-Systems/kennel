# 0012: Every container runs as its own uid; secrets are staged, not mounted

Status: accepted. Supersedes the uid choice in ADR 0006 ("the gateway runs as the invoking user's
uid/gid") and the first version of ADR 0011 (MCP servers ran as the user's uid).

## Context

Containers that run as the user's uid turn a container escape into code running *as the user* on
a Linux host, and share an identity with every file the user owns that reaches a container. The
gateway did this so it could write its audit log into a bind-mounted directory; the first MCP
design did it so a third-party server could read the user's 0600 secret files.

## Decision

| Container | uid | Why it is safe to read what it reads |
|---|---|---|
| agent | yours | unchanged: it edits your workspace (bind mode) |
| gateway, `mcpproxy-*`, `mcpegress-*` | 65532 (kennel's) | `prepare` grants 65532 the audit directories with a POSIX ACL (Linux); config and policy files are 0644 |
| `mcp-NAME` (third-party image) | its own: 61001, 61002, ... in name order, or `user:` | reads only `/run/secrets`, a copy staged for its uid |
| `mcpsecrets-NAME` | root, `CHOWN` + `DAC_READ_SEARCH` only | kennel's binary, no network, read-only root, no-new-privileges |

- **Server uids** are never 0, never yours (`prepare` refuses), never 65532, and never shared by two
  servers (validation refuses). `user:` must be numeric: a name would be resolved by the image's
  own `/etc/passwd`.
- **Secrets are staged.** `mcpsecrets-NAME` mounts your files read-only at `/in`, copies them into
  the volume `mcpsecrets-NAME` (files 0400, directory 0500, owned by the reader's uid), removes
  anything stale, and idles with a health check that the reader depends on. Your files are never
  mounted into the third-party image. A remote server's auth secret and CA file are staged the same
  way, for the proxy's uid. The copies live in a Docker volume (root-only on the host);
  `kennel down --volumes` removes it. A tmpfs volume would keep them off disk, but Docker unmounts
  (and empties) it when no container uses it, and the staging container must not have to outlive
  its purpose for correctness.
- **Why the staging step idles** instead of exiting: `docker compose up --wait` and
  `service_healthy` dependencies treat it as an ordinary service on every Compose version. With no
  network and nothing that can reach it, an idle process adds nothing an attacker can use.
- **The ACL** names exactly uid 65532 with `rwx` on each audit directory (and `rw` on existing logs
  this user owns); owner, group and other permissions are kept as they were. Off Linux, Docker
  Desktop's file sharing does not enforce host ownership, so nothing is needed. On a filesystem
  without ACLs `prepare` stops with an explanation; `unsafe.kennel_runs_as_user` restores the old
  behaviour for kennel's own containers only, and is listed with the relaxations. It never applies
  to a third-party MCP server.

## Evidence

Unit tests: `TestMCPTopology` (who runs as whom, the staging container's exact capabilities and
`network_mode: none`), `TestStageSecrets*`, `TestCheckStaged`, `TestGrantDirAddsOnlyKennelsUID`,
`TestCheckMCPUIDsRefusesYourUID`, `TestMCPServerIDs`. e2e `TestMCP` stages 0600 files through the
real container and checks the server reads its 0400 copy as 61001.

Still to run on a live engine: the lifecycle e2e tests with the gateway as 65532 on Linux (ACL
path), and the staging container on Docker Desktop (spike S11 follow-up).
