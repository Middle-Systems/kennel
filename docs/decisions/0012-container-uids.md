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
| gateway, `mcpproxy-*`, `mcpegress-*` | 65532 (kennel's) | writes only its audit log, in a Docker volume it owns; reads 0644 config and policy files |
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
- **Audit logs live in Docker volumes**, one per writer (`audit`, `audit-mcpproxy-NAME`,
  `audit-mcpegress-NAME`), never in a host directory. The image ships `/var/log/kennel` owned by
  65532 (a `COPY --chown` heredoc in the scratch image), and Docker copies a mount point's ownership
  into a fresh named volume, so the directory is writable by kennel's uid on every host OS without
  `prepare` touching host file permissions. The host reads the logs through the containers:
  `docker compose cp` for `kennel logs` and `verify` (works while a container is stopped) and
  `docker compose exec ... kennel audit-follow` for `kennel logs -f`. `kennel down --volumes`
  deletes them. CI checks that a fresh volume is owned by 65532.

## Evidence

Unit tests: `TestMCPTopology` (who runs as whom, the staging container's exact capabilities and
`network_mode: none`), `TestStageSecrets*`, `TestCheckStaged`,
`TestCheckMCPUIDsRefusesYourUID`, `TestMCPServerIDs`. e2e `TestMCP` stages 0600 files through the
real container and checks the server reads its 0400 copy as 61001.

CI (`gateway-image` job) checks that a fresh audit volume is owned by 65532. Confirmed live on
Windows / Docker Desktop (WSL2), 2026-12-14: a fresh volume from the new image is `65532:65532`, and
the upgraded sandbox runs with its logs in volumes. The same check against the *old* image gave
`0:0`, which is the failure the image's owned `/var/log/kennel` exists to prevent. Still to run:
macOS, and the secret-staging container on a live engine (spike S11 follow-up).

## Correction (2026-12-14): the first version broke Docker Desktop on Windows

The first version of this ADR kept the audit logs in `.kennel/state/audit` on the host and had
`prepare` grant uid 65532 a POSIX ACL there on Linux, asserting that "off Linux, Docker Desktop's
file sharing does not enforce host ownership, so nothing is needed". That was never tested, and it
was false on the first machine that tried it (Windows, Docker Desktop with the WSL2 backend, project
on a Windows drive): the existing `audit.jsonl` (uid 1000, 0644) was not writable by 65532, and the
gateway could not start. Rather than chase each host's ownership rules, the logs moved into Docker
volumes, which behave the same everywhere; the ACL code and the `unsafe.kennel_runs_as_user`
fallback it needed were removed. Lesson recorded: a claim about engine behaviour on a platform is a
spike to run (`spikes/`), not a sentence to write.
