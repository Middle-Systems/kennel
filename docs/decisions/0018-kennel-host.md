# 0018: A kennel host: sandboxes on a dedicated, remote container engine

Status: proposed (2026-12-18), not started. Opt-in, never the default. Before building: the spike
below, then this ADR is revised with what it found.

## Context

Every kennel container shares one kernel, so an exploitable kernel bug defeats the whole sandbox
(ADR 0014). Where that kernel lives decides what an escape reaches: on Linux, the person's own
machine; on Docker Desktop, a VM that mounts the person's files. gVisor would narrow the kernel
surface, but Docker Desktop does not register custom runtimes (spike S13). The engine kennel is
best tested on, Linux Docker Engine, is the one most people on macOS and Windows do not run.

## Idea

A **kennel host**: a machine or VM built for one purpose, running a container engine for kennel
sandboxes and nothing else. kennel on the person's machine drives it over a Docker context
(`ssh://`). Not nesting: no engine inside a container, no `--privileged` anywhere (Docker-in-Docker
needs it, and kennel refuses it everywhere else).

What it buys:
- A kernel or runtime escape lands on a host that can be wiped, not on the person's machine.
- gVisor (`hardening.runtime: runsc`) becomes usable: the host is Linux and its engine is ours to
  configure.
- The engine is Linux Docker Engine, the one the spikes and CI exercise.

First target (the author's): VMs on Proxmox servers on the author's LAN. Cloud VMs are an open
question (below).

## What changes: kennel assumes the engine shares the person's disk and network

| Today | On a kennel host |
|---|---|
| Workspace bind-mounted, or copied into a volume | Volume mode only; `kennel fetch` already brings commits back (ADR 0009) |
| `.kennel/state` (policy, `status.json`, MCP config) is a bind mount; policy hot reload watches that directory (S9) | kennel syncs state to the host; `allow`/`deny` push it |
| Secrets read from `source_file` on the person's machine | Copied to the host: a new place secrets live, needing an explicit, audited design |
| Previews published on the engine host's `127.0.0.1` | That is the kennel host's loopback: kennel tunnels the ports back over SSH |
| `host.docker.internal` and LAN targets for MCP servers mean the person's machine and LAN | They mean the kennel host and its network: same LAN on Proxmox, a different one in a cloud |
| The engine's owner is the person | Whoever holds the engine socket is root over every sandbox: the host must be single-tenant |

## Proposed shape

- **A host profile**: Linux Docker Engine 28+ (isolated gateway mode, ADR 0001), gVisor registered,
  single-tenant, the engine reachable only over SSH, nothing else running.
- **A host check**: `kennel doctor --host` (or `verify --host`) checks the profile, as `verify`
  checks a sandbox. A host that fails it is refused, or runs with the failure as a relaxation in the
  health mark (ADR 0013).
- **Connection**: a Docker context over `ssh://`. kennel's work: state sync, explicit secret
  transfer, preview tunnels.

## Spike before building (S17)

List every place kennel assumes the engine shares the person's filesystem or network: bind mounts
in the generated compose and overrides, state and policy directories, secrets and MCP secret
staging, the gateway image build, `fetch`, previews, `verify`'s host-isolation probes, `doctor`.
Run the current `kennel up` against a remote context on a Proxmox VM and record what breaks. Size
the work from that list.

## Open

- Cloud hosts: different network position (no LAN MCP targets; cloud metadata, which the gateway
  already hard-blocks), cost, and where the host's credentials live.
- Who provisions the host: a documented recipe, or a `kennel host init` that sets up a fresh VM.
- Secrets on the host: copied per session and removed after, or held there.
- **Kubernetes hosts** (to investigate, after the Docker host works). A cluster as the engine,
  for people who already run one. Not a port of the compose backend: kennel's isolation is built
  from Docker networks (`internal`, isolated gateway mode, ADR 0001), and in Kubernetes the same
  guarantees would come from NetworkPolicy, which only holds if the cluster's network plugin
  enforces it, so `verify` would have to prove it per cluster. gVisor maps onto a RuntimeClass.
  Single-tenancy becomes a namespace or a node question. Needs its own spike and ADR before any
  design.
