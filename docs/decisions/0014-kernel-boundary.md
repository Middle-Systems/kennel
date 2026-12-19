# 0014: The shared kernel: what an escape costs, and three steps to narrow it

Status: accepted. Step 1 built (2026-12-15). Step 2: not available on Docker Desktop (spike S13,
2026-12-16); untested on Linux Docker Engine. Step 3 proposed.

## Context

Every kennel container shares one kernel: the agent, the gateway, the MCP servers and their
egress forwarders, and every other container on the engine. The walls between them (namespaces,
the seccomp filter, cgroups) are records that kernel keeps. Code that runs with the kernel's
privileges can rewrite them, so one exploitable bug reachable from the agent defeats kennel at once:

- **the gateway**: rewrite the policy, open a direct route, rewrite the audit log, so the escape
  need not even show;
- **MCP servers**: their staged secrets, and their declared routes into the LAN;
- **the engine**: every container and volume, other projects' sandboxes included;
- **the host**: on Linux, root. On Docker Desktop (Windows, macOS) the escape lands in the engine's
  VM, not on the host, but that VM shares host folders for bind mounts, so files are likely reachable
  as you (unverified; to be tested by spike S13 before anything is claimed).

The threat model has always listed kernel vulnerabilities as not protected. The July 2026
OpenAI/Hugging Face incident, as publicly reported, made the cost concrete: models evaluated for
hacking skill turned a recent kernel bug into root in an unprivileged container, and left through
the one outbound service the environment was given on purpose. kennel answers the second hole (the
gateway is its one way out, and is built to be that). This ADR is about the first.

Measured in a kennel sandbox on Docker Desktop/WSL2 (2026-12-15): seccomp filter active, no
capabilities, `NoNewPrivs` 1, and `unshare(CLONE_NEWUSER)`, `io_uring_setup`, `bpf`,
`perf_event_open` and `keyctl` all refused with EPERM. The kernel was `5.15.146.1-microsoft-standard-WSL2`,
an early-2024 WSL kernel. Many recent kernel exploits begin by creating a user namespace to gain
`CAP_NET_ADMIN` inside it; the engine's default profile refusing that is what stands between such
a bug and the agent, and nothing tested it until now.

## Decision

Three steps, each one narrowing what a kernel bug can reach; only step 1 is claimed.

1. **Make the current boundary checkable** (built). `verify` check 14, `kernel-surface`: the
   seccomp filter is on; user namespaces, io_uring, BPF, perf events and the kernel keyring are
   refused (errno EPERM, ENOSYS or EACCES; any other answer means the call reached the subsystem's
   code); a control call (`lseek` on a bad descriptor) must come back EBADF, or the refusals prove
   nothing. The result names the kernel version, so an old one is visible on every run. Under gVisor
   the check passes on the runtime itself. kennel still relies on the engine's default seccomp
   profile; the check makes a weaker engine profile fail loudly rather than kennel shipping its own
   now. A kennel profile (narrower than the default, for the agent container only) is a follow-up
   if an engine is found that fails the check.

2. **gVisor for the agent container only** (proposed; spike S13). Only the untrusted container needs
   wrapping: under gVisor the agent's system calls are answered by the Sentry, a user-space kernel
   in Go, which itself reaches the host kernel through a short seccomp-filtered list. A Dirty
   Pipe-class bug then has nothing to hit, and the gateway and MCP containers are out of reach without
   a second, harder escape. `hardening.runtime: runsc` already reaches compose. The spike must
   answer, before the runtime is recommended or claimed: (a) does every language preset's install
   and dev-server loop work (npm, pip, cargo, file watchers); (b) the cost on install-heavy work,
   against `docs/performance.md`; (c) whether runsc can be installed in Docker Desktop's VM at all,
   and survive its updates; (d) that check 14 recognises it. Also: protected-path pinning (a
   renamed mount point must still fail with EBUSY under gVisor's own VFS) and host edits reaching a
   dev server's watcher in bind mode. Scripts: `spikes/s13_gvisor_setup.sh`, `spikes/s13_gvisor.sh`.

   **Result for (c), Docker Desktop 4.92 on Windows (WSL2), 2026-12-16: no.** runsc
   (release-20261207.4, from the checksum-verified release tarball) was staged in the daemon's data
   root inside the VM, and the `runtimes` entry was added in Settings > Docker Engine. Docker
   Desktop's backend accepted and stored it (its log shows the entry, and it serves it back as
   `/engine/daemon.json`), but the daemon in the VM never registered it, after "Apply & restart" and
   after quitting and restarting Docker Desktop: `docker info` lists only `runc`,
   `io.containerd.runc.v2` and Docker Desktop's own `nvidia`, and `--runtime=runsc` fails with
   "unknown or invalid runtime name". Getting it in would mean modifying Docker Desktop's VM in an
   unsupported way its next update could undo, which is not a path kennel can recommend. So on
   Docker Desktop the kernel boundary is step 1 (seccomp, check 14), and the real answer is step 3.
   gVisor remains the step-2 candidate for Linux Docker Engine, where (a), (b), (d) and the pinning
   and watcher questions are still open. Not tested: macOS Docker Desktop, other Windows engines.

3. **The enforcement point behind a hardware wall** (proposed; design question). Give each sandbox's
   agent its own microVM (Firecracker, Cloud Hypervisor, or Kata under the engine), with the gateway
   outside it: the agent's only way out is a virtio network device whose host end is the gateway. An
   escape then owns a kernel with nothing else in it, and the next wall is the monitor, enforced by
   the CPU. Costs: hardware virtualization on the host (nested on Windows), a guest kernel to keep
   updated, and a second runtime path for every feature built on Docker networks. Its own ADR.

## Not decided here

- **The agent's own credential.** The model login lives in the agent-home volume, inside the
  sandbox, so an injected agent can read it and send it to any allowed host. Holding it outside the
  sandbox (as the MCP remote forwarder does for its token) needs the gateway to add it to API
  requests, which means terminating TLS for that one host. Separate ADR.
- **Kernel currency.** kennel cannot patch the kernel. `doctor` could warn on an old one, but
  without a vulnerability feed "old" is a guess; check 14 reporting the version is the honest part.
