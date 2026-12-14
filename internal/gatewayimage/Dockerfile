# The kennel gateway: one static binary, nothing else. No shell, no package manager, no CA
# bundle (the gateway never terminates or originates TLS), so there is nothing to exec into or
# exploit beyond the binary itself.
#
# The CI/release build copies a pre-built, reproducible linux binary for the target architecture:
#   docker build -f internal/gatewayimage/Dockerfile --build-arg BINARY=kennel-linux-amd64 dist  (BINARY is relative to the context)
FROM scratch
ARG BINARY=kennel
COPY ${BINARY} /kennel
# The audit directory, owned by kennel's uid. Every kennel container mounts a named volume here, and
# Docker copies this directory's ownership into a new volume, so the log is writable without touching
# file permissions on the host (ADR 0012). The README keeps the directory non-empty: copy-up needs
# something to copy. A heredoc, so no build context has to carry an extra file (BuildKit, Docker 23+).
COPY --chown=65532:65532 <<"EOF" /var/log/kennel/README
kennel audit logs (JSON Lines). Read them with `kennel logs` on the host.
EOF
# Numeric IDs: scratch has no /etc/passwd.
USER 65532:65532
EXPOSE 3128
# `kennel gateway healthcheck` talks to the loopback-only admin endpoint inside the container.
HEALTHCHECK --interval=2s --timeout=3s --start-period=3s --retries=3 CMD ["/kennel", "gateway", "healthcheck"]
ENTRYPOINT ["/kennel", "gateway"]
