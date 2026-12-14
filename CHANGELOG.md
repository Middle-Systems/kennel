# Changelog

## Unreleased

- Initial development; see PROJECT_SPEC.md milestones M0-M5.
- Renamed from the working name `cellwall` to Kennel (`kennel`, `.kennel/`, `KENNEL_*`); MIT licence.
- MCP servers (`mcp.servers`): local images or remote endpoints behind a per-server audit proxy with a tool filter; fixed-target egress for local servers; `verify` check 13 (ADR 0011).
- `kennel up` now removes containers of services no longer in the compose file (`--remove-orphans`).
