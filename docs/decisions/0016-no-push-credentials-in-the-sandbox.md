# 0016: No push credentials in the sandbox: the agent commits, the person pushes

Status: accepted (2026-12-17). Supersedes ADR 0015 item 5 (gateway-held credentials), rejected below.

## Context

Sharing a project's kennel configuration (partsmith) raised where the agent's git credentials
should come from. A token in the sandbox, from a file or from the host's git credential helper, is
usually a credential for the whole account: every repository, private ones included. A prompt
injection could push anywhere the token reaches, read what it can read, or send the token itself to
any allowed host. Allowing `github.com` only so the agent can push also makes `github.com` a place
data can be sent with an attacker's own token (ADR 0015).

ADR 0015 item 5 proposed keeping the credential on the gateway, which would terminate TLS for the
git host and add it to requests for this repository's remote only. Rejected: it adds interception
and a credential broker to protect a credential that does not need to be there at all.

## Decision

The agent commits; the person pushes, from their own machine, with their own credentials.

- **Nothing to configure, nothing to leak.** In bind mode the agent's commits are already in the
  repository; in volume mode `kennel fetch --apply` brings them over and stops at changes to
  protected files (ADR 0009). Then `git push`, as the person always does. Pushing gets a human
  checkpoint for free.
- **The agent is told** (session briefing): commit, do not push, do not ask for a token, add a
  remote or set up credentials to push.
- **A push credential declared anyway is flagged.** `prepare` warns for a secret delivered as a git
  hosting token variable (`GH_TOKEN`, `GITHUB_TOKEN`, `GITLAB_TOKEN`, ...) or named like one, and
  points here. A warning, not an error: a read-only token for cloning private dependencies is a
  legitimate secret (and can be `optional: true`, so a shared config does not require it).
- **The `github` preset is clone and fetch only** (`github.com`); `api.github.com`, which matters
  only for writing to GitHub (pull requests, releases), is no longer in it.
- **The git identity** is still the person's own: `user.name` and `user.email` from git on the
  host, passed through the per-session override (nothing else of the git config).

## Consequences

The agent cannot open pull requests or push branches itself; it can prepare them (commits, a PR
description in a file) for the person to publish. That is the intended trade.
