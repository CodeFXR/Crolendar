# Security Policy

## Supported Versions

Security fixes are provided for the latest release line on `main`.

| Version | Supported |
|---|---|
| `v0.2.x` (latest) | Yes |
| Older releases / pre-releases / snapshots | No |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately rather than opening a public GitHub issue:

- **GitHub Private Vulnerability Reporting:** use the **Report a vulnerability** button under the repository's **Security** tab (`https://github.com/CodeFXR/Crolendar/security/advisories/new`).
- **Email:** `CodeFXR@proton.me`

Include a clear description of the issue, reproduction steps or proof-of-concept inputs, and the affected version or commit SHA.

## Response Practice

- Reports are acknowledged on a best-effort basis, typically within 7 days.
- Confirmed issues are fixed on `main` with regression tests and published in the next release, with credit given to the reporter unless anonymity is requested.

## Scope Notes

- All timeline inspection (TUI, `--dump`, `crolendar-core`, and MCP read tools) is strictly read-only. Crolendar never executes scheduled jobs and never runs a background daemon.
- The Export Bridge (`crolendar` and host-local `crolendar-inbox`) writes native scheduler artifacts (user-scope `systemd` units with `Persistent=false`, marker-delimited user `crontab` blocks, or local `batch/v1` `CronJob` YAML files) only after explicit human review of the unmasked command and artifact bound to its SHA-256 `content_hash` on the target host.
- `crolendar`, `crolendar-core`, and `crolendar-inbox` run under the invoking user's OS, OpenSSH (`known_hosts` / `ssh-agent`), and kubeconfig permissions; standard Kubernetes kubeconfig `exec` / `auth-provider` plugins run as the invoking user (surfaced as a warning in source diagnostics).
- `crolendar mcp` is a local-trust stdio bridge for your own agent host, not a multi-tenant network service. It exposes read-only tools plus pending-only `propose_job`, with zero approval, export, or execution surface.
