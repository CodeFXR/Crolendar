# Security Policy

## Supported Versions

Security fixes are provided for the latest release line on `main`.

| Version | Supported |
|---|---|
| `v0.1.x` (latest) | Yes |
| Older pre-releases / snapshots | No |

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately rather than opening a public GitHub issue:

- **GitHub Private Vulnerability Reporting:** use the **Report a vulnerability** button under the repository's **Security** tab (`https://github.com/CodeFXR/Crolendar/security/advisories/new`).
- **Email:** `CodeFXR@proton.me`

Include a clear description of the issue, reproduction steps or proof-of-concept inputs, and the affected version or commit SHA.

## Response Practice

- Reports are acknowledged on a best-effort basis, typically within 7 days.
- Confirmed issues are fixed on `main` with regression tests and published in the next release, with credit given to the reporter unless anonymity is requested.

## Scope Notes

- Crolendar `v0.1` is strictly read-only: it does not modify crontabs, systemd units, Kubernetes resources, or remote hosts, and it never executes scheduled job commands.
- `crolendar` and `crolendar-core` run under the invoking user's OS, SSH (`known_hosts` / `ssh-agent`), and kubeconfig permissions; standard Kubernetes kubeconfig `exec` / `auth-provider` plugins run as the invoking user (surfaced as a warning in source diagnostics).
- `crolendar mcp` is a local-trust stdio bridge for your own agent host, not a multi-tenant network service.
