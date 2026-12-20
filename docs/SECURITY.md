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
- The Export Bridge (`crolendar` and host-local `crolendar-inbox`) writes native scheduler artifacts (user-scope `systemd` units with `Persistent=false`, marker-delimited user `crontab` blocks, or local `batch/v1` `CronJob` YAML files) only after review of the unmasked command and artifact bound to its SHA-256 `content_hash` on the target host. CLI `approve`, `remove-export`, and `set-k8s-output` require an interactive terminal (TTY), render the sanitized target, destination, command, schedule, hash, and `--force-drift` state directly in the confirmation prompt, and require typing `yes` (no CLI bypass flag); `reject` and `withdraw` have no TTY gate and remain operator-only by policy. This TTY prompt is an honest local friction guard, not cryptographic proof of a human (any same-user local process with shell/PTY access shares OS user privileges; the enforced boundary is that MCP-only agents have zero approval/export surface).
- `crolendar`, `crolendar-core`, and `crolendar-inbox` run under the invoking user's OS, OpenSSH (`known_hosts` / `ssh-agent`), and kubeconfig permissions. Every authenticating OpenSSH invocation (`ssh` and `ssh-copy-id`; local/read-only helpers like `ssh -G`, `ssh-keyscan`, `ssh-keygen`, and `ssh-add` do not authenticate or plant keys) sets `StrictHostKeyChecking=yes` (or `ask` for ProxyJump interactive verification), `UpdateHostKeys=no`, and `PermitLocalCommand=no` so monitored hosts cannot silently plant trusted keys into `known_hosts` or trigger local config commands; host-key rotation requires explicit re-verification. `crolendar host init` requires an interactive TTY before trusting unknown host keys, and every trust decision is recorded durably in `$XDG_CONFIG_HOME/crolendar/host_trust_audit.jsonl` (`0600`, `O_NOFOLLOW`, 1 MiB rotation, public key types and SHA-256 fingerprints only; same-user local file scope, with a tamper-evident hash-chained audit sink planned after `v0.3.0`). Standard Kubernetes kubeconfig `exec` / `auth-provider` plugins run as the invoking user (surfaced as a warning in source diagnostics alongside any `insecure-skip-tls-verify=true` setting).
- `crolendar mcp` is a local-trust stdio bridge for your own agent host, not a multi-tenant network service. It exposes read-only tools plus pending-only `propose_job`, with zero approval, export, or execution surface. Because Vixie crontab lines have no separate label, `JobSpec.Title` carries the sanitized crontab command (up to 1024 bytes) across TUI and MCP reads (`THR-02` / `NT-1` accepted local-trust exposure); do not store raw secrets inline in crontab commands (use protected env/credential files or systemd `LoadCredential=`). Export failure records (`failure_error`) redact raw subprocess stderr and proposal commands.
