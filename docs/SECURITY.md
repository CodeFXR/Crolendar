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

- All timeline inspection (`--dump`, `crolendar-core`, MCP read tools, and TUI viewing/filtering) reads scheduler sources without modifying them. Interactive TUI/CLI features write local user-owned files under `$XDG_CONFIG_HOME/crolendar/` (`config.json`, `proposals.json`, `host_trust_audit.jsonl`, one-time `crontab.backup`), append confirmed host keys to `~/.ssh/known_hosts`, and materialize approved Export Bridge artifacts. Crolendar never executes scheduled jobs and never runs a background daemon.
- The Export Bridge (`crolendar` and host-local `crolendar-inbox`) writes native scheduler artifacts (user-scope `systemd` units with `Persistent=false`, marker-delimited user `crontab` blocks, or local `batch/v1` `CronJob` YAML files) only after review of the unmasked command and artifact bound to its SHA-256 `content_hash` on the target host. TUI drift confirmation is scrollable and blocks `[y]`/`Enter` until every wrapped line is visible or viewed. CLI `approve`, `remove-export`, and `set-k8s-output` require an interactive terminal (TTY), render the sanitized target, destination, K8s metadata, command, schedule, hash, and `--force-drift` state directly in the confirmation prompt, and require typing `yes` (no CLI bypass flag); `reject` and `withdraw` have no TTY gate and remain operator-only by policy. This TTY prompt is an honest local friction guard, not cryptographic proof of a human (any same-user local process with shell/PTY access shares OS user privileges; the enforced boundary is that MCP-only agents have zero approval/export surface).
- `crolendar`, `crolendar-core`, and `crolendar-inbox` run under the invoking user's OS, OpenSSH (`known_hosts` / `ssh-agent`), and kubeconfig permissions. Every authenticating OpenSSH invocation (`ssh` and `ssh-copy-id`; local/read-only helpers like `ssh -G`, `ssh-keyscan`, `ssh-keygen`, and `ssh-add` do not authenticate or plant keys) sets `StrictHostKeyChecking=yes` (or `ask` for ProxyJump interactive verification), `UpdateHostKeys=no`, and `PermitLocalCommand=no` so monitored hosts cannot silently plant trusted keys into `known_hosts` or trigger local config commands; host-key rotation requires explicit re-verification. Direct host-key onboarding (`crolendar host init` and TUI Hosts `6`) requires an interactive TTY on CLI and an untruncated viewport in TUI, enforces strict `0600` ownership/mode and `O_NOFOLLOW` checks on both `$XDG_CONFIG_HOME/crolendar/host_trust_audit.jsonl` and its `.1` backup (emitting an explicit `audit_log_rotated` tombstone on >1 MiB rotation), and writes/fsyncs a `known_hosts_trust_intent` record (public key types and SHA-256 fingerprints only) **before** mutating `known_hosts`, followed by `known_hosts_trusted` or `known_hosts_trust_failed` (on Unix/Linux; non-Unix builds lack POSIX `dirFD`/`O_NOFOLLOW`/`flock` atomic guarantees and are unsupported). For `ProxyJump`/`ProxyCommand` targets, CLI `host init` requires TTY + `[y/N]` confirmation and both CLI and TUI durably log `proxy_host_key_handoff` before invoking OpenSSH; because OpenSSH updates `known_hosts` directly during the interactive proxy session, Crolendar cannot observe or record the accepted fingerprint. Standard Kubernetes kubeconfig `exec` / `auth-provider` plugins run as the invoking user (surfaced as a warning in source diagnostics alongside any `insecure-skip-tls-verify=true` setting).
- `crolendar mcp` is a local-trust stdio bridge for your own agent host, not a multi-tenant network service. It exposes read-only timeline/proposal-inspection tools plus pending-only `propose_job`, with zero approval, export, or execution surface. Any unavailable local or remote scheduler sets `partial: true` with explicit warnings across `list_sources`, `list_jobs`, and `next_runs` (remote SSH `crolendar-core --dump` spawns a fresh one-shot process per poll, so the in-session `everSucceeded` disappearance guard applies only to long-lived local TUI/MCP processes).
- **Crontab commands and secrets (`THR-02` / `NT-1`):** Never store raw secrets, API keys, or passwords inline in crontab commands (standard Linux hygiene: argv/crontabs are exposed to local tools and process listings; use protected `0600` credential/env files or systemd `LoadCredential=`). Because Vixie crontab entries have no separate label field, `JobSpec.Title` carries the sanitized crontab command locally in the TUI and over your encrypted SSH `crolendar-core --dump` stream. For MCP/LLM exposure, `config.json` `mcp_cron_title_mode` (configurable in TUI Settings `9`) defaults fail-closed to **`program`** (command basename + argument/env count only, hiding arguments and inline env values before MCP filtering and output), with optional **`scrubbed`** (best-effort masking of common secret patterns to `[REDACTED]` — explicitly **not 100% bulletproof**; novel or custom secret formats can still pass through) and **`full`** (full sanitized command up to 1024 bytes when no secrets are present). Export failure records (`failure_error`) redact raw subprocess stderr and proposal command echoes.
