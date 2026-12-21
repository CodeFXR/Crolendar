# Crolendar v0.3.0 Release Notes

## Upgrade Order

**Upgrade your workstation `crolendar` binary to `v0.3.0` before upgrading `crolendar-core` on remote SSH hosts.**

`v0.3.0` extends `DumpEnvelope` with `statuses[].unavailable` and `unknown` proposal drift/UI status vocabulary. Always update the workstation first so remote hosts never emit schema fields or statuses that an older workstation rejects.

---

## Breaking Changes

### 1. Proposal Content-Hash Invalidation (`v0.2.0` proposals fail closed)

`ComputeProposalContentHash` now binds `Proposal.ID` alongside `JobSpec`, `Command`, `Target`, and Kubernetes export fields, and all drift/removal paths re-verify integrity and re-derive expected artifacts rather than trusting stored `ArtifactHash` or `WrittenPaths`. Pre-existing `v0.2.0` proposals in `~/.config/crolendar/proposals.json` fail closed on upgrade. Recovery depends on the stored proposal state:

- **`pending` `v0.2.0` proposal:** `show-proposal <id>` initially prints the stored legacy `content_hash`. Running `approve --hash <stored-hash> <id>` once fails closed while rewriting the stored `content_hash` to the new ID-bound hash; run `show-proposal <id>` a second time and approve with the updated hash (or `reject` / `withdraw` and re-propose).
- **`approved` (not yet exported) `v0.2.0` proposal:** `approve` refuses because the state is already `approved` and there is no standalone CLI export command. Run `crolendar reject <id>` (or `crolendar-inbox reject <id>`), which succeeds cleanly when no export record exists, then re-propose.
- **`exported` `v0.2.0` proposal:** `CheckDrift` reports `drifted` and `remove-export` refuses even with `--force-drift`. Remove the live OS artifacts manually first, then delete the legacy proposal object from `~/.config/crolendar/proposals.json` (preserving `chmod 600`) or archive the file if empty:
  - `systemd`: `systemctl --user disable --now crolendar-<id>.timer && rm -f ~/.config/systemd/user/crolendar-<id>.timer ~/.config/systemd/user/crolendar-<id>.service && systemctl --user daemon-reload`
  - `crontab`: run `crontab -e` and delete the `# >>> crolendar:<id>` through `# <<< crolendar:<id>` block
  - `k8s_yaml`: delete the exported YAML file at `k8s_output_path` (and run `kubectl delete -f` on any cluster where it was applied)

### 2. Mandatory Interactive TTY Confirmation on CLI Mutations

On both `crolendar` and `crolendar-inbox`, `approve --hash`, `remove-export`, and `set-k8s-output` now require an interactive terminal (TTY) and an explicit typed `yes` confirmation (no CLI bypass flag exists). Non-interactive/scripted wrappers calling these subcommands will fail closed. `reject` and `withdraw` have no TTY gate and remain operator-only by policy.

---

## Default Behavior Change

### `mcp_cron_title_mode` Defaults Fail-Closed to `program`

Never place raw secrets, API keys, or passwords inline in crontab commands (standard Linux practice: use protected `0600` credential/env files or systemd `LoadCredential=`). Because Vixie crontab entries have no separate label field, `JobSpec.Title` carries the sanitized crontab command locally in the TUI and over your encrypted SSH `crolendar-core --dump` stream.

For MCP/LLM reads (`list_jobs`, `next_runs`, `get_run_history`), `v0.3.0` adds `mcp_cron_title_mode` in `config.json` and TUI Settings (`9`) -> **Tool Controls -> MCP cron titles** (reloaded live on every MCP snapshot load with no server restart required, and applied before `list_jobs` `text` filtering so redacted arguments cannot be searched):

- **`program` (default, fail-closed):** exposes only the command basename and argument/env count (for example, `pg_dump (+5 args)`), skipping leading `VAR=val` and `env` wrappers.
- **`scrubbed` (opt-in, best-effort):** preserves command structure while masking common secret patterns (secret env vars, `Authorization`/API-key headers, credential flags, URL userinfo/query tokens, well-known token prefixes) to `[REDACTED]`. **Not 100% bulletproof** -- custom or unrecognized secret formats can still pass through.
- **`full` (opt-in):** exposes the full sanitized crontab command (up to 1024 bytes) for maximum LLM convenience when no secrets are present in crontabs.

---

## Host-Key Rotation & Durable Trust Audit

- **`UpdateHostKeys=no` and `PermitLocalCommand=no`:** Every authenticating OpenSSH invocation (`ssh` and `ssh-copy-id`) now passes `-o UpdateHostKeys=no` and `-o PermitLocalCommand=no` (local/read-only helpers such as `ssh -G`, `ssh-keyscan`, `ssh-keygen`, and `ssh-add` do not authenticate or plant keys). Monitored hosts cannot silently plant additional trusted keys into `known_hosts`; intentional host-key rotation requires explicit re-verification.
- **All-fingerprint verification & viewport gate:** TUI host onboarding renders every scanned host key untruncated and blocks `[y]` trust if the terminal is too small to display all fingerprints. CLI `crolendar host init` requires an interactive TTY before trusting unknown keys or handing off a `ProxyJump`/`ProxyCommand` session.
- **Audit-first `host_trust_audit.jsonl`:** Direct host-key onboarding verifies strict `0600` ownership/mode and `O_NOFOLLOW` on `$XDG_CONFIG_HOME/crolendar/host_trust_audit.jsonl` (and its `.1` backup, emitting an explicit `audit_log_rotated` tombstone when rotating above 1 MiB) and writes/fsyncs a `known_hosts_trust_intent` record (key types and SHA-256 fingerprints only) **before** atomically updating `known_hosts`, followed by `known_hosts_trusted` or `known_hosts_trust_failed`. If the post-mutation completion audit write fails after `known_hosts` was already updated, Crolendar succeeds with a visible warning (the durable intent record is already on disk), and retrying with the exact same keys is an idempotent no-op (any differing key still refuses). For `ProxyJump`/`ProxyCommand` hosts, Crolendar logs `proxy_host_key_handoff` before handing off to interactive OpenSSH (OpenSSH updates `known_hosts` directly during the proxy session, so Crolendar cannot observe or record the accepted fingerprint).

---

## New & Hardened

- **Per-proposal quarantine & repair path:** A single corrupted or poisoned entry in `proposals.json` (JSON decode or validation failure) no longer bricks read paths (`crolendar proposals`, TUI Inbox `7`, TUI Alerts `8`, MCP `list_proposals`, `--dump`). Valid proposals stay readable with loud warnings while all store mutations pause fail-closed until the broken entry is repaired (documented in `docs/REFERENCE.md`).
- **Honest `DriftUnknown` state:** Timed-out or canceled drift checks now report `drift: unknown` / `ui_status: unknown` end-to-end across CLI, TUI, `--dump`, and MCP instead of masquerading as `done` or `drifted`.
- **Local `cron` auto-skip & unavailable honesty:** On systemd-only Linux hosts without `crontab`, the local `cron` source auto-skips cleanly as `unavailable` (matching `systemd` auto-discovery). An in-session `everSucceeded` guard surfaces an error if `crontab` or `systemctl` disappears after succeeding in a long-lived local TUI/MCP session (preserved across in-session host edits/rebuilds; does not apply across independent one-shot remote SSH `--dump` polls). Unavailable sources, skipped jobs, and warnings propagate honestly across TUI Hosts (`6`) / Alerts (`8`), `--dump`, and MCP (`partial: true` + explicit warnings; never clean-zero `ok`).
- **Non-blind approval prompts & per-line `ConfirmDrift`:** CLI confirmation prompts display the sanitized target, destination, Kubernetes namespace/image, command, schedule, hash, and `--force-drift` state directly before asking for `yes` (refusing approval if preview rendering fails). TUI `ConfirmDrift` is scrollable and tracks actually-rendered wrapped line ranges so `[y]`/`Enter` unlocks only after every wrapped line (including the middle, not just an `End` jump) has been rendered.
- **Schedule & timezone correctness:** Fixed `OnCalendar` per-expression timezone handling (eliminating double-TZ export bricks and trailing `Local` duplication) and rejected literal `--timezone Local` at propose time with guidance to pass a concrete IANA timezone.
- **Display sanitization & journal integrity:** Rejected bidi/C1/spoof control runes in commands/schedules/paths (preserving ZWNJ/ZWJ in prose), sanitized all CLI proposal/artifact/error output, redacted raw stderr/command echoes in `failure_error`, and verified kernel-trusted journald sender fields (`_COMM`, `_UID`, `_PID`, `_SYSTEMD_UNIT`) for systemd and cron run history.
- **Bounded resource caps & cancelable locks:** Enforced global Kubernetes wave budgets for both CronJobs and Jobs, bounded streaming K8s/systemd list decoding and warning caps, cached/pre-truncated TUI alerts, unconditional MCP proposal tool deadlines, and context-cancelable store lock waits across `RemoveExport` and all proposal store mutators.
- **Pinned download checksum integrity:** Pinned `site/download/index.html` package links, `checksums.txt`, and `checksums.txt.sigstore.json` to the release version and added `scripts/check_release_versions.py` (with unit tests) to CI, Pages, and release workflows to prevent checksum skew.

---

## Honest Limits

- **TTY confirmation is a local friction guard, not cryptographic proof of a human:** Any same-user local process with shell/PTY access shares OS user privileges (and could edit crontabs directly); the enforced security boundary is that `crolendar mcp` has zero approval, rejection, export, or execution surface.
- **`NT-1` (MCP egress/influence):** `crolendar mcp` is a local-trust stdio bridge; every MCP read triggers local/configured provider loads and returns untrusted scheduler metadata to your agent host subject to that host's retention policies.
- **`NT-2` (Kubernetes kubeconfig plugins):** Standard kubeconfig `exec` / `auth-provider` plugins execute as the invoking OS user during timeline reads (including MCP reads); Crolendar surfaces a diagnostic warning alongside `insecure-skip-tls-verify=true`.
- **`NT-6` (Hostile remote bounds):** Remote `--dump` payloads are strictly size-, depth-, schema-, and count-capped per host, though a hostile monitored host can still incur bounded transient decode/occurrence CPU within its namespace.

---

## Verification

Every release asset is covered by `checksums.txt` and signed via keyless Sigstore Cosign (`checksums.txt.sigstore.json`):

```bash
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/CodeFXR/Crolendar/.github/workflows/release.yml@refs/tags/v0.3.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt

sha256sum -c --ignore-missing checksums.txt
```

## Full Changelog

**Full Diff:** https://github.com/CodeFXR/Crolendar/compare/v0.2.0...v0.3.0
