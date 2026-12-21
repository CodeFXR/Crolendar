# Crolendar v0.3.0 Release Notes

## Upgrade Order

**Upgrade your workstation `crolendar` binary to `v0.3.0` before upgrading `crolendar-core` on remote SSH hosts.**

`v0.3.0` keeps existing file and wire schema versions unchanged (`DumpEnvelope` `schema_version: 1`, `config.json` `schema_version: 2`, `proposals.json` `schema_version: 1`), while adding `statuses[].unavailable` and `unknown` proposal drift/UI status vocabulary (`drift: "unknown"`, `ui_status: "unknown"`). A `v0.2.0` workstation silently ignores unknown fields on `DumpProviderStatus` (dropping `statuses[].unavailable`, which can misreport an unavailable remote scheduler as clean-zero `ok`) and strictly rejects `drift: "unknown"` / `ui_status: "unknown"` when a remote proposal drift check times out. Upgrading the workstation first avoids both silent clean-zero masking and remote proposal decode rejections.

---

## Breaking Changes

### 1. Proposal Content-Hash Invalidation (`v0.2.0` proposals fail closed)

`ComputeProposalContentHash` now binds `Proposal.ID` alongside `JobSpec`, `Command`, `Target`, and Kubernetes export fields, and drift/removal paths re-verify integrity and re-derive expected artifacts rather than solely trusting stored `ArtifactHash` or `WrittenPaths`. Pre-existing `v0.2.0` proposals in `${XDG_CONFIG_HOME:-~/.config}/crolendar/proposals.json` fail closed on upgrade (and any legacy entry failing stricter `v0.3.0` per-entry validation rules is quarantined on read, pausing store mutations until repaired; see `docs/REFERENCE.md`). Recovery depends on the stored proposal state:

- **`pending` `v0.2.0` proposal (including pathless `k8s_yaml`):**
  - If `target` is `k8s_yaml` and `k8s_output_path` is not set yet, `approve` checks for the output path before hash rewrite. Run `crolendar set-k8s-output <id> <path>` (or `crolendar-inbox set-k8s-output <id> <path>`) first -- this sets the output path and writes the new ID-bound `content_hash` in one step -- then run `show-proposal <id>` and `approve --hash <updated-hash> <id>`.
  - For all other `pending` `v0.2.0` proposals, `show-proposal <id>` initially prints the stored legacy `content_hash`. Running `approve --hash <stored-hash> <id>` once fails closed while rewriting `content_hash` to the new ID-bound hash; run `show-proposal <id>` a second time and approve with the updated hash (or `reject` / `withdraw` and re-propose).
- **`approved` (not yet exported) `v0.2.0` proposal:** `approve` refuses because the state is already `approved` and there is no standalone CLI export command. Run `crolendar reject <id>` (or `crolendar-inbox reject <id>`), which succeeds cleanly when no export record exists, then re-propose.
- **`export_failed` `v0.2.0` proposal:**
  - If no partial export record/artifacts exist on disk, either use the `pending` hash-rewrite cycle above (calling `set-k8s-output` first for pathless `k8s_yaml`) or `reject` / `withdraw` and re-propose.
  - If partial artifacts exist on disk (`export` record present), `remove-export` refuses on the legacy hash and `reject` / `withdraw` refuse to strand artifacts. Clean up any partial artifacts manually in the order below, then delete the legacy proposal object from `${XDG_CONFIG_HOME:-~/.config}/crolendar/proposals.json` (preserving `chmod 600`).
- **`exported` `v0.2.0` proposal:** `CheckDrift` reports `drifted` and `remove-export` refuses even with `--force-drift`. Remove live OS/cluster artifacts manually first, then delete the legacy proposal object from `${XDG_CONFIG_HOME:-~/.config}/crolendar/proposals.json` (preserving `chmod 600`) or archive the file if empty:
  - `systemd`: `systemctl --user disable --now crolendar-<id>.timer && rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/crolendar-<id>.timer" "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/crolendar-<id>.service" && systemctl --user daemon-reload`
  - `crontab`: run `crontab -e` and delete the `# >>> crolendar:<id>` through `# <<< crolendar:<id>` block
  - `k8s_yaml`: if the manifest was applied to any cluster, run `kubectl delete -f <k8s_output_path>` **first**, then delete the local YAML file at `k8s_output_path`

### 2. Mandatory Interactive TTY Confirmation on CLI Mutations

On both `crolendar` and `crolendar-inbox`, `approve --hash`, `remove-export`, and `set-k8s-output` now require an interactive terminal (TTY) and an explicit typed `yes` confirmation (no CLI bypass flag exists). Non-interactive/scripted wrappers calling these subcommands will fail closed. `reject` and `withdraw` have no TTY gate and remain operator-only by policy.

---

## Default Behavior Change

### `mcp_cron_title_mode` Defaults Fail-Closed to `program`

Never place raw secrets, API keys, or passwords inline in crontab commands (standard Linux practice: use protected `0600` credential/env files or systemd `LoadCredential=`). Because Vixie crontab entries have no separate label field, `JobSpec.Title` carries the sanitized crontab command locally in the TUI and over your encrypted SSH `crolendar-core --dump` stream.

For MCP/LLM reads (`list_jobs`, `next_runs`, `get_run_history`), `v0.3.0` adds `mcp_cron_title_mode` in `config.json` and TUI Settings (`9`) -> **Tool Controls -> MCP cron titles** (reloaded live on every MCP snapshot load with no server restart required, and applied before `list_jobs` `text` filtering so redacted arguments cannot be searched). Any unrecognized or invalid `mcp_cron_title_mode` value in `config.json` fails closed to `program` (and pauses config disk writes under `HM-2` with an alert until repaired):

- **`program` (default, fail-closed):** exposes only the command basename plus argument count when arguments are present (for example, `pg_dump (+5 args)`), or leading env-assignment count when no arguments follow (for example, `backup.sh (+2 env)`), skipping leading `VAR=val` and `env` wrappers.
- **`scrubbed` (opt-in, best-effort):** preserves command structure while masking common secret patterns (secret env vars, `Authorization`/API-key headers, credential flags, URL userinfo/query tokens, well-known token prefixes) to `[REDACTED]`. **Not 100% bulletproof** -- custom or unrecognized secret formats can still pass through.
- **`full` (opt-in):** exposes the full sanitized crontab command (up to 1024 bytes) for maximum LLM convenience when no secrets are present in crontabs.

---

## Host-Key Rotation & Durable Trust Audit

- **`UpdateHostKeys=no` and `PermitLocalCommand=no`:** Every authenticating OpenSSH invocation (`ssh` and `ssh-copy-id`) now passes `-o UpdateHostKeys=no` and `-o PermitLocalCommand=no` (local/read-only helpers such as `ssh -G`, `ssh-keyscan`, `ssh-keygen`, and `ssh-add` do not authenticate or plant keys). Monitored hosts cannot silently plant additional trusted keys into `known_hosts`; intentional host-key rotation requires explicit re-verification.
- **All-fingerprint verification & viewport gate:** TUI host onboarding renders every scanned host key untruncated and blocks `[y]` trust if the terminal is too small to display all fingerprints. CLI `crolendar host init` requires an interactive TTY before trusting unknown keys or handing off a `ProxyJump`/`ProxyCommand` session.
- **Audit-first `host_trust_audit.jsonl`:** Direct host-key onboarding enforces user ownership, `O_NOFOLLOW`, and no group/world permission bits (`mode & 0o077 == 0`, created `0600`) on `${XDG_CONFIG_HOME:-~/.config}/crolendar/host_trust_audit.jsonl` and its `.1` backup, rotating to `.1` with an explicit `audit_log_rotated` tombstone whenever appending the next record would exceed `1 MiB` (`existingSize + len(line) > 1 MiB`). Before atomically updating `known_hosts`, Crolendar writes and fsyncs a `known_hosts_trust_intent` JSONL record (`timestamp`, `action`, `actor`, `target`, `host_pattern`, `known_hosts_path`, `key_count`, and public `keys` containing `key_type` and SHA-256 `fingerprint` only -- never credentials or private material), followed by `known_hosts_trusted` or `known_hosts_trust_failed`. If the post-mutation completion audit write fails after `known_hosts` was already updated, Crolendar succeeds with a visible warning (the durable intent record is already on disk), and retrying with the exact same keys is an idempotent no-op (any differing key or matching `@revoked`/`@cert-authority` marker line fails closed). For `ProxyJump`/`ProxyCommand` hosts, Crolendar logs `proxy_host_key_handoff` before handing off to interactive OpenSSH (OpenSSH updates `known_hosts` directly during the proxy session, so Crolendar cannot observe or record the accepted fingerprint).

---

## New & Hardened

- **Per-proposal quarantine & repair path:** A single corrupted or poisoned entry in `proposals.json` (per-entry JSON decode or validation failure) no longer bricks read paths (`crolendar proposals`, TUI Inbox `7`, TUI Alerts `8`, MCP `list_proposals`, `--dump`). Valid proposals stay readable with loud warnings while all store mutations pause fail-closed until the broken entry is repaired (documented in `docs/REFERENCE.md`). Top-level JSON syntax corruption (unparseable `proposals.json`) still fails the whole read fail-closed.
- **Honest `DriftUnknown` state:** Timed-out or canceled drift checks now report `drift: unknown` / `ui_status: unknown` end-to-end across CLI, TUI, `--dump`, and MCP instead of masquerading as `done` or `drifted`.
- **Local `cron` auto-skip & unavailable honesty:** On Linux hosts where the `crontab` binary is absent and no explicit `--crontab` file is configured, the local `cron` source auto-skips cleanly as `unavailable` (matching `systemd` auto-discovery). An in-session `everSucceeded` guard surfaces an error if `crontab` or `systemctl` disappears after succeeding in a long-lived local TUI/MCP session (preserved across in-session host edits/rebuilds; does not apply across independent one-shot remote SSH `--dump` polls). Unavailable sources, skipped jobs, and warnings propagate honestly across TUI Hosts (`6`) / Alerts (`8`), `--dump`, and MCP (`partial: true` + explicit warnings; never clean-zero `ok`).
- **Non-blind approval prompts & per-line `ConfirmDrift`:** Across `approve`, `remove-export`, and `set-k8s-output`, CLI confirmation prompts render the sanitized fields relevant to the operation (target, destination, Kubernetes namespace/image where applicable, command, schedule, hash, and `--force-drift`/drift state) directly before asking for `yes` (refusing approval if preview rendering fails). TUI `ConfirmDrift` is scrollable and tracks actually-rendered wrapped line ranges so `[y]`/`Enter` unlocks only after every wrapped line (including the middle, not just an `End` jump) has been rendered.
- **Schedule & timezone correctness:** Fixed `OnCalendar` per-expression timezone handling (eliminating double-TZ export bricks and trailing `Local` duplication) and rejected literal `--timezone Local` at propose time with guidance to pass a concrete IANA timezone.
- **Display sanitization & journal integrity:** Rejected bidi/C1/spoof control runes in commands/schedules/paths (preserving ZWNJ/ZWJ in prose), sanitized all CLI proposal/artifact/error output, redacted raw stderr/command echoes in `failure_error`, and verified kernel-trusted journald sender fields per source (`_COMM`, `_UID`, `_PID`, `_SYSTEMD_UNIT`, and `_SYSTEMD_USER_UNIT` for systemd manager lifecycle events; `_UID=0` and cron daemon `_COMM` for cron history).
- **Bounded resource caps & cancelable locks:** Enforced global Kubernetes wave budgets for both CronJobs and Jobs, bounded streaming K8s/systemd list decoding and warning caps, cached/pre-truncated TUI alerts, unconditional MCP proposal tool deadlines, and context-cancelable store lock waits across `RemoveExport` and all proposal store mutators.
- **Pinned download checksum integrity:** Pinned `site/download/index.html` package links, `checksums.txt`, and `checksums.txt.sigstore.json` to the release version and added `scripts/check_release_versions.py` (with unit tests) to CI, Pages, and release workflows to prevent checksum skew.

---

## Honest Limits & Platform Scope

- **Platform coverage:** Full support on Linux (`amd64` / `arm64`) and Kubernetes `batch/v1`; macOS supports legacy user `crontab` only (no `launchd`); Windows is unsupported.
- **TTY confirmation is a local friction guard, not cryptographic proof of a human:** Any same-user local process with shell/PTY access shares OS user privileges (and could edit crontabs directly); the enforced security boundary is that `crolendar mcp` has zero approval, rejection, export, or execution surface.
- **`NT-1` (MCP egress/influence):** `crolendar mcp` is a local-trust stdio bridge; every MCP timeline read (`list_sources`, `list_jobs`, `next_runs`, `get_run_history`) triggers local/configured provider loads and returns untrusted scheduler metadata to your agent host subject to that host's retention policies (proposal tools `list_proposals`, `get_proposal`, and `propose_job` access `proposals.json` without loading scheduler providers).
- **`NT-2` (Kubernetes kubeconfig plugins):** Standard kubeconfig `exec` / `auth-provider` plugins execute as the invoking OS user during timeline reads (including MCP reads); Crolendar surfaces a diagnostic warning alongside `insecure-skip-tls-verify=true`.
- **`NT-6` (Hostile remote bounds):** Remote `--dump` payloads are strictly size-, depth-, schema-, and count-capped per host, though a hostile monitored host can still incur bounded transient decode/occurrence CPU within its namespace.

---

## Verification

All 30 release archives and packages (3 binaries x 5 formats x 2 Linux architectures) are covered by `checksums.txt` and signed via keyless Sigstore Cosign (`checksums.txt.sigstore.json`):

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
