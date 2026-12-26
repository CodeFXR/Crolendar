# Crolendar v0.4.0 Release Notes

## Upgrade Order

**Upgrade your workstation `crolendar` binary to `v0.4.0` before upgrading `crolendar-core` or `crolendar-inbox` on remote SSH hosts.**

`v0.4.0` preserves existing wire and config schema versions (`DumpEnvelope` `schema_version: 1`, `config.json` `schema_version: 2`, `proposals.json` `schema_version: 1`) while adding new read-only scheduler sources (`anacron`, `at`, `launchd`, FreeBSD `periodic`), stricter `Schedule.Validate()` timezone checks on decode, opt-in signed central approval (`central_approval` and `pinned_subject_host_ids` in `config.json`), and `proposer_trust` metadata. Existing `v0.3.0` proposals and their SHA-256 content hashes remain valid without re-hashing.

---

## Highlights

### 1. FreeBSD Support (Verified on FreeBSD 14.5-RELEASE)

Prebuilt static FreeBSD `amd64` and `arm64` `.tar.gz` archives are now published in Releases for all three binaries (`crolendar`, `crolendar-core`, `crolendar-inbox`), verified end-to-end on a live FreeBSD 14.5-RELEASE VM in CI:

- **Native FreeBSD `cron`:** reads `/etc/crontab` (`who` field with optional `:group` and `/login-class`), `/etc/cron.d/*`, `/usr/local/etc/cron.d/*`, and user crontabs (`crontab -l` and readable `/var/cron/tabs/*`) strictly read-only with `O_NOFOLLOW | O_DIRECTORY` + `Openat` child opens, bounded directory/file/job caps, FreeBSD interval extensions (`@every_minute`, `@every_second`, post-completion `@<seconds>`), and inline `-n`/`-q` flags. Secret-shaped `who` values and unsafe drop-in filenames are hashed (`who#<16hex>`, `cron#<16hex>`).
- **Native FreeBSD `at` / `atq`:** parses FreeBSD `Date|Owner|Queue|Job#` output including `(done)` jobs (fixed-argv `atq` only; never `at -c`), notes `atrun(8)` cron cadence quantization, and hashes secret-shaped owners (`owner#<16hex>`).
- **Read-only `periodic(8)` provider:** inspects `/etc/periodic/{daily,weekly,monthly,security}` and `local_periodic` directories strictly read-only without executing scripts or shell-sourcing `periodic.conf` (enforced by an AST guard forbidding `os/exec`). Schedules are derived solely from actual system crontab `periodic` lines (never hardcoded); disabled (`"NO"`) and conditional/unknown scripts are never shown armed; secret/non-grammar script filenames are hashed (`script#<16hex>`).
- **Remote SSH & Export Bridge:** `crolendar-core --dump`, `crolendar host init` (using `fetch` + `sha256sum -c -`), and `crolendar-inbox` (`crontab` and `k8s_yaml` targets; `--target systemd` is Linux-only). `systemd`, `anacron`, and `launchd` report unavailable cleanly on FreeBSD. `newsyslog(8)` (visible via cron), `rc.d(8)`, `calendar(1)`, `devd(8)`, and cross-jail traversal remain out of scope.

### 2. macOS `launchd` Read-Only Support (Build from Source, Go 1.26+)

- **Zero-dependency bounded plist parser:** decodes both XML and `bplist00` plist files strictly within bounded memory, node, depth, string, and DAG budgets (`256 KiB` raw file, depth `16`, `4096` nodes, `4096 B` single string/key, `512 KiB` DAG budget), rejecting duplicate keys, truncation, XML namespaces/free attributes/internal DTD subsets, non-decimal integers, cycles, non-7-bit ASCII in `0x5`, and unpaired UTF-16 surrogates in `0x6`.
- **Strictly read-only:** opens user-first `LaunchAgents`/`LaunchDaemons` directories with `O_NOFOLLOW | O_DIRECTORY` + `Openat` child opens, never invokes `launchctl`, and never retains or exposes `Program`, `ProgramArguments`, or `EnvironmentVariables` in `JobSpec`, dumps, warnings, or MCP output.
- **Honest schedule modeling:** maps `StartCalendarInterval` with AND semantics, surfaces non-wall-clock `StartInterval`/`KeepAlive`/`RunAtLoad`, maps `Disabled: true` to `Suspended: true`, and omits pure on-demand `WatchPaths`/`QueueDirectories`/socket/XPC jobs.

### 3. Read-Only `anacron` and `at` Providers

- **`anacron`:** parses `anacrontab(5)` and `/var/spool/anacron/<job-id>` strictly read-only on Unix (`O_NOFOLLOW | O_NONBLOCK`, bounded caps, cap-before-spool-probe), projects the next due instant as `ScheduleOnce`, integrates `journald` run history, and rejects far-future spool dates beyond `+1` day skew.
- **`at`:** fixed-argv `atq` only (package-wide AST guard forbids `at -c`, so queued command bodies and captured shell environments are never read), supporting GNU/Linux, ISO, and FreeBSD `atq` output formats.

### 4. Opt-In Signed Central Approval

Local interactive TTY approval on the target host remains the default and is always available. Hosts that opt in can now enable cryptographic signed central approval using existing `crolendar` and `crolendar-inbox` binaries (no new binary, no daemon, no listener, no new MCP tools):

- **Workstation signing keystore (`crolendar signing-key`):** isolated in `internal/signing` (CI and AST guards forbid `internal/mcp`, `crolendar-core`, and `crolendar-inbox` from importing `internal/signing` or `golang.org/x/crypto/argon2`). Stores an Ed25519 signing seed encrypted at rest (`0600`, `O_NOFOLLOW`, atomic writes, parent ownership checks) using AES-256-GCM + fingerprint AAD and Argon2id (`64 MiB` RAM, `time=3`, `threads=4`, upper KDF bounds enforced on read) unlocked by a TTY-only no-echo PIN (`min 8 chars`, zero `--pin` flags or env vars). Failed unlocks increment a persistent `0600`/`O_NOFOLLOW`/`flock` lockout counter (`signing_lockout.json`) and hard-lock after 5 consecutive failures; recovery requires `crolendar signing-key rotate` and local re-pinning on subject hosts.
- **Subject toggle & durable revocation:** off by default (`crolendar-inbox central-approval enable --pubkey <ed25519:...>` or TUI Settings `9` -> **Central signed approval**). Both CLI and TUI display the computed `SHA256:` fingerprint and require typed `yes` confirmation. Enabling without a valid pinned public key and 128-bit `subject_host_id` fails closed. Ordinary TUI config saves preserve disk `central_approval` under cross-process file lock (`SaveConfigPreservingCentralApproval`), and central-approval edits use locked compare-and-swap (`UpdateCentralApprovalAtomic`) so a stale TUI cannot resurrect a disabled or rotated pin.
- **WYSIWYS remote approval (`crolendar approve-remote` -> `crolendar-inbox approve-signed`):** validates proposal IDs strictly before SSH, fetches one unmasked proposal over strict bounded OpenSSH (`-T`, `RequestTTY=no`, keeping `crolendar-core --dump` command/hash-free), pins expected `subject_host_id` workstation-side before prompting for PIN, recomputes `ComputeProposalContentHash` and renders schedule/next runs/exact artifact previews **locally** on the workstation, signs a domain-separated Ed25519 payload (`crolendar-signed-approval-v1`, `5m` default / `15m` max TTL, `<= 60s` forward skew, zero post-expiry grace, 128-bit nonce, `force_drift` bound), zeroizes key bytes immediately, and verifies + records the consumed nonce in a persistent fail-closed ledger (`signed_approval_nonces.json`) **before** mutating `proposals.json` or exporting.

### 5. Security Audit Log (`security_audit.jsonl`) & AI-Native Diagnostics

- **Hash-chained canonical audit sink:** all local audit writers record allowlisted, secret-free JSONL events into `${XDG_CONFIG_HOME:-~/.config}/crolendar/security_audit.jsonl` (`0600`, `O_NOFOLLOW | O_NONBLOCK`, cross-process `flock`, `1 MiB` rotation with `audit.log_rotated` tombstone, torn-tail recovery). Proposal mutators, central-approval changes, signing-key init/rotate/sign, and interactive K8s pre-use confirmations follow Branch A intent-first fail-closed auditing (`crolendar audit verify` checks chain linkage and strict intent-to-completion pairing; `crolendar audit status` inspects sink health).
- **Bounded event stream & deterministic explanations:** new `crolendar events` CLI and MCP `list_events` (lossless ascending cursor pagination) plus MCP `explain_job` (deterministic schedule, next runs, recent history, warnings, and governance summary). MCP now exposes 9 tools total, still with zero approval, export, signing, or execution surface, plus opt-in `crolendar mcp --audit-reads`.

### 6. Security, Governance & UX Hardening

- **Pre-use kubeconfig scope warnings & TTY friction gate:** before any Kubernetes API call (and before any kubeconfig `exec`/`auth-provider` plugin executes), Crolendar boundedly parses the kubeconfig (refusing non-regular files/FIFOs) and surfaces context, stripped server host, user, auth mechanism, insecure-TLS, and read-only scope across TUI, CLI `events`/`--dump --kube*`, and MCP warnings, gating first fetch per context behind a local TTY confirmation on TUI and CLI `events` with required `k8s.preuse_decision` audit events.
- **`k8s_yaml` export path allowlist & explicit manifest defaults:** requires `.yaml`/`.yml` extension, refuses direct symlink targets, resolves parent symlinks before refusing sensitive paths (`~/.ssh`, `~/.kube`, `~/.gnupg`, Crolendar dirs, systemd user units, `LaunchAgents`, shell rc files, `/var/cron`, `/var/at`, system spool dirs), sets explicit bounded defaults (`startingDeadlineSeconds: 300`, `successfulJobsHistoryLimit: 3`, `failedJobsHistoryLimit: 1`, `backoffLimit: 3`, `Forbid`, `OnFailure`), and flags defaulted namespace/mutable image in approval review.
- **Restricted single-key `ssh-copy-id`:** enumerates `ssh-agent` identities and local `.pub` files with SHA-256 fingerprints and sanitized/bounded comments, requires explicit single-key selection in CLI and TUI (no offer-all fallback), and always passes `-i <single-key>` + `-o IdentitiesOnly=yes` (adding `-f` for agent-only temporary `.pub` files).
- **Explicit MCP proposer labeling:** bounds, separator-neutralizes, and secret-scrubs `clientInfo` (prefixing reserved/impersonation names with `mcp:claimed-*`) and labels MCP proposers `self-asserted, not authenticated` on every TUI, CLI, and MCP display surface while preserving stored proposal hashes.
- **Trim Reaper Kubernetes client narrowing:** replaced `k8s.io/client-go/kubernetes` clientset with a minimal `rest.RESTClient` + local `batch/v1` scheme while retaining `clientcmd` authentication fidelity.
- **Segment-aware secret scan & remote Branch A governance:** `looksLikeSecretToken` scans segment boundaries across `{'.', '-', '_', '@', ':', '/'}` for 22 token prefixes, AWS `AKIA`/`ASIA` keys, and JWTs across warning filenames, launchd/periodic labels, and remote exemptions; remote `ssh:` side fields obey strict enumerated grammars; `Schedule.Validate()` rejects unloadable calendar timezones fail-closed with de-echoed errors; remote-fabricated history is suppressed for history-unavailable `at`/`launchd`/`periodic` jobs; missing `proposals.json` on fresh installs no longer emits a spurious warning.

---

## Honest Limits & Platform Scope

- **Platform coverage:** prebuilt Linux (`amd64`/`arm64`) packages + tarballs and FreeBSD (`amd64`/`arm64`) tarballs; Kubernetes `batch/v1`; macOS via Go 1.26+ source builds (`launchd` read-only, `crontab`, `atq`; no launchd run history or Export Bridge target); no Windows Task Scheduler support.
- **Local TTY gates are friction guards, not cryptographic proof of a human:** interactive TTY confirmations (local approve, K8s pre-use confirmation, `ssh-copy-id` picker) defend against casual scripting; any same-user local process with shell/PTY access shares OS privileges.
- **Signed central approval boundaries:** PIN unlocks the signing key locally on the workstation; local 5-attempt lockout throttles online guessing only and cannot stop offline brute force against a stolen copy of `signing_key.enc` (Argon2id + PIN length raise offline cost); stolen `signing_key.enc` + PIN (or a compromised workstation session) grants approval authority on every host pinning that key until disabled or rotated locally on each subject host.
- **Local audit log scope:** `security_audit.jsonl` provides local hash-chain tamper evidence; a same-user process with write access could rewrite the chain from genesis.
- **Remote positive-shape residual:** a hostile remote that strictly matches positive-shape `systemd`/`at`/`launchd`/`periodic` checks can still display a non-secret grammar-safe single-token `Title` while side fields and structured schedules remain governed.

---

## Verification

All 36 release archives and packages (3 binaries x 5 Linux formats x 2 architectures + 3 binaries x FreeBSD `.tar.gz` x 2 architectures) are covered by `checksums.txt` and signed via keyless Sigstore Cosign (`checksums.txt.sigstore.json`):

```bash
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/CodeFXR/Crolendar/.github/workflows/release.yml@refs/tags/v0.4.0" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt

sha256sum -c --ignore-missing checksums.txt
```

## Full Changelog

**Full Diff:** https://github.com/CodeFXR/Crolendar/compare/v0.3.0...v0.4.0
