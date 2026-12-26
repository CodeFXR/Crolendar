# Crolendar Reference Documentation

Detailed installation verification, CLI flags, TUI controls, Kubernetes RBAC, Export Bridge commands, and MCP security model. (Also serves as the source material for website documentation.)

---

<a id="install-and-verification"></a>
## Install and Verification

> **Upgrading?** Update the workstation (`crolendar`) first, then `crolendar-core` on your remotes. An older workstation can't read a newer core's output, so upgrading a remote first breaks that host's view until the workstation catches up.

Three static Linux (`amd64` and `arm64`) binaries are published on the [Releases](https://github.com/CodeFXR/Crolendar/releases) page:

| Binary | Where to install | Contains |
|---|---|---|
| **`crolendar`** | Machine you look **at** (workstation) | TUI + `--dump` + `events` + `audit` + `host init` + `signing-key` + `approve-remote` + `skill install` + SSH client + Kubernetes + Export Bridge + `crolendar mcp` |
| **`crolendar-core`** | Machines you look **into** (SSH remotes, monitor-only) | Strictly read-only host-local `--dump` probe (`cron`, `systemd`, `anacron`, `at`, `periodic`, `launchd`, `journald`, `jobs.json`, read-only `proposals.json` summary; no TUI, no MCP, no Kubernetes, no write/export path) |
| **`crolendar-inbox`** | Subject servers (Linux or FreeBSD) where jobs are proposed & approved | Host-local Export Bridge CLI (`propose`, `proposals`, `show-proposal`, `set-k8s-output`, `approve --hash`, `approve-signed`, `central-approval`, `reject`, `withdraw`, `remove-export`, `audit verify|status`, `--version`; no TUI, no MCP, no Kubernetes client, no SSH) |

Kubernetes clusters need nothing installed on cluster nodes.

### Workstation (`crolendar`) — tarball, packages, Go install, and verification

```bash
VERSION=0.4.0
ARCH=amd64    # amd64 or arm64

curl -fsSLO "https://github.com/CodeFXR/Crolendar/releases/download/v${VERSION}/crolendar_${VERSION}_linux_${ARCH}.tar.gz"
curl -fsSLO "https://github.com/CodeFXR/Crolendar/releases/download/v${VERSION}/checksums.txt"
curl -fsSLO "https://github.com/CodeFXR/Crolendar/releases/download/v${VERSION}/checksums.txt.sigstore.json"

# Optional cryptographic authenticity check (requires cosign):
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/CodeFXR/Crolendar/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt

grep -F "crolendar_${VERSION}_linux_${ARCH}.tar.gz" checksums.txt | sha256sum -c -

tar -xzf "crolendar_${VERSION}_linux_${ARCH}.tar.gz" crolendar
install -m 0755 crolendar ~/.local/bin/crolendar
crolendar --version
```

Linux packages are also published for `crolendar` (`.deb`, `.rpm`, `.apk`, and Arch `.pkg.tar.zst` via `sudo pacman -U "crolendar_${VERSION}_linux_${ARCH}.pkg.tar.zst"`), or build from source with Go 1.26+:

```bash
go install github.com/CodeFXR/Crolendar/cmd/crolendar@v0.4.0
```

Prebuilt FreeBSD `amd64`/`arm64` static `.tar.gz` archives (`crolendar`, `crolendar-core`, `crolendar-inbox`) are published alongside Linux packages in GitHub Releases (replace `_linux_` with `_freebsd_` above, or use `fetch` on FreeBSD; `sha256sum -c -` verifies against `checksums.txt`). On macOS, build from source with Go 1.26+ (`go install github.com/CodeFXR/Crolendar/cmd/crolendar@v0.4.0`).

### Remote SSH host (`crolendar-core` and optional `crolendar-inbox`) — headless one-liners, tarballs, and packages

Quick SHA-256 verified one-liner for monitor-only headless Linux servers (auto-detects `amd64` / `arm64`, installs to `/usr/local/bin/crolendar-core`):

```bash
(d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && cd "$d" && ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') && curl -fsSLO "https://github.com/CodeFXR/Crolendar/releases/download/v0.4.0/crolendar-core_0.4.0_linux_${ARCH}.tar.gz" && curl -fsSLO "https://github.com/CodeFXR/Crolendar/releases/download/v0.4.0/checksums.txt" && grep -F "crolendar-core_0.4.0_linux_${ARCH}.tar.gz" checksums.txt | sha256sum -c - && tar -xzf "crolendar-core_0.4.0_linux_${ARCH}.tar.gz" crolendar-core && sudo install -m 0755 crolendar-core /usr/local/bin/crolendar-core)
```

Optional SHA-256 verified one-liner for subject servers that also propose and approve jobs locally (`/usr/local/bin/crolendar-inbox`):

```bash
(d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && cd "$d" && ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') && curl -fsSLO "https://github.com/CodeFXR/Crolendar/releases/download/v0.4.0/crolendar-inbox_0.4.0_linux_${ARCH}.tar.gz" && curl -fsSLO "https://github.com/CodeFXR/Crolendar/releases/download/v0.4.0/checksums.txt" && grep -F "crolendar-inbox_0.4.0_linux_${ARCH}.tar.gz" checksums.txt | sha256sum -c - && tar -xzf "crolendar-inbox_0.4.0_linux_${ARCH}.tar.gz" crolendar-inbox && sudo install -m 0755 crolendar-inbox /usr/local/bin/crolendar-inbox)
```

Or install step-by-step with Cosign verification:

```bash
VERSION=0.4.0
ARCH=amd64    # amd64 or arm64

curl -fsSLO "https://github.com/CodeFXR/Crolendar/releases/download/v${VERSION}/crolendar-core_${VERSION}_linux_${ARCH}.tar.gz"
curl -fsSLO "https://github.com/CodeFXR/Crolendar/releases/download/v${VERSION}/checksums.txt"
curl -fsSLO "https://github.com/CodeFXR/Crolendar/releases/download/v${VERSION}/checksums.txt.sigstore.json"

# Optional cryptographic authenticity check (requires cosign):
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/CodeFXR/Crolendar/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  checksums.txt

grep -F "crolendar-core_${VERSION}_linux_${ARCH}.tar.gz" checksums.txt | sha256sum -c -

tar -xzf "crolendar-core_${VERSION}_linux_${ARCH}.tar.gz" crolendar-core
sudo install -m 0755 crolendar-core /usr/local/bin/crolendar-core
crolendar-core --version
```

Or install the Linux package directly (`.deb`, `.rpm`, `.apk`, or Arch `.pkg.tar.zst` from Releases for `crolendar-core` or `crolendar-inbox`, after verifying `checksums.txt` with `grep -F "<package>" checksums.txt | sha256sum -c -`):

```bash
# Debian / Ubuntu
sudo dpkg -i "crolendar-core_${VERSION}_linux_${ARCH}.deb"

# Fedora / RHEL
sudo rpm -i "crolendar-core_${VERSION}_linux_${ARCH}.rpm"

# Arch Linux
sudo pacman -U "crolendar-core_${VERSION}_linux_${ARCH}.pkg.tar.zst"

# Alpine
sudo apk add --allow-untrusted "crolendar-core_${VERSION}_linux_${ARCH}.apk"
```

---

<a id="cli-flags"></a>
## CLI Usage and Flags (`crolendar`)

```bash
# Open the TUI with local cron, systemd timers, anacron, at, own jobs, and configured hosts/cluster
crolendar

# Preview with built-in sample jobs (no system reads)
crolendar --demo

# Include remote SSH hosts (aliases, hostnames, or IPs; also manageable inside the TUI Hosts view)
crolendar --ssh prod-1 --ssh ops@192.168.1.50

# Query a specific Kubernetes kubeconfig context
crolendar --kube-context prod-cluster

# Headless JSON snapshot of local schedules + journal run history
crolendar --dump
crolendar-core --dump
```

| Flag | Purpose |
|---|---|
| `--crontab <path>` | Read a 5-field user crontab file instead of `crontab -l` |
| `--systemd <scope>` | `auto`, `all`, `user`, `system`, or `off` |
| `--anacron <mode>` | `auto` or `off` (default: `auto` when `--crontab` is unset; reads `/etc/anacrontab` + `/var/spool/anacron` read-only) |
| `--anacrontab <path>` | Read an explicit `anacrontab(5)` file path (read-only) |
| `--at <mode>` | `auto` or `off` (default: `auto` when `--crontab` is unset; runs `atq` only, never `at -c`) |
| `--launchd <mode>` | `auto` or `off` (default: `auto` on macOS when `--crontab` is unset, `off` on Linux/FreeBSD; reads XML/`bplist00` plists read-only) |
| `--launchd-dir <dir>` | Read macOS `launchd` `.plist` files from directory (read-only; repeatable) |
| `--periodic <mode>` | `auto` or `off` (default: `auto` on FreeBSD when `--crontab` is unset, `off` on Linux/macOS; reads `periodic(8)` scripts and `periodic.conf(5)` read-only) |
| `--periodic-dir <dir>` | Read FreeBSD `periodic(8)` scripts from directory (read-only; repeatable) |
| `--ssh <host>` | Remote SSH target (`alias`, hostname, IPv4/IPv6, or `user@host`, repeatable or comma-separated) |
| `--kube-context <ctx>` | Kubeconfig context name, `auto`, or `off` |
| `--kubeconfig <path>` | Kubeconfig file path (default: `$KUBECONFIG` or `~/.kube/config`) |
| `--jobs <path>` | Own-jobs JSON path (default: `$XDG_CONFIG_HOME/crolendar/jobs.json`) |
| `--proposals <path>` | Proposals JSON path (default: `$XDG_CONFIG_HOME/crolendar/proposals.json`) |
| `--config <path>` | Config JSON path (default: `$XDG_CONFIG_HOME/crolendar/config.json`) |
| `--dump` | Write host-local JSON schedule snapshot to stdout and exit (pass `--kube-context` to include Kubernetes) |
| `--demo` | Populate TUI or `--dump` with sample jobs |
| `--version` | Print version and exit |

---

<a id="ssh-host-onboarding"></a>
## SSH Host Onboarding (`crolendar host init` & TUI Hosts `6`)

Onboard any `~/.ssh/config` alias, hostname, IPv4/IPv6 address, or `user@host` without storing credentials in Crolendar:

```bash
# Guided CLI onboarding
crolendar host init ops@192.168.1.50
crolendar host init --label prod-db prod-1
```

Or open the TUI, press `6` (Hosts), and press `a` (Add Host) or `i` (Setup on an existing host). Both paths share the same 4-step workflow:

1. **Silent strict probe:** Runs `BatchMode=yes`, `StrictHostKeyChecking=yes`, `UpdateHostKeys=no`, and `PermitLocalCommand=no`. If the host already works, save immediately with zero prompts. Because `UpdateHostKeys=no` and `PermitLocalCommand=no` are enforced on every authenticating OpenSSH invocation (`ssh` and `ssh-copy-id`; local/read-only helpers like `ssh -G`, `ssh-keyscan`, `ssh-keygen`, and `ssh-add` do not authenticate or plant host keys), remote host-key rotation requires explicit re-onboarding or manual `known_hosts` update.
2. **Host-key check:** Unknown hosts display **all** scanned SHA-256 fingerprints untruncated, require an interactive terminal (TTY) before trusting on CLI (`crolendar host init`) and block `[y]` trust in the TUI if the terminal is too small to show every key. Before modifying the `UserKnownHostsFile` resolved by `ssh -G` (default `~/.ssh/known_hosts`), Crolendar checks strict `0600` ownership/mode and `O_NOFOLLOW` on both `$XDG_CONFIG_HOME/crolendar/host_trust_audit.jsonl` and its `.1` backup (writing an explicit `audit_log_rotated` tombstone when rotating at 1 MiB), durably fsyncs a `known_hosts_trust_intent` entry (public key types and SHA-256 fingerprints only), then appends atomically to that `known_hosts` file (on Unix/Linux: new files created `0600`, pre-existing safe files preserving non-group/world-writable read bits such as `0644`, `flock`-serialized via private cache/config lock dir, `dirFD` + `O_NOFOLLOW` symlink-refusing, foreign-group-writable-refusing; non-Unix platforms are unsupported and lack POSIX atomic dirFD/flock guarantees), and records `known_hosts_trusted` (or `known_hosts_trust_failed` on error). If the post-mutation completion audit write fails after `known_hosts` was updated, Crolendar surfaces a visible warning and succeeds (the durable `known_hosts_trust_intent` record is already on disk), and retrying with the exact same keys is idempotent (any differing existing key still fails closed under `TR-1`); if Crolendar crashes after intent and before completion/failure, inspect your `known_hosts` file for that host pattern and re-verify fingerprints out-of-band. Changed host keys hard-stop with no override (`TR-1`). `ProxyJump`/`ProxyCommand` targets require TTY + `[y/N]` confirmation on CLI, durably record `proxy_host_key_handoff` in both CLI and TUI, and route through interactive OpenSSH verification (`StrictHostKeyChecking=ask`, `UpdateHostKeys=no`, `PermitLocalCommand=no`); because OpenSSH writes `known_hosts` directly during proxy verification, Crolendar cannot observe or log the accepted fingerprint.
3. **OpenSSH key handover:** If key authentication is not yet set up, Crolendar enumerates `ssh-agent` identities (`ssh-add -L`, bounded) and local `.pub` files (type, SHA-256 public fingerprint, sanitized/bounded comment), requires selecting a single key (TTY required on CLI; `[j/k]` picker in TUI; fail-closed on cancel/Esc/zero keys; no offer-all path), and hands your terminal directly to OpenSSH `ssh-copy-id -i <single-key> -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o PermitLocalCommand=no -o ClearAllForwardings=yes -o ForwardAgent=no -o ForwardX11=no` (or `ssh-keygen -t ed25519` if no local key exists, with `SSH_ASKPASS*` stripped). Passwords, passphrases, and 2FA go straight to OpenSSH and never transit Crolendar. This restricts Crolendar's own handoff only, not OpenSSH usage outside Crolendar.
4. **Probe & `crolendar-core` check:** Re-tests on the strict production path. If `crolendar-core` is missing (exit `127`), Crolendar detects the remote OS/architecture (`uname -sm`) and prints the exact SHA-256 verified `/usr/local/bin/crolendar-core` install command to run on that server; press `t` to retry once installed.

---

<a id="kubernetes-rbac"></a>
## Least-Privilege Kubernetes RBAC

Crolendar only needs read-only `get` and `list` on `batch/v1` `cronjobs` and `jobs`, plus `list` on `namespaces` for cluster-wide namespace discovery (omitting `namespaces` cleanly falls back to the kubeconfig context's default namespace; no pods or secrets are read and nothing is installed on cluster nodes). Before making any Kubernetes API call (and before any kubeconfig `exec` / `auth-provider` credential plugin runs), Crolendar parses the kubeconfig boundedly and presents a pre-use scope notice (context, stripped server host, user, auth mechanism basename/name, insecure-TLS flag, and read-only scope); TUI (`[y]`/`[n]`/`[K]` overlay) and CLI `events` require a local TTY confirmation friction guard per context before first fetch (MCP warns on stderr and read-tool warnings without adding any approval tool; notice and confirmation do not sandbox plugins or verify cluster identity):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: crolendar-readonly
rules:
  - apiGroups: [""]
    resources: ["namespaces"]
    verbs: ["list"]
  - apiGroups: ["batch"]
    resources: ["cronjobs", "jobs"]
    verbs: ["get", "list"]
```

---

<a id="controls"></a>
## TUI Controls

| Key | Action |
|---|---|
| `1` – `9` | Switch view: Agenda, Month, Week, Day, History, Hosts, Inbox, Alerts, Settings |
| `Tab` | Toggle focus between sidebar and main view |
| `h`/`j`/`k`/`l` or arrows | Navigate dates, hours, or list items |
| `PgUp` / `PgDown` | Previous / next month (or scroll Week/Day) |
| `t` | Jump to Today (or test selected SSH host in Hosts view) |
| `f` / `F` | Cycle active source filter (`cron`, `systemd`, `anacron`, `at`, `launchd`, `periodic`, `crolendar`, `k8s`) |
| `g` / `G` | Cycle remote host / cluster filter (`0` resets source, host & namespace filters) |
| `s` | Hide / show OS system default timers (persisted in `config.json`) |
| `n` / `N` | Cycle Kubernetes namespace filter |
| `i` | Open Job Inspector (or run guided SSH host setup on selected host in Hosts view `6`) |
| `r` | Reload providers |
| `?` | Keyboard help overlay |
| `q` / `Ctrl+c` | Quit |

---

<a id="export-bridge-cli"></a>
## Export Bridge Details

Crolendar never runs jobs and never runs a background daemon. Approved proposals materialize into native scheduler artifacts owned by your local user:

- **`systemd`** — user-scope units (`~/.config/systemd/user/crolendar-<id>.{service,timer}`) with `Persistent=false` (first run is the next scheduled occurrence, never run on enable).
- **`crontab`** — a marker-delimited managed block in your user crontab, preserving all other bytes verbatim and keeping a one-time `crontab.backup` in your config directory.
- **`k8s_yaml`** — writes a `batch/v1` `CronJob` YAML file to a local `.yaml`/`.yml` path confirmed interactively via `set-k8s-output` or TUI `[o]` (**file export only**; Crolendar never writes to the Kubernetes API — apply manually with `kubectl`). Sensitive destinations (`~/.ssh`, `~/.kube`, `~/.gnupg`, Crolendar config/data/state dirs, systemd unit dirs, `LaunchAgents`, shell rc files, system/cron spool dirs, direct symlinks, and symlink-parent-laundered paths) are refused fail-closed. Manifests explicitly set `startingDeadlineSeconds: 300`, `successfulJobsHistoryLimit: 3`, `failedJobsHistoryLimit: 1`, `backoffLimit: 3`, `concurrencyPolicy: Forbid`, and `restartPolicy: OnFailure`; omitted namespace (`default`) and container image (`busybox:stable`, mutable unpinned tag) remain flagged as defaulted by Crolendar in approval review. Path refusal is a local write guard, not cluster policy validation. Exported `systemd` timers and `crontab` blocks are read live from their OS schedulers (not duplicated under `crolendar` own jobs), while existing managed `k8s_yaml` exports appear under `crolendar` marked `projected:k8s_yaml:<path>` (dropping automatically if deleted or replaced with foreign content externally; Inbox still reports `missing`/`drifted`).

Every export requires explicit review of the unmasked command, proposer trust label (`self-asserted, not authenticated` for MCP proposers — labeling only, not cryptographic authentication), schedule, next 3 runs, and exact generated artifact, bound to its SHA-256 content hash (including the proposal ID). TUI drift confirmation is scrollable and tracks actually-rendered wrapped line ranges so `[y]`/`Enter` unlocks only after every wrapped line (including the middle, not just an `End` jump) has been rendered in the viewport. Inconsistent tampering between stored proposal fields and the approved hash is detected and voids approval (note that a same-user process with direct write access to `proposals.json` operates within the OS user trust boundary and could recompute hashes or edit crontabs directly). On the CLI (`crolendar` and `crolendar-inbox`), `approve --hash`, `remove-export`, and `set-k8s-output` require an interactive terminal (TTY), print the sanitized target, destination, K8s metadata, command, schedule, hash, and `--force-drift` state directly in the confirmation prompt (refusing approval if preview rendering fails), and require typing `yes` (no CLI bypass flag exists); `reject` and `withdraw` have no TTY gate and remain operator-only by policy. Note honestly: TTY confirmation is a local friction guard, not cryptographic proof of human presence (any same-user process with shell access could allocate a PTY or edit your crontab directly; the enforced boundary is that `crolendar mcp` cannot approve or export).

- **Local `cron` auto-skip parity & session disappearance guard:** On systemd-only Linux hosts where the `crontab` binary is absent (and no explicit `--crontab` file is given), the local `cron` source auto-skips cleanly as `unavailable` (matching `systemd` auto-discovery; Hosts view `6` shows `cron (unavailable)` vs `cron (0)`). If `crontab` or `systemctl` previously succeeded in the same long-lived local TUI/MCP session (including across in-session host edits/rebuilds) and later disappears, Crolendar surfaces an error rather than failing silently; remote SSH `crolendar-core --dump` spawns a fresh one-shot process per poll, so that disappearance guard cannot fire across independent remote polls. Unavailable states propagate across `--dump` (`statuses[].unavailable`), remote SSH host rows and Alerts (`!` warning, never `ok`), and MCP (`list_sources` reports `unavailable`/`partial`; `list_jobs`, `next_runs`, `explain_job`, and `list_events` set `partial: true` with explicit warnings).

### Subject-side approvals (`crolendar-inbox`) and remote Inbox pull model

On remote Linux or FreeBSD servers where jobs are proposed and approved locally (or via opt-in signed central approval), install `crolendar-inbox` alongside read-only `crolendar-core`:

- **Pull on reload (no daemon):** `crolendar-core --dump` includes a bounded, read-only summary of pending, drifted, missing, or failed proposals (`id`, `title`, `target`, `schedule`, `ui_status`, `drift`, `created_at` — never raw command text or `content_hash`). Your workstation's Inbox (`7`) shows a read-only **Waiting on you (remote)** section updated when you reload (`r`). Older `crolendar-core` binaries without summary support display as `unknown`, never `0`.
- **Local approval on the subject (default):** Selecting a remote item in workstation Inbox (`7`) displays the exact commands to run on that host (`ssh -o UpdateHostKeys=no <host>`, `crolendar-inbox show-proposal <id>`, `crolendar-inbox approve --hash <hash-from-show-proposal> <id>`, or opt-in `crolendar approve-remote --host <host> <id>`). Local TTY approval remains default and always available.
- **Opt-in signed central approval (off by default, per host):** On the workstation, run `crolendar signing-key init` and view the public key with `crolendar signing-key show` (or check lockout status with `crolendar signing-key status`; TTY-only no-echo PIN, min 8 chars; Argon2id 64 MiB + AES-256-GCM at `0600`; persistent lockout after 5 wrong PINs recovered only via `crolendar signing-key rotate` and re-pinning). On each subject host that opts in, enable and pin locally via TTY with `crolendar-inbox central-approval enable --pubkey <ed25519:...>` (check status with `crolendar-inbox central-approval status`) or via TUI Settings (`9`) -> **Tool Controls -> Central signed approval** (both show the computed `SHA256:` fingerprint and require typed `yes` confirmation; atomically sets toggle + pinned public key + generated 128-bit `subject_host_id` in secret-free `config.json`; enabling without a pinned key fails closed). Approve centrally from the workstation with `crolendar approve-remote --host <host> [--subject-host-id <id>] [--ttl 5m] [--force-drift] [--sign-only] <id>` (fetches `crolendar-inbox show-proposal --json -- <id>` on-demand over strict OpenSSH, enforces or pins `subject_host_id` workstation-side, recomputes `content_hash` and renders schedule/artifact previews locally before review/PIN unlock, signs domain-separated Ed25519 payload with 128-bit nonce and `5m` default / `15m` max TTL, and pipes to `crolendar-inbox approve-signed [--proposals] [--config] [--nonces] [--file]`; `crolendar-core --dump` stays command/hash-free). Revoke immediately via local subject-host `crolendar-inbox central-approval disable [--clear-pin]` or TUI Settings (`9`), or rotate via `crolendar-inbox central-approval rotate --pubkey <new-pubkey>` or TUI Settings (`9`, key `p`); general TUI config saves reload and preserve disk's `central_approval` under lock so a stale TUI never resurrects a disabled or rotated pin. **Honest limits:** PIN unlocks the key locally on the workstation; local lockout cannot prevent offline cracking of a stolen `signing_key.enc`; stolen key + PIN = approval authority on hosts pinning that key until disabled/rotated; toggle off = local approval only.
- **Upgrade note (proposal content-hash binding & recovery across all stored states):** Because `ComputeProposalContentHash` binds `Proposal.ID` in addition to `JobSpec`, `Command`, `Target`, and `k8s_*` fields, pre-existing `v0.2.0` hashes fail closed on upgrade:
  - **`pending` `v0.2.0` proposal:** For a `k8s_yaml` proposal without `k8s_output_path` set yet, run `crolendar set-k8s-output <id> <path>` (or `crolendar-inbox set-k8s-output <id> <path>`) first -- this sets the path and recomputes `content_hash` to the new ID-bound format -- then run `show-proposal <id>` and `approve --hash <updated-hash> <id>`. For all other `pending` `v0.2.0` proposals, `show-proposal <id>` initially prints the stored legacy `content_hash`; running `approve --hash <stored-hash> <id>` once fails closed while rewriting `content_hash` to the new ID-bound hash, so run `show-proposal <id>` a second time and approve with the updated hash (or `reject`/`withdraw` and re-propose).
  - **`approved` (not yet exported) `v0.2.0` proposal:** `approve` refuses because the state is already `approved` and there is no standalone CLI export command. Run `crolendar reject <id>` (or `crolendar-inbox reject <id>`), which succeeds cleanly when no export record exists, then re-propose.
  - **`export_failed` `v0.2.0` proposal:** If no partial export record/artifacts exist on disk, use the `pending` flow above or `reject`/`withdraw` and re-propose. If partial artifacts exist on disk, clean them up manually first (same order as `exported` below), then remove the legacy object from `${XDG_CONFIG_HOME:-~/.config}/crolendar/proposals.json` (preserving `chmod 600`).
  - **`exported` `v0.2.0` proposal:** `CheckDrift` reports `drifted` and `remove-export` refuses even with `--force-drift`. Remove the live OS/cluster artifacts manually first, then delete the legacy proposal object from `${XDG_CONFIG_HOME:-~/.config}/crolendar/proposals.json` (preserving `chmod 600`) or archive the file if empty:
    - `systemd`: `systemctl --user disable --now crolendar-<id>.timer && rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/crolendar-<id>.timer" "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/crolendar-<id>.service" && systemctl --user daemon-reload`
    - `crontab`: run `crontab -e` and delete the `# >>> crolendar:<id>` through `# <<< crolendar:<id>` block
    - `k8s_yaml`: if previously applied to any cluster, run `kubectl delete -f <k8s_output_path>` **first**, then delete the exported YAML file at `k8s_output_path`
- **Per-proposal quarantine & repair (`proposals.json`):** If an individual entry in `proposals.json` fails JSON decode (unknown fields, wrong types, oversized `JobSpec`) or validation (invalid hash format, cleared `written_paths` on an exported `k8s_yaml`/`systemd` entry, duplicate ID), read paths (`crolendar proposals`, TUI Inbox `7`, TUI Alerts `8`, MCP `list_proposals`, and `--dump`) keep all valid entries readable and surface loud quarantine warnings, while ALL mutating writes pause fail-closed so `proposals.json` is never clobbered. Note: if an exported entry was quarantined after clearing `written_paths`, its exported YAML or unit files remain stranded on disk until removed manually. To repair:
  1. Run `crolendar proposals` (or open TUI Inbox `7` / Alerts `8`) to see the quarantined proposal ID or `#index` and reason.
  2. Back up the store (`cp -p ~/.config/crolendar/proposals.json ~/.config/crolendar/proposals.json.bak`).
  3. Clean up any live scheduler artifacts left by the broken entry (`systemd` units, `crontab -e` block, or `k8s_yaml` file) if no longer wanted.
  4. Repair or delete the broken object in `~/.config/crolendar/proposals.json` using a private same-directory temporary file (for example, `(umask 077 && tmp=$(mktemp ~/.config/crolendar/.proposals.fix.XXXXXX) && jq 'del(.proposals[] | select(.id == "<id>"))' ~/.config/crolendar/proposals.json > "$tmp" && mv "$tmp" ~/.config/crolendar/proposals.json)`).
  5. Re-run `crolendar proposals` to confirm zero quarantine warnings; store writes resume automatically.
- **Same-user store scope:** Both `crolendar-core` and `crolendar-inbox` operate on the invoking user's `$XDG_CONFIG_HOME/crolendar/proposals.json` (`~/.config/crolendar/proposals.json`). Run both as the same SSH user; Crolendar does not use setuid, sudo, or cross-user store access.

```bash
# Create a pending proposal (or let an AI agent propose via `crolendar mcp`)
crolendar propose --title "Nightly cleanup" --command "/usr/local/bin/cleanup.sh" --schedule "0 2 * * *" --target systemd

# List proposals and inspect the full command, next runs, exact artifact, and content hash
crolendar proposals
crolendar show-proposal <proposal-id>

# For k8s_yaml targets, bind the destination file path before reviewing the updated hash
crolendar set-k8s-output <proposal-id> /path/to/nightly-cleanup.yaml
crolendar show-proposal <proposal-id>

# Approve and export bound to the reviewed SHA-256 content hash (or review in TUI Inbox `7`)
crolendar approve --hash <content-hash> <proposal-id>

# Reject, withdraw, or cleanly remove exported artifacts (add --force-drift if hand-edited on disk)
crolendar reject --reason "not needed" <proposal-id>
crolendar withdraw <proposal-id>
crolendar remove-export <proposal-id>
# Verify local hash-chained security audit log (consistency, not completeness) or inspect sink health
crolendar audit verify
crolendar audit status

# Query ascending cursor-paginated event stream (runs + proposal lifecycle, plus live source_health)
crolendar events --since 24h --json
crolendar events --cursor "<next_cursor>" --title-mode program --anacron off --at off --launchd off --periodic off --json
```

---

<a id="mcp-server-reference"></a>
## MCP Server Reference

`crolendar mcp` runs a **stdio-only** Model Context Protocol server scoped strictly to your local user and configured sources (no network listener). Pass `--audit-reads` to opt in to recording read-tool invocations (tool name only, never query text or payloads) in `${XDG_CONFIG_HOME:-~/.config}/crolendar/security_audit.jsonl`, optional `--anacron off` / `--at off` / `--launchd off` / `--periodic off` to exclude optional local schedulers from `list_sources` and `partial: true` warnings, or repeatable `--launchd-dir <dir>` / `--periodic-dir <dir>` to inspect specific non-symlink launchd or FreeBSD periodic directories. Through `crolendar mcp`, an MCP-only agent can inspect schedules and submit **pending** job proposals, but cannot approve, reject, withdraw, export, or execute anything.

### Tools exposed (exact 9 tools)

- `list_sources` — active sources, health (`ok`, `warning`, `partial`, `unavailable`, `error`), `unavailable_sources` on SSH hosts, warnings, and history coverage (`readOnlyHint: true`)
- `list_jobs` — bounded job list with `source` (`cron`, `systemd`, `anacron`, `at`, `launchd`, `periodic`, `crolendar`, `ssh:<host>`, `k8s:<ctx>`, or tier `local`/`host`/`cluster`), `host`, `cluster`, `namespace`, and `text` filters (`readOnlyHint: true`; local `cron`/`anacron` and fail-closed remote `ssh:` titles + side fields honor `mcp_cron_title_mode` before filtering and output)
- `next_runs` — upcoming chronological occurrences from the core engine (`readOnlyHint: true`)
- `get_run_history` — recent run outcomes and durations where supported (`readOnlyHint: true`)
- `explain_job` — deterministic explanation of one job's schedule semantics as computed by Crolendar's engine (Vixie DOM+DOW OR rules, FreeBSD `@every_second`/`@<seconds>` cron extensions, timezone/DST rules noting scheduler differences, inactive/monotonic/hybrid systemd timer states, `anacron` period/delay/spool projection, `at` `atq`-only one-shot semantics including FreeBSD `atrun(8)` cadence quantization and `(done)` entries, FreeBSD `periodic(8)` crontab-derived schedule and `periodic.conf` disabled/unknown honesty, macOS `launchd` `StartCalendarInterval` AND semantics + non-wall-clock triggers + `Disabled` caveat, suspended/K8s policy), up to 5 upcoming runs, and observed run-history health (`readOnlyHint: true`; honors `mcp_cron_title_mode`)
- `list_events` — ascending, lossless cursor-paginated (`since` / `cursor` / `next_cursor` / `has_more`; `total_matched` counts remaining matching events after `since`/`cursor`; empty first poll omits `next_cursor` and advances via `since = next_since`) stream of observed job runs and proposal lifecycle events (metadata/hash prefix only, never raw command text; future-dated timestamps excluded with warning), paired with current live `source_health` state (`readOnlyHint: true`; honors `mcp_cron_title_mode` and scrubs secret-like proposal titles when mode != `full`)
- `propose_job` — create a `pending` proposal in `proposals.json` (no scheduler artifact written; approval requires hash-bound interactive terminal confirmation in TUI Inbox `7` or CLI `crolendar show-proposal` / `crolendar approve --hash`)
- `list_proposals` / `get_proposal` — read back proposal status (`waiting on you`, `done`, `rejected`, `failed`, `withdrawn`, `drifted`, `missing`, `unknown`) and append-only audit history (`readOnlyHint: true`)

### MCP security model

- **Untrusted data:** job titles, commands, labels, and warnings come from local files, remote SSH hosts, and Kubernetes objects; treat all returned text as untrusted data, with provenance identified by each record's `source` field.
- **No MCP approval path:** `crolendar mcp` binds no network ports and exposes zero approval, rejection, export, or execution tools, so an MCP-only agent cannot approve. Exporting requires interactive terminal confirmation of the unmasked command, schedule, and exact generated file bound to its SHA-256 content hash (a friction guard against casual scripting, not proof of a human).
- **Credentials in commands & `mcp_cron_title_mode`:** Never place raw secrets, API keys, or passwords inline in crontab or anacrontab commands (standard Unix practice: use protected `0600` env/credential files or systemd `LoadCredential=`). Because Vixie crontab and `anacrontab` entries carry commands directly, `JobSpec.Title` carries the sanitized command locally in the TUI and over your encrypted SSH `crolendar-core --dump` stream (`at` reads `atq` metadata only and never invokes `at -c`; note that running as `root` causes `atq` to list all users' queued job metadata; macOS `launchd` plists are decoded within bounded memory limits and never retain or expose `Program`, `ProgramArguments`, or `EnvironmentVariables` in `JobSpec`, warnings, or output, with segment-aware secret scanning replacing unsafe or secret-bearing plist filenames with 64-bit `plist#<16hex>` in warnings and secret-bearing `Label` values with 64-bit `label#<16hex>` in local `Title`/`ID`/warnings). For MCP/LLM reads (`list_jobs`, `next_runs`, `get_run_history`, `explain_job`, `list_events`) and CLI `crolendar events` (overridable locally via `--title-mode`), configure `mcp_cron_title_mode` in `config.json` or TUI Settings (`9`) -> **Tool Controls -> MCP cron titles** (reloaded live on every MCP load with no server restart required, applied before `list_jobs` `text` filtering so redacted arguments cannot be searched). Structured `Schedule.Calendars` entries require loadable IANA/`UTC`/`Local` timezones at `Schedule.Validate()` / dump decode (unloadable TZs fail decode with zero raw token echo), and `JobSpec.Color` requires `#RGB`/`#RRGGBB` hex. Local `cron` and `anacron` jobs plus **all remote `ssh:` jobs (fail-closed regardless of remote-claimed source/kind, except positively systemd-timer-shaped, synthesized `at`-shaped, strict `launchd`-label-shaped, or strict FreeBSD `periodic`-shaped non-secret titles)** have their `Title` and all five side fields (`Alias`, `TargetUnit`, `RawSchedule`, `ScheduleLabel`, `RawSourceRef`) governed by strict enumerated grammars (see `docs/SECURITY.md` for exact separator/prefix/grammar rules and non-secret identifier / warning residuals):
  - **`program` (default, fail-closed):** exposes only the command basename and argument/env count (e.g. `pg_dump (+5 args)`), skipping leading `VAR=val` and `env` wrappers.
  - **`scrubbed` (opt-in, best-effort):** preserves command structure for LLM readability while masking common secret patterns (secret env assignments, `Authorization`/API-key headers, credential flags, URL userinfo/query tokens, well-known token prefixes) to `[REDACTED]`. **Not 100% bulletproof** — custom or unrecognized secret formats can still pass through.
  - **`full` (opt-in):** exposes the full sanitized crontab command (up to 1024 bytes) for maximum LLM convenience when no secrets are handled in crontabs.
  Audit history and export failure records store hashes and redacted metadata, never raw command text or raw subprocess stderr.
- **Downstream retention:** anything sent to an AI agent host is subject to that host's context, logging, and retention policies.

---

## Platform Limits

- **Linux (`amd64` and `arm64`) and Kubernetes `batch/v1`:** full coverage (`cron`, `systemd` + `journald`, `anacron`, `at` via `atq`, SSH remotes, Export Bridge, `crolendar-inbox`, Kubernetes CronJobs).
- **FreeBSD (`amd64` and `arm64`, real-install verified on FreeBSD 14.5-RELEASE):** read-only native `cron` (`/etc/crontab` `who` field with optional `:group` and `/login-class`, `/etc/cron.d/*`, `/usr/local/etc/cron.d/*`, user tabs via `crontab -l` and readable `/var/cron/tabs/*` — note `/var/cron/tabs` is normally `0700 root:wheel`, so non-root users see only their own crontab plus system crontabs while running as `root` exposes other users' tab commands into `Title`, still governed by `mcp_cron_title_mode`, extensions `@every_minute`, `@every_second`, post-completion `@<seconds>`, `-n`/`-q` flags, `@reboot`), native `at`/`atq` (fixed-argv `atq` only, never `at -c`; execution quantized to `/usr/libexec/atrun` cron cadence, default every 5 minutes), and read-only `periodic(8)` (`/etc/periodic/{daily,weekly,monthly,security}` + `local_periodic` such as `/usr/local/etc/periodic/...`, schedules derived strictly from actual system crontab `periodic` lines — never hardcoded — and `*_enable`/`*_period` resolved statically from `/etc/defaults/periodic.conf`, `/etc/periodic.conf`, `/etc/periodic.conf.local`, and `/usr/local/etc/periodic.conf`, never arming disabled or conditional/unknown scripts), plus remote SSH `crolendar-core --dump` and `crolendar-inbox` (`crontab`/`k8s_yaml` export; `--target systemd` is Linux-only). `systemd`, `anacron`, and `launchd` report unavailable cleanly. Out of scope: `newsyslog(8)` (log rotation driven by cron, already visible as a cron job), `rc.d(8)` (boot services), `calendar(1)` (personal reminders), `devd(8)` (event daemon), and cross-jail host traversal (inspect jails individually via SSH or inside each jail). Prebuilt FreeBSD `amd64` and `arm64` `.tar.gz` release archives (`crolendar`, `crolendar-core`, `crolendar-inbox`) are published in GitHub Releases (`v0.4.0+`) alongside Go 1.26+ source builds.
- **macOS (build from source with Go 1.26+):** read-only `launchd` XML/`bplist00` plists (`StartCalendarInterval`, `StartInterval`/`KeepAlive`/`RunAtLoad`, `Disabled`; pure on-demand `WatchPaths`/`QueueDirectories`/socket/XPC jobs omitted), user `crontab`, and `atq` if enabled (no launchd run history or Export Bridge target).
- **Windows:** no Windows Task Scheduler support.
