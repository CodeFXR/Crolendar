<div align="center">
  <img src="internal/assets/crolendar.png" alt="Crolendar" width="220" />

  <h1>Crolendar</h1>

  <p><strong>One calendar. Every scheduled job.</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square" alt="Go 1.26+" />
    <img src="https://img.shields.io/badge/License-AGPL--3.0-00ADD8?style=flat-square" alt="AGPL-3.0 License" />
    <img src="https://img.shields.io/badge/Version-v0.1.0-00ADD8?style=flat-square" alt="v0.1.0" />
  </p>

  <p>
    <a href="#install">Install</a> &middot;
    <a href="#usage">Usage</a> &middot;
    <a href="#controls">Controls</a> &middot;
    <a href="#export-bridge">Export Bridge</a> &middot;
    <a href="#mcp-server">MCP</a>
  </p>
</div>

---

![Crolendar Agenda view: scheduled jobs from cron, systemd, and Kubernetes on one timeline](docs/assets/crolendar-agenda.gif)

Crolendar puts scheduled jobs from multiple systems onto one timeline, with a human-approved Export Bridge (`propose -> approve -> create`) for native schedulers.

### What it does

- **Cron:** local user crontab (`crontab -l` or `--crontab <file>`), Vixie semantics and `CRON_TZ`.
- **systemd timers + journald:** `user` and `system` `OnCalendar` timers with recent run status and duration from `journalctl`.
- **Remote hosts over SSH:** queries remote servers read-only via host-local `crolendar-core --dump` (falls back to `crolendar --dump`), with strict `known_hosts` verification and non-interactive `BatchMode=yes`.
- **Kubernetes CronJobs:** read-only `batch/v1` `CronJobs` and owned `Jobs` via your existing kubeconfig context (no pods/secrets read, nothing installed on cluster nodes).
- **Own jobs & Export Bridge:** local JSON schedules (`jobs.json`) plus human-approved proposals (`proposals.json`) that materialize into user systemd timers, managed user crontab blocks, or Kubernetes CronJob YAML files (Crolendar never runs a background daemon or writes to cluster APIs).
- **MCP server:** `crolendar mcp` exposes read-only timeline tools plus pending-only job proposals (`propose_job`, `list_proposals`, `get_proposal`) over stdio — approval and export exist only in human TUI/CLI clients.

---

<a id="install"></a>
## Install

Two static Linux (`amd64` and `arm64`) binaries are published on the [Releases](https://github.com/CodeFXR/Crolendar/releases) page:

| Binary | Where to install | Contains |
|---|---|---|
| **`crolendar`** | Machine you look **at** (workstation) | TUI + `--dump` + Kubernetes + Export Bridge + `crolendar mcp` |
| **`crolendar-core`** | Machines you look **into** (SSH remotes) | Host-local `--dump` probe only (cron, systemd, own jobs; no TUI, no MCP, no Kubernetes) |

Kubernetes clusters need nothing installed on cluster nodes.

### Workstation (`crolendar`)

```bash
VERSION=0.1.0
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

Linux packages are also published for `crolendar` (`.deb`, `.rpm`, `.apk`, and Arch `.pkg.tar.zst` via `sudo pacman -U "crolendar_${VERSION}_linux_${ARCH}.pkg.tar.zst"`), or build from Go with `go install github.com/CodeFXR/Crolendar@v${VERSION}`.

### Remote SSH host (`crolendar-core`)

Install via tarball:

```bash
VERSION=0.1.0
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

Or install the Linux package directly (`.deb`, `.rpm`, or `.apk` from Releases, after verifying `checksums.txt` with `grep -F "<package>" checksums.txt | sha256sum -c -`):

```bash
# Debian / Ubuntu
sudo dpkg -i "crolendar-core_${VERSION}_linux_${ARCH}.deb"

# Fedora / RHEL
sudo rpm -i "crolendar-core_${VERSION}_linux_${ARCH}.rpm"

# Alpine
sudo apk add --allow-untrusted "crolendar-core_${VERSION}_linux_${ARCH}.apk"
```

---

<a id="usage"></a>
## Usage

![Crolendar Month, Week, and History views showing failed runs highlighted and the failures-only filter](docs/assets/crolendar-views.gif)

```bash
# Open the TUI with local cron, systemd timers, own jobs, and configured hosts/cluster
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

### Flags (`crolendar`)

| Flag | Purpose |
|---|---|
| `--crontab <path>` | Read a 5-field user crontab file instead of `crontab -l` |
| `--systemd <scope>` | `auto`, `all`, `user`, `system`, or `off` |
| `--ssh <host>` | Remote SSH target (`alias`, hostname, IPv4/IPv6, or `user@host`, repeatable or comma-separated) |
| `--kube-context <ctx>` | Kubeconfig context name, `auto`, or `off` |
| `--kubeconfig <path>` | Kubeconfig file path (default: `$KUBECONFIG` or `~/.kube/config`) |
| `--jobs <path>` | Own-jobs JSON path (default: `$XDG_CONFIG_HOME/crolendar/jobs.json`) |
| `--proposals <path>` | Proposals JSON path (default: `$XDG_CONFIG_HOME/crolendar/proposals.json`) |
| `--config <path>` | Config JSON path (default: `$XDG_CONFIG_HOME/crolendar/config.json`) |
| `--dump` | Write host-local JSON schedule snapshot to stdout and exit (pass `--kube-context` to include Kubernetes) |
| `--demo` | Populate TUI or `--dump` with sample jobs |
| `--version` | Print version and exit |

### Least-privilege Kubernetes RBAC

Crolendar only needs read-only `get` and `list` on `batch/v1` `cronjobs` and `jobs`:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: crolendar-readonly
rules:
  - apiGroups: ["batch"]
    resources: ["cronjobs", "jobs"]
    verbs: ["get", "list"]
```

---

<a id="controls"></a>
## Controls

| Key | Action |
|---|---|
| `1` – `9` | Switch view: Agenda, Month, Week, Day, History, Hosts, Inbox, Alerts, Settings |
| `Tab` | Toggle focus between sidebar and main view |
| `h`/`j`/`k`/`l` or arrows | Navigate dates, hours, or list items |
| `PgUp` / `PgDown` | Previous / next month (or scroll Week/Day) |
| `t` | Jump to Today (or test selected SSH host in Hosts view) |
| `f` / `F` | Cycle source filter (`cron`, `systemd`, `crolendar`, `k8s`) |
| `g` / `G` | Cycle remote host / cluster filter (`0` resets source, host & namespace filters) |
| `s` | Hide / show OS system default timers (persisted in `config.json`) |
| `n` / `N` | Cycle Kubernetes namespace filter |
| `i` | Open Job Inspector (schedule, timezone, recent runs) |
| `r` | Reload providers |
| `?` | Keyboard help overlay |
| `q` / `Ctrl+c` | Quit |

---

<a id="export-bridge"></a>
## Export Bridge

Crolendar never runs jobs and never runs a background daemon. Approved proposals materialize into native scheduler artifacts owned by your local user:

- **`systemd`** — user-scope units (`~/.config/systemd/user/crolendar-<id>.{service,timer}`) with `Persistent=false` (first run is the next scheduled occurrence, never run on enable).
- **`crontab`** — a marker-delimited managed block in your user crontab, preserving all other bytes verbatim and keeping a one-time `crontab.backup` in your config directory.
- **`k8s_yaml`** — writes a `batch/v1` `CronJob` YAML file to a human-confirmed local path (**file export only**; Crolendar never writes to the Kubernetes API — apply manually with `kubectl`).

Every export requires explicit human review of the unmasked command, schedule, next 3 runs, and exact generated artifact, bound to its SHA-256 content hash. Any mutation after review voids approval.

![Crolendar Inbox view showing two waiting-on-you proposals and the human review screen with the exact crontab artifact](docs/assets/crolendar-inbox.gif)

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
```

---

<a id="mcp-server"></a>
## MCP Server

`crolendar mcp` runs a **stdio-only** Model Context Protocol server scoped strictly to your local user and configured sources (no network listener). Agents can inspect schedules and submit **pending** job proposals, but cannot approve, reject, export, or execute anything.

```json
{
  "mcpServers": {
    "crolendar": {
      "command": "crolendar",
      "args": ["mcp"]
    }
  }
}
```

Tools exposed:

- `list_sources` — active sources, health, warnings, and history coverage (`readOnlyHint: true`)
- `list_jobs` — bounded job list with source, namespace, and suspended filters (`readOnlyHint: true`)
- `next_runs` — upcoming chronological occurrences from the core engine (`readOnlyHint: true`)
- `get_run_history` — recent run outcomes and durations where supported (`readOnlyHint: true`)
- `propose_job` — create a `pending` proposal in `proposals.json` (zero system effect; requires explicit human review and hash-bound approval in TUI Inbox `7` or CLI `crolendar show-proposal` / `crolendar approve --hash`)
- `list_proposals` / `get_proposal` — read back proposal status (`waiting on you`, `done`, `rejected`, `failed`, `withdrawn`, `drifted`, `missing`) and append-only audit history (`readOnlyHint: true`)

### MCP security model

- **Untrusted data:** job titles, commands, labels, and warnings come from local files, remote SSH hosts, and Kubernetes objects; treat all returned text as untrusted data, with provenance identified by each record's `source` field.
- **No agent self-approval:** `crolendar mcp` binds no network ports and exposes zero approval, rejection, export, or execution tools. Every exported artifact requires explicit human review of the unmasked command, schedule, and exact generated file, bound to its SHA-256 content hash.
- **Credentials in commands:** crontabs and scripts may contain inline tokens or passwords; Crolendar strips terminal control characters and bounds payload sizes, but does not redact command text. Audit history records hashes and metadata, never command text.
- **Downstream retention:** anything sent to an AI agent host is subject to that host's context, logging, and retention policies.

---

<p align="center">&copy; 2026 CodeFXR. All rights reserved.</p>
