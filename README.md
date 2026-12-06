<div align="center">
  <img src="internal/assets/crolendar.png" alt="Crolendar" width="220" />

  <h1>Crolendar</h1>

  <p><strong>One calendar. Every scheduled job.</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square" alt="Go 1.26+" />
    <img src="https://img.shields.io/badge/License-AGPL--3.0-00ADD8?style=flat-square" alt="AGPL-3.0 License" />
    <img src="https://img.shields.io/badge/Status-Read--Only%20v0.1-00ADD8?style=flat-square" alt="Read-Only v0.1" />
  </p>

  <p>
    <a href="#install">Install</a> &middot;
    <a href="#usage">Usage</a> &middot;
    <a href="#controls">Controls</a> &middot;
    <a href="#mcp-server">MCP</a> &middot;
    <a href="#license">License</a>
  </p>
</div>

---

Crolendar is a read-only calendar that puts scheduled jobs from multiple systems onto one timeline.

### What it reads

- **Cron:** local user crontab (`crontab -l` or `--crontab <file>`), Vixie semantics and `CRON_TZ`.
- **systemd timers + journald:** `user` and `system` `OnCalendar` timers with recent run status and duration from `journalctl`.
- **Remote hosts over SSH:** queries remote servers read-only via `crolendar-core --dump` (falls back to `crolendar --dump`), with strict `known_hosts` verification and non-interactive `BatchMode=yes`.
- **Kubernetes CronJobs:** read-only `batch/v1` `CronJobs` and owned `Jobs` via your existing kubeconfig context (no pods/secrets read, nothing installed on cluster nodes).
- **Own jobs:** local JSON schedules in `$XDG_CONFIG_HOME/crolendar/jobs.json` (same schema as `--dump`).
- **Read-only MCP server:** `crolendar mcp` exposes the unified timeline over stdio to AI agents with zero write tools.

---

<a id="install"></a>
## Install

Two static Linux (`amd64` and `arm64`) binaries are published on the [Releases](https://github.com/CodeFXR/Crolendar/releases) page:

| Binary | Where to install | Contains |
|---|---|---|
| **`crolendar`** | Machine you look **at** (workstation) | TUI + `--dump` + Kubernetes + read-only `crolendar mcp` |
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

```bash
# Open the TUI with local cron, systemd timers, own jobs, and configured hosts/cluster
crolendar

# Preview with built-in sample jobs (no system reads)
crolendar --demo

# Include remote SSH hosts (also manageable inside the TUI Hosts view)
crolendar --ssh prod-1 --ssh ops@db-1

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
| `--ssh <host>` | Remote SSH target (`alias` or `user@host`, repeatable or comma-separated) |
| `--kube-context <ctx>` | Kubeconfig context name, `auto`, or `off` |
| `--kubeconfig <path>` | Kubeconfig file path (default: `$KUBECONFIG` or `~/.kube/config`) |
| `--jobs <path>` | Own-jobs JSON path (default: `$XDG_CONFIG_HOME/crolendar/jobs.json`) |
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
| `1` – `6` | Switch view: Agenda, Month, Week, Day, Hosts, Settings |
| `Tab` | Toggle focus between sidebar and main view |
| `h`/`j`/`k`/`l` or arrows | Navigate dates, hours, or list items |
| `PgUp` / `PgDown` | Previous / next month (or scroll Week/Day) |
| `t` | Jump to Today (or test selected SSH host in Hosts view) |
| `f` / `F` | Cycle source / host / cluster filter (`0` resets to All) |
| `n` / `N` | Cycle Kubernetes namespace filter |
| `i` | Open Job Inspector (schedule, timezone, recent runs) |
| `r` | Reload providers |
| `?` | Keyboard help overlay |
| `q` / `Ctrl+c` | Quit |

---

<a id="mcp-server"></a>
## MCP Server

`crolendar mcp` runs a **read-only stdio** Model Context Protocol server scoped strictly to your local user and configured sources (no network listener, no write tools). It inherits the invoking user's local access — treat it as a local agent bridge, not a multi-tenant service.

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

Tools exposed (all annotated `readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: true`):

- `list_sources` — active sources, health, warnings, and history coverage
- `list_jobs` — bounded job list with source, namespace, and suspended filters
- `next_runs` — upcoming chronological occurrences from the core engine
- `get_run_history` — recent run outcomes and durations where supported

### MCP security model

- **Untrusted data:** job titles, commands, labels, and warnings come from local files, remote SSH hosts, and Kubernetes objects; treat all returned text as untrusted data, with provenance identified by each record's `source` field.
- **Credentials in commands:** crontabs and scripts may contain inline tokens or passwords; Crolendar strips terminal control characters and bounds payload sizes, but does not redact command text.
- **Read-only, stdio-only:** `crolendar mcp` binds no network ports and exposes zero write or execution tools.
- **Downstream retention:** anything sent to an AI agent host is subject to that host's context, logging, and retention policies.

---

<a id="license"></a>
## License

[AGPL-3.0](LICENSE) &copy; 2026 CodeFXR
