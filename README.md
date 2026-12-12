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
    <a href="#export-bridge">Export Bridge</a> &middot;
    <a href="#mcp-server">MCP</a> &middot;
    <a href="docs/REFERENCE.md">Reference</a>
  </p>
</div>

---

![Crolendar Agenda view: scheduled jobs from cron, systemd, and Kubernetes on one timeline](docs/assets/crolendar-agenda.gif)

Crolendar puts scheduled jobs from cron, systemd, Kubernetes, and remote SSH hosts onto one terminal timeline, with a human-approved Export Bridge (`propose -> approve -> create`) for native schedulers.

- **Cron & systemd timers** — local crontab (`CRON_TZ`, Vixie semantics) and `user`/`system` timers with `journald` run history.
- **Remote Linux hosts over SSH** — read-only via host-local `crolendar-core --dump` using your existing OpenSSH setup (`BatchMode=yes`, strict `known_hosts`).
- **Kubernetes CronJobs** — read-only `batch/v1` `CronJobs` and `Jobs` via your kubeconfig (nothing installed on cluster nodes).
- **Export Bridge** — human-approved proposals written as native systemd timers, crontab blocks, or Kubernetes YAML. Crolendar never executes jobs or runs a daemon.
- **MCP server** — read-only timeline tools plus pending-only `propose_job` over stdio (`crolendar mcp`). Agents propose; humans approve.

*Coverage: Linux (`amd64`/`arm64`) and Kubernetes. macOS supports legacy user `crontab` only; no Windows Task Scheduler.*

---

<a id="install"></a>
## Install

Crolendar ships as two static Linux binaries on [Releases](https://github.com/CodeFXR/Crolendar/releases):

| Binary | Install on | Purpose |
|---|---|---|
| **`crolendar`** | Your workstation | TUI, `--dump`, Kubernetes, Export Bridge, and `crolendar mcp` |
| **`crolendar-core`** | Remote SSH hosts *(optional)* | Host-local read-only `--dump` probe (no TUI, no MCP, no Kubernetes) |

### Workstation (`crolendar`)

Download the package for your distro (`amd64` or `arm64`) from [Releases](https://github.com/CodeFXR/Crolendar/releases):

```bash
# Fedora / RHEL
sudo dnf install ./crolendar_0.1.0_linux_amd64.rpm

# Ubuntu / Debian
sudo dpkg -i ./crolendar_0.1.0_linux_amd64.deb

# Arch
sudo pacman -U ./crolendar_0.1.0_linux_amd64.pkg.tar.zst

# Or with Go 1.26+
go install github.com/CodeFXR/Crolendar@v0.1.0
```

### Remote SSH host (`crolendar-core`, optional)

On any Linux server you want to monitor over SSH, install the `crolendar-core` `.rpm`, `.deb`, `.apk`, or tarball into `/usr/local/bin/crolendar-core`.

For manual tarball installs, SHA-256 checksums, and Cosign signature verification, see [docs/REFERENCE.md](docs/REFERENCE.md#install-and-verification).

---

<a id="usage"></a>
## Usage

![Crolendar Month, Week, and History views showing failed runs highlighted and the failures-only filter](docs/assets/crolendar-views.gif)

```bash
# Launch the TUI (reads local cron, systemd, own jobs, and configured hosts/cluster)
crolendar

# Preview with sample data (no system reads)
crolendar --demo

# Include remote SSH hosts (aliases, hostnames, or IPs; also manageable in Hosts view `6`)
crolendar --ssh prod-1 --ssh ops@192.168.1.50

# Query a Kubernetes context or emit a host-local JSON snapshot
crolendar --kube-context prod-cluster
crolendar --dump
```

Press `?` inside the TUI for keybindings (`1`–`9` switch views, `i` opens Job Inspector, `s` toggles OS default timers, `f`/`g`/`n` filter). Full flags, controls, and least-privilege Kubernetes RBAC are in [docs/REFERENCE.md](docs/REFERENCE.md).

---

<a id="export-bridge"></a>
## Export Bridge

Crolendar never runs jobs or a background daemon. Proposals require human review of the unmasked command, schedule, next runs, and exact artifact (bound to its SHA-256 content hash), then materialize into user `systemd` timers (`Persistent=false`), managed user `crontab` blocks, or local `k8s_yaml` files (applied manually with `kubectl`).

![Crolendar Inbox view showing two waiting-on-you proposals and the human review screen with the exact crontab artifact](docs/assets/crolendar-inbox.gif)

```bash
# Propose a job (or let an AI agent propose via `crolendar mcp`)
crolendar propose --title "Nightly cleanup" --command "/usr/local/bin/cleanup.sh" --schedule "0 2 * * *" --target systemd

# Inspect the unmasked command, artifact, and hash, then approve (or use TUI Inbox `7`)
crolendar show-proposal <proposal-id>
crolendar approve --hash <content-hash> <proposal-id>
```

For `k8s_yaml` targets, `reject`, `withdraw`, and `remove-export`, see [docs/REFERENCE.md](docs/REFERENCE.md#export-bridge-cli).

---

<a id="mcp-server"></a>
## MCP Server

`crolendar mcp` runs a local stdio-only MCP server with 7 tools: read-only timeline/history inspection plus pending-only `propose_job`. It exposes no approve, export, or execution tools.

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

See [docs/REFERENCE.md](docs/REFERENCE.md#mcp-server-reference) for the full tool list and security model, and [skills/crolendar/SKILL.md](skills/crolendar/SKILL.md) for the agent skill.

---

<p align="center">&copy; 2026 CodeFXR. All rights reserved.</p>
