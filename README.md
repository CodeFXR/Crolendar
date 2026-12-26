<div align="center">
  <img src="internal/assets/crolendar.png" alt="Crolendar" width="220" />

  <h1>Crolendar</h1>

  <p><strong>One calendar. Every scheduled job.</strong></p>

  <p>
    <img src="https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square" alt="Go 1.26+" />
    <img src="https://img.shields.io/badge/License-AGPL--3.0-00ADD8?style=flat-square" alt="AGPL-3.0 License" />
    <img src="https://img.shields.io/badge/Version-v0.4.0-00ADD8?style=flat-square" alt="v0.4.0" />
  </p>

  <p>
    <a href="https://crolendar.codefxr.com">Website</a> &middot;
    <a href="#install">Install</a> &middot;
    <a href="#usage">Usage</a> &middot;
    <a href="#export-bridge">Export Bridge</a> &middot;
    <a href="#mcp-server">MCP</a> &middot;
    <a href="https://crolendar.codefxr.com/docs/">Docs</a>
  </p>
</div>

---

Crolendar puts scheduled jobs from `cron`, `systemd`, `anacron`, `at`, FreeBSD `periodic(8)`, macOS `launchd`, Kubernetes, and remote SSH hosts onto one terminal timeline, with an interactive hash-bound Export Bridge (`propose -> approve -> create`). See interactive demos and full docs at **[crolendar.codefxr.com](https://crolendar.codefxr.com)**.

- **Cron, systemd, anacron, at, periodic & launchd** — local crontab (`CRON_TZ`, plus FreeBSD system crontabs and `@every_minute`/`@every_second`/`@<seconds>`/`-n`/`-q`), systemd timers, `anacron` (`anacrontab` + `/var/spool/anacron` projection), one-shot `at` queues (`atq`-only, never `at -c`), FreeBSD `periodic(8)` (read-only scripts + `periodic.conf` + crontab-derived schedules), and macOS `launchd` XML/binary plists (read-only; never executes `launchctl`, never retains or exposes `Program`, `ProgramArguments`, or `EnvironmentVariables`) with `journald` run history for `cron`, `systemd`, and `anacron`.
- **SSH remotes** — read-only via `crolendar-core --dump` over OpenSSH (`BatchMode=yes`, strict `known_hosts`).
- **Kubernetes** — read-only `batch/v1` `CronJobs` and `Jobs` via kubeconfig (nothing installed on cluster nodes).
- **Export Bridge** — hash-bound native `systemd` timers, `crontab` blocks, or local `k8s_yaml` requiring interactive terminal confirmation (`crolendar mcp` cannot approve). No daemon or executor.
- **MCP server** — stdio-only read tools plus pending-only `propose_job` (`crolendar mcp`).

*Coverage: Linux (`amd64`/`arm64`), FreeBSD (`amd64`/`arm64`, real-install verified on FreeBSD 14.5-RELEASE: native `cron`, `at`/`atq`, read-only `periodic(8)`, SSH `crolendar-core`, `crolendar-inbox`; prebuilt FreeBSD `.tar.gz` archives published in Releases), Kubernetes, and macOS (build from source with Go 1.26+: read-only `launchd` plists, `crontab`, and `atq` if enabled; no launchd run history or Export Bridge target). Windows: unsupported.*

---

<a id="install"></a>
## Install

Download packages directly from **[crolendar.codefxr.com/download](https://crolendar.codefxr.com/download/)** or [Releases](https://github.com/CodeFXR/Crolendar/releases):

| Binary | Install on | Role |
|---|---|---|
| **`crolendar`** | Workstation | TUI, `--dump`, `events`, `audit`, `host init`, `signing-key`, `approve-remote`, `skill install`, Kubernetes, Export Bridge, `crolendar mcp` |
| **`crolendar-core`** | SSH remotes *(optional)* | Host-local strictly read-only `--dump` probe only (`cron`, `systemd`, `anacron`, `at`, `periodic`, `launchd`, `journald`, `jobs.json`, bounded proposal summary; zero write path) |
| **`crolendar-inbox`** | Subject servers *(optional)* | Local Export Bridge CLI (`propose`, `proposals`, `show-proposal`, `set-k8s-output`, `approve --hash`, `approve-signed`, `central-approval`, `reject`, `withdraw`, `remove-export`, `audit verify|status`); no TUI, MCP, SSH, or K8s |

```bash
sudo dnf install ./crolendar_0.4.0_linux_amd64.rpm          # Fedora / RHEL
sudo dpkg -i ./crolendar_0.4.0_linux_amd64.deb              # Ubuntu / Debian
sudo pacman -U ./crolendar_0.4.0_linux_amd64.pkg.tar.zst    # Arch
go install github.com/CodeFXR/Crolendar/cmd/crolendar@v0.4.0 # Go 1.26+
```

Headless SSH server (`crolendar-core`, Linux `amd64`/`arm64`, SHA-256 verified):

```bash
(d=$(mktemp -d) && trap 'rm -rf "$d"' EXIT && cd "$d" && ARCH=$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/') && curl -fsSLO "https://github.com/CodeFXR/Crolendar/releases/download/v0.4.0/crolendar-core_0.4.0_linux_${ARCH}.tar.gz" && curl -fsSLO "https://github.com/CodeFXR/Crolendar/releases/download/v0.4.0/checksums.txt" && grep -F "crolendar-core_0.4.0_linux_${ARCH}.tar.gz" checksums.txt | sha256sum -c - && tar -xzf "crolendar-core_0.4.0_linux_${ARCH}.tar.gz" crolendar-core && sudo install -m 0755 crolendar-core /usr/local/bin/crolendar-core)
```

Tarball installs, SHA-256 checksums, and Cosign verification: [crolendar.codefxr.com/docs/#install-and-verification](https://crolendar.codefxr.com/docs/#install-and-verification).

---

<a id="usage"></a>
## Usage

```bash
crolendar                                     # launch TUI
crolendar --demo                              # preview with sample data
crolendar --ssh prod-1 --ssh ops@192.168.1.50 # include remote SSH hosts
crolendar --kube-context prod-cluster         # query a Kubernetes context
crolendar --dump                              # host-local JSON snapshot
```

Full flags, TUI keybindings (`1`–`9`, `?`), and least-privilege Kubernetes RBAC: [crolendar.codefxr.com/docs/](https://crolendar.codefxr.com/docs/).

---

<a id="export-bridge"></a>
## Export Bridge

Proposals require review of the unmasked command and exact artifact bound to its SHA-256 hash before writing native scheduler files. CLI `approve`, `remove-export`, and `set-k8s-output` require an interactive terminal (TTY) and explicit `yes` confirmation (a local friction guard, not cryptographic human proof; MCP exposes zero approval tools).

```bash
crolendar propose --title "Nightly cleanup" --command "/usr/local/bin/cleanup.sh" --schedule "0 2 * * *" --target systemd
crolendar show-proposal <proposal-id>
crolendar approve --hash <content-hash> <proposal-id>
```

Full lifecycle (`k8s_yaml`, `reject`, `withdraw`, `remove-export`), remote subject approval with `crolendar-inbox` (pulled into workstation Inbox `7` on reload, no daemon), opt-in per-host PIN-unlocked Ed25519 signed central approval (`crolendar signing-key`, `crolendar-inbox central-approval`, `crolendar approve-remote`), `crolendar events`, and hash-chained `crolendar audit verify|status`: [crolendar.codefxr.com/docs/#export-bridge-cli](https://crolendar.codefxr.com/docs/#export-bridge-cli).

---

<a id="mcp-server"></a>
## MCP Server

`crolendar mcp` exposes 9 stdio-only tools (6 read-only inspection/diagnostic/event tools + 3 proposal tools: pending-only `propose_job`, `list_proposals`, and `get_proposal`; zero approval, signing, or execution surface). By default, MCP exposes cron job titles in `program`-only mode (command basename + argument count); toggle `MCP cron titles` in TUI Settings (`9`) for `scrubbed` (best-effort) or `full` mode:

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

Tool list, security model, and agent files: [MCP Reference](https://crolendar.codefxr.com/docs/#mcp-server-reference) &middot; [SKILL.md](https://crolendar.codefxr.com/SKILL.md) &middot; [llms.txt](https://crolendar.codefxr.com/llms.txt).

---

<p align="center">&copy; 2026 CodeFXR. All rights reserved.</p>
