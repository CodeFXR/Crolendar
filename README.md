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
    <a href="https://crolendar.codefxr.com">Website &amp; Showcase</a> &middot;
    <a href="https://crolendar.codefxr.com/docs/">Documentation</a> &middot;
    <a href="https://github.com/CodeFXR/Crolendar/releases">Releases</a> &middot;
    <a href="https://crolendar.codefxr.com/docs/#security-policy">Security</a>
  </p>
</div>

---

Crolendar puts scheduled jobs from `cron`, `systemd` timers (with `journald` run history), Kubernetes `batch/v1` `CronJobs`, and remote Linux hosts over SSH onto one terminal timeline, with a human-approved Export Bridge (`propose -> approve -> create`) and a local stdio MCP server (`crolendar mcp`). Crolendar never executes jobs and never runs a background daemon.

*Coverage: Linux (`amd64`/`arm64`) and Kubernetes. macOS supports legacy user `crontab` only; no Windows Task Scheduler.*

## Quick Start

Download prebuilt Linux packages (`.rpm`, `.deb`, `.pkg.tar.zst`, `.apk`, `.tar.gz`) directly from **[crolendar.codefxr.com](https://crolendar.codefxr.com)** or [GitHub Releases](https://github.com/CodeFXR/Crolendar/releases), or build with Go 1.26+:

```bash
go install github.com/CodeFXR/Crolendar@v0.1.0
crolendar --demo   # preview with sample data
crolendar          # inspect your schedules
```

## Documentation

Interactive demos, direct package downloads, Cosign and SHA-256 verification, CLI flags, TUI keybindings, Kubernetes RBAC, Export Bridge workflows, MCP server setup, and troubleshooting live on the website:

- **Showcase & Downloads:** [https://crolendar.codefxr.com](https://crolendar.codefxr.com)
- **Full Reference & Troubleshooting:** [https://crolendar.codefxr.com/docs/](https://crolendar.codefxr.com/docs/)
- **AI Agent Endpoints:** [llms.txt](https://crolendar.codefxr.com/llms.txt) &middot; [SKILL.md](https://crolendar.codefxr.com/SKILL.md)
- **Security Policy:** [https://crolendar.codefxr.com/docs/#security-policy](https://crolendar.codefxr.com/docs/#security-policy)

---

<p align="center">&copy; 2026 CodeFXR. All rights reserved.</p>
