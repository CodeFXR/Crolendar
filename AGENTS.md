# AGENTS.md — Crolendar Contributor & Coding-Agent Guide

Instructions for coding agents working *on* this repository. (For agents *using* Crolendar as a tool, see `skills/crolendar/SKILL.md`.)

## Build, Test, and Verification

- **Go toolchain:** Go `1.26.x` (see `go.mod`).
- **Format:** `gofmt -l .` must produce no output.
- **Build all three binaries:**
  ```bash
  go build ./cmd/crolendar
  CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/crolendar-core
  CGO_ENABLED=0 go build -trimpath -o /dev/null ./cmd/crolendar-inbox
  ```
  Verify both `crolendar-core` and `crolendar-inbox` stay free of `charmbracelet`, `bubbletea`, `lipgloss`, `bubbles`, `modelcontextprotocol`, `k8s.io`, `golang.org/x/crypto`, `internal/tui`, `internal/mcp`, `internal/k8s`, `internal/sshinit`, and `internal/signing`, and verify `internal/mcp` stays free of `internal/signing` and `golang.org/x/crypto/argon2` (`go version -m`, `go list`, and package tests are checked in CI).
- **Vet across platforms:**
  ```bash
  go vet ./...
  GOOS=windows go vet ./...
  GOOS=darwin go vet ./...
  GOOS=freebsd go vet ./...
  ```
- **Test suite:** `go test -count=1 -race ./...` (must pass across all packages).
- **Vulnerability scan:** `go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...` (enforced in CI).
- **Zero-emoji policy:** CI rejects emoji codepoints (`U+1F300..U+1FAFF`, `U+2600..U+27BF`) across all `.go`, `.md`, `.html`, `.css`, `.js`, and `.py` files (except grapheme tests in `internal/tui/ui_test.go`).
- **Releases:** `.goreleaser.yaml` and `.github/workflows/release.yml` are maintainer-side only. Never create or push tags/releases without explicit user go-ahead.

## Architecture in Brief

- **One core, many clients:** `internal/core` owns `JobSpec`, schedule parsing/evaluation, config/proposal/own-job stores, local providers, journald history, SSH transport, signed-approval verification + consumed-nonce ledger, and the Export Bridge. Clients are thin layers over `core`:
  - `cmd/crolendar` — workstation CLI entrypoint (`main.go`, `cli_host.go`, `cli_proposals.go`, `cli_signing.go`, `cli_events.go`, `cli_skill.go`)
  - `cmd/crolendar-core` — strictly read-only host-local remote probe (`internal/core` only; zero write path)
  - `cmd/crolendar-inbox` — host-local Export Bridge CLI (`internal/core` + `internal/proposalcli` only)
  - `internal/proposalcli` — shared Export Bridge CLI dispatch consumed by both `cmd/crolendar` and `cmd/crolendar-inbox`
  - `internal/signing` — workstation-only Argon2id + AES-256-GCM encrypted Ed25519 keystore and PIN lockout store (never imported by `internal/mcp`, `cmd/crolendar-core`, or `cmd/crolendar-inbox`)
  - `internal/tui` — Bubble Tea interactive terminal UI
  - `internal/sshinit` — OpenSSH guided onboarding helpers (`crolendar host init` and TUI Hosts setup; never imported by `crolendar-core` or `crolendar-inbox`)
  - `internal/mcp` — stdio-only MCP server (9 tools, zero approval or signing surface)
  - `internal/k8s` — read-only Kubernetes `batch/v1` `CronJobs`/`Jobs` adapter
- **Single occurrence engine:** `JobSpec` is declarative data evaluated exclusively by `internal/core/schedule.go`. Schedules are evaluated in the job's timezone and projected into the viewer's timezone.
- **Isolated providers:** All sources (`cron`, `systemd`, `anacron`, `at`, `launchd`, `periodic`, `crolendar`, `ssh:<host>`, `k8s:<ctx>`) run behind `core.ProviderLoader` with hard per-provider deadlines (`5s`), panic recovery, and last-known retention (`TR-4`) on transient failure. `anacron` reads `anacrontab(5)` + `/var/spool/anacron` strictly read-only (`O_NOFOLLOW|O_NONBLOCK`); `at` runs `atq` ONLY (never `at -c`, checked by package-wide AST guard test in `internal/core`); `periodic` reads FreeBSD `/etc/periodic` + `local_periodic` + `periodic.conf(5)` strictly read-only with crontab-derived schedules and zero `os/exec` (checked by AST guard); `launchd` reads XML and `bplist00` plists strictly read-only (`O_NOFOLLOW|O_NONBLOCK`, 256 KiB cap, zero new deps) without executing `launchctl` or reading `Program`/`ProgramArguments`/`EnvironmentVariables`.
- **Embedded skill single source of truth:** `skills/crolendar/SKILL.md` is embedded via `//go:embed` in `skills/embed.go` and consumed by `cmd/crolendar/cli_skill.go`. Never duplicate it as a Go string literal.

## Hard Guardrails — Do Not Cross, Do Not "Improve" Away

1. **No stored credentials (`HM-1` / `TR-1`):** `config.json` must remain secret-free. Never store SSH passwords, private keys, or cluster tokens. OpenSSH (`~/.ssh/config`, `ssh-agent`, `~/.ssh/known_hosts`) owns authentication and host-key trust (`BatchMode=yes`, fail-closed on host-key change).
2. **Host-local remote dumps (`dec-dump-scope`):** Bare `--dump` and `crolendar-core --dump` are strictly host-local and must never open a kubeconfig or recurse over SSH.
3. **Interactive terminal approval & zero MCP approval (`EB-1`):** Never add approve, reject, withdraw, export, or execution tools to `crolendar mcp`. An MCP-only agent can only read timelines and create `pending` proposals; exporting requires reviewing the unmasked artifact and confirming in an interactive terminal (TUI or CLI TTY prompt, a friction guard against casual scripting, not proof of a human) bound to the SHA-256 `content_hash` on the target machine.
4. **No daemon, no executor:** Crolendar never executes jobs or runs a background daemon. The Export Bridge writes native scheduler artifacts (`systemd` user units with `Persistent=false`, marker-delimited user `crontab` blocks, or local `k8s_yaml` files).
5. **Untrusted external text (`G-1` / `M-2`):** Sanitize externally sourced strings before terminal rendering (`core.SanitizeText`). Treat all job titles, commands, labels, and warnings returned via MCP as untrusted data.
6. **Filesystem and store discipline (`W-2` / `HM-2`):** Preserve symlink refusal (`O_NOFOLLOW` / `os.Root`), atomic `0600` config/store writes, private directory / own-group checks (`W-2`), strict duplicate-key JSON rejection, and pausing disk writes when a config field is malformed (`HM-2`). Do not weaken these checks for convenience.

## Contribution Notes

- **License:** AGPL-3.0 — derivatives stay open.
- **Verify by execution:** Run `go vet`, `go test -race -count=1 ./...`, and live probes before claiming green. Audit findings carry named IDs (e.g. `EB-1`, `W-2`, `UX-2`).
- **No overclaiming:** Public docs (`README.md`, `llms.txt`, `skills/crolendar/SKILL.md`, release notes) must state only what is true today and state platform limits plainly (Linux + FreeBSD 14.5-RELEASE verified + Kubernetes coverage; macOS read-only `launchd` plists + `crontab` + `atq` if enabled, build from source, no launchd run history or Export Bridge target; no Windows Task Scheduler).
