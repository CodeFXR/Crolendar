# Crolendar Architecture, Controls & Roadmap

Crolendar is a terminal calendar and scheduled-job visualizer built with Go, Bubble Tea, and Lipgloss. The codebase is currently isolated to a clean, provider-agnostic TUI baseline so multiple job sources (cron, systemd timers, Kubernetes CronJobs, and custom schedules) can be integrated cleanly on top of a hardened UI layer.

For security defects found and patched in this codebase, see `security.md`.

---

## 1. Working Tree

```text
crolendar/
├── main.go                           # Thin full CLI entrypoint (TUI, MCP, --dump, flags)
├── cmd/
│   └── crolendar-core/               # Core-only remote probe binary (--dump, --version; ZERO TUI/MCP/charmbracelet)
│       ├── main.go                   # Minimal headless entrypoint calling internal/core BuildProvidersWithOptions + RunDump
│       └── main_test.go              # Build-info zero-TUI/MCP proof, byte-identical dump + journal, and 13/13 SSH transport drills
├── internal/
│   ├── core/                         # Client-agnostic engine (ZERO Charmbracelet/TUI imports)
│   │   ├── types.go                  # Declarative JSON-serializable JobSpec (v1), JobProvider.ListJobs, Decision B grid indexers
│   │   ├── schedule.go               # Declarative Schedule + single unified occurrence engine (Vixie cron + systemd OnCalendar + instants)
│   │   ├── schedule_test.go          # JSON round-trip, reflection zero-func check, Cron B-1..B-6 & 26-expr systemd parity tests
│   │   ├── app_state.go              # Client-agnostic AppState (jobs, statuses, overrides, reload merge, provider builder)
│   │   ├── demo.go                   # In-memory sample JobSpecs shared across --demo TUI and --demo --dump
│   │   ├── dump.go                   # Headless --dump JSON envelope (v1), host timezone detection (TR-7), strict decoder
│   │   ├── providers.go              # Concurrent ProviderLoader (timeouts, panic recovery, Source namespacing, key dedup)
│   │   ├── provider_cron.go          # Read-only POSIX/Vixie user-crontab adapter emitting declarative JobSpecs
│   │   ├── provider_cron_unix.go     # Unix O_NONBLOCK regular-file open helper preventing FIFO TOCTOU hangs
│   │   ├── provider_cron_other.go    # Non-Unix regular-file open helper
│   │   ├── provider_cron_test.go     # Cron parser, Vixie DOM/DOW, DST, warning-cap, 2000-job perf, and loader tests
│   │   ├── provider_cron_unix_test.go# Unix FIFO and concurrent FIFO-swap TOCTOU regression tests
│   │   ├── provider_systemd.go       # Read-only systemd timers adapter (JSON + pre-v245 fallback + batched show -> JobSpecs)
│   │   ├── provider_systemd_test.go  # Systemd OnCalendar, tilde ~DOM, DST equivalence matrix, scope & security tests
│   │   ├── provider_ssh.go           # Read-only SSH transport provider (--ssh host -> fixed-argv crolendar-core --dump, fallback crolendar --dump on exit 127)
│   │   ├── provider_ssh_test.go      # Golden test suite covering TR-1..TR-9 and headless --dump round-trip
│   │   ├── history.go                # Secret-free RunRecord, HistorySummary, HistoryEnricher, and Decision B day failure indexers
│   │   ├── provider_journal.go       # Read-only systemd-journald enricher via bounded journalctl (systemd units + cronie/anacron)
│   │   ├── provider_journal_test.go  # Golden test suite covering J-1..J-9 and remote --dump history transport
│   │   ├── provider_k8s.go           # Read-only Kubernetes CronJobs + owned Jobs adapter via client-go (batch/v1, K-1..K-11)
│   │   ├── provider_k8s_test.go      # Golden test suite covering K-1..K-11, real HTTP cluster fixture, RBAC 403, skew & --dump
│   │   ├── provider_own.go           # Read-only Crolendar own-jobs JSON store ($XDG_CONFIG_HOME/crolendar/jobs.json, M-6/M-7/M-9)
│   │   ├── provider_own_test.go      # Own jobs hand-authored, --dump import, corrupt isolation, symlink refusal & atomic 0600 tests
│   │   ├── config.go                 # XDG config path resolution, JSON schema v2 (overrides, SSH hosts, kube_context), ConfigStore
│   │   ├── config_unix.go            # Unix held-dirFD O_NOFOLLOW/O_NONBLOCK open, 0700/0600 atomic temp+fsync+rename write
│   │   ├── config_other.go           # Non-Unix os.OpenRoot config open and atomic write helpers
│   │   ├── config_test.go            # XDG resolution, round-trip, sanitization, and ConfigStore concurrency/retry tests
│   │   ├── config_unix_test.go       # Unix 0700/0600 permission, symlink, FIFO, and world-writable rejection tests
│   │   └── utils.go                  # Terminal escape/BiDi sanitization, hex color validation, DST wall-hour spans
│   ├── mcp/                          # Read-only MCP stdio client package over internal/core (ZERO TUI imports, M-1..M-9)
│   │   ├── server.go                 # Official modelcontextprotocol/go-sdk server (list_sources, list_jobs, next_runs, get_run_history)
│   │   └── server_test.go            # Static no-write AST proof, M-1..M-9 traps, injection probe & live stdio subprocess test
│   └── tui/                          # Bubble Tea + Lipgloss terminal client built on top of internal/core
│       ├── model.go                  # ViewState + Bubble Tea Model wrapping core.AppState, Run()
│       ├── styles.go                 # Centralized Lipgloss color palette and shared component styles
│       ├── ui_sidebar.go             # Left navigation sidebar with logo, view list (1-6), and live SOURCES/HOSTS health + filter
│       ├── ui_overlays.go            # Source/host filter logic, Job Inspector overlay (i), and Keyboard Reference overlay (?)
│       ├── ui_hosts.go               # Sources & Remote SSH Hosts management view (add, live test, relabel, remove, v2 config)
│       ├── ui_agenda.go              # Split month-calendar + selected-day job detail panel
│       ├── ui_month.go               # Dynamic full-month grid with compact fallback and overflow badges
│       ├── ui_week.go                # 7-day Clean Strip hourly grid with sticky header and current-time line
│       ├── ui_day.go                 # Single-day hourly timeline with schedule/source badges, overlap highlight, and now line
│       ├── ui_settings.go            # Windowed job display editor (alias and validated hex color) and provider error state
│       ├── ui_test.go                # Unit and render-invariant test suite
│       └── tui_integration_test.go   # Bubble Tea async reload and ConfigStore settings persistence integration tests
├── go.mod                            # Go module definition (Bubble Tea, Bubbles, Lipgloss, x/ansi, x/sys)
├── go.sum                            # Cryptographic checksums of Go dependencies
├── crolendar.png                     # Project icon asset
├── LICENSE                           # MIT license
├── .goreleaser.yaml                  # GoReleaser v2 cross-platform archive & Linux (.rpm/.deb/.apk/.pkg.tar.zst) packaging
├── .github/workflows/                # GitHub Actions CI (ci.yml) and tag-gated GoReleaser workflow (release.yml)
├── README.md                         # Public repository landing README
├── crolendar.md                      # Current architecture, tree, controls, and roadmap (this file)
└── security.md                       # Patched bugs, security vulnerabilities, and regression checklist
```

---

## 2. Current Architecture

### 2.1 Thin CLI & Client-Agnostic Core (`main.go`, `internal/core`)
- `main.go` is a thin entrypoint handling CLI flags (`--crontab <path>`, `--systemd <auto|all|user|system|off>`, `--ssh <host>` repeatable/comma-separated, `--kube-context <name|auto|off>`, `--kubeconfig <path>`, `--jobs <path>`, `--dump`, `--config <path>`, `--demo`, `--version`) and the `crolendar mcp` read-only stdio subcommand (`--config`, `--jobs`), constructing `core.AppState` + `core.ConfigStore` + `core.BuildProvidersWithOptions(...)`, and invoking headless `core.RunDump(...)` (`--dump`), `mcpserver.Server.RunStdio(...)` (`mcp`), or `tui.Run(...)`.
- **Source-Kind Taxonomy (`U-2`, DECIDED 2026-12-02):** `core.SourceKind` formalizes three source tiers (`SourceKindLocal`, `SourceKindHost`, `SourceKindCluster`). One Kubernetes cluster is one sidebar entry (`k8s:<context>`) regardless of namespace count, with namespaces filtered inside the cluster (`n`/`N`/`0`).
- `internal/core` has **zero Charmbracelet/TUI and zero MCP SDK dependencies** (compiler-enforced, verified via `go list`); `internal/mcp` is a standalone read-only client package over `internal/core` with **zero TUI imports**.
- **Declarative `JobSpec` & Single Engine (`internal/core/types.go`, `internal/core/schedule.go`):** Every provider emits pure JSON-serializable `core.JobSpec` (`SchemaVersion == 1`, zero function fields) carrying a declarative `core.Schedule` (`none`, `cron`, `calendar`, `once`). One core occurrence engine evaluates Vixie cron (including DOM/DOW OR/AND semantics), `systemd.time(7)` `OnCalendar` (shorthands, reverse `~` month-end days, microsecond fractional steps, O(1) sparse year/month jumps), and explicit one-shot instants with earlier-fold DST, strict timezone precedence (`per-expression OnCalendar TZ > Schedule.TimeZone > JobSpec.TimeZone > time.Local`), `MaxSearchDays` (100-year civil-day bound), `MaxOccurrencesPerQuery` (`100000`), and strict symmetric JSON validation (`64 KiB` wire cap, unknown-field rejection, metadata bounds).
- **Unified Provider Contract (`internal/core/types.go`, `internal/core/providers.go`):** `JobProvider` (`Name() string`, `ListJobs(ctx context.Context) (ProviderResult, error)`) returns jobs, warnings, and skipped counts in one struct. `ProviderLoader` executes adapters concurrently with per-provider timeouts, panic recovery (`lastName` fallback), collision-free namespace disambiguation, and `JobKey{Source, ID}` deduplication.
- **Application State (`internal/core/app_state.go`):** `core.AppState` owns jobs, provider statuses, overrides, `MergeReloadJobs`, `EffectiveJob`, `FindJobByKey`, and `ConfigStore` persistence without any UI coupling.
- **Decision B & Overlap Bounds:** Occurrence matching evaluates in each job's schedule timezone while grid display renders in viewer local time, with `Duration` overlap lookback clamped to `31d` (`MaxDurationLookback`) and single-pass `IndexWeekJobs` / `IndexDayHourJobs` / `IndexDayJobs` + 15-minute `WallHourSpan` for DST gaps/folds.

### 2.2 Bubble Tea Terminal Client (`internal/tui`)
- `internal/tui/model.go` wraps `core.AppState` inside `tui.Model` alongside pure UI `ViewState` (active view, cursor date, focus, viewport, inline `textinput.Model`, settings edit state, and async `loadGen` tracking).
- `layoutDimensions()` reserves 2 lines for the bottom status/keybinding footer and `sidebarFullWidth` (`21` columns: 20 content + 1 border) for the left sidebar.
- Terminals smaller than `44x14` (`minTermWidth x minTermHeight`) render a centered resize notice instead of clipping or panicking.

### 2.3 Views (`internal/tui/ui_*.go`)
- **Sidebar (`ui_sidebar.go`):** Renders the gradient `/// CROLENDAR ///` header, 5 numbered views (`Agenda`, `Month`, `Week`, `Day`, `Settings`), and highlights its right border in `purple` (`#7D56F4`) when sidebar-focused.
- **Agenda (`ui_agenda.go`):** 6-week compact calendar above a horizontal divider and selected-day job list (up to 3 color-coded dots per day; `+N more` / inline `(+N more)` overflow).
- **Month (`ui_month.go`):** Responsive 5- or 6-week bordered grid (`colWidth >= 6` and sufficient vertical height) with automatic compact borderless fallback on narrow (`44–62` cols) or short terminals (`63x14`, `65x14`, etc.) so all days `1..31` remain visible, distinguishing `today` (`#7D56F4`) and `cursor` (`#0052D4`).
- **Week & Day (`ui_week.go`, `ui_day.go`):** Sticky 3-line headers paired with a `viewport.Model` rendering uniform 3-line hourly rows (`00:00`–`23:00`) plus a 1-line closing border (`73` lines total), initial scroll snapped to `(now.Hour() - 1) * 3`, and a `purple` current-time indicator (`●─────`).
- **Settings (`ui_settings.go`):** Windowed scrollable list keeping `settingsCursor` visible, atomic Alias + `#RGB`/`#RRGGBB` Color editing (`Esc` rolls back cleanly), keyed by `(Source, ID)`, inline validation errors, and an empty-state guide when no jobs are loaded.

---

## 3. Controls

| Scope | Key | Action |
|---|---|---|
| Global | `Tab` | Toggle focus between Sidebar and Grid |
| Global | `1` – `6` | Jump directly to Agenda, Month, Week, Day, Hosts, or Settings |
| Global | `t` | Jump cursor to Today (calendar views) |
| Global | `f` / `F` | Cycle active source / SSH host / cluster filter forward / backward |
| Global | `n` / `N` | Cycle cluster namespace filter forward / backward |
| Global | `0` | Reset source / host / cluster / namespace filter to All |
| Global | `i` | Toggle Job Inspector overlay (`j`/`k` steps jobs, `Esc`/`i` closes) |
| Global | `?` | Toggle Keyboard Reference help overlay (`Esc`/`?` closes) |
| Global | `r` | Reload active local and SSH job providers asynchronously |
| Global | `q` / `Ctrl+c` | Quit (`q` types normally during Settings text input) |
| Sidebar | `Up`/`k`, `Down`/`j` | Cycle active view |
| Sidebar | `Enter`, `Right`/`l` | Focus main Grid panel |
| Agenda / Month | `Left`/`h`, `Right`/`l` | Move `-1` / `+1` day |
| Agenda / Month | `Up`/`k`, `Down`/`j` | Move `-7` / `+7` days |
| Agenda / Month | `PgUp`, `PgDown` | Move `-1` / `+1` month |
| Week / Day | `Left`/`h`, `Right`/`l` | Move `-1` / `+1` day (`[` / `]` or `H` / `L` moves `-7` / `+7` days) |
| Week / Day | `Up`/`k`, `Down`/`j`, `PgUp`, `PgDown` | Scroll hourly viewport |
| Settings | `Up`/`k`, `Down`/`j` | Select job |
| Settings | `Enter` | Edit Alias, then Color; `Esc` cancels |
| Hosts | `Up`/`k`, `Down`/`j` | Select configured or flag SSH host |
| Hosts | `a` | Add SSH host (target -> label -> bounded live test -> save) |
| Hosts | `e` / `Enter` | Relabel selected configured SSH host |
| Hosts | `t` | Run bounded live connection test (`crolendar-core --dump`, fallback `crolendar --dump` on exit 127) |
| Hosts | `d` / `x` | Remove configured SSH host (preserves saved job overrides) |

---

## 4. Build, Install by Role & Verification

### Install by Role
- **Machine you look *at* (workstation / operator laptop):** install the full **`crolendar`** binary (core + Bubble Tea TUI + read-only `crolendar mcp` server).
- **Machines you look *into* (remote servers queried over `--ssh`):** install **`crolendar-core`** (providers + loader + `--dump` only; zero Bubble Tea, Lipgloss, Charmbracelet, or MCP SDK dependencies in its build info; distributed as static archives plus Linux `.deb` / `.rpm` / `.apk` packages). Existing full `crolendar` installs on remote hosts remain supported automatically via exit-127 fallback.
- **Kubernetes clusters:** install nothing on cluster nodes; the Kubernetes provider reads `batch/v1` CronJobs and Jobs directly via kubeconfig API access.

### Build, Check & Test Commands

```bash
gofmt -w .
go vet ./...
go test -race -v ./...
CGO_ENABLED=0 go build -o crolendar .
CGO_ENABLED=0 go build -o crolendar-core ./cmd/crolendar-core
go version -m ./crolendar-core
./crolendar --demo
```

---

## 5. Development Phases & Roadmap

### Phase 1: UI/UX Hardening & Decoupled Baseline (Complete)
- Strip premature cron-specific parsing and disk config I/O from the UI layer.
- Standardize `JobItem` view model, shared `sanitizeText` / `truncateWidth` / `normalizeHexColor` helpers, bounds guards, and responsive rendering across all 5 views.
- Establish `ui_test.go` regression coverage under `go test -race`.

### Phase 2: Multi-Source Job Providers (In Progress)
- Wired concurrent read-only `JobProvider` loader (`providers.go`) with per-provider 5s timeouts, `Name()`/`Load()` panic isolation, unconditional `Source` namespacing, `(Source, ID)` deduplication, cancellable app context, async `tea.Cmd` reload (`r`), last-known-jobs retention on reload failure, and footer/Settings error & parse-warning surfacing.
- Implemented adapters:
  1. **Local Cron (Complete):** Pure-Go POSIX/Vixie user-crontab parser (`provider_cron.go`) supporting `crontab -l` and `--crontab <path>` (user 5-field format only, not `/etc/crontab` 6-field system format; regular files only with `1 MiB` / `2000` job caps; `CRON_TZ` schedule timezone while `TZ` remains child-env only; Vixie DOM/DOW OR/AND semantics; `%` stdin splitting and `\%` unescaping; malformed line warnings).
     - **Documented cron semantics:** Nonexistent spring-forward DST wall minutes are skipped (cronie may catch up late after the jump); fall-back repeated minutes emit once on the first fold; `@reboot` entries appear in Settings only (no calendar date); IDs are content-addressed (`cron-<sha256>` + `#N`), so editing a command/schedule generates a new ID.
  2. **systemd Timers (Complete):** Pure-Go `systemd.time(7)` `OnCalendar` parser + batched `systemctl show` + `systemctl list-timers --all --output=json` with pre-v245 `list-units --type=timer` fallback (`provider_systemd.go`) supporting `user` and `system` scopes (`user:<unit>` / `system:<unit>` length-capped stable IDs, shorthands + TZ, `~` reverse month-end separator syntax, fractional seconds/steps, combined calendar + monotonic triggers, inactive timer suppression, explicit earlier-fold DST, zero-alloc `HasOccurrenceInRange`, and silent auto-skip on non-systemd distros like Alpine/Void/containers/macOS/Windows).
  3. **SSH Transport, Headless `--dump` & Core-Only Remote Artifact (`crolendar-core`) (Complete):** Read-only per-host `SSHProvider` (`--ssh <host>`) invoking the system `ssh` binary with fixed non-interpolated argv (`StrictHostKeyChecking=yes`, `BatchMode=yes`, `ClearAllForwardings=yes`, `-T -n -- <host> "crolendar-core --dump"` first, falling back strictly on exit `127` to `"crolendar --dump"`), 4 MiB hard stdout cap, strict `DumpEnvelope` v1 validation (`rejectDuplicateJSONKeys`, `DisallowUnknownFields`, schema version check), remote `HostTimeZone` preservation under Decision B (`TR-7`), host-namespaced `JobKey`s (`Source="ssh:<host>"`, `ID="<remoteSource>:<remoteID>"`), separate `cmd/crolendar-core` artifact (zero TUI/MCP/Charmbracelet build-info deps, GoReleaser 6-target archives + `deb`/`rpm`/`apk` server packages), and golden tests `TR-1`..`TR-9`.
  4. **Journal / Run History (Complete):** Read-only `systemd-journald` enricher (`provider_journal.go`) via bounded `journalctl` (`--since=-31d`, `-n 2000`, `4 MiB` cap) attaching secret-free `RunRecord`s (last run, outcome, completed duration) to systemd units (exact `TargetUnit` + `INVOCATION_ID` match) and cron jobs (`cronie`/Vixie + `anacron`, exact non-ambiguous match with `UnattributedRuns` reporting), surfacing failures in Month/Agenda views and distinct unavailable vs. no-runs-recorded states in Job Inspector (`i`), and riding automatically over `--dump` / SSH transport.
  5. **Kubernetes CronJobs (Complete):** Read-only `client-go` provider (`provider_k8s.go`) listing `batch/v1` `CronJobs` and owned `batch/v1` `Jobs` across all readable namespaces for one kubeconfig context (`--kube-context` / `config.json` `kube_context`, quiet unavailable state when no kubeconfig exists). Formalizes `U-2` (`SourceKindLocal` / `SourceKindHost` / `SourceKindCluster`, one cluster = one sidebar entry with in-cluster `n`/`N` namespace filter, DECIDED 2026-12-02), maps `spec.schedule` via the audited 5-field cron engine (`K-1`), honors `spec.timeZone` vs. controller UTC default under Decision B (`K-2`), surfaces `spec.suspend` without upcoming runs (`K-3`), exposes `concurrencyPolicy` + `startingDeadlineSeconds` (`K-4`), matches Jobs strictly by `ownerReference.UID` with per-namespace stray counts (`K-5`), distinguishes cluster-pruned history via `status.lastScheduleTime`/`lastSuccessfulTime` (`K-6`), isolates `403 Forbidden` namespaces (`K-7`), bounds pagination/timeouts with partial degradation (`K-8`), namespaces identities as `k8s:<context>` / `<namespace>/<name>` (`K-9`), strictly decodes `batch/v1` objects to warn+skip skew (`K-10`), and discards `jobTemplate` pod specs/env/secrets completely (`K-11`).
  6. **Own Jobs & Read-Only MCP Server (Complete — Step 5):** Dedicated XDG own-jobs JSON envelope store (`$XDG_CONFIG_HOME/crolendar/jobs.json`, `provider_own.go`) using the proven `JobSpec` schema (compatible with hand-authored files and `--dump` imports, `Source = "crolendar"`, per-entry validation, symlink/FIFO refusal, corrupt-never-clobbers `M-6`, forward-compatible unknown-field tolerance `M-9`, honest empty history until Step 9 executor). Read-only `crolendar mcp` stdio server (`internal/mcp`, official `modelcontextprotocol/go-sdk`) exposing four read-only annotated tools (`list_sources`, `list_jobs`, `next_runs`, `get_run_history`) over the single core occurrence engine (`M-5`), bounded defaults/caps (`M-3`), per-call deadlines with partial results (`M-4`), strict `JobSpec` sanitization (`M-2`), zero write paths (`M-1`), and stdout protocol isolation (`M-8`).

### Phase 3: Persistence, Job Management & Inspection (In Progress)
- Implemented XDG-compliant config persistence (`config.go`, `config_unix.go`, `config_other.go`) at `$XDG_CONFIG_HOME/crolendar/config.json` (ignoring relative/invalid `XDG_CONFIG_HOME` per XDG spec) using versioned JSON v1, `1 MiB` / `5000` entry caps, ANSI/bidi/hex sanitization, `O_NOFOLLOW|O_NONBLOCK` regular-file reads, `0700` dir / `0600` atomic `O_CREAT|O_EXCL` temp-file + `fsync` + `rename` writes, serialized `ConfigStore` generations, and corrupt-file overwrite protection.
- Remaining Phase 3: safe CRUD workflows where supported by the source provider, execution log inspection, manual trigger with explicit confirmation, and same-hour overlap/conflict highlighting.

### Phase 4: Packaging & Release Readiness
- Set up CI gates (`gofmt`, `go vet`, `go test -race`, `govulncheck`).
- Update `README.md` with verified installation instructions, screenshots, and release artifacts.
