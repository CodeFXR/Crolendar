# Crolendar Security & Bug Remediation Log

This document records all security vulnerabilities and functional/layout bugs identified and patched in Crolendar, along with their regression tests and preventive rules for future phases.

---

## 1. Security Rules for All Changes

1. **Untrusted Job Metadata:** Treat all job titles, aliases, descriptions, unit names, namespaces, schedule labels, and colors as untrusted input. Pass every display string through `sanitizeText` (or `truncateWidth`) before rendering.
2. **Terminal Escape & Unicode Spoofing Isolation:** Never emit raw `\x1b`, `\r`, `\n`, `\t`, C0/C1 control characters, or Unicode format/bidi characters (`Cf`) from data fields into Bubble Tea views.
3. **Color & Input Validation:** Validate hex colors through `normalizeHexColor` before storing or passing to `lipgloss.Color()`.
4. **No Unsanitized Shell Execution:** Future job providers must execute external binaries with explicit argument arrays (`exec.Command("bin", arg1, arg2)`), never via `sh -c` or string interpolation.
5. **Safe File Persistence:** Future config/file writes must resolve under XDG user directories, validate paths against traversal/newlines, and use atomic temporary-file replacement (`0600`/`0644`, no symlink following).

---

## 2. Patched Bugs & Vulnerabilities

### SEC-01: Terminal Escape, ANSI Control & Unicode Bidi/Zero-Width Injection
- **Severity:** High
- **Affected Files:** `utils.go`, `types.go`, `ui_agenda.go`, `ui_month.go`, `ui_week.go`, `ui_day.go`, `ui_settings.go`, `main.go`
- **Root Cause:** Job strings were originally rendered without stripping escape sequences, and the first `sanitizeText` pass stripped `Cc` controls but left Unicode `Cf` format controls (bidi overrides `U+202A–U+202E`, isolates `U+2066–U+2069`, zero-width chars `U+200B–U+200D`, `U+FEFF`, `U+2060`) and DCS/SOS/PM/APC sequences.
- **Patch:** Extended `ansiEscapeRe` in `utils.go` to match CSI, OSC, DCS/SOS/PM/APC, and single-char ESC sequences, and updated `sanitizeText` to strip `unicode.IsControl(r)`, `unicode.Is(unicode.Cf, r)`, and `U+FFFD`.
- **Regression Tests:** `TestSanitizeTextStripsEscapesControlsAndUnicodeSpoofing`, `TestJobItemDefaultsAndHourOnlyOccurrence` (`ui_test.go`).

### SEC-02: UTF-8 Byte-Slicing & Grapheme Width Mismatch
- **Severity:** Medium
- **Affected Files:** `utils.go`, `ui_month.go`, `ui_week.go`, `ui_day.go`, `ui_agenda.go`, `ui_settings.go`
- **Root Cause:** Byte slicing (`s[:max]`) corrupted multi-byte UTF-8, and `go-runewidth` disagreed with Lipgloss (`uniseg`) on multi-codepoint graphemes (such as two-codepoint regional flag clusters), overflowing cells by 1+ columns. `ui_day.go` also omitted truncation.
- **Patch:** Replaced `go-runewidth` in `truncateWidth` with `github.com/charmbracelet/x/ansi` (`ansi.StringWidth` and `ansi.Truncate`), matching Lipgloss grapheme measurement across all views and the footer.
- **Regression Tests:** `TestTruncateWidthMatchesLipglossAcrossGraphemes` (`ui_test.go`).

### SEC-03: Negative-Count `strings.Repeat` Panic, Viewport Overflow & Narrow Month Corruption
- **Severity:** High
- **Affected Files:** `main.go`, `ui_agenda.go`, `ui_month.go`, `ui_week.go`, `ui_day.go`, `ui_settings.go`
- **Root Cause:**
  1. `ui_agenda.go` panicked on narrow widths (`availWidth - 2 < 0`) and overflowed `halfHeight` on 24-row terminals.
  2. `ui_month.go` forced `colWidth >= 4` even when `availWidth < 42` (terminals 44–62 wide), overflowing 7 bordered columns and dropping days 12–31.
  3. `ui_week.go` had header width drift (`w` vs `w + 1`), wrapped `timeBottom`, misaligned `h == 23`, and computed `strings.Repeat(" ", width)` before checking `width <= 0` in `formatHourSlotLines`.
- **Patch:**
  - Enforced `minTermWidth` (`44`) and `minTermHeight` (`14`) guard in `model.View()`, clamped `layoutDimensions()`, and moved `width <= 0` guard above `strings.Repeat` in `formatHourSlotLines`.
  - Added `renderCompactMonthView` fallback when `availWidth / 7 < 6` so all days 1–31 render cleanly at 44–62 column widths.
  - Standardized Week/Day rows to 3 lines per hour + closing bottom cap (`73` lines total) and aligned Week headers to `w + 1`.
- **Regression Tests:** `TestRenderAllViewsAcrossSizesBoundedAndMonthComplete`, `TestWeekAndDayGridUniformRowHeightsAndNegativeGuard` (`ui_test.go`).

### SEC-04: Unvalidated Hex Color Input in Settings
- **Severity:** Low / Input Validation
- **Affected Files:** `utils.go`, `main.go`, `ui_settings.go`
- **Root Cause:** Settings accepted arbitrary strings into color state and `lipgloss.Color()` without `#RGB` / `#RRGGBB` validation.
- **Patch:** Added `normalizeHexColor` in `utils.go`; `handleSettingsInput` rejects invalid colors with inline `settingsError`, and `JobItem.DisplayColor()` falls back to `#0052D4`.
- **Regression Tests:** `TestNormalizeHexColor`, `TestSettingsAtomicCancelAndKeyedOverrides` (`ui_test.go`).

### SEC-05: Settings Partial-Save on Cancel, Index Keying, Input Overflow & Cursor Blink Loss
- **Severity:** High (Data Integrity / UX)
- **Affected Files:** `main.go`, `types.go`, `ui_settings.go`
- **Root Cause:**
  1. Pressing `Enter` on Alias immediately mutated `m.jobs[idx].Alias` before Color was confirmed, so `Esc` failed to roll back the Alias edit.
  2. Overrides were stored directly on the transient `[]JobItem` slice by index rather than stable `(Source, ID)`.
  3. `Update` dropped non-key messages (stopping `cursor.BlinkMsg`), `m.input.Width` wasn't synced to `availWidth`, and `settingsCursor` underflowed to `-1` on empty job lists.
- **Patch:** Staged Alias edits in `settingsDraftAlias` until final Color validation succeeds; moved user overrides into `m.overrides map[JobKey]JobOverride` keyed by `(Source, ID)` via `effectiveJob()`; forwarded non-key messages to `m.input.Update(msg)` while editing; synced `m.input.Width` on resize/edit; guarded empty lists with `clampInt`.
- **Regression Tests:** `TestSettingsAtomicCancelAndKeyedOverrides` (`ui_test.go`).

### SEC-06: Month-End Date Drift, DST Normalization, Hour-Only Matchers & Week Scan Cost
- **Severity:** Medium
- **Affected Files:** `utils.go`, `types.go`, `ui_week.go`, `ui_day.go`
- **Root Cause:**
  1. `AddDate(0, ±1, 0)` skipped February from Jan 31 (`Jan 31 + 1 month -> Mar 3`).
  2. `time.Date(..., time.Local)` silently shifted nonexistent spring-forward DST hours (e.g. `02:00` -> `01:00`) and queried `01:00` jobs twice.
  3. `OccursOnDay` ignored hour-only jobs (`MatchesHour != nil`, `MatchesDay == nil`), and Week rendering ran 168 repeated `O(N)` job scans.
- **Patch:** Added `addMonths` (clamped to month end), `wallHourTime` (skips nonexistent spring-forward slots), `OccurrencesInRange` + `TimeZone` + `Duration` + `JobProvider` interface in `types.go`, hour-only fallback in `OccursOnDay`, and single-pass `indexWeekJobs` in `ui_week.go`.
- **Regression Tests:** `TestMonthClampAndDSTWallHour`, `TestJobItemDefaultsAndHourOnlyOccurrence` (`ui_test.go`).

### SEC-07: Unhardened Subprocess & CWD File Coupling (Removed for Clean Baseline)
- **Severity:** Informational / Architectural Risk
- **Affected Files:** Removed `cron.go`, `config.go`, `crontab.txt`, `crolendar.json`
- **Root Cause:** Pre-refactor code executed `crontab -l` and read/wrote `crontab.txt` and `crolendar.json` in the CWD without atomic replacement or path confinement.
- **Patch:** Removed `cron.go`, `config.go`, and mock CWD files to establish a pure, zero-side-effect UI baseline (`--demo` uses in-memory fixtures only). Future providers and persistence in Phases 2–3 must follow Section 1.

### SEC-08: DST Week Column Shift, Ambiguous Fall-Back Hours & Day-Only Week/Day Drop (Round 2)
- **Severity:** High
- **Affected Files:** `types.go`, `utils.go`, `ui_agenda.go`, `ui_month.go`
- **Root Cause:**
  1. `indexWeekJobs` derived `dIdx` via `int(localOcc.Sub(start) / (24 * time.Hour))`, which shifted Monday 00:00 back into Sunday on 23-hour spring-forward days and shifted Sunday 23:30 forward into Monday on 25-hour fall-back days whenever `dIdx` stayed in `0..6`.
  2. `OccursInHour` queried `[start, start+1h)` from one ambiguous `time.Date`, missing occurrences in the second fold of a fall-back hour (e.g., `01:30 MST`).
  3. `MatchesDay`-only jobs vanished from Week/Day (`indexWeekJobs` / `OccursInHour`), and Agenda/Month called `JobsForDay` up to 43 times per render.
- **Patch:** Derived week/day column indices strictly by calendar date (`sameDay` against `start.AddDate(0, 0, i)`), added `wallHourSpan` to span all wall-clock instants of an hour across both fall-back folds, surfaced day-only `MatchesDay` jobs in `00:00` Week/Day slots, and added single-pass `indexDayJobs` for Month and Agenda.
- **Regression Tests:** `TestDSTWeekIndexingAndFallBackFoldConsistency`, `TestJobItemDefaultsAndHourOnlyOccurrence` (`ui_test.go`).

### SEC-09: Short-Height Month Clipping, Agenda/Current-Hour Overwrite & Scroll Marker Accounting (Round 2)
- **Severity:** High
- **Affected Files:** `ui_month.go`, `ui_agenda.go`, `ui_week.go`, `ui_day.go`, `ui_settings.go`, `main.go`
- **Root Cause:**
  1. `renderMonthView` switched to compact layout only on width (`colWidth < 6`), clipping bottom week rows (days 18–31) on short terminals like `63x14`, `65x14`, and `80x18`.
  2. Agenda silently dropped overflow jobs when `maxEventLines == 1`, and Week/Day overwrote the 2nd job or `+N more` line with the current-time bar when `len(jobs) >= 2 && mins >= 15`.
  3. `renderSettingsView` added `more jobs above/below` markers outside `availLines` budgeting, and pressing `t` in Week/Day did not scroll to the current hour.
- **Patch:** Triggered `renderCompactMonthView` whenever `bodyHeight-titleLines-1 < numWeeks*3`, added inline `(+N more)` indicators in tight Agenda/Month slots, switched current-hour indicator with 2+ jobs to top-border highlight, budgeted scroll marker lines in `ui_settings.go`, and scrolled on `t` in Week/Day.
- **Regression Tests:** `TestRenderAllViewsAcrossSizesBoundedAndMonthComplete`, `TestWeekAndDayCurrentHourPreservesMultipleJobs` (`ui_test.go`).

### SEC-10: Settings Identity Collisions, Empty IDs, Blank-Alias Clearing, Resize Offset Drift & BiDi Paste (Round 2)
- **Severity:** High / Medium
- **Affected Files:** `types.go`, `main.go`
- **Root Cause:**
  1. `JobItem.Key()` sanitized identity strings and permitted empty `ID` values, causing distinct or un-ID'd jobs to collide; `handleSettingsInput` re-indexed `m.jobs[idx]` on save instead of capturing `settingsEditKey` at edit start.
  2. `effectiveJob` ignored empty `ov.Alias`, preventing users from clearing provider-supplied aliases; unchanged titles were also pinned as overrides.
  3. Shrinking terminal width mid-edit updated `m.input.Width` without recalculating `bubbles/textinput` scroll offsets, causing `Alias:` lines to wrap/clip; initial `truncateWidth` also baked `…` into long edit drafts, and pasted `Cf` bidi runes entered live input.
- **Patch:** Removed lossy sanitization from `JobKey`, added `HasStableKey()` enforcement before edit, captured `settingsEditKey`, added `HasAlias` on `JobOverride` so blank input clears provider aliases, reset/repositioned `m.input` on width change, removed synthetic ellipsis from edit prefill, and filtered `isBlockedControlRune` on `tea.KeyRunes`.
- **Regression Tests:** `TestSettingsKeyCaptureBlankAliasNoIDAndResizeDuringEdit` (`ui_test.go`).

### SEC-11: C1 Escape Sequences & Emoji ZWJ Grapheme Preservation (Round 2)
- **Severity:** Medium
- **Affected Files:** `utils.go`
- **Root Cause:** Stripping every `unicode.Cf` rune removed `U+200D` (ZWJ), breaking valid joined emoji/ligatures into separate glyphs before truncation, and 8-bit C1 CSI/OSC sequences left printable payload text behind when `\x9B`/`\x9D` was stripped.
- **Patch:** Updated `ansiEscapeRe` to strip 8-bit C1 CSI/OSC sequences and updated `isBlockedControlRune` to strip unsafe `Cf` runes (BiDi overrides/isolates, ZWSP, BOM) while preserving `U+200D` (ZWJ).
- **Regression Tests:** `TestSanitizeTextStripsEscapesControlsAndUnicodeSpoofing`, `TestTruncateWidthMatchesLipglossAcrossGraphemes` (`ui_test.go`).

### SEC-12: Job TimeZone/Duration Enforcement, Occurrence Caps, Day Indexing & ZWNJ Preservation (Round 3)
- **Severity:** Medium
- **Affected Files:** `types.go`, `ui_day.go`, `utils.go`, `main.go`
- **Root Cause:**
  1. `JobItem.TimeZone` (`Location()`) and `JobItem.Duration` were defined on the model but ignored by day/hour evaluation (`OccursOnDay`, `OccursInHour`, `indexWeekJobs`), causing non-local legacy matchers and multi-hour/cross-midnight jobs to misalign.
  2. `OccurrencesInRange` outputs had no upper bound, and `ui_day.go` still performed 24 linear `JobsForHour` scans per render.
  3. `isBlockedControlRune` stripped ZWNJ (`U+200C`), breaking Persian/Arabic/Indic ligatures, and paging `Jan 31 -> Feb 28 -> Mar` lost the 31st day anchor.
- **Patch:** Unified hour-grid indexing (`indexHourGrid`, `indexDayHourJobs`, `indexWeekJobs`), applied `effectiveLocation` and `clampedDuration` overlap intervals, bounded runaway range results (`maxOccurrencesPerQuery`), switched `ui_day.go` to `indexDayHourJobs`, preserved `U+200C` alongside `U+200D`, and added `cursorAnchorDay` via `addMonthsWithAnchor`.
- **Regression Tests:** `TestTimeZoneDurationCapZWNJAndMonthAnchor` (`ui_test.go`).

### SEC-13: Dense Range Truncation, 30m DST Spans, Combined Matchers, Clipboard Paste & Duplicate Keys (Round 3 Audit Fixes)
- **Severity:** High / Medium
- **Affected Files:** `types.go`, `utils.go`, `main.go`
- **Root Cause:**
  1. Capping `boundedOccurrences` at `2048` silently truncated dense 15-minute schedules over a 42-day grid; a 7-day duration cap truncated longer events.
  2. `wallHourSpan` stepped by 1 hour (breaking 30m DST transitions like `Australia/Lord_Howe`); `indexHourGrid` broke after the first fold of a multi-hour `MatchesHour` job, and ignored `MatchesDay` when combined with `MatchesHour`.
  3. Invalid non-blank `TimeZone` values ignored caller fallback in `effectiveLocation`; single-noon conversion missed wide-offset day overlaps (e.g., Denver vs Kiritimati).
  4. `bubbles/textinput` clipboard `pasteMsg` bypassed `tea.KeyRunes` filtering, `ansiEscapeRe` omitted 8-bit C1 DCS/SOS/PM/APC string sequences, and duplicate `(Source, ID)` jobs were editable in Settings.
- **Patch:** Raised `maxOccurrencesPerQuery` (`100000`) and `maxDurationLookback` (`366d`), switched `wallHourSpan` to 15-minute steps, evaluated both `MatchesDay` and all fall-back folds consistently, added multi-TZ interval overlap via `matchesViewerDay`, preserved fallback timezone on load error, added `sanitizeLiveInput()`, extended `ansiEscapeRe` to C1 DCS/SOS/PM/APC, and blocked editing duplicate `(Source, ID)` keys.
- **Regression Tests:** `TestRound3EdgeCasesDenseC1DSTCombosClipboardAndDuplicates` (`ui_test.go`).

### SEC-14: Canonical Cross-TZ Day Tie-Break, Aligned Lookback Clamp, Span Indexing & Settings Polish (Round 4)
- **Severity:** Medium
- **Affected Files:** `types.go`, `main.go`, `ui_settings.go`
- **Root Cause:**
  1. `matchesViewerDay` matched any overlapping endpoint, double-placing cross-timezone day-only jobs (such as `America/New_York` Monday) onto both Sunday and Monday in Denver.
  2. Duration lookback clamps differed (`366d` for range vs `31d` for legacy `MatchesHour`), and `indexHourGrid` scanned all `numDays*24` spans per occurrence on duration > 0.
  3. Color-only Settings edits after clearing a provider alias re-pinned the title; `sanitizeLiveInput` adjusted cursor using total removed count instead of sanitized prefix length; wide CJK cursors at `44x14` could exceed line width.
- **Patch:** Anchored `matchesViewerDay` strictly to the viewer day containing job-local midnight `00:00`, aligned `maxDurationLookback` (`31d`) across range and legacy paths, split `indexHourGrid` into modular helpers using targeted `markSpanOverlap`, preserved unchanged alias override state via `settingsInitialAlias`, switched `sanitizeLiveInput` cursor tracking to sanitized prefix length, and cell-truncated Settings input rows.
- **Regression Tests:** `TestRound3EdgeCasesDenseC1DSTCombosClipboardAndDuplicates` (`ui_test.go`).

### SEC-15: Read-Only Cron Provider Subprocess, File, Memory & Key Hardening (Phase 2)
- **Severity:** Preventive Controls
- **Affected Files:** `providers.go`, `provider_cron.go`, `main.go`, `ui_settings.go`
- **Controls Applied:**
  1. Executed `crontab -l` strictly via `exec.CommandContext(ctx, "crontab", "-l")` with no shell invocation, a 5-second per-provider timeout, and bounded stdout/stderr buffers (`1 MiB` / `64 KiB`).
  2. Validated `--crontab <path>` against NUL/CR/LF characters and directories, enforcing a `1 MiB` read limit via `io.LimitReader`.
  3. Isolated panicking or failing providers in `LoadProviders`, enforced `Source` namespacing, dropped empty IDs, and deduplicated `(Source, ID)` collisions deterministically.
  4. Bounded cron occurrence generation at the provider boundary (`maxOccurrencesPerQuery` and `maxCronSearchDays = 3660`) and skipped nonexistent spring-forward DST wall minutes.
- **Regression Tests:** `TestParseCronExpressionsAndVixieSemantics`, `TestParseCrontabMacrosEnvTZAndSanitization`, `TestCronOccurrencesDSTSpringForwardFallBackAndBounds`, `TestCronProviderFileSecurityAndErrors`, `TestLoadProvidersDedupeIsolationAndBubbleTeaRefresh` (`provider_cron_test.go`).

### SEC-16: Cron Consensus Hardening — FIFOs, Parse Warnings, `CRON_TZ`, `%` Splitting & Provider Isolation (Phase 2 Audit)
- **Severity:** Medium
- **Affected Files:** `providers.go`, `provider_cron.go`, `main.go`, `ui_settings.go`, `styles.go`
- **Root Cause:**
  1. `readCrontabFile` only rejected directories, allowing FIFOs/devices to block `os.Open` indefinitely while ignoring `ctx`; `loadProvidersCmd` used `context.Background()` instead of a cancellable app context.
  2. Malformed crontab lines and invalid `CRON_TZ` directives vanished silently; plain `TZ=...` shifted schedules instead of `CRON_TZ` only; unescaped cron `%` stdin payloads stayed in displayed command titles; massive crontabs had no job count cap and Settings rendered all rows on each redraw.
  3. `LoadProviders` called `p.Name()` outside panic recovery, trusted non-empty `item.Source` (allowing namespace spoofing), loaded providers serially, and failed reloads overwrote previously loaded jobs in `main.go`.
- **Patch:** Enforced regular-file checks before and on the opened fd (`Mode().IsRegular()`) plus `ctx` cancellation; added `ParseCrontabWithWarnings` + `WarningProvider` surfaced in footer/Settings; restricted schedule timezone shifts to `CRON_TZ` only; split cron `%` stdin / unescaped `\%`; added `maxCrontabJobs` (`2000`) and `O(visible)` Settings row rendering; moved `p.Name()` into `loadSingleProviderSafe`, enforced `item.Source = name` unconditionally, loaded providers concurrently via `sync.WaitGroup`, and preserved last-known jobs on full reload error.
- **Regression Tests:** `TestParseCrontabMacrosEnvTZAndSanitization`, `TestCronProviderFileSecurityAndErrors`, `TestCronProviderRejectsFIFOWithoutBlocking`, `TestLoadProvidersDedupeIsolationAndBubbleTeaRefresh` (`provider_cron_test.go`, `provider_cron_unix_test.go`).

### SEC-17: Zero-Alloc Cron Bucketing, Hard Provider Deadlines, Non-Blocking Open, Step Overflow & Partial Reload Merge (Phase 2 Hardening)
- **Severity:** High / Medium
- **Affected Files:** `types.go`, `providers.go`, `provider_cron.go`, `provider_cron_unix.go`, `provider_cron_other.go`, `main.go`
- **Root Cause:**
  1. Rendering 2,000 `* * * * *` jobs on a 42-day Agenda materialized `60,480` timestamps per job (`OccurrencesInRange`), causing severe render-time memory/CPU DoS.
  2. `LoadProviders` waited on `wg.Wait()` even if a provider ignored `ctx`; `readCrontabFile` had an `os.Stat` -> `os.Open` FIFO-swap TOCTOU window; `readSystemCrontab` panicked on `nil` `ctx`.
  3. `parseCronField` allowed `int64` step overflow on huge values (e.g., `2/9223372036854775807`), malformed 1 MiB crontabs could allocate ~500k warning strings, and partial multi-source reload errors dropped last-known jobs from failed sources.
- **Patch:** Added zero-allocation `HasOccurrenceInRange` fast path backed by bitmask `cronSchedule.hasOccurrenceIn` (`math/bits`), added `select` timeout isolation per provider in `LoadProviders`, opened files via `O_RDONLY|O_CLOEXEC|O_NONBLOCK` + fd `f.Stat` on Unix (`provider_cron_unix.go`), normalized `nil` `ctx`, bounded cron step values and loop increments against overflow, capped stored warnings at `maxCrontabWarnings` (`20`) with a suppression summary, and added per-source `mergeReloadJobs`.
- **Regression Tests:** `TestHardeningTimeoutWarningCapNilCtxAndDense2000Render`, `TestCronProviderFIFOSwapTOCTOUNeverBlocks` (`provider_cron_test.go`, `provider_cron_unix_test.go`).

### SEC-18: ProviderLoader Anti-Accumulation, Non-Blocking Name Deadline, Global Warning Cap & Quit Cancel (2026-11-27)
- **Risk:** (1) Calling `safeProviderName(prov)` synchronously inside the `LoadProviders` timeout branch allowed a blocking `Name()` implementation to hang `wg.Wait()` past the 5-second deadline; (2) repeated manual reloads (`r`) while an uncooperative provider remained hung could spawn additional detached goroutines; (3) non-cron `WarningProvider` adapters had no loader-level warning cap or ANSI sanitization; (4) duplicate provider `Name()` values during partial reload could emit duplicate `JobKey` entries in `mergeReloadJobs`; (5) quitting via `q`/`ctrl+c` did not cancel `appCtx` until `p.Run()` returned.
- **Fix:**
  - Added stateful `ProviderLoader` (`providers.go`) with per-slot `busy atomic.Bool` and cached `lastName atomic.Value`: if a timed-out provider is still running, subsequent reloads immediately report `"provider timed out: previous load still running"` without spawning another goroutine while healthy sibling providers continue reloading normally.
  - Resolved `p.Name()` strictly inside the bounded worker goroutine and delivered it via a 1-buffered channel (`nameCh`), so the `<-pCtx.Done()` branch never calls `p.Name()` synchronously and falls back immediately to `"provider-<N>"`.
  - Enforced `sanitizeAndCapWarnings` (`maxProviderWarnings = 20` + suppressed summary) for every `WarningProvider` inside `ProviderLoader.Load`.
  - Deduplicated retained jobs by `JobKey` in `mergeReloadJobs` (`main.go`) and invoked `m.appCancel()` on `q`/`ctrl+c` before returning `tea.Quit`.
  - Documented the explicit concurrency, fast-unique-name, and `ctx`-cancellation contract on `JobProvider` (`types.go`).
- **Regression Tests:** `TestProviderLoaderHardeningBlockingNameNoAccumulationAndWarningCap` (`provider_cron_test.go`).

### SEC-19: Explicit Earlier-Fold DST Resolution, Exact Warning Cap Boundary & Lockstep Slot Release (2026-11-27)
- **Risk:** (1) Go's `time.Date` does not specify which fold it returns for ambiguous fall-back wall times, so relying on `time.Date` alone did not guarantee the agreed Vixie earlier-fold behavior across runtimes/timezones; (2) `sanitizeAndCapWarnings` bypassed capping when a custom `WarningProvider` returned exactly `maxProviderWarnings + 1` raw warnings; (3) releasing `slot.busy` after sending on `ch` left a narrow scheduling window where an immediate back-to-back reload could observe `busy == true`.
- **Fix:**
  - Added zero-allocation `earlierWallMinute` (`provider_cron.go`) using `time.Time.ZoneBounds()` to detect any fall-back transition shift (including 60m and 30m shifts such as `America/Denver` and `Australia/Lord_Howe`) and explicitly resolve the earlier fold in both `occurrences` and `hasOccurrenceIn`.
  - Tightened `sanitizeAndCapWarnings` (`providers.go`) so only a pre-capped trailing `"suppressed"` summary is preserved while any `21+` raw warnings are strictly capped at `20` plus summary.
  - Cleared `s.busy.Store(false)` strictly before sending the completed outcome on `ch` (`providers.go`).
- **Regression Tests:** `TestCronOccurrencesDSTSpringForwardFallBackAndBounds` (explicit earlier-fold UTC offset + fold-window assertions for `America/Denver` and `Australia/Lord_Howe`), `TestProviderLoaderHardeningBlockingNameNoAccumulationAndWarningCap` (`provider_cron_test.go`).

### SEC-20: XDG Config Persistence Hardening (2026-11-28)
- **Risk:** Persisting job overrides to disk introduces symlink clobbering, FIFO/device open hangs, world-writable config tampering, relative `XDG_CONFIG_HOME` path confusion, out-of-order async save races, and accidental clobbering of a corrupt `config.json` on startup.
- **Fix:**
  - Implemented `ResolveConfigPath`, `LoadConfig`, `SaveConfig`, and `ConfigStore` (`config.go`, `config_unix.go`, `config_other.go`) storing sorted `(Source, ID)` overrides in versioned JSON (`version: 1`) at `$XDG_CONFIG_HOME/crolendar/config.json` (ignoring relative or control-char `XDG_CONFIG_HOME` per XDG spec; `--demo` remains in-memory unless `--config` is explicitly provided).
  - Enforced `O_DIRECTORY|O_NOFOLLOW` parent checks, `O_RDONLY|O_CLOEXEC|O_NONBLOCK|O_NOFOLLOW` read opens, fd `IsRegular()` + non-world-writable (`mode&0002 == 0`) checks, `1 MiB` byte cap, `5000` override cap, `20` warning cap, and full `sanitizeText` / `normalizeHexColor` / 48-rune alias validation.
  - Enforced atomic `0700` dir / `0600` random `O_CREAT|O_EXCL|O_NOFOLLOW` temp file + `Sync()` + `Rename()` + parent dir `Sync()` writes, serialized via `ConfigStore.SaveSerialized` with monotonic generation guards and `Wait()` on shutdown.
  - Guarded startup load failures (`configLoadFailed`): corrupt or rejected config files surface errors in Settings and footer and are never overwritten by in-session edits.
- **Regression Tests:** `TestResolveConfigPathXDGAndValidation`, `TestConfigSaveLoadRoundTripAndSanitization`, `TestBubbleTeaSettingsPersistenceCorruptGuardAndReload`, `TestConfigUnixPermissionsSymlinkFIFOAndWorldWritableGuards` (`config_test.go`, `config_unix_test.go`).

### SEC-21: DirFD-Relative Atomic Config I/O, Synchronous Enqueue/Flush Durability & Streaming JSON Cap (2026-11-28)
- **Risk:** (1) Registering `WaitGroup.Add` inside the Bubble Tea `tea.Cmd` goroutine raced with `Wait()` on immediate quit (risking lost edits or `sync: WaitGroup misuse`), and `os.Exit(1)` on `p.Run()` error skipped deferred cleanup; (2) closing `dirFD` and reopening/renaming by pathname left a parent-directory symlink-swap TOCTOU window, and group-writable or foreign-owned files/directories were not rejected; (3) `json.Unmarshal` materialized all entries before capping at `5000`, accepted missing/zero `version`, rejected UTF-8 BOM, silently truncated `>5000` overrides on save, and display-sanitized persisted `JobKey` components.
- **Fix:**
  - Replaced `WaitGroup` in `ConfigStore` (`config.go`) with two-mutex synchronous `Enqueue` (called in `Update()` before returning `saveConfigCmd`) + serialized `Flush`/`CloseAndFlush`; refactored `main()` into `run() int` (`main.go`) so `defer configStore.CloseAndFlush()` executes unconditionally even on `p.Run()` errors or immediate quit before `tea.Cmd` starts.
  - Migrated `config_unix.go` to held `dirFD`-relative `unix.Openat`, `unix.Fstatat`, `unix.Renameat`, `unix.Unlinkat`, `unix.Fchmod`, and `unix.Fsync` (checking `dirFD` fsync errors except unsupported-FS codes), rejecting group/world-writable (`mode&0o022 != 0`) or non-owner (`Uid != euid`) directories and files; migrated `config_other.go` to Go 1.25 `os.OpenRoot` directory anchoring.
  - Replaced full-slice `json.Unmarshal` with streaming `decodeConfigJSON` + O(depth) `skipJSONValue`, stripping UTF-8 BOM, strictly requiring `version == 1`, rejecting trailing data, rejecting `>5000` overrides on save with an error, validating persisted `Source`/`ID` byte-for-byte via `validateJobKeyComponent`, clearing `configWarnings` after a clean save, and failing fast on explicit `--config` load errors.
- **Regression Tests:** Updated `TestConfigSaveLoadRoundTripAndSanitization`, `TestBubbleTeaSettingsPersistenceCorruptGuardAndReload` (including quit-before-cmd-starts `CloseAndFlush`), and `TestConfigUnixPermissionsSymlinkFIFOAndWorldWritableGuards` (`config_test.go`, `config_unix_test.go`).

### SEC-22: ConfigStore High-Water Generation Guard, Failed-Flush Retry/Exit Code & Duplicate-Key Warning (2026-11-28)
- **Risk:** (1) `Flush` popped `pendingData` before disk I/O while `Enqueue` only checked `lastSavedGen`/`pendingGen`, allowing a lower generation enqueued during an in-flight write to overwrite a newer generation; (2) when an async `Flush` failed before exit, `CloseAndFlush` saw `!hasPending` and returned `nil`, and `run()` ignored deferred flush failures in its exit status; (3) `isIgnorableDirSyncErr` masked `EBADF`, and duplicate `(source, id)` entries in hand-edited JSON were silently overwritten without warning.
- **Fix:**
  - Added monotonic `highWaterGen` guard in `ConfigStore.Enqueue` plus `curGen <= lastSavedGen` guard in `flushLocked`, and retained `failedGen`/`failedData` on write failure so `CloseAndFlush` retries once on shutdown and returns any remaining unpersisted error (`config.go`).
  - Changed `run() (exitCode int)` (`main.go`) so deferred `CloseAndFlush()` errors set `exitCode = 1` when exiting cleanly.
  - Removed `unix.EBADF` from `isIgnorableDirSyncErr` (`config_unix.go`), rejected duplicate `"version"`/`"overrides"` root keys and invalid save keys explicitly (`config.go`), and enforced `mode&0o022 == 0` on existing target files during Unix writes (`config_unix.go`), plus emitted a non-fatal warning on duplicate `(source, id)` keys during `decodeConfigJSON`.
- **Regression Tests:** Extended `TestBubbleTeaSettingsPersistenceCorruptGuardAndReload` (including deterministic in-flight high-water generation interleaving for both success and failure paths, failed-flush retry/propagation, and duplicate-key warning), `TestConfigSaveLoadRoundTripAndSanitization`, and `TestConfigUnixPermissionsSymlinkFIFOAndWorldWritableGuards` (`config_test.go`, `config_unix_test.go`).

### SEC-23: Container-Audit Fixes — BusyBox Empty Crontab, Bounded Week/Day Slot Memory & Actionable Config-Dir Error (2026-11-28)
- **Risk / Gap:** External container testing across Fedora, Debian, Alpine, and Ubuntu surfaced: (1) BusyBox `crontab -l` on Alpine exits 1 with `can't open '<user>': No such file or directory` when empty, which was surfaced as a red error instead of an empty crontab; (2) rendering 1,500 dense jobs in Week view allocated ~40 MiB of redundant `JobItem` copies across 168 hour slices even though each hour cell displays at most 2 titles plus `"+N more"`; (3) passing `--config /tmp/...` as non-root rejected root-owned `/tmp` without telling the user to use a private `0700` directory.
- **Fix:**
  - Added `isNoCrontabStderr` (`provider_cron.go`) recognizing both Vixie/cronie (`no crontab for`) and BusyBox/Alpine (`can't open` + `no such file or directory`) while still surfacing `must be suid` and `permission denied` as real errors.
  - Refactored hour-grid indexing around a shared `visitHourGrid` helper (`types.go`) and added bounded `hourSlotSummary` (`first [2]JobItem`, `count int`) used by `ui_week.go` and `ui_day.go`, eliminating per-cell `[]JobItem` slice allocations.
  - Clarified `openPrivateConfigDir` errors (`config_unix.go`) to instruct users to use a private `0700` directory owned by their user, and added Arch Linux (`archlinux` `.pkg.tar.zst`) to `.goreleaser.yaml`.
- **Regression Tests:** Updated `TestHardeningTimeoutWarningCapNilCtxAndDense2000Render` and `BenchmarkDense2000AgendaAndWeek` (`provider_cron_test.go`).

### SEC-24: Workflow Supply-Chain Pinning, CI Release Snapshot Gate, UPG Dir Compatibility & Narrow BusyBox Match (2026-11-28)
- **Risk / Gap:** (1) `.github/workflows/ci.yml` and `.github/workflows/release.yml` used floating major action tags and `"~> v2"` GoReleaser, persisted `GITHUB_TOKEN` credentials in `.git/config` before running tests in `release.yml`, and did not validate `.goreleaser.yaml` or build snapshots in CI; (2) refusing same-primary-group `0770`/`0775` config parent directories broke Debian/Ubuntu UPG `umask 0002` setups and Go 1.25 sandbox `t.TempDir()` runs; (3) `isNoCrontabStderr` matched any `can't open` + `no such file or directory`, which could mask unrelated missing-path errors.
- **Fix:**
  - Pinned all GitHub Actions in `.github/workflows/ci.yml` and `.github/workflows/release.yml` to immutable 40-char commit SHAs (`checkout@v7.0.1`, `setup-go@v7.1.0`, `goreleaser-action@v7.3.0`), pinned GoReleaser to exact `v2.20.3`, set `persist-credentials: false`, enforced `permissions: {}` at top level, split `release.yml` into read-only `verify` (checking `origin/main` ancestry, `gofmt`, 3-OS `go vet`, `-race` tests, zero-emoji, `goreleaser check`) + write-scoped `release`, and added `goreleaser check` + `release --snapshot --clean` + `sha256sum -c checksums.txt` to `ci.yml`.
  - Updated `openPrivateConfigDir` (`config_unix.go`) to strictly refuse foreign-owned, world-writable (`0o002`), and foreign-group-writable directories while allowing same-primary-group `0770`/`0775` directories with a non-fatal load warning (keeping strict `0o022` refusal on config files themselves), and added `privateTempDir` (`0700`) in tests.
  - Narrowed `isNoCrontabStderr` (`provider_cron.go`) to BusyBox's exact `crontab: can't open '<bare-user>': no such file or directory` diagnostic with no path separator.
- **Regression Tests:** Updated `TestHardeningTimeoutWarningCapNilCtxAndDense2000Render`, `TestConfigSaveLoadRoundTripAndSanitization`, `TestBubbleTeaSettingsPersistenceCorruptGuardAndReload`, and `TestConfigUnixPermissionsSymlinkFIFOAndWorldWritableGuards` (`provider_cron_test.go`, `config_test.go`, `config_unix_test.go`).

### SEC-25: Read-Only systemd Timers Provider Hardening (2026-11-28)
- **Risk:** Querying `systemctl` for user/system timers introduces flag/argument injection via crafted unit names in `systemctl show`, unbounded stdout/JSON memory growth, N+1 subprocess storms, false errors on non-systemd distros (Alpine, Void, Gentoo OpenRC, containers, macOS, Windows), DST fold ambiguity, and `hasOccurrenceIn` vs `occurrences` drift.
- **Fix:**
  - Implemented `SystemdProvider` (`provider_systemd.go`) using PATH-based `exec.CommandContext(ctx, "systemctl", ...)` (NixOS-safe, zero `sh -c`), `limitedBuffer` (`2 MiB` stdout / `64 KiB` stderr), streaming `decodeSystemdListTimersJSON` capped at `2000` timers, strict `isValidSystemdUnitName` rejecting leading `-` / slashes / control runes, `"--"` separator before chunked (`200`-unit) `systemctl show` calls, `32`-expression per-timer cap, and `20`-warning cap.
  - Added pure-Go `systemd.time(7)` `OnCalendar` parser with strict AND DOW/DOM semantics, `~` reverse month-end days, explicit earlier-fold DST, zero-allocation `HasOccurrenceInRange` fast path, monotonic `next` fallback, stable `user:<unit>` / `system:<unit>` IDs, and silent auto-skip when systemd is unavailable unless explicitly requested via `--systemd`.
- **Regression Tests:** `TestParseSystemdCalendarExpressionsAndSemantics`, `TestSystemdDSTEarlierFoldAndEquivalenceMatrix` (permanent fast-path equivalence matrix + 0-alloc check), `TestSystemdProviderScopesGracefulSkipSecurityAndBatchShow` (`provider_systemd_test.go`).

### SEC-26: systemd OnCalendar Correctness, Resource Bounds, Combined/Inactive Semantics & Legacy Fallback (2026-11-28)
- **Risk / Gap:** Multi-provider audit of `SEC-25` identified: (1) reverse-day `~` syntax used `*-*-~01` instead of real `systemd.time(7)` `*-*~01` / `*-02~03` and stepped `~07/2` upward instead of toward month-end; (2) shorthands with timezones (`daily UTC`) and hyphenated timezones (`Mon America/Port-au-Prince`) failed or were misparsed as dates; (3) unbounded comma lists and year slices allowed O(terms * days) CPU/allocation spikes and `mergeSystemdOccurrences` could materialize up to 32 * 100k timestamps before capping; (4) fractional seconds and fractional steps (`23.5/3.2`) were silently truncated at `.`; (5) inactive calendar timers (`next: null`) still plotted future occurrences, while combined `OnCalendar` + monotonic timers omitted their monotonic `next` elapse; (6) broad `"dbus"` substring matching and partial-scope auto-mode handling could mask real `AccessDenied` errors, pre-v245 systemd lacked `list-timers --output=json`, >32 `TimersCalendar` entries dropped without warning, 250..255-byte unit names exceeded `maxJobKeyBytes` (256), and `--demo` skipped `--systemd` validation.
- **Fix:**
  - Updated `provider_systemd.go` to match `systemd.time(7)` (verified against `systemd-analyze calendar` on systemd 262): `~` separator replacing `-` before day (`*-*~01`, `02~01`, `~lo..hi[/step]`, downward `~v/step`), shorthands + optional TZ, strict date/time character tokenization protecting hyphenated IANA zones, Mon..Sun weekday range order, 2-digit years and `1970..2199` fixed `[4]uint64` year bitset (O(1) lookup and O(1) sparse year/month jumping), microsecond-exact fractional seconds/steps (`usecStepRange`) with O(1) `hasMatchInMinute`, `512`-byte expression / `64`-term field caps, lockstep O(1)-memory streaming k-way `mergeSystemdOccurrences`, and `cmd.WaitDelay = 2s`.
  - Fixed active/inactive and combined timer semantics: `next: null` (or legacy `ActiveState != "active"`) yields zero occurrences (`(inactive)` label); active `OnCalendar` + `TimersMonotonic` timers merge `nextTime` alongside recurring calendar specs; >32 calendar/monotonic properties emit explicit truncation warnings; `systemdJobID` SHA-256-caps IDs to `<= maxJobKeyBytes` (256).
  - Narrowed `isSystemdUnavailable` (removed bare `"dbus"`, explicitly rejects `access denied`/`permission denied`), surfaced partial-scope real errors as warnings in `auto` mode, added pre-v245 `list-units --type=timer` + `show` fallback when `--output=json` is unsupported, and validated `--systemd` unconditionally in `main.go` before `--demo`.
- **Regression Tests:** Expanded `TestParseSystemdCalendarExpressionsAndSemantics`, `TestSystemdDSTEarlierFoldAndEquivalenceMatrix` (including real `*-*~01..07` and fractional `01:30:23.5/10.5`), and `TestSystemdProviderScopesGracefulSkipSecurityAndBatchShow` (`provider_systemd_test.go`).

### SEC-27: Whole-Codebase Polish — Partial Reload Preservation, Settings Reconciliation & Strict Systemd Parity (2026-11-28)
- **Risk / Gap:** Whole-codebase audit (`copilot`, `codex`) plus external reviews (`Muse`, `Grok`) identified: (1) partial systemd scope failures (or transient unavailability after an initial healthy load) could silently discard last-known jobs for the failed scope because `mergeReloadJobs` only retains on provider-level `Err`; (2) `ProviderLoader` `Name()` panic recovery defaulted the status name to `"provider"` instead of the slot's `lastName`, breaking failed-source job retention; (3) async reloads in Settings clamped `settingsCursor` numerically instead of tracking the selected/edited `JobKey`, saving an alias-only edit pinned the prefilled provider color, and clearing an alias in step 1 still displayed the old alias in step 2; (4) `OnCalendar` accepted bare `*/n` wildcards rejected by `systemd`, armed-but-never-run monotonic timers showed `"inactive"` instead of `"no next run yet"`, unit-name validation allowed characters outside `systemd.unit(5)`, and `--crontab` interaction with systemd auto-discovery was undocumented in `--help`.
- **Fix:**
  - Added mutex-protected per-scope last-known job retention (`lastScopeJobs`, `everSucceeded`) in `SystemdProvider` (`provider_systemd.go`) so transient per-scope failures preserve prior timers with a warning and post-success total unavailability surfaces an error for `mergeReloadJobs`.
  - Updated `loadSingleProviderSafe` (`providers.go`) to initialize `out.name = s.fallbackName(idx)` before invoking `Name()`.
  - Updated `main.go` and `ui_settings.go` to track selected/edited `JobKey` across `providersLoadedMsg`, reconcile untouched `settingsInitialColor` without pinning stale provider colors, delete empty overrides, preview cleared aliases as `<Title> (default)` in step 2, truncate narrow footer prefixes cleanly, and clarify `--crontab` / `--systemd` help text.
  - Tightened `provider_systemd.go` to reject bare `*/n` across all 6 fields, enforce `systemd.unit(5)` `[A-Za-z0-9:._@\-]` (length `1..255`, non-`.`/`..`, no leading `-`) unit names, and distinguish armed-but-never-run timers (`no next run yet` / `no next run`) from stopped (`inactive`) timers.
- **Regression Tests:** Added `TestSystemdPartialScopeReloadArmedLabelAndStrictUnitNames` (`provider_systemd_test.go`) and `TestSettingsReloadCursorTrackingColorReconciliationAndNamePanicFallback` (`ui_test.go`).

### SEC-28: Core/Services Package Split, Declarative JSON JobSpec & Unified Occurrence Engine (2026-11-29)
- **Risk / Gap:** All 18 Go files lived in a single `package main` where `JobItem` mixed UI display fields with four unserializable closure fields (`HasOccurrenceInRange`, `OccurrencesInRange`, `MatchesDay`, `MatchesHour`), Bubble Tea `model` held application service logic (`MergeReloadJobs`, `EffectiveJob`, `FindJobByKey`), `types.go` imported `lipgloss`, and each provider implemented its own occurrence engine. That blocked compiler-enforced core/UI separation, JSON wire serialization for future SSH transport / GUI / MCP clients, and centralized schedule validation.
- **Fix:**
  - **Step A (Package Split):** Separated `internal/core` (zero Charmbracelet dependencies or test imports, verified via `go list`) from `internal/tui` (`ViewState` + Bubble Tea `Model` wrapping `core.AppState`) and a thin root `main.go`. Updated CI/release zero-emoji checks to walk `**/*.go` and `**/*.md`.
  - **Step B & C (`JobSpec` Data + Single Engine):** Replaced `JobItem` closures with pure JSON-serializable `core.JobSpec` (`SchemaVersion == 1`, zero function fields verified via reflection) and `core.Schedule` (`none`, `cron`, `calendar`, `once`) backed by one unified occurrence engine (`internal/core/schedule.go`) handling Vixie cron OR/AND, `systemd.time(7)` `OnCalendar`, microsecond fractional steps, reverse `~` month-end days, earlier-fold DST, O(1) sparse year/month jumps, and bounded lockstep k-way merging. Unified all adapters onto `JobProvider.ListJobs(ctx) (ProviderResult, error)` with `SkippedCount` + `Warnings`, and added strict `UnmarshalJSON` validation of `schema_version`, schedule kind, expression limits (`512` bytes / `64` field elements / `32` calendar specs / `64` instants), and syntax.
- **Regression Tests:** Added `TestJobSpecJSONRoundTripAndValidation` (reflection zero-func check, full cron+systemd JSON round-trip, and hostile JSON rejection) and `TestSingleEngineCronTrapsAndSystemd26Parity` (`internal/core/schedule_test.go`), plus verified 0-byte diff against pre-refactor golden multi-TZ cron+systemd timeline baseline.

### SEC-29: Core Refactor Finishing Pass — Calendar TZ Precedence, Strict JSON Contract & Provider Namespace Isolation (2026-11-29)
- **Risk / Gap:** Independent read-only audit of `SEC-28` (`codex`, `copilot`) identified four real issues in the new `internal/core` boundary: (1) timezone-less `OnCalendar` rules defaulted `rule.loc` to `time.Local` during parsing, silently ignoring `Schedule.TimeZone` and `JobSpec.TimeZone` on JSON-decoded or remote calendar schedules (and mixed explicit-TZ + local multi-line timers could propagate the first TZ onto local rules); (2) `maxSearchDays` (`3660` days / ~10 years) silently truncated multi-decade queries well below `MaxOccurrencesPerQuery`; (3) `JobSpec.MarshalJSON` / `Schedule.MarshalJSON` could emit payloads their own `UnmarshalJSON` rejected (e.g. non-zero unsupported `SchemaVersion`, malformed raw struct literals), `UnmarshalJSON` lacked an overall payload size limit, unknown-field rejection, trailing-data checks, required identity/schedule checks, and metadata length caps, and raw `ScheduleOnce` literals returned unsorted/duplicate instants; (4) duplicate provider `Name()` values in `ProviderLoader` could collide in `MergeReloadJobs` stale-job retention.
- **Fix:**
  - Updated `internal/core/schedule.go` and `internal/core/provider_systemd.go` so timezone-less `OnCalendar` rules keep `rule.loc = nil`, enforcing explicit precedence `per-expression OnCalendar TZ > Schedule.TimeZone > JobSpec.TimeZone > time.Local`, caching compiled `Schedule.loc` for 0-alloc hot-path queries, and populating `Schedule.TimeZone` via `sharedCalendarTZ` only when all rules share one explicit zone.
  - Raised and exported `MaxSearchDays = 36600` (100 years of evaluated civil days per calendar rule; sparse years/months still jump in O(1)) and documented the bound on `HasOccurrenceInRange` / `OccurrencesInRange`.
  - Tightened `JobSpec` and `Schedule` JSON contracts (`internal/core/types.go`, `internal/core/schedule.go`): `Schedule.Validate()` + `validateJobSpecFields` run on both `MarshalJSON` and `UnmarshalJSON`, enforcing `64 KiB` wire size caps on both marshaled output (preventing `\u0000` escape blowup) and unmarshaled input, `DisallowUnknownFields()`, trailing-EOF checks, `SchemaVersion == 1`, non-null explicit `"schedule"`, required `ID`/`Source`/`Title`/`kind`, bounded metadata strings, and sorted/deduplicated `ScheduleOnce` queries even for raw literals.
  - Updated `ProviderLoader.Load` (`internal/core/providers.go`) with deterministic collision-free namespace disambiguation (`name`, `name#2`, ...) UTF-8 bounded to `<= maxJobKeyBytes` (256 bytes) so duplicate or oversized provider names cannot poison `MergeReloadJobs` or violate config/JSON limits.
- **Regression Tests:** Added `TestCalendarTimezonePrecedenceAndMixedRules`, `TestMultiDecadeOccurrenceQueryAndImpossibleBound`, `TestStrictJSONContractAndRawScheduleOnce`, and `TestProviderLoaderDisambiguatesDuplicateNames` (`internal/core/schedule_test.go`).

### SEC-30: Local Multi-Provider Audit Fixes — Provider Wire Bounds, Strict TimeZone Validation & Non-Negative Duration (2026-11-29)
- **Risk / Gap:** Independent read-only local audits (`codex`, `copilot`) of `60498f5` identified three wire-contract gaps: (1) `CronProvider` could place an up-to-1 MiB shell command in `JobSpec.Title` or an oversized path in `RawSourceRef`, and `ProviderLoader` did not bound metadata fields, allowing built-in provider outputs to exceed `validateJobSpecFields` (`1024`-byte caps) and fail `MarshalJSON`; (2) `NewCronSchedule`, `Schedule.Validate`, and `JobSpec` JSON silently accepted invalid non-empty `TimeZone` names and fell back to local time; (3) `JobSpec` JSON accepted negative `Duration` values.
- **Fix:**
  - Centralized `JobSpec` wire metadata byte caps in `internal/core/types.go` and applied UTF-8-safe bounding in `parseCrontabFull` (after content-hash ID computation so existing IDs never drift), `buildSystemdJobSpec`, and `ProviderLoader.Load` so every built-in provider output is guaranteed to marshal and unmarshal cleanly.
  - Added strict `validateTimeZone` in `internal/core/schedule.go` and enforced it in `parseCronRule`, `Schedule.Validate`, and `validateJobSpecFields` (while keeping `provider_cron.go`'s non-fatal `CRON_TZ` warning + local fallback for raw user crontabs).
  - Rejected negative `Duration` values in `validateJobSpecFields` (both `MarshalJSON` and `UnmarshalJSON`) and clamped negative durations to `0` in `ProviderLoader.Load`.
- **Regression Tests:** Expanded `TestStrictJSONContractAndRawScheduleOnce` (`internal/core/schedule_test.go`) to cover >4 KiB crontab commands/paths, invalid timezones across `NewCronSchedule`/`Schedule`/`JobSpec`, and negative durations.

### SEC-31: Read-Only SSH Transport & Headless `--dump` Protocol Hardening (2026-11-29)
- **Risk / Gap:** Extending Crolendar to query remote Linux hosts and containers over SSH introduces host-key downgrade risks (`TR-1`), SSH flag/command injection (`TR-2`), slow-host stalls and unbounded stdout DoS (`TR-3`), partial-failure data loss (`TR-4`), remote schema/version skew (`TR-5`), cross-host `JobKey` collisions (`TR-6`), timezone drift when remote jobs lack explicit `CRON_TZ`/`OnCalendar` TZ (`TR-7`), interactive auth prompts corrupting the TUI (`TR-8`), and concurrent loader races (`TR-9`).
- **Fix:**
  - Added headless `crolendar --dump` (`internal/core/dump.go`, `main.go`) outputting a versioned `DumpEnvelope` (`SchemaVersion == 1`) with concrete `HostTimeZone` detected via `DetectLocalTimeZone()`, stamping remote host timezone onto timezone-less jobs under Decision B (`TR-7`), and rejecting `--dump` + `--ssh` recursion.
  - Added `DecodeDumpEnvelope` enforcing a `4 MiB` hard stdout cap, `4000`-job / `64`-status caps, `rejectDuplicateJSONKeys`, `DisallowUnknownFields`, trailing-EOF check, strict `SchemaVersion == 1`, concrete IANA timezone validation (rejecting `"Local"`), and non-null `jobs` array (`TR-3`, `TR-5`, `TR-7`).
  - Implemented per-host read-only `SSHProvider` (`internal/core/provider_ssh.go`) using strict `ValidateSSHHost` (ASCII `[A-Za-z0-9._@:\-\[\]]`, no leading `-`, max 200 bytes) and fixed `BuildSSHArgs` (`StrictHostKeyChecking=yes`, `BatchMode=yes`, `ConnectTimeout=4`, `ServerAliveInterval=3`, `ClearAllForwardings=yes`, `ForwardAgent=no`, `ForwardX11=no`, `RequestTTY=no`, `-T`, `-n`, `--`, `<host>`, `"crolendar --dump"`), rejecting truncated >4 MiB output outright, classifying host-key/auth/missing-binary/unreachable errors cleanly, and namespacing jobs as `Source="ssh:<host>"` + `ID="<remoteSource>:<remoteID>"` (`<= 256` bytes) (`TR-1`..`TR-9`).
  - Moved `DemoJobs()` into `internal/core/demo.go` so headless `--demo --dump` and non-TUI clients need zero TUI imports.
- **Regression Tests:** Added `TestSSHTransportTR1HostKeyVerificationStrict` through `TestSSHTransportTR9ConcurrentPerHostIsolation` and `TestRunDumpDemoRoundTrip` (`internal/core/provider_ssh_test.go`), plus live OpenSSH `sshd` equivalence and failure drills (wrong host key, bad auth, dead host).

### SEC-32: Step 2.5 Local Multi-Provider Audit Fixes — Case-Folded Duplicate Keys, `CRON_TZ=Local`, Winter GMT Inference & Aggregate Job Cap (2026-11-29)
- **Risk / Gap:** Independent read-only local audits (`codex`, `copilot`) of `011c002` identified four real edge cases: (1) `CRON_TZ=Local` (or `OnCalendar ... Local`) on a remote host left literal `"Local"` in `JobSpec.TimeZone` / `Schedule.TimeZone`, causing `DecodeDumpEnvelope` to reject that host's entire dump; (2) `rejectDuplicateJSONKeys` only checked exact-case keys while Go's `encoding/json` matches struct tags case-insensitively, allowing `"schema_version": 999, "Schema_Version": 1` smuggling; (3) `DetectLocalTimeZone` inferred `"UTC"` solely from current offset `0`, which could mis-stamp a winter `Europe/London` host (GMT, offset `0` in winter, BST in summer) when `/etc/localtime` is a copied file; (4) up to 32 SSH hosts x 4,000 jobs could load 128,000 aggregate jobs without a global cap, stalling synchronous Week grid rendering.
- **Fix:**
  - Normalized `"Local"` -> `validHostTZ` on `JobSpec.TimeZone` and `Schedule.TimeZone` in `BuildDumpEnvelope` (`internal/core/dump.go`), and treated literal `Local` in `parseSystemdCalendarRule` (`internal/core/schedule.go`) as host-local (`rule.loc = nil`).
  - Updated `checkJSONValueUniqueKeys` (`internal/core/dump.go`) to reject case-folded duplicate keys (`strings.ToLower(key)`).
  - Hardened `DetectLocalTimeZone` (`internal/core/dump.go`) to infer `"UTC"` only when both January and July offsets are `0` with zone name `"UTC"`.
  - Added `maxTotalLoadedJobs = 10000` aggregate cap with warning in `ProviderLoader.Load` (`internal/core/providers.go`).
- **Regression Tests:** Expanded `TestSSHTransportTR5SchemaSkewAndMalformedDumpRejected` (case-folded duplicate keys), `TestSSHTransportTR7RemoteTimezonePreservedUnderDecisionB` (`CRON_TZ=Local` round-trip), and added `TestProviderLoaderAggregateTotalJobCap` (`internal/core/provider_ssh_test.go`).

### SEC-33: Step 2.6 In-UI SSH Host Management & Config Schema v1 -> v2 Hardening (2026-11-30)
- **Risk / Gap:** Persisting SSH hosts in XDG `config.json` introduces config-borne SSH injection (`HM-3`), schema migration data loss (`HM-1`), corrupt-`hosts` clobbering of existing overrides (`HM-2`), override loss on host removal (`HM-4`), UI hangs during connection testing (`HM-5`), duplicate host providers across config + `--ssh` flags (`HM-6`), and recursive SSH risk if `--dump` loaded configured hosts.
- **Fix:**
  - Upgraded XDG config schema v1 -> v2 (`internal/core/config.go`) storing ONLY validated SSH `target` + sanitized display `label` (never credentials, key paths, ports, or jump-host settings), loading v1 files seamlessly with empty hosts, upgrading on save without dropping overrides (`HM-1`), and setting `HostsCorrupt = true` on malformed `hosts` so overrides still load while disk writes pause to prevent clobbering (`HM-2`).
  - Validated every config-loaded and saved host target through `ValidateSSHHost` (`HM-3`), deduplicated persisted + ephemeral `--ssh` hosts via `MergedSSHHosts` (`HM-6`), preserved per-job overrides on `RemoveConfigHost` (`HM-4`), and kept `--dump` strictly local-only (never reading `ConfigHosts`).
  - Added bounded async `TestSSHHost` (`5s` timeout, `4 MiB` stdout cap, classified `ok`/`host-key`/`auth-failed`/`no-crolendar`/`unreachable`/`timeout`/`bad-output` outcomes — `HM-5`) and the dedicated `Hosts` view (`6`, `internal/tui/ui_hosts.go`) supporting add (even when live test fails), relabel, live test, and remove with atomic v2 persistence.
- **Regression Tests:** Added `TestConfigV2HostsMigrationCorruptGuardAndHM1ToHM6` (`internal/core/config_test.go`) and `TestBubbleTeaHostsAddRelabelRemovePersistAndFailedTestSave` (`internal/tui/tui_integration_test.go`).

### SEC-34: Step 2.6 Local Audit Fixes — Non-Clobber Guard on Rejected Config Hosts & 44x14 Add Confirmation Layout (2026-12-02)
- **Risk / Gap:** Independent read-only local audits (`codex`, `copilot`) of `ac9977c` identified two gaps: (1) a config file with valid JSON but an invalid/rejected SSH target warned and skipped the entry without setting `ConfigLoadFailed`, allowing a subsequent Settings or Hosts save to rewrite the file and silently delete the hand-edited entry (`HM-2`); (2) at the minimum `44x14` terminal size, the Hosts Add step-3 confirmation card could clip the live connection test status and `[Enter] Save` hint.
- **Fix:**
  - Added `ConfigData.HostsRejected` (`internal/core/config.go`) and updated `AppState.AttachConfigStore` (`internal/core/app_state.go`) to set `ConfigLoadFailed = true` whenever any host entry was rejected during load, preserving valid hosts/overrides in memory while pausing disk writes until the user fixes the config file.
  - Added compact layout budgeting (`bodyHeight < 18`) in `renderHostsView` (`internal/tui/ui_hosts.go`) so `Target`, live `Status`, and `[Enter] Save` remain visible without clipping at `44x14`.
- **Regression Tests:** Expanded `TestConfigV2HostsMigrationCorruptGuardAndHM1ToHM6` (`internal/core/config_test.go`) and `TestBubbleTeaHostsAddRelabelRemovePersistAndFailedTestSave` (`internal/tui/tui_integration_test.go`).

### SEC-35: Step 3 Read-Only Journald Run History Enrichment & Secret/Match Hardening (2026-12-02)
- **Risk / Gap:** Reading execution history from `systemd-journald` introduces unbounded scan DoS (`J-6`), misattributed cron runs across ambiguous/truncated/foreign-user commands (`J-3`), invented durations on incomplete runs (`J-5`), misclassified outcomes from program output or missing exit signals (`J-7`), secret leakage from journal `MESSAGE` / `CMDOUT` payloads (`J-8`), false errors on non-systemd machines/containers (`J-1`), timezone reinterpretation drift (`J-4`), and partial scope failure blanking healthy history (`J-9`).
- **Fix:**
  - Added secret-free `RunRecord` (`Start`, optional `End`/`Duration`/`HasDuration`, `Outcome`), `HistorySummary` (`Availability`, `CoveredSources`, `UnattributedRuns`, `Truncated`, `WindowDays`, `Warnings`), and `HistoryEnricher` (`internal/core/history.go`), validated strictly in `JobSpec` and `DumpEnvelope` JSON codecs (rejecting incomplete runs with `HasDuration == true`, enforcing `MaxRunRecordsPerJob = 10` and `MaxDurationLookback = 31d`).
  - Implemented `JournalHistoryProvider` (`internal/core/provider_journal.go`) invoking `journalctl` via fixed non-interpolated argv (`--no-pager`, `--output=json`, `--output-fields=...`, `--since=-31d`, `-n 2000`, `4 MiB` hard stdout cap, `WaitDelay = 2s`), matching systemd units strictly by `(scope, TargetUnit)` via `INVOCATION_ID` + `_BOOT_ID` monotonic duration, matching cron (`cronie`/Vixie + `anacron`) ONLY on unique exact current-user commands (counting ambiguous/truncated/foreign runs in `UnattributedRuns`), discarding all raw log bodies/command output (`J-8`), reporting quiet `HistoryUnavailable` when absent (`J-1`), isolating scope failures with last-known retention (`J-9`), and feeding only completed positive run durations into D-1 duration-overlap (`J-5`).
  - Wired `JournalHistoryProvider` into `ProviderLoader`, `AppState.RebuildProviders`, and `RunDump` so remote `--dump` transports journal history automatically without breaking hosts lacking journald, and surfaced failures in Month/Agenda views plus distinct unavailable vs. no-runs-recorded states in Job Inspector (`i`) and Hosts (`5`).
- **Regression Tests:** Added `TestJournalJ1UnavailableQuietState` through `TestJournalTransportRidesFree` (`internal/core/provider_journal_test.go`) and `TestJournalHistoryMonthFailuresAndInspectorStates` (`internal/tui/ui_test.go`).

### SEC-36: Step 3 Local Audit Fixes — Oversized Line Recovery, Truncation/Unit-Cap Reporting, Per-Batch Retention, Strict Result Classification & Partial Coverage UX (2026-12-02)
- **Risk / Gap:** Independent read-only local audits (`codex`, `copilot`) of `d6473cf` identified five edge cases: (1) `parseJournalJSONLines` used `bufio.Scanner` with a `512 KiB` token limit and ignored `scanner.Err()`, allowing a single oversized JSON line to silently truncate the rest of the stream without setting `Truncated`/`Partial`; (2) systemd unit cap (`>200`/scope) and per-job run cap (`>10`/job) dropped entries silently without setting `HistorySummary.Truncated` or warnings (`J-6`); (3) per-scope systemd retention ran only when every batch failed, dropping cached runs for a failed batch when another batch in the same scope succeeded (`J-9`); (4) `UNIT_RESULT` and `JOB_RESULT` classified non-failure/skipped states (`exec-condition`, `skipped`, `canceled`, unrecognized future values) as failures (`J-7`), and unused `_SYSTEMD_UNIT`/`_SYSTEMD_USER_UNIT` fields were fetched unnecessarily; (5) `formatHistorySummaryLine` omitted `partial` status and warnings, and Job Inspector rendered `"No runs recorded"` even for a source not covered under partial coverage.
- **Fix:**
  - Replaced `bufio.Scanner` in `parseJournalJSONLines` (`internal/core/provider_journal.go`) with zero-copy line splitting that skips any single line `>512 KiB` without aborting subsequent records and propagates `skippedOversizedLines` into `Truncated` + `HistoryPartial` + warning.
  - Tracked `omittedUnits` (`>200`/scope) and `perJobDropped` (`>10`/job) so all truncation paths set `HistorySummary.Truncated = true`, `HistoryPartial`, and explicit sanitized warnings; removed unused `_SYSTEMD_UNIT`/`_SYSTEMD_USER_UNIT` from `--output-fields` and `journalEvent`.
  - Replaced whole-scope retention with per-batch `applyRetainedBatchRuns` (`J-9`) so partial-batch systemd failures retain last-known runs for the failed batch while healthy batches update normally.
  - Tightened `buildSystemdUnitRuns` and `classifySystemdEvent` (`J-7`) to ignore `exec-condition`/`skipped`, match explicit systemd failure `UNIT_RESULT`/`JOB_RESULT` enums only, and classify `canceled`/unrecognized values as `RunOutcomeUnknown`.
  - Updated `formatHistorySummaryLine` and `renderInspectorOverlay` (`internal/tui/ui_overlays.go`) to display `partial (...)` + sanitized warning summary and check `sourceHistoryCovered(job, hist)` so uncovered sources render `"No run history available (partial journald coverage)"` instead of `"No runs recorded"`.
- **Regression Tests:** Added `TestJournalHardeningSEC36_OversizedLineUnitCapPerJobCapBatchRetentionAndStrictResults` (`internal/core/provider_journal_test.go`) and expanded `TestJournalHistoryMonthFailuresAndInspectorStates` (`internal/tui/ui_test.go`).

### SEC-37: Step 3 Re-Audit Hardening — Per-Job History Coverage, Stale Cache Invalidation, Raw Line Cap & `JOB_RESULT=exec-condition` (2026-12-02)
- **Risk / Gap:** Second-pass local read-only audits (`codex`, `copilot`) of `dfd0697` identified four residual edge cases: (1) systemd coverage was tracked only at the coarse `"systemd"` source level, so a job from a failed user scope, failed batch, or omitted >200-unit cap could still display `"No runs recorded"` in Job Inspector when another systemd batch succeeded; (2) `JournalHistoryProvider.lastHistory` updated only jobs with returned runs, so a clean non-truncated empty query (after old runs aged past 31d) failed to evict stale cache entries, allowing a later transient failure to resurrect expired runs; (3) `parseJournalJSONLines` checked the `512 KiB` line limit after `bytes.TrimSpace`, allowing whitespace-padded lines over `512 KiB` to bypass truncation reporting; (4) `JOB_RESULT=exec-condition` was not ignored alongside `UNIT_RESULT=exec-condition`.
- **Fix:**
  - Added optional `HistoryNotCovered bool` (`json:"history_not_covered,omitempty"`) to `JobSpec` (`internal/core/types.go`), set per-job by `JournalHistoryProvider.EnrichJobs` (`internal/core/provider_journal.go`) for failed/unavailable batches, omitted units, or invalid targets, preserved across `--dump` JSON transport, and checked first in `sourceHistoryCovered` (`internal/tui/ui_overlays.go`).
  - Tracked cleanly queried (non-error, non-truncated) jobs in `JournalHistoryProvider.EnrichJobs` and evicted stale `p.lastHistory[key]` entries whenever a clean query confirmed zero runs.
  - Enforced `len(rawLine) > maxJournalLineBytes` before `bytes.TrimSpace` in `parseJournalJSONLines` and ignored `JOB_RESULT=exec-condition` in `buildSystemdUnitRuns`.
- **Regression Tests:** Added `TestJournalHardeningSEC37_PerJobCoverageCacheInvalidationRawLineCapAndJobExecCondition` (`internal/core/provider_journal_test.go`) and expanded `TestJournalHistoryMonthFailuresAndInspectorStates` (`internal/tui/ui_test.go`) for partial coverage within `systemd`.

### SEC-38: Step 4 Read-Only Kubernetes CronJobs Provider, Strict `batch/v1` Decoding, `jobTemplate` Secret Discard & `U-2` SourceKind Formalization (2026-12-02)
- **Risk / Gap:** Reading scheduled jobs from a Kubernetes API server introduces schedule parsing drift (`K-1`), controller-vs-viewer timezone misinterpretation (`K-2`), suspended CronJobs falsely shown as upcoming (`K-3`), `concurrencyPolicy` / `startingDeadlineSeconds` silently ignored (`K-4`), Job run history misattributed by name prefix instead of `ownerReference.UID` (`K-5`), GC-pruned Job history confused with "never ran" (`K-6`), single-namespace `403 Forbidden` RBAC blanking the entire cluster (`K-7`), unbounded pagination / slow API servers stalling reloads (`K-8`), cross-namespace/cross-cluster `JobKey` collisions (`K-9`), API/schema version skew (`K-10`), and pod spec secrets/env/command/args leaking into TUI or `--dump` (`K-11`).
- **Fix:**
  - Formalized typed `SourceKind` (`SourceKindLocal`, `SourceKindHost`, `SourceKindCluster`, `ClassifySourceKind`) across `internal/core/types.go`, `providers.go`, `dump.go`, and `internal/tui` (`U-2`, DECIDED 2026-12-02: one cluster = one sidebar entry, namespaces filtered inside via `n`/`N`/`0`).
  - Added read-only `K8sProvider` (`internal/core/provider_k8s.go`) using `k8s.io/client-go` (`v0.35.11`) with non-interactive kubeconfig loading (`--kube-context`, `--kubeconfig`, or validated `config.json` `kube_context` with non-clobber corrupt/rejected guards), quiet unavailable state when no kubeconfig exists, bounded streaming HTTP reads (`8 MiB`/page), paginated `Limit=200` / max-10-page / 200-namespace / 2000-CronJob caps, and soft-deadline partial degradation (`K-8`).
  - Enforced strict per-object `batch/v1` decoding via `k8s.io/apimachinery/pkg/runtime/serializer/json` (`Strict: true`) so version/field skew warns and skips only the affected object (`K-10`), immediately discarding `Spec.JobTemplate` (pod specs, containers, command/args, env, secret refs — `K-11`).
  - Wired `K-1`..`K-7` and `K-9`: audited `NewCronSchedule` (`B-1`/`B-2`/`B-4`), `spec.timeZone` vs. controller UTC (unknown TZ warns without guessing UTC), `Suspended` blocking calendar occurrences & `NextRun` (validated in `MarshalJSON`/`UnmarshalJSON`), `ConcurrencyPolicy` + `StartingDeadlineSeconds` surfaced with `IsOccurrenceDeadlineAffected` and Inspector/Agenda markers, strict `ownerReference.UID` matching with per-namespace `UnattributedByNamespace` stray counts, `HistoryPruned` + `LastScheduleTime`/`LastSuccessfulTime` distinction, and per-namespace `403 Forbidden` isolation + cluster-wide namespace-list `403` fallback to context namespace.
- **Regression Tests:** Added `internal/core/provider_k8s_test.go` (`K-1`..`K-11`, real `httptest.NewServer` `client-go` fixture, `403` RBAC, pagination/timeout degradation, version skew, `--dump` with/without kubeconfig, `config.json` `kube_context`) and `TestK8sClusterSidebarTaxonomyNamespaceFilterSuspendedPolicyAndPrunedHistory` (`internal/tui/ui_test.go`).

### SEC-39: Step 4 Local Audit Fixes — Dump K-2 Timezone Preservation, Overflow-Safe Deadline Marking, Incomplete Job-List Coverage & Cluster-Only Namespace Cycling (2026-12-02)
- **Risk / Gap:** Independent read-only local audits (`codex`, `copilot`) of `3fb5ad1` identified five edge cases: (1) `BuildDumpEnvelope`/`DecodeDumpEnvelope` stamped `HostTimeZone` onto any empty-`TimeZone` job, overwriting a Kubernetes CronJob's unknown/invalid `spec.timeZone` (`K-2`), and Job Inspector displayed `"Local (...)"` for it; (2) `IsOccurrenceDeadlineAffected` multiplied `startingDeadlineSeconds` by `time.Second` without overflow protection for large `int64` values, and Agenda tagged every deadline-constrained job identically without calling `IsOccurrenceDeadlineAffected` (`K-4`); (3) truncated or strictly-skipped `batch/v1` `Job` list entries did not set `HistoryNotCovered = true` or `HistoryPartial`, allowing incomplete history to be labeled `"History pruned"` (`K-6`/`K-10`); (4) `clusterNamespaces()` collected `Namespace` from non-cluster (`ssh:*`) jobs instead of restricting `n`/`N` cycling to `SourceKindCluster` (`U-2`).
- **Fix:**
  - Updated `BuildDumpEnvelope` and `DecodeDumpEnvelope` (`internal/core/dump.go`) to never overwrite empty `TimeZone` on `SourceKindCluster` or `ScheduleNone` jobs, and updated `renderInspectorOverlay` (`internal/tui/ui_overlays.go`) to display `"Invalid / unknown (schedule omitted)"`.
  - Made `JobSpec.IsOccurrenceDeadlineAffected` (`internal/core/types.go`) overflow-safe across full `int64` range, added `JobSpec.HasDeadlineAffectedOccurrenceOnDay`, and wired `[sched:deadline]` vs `[sched]` in `renderAgendaView` (`internal/tui/ui_agenda.go`).
  - Updated `K8sProvider.loadNamespace` (`internal/core/provider_k8s.go`) to mark `HistoryNotCovered = true` and `HistoryPartial` whenever `Job` listing was truncated (`jTrunc`) or strictly skipped any skewed object (`jSkipped > 0`).
  - Restricted `clusterNamespaces()` (`internal/tui/ui_overlays.go`) strictly to `SourceKindCluster`.
- **Regression Tests:** Added `TestK8sHardeningSEC39_DumpInvalidTZOverflowDeadlineIncompleteJobHistory` (`internal/core/provider_k8s_test.go`) and expanded `TestK8sClusterSidebarTaxonomyNamespaceFilterSuspendedPolicyAndPrunedHistory` (`internal/tui/ui_test.go`).

### SEC-40: Step 4 Second-Pass Audit Hardening — Exact `uint64` Deadline Elapsed Math & Zero-CronJob Namespace Skipped-Job Partial Status (2026-12-02)
- **Risk / Gap:** Second-pass local read-only audits (`codex`, `copilot`) of `e3c60c9` identified two edge cases: (1) `IsOccurrenceDeadlineAffected` fell back to signed `refTime.Unix() - occ.Unix()`, which can overflow `int64` when comparing extreme `time.Time` values spanning more than `math.MaxInt64` seconds; (2) `K8sProvider.loadNamespace` did not mark `res.partialErr = true` when a `Job` failed strict decoding (`jSkipped > 0`) or failed in a namespace containing zero CronJobs, allowing aggregate status to report `HistoryAvailable`.
- **Fix:**
  - Rewrote `JobSpec.IsOccurrenceDeadlineAffected` (`internal/core/types.go`) to compare wall-clock seconds/nanoseconds directly (eliminating monotonic-vs-wall-clock underflow on backward wall steps) and compute elapsed time using exact unsigned `uint64` arithmetic across the full `time.Time` range.
  - Updated the zero-CronJob branch of `K8sProvider.loadNamespace` (`internal/core/provider_k8s.go`) to set `res.partialErr = true` / `res.timedOut = true` on skipped or failed `Job` listings, and enforced per-namespace `maxCJs` capping inside `listK8sCronJobsInNS`.
- **Regression Tests:** Expanded `TestK8sHardeningSEC39_DumpInvalidTZOverflowDeadlineIncompleteJobHistory` (`internal/core/provider_k8s_test.go`) with extreme `time.Unix(-1<<62, 0)` vs `time.Unix(1<<62, 500)` deadline assertions and a zero-CronJob skipped-Job namespace fixture.

### SEC-41: Step 5 Own-Jobs XDG Store & Read-Only Stdio MCP Server (`M-1`..`M-9`) (2026-12-02)
- **Risk / Gap:** Introducing Crolendar-native jobs and an agent-facing MCP server introduces write-creep risks (`M-1`), prompt injection via attacker-shaped job titles/commands (`M-2`), unbounded query DoS (`M-3`), slow/dead remote sources hanging agent tool calls (`M-4`), occurrence engine divergence (`M-5`), corrupt own-jobs store breaking or clobbering state (`M-6`), cross-source identity collisions (`M-7`), stdout protocol framing corruption (`M-8`), and schema skew (`M-9`).
- **Fix:**
  - Added dedicated XDG own-jobs store and `OwnJobsProvider` (`internal/core/provider_own.go`, `$XDG_CONFIG_HOME/crolendar/jobs.json`) reusing `openConfigFileReadOnly` (held-dirFD `O_NOFOLLOW|O_NONBLOCK`, symlink/FIFO/world-writable refusal, `4 MiB` / `2000`-job caps) and `writeConfigFileAtomic` (`0600`), normalizing `Source = "crolendar"` / `Owner = "crolendar"` (`M-7`), stripping stale imported history, validating per entry (`HM-2`), ignoring unknown fields from newer versions (`M-9`), and degrading corrupt files to empty + warning without ever clobbering disk (`M-6`).
  - Added standalone read-only client package `internal/mcp` (`server.go`, zero TUI imports; zero MCP imports in `internal/core`) using pinned official `github.com/modelcontextprotocol/go-sdk v1.9.0` over stdio (`crolendar mcp --config ... --jobs ...`, stderr-only diagnostics `M-8`, strictly config-scoped with no widened flag extras).
  - Registered four strictly read-only annotated tools (`list_sources`, `list_jobs`, `next_runs`, `get_run_history`) returning versioned (`schema_version == 1`) structured JSON with defense-in-depth `SanitizeText` + byte caps and zero free-text instructional prose (`M-2`), bounded defaults & hard caps (`M-3`), bounded `6s` call timeout + TR-4 partial retention (`M-4`), core `JobSpec.OccurrencesInRange` only (`M-5`), and zero reachable save/write functions (`M-1`).
- **Regression Tests:** Added `internal/core/provider_own_test.go`, `internal/mcp/server_test.go` (static AST no-write proof, live SHA-256 hash proof across full stdio session, `M-1`..`M-9`, dump equivalence, prompt-injection sanitization probe), and `TestOwnJobsRenderInTUIAgendaSidebarAndInspector` (`internal/tui/ui_test.go`).

### SEC-42: Step 5 Local Audit Fixes — Concurrent MCP Singleflight Coalescing, All-Control-Char Title Marshal Guard, Bounded Streaming `NextNOccurrences` & `SaveOwnJobs` Parity (2026-12-02)
- **Risk / Gap:** Independent read-only local audits (`codex`, `copilot`, `opencode`) of `c3705ba` identified four issues: (1) concurrent MCP tool calls (e.g. parallel `list_sources` + `list_jobs`) collided on `ProviderLoader`'s per-slot `busy` flag, returning spurious `"previous load still running"` partial errors and empty cold-start results; (2) a hostile job whose `Title` contained only ANSI/control/BiDi characters sanitized to `""`, causing `core.JobSpec.MarshalJSON` to fail the entire `list_jobs` RPC call (`M-2` DoS); (3) `handleNextRuns` computed up to `100,000` occurrences per job before slicing to `count` (`<=200`) and did not check the per-call deadline inside the occurrence loop (`M-3`/`M-4`); (4) `SaveOwnJobs` did not reject whitespace-only IDs/titles that `LoadOwnJobs` trims and skips.
- **Fix:**
  - Added singleflight load coalescing (`snapshotCall`) to `Server.loadSnapshot` (`internal/mcp/server.go`) so concurrent MCP tool calls share one bounded in-flight `ProviderLoader.Load` while honoring individual caller cancellations.
  - Updated `sanitizeJobSpecForMCP` (`internal/mcp/server.go`) to replace empty-after-sanitization `Title` with `"(sanitized)"` and safely skip entries with empty sanitized `Source`/`ID` rather than failing RPC marshaling.
  - Added streaming `Schedule.NextNOccurrences` (`internal/core/schedule.go`) and `JobSpec.NextNOccurrences` (`internal/core/types.go`), wired `handleNextRuns` (`internal/mcp/server.go`) to stop after `count+1` occurrences per job, tighten `effectiveUntil` dynamically, and honor `callCtx.Err()` inside the loop.
  - Enforced `validateJobKeyComponent(strings.TrimSpace(j.ID))` and non-empty trimmed `Title` in `SaveOwnJobs` (`internal/core/provider_own.go`).
- **Regression Tests:** Added `TestMCPHardeningSEC42_ConcurrentCoalescingSanitizedEmptyTitleAndBoundedNextRuns` (`internal/mcp/server_test.go`) and whitespace-ID/title rejection assertions in `internal/core/provider_own_test.go`.

### SEC-43: Step 5 Confirmation Audit Fixes — Symmetric Own-Job Sanitization, MCP Key-Collision & Partial Honesty, and `NextNOccurrences` Max-Cap Truncation (2026-12-02)
- **Risk / Gap:** Second-pass local read-only audits (`codex`, `copilot`) of `a7ec275` found four subtle edge cases: (1) `SaveOwnJobs` did not sanitize `Title` before checking emptiness, letting control-only titles save and fail on `LoadOwnJobs`; (2) `LoadOwnJobs`/`SaveOwnJobs` preserved repeated internal spaces in `ID` while `sanitizeJobSpecForMCP` collapsed whitespace via `SanitizeText`, allowing distinct IDs (`"night shift"` vs `"night  shift"`) to collide into indistinguishable MCP `(Source, ID)` rows; (3) `Server.executeLoad` skipped jobs with empty sanitized `Source`/`ID` without setting `snapshot.partial = true`; (4) `Schedule.NextNOccurrences` clamped `probeLimit` to `MaxOccurrencesPerQuery`, causing `truncated=false` when `limit == MaxOccurrencesPerQuery` and more occurrences existed.
- **Fix:**
  - Normalized `ID` via `SanitizeText` after `validateJobKeyComponent` and sanitized `Title`/metadata fields symmetrically in both `SaveOwnJobs` and `decodeSingleOwnJob` (`internal/core/provider_own.go`).
  - Updated `Server.executeLoad` and `Server.cachedFallbackSnapshot` (`internal/mcp/server.go`) to deduplicate colliding sanitized `(Source, ID)` keys and mark `partial = true` whenever any job is omitted due to empty or colliding sanitized identity.
  - Allowed internal `occurrencesLimit` / `mergeRuleOccurrencesLimit` (`internal/core/schedule.go`) to probe up to `MaxOccurrencesPerQuery + 1` so `NextNOccurrences` reports `truncated=true` accurately at the `MaxOccurrencesPerQuery` boundary while still returning at most `MaxOccurrencesPerQuery` instants.
- **Regression Tests:** Expanded `internal/core/provider_own_test.go` (control-only title save rejection, internal-whitespace ID dedup on save/load, `MaxOccurrencesPerQuery` truncation probe) and `internal/mcp/server_test.go` (`Partial=true` on empty sanitized ID and colliding sanitized key).

### SEC-44: Step 5 Final Audit Polish — Provider Skipped-Count Partial Propagation, Loader Invalid-Key Accounting & Full `SaveOwnJobs` Field Parity (2026-12-02)
- **Risk / Gap:** Final local read-only audits (`codex`, `copilot`) of `b113bf8` identified three remaining polish gaps: (1) `Server.executeLoad` did not set `partial = true` when a provider reported `SkippedCount > 0`; (2) `ProviderLoader.Load` silently dropped jobs with `!item.HasStableKey()` (and total-cap overflow items) without incrementing `SkippedCount` or emitting a warning; (3) `SaveOwnJobs` did not normalize/validate `TimeZone`, `Color`, `ConcurrencyPolicy`, and cleared `TargetUnit` symmetrically with `LoadOwnJobs`.
- **Fix:**
  - Updated `ProviderLoader.Load` (`internal/core/providers.go`) to count dropped invalid-key jobs and total-cap overflow into `SkippedCount` and emit a bounded summary warning.
  - Updated `Server.executeLoad` (`internal/mcp/server.go`) to set `partial = true` whenever `st.SkippedCount > 0`.
  - Normalized and validated `TimeZone`, `Color`, `ConcurrencyPolicy`, and cleared `TargetUnit` in `SaveOwnJobs` (`internal/core/provider_own.go`) symmetrically with `LoadOwnJobs`.
- **Regression Tests:** Expanded `internal/core/provider_own_test.go` (invalid `TimeZone` / `Color` save rejection) and `internal/mcp/server_test.go` (`ProviderLoader` empty-key skip surfacing as `Partial=true` + warning).

### SEC-45: Core-Only Remote Artifact (`crolendar-core`) & Fixed-Argv Exit-127 SSH Fallback (2026-12-02)
- **Risk / Gap:** Installing the full `crolendar` binary onto remote production hosts solely for read-only SSH `--dump` exposed every Charmbracelet/TUI and MCP SDK dependency in those hosts' installed attack surface. Additionally, introducing a core-only remote command must preserve `TR-2` (no shell interpolation or compound command injection) and never fall back on host-key, auth, unreachable, runtime-error, or oversized-output failures.
- **Fix:**
  - Added standalone core-only binary entrypoint `cmd/crolendar-core/main.go` (`--dump` and `--version` only; no TUI, no MCP, zero `charmbracelet` / `modelcontextprotocol` modules in compiled `debug/buildinfo`), calling the exact same `core.BuildProvidersWithOptions` + `core.RunDump` path as `crolendar --dump`.
  - Updated `internal/core/provider_ssh.go` with two fixed non-interpolated argv builders (`BuildSSHArgs` -> `"crolendar-core --dump"`, `BuildSSHFallbackArgs` -> `"crolendar --dump"`); `SSHProvider.ListJobs` tries `crolendar-core --dump` first and falls back to `crolendar --dump` **only** when `!truncated && runErr != nil && !errors.Is(runErr, exec.ErrNotFound) && ctx.Err() == nil && exitCode == 127`. Dual-127 classifies as `SSHTestNoCrolendar` (`"no-crolendar"`).
  - Updated `.goreleaser.yaml` with scoped `ids:` for separate `crolendar` and `crolendar-core` 6-target archives and Linux server packages (`deb`/`rpm`/`apk`, distinct license paths) covered by `checksums.txt`, and added a `go version -m` zero-TUI/MCP check in `.github/workflows/ci.yml`.
- **Regression Tests:** Added `cmd/crolendar-core/main_test.go` (compiled `debug/buildinfo` zero-TUI/MCP verification, byte-identical dump equivalence with journal enrichment, live 13/13 occurrence-exact SSH drills for core-only / full-only / neither) and `TestSSHTransportCoreFirstFallbackAndNoCrolendar` (`internal/core/provider_ssh_test.go`).

### SEC-46: Narrow Remote Command-Not-Found SSH Error Classifier (2026-12-02)
- **Risk / Gap:** Local read-only audit (`copilot`) of `7666daa` caught that `classifySSHError` matched any stderr containing both `"crolendar"` and `"not found"` / `"no such file"` even on exit code `1` (where fallback did not run), which could misclassify a runtime error from an installed `crolendar-core` binary (e.g., `"crolendar-core error: kubeconfig context ... not found"`) as `SSHTestNoCrolendar` and falsely claim both binaries were tried.
- **Fix:** Added `isRemoteBinaryNotFound` (`internal/core/provider_ssh.go`) restricting non-127 matching strictly to explicit shell command-not-found diagnostics (`crolendar-core: command not found`, `crolendar: not found`, etc.) and passing `triedFallback` to `classifySSHError` so `(tried crolendar-core and crolendar)` is emitted only when fallback actually executed.
- **Regression Tests:** Added `no_fallback_core_not_found_runtime_err_1` case in `TestSSHTransportCoreFirstFallbackAndNoCrolendar` (`internal/core/provider_ssh_test.go`).

---

## 3. Verification Gate

Run after any modification to Crolendar before committing:

```bash
gofmt -w .
go vet ./...
go test -race -v ./...
```
