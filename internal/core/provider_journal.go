package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	maxJournalBytes         = 4 * 1024 * 1024 // 4 MiB hard stdout cap per query (J-6)
	maxJournalLineBytes     = 512 * 1024      // 512 KiB cap per JSON line (J-6)
	maxJournalStderrBytes   = 64 * 1024
	maxJournalLinesPerQuery = 2000 // --lines cap per query (J-6)
	maxJournalUnitsPerBatch = 40
	maxJournalTotalUnits    = 200

	// Official systemd journal catalog MESSAGE_ID constants.
	sdMsgUnitStarting    = "7d4958e842da4a758f6c1cdc7b36dcc5"
	sdMsgUnitStarted     = "39f53479d3a045ac8e11786248231fbf"
	sdMsgUnitStopped     = "7ad2d189f7e94e70a38c781354912448"
	sdMsgUnitFailed      = "be02cf6855d2428ba40df7e9d022f03d"
	sdMsgUnitProcessExit = "98e322203f7a4ed290d09fe03c09fe15"
	sdMsgUnitOOM         = "d9b373ed55a64feb8242e02dbe79a49c"

	// Request manager lifecycle fields (UNIT/USER_UNIT) paired with kernel-trusted
	// journald sender metadata (_COMM/_UID/_PID/_SYSTEMD_UNIT/_SYSTEMD_USER_UNIT)
	// so unprivileged local processes cannot forge lifecycle transitions via the
	// journal socket (J1).
	journalSystemdOutputFields = "UNIT,USER_UNIT,MESSAGE_ID,EXIT_CODE,EXIT_STATUS,JOB_RESULT,JOB_TYPE,UNIT_RESULT,INVOCATION_ID,_BOOT_ID,_COMM,_UID,_PID,_SYSTEMD_UNIT,_SYSTEMD_USER_UNIT,__REALTIME_TIMESTAMP,__MONOTONIC_TIMESTAMP,SYSLOG_IDENTIFIER,MESSAGE"
)

func buildUserJournalFallbackArgs(sinceArg, linesArg string, batch []string) []string {
	args := make([]string, 0, 8+len(batch))
	args = append(args,
		"--no-pager",
		"--output=json",
		"--output-fields="+journalSystemdOutputFields,
		"--since="+sinceArg,
		"-n", linesArg,
	)
	for _, u := range batch {
		args = append(args, "USER_UNIT="+u)
	}
	return args
}

type journalRunnerFunc func(ctx context.Context, args ...string) (stdout []byte, truncated bool, stderr string, err error)

// JournalHistoryProvider enriches local systemd and cron JobSpecs with bounded,
// read-only execution history from systemd-journald via `journalctl` (Step 3).
type JournalHistoryProvider struct {
	windowDays  int
	maxLines    int
	currentUser string
	currentUID  string
	runner      journalRunnerFunc

	mu          sync.Mutex
	lastHistory map[JobKey][]RunRecord // J-9 retention on transient scope error
}

// NewJournalHistoryProvider constructs a read-only journald history enricher
// bounded to DefaultHistoryWindowDays (31d) and maxJournalLinesPerQuery (2000).
func NewJournalHistoryProvider() *JournalHistoryProvider {
	curUser := ""
	curUID := strconv.Itoa(os.Getuid())
	if u, err := user.Current(); err == nil {
		curUser = strings.TrimSpace(u.Username)
		if uid := strings.TrimSpace(u.Uid); uid != "" {
			curUID = uid
		}
	}
	return &JournalHistoryProvider{
		windowDays:  DefaultHistoryWindowDays,
		maxLines:    maxJournalLinesPerQuery,
		currentUser: curUser,
		currentUID:  curUID,
		runner:      defaultJournalRunner,
	}
}

func defaultJournalRunner(ctx context.Context, args ...string) ([]byte, bool, string, error) {
	cmd := exec.CommandContext(ctx, "journalctl", args...)
	cmd.Env = subprocessEnvWithCLocale()
	cmd.Stdin = nil
	cmd.WaitDelay = 2 * time.Second

	stdoutBuf := &limitedBuffer{limit: maxJournalBytes + 1}
	stderrBuf := &limitedBuffer{limit: maxJournalStderrBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	err := cmd.Run()
	raw := stdoutBuf.buf.Bytes()
	truncated := len(raw) > maxJournalBytes
	if truncated {
		raw = raw[:maxJournalBytes]
	}
	return raw, truncated, stderrBuf.buf.String(), err
}

func isJournalUnavailable(err error, stderr string) bool {
	if errors.Is(err, exec.ErrNotFound) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(stderr))
	for _, needle := range []string{
		"no journal files were found",
		"failed to open journal",
		"cannot open journal",
		"not a systemd",
		"system has not been booted with systemd",
		"no such file or directory",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// EnrichJobs queries journald for local systemd and cron jobs and attaches
// RunRecords without modifying scheduled occurrence rules (J-1..J-9).
func (p *JournalHistoryProvider) EnrichJobs(ctx context.Context, jobs []JobSpec) ([]JobSpec, HistorySummary) {
	if p == nil {
		return jobs, HistorySummary{Availability: HistoryUnavailable}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	windowDays := p.windowDays
	if windowDays <= 0 || windowDays > 366 {
		windowDays = DefaultHistoryWindowDays
	}
	maxLines := p.maxLines
	if maxLines <= 0 || maxLines > maxJournalLinesPerQuery {
		maxLines = maxJournalLinesPerQuery
	}
	runner := p.runner
	if runner == nil {
		runner = defaultJournalRunner
	}

	outJobs := make([]JobSpec, len(jobs))
	copy(outJobs, jobs)

	// Partition local jobs eligible for journal enrichment (remote ssh:* jobs
	// carry their own history from remote --dump).
	sysUnitsByScope := map[string][]string{"system": nil, "user": nil}
	seenUnit := map[string]map[string]bool{"system": {}, "user": {}}
	includedUnit := map[string]map[string]bool{"system": {}, "user": {}}
	sysJobIndexByScopeUnit := map[string]map[string][]int{"system": {}, "user": {}}
	omittedUnits := 0

	cronIdxByCmd := make(map[string][]int)
	anacronIdxByID := make(map[string][]int)
	var localCronIdxs []int
	var localAnacronIdxs []int

	for i, j := range outJobs {
		if strings.HasPrefix(j.Source, sshSourcePrefix) || strings.HasPrefix(j.Source, k8sSourcePrefix) || j.Source == OwnJobsSource || j.Source == atProviderSource || j.Source == launchdProviderSource || j.Source == periodicProviderSource {
			// Remote SSH jobs bring history via --dump; Kubernetes CronJobs bring history from
			// batch/v1 Jobs; Crolendar own jobs have no executor; `at`, `launchd`, and `periodic`
			// keep no built-in structured per-job run history database.
			continue
		}
		outJobs[i].HistoryNotCovered = false
		if j.Source == "systemd" {
			scope := j.Owner
			if scope != "user" && scope != "system" {
				if strings.HasPrefix(j.ID, "user:") {
					scope = "user"
				} else {
					scope = "system"
				}
			}
			unit := resolveSystemdTargetUnit(j)
			if unit != "" && isValidSystemdUnitName(unit) {
				sysJobIndexByScopeUnit[scope][unit] = append(sysJobIndexByScopeUnit[scope][unit], i)
				if !seenUnit[scope][unit] {
					seenUnit[scope][unit] = true
					if len(sysUnitsByScope[scope]) < maxJournalTotalUnits {
						sysUnitsByScope[scope] = append(sysUnitsByScope[scope], unit)
						includedUnit[scope][unit] = true
					} else {
						omittedUnits++
					}
				}
				if !includedUnit[scope][unit] {
					outJobs[i].HistoryNotCovered = true
				}
			} else {
				outJobs[i].HistoryNotCovered = true
			}
		} else if j.Source == cronProviderSource {
			localCronIdxs = append(localCronIdxs, i)
			cmd := normalizeCronMatchCommand(j.Title)
			if cmd != "" {
				cronIdxByCmd[cmd] = append(cronIdxByCmd[cmd], i)
			}
		} else if j.Source == anacronProviderSource {
			localAnacronIdxs = append(localAnacronIdxs, i)
			jobID := normalizeCronMatchCommand(j.TargetUnit)
			if jobID != "" {
				anacronIdxByID[jobID] = append(anacronIdxByID[jobID], i)
			}
		}
	}
	hasLocalCron := len(localCronIdxs) > 0
	hasLocalAnacron := len(localAnacronIdxs) > 0

	summary := HistorySummary{
		Availability: HistoryUnavailable,
		WindowDays:   windowDays,
	}
	var warnings []string
	var covered []string
	addCovered := func(src string) {
		for _, c := range covered {
			if c == src {
				return
			}
		}
		covered = append(covered, src)
	}

	totalQueries := 0
	unavailQueries := 0
	failedQueries := 0
	succeededQueries := 0
	queryTruncated := false
	skippedOversizedLines := 0
	runsByJobIdx := make(map[int][]RunRecord)
	cleanQueriedJobIdx := make(map[int]bool)

	sinceArg := fmt.Sprintf("-%dd", windowDays)
	linesArg := strconv.Itoa(maxLines)

	// 1. Systemd scopes (system + user), each batch isolated per J-9.
	systemdCovered := false
	for _, scope := range []string{"system", "user"} {
		units := sysUnitsByScope[scope]
		if len(units) == 0 {
			continue
		}
		sort.Strings(units)
		scopeFlag := "--system"
		if scope == "user" {
			scopeFlag = "--user"
		}
		for start := 0; start < len(units); start += maxJournalUnitsPerBatch {
			end := start + maxJournalUnitsPerBatch
			if end > len(units) {
				end = len(units)
			}
			batch := units[start:end]
			args := make([]string, 0, 12+2*len(batch))
			// Request manager lifecycle fields plus kernel-trusted sender metadata
			// (_COMM/_UID/_PID/_SYSTEMD_UNIT/_SYSTEMD_USER_UNIT) and verify sender
			// identity in buildSystemdUnitRuns before accepting any transition (J1).
			args = append(args,
				"--no-pager",
				"--output=json",
				"--output-fields="+journalSystemdOutputFields,
				"--since="+sinceArg,
				"-n", linesArg,
				scopeFlag,
			)
			for _, u := range batch {
				args = append(args, "-u", u)
			}

			totalQueries++
			stdout, byteTrunc, stderr, err := runner(ctx, args...)

			var events []journalEvent
			var lineCount, oversized int
			var batchTruncated bool

			if err != nil {
				// SOAK-FINDING-2: on non-split journald hosts (e.g. volatile /run/log/journal/system.journal
				// only), `journalctl --user` may report unavailable ("No journal files were found")
				// while USER_UNIT= entries live in the merged system journal. Retry conditionally
				// only when --user is unavailable (never on missing binary or hard --user errors).
				if scope == "user" && isJournalUnavailable(err, stderr) && !errors.Is(err, exec.ErrNotFound) {
					fbArgs := buildUserJournalFallbackArgs(sinceArg, linesArg, batch)
					fbOut, fbByteTrunc, fbStderr, fbErr := runner(ctx, fbArgs...)
					if fbErr != nil {
						for _, u := range batch {
							for _, jobIdx := range sysJobIndexByScopeUnit[scope][u] {
								outJobs[jobIdx].HistoryNotCovered = true
							}
						}
						if isJournalUnavailable(fbErr, fbStderr) {
							unavailQueries++
						} else {
							failedQueries++
							warnings = append(warnings, fmt.Sprintf("journald user fallback: %s", sanitizeJournalErr(fbStderr, fbErr)))
							// SF-7 / J-9: retain last-known history when fallback batch errors.
							p.applyRetainedBatchRuns(outJobs, sysJobIndexByScopeUnit[scope], batch, runsByJobIdx)
						}
						continue
					}
					stdout, byteTrunc = fbOut, fbByteTrunc
					events, lineCount, oversized = parseJournalJSONLines(stdout)
					batchTruncated = byteTrunc || lineCount >= maxLines || oversized > 0
				} else {
					for _, u := range batch {
						for _, jobIdx := range sysJobIndexByScopeUnit[scope][u] {
							outJobs[jobIdx].HistoryNotCovered = true
						}
					}
					if isJournalUnavailable(err, stderr) {
						unavailQueries++
					} else {
						failedQueries++
						warnings = append(warnings, fmt.Sprintf("journald %s: %s", scope, sanitizeJournalErr(stderr, err)))
						// J-9: retain last-known history for the exact units in this failed batch.
						p.applyRetainedBatchRuns(outJobs, sysJobIndexByScopeUnit[scope], batch, runsByJobIdx)
					}
					continue
				}
			} else {
				events, lineCount, oversized = parseJournalJSONLines(stdout)
				batchTruncated = byteTrunc || lineCount >= maxLines || oversized > 0

				// SOAK-FINDING-2: under --output=json on non-split journald hosts, `journalctl --user`
				// exits 0 with 0 bytes. Conditionally retry against the merged journal matching strictly
				// on USER_UNIT= (never a permanent second query on split-layout hosts; SF-5, SF-6).
				if scope == "user" && !batchTruncated && len(events) == 0 {
					fbArgs := buildUserJournalFallbackArgs(sinceArg, linesArg, batch)
					fbOut, fbByteTrunc, fbStderr, fbErr := runner(ctx, fbArgs...)
					if fbErr != nil {
						if !isJournalUnavailable(fbErr, fbStderr) {
							for _, u := range batch {
								for _, jobIdx := range sysJobIndexByScopeUnit[scope][u] {
									outJobs[jobIdx].HistoryNotCovered = true
								}
							}
							failedQueries++
							warnings = append(warnings, fmt.Sprintf("journald user fallback: %s", sanitizeJournalErr(fbStderr, fbErr)))
							// SF-7 / J-9: retain last-known history when fallback batch errors.
							p.applyRetainedBatchRuns(outJobs, sysJobIndexByScopeUnit[scope], batch, runsByJobIdx)
							continue
						}
						// System journal unavailable while --user succeeded cleanly with 0 entries:
						// keep honest empty result from --user.
					} else {
						events, lineCount, oversized = parseJournalJSONLines(fbOut)
						byteTrunc = fbByteTrunc
						batchTruncated = byteTrunc || lineCount >= maxLines || oversized > 0
					}
				}
			}

			succeededQueries++
			systemdCovered = true
			if oversized > 0 {
				skippedOversizedLines += oversized
				summary.Truncated = true
			}
			if byteTrunc || lineCount >= maxLines {
				queryTruncated = true
				summary.Truncated = true
				summary.TruncatedCount += lineCount
			}
			if !batchTruncated {
				for _, u := range batch {
					for _, jobIdx := range sysJobIndexByScopeUnit[scope][u] {
						cleanQueriedJobIdx[jobIdx] = true
					}
				}
			}
			byUnit := buildSystemdUnitRuns(events, scope, p.currentUID)
			for unit, runs := range byUnit {
				for _, jobIdx := range sysJobIndexByScopeUnit[scope][unit] {
					runsByJobIdx[jobIdx] = append(runsByJobIdx[jobIdx], runs...)
				}
			}
		}
	}
	if systemdCovered {
		addCovered("systemd")
	}

	// 2. Cron and anacron daemon logs via journald (J-2, J-3, J-8).
	if hasLocalCron || hasLocalAnacron {
		args := []string{
			"--no-pager",
			"--output=json",
			"--output-fields=SYSLOG_IDENTIFIER,_COMM,_UID,_PID,__REALTIME_TIMESTAMP,__MONOTONIC_TIMESTAMP,_BOOT_ID,MESSAGE",
			"--since=" + sinceArg,
			"-n", linesArg,
			"--system",
			"SYSLOG_IDENTIFIER=CROND", "+",
			"SYSLOG_IDENTIFIER=crond", "+",
			"SYSLOG_IDENTIFIER=cron", "+",
			"SYSLOG_IDENTIFIER=CRON", "+",
			"SYSLOG_IDENTIFIER=anacron", "+",
			"SYSLOG_IDENTIFIER=systemd-cron",
		}
		totalQueries++
		stdout, byteTrunc, stderr, err := runner(ctx, args...)
		if err != nil {
			for _, jobIdx := range localCronIdxs {
				outJobs[jobIdx].HistoryNotCovered = true
			}
			for _, jobIdx := range localAnacronIdxs {
				// Mark journald history uncovered even when a spool date exists so
				// ExplainJob honestly reports journald unavailability while preserving
				// the spool-derived LastRun.
				outJobs[jobIdx].HistoryNotCovered = true
			}
			if isJournalUnavailable(err, stderr) {
				unavailQueries++
			} else {
				failedQueries++
				warnings = append(warnings, fmt.Sprintf("journald cron: %s", sanitizeJournalErr(stderr, err)))
				p.applyRetainedCronRuns(outJobs, runsByJobIdx)
			}
		} else {
			succeededQueries++
			if hasLocalCron {
				addCovered("cron")
			}
			if hasLocalAnacron {
				addCovered("anacron")
			}
			events, lineCount, oversized := parseJournalJSONLines(stdout)
			cronTruncated := byteTrunc || lineCount >= maxLines || oversized > 0
			if oversized > 0 {
				skippedOversizedLines += oversized
				summary.Truncated = true
			}
			if byteTrunc || lineCount >= maxLines {
				queryTruncated = true
				summary.Truncated = true
				summary.TruncatedCount += lineCount
			}
			if !cronTruncated {
				for _, jobIdx := range localCronIdxs {
					cleanQueriedJobIdx[jobIdx] = true
				}
				for _, jobIdx := range localAnacronIdxs {
					cleanQueriedJobIdx[jobIdx] = true
				}
			}
			cronRuns, unattributed := buildCronAndAnacronRuns(events, cronIdxByCmd, anacronIdxByID, p.currentUser)
			summary.UnattributedRuns += unattributed
			for jobIdx, runs := range cronRuns {
				runsByJobIdx[jobIdx] = append(runsByJobIdx[jobIdx], runs...)
			}
		}
	}

	// If no eligible local jobs existed, keep zero subprocess overhead and leave Unavailable.
	if totalQueries == 0 {
		summary.Availability = HistoryUnavailable
		return outJobs, summary
	}

	// Attach sorted, deduplicated, capped RunRecords to each job and update retention cache.
	perJobDropped := 0
	hasRuns := make(map[int]bool, len(runsByJobIdx))
	p.mu.Lock()
	if p.lastHistory == nil {
		p.lastHistory = make(map[JobKey][]RunRecord)
	}
	for jobIdx, runs := range runsByJobIdx {
		clean, dropped := normalizeJobRuns(runs)
		if dropped > 0 {
			perJobDropped += dropped
		}
		if len(clean) == 0 {
			continue
		}
		hasRuns[jobIdx] = true
		outJobs[jobIdx].RecentRuns = clean
		lr := clean[0]
		outJobs[jobIdx].LastRun = &lr
		// D-1 / J-5: only completed runs with real positive duration feed Duration overlap.
		if outJobs[jobIdx].Duration == 0 {
			for _, r := range clean {
				if r.HasDuration && r.End != nil && r.Duration > 0 {
					d := r.Duration
					if d > MaxDurationLookback {
						d = MaxDurationLookback
					}
					outJobs[jobIdx].Duration = d
					break
				}
			}
		}
		if outJobs[jobIdx].HasStableKey() {
			cp := make([]RunRecord, len(clean))
			copy(cp, clean)
			p.lastHistory[outJobs[jobIdx].Key()] = cp
		}
	}
	// Invalidate stale cached history when a clean, non-truncated query confirmed zero runs.
	for jobIdx := range cleanQueriedJobIdx {
		if !hasRuns[jobIdx] && outJobs[jobIdx].HasStableKey() {
			delete(p.lastHistory, outJobs[jobIdx].Key())
		}
	}
	p.mu.Unlock()

	if omittedUnits > 0 {
		summary.Truncated = true
		warnings = append(warnings, fmt.Sprintf("journald: %d systemd unit(s) omitted (cap %d/scope)", omittedUnits, maxJournalTotalUnits))
	}
	if skippedOversizedLines > 0 {
		summary.Truncated = true
		warnings = append(warnings, fmt.Sprintf("journald: skipped %d oversized log entry(ies)", skippedOversizedLines))
	}
	if queryTruncated {
		if summary.TruncatedCount > 0 {
			warnings = append(warnings, fmt.Sprintf("journal history truncated at %d entries (%dd window)", summary.TruncatedCount, windowDays))
		} else {
			warnings = append(warnings, fmt.Sprintf("journal history truncated (%dd window)", windowDays))
		}
	}
	if perJobDropped > 0 {
		summary.Truncated = true
		warnings = append(warnings, fmt.Sprintf("journal history capped at %d runs/job (%d older omitted)", MaxRunRecordsPerJob, perJobDropped))
	}
	summary.CoveredSources = covered
	summary.Warnings = sanitizeAndCapWarnings(warnings)

	switch {
	case succeededQueries == 0 && unavailQueries == totalQueries:
		summary.Availability = HistoryUnavailable
	case succeededQueries == 0 && failedQueries > 0:
		summary.Availability = HistoryPartial
	case failedQueries > 0 || summary.Truncated || unavailQueries > 0 || omittedUnits > 0:
		summary.Availability = HistoryPartial
	default:
		summary.Availability = HistoryAvailable
	}

	return outJobs, summary
}

func (p *JournalHistoryProvider) applyRetainedBatchRuns(jobs []JobSpec, unitMap map[string][]int, batch []string, dst map[int][]RunRecord) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, unit := range batch {
		for _, idx := range unitMap[unit] {
			if jobs[idx].HasStableKey() {
				if prev, ok := p.lastHistory[jobs[idx].Key()]; ok && len(prev) > 0 {
					dst[idx] = append(dst[idx], prev...)
				}
			}
		}
	}
}

func (p *JournalHistoryProvider) applyRetainedCronRuns(jobs []JobSpec, dst map[int][]RunRecord) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for idx, j := range jobs {
		if (j.Source == cronProviderSource || j.Source == anacronProviderSource) && j.HasStableKey() {
			if prev, ok := p.lastHistory[j.Key()]; ok && len(prev) > 0 {
				dst[idx] = append(dst[idx], prev...)
			}
		}
	}
}

func resolveSystemdTargetUnit(j JobSpec) string {
	if u := strings.TrimSpace(j.TargetUnit); u != "" {
		return u
	}
	// Fallback from timer unit name: foo.timer -> foo.service (systemd.timer(5) default).
	unit := strings.TrimSpace(j.Title)
	if strings.HasSuffix(unit, ".timer") {
		return strings.TrimSuffix(unit, ".timer") + ".service"
	}
	return ""
}

func sanitizeJournalErr(stderr string, err error) string {
	clean := truncateUTF8Bytes(SanitizeText(strings.TrimSpace(stderr)), 256)
	if clean != "" {
		return clean
	}
	return truncateUTF8Bytes(SanitizeText(err.Error()), 256)
}

type journalEvent struct {
	Unit            string
	UserUnit        string
	MessageID       string
	ExitCode        string
	ExitStatus      string
	JobResult       string
	JobType         string
	UnitResult      string
	InvocationID    string
	BootID          string
	Comm            string
	UID             string
	PID             string
	SystemdUnit     string
	SystemdUserUnit string
	SyslogIdent     string
	Message         string
	Realtime        time.Time
	MonoUsec        int64
	HasMono         bool
}

func parseJournalJSONLines(raw []byte) ([]journalEvent, int, int) {
	if len(raw) == 0 {
		return nil, 0, 0
	}
	var events []journalEvent
	lineCount := 0
	oversizedCount := 0
	rem := raw
	for len(rem) > 0 {
		var rawLine []byte
		if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
			rawLine = rem[:nl]
			rem = rem[nl+1:]
		} else {
			rawLine = rem
			rem = nil
		}
		// J-6: enforce 512 KiB cap on the raw line BEFORE trimming whitespace.
		if len(rawLine) > maxJournalLineBytes {
			lineCount++
			oversizedCount++
			continue
		}
		line := bytes.TrimSpace(rawLine)
		if len(line) == 0 {
			continue
		}
		lineCount++
		var obj map[string]any
		if err := json.Unmarshal(line, &obj); err != nil {
			continue
		}
		rtStr := jsonFieldString(obj["__REALTIME_TIMESTAMP"])
		rtUsec, err := strconv.ParseInt(rtStr, 10, 64)
		if err != nil || rtUsec <= 0 {
			continue
		}
		ev := journalEvent{
			Unit:            jsonFieldString(obj["UNIT"]),
			UserUnit:        jsonFieldString(obj["USER_UNIT"]),
			MessageID:       strings.ToLower(jsonFieldString(obj["MESSAGE_ID"])),
			ExitCode:        strings.ToLower(jsonFieldString(obj["EXIT_CODE"])),
			ExitStatus:      strings.TrimSpace(jsonFieldString(obj["EXIT_STATUS"])),
			JobResult:       strings.ToLower(jsonFieldString(obj["JOB_RESULT"])),
			JobType:         strings.ToLower(jsonFieldString(obj["JOB_TYPE"])),
			UnitResult:      strings.ToLower(jsonFieldString(obj["UNIT_RESULT"])),
			InvocationID:    jsonFieldString(obj["INVOCATION_ID"]),
			BootID:          jsonFieldString(obj["_BOOT_ID"]),
			Comm:            strings.TrimSpace(jsonFieldString(obj["_COMM"])),
			UID:             strings.TrimSpace(jsonFieldString(obj["_UID"])),
			PID:             strings.TrimSpace(jsonFieldString(obj["_PID"])),
			SystemdUnit:     strings.TrimSpace(jsonFieldString(obj["_SYSTEMD_UNIT"])),
			SystemdUserUnit: strings.TrimSpace(jsonFieldString(obj["_SYSTEMD_USER_UNIT"])),
			SyslogIdent:     jsonFieldString(obj["SYSLOG_IDENTIFIER"]),
			Message:         jsonFieldString(obj["MESSAGE"]),
			Realtime:        time.UnixMicro(rtUsec).UTC(),
		}
		if monoStr := jsonFieldString(obj["__MONOTONIC_TIMESTAMP"]); monoStr != "" {
			if m, err := strconv.ParseInt(monoStr, 10, 64); err == nil && m >= 0 {
				ev.MonoUsec = m
				ev.HasMono = true
			}
		}
		events = append(events, ev)
	}
	return events, lineCount, oversizedCount
}

func jsonFieldString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []any:
		// journalctl encodes binary/non-UTF-8 fields as JSON arrays of byte numbers.
		buf := make([]byte, 0, min(len(x), 1024))
		for i := 0; i < len(x) && i < 1024; i++ {
			if f, ok := x[i].(float64); ok && f >= 0 && f <= 255 {
				buf = append(buf, byte(f))
			}
		}
		return string(buf)
	default:
		return ""
	}
}

type pendingSystemdRun struct {
	start     time.Time
	hasStart  bool
	startMono int64
	hasMono   bool
	bootID    string
	end       *time.Time
	endMono   int64
	hasEndM   bool
	outcome   RunOutcome
	failed    bool
	succeeded bool
}

func (r *pendingSystemdRun) toRecord() RunRecord {
	rec := RunRecord{
		Start:   r.start,
		Outcome: RunOutcomeUnknown,
	}
	if r.failed {
		rec.Outcome = RunOutcomeFailure
	} else if r.succeeded {
		rec.Outcome = RunOutcomeSuccess
	}
	// J-5: only compute End and Duration when BOTH a Starting event and a terminal
	// event were observed (never invent 0s duration from a terminal-only fragment).
	if r.hasStart && r.end != nil && !r.end.IsZero() && !r.end.Before(r.start) {
		endCopy := *r.end
		rec.End = &endCopy
		var dur time.Duration
		if r.hasMono && r.hasEndM && r.endMono >= r.startMono {
			dur = time.Duration(r.endMono-r.startMono) * time.Microsecond
		} else {
			dur = endCopy.Sub(r.start)
		}
		if dur > MaxDurationLookback {
			dur = MaxDurationLookback
		}
		if dur < 0 {
			dur = 0
		}
		rec.Duration = dur
		rec.HasDuration = true
	}
	return rec
}

func isPositiveDecimalPID(s string) bool {
	if s == "" || len(s) > 16 || s == "0" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// isTrustedSystemdManagerEvent verifies kernel-authenticated journald sender
// fields (_COMM, _UID, _PID, _SYSTEMD_UNIT, _SYSTEMD_USER_UNIT) so unprivileged
// local processes cannot inject forged UNIT/USER_UNIT lifecycle records (J1).
func isTrustedSystemdManagerEvent(ev journalEvent, scope, currentUID string) bool {
	if ev.Comm != "systemd" {
		return false
	}
	switch scope {
	case "system":
		if ev.UID != "0" || ev.PID != "1" {
			return false
		}
		if ev.SystemdUnit != "" && ev.SystemdUnit != "init.scope" {
			return false
		}
		return true
	case "user":
		if ev.UID == "" || (currentUID != "" && ev.UID != currentUID) {
			return false
		}
		if !isPositiveDecimalPID(ev.PID) {
			return false
		}
		if ev.SystemdUnit != "user@"+ev.UID+".service" {
			return false
		}
		if ev.SystemdUserUnit != "" && ev.SystemdUserUnit != "init.scope" {
			return false
		}
		return true
	default:
		return false
	}
}

// isTrustedCronDaemonEvent verifies kernel-authenticated journald sender fields
// (_UID=0 and known cron daemon _COMM) before parsing cron history lines (J1).
func isTrustedCronDaemonEvent(ev journalEvent) bool {
	if ev.UID != "0" {
		return false
	}
	switch strings.ToLower(ev.Comm) {
	case "crond", "cron", "anacron", "systemd-cron":
		return true
	default:
		return false
	}
}

func buildSystemdUnitRuns(events []journalEvent, scope, currentUID string) map[string][]RunRecord {
	type invKey struct {
		unit string
		inv  string
	}
	invRuns := make(map[invKey]*pendingSystemdRun)
	var invOrder []invKey

	// Fallback open run per unit when INVOCATION_ID is absent (older systemd).
	openNoInv := make(map[string]*pendingSystemdRun)
	noInvRuns := make(map[string][]RunRecord)
	out := make(map[string][]RunRecord)

	// SF-4: deduplicate identical lifecycle events (e.g. merged split-layout journals
	// emitting the same record twice) by invocation + realtime timestamp.
	type eventDedupeKey struct {
		unit       string
		inv        string
		msgID      string
		rtNano     int64
		jobResult  string
		unitResult string
		exitCode   string
		exitStatus string
	}
	seenEvents := make(map[eventDedupeKey]struct{}, len(events))

	ensureInv := func(unit, inv string, ev journalEvent) *pendingSystemdRun {
		k := invKey{unit: unit, inv: inv}
		if r, ok := invRuns[k]; ok {
			return r
		}
		r := &pendingSystemdRun{
			start:     ev.Realtime,
			startMono: ev.MonoUsec,
			hasMono:   ev.HasMono,
			bootID:    ev.BootID,
		}
		invRuns[k] = r
		invOrder = append(invOrder, k)
		return r
	}

	for _, ev := range events {
		if !isTrustedSystemdManagerEvent(ev, scope, currentUID) {
			continue
		}
		unit := ev.Unit
		if scope == "user" {
			if ev.UserUnit != "" {
				unit = ev.UserUnit
			}
		}
		if unit == "" {
			continue
		}

		// Ignore skipped condition checks (no actual run executed).
		if ev.UnitResult == "exec-condition" || ev.UnitResult == "skipped" ||
			ev.JobResult == "exec-condition" || ev.JobResult == "skipped" ||
			(ev.MessageID == sdMsgUnitStarted && strings.Contains(strings.ToLower(ev.Message), "skipped, unmet condition")) {
			continue
		}

		isStart := ev.MessageID == sdMsgUnitStarting
		isFail, isSuccess, isTerminal := classifySystemdEvent(ev)
		if !isStart && !isFail && !isSuccess && !isTerminal {
			continue
		}

		dk := eventDedupeKey{
			unit:       unit,
			inv:        ev.InvocationID,
			msgID:      ev.MessageID,
			rtNano:     ev.Realtime.UnixNano(),
			jobResult:  ev.JobResult,
			unitResult: ev.UnitResult,
			exitCode:   ev.ExitCode,
			exitStatus: ev.ExitStatus,
		}
		if _, dup := seenEvents[dk]; dup {
			continue
		}
		seenEvents[dk] = struct{}{}

		if ev.InvocationID != "" {
			r := ensureInv(unit, ev.InvocationID, ev)
			if isStart {
				if !r.hasStart || ev.Realtime.Before(r.start) {
					r.start = ev.Realtime
					r.hasStart = true
					r.startMono = ev.MonoUsec
					r.hasMono = ev.HasMono
					r.bootID = ev.BootID
				}
			}
			if isFail {
				r.failed = true
			} else if isSuccess {
				r.succeeded = true
			}
			if isTerminal {
				if r.end == nil || ev.Realtime.After(*r.end) {
					t := ev.Realtime
					r.end = &t
					if ev.HasMono && ev.BootID != "" && ev.BootID == r.bootID {
						r.endMono = ev.MonoUsec
						r.hasEndM = true
					}
				}
			}
			continue
		}

		// No INVOCATION_ID fallback: pair Starting -> terminal event chronologically.
		if isStart {
			if prev, ok := openNoInv[unit]; ok {
				noInvRuns[unit] = append(noInvRuns[unit], prev.toRecord())
			}
			openNoInv[unit] = &pendingSystemdRun{
				start:     ev.Realtime,
				hasStart:  true,
				startMono: ev.MonoUsec,
				hasMono:   ev.HasMono,
				bootID:    ev.BootID,
			}
			continue
		}
		r, hasOpen := openNoInv[unit]
		if !hasOpen {
			// Terminal event without start: record instant with unknown duration (J-5).
			rec := RunRecord{Start: ev.Realtime, Outcome: RunOutcomeUnknown}
			if isFail {
				rec.Outcome = RunOutcomeFailure
			} else if isSuccess {
				rec.Outcome = RunOutcomeSuccess
			}
			noInvRuns[unit] = append(noInvRuns[unit], rec)
			continue
		}
		if isFail {
			r.failed = true
		} else if isSuccess {
			r.succeeded = true
		}
		if isTerminal {
			t := ev.Realtime
			r.end = &t
			if ev.HasMono && ev.BootID != "" && ev.BootID == r.bootID {
				r.endMono = ev.MonoUsec
				r.hasEndM = true
			}
			noInvRuns[unit] = append(noInvRuns[unit], r.toRecord())
			delete(openNoInv, unit)
		}
	}

	invStartSeen := make(map[string]map[int64]struct{})
	for _, k := range invOrder {
		rec := invRuns[k].toRecord()
		out[k.unit] = append(out[k.unit], rec)
		if invStartSeen[k.unit] == nil {
			invStartSeen[k.unit] = make(map[int64]struct{})
		}
		invStartSeen[k.unit][rec.Start.UnixNano()] = struct{}{}
	}
	for unit, r := range openNoInv {
		noInvRuns[unit] = append(noInvRuns[unit], r.toRecord())
	}
	for unit, runs := range noInvRuns {
		seenStarts := invStartSeen[unit]
		for _, rec := range runs {
			if seenStarts != nil {
				if _, dup := seenStarts[rec.Start.UnixNano()]; dup {
					continue
				}
			}
			out[unit] = append(out[unit], rec)
		}
	}
	return out
}

func classifySystemdEvent(ev journalEvent) (isFail, isSuccess, isTerminal bool) {
	// 1. Explicit OOM or Unit Failed catalog IDs (J-7).
	if ev.MessageID == sdMsgUnitOOM || ev.MessageID == sdMsgUnitFailed {
		return true, false, true
	}

	// 2. Explicit UNIT_RESULT field (systemd structured outcome, J-7 strict classification).
	if ev.UnitResult != "" {
		switch ev.UnitResult {
		case "success":
			return false, true, true
		case "exit-code", "signal", "core-dump", "watchdog", "timeout",
			"start-limit-hit", "resources", "oom-kill", "protocol", "failed":
			return true, false, true
		default:
			// Unrecognized or non-failure result: terminal, outcome unknown (J-7).
			return false, false, true
		}
	}

	// 3. Explicit EXIT_CODE / EXIT_STATUS fields (process exit / killed / dumped).
	if ev.ExitCode != "" || ev.ExitStatus != "" {
		switch ev.ExitCode {
		case "killed", "dumped":
			return true, false, true
		case "exited":
			if ev.ExitStatus == "0" {
				return false, true, true
			}
			if ev.ExitStatus != "" {
				return true, false, true
			}
		default:
			if ev.ExitStatus != "" && ev.ExitStatus != "0" {
				return true, false, true
			}
		}
	}

	// 4. Explicit JOB_RESULT field (J-7 strict classification).
	if ev.JobResult != "" {
		switch ev.JobResult {
		case "done":
			if ev.JobType == "start" || ev.MessageID == sdMsgUnitStarted {
				return false, true, true
			}
		case "failed", "timeout", "dependency", "invalid", "assert", "unsupported":
			return true, false, true
		default:
			// e.g. canceled, collected, once -> terminal, outcome unknown (J-7).
			return false, false, true
		}
	}

	// 5. SD_MESSAGE_UNIT_STOPPED ("Deactivated successfully.")
	if ev.MessageID == sdMsgUnitStopped {
		if strings.Contains(strings.ToLower(ev.Message), "deactivated successfully") {
			return false, true, true
		}
		// Stopped without explicit result -> terminal, outcome unknown (J-7).
		return false, false, true
	}

	// 6. SD_MESSAGE_UNIT_PROCESS_EXIT without EXIT_CODE/STATUS -> terminal unknown.
	if ev.MessageID == sdMsgUnitProcessExit {
		return false, false, true
	}

	return false, false, false
}

// -----------------------------------------------------------------------------
// Cron Daemon Journal Parser (cronie, Vixie cron, anacron) — J-2, J-3, J-5, J-7, J-8
// -----------------------------------------------------------------------------

type cronParsedEvent struct {
	kind      string // "start", "end", "fail"
	user      string
	cmd       string
	outcome   RunOutcome
	isAnacron bool
}

func normalizeCronMatchCommand(s string) string {
	return strings.TrimSpace(SanitizeText(s))
}

func parseCronJournalLine(ident, msg string) (cronParsedEvent, bool) {
	lowIdent := strings.ToLower(strings.TrimSpace(ident))
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return cronParsedEvent{}, false
	}

	// Format 1: cronie / Vixie cron / systemd-cron: "(user) CMD (command)" / "CMDEND (command)" / "FAILED (...)"
	if strings.HasPrefix(msg, "(") {
		closeUser := strings.IndexByte(msg, ')')
		if closeUser > 1 {
			usr := strings.TrimSpace(msg[1:closeUser])
			rest := strings.TrimSpace(msg[closeUser+1:])
			switch {
			case strings.HasPrefix(rest, "CMD (") && strings.HasSuffix(rest, ")"):
				cmd := strings.TrimSpace(rest[len("CMD (") : len(rest)-1])
				return cronParsedEvent{kind: "start", user: usr, cmd: cmd, outcome: RunOutcomeUnknown}, cmd != ""
			case strings.HasPrefix(rest, "CMDEND (") && strings.HasSuffix(rest, ")"):
				cmd := strings.TrimSpace(rest[len("CMDEND (") : len(rest)-1])
				// cronie CMDEND carries no exit status -> outcome remains Unknown (J-7).
				return cronParsedEvent{kind: "end", user: usr, cmd: cmd, outcome: RunOutcomeUnknown}, cmd != ""
			case strings.HasPrefix(rest, "FAILED (") && strings.HasSuffix(rest, ")"):
				cmd := strings.TrimSpace(rest[len("FAILED (") : len(rest)-1])
				return cronParsedEvent{kind: "fail", user: usr, cmd: cmd, outcome: RunOutcomeFailure}, cmd != ""
			case strings.HasPrefix(rest, "CMDOUT ("):
				// J-7/J-8: output lines never indicate failure and are never stored.
				return cronParsedEvent{}, false
			}
		}
	}

	// Format 2: anacron: "Job `name' started" / "Job `name' terminated" / "Job 'name' terminated (exit status: N)"
	// Require anacron syslog identifier (or explicit caller passing ident="anacron") so
	// unrelated cron daemon lines cannot enter the anacron branch.
	if lowIdent == "anacron" {
		if strings.HasPrefix(msg, "Job `") || strings.HasPrefix(msg, "Job '") {
			rest := msg[5:]
			endQuote := strings.IndexByte(rest, '\'')
			if endQuote > 0 {
				jobName := strings.TrimSpace(rest[:endQuote])
				tail := strings.TrimSpace(rest[endQuote+1:])
				lowTail := strings.ToLower(tail)
				if strings.HasPrefix(lowTail, "started") {
					return cronParsedEvent{kind: "start", cmd: jobName, outcome: RunOutcomeUnknown, isAnacron: true}, jobName != ""
				}
				if strings.HasPrefix(lowTail, "terminated") {
					outcome := RunOutcomeUnknown
					if idx := strings.Index(lowTail, "exit status:"); idx >= 0 {
						numStr := strings.TrimSpace(lowTail[idx+len("exit status:"):])
						numStr = strings.TrimRight(numStr, ") ")
						if code, err := strconv.Atoi(numStr); err == nil {
							if code == 0 {
								outcome = RunOutcomeSuccess
							} else {
								outcome = RunOutcomeFailure
							}
						}
					}
					return cronParsedEvent{kind: "end", cmd: jobName, outcome: outcome, isAnacron: true}, jobName != ""
				}
			}
		}
	}

	return cronParsedEvent{}, false
}

func buildCronRuns(events []journalEvent, cronIdxByCmd map[string][]int, currentUser string) (map[int][]RunRecord, int) {
	return buildCronAndAnacronRuns(events, cronIdxByCmd, nil, currentUser)
}

func buildCronAndAnacronRuns(events []journalEvent, cronIdxByCmd, anacronIdxByID map[string][]int, currentUser string) (map[int][]RunRecord, int) {
	type openCronRun struct {
		start     time.Time
		startMono int64
		hasMono   bool
		bootID    string
	}
	openByJob := make(map[int]*openCronRun)
	out := make(map[int][]RunRecord)
	unattributed := 0

	matchJobIdx := func(parsed cronParsedEvent) (int, bool) {
		if parsed.user != "" && currentUser != "" && parsed.user != currentUser {
			return -1, false
		}
		norm := normalizeCronMatchCommand(parsed.cmd)
		if norm == "" || strings.HasSuffix(norm, "...") {
			return -1, false
		}
		var matches []int
		if parsed.isAnacron {
			if len(anacronIdxByID) > 0 {
				matches = anacronIdxByID[norm]
			} else {
				matches = cronIdxByCmd[norm]
			}
		} else {
			matches = cronIdxByCmd[norm]
		}
		// J-3: match ONLY when exactly ONE job matches unambiguously.
		if len(matches) != 1 {
			return -1, false
		}
		return matches[0], true
	}

	for _, ev := range events {
		if !isTrustedCronDaemonEvent(ev) {
			continue
		}
		parsed, ok := parseCronJournalLine(ev.SyslogIdent, ev.Message)
		if !ok {
			continue
		}
		jobIdx, matched := matchJobIdx(parsed)
		if !matched {
			if parsed.kind == "start" || parsed.kind == "fail" {
				unattributed++
			}
			continue
		}

		switch parsed.kind {
		case "start":
			if prev, exists := openByJob[jobIdx]; exists {
				// Prior start had no end event -> incomplete run with unknown duration (J-5).
				out[jobIdx] = append(out[jobIdx], RunRecord{
					Start:   prev.start,
					Outcome: RunOutcomeUnknown,
				})
			}
			openByJob[jobIdx] = &openCronRun{
				start:     ev.Realtime,
				startMono: ev.MonoUsec,
				hasMono:   ev.HasMono,
				bootID:    ev.BootID,
			}
		case "end":
			prev, exists := openByJob[jobIdx]
			if !exists {
				// Orphaned end event -> unknown duration (J-5).
				out[jobIdx] = append(out[jobIdx], RunRecord{
					Start:   ev.Realtime,
					Outcome: parsed.outcome,
				})
				continue
			}
			delete(openByJob, jobIdx)
			endT := ev.Realtime
			var dur time.Duration
			if prev.hasMono && ev.HasMono && prev.bootID != "" && prev.bootID == ev.BootID && ev.MonoUsec >= prev.startMono {
				dur = time.Duration(ev.MonoUsec-prev.startMono) * time.Microsecond
			} else if !endT.Before(prev.start) {
				dur = endT.Sub(prev.start)
			}
			if dur > MaxDurationLookback {
				dur = MaxDurationLookback
			}
			rec := RunRecord{
				Start:   prev.start,
				Outcome: parsed.outcome,
			}
			if !endT.Before(prev.start) {
				rec.End = &endT
				rec.Duration = dur
				rec.HasDuration = true
			}
			out[jobIdx] = append(out[jobIdx], rec)
		case "fail":
			if prev, exists := openByJob[jobIdx]; exists {
				delete(openByJob, jobIdx)
				endT := ev.Realtime
				rec := RunRecord{
					Start:   prev.start,
					Outcome: RunOutcomeFailure,
				}
				if !endT.Before(prev.start) {
					rec.End = &endT
					dur := endT.Sub(prev.start)
					if prev.hasMono && ev.HasMono && prev.bootID != "" && prev.bootID == ev.BootID && ev.MonoUsec >= prev.startMono {
						dur = time.Duration(ev.MonoUsec-prev.startMono) * time.Microsecond
					}
					if dur > MaxDurationLookback {
						dur = MaxDurationLookback
					}
					rec.Duration = dur
					rec.HasDuration = true
				}
				out[jobIdx] = append(out[jobIdx], rec)
			} else {
				out[jobIdx] = append(out[jobIdx], RunRecord{
					Start:   ev.Realtime,
					Outcome: RunOutcomeFailure,
				})
			}
		}
	}

	// Flush remaining incomplete starts with End == nil, HasDuration == false (J-5).
	for jobIdx, prev := range openByJob {
		out[jobIdx] = append(out[jobIdx], RunRecord{
			Start:   prev.start,
			Outcome: RunOutcomeUnknown,
		})
	}
	return out, unattributed
}

// NormalizeJobRuns validates, sorts newest-first, deduplicates, and caps runs
// per job to MaxRunRecordsPerJob, returning the kept runs and dropped count.
func NormalizeJobRuns(runs []RunRecord) ([]RunRecord, int) {
	return normalizeJobRuns(runs)
}

func normalizeJobRuns(runs []RunRecord) ([]RunRecord, int) {
	if len(runs) == 0 {
		return nil, 0
	}
	valid := make([]RunRecord, 0, len(runs))
	for _, r := range runs {
		if validateRunRecord(r) == nil {
			valid = append(valid, r)
		}
	}
	if len(valid) == 0 {
		return nil, 0
	}
	// Newest first.
	sort.Slice(valid, func(i, j int) bool {
		if !valid[i].Start.Equal(valid[j].Start) {
			return valid[i].Start.After(valid[j].Start)
		}
		// Prefer failure > success > unknown on identical start timestamp.
		if outcomeRank(valid[i].Outcome) != outcomeRank(valid[j].Outcome) {
			return outcomeRank(valid[i].Outcome) > outcomeRank(valid[j].Outcome)
		}
		// Prefer completed duration when start and outcome match.
		if valid[i].HasDuration != valid[j].HasDuration {
			return valid[i].HasDuration
		}
		return valid[i].Duration > valid[j].Duration
	})
	dedup := make([]RunRecord, 0, min(len(valid), MaxRunRecordsPerJob))
	dropped := 0
	var lastKept RunRecord
	hasLast := false
	for _, r := range valid {
		if hasLast && lastKept.Start.Equal(r.Start) && lastKept.Outcome == r.Outcome {
			continue
		}
		lastKept = r
		hasLast = true
		if len(dedup) < MaxRunRecordsPerJob {
			dedup = append(dedup, r)
		} else {
			dropped++
		}
	}
	return dedup, dropped
}

func outcomeRank(o RunOutcome) int {
	switch o {
	case RunOutcomeFailure:
		return 3
	case RunOutcomeSuccess:
		return 2
	default:
		return 1
	}
}
