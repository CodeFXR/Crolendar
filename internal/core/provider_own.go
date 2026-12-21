package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// OwnJobsSource is the provider/JobKey source namespace for Crolendar-native jobs (M-7).
	OwnJobsSource = "crolendar"

	ownJobsDefaultColor = "#7D56F4"
	maxOwnJobsFileBytes = 4 * 1024 * 1024 // 4 MiB hard file read cap (matches DumpEnvelope)
	maxOwnJobs          = 2000
)

// ResolveJobsPath resolves the dedicated Crolendar own-jobs file path using an
// explicit override or XDG Base Directory rules ($XDG_CONFIG_HOME/crolendar/jobs.json
// with fallback to os.UserConfigDir()/crolendar/jobs.json).
func ResolveJobsPath(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return validateConfigPath(override)
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		if !hasUnsafePathRune(xdg) && filepath.IsAbs(xdg) {
			return validateConfigPath(filepath.Join(filepath.Clean(xdg), "crolendar", "jobs.json"))
		}
		baseDir, err := defaultUserConfigDirIgnoringXDG()
		if err != nil {
			return "", fmt.Errorf("cannot resolve default jobs directory: %w", err)
		}
		return validateConfigPath(filepath.Join(baseDir, "crolendar", "jobs.json"))
	}
	baseDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("cannot resolve user jobs directory: %w", err)
	}
	return validateConfigPath(filepath.Join(baseDir, "crolendar", "jobs.json"))
}

// OwnJobsProvider is a read-only JobProvider that loads Crolendar-native JobSpecs
// from a dedicated JSON envelope file ($XDG_CONFIG_HOME/crolendar/jobs.json).
// Accepts hand-authored envelopes and --dump envelopes interchangeably, ignores
// unknown fields from newer schema versions (M-9), validates per entry (HM-2),
// and degrades to an empty source with warnings on corruption without clobbering (M-6).
type OwnJobsProvider struct {
	path             string
	proposalsPath    string
	includeProposals bool
	nowFn            func() time.Time
}

// NewOwnJobsProvider constructs a read-only provider for Crolendar's own jobs file.
// If path is empty, ResolveJobsPath("") is used at load time and default proposals are
// included; when an explicit jobs path is passed without proposals, only that jobs file
// is read (for isolated fixtures).
func NewOwnJobsProvider(path string) *OwnJobsProvider {
	cleanPath := strings.TrimSpace(path)
	return &OwnJobsProvider{
		path:             cleanPath,
		includeProposals: cleanPath == "",
		nowFn:            time.Now,
	}
}

// NewOwnJobsProviderWithProposals constructs an OwnJobsProvider that also surfaces
// exported k8s_yaml proposals from proposalsPath (or default XDG proposals.json when
// proposalsPath is empty) read-only, leaving jobs.json untouched.
func NewOwnJobsProviderWithProposals(jobsPath, proposalsPath string) *OwnJobsProvider {
	return &OwnJobsProvider{
		path:             strings.TrimSpace(jobsPath),
		proposalsPath:    strings.TrimSpace(proposalsPath),
		includeProposals: true,
		nowFn:            time.Now,
	}
}

// Name returns the stable own-jobs source namespace "crolendar" (M-7).
func (p *OwnJobsProvider) Name() string {
	return OwnJobsSource
}

// Path returns the configured explicit jobs file path (or empty when XDG default).
func (p *OwnJobsProvider) Path() string {
	if p == nil {
		return ""
	}
	return p.path
}

// ListJobs reads and validates Crolendar's own jobs file read-only.
// Missing files return an empty result with no error and no warnings.
// Corrupt or unsafe files return an empty result with warnings and never clobber disk (M-6).
func (p *OwnJobsProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	if ctx != nil && ctx.Err() != nil {
		return ProviderResult{}, ctx.Err()
	}
	resolved, err := ResolveJobsPath(p.path)
	if err != nil {
		return ProviderResult{
			Warnings: []string{fmt.Sprintf("own jobs path invalid: %s", SanitizeText(err.Error()))},
			History:  &HistorySummary{Availability: HistoryUnavailable},
		}, nil
	}
	now := time.Now()
	if p.nowFn != nil {
		now = p.nowFn()
	}
	jobs, skipped, warns := LoadOwnJobs(resolved, now)
	// Surface projected k8s_yaml exported proposals in the "crolendar" own-jobs view
	// whenever constructed via NewOwnJobsProviderWithProposals (even with a custom --jobs
	// path) or when using default XDG paths, without touching jobs.json.
	if p.includeProposals || p.path == "" || p.proposalsPath != "" {
		expJobs, expWarns := LoadExportedProposalJobsContext(ctx, p.proposalsPath)
		if len(expWarns) > 0 {
			warns = append(warns, expWarns...)
		}
		if len(expJobs) > 0 {
			seen := make(map[string]struct{}, len(jobs))
			for _, j := range jobs {
				seen[j.ID] = struct{}{}
			}
			for _, ej := range expJobs {
				if _, dup := seen[ej.ID]; dup {
					continue
				}
				seen[ej.ID] = struct{}{}
				jobs = append(jobs, ej)
			}
		}
	}
	return ProviderResult{
		Jobs:         jobs,
		SkippedCount: skipped,
		Warnings:     sanitizeAndCapWarnings(warns),
		// Own jobs have no executor yet (Step 9): history is honestly unavailable.
		History: &HistorySummary{Availability: HistoryUnavailable},
	}, nil
}

// LoadOwnJobs reads, validates, and normalizes own jobs from path using standing
// store security rules (held-dirFD O_NOFOLLOW|O_NONBLOCK, symlink/FIFO refusal,
// 4 MiB cap). Missing files return empty with no warnings. Corrupt files return
// empty with warnings and are never modified (M-6).
func LoadOwnJobs(path string, now time.Time) (jobs []JobSpec, skipped int, warnings []string) {
	cleanPath, err := validateConfigPath(path)
	if err != nil {
		return nil, 0, []string{fmt.Sprintf("own jobs: %s", SanitizeText(err.Error()))}
	}
	f, dirWarns, err := openConfigFileReadOnlyWithLimit(cleanPath, maxOwnJobsFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, dirWarns
		}
		return nil, 0, append(dirWarns, fmt.Sprintf("own jobs: %s", SanitizeText(err.Error())))
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxOwnJobsFileBytes+1))
	if err != nil {
		return nil, 0, append(dirWarns, fmt.Sprintf("own jobs read failed: %s", SanitizeText(err.Error())))
	}
	if len(raw) > maxOwnJobsFileBytes {
		return nil, 0, append(dirWarns, fmt.Sprintf("own jobs file exceeds %d-byte cap; ignored", maxOwnJobsFileBytes))
	}

	parsedJobs, parsedSkipped, parseWarns := decodeOwnJobsEnvelope(raw, cleanPath, now)
	warnings = append(dirWarns, parseWarns...)
	return parsedJobs, parsedSkipped, warnings
}

// SaveOwnJobs atomically writes validated own JobSpecs to path with 0600 permissions
// in the versioned JobSpec envelope format (matching --dump). Unused by MCP (M-1).
func SaveOwnJobs(path string, jobs []JobSpec) error {
	cleanPath, err := validateConfigPath(path)
	if err != nil {
		return err
	}
	if len(jobs) > maxOwnJobs {
		return fmt.Errorf("own jobs count %d exceeds maximum %d", len(jobs), maxOwnJobs)
	}
	normalized := make([]JobSpec, 0, len(jobs))
	seenIDs := make(map[string]struct{}, len(jobs))
	for i, j := range jobs {
		j.SchemaVersion = CurrentJobSpecSchemaVersion
		j.Source = OwnJobsSource
		j.Owner = OwnJobsSource
		rawID := strings.TrimSpace(j.ID)
		if !validateJobKeyComponent(rawID) {
			return fmt.Errorf("cannot persist own job %d: invalid or whitespace-only id", i+1)
		}
		j.ID = truncateUTF8Bytes(SanitizeText(rawID), maxJobKeyBytes)
		if !validateJobKeyComponent(j.ID) {
			return fmt.Errorf("cannot persist own job %d: invalid sanitized id", i+1)
		}
		j.Title = truncateUTF8Bytes(SanitizeText(j.Title), maxJobSpecTitleBytes)
		if j.Title == "" {
			return fmt.Errorf("cannot persist own job %d (%s): empty or control-only title", i+1, SanitizeText(j.ID))
		}
		j.Alias = truncateUTF8Bytes(SanitizeText(j.Alias), maxJobSpecAliasBytes)
		j.Namespace = truncateUTF8Bytes(SanitizeText(j.Namespace), maxJobSpecOwnerBytes)
		j.RawSchedule = truncateUTF8Bytes(SanitizeText(j.RawSchedule), maxJobSpecRawScheduleBytes)
		j.RawSourceRef = truncateUTF8Bytes(SanitizeText(j.RawSourceRef), maxJobSpecRawSourceRefBytes)
		j.ScheduleLabel = truncateUTF8Bytes(SanitizeText(j.ScheduleLabel), maxJobSpecScheduleLabelBytes)
		// Normalize TimeZone, Color, ConcurrencyPolicy, and TargetUnit symmetrically with LoadOwnJobs.
		tz := strings.TrimSpace(j.TimeZone)
		if tz == "Local" {
			tz = ""
		}
		if tz != "" {
			normTZ, _, tzErr := validateTimeZone(tz)
			if tzErr != nil {
				return fmt.Errorf("cannot persist own job %d (%s): invalid timezone %q", i+1, SanitizeText(j.ID), SanitizeText(tz))
			}
			tz = normTZ
		}
		j.TimeZone = truncateUTF8Bytes(tz, maxJobSpecTimeZoneBytes)
		j.ConcurrencyPolicy = strings.TrimSpace(j.ConcurrencyPolicy)
		if strings.TrimSpace(j.Color) != "" {
			normColor, ok := normalizeHexColor(j.Color)
			if !ok {
				return fmt.Errorf("cannot persist own job %d (%s): invalid color %q", i+1, SanitizeText(j.ID), SanitizeText(j.Color))
			}
			j.Color = normColor
		} else {
			j.Color = ""
		}
		// Own jobs have no systemd TargetUnit and do not persist fabricated run history.
		j.TargetUnit = ""
		j.LastRun = nil
		j.RecentRuns = nil
		j.HistoryNotCovered = false
		j.HistoryPruned = false
		j.LastScheduleTime = nil
		j.LastSuccessfulTime = nil
		if j.Suspended {
			j.NextRun = nil
		}
		if _, err := json.Marshal(j); err != nil {
			return fmt.Errorf("cannot persist invalid own job %d: %w", i+1, err)
		}
		if _, dup := seenIDs[j.ID]; dup {
			return fmt.Errorf("duplicate own job id %q", SanitizeText(j.ID))
		}
		seenIDs[j.ID] = struct{}{}
		normalized = append(normalized, j)
	}
	env := DumpEnvelope{
		SchemaVersion: CurrentDumpSchemaVersion,
		HostTimeZone:  DetectLocalTimeZone(),
		GeneratedAt:   time.Now().UTC(),
		Jobs:          normalized,
	}
	raw, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return fmt.Errorf("cannot encode own jobs JSON: %w", err)
	}
	raw = append(raw, '\n')
	if len(raw) > maxOwnJobsFileBytes {
		return fmt.Errorf("encoded own jobs exceeds %d-byte limit", maxOwnJobsFileBytes)
	}
	return writeConfigFileAtomic(cleanPath, raw)
}

// Forward-compatible wire structures for jobs.json that ignore unknown fields from
// newer schema versions (M-9) while strictly validating all known schedule/job fields.
type ownJobsEnvelopeWire struct {
	SchemaVersion *int            `json:"schema_version"`
	HostTimeZone  string          `json:"host_timezone"`
	Jobs          json.RawMessage `json:"jobs"`
}

type ownScheduleWire struct {
	Kind      ScheduleKind `json:"kind"`
	CronExpr  string       `json:"cron_expr"`
	Calendars []string     `json:"calendars"`
	Instants  []time.Time  `json:"instants"`
	TimeZone  string       `json:"timezone"`
}

type ownJobWire struct {
	SchemaVersion           int              `json:"schema_version"`
	ID                      string           `json:"id"`
	Source                  string           `json:"source"`
	Title                   string           `json:"title"`
	Alias                   string           `json:"alias"`
	Owner                   string           `json:"owner"`
	Namespace               string           `json:"namespace"`
	RawSchedule             string           `json:"raw_schedule"`
	RawSourceRef            string           `json:"raw_source_ref"`
	ScheduleLabel           string           `json:"schedule_label"`
	TimeZone                string           `json:"timezone"`
	Duration                time.Duration    `json:"duration"`
	Suspended               bool             `json:"suspended"`
	ConcurrencyPolicy       string           `json:"concurrency_policy"`
	StartingDeadlineSeconds *int64           `json:"starting_deadline_seconds"`
	Color                   string           `json:"color"`
	Schedule                *ownScheduleWire `json:"schedule"`
}

func decodeOwnJobsEnvelope(raw []byte, filePath string, now time.Time) (jobs []JobSpec, skipped int, warnings []string) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, 0, []string{"own jobs file is empty; loaded 0 own jobs"}
	}
	if err := rejectDuplicateJSONKeys(trimmed, maxDumpJSONDepth); err != nil {
		return nil, 0, []string{fmt.Sprintf("own jobs file is corrupt (%s); loaded 0 own jobs", SanitizeText(err.Error()))}
	}
	if trimmed[0] != '{' {
		return nil, 0, []string{"own jobs file is corrupt (expected JSON object envelope); loaded 0 own jobs"}
	}

	var env ownJobsEnvelopeWire
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, 0, []string{fmt.Sprintf("own jobs file is corrupt (%s); loaded 0 own jobs", SanitizeText(err.Error()))}
	}
	if env.SchemaVersion == nil || *env.SchemaVersion < 1 {
		return nil, 0, []string{"own jobs file missing valid schema_version (>=1); loaded 0 own jobs"}
	}
	if *env.SchemaVersion > CurrentDumpSchemaVersion {
		// M-9: warn on newer schema version, keep loading compatible known fields.
		warnings = append(warnings, fmt.Sprintf("own jobs file schema_version %d is newer than supported %d; unknown fields ignored", *env.SchemaVersion, CurrentDumpSchemaVersion))
	}

	envHostTZ := ""
	if strings.TrimSpace(env.HostTimeZone) != "" && strings.TrimSpace(env.HostTimeZone) != "Local" {
		if tz, _, err := validateTimeZone(strings.TrimSpace(env.HostTimeZone)); err == nil && tz != "Local" {
			envHostTZ = tz
		}
	}

	rawJobs := bytes.TrimSpace(env.Jobs)
	if len(rawJobs) == 0 || bytes.Equal(rawJobs, []byte("null")) {
		return nil, 0, append(warnings, "own jobs file missing jobs array; loaded 0 own jobs")
	}
	var rawItems []json.RawMessage
	if err := json.Unmarshal(rawJobs, &rawItems); err != nil {
		return nil, 0, append(warnings, "own jobs file has malformed jobs field (expected array); loaded 0 own jobs")
	}

	if now.IsZero() {
		now = time.Now()
	}

	seenIDs := make(map[string]struct{}, min(len(rawItems), maxOwnJobs))
	capWarned := false
	for idx, elem := range rawItems {
		if len(jobs) >= maxOwnJobs {
			skipped++
			if !capWarned {
				warnings = append(warnings, fmt.Sprintf("own jobs cap (%d) reached; remaining entries ignored", maxOwnJobs))
				capWarned = true
			}
			continue
		}
		spec, entryWarn, ok := decodeSingleOwnJob(elem, idx+1, envHostTZ, filePath, now)
		if entryWarn != "" {
			warnings = append(warnings, entryWarn)
		}
		if !ok {
			skipped++
			continue
		}
		if _, dup := seenIDs[spec.ID]; dup {
			skipped++
			warnings = append(warnings, fmt.Sprintf("own jobs entry %d (%s): duplicate id skipped", idx+1, SanitizeText(spec.ID)))
			continue
		}
		seenIDs[spec.ID] = struct{}{}
		jobs = append(jobs, spec)
	}
	return jobs, skipped, warnings
}

func decodeSingleOwnJob(raw json.RawMessage, entryNum int, envHostTZ, filePath string, now time.Time) (JobSpec, string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return JobSpec{}, fmt.Sprintf("own jobs entry %d: expected JSON object; skipped", entryNum), false
	}
	if len(trimmed) > maxJobSpecJSONBytes {
		return JobSpec{}, fmt.Sprintf("own jobs entry %d: exceeds %d-byte cap; skipped", entryNum, maxJobSpecJSONBytes), false
	}

	var w ownJobWire
	if err := json.Unmarshal(trimmed, &w); err != nil {
		return JobSpec{}, fmt.Sprintf("own jobs entry %d: invalid JSON (%s); skipped", entryNum, SanitizeText(err.Error())), false
	}
	var warnNote string
	if w.SchemaVersion < 0 {
		return JobSpec{}, fmt.Sprintf("own jobs entry %d: invalid schema_version %d; skipped", entryNum, w.SchemaVersion), false
	}
	if w.SchemaVersion > CurrentJobSpecSchemaVersion {
		warnNote = fmt.Sprintf("own jobs entry %d (%s): schema_version %d newer than supported %d", entryNum, SanitizeText(w.ID), w.SchemaVersion, CurrentJobSpecSchemaVersion)
	}

	rawID := strings.TrimSpace(w.ID)
	if !validateJobKeyComponent(rawID) {
		return JobSpec{}, fmt.Sprintf("own jobs entry %d: invalid or missing id; skipped", entryNum), false
	}
	id := truncateUTF8Bytes(SanitizeText(rawID), maxJobKeyBytes)
	if !validateJobKeyComponent(id) {
		return JobSpec{}, fmt.Sprintf("own jobs entry %d: invalid sanitized id; skipped", entryNum), false
	}
	title := truncateUTF8Bytes(SanitizeText(w.Title), maxJobSpecTitleBytes)
	if title == "" {
		return JobSpec{}, fmt.Sprintf("own jobs entry %d (%s): missing title; skipped", entryNum, SanitizeText(id)), false
	}
	if w.Schedule == nil {
		return JobSpec{}, fmt.Sprintf("own jobs entry %d (%s): missing schedule; skipped", entryNum, SanitizeText(id)), false
	}
	if w.Duration < 0 {
		return JobSpec{}, fmt.Sprintf("own jobs entry %d (%s): negative duration; skipped", entryNum, SanitizeText(id)), false
	}

	// Normalize timezone (supporting Decision B and --dump imports).
	tz := strings.TrimSpace(w.TimeZone)
	schedTZ := strings.TrimSpace(w.Schedule.TimeZone)
	if tz == "Local" {
		tz = ""
	}
	if schedTZ == "Local" {
		schedTZ = ""
	}
	if tz == "" && schedTZ != "" {
		tz = schedTZ
	}
	if tz == "" && envHostTZ != "" {
		tz = envHostTZ
	}
	if tz != "" {
		normTZ, _, tzErr := validateTimeZone(tz)
		if tzErr != nil {
			return JobSpec{}, fmt.Sprintf("own jobs entry %d (%s): invalid timezone %q; skipped", entryNum, SanitizeText(id), SanitizeText(tz)), false
		}
		tz = normTZ
	}
	if schedTZ == "" && w.Schedule.Kind == ScheduleCron && tz != "" {
		schedTZ = tz
	}

	sched, err := (Schedule{
		Kind:      w.Schedule.Kind,
		CronExpr:  strings.TrimSpace(w.Schedule.CronExpr),
		Calendars: w.Schedule.Calendars,
		Instants:  w.Schedule.Instants,
		TimeZone:  schedTZ,
	}).Validate()
	if err != nil {
		return JobSpec{}, fmt.Sprintf("own jobs entry %d (%s): invalid schedule (%s); skipped", entryNum, SanitizeText(id), SanitizeText(err.Error())), false
	}

	if err := validateJobSpecK8sFields(w.Namespace, w.ConcurrencyPolicy, w.StartingDeadlineSeconds, false, nil); err != nil {
		return JobSpec{}, fmt.Sprintf("own jobs entry %d (%s): %s; skipped", entryNum, SanitizeText(id), SanitizeText(err.Error())), false
	}

	rawSched := strings.TrimSpace(w.RawSchedule)
	if rawSched == "" {
		switch sched.Kind {
		case ScheduleCron:
			rawSched = sched.CronExpr
		case ScheduleCalendar:
			rawSched = strings.Join(sched.Calendars, "; ")
		}
	}
	schedLabel := strings.TrimSpace(w.ScheduleLabel)
	if schedLabel == "" {
		schedLabel = rawSched
	}
	if w.Suspended && !strings.Contains(strings.ToLower(schedLabel), "suspended") {
		if schedLabel == "" {
			schedLabel = "(suspended)"
		} else {
			schedLabel += " (suspended)"
		}
	}

	color := ownJobsDefaultColor
	if strings.TrimSpace(w.Color) != "" {
		if norm, ok := normalizeHexColor(w.Color); ok {
			color = norm
		}
	}

	rawRef := strings.TrimSpace(w.RawSourceRef)
	if rawRef == "" {
		rawRef = "crolendar:" + id
	}

	var nextRun *time.Time
	if !w.Suspended && sched.Kind != ScheduleNone {
		loc := time.Local
		if tz != "" {
			if loadedLoc, lErr := loadCachedLocation(tz); lErr == nil {
				loc = loadedLoc
			}
		}
		if nr, ok := sched.NextOccurrence(now, loc); ok && !nr.IsZero() {
			nrCopy := nr
			nextRun = &nrCopy
		}
	}

	dur := w.Duration
	if dur > MaxDurationLookback {
		dur = MaxDurationLookback
	}

	spec := JobSpec{
		SchemaVersion:           CurrentJobSpecSchemaVersion,
		ID:                      truncateUTF8Bytes(id, maxJobKeyBytes),
		Source:                  OwnJobsSource,
		Title:                   truncateUTF8Bytes(SanitizeText(title), maxJobSpecTitleBytes),
		Alias:                   truncateUTF8Bytes(SanitizeText(w.Alias), maxJobSpecAliasBytes),
		Owner:                   OwnJobsSource,
		Namespace:               truncateUTF8Bytes(SanitizeText(w.Namespace), maxJobSpecOwnerBytes),
		RawSchedule:             truncateUTF8Bytes(SanitizeText(rawSched), maxJobSpecRawScheduleBytes),
		RawSourceRef:            truncateUTF8Bytes(SanitizeText(rawRef), maxJobSpecRawSourceRefBytes),
		ScheduleLabel:           truncateUTF8Bytes(SanitizeText(schedLabel), maxJobSpecScheduleLabelBytes),
		TimeZone:                truncateUTF8Bytes(tz, maxJobSpecTimeZoneBytes),
		Duration:                dur,
		NextRun:                 nextRun,
		Suspended:               w.Suspended,
		ConcurrencyPolicy:       w.ConcurrencyPolicy,
		StartingDeadlineSeconds: w.StartingDeadlineSeconds,
		Color:                   color,
		Schedule:                sched,
	}
	if err := validateJobSpecFields(spec.ID, spec.Source, spec.Title, spec.Alias, spec.Owner, spec.RawSchedule, spec.RawSourceRef, spec.ScheduleLabel, spec.TimeZone, spec.Color, spec.Duration); err != nil {
		return JobSpec{}, fmt.Sprintf("own jobs entry %d (%s): %s; skipped", entryNum, SanitizeText(id), SanitizeText(err.Error())), false
	}
	return spec, warnNote, true
}
