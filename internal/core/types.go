package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
)

// SourceKind classifies every job source into the three-tier taxonomy (U-2, DECIDED 2026-12-02):
// Local (cron, systemd), Host (ssh:<target>), and Cluster (k8s:<context>).
type SourceKind string

const (
	SourceKindLocal   SourceKind = "local"
	SourceKindHost    SourceKind = "host"
	SourceKindCluster SourceKind = "cluster"
)

// ClassifySourceKind maps a provider or job Source identifier to its typed SourceKind.
func ClassifySourceKind(source string) SourceKind {
	clean := sanitizeText(source)
	switch {
	case strings.HasPrefix(clean, sshSourcePrefix):
		return SourceKindHost
	case strings.HasPrefix(clean, k8sSourcePrefix):
		return SourceKindCluster
	default:
		return SourceKindLocal
	}
}

// JobSchedulerKind returns the normalized scheduler/source type for j
// ("cron", "systemd", "anacron", "at", "launchd", "periodic", "crolendar", "k8s", or "other")
// regardless of whether j is local or collected from a remote SSH host.
func JobSchedulerKind(j JobSpec) string {
	src := sanitizeText(j.Source)
	switch ClassifySourceKind(src) {
	case SourceKindCluster:
		return "k8s"
	case SourceKindHost:
		if idx := strings.IndexByte(j.ID, ':'); idx > 0 {
			switch j.ID[:idx] {
			case "cron", "systemd", anacronProviderSource, atProviderSource, launchdProviderSource, periodicProviderSource, OwnJobsSource:
				return j.ID[:idx]
			}
		}
		if owner := sanitizeText(j.Owner); owner != "" {
			if idx := strings.IndexByte(owner, '/'); idx > 0 {
				owner = owner[:idx]
			}
			switch owner {
			case "cron", "systemd", anacronProviderSource, atProviderSource, launchdProviderSource, periodicProviderSource, OwnJobsSource:
				return owner
			}
		}
		if j.Schedule.Kind == ScheduleCalendar {
			return "systemd"
		}
		return "cron"
	default:
		if src == "" {
			return "other"
		}
		return src
	}
}

// JobGroupKeys returns the canonical host-level and scheduler/namespace-level
// group override keys for j (e.g. ("local", "local|systemd"),
// ("ssh:rocky-lab", "ssh:rocky-lab|cron"), ("k8s:prod", "k8s:prod|batch")).
func JobGroupKeys(j JobSpec) (hostGroupKey, schedGroupKey string) {
	src := sanitizeText(j.Source)
	switch ClassifySourceKind(src) {
	case SourceKindHost:
		return src, src + "|" + JobSchedulerKind(j)
	case SourceKindCluster:
		ns := sanitizeText(j.Namespace)
		if ns == "" {
			ns = "k8s"
		}
		return src, src + "|" + ns
	default:
		return "local", "local|" + JobSchedulerKind(j)
	}
}

const (
	CurrentJobSpecSchemaVersion = 1
	DefaultJobColor             = "#0052D4"
	MaxOccurrencesPerQuery      = 100000
	MaxDurationLookback         = 31 * 24 * time.Hour

	defaultJobColor        = DefaultJobColor
	maxOccurrencesPerQuery = MaxOccurrencesPerQuery
	maxDurationLookback    = MaxDurationLookback
)

// JobKey uniquely identifies a job across provider refreshes using its source and ID.
type JobKey struct {
	Source string `json:"source"`
	ID     string `json:"id"`
}

// JobOverride holds user-customized display metadata keyed by JobKey.
type JobOverride struct {
	Alias    string
	HasAlias bool
	Color    string
}

// ProviderResult holds the declarative JobSpecs, non-fatal diagnostics, and optional
// host history summary returned by a JobProvider.ListJobs call.
type ProviderResult struct {
	Jobs               []JobSpec
	Warnings           []string
	SkippedCount       int
	Unavailable        bool     // true when an optional scheduler binary/subsystem is absent in auto mode
	UnavailableSources []string // sub-schedulers unavailable on a composite/remote source (e.g. "cron" on ssh:<host>)
	History            *HistorySummary
	Proposals          *DumpProposalsSummary
}

// JobProvider defines the single read-only adapter contract for all job sources
// (cron, systemd timers, SSH transport, journal, Kubernetes CronJobs, etc.).
// Implementations MUST honor ctx cancellation promptly, return a fast, stable,
// unique Name(), be safe for concurrent ListJobs(ctx) calls, and emit unique
// non-empty JobSpec.ID values within their source namespace.
type JobProvider interface {
	Name() string
	ListJobs(ctx context.Context) (ProviderResult, error)
}

// PreUseScopeWarner is an optional interface implemented by providers (such as
// K8sProvider) that expose a bounded pre-use scope warning derived before any
// network call or credential plugin executes.
type PreUseScopeWarner interface {
	PreUseScopeWarning() string
}

// PreUseConfirmableProvider is an optional interface implemented by providers
// that can pause their first fetch behind an interactive confirmation step
// (a local TTY friction guard per M3, not sandboxing or prevention).
type PreUseConfirmableProvider interface {
	PreUseScopeWarner
	SetRequirePreUseConfirm(require bool)
	NeedsPreUseConfirm() bool
	ConfirmPreUse()
}

// JobSpec is the canonical, JSON-serializable core representation of a scheduled job.
// It contains ZERO function fields: all occurrence computation is performed by the
// single core occurrence engine on JobSpec.Schedule.
// Duration > 0 extends each occurrence across overlapped hour/day cells up to MaxDurationLookback.
type JobSpec struct {
	SchemaVersion           int           `json:"schema_version"`
	ID                      string        `json:"id"`
	Source                  string        `json:"source"`
	Title                   string        `json:"title"`
	Alias                   string        `json:"alias,omitempty"`
	Owner                   string        `json:"owner,omitempty"`
	Namespace               string        `json:"namespace,omitempty"`
	TargetUnit              string        `json:"target_unit,omitempty"`
	RawSchedule             string        `json:"raw_schedule,omitempty"`
	RawSourceRef            string        `json:"raw_source_ref,omitempty"`
	ScheduleLabel           string        `json:"schedule_label,omitempty"`
	TimeZone                string        `json:"timezone,omitempty"`
	Duration                time.Duration `json:"duration,omitempty"`
	NextRun                 *time.Time    `json:"next_run,omitempty"`
	LastRun                 *RunRecord    `json:"last_run,omitempty"`
	RecentRuns              []RunRecord   `json:"recent_runs,omitempty"`
	HistoryNotCovered       bool          `json:"history_not_covered,omitempty"`
	HistoryPruned           bool          `json:"history_pruned,omitempty"`
	LastScheduleTime        *time.Time    `json:"last_schedule_time,omitempty"`
	LastSuccessfulTime      *time.Time    `json:"last_successful_time,omitempty"`
	Suspended               bool          `json:"suspended,omitempty"`
	ConcurrencyPolicy       string        `json:"concurrency_policy,omitempty"`
	StartingDeadlineSeconds *int64        `json:"starting_deadline_seconds,omitempty"`
	Color                   string        `json:"color,omitempty"`
	Schedule                Schedule      `json:"schedule"`
}

type jobSpecJSON struct {
	SchemaVersion           int           `json:"schema_version"`
	ID                      string        `json:"id"`
	Source                  string        `json:"source"`
	Title                   string        `json:"title"`
	Alias                   string        `json:"alias,omitempty"`
	Owner                   string        `json:"owner,omitempty"`
	Namespace               string        `json:"namespace,omitempty"`
	TargetUnit              string        `json:"target_unit,omitempty"`
	RawSchedule             string        `json:"raw_schedule,omitempty"`
	RawSourceRef            string        `json:"raw_source_ref,omitempty"`
	ScheduleLabel           string        `json:"schedule_label,omitempty"`
	TimeZone                string        `json:"timezone,omitempty"`
	Duration                time.Duration `json:"duration,omitempty"`
	NextRun                 *time.Time    `json:"next_run,omitempty"`
	LastRun                 *RunRecord    `json:"last_run,omitempty"`
	RecentRuns              []RunRecord   `json:"recent_runs,omitempty"`
	HistoryNotCovered       bool          `json:"history_not_covered,omitempty"`
	HistoryPruned           bool          `json:"history_pruned,omitempty"`
	LastScheduleTime        *time.Time    `json:"last_schedule_time,omitempty"`
	LastSuccessfulTime      *time.Time    `json:"last_successful_time,omitempty"`
	Suspended               bool          `json:"suspended,omitempty"`
	ConcurrencyPolicy       string        `json:"concurrency_policy,omitempty"`
	StartingDeadlineSeconds *int64        `json:"starting_deadline_seconds,omitempty"`
	Color                   string        `json:"color,omitempty"`
	Schedule                *Schedule     `json:"schedule"`
}

const (
	maxJobSpecTitleBytes = 1024
	maxJobSpecAliasBytes = 1024
	// MaxJobSpecOwnerBytes is the max byte length for Owner / Namespace fields.
	MaxJobSpecOwnerBytes       = 256
	maxJobSpecOwnerBytes       = MaxJobSpecOwnerBytes
	maxJobSpecRawScheduleBytes = 16 * 1024
	// MaxJobSpecRawSourceRefBytes is the max byte length for RawSourceRef.
	MaxJobSpecRawSourceRefBytes  = 1024
	maxJobSpecRawSourceRefBytes  = MaxJobSpecRawSourceRefBytes
	maxJobSpecScheduleLabelBytes = 1024
	maxJobSpecTimeZoneBytes      = 128
	maxJobSpecColorBytes         = 32
)

func validateJobSpecFields(id, source, title, alias, owner, rawSched, rawRef, schedLabel, tz, color string, duration time.Duration) error {
	if id == "" || len(id) > maxJobKeyBytes {
		return fmt.Errorf("invalid job_spec id (must be 1..%d bytes)", maxJobKeyBytes)
	}
	if source == "" || len(source) > maxJobKeyBytes {
		return fmt.Errorf("invalid job_spec source (must be 1..%d bytes)", maxJobKeyBytes)
	}
	if title == "" || len(title) > maxJobSpecTitleBytes {
		return fmt.Errorf("invalid job_spec title (must be 1..%d bytes)", maxJobSpecTitleBytes)
	}
	if duration < 0 {
		return errors.New("job_spec duration must be non-negative")
	}
	if len(alias) > maxJobSpecAliasBytes || len(owner) > maxJobSpecOwnerBytes || len(rawSched) > maxJobSpecRawScheduleBytes || len(rawRef) > maxJobSpecRawSourceRefBytes || len(schedLabel) > maxJobSpecScheduleLabelBytes || len(tz) > maxJobSpecTimeZoneBytes || len(color) > maxJobSpecColorBytes {
		return errors.New("job_spec metadata field exceeds maximum allowed length")
	}
	if _, _, err := validateTimeZone(tz); err != nil {
		return fmt.Errorf("invalid job_spec timezone: %w", err)
	}
	if color != "" {
		if _, ok := normalizeHexColor(color); !ok {
			return errors.New("invalid job_spec color (must be #RGB or #RRGGBB)")
		}
	}
	return nil
}

// MarshalJSON validates JobSpec and encodes it with SchemaVersion == CurrentJobSpecSchemaVersion.
// Non-zero unsupported schema versions and malformed schedules are rejected so every marshaled
// JobSpec is guaranteed to satisfy UnmarshalJSON.
func (j JobSpec) MarshalJSON() ([]byte, error) {
	ver := j.SchemaVersion
	if ver == 0 {
		ver = CurrentJobSpecSchemaVersion
	} else if ver != CurrentJobSpecSchemaVersion {
		return nil, fmt.Errorf("unsupported job_spec schema_version %d (expected %d)", ver, CurrentJobSpecSchemaVersion)
	}
	if err := validateJobSpecFields(j.ID, j.Source, j.Title, j.Alias, j.Owner, j.RawSchedule, j.RawSourceRef, j.ScheduleLabel, j.TimeZone, j.Color, j.Duration); err != nil {
		return nil, err
	}
	if len(j.TargetUnit) > maxJobKeyBytes {
		return nil, fmt.Errorf("job_spec target_unit exceeds %d-byte limit", maxJobKeyBytes)
	}
	if err := validateJobSpecK8sFields(j.Namespace, j.ConcurrencyPolicy, j.StartingDeadlineSeconds, j.Suspended, j.NextRun); err != nil {
		return nil, err
	}
	if j.LastRun != nil {
		if err := validateRunRecord(*j.LastRun); err != nil {
			return nil, fmt.Errorf("invalid job_spec last_run: %w", err)
		}
	}
	if len(j.RecentRuns) > MaxRunRecordsPerJob {
		return nil, fmt.Errorf("job_spec recent_runs exceeds %d cap", MaxRunRecordsPerJob)
	}
	for i, rr := range j.RecentRuns {
		if err := validateRunRecord(rr); err != nil {
			return nil, fmt.Errorf("invalid job_spec recent_runs[%d]: %w", i, err)
		}
	}
	validSched, err := j.Schedule.Validate()
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(jobSpecJSON{
		SchemaVersion:           ver,
		ID:                      j.ID,
		Source:                  j.Source,
		Title:                   j.Title,
		Alias:                   j.Alias,
		Owner:                   j.Owner,
		Namespace:               j.Namespace,
		TargetUnit:              j.TargetUnit,
		RawSchedule:             j.RawSchedule,
		RawSourceRef:            j.RawSourceRef,
		ScheduleLabel:           j.ScheduleLabel,
		TimeZone:                j.TimeZone,
		Duration:                j.Duration,
		NextRun:                 j.NextRun,
		LastRun:                 j.LastRun,
		RecentRuns:              j.RecentRuns,
		HistoryNotCovered:       j.HistoryNotCovered,
		HistoryPruned:           j.HistoryPruned,
		LastScheduleTime:        j.LastScheduleTime,
		LastSuccessfulTime:      j.LastSuccessfulTime,
		Suspended:               j.Suspended,
		ConcurrencyPolicy:       j.ConcurrencyPolicy,
		StartingDeadlineSeconds: j.StartingDeadlineSeconds,
		Color:                   j.Color,
		Schedule:                &validSched,
	})
	if err != nil {
		return nil, err
	}
	if len(data) > maxJobSpecJSONBytes {
		return nil, fmt.Errorf("marshaled job_spec JSON exceeds %d-byte limit", maxJobSpecJSONBytes)
	}
	return data, nil
}

// UnmarshalJSON decodes JobSpec, strictly enforcing payload size, unknown-field rejection,
// SchemaVersion, required identity fields, metadata length bounds, and Schedule validation.
func (j *JobSpec) UnmarshalJSON(data []byte) error {
	if len(data) > maxJobSpecJSONBytes {
		return fmt.Errorf("job_spec JSON exceeds %d-byte limit", maxJobSpecJSONBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var raw jobSpecJSON
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("job_spec JSON contains trailing data")
	}
	if raw.SchemaVersion != CurrentJobSpecSchemaVersion {
		return fmt.Errorf("unsupported job_spec schema_version %d (expected %d)", raw.SchemaVersion, CurrentJobSpecSchemaVersion)
	}
	if raw.Schedule == nil {
		return errors.New("job_spec missing required schedule field")
	}
	if err := validateJobSpecFields(raw.ID, raw.Source, raw.Title, raw.Alias, raw.Owner, raw.RawSchedule, raw.RawSourceRef, raw.ScheduleLabel, raw.TimeZone, raw.Color, raw.Duration); err != nil {
		return err
	}
	if len(raw.TargetUnit) > maxJobKeyBytes {
		return fmt.Errorf("job_spec target_unit exceeds %d-byte limit", maxJobKeyBytes)
	}
	if err := validateJobSpecK8sFields(raw.Namespace, raw.ConcurrencyPolicy, raw.StartingDeadlineSeconds, raw.Suspended, raw.NextRun); err != nil {
		return err
	}
	if raw.LastRun != nil {
		if err := validateRunRecord(*raw.LastRun); err != nil {
			return fmt.Errorf("invalid job_spec last_run: %w", err)
		}
	}
	if len(raw.RecentRuns) > MaxRunRecordsPerJob {
		return fmt.Errorf("job_spec recent_runs exceeds %d cap", MaxRunRecordsPerJob)
	}
	for i, rr := range raw.RecentRuns {
		if err := validateRunRecord(rr); err != nil {
			return fmt.Errorf("invalid job_spec recent_runs[%d]: %w", i, err)
		}
	}
	*j = JobSpec{
		SchemaVersion:           raw.SchemaVersion,
		ID:                      raw.ID,
		Source:                  raw.Source,
		Title:                   raw.Title,
		Alias:                   raw.Alias,
		Owner:                   raw.Owner,
		Namespace:               raw.Namespace,
		TargetUnit:              raw.TargetUnit,
		RawSchedule:             raw.RawSchedule,
		RawSourceRef:            raw.RawSourceRef,
		ScheduleLabel:           raw.ScheduleLabel,
		TimeZone:                raw.TimeZone,
		Duration:                raw.Duration,
		NextRun:                 raw.NextRun,
		LastRun:                 raw.LastRun,
		RecentRuns:              raw.RecentRuns,
		HistoryNotCovered:       raw.HistoryNotCovered,
		HistoryPruned:           raw.HistoryPruned,
		LastScheduleTime:        raw.LastScheduleTime,
		LastSuccessfulTime:      raw.LastSuccessfulTime,
		Suspended:               raw.Suspended,
		ConcurrencyPolicy:       raw.ConcurrencyPolicy,
		StartingDeadlineSeconds: raw.StartingDeadlineSeconds,
		Color:                   raw.Color,
		Schedule:                *raw.Schedule,
	}
	return nil
}

func validateJobSpecK8sFields(ns, policy string, deadline *int64, suspended bool, nextRun *time.Time) error {
	if len(ns) > maxJobSpecOwnerBytes {
		return fmt.Errorf("job_spec namespace exceeds %d-byte limit", maxJobSpecOwnerBytes)
	}
	switch policy {
	case "", "Allow", "Forbid", "Replace":
	default:
		return errors.New("invalid job_spec concurrency_policy")
	}
	if deadline != nil && *deadline < 0 {
		return errors.New("job_spec starting_deadline_seconds must be non-negative")
	}
	if suspended && nextRun != nil && !nextRun.IsZero() {
		return errors.New("suspended job_spec must not carry a next_run timestamp")
	}
	return nil
}

// SourceKind returns the typed SourceKind (Local, Host, Cluster) for j (U-2).
func (j JobSpec) SourceKind() SourceKind {
	return ClassifySourceKind(j.Source)
}

// IsDeadlineConstrained reports whether j specifies a startingDeadlineSeconds (K-4).
func (j JobSpec) IsDeadlineConstrained() bool {
	return j.StartingDeadlineSeconds != nil && *j.StartingDeadlineSeconds >= 0
}

// IsOccurrenceDeadlineAffected reports whether a scheduled occurrence falls outside
// the job's startingDeadlineSeconds window relative to refTime (K-4: scheduled, not certain).
// Compares wall-clock seconds/nanoseconds directly (ignoring monotonic readings so backward
// wall-clock steps cannot underflow) with unsigned uint64 math across the full int64 range.
func (j JobSpec) IsOccurrenceDeadlineAffected(occ, refTime time.Time) bool {
	if j.StartingDeadlineSeconds == nil || *j.StartingDeadlineSeconds < 0 {
		return false
	}
	if occ.IsZero() || refTime.IsZero() {
		return false
	}
	occSec, occNano := occ.Unix(), occ.Nanosecond()
	refSec, refNano := refTime.Unix(), refTime.Nanosecond()
	if refSec < occSec || (refSec == occSec && refNano <= occNano) {
		return false
	}
	// Guaranteed refSec > occSec || (refSec == occSec && refNano > occNano);
	// unsigned subtraction is exact across the full int64 Unix range with zero underflow/overflow.
	diffSec := uint64(refSec) - uint64(occSec)
	var diffNano int
	if refNano < occNano {
		diffSec--
		diffNano = int(time.Second) + refNano - occNano
	} else {
		diffNano = refNano - occNano
	}
	deadlineSec := uint64(*j.StartingDeadlineSeconds)
	return diffSec > deadlineSec || (diffSec == deadlineSec && diffNano > 0)
}

// HasDeadlineAffectedOccurrenceOnDay reports whether j has any scheduled occurrence
// on calendar day (in day's viewer timezone) that falls outside its startingDeadlineSeconds
// relative to refTime (K-4).
func (j JobSpec) HasDeadlineAffectedOccurrenceOnDay(day, refTime time.Time) bool {
	if !j.IsDeadlineConstrained() || j.Suspended {
		return false
	}
	loc := day.Location()
	if loc == nil {
		loc = time.Local
	}
	start := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, loc)
	end := start.AddDate(0, 0, 1)
	for _, occ := range j.OccurrencesInRange(start, end) {
		if j.IsOccurrenceDeadlineAffected(occ, refTime) {
			return true
		}
	}
	return false
}

// PolicySummary formats Kubernetes concurrencyPolicy and startingDeadlineSeconds cleanly (K-4).
func (j JobSpec) PolicySummary() string {
	var parts []string
	if p := sanitizeText(j.ConcurrencyPolicy); p != "" {
		parts = append(parts, p)
	}
	if j.StartingDeadlineSeconds != nil && *j.StartingDeadlineSeconds >= 0 {
		parts = append(parts, fmt.Sprintf("deadline %ds (scheduled, not certain)", *j.StartingDeadlineSeconds))
	}
	return strings.Join(parts, " · ")
}

// Key returns the stable source-namespaced identifier for settings mapping.
func (j JobSpec) Key() JobKey {
	return JobKey{
		Source: j.Source,
		ID:     j.ID,
	}
}

// HasStableKey reports whether the job carries a non-empty ID safe for settings overrides.
func (j JobSpec) HasStableKey() bool {
	return j.ID != ""
}

// Location resolves the job's IANA timezone, falling back to time.Local.
func (j JobSpec) Location() *time.Location {
	if j.TimeZone == "" {
		return time.Local
	}
	if j.TimeZone == "UTC" {
		return time.UTC
	}
	if tz := sanitizeText(j.TimeZone); tz != "" {
		if loc, err := loadCachedLocation(tz); err == nil {
			return loc
		}
	}
	return time.Local
}

// EffectiveLocation resolves j.TimeZone, falling back to fallback (or time.Local).
func (j JobSpec) EffectiveLocation(fallback *time.Location) *time.Location {
	if j.TimeZone == "" {
		if fallback != nil {
			return fallback
		}
		return time.Local
	}
	if j.TimeZone == "UTC" {
		return time.UTC
	}
	if tz := sanitizeText(j.TimeZone); tz != "" {
		if loc, err := loadCachedLocation(tz); err == nil {
			return loc
		}
	}
	if fallback != nil {
		return fallback
	}
	return time.Local
}

// DisplayName returns the sanitized alias when set, otherwise the sanitized title.
func (j JobSpec) DisplayName() string {
	if name := sanitizeText(j.Alias); name != "" {
		return name
	}
	if title := sanitizeText(j.Title); title != "" {
		return title
	}
	return "Untitled Job"
}

// DisplaySchedule returns a sanitized schedule label for UI rendering.
func (j JobSpec) DisplaySchedule() string {
	if sched := sanitizeText(j.ScheduleLabel); sched != "" {
		return sched
	}
	if raw := sanitizeText(j.RawSchedule); raw != "" {
		return raw
	}
	return "Unscheduled"
}

// DisplaySource returns a sanitized source tag (empty if none).
// For Kubernetes cluster jobs, appends "/<namespace>" so namespace is always visible (K-9).
func (j JobSpec) DisplaySource() string {
	src := sanitizeText(j.Source)
	ns := sanitizeText(j.Namespace)
	if ns != "" && strings.HasPrefix(src, k8sSourcePrefix) {
		return src + "/" + ns
	}
	return src
}

// DisplayColor returns a validated #RRGGBB hex color or the default accent color.
func (j JobSpec) DisplayColor() string {
	if hex, ok := normalizeHexColor(j.Color); ok {
		return hex
	}
	return defaultJobColor
}

func (j JobSpec) clampedDuration() time.Duration {
	if j.Duration <= 0 {
		return 0
	}
	if j.Duration > maxDurationLookback {
		return maxDurationLookback
	}
	return j.Duration
}

// HasOccurrenceInRange reports whether the job has at least one occurrence inside
// half-open [start, end) via the single core occurrence engine.
// Suspended jobs never produce upcoming occurrences (K-3).
func (j JobSpec) HasOccurrenceInRange(start, end time.Time) bool {
	if j.Suspended {
		return false
	}
	return j.Schedule.HasOccurrenceInRange(start, end, j.Location())
}

// OccurrencesInRange returns chronological occurrences inside half-open [start, end)
// via the single core occurrence engine, capped at MaxOccurrencesPerQuery.
// Suspended jobs never produce upcoming occurrences (K-3).
func (j JobSpec) OccurrencesInRange(start, end time.Time) []time.Time {
	if j.Suspended {
		return nil
	}
	return j.Schedule.OccurrencesInRange(start, end, j.Location())
}

// NextNOccurrences returns at most limit chronological occurrences inside half-open
// [start, end) via the single core occurrence engine, stopping early once limit+1
// occurrences are found. Suspended jobs never produce occurrences (K-3, M-3/M-5).
func (j JobSpec) NextNOccurrences(start, end time.Time, limit int) ([]time.Time, bool) {
	if j.Suspended {
		return nil, false
	}
	return j.Schedule.NextNOccurrences(start, end, limit, j.Location())
}

// BoundedOccurrences returns occurrences over [start-clampedDuration, end) capped at MaxOccurrencesPerQuery.
func (j JobSpec) BoundedOccurrences(start, end time.Time) []time.Time {
	queryStart := start.Add(-j.clampedDuration())
	occs := j.OccurrencesInRange(queryStart, end)
	if len(occs) > maxOccurrencesPerQuery {
		return occs[:maxOccurrencesPerQuery]
	}
	return occs
}

func occurrenceOverlaps(occ time.Time, dur time.Duration, winStart, winEnd time.Time) bool {
	if dur <= 0 {
		return !occ.Before(winStart) && occ.Before(winEnd)
	}
	return occ.Before(winEnd) && occ.Add(dur).After(winStart)
}

// OccursOnDay reports whether the job has at least one occurrence overlapping day (Decision B).
func (j JobSpec) OccursOnDay(day time.Time) bool {
	loc := day.Location()
	if loc == nil {
		loc = time.Local
	}
	start := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, loc)
	end := start.AddDate(0, 0, 1)
	dur := j.clampedDuration()

	if dur == 0 {
		return j.HasOccurrenceInRange(start, end)
	}
	for _, occ := range j.BoundedOccurrences(start, end) {
		if occurrenceOverlaps(occ, dur, start, end) {
			return true
		}
	}
	return false
}

// OccursInHour reports whether the job has at least one occurrence overlapping hour (Decision B).
func (j JobSpec) OccursInHour(hour time.Time) bool {
	start, end, ok := wallHourSpan(hour, hour.Hour())
	if !ok {
		return false
	}
	dur := j.clampedDuration()
	if dur == 0 {
		return j.HasOccurrenceInRange(start, end)
	}
	for _, occ := range j.BoundedOccurrences(start, end) {
		if occurrenceOverlaps(occ, dur, start, end) {
			return true
		}
	}
	return false
}

// JobsForDay returns all jobs occurring on the given calendar day.
func JobsForDay(jobs []JobSpec, day time.Time) []JobSpec {
	var active []JobSpec
	for _, job := range jobs {
		if job.OccursOnDay(day) {
			active = append(active, job)
		}
	}
	return active
}

// JobsForHour returns all jobs occurring within the given hour slot.
func JobsForHour(jobs []JobSpec, hour time.Time) []JobSpec {
	var active []JobSpec
	for _, job := range jobs {
		if job.OccursInHour(hour) {
			active = append(active, job)
		}
	}
	return active
}

// IndexDayJobs pre-computes per-day active jobs over [startDay, startDay+numDays)
// in viewer timezone (Decision B).
func IndexDayJobs(jobs []JobSpec, startDay time.Time, numDays int) [][]JobSpec {
	return indexDayJobs(jobs, startDay, numDays)
}

func indexDayJobs(jobs []JobSpec, startDay time.Time, numDays int) [][]JobSpec {
	if numDays <= 0 {
		return nil
	}
	grid := make([][]JobSpec, numDays)
	if len(jobs) == 0 {
		return grid
	}
	loc := startDay.Location()
	if loc == nil {
		loc = time.Local
	}
	start := time.Date(startDay.Year(), startDay.Month(), startDay.Day(), 0, 0, 0, 0, loc)
	end := start.AddDate(0, 0, numDays)
	dayDates := make([]time.Time, numDays)
	dayEnds := make([]time.Time, numDays)
	for d := 0; d < numDays; d++ {
		dayDates[d] = start.AddDate(0, 0, d)
		dayEnds[d] = start.AddDate(0, 0, d+1)
	}

	for _, job := range jobs {
		if job.Suspended {
			continue
		}
		dur := job.clampedDuration()
		if dur == 0 {
			jobLoc := job.Location()
			if numDays > 1 && numDays <= maxSearchDays-2 && !job.Schedule.HasOccurrenceInRange(start, end, jobLoc) {
				continue
			}
			for d := 0; d < numDays; d++ {
				if job.Schedule.HasOccurrenceInRange(dayDates[d], dayEnds[d], jobLoc) {
					grid[d] = append(grid[d], job)
				}
			}
			continue
		}
		seen := make([]bool, numDays)
		for _, occ := range job.BoundedOccurrences(start, end) {
			if !occurrenceOverlaps(occ, dur, start, end) {
				continue
			}
			for d := 0; d < numDays; d++ {
				if !seen[d] && occurrenceOverlaps(occ, dur, dayDates[d], dayEnds[d]) {
					seen[d] = true
					grid[d] = append(grid[d], job)
				}
			}
		}
	}
	return grid
}

type hourSpan struct {
	start time.Time
	end   time.Time
	ok    bool
}

func buildHourSpans(start time.Time, numDays int) ([]time.Time, [][24]hourSpan) {
	dayDates := make([]time.Time, numDays)
	spans := make([][24]hourSpan, numDays)
	for d := 0; d < numDays; d++ {
		dayDates[d] = start.AddDate(0, 0, d)
		for h := 0; h < 24; h++ {
			s, e, ok := wallHourSpan(dayDates[d], h)
			spans[d][h] = hourSpan{start: s, end: e, ok: ok}
		}
	}
	return dayDates, spans
}

// HourSlotSummary stores the bounded visual summary of an hour cell (at most 2
// displayed jobs plus total count), eliminating O(jobs * 168) slice allocations
// when rendering dense schedules in Week and Day views.
type HourSlotSummary struct {
	First [2]JobSpec
	Count int
}

func markSpanOverlap(
	record func(d, h int, job JobSpec),
	seen [][24]bool,
	dayDates []time.Time,
	spans [][24]hourSpan,
	numDays int,
	loc *time.Location,
	occ time.Time,
	dur time.Duration,
	job JobSpec,
) {
	occEnd := occ.Add(dur)
	dStart := 0
	if !occ.Before(dayDates[0]) {
		localOcc := occ.In(loc)
		found := false
		for d := 0; d < numDays; d++ {
			if sameDay(localOcc, dayDates[d]) {
				dStart = d
				found = true
				break
			}
		}
		if !found {
			return
		}
	}
	for d := dStart; d < numDays; d++ {
		for h := 0; h < 24; h++ {
			sp := spans[d][h]
			if !sp.ok {
				continue
			}
			if !sp.start.Before(occEnd) {
				return
			}
			if !seen[d][h] && occurrenceOverlaps(occ, dur, sp.start, sp.end) {
				seen[d][h] = true
				record(d, h, job)
			}
		}
	}
}

func visitHourGrid(jobs []JobSpec, startDay time.Time, numDays int, record func(d, h int, job JobSpec)) {
	if numDays <= 0 || len(jobs) == 0 {
		return
	}
	loc := startDay.Location()
	if loc == nil {
		loc = time.Local
	}
	start := time.Date(startDay.Year(), startDay.Month(), startDay.Day(), 0, 0, 0, 0, loc)
	end := start.AddDate(0, 0, numDays)
	dayDates, spans := buildHourSpans(start, numDays)
	dayStarts := make([]time.Time, numDays)
	dayEnds := make([]time.Time, numDays)
	dayHasSpan := make([]bool, numDays)
	var gridStart, gridEnd time.Time
	gridHasSpan := false
	for d := 0; d < numDays; d++ {
		for h := 0; h < 24; h++ {
			sp := spans[d][h]
			if !sp.ok {
				continue
			}
			if !dayHasSpan[d] {
				dayStarts[d] = sp.start
				dayEnds[d] = sp.end
				dayHasSpan[d] = true
			} else {
				if sp.start.Before(dayStarts[d]) {
					dayStarts[d] = sp.start
				}
				if sp.end.After(dayEnds[d]) {
					dayEnds[d] = sp.end
				}
			}
		}
		if dayHasSpan[d] {
			if !gridHasSpan {
				gridStart = dayStarts[d]
				gridEnd = dayEnds[d]
				gridHasSpan = true
			} else {
				if dayStarts[d].Before(gridStart) {
					gridStart = dayStarts[d]
				}
				if dayEnds[d].After(gridEnd) {
					gridEnd = dayEnds[d]
				}
			}
		}
	}

	for _, job := range jobs {
		if job.Suspended {
			continue
		}
		dur := job.clampedDuration()
		if dur == 0 {
			if !gridHasSpan {
				continue
			}
			jobLoc := job.Location()
			if numDays <= maxSearchDays-2 && !job.Schedule.HasOccurrenceInRange(gridStart, gridEnd, jobLoc) {
				continue
			}
			for d := 0; d < numDays; d++ {
				if !dayHasSpan[d] {
					continue
				}
				if numDays > 1 && !job.Schedule.HasOccurrenceInRange(dayStarts[d], dayEnds[d], jobLoc) {
					continue
				}
				for h := 0; h < 24; h++ {
					sp := spans[d][h]
					if sp.ok && job.Schedule.HasOccurrenceInRange(sp.start, sp.end, jobLoc) {
						record(d, h, job)
					}
				}
			}
			continue
		}
		seen := make([][24]bool, numDays)
		for _, occ := range job.BoundedOccurrences(start, end) {
			if !occurrenceOverlaps(occ, dur, start, end) {
				continue
			}
			markSpanOverlap(record, seen, dayDates, spans, numDays, loc, occ, dur, job)
		}
	}
}

// IndexHourGrid pre-computes a [numDays][24] hour grid over [startDay, startDay+numDays)
// under Decision B semantics (job timeline for matching, viewer timeline for display).
func IndexHourGrid(jobs []JobSpec, startDay time.Time, numDays int) [][24][]JobSpec {
	return indexHourGrid(jobs, startDay, numDays)
}

func indexHourGrid(jobs []JobSpec, startDay time.Time, numDays int) [][24][]JobSpec {
	if numDays <= 0 {
		return nil
	}
	grid := make([][24][]JobSpec, numDays)
	visitHourGrid(jobs, startDay, numDays, func(d, h int, job JobSpec) {
		grid[d][h] = append(grid[d][h], job)
	})
	return grid
}

// IndexWeekHourSlots pre-computes bounded 7x24 hour summaries for Week rendering.
func IndexWeekHourSlots(jobs []JobSpec, weekStart time.Time) [7][24]HourSlotSummary {
	return indexWeekHourSlots(jobs, weekStart)
}

func indexWeekHourSlots(jobs []JobSpec, weekStart time.Time) [7][24]HourSlotSummary {
	var slots [7][24]HourSlotSummary
	visitHourGrid(jobs, weekStart, 7, func(d, h int, job JobSpec) {
		s := &slots[d][h]
		if s.Count < 2 {
			s.First[s.Count] = job
		}
		s.Count++
	})
	return slots
}

// IndexDayHourSlots pre-computes bounded 24-hour summaries for Day rendering.
func IndexDayHourSlots(jobs []JobSpec, day time.Time) [24]HourSlotSummary {
	return indexDayHourSlots(jobs, day)
}

func indexDayHourSlots(jobs []JobSpec, day time.Time) [24]HourSlotSummary {
	var slots [24]HourSlotSummary
	visitHourGrid(jobs, day, 1, func(d, h int, job JobSpec) {
		if d != 0 {
			return
		}
		s := &slots[h]
		if s.Count < 2 {
			s.First[s.Count] = job
		}
		s.Count++
	})
	return slots
}

// IndexWeekJobs pre-computes a 7x24 hour grid for the week starting at weekStart.
func IndexWeekJobs(jobs []JobSpec, weekStart time.Time) [7][24][]JobSpec {
	var grid [7][24][]JobSpec
	rows := indexHourGrid(jobs, weekStart, 7)
	for d := 0; d < 7 && d < len(rows); d++ {
		grid[d] = rows[d]
	}
	return grid
}

// IndexDayHourJobs pre-computes a 24-hour grid for a single calendar day.
func IndexDayHourJobs(jobs []JobSpec, day time.Time) [24][]JobSpec {
	var dayGrid [24][]JobSpec
	rows := indexHourGrid(jobs, day, 1)
	if len(rows) > 0 {
		dayGrid = rows[0]
	}
	return dayGrid
}

// FormatDayCountLabel formats a human-readable job count badge ("1 job" / "N jobs").
func FormatDayCountLabel(n int) string {
	if n == 1 {
		return "1 job"
	}
	return fmt.Sprintf("%d jobs", n)
}
