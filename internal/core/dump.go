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
	// CurrentDumpSchemaVersion is the wire schema version emitted by `crolendar --dump`
	// and validated strictly by the SSH transport provider.
	CurrentDumpSchemaVersion = 1

	maxDumpJSONBytes     = 4 * 1024 * 1024 // 4 MiB hard stdout cap
	maxDumpJobs          = 6000            // cron (2000) + systemd (2000) + k8s (2000)
	maxDumpStatuses      = 64
	maxDumpWarnings      = 64
	maxDumpJSONDepth     = 32
	maxDumpErrorMsgBytes = 512
)

// DumpProviderStatus is the JSON-serializable mirror of ProviderStatus inside a DumpEnvelope.
type DumpProviderStatus struct {
	Name         string          `json:"name"`
	Kind         SourceKind      `json:"kind,omitempty"`
	Count        int             `json:"count"`
	SkippedCount int             `json:"skipped_count,omitempty"`
	Unavailable  bool            `json:"unavailable,omitempty"`
	Warnings     []string        `json:"warnings,omitempty"`
	Error        string          `json:"error,omitempty"`
	History      *HistorySummary `json:"history,omitempty"`
}

// DumpEnvelope is the versioned stdout wire format produced by `crolendar --dump`
// and consumed by remote transports (SSH).
type DumpEnvelope struct {
	SchemaVersion int                   `json:"schema_version"`
	HostTimeZone  string                `json:"host_timezone,omitempty"`
	GeneratedAt   time.Time             `json:"generated_at"`
	Jobs          []JobSpec             `json:"jobs"`
	Statuses      []DumpProviderStatus  `json:"statuses,omitempty"`
	History       *HistorySummary       `json:"history,omitempty"`
	Proposals     *DumpProposalsSummary `json:"proposals,omitempty"`
	Warnings      []string              `json:"warnings,omitempty"`
}

// DetectLocalTimeZone resolves the current host's IANA timezone name so remote
// timezone-less schedules (cron without CRON_TZ, OnCalendar without TZ) carry
// their real host timezone across the wire (TR-7).
func DetectLocalTimeZone() string {
	tryTZ := func(candidate string) string {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || candidate == "Local" || strings.HasPrefix(candidate, ":") {
			return ""
		}
		tz, _, err := validateTimeZone(candidate)
		if err != nil || tz == "" || tz == "Local" {
			return ""
		}
		return tz
	}

	if tz := tryTZ(os.Getenv("TZ")); tz != "" {
		return tz
	}
	if tz := tryTZ(time.Local.String()); tz != "" {
		return tz
	}

	// On Linux/Unix, time.Local.String() is often literally "Local"; inspect
	// /etc/localtime symlink target or /etc/timezone for the canonical IANA zone.
	if target, err := os.Readlink("/etc/localtime"); err == nil {
		clean := filepath.ToSlash(target)
		if idx := strings.LastIndex(clean, "zoneinfo/"); idx >= 0 {
			if tz := tryTZ(clean[idx+len("zoneinfo/"):]); tz != "" {
				return tz
			}
		}
	}
	if raw, err := os.ReadFile("/etc/timezone"); err == nil && len(raw) <= 256 {
		if tz := tryTZ(string(raw)); tz != "" {
			return tz
		}
	}

	// Bare containers with no zoneinfo symlink often run in true UTC (offset 0
	// year-round with zone name "UTC", avoiding winter GMT/WET zones like London
	// that shift for DST in summer).
	now := time.Now()
	janName, janOff := time.Date(now.Year(), 1, 1, 0, 0, 0, 0, time.Local).Zone()
	julName, julOff := time.Date(now.Year(), 7, 1, 0, 0, 0, 0, time.Local).Zone()
	if janOff == 0 && julOff == 0 && janName == "UTC" && julName == "UTC" {
		return "UTC"
	}
	return ""
}

// BuildDumpEnvelope assembles a versioned DumpEnvelope from a ProviderLoadResult,
// stamping hostTZ onto any job that has an empty or "Local" TimeZone so remote
// schedules retain their originating host timezone under Decision B (TR-7).
func BuildDumpEnvelope(res ProviderLoadResult, hostTZ string, now time.Time) (DumpEnvelope, error) {
	validHostTZ, _, err := validateTimeZone(hostTZ)
	if err != nil {
		validHostTZ = ""
	}
	if validHostTZ == "Local" {
		validHostTZ = ""
	}

	jobs := make([]JobSpec, 0, min(len(res.Jobs), maxDumpJobs))
	omittedTotal := 0
	omittedBySource := make(map[string]int)
	for _, j := range res.Jobs {
		if len(jobs) >= maxDumpJobs {
			omittedTotal++
			if j.Source != "" {
				omittedBySource[j.Source]++
			}
			continue
		}
		if j.SchemaVersion == 0 {
			j.SchemaVersion = CurrentJobSpecSchemaVersion
		}
		// TR-7 vs K-2: stamp hostTZ onto timezone-less local schedules, but NEVER overwrite
		// empty TimeZone on Kubernetes cluster jobs or ScheduleNone jobs (e.g. unknown spec.timeZone).
		if j.SourceKind() != SourceKindCluster && j.Schedule.Kind != ScheduleNone {
			if j.TimeZone == "" || j.TimeZone == "Local" {
				j.TimeZone = validHostTZ
			}
			if j.Schedule.TimeZone == "Local" {
				j.Schedule.TimeZone = validHostTZ
				if compiled, err := j.Schedule.Validate(); err == nil {
					j.Schedule = compiled
				}
			}
		}
		jobs = append(jobs, j)
	}

	statuses := make([]DumpProviderStatus, 0, min(len(res.Statuses), maxDumpStatuses))
	for _, st := range res.Statuses {
		if len(statuses) >= maxDumpStatuses {
			break
		}
		errMsg := ""
		if st.Err != nil {
			errMsg = truncateUTF8Bytes(SanitizeText(st.Err.Error()), maxDumpErrorMsgBytes)
		}
		var stHist *HistorySummary
		if st.History != nil {
			hCopy := *st.History
			stHist = &hCopy
		}
		count := st.Count
		skipped := st.SkippedCount
		if om := omittedBySource[st.Name]; om > 0 {
			if om >= count {
				count = 0
			} else {
				count -= om
			}
			skipped += om
		}
		statuses = append(statuses, DumpProviderStatus{
			Name:         truncateUTF8Bytes(SanitizeText(st.Name), maxJobKeyBytes),
			Kind:         st.Kind,
			Count:        count,
			SkippedCount: skipped,
			Unavailable:  st.Unavailable,
			Warnings:     sanitizeAndCapWarnings(st.Warnings),
			Error:        errMsg,
			History:      stHist,
		})
	}

	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	var histPtr *HistorySummary
	if res.History.Availability != "" {
		hCopy := res.History
		histPtr = &hCopy
	}

	var envWarnings []string
	if omittedTotal > 0 {
		envWarnings = append(envWarnings, fmt.Sprintf("dump truncated at %d jobs (%d omitted)", maxDumpJobs, omittedTotal))
	}

	return DumpEnvelope{
		SchemaVersion: CurrentDumpSchemaVersion,
		HostTimeZone:  validHostTZ,
		GeneratedAt:   now,
		Jobs:          jobs,
		Statuses:      statuses,
		History:       histPtr,
		Warnings:      envWarnings,
	}, nil
}

// EncodeDumpEnvelope validates and marshals env into bounded JSON bytes.
func EncodeDumpEnvelope(env DumpEnvelope) ([]byte, error) {
	if env.SchemaVersion == 0 {
		env.SchemaVersion = CurrentDumpSchemaVersion
	}
	if env.SchemaVersion != CurrentDumpSchemaVersion {
		return nil, fmt.Errorf("unsupported dump schema_version %d (expected %d)", env.SchemaVersion, CurrentDumpSchemaVersion)
	}
	if env.HostTimeZone != "" {
		tz, _, err := validateTimeZone(env.HostTimeZone)
		if err != nil {
			return nil, fmt.Errorf("invalid dump host_timezone: %w", err)
		}
		if tz == "Local" {
			return nil, errors.New("dump host_timezone must be a concrete IANA timezone, not \"Local\"")
		}
		env.HostTimeZone = tz
	}
	if env.Jobs == nil {
		env.Jobs = []JobSpec{}
	}
	if len(env.Jobs) > maxDumpJobs {
		return nil, fmt.Errorf("dump job count %d exceeds cap (%d)", len(env.Jobs), maxDumpJobs)
	}
	if err := validateHistorySummary(env.History); err != nil {
		return nil, fmt.Errorf("invalid dump history summary: %w", err)
	}
	if err := sanitizeAndValidateDumpProposalsSummary(env.Proposals); err != nil {
		return nil, fmt.Errorf("invalid dump proposals summary: %w", err)
	}
	for i := range env.Statuses {
		if err := validateHistorySummary(env.Statuses[i].History); err != nil {
			return nil, fmt.Errorf("invalid dump status[%d] history summary: %w", i, err)
		}
	}
	data, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	if len(data) > maxDumpJSONBytes {
		return nil, fmt.Errorf("marshaled dump JSON exceeds %d-byte limit", maxDumpJSONBytes)
	}
	return data, nil
}

// DecodeDumpEnvelope strictly validates and decodes a remote `crolendar --dump` payload.
// Rejects oversized payloads, duplicate keys, trailing data, mismatched schema versions
// (TR-5), invalid timezones, and invalid JobSpecs. Unknown top-level envelope fields
// from newer probes are ignored for forward compatibility (IN-3).
func DecodeDumpEnvelope(data []byte) (DumpEnvelope, error) {
	if len(data) > maxDumpJSONBytes {
		return DumpEnvelope{}, fmt.Errorf("remote dump output exceeds %d-byte limit", maxDumpJSONBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return DumpEnvelope{}, errors.New("remote dump output is empty")
	}
	if err := rejectDuplicateJSONKeys(trimmed, maxDumpJSONDepth); err != nil {
		return DumpEnvelope{}, fmt.Errorf("malformed remote dump JSON: %w", err)
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var env DumpEnvelope
	if err := dec.Decode(&env); err != nil {
		return DumpEnvelope{}, fmt.Errorf("invalid remote dump JSON: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return DumpEnvelope{}, errors.New("remote dump JSON contains trailing data")
	}
	if env.SchemaVersion != CurrentDumpSchemaVersion {
		return DumpEnvelope{}, fmt.Errorf("unsupported remote dump schema_version %d (expected %d)", env.SchemaVersion, CurrentDumpSchemaVersion)
	}
	if env.HostTimeZone != "" {
		tz, _, err := validateTimeZone(env.HostTimeZone)
		if err != nil {
			return DumpEnvelope{}, fmt.Errorf("invalid remote host_timezone: %w", err)
		}
		if tz == "Local" {
			return DumpEnvelope{}, errors.New("remote host_timezone must be a concrete IANA timezone, not \"Local\"")
		}
		env.HostTimeZone = tz
	}
	if env.Jobs == nil {
		return DumpEnvelope{}, errors.New("remote dump JSON missing required jobs array")
	}
	if len(env.Jobs) > maxDumpJobs {
		return DumpEnvelope{}, fmt.Errorf("remote dump exceeds %d-job limit", maxDumpJobs)
	}
	if len(env.Statuses) > maxDumpStatuses {
		return DumpEnvelope{}, fmt.Errorf("remote dump exceeds %d-status limit", maxDumpStatuses)
	}
	if len(env.Warnings) > maxDumpWarnings {
		env.Warnings = sanitizeAndCapWarnings(env.Warnings)
	}
	if err := validateHistorySummary(env.History); err != nil {
		return DumpEnvelope{}, fmt.Errorf("invalid remote history summary: %w", err)
	}
	if err := sanitizeAndValidateDumpProposalsSummary(env.Proposals); err != nil {
		return DumpEnvelope{}, fmt.Errorf("invalid remote proposals summary: %w", err)
	}
	for i := range env.Statuses {
		if err := validateHistorySummary(env.Statuses[i].History); err != nil {
			return DumpEnvelope{}, fmt.Errorf("invalid remote status[%d] history summary: %w", i, err)
		}
	}

	// Defense-in-depth for TR-7: reject "Local" (which would silently use the
	// viewer's clock) and stamp concrete HostTimeZone onto any remote job whose
	// own TimeZone is empty so viewer local time never reinterprets it.
	for i := range env.Jobs {
		if env.Jobs[i].TimeZone == "Local" || env.Jobs[i].Schedule.TimeZone == "Local" {
			return DumpEnvelope{}, errors.New("remote job timezone must be a concrete IANA timezone, not \"Local\"")
		}
		if env.Jobs[i].TimeZone == "" && env.HostTimeZone != "" && env.Jobs[i].SourceKind() != SourceKindCluster && env.Jobs[i].Schedule.Kind != ScheduleNone {
			env.Jobs[i].TimeZone = env.HostTimeZone
		}
	}
	return env, nil
}

// DumpOptions configures optional read-only inputs for RunDumpWithOptions.
type DumpOptions struct {
	ProposalsPath string
	ExportOpts    ExportOptions
}

// RunDump executes local providers headlessly (or uses DemoJobs when demo is true)
// and writes a single versioned DumpEnvelope JSON line to w.
func RunDump(ctx context.Context, providers []JobProvider, demo bool, w io.Writer) error {
	return RunDumpWithOptions(ctx, providers, demo, DumpOptions{}, w)
}

// RunDumpWithOptions executes local providers headlessly, attaches a strictly
// read-only bounded summary of local proposals.json (IN-1..IN-8), and writes a
// single versioned DumpEnvelope JSON line to w.
func RunDumpWithOptions(ctx context.Context, providers []JobProvider, demo bool, opts DumpOptions, w io.Writer) error {
	var res ProviderLoadResult
	if demo {
		jobs := DemoJobs()
		res = ProviderLoadResult{
			Jobs: jobs,
			Statuses: []ProviderStatus{
				{Name: "demo", Count: len(jobs)},
			},
		}
	} else {
		loader := NewProviderLoaderWithHistory(providers, NewJournalHistoryProvider())
		res = loader.Load(ctx)
	}
	env, err := BuildDumpEnvelope(res, DetectLocalTimeZone(), time.Now())
	if err != nil {
		return err
	}
	if !demo {
		env.Proposals = ReadProposalsSummary(ctx, opts.ProposalsPath, opts.ExportOpts)
	}
	blob, err := EncodeDumpEnvelope(env)
	if err != nil {
		return err
	}
	if _, err := w.Write(append(blob, '\n')); err != nil {
		return err
	}
	return nil
}

func rejectDuplicateJSONKeys(data []byte, maxDepth int) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := checkJSONValueUniqueKeys(dec, 0, maxDepth); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON token")
	}
	return nil
}

func checkJSONValueUniqueKeys(dec *json.Decoder, depth, maxDepth int) error {
	if depth > maxDepth {
		return errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyTok.(string)
			if !ok {
				return errors.New("expected string key in JSON object")
			}
			// Go's encoding/json matches struct tags case-insensitively, so check
			// case-folded uniqueness to block "schema_version" vs "Schema_Version" smuggling.
			foldKey := strings.ToLower(key)
			if _, dup := seen[foldKey]; dup {
				return fmt.Errorf("duplicate JSON key %q", SanitizeText(key))
			}
			seen[foldKey] = struct{}{}
			if err := checkJSONValueUniqueKeys(dec, depth+1, maxDepth); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	case '[':
		for dec.More() {
			if err := checkJSONValueUniqueKeys(dec, depth+1, maxDepth); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return err
		}
	}
	return nil
}
