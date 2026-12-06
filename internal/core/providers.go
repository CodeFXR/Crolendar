package core

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultProviderTimeout is the per-provider deadline enforced by ProviderLoader.
	DefaultProviderTimeout = 5 * time.Second
	defaultProviderTimeout = DefaultProviderTimeout
	maxProviderWarnings    = 20
	maxTotalLoadedJobs     = 10000
)

// ProviderStatus reports the load outcome of a single JobProvider.
type ProviderStatus struct {
	Name         string
	Kind         SourceKind
	Count        int
	SkippedCount int
	Warnings     []string
	Err          error
	History      *HistorySummary
}

// ProviderLoadResult holds aggregated JobSpecs, per-provider status, and local
// journal run-history coverage from LoadProviders.
type ProviderLoadResult struct {
	Jobs     []JobSpec
	Statuses []ProviderStatus
	History  HistorySummary
}

type singleProviderOutcome struct {
	name         string
	items        []JobSpec
	warnings     []string
	skippedCount int
	err          error
	history      *HistorySummary
}

type providerSlot struct {
	provider JobProvider
	busy     atomic.Bool
	lastName atomic.Value // stores string
}

func (s *providerSlot) fallbackName(idx int) string {
	if v, ok := s.lastName.Load().(string); ok && v != "" {
		return v
	}
	return fmt.Sprintf("provider-%d", idx+1)
}

// ProviderLoader coordinates concurrent provider reloads across a fixed set of
// providers, ensuring a non-cooperative provider that outlives its timeout
// cannot accumulate additional leaked goroutines on subsequent reloads.
type ProviderLoader struct {
	slots    []*providerSlot
	enricher HistoryEnricher
}

// NewProviderLoader creates a ProviderLoader for the non-nil providers in order.
func NewProviderLoader(providers []JobProvider) *ProviderLoader {
	return NewProviderLoaderWithHistory(providers, nil)
}

// NewProviderLoaderWithHistory creates a ProviderLoader that attaches local run
// history via enricher after schedule providers finish.
func NewProviderLoaderWithHistory(providers []JobProvider, enricher HistoryEnricher) *ProviderLoader {
	slots := make([]*providerSlot, 0, len(providers))
	for _, p := range providers {
		if p != nil {
			slots = append(slots, &providerSlot{provider: p})
		}
	}
	return &ProviderLoader{slots: slots, enricher: enricher}
}

// Load executes all configured providers concurrently under ctx with a hard
// per-provider deadline, panic recovery in Name() and ListJobs(), warning capping
// and sanitization, strict Source namespacing, and (Source, ID) uniqueness.
func (l *ProviderLoader) Load(ctx context.Context) ProviderLoadResult {
	if l == nil || len(l.slots) == 0 {
		return ProviderLoadResult{}
	}
	res := ProviderLoadResult{
		Statuses: make([]ProviderStatus, 0, len(l.slots)),
	}
	if ctx == nil {
		ctx = context.Background()
	}

	outcomes := make([]singleProviderOutcome, len(l.slots))
	var wg sync.WaitGroup
	for i, slot := range l.slots {
		wg.Add(1)
		go func(idx int, s *providerSlot) {
			defer wg.Done()
			if !s.busy.CompareAndSwap(false, true) {
				outcomes[idx] = singleProviderOutcome{
					name: s.fallbackName(idx),
					err:  fmt.Errorf("provider timed out: previous load still running"),
				}
				return
			}

			pCtx, cancel := context.WithTimeout(ctx, defaultProviderTimeout)
			defer cancel()

			nameCh := make(chan string, 1)
			ch := make(chan singleProviderOutcome, 1)
			go func() {
				var out singleProviderOutcome
				defer func() {
					s.busy.Store(false)
					ch <- out
				}()
				out = loadSingleProviderSafe(pCtx, s, idx, nameCh)
			}()

			select {
			case out := <-ch:
				outcomes[idx] = out
			case <-pCtx.Done():
				name := s.fallbackName(idx)
				select {
				case n := <-nameCh:
					if n != "" {
						name = n
					}
				default:
				}
				outcomes[idx] = singleProviderOutcome{
					name: name,
					err:  fmt.Errorf("provider timed out: %w", pCtx.Err()),
				}
			}
		}(i, slot)
	}
	wg.Wait()

	seenKeys := make(map[JobKey]struct{})
	usedSources := make(map[string]struct{}, len(outcomes))
	for _, out := range outcomes {
		baseName := truncateUTF8Bytes(out.name, maxJobKeyBytes)
		if baseName == "" {
			baseName = "provider"
		}
		sourceName := baseName
		for suffix := 2; ; suffix++ {
			if _, clash := usedSources[sourceName]; !clash {
				break
			}
			tag := fmt.Sprintf("#%d", suffix)
			prefix := truncateUTF8Bytes(baseName, maxJobKeyBytes-len(tag))
			sourceName = prefix + tag
		}
		usedSources[sourceName] = struct{}{}
		warnings := sanitizeAndCapWarnings(out.warnings)
		if out.err != nil {
			res.Statuses = append(res.Statuses, ProviderStatus{
				Name:         sourceName,
				Kind:         ClassifySourceKind(sourceName),
				SkippedCount: out.skippedCount,
				Warnings:     warnings,
				Err:          out.err,
			})
			continue
		}

		added := 0
		droppedInvalidKeys := 0
		capWarned := false
		for idx, item := range out.items {
			if len(res.Jobs) >= maxTotalLoadedJobs {
				out.skippedCount += len(out.items) - idx
				if !capWarned {
					warnings = sanitizeAndCapWarnings(append(warnings, fmt.Sprintf("total job cap (%d) reached; remaining jobs ignored", maxTotalLoadedJobs)))
					capWarned = true
				}
				break
			}
			// Enforce unique provider namespace unconditionally so adapters cannot collide
			// with or spoof another provider's Source namespace or poison reload retention.
			item.Source = sourceName
			if item.SchemaVersion == 0 {
				item.SchemaVersion = CurrentJobSpecSchemaVersion
			}
			// Bound metadata fields to the JobSpec JSON wire contract so provider
			// outputs remain safely serializable across transports.
			item.ID = truncateUTF8Bytes(item.ID, maxJobKeyBytes)
			item.Title = truncateUTF8Bytes(item.Title, maxJobSpecTitleBytes)
			item.Alias = truncateUTF8Bytes(item.Alias, maxJobSpecAliasBytes)
			item.Owner = truncateUTF8Bytes(item.Owner, maxJobSpecOwnerBytes)
			item.Namespace = truncateUTF8Bytes(item.Namespace, maxJobSpecOwnerBytes)
			item.RawSchedule = truncateUTF8Bytes(item.RawSchedule, maxJobSpecRawScheduleBytes)
			item.RawSourceRef = truncateUTF8Bytes(item.RawSourceRef, maxJobSpecRawSourceRefBytes)
			item.ScheduleLabel = truncateUTF8Bytes(item.ScheduleLabel, maxJobSpecScheduleLabelBytes)
			item.TimeZone = truncateUTF8Bytes(item.TimeZone, maxJobSpecTimeZoneBytes)
			item.Color = truncateUTF8Bytes(item.Color, maxJobSpecColorBytes)
			if item.Duration < 0 {
				item.Duration = 0
			}
			if !item.HasStableKey() {
				droppedInvalidKeys++
				continue
			}
			if _, dup := seenKeys[item.Key()]; dup {
				baseID := item.ID
				for suffix := 2; ; suffix++ {
					item.ID = fmt.Sprintf("%s#%d", baseID, suffix)
					if _, taken := seenKeys[item.Key()]; !taken {
						break
					}
				}
			}
			seenKeys[item.Key()] = struct{}{}
			res.Jobs = append(res.Jobs, item)
			added++
		}
		if droppedInvalidKeys > 0 {
			out.skippedCount += droppedInvalidKeys
			warnings = sanitizeAndCapWarnings(append(warnings, fmt.Sprintf("%s: skipped %d job(s) with invalid or empty key", sourceName, droppedInvalidKeys)))
		}

		res.Statuses = append(res.Statuses, ProviderStatus{
			Name:         sourceName,
			Kind:         ClassifySourceKind(sourceName),
			Count:        added,
			SkippedCount: out.skippedCount,
			Warnings:     warnings,
			History:      out.history,
		})
	}
	if l.enricher != nil {
		res.Jobs, res.History = enrichJobsSafe(ctx, l.enricher, res.Jobs)
	}
	return res
}

func enrichJobsSafe(ctx context.Context, enricher HistoryEnricher, jobs []JobSpec) (enriched []JobSpec, summary HistorySummary) {
	enriched = jobs
	summary = HistorySummary{Availability: HistoryUnavailable}
	defer func() {
		if r := recover(); r != nil {
			enriched = jobs
			summary = HistorySummary{
				Availability: HistoryPartial,
				Warnings:     []string{fmt.Sprintf("history enricher panic: %v", r)},
			}
		}
	}()
	hCtx, cancel := context.WithTimeout(ctx, defaultProviderTimeout)
	defer cancel()
	return enricher.EnrichJobs(hCtx, jobs)
}

// LoadProviders loads jobs from all providers concurrently under ctx using a
// fresh ProviderLoader.
func LoadProviders(ctx context.Context, providers []JobProvider) ProviderLoadResult {
	return NewProviderLoader(providers).Load(ctx)
}

func formatSuppressedWarnings(n int) string {
	return fmt.Sprintf("... and %d more warning(s) suppressed", n)
}

func isSuppressedWarningSummary(s string) bool {
	const prefix = "... and "
	const suffix = " more warning(s) suppressed"
	trimmed := strings.TrimSpace(s)
	if !strings.HasPrefix(trimmed, prefix) || !strings.HasSuffix(trimmed, suffix) {
		return false
	}
	numStr := trimmed[len(prefix) : len(trimmed)-len(suffix)]
	n, err := strconv.Atoi(numStr)
	return err == nil && n > 0
}

// SanitizeAndCapWarnings sanitizes terminal escapes from warnings and enforces
// the per-provider warning cap with a deterministic suppressed-count summary.
func SanitizeAndCapWarnings(raw []string) []string {
	return sanitizeAndCapWarnings(raw)
}

func sanitizeAndCapWarnings(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	limit := maxProviderWarnings
	if len(raw) == limit+1 && isSuppressedWarningSummary(raw[limit]) {
		out := make([]string, 0, len(raw))
		for _, w := range raw {
			if clean := sanitizeText(w); clean != "" {
				out = append(out, clean)
			}
		}
		return out
	}
	out := make([]string, 0, min(len(raw), limit)+1)
	suppressed := 0
	for _, w := range raw {
		clean := sanitizeText(w)
		if clean == "" {
			continue
		}
		if len(out) < limit {
			out = append(out, clean)
		} else {
			suppressed++
		}
	}
	if suppressed > 0 {
		out = append(out, formatSuppressedWarnings(suppressed))
	}
	return out
}

func loadSingleProviderSafe(ctx context.Context, s *providerSlot, idx int, nameCh chan<- string) (out singleProviderOutcome) {
	out.name = s.fallbackName(idx)
	defer func() {
		if r := recover(); r != nil {
			out.items = nil
			out.err = fmt.Errorf("provider panic: %v", r)
		}
	}()
	if n := sanitizeText(s.provider.Name()); n != "" {
		out.name = n
		s.lastName.Store(n)
	}
	select {
	case nameCh <- out.name:
	default:
	}
	res, err := s.provider.ListJobs(ctx)
	out.items = res.Jobs
	out.warnings = res.Warnings
	out.skippedCount = res.SkippedCount
	out.history = res.History
	out.err = err
	return out
}

// TruncateUTF8Bytes truncates s to at most maxBytes without splitting a UTF-8 rune.
func TruncateUTF8Bytes(s string, maxBytes int) string {
	return truncateUTF8Bytes(s, maxBytes)
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) == 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cut = i
	}
	return s[:cut]
}
