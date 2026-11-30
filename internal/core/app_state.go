package core

import "strings"

// AppState holds client-agnostic application data and service references
// (jobs, providers, reload status, XDG config store, and user display overrides).
// Any frontend (TUI, HTTP/GUI server, MCP server, headless CLI) operates on AppState
// without depending on terminal or Bubble Tea types.
type AppState struct {
	Jobs             []JobSpec
	Providers        []JobProvider
	ProviderLoader   *ProviderLoader
	ProviderStatuses []ProviderStatus
	ConfigStore      *ConfigStore
	ConfigLoadFailed bool
	ConfigErr        string
	ConfigWarnings   []string
	Overrides        map[JobKey]JobOverride
}

// NewAppState initializes a client-agnostic AppState for the given initial jobs and providers.
func NewAppState(jobs []JobSpec, providers []JobProvider) AppState {
	return AppState{
		Jobs:           jobs,
		Providers:      providers,
		ProviderLoader: NewProviderLoader(providers),
		Overrides:      make(map[JobKey]JobOverride),
	}
}

// AttachConfigStore loads persisted overrides from store into AppState.
// Corrupt or unreadable config files mark ConfigLoadFailed so subsequent edits
// never clobber the user's file on disk.
func (s *AppState) AttachConfigStore(store *ConfigStore) {
	if store == nil {
		return
	}
	s.ConfigStore = store
	overrides, warnings, err := store.Load()
	if err != nil {
		s.ConfigLoadFailed = true
		s.ConfigErr = SanitizeText(err.Error())
		return
	}
	s.ConfigLoadFailed = false
	s.ConfigErr = ""
	s.ConfigWarnings = warnings
	if len(overrides) > 0 {
		if s.Overrides == nil {
			s.Overrides = make(map[JobKey]JobOverride, len(overrides))
		}
		for k, v := range overrides {
			s.Overrides[k] = v
		}
	}
}

// ApplyReload applies a ProviderLoadResult to AppState, preserving last-known
// jobs for any provider source that failed during the reload.
func (s *AppState) ApplyReload(res ProviderLoadResult) {
	s.ProviderStatuses = res.Statuses
	s.Jobs = MergeReloadJobs(s.Jobs, res)
}

// MergeReloadJobs combines fresh jobs from healthy providers with last-known
// jobs from any provider source that reported an error on reload.
func MergeReloadJobs(prev []JobSpec, res ProviderLoadResult) []JobSpec {
	failedSources := make(map[string]bool)
	for _, st := range res.Statuses {
		if st.Err != nil && st.Name != "" {
			failedSources[st.Name] = true
		}
	}
	if len(failedSources) == 0 || len(prev) == 0 {
		return res.Jobs
	}
	seenKeys := make(map[JobKey]struct{}, len(res.Jobs)+len(prev))
	merged := make([]JobSpec, 0, len(res.Jobs)+len(prev))
	for _, j := range res.Jobs {
		if j.HasStableKey() {
			seenKeys[j.Key()] = struct{}{}
		}
		merged = append(merged, j)
	}
	for _, j := range prev {
		if failedSources[j.Source] {
			if j.HasStableKey() {
				if _, exists := seenKeys[j.Key()]; exists {
					continue
				}
				seenKeys[j.Key()] = struct{}{}
			}
			merged = append(merged, j)
		}
	}
	return merged
}

// EffectiveJob applies any stored user override (alias, color) to j.
func (s AppState) EffectiveJob(j JobSpec) JobSpec {
	if !j.HasStableKey() {
		return j
	}
	if ov, ok := s.Overrides[j.Key()]; ok {
		if ov.HasAlias {
			j.Alias = ov.Alias
		}
		if ov.Color != "" {
			j.Color = ov.Color
		}
	}
	return j
}

// FindJobByKey looks up the first job matching key.
func (s AppState) FindJobByKey(key JobKey) (JobSpec, bool) {
	if idx, ok := s.FindJobIndexByKey(key); ok {
		return s.Jobs[idx], true
	}
	return JobSpec{}, false
}

// FindJobIndexByKey returns the index of the first job matching key.
func (s AppState) FindJobIndexByKey(key JobKey) (int, bool) {
	if key.ID == "" {
		return -1, false
	}
	for i, j := range s.Jobs {
		if j.HasStableKey() && j.Key() == key {
			return i, true
		}
	}
	return -1, false
}

// HasDuplicateKey reports whether more than one job shares key.
func (s AppState) HasDuplicateKey(key JobKey) bool {
	count := 0
	for _, j := range s.Jobs {
		if j.HasStableKey() && j.Key() == key {
			count++
			if count > 1 {
				return true
			}
		}
	}
	return false
}

// BuildProviders constructs the configured read-only local job providers from
// CLI options (crontab file path and systemd scope).
func BuildProviders(crontabPath, systemdRaw string) ([]JobProvider, error) {
	return BuildProvidersWithSSH(crontabPath, systemdRaw, nil)
}

// BuildProvidersWithSSH constructs the configured read-only local job providers
// plus one concurrent SSHProvider per validated remote host target.
func BuildProvidersWithSSH(crontabPath, systemdRaw string, sshHosts []string) ([]JobProvider, error) {
	explicitSystemd := strings.TrimSpace(systemdRaw) != ""
	scope, err := ParseSystemdScope(systemdRaw)
	if err != nil {
		return nil, err
	}
	hosts, err := NormalizeSSHHosts(sshHosts)
	if err != nil {
		return nil, err
	}
	providers := []JobProvider{NewCronProvider(crontabPath)}
	if scope != SystemdScopeOff {
		if explicitSystemd {
			providers = append(providers, NewSystemdProvider(scope, scope != SystemdScopeAuto))
		} else if strings.TrimSpace(crontabPath) == "" {
			providers = append(providers, NewSystemdProvider(SystemdScopeAuto, false))
		}
	}
	for _, host := range hosts {
		sp, err := NewSSHProvider(host)
		if err != nil {
			return nil, err
		}
		providers = append(providers, sp)
	}
	return providers, nil
}
