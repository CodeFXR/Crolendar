package core

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
)

// AppState holds client-agnostic application data and service references
// (jobs, providers, reload status, XDG config store, persisted SSH hosts, and
// user display overrides). Any frontend (TUI, HTTP/GUI server, MCP server,
// headless CLI) operates on AppState without depending on terminal or Bubble Tea types.
type AppState struct {
	Jobs                     []JobSpec
	Providers                []JobProvider
	ProviderLoader           *ProviderLoader
	ProviderStatuses         []ProviderStatus
	LocalHistory             HistorySummary
	ConfigStore              *ConfigStore
	ConfigLoadFailed         bool
	ConfigErr                string
	ConfigWarnings           []string
	Overrides                map[JobKey]JobOverride
	GroupOverrides           map[string]string
	DismissedAlerts          []string
	ConfigHosts              []HostConfig
	EphemeralSSHHosts        []string
	ConfigKubeContext        string
	EphemeralKubeContext     string
	HideSystemDefaults       bool
	MCPCronTitleMode         string
	CentralApproval          CentralApprovalConfig
	PinnedSubjectHostIDs     map[string]string
	KubeConfigPath           string
	K8sFactory               KubeProviderFactory
	LocalCrontabPath         string
	LocalSystemdScope        string
	LocalAnacrontabPath      string
	LocalAnacronSpoolDir     string
	DisableAnacron           bool
	ExplicitAnacron          bool
	DisableAt                bool
	ExplicitAt               bool
	LocalLaunchdDirs         []string
	DisableLaunchd           bool
	ExplicitLaunchd          bool
	LocalPeriodicDirs        []string
	DisablePeriodic          bool
	ExplicitPeriodic         bool
	LocalJobsPath            string
	ProposalsPath            string
	ProposalStore            *ProposalStore
	Version                  string
	RequireKubePreUseConfirm bool
	historyEnricher          HistoryEnricher
}

// NewAppState initializes a client-agnostic AppState for the given initial jobs and providers.
func NewAppState(jobs []JobSpec, providers []JobProvider) AppState {
	return AppState{
		Jobs:             jobs,
		Providers:        providers,
		ProviderLoader:   NewProviderLoader(providers),
		Overrides:        make(map[JobKey]JobOverride),
		GroupOverrides:   make(map[string]string),
		MCPCronTitleMode: MCPCronTitleProgram,
	}
}

// AttachConfigStore loads persisted overrides and SSH hosts from store into AppState
// under the TUI channel. Corrupt or unreadable config files (or malformed hosts
// entries per HM-2) mark ConfigLoadFailed so subsequent edits never clobber the
// user's file on disk.
func (s *AppState) AttachConfigStore(store *ConfigStore) {
	s.AttachConfigStoreWithChannel(store, AuditChannelTUI)
}

// AttachConfigStoreWithChannel loads persisted overrides and SSH hosts from store
// into AppState, tagging any config.write_paused audit record with channel (M-1).
func (s *AppState) AttachConfigStoreWithChannel(store *ConfigStore, channel string) {
	if store == nil {
		return
	}
	if normalizeAuditChannel(channel) == "" {
		channel = AuditChannelSystem
	}
	s.ConfigStore = store
	defer func() {
		if s.ConfigLoadFailed && store.Path() != "" {
			auditLogger := DefaultSecurityAuditLogger()
			if s.ProposalStore != nil && s.ProposalStore.AuditLogger() != nil {
				auditLogger = s.ProposalStore.AuditLogger()
			}
			if auditErr := auditLogger.Emit(SecurityAuditInput{
				Event:      AuditEventConfigWritePaused,
				Outcome:    AuditOutcomeDenied,
				Channel:    channel,
				ReasonCode: "config_malformed",
			}); auditErr != nil {
				s.ConfigWarnings = append(s.ConfigWarnings, fmt.Sprintf("security audit warning (config.write_paused): %s", FormatSafeError(auditErr)))
			}
		}
	}()
	data, warnings, err := store.LoadFull()
	if err != nil {
		s.ConfigLoadFailed = true
		s.ConfigErr = SanitizeText(err.Error())
		return
	}
	s.ConfigWarnings = warnings
	if len(data.Overrides) > 0 {
		if s.Overrides == nil {
			s.Overrides = make(map[JobKey]JobOverride, len(data.Overrides))
		}
		for k, v := range data.Overrides {
			s.Overrides[k] = v
		}
	}
	if len(data.GroupOverrides) > 0 {
		if s.GroupOverrides == nil {
			s.GroupOverrides = make(map[string]string, len(data.GroupOverrides))
		}
		for k, v := range data.GroupOverrides {
			s.GroupOverrides[k] = v
		}
	}
	s.DismissedAlerts = cloneStrings(data.DismissedAlerts)
	if data.HostsCorrupt {
		// HM-2: keep valid overrides loaded, empty host list, warn clearly,
		// and pause disk writes so the user's file is never clobbered.
		s.ConfigHosts = nil
		s.ConfigLoadFailed = true
		s.ConfigErr = "config hosts field is malformed; fix config file before saving"
		return
	}
	s.ConfigHosts = cloneHosts(data.Hosts)
	s.ConfigKubeContext = data.KubeContext
	s.HideSystemDefaults = data.HideSystemDefaults
	normTitleMode, _ := NormalizeMCPCronTitleMode(data.MCPCronTitleMode)
	s.MCPCronTitleMode = normTitleMode
	s.CentralApproval = data.CentralApproval
	s.PinnedSubjectHostIDs = cloneGroupOverrides(data.PinnedSubjectHostIDs)
	if data.HostsRejected {
		// Keep valid hosts & overrides loaded in memory, but pause disk writes
		// so rejected entries in the user's config file are never silently clobbered.
		s.ConfigLoadFailed = true
		s.ConfigErr = "config contains invalid ssh host entry; fix config file before saving"
		return
	}
	if data.KubeContextCorrupt {
		s.ConfigLoadFailed = true
		s.ConfigErr = "config kube_context field is malformed; fix config file before saving"
		return
	}
	if data.KubeContextRejected {
		s.ConfigLoadFailed = true
		s.ConfigErr = "config contains invalid kube_context entry; fix config file before saving"
		return
	}
	if data.HideSystemDefaultsCorrupt {
		s.ConfigLoadFailed = true
		s.ConfigErr = "config hide_system_defaults field is malformed; fix config file before saving"
		return
	}
	if data.MCPCronTitleModeCorrupt {
		s.ConfigLoadFailed = true
		s.ConfigErr = "config mcp_cron_title_mode field is malformed; fix config file before saving"
		return
	}
	if data.GroupOverridesCorrupt {
		s.ConfigLoadFailed = true
		s.ConfigErr = "config group_overrides field is malformed; fix config file before saving"
		return
	}
	if data.DismissedAlertsCorrupt {
		s.ConfigLoadFailed = true
		s.ConfigErr = "config dismissed_alerts field is malformed; fix config file before saving"
		return
	}
	if data.CentralApprovalCorrupt {
		s.ConfigLoadFailed = true
		s.ConfigErr = "config central_approval field is malformed or incomplete; fix config file before saving"
		return
	}
	if data.PinnedSubjectHostIDsCorrupt {
		s.ConfigLoadFailed = true
		s.ConfigErr = "config pinned_subject_host_ids field is malformed; fix config file before saving"
		return
	}
	s.ConfigLoadFailed = false
	s.ConfigErr = ""
}

// ConfigSnapshot returns a detached snapshot of persisted overrides, group colors,
// dismissed alerts, SSH hosts, optional kube_context, and UI preferences for
// atomic ConfigStore writes. Ephemeral flags are excluded.
func (s AppState) ConfigSnapshot() ConfigData {
	return ConfigData{
		Overrides:            cloneOverrides(s.Overrides),
		GroupOverrides:       cloneGroupOverrides(s.GroupOverrides),
		DismissedAlerts:      cloneStrings(s.DismissedAlerts),
		Hosts:                cloneHosts(s.ConfigHosts),
		KubeContext:          s.ConfigKubeContext,
		HideSystemDefaults:   s.HideSystemDefaults,
		MCPCronTitleMode:     s.MCPCronTitleMode,
		CentralApproval:      s.CentralApproval,
		PinnedSubjectHostIDs: cloneGroupOverrides(s.PinnedSubjectHostIDs),
	}
}

// EffectiveKubeContext returns the active Kubernetes context selection:
// --kube-context flag overrides config kube_context.
func (s AppState) EffectiveKubeContext() string {
	if ctx := strings.TrimSpace(s.EphemeralKubeContext); ctx != "" {
		return ctx
	}
	return strings.TrimSpace(s.ConfigKubeContext)
}

// MergedSSHHosts returns the validated, deduplicated union of persisted ConfigHosts
// and ephemeral --ssh flag hosts (HM-6).
func (s AppState) MergedSSHHosts() []string {
	raw := make([]string, 0, len(s.ConfigHosts)+len(s.EphemeralSSHHosts))
	for _, h := range s.ConfigHosts {
		raw = append(raw, h.Target)
	}
	raw = append(raw, s.EphemeralSSHHosts...)
	hosts, err := NormalizeSSHHosts(raw)
	if err != nil {
		// ConfigHosts and EphemeralSSHHosts are individually validated; guard against >maxSSHHosts cap.
		seen := make(map[string]struct{}, maxSSHHosts)
		out := make([]string, 0, maxSSHHosts)
		for _, target := range raw {
			target = strings.TrimSpace(target)
			if ValidateSSHHost(target) != nil {
				continue
			}
			if _, dup := seen[target]; dup {
				continue
			}
			if len(out) >= maxSSHHosts {
				break
			}
			seen[target] = struct{}{}
			out = append(out, target)
		}
		return out
	}
	return hosts
}

// IsEphemeralHost reports whether target was supplied via --ssh for this session
// and is not stored in ConfigHosts.
func (s AppState) IsEphemeralHost(target string) bool {
	for _, h := range s.ConfigHosts {
		if h.Target == target {
			return false
		}
	}
	for _, h := range s.EphemeralSSHHosts {
		if h == target {
			return true
		}
	}
	return false
}

// HostLabel returns the sanitized display label for a source name (e.g. "ssh:prod-1").
// If a custom label is configured for that host, it is returned; otherwise the host target.
func (s AppState) HostLabel(source string) string {
	clean := SanitizeText(source)
	if !strings.HasPrefix(clean, sshSourcePrefix) {
		return clean
	}
	target := strings.TrimPrefix(clean, sshSourcePrefix)
	for _, h := range s.ConfigHosts {
		if h.Target == target && h.Label != "" {
			return SanitizeText(h.Label)
		}
	}
	return target
}

// RebuildProviders reconstructs AppState.Providers and AppState.ProviderLoader from
// LocalCrontabPath, LocalSystemdScope, MergedSSHHosts(), and EffectiveKubeContext(),
// attaching the local journald history enricher (which quietly reports unavailable when absent: J-1).
func (s *AppState) RebuildProviders() error {
	prevProviders := s.Providers
	auditLogger := DefaultSecurityAuditLogger()
	if s.ProposalStore != nil && s.ProposalStore.AuditLogger() != nil {
		auditLogger = s.ProposalStore.AuditLogger()
	}
	providers, err := BuildProvidersWithOptions(ProviderBuildOptions{
		CrontabPath:      s.LocalCrontabPath,
		SystemdScope:     s.LocalSystemdScope,
		AnacrontabPath:   s.LocalAnacrontabPath,
		AnacronSpoolDir:  s.LocalAnacronSpoolDir,
		DisableAnacron:   s.DisableAnacron,
		ExplicitAnacron:  s.ExplicitAnacron,
		DisableAt:        s.DisableAt,
		ExplicitAt:       s.ExplicitAt,
		LaunchdDirs:      cloneStrings(s.LocalLaunchdDirs),
		DisableLaunchd:   s.DisableLaunchd,
		ExplicitLaunchd:  s.ExplicitLaunchd,
		PeriodicDirs:     cloneStrings(s.LocalPeriodicDirs),
		DisablePeriodic:  s.DisablePeriodic,
		ExplicitPeriodic: s.ExplicitPeriodic,
		SSHHosts:         s.MergedSSHHosts(),
		KubeConfigPath:   s.KubeConfigPath,
		KubeContext:      s.EffectiveKubeContext(),
		K8sFactory:       s.K8sFactory,
		JobsPath:         s.LocalJobsPath,
		ProposalsPath:    s.ProposalsPath,
		AuditLogger:      auditLogger,
	})
	if err != nil {
		return err
	}
	var prevCron *CronProvider
	var prevSystemd *SystemdProvider
	var prevAnacron *AnacronProvider
	var prevAt *AtProvider
	var prevLaunchd *LaunchdProvider
	var prevPeriodic *PeriodicProvider
	prevConfirmed := make(map[string]bool)
	for _, pp := range prevProviders {
		if cp, ok := pp.(PreUseConfirmableProvider); ok && !cp.NeedsPreUseConfirm() {
			prevConfirmed[pp.Name()+"\x00"+cp.PreUseScopeWarning()] = true
		}
		switch p := pp.(type) {
		case *CronProvider:
			prevCron = p
		case *SystemdProvider:
			prevSystemd = p
		case *AnacronProvider:
			prevAnacron = p
		case *AtProvider:
			prevAt = p
		case *LaunchdProvider:
			prevLaunchd = p
		case *PeriodicProvider:
			prevPeriodic = p
		}
	}
	for _, np := range providers {
		if s.RequireKubePreUseConfirm {
			if cp, ok := np.(PreUseConfirmableProvider); ok {
				if prevConfirmed[np.Name()+"\x00"+cp.PreUseScopeWarning()] {
					cp.ConfirmPreUse()
				} else {
					cp.SetRequirePreUseConfirm(true)
				}
			}
		}
		switch p := np.(type) {
		case *CronProvider:
			p.CarryOverStateFrom(prevCron)
		case *SystemdProvider:
			p.CarryOverStateFrom(prevSystemd)
		case *AnacronProvider:
			p.CarryOverStateFrom(prevAnacron)
		case *AtProvider:
			p.CarryOverStateFrom(prevAt)
		case *LaunchdProvider:
			p.CarryOverStateFrom(prevLaunchd)
		case *PeriodicProvider:
			p.CarryOverStateFrom(prevPeriodic)
		}
	}
	if s.historyEnricher == nil {
		s.historyEnricher = NewJournalHistoryProvider()
	}
	s.Providers = providers
	s.ProviderLoader = NewProviderLoaderWithHistory(providers, s.historyEnricher)
	return nil
}

// HistorySummaryForSource returns the run-history availability summary for a
// given job's Source (ProviderStatus.History for ssh:<host>, k8s:<context>,
// and crolendar own jobs; or AppState.LocalHistory for local cron/systemd).
func (s AppState) HistorySummaryForSource(source string) HistorySummary {
	if source == OwnJobsSource || source == atProviderSource || source == launchdProviderSource || source == periodicProviderSource {
		// Own jobs have no executor; `at`, `launchd`, and `periodic` keep no built-in per-job run history database.
		return HistorySummary{Availability: HistoryUnavailable}
	}
	kind := ClassifySourceKind(source)
	if kind == SourceKindHost || kind == SourceKindCluster {
		for _, st := range s.ProviderStatuses {
			if st.Name == source && st.History != nil {
				return *st.History
			}
		}
		return HistorySummary{Availability: HistoryUnavailable}
	}
	if s.LocalHistory.Availability == "" {
		return HistorySummary{Availability: HistoryUnavailable}
	}
	return s.LocalHistory
}

// UpsertConfigHost adds a validated SSH host or updates its label if already configured (HM-6),
// then rebuilds providers.
func (s *AppState) UpsertConfigHost(target, label string) (added bool, err error) {
	target = strings.TrimSpace(target)
	if err := ValidateSSHHost(target); err != nil {
		return false, err
	}
	cleanLabel := trimToRunes(sanitizeText(label), maxHostLabelRunes)
	for i := range s.ConfigHosts {
		if s.ConfigHosts[i].Target == target {
			s.ConfigHosts[i].Label = cleanLabel
			return false, s.RebuildProviders()
		}
	}
	if len(s.ConfigHosts) >= maxSSHHosts {
		return false, fmt.Errorf("configured host cap (%d) reached", maxSSHHosts)
	}
	s.ConfigHosts = append(s.ConfigHosts, HostConfig{Target: target, Label: cleanLabel})
	return true, s.RebuildProviders()
}

// RemoveConfigHost removes target from ConfigHosts while preserving any per-job
// overrides keyed under ssh:<target> (HM-4), drops its in-memory jobs unless
// still active via --ssh, and rebuilds providers.
func (s *AppState) RemoveConfigHost(target string) (removed bool, err error) {
	target = strings.TrimSpace(target)
	idx := -1
	for i, h := range s.ConfigHosts {
		if h.Target == target {
			idx = i
			break
		}
	}
	if idx < 0 {
		return false, nil
	}
	s.ConfigHosts = append(s.ConfigHosts[:idx], s.ConfigHosts[idx+1:]...)

	stillEphemeral := false
	for _, eh := range s.EphemeralSSHHosts {
		if eh == target {
			stillEphemeral = true
			break
		}
	}
	if !stillEphemeral {
		sourceName := sshSourcePrefix + target
		keptJobs := make([]JobSpec, 0, len(s.Jobs))
		for _, j := range s.Jobs {
			if j.Source != sourceName {
				keptJobs = append(keptJobs, j)
			}
		}
		s.Jobs = keptJobs
		keptStatuses := make([]ProviderStatus, 0, len(s.ProviderStatuses))
		for _, st := range s.ProviderStatuses {
			if st.Name != sourceName {
				keptStatuses = append(keptStatuses, st)
			}
		}
		s.ProviderStatuses = keptStatuses
	}
	return true, s.RebuildProviders()
}

// ApplyReload applies a ProviderLoadResult to AppState, preserving last-known
// jobs for any provider source that failed during the reload.
func (s *AppState) ApplyReload(res ProviderLoadResult) {
	s.ProviderStatuses = res.Statuses
	s.LocalHistory = res.History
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

// InheritedGroupColor returns the highest-precedence group color applying to j
// (host+scheduler group color before host-level group color) and its group key.
func (s AppState) InheritedGroupColor(j JobSpec) (color, groupKey string) {
	if len(s.GroupOverrides) == 0 {
		return "", ""
	}
	hostKey, schedKey := JobGroupKeys(j)
	if c, ok := s.GroupOverrides[schedKey]; ok && c != "" {
		return c, schedKey
	}
	if c, ok := s.GroupOverrides[hostKey]; ok && c != "" {
		return c, hostKey
	}
	return "", ""
}

// EffectiveJob applies stored group color overrides and per-job user overrides
// (alias, color) to j. Color precedence: per-job > host+scheduler group > host group > default.
func (s AppState) EffectiveJob(j JobSpec) JobSpec {
	if groupColor, _ := s.InheritedGroupColor(j); groupColor != "" {
		j.Color = groupColor
	}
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

// ProviderBuildOptions configures the read-only local, own-jobs, SSH, and optional Kubernetes providers.
type ProviderBuildOptions struct {
	CrontabPath      string
	SystemdScope     string
	AnacrontabPath   string
	AnacronSpoolDir  string
	DisableAnacron   bool
	ExplicitAnacron  bool
	DisableAt        bool
	ExplicitAt       bool
	LaunchdDirs      []string
	DisableLaunchd   bool
	ExplicitLaunchd  bool
	PeriodicDirs     []string
	DisablePeriodic  bool
	ExplicitPeriodic bool
	SSHHosts         []string
	KubeConfigPath   string
	KubeContext      string
	K8sFactory       KubeProviderFactory
	JobsPath         string
	ProposalsPath    string
	DisableOwnJobs   bool
	AuditLogger      *SecurityAuditLogger
}

// ParseAutoOffFlag validates a scheduler mode flag accepting "", "auto", or "off",
// returning whether the scheduler is disabled and whether the caller passed an
// explicit flag value (distinguishing "" from explicit "auto").
func ParseAutoOffFlag(flagName, raw string) (disabled, explicit bool, err error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	switch v {
	case "":
		return false, false, nil
	case "auto":
		return false, true, nil
	case "off":
		return true, true, nil
	default:
		return false, false, fmt.Errorf("invalid %s value %q (expected auto or off)", flagName, SanitizeText(raw))
	}
}

// BuildProviders constructs the configured read-only local job providers from
// CLI options (crontab file path and systemd scope), with Kubernetes, anacron,
// at, and own jobs disabled.
func BuildProviders(crontabPath, systemdRaw string) ([]JobProvider, error) {
	return BuildProvidersWithOptions(ProviderBuildOptions{
		CrontabPath:     crontabPath,
		SystemdScope:    systemdRaw,
		KubeContext:     "off",
		DisableAnacron:  true,
		DisableAt:       true,
		DisableLaunchd:  true,
		DisablePeriodic: true,
		DisableOwnJobs:  true,
	})
}

// BuildProvidersWithSSH constructs the configured read-only local job providers
// plus one concurrent SSHProvider per validated remote host target.
func BuildProvidersWithSSH(crontabPath, systemdRaw string, sshHosts []string) ([]JobProvider, error) {
	return BuildProvidersWithOptions(ProviderBuildOptions{
		CrontabPath:     crontabPath,
		SystemdScope:    systemdRaw,
		SSHHosts:        sshHosts,
		KubeContext:     "off",
		DisableAnacron:  true,
		DisableAt:       true,
		DisableLaunchd:  true,
		DisablePeriodic: true,
		DisableOwnJobs:  true,
	})
}

// ValidateCommonDumpFlags validates CLI flags shared between `crolendar` and
// `crolendar-core` (--systemd, --kube-context, and --demo compatibility) so the
// two entrypoints share a single validation contract.
func ValidateCommonDumpFlags(systemdScope, kubeContext string, demo bool) (string, error) {
	if _, err := ParseSystemdScope(systemdScope); err != nil {
		return "", err
	}
	trimmedKubeCtx := strings.TrimSpace(kubeContext)
	if trimmedKubeCtx != "" && !strings.EqualFold(trimmedKubeCtx, "off") && !strings.EqualFold(trimmedKubeCtx, "auto") {
		if err := ValidateKubeContext(trimmedKubeCtx); err != nil {
			return "", err
		}
	}
	if demo && trimmedKubeCtx != "" && !strings.EqualFold(trimmedKubeCtx, "off") {
		return "", errors.New("cannot combine --demo with --kube-context")
	}
	return trimmedKubeCtx, nil
}

// BuildProvidersWithOptions constructs the configured read-only local (cron/systemd/crolendar),
// remote SSH host, and Kubernetes cluster providers.
func BuildProvidersWithOptions(opts ProviderBuildOptions) ([]JobProvider, error) {
	explicitSystemd := strings.TrimSpace(opts.SystemdScope) != ""
	scope, err := ParseSystemdScope(opts.SystemdScope)
	if err != nil {
		return nil, err
	}
	hosts, err := NormalizeSSHHosts(opts.SSHHosts)
	if err != nil {
		return nil, err
	}
	providers := []JobProvider{NewCronProvider(opts.CrontabPath)}
	if scope != SystemdScopeOff {
		if explicitSystemd {
			providers = append(providers, NewSystemdProvider(scope, scope != SystemdScopeAuto))
		} else if strings.TrimSpace(opts.CrontabPath) == "" {
			providers = append(providers, NewSystemdProvider(SystemdScopeAuto, false))
		}
	}

	if opts.DisableAnacron && strings.TrimSpace(opts.AnacrontabPath) != "" {
		return nil, errors.New("cannot combine --anacron off with --anacrontab")
	}

	anacronEnabled := !opts.DisableAnacron
	if anacronEnabled && !opts.ExplicitAnacron && strings.TrimSpace(opts.CrontabPath) != "" && strings.TrimSpace(opts.AnacrontabPath) == "" && strings.TrimSpace(opts.AnacronSpoolDir) == "" {
		anacronEnabled = false
	}
	if anacronEnabled {
		providers = append(providers, NewAnacronProvider(opts.AnacrontabPath, opts.AnacronSpoolDir))
	}

	atEnabled := !opts.DisableAt
	if atEnabled && !opts.ExplicitAt && strings.TrimSpace(opts.CrontabPath) != "" {
		atEnabled = false
	}
	if atEnabled {
		providers = append(providers, NewAtProvider())
	}

	if opts.DisableLaunchd && len(opts.LaunchdDirs) > 0 {
		return nil, errors.New("cannot combine --launchd off with --launchd-dir")
	}
	launchdEnabled := false
	if !opts.DisableLaunchd {
		if len(opts.LaunchdDirs) > 0 || opts.ExplicitLaunchd {
			launchdEnabled = true
		} else if runtime.GOOS == "darwin" && strings.TrimSpace(opts.CrontabPath) == "" {
			launchdEnabled = true
		}
	}
	if launchdEnabled {
		providers = append(providers, NewLaunchdProvider(opts.LaunchdDirs))
	}

	if opts.DisablePeriodic && len(opts.PeriodicDirs) > 0 {
		return nil, errors.New("cannot combine --periodic off with --periodic-dir")
	}
	periodicEnabled := false
	if !opts.DisablePeriodic {
		if len(opts.PeriodicDirs) > 0 || opts.ExplicitPeriodic {
			periodicEnabled = true
		} else if runtime.GOOS == "freebsd" && strings.TrimSpace(opts.CrontabPath) == "" {
			periodicEnabled = true
		}
	}
	if periodicEnabled {
		providers = append(providers, NewPeriodicProvider(opts.PeriodicDirs))
	}

	ownEnabled := !opts.DisableOwnJobs
	if ownEnabled && strings.TrimSpace(opts.CrontabPath) != "" && strings.TrimSpace(opts.JobsPath) == "" && strings.TrimSpace(opts.ProposalsPath) == "" {
		ownEnabled = false
	}
	if ownEnabled {
		providers = append(providers, NewOwnJobsProviderWithProposals(opts.JobsPath, opts.ProposalsPath))
	}

	for _, host := range hosts {
		sp, err := NewSSHProvider(host)
		if err != nil {
			return nil, err
		}
		if opts.AuditLogger != nil {
			sp.SetAuditLogger(opts.AuditLogger)
		}
		providers = append(providers, sp)
	}

	kubeCtx := strings.TrimSpace(opts.KubeContext)
	kubeEnabled := !strings.EqualFold(kubeCtx, "off")
	// When --crontab <file> is explicitly set without --kube-context, focus on the crontab file
	// (matching --systemd auto behavior).
	if kubeEnabled && kubeCtx == "" && strings.TrimSpace(opts.CrontabPath) != "" && strings.TrimSpace(opts.KubeConfigPath) == "" {
		kubeEnabled = false
	}
	if kubeEnabled && opts.K8sFactory != nil {
		kp, err := opts.K8sFactory(opts.KubeConfigPath, kubeCtx)
		if err != nil {
			return nil, err
		}
		if kp != nil {
			providers = append(providers, kp)
		}
	}
	return providers, nil
}
