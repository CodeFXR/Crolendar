package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

const (
	minSupportedConfigVersion = 1
	currentConfigVersion      = 2
	maxConfigBytes            = 1 << 20 // 1 MiB
	maxConfigOverrides        = 5000
	maxConfigGroupOverrides   = 512
	maxConfigDismissedAlerts  = 512
	maxAlertFingerprintBytes  = 64
	maxConfigWarnings         = 20
	maxAliasRunes             = 48
	maxHostLabelRunes         = 48
	// MaxJobKeyBytes is the maximum byte length of JobKey Source/ID components.
	MaxJobKeyBytes = 256
	maxJobKeyBytes = MaxJobKeyBytes
)

// HostConfig stores a single persisted SSH host entry in Crolendar's v2 config file.
// Only the SSH alias/user@host target, optional display label, and optional
// non-secret subject_host_id (for central signed approval host binding) are
// persisted — never credentials, key paths, ports, or jump-host parameters.
type HostConfig struct {
	Target        string `json:"target"`
	Label         string `json:"label,omitempty"`
	SubjectHostID string `json:"subject_host_id,omitempty"`
}

// ConfigData represents the full persisted Crolendar configuration (overrides + group colors + SSH hosts + optional K8s context + UI preferences + dismissed alerts + optional central approval settings).
type ConfigData struct {
	Overrides                   map[JobKey]JobOverride
	GroupOverrides              map[string]string
	DismissedAlerts             []string
	Hosts                       []HostConfig
	KubeContext                 string
	HideSystemDefaults          bool
	MCPCronTitleMode            string
	CentralApproval             CentralApprovalConfig
	PinnedSubjectHostIDs        map[string]string
	HostsCorrupt                bool // true when a malformed hosts field was encountered (empty hosts + pause disk writes: HM-2)
	HostsRejected               bool // true when any host entry failed ValidateSSHHost (rejected safely + pause disk writes so file is never clobbered)
	KubeContextCorrupt          bool // true when a malformed/duplicate kube_context field was encountered
	KubeContextRejected         bool // true when kube_context failed ValidateKubeContext
	HideSystemDefaultsCorrupt   bool // true when a malformed/duplicate hide_system_defaults field was encountered
	MCPCronTitleModeCorrupt     bool // true when a malformed/duplicate/unknown mcp_cron_title_mode field was encountered
	GroupOverridesCorrupt       bool // true when a malformed/duplicate group_overrides field was encountered
	DismissedAlertsCorrupt      bool // true when a malformed/duplicate dismissed_alerts field was encountered
	CentralApprovalCorrupt      bool // true when central_approval is malformed, duplicate, or enabled without pinned key/host ID (HM-2)
	PinnedSubjectHostIDsCorrupt bool // true when pinned_subject_host_ids is malformed, duplicate, or contains invalid entries (HM-2)
}

// HasCorruptOrRejectedFields reports whether any persisted config field was
// malformed or rejected during decode, along with a plain-English reason.
func (d ConfigData) HasCorruptOrRejectedFields() (bool, string) {
	switch {
	case d.HostsCorrupt:
		return true, "config hosts field is malformed; fix config file before saving"
	case d.HostsRejected:
		return true, "config contains invalid ssh host entry; fix config file before saving"
	case d.KubeContextCorrupt:
		return true, "config kube_context field is malformed; fix config file before saving"
	case d.KubeContextRejected:
		return true, "config contains invalid kube_context entry; fix config file before saving"
	case d.HideSystemDefaultsCorrupt:
		return true, "config hide_system_defaults field is malformed; fix config file before saving"
	case d.MCPCronTitleModeCorrupt:
		return true, "config mcp_cron_title_mode field is malformed; fix config file before saving"
	case d.GroupOverridesCorrupt:
		return true, "config group_overrides field is malformed; fix config file before saving"
	case d.DismissedAlertsCorrupt:
		return true, "config dismissed_alerts field is malformed; fix config file before saving"
	case d.CentralApprovalCorrupt:
		return true, "config central_approval field is malformed or incomplete; fix config file before saving"
	case d.PinnedSubjectHostIDsCorrupt:
		return true, "config pinned_subject_host_ids field is malformed; fix config file before saving"
	default:
		return false, ""
	}
}

type configFileData struct {
	Version              int                    `json:"version"`
	Overrides            []configOverrideEntry  `json:"overrides"`
	GroupOverrides       map[string]string      `json:"group_overrides,omitempty"`
	DismissedAlerts      []string               `json:"dismissed_alerts,omitempty"`
	Hosts                []HostConfig           `json:"hosts,omitempty"`
	KubeContext          string                 `json:"kube_context,omitempty"`
	HideSystemDefaults   bool                   `json:"hide_system_defaults,omitempty"`
	MCPCronTitleMode     string                 `json:"mcp_cron_title_mode,omitempty"`
	CentralApproval      *CentralApprovalConfig `json:"central_approval,omitempty"`
	PinnedSubjectHostIDs map[string]string      `json:"pinned_subject_host_ids,omitempty"`
}

type configOverrideEntry struct {
	Source   string `json:"source"`
	ID       string `json:"id"`
	Alias    string `json:"alias,omitempty"`
	HasAlias bool   `json:"has_alias,omitempty"`
	Color    string `json:"color,omitempty"`
}

// ConfigStore coordinates atomic, serialized reads and writes to Crolendar's
// XDG config file. Enqueue is non-blocking for Bubble Tea Update(), while
// Flush/CloseAndFlush guarantee durability even if the user quits immediately
// after saving or Bubble Tea exits with an error.
type ConfigStore struct {
	path       string
	saveFn     func(path string, overrides map[JobKey]JobOverride) error
	saveFullFn func(path string, data ConfigData) error

	ioMu sync.Mutex // serializes disk I/O
	mu   sync.Mutex // guards pending/generation state below

	highWaterGen uint64
	hasPending   bool
	pendingGen   uint64
	pendingData  ConfigData
	failedGen    uint64
	hasFailed    bool
	failedData   ConfigData
	lastSavedGen uint64
	lastErrGen   uint64
	lastErr      error
}

// NewConfigStore returns a ConfigStore bound to a validated config file path.
func NewConfigStore(path string) (*ConfigStore, error) {
	clean, err := validateConfigPath(path)
	if err != nil {
		return nil, err
	}
	return &ConfigStore{path: clean, saveFullFn: SaveConfigPreservingCentralApproval}, nil
}

// Path returns the resolved absolute config file path.
func (s *ConfigStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Load reads and validates overrides from disk. A missing file returns an empty map and nil error.
func (s *ConfigStore) Load() (map[JobKey]JobOverride, []string, error) {
	data, warns, err := s.LoadFull()
	if err != nil {
		return nil, nil, err
	}
	return data.Overrides, warns, nil
}

// LoadFull reads and validates overrides and persisted SSH hosts from disk (schema v1 or v2).
func (s *ConfigStore) LoadFull() (ConfigData, []string, error) {
	if s == nil {
		return ConfigData{Overrides: make(map[JobKey]JobOverride)}, nil, nil
	}
	s.ioMu.Lock()
	defer s.ioMu.Unlock()
	return LoadConfigFull(s.path)
}

// Save atomically writes overrides to disk synchronously (v2 schema, empty hosts).
func (s *ConfigStore) Save(overrides map[JobKey]JobOverride) error {
	return s.SaveFull(ConfigData{Overrides: overrides})
}

// SaveFull atomically writes overrides and persisted SSH hosts to disk synchronously.
func (s *ConfigStore) SaveFull(data ConfigData) error {
	if s == nil {
		return nil
	}
	s.ioMu.Lock()
	defer s.ioMu.Unlock()
	return SaveConfigFull(s.path, data)
}

// UpdateCentralApproval atomically updates ONLY central_approval on disk under
// cross-process lock, verifying expectedPrev matches disk (preventing stale UI
// snapshots from resurrecting a disabled or rotated pin).
func (s *ConfigStore) UpdateCentralApproval(expectedPrev, next CentralApprovalConfig) (CentralApprovalConfig, error) {
	if s == nil {
		return CentralApprovalConfig{}, errors.New("config store unavailable")
	}
	s.ioMu.Lock()
	defer s.ioMu.Unlock()
	return UpdateCentralApprovalAtomic(s.path, expectedPrev, next)
}

// Enqueue records a newer override snapshot synchronously before an async
// Bubble Tea command is dispatched.
func (s *ConfigStore) Enqueue(gen uint64, overrides map[JobKey]JobOverride) {
	s.EnqueueFull(gen, ConfigData{Overrides: overrides})
}

// EnqueueFull records a newer full configuration snapshot (overrides + hosts)
// synchronously before an async Bubble Tea command is dispatched.
func (s *ConfigStore) EnqueueFull(gen uint64, data ConfigData) {
	if s == nil || gen == 0 {
		return
	}
	snap := ConfigData{
		Overrides:            cloneOverrides(data.Overrides),
		GroupOverrides:       cloneGroupOverrides(data.GroupOverrides),
		DismissedAlerts:      cloneStrings(data.DismissedAlerts),
		Hosts:                cloneHosts(data.Hosts),
		KubeContext:          strings.TrimSpace(data.KubeContext),
		HideSystemDefaults:   data.HideSystemDefaults,
		MCPCronTitleMode:     data.MCPCronTitleMode,
		CentralApproval:      data.CentralApproval,
		PinnedSubjectHostIDs: cloneGroupOverrides(data.PinnedSubjectHostIDs),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if gen <= s.highWaterGen {
		return
	}
	s.highWaterGen = gen
	s.pendingGen = gen
	s.pendingData = snap
	s.hasPending = true
	s.failedGen = 0
	s.hasFailed = false
	s.failedData = ConfigData{}
}

// Flush persists all enqueued config snapshots in order and returns the outcome for gen
// (or the latest unpersisted error when gen == 0).
func (s *ConfigStore) Flush(gen uint64) error {
	if s == nil {
		return nil
	}
	s.ioMu.Lock()
	defer s.ioMu.Unlock()
	return s.flushLocked(gen)
}

func (s *ConfigStore) flushLocked(gen uint64) error {
	for {
		s.mu.Lock()
		if !s.hasPending {
			var err error
			if gen != 0 {
				if s.lastErrGen == gen {
					err = s.lastErr
				}
			} else if s.lastErr != nil && s.lastErrGen > s.lastSavedGen {
				err = s.lastErr
			}
			s.mu.Unlock()
			return err
		}
		curGen := s.pendingGen
		curData := s.pendingData
		s.hasPending = false
		s.pendingData = ConfigData{}
		if curGen <= s.lastSavedGen {
			s.mu.Unlock()
			continue
		}
		s.mu.Unlock()

		var err error
		if s.saveFn != nil {
			err = s.saveFn(s.path, curData.Overrides)
		} else {
			saveFull := s.saveFullFn
			if saveFull == nil {
				saveFull = SaveConfigPreservingCentralApproval
			}
			err = saveFull(s.path, curData)
		}

		s.mu.Lock()
		if err != nil {
			s.lastErrGen = curGen
			s.lastErr = err
			if !s.hasPending && curGen > s.lastSavedGen {
				s.failedGen = curGen
				s.hasFailed = true
				s.failedData = curData
			}
		} else {
			if curGen > s.lastSavedGen {
				s.lastSavedGen = curGen
			}
			if s.lastErrGen <= curGen {
				s.lastErr = nil
				s.lastErrGen = 0
			}
			if s.failedGen <= curGen {
				s.failedGen = 0
				s.hasFailed = false
				s.failedData = ConfigData{}
			}
		}
		s.mu.Unlock()
	}
}

// SaveSerialized enqueues and flushes overrides for gen. Stale generations are ignored.
func (s *ConfigStore) SaveSerialized(gen uint64, overrides map[JobKey]JobOverride) error {
	if s == nil {
		return nil
	}
	s.Enqueue(gen, overrides)
	return s.Flush(gen)
}

// CloseAndFlush blocks until any in-flight save finishes, flushes any pending
// enqueued edit, and retries once if the latest edit previously failed on disk.
// Any remaining unpersisted save error is returned so shutdown can report it.
func (s *ConfigStore) CloseAndFlush() error {
	if s == nil {
		return nil
	}
	s.ioMu.Lock()
	defer s.ioMu.Unlock()

	if err := s.flushLocked(0); err != nil {
		s.mu.Lock()
		if !s.hasPending && s.hasFailed && s.failedGen > s.lastSavedGen {
			s.pendingGen = s.failedGen
			s.pendingData = s.failedData
			s.hasPending = true
			s.failedGen = 0
			s.hasFailed = false
			s.failedData = ConfigData{}
			s.mu.Unlock()
			return s.flushLocked(0)
		}
		s.mu.Unlock()
		return err
	}
	return nil
}

// ResolveConfigPath resolves the config file path using an explicit override or
// XDG Base Directory rules ($XDG_CONFIG_HOME/crolendar/config.json with fallback
// to os.UserConfigDir()/crolendar/config.json).
func ResolveConfigPath(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return validateConfigPath(override)
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		if !hasUnsafePathRune(xdg) && filepath.IsAbs(xdg) {
			return validateConfigPath(filepath.Join(filepath.Clean(xdg), "crolendar", "config.json"))
		}
		// Per the XDG Base Directory Specification, ignore relative or invalid
		// XDG_CONFIG_HOME values and fall back to the default user config directory.
		baseDir, err := defaultUserConfigDirIgnoringXDG()
		if err != nil {
			return "", fmt.Errorf("cannot resolve default config directory: %w", err)
		}
		return validateConfigPath(filepath.Join(baseDir, "crolendar", "config.json"))
	}
	baseDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("cannot resolve user config directory: %w", err)
	}
	return validateConfigPath(filepath.Join(baseDir, "crolendar", "config.json"))
}

func defaultUserConfigDirIgnoringXDG() (string, error) {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return os.UserConfigDir()
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("cannot resolve user home directory: %w", err)
	}
	return filepath.Join(home, ".config"), nil
}

func hasUnsafePathRune(p string) bool {
	if !utf8.ValidString(p) {
		return true
	}
	for _, r := range p {
		if r == 0 || r == '\r' || r == '\n' || isBlockedControlRune(r) {
			return true
		}
	}
	return false
}

func validateConfigPath(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", errors.New("config path is empty")
	}
	if hasUnsafePathRune(raw) {
		return "", errors.New("config path contains invalid control characters")
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", fmt.Errorf("invalid config path: %w", err)
	}
	clean := filepath.Clean(abs)
	base := filepath.Base(clean)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return "", errors.New("config path must refer to a file")
	}
	return clean, nil
}

// validateJobKeyComponent validates persisted Source/ID strings byte-for-byte
// without mutating interior whitespace or punctuation that may distinguish raw
// provider keys.
func validateJobKeyComponent(s string) bool {
	if s == "" || len(s) > maxJobKeyBytes || strings.TrimSpace(s) == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == 0 || r == '\r' || r == '\n' || r == '\t' || isBlockedControlRune(r) {
			return false
		}
	}
	return true
}

// LoadConfig reads, validates, and sanitizes overrides from a config JSON file.
// Missing files return an empty map and nil error. Symlinks, special files,
// group/world-writable or foreign-owned files/dirs, oversized files (>1 MiB),
// and missing/unsupported versions fail safely.
func LoadConfig(path string) (map[JobKey]JobOverride, []string, error) {
	data, warns, err := LoadConfigFull(path)
	if err != nil {
		return nil, nil, err
	}
	return data.Overrides, warns, nil
}

// LoadConfigFull reads, validates, and sanitizes overrides and SSH hosts from a
// schema v1 or v2 config JSON file. Malformed hosts sections emit warnings,
// return an empty host list, keep valid overrides intact, and set HostsCorrupt
// so subsequent saves never clobber the user's file (HM-2).
func LoadConfigFull(path string) (ConfigData, []string, error) {
	cleanPath, err := validateConfigPath(path)
	if err != nil {
		return ConfigData{}, nil, err
	}
	f, dirWarns, err := openConfigFileReadOnly(cleanPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ConfigData{Overrides: make(map[JobKey]JobOverride)}, dirWarns, nil
		}
		return ConfigData{}, nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return ConfigData{}, nil, fmt.Errorf("cannot read config file: %w", err)
	}
	if len(data) > maxConfigBytes {
		return ConfigData{}, nil, fmt.Errorf("config file exceeds %d byte limit", maxConfigBytes)
	}
	// Strip optional UTF-8 BOM before checking/decoding JSON.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if len(bytes.TrimSpace(data)) == 0 {
		return ConfigData{Overrides: make(map[JobKey]JobOverride)}, dirWarns, nil
	}

	cfg, parseWarns, err := decodeConfigJSON(data)
	if err != nil {
		return ConfigData{}, nil, err
	}
	if len(dirWarns) > 0 {
		parseWarns = sanitizeAndCapWarnings(append(dirWarns, parseWarns...))
	}
	return cfg, parseWarns, nil
}

func decodeConfigJSON(data []byte) (ConfigData, []string, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return ConfigData{}, nil, errors.New("invalid config JSON: root must be a JSON object")
	}

	hasVersion := false
	hasOverrides := false
	hasHosts := false
	hostsCorrupt := false
	hostsRejected := false
	versionVal := 0
	overrides := make(map[JobKey]JobOverride)
	var hosts []HostConfig
	var kubeContext string
	hasKubeContext := false
	kubeContextCorrupt := false
	kubeContextRejected := false
	hideSystemDefaults := false
	hasHideSystemDefaults := false
	hideSystemDefaultsCorrupt := false
	mcpCronTitleMode := MCPCronTitleProgram
	hasMCPCronTitleMode := false
	mcpCronTitleModeCorrupt := false
	groupOverrides := make(map[string]string)
	hasGroupOverrides := false
	groupOverridesCorrupt := false
	var dismissedAlerts []string
	hasDismissedAlerts := false
	dismissedAlertsCorrupt := false
	var centralApproval CentralApprovalConfig
	hasCentralApproval := false
	centralApprovalCorrupt := false
	pinnedSubjectHostIDs := make(map[string]string)
	hasPinnedSubjectHostIDs := false
	pinnedSubjectHostIDsCorrupt := false
	seenHosts := make(map[string]struct{})
	processed := 0
	capWarned := false
	hostCapWarned := false
	var warnings []string
	suppressed := 0
	addWarn := func(msg string) {
		if len(warnings) < maxConfigWarnings {
			warnings = append(warnings, msg)
		} else {
			suppressed++
		}
	}

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return ConfigData{}, nil, errors.New("invalid config JSON: expected string object key")
		}

		switch key {
		case "version":
			if hasVersion {
				return ConfigData{}, nil, errors.New("invalid config JSON: duplicate version key")
			}
			if err := dec.Decode(&versionVal); err != nil {
				return ConfigData{}, nil, fmt.Errorf("invalid config version field: %w", err)
			}
			hasVersion = true

		case "overrides":
			if hasOverrides {
				return ConfigData{}, nil, errors.New("invalid config JSON: duplicate overrides key")
			}
			hasOverrides = true
			arrTok, err := dec.Token()
			if err != nil {
				return ConfigData{}, nil, fmt.Errorf("invalid config overrides field: %w", err)
			}
			if arrTok == nil {
				continue // explicit null overrides treated as empty
			}
			arrDelim, ok := arrTok.(json.Delim)
			if !ok || arrDelim != '[' {
				return ConfigData{}, nil, errors.New("invalid config JSON: overrides must be an array")
			}

			for dec.More() {
				if processed >= maxConfigOverrides {
					if !capWarned {
						addWarn(fmt.Sprintf("config override cap (%d) reached; remaining entries ignored", maxConfigOverrides))
						capWarned = true
					}
					if err := skipJSONValue(dec); err != nil {
						return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
					}
					continue
				}
				var entry configOverrideEntry
				if err := dec.Decode(&entry); err != nil {
					return ConfigData{}, nil, fmt.Errorf("invalid config override entry %d: %w", processed+1, err)
				}
				processed++

				if !validateJobKeyComponent(entry.Source) || !validateJobKeyComponent(entry.ID) {
					addWarn(fmt.Sprintf("config entry %d: invalid or missing source/id; skipped", processed))
					continue
				}

				alias := trimToRunes(sanitizeText(entry.Alias), maxAliasRunes)
				hasAlias := entry.HasAlias || alias != ""

				color := ""
				if strings.TrimSpace(entry.Color) != "" {
					if norm, ok := normalizeHexColor(entry.Color); ok {
						color = norm
					} else {
						addWarn(fmt.Sprintf("config entry %d (%s/%s): invalid hex color ignored", processed, sanitizeText(entry.Source), sanitizeText(entry.ID)))
					}
				}

				if !hasAlias && color == "" {
					continue
				}

				jobKey := JobKey{Source: entry.Source, ID: entry.ID}
				if _, exists := overrides[jobKey]; exists {
					addWarn(fmt.Sprintf("config entry %d (%s/%s): duplicate key; keeping latest", processed, sanitizeText(entry.Source), sanitizeText(entry.ID)))
				}
				overrides[jobKey] = JobOverride{
					Alias:    alias,
					HasAlias: hasAlias,
					Color:    color,
				}
			}

			// Consume closing ']'.
			if _, err := dec.Token(); err != nil {
				return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
			}

		case "hosts":
			if hasHosts {
				hostsCorrupt = true
				hosts = nil
				addWarn("config hosts: duplicate hosts field; hosts ignored and disk writes paused until fixed")
				if err := skipJSONValue(dec); err != nil {
					return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
				}
				continue
			}
			hasHosts = true
			var rawHosts json.RawMessage
			if err := dec.Decode(&rawHosts); err != nil {
				return ConfigData{}, nil, fmt.Errorf("invalid config hosts JSON syntax: %w", err)
			}
			trimmedHosts := bytes.TrimSpace(rawHosts)
			if bytes.Equal(trimmedHosts, []byte("null")) {
				continue
			}
			var rawItems []json.RawMessage
			if err := json.Unmarshal(trimmedHosts, &rawItems); err != nil {
				hostsCorrupt = true
				hosts = nil
				addWarn("config hosts field is malformed (expected array); hosts ignored and disk writes paused until fixed")
				continue
			}
			for i, elem := range rawItems {
				var hc HostConfig
				if err := json.Unmarshal(elem, &hc); err != nil {
					hostsCorrupt = true
					hosts = nil
					addWarn(fmt.Sprintf("config host entry %d: malformed JSON object; hosts ignored and disk writes paused until fixed", i+1))
					break
				}
				// Ensure element was actually a JSON object (not null).
				if len(bytes.TrimSpace(elem)) == 0 || bytes.TrimSpace(elem)[0] != '{' {
					hostsCorrupt = true
					hosts = nil
					addWarn(fmt.Sprintf("config host entry %d: expected JSON object; hosts ignored and disk writes paused until fixed", i+1))
					break
				}
				target := strings.TrimSpace(hc.Target)
				if err := ValidateSSHHost(target); err != nil {
					hostsRejected = true
					addWarn(fmt.Sprintf("config host entry %d: rejected invalid ssh target %q", i+1, sanitizeText(target)))
					continue
				}
				if _, dup := seenHosts[target]; dup {
					addWarn(fmt.Sprintf("config host entry %d (%s): duplicate ssh target ignored", i+1, target))
					continue
				}
				if len(hosts) >= maxSSHHosts {
					if !hostCapWarned {
						addWarn(fmt.Sprintf("config host cap (%d) reached; remaining hosts ignored", maxSSHHosts))
						hostCapWarned = true
					}
					continue
				}
				seenHosts[target] = struct{}{}
				label := trimToRunes(sanitizeText(hc.Label), maxHostLabelRunes)
				subHostID := strings.TrimSpace(hc.SubjectHostID)
				if subHostID != "" {
					if err := ValidateSubjectHostID(subHostID); err != nil {
						hostsRejected = true
						addWarn(fmt.Sprintf("config host entry %d (%s): rejected invalid subject_host_id", i+1, target))
						continue
					}
				}
				hosts = append(hosts, HostConfig{Target: target, Label: label, SubjectHostID: subHostID})
			}

		case "kube_context":
			if hasKubeContext {
				kubeContextCorrupt = true
				kubeContext = ""
				addWarn("config kube_context: duplicate field; ignored and disk writes paused until fixed")
				if err := skipJSONValue(dec); err != nil {
					return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
				}
				continue
			}
			hasKubeContext = true
			var rawCtx json.RawMessage
			if err := dec.Decode(&rawCtx); err != nil {
				return ConfigData{}, nil, fmt.Errorf("invalid config kube_context JSON syntax: %w", err)
			}
			trimmedCtx := bytes.TrimSpace(rawCtx)
			if bytes.Equal(trimmedCtx, []byte("null")) {
				continue
			}
			var ctxStr string
			if err := json.Unmarshal(trimmedCtx, &ctxStr); err != nil {
				kubeContextCorrupt = true
				kubeContext = ""
				addWarn("config kube_context field is malformed (expected string); ignored and disk writes paused until fixed")
				continue
			}
			ctxStr = strings.TrimSpace(ctxStr)
			if ctxStr == "" {
				continue
			}
			if strings.EqualFold(ctxStr, "off") || strings.EqualFold(ctxStr, "auto") {
				kubeContext = strings.ToLower(ctxStr)
				continue
			}
			if err := ValidateKubeContext(ctxStr); err != nil {
				kubeContextRejected = true
				kubeContext = ""
				addWarn(fmt.Sprintf("config kube_context: rejected invalid context %q", sanitizeText(ctxStr)))
				continue
			}
			kubeContext = ctxStr

		case "hide_system_defaults":
			if hasHideSystemDefaults {
				hideSystemDefaultsCorrupt = true
				hideSystemDefaults = false
				addWarn("config contains duplicate hide_system_defaults field; ignored and disk writes paused until fixed")
				if err := skipJSONValue(dec); err != nil {
					return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
				}
				continue
			}
			hasHideSystemDefaults = true
			var rawHide json.RawMessage
			if err := dec.Decode(&rawHide); err != nil {
				return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
			}
			trimmedHide := bytes.TrimSpace(rawHide)
			if bytes.Equal(trimmedHide, []byte("null")) {
				continue
			}
			var hideVal bool
			if err := json.Unmarshal(trimmedHide, &hideVal); err != nil {
				hideSystemDefaultsCorrupt = true
				hideSystemDefaults = false
				addWarn("config hide_system_defaults field is malformed (expected boolean); ignored and disk writes paused until fixed")
				continue
			}
			hideSystemDefaults = hideVal

		case "mcp_cron_title_mode":
			if hasMCPCronTitleMode {
				mcpCronTitleModeCorrupt = true
				mcpCronTitleMode = MCPCronTitleProgram
				addWarn("config contains duplicate mcp_cron_title_mode field; defaulting to program and pausing disk writes until fixed")
				if err := skipJSONValue(dec); err != nil {
					return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
				}
				continue
			}
			hasMCPCronTitleMode = true
			var rawMode json.RawMessage
			if err := dec.Decode(&rawMode); err != nil {
				return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
			}
			trimmedMode := bytes.TrimSpace(rawMode)
			if bytes.Equal(trimmedMode, []byte("null")) {
				continue
			}
			var modeStr string
			if err := json.Unmarshal(trimmedMode, &modeStr); err != nil {
				mcpCronTitleModeCorrupt = true
				mcpCronTitleMode = MCPCronTitleProgram
				addWarn("config mcp_cron_title_mode field is malformed (expected string); defaulting to program and pausing disk writes until fixed")
				continue
			}
			normMode, ok := NormalizeMCPCronTitleMode(modeStr)
			if !ok {
				mcpCronTitleModeCorrupt = true
				mcpCronTitleMode = MCPCronTitleProgram
				addWarn(fmt.Sprintf("config mcp_cron_title_mode %q is invalid (expected program, scrubbed, or full); defaulting to program and pausing disk writes until fixed", sanitizeText(modeStr)))
				continue
			}
			mcpCronTitleMode = normMode

		case "group_overrides":
			if hasGroupOverrides {
				groupOverridesCorrupt = true
				groupOverrides = make(map[string]string)
				addWarn("config contains duplicate group_overrides field; ignored and disk writes paused until fixed")
				if err := skipJSONValue(dec); err != nil {
					return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
				}
				continue
			}
			hasGroupOverrides = true
			var rawGroups json.RawMessage
			if err := dec.Decode(&rawGroups); err != nil {
				return ConfigData{}, nil, fmt.Errorf("invalid config group_overrides JSON syntax: %w", err)
			}
			trimmedGroups := bytes.TrimSpace(rawGroups)
			if bytes.Equal(trimmedGroups, []byte("null")) {
				continue
			}
			parsedGroups, gWarns, gCorrupt := parseGroupOverridesJSON(trimmedGroups)
			for _, gw := range gWarns {
				addWarn(gw)
			}
			if gCorrupt {
				groupOverridesCorrupt = true
				groupOverrides = make(map[string]string)
				continue
			}
			groupOverrides = parsedGroups

		case "dismissed_alerts":
			if hasDismissedAlerts {
				dismissedAlertsCorrupt = true
				dismissedAlerts = nil
				addWarn("config contains duplicate dismissed_alerts field; ignored and disk writes paused until fixed")
				if err := skipJSONValue(dec); err != nil {
					return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
				}
				continue
			}
			hasDismissedAlerts = true
			var rawAlerts json.RawMessage
			if err := dec.Decode(&rawAlerts); err != nil {
				return ConfigData{}, nil, fmt.Errorf("invalid config dismissed_alerts JSON syntax: %w", err)
			}
			trimmedAlerts := bytes.TrimSpace(rawAlerts)
			if bytes.Equal(trimmedAlerts, []byte("null")) {
				continue
			}
			var rawList []string
			if err := json.Unmarshal(trimmedAlerts, &rawList); err != nil {
				dismissedAlertsCorrupt = true
				dismissedAlerts = nil
				addWarn("config dismissed_alerts field is malformed (expected string array); ignored and disk writes paused until fixed")
				continue
			}
			seenAlerts := make(map[string]struct{}, len(rawList))
			alertCapWarned := false
			for i, fp := range rawList {
				fp = strings.TrimSpace(fp)
				if !validateAlertFingerprint(fp) {
					addWarn(fmt.Sprintf("config dismissed_alerts[%d]: invalid fingerprint skipped", i))
					continue
				}
				if _, dup := seenAlerts[fp]; dup {
					continue
				}
				if len(dismissedAlerts) >= maxConfigDismissedAlerts {
					if !alertCapWarned {
						addWarn(fmt.Sprintf("config dismissed_alerts cap (%d) reached; remaining entries ignored", maxConfigDismissedAlerts))
						alertCapWarned = true
					}
					continue
				}
				seenAlerts[fp] = struct{}{}
				dismissedAlerts = append(dismissedAlerts, fp)
			}

		case "central_approval":
			if hasCentralApproval {
				centralApprovalCorrupt = true
				centralApproval = CentralApprovalConfig{}
				addWarn("config contains duplicate central_approval field; central approval disabled and disk writes paused until fixed")
				if err := skipJSONValue(dec); err != nil {
					return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
				}
				continue
			}
			hasCentralApproval = true
			var rawCA json.RawMessage
			if err := dec.Decode(&rawCA); err != nil {
				return ConfigData{}, nil, fmt.Errorf("invalid config central_approval JSON syntax: %w", err)
			}
			trimmedCA := bytes.TrimSpace(rawCA)
			if bytes.Equal(trimmedCA, []byte("null")) {
				continue
			}
			if err := rejectDuplicateJSONKeys(trimmedCA, 8); err != nil {
				centralApprovalCorrupt = true
				centralApproval = CentralApprovalConfig{}
				addWarn("config central_approval contains duplicate keys; central approval disabled and disk writes paused until fixed")
				continue
			}
			var ca CentralApprovalConfig
			caDec := json.NewDecoder(bytes.NewReader(trimmedCA))
			caDec.DisallowUnknownFields()
			if err := caDec.Decode(&ca); err != nil {
				centralApprovalCorrupt = true
				centralApproval = CentralApprovalConfig{}
				addWarn("config central_approval field is malformed; central approval disabled and disk writes paused until fixed")
				continue
			}
			if _, _, err := ValidateCentralApprovalConfig(ca); err != nil {
				centralApprovalCorrupt = true
				centralApproval = CentralApprovalConfig{}
				addWarn(fmt.Sprintf("config central_approval is invalid (%s); central approval disabled and disk writes paused until fixed", err.Error()))
				continue
			}
			centralApproval = ca

		case "pinned_subject_host_ids":
			if hasPinnedSubjectHostIDs {
				pinnedSubjectHostIDsCorrupt = true
				pinnedSubjectHostIDs = make(map[string]string)
				addWarn("config contains duplicate pinned_subject_host_ids field; disk writes paused until fixed")
				if err := skipJSONValue(dec); err != nil {
					return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
				}
				continue
			}
			hasPinnedSubjectHostIDs = true
			var rawPins json.RawMessage
			if err := dec.Decode(&rawPins); err != nil {
				return ConfigData{}, nil, fmt.Errorf("invalid config pinned_subject_host_ids JSON syntax: %w", err)
			}
			trimmedPins := bytes.TrimSpace(rawPins)
			if bytes.Equal(trimmedPins, []byte("null")) {
				continue
			}
			if err := rejectDuplicateJSONKeys(trimmedPins, 4); err != nil {
				pinnedSubjectHostIDsCorrupt = true
				pinnedSubjectHostIDs = make(map[string]string)
				addWarn("config pinned_subject_host_ids contains duplicate keys; disk writes paused until fixed")
				continue
			}
			var rawMap map[string]string
			if err := json.Unmarshal(trimmedPins, &rawMap); err != nil {
				pinnedSubjectHostIDsCorrupt = true
				pinnedSubjectHostIDs = make(map[string]string)
				addWarn("config pinned_subject_host_ids field is malformed; disk writes paused until fixed")
				continue
			}
			if len(rawMap) > maxSSHHosts*4 {
				pinnedSubjectHostIDsCorrupt = true
				pinnedSubjectHostIDs = make(map[string]string)
				addWarn("config pinned_subject_host_ids exceeds entry cap; disk writes paused until fixed")
				continue
			}
			for hostKey, hostID := range rawMap {
				normHost := NormalizePinnedHostKey(hostKey)
				if normHost == "" || ValidateSSHHost(normHost) != nil || ValidateSubjectHostID(hostID) != nil {
					pinnedSubjectHostIDsCorrupt = true
					pinnedSubjectHostIDs = make(map[string]string)
					addWarn("config pinned_subject_host_ids contains invalid host or subject_host_id; disk writes paused until fixed")
					break
				}
				if prev, dup := pinnedSubjectHostIDs[normHost]; dup && prev != hostID {
					pinnedSubjectHostIDsCorrupt = true
					pinnedSubjectHostIDs = make(map[string]string)
					addWarn("config pinned_subject_host_ids contains conflicting host entries; disk writes paused until fixed")
					break
				}
				pinnedSubjectHostIDs[normHost] = hostID
			}

		default:
			if err := skipJSONValue(dec); err != nil {
				return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
			}
		}
	}

	// Consume closing '}'.
	if _, err := dec.Token(); err != nil {
		return ConfigData{}, nil, fmt.Errorf("invalid config JSON: %w", err)
	}
	// Reject trailing tokens after root JSON object.
	if _, err := dec.Token(); err != io.EOF {
		return ConfigData{}, nil, errors.New("invalid config JSON: unexpected trailing data")
	}

	if !hasVersion || versionVal < minSupportedConfigVersion || versionVal > currentConfigVersion {
		return ConfigData{}, nil, fmt.Errorf("missing or unsupported config version %d (supported: %d..%d)", versionVal, minSupportedConfigVersion, currentConfigVersion)
	}
	if hostsCorrupt {
		hosts = nil
	}
	if kubeContextCorrupt {
		kubeContext = ""
	}
	if hideSystemDefaultsCorrupt {
		hideSystemDefaults = false
	}
	if groupOverridesCorrupt {
		groupOverrides = make(map[string]string)
	}
	if dismissedAlertsCorrupt {
		dismissedAlerts = nil
	}

	if mcpCronTitleModeCorrupt {
		mcpCronTitleMode = MCPCronTitleProgram
	}
	if centralApprovalCorrupt {
		centralApproval = CentralApprovalConfig{}
	}
	if pinnedSubjectHostIDsCorrupt {
		pinnedSubjectHostIDs = make(map[string]string)
	}
	if suppressed > 0 {
		warnings = append(warnings, formatSuppressedWarnings(suppressed))
	}
	return ConfigData{
		Overrides:                   overrides,
		GroupOverrides:              groupOverrides,
		DismissedAlerts:             dismissedAlerts,
		Hosts:                       hosts,
		KubeContext:                 kubeContext,
		HideSystemDefaults:          hideSystemDefaults,
		MCPCronTitleMode:            mcpCronTitleMode,
		CentralApproval:             centralApproval,
		PinnedSubjectHostIDs:        pinnedSubjectHostIDs,
		HostsCorrupt:                hostsCorrupt,
		HostsRejected:               hostsRejected,
		KubeContextCorrupt:          kubeContextCorrupt,
		KubeContextRejected:         kubeContextRejected,
		HideSystemDefaultsCorrupt:   hideSystemDefaultsCorrupt,
		MCPCronTitleModeCorrupt:     mcpCronTitleModeCorrupt,
		GroupOverridesCorrupt:       groupOverridesCorrupt,
		DismissedAlertsCorrupt:      dismissedAlertsCorrupt,
		CentralApprovalCorrupt:      centralApprovalCorrupt,
		PinnedSubjectHostIDsCorrupt: pinnedSubjectHostIDsCorrupt,
	}, warnings, nil
}

// skipJSONValue consumes a single JSON value from dec in O(depth) memory without
// allocating objects/slices for ignored entries.
func skipJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	if delim != '{' && delim != '[' {
		return fmt.Errorf("unexpected delimiter %q", delim)
	}
	depth := 1
	for depth > 0 {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := t.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

// SaveConfig atomically serializes and writes validated job overrides to path.
func SaveConfig(path string, overrides map[JobKey]JobOverride) error {
	return SaveConfigFull(path, ConfigData{Overrides: overrides})
}

// SaveConfigFull atomically serializes and writes validated job overrides and
// persisted SSH hosts to path using schema v2.
func SaveConfigFull(path string, data ConfigData) error {
	cleanPath, err := validateConfigPath(path)
	if err != nil {
		return err
	}
	if len(data.Overrides) > maxConfigOverrides {
		return fmt.Errorf("override count %d exceeds maximum %d", len(data.Overrides), maxConfigOverrides)
	}
	if len(data.GroupOverrides) > maxConfigGroupOverrides {
		return fmt.Errorf("group override count %d exceeds maximum %d", len(data.GroupOverrides), maxConfigGroupOverrides)
	}
	if len(data.DismissedAlerts) > maxConfigDismissedAlerts {
		return fmt.Errorf("dismissed alert count %d exceeds maximum %d", len(data.DismissedAlerts), maxConfigDismissedAlerts)
	}
	if len(data.Hosts) > maxSSHHosts {
		return fmt.Errorf("host count %d exceeds maximum %d", len(data.Hosts), maxSSHHosts)
	}

	entries := make([]configOverrideEntry, 0, len(data.Overrides))
	for key, ov := range data.Overrides {
		if !validateJobKeyComponent(key.Source) || !validateJobKeyComponent(key.ID) {
			return errors.New("cannot persist override with invalid source or id key")
		}
		alias := trimToRunes(sanitizeText(ov.Alias), maxAliasRunes)
		hasAlias := ov.HasAlias || alias != ""
		color := ""
		if strings.TrimSpace(ov.Color) != "" {
			if norm, ok := normalizeHexColor(ov.Color); ok {
				color = norm
			}
		}
		if !hasAlias && color == "" {
			continue
		}
		entries = append(entries, configOverrideEntry{
			Source:   key.Source,
			ID:       key.ID,
			Alias:    alias,
			HasAlias: hasAlias,
			Color:    color,
		})
	}

	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Source != entries[j].Source {
			return entries[i].Source < entries[j].Source
		}
		return entries[i].ID < entries[j].ID
	})

	seenHosts := make(map[string]struct{}, len(data.Hosts))
	cleanHosts := make([]HostConfig, 0, len(data.Hosts))
	for _, h := range data.Hosts {
		target := strings.TrimSpace(h.Target)
		if err := ValidateSSHHost(target); err != nil {
			return fmt.Errorf("cannot persist invalid ssh host %q: %w", sanitizeText(target), err)
		}
		if _, dup := seenHosts[target]; dup {
			continue
		}
		seenHosts[target] = struct{}{}
		subHostID := strings.TrimSpace(h.SubjectHostID)
		if subHostID != "" {
			if err := ValidateSubjectHostID(subHostID); err != nil {
				return errors.New("cannot persist host with invalid subject_host_id")
			}
		}
		cleanHosts = append(cleanHosts, HostConfig{
			Target:        target,
			Label:         trimToRunes(sanitizeText(h.Label), maxHostLabelRunes),
			SubjectHostID: subHostID,
		})
	}

	cleanKubeCtx := strings.TrimSpace(data.KubeContext)
	if cleanKubeCtx != "" && !strings.EqualFold(cleanKubeCtx, "off") && !strings.EqualFold(cleanKubeCtx, "auto") {
		if err := ValidateKubeContext(cleanKubeCtx); err != nil {
			return fmt.Errorf("cannot persist invalid kube_context %q: %w", sanitizeText(cleanKubeCtx), err)
		}
	} else if cleanKubeCtx != "" {
		cleanKubeCtx = strings.ToLower(cleanKubeCtx)
	}

	var cleanGroups map[string]string
	if len(data.GroupOverrides) > 0 {
		cleanGroups = make(map[string]string, len(data.GroupOverrides))
		for k, rawColor := range data.GroupOverrides {
			if !validateJobKeyComponent(k) {
				return errors.New("cannot persist group override with invalid group key")
			}
			norm, ok := normalizeHexColor(rawColor)
			if !ok {
				continue
			}
			cleanGroups[k] = norm
		}
		if len(cleanGroups) == 0 {
			cleanGroups = nil
		}
	}

	var cleanDismissed []string
	if len(data.DismissedAlerts) > 0 {
		seen := make(map[string]struct{}, len(data.DismissedAlerts))
		for _, fp := range data.DismissedAlerts {
			fp = strings.TrimSpace(fp)
			if !validateAlertFingerprint(fp) {
				continue
			}
			if _, dup := seen[fp]; dup {
				continue
			}
			seen[fp] = struct{}{}
			cleanDismissed = append(cleanDismissed, fp)
		}
		sort.Strings(cleanDismissed)
	}

	cleanTitleMode, _ := NormalizeMCPCronTitleMode(data.MCPCronTitleMode)
	if cleanTitleMode == MCPCronTitleProgram {
		cleanTitleMode = ""
	}
	var cleanCA *CentralApprovalConfig
	if !data.CentralApproval.IsZero() {
		if _, _, err := ValidateCentralApprovalConfig(data.CentralApproval); err != nil {
			return fmt.Errorf("cannot persist invalid central_approval config: %w", err)
		}
		caCopy := data.CentralApproval
		cleanCA = &caCopy
	}
	var cleanPins map[string]string
	if len(data.PinnedSubjectHostIDs) > 0 {
		cleanPins = make(map[string]string, len(data.PinnedSubjectHostIDs))
		for k, v := range data.PinnedSubjectHostIDs {
			normHost := NormalizePinnedHostKey(k)
			if normHost == "" || ValidateSSHHost(normHost) != nil || ValidateSubjectHostID(v) != nil {
				return errors.New("cannot persist invalid pinned_subject_host_ids entry")
			}
			cleanPins[normHost] = v
		}
	}
	payload := configFileData{
		Version:              currentConfigVersion,
		Overrides:            entries,
		GroupOverrides:       cleanGroups,
		DismissedAlerts:      cleanDismissed,
		Hosts:                cleanHosts,
		KubeContext:          cleanKubeCtx,
		HideSystemDefaults:   data.HideSystemDefaults,
		MCPCronTitleMode:     cleanTitleMode,
		CentralApproval:      cleanCA,
		PinnedSubjectHostIDs: cleanPins,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("cannot encode config JSON: %w", err)
	}
	raw = append(raw, '\n')
	if len(raw) > maxConfigBytes {
		return fmt.Errorf("encoded config exceeds %d byte limit", maxConfigBytes)
	}

	return writeConfigFileAtomic(cleanPath, raw)
}

func cloneHosts(src []HostConfig) []HostConfig {
	if len(src) == 0 {
		return nil
	}
	dst := make([]HostConfig, len(src))
	copy(dst, src)
	return dst
}

func cloneOverrides(src map[JobKey]JobOverride) map[JobKey]JobOverride {
	if len(src) == 0 {
		return make(map[JobKey]JobOverride)
	}
	dst := make(map[JobKey]JobOverride, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneGroupOverrides(src map[string]string) map[string]string {
	if len(src) == 0 {
		return make(map[string]string)
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneStrings(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	dst := make([]string, len(src))
	copy(dst, src)
	return dst
}

func validateAlertFingerprint(fp string) bool {
	if len(fp) < 8 || len(fp) > maxAlertFingerprintBytes {
		return false
	}
	for i := 0; i < len(fp); i++ {
		c := fp[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func parseGroupOverridesJSON(raw []byte) (map[string]string, []string, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, []string{"config group_overrides field is malformed (expected JSON object); ignored and disk writes paused until fixed"}, true
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, []string{"config group_overrides field is malformed (expected JSON object); ignored and disk writes paused until fixed"}, true
	}
	out := make(map[string]string)
	seen := make(map[string]struct{})
	var warns []string
	capWarned := false
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return nil, []string{"config group_overrides field is malformed; ignored and disk writes paused until fixed"}, true
		}
		k, ok := kTok.(string)
		if !ok {
			return nil, []string{"config group_overrides key is malformed; ignored and disk writes paused until fixed"}, true
		}
		var val string
		if err := dec.Decode(&val); err != nil {
			return nil, []string{"config group_overrides value is malformed (expected hex color string); ignored and disk writes paused until fixed"}, true
		}
		if _, dup := seen[k]; dup {
			return nil, []string{fmt.Sprintf("config group_overrides contains duplicate key %q; ignored and disk writes paused until fixed", sanitizeText(k))}, true
		}
		seen[k] = struct{}{}
		if !validateJobKeyComponent(k) {
			warns = append(warns, fmt.Sprintf("config group_overrides: invalid group key %q skipped", sanitizeText(k)))
			continue
		}
		norm, ok := normalizeHexColor(val)
		if !ok {
			warns = append(warns, fmt.Sprintf("config group_overrides (%s): invalid hex color ignored", sanitizeText(k)))
			continue
		}
		if len(out) >= maxConfigGroupOverrides {
			if !capWarned {
				warns = append(warns, fmt.Sprintf("config group_overrides cap (%d) reached; remaining entries ignored", maxConfigGroupOverrides))
				capWarned = true
			}
			continue
		}
		out[k] = norm
	}
	if _, err := dec.Token(); err != nil {
		return nil, []string{"config group_overrides field is malformed; ignored and disk writes paused until fixed"}, true
	}
	return out, warns, false
}

func trimToRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes])
}

func randomTempSuffix() (string, error) {
	var buf [8]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

// NormalizePinnedHostKey normalizes an SSH target string for workstation-side
// subject_host_id pinning (trims whitespace and trailing DNS dot, lowercases
// hostname portion while preserving optional user@ case).
func NormalizePinnedHostKey(target string) string {
	t := strings.TrimSpace(target)
	if t == "" {
		return ""
	}
	if at := strings.LastIndexByte(t, '@'); at >= 0 {
		user := t[:at]
		host := strings.TrimSuffix(strings.ToLower(t[at+1:]), ".")
		if user == "" || host == "" {
			return ""
		}
		return user + "@" + host
	}
	return strings.TrimSuffix(strings.ToLower(t), ".")
}

func sshTargetHostPart(target string) string {
	norm := NormalizePinnedHostKey(target)
	if at := strings.LastIndexByte(norm, '@'); at >= 0 {
		return norm[at+1:]
	}
	return norm
}

// LookupPinnedSubjectHostID resolves any workstation-pinned subject_host_id
// for host across both Hosts[].SubjectHostID and PinnedSubjectHostIDs.
// Fails closed if conflicting pins exist for equivalent spellings of the host.
func LookupPinnedSubjectHostID(cfg ConfigData, host string) (string, error) {
	normTarget := NormalizePinnedHostKey(host)
	normHost := sshTargetHostPart(host)
	if normTarget == "" || normHost == "" {
		return "", errors.New("invalid SSH host target")
	}
	found := ""
	record := func(id string) error {
		id = strings.TrimSpace(id)
		if id == "" {
			return nil
		}
		if err := ValidateSubjectHostID(id); err != nil {
			return err
		}
		if found != "" && found != id {
			return errors.New("conflicting pinned subject_host_id entries for target in workstation config.json")
		}
		found = id
		return nil
	}
	for _, hc := range cfg.Hosts {
		if hc.SubjectHostID == "" {
			continue
		}
		if NormalizePinnedHostKey(hc.Target) == normTarget || sshTargetHostPart(hc.Target) == normHost {
			if err := record(hc.SubjectHostID); err != nil {
				return "", err
			}
		}
	}
	for k, v := range cfg.PinnedSubjectHostIDs {
		if NormalizePinnedHostKey(k) == normTarget || sshTargetHostPart(k) == normHost {
			if err := record(v); err != nil {
				return "", err
			}
		}
	}
	return found, nil
}

// PinWorkstationSubjectHostID atomically records a subject_host_id pin for
// host inside workstation config.json under cross-process file lock, preserving
// disk's current central_approval and all other fields.
func PinWorkstationSubjectHostID(path, host, hostID string) error {
	cleanPath, err := validateConfigPath(path)
	if err != nil {
		return err
	}
	normTarget := NormalizePinnedHostKey(host)
	if normTarget == "" || ValidateSSHHost(normTarget) != nil {
		return errors.New("invalid SSH host target for subject_host_id pin")
	}
	if err := ValidateSubjectHostID(hostID); err != nil {
		return err
	}
	unlock, err := acquireProposalsFileLockContext(context.Background(), cleanPath)
	if err != nil {
		return fmt.Errorf("acquire config lock: %w", err)
	}
	defer unlock()

	cfg, _, err := LoadConfigFull(cleanPath)
	if err != nil {
		return err
	}
	if bad, reason := cfg.HasCorruptOrRejectedFields(); bad {
		return errors.New(reason)
	}
	existing, err := LookupPinnedSubjectHostID(cfg, host)
	if err != nil {
		return err
	}
	if existing != "" && existing != hostID {
		return errors.New("refusing to overwrite existing pinned subject_host_id with a different ID")
	}
	if cfg.PinnedSubjectHostIDs == nil {
		cfg.PinnedSubjectHostIDs = make(map[string]string)
	}
	cfg.PinnedSubjectHostIDs[normTarget] = hostID
	for i := range cfg.Hosts {
		if NormalizePinnedHostKey(cfg.Hosts[i].Target) == normTarget && cfg.Hosts[i].SubjectHostID == "" {
			cfg.Hosts[i].SubjectHostID = hostID
		}
	}
	return SaveConfigFull(cleanPath, cfg)
}

// SaveConfigPreservingCentralApproval atomically persists general config edits
// (overrides, group colors, hosts, dismissed alerts, UI toggles) under
// cross-process file lock while reloading and preserving disk's current
// central_approval and pinned_subject_host_ids (G-M2: stale TUI snapshots must
// never resurrect a disabled or rotated central-approval pin).
func SaveConfigPreservingCentralApproval(path string, data ConfigData) error {
	cleanPath, err := validateConfigPath(path)
	if err != nil {
		return err
	}
	unlock, err := acquireProposalsFileLockContext(context.Background(), cleanPath)
	if err != nil {
		return fmt.Errorf("acquire config lock: %w", err)
	}
	defer unlock()

	merged := data
	disk, _, loadErr := LoadConfigFull(cleanPath)
	if loadErr != nil {
		return loadErr
	}
	if disk.CentralApprovalCorrupt {
		return errors.New("config central_approval on disk is corrupt; refusing overwrite until fixed")
	}
	if disk.PinnedSubjectHostIDsCorrupt {
		return errors.New("config pinned_subject_host_ids on disk is corrupt; refusing overwrite until fixed")
	}
	// Disk is authoritative for central_approval revocation/rotation state.
	merged.CentralApproval = disk.CentralApproval
	if len(disk.PinnedSubjectHostIDs) > 0 {
		mergedPins := cloneGroupOverrides(merged.PinnedSubjectHostIDs)
		if mergedPins == nil {
			mergedPins = make(map[string]string, len(disk.PinnedSubjectHostIDs))
		}
		for k, v := range disk.PinnedSubjectHostIDs {
			mergedPins[k] = v
		}
		merged.PinnedSubjectHostIDs = mergedPins
	}
	return SaveConfigFull(cleanPath, merged)
}

// UpdateCentralApprovalAtomic atomically updates ONLY central_approval inside
// config.json under cross-process file lock, reloading the current file from
// disk and verifying expectedPrev matches disk's current CentralApproval so
// concurrent CLI/TUI edits can never silently resurrect a revoked or rotated pin.
func UpdateCentralApprovalAtomic(path string, expectedPrev, next CentralApprovalConfig) (CentralApprovalConfig, error) {
	cleanPath, err := validateConfigPath(path)
	if err != nil {
		return CentralApprovalConfig{}, err
	}
	if !next.IsZero() {
		if _, _, err := ValidateCentralApprovalConfig(next); err != nil {
			return CentralApprovalConfig{}, fmt.Errorf("invalid central_approval config: %w", err)
		}
	}
	unlock, err := acquireProposalsFileLockContext(context.Background(), cleanPath)
	if err != nil {
		return CentralApprovalConfig{}, fmt.Errorf("acquire config lock: %w", err)
	}
	defer unlock()

	disk, _, loadErr := LoadConfigFull(cleanPath)
	if loadErr != nil {
		return CentralApprovalConfig{}, loadErr
	}
	if disk.HostsCorrupt || disk.HostsRejected ||
		disk.KubeContextCorrupt || disk.KubeContextRejected ||
		disk.HideSystemDefaultsCorrupt || disk.MCPCronTitleModeCorrupt ||
		disk.GroupOverridesCorrupt || disk.DismissedAlertsCorrupt ||
		disk.PinnedSubjectHostIDsCorrupt {
		return CentralApprovalConfig{}, errors.New("config.json contains unrelated corrupt fields; fix config before saving")
	}
	if !disk.CentralApprovalCorrupt && disk.CentralApproval != expectedPrev {
		return CentralApprovalConfig{}, errors.New("central_approval changed on disk since it was loaded; reload and retry")
	}
	disk.CentralApproval = next
	if err := SaveConfigFull(cleanPath, disk); err != nil {
		return CentralApprovalConfig{}, err
	}
	return next, nil
}
