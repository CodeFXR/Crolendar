package tui

import (
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/CodeFXR/Crolendar/internal/core"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

const (
	settingsModeTree = iota
	settingsModeEditAlias
	settingsModeEditColor
	settingsModeEditGroupColor
	settingsModeEditCentralPubKey
)

type settingsRowKind int

const (
	settingsRowToggle settingsRowKind = iota
	settingsRowHost
	settingsRowGroup
	settingsRowJob
)

type settingsRow struct {
	kind      settingsRowKind
	key       string
	parentKey string
	label     string
	count     int
	jobIdx    int
	jobKey    core.JobKey
}

// compactSettingsJobName returns a shorter, scannable display name for Settings
// and History rows while respecting user-configured aliases.
func compactSettingsJobName(j core.JobSpec) string {
	if alias := core.SanitizeText(j.Alias); alias != "" {
		return alias
	}
	title := core.SanitizeText(j.Title)
	if title == "" {
		return "Untitled Job"
	}
	for _, prefix := range []string{"systemd:user:", "systemd:system:", "cron:", "user:", "system:"} {
		if strings.HasPrefix(title, prefix) && len(title) > len(prefix) {
			title = title[len(prefix):]
			break
		}
	}
	for _, suffix := range []string{".timer", ".service"} {
		if strings.HasSuffix(title, suffix) && len(title) > len(suffix) {
			title = title[:len(title)-len(suffix)]
			break
		}
	}
	fields := strings.Fields(title)
	if len(fields) > 0 && strings.HasPrefix(fields[0], "/") {
		base := path.Base(fields[0])
		if base != "" && base != "." && base != "/" {
			fields[0] = base
			title = strings.Join(fields, " ")
		}
	}
	return title
}

func settingsHostDisplay(m Model, hostKey string) string {
	if hostKey == "local" {
		return "Local"
	}
	return m.formatSourceDisplay(hostKey)
}

func settingsSchedSortRank(name string) int {
	switch name {
	case "cron":
		return 0
	case "systemd":
		return 1
	case "anacron":
		return 2
	case "at":
		return 3
	case "launchd":
		return 4
	case "periodic":
		return 5
	case core.OwnJobsSource:
		return 6
	default:
		return 7
	}
}

func (m Model) settingsTreeRows() []settingsRow {
	rows := []settingsRow{
		{
			kind:  settingsRowToggle,
			key:   "toggle:hide_system_defaults",
			label: "Hide system defaults",
		},
		{
			kind:  settingsRowToggle,
			key:   "toggle:mcp_cron_title_mode",
			label: "MCP cron titles",
		},
		{
			kind:  settingsRowToggle,
			key:   "toggle:central_approval",
			label: "Central signed approval",
		},
	}
	if len(m.app.Jobs) == 0 {
		return rows
	}

	type groupBucket struct {
		key     string
		label   string
		jobIdxs []int
	}
	type hostBucket struct {
		key     string
		label   string
		total   int
		groups  map[string]*groupBucket
		ordered []*groupBucket
	}

	hostMap := make(map[string]*hostBucket)
	var hosts []*hostBucket
	for idx, j := range m.app.Jobs {
		hostKey, schedKey := core.JobGroupKeys(j)
		hb, ok := hostMap[hostKey]
		if !ok {
			hb = &hostBucket{
				key:    hostKey,
				label:  settingsHostDisplay(m, hostKey),
				groups: make(map[string]*groupBucket),
			}
			hostMap[hostKey] = hb
			hosts = append(hosts, hb)
		}
		hb.total++
		gb, ok := hb.groups[schedKey]
		if !ok {
			subLabel := schedKey
			if pos := strings.IndexByte(schedKey, '|'); pos >= 0 && pos+1 < len(schedKey) {
				subLabel = schedKey[pos+1:]
			}
			gb = &groupBucket{
				key:   schedKey,
				label: subLabel,
			}
			hb.groups[schedKey] = gb
			hb.ordered = append(hb.ordered, gb)
		}
		gb.jobIdxs = append(gb.jobIdxs, idx)
	}

	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].key == "local" && hosts[j].key != "local" {
			return true
		}
		if hosts[j].key == "local" && hosts[i].key != "local" {
			return false
		}
		if hosts[i].label != hosts[j].label {
			return hosts[i].label < hosts[j].label
		}
		return hosts[i].key < hosts[j].key
	})

	for _, hb := range hosts {
		rows = append(rows, settingsRow{
			kind:  settingsRowHost,
			key:   hb.key,
			label: hb.label,
			count: hb.total,
		})
		if !m.view.settingsExpanded[hb.key] {
			continue
		}
		sort.Slice(hb.ordered, func(i, j int) bool {
			ri := settingsSchedSortRank(hb.ordered[i].label)
			rj := settingsSchedSortRank(hb.ordered[j].label)
			if ri != rj {
				return ri < rj
			}
			return hb.ordered[i].label < hb.ordered[j].label
		})
		for _, gb := range hb.ordered {
			rows = append(rows, settingsRow{
				kind:      settingsRowGroup,
				key:       gb.key,
				parentKey: hb.key,
				label:     gb.label,
				count:     len(gb.jobIdxs),
			})
			if !m.view.settingsExpanded[gb.key] {
				continue
			}
			sort.Slice(gb.jobIdxs, func(i, j int) bool {
				ji := m.app.EffectiveJob(m.app.Jobs[gb.jobIdxs[i]])
				jj := m.app.EffectiveJob(m.app.Jobs[gb.jobIdxs[j]])
				ni := compactSettingsJobName(ji)
				nj := compactSettingsJobName(jj)
				if ni != nj {
					return ni < nj
				}
				if ji.ID != jj.ID {
					return ji.ID < jj.ID
				}
				return gb.jobIdxs[i] < gb.jobIdxs[j]
			})
			for _, jIdx := range gb.jobIdxs {
				raw := m.app.Jobs[jIdx]
				rows = append(rows, settingsRow{
					kind:      settingsRowJob,
					key:       fmt.Sprintf("job:%s:%s:%d", raw.Source, raw.ID, jIdx),
					parentKey: gb.key,
					jobIdx:    jIdx,
					jobKey:    raw.Key(),
				})
			}
		}
	}
	return rows
}

func (m *Model) ensureSettingsExpandedMap() {
	if m.view.settingsExpanded == nil {
		m.view.settingsExpanded = make(map[string]bool)
	}
}

func (m *Model) findSettingsRowByKey(rows []settingsRow, key string) int {
	for i, r := range rows {
		if r.key == key {
			return i
		}
	}
	return -1
}

func (m *Model) findSettingsRowByJobKey(rows []settingsRow, jk core.JobKey) int {
	for i, r := range rows {
		if r.kind == settingsRowJob && r.jobKey == jk {
			return i
		}
	}
	return -1
}

func (m Model) handleSettingsTreeKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	rows := m.settingsTreeRows()
	if len(rows) == 0 {
		return m, nil
	}
	m.view.settingsCursor = core.ClampInt(m.view.settingsCursor, 0, len(rows)-1)
	row := rows[m.view.settingsCursor]

	switch msg.String() {
	case "up", "k":
		m.view.settingsCursor = (m.view.settingsCursor - 1 + len(rows)) % len(rows)
		m.view.settingsError = ""
		m.view.settingsNotice = ""
		return m, nil
	case "down", "j":
		m.view.settingsCursor = (m.view.settingsCursor + 1) % len(rows)
		m.view.settingsError = ""
		m.view.settingsNotice = ""
		return m, nil
	case "right", "l":
		if row.kind == settingsRowHost || row.kind == settingsRowGroup {
			m.ensureSettingsExpandedMap()
			if !m.view.settingsExpanded[row.key] {
				m.view.settingsExpanded[row.key] = true
			} else if m.view.settingsCursor+1 < len(rows) && rows[m.view.settingsCursor+1].parentKey == row.key {
				m.view.settingsCursor++
			}
			m.view.settingsError = ""
			m.view.settingsNotice = ""
		}
		return m, nil
	case "left", "h":
		if (row.kind == settingsRowHost || row.kind == settingsRowGroup) && m.view.settingsExpanded[row.key] {
			delete(m.view.settingsExpanded, row.key)
			m.view.settingsError = ""
			m.view.settingsNotice = ""
			return m, nil
		}
		if row.parentKey != "" {
			if pIdx := m.findSettingsRowByKey(rows, row.parentKey); pIdx >= 0 {
				m.view.settingsCursor = pIdx
			}
			m.view.settingsError = ""
			m.view.settingsNotice = ""
		}
		return m, nil
	case " ":
		switch row.kind {
		case settingsRowToggle:
			switch row.key {
			case "toggle:mcp_cron_title_mode":
				return m.cycleMCPCronTitleModeSetting()
			case "toggle:central_approval":
				return m.toggleCentralApprovalSetting()
			default:
				return m.toggleSystemDefaultsSetting()
			}
		case settingsRowHost, settingsRowGroup:
			m.ensureSettingsExpandedMap()
			if m.view.settingsExpanded[row.key] {
				delete(m.view.settingsExpanded, row.key)
			} else {
				m.view.settingsExpanded[row.key] = true
			}
			m.view.settingsError = ""
			m.view.settingsNotice = ""
		}
		return m, nil
	case "enter":
		switch row.kind {
		case settingsRowToggle:
			switch row.key {
			case "toggle:mcp_cron_title_mode":
				return m.cycleMCPCronTitleModeSetting()
			case "toggle:central_approval":
				return m.toggleCentralApprovalSetting()
			default:
				return m.toggleSystemDefaultsSetting()
			}
		case settingsRowHost, settingsRowGroup:
			m.ensureSettingsExpandedMap()
			if m.view.settingsExpanded[row.key] {
				delete(m.view.settingsExpanded, row.key)
			} else {
				m.view.settingsExpanded[row.key] = true
			}
			m.view.settingsError = ""
			m.view.settingsNotice = ""
			return m, nil
		case settingsRowJob:
			return m.beginEditSettingsJob(row.jobIdx, false)
		}
		return m, nil
	case "p":
		if row.kind == settingsRowToggle && row.key == "toggle:central_approval" {
			return m.beginEditCentralPubKey(m.app.CentralApproval.Enabled)
		}
		return m, nil
	case "c":
		switch row.kind {
		case settingsRowHost, settingsRowGroup:
			initial := m.app.GroupOverrides[row.key]
			if initial == "" && row.kind == settingsRowGroup && row.parentKey != "" {
				initial = m.app.GroupOverrides[row.parentKey]
			}
			if initial == "" {
				initial = core.DefaultJobColor
			}
			m.view.settingsState = settingsModeEditGroupColor
			m.view.settingsEditGroupKey = row.key
			m.view.settingsInitialColor = initial
			m.view.settingsError = ""
			m.view.settingsNotice = ""
			m.syncInputWidth()
			m.view.input.CharLimit = 16
			m.view.input.SetValue(initial)
			m.view.input.CursorEnd()
			return m, m.view.input.Focus()
		case settingsRowJob:
			return m.beginEditSettingsJob(row.jobIdx, true)
		}
		return m, nil
	case "x", "d":
		switch row.kind {
		case settingsRowHost, settingsRowGroup:
			if _, has := m.app.GroupOverrides[row.key]; !has {
				m.view.settingsNotice = "No group color set"
				m.view.settingsError = ""
				return m, nil
			}
			delete(m.app.GroupOverrides, row.key)
			m.view.dataGen++
			m.view.settingsError = ""
			if cmd := m.persistConfigIfAllowed(); cmd != nil {
				m.view.settingsNotice = "Clearing group color..."
				return m, cmd
			}
			if m.app.ConfigStore != nil && m.app.ConfigLoadFailed {
				m.view.settingsNotice = "Cleared in-memory only (fix config error first)"
				return m, nil
			}
			m.view.settingsNotice = "Cleared group color"
			return m, nil
		case settingsRowJob:
			if row.jobIdx < 0 || row.jobIdx >= len(m.app.Jobs) {
				return m, nil
			}
			raw := m.app.Jobs[row.jobIdx]
			if !raw.HasStableKey() {
				return m, nil
			}
			if _, has := m.app.Overrides[raw.Key()]; !has {
				m.view.settingsNotice = "No custom override on this job"
				m.view.settingsError = ""
				return m, nil
			}
			delete(m.app.Overrides, raw.Key())
			m.view.dataGen++
			m.view.settingsError = ""
			if cmd := m.persistConfigIfAllowed(); cmd != nil {
				m.view.settingsNotice = "Clearing job override..."
				return m, cmd
			}
			if m.app.ConfigStore != nil && m.app.ConfigLoadFailed {
				m.view.settingsNotice = "Cleared in-memory only (fix config error first)"
				return m, nil
			}
			m.view.settingsNotice = "Cleared job override"
			return m, nil
		}
	}
	return m, nil
}

func (m Model) toggleSystemDefaultsSetting() (tea.Model, tea.Cmd) {
	m.view.hideSystemDefaults = !m.view.hideSystemDefaults
	m.app.HideSystemDefaults = m.view.hideSystemDefaults
	m.view.inspectorIdx = 0
	m.view.settingsError = ""
	m = updateViewContent(m)
	if cmd := m.persistConfigIfAllowed(); cmd != nil {
		m.view.settingsNotice = "Saving settings..."
		return m, cmd
	}
	if m.app.ConfigStore != nil && m.app.ConfigLoadFailed {
		m.view.settingsNotice = "Updated in-memory only (fix config error first)"
		return m, nil
	}
	if m.view.hideSystemDefaults {
		m.view.settingsNotice = "System defaults hidden"
	} else {
		m.view.settingsNotice = "System defaults shown"
	}
	return m, nil
}

func (m Model) cycleMCPCronTitleModeSetting() (tea.Model, tea.Cmd) {
	nextMode := core.NextMCPCronTitleMode(m.view.mcpCronTitleMode)
	m.view.mcpCronTitleMode = nextMode
	m.app.MCPCronTitleMode = nextMode
	m.view.settingsError = ""
	if cmd := m.persistConfigIfAllowed(); cmd != nil {
		m.view.settingsNotice = "Saving MCP cron title mode..."
		return m, cmd
	}
	if m.app.ConfigStore != nil && m.app.ConfigLoadFailed {
		m.view.settingsNotice = "Updated in-memory only (fix config error first)"
		return m, nil
	}
	switch nextMode {
	case core.MCPCronTitleScrubbed:
		m.view.settingsNotice = "MCP cron titles: scrubbed (best-effort; not 100% bulletproof)"
	case core.MCPCronTitleFull:
		m.view.settingsNotice = "MCP cron titles: full command (avoid inline secrets)"
	default:
		m.view.settingsNotice = "MCP cron titles: program-only (default)"
	}
	return m, nil
}

func emitTUICentralApprovalAudit(outcome, reasonCode, fp string) error {
	return core.DefaultSecurityAuditLogger().Emit(core.SecurityAuditInput{
		Event:                  core.AuditEventCentralApprovalConfig,
		Outcome:                outcome,
		Channel:                core.AuditChannelTUI,
		TargetRef:              "config:central_approval",
		ReasonCode:             reasonCode,
		ApproverKeyFingerprint: fp,
	})
}

func centralApprovalSuccessNotice(reasonCode, fp string) string {
	switch reasonCode {
	case "central_approval_enable":
		return fmt.Sprintf("Central signed approval enabled (pinned %s)", core.SanitizeText(fp))
	case "central_approval_rotate":
		return fmt.Sprintf("Rotated pinned central approval key (%s)", core.SanitizeText(fp))
	case "central_approval_disable":
		return "Central signed approval disabled (local TTY only)"
	default:
		return "Saved settings"
	}
}

func (m Model) toggleCentralApprovalSetting() (tea.Model, tea.Cmd) {
	if !m.app.CentralApproval.Enabled {
		return m.beginEditCentralPubKey(false)
	}
	return m.disableCentralApprovalSetting()
}

func (m Model) beginEditCentralPubKey(rotate bool) (tea.Model, tea.Cmd) {
	if m.app.ConfigStore != nil && m.app.ConfigLoadFailed {
		m.view.settingsError = "Fix config error before changing central signed approval"
		m.view.settingsNotice = ""
		return m, nil
	}
	m.view.settingsState = settingsModeEditCentralPubKey
	m.view.settingsCentralRotate = rotate
	m.view.settingsError = ""
	m.view.settingsNotice = ""
	m.syncInputWidth()
	m.view.input.CharLimit = 96
	m.view.input.SetValue("")
	m.view.input.CursorEnd()
	return m, m.view.input.Focus()
}

func (m Model) submitCentralApprovalPubKey() (tea.Model, tea.Cmd) {
	if m.app.ConfigStore != nil && m.app.ConfigLoadFailed {
		m.view.settingsState = settingsModeTree
		m.view.settingsCentralRotate = false
		m.view.settingsError = "Fix config error before changing central signed approval"
		m.view.settingsNotice = ""
		m.view.input.CharLimit = 48
		m.view.input.Blur()
		return m, nil
	}
	rawPub := strings.TrimSpace(m.view.input.Value())
	if rawPub == "" {
		m.view.settingsError = "Paste a workstation Ed25519 public key (ed25519:...) from 'crolendar signing-key show'"
		return m, nil
	}
	pub, fp, err := core.ParseEd25519PublicKey(rawPub)
	if err != nil {
		m.view.settingsError = core.FormatSafeError(err)
		return m, nil
	}
	hostID := m.app.CentralApproval.SubjectHostID
	if hostID == "" || core.ValidateSubjectHostID(hostID) != nil {
		var gErr error
		hostID, gErr = core.GenerateSubjectHostID()
		if gErr != nil {
			m.view.settingsError = core.FormatSafeError(gErr)
			return m, nil
		}
	}
	candidate := core.CentralApprovalConfig{
		Enabled:              true,
		SubjectHostID:        hostID,
		PinnedApproverPubKey: core.FormatEd25519PublicKey(pub),
		PinnedApproverKeyFP:  fp,
	}
	if _, _, err := core.ValidateCentralApprovalConfig(candidate); err != nil {
		m.view.settingsError = core.FormatSafeError(err)
		return m, nil
	}
	reason := "central_approval_enable"
	if m.view.settingsCentralRotate {
		reason = "central_approval_rotate"
	}
	if err := emitTUICentralApprovalAudit(core.AuditOutcomeAttempted, reason, fp); err != nil {
		m.view.settingsError = "Refusing change: required security audit write failed"
		return m, nil
	}
	prev := m.app.CentralApproval
	m.app.CentralApproval = candidate
	m.view.settingsState = settingsModeTree
	m.view.settingsCentralRotate = false
	m.view.settingsError = ""
	m.view.input.CharLimit = 48
	m.view.input.Blur()
	if cmd := m.persistConfigIfAllowed(); cmd != nil {
		m.view.settingsPendingAuditGen = m.view.saveGen
		m.view.settingsPendingAuditCode = reason
		m.view.settingsPendingAuditFP = fp
		m.view.settingsPendingAuditPrev = prev
		m.view.settingsNotice = "Saving central signed approval..."
		return m, cmd
	}
	_ = emitTUICentralApprovalAudit(core.AuditOutcomeSuccess, reason, fp)
	m.view.settingsNotice = centralApprovalSuccessNotice(reason, fp)
	return m, nil
}

func (m Model) disableCentralApprovalSetting() (tea.Model, tea.Cmd) {
	if m.app.ConfigStore != nil && m.app.ConfigLoadFailed {
		m.view.settingsError = "Fix config error before disabling central signed approval"
		m.view.settingsNotice = ""
		return m, nil
	}
	prev := m.app.CentralApproval
	oldFP := prev.PinnedApproverKeyFP
	if err := emitTUICentralApprovalAudit(core.AuditOutcomeAttempted, "central_approval_disable", oldFP); err != nil {
		m.view.settingsError = "Refusing change: required security audit write failed"
		m.view.settingsNotice = ""
		return m, nil
	}
	m.app.CentralApproval.Enabled = false
	m.app.CentralApproval.PinnedApproverPubKey = ""
	m.app.CentralApproval.PinnedApproverKeyFP = ""
	m.view.settingsError = ""
	if cmd := m.persistConfigIfAllowed(); cmd != nil {
		m.view.settingsPendingAuditGen = m.view.saveGen
		m.view.settingsPendingAuditCode = "central_approval_disable"
		m.view.settingsPendingAuditFP = oldFP
		m.view.settingsPendingAuditPrev = prev
		m.view.settingsNotice = "Disabling central signed approval..."
		return m, cmd
	}
	_ = emitTUICentralApprovalAudit(core.AuditOutcomeSuccess, "central_approval_disable", oldFP)
	m.view.settingsNotice = centralApprovalSuccessNotice("central_approval_disable", oldFP)
	return m, nil
}

func (m Model) beginEditSettingsJob(idx int, colorOnly bool) (tea.Model, tea.Cmd) {
	if idx < 0 || idx >= len(m.app.Jobs) {
		return m, nil
	}
	rawJob := m.app.Jobs[idx]
	if !rawJob.HasStableKey() {
		m.view.settingsError = "Cannot edit job without ID"
		m.view.settingsNotice = ""
		return m, nil
	}
	if m.app.HasDuplicateKey(rawJob.Key()) {
		m.view.settingsError = "Duplicate job key; cannot edit"
		m.view.settingsNotice = ""
		return m, nil
	}
	job := m.app.EffectiveJob(rawJob)
	prefillAlias := ansi.Truncate(job.DisplayName(), 48, "")
	m.view.settingsEditKey = rawJob.Key()
	m.view.settingsEditGroupKey = ""
	m.view.settingsInitialAlias = prefillAlias
	m.view.settingsDraftAlias = prefillAlias
	m.view.settingsInitialColor = job.DisplayColor()
	m.view.settingsError = ""
	m.view.settingsNotice = ""
	m.syncInputWidth()
	if colorOnly {
		m.view.settingsState = settingsModeEditColor
		m.view.input.CharLimit = 16
		m.view.input.SetValue(m.view.settingsInitialColor)
		m.view.input.CursorEnd()
		return m, m.view.input.Focus()
	}
	m.view.settingsState = settingsModeEditAlias
	m.view.input.CharLimit = 48
	m.view.input.SetValue(prefillAlias)
	m.view.input.CursorEnd()
	return m, m.view.input.Focus()
}

func renderSettingsView(m Model, availWidth, bodyHeight int) string {
	header := viewTitleStyle.
		Width(availWidth).
		PaddingTop(1).
		PaddingBottom(1).
		Render("Settings")
	headerLines := lipgloss.Height(header)

	maxLineWidth := availWidth - 4
	if maxLineWidth < 12 {
		maxLineWidth = 12
	}

	var configBanner string
	if m.app.ConfigErr != "" {
		msg := fmt.Sprintf("config error: %s", core.SanitizeText(m.app.ConfigErr))
		configBanner = errorTextStyle.PaddingLeft(2).Render(truncateWidth(msg, maxLineWidth))
	}

	rows := m.settingsTreeRows()
	cursor := core.ClampInt(m.view.settingsCursor, 0, len(rows)-1)

	renderRow := func(idx int, isSelected bool) []string {
		r := rows[idx]
		prefix := "  "
		if isSelected {
			prefix = "> "
		}

		switch r.kind {
		case settingsRowToggle:
			style := lipgloss.NewStyle().PaddingLeft(2).Foreground(softWhite)
			if isSelected {
				style = style.Bold(true).Foreground(purple)
			}
			var out []string
			if r.key == "toggle:hide_system_defaults" {
				check := "[ ]"
				stateLabel := "shown"
				if m.view.hideSystemDefaults {
					check = "[x]"
					stateLabel = "hidden"
				}
				line := truncateWidth(fmt.Sprintf("%s%s Hide system defaults (%s)", prefix, check, stateLabel), maxLineWidth)
				out = append(out,
					mutedTextStyle.PaddingLeft(2).Bold(true).Render("Tool Controls"),
					style.Render(line),
				)
			} else if r.key == "toggle:mcp_cron_title_mode" {
				mode, _ := core.NormalizeMCPCronTitleMode(m.view.mcpCronTitleMode)
				badge := "[P]"
				desc := "program-only (default)"
				hint := "MCP hides cron args & env values; TUI still shows full commands."
				switch mode {
				case core.MCPCronTitleScrubbed:
					badge = "[S]"
					desc = "scrubbed (best-effort)"
					hint = "MCP masks common secrets to [REDACTED] (best-effort, not 100% bulletproof)."
				case core.MCPCronTitleFull:
					badge = "[F]"
					desc = "full command"
					hint = "MCP exposes full sanitized cron commands (never store secrets inline)."
				}
				line := truncateWidth(fmt.Sprintf("%s%s MCP cron titles: %s", prefix, badge, desc), maxLineWidth)
				out = append(out, style.Render(line))
				if isSelected {
					out = append(out, mutedTextStyle.PaddingLeft(6).Render(truncateWidth(hint, maxLineWidth-6)))
				}
			} else if r.key == "toggle:central_approval" {
				check := "[ ]"
				desc := "off (local TTY only)"
				hint := "Enter to enable + pin workstation key ('crolendar signing-key show')."
				if m.app.CentralApproval.Enabled {
					check = "[x]"
					desc = fmt.Sprintf("on (host=%s, pinned=%s)",
						core.SanitizeText(m.app.CentralApproval.SubjectHostID),
						core.SanitizeText(m.app.CentralApproval.PinnedApproverKeyFP))
					hint = "Enter/Space to disable (local TTY only) | p to rotate pinned key"
				}
				line := truncateWidth(fmt.Sprintf("%s%s Central signed approval: %s", prefix, check, desc), maxLineWidth)
				out = append(out, style.Render(line))
				if isSelected {
					if m.view.settingsState == settingsModeEditCentralPubKey {
						detailStyle := lipgloss.NewStyle().PaddingLeft(6).Foreground(mutedGray)
						promptLabel := "Pin workstation pubkey"
						if m.view.settingsCentralRotate {
							promptLabel = "Rotate pinned pubkey"
						}
						out = append(out,
							detailStyle.Render(truncateWidth(promptLabel+" (paste ed25519:... from 'crolendar signing-key show'):", maxLineWidth-6)),
							detailStyle.Render(ansi.Truncate(fmt.Sprintf("Pubkey: %s", m.view.input.View()), maxLineWidth-6, "")),
							mutedTextStyle.PaddingLeft(6).Render(truncateWidth("Note: stolen workstation key + PIN grants approval authority until disabled/rotated.", maxLineWidth-6)),
						)
					} else {
						out = append(out, mutedTextStyle.PaddingLeft(6).Render(truncateWidth(hint, maxLineWidth-6)))
					}
				}
			}
			if isSelected {
				if m.view.settingsError != "" {
					out = append(out, errorTextStyle.PaddingLeft(6).Render(truncateWidth(m.view.settingsError, maxLineWidth-6)))
				} else if m.view.settingsNotice != "" {
					out = append(out, okTextStyle.PaddingLeft(6).Render(truncateWidth(m.view.settingsNotice, maxLineWidth-6)))
				}
			}
			if r.key == "toggle:central_approval" {
				out = append(out,
					"",
					mutedTextStyle.PaddingLeft(2).Bold(true).Render("Appearance & Job Overrides"),
				)
			}
			return out

		case settingsRowHost:
			arrow := ">"
			if m.view.settingsExpanded[r.key] {
				arrow = "v"
			}
			style := lipgloss.NewStyle().PaddingLeft(2).Foreground(softWhite).Bold(true)
			if isSelected {
				style = style.Foreground(purple)
			}
			colorBadge := ""
			if hex, ok := m.app.GroupOverrides[r.key]; ok && hex != "" {
				swatch := lipgloss.NewStyle().Foreground(lipgloss.Color(hex)).Render("■")
				colorBadge = fmt.Sprintf(" %s %s", swatch, hex)
			}
			labelText := truncateWidth(fmt.Sprintf("%s%s %s (%d)", prefix, arrow, r.label, r.count), maxLineWidth-12)
			out := []string{style.Render(labelText) + colorBadge}
			if isSelected {
				out = append(out, renderSettingsGroupEditor(m, r.key, maxLineWidth)...)
			}
			return out

		case settingsRowGroup:
			arrow := ">"
			if m.view.settingsExpanded[r.key] {
				arrow = "v"
			}
			style := lipgloss.NewStyle().PaddingLeft(4).Foreground(softWhite)
			if isSelected {
				style = style.Bold(true).Foreground(purple)
			}
			hex := m.app.GroupOverrides[r.key]
			inherited := false
			if hex == "" && r.parentKey != "" {
				if ph, ok := m.app.GroupOverrides[r.parentKey]; ok && ph != "" {
					hex = ph
					inherited = true
				}
			}
			colorBadge := ""
			if hex != "" {
				swatch := lipgloss.NewStyle().Foreground(lipgloss.Color(hex)).Render("■")
				if inherited {
					colorBadge = fmt.Sprintf(" %s %s (host)", swatch, hex)
				} else {
					colorBadge = fmt.Sprintf(" %s %s", swatch, hex)
				}
			}
			labelText := truncateWidth(fmt.Sprintf("%s%s %s (%d)", prefix, arrow, r.label, r.count), maxLineWidth-16)
			out := []string{style.Render(labelText) + colorBadge}
			if isSelected {
				out = append(out, renderSettingsGroupEditor(m, r.key, maxLineWidth)...)
			}
			return out

		case settingsRowJob:
			raw := m.app.Jobs[r.jobIdx]
			eff := m.app.EffectiveJob(raw)
			shortName := compactSettingsJobName(eff)
			colorHex := eff.DisplayColor()
			swatch := lipgloss.NewStyle().Foreground(lipgloss.Color(colorHex)).Render("■")

			tag := ""
			if raw.HasStableKey() {
				if ov, hasOv := m.app.Overrides[raw.Key()]; hasOv && (ov.Color != "" || ov.HasAlias) {
					tag = " (custom)"
				} else if grpColor, _ := m.app.InheritedGroupColor(raw); grpColor != "" {
					tag = " (group)"
				}
			}

			style := lipgloss.NewStyle().PaddingLeft(6).Foreground(softWhite)
			if isSelected {
				style = style.Bold(true).Foreground(purple)
			}
			nameBudget := maxLineWidth - 18
			if nameBudget < 8 {
				nameBudget = 8
			}
			rowLine := style.Render(prefix+truncateWidth(shortName, nameBudget)) +
				" " + swatch + mutedTextStyle.Render(tag)
			out := []string{rowLine}

			if isSelected {
				detailStyle := lipgloss.NewStyle().PaddingLeft(10).Foreground(mutedGray)
				aliasVal := truncateWidth(eff.DisplayName(), maxLineWidth-17)
				if m.view.settingsState == settingsModeEditAlias {
					aliasVal = m.view.input.View()
				} else if m.view.settingsState == settingsModeEditColor {
					if m.view.settingsDraftAlias != "" {
						aliasVal = truncateWidth(m.view.settingsDraftAlias, maxLineWidth-17)
					} else {
						fallbackTitle := core.SanitizeText(raw.Title)
						if fallbackTitle == "" {
							fallbackTitle = "Untitled Job"
						}
						aliasVal = truncateWidth(fallbackTitle+" (default)", maxLineWidth-17)
					}
				}
				out = append(out, detailStyle.Render(ansi.Truncate(fmt.Sprintf("Alias: %s", aliasVal), maxLineWidth-10, "")))

				colorRow := fmt.Sprintf("Color: %s %s", colorHex, swatch)
				if m.view.settingsState == settingsModeEditColor {
					colorRow = fmt.Sprintf("Color: %s", m.view.input.View())
				}
				out = append(out, detailStyle.Render(ansi.Truncate(colorRow, maxLineWidth-10, "")))

				if m.view.settingsError != "" {
					out = append(out, errorTextStyle.PaddingLeft(10).Render(truncateWidth(m.view.settingsError, maxLineWidth-10)))
				} else if m.view.settingsNotice != "" {
					out = append(out, okTextStyle.PaddingLeft(10).Render(truncateWidth(m.view.settingsNotice, maxLineWidth-10)))
				}
			}
			return out
		}
		return nil
	}

	availLines := bodyHeight - headerLines
	if configBanner != "" && availLines > 1 {
		availLines--
	}
	if availLines < 1 {
		availLines = 1
	}

	rendered := make([][]string, len(rows))
	for i := range rows {
		rendered[i] = renderRow(i, i == cursor)
	}

	startIdx := cursor
	endIdx := cursor + 1
	used := len(rendered[cursor])
	markerLines := func(s, e int) int {
		n := 0
		if s > 0 {
			n++
		}
		if e < len(rows) {
			n++
		}
		return n
	}
	for startIdx > 0 {
		nextUsed := used + len(rendered[startIdx-1])
		if nextUsed+markerLines(startIdx-1, endIdx) > availLines {
			break
		}
		startIdx--
		used = nextUsed
	}
	for endIdx < len(rows) {
		nextUsed := used + len(rendered[endIdx])
		if nextUsed+markerLines(startIdx, endIdx+1) > availLines {
			break
		}
		endIdx++
		used = nextUsed
	}

	var visible []string
	if configBanner != "" {
		visible = append(visible, configBanner)
	}
	if startIdx > 0 {
		visible = append(visible, mutedTextStyle.PaddingLeft(2).Render("▲ more settings above"))
	}
	for i := startIdx; i < endIdx; i++ {
		visible = append(visible, rendered[i]...)
	}
	if len(m.app.Jobs) == 0 {
		if m.view.loading {
			visible = append(visible, mutedTextStyle.PaddingLeft(4).Render("Loading scheduled jobs..."))
		} else {
			visible = append(visible, mutedTextStyle.PaddingLeft(4).Render("No jobs loaded."))
		}
	}
	if endIdx < len(rows) {
		visible = append(visible, mutedTextStyle.PaddingLeft(2).Render("▼ more settings below"))
	}

	maxTotal := bodyHeight - headerLines
	if maxTotal < 1 {
		maxTotal = 1
	}
	if len(visible) > maxTotal {
		visible = visible[:maxTotal]
	}

	content := lipgloss.JoinVertical(lipgloss.Left, visible...)
	return lipgloss.NewStyle().
		Width(availWidth).
		Height(bodyHeight).
		MaxHeight(bodyHeight).
		Render(lipgloss.JoinVertical(lipgloss.Top, header, content))
}

func renderSettingsGroupEditor(m Model, key string, maxLineWidth int) []string {
	var out []string
	if m.view.settingsState == settingsModeEditGroupColor && m.view.settingsEditGroupKey == key {
		detailStyle := lipgloss.NewStyle().PaddingLeft(8).Foreground(mutedGray)
		out = append(out, detailStyle.Render(ansi.Truncate(fmt.Sprintf("Group Color: %s", m.view.input.View()), maxLineWidth-8, "")))
	}
	if m.view.settingsError != "" {
		out = append(out, errorTextStyle.PaddingLeft(8).Render(truncateWidth(m.view.settingsError, maxLineWidth-8)))
	} else if m.view.settingsNotice != "" {
		out = append(out, okTextStyle.PaddingLeft(8).Render(truncateWidth(m.view.settingsNotice, maxLineWidth-8)))
	}
	return out
}
