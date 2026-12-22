package tui

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"unsafe"

	"github.com/CodeFXR/Crolendar/internal/core"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

const (
	maxAlertSourceBytes      = 96
	maxAlertTitleBytes       = 128
	maxAlertMessageBytes     = 512
	maxAlertPreSanitizeBytes = 4 * maxAlertMessageBytes // cap before regex/rune scan (W1)
)

type alertsCacheKey struct {
	dataGen        uint64
	alertsGen      uint64
	statusesPtr    *core.ProviderStatus
	statusesLen    int
	jobsPtr        *core.JobSpec
	jobsLen        int
	configWarnsPtr *string
	configWarnsLen int
	dismissedPtr   *string
	dismissedLen   int
	configErr      string
	inboxStoreErr  string
	inboxWarnsPtr  *string
	inboxWarnsLen  int
	overridesLen   int
	configHostsLen int
	auditWriteErrs uint64
	auditSchemaErr uint64
	auditLastErr   string
}

type alertsCollectionCache struct {
	valid    bool
	key      alertsCacheKey
	raw      []alertItem
	active   []alertItem
	computes uint64
}

func (m Model) alertsCacheKey() alertsCacheKey {
	ah := core.DefaultSecurityAuditLogger().Health()
	return alertsCacheKey{
		dataGen:        m.view.dataGen,
		alertsGen:      m.view.alertsGen,
		statusesPtr:    unsafe.SliceData(m.app.ProviderStatuses),
		statusesLen:    len(m.app.ProviderStatuses),
		jobsPtr:        unsafe.SliceData(m.app.Jobs),
		jobsLen:        len(m.app.Jobs),
		configWarnsPtr: unsafe.SliceData(m.app.ConfigWarnings),
		configWarnsLen: len(m.app.ConfigWarnings),
		dismissedPtr:   unsafe.SliceData(m.app.DismissedAlerts),
		dismissedLen:   len(m.app.DismissedAlerts),
		configErr:      m.app.ConfigErr,
		inboxStoreErr:  m.view.inboxStoreErr,
		inboxWarnsPtr:  unsafe.SliceData(m.view.inboxWarnings),
		inboxWarnsLen:  len(m.view.inboxWarnings),
		overridesLen:   len(m.app.Overrides),
		configHostsLen: len(m.app.ConfigHosts),
		auditWriteErrs: ah.WriteErrors,
		auditSchemaErr: ah.SchemaErrors,
		auditLastErr:   ah.LastErrorCode,
	}
}

type alertSeverity int

const (
	alertError alertSeverity = iota
	alertWarn
	alertInfo
)

type alertItem struct {
	ID       string
	Severity alertSeverity
	Source   string
	Title    string
	Message  string
}

func alertFingerprint(sev alertSeverity, source, msg string) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%d\x00%s\x00%s", sev, source, msg)))
	return hex.EncodeToString(h[:8]) // 16-char lowercase hex
}

// collectRawAlerts gathers all active error, warning, and suspended-job notices
// deterministically before dismissed-alert filtering, capping every alert field
// at the 512 B boundary before hashing or storing (W1).
func (m Model) collectRawAlerts() []alertItem {
	var out []alertItem
	seen := make(map[string]struct{})
	add := func(sev alertSeverity, source, title, msg string) {
		source = core.TruncateUTF8Bytes(core.SanitizeText(core.TruncateUTF8Bytes(source, maxAlertPreSanitizeBytes)), maxAlertSourceBytes)
		title = core.TruncateUTF8Bytes(core.SanitizeText(core.TruncateUTF8Bytes(title, maxAlertPreSanitizeBytes)), maxAlertTitleBytes)
		msg = core.TruncateUTF8Bytes(core.SanitizeText(core.TruncateUTF8Bytes(msg, maxAlertPreSanitizeBytes)), maxAlertMessageBytes)
		if msg == "" {
			return
		}
		id := alertFingerprint(sev, source, msg)
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		out = append(out, alertItem{
			ID:       id,
			Severity: sev,
			Source:   source,
			Title:    title,
			Message:  msg,
		})
	}

	for _, st := range m.app.ProviderStatuses {
		if st.Err != nil {
			add(alertError, st.Name, fmt.Sprintf("%s error", m.formatSourceDisplay(st.Name)), st.Err.Error())
		}
	}
	if m.app.ConfigErr != "" {
		add(alertError, "config", "config error", m.app.ConfigErr)
	}
	if m.view.inboxStoreErr != "" {
		add(alertError, "inbox", "proposals store error", m.view.inboxStoreErr)
	}
	for _, w := range m.view.inboxWarnings {
		add(alertWarn, "inbox", "proposals store warning", w)
	}
	for _, st := range m.app.ProviderStatuses {
		kind := core.ClassifySourceKind(st.Name)
		if st.Err == nil && (kind == core.SourceKindHost || kind == core.SourceKindCluster) {
			if st.Unavailable {
				add(alertWarn, st.Name, fmt.Sprintf("%s unavailable", m.formatSourceDisplay(st.Name)), "no active schedulers available on host")
			} else if len(st.UnavailableSources) > 0 {
				add(alertWarn, st.Name, fmt.Sprintf("%s partial coverage", m.formatSourceDisplay(st.Name)), fmt.Sprintf("unavailable scheduler(s): %s", strings.Join(st.UnavailableSources, ", ")))
			}
		}
		for _, w := range st.Warnings {
			add(alertWarn, st.Name, fmt.Sprintf("%s warning", m.formatSourceDisplay(st.Name)), w)
		}
	}
	for _, w := range m.app.ConfigWarnings {
		add(alertWarn, "config", "config warning", w)
	}
	if ah := core.DefaultSecurityAuditLogger().Health(); ah.WriteErrors > 0 || ah.SchemaErrors > 0 {
		msg := fmt.Sprintf("security_audit.jsonl recorded %d write error(s) and %d schema error(s)", ah.WriteErrors, ah.SchemaErrors)
		if ah.LastErrorCode != "" {
			msg += fmt.Sprintf(" (last: %s)", ah.LastErrorCode)
		}
		msg += "; run 'crolendar audit verify'"
		add(alertWarn, "audit", "security audit sink warning", msg)
	}

	var suspendedLabels []string
	for _, j := range m.app.Jobs {
		if j.Suspended {
			eff := m.app.EffectiveJob(j)
			name := core.TruncateUTF8Bytes(core.SanitizeText(eff.DisplayName()), 64)
			if src := core.TruncateUTF8Bytes(core.SanitizeText(eff.DisplaySource()), 48); src != "" {
				suspendedLabels = append(suspendedLabels, fmt.Sprintf("%s [%s]", name, src))
			} else {
				suspendedLabels = append(suspendedLabels, name)
			}
		}
	}
	if len(suspendedLabels) > 0 {
		sort.Strings(suspendedLabels)
		// Build bounded summary incrementally so 10k suspended jobs never allocate
		// a multi-megabyte joined string before truncation (W1).
		const suffix = " (no upcoming runs)"
		const labelBudget = maxAlertMessageBytes - len(suffix) - 24
		var b strings.Builder
		shown := 0
		for i, lbl := range suspendedLabels {
			sep := ""
			if i > 0 {
				sep = ", "
			}
			if b.Len()+len(sep)+len(lbl) > labelBudget && shown > 0 {
				break
			}
			b.WriteString(sep)
			b.WriteString(lbl)
			shown++
		}
		if shown < len(suspendedLabels) {
			b.WriteString(fmt.Sprintf(", ... +%d more", len(suspendedLabels)-shown))
		}
		b.WriteString(suffix)
		add(
			alertInfo,
			"suspended",
			fmt.Sprintf("Suspended jobs (%d)", len(suspendedLabels)),
			b.String(),
		)
	}

	return out
}

// activeAlerts returns all current alerts that have not been dismissed by the user,
// cached per state snapshot so repeated TUI renders do not re-collect/re-hash (W1).
func (m Model) activeAlerts() []alertItem {
	key := m.alertsCacheKey()
	if m.view.alertsCache != nil && m.view.alertsCache.valid && m.view.alertsCache.key == key {
		return m.view.alertsCache.active
	}
	raw := m.collectRawAlerts()
	active := raw
	if len(raw) > 0 && len(m.app.DismissedAlerts) > 0 {
		dismissed := make(map[string]struct{}, len(m.app.DismissedAlerts))
		for _, id := range m.app.DismissedAlerts {
			dismissed[id] = struct{}{}
		}
		filtered := make([]alertItem, 0, len(raw))
		for _, a := range raw {
			if _, gone := dismissed[a.ID]; !gone {
				filtered = append(filtered, a)
			}
		}
		active = filtered
	}
	if m.view.alertsCache != nil {
		m.view.alertsCache.valid = true
		m.view.alertsCache.key = key
		m.view.alertsCache.raw = raw
		m.view.alertsCache.active = active
		m.view.alertsCache.computes++
	}
	return active
}

// activeAlertSummary returns total unread alert count and highest severity present.
func (m Model) activeAlertSummary() (count int, highest alertSeverity) {
	alerts := m.activeAlerts()
	if len(alerts) == 0 {
		return 0, alertInfo
	}
	highest = alertInfo
	for _, a := range alerts {
		if a.Severity < highest {
			highest = a.Severity
		}
	}
	return len(alerts), highest
}

func (m *Model) recordAlertSources(items []alertItem) {
	if len(items) == 0 {
		return
	}
	if m.view.alertSources == nil {
		m.view.alertSources = make(map[string]string, len(items))
	}
	for _, a := range items {
		if a.ID != "" && a.Source != "" {
			m.view.alertSources[a.ID] = a.Source
		}
	}
}

// syncDismissedAlerts prunes any dismissed alert fingerprint whose underlying
// issue is no longer active AND whose source actually loaded cleanly on this
// reload (UX-2: a host that failed to load is unobservable, not resolved, so
// its dismissed warnings are preserved until it loads cleanly).
func (m *Model) syncDismissedAlerts() bool {
	raw := m.collectRawAlerts()
	m.recordAlertSources(raw)
	if len(m.app.DismissedAlerts) == 0 {
		return false
	}
	activeIDs := make(map[string]struct{}, len(raw))
	for _, a := range raw {
		activeIDs[a.ID] = struct{}{}
	}
	failedSources := make(map[string]bool)
	healthySources := make(map[string]bool)
	for _, st := range m.app.ProviderStatuses {
		name := core.SanitizeText(st.Name)
		if name == "" {
			continue
		}
		if st.Err != nil {
			failedSources[name] = true
		} else {
			healthySources[name] = true
		}
	}

	kept := make([]string, 0, len(m.app.DismissedAlerts))
	changed := false
	for _, id := range m.app.DismissedAlerts {
		if _, stillPresent := activeIDs[id]; stillPresent {
			kept = append(kept, id)
			continue
		}
		src, known := m.view.alertSources[id]
		shouldKeep := false
		if known {
			switch {
			case src == "suspended":
				shouldKeep = len(failedSources) > 0
			case failedSources[src]:
				shouldKeep = true
			case src == "config" || src == "inbox" || healthySources[src]:
				shouldKeep = false
			default:
				shouldKeep = len(failedSources) > 0
			}
		} else {
			// Loaded from config on a cold restart before its source was observed:
			// only prune once all providers load cleanly.
			shouldKeep = len(failedSources) > 0
		}
		if shouldKeep {
			kept = append(kept, id)
		} else {
			changed = true
			delete(m.view.alertSources, id)
		}
	}
	if changed {
		m.app.DismissedAlerts = kept
		m.view.alertsGen++
	}
	return changed
}

func (m *Model) persistConfigIfAllowed() tea.Cmd {
	if m.app.ConfigStore != nil && !m.app.ConfigLoadFailed {
		m.view.saveGen++
		m.app.ConfigStore.EnqueueFull(m.view.saveGen, m.app.ConfigSnapshot())
		return saveConfigCmd(m.app.ConfigStore, m.view.saveGen)
	}
	return nil
}

func (m Model) handleAlertsListKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	alerts := m.activeAlerts()
	switch msg.String() {
	case "up", "k":
		if len(alerts) > 0 {
			m.view.alertsCursor = (m.view.alertsCursor - 1 + len(alerts)) % len(alerts)
			m.view.alertsNotice = ""
		}
	case "down", "j":
		if len(alerts) > 0 {
			m.view.alertsCursor = (m.view.alertsCursor + 1) % len(alerts)
			m.view.alertsNotice = ""
		}
	case "d", "x":
		if len(alerts) == 0 {
			return m, nil
		}
		idx := core.ClampInt(m.view.alertsCursor, 0, len(alerts)-1)
		target := alerts[idx]
		m.recordAlertSources([]alertItem{target})
		m.app.DismissedAlerts = appendUniqueString(m.app.DismissedAlerts, target.ID)
		m.view.alertsGen++
		if idx >= len(alerts)-1 && idx > 0 {
			m.view.alertsCursor = idx - 1
		}
		m.view.alertsNotice = "Cleared 1 alert"
		if cmd := m.persistConfigIfAllowed(); cmd != nil {
			return m, cmd
		}
		return m, nil
	case "c", "C":
		if len(alerts) == 0 {
			return m, nil
		}
		m.recordAlertSources(alerts)
		for _, a := range alerts {
			m.app.DismissedAlerts = appendUniqueString(m.app.DismissedAlerts, a.ID)
		}
		m.view.alertsGen++
		m.view.alertsCursor = 0
		m.view.alertsNotice = fmt.Sprintf("Cleared %d alert(s)", len(alerts))
		if cmd := m.persistConfigIfAllowed(); cmd != nil {
			return m, cmd
		}
		return m, nil
	}
	return m, nil
}

func appendUniqueString(slice []string, val string) []string {
	for _, s := range slice {
		if s == val {
			return slice
		}
	}
	return append(slice, val)
}

func wrapAlertText(text string, maxWidth int) []string {
	if maxWidth < 8 {
		maxWidth = 8
	}
	words := strings.Fields(text)
	if len(words) == 0 {
		return nil
	}
	var lines []string
	cur := ""
	for _, w := range words {
		if ansi.StringWidth(w) > maxWidth {
			if cur != "" {
				lines = append(lines, cur)
				cur = ""
			}
			// Hard-wrap long single tokens (e.g. file paths/URLs) in linear O(N) time (W1).
			var chunk strings.Builder
			chunkW := 0
			for _, r := range w {
				rw := ansi.StringWidth(string(r))
				if rw < 0 {
					rw = 0
				}
				if chunkW > 0 && chunkW+rw > maxWidth {
					lines = append(lines, chunk.String())
					chunk.Reset()
					chunkW = 0
				}
				chunk.WriteRune(r)
				chunkW += rw
			}
			cur = chunk.String()
			continue
		}
		if cur == "" {
			cur = w
		} else if ansi.StringWidth(cur)+1+ansi.StringWidth(w) <= maxWidth {
			cur += " " + w
		} else {
			lines = append(lines, cur)
			cur = w
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func renderAlertsView(m Model, availWidth, bodyHeight int) string {
	alerts := m.activeAlerts()
	titleText := "Alerts"
	if len(alerts) > 0 {
		titleText = fmt.Sprintf("Alerts (%d)", len(alerts))
	}
	header := viewTitleStyle.
		Width(availWidth).
		PaddingTop(1).
		PaddingBottom(1).
		Render(truncateWidth(titleText, availWidth))
	headerLines := lipgloss.Height(header)

	maxLineWidth := availWidth - 4
	if maxLineWidth < 12 {
		maxLineWidth = 12
	}

	if len(alerts) == 0 {
		emptyLines := []string{
			okTextStyle.Bold(true).Render("No active alerts."),
			"",
			mutedTextStyle.Render(truncateWidth("Errors, provider warnings, and suspended-job notices appear here in full.", maxLineWidth)),
			mutedTextStyle.Render(truncateWidth("Cleared alerts stay hidden until the issue resolves and recurs.", maxLineWidth)),
		}
		if m.view.alertsNotice != "" {
			emptyLines = append(emptyLines, "", okTextStyle.Render(truncateWidth(m.view.alertsNotice, maxLineWidth)))
		}
		box := lipgloss.NewStyle().
			Width(availWidth).
			Padding(1, 3).
			Render(lipgloss.JoinVertical(lipgloss.Left, emptyLines...))
		return lipgloss.NewStyle().
			Width(availWidth).
			Height(bodyHeight).
			MaxHeight(bodyHeight).
			Render(lipgloss.JoinVertical(lipgloss.Top, header, box))
	}

	cursor := core.ClampInt(m.view.alertsCursor, 0, len(alerts)-1)

	renderCard := func(idx int, selected bool) []string {
		a := alerts[idx]
		sevLabel := "[INFO]"
		sevStyle := lipgloss.NewStyle().Foreground(blue).Bold(true)
		switch a.Severity {
		case alertError:
			sevLabel = "[ERROR]"
			sevStyle = errorTextStyle.Bold(true)
		case alertWarn:
			sevLabel = "[WARN]"
			sevStyle = warnTextStyle.Bold(true)
		}

		prefix := "  "
		titleStyle := lipgloss.NewStyle().Foreground(softWhite).Bold(true)
		if selected {
			prefix = "> "
			titleStyle = lipgloss.NewStyle().Foreground(purple).Bold(true)
		}
		headBudget := maxLineWidth - len(prefix) - len(sevLabel) - 1
		if headBudget < 4 {
			headBudget = 4
		}
		headLine := lipgloss.NewStyle().PaddingLeft(2).Render(
			titleStyle.Render(prefix) + sevStyle.Render(sevLabel) + " " + titleStyle.Render(truncateWidth(a.Title, headBudget)),
		)
		lines := []string{headLine}

		bodyWidth := maxLineWidth - 6
		if bodyWidth < 10 {
			bodyWidth = 10
		}
		wrapped := wrapAlertText(a.Message, bodyWidth)
		msgStyle := lipgloss.NewStyle().PaddingLeft(6).Foreground(softWhite)
		if !selected {
			msgStyle = lipgloss.NewStyle().PaddingLeft(6).Foreground(mutedGray)
			if len(wrapped) > 2 {
				wrapped = append(wrapped[:2], "…")
			}
		}
		for _, wl := range wrapped {
			lines = append(lines, msgStyle.Render(wl))
		}
		lines = append(lines, "")
		return lines
	}

	availLines := bodyHeight - headerLines
	if m.view.alertsNotice != "" && availLines > 2 {
		availLines--
	}
	if availLines < 1 {
		availLines = 1
	}

	// Lazily render only visible alert cards around the cursor (W1).
	cards := make(map[int][]string, 16)
	getCard := func(idx int) []string {
		if c, ok := cards[idx]; ok {
			return c
		}
		c := renderCard(idx, idx == cursor)
		cards[idx] = c
		return c
	}

	startIdx := cursor
	endIdx := cursor + 1
	used := len(getCard(cursor))
	markerLines := func(s, e int) int {
		n := 0
		if s > 0 {
			n++
		}
		if e < len(alerts) {
			n++
		}
		return n
	}
	for startIdx > 0 {
		nextUsed := used + len(getCard(startIdx-1))
		if nextUsed+markerLines(startIdx-1, endIdx) > availLines {
			break
		}
		startIdx--
		used = nextUsed
	}
	for endIdx < len(alerts) {
		nextUsed := used + len(getCard(endIdx))
		if nextUsed+markerLines(startIdx, endIdx+1) > availLines {
			break
		}
		endIdx++
		used = nextUsed
	}

	var visible []string
	if m.view.alertsNotice != "" {
		visible = append(visible, okTextStyle.PaddingLeft(2).Render(truncateWidth(m.view.alertsNotice, maxLineWidth)))
	}
	if startIdx > 0 {
		visible = append(visible, mutedTextStyle.PaddingLeft(2).Render("▲ more alerts above"))
	}
	for i := startIdx; i < endIdx; i++ {
		visible = append(visible, getCard(i)...)
	}
	if endIdx < len(alerts) {
		visible = append(visible, mutedTextStyle.PaddingLeft(2).Render("▼ more alerts below"))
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
