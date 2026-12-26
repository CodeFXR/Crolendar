package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"

	"github.com/charmbracelet/lipgloss"
)

type sourceEntry struct {
	Name     string
	Display  string
	Kind     core.SourceKind
	Count    int
	HasErr   bool
	HasWarn  bool
	IsRemote bool
}

func (m Model) formatSourceDisplay(name string) string {
	clean := core.SanitizeText(name)
	switch core.ClassifySourceKind(clean) {
	case core.SourceKindHost:
		return "@" + m.app.HostLabel(clean)
	case core.SourceKindCluster:
		return clean
	default:
		if clean == "" {
			return "other"
		}
		return clean
	}
}

// sourceEntries returns a deterministic ordered list of active sources under the
// three-tier U-2 taxonomy (Local -> Hosts -> Clusters; one entry per cluster regardless
// of namespace count, DECIDED 2026-12-02), with live job counts and health state.
func (m Model) sourceEntries() []sourceEntry {
	var localEntries []sourceEntry
	var hostEntries []sourceEntry
	var clusterEntries []sourceEntry
	indexByName := make(map[string]struct {
		kind core.SourceKind
		idx  int
	})

	addOrGet := func(rawName string) *sourceEntry {
		name := core.SanitizeText(rawName)
		if name == "" {
			return nil
		}
		if loc, ok := indexByName[name]; ok {
			switch loc.kind {
			case core.SourceKindHost:
				return &hostEntries[loc.idx]
			case core.SourceKindCluster:
				return &clusterEntries[loc.idx]
			default:
				return &localEntries[loc.idx]
			}
		}
		kind := core.ClassifySourceKind(name)
		entry := sourceEntry{
			Name:     name,
			Display:  m.formatSourceDisplay(name),
			Kind:     kind,
			IsRemote: kind == core.SourceKindHost || kind == core.SourceKindCluster,
		}
		switch kind {
		case core.SourceKindHost:
			hostEntries = append(hostEntries, entry)
			idx := len(hostEntries) - 1
			indexByName[name] = struct {
				kind core.SourceKind
				idx  int
			}{kind: kind, idx: idx}
			return &hostEntries[idx]
		case core.SourceKindCluster:
			clusterEntries = append(clusterEntries, entry)
			idx := len(clusterEntries) - 1
			indexByName[name] = struct {
				kind core.SourceKind
				idx  int
			}{kind: kind, idx: idx}
			return &clusterEntries[idx]
		default:
			localEntries = append(localEntries, entry)
			idx := len(localEntries) - 1
			indexByName[name] = struct {
				kind core.SourceKind
				idx  int
			}{kind: kind, idx: idx}
			return &localEntries[idx]
		}
	}

	for _, st := range m.app.ProviderStatuses {
		kind := core.ClassifySourceKind(st.Name)
		// Hide empty own-jobs or unavailable local schedulers (e.g. cron on a
		// systemd-only host) from sidebar until jobs, warnings, or errors exist.
		// Remote hosts/clusters are always kept visible so unavailable remote
		// coverage is never hidden.
		if kind == core.SourceKindLocal && (st.Name == core.OwnJobsSource || st.Unavailable) && st.Count == 0 && st.Err == nil && len(st.Warnings) == 0 {
			continue
		}
		e := addOrGet(st.Name)
		if e == nil {
			continue
		}
		if st.Err != nil {
			e.HasErr = true
		}
		if len(st.Warnings) > 0 || st.Unavailable || len(st.UnavailableSources) > 0 {
			e.HasWarn = true
		}
	}
	for _, hc := range m.app.ConfigHosts {
		addOrGet("ssh:" + hc.Target)
	}
	for _, eh := range m.app.EphemeralSSHHosts {
		addOrGet("ssh:" + eh)
	}
	for _, j := range m.app.Jobs {
		e := addOrGet(j.Source)
		if e != nil && (!m.view.hideSystemDefaults || !isSystemDefaultJob(j)) {
			e.Count++
		}
	}

	out := make([]sourceEntry, 0, len(localEntries)+len(hostEntries)+len(clusterEntries))
	out = append(out, localEntries...)
	out = append(out, hostEntries...)
	out = append(out, clusterEntries...)
	return out
}

// jobSchedulerSource returns the normalized scheduler/source type for j
// ("cron", "systemd", "anacron", "at", "launchd", "crolendar", "k8s") regardless
// of whether j is local or collected from a remote SSH host.
func jobSchedulerSource(j core.JobSpec) string {
	return core.JobSchedulerKind(j)
}

// schedulerEntries returns the ordered scheduler source entries ("cron", "systemd",
// "anacron", "at", "launchd", "crolendar", "k8s") with counts filtered by the active
// hostFilter and system-defaults toggle.
func (m Model) schedulerEntries() []sourceEntry {
	var out []sourceEntry
	idxByName := make(map[string]int)
	addOrGet := func(name string) *sourceEntry {
		if name == "" {
			return nil
		}
		if idx, ok := idxByName[name]; ok {
			return &out[idx]
		}
		out = append(out, sourceEntry{
			Name:    name,
			Display: name,
			Kind:    core.SourceKindLocal,
		})
		idx := len(out) - 1
		idxByName[name] = idx
		return &out[idx]
	}

	for _, st := range m.app.ProviderStatuses {
		kind := core.ClassifySourceKind(st.Name)
		if kind == core.SourceKindHost {
			continue
		}
		if kind == core.SourceKindCluster {
			e := addOrGet("k8s")
			if e != nil {
				if st.Err != nil {
					e.HasErr = true
				}
				if len(st.Warnings) > 0 {
					e.HasWarn = true
				}
			}
			continue
		}
		if (st.Name == core.OwnJobsSource || st.Unavailable) && st.Count == 0 && st.Err == nil && len(st.Warnings) == 0 {
			continue
		}
		e := addOrGet(core.SanitizeText(st.Name))
		if e != nil {
			if st.Err != nil {
				e.HasErr = true
			}
			if len(st.Warnings) > 0 {
				e.HasWarn = true
			}
		}
	}
	for _, j := range m.app.Jobs {
		schedSrc := jobSchedulerSource(j)
		e := addOrGet(schedSrc)
		if e == nil {
			continue
		}
		if m.view.hideSystemDefaults && isSystemDefaultJob(j) {
			continue
		}
		if m.view.hostFilter != "" && core.SanitizeText(j.Source) != m.view.hostFilter {
			continue
		}
		e.Count++
	}
	return out
}

// hostEntries returns only remote SSH hosts and Kubernetes clusters (never a Local row),
// with counts filtered by the active sourceFilter and system-defaults toggle.
func (m Model) hostEntries() []sourceEntry {
	var sshEntries []sourceEntry
	var clusterEntries []sourceEntry
	idxByName := make(map[string]struct {
		kind core.SourceKind
		idx  int
	})
	addOrGet := func(rawName string) *sourceEntry {
		name := core.SanitizeText(rawName)
		kind := core.ClassifySourceKind(name)
		if kind != core.SourceKindHost && kind != core.SourceKindCluster {
			return nil
		}
		if loc, ok := idxByName[name]; ok {
			if loc.kind == core.SourceKindCluster {
				return &clusterEntries[loc.idx]
			}
			return &sshEntries[loc.idx]
		}
		entry := sourceEntry{
			Name:     name,
			Display:  m.formatSourceDisplay(name),
			Kind:     kind,
			IsRemote: true,
		}
		if kind == core.SourceKindCluster {
			clusterEntries = append(clusterEntries, entry)
			idx := len(clusterEntries) - 1
			idxByName[name] = struct {
				kind core.SourceKind
				idx  int
			}{kind: kind, idx: idx}
			return &clusterEntries[idx]
		}
		sshEntries = append(sshEntries, entry)
		idx := len(sshEntries) - 1
		idxByName[name] = struct {
			kind core.SourceKind
			idx  int
		}{kind: kind, idx: idx}
		return &sshEntries[idx]
	}

	for _, st := range m.app.ProviderStatuses {
		e := addOrGet(st.Name)
		if e == nil {
			continue
		}
		if st.Err != nil {
			e.HasErr = true
		}
		if len(st.Warnings) > 0 || st.Unavailable || len(st.UnavailableSources) > 0 {
			e.HasWarn = true
		}
	}
	for _, hc := range m.app.ConfigHosts {
		addOrGet("ssh:" + hc.Target)
	}
	for _, eh := range m.app.EphemeralSSHHosts {
		addOrGet("ssh:" + eh)
	}
	for _, j := range m.app.Jobs {
		e := addOrGet(j.Source)
		if e == nil {
			continue
		}
		if m.view.hideSystemDefaults && isSystemDefaultJob(j) {
			continue
		}
		if m.view.sourceFilter != "" && jobSchedulerSource(j) != m.view.sourceFilter {
			continue
		}
		e.Count++
	}
	out := make([]sourceEntry, 0, len(sshEntries)+len(clusterEntries))
	out = append(out, sshEntries...)
	out = append(out, clusterEntries...)
	return out
}

// clusterNamespaces returns the sorted unique namespaces available under the
// current host/cluster filter (or across cluster sources when viewing All).
// Non-cluster sources (Local / SSH Host) never populate cluster namespace cycling (U-2).
func (m Model) clusterNamespaces() []string {
	if m.view.hostFilter != "" && core.ClassifySourceKind(m.view.hostFilter) != core.SourceKindCluster {
		return nil
	}
	if m.view.sourceFilter != "" && m.view.sourceFilter != "k8s" {
		return nil
	}
	seen := make(map[string]struct{})
	for _, j := range m.app.Jobs {
		if j.SourceKind() != core.SourceKindCluster {
			continue
		}
		if m.view.hostFilter != "" && core.SanitizeText(j.Source) != m.view.hostFilter {
			continue
		}
		if ns := core.SanitizeText(j.Namespace); ns != "" {
			seen[ns] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for ns := range seen {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}

// isSystemDefaultJob reports whether j is an OS-shipped system maintenance timer
// or daemon (systemd system-scope units across local/SSH hosts, macOS launchd
// /System/Library/* system agents/daemons, plus well-known distro user
// maintenance timers such as systemd-tmpfiles-clean, grub-boot-success, and
// launchpadlib-cache-clean). User crontabs, Crolendar own/exported jobs, custom
// user timers, user/global launchd plists, and Kubernetes CronJobs return false.
func isSystemDefaultJob(j core.JobSpec) bool {
	if j.Owner == "system" || strings.HasPrefix(j.ID, "system:") || strings.HasPrefix(j.ID, "systemd:system:") {
		return true
	}
	if j.Owner == "system-agent" || j.Owner == "system-daemon" ||
		j.Owner == "launchd/system-agent" || j.Owner == "launchd/system-daemon" ||
		strings.HasPrefix(j.ID, "system-agent:") || strings.HasPrefix(j.ID, "system-daemon:") ||
		strings.HasPrefix(j.ID, "launchd:system-agent:") || strings.HasPrefix(j.ID, "launchd:system-daemon:") {
		return true
	}
	unit := j.ID
	if idx := strings.LastIndex(unit, ":"); idx >= 0 {
		unit = unit[idx+1:]
	}
	switch unit {
	case "systemd-tmpfiles-clean.timer", "grub-boot-success.timer", "launchpadlib-cache-clean.timer":
		return true
	}
	return false
}

// visibleJobs returns the jobs active under the current composable scheduler source
// filter, remote host/cluster filter, optional cluster namespace filter, and
// system-default toggle.
func (m Model) visibleJobs() []core.JobSpec {
	if m.view.sourceFilter == "" && m.view.hostFilter == "" && m.view.namespaceFilter == "" && !m.view.hideSystemDefaults {
		return m.app.Jobs
	}
	if m.view.cache != nil {
		key := m.filterCacheKey()
		c := m.view.cache
		c.mu.Lock()
		if c.visibleValid && c.visibleKey == key {
			cached := c.visibleJobs
			c.mu.Unlock()
			return cached
		}
		c.mu.Unlock()

		filtered := m.visibleJobsUncached()
		c.mu.Lock()
		c.visibleKey = key
		c.visibleJobs = filtered
		c.visibleValid = true
		c.mu.Unlock()
		return filtered
	}
	return m.visibleJobsUncached()
}

func (m Model) visibleJobsUncached() []core.JobSpec {
	filtered := make([]core.JobSpec, 0, len(m.app.Jobs))
	for _, j := range m.app.Jobs {
		if m.view.hideSystemDefaults && isSystemDefaultJob(j) {
			continue
		}
		if m.view.sourceFilter != "" && jobSchedulerSource(j) != m.view.sourceFilter {
			continue
		}
		if m.view.hostFilter != "" && core.SanitizeText(j.Source) != m.view.hostFilter {
			continue
		}
		if m.view.namespaceFilter != "" && core.SanitizeText(j.Namespace) != m.view.namespaceFilter {
			continue
		}
		filtered = append(filtered, j)
	}
	return filtered
}

func (m Model) formatFilterSuffix() string {
	var parts []string
	if m.view.hostFilter != "" && m.view.namespaceFilter != "" {
		parts = append(parts, m.formatSourceDisplay(m.view.hostFilter)+"/"+m.view.namespaceFilter)
	} else if m.view.hostFilter != "" {
		parts = append(parts, m.formatSourceDisplay(m.view.hostFilter))
	} else if m.view.namespaceFilter != "" {
		parts = append(parts, "ns:"+m.view.namespaceFilter)
	}
	if m.view.sourceFilter != "" && !(m.view.sourceFilter == "k8s" && core.ClassifySourceKind(m.view.hostFilter) == core.SourceKindCluster) {
		parts = append(parts, m.view.sourceFilter)
	}
	if len(parts) == 0 {
		return ""
	}
	return "  ·  " + strings.Join(parts, " · ")
}

func (m *Model) cycleSourceFilter(delta int) {
	entries := m.schedulerEntries()
	if len(entries) == 0 {
		m.view.sourceFilter = ""
		return
	}
	// Cycle order: "" (All), entries[0].Name, entries[1].Name, ...
	total := len(entries) + 1
	cur := 0
	if m.view.sourceFilter != "" {
		for i, e := range entries {
			if e.Name == m.view.sourceFilter {
				cur = i + 1
				break
			}
		}
	}
	next := (cur + delta%total + total) % total
	if next == 0 {
		m.view.sourceFilter = ""
	} else {
		m.view.sourceFilter = entries[next-1].Name
	}
	if m.view.sourceFilter != "" && m.view.sourceFilter != "k8s" {
		m.view.namespaceFilter = ""
	}
	m.view.inspectorIdx = 0
}

func (m *Model) cycleHostFilter(delta int) {
	entries := m.hostEntries()
	if len(entries) == 0 {
		m.view.hostFilter = ""
		m.view.namespaceFilter = ""
		return
	}
	// Cycle order: "" (All), entries[0].Name, entries[1].Name, ...
	total := len(entries) + 1
	cur := 0
	if m.view.hostFilter != "" {
		for i, e := range entries {
			if e.Name == m.view.hostFilter {
				cur = i + 1
				break
			}
		}
	}
	next := (cur + delta%total + total) % total
	if next == 0 {
		m.view.hostFilter = ""
	} else {
		m.view.hostFilter = entries[next-1].Name
	}
	m.view.namespaceFilter = ""
	m.view.inspectorIdx = 0
}

func (m *Model) cycleNamespaceFilter(delta int) {
	namespaces := m.clusterNamespaces()
	if len(namespaces) == 0 {
		m.view.namespaceFilter = ""
		return
	}
	total := len(namespaces) + 1
	cur := 0
	if m.view.namespaceFilter != "" {
		for i, ns := range namespaces {
			if ns == m.view.namespaceFilter {
				cur = i + 1
				break
			}
		}
	}
	next := (cur + delta%total + total) % total
	if next == 0 {
		m.view.namespaceFilter = ""
	} else {
		m.view.namespaceFilter = namespaces[next-1]
	}
	m.view.inspectorIdx = 0
}

func (m *Model) reconcileSourceFilter() {
	if m.view.sourceFilter != "" {
		found := false
		for _, e := range m.schedulerEntries() {
			if e.Name == m.view.sourceFilter {
				found = true
				break
			}
		}
		if !found {
			m.view.sourceFilter = ""
		}
	}
	if m.view.hostFilter != "" {
		found := false
		for _, e := range m.hostEntries() {
			if e.Name == m.view.hostFilter {
				found = true
				break
			}
		}
		if !found {
			m.view.hostFilter = ""
		}
	}
	if m.view.namespaceFilter != "" {
		found := false
		for _, ns := range m.clusterNamespaces() {
			if ns == m.view.namespaceFilter {
				found = true
				break
			}
		}
		if !found {
			m.view.namespaceFilter = ""
		}
	}
}

func (m Model) inspectableJobs() []core.JobSpec {
	if m.view.state == viewHistory {
		entries := m.historyEntries()
		if len(entries) == 0 {
			return nil
		}
		idx := core.ClampInt(m.view.historyCursor, 0, len(entries)-1)
		return []core.JobSpec{entries[idx].job}
	}
	if m.view.state == viewSettings {
		rows := m.settingsTreeRows()
		if len(rows) == 0 {
			return nil
		}
		idx := core.ClampInt(m.view.settingsCursor, 0, len(rows)-1)
		row := rows[idx]
		switch row.kind {
		case settingsRowJob:
			if row.jobIdx >= 0 && row.jobIdx < len(m.app.Jobs) {
				return []core.JobSpec{m.app.Jobs[row.jobIdx]}
			}
		case settingsRowGroup:
			var out []core.JobSpec
			for _, j := range m.app.Jobs {
				_, sk := core.JobGroupKeys(j)
				if sk == row.key {
					out = append(out, j)
				}
			}
			return out
		case settingsRowHost:
			var out []core.JobSpec
			for _, j := range m.app.Jobs {
				hk, _ := core.JobGroupKeys(j)
				if hk == row.key {
					out = append(out, j)
				}
			}
			return out
		}
		return nil
	}
	return core.JobsForDay(m.visibleJobs(), m.view.cursor)
}

func renderHelpOverlay(availWidth, bodyHeight int) string {
	cardW := availWidth - 4
	if cardW > 66 {
		cardW = 66
	}
	if cardW < 20 {
		cardW = availWidth
	}
	innerW := cardW - 4 // border (2) + horizontal padding (2)
	if innerW < 10 {
		innerW = 10
	}

	sectionStyle := lipgloss.NewStyle().Foreground(purple).Bold(true)
	keyStyle := lipgloss.NewStyle().Foreground(softWhite).Bold(true)
	descStyle := lipgloss.NewStyle().Foreground(mutedGray)

	row := func(k, d string) string {
		raw := fmt.Sprintf("%-13s %s", k, d)
		if lipgloss.Width(raw) > innerW {
			return descStyle.Render(truncateWidth(raw, innerW))
		}
		return keyStyle.Render(fmt.Sprintf("%-13s", k)) + " " + descStyle.Render(d)
	}

	allLines := []string{
		lipgloss.NewStyle().Width(innerW).Align(lipgloss.Center).Foreground(blue).Bold(true).Render(truncateWidth("Keyboard Reference", innerW)),
		lipgloss.NewStyle().Foreground(borderGray).Render(strings.Repeat("─", innerW)),
		sectionStyle.Render("Views & Focus"),
		row("1 - 5", "Agenda, Month, Week, Day, History"),
		row("6 - 9", "Hosts, Inbox, Alerts, Settings"),
		row("Tab", "Switch focus between Sidebar and Grid"),
		sectionStyle.Render("Navigation"),
		row("h/j/k/l", "Move cursor, scroll grid, or expand/collapse tree"),
		row("PgUp / PgDn", "Previous / next month or page History"),
		row("[ / ] or H/L", "Previous / next week (Week/Day)"),
		row("t", "Jump to Today (or test host in Hosts view)"),
		sectionStyle.Render("Sources, Hosts & Inspection"),
		row("f / F", "Cycle source filter (cron, systemd, ...)"),
		row("g / G", "Cycle remote host / cluster filter"),
		row("s", "Hide / show OS system default timers"),
		row("n / N", "Cycle cluster namespace filter"),
		row("0", "Reset source, host & namespace filters"),
		row("i", "Inspect selected day, History, or Settings job"),
		row("e", "Toggle failures-only in History (or relabel Host)"),
		row("d / c", "Alerts: clear one / clear all"),
		row("a / e / d", "Hosts: add / relabel / remove SSH host"),
		row("r", "Reload local and remote providers"),
		sectionStyle.Render("Settings & General"),
		row("Enter / c / x", "Settings: toggle/edit, group color, clear override"),
		row("? / q", "Toggle help / Quit"),
	}

	maxInnerLines := bodyHeight - 4
	if maxInnerLines < 3 {
		maxInnerLines = 3
	}
	if len(allLines) > maxInnerLines {
		allLines = append(allLines[:maxInnerLines-1], mutedTextStyle.Render(truncateWidth("[?/Esc] Close help", innerW)))
	}

	card := lipgloss.NewStyle().
		Width(cardW-2).
		Border(lipgloss.NormalBorder()).
		BorderForeground(purple).
		Padding(0, 1).
		Render(lipgloss.JoinVertical(lipgloss.Left, allLines...))

	return lipgloss.NewStyle().
		Width(availWidth).
		Height(bodyHeight).
		MaxHeight(bodyHeight).
		Align(lipgloss.Center, lipgloss.Center).
		Render(card)
}

func formatCompactRunBadge(j core.JobSpec, day time.Time) string {
	var rec *core.RunRecord
	dayRuns := core.JobRunsOnDay(j, day)
	if len(dayRuns) > 0 {
		rec = &dayRuns[0]
	} else if j.LastRun != nil {
		rec = j.LastRun
	}
	if rec == nil {
		return ""
	}
	tag := "?"
	switch rec.Outcome {
	case core.RunOutcomeSuccess:
		tag = "ok"
	case core.RunOutcomeFailure:
		tag = "FAIL"
	}
	if rec.HasDuration {
		return fmt.Sprintf("(%s %s)", tag, core.FormatRunDuration(*rec))
	}
	return fmt.Sprintf("(%s)", tag)
}

func formatHistorySummaryLine(h core.HistorySummary) string {
	switch h.Availability {
	case "", core.HistoryUnavailable:
		return "No run history available (journald unavailable)"
	default:
		base := "journald"
		if len(h.CoveredSources) == 1 && h.CoveredSources[0] == "kubernetes" {
			base = "k8s jobs"
		} else if len(h.CoveredSources) > 0 {
			base = "journald: " + strings.Join(h.CoveredSources, ", ")
		}
		if h.Availability == core.HistoryPartial {
			base = "partial (" + base + ")"
		}
		parts := []string{base}
		if h.UnattributedRuns > 0 {
			parts = append(parts, fmt.Sprintf("%d unattributed", h.UnattributedRuns))
		}
		if h.Truncated {
			if h.TruncatedCount > 0 {
				parts = append(parts, fmt.Sprintf("truncated at %d", h.TruncatedCount))
			} else {
				parts = append(parts, "truncated")
			}
		}
		if h.Availability == core.HistoryPartial && len(h.Warnings) > 0 {
			w := core.SanitizeText(h.Warnings[0])
			if w != "" {
				if len(h.Warnings) > 1 {
					w += fmt.Sprintf(" (+%d more)", len(h.Warnings)-1)
				}
				parts = append(parts, w)
			}
		}
		return strings.Join(parts, " · ")
	}
}

func sourceHistoryCovered(job core.JobSpec, hist core.HistorySummary) bool {
	if job.HistoryNotCovered {
		return false
	}
	if len(hist.CoveredSources) == 0 {
		return false
	}
	want := ""
	switch core.JobSchedulerKind(job) {
	case "systemd":
		want = "systemd"
	case "cron":
		want = "cron"
	case "anacron":
		want = "anacron"
	case "at", "launchd", "periodic":
		return false
	case "k8s":
		want = "kubernetes"
	default:
		if strings.HasPrefix(job.Source, "ssh:") {
			if job.TargetUnit != "" || strings.HasPrefix(strings.ToLower(job.RawSourceRef), "systemd") {
				want = "systemd"
			} else if strings.HasPrefix(strings.ToLower(job.RawSourceRef), "crontab") || strings.HasPrefix(job.ID, "cron:") {
				want = "cron"
			}
		}
	}
	if want == "" {
		return true
	}
	for _, s := range hist.CoveredSources {
		if s == want {
			return true
		}
	}
	return false
}

func renderInspectorOverlay(m Model, availWidth, bodyHeight int) string {
	cardW := availWidth - 4
	if cardW > 70 {
		cardW = 70
	}
	if cardW < 20 {
		cardW = availWidth
	}
	innerW := cardW - 4
	if innerW < 10 {
		innerW = 10
	}

	jobs := m.inspectableJobs()
	var lines []string
	if len(jobs) == 0 {
		lines = []string{
			lipgloss.NewStyle().Width(innerW).Align(lipgloss.Center).Foreground(blue).Bold(true).Render(truncateWidth("Job Inspector", innerW)),
			lipgloss.NewStyle().Foreground(borderGray).Render(strings.Repeat("─", innerW)),
			mutedTextStyle.Render(truncateWidth("No jobs scheduled on "+m.view.cursor.Format("Mon Jan 02, 2006"), innerW)),
			"",
			mutedTextStyle.Render(truncateWidth("[i/Esc] Close", innerW)),
		}
	} else {
		idx := core.ClampInt(m.view.inspectorIdx, 0, len(jobs)-1)
		rawJob := jobs[idx]
		job := m.app.EffectiveJob(rawJob)

		titleStr := fmt.Sprintf("Job Inspector (%d/%d)", idx+1, len(jobs))
		labelStyle := lipgloss.NewStyle().Foreground(purple).Bold(true)
		valStyle := lipgloss.NewStyle().Foreground(softWhite)

		field := func(lbl, val string) string {
			val = core.SanitizeText(val)
			if val == "" {
				val = "—"
			}
			prefix := fmt.Sprintf("%-10s ", lbl+":")
			rem := innerW - lipgloss.Width(prefix)
			if rem < 4 {
				return valStyle.Render(truncateWidth(prefix+val, innerW))
			}
			return labelStyle.Render(prefix) + valStyle.Render(truncateWidth(val, rem))
		}

		colorHex := job.DisplayColor()
		swatch := lipgloss.NewStyle().Foreground(lipgloss.Color(colorHex)).Render("■")
		nameRow := swatch + " " + lipgloss.NewStyle().Foreground(white).Bold(true).Render(truncateWidth(job.DisplayName(), innerW-2))

		tzDisplay := core.SanitizeText(job.TimeZone)
		if tzDisplay == "" {
			if job.SourceKind() == core.SourceKindCluster || (job.Namespace != "" && job.Schedule.Kind == core.ScheduleNone) {
				// K-2: unknown/invalid K8s spec.timeZone must never imply a Local/UTC timezone guess.
				tzDisplay = "Invalid / unknown (schedule omitted)"
			} else {
				tzDisplay = "Local (" + time.Local.String() + ")"
			}
		}
		nextDisplay := "—"
		if job.Suspended {
			// K-3: suspended CronJobs never show a NextRun.
			nextDisplay = "None (suspended)"
		} else if job.NextRun != nil && !job.NextRun.IsZero() {
			nextDisplay = job.NextRun.In(time.Local).Format("Mon 2006-01-02 15:04:05 MST")
			if job.IsDeadlineConstrained() {
				// K-4: mark deadline-constrained occurrences as scheduled, not certain.
				nextDisplay += fmt.Sprintf(" (scheduled, deadline %ds)", *job.StartingDeadlineSeconds)
			}
		}
		schedKind := string(job.Schedule.Kind)
		if schedKind == "" {
			schedKind = string(core.ScheduleNone)
		}

		hist := m.app.HistorySummaryForSource(job.Source)
		var lastRunDisplay string
		if job.LastRun != nil {
			lr := *job.LastRun
			// J-4: display observed run times in viewer local timezone.
			ts := lr.Start.In(time.Local).Format("Mon 2006-01-02 15:04 MST")
			durStr := core.FormatRunDuration(lr)
			lastRunDisplay = fmt.Sprintf("%s  [%s · %s]", ts, lr.Outcome, durStr)
			if len(job.RecentRuns) > 1 {
				fails := 0
				for _, rr := range job.RecentRuns {
					if rr.Outcome == core.RunOutcomeFailure {
						fails++
					}
				}
				if fails > 0 {
					lastRunDisplay += fmt.Sprintf("  (%d/%d failed)", fails, len(job.RecentRuns))
				} else {
					lastRunDisplay += fmt.Sprintf("  (%d runs)", len(job.RecentRuns))
				}
			}
			if job.HistoryPruned {
				lastRunDisplay += "  (history pruned)"
			}
		} else if job.HistoryPruned {
			// K-6: cluster history limits GC'd Job objects — distinct from "never ran".
			var prunedParts []string
			if job.LastScheduleTime != nil && !job.LastScheduleTime.IsZero() {
				prunedParts = append(prunedParts, "last sched "+job.LastScheduleTime.In(time.Local).Format("Jan 02 15:04 MST"))
			}
			if job.LastSuccessfulTime != nil && !job.LastSuccessfulTime.IsZero() {
				prunedParts = append(prunedParts, "last ok "+job.LastSuccessfulTime.In(time.Local).Format("Jan 02 15:04 MST"))
			}
			if len(prunedParts) > 0 {
				lastRunDisplay = "History pruned (" + strings.Join(prunedParts, ", ") + ")"
			} else {
				lastRunDisplay = "History pruned (cluster retention limit 0)"
			}
		} else if hist.Availability == core.HistoryUnavailable || hist.Availability == "" {
			// J-1: distinct unavailable state vs no runs recorded.
			if job.Source == core.OwnJobsSource {
				lastRunDisplay = "No run history available (own job; no executor)"
			} else if job.SourceKind() == core.SourceKindCluster {
				lastRunDisplay = "No run history available (cluster jobs unavailable)"
			} else {
				lastRunDisplay = "No run history available (journald unavailable)"
			}
		} else if !sourceHistoryCovered(job, hist) {
			// J-2 / J-9 / K-7: uncovered source under partial coverage must not claim "No runs recorded".
			if job.SourceKind() == core.SourceKindCluster {
				lastRunDisplay = "No run history available (partial cluster coverage)"
			} else {
				lastRunDisplay = "No run history available (partial journald coverage)"
			}
		} else if job.SourceKind() == core.SourceKindCluster {
			if hist.Availability == core.HistoryPartial {
				lastRunDisplay = "No runs recorded (partial cluster history)"
			} else {
				lastRunDisplay = "No runs recorded (cluster Job history)"
			}
		} else if hist.Availability == core.HistoryPartial {
			lastRunDisplay = fmt.Sprintf("No runs recorded (last %dd; partial history)", max(hist.WindowDays, core.DefaultHistoryWindowDays))
		} else {
			lastRunDisplay = fmt.Sprintf("No runs recorded (last %dd)", max(hist.WindowDays, core.DefaultHistoryWindowDays))
		}

		lines = append(lines,
			lipgloss.NewStyle().Width(innerW).Align(lipgloss.Center).Foreground(blue).Bold(true).Render(truncateWidth(titleStr, innerW)),
			lipgloss.NewStyle().Foreground(borderGray).Render(strings.Repeat("─", innerW)),
			nameRow,
		)
		if core.SanitizeText(job.Alias) != "" && core.SanitizeText(rawJob.Title) != "" && core.SanitizeText(job.Alias) != core.SanitizeText(rawJob.Title) {
			lines = append(lines, field("Command", rawJob.Title))
		}
		lines = append(lines,
			field("Source", job.DisplaySource()),
			field("Owner", job.Owner),
			field("Schedule", job.DisplaySchedule()),
			field("Raw", job.RawSchedule),
			field("Kind", schedKind),
		)
		if job.Suspended {
			lines = append(lines, field("State", "Suspended (no upcoming runs)"))
		}
		if policy := job.PolicySummary(); policy != "" {
			lines = append(lines, field("Policy", policy))
		}
		histLine := formatHistorySummaryLine(hist)
		if job.Source == core.OwnJobsSource {
			histLine = "Own jobs (no executor yet)"
		}
		lines = append(lines,
			field("Timezone", tzDisplay),
			field("Next Run", nextDisplay),
			field("Last Run", lastRunDisplay),
			field("History", histLine),
			field("Ref", job.RawSourceRef),
			field("Color", colorHex),
			lipgloss.NewStyle().Foreground(borderGray).Render(strings.Repeat("─", innerW)),
		)
		hint := "[i/Esc] Close"
		if len(jobs) > 1 {
			hint = "[j/k] Next/Prev  [i/Esc] Close"
		}
		lines = append(lines, mutedTextStyle.Render(truncateWidth(hint, innerW)))
	}

	maxInnerLines := bodyHeight - 4
	if maxInnerLines < 3 {
		maxInnerLines = 3
	}
	if len(lines) > maxInnerLines {
		lines = append(lines[:maxInnerLines-1], mutedTextStyle.Render(truncateWidth("[i/Esc] Close", innerW)))
	}

	card := lipgloss.NewStyle().
		Width(cardW-2).
		Border(lipgloss.NormalBorder()).
		BorderForeground(blue).
		Padding(0, 1).
		Render(lipgloss.JoinVertical(lipgloss.Left, lines...))

	return lipgloss.NewStyle().
		Width(availWidth).
		Height(bodyHeight).
		MaxHeight(bodyHeight).
		Align(lipgloss.Center, lipgloss.Center).
		Render(card)
}
