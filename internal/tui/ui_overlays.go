package tui

import (
	"fmt"
	"strings"
	"time"

	"crolendar/internal/core"

	"github.com/charmbracelet/lipgloss"
)

type sourceEntry struct {
	Name     string
	Display  string
	Count    int
	HasErr   bool
	HasWarn  bool
	IsRemote bool
}

func (m Model) formatSourceDisplay(name string) string {
	clean := core.SanitizeText(name)
	if strings.HasPrefix(clean, "ssh:") {
		return "@" + m.app.HostLabel(clean)
	}
	if clean == "" {
		return "other"
	}
	return clean
}

// sourceEntries returns a deterministic ordered list of active sources and remote hosts
// (local sources first, then remote SSH hosts), with live job counts and health state.
func (m Model) sourceEntries() []sourceEntry {
	indexByName := make(map[string]int)
	var localEntries []sourceEntry
	var remoteEntries []sourceEntry

	addOrGet := func(rawName string) *sourceEntry {
		name := core.SanitizeText(rawName)
		if name == "" {
			return nil
		}
		if idx, ok := indexByName[name]; ok {
			if idx >= 0 {
				return &localEntries[idx]
			}
			return &remoteEntries[-idx-1]
		}
		entry := sourceEntry{
			Name:     name,
			Display:  m.formatSourceDisplay(name),
			IsRemote: strings.HasPrefix(name, "ssh:"),
		}
		if entry.IsRemote {
			remoteEntries = append(remoteEntries, entry)
			indexByName[name] = -len(remoteEntries)
			return &remoteEntries[len(remoteEntries)-1]
		}
		localEntries = append(localEntries, entry)
		indexByName[name] = len(localEntries) - 1
		return &localEntries[len(localEntries)-1]
	}

	for _, st := range m.app.ProviderStatuses {
		e := addOrGet(st.Name)
		if e == nil {
			continue
		}
		if st.Err != nil {
			e.HasErr = true
		}
		if len(st.Warnings) > 0 {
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
		if e != nil {
			e.Count++
		}
	}

	out := make([]sourceEntry, 0, len(localEntries)+len(remoteEntries))
	out = append(out, localEntries...)
	out = append(out, remoteEntries...)
	return out
}

// visibleJobs returns the jobs active under the current sidebar source/host filter.
func (m Model) visibleJobs() []core.JobSpec {
	if m.view.sourceFilter == "" {
		return m.app.Jobs
	}
	filtered := make([]core.JobSpec, 0, len(m.app.Jobs))
	for _, j := range m.app.Jobs {
		if core.SanitizeText(j.Source) == m.view.sourceFilter {
			filtered = append(filtered, j)
		}
	}
	return filtered
}

func (m Model) formatFilterSuffix() string {
	if m.view.sourceFilter == "" {
		return ""
	}
	return "  ·  " + m.formatSourceDisplay(m.view.sourceFilter)
}

func (m *Model) cycleSourceFilter(delta int) {
	entries := m.sourceEntries()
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
	m.view.inspectorIdx = 0
}

func (m *Model) reconcileSourceFilter() {
	if m.view.sourceFilter == "" {
		return
	}
	for _, e := range m.sourceEntries() {
		if e.Name == m.view.sourceFilter {
			return
		}
	}
	m.view.sourceFilter = ""
}

func (m Model) inspectableJobs() []core.JobSpec {
	if m.view.state == viewSettings {
		if len(m.app.Jobs) == 0 {
			return nil
		}
		idx := core.ClampInt(m.view.settingsCursor, 0, len(m.app.Jobs)-1)
		return []core.JobSpec{m.app.Jobs[idx]}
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
		row("1 - 6", "Agenda, Month, Week, Day, Hosts, Settings"),
		row("Tab", "Switch focus between Sidebar and Grid"),
		sectionStyle.Render("Navigation"),
		row("h/j/k/l", "Move cursor or scroll hourly grid"),
		row("PgUp / PgDn", "Previous / next month"),
		row("[ / ] or H/L", "Previous / next week (Week/Day)"),
		row("t", "Jump to Today (or test host in Hosts view)"),
		sectionStyle.Render("Sources, Hosts & Inspection"),
		row("f / F", "Cycle source / SSH host filter"),
		row("0", "Reset filter to All sources"),
		row("i", "Inspect selected day or Settings job"),
		row("a / e / d", "Add / relabel / remove SSH host (Hosts view)"),
		row("r", "Reload local and SSH providers"),
		sectionStyle.Render("Settings & General"),
		row("Enter / Esc", "Edit alias & color / cancel or close"),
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
		if len(h.CoveredSources) > 0 {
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
	switch {
	case job.Source == "systemd":
		want = "systemd"
	case job.Source == "cron":
		want = "cron"
	case strings.HasPrefix(job.Source, "ssh:"):
		if job.TargetUnit != "" || strings.HasPrefix(strings.ToLower(job.RawSourceRef), "systemd") {
			want = "systemd"
		} else if strings.HasPrefix(strings.ToLower(job.RawSourceRef), "crontab") || strings.HasPrefix(job.ID, "cron:") {
			want = "cron"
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
			tzDisplay = "Local (" + time.Local.String() + ")"
		}
		nextDisplay := "—"
		if job.NextRun != nil && !job.NextRun.IsZero() {
			nextDisplay = job.NextRun.In(time.Local).Format("Mon 2006-01-02 15:04:05 MST")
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
		} else if hist.Availability == core.HistoryUnavailable || hist.Availability == "" {
			// J-1: distinct unavailable state vs no runs recorded.
			lastRunDisplay = "No run history available (journald unavailable)"
		} else if !sourceHistoryCovered(job, hist) {
			// J-2 / J-9: uncovered source under partial coverage must not claim "No runs recorded".
			lastRunDisplay = "No run history available (partial journald coverage)"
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
			field("Timezone", tzDisplay),
			field("Next Run", nextDisplay),
			field("Last Run", lastRunDisplay),
			field("History", formatHistorySummaryLine(hist)),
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
