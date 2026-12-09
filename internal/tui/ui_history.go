package tui

import (
	"fmt"
	"sort"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type historyEntry struct {
	job core.JobSpec
	run core.RunRecord
}

func (m Model) historyEntries() []historyEntry {
	visible := m.visibleJobs()
	var entries []historyEntry
	for _, j := range visible {
		runs := j.RecentRuns
		if len(runs) == 0 && j.LastRun != nil {
			runs = []core.RunRecord{*j.LastRun}
		}
		for _, r := range runs {
			if r.Start.IsZero() {
				continue
			}
			if m.view.historyFailuresOnly && r.Outcome != core.RunOutcomeFailure {
				continue
			}
			entries = append(entries, historyEntry{job: j, run: r})
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].run.Start.Equal(entries[j].run.Start) {
			return entries[i].run.Start.After(entries[j].run.Start)
		}
		if entries[i].job.Source != entries[j].job.Source {
			return entries[i].job.Source < entries[j].job.Source
		}
		return entries[i].job.ID < entries[j].job.ID
	})
	return entries
}

func (m Model) handleHistoryListKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	entries := m.historyEntries()
	switch msg.String() {
	case "up", "k":
		if len(entries) > 0 {
			m.view.historyCursor = (m.view.historyCursor - 1 + len(entries)) % len(entries)
		}
	case "down", "j":
		if len(entries) > 0 {
			m.view.historyCursor = (m.view.historyCursor + 1) % len(entries)
		}
	case "pgup":
		if len(entries) > 0 {
			m.view.historyCursor -= 10
			if m.view.historyCursor < 0 {
				m.view.historyCursor = 0
			}
		}
	case "pgdown":
		if len(entries) > 0 {
			m.view.historyCursor += 10
			if m.view.historyCursor >= len(entries) {
				m.view.historyCursor = len(entries) - 1
			}
		}
	case "e":
		m.view.historyFailuresOnly = !m.view.historyFailuresOnly
		m.view.historyCursor = 0
	case "enter":
		if len(entries) > 0 {
			m.view.showInspector = true
			m.view.inspectorIdx = 0
		}
	}
	return m, nil
}

func formatHistoryDuration(r core.RunRecord) string {
	if !r.HasDuration {
		return "—"
	}
	if r.Duration <= 0 {
		return "<1s"
	}
	if r.Duration < time.Second {
		return fmt.Sprintf("%dms", r.Duration.Milliseconds())
	}
	if r.Duration < time.Minute {
		return fmt.Sprintf("%.1fs", r.Duration.Seconds())
	}
	mins := int(r.Duration / time.Minute)
	secs := int((r.Duration % time.Minute) / time.Second)
	if mins < 60 {
		return fmt.Sprintf("%dm%02ds", mins, secs)
	}
	hrs := mins / 60
	mins = mins % 60
	return fmt.Sprintf("%dh%02dm", hrs, mins)
}

func renderHistoryView(m Model, availWidth, bodyHeight int) string {
	titleText := "History" + m.formatFilterSuffix()
	if m.view.historyFailuresOnly {
		titleText += "  ·  failures only"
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

	entries := m.historyEntries()
	failCount := 0
	for _, e := range entries {
		if e.run.Outcome == core.RunOutcomeFailure {
			failCount++
		}
	}

	loc := m.view.cursor.Location()
	if loc == nil {
		loc = time.Local
	}

	// Build honest history coverage summary across visible jobs' sources.
	availCount, partialCount, unavailCount := 0, 0, 0
	seenSources := make(map[string]struct{})
	for _, j := range m.visibleJobs() {
		src := core.SanitizeText(j.Source)
		if _, done := seenSources[src]; done {
			continue
		}
		seenSources[src] = struct{}{}
		hs := m.app.HistorySummaryForSource(src)
		switch hs.Availability {
		case core.HistoryAvailable:
			availCount++
		case core.HistoryPartial:
			partialCount++
		default:
			unavailCount++
		}
	}
	coverageLabel := "coverage: unavailable"
	if availCount > 0 && partialCount == 0 && unavailCount == 0 {
		coverageLabel = "coverage: available"
	} else if availCount > 0 || partialCount > 0 {
		coverageLabel = "coverage: partial"
	}

	summaryText := fmt.Sprintf("%d run(s)  ·  %d failed  ·  %s", len(entries), failCount, coverageLabel)
	summaryStyle := mutedTextStyle
	if failCount > 0 {
		summaryStyle = warnTextStyle
	}
	summaryLine := summaryStyle.PaddingLeft(2).Render(truncateWidth(summaryText, maxLineWidth))

	if len(entries) == 0 {
		emptyLines := []string{summaryLine, ""}
		if m.view.loading {
			emptyLines = append(emptyLines, lipgloss.NewStyle().PaddingLeft(2).Foreground(softWhite).Bold(true).Render("Loading run history..."))
		} else if m.view.historyFailuresOnly {
			emptyLines = append(emptyLines,
				okTextStyle.PaddingLeft(2).Bold(true).Render("No failed runs recorded for the active filter."),
				mutedTextStyle.PaddingLeft(2).Render(truncateWidth("Press e to show all runs.", maxLineWidth)),
			)
		} else {
			emptyLines = append(emptyLines,
				lipgloss.NewStyle().PaddingLeft(2).Foreground(softWhite).Bold(true).Render("No recorded runs yet."),
				mutedTextStyle.PaddingLeft(2).Render(truncateWidth("Run history appears from local journald, remote SSH dumps, and Kubernetes Jobs.", maxLineWidth)),
			)
		}
		content := lipgloss.JoinVertical(lipgloss.Left, emptyLines...)
		return lipgloss.NewStyle().
			Width(availWidth).
			Height(bodyHeight).
			MaxHeight(bodyHeight).
			Render(lipgloss.JoinVertical(lipgloss.Top, header, content))
	}

	cursor := core.ClampInt(m.view.historyCursor, 0, len(entries)-1)
	availLines := bodyHeight - headerLines - 2 // summary line + blank separator
	if availLines < 1 {
		availLines = 1
	}

	startIdx := cursor
	endIdx := cursor + 1
	markerLines := func(s, e int) int {
		n := 0
		if s > 0 {
			n++
		}
		if e < len(entries) {
			n++
		}
		return n
	}
	for startIdx > 0 && (endIdx-(startIdx-1))+markerLines(startIdx-1, endIdx) <= availLines {
		startIdx--
	}
	for endIdx < len(entries) && ((endIdx+1)-startIdx)+markerLines(startIdx, endIdx+1) <= availLines {
		endIdx++
	}

	var rows []string
	rows = append(rows, summaryLine, "")
	if startIdx > 0 {
		rows = append(rows, mutedTextStyle.PaddingLeft(2).Render("▲ newer runs above"))
	}

	for i := startIdx; i < endIdx; i++ {
		e := entries[i]
		eff := m.app.EffectiveJob(e.job)
		isSelected := i == cursor

		prefix := "  "
		nameStyle := lipgloss.NewStyle().Foreground(softWhite)
		if isSelected {
			prefix = "> "
			nameStyle = lipgloss.NewStyle().Foreground(purple).Bold(true)
		}

		badge := "[OK]  "
		badgeStyle := okTextStyle
		switch e.run.Outcome {
		case core.RunOutcomeFailure:
			badge = "[FAIL]"
			badgeStyle = errorTextStyle.Bold(true)
		case core.RunOutcomeUnknown:
			badge = "[?]   "
			badgeStyle = mutedTextStyle
		}

		tsStr := e.run.Start.In(loc).Format("Jan 02 15:04")
		durStr := fmt.Sprintf("%7s", formatHistoryDuration(e.run))
		srcTag := ""
		if src := eff.DisplaySource(); src != "" {
			srcTag = fmt.Sprintf("[%s] ", m.formatSourceDisplay(src))
		}
		jobName := compactSettingsJobName(eff)

		fixedW := 2 + len(badge) + 1 + len(tsStr) + 1 + len(durStr) + 2
		tailBudget := maxLineWidth - fixedW
		if tailBudget < 6 {
			// Narrow terminal fallback
			compact := fmt.Sprintf("%s %s %s", tsStr, srcTag, jobName)
			line := nameStyle.Render(prefix) + badgeStyle.Render(badge) + " " + nameStyle.Render(truncateWidth(compact, maxLineWidth-len(prefix)-len(badge)-1))
			rows = append(rows, lipgloss.NewStyle().PaddingLeft(2).Render(line))
			continue
		}
		swatch := lipgloss.NewStyle().Foreground(jobLipglossColor(eff)).Render("■")
		tail := truncateWidth(srcTag+jobName, tailBudget-2)
		line := nameStyle.Render(prefix) +
			badgeStyle.Render(badge) + " " +
			mutedTextStyle.Render(tsStr) + " " +
			mutedTextStyle.Render(durStr) + "  " +
			swatch + " " +
			nameStyle.Render(tail)
		rows = append(rows, lipgloss.NewStyle().PaddingLeft(2).Render(line))
	}

	if endIdx < len(entries) {
		rows = append(rows, mutedTextStyle.PaddingLeft(2).Render("▼ older runs below"))
	}

	maxTotal := bodyHeight - headerLines
	if maxTotal < 1 {
		maxTotal = 1
	}
	if len(rows) > maxTotal {
		rows = rows[:maxTotal]
	}

	content := lipgloss.JoinVertical(lipgloss.Left, rows...)
	return lipgloss.NewStyle().
		Width(availWidth).
		Height(bodyHeight).
		MaxHeight(bodyHeight).
		Render(lipgloss.JoinVertical(lipgloss.Top, header, content))
}
