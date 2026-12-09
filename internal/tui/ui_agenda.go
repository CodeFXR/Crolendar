package tui

import (
	"fmt"
	"strings"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func renderAgendaView(m Model, availWidth, bodyHeight int) string {
	now := time.Now()
	loc := m.view.cursor.Location()
	if loc == nil {
		loc = time.Local
	}
	first := time.Date(m.view.cursor.Year(), m.view.cursor.Month(), 1, 0, 0, 0, 0, loc)
	startDate := first.AddDate(0, 0, -int(first.Weekday()))
	visible := m.visibleJobs()
	dayGrid, dayFailures := m.cachedAgendaIndex(startDate, 42)

	cellWidth := availWidth / 7
	if cellWidth < 3 {
		cellWidth = 3
	}

	compactGrid := bodyHeight < 24
	showDotsRow := bodyHeight >= 20

	titlePaddingTop := 1
	titlePaddingBottom := 1
	if compactGrid {
		titlePaddingTop = 0
		titlePaddingBottom = 0
	}

	title := viewTitleStyle.
		Width(availWidth).
		PaddingTop(titlePaddingTop).
		PaddingBottom(titlePaddingBottom).
		Render(truncateWidth(m.view.cursor.Format("January 2006")+m.formatFilterSuffix(), availWidth))

	headerStyle := lipgloss.NewStyle().
		Width(cellWidth).
		Align(lipgloss.Center).
		Foreground(purple).
		Bold(true)
	days := []string{"S", "M", "T", "W", "T", "F", "S"}
	headerRow := make([]string, 0, 7)
	for _, d := range days {
		// Pad weekday labels to the same right-aligned 2-char width as "%2d" day
		// numbers (or 3 chars in compact marker mode) so M aligns with 1 and the 0 in 10.
		lbl := fmt.Sprintf("%2s", d)
		if !showDotsRow {
			lbl = fmt.Sprintf("%2s ", d)
		}
		headerRow = append(headerRow, headerStyle.Render(lbl))
	}
	gridHeaderPad := 1
	if compactGrid {
		gridHeaderPad = 0
	}
	gridHeader := lipgloss.NewStyle().
		PaddingBottom(gridHeaderPad).
		Render(lipgloss.JoinHorizontal(lipgloss.Top, headerRow...))

	var rows []string
	var currentRow []string
	var selectedJobs []core.JobSpec
	foundSelected := false
	for i := 0; i < 42; i++ {
		curr := startDate.AddDate(0, 0, i)
		style := lipgloss.NewStyle().Width(cellWidth).Align(lipgloss.Center)

		if curr.Month() != m.view.cursor.Month() {
			style = style.Foreground(mutedGray)
		} else {
			style = style.Foreground(softWhite)
		}
		if core.SameDay(curr, now) {
			style = style.Foreground(purple).Bold(true)
		}
		if core.SameDay(curr, m.view.cursor) {
			style = style.Background(blue).Foreground(white).Bold(true)
		}

		dayJobs := dayGrid[i]
		hasFail := dayFailures[i] > 0
		if core.SameDay(curr, m.view.cursor) {
			selectedJobs = dayJobs
			foundSelected = true
		}
		dayStr := fmt.Sprintf("%2d", curr.Day())
		if !showDotsRow {
			if hasFail {
				dayStr = fmt.Sprintf("%2d!", curr.Day())
				if !core.SameDay(curr, m.view.cursor) {
					style = style.Foreground(errorRed).Bold(true)
				}
			} else if len(dayJobs) > 0 {
				dayStr = fmt.Sprintf("%2d*", curr.Day())
			} else {
				dayStr = fmt.Sprintf("%2d ", curr.Day())
			}
		}
		cell := style.Render(dayStr)

		if showDotsRow {
			dotLine := " "
			dotColor := mutedGray
			if hasFail {
				dotLine = "!"
				dotColor = errorRed
			} else if len(dayJobs) > 0 {
				firstJob := m.app.EffectiveJob(dayJobs[0])
				dotColor = jobLipglossColor(firstJob)
				dots := len(dayJobs)
				if dots > 3 {
					dots = 3
				}
				dotLine = strings.Repeat("•", dots)
			}
			dot := lipgloss.NewStyle().
				Width(cellWidth).
				Align(lipgloss.Center).
				Foreground(dotColor).
				Render(dotLine)
			cell = lipgloss.JoinVertical(lipgloss.Center, cell, dot)
		}

		currentRow = append(currentRow, cell)
		if len(currentRow) == 7 {
			rows = append(rows, lipgloss.JoinHorizontal(lipgloss.Top, currentRow...))
			currentRow = nil
		}
	}

	topContent := lipgloss.JoinVertical(
		lipgloss.Center,
		title,
		gridHeader,
		lipgloss.JoinVertical(lipgloss.Left, rows...),
	)
	topLines := lipgloss.Height(topContent)

	divWidth := availWidth - 4
	if divWidth < 1 {
		divWidth = 1
	}
	divider := lipgloss.NewStyle().
		Width(availWidth).
		Align(lipgloss.Center).
		Foreground(borderGray).
		Render(strings.Repeat("─", divWidth))

	bottomHeight := bodyHeight - topLines - 1
	if bottomHeight < 1 {
		bottomHeight = 1
	}

	if !foundSelected {
		selectedJobs = core.JobsForDay(visible, m.view.cursor)
	}
	dayHeading := fmt.Sprintf("%s  (%s)", m.view.cursor.Format("Monday, Jan 02"), core.FormatDayCountLabel(len(selectedJobs)))
	dayHeader := lipgloss.NewStyle().
		Width(availWidth).
		Align(lipgloss.Center).
		Foreground(blue).
		Bold(true).
		Render(truncateWidth(dayHeading, availWidth-2))

	maxEventLines := bottomHeight - 2
	if maxEventLines < 1 {
		maxEventLines = 1
	}

	var suspendedNames []string
	for _, j := range visible {
		if j.Suspended {
			eff := m.app.EffectiveJob(j)
			suspendedNames = append(suspendedNames, eff.DisplayName())
		}
	}

	maxLineWidth := availWidth - 4
	if maxLineWidth < 8 {
		maxLineWidth = 8
	}

	formatSuspendedLine := func() string {
		full := fmt.Sprintf("Suspended (%d): %s (no upcoming runs)", len(suspendedNames), strings.Join(suspendedNames, ", "))
		if ansi.StringWidth(full) <= maxLineWidth {
			return full
		}
		return truncateWidth(fmt.Sprintf("Suspended (%d) - press 8 for Alerts", len(suspendedNames)), maxLineWidth)
	}

	var jobBlock string
	if len(selectedJobs) == 0 {
		if len(suspendedNames) > 0 && maxEventLines >= 2 {
			jobBlock = lipgloss.JoinVertical(
				lipgloss.Left,
				mutedTextStyle.Render("No scheduled events"),
				warnTextStyle.Render(formatSuspendedLine()),
			)
		} else {
			jobBlock = mutedTextStyle.Render("No scheduled events")
		}
	} else {
		var lines []string
		effMaxEvents := maxEventLines
		showSuspLine := len(suspendedNames) > 0 && maxEventLines >= 3
		if showSuspLine {
			effMaxEvents = maxEventLines - 1
		}
		limit := len(selectedJobs)
		overflow := 0
		inlineSuffix := ""
		if limit > effMaxEvents {
			if effMaxEvents > 1 {
				limit = effMaxEvents - 1
				overflow = len(selectedJobs) - limit
			} else {
				limit = 1
				inlineSuffix = fmt.Sprintf(" (+%d more)", len(selectedJobs)-1)
			}
		}
		for i := 0; i < limit; i++ {
			j := m.app.EffectiveJob(selectedJobs[i])
			swatch := lipgloss.NewStyle().Foreground(jobLipglossColor(j)).Render("■")
			meta := j.DisplaySchedule()
			if src := j.DisplaySource(); src != "" {
				meta = fmt.Sprintf("[%s] %s", src, meta)
			}
			if j.HasDeadlineAffectedOccurrenceOnDay(m.view.cursor, time.Now()) {
				meta = meta + " [sched:deadline]"
			} else if j.IsDeadlineConstrained() {
				meta = meta + " [sched]"
			}
			if runBadge := formatCompactRunBadge(j, m.view.cursor); runBadge != "" {
				meta = meta + "  " + runBadge
			}
			availText := maxLineWidth - 2
			if inlineSuffix != "" {
				suffix := inlineSuffix
				if len(suffix) >= availText-2 {
					suffix = fmt.Sprintf(" (+%d)", len(selectedJobs)-1)
				}
				if availText > len(suffix)+2 {
					text := truncateWidth(fmt.Sprintf("%s  %s", j.DisplayName(), meta), availText-len(suffix)) + suffix
					lines = append(lines, swatch+" "+lipgloss.NewStyle().Foreground(softWhite).Render(text))
				} else {
					lines = append(lines, swatch+" "+lipgloss.NewStyle().Foreground(softWhite).Render(truncateWidth(strings.TrimSpace(suffix), availText)))
				}
			} else {
				text := truncateWidth(fmt.Sprintf("%s  %s", j.DisplayName(), meta), availText)
				lines = append(lines, swatch+" "+lipgloss.NewStyle().Foreground(softWhite).Render(text))
			}
		}
		if overflow > 0 {
			lines = append(lines, mutedTextStyle.Render(truncateWidth(fmt.Sprintf("+%d more", overflow), maxLineWidth)))
		}
		if showSuspLine {
			lines = append(lines, warnTextStyle.Render(formatSuspendedLine()))
		}
		jobBlock = lipgloss.JoinVertical(lipgloss.Left, lines...)
	}

	bottomContent := lipgloss.JoinVertical(lipgloss.Center, dayHeader, "", jobBlock)
	bottomPanel := lipgloss.NewStyle().
		Width(availWidth).
		Height(bottomHeight).
		MaxHeight(bottomHeight).
		Align(lipgloss.Center, lipgloss.Top).
		Render(bottomContent)

	return lipgloss.NewStyle().
		Width(availWidth).
		Height(bodyHeight).
		MaxHeight(bodyHeight).
		Render(lipgloss.JoinVertical(lipgloss.Left, topContent, divider, bottomPanel))
}
