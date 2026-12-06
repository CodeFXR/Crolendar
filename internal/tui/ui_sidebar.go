package tui

import (
	"fmt"
	"strings"

	"github.com/CodeFXR/Crolendar/internal/core"

	"github.com/charmbracelet/lipgloss"
)

func renderLogo(sbW int) string {
	text := "/// CROLENDAR ///"
	colors := []string{
		"#7D56F4", "#745AF2", "#6B5EF0", "#6262EE", "#5966EC",
		"#506AEA", "#476EE8", "#3E72E6", "#3576E4", "#2C7AE2",
	}
	var grad strings.Builder
	for i, c := range text {
		idx := i % len(colors)
		grad.WriteString(
			lipgloss.NewStyle().
				Foreground(lipgloss.Color(colors[idx])).
				Bold(true).
				Render(string(c)),
		)
	}
	return lipgloss.NewStyle().
		Width(sbW).
		Height(3).
		Align(lipgloss.Center, lipgloss.Center).
		Render(grad.String())
}

func renderSidebar(m Model, bodyHeight int) string {
	sbW := m.currentSidebarWidth()
	logo := renderLogo(sbW)
	compact := bodyHeight < 18

	sectionHeader := func(title string) string {
		return lipgloss.NewStyle().
			Width(sbW).
			Align(lipgloss.Center).
			Foreground(mutedGray).
			Bold(true).
			Render(title)
	}
	separator := lipgloss.NewStyle().
		Width(sbW).
		Align(lipgloss.Center).
		Foreground(borderGray).
		Render(strings.Repeat("─", sbW-6))

	type navItem struct {
		state sessionState
		name  string
		icon  string
		key   string
	}
	inboxName := "Inbox"
	if pending := m.pendingProposalCount(); pending > 0 {
		inboxName = fmt.Sprintf("Inbox(%d)", pending)
	}
	calendarItems := []navItem{
		{state: viewAgenda, name: "Agenda", icon: "≡", key: "1"},
		{state: viewMonth, name: "Month", icon: "◈", key: "2"},
		{state: viewWeek, name: "Week", icon: "▤", key: "3"},
		{state: viewDay, name: "Day", icon: "○", key: "4"},
	}
	manageItems := []navItem{
		{state: viewHosts, name: "Hosts", icon: "◎", key: "5"},
		{state: viewInbox, name: inboxName, icon: "□", key: "6"},
		{state: viewSettings, name: "Settings", icon: "◇", key: "7"},
	}

	nameColW := sbW - 11 // 2 pad + 2 prefix + 1 icon + 1 space + name + 1 space + 1 key + 3 margin
	if nameColW < 9 {
		nameColW = 9
	}
	renderNavBlock := func(items []navItem) string {
		var lines []string
		for _, item := range items {
			style := navItemStyle
			prefix := "  "
			if m.view.state == item.state {
				prefix = "• "
				if !m.view.focusGrid {
					style = selectedNavFocusStyle
				} else {
					style = selectedNavBlurStyle
				}
			}
			label := fmt.Sprintf("%s%s %-*s %s", prefix, item.icon, nameColW, item.name, mutedTextStyle.Render(item.key))
			lines = append(lines, style.Render(label))
		}
		return lipgloss.NewStyle().
			Width(sbW).
			PaddingLeft(2).
			Render(lipgloss.JoinVertical(lipgloss.Left, lines...))
	}

	calNav := renderNavBlock(calendarItems)
	manageNav := renderNavBlock(manageItems)

	var sections []string
	var usedLines int
	if compact {
		sections = []string{logo, sectionHeader("CALENDAR"), calNav, sectionHeader("MANAGE"), manageNav}
		usedLines = 3 + 1 + len(calendarItems) + 1 + len(manageItems) // 12 lines (fits 44x14)
	} else {
		sections = []string{
			logo,
			sectionHeader("CALENDAR"), separator, calNav,
			"",
			sectionHeader("MANAGE"), separator, manageNav,
		}
		usedLines = 3 + 2 + len(calendarItems) + 1 + 2 + len(manageItems) // 15 lines
	}

	// Render SOURCES / HOSTS section below MANAGE whenever vertical room allows.
	entries := m.sourceEntries()
	availSourceRows := bodyHeight - usedLines - 4 // blank + header + separator + "All" row
	if len(entries) > 0 && availSourceRows >= 1 {
		hasHost := false
		hasCluster := false
		for _, e := range entries {
			if e.Kind == core.SourceKindHost {
				hasHost = true
			} else if e.Kind == core.SourceKindCluster {
				hasCluster = true
			}
		}
		srcTitle := "SOURCES"
		switch {
		case hasHost && !hasCluster:
			srcTitle = "SOURCES / HOSTS"
		case hasCluster && !hasHost:
			srcTitle = "SOURCES / CLUSTERS"
		}
		srcHeader := lipgloss.NewStyle().
			Width(sbW).
			Align(lipgloss.Center).
			Foreground(mutedGray).
			Bold(true).
			Render(srcTitle)

		innerW := sbW - 3 // 2 left pad + 1 right margin
		renderSourceRow := func(active bool, indicator string, indStyle lipgloss.Style, label string, count int) string {
			countStr := fmt.Sprintf("%d", count)
			prefix := "  "
			nameStyle := navItemStyle
			if active {
				prefix = "• "
				nameStyle = selectedNavFocusStyle
			}
			// Layout: prefix(2) + indicator(1) + space(1) + name + space(1) + count
			fixedW := 2 + 1 + 1 + 1 + len(countStr)
			nameBudget := innerW - fixedW
			if nameBudget < 3 {
				nameBudget = 3
			}
			trimmedName := truncateWidth(label, nameBudget)
			pad := nameBudget - lipgloss.Width(trimmedName)
			if pad < 0 {
				pad = 0
			}
			return nameStyle.Render(prefix) +
				indStyle.Render(indicator) + " " +
				nameStyle.Render(trimmedName+strings.Repeat(" ", pad)) + " " +
				mutedTextStyle.Render(countStr)
		}

		allCount := 0
		for _, j := range m.app.Jobs {
			if !m.view.hideSystemDefaults || !isSystemDefaultJob(j) {
				allCount++
			}
		}
		srcLines := []string{
			renderSourceRow(m.view.sourceFilter == "", "◎", okTextStyle, "All", allCount),
		}

		showCount := len(entries)
		overflow := 0
		if showCount > availSourceRows {
			if availSourceRows > 1 {
				showCount = availSourceRows - 1
				overflow = len(entries) - showCount
			} else {
				showCount = 0
				overflow = len(entries)
			}
		}
		for i := 0; i < showCount; i++ {
			e := entries[i]
			ind := "●"
			indStyle := okTextStyle
			if e.HasErr {
				ind = "×"
				indStyle = errorTextStyle
			} else if e.HasWarn {
				ind = "!"
				indStyle = warnTextStyle
			}
			srcLines = append(srcLines, renderSourceRow(m.view.sourceFilter == e.Name, ind, indStyle, e.Display, e.Count))
		}
		if overflow > 0 {
			srcLines = append(srcLines, mutedTextStyle.Render(fmt.Sprintf("  +%d more", overflow)))
		} else if !hasHost && !hasCluster && len(entries)+1 <= availSourceRows {
			srcLines = append(srcLines, mutedTextStyle.Render("  5: + Add host"))
		}
		srcBlock := lipgloss.NewStyle().
			Width(sbW).
			PaddingLeft(2).
			Render(lipgloss.JoinVertical(lipgloss.Left, srcLines...))
		sections = append(sections, "", srcHeader, separator, srcBlock)
	}

	topSection := lipgloss.JoinVertical(lipgloss.Left, sections...)

	borderColor := borderGray
	if !m.view.focusGrid {
		borderColor = purple
	}

	return sidebarStyle.
		BorderForeground(borderColor).
		Width(sbW).
		Height(bodyHeight).
		MaxHeight(bodyHeight).
		Align(lipgloss.Left, lipgloss.Top).
		Render(topSection)
}
