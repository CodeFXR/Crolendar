package tui

import (
	"fmt"
	"strings"

	"github.com/CodeFXR/Crolendar/internal/core"

	"github.com/charmbracelet/lipgloss"
)

func renderLogo(sbW, height int) string {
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
		Height(height).
		Align(lipgloss.Center, lipgloss.Center).
		Render(grad.String())
}

func renderSidebar(m Model, bodyHeight int) string {
	sbW := m.currentSidebarWidth()
	compact := bodyHeight < 20
	logoH := 3
	if bodyHeight <= 14 {
		logoH = 1
	}
	logo := renderLogo(sbW, logoH)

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
		state      sessionState
		name       string
		icon       string
		key        string
		badgeStyle *lipgloss.Style
	}
	inboxName := "Inbox"
	if pending := m.pendingProposalCount(); pending > 0 {
		inboxName = fmt.Sprintf("Inbox(%d)", pending)
	}
	alertsName := "Alerts"
	var alertsBadgeStyle *lipgloss.Style
	if alertCnt, sev := m.activeAlertSummary(); alertCnt > 0 {
		alertsName = fmt.Sprintf("Alerts(%d)", alertCnt)
		st := warnTextStyle.Bold(true)
		if sev == alertError {
			st = errorTextStyle.Bold(true)
		} else if sev == alertInfo {
			st = lipgloss.NewStyle().Foreground(blue).Bold(true)
		}
		alertsBadgeStyle = &st
	}
	calendarItems := []navItem{
		{state: viewAgenda, name: "Agenda", icon: "≡", key: "1"},
		{state: viewMonth, name: "Month", icon: "◈", key: "2"},
		{state: viewWeek, name: "Week", icon: "▤", key: "3"},
		{state: viewDay, name: "Day", icon: "○", key: "4"},
		{state: viewHistory, name: "History", icon: "◷", key: "5"},
	}
	manageItems := []navItem{
		{state: viewHosts, name: "Hosts", icon: "◎", key: "6"},
		{state: viewInbox, name: inboxName, icon: "□", key: "7"},
		{state: viewAlerts, name: alertsName, icon: "!", key: "8", badgeStyle: alertsBadgeStyle},
		{state: viewSettings, name: "Settings", icon: "◇", key: "9"},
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
			} else if item.badgeStyle != nil {
				style = *item.badgeStyle
			}
			trimmed := truncateWidth(item.name, nameColW)
			pad := nameColW - lipgloss.Width(trimmed)
			if pad < 0 {
				pad = 0
			}
			label := fmt.Sprintf("%s%s %s%s %s", prefix, item.icon, trimmed, strings.Repeat(" ", pad), mutedTextStyle.Render(item.key))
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
		sections = []string{logo, sectionHeader("VIEWS"), calNav, sectionHeader("MANAGE"), manageNav}
		usedLines = logoH + 1 + len(calendarItems) + 1 + len(manageItems) // 12 lines at 44x14
	} else {
		sections = []string{
			logo,
			sectionHeader("VIEWS"), separator, calNav,
			"",
			sectionHeader("MANAGE"), separator, manageNav,
		}
		usedLines = logoH + 2 + len(calendarItems) + 1 + 2 + len(manageItems) // 17 lines
	}

	// Render separated SOURCES (scheduler types) and HOSTS (remote hosts/clusters)
	// sections below MANAGE whenever vertical room allows.
	schedEntries := m.schedulerEntries()
	remoteEntries := m.hostEntries()

	innerW := sbW - 3 // 2 left pad + 1 right margin
	renderFilterRow := func(active bool, indicator string, indStyle lipgloss.Style, label string, count int) string {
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

	renderEntryList := func(entries []sourceEntry, activeName string, allCount int, maxItemRows int, emptyHint string) []string {
		lines := []string{
			renderFilterRow(activeName == "", "◎", okTextStyle, "All", allCount),
		}
		showCount := len(entries)
		overflow := 0
		if showCount > maxItemRows {
			if maxItemRows > 1 {
				showCount = maxItemRows - 1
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
			lines = append(lines, renderFilterRow(activeName == e.Name, ind, indStyle, e.Display, e.Count))
		}
		if overflow > 0 {
			lines = append(lines, mutedTextStyle.Render(fmt.Sprintf("  +%d more", overflow)))
		} else if emptyHint != "" && len(entries)+1 <= maxItemRows {
			lines = append(lines, mutedTextStyle.Render(emptyHint))
		}
		return lines
	}

	// Reserve room for HOSTS section when remote hosts or clusters exist so both
	// SOURCES and HOSTS stay visible cleanly on standard terminals.
	hasRemotes := len(remoteEntries) > 0
	hostReserve := 0
	if hasRemotes {
		// blank + header + sep + "All" + at least 1 host row
		hostReserve = 5
		if len(remoteEntries) >= 2 && bodyHeight-usedLines >= 14 {
			hostReserve = 6
		}
	}

	availSourceRows := bodyHeight - usedLines - 4 - hostReserve // blank + header + sep + "All"
	if availSourceRows < 1 && hasRemotes {
		// If space is tight, let SOURCES show at least 1 row before reserving HOSTS.
		availSourceRows = bodyHeight - usedLines - 4
	}
	if len(schedEntries) > 0 && availSourceRows >= 1 {
		allSchedCount := 0
		for _, j := range m.app.Jobs {
			if m.view.hideSystemDefaults && isSystemDefaultJob(j) {
				continue
			}
			if m.view.hostFilter != "" && core.SanitizeText(j.Source) != m.view.hostFilter {
				continue
			}
			allSchedCount++
		}
		addHostHint := ""
		if !hasRemotes {
			addHostHint = "  6: + Add host"
		}
		srcLines := renderEntryList(schedEntries, m.view.sourceFilter, allSchedCount, availSourceRows, addHostHint)
		srcBlock := lipgloss.NewStyle().
			Width(sbW).
			PaddingLeft(2).
			Render(lipgloss.JoinVertical(lipgloss.Left, srcLines...))
		sections = append(sections, "", sectionHeader("SOURCES"), separator, srcBlock)
		usedLines += 3 + len(srcLines)
	}

	availHostRows := bodyHeight - usedLines - 4 // blank + header + sep + "All"
	if hasRemotes && availHostRows >= 1 {
		hasHost := false
		hasCluster := false
		for _, e := range remoteEntries {
			if e.Kind == core.SourceKindHost {
				hasHost = true
			} else if e.Kind == core.SourceKindCluster {
				hasCluster = true
			}
		}
		hostTitle := "HOSTS"
		switch {
		case hasCluster && !hasHost:
			hostTitle = "CLUSTERS"
		case hasHost && hasCluster:
			hostTitle = "HOSTS / CLUSTERS"
		}
		allHostCount := 0
		for _, j := range m.app.Jobs {
			if m.view.hideSystemDefaults && isSystemDefaultJob(j) {
				continue
			}
			if m.view.sourceFilter != "" && jobSchedulerSource(j) != m.view.sourceFilter {
				continue
			}
			allHostCount++
		}
		hostLines := renderEntryList(remoteEntries, m.view.hostFilter, allHostCount, availHostRows, "")
		hostBlock := lipgloss.NewStyle().
			Width(sbW).
			PaddingLeft(2).
			Render(lipgloss.JoinVertical(lipgloss.Left, hostLines...))
		sections = append(sections, "", sectionHeader(hostTitle), separator, hostBlock)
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
