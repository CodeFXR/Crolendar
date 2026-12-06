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

	viewsHeader := lipgloss.NewStyle().
		Width(sbW).
		Align(lipgloss.Center).
		Foreground(mutedGray).
		Bold(true).
		Render("VIEWS")
	separator := lipgloss.NewStyle().
		Width(sbW).
		Align(lipgloss.Center).
		Foreground(borderGray).
		Render(strings.Repeat("─", sbW-6))

	type navItem struct {
		name string
		icon string
		key  string
	}
	inboxName := "Inbox"
	if pending := m.pendingProposalCount(); pending > 0 {
		inboxName = fmt.Sprintf("Inbox(%d)", pending)
	}
	items := []navItem{
		{name: "Agenda", icon: "≡", key: "1"},
		{name: "Month", icon: "◈", key: "2"},
		{name: "Week", icon: "▤", key: "3"},
		{name: "Day", icon: "○", key: "4"},
		{name: "Hosts", icon: "◎", key: "5"},
		{name: inboxName, icon: "□", key: "6"},
		{name: "Settings", icon: "◇", key: "7"},
	}

	nameColW := sbW - 11 // 2 pad + 2 prefix + 1 icon + 1 space + name + 1 space + 1 key + 3 margin
	if nameColW < 9 {
		nameColW = 9
	}
	var lines []string
	for i, item := range items {
		style := navItemStyle
		prefix := "  "
		if int(m.view.state) == i {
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

	navBlock := lipgloss.JoinVertical(lipgloss.Left, lines...)
	centeredNav := lipgloss.NewStyle().
		Width(sbW).
		PaddingLeft(2).
		Render(navBlock)

	sections := []string{logo, viewsHeader, separator, "", centeredNav}

	// Render SOURCES / HOSTS section below VIEWS whenever vertical room allows.
	usedLines := 3 + 1 + 1 + 1 + len(items) // 13 lines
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

		srcLines := []string{
			renderSourceRow(m.view.sourceFilter == "", "◎", okTextStyle, "All", len(m.app.Jobs)),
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
