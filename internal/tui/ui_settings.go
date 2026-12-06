package tui

import (
	"fmt"

	"github.com/CodeFXR/Crolendar/internal/core"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func renderSettingsView(m Model, availWidth, bodyHeight int) string {
	header := viewTitleStyle.
		Width(availWidth).
		PaddingTop(1).
		PaddingBottom(1).
		Render("Settings: Job Display Configuration")
	headerLines := lipgloss.Height(header)

	if len(m.app.Jobs) == 0 {
		emptyLines := []string{}
		if m.view.loading {
			emptyLines = append(emptyLines,
				lipgloss.NewStyle().Foreground(softWhite).Bold(true).Render("Loading scheduled jobs..."),
			)
		} else {
			emptyLines = append(emptyLines,
				lipgloss.NewStyle().Foreground(softWhite).Bold(true).Render("No jobs loaded."),
				"",
			)
			hasErrOrWarn := false
			for _, st := range m.app.ProviderStatuses {
				if st.Err != nil {
					hasErrOrWarn = true
					msg := fmt.Sprintf("%s: %s", st.Name, core.SanitizeText(st.Err.Error()))
					emptyLines = append(emptyLines, errorTextStyle.Render(truncateWidth(msg, availWidth-6)))
				} else if len(st.Warnings) > 0 {
					hasErrOrWarn = true
					msg := fmt.Sprintf("%s: %d warning(s) (%s)", st.Name, len(st.Warnings), core.SanitizeText(st.Warnings[0]))
					emptyLines = append(emptyLines, warnTextStyle.Render(truncateWidth(msg, availWidth-6)))
				}
			}
			if m.app.ConfigErr != "" {
				hasErrOrWarn = true
				msg := fmt.Sprintf("config: %s", core.SanitizeText(m.app.ConfigErr))
				emptyLines = append(emptyLines, errorTextStyle.Render(truncateWidth(msg, availWidth-6)))
			} else if len(m.app.ConfigWarnings) > 0 {
				hasErrOrWarn = true
				msg := fmt.Sprintf("config: %d warning(s) (%s)", len(m.app.ConfigWarnings), core.SanitizeText(m.app.ConfigWarnings[0]))
				emptyLines = append(emptyLines, warnTextStyle.Render(truncateWidth(msg, availWidth-6)))
			}
			if !hasErrOrWarn {
				emptyLines = append(emptyLines,
					mutedTextStyle.Render(truncateWidth("No scheduled entries were returned by active providers.", availWidth-6)),
				)
			}
			emptyLines = append(emptyLines,
				mutedTextStyle.Render(truncateWidth("Tip: press r to reload, pass --crontab <file>, or use --demo.", availWidth-6)),
			)
		}
		emptyBox := lipgloss.NewStyle().
			Width(availWidth).
			Padding(1, 3).
			Render(lipgloss.JoinVertical(lipgloss.Left, emptyLines...))
		return lipgloss.NewStyle().
			Width(availWidth).
			Height(bodyHeight).
			MaxHeight(bodyHeight).
			Render(lipgloss.JoinVertical(lipgloss.Top, header, emptyBox))
	}

	cursor := core.ClampInt(m.view.settingsCursor, 0, len(m.app.Jobs)-1)

	maxLineWidth := availWidth - 4
	if maxLineWidth < 12 {
		maxLineWidth = 12
	}

	var statusBanner string
	for _, st := range m.app.ProviderStatuses {
		if st.Err != nil {
			msg := fmt.Sprintf("%s error: %s", st.Name, core.SanitizeText(st.Err.Error()))
			statusBanner = errorTextStyle.PaddingLeft(2).Render(truncateWidth(msg, maxLineWidth))
			break
		}
	}
	if statusBanner == "" && m.app.ConfigErr != "" {
		msg := fmt.Sprintf("config error: %s", core.SanitizeText(m.app.ConfigErr))
		statusBanner = errorTextStyle.PaddingLeft(2).Render(truncateWidth(msg, maxLineWidth))
	}
	if statusBanner == "" {
		for _, st := range m.app.ProviderStatuses {
			if len(st.Warnings) > 0 {
				msg := fmt.Sprintf("%s: %d warning(s) (%s)", st.Name, len(st.Warnings), core.SanitizeText(st.Warnings[0]))
				statusBanner = warnTextStyle.PaddingLeft(2).Render(truncateWidth(msg, maxLineWidth))
				break
			}
		}
	}
	if statusBanner == "" && len(m.app.ConfigWarnings) > 0 {
		msg := fmt.Sprintf("config: %d warning(s) (%s)", len(m.app.ConfigWarnings), core.SanitizeText(m.app.ConfigWarnings[0]))
		statusBanner = warnTextStyle.PaddingLeft(2).Render(truncateWidth(msg, maxLineWidth))
	}

	renderJobRow := func(i int, isSelected bool) []string {
		job := m.app.EffectiveJob(m.app.Jobs[i])
		alias := job.DisplayName()
		colorHex := job.DisplayColor()
		sched := job.DisplaySchedule()

		style := lipgloss.NewStyle().PaddingLeft(2).Foreground(softWhite)
		prefix := "  "
		if isSelected {
			style = style.Bold(true).Foreground(purple)
			prefix = "> "
		}

		sourceTag := ""
		if src := job.DisplaySource(); src != "" {
			sourceTag = fmt.Sprintf("[%s] ", src)
		}
		customBadge := ""
		if raw := m.app.Jobs[i]; raw.HasStableKey() {
			if _, hasOv := m.app.Overrides[raw.Key()]; hasOv {
				customBadge = " *"
			}
		}
		headerLine := truncateWidth(fmt.Sprintf("%s%s%s (%s)", sourceTag, alias, customBadge, sched), maxLineWidth-2)
		itemLines := []string{style.Render(prefix + headerLine)}

		if isSelected {
			detailStyle := lipgloss.NewStyle().PaddingLeft(6).Foreground(mutedGray)

			aliasVal := truncateWidth(alias, maxLineWidth-13)
			if m.view.settingsState == 1 {
				aliasVal = m.view.input.View()
			} else if m.view.settingsState == 2 {
				if m.view.settingsDraftAlias != "" {
					aliasVal = truncateWidth(m.view.settingsDraftAlias, maxLineWidth-13)
				} else {
					fallbackTitle := core.SanitizeText(m.app.Jobs[i].Title)
					if fallbackTitle == "" {
						fallbackTitle = "Untitled Job"
					}
					aliasVal = truncateWidth(fallbackTitle+" (default)", maxLineWidth-13)
				}
			}
			itemLines = append(itemLines, detailStyle.Render(ansi.Truncate(fmt.Sprintf("Alias: %s", aliasVal), maxLineWidth-6, "")))

			swatch := lipgloss.NewStyle().Foreground(lipgloss.Color(colorHex)).Render("■")
			colorRow := fmt.Sprintf("Color: %s %s", colorHex, swatch)
			if m.view.settingsState == 2 {
				colorRow = fmt.Sprintf("Color: %s", m.view.input.View())
			}
			itemLines = append(itemLines, detailStyle.Render(ansi.Truncate(colorRow, maxLineWidth-6, "")))

			if m.view.settingsError != "" {
				itemLines = append(itemLines, errorTextStyle.PaddingLeft(6).Render(truncateWidth(m.view.settingsError, maxLineWidth-6)))
			} else if m.view.settingsNotice != "" {
				itemLines = append(itemLines, okTextStyle.PaddingLeft(6).Render(truncateWidth(m.view.settingsNotice, maxLineWidth-6)))
			}
			itemLines = append(itemLines, "")
		}
		return itemLines
	}

	sysDefaultsLabel := "System defaults: shown"
	sysDefaultsStyle := mutedTextStyle
	if m.view.hideSystemDefaults {
		sysDefaultsLabel = "System defaults: hidden"
		sysDefaultsStyle = warnTextStyle
	}
	sysDefaultsLine := sysDefaultsStyle.PaddingLeft(2).Render(truncateWidth(sysDefaultsLabel, maxLineWidth))

	availLines := bodyHeight - headerLines - 1 // reserve 1 row for sysDefaultsLine
	if statusBanner != "" && availLines > 1 {
		availLines--
	}
	if availLines < 1 {
		availLines = 1
	}

	selectedLines := renderJobRow(cursor, true)
	startIdx := cursor
	endIdx := cursor + 1
	used := len(selectedLines)
	markerLines := func(s, e int) int {
		n := 0
		if s > 0 {
			n++
		}
		if e < len(m.app.Jobs) {
			n++
		}
		return n
	}
	for startIdx > 0 {
		nextUsed := used + 1
		if nextUsed+markerLines(startIdx-1, endIdx) > availLines {
			break
		}
		startIdx--
		used = nextUsed
	}
	for endIdx < len(m.app.Jobs) {
		nextUsed := used + 1
		if nextUsed+markerLines(startIdx, endIdx+1) > availLines {
			break
		}
		used = nextUsed
		endIdx++
	}

	var visible []string
	visible = append(visible, sysDefaultsLine)
	if statusBanner != "" {
		visible = append(visible, statusBanner)
	}
	if startIdx > 0 {
		visible = append(visible, mutedTextStyle.PaddingLeft(2).Render("▲ more jobs above"))
	}
	for i := startIdx; i < endIdx; i++ {
		if i == cursor {
			visible = append(visible, selectedLines...)
		} else {
			visible = append(visible, renderJobRow(i, false)...)
		}
	}
	if endIdx < len(m.app.Jobs) {
		visible = append(visible, mutedTextStyle.PaddingLeft(2).Render("▼ more jobs below"))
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
