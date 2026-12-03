package tui

import (
	"fmt"
	"strings"

	"github.com/CodeFXR/Crolendar/internal/core"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

type hostRow struct {
	Target    string
	Label     string
	Ephemeral bool
	HasStatus bool
	Status    core.ProviderStatus
	JobCount  int
	LastTest  *core.SSHTestResult
}

func (m Model) hostRows() []hostRow {
	statusBySource := make(map[string]core.ProviderStatus, len(m.app.ProviderStatuses))
	for _, st := range m.app.ProviderStatuses {
		statusBySource[st.Name] = st
	}
	countBySource := make(map[string]int)
	for _, j := range m.app.Jobs {
		countBySource[j.Source]++
	}

	seen := make(map[string]struct{})
	rows := make([]hostRow, 0, len(m.app.ConfigHosts)+len(m.app.EphemeralSSHHosts))
	appendRow := func(target, label string, ephemeral bool) {
		if _, dup := seen[target]; dup {
			return
		}
		seen[target] = struct{}{}
		src := "ssh:" + target
		st, hasSt := statusBySource[src]
		var lt *core.SSHTestResult
		if m.view.hostLastResults != nil {
			if r, ok := m.view.hostLastResults[target]; ok {
				copyR := r
				lt = &copyR
			}
		}
		rows = append(rows, hostRow{
			Target:    target,
			Label:     label,
			Ephemeral: ephemeral,
			HasStatus: hasSt,
			Status:    st,
			JobCount:  countBySource[src],
			LastTest:  lt,
		})
	}

	for _, hc := range m.app.ConfigHosts {
		appendRow(hc.Target, hc.Label, false)
	}
	for _, eh := range m.app.EphemeralSSHHosts {
		appendRow(eh, "", true)
	}
	return rows
}

func formatHostStatusSummary(r hostRow) (string, lipgloss.Style, string) {
	if r.LastTest != nil {
		if r.LastTest.Kind == core.SSHTestOK {
			return "●", okTextStyle, r.LastTest.Summary
		}
		return "×", errorTextStyle, r.LastTest.Summary
	}
	if r.HasStatus {
		if r.Status.Err != nil {
			kind := core.ClassifySSHErrorKind(r.Status.Err)
			return "×", errorTextStyle, fmt.Sprintf("%s: %s", kind, core.SanitizeText(r.Status.Err.Error()))
		}
		if len(r.Status.Warnings) > 0 {
			return "!", warnTextStyle, fmt.Sprintf("ok (%d jobs, %d warning(s))", r.JobCount, len(r.Status.Warnings))
		}
		if r.JobCount == 1 {
			return "●", okTextStyle, "ok (1 job)"
		}
		return "●", okTextStyle, fmt.Sprintf("ok (%d jobs)", r.JobCount)
	}
	return "○", mutedTextStyle, "pending load"
}

func renderHostsView(m Model, availWidth, bodyHeight int) string {
	compact := bodyHeight < 18
	headerPad := 1
	if compact {
		headerPad = 0
	}
	header := viewTitleStyle.
		Width(availWidth).
		PaddingTop(headerPad).
		PaddingBottom(headerPad).
		Render(truncateWidth("Sources & Remote SSH Hosts", availWidth))
	headerLines := lipgloss.Height(header)

	maxLineWidth := availWidth - 4
	if maxLineWidth < 12 {
		maxLineWidth = 12
	}

	var topBlocks []string
	topBlocks = append(topBlocks, header)

	if !compact || m.view.hostsState == 0 {
		// Local sources summary bar
		localParts := []string{}
		for _, e := range m.sourceEntries() {
			if !e.IsRemote {
				localParts = append(localParts, fmt.Sprintf("%s (%d)", e.Display, e.Count))
			}
		}
		localSummary := "Local: none"
		if len(localParts) > 0 {
			localSummary = "Local: " + strings.Join(localParts, "  ·  ")
		}
		topBlocks = append(topBlocks,
			mutedTextStyle.PaddingLeft(2).Render(truncateWidth(localSummary, maxLineWidth)),
		)
		if !compact {
			histLine := "History: " + formatHistorySummaryLine(m.app.LocalHistory)
			topBlocks = append(topBlocks,
				mutedTextStyle.PaddingLeft(2).Render(truncateWidth(histLine, maxLineWidth)),
			)
		}
	}

	if m.app.ConfigErr != "" {
		msg := fmt.Sprintf("config error: %s", core.SanitizeText(m.app.ConfigErr))
		topBlocks = append(topBlocks, errorTextStyle.PaddingLeft(2).Render(truncateWidth(msg, maxLineWidth)))
	} else if len(m.app.ConfigWarnings) > 0 && (!compact || m.view.hostsState == 0) {
		msg := fmt.Sprintf("config: %d warning(s) (%s)", len(m.app.ConfigWarnings), core.SanitizeText(m.app.ConfigWarnings[0]))
		topBlocks = append(topBlocks, warnTextStyle.PaddingLeft(2).Render(truncateWidth(msg, maxLineWidth)))
	}

	if m.view.hostsError != "" {
		topBlocks = append(topBlocks, errorTextStyle.PaddingLeft(2).Render(truncateWidth(m.view.hostsError, maxLineWidth)))
	} else if m.view.hostsNotice != "" {
		topBlocks = append(topBlocks, okTextStyle.PaddingLeft(2).Render(truncateWidth(m.view.hostsNotice, maxLineWidth)))
	}

	// Add-host wizard panel (steps 1..3)
	if m.view.hostsState >= 1 && m.view.hostsState <= 3 {
		cardW := availWidth - 4
		if compact {
			cardW = availWidth - 2
		}
		if cardW > 72 {
			cardW = 72
		}
		if cardW < 20 {
			cardW = availWidth
		}
		innerW := cardW - 4
		if innerW < 10 {
			innerW = 10
		}

		var formLines []string
		if compact {
			formLines = append(formLines,
				lipgloss.NewStyle().Foreground(purple).Bold(true).Render(truncateWidth("Add SSH Host", innerW)),
			)
		} else {
			formLines = append(formLines,
				lipgloss.NewStyle().Foreground(purple).Bold(true).Render(truncateWidth("Add SSH Host (alias or user@host)", innerW)),
				mutedTextStyle.Render(truncateWidth("Uses ~/.ssh/config & ssh-agent (no credentials stored).", innerW)),
				"",
			)
		}
		if m.view.hostsState == 1 {
			formLines = append(formLines,
				ansi.Truncate("Target: "+m.view.input.View(), innerW, ""),
			)
			if !compact {
				formLines = append(formLines, "")
			}
			formLines = append(formLines,
				mutedTextStyle.Render(truncateWidth("[Enter] Next  [Esc] Cancel", innerW)),
			)
		} else if m.view.hostsState == 2 {
			formLines = append(formLines,
				lipgloss.NewStyle().Foreground(softWhite).Render(truncateWidth("Target: "+m.view.hostsDraftTarget, innerW)),
				ansi.Truncate("Label:  "+m.view.input.View(), innerW, ""),
			)
			if !compact {
				formLines = append(formLines, "")
			}
			formLines = append(formLines,
				mutedTextStyle.Render(truncateWidth("[Enter] Test  [Esc] Cancel", innerW)),
			)
		} else {
			labelDisp := m.view.hostsDraftLabel
			if labelDisp == "" {
				labelDisp = m.view.hostsDraftTarget + " (default)"
			}
			formLines = append(formLines,
				lipgloss.NewStyle().Foreground(softWhite).Render(truncateWidth("Target: "+m.view.hostsDraftTarget, innerW)),
			)
			if !compact {
				formLines = append(formLines,
					lipgloss.NewStyle().Foreground(softWhite).Render(truncateWidth("Label:  "+labelDisp, innerW)),
					"",
				)
			}
			if m.view.hostsTesting {
				formLines = append(formLines, warnTextStyle.Render(truncateWidth("Status: testing SSH...", innerW)))
			} else if m.view.hostsTestResult != nil {
				res := m.view.hostsTestResult
				stStyle := errorTextStyle
				if res.Kind == core.SSHTestOK {
					stStyle = okTextStyle
				}
				formLines = append(formLines, stStyle.Render(truncateWidth("Status: "+res.Summary, innerW)))
				if !compact && res.Kind != core.SSHTestOK {
					formLines = append(formLines, mutedTextStyle.Render(truncateWidth("You can still save this host now and troubleshoot later.", innerW)))
				}
			}
			if !compact {
				formLines = append(formLines, "")
			}
			formLines = append(formLines,
				mutedTextStyle.Render(truncateWidth("[Enter] Save  [t] Retry  [Esc] Cancel", innerW)),
			)
		}

		card := lipgloss.NewStyle().
			Width(cardW-2).
			Border(lipgloss.NormalBorder()).
			BorderForeground(purple).
			Padding(0, 1).
			Render(lipgloss.JoinVertical(lipgloss.Left, formLines...))

		if compact {
			topBlocks = append(topBlocks, lipgloss.NewStyle().PaddingLeft(1).Render(card))
		} else {
			topBlocks = append(topBlocks, "", lipgloss.NewStyle().PaddingLeft(2).Render(card))
		}
		return lipgloss.NewStyle().
			Width(availWidth).
			Height(bodyHeight).
			MaxHeight(bodyHeight).
			Render(lipgloss.JoinVertical(lipgloss.Left, topBlocks...))
	}

	rows := m.hostRows()
	if len(rows) == 0 {
		emptyLines := []string{
			lipgloss.NewStyle().Foreground(softWhite).Bold(true).Render("No remote SSH hosts configured."),
			"",
			mutedTextStyle.Render(truncateWidth("Add any ~/.ssh/config alias or user@host running crolendar.", maxLineWidth-4)),
			mutedTextStyle.Render(truncateWidth("Hosts persist in XDG config.json (no keys or passwords stored).", maxLineWidth-4)),
			"",
			lipgloss.NewStyle().Foreground(purple).Bold(true).Render("[a] Add SSH host   [r] Reload"),
		}
		emptyBox := lipgloss.NewStyle().
			Width(availWidth).
			Padding(1, 3).
			Render(lipgloss.JoinVertical(lipgloss.Left, emptyLines...))
		topBlocks = append(topBlocks, emptyBox)
		return lipgloss.NewStyle().
			Width(availWidth).
			Height(bodyHeight).
			MaxHeight(bodyHeight).
			Render(lipgloss.JoinVertical(lipgloss.Left, topBlocks...))
	}

	cursor := core.ClampInt(m.view.hostsCursor, 0, len(rows)-1)
	topHeader := lipgloss.JoinVertical(lipgloss.Left, topBlocks...)
	availLines := bodyHeight - lipgloss.Height(topHeader) - 2 // gap + footer hint
	if availLines < 3 {
		availLines = 3
	}
	_ = headerLines

	renderRow := func(i int, selected bool) []string {
		r := rows[i]
		ind, indStyle, statusTxt := formatHostStatusSummary(r)
		name := r.Target
		if r.Label != "" && r.Label != r.Target {
			name = fmt.Sprintf("%s (%s)", r.Label, r.Target)
		}
		if r.Ephemeral {
			name += " [flag]"
		}

		prefix := "  "
		nameStyle := lipgloss.NewStyle().Foreground(softWhite)
		if selected {
			prefix = "> "
			nameStyle = lipgloss.NewStyle().Foreground(purple).Bold(true)
		}

		line1 := lipgloss.NewStyle().PaddingLeft(2).Render(
			nameStyle.Render(prefix) + indStyle.Render(ind) + " " + nameStyle.Render(truncateWidth(name, maxLineWidth-5)),
		)
		out := []string{line1}
		if selected {
			detailStyle := lipgloss.NewStyle().PaddingLeft(6).Foreground(mutedGray)
			if m.view.hostsState == 4 {
				out = append(out, detailStyle.Render(ansi.Truncate("Label: "+m.view.input.View(), maxLineWidth-6, "")))
				out = append(out, lipgloss.NewStyle().PaddingLeft(6).Foreground(blue).Render(truncateWidth("[Enter] Save label  [Esc] Cancel", maxLineWidth-6)))
			} else {
				if m.view.hostsTesting && m.view.hostsDraftTarget == r.Target {
					out = append(out, warnTextStyle.PaddingLeft(6).Render(truncateWidth("Status: testing connection...", maxLineWidth-6)))
				} else {
					out = append(out, indStyle.PaddingLeft(6).Render(truncateWidth("Status: "+statusTxt, maxLineWidth-6)))
				}
				hint := "[a] Add  [e/Enter] Relabel  [t] Test  [d] Remove"
				if r.Ephemeral {
					hint = "[a] Add to config  [t] Test  (ephemeral --ssh flag host)"
				}
				out = append(out, lipgloss.NewStyle().PaddingLeft(6).Foreground(blue).Render(truncateWidth(hint, maxLineWidth-6)))
			}
		}
		return out
	}

	selectedLines := renderRow(cursor, true)
	usedLines := len(selectedLines)
	start, end := cursor, cursor
	for {
		expanded := false
		if end+1 < len(rows) {
			nextLines := renderRow(end+1, false)
			if usedLines+len(nextLines) <= availLines {
				end++
				usedLines += len(nextLines)
				expanded = true
			}
		}
		if start-1 >= 0 {
			prevLines := renderRow(start-1, false)
			if usedLines+len(prevLines) <= availLines {
				start--
				usedLines += len(prevLines)
				expanded = true
			}
		}
		if !expanded {
			break
		}
	}

	var listLines []string
	if start > 0 {
		listLines = append(listLines, mutedTextStyle.PaddingLeft(2).Render(fmt.Sprintf("... %d above ...", start)))
	}
	for i := start; i <= end; i++ {
		listLines = append(listLines, renderRow(i, i == cursor)...)
	}
	if end < len(rows)-1 {
		listLines = append(listLines, mutedTextStyle.PaddingLeft(2).Render(fmt.Sprintf("... %d more ...", len(rows)-1-end)))
	}

	body := lipgloss.JoinVertical(lipgloss.Left, topHeader, "", lipgloss.JoinVertical(lipgloss.Left, listLines...))
	return lipgloss.NewStyle().
		Width(availWidth).
		Height(bodyHeight).
		MaxHeight(bodyHeight).
		Render(body)
}
