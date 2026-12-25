package tui

import (
	"fmt"
	"strings"

	"github.com/CodeFXR/Crolendar/internal/core"
	"github.com/CodeFXR/Crolendar/internal/sshinit"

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
		switch r.LastTest.Kind {
		case core.SSHTestOK:
			return "●", okTextStyle, r.LastTest.Summary
		case core.SSHTestPartial, core.SSHTestUnavailable:
			return "!", warnTextStyle, r.LastTest.Summary
		default:
			return "×", errorTextStyle, r.LastTest.Summary
		}
	}
	if r.HasStatus {
		if r.Status.Err != nil {
			kind := core.ClassifySSHErrorKind(r.Status.Err)
			return "×", errorTextStyle, fmt.Sprintf("%s: %s", kind, core.SanitizeText(r.Status.Err.Error()))
		}
		jobLabel := fmt.Sprintf("%d jobs", r.JobCount)
		if r.JobCount == 1 {
			jobLabel = "1 job"
		}
		if r.Status.Unavailable {
			summary := "unavailable (no active schedulers)"
			if len(r.Status.Warnings) > 0 {
				summary = fmt.Sprintf("%s, %d warning(s)", summary, len(r.Status.Warnings))
			}
			return "!", warnTextStyle, summary
		}
		if len(r.Status.UnavailableSources) > 0 {
			summary := fmt.Sprintf("partial (%s; unavailable: %s)", jobLabel, strings.Join(r.Status.UnavailableSources, ", "))
			if len(r.Status.Warnings) > 0 {
				summary = fmt.Sprintf("%s, %d warning(s)", summary, len(r.Status.Warnings))
			}
			return "!", warnTextStyle, summary
		}
		if len(r.Status.Warnings) > 0 {
			return "!", warnTextStyle, fmt.Sprintf("ok (%s, %d warning(s))", jobLabel, len(r.Status.Warnings))
		}
		return "●", okTextStyle, fmt.Sprintf("ok (%s)", jobLabel)
	}
	return "○", mutedTextStyle, "pending load"
}

func buildHostsTopBlocks(m Model, availWidth, bodyHeight int) ([]string, bool, int) {
	compact := bodyHeight < 22
	headerPad := 1
	if compact {
		headerPad = 0
	}
	header := viewTitleStyle.
		Width(availWidth).
		PaddingTop(headerPad).
		PaddingBottom(headerPad).
		Render(truncateWidth("Sources & Remote SSH Hosts", availWidth))

	maxLineWidth := availWidth - 4
	if maxLineWidth < 12 {
		maxLineWidth = 12
	}

	var topBlocks []string
	topBlocks = append(topBlocks, header)

	if !compact || m.view.hostsState == 0 {
		// Local sources summary bar — explicitly distinguish unavailable local
		// schedulers (even when warnings are also present) from empty (0).
		unavailLocal := make(map[string]bool)
		for _, st := range m.app.ProviderStatuses {
			if core.ClassifySourceKind(st.Name) == core.SourceKindLocal && st.Unavailable {
				unavailLocal[st.Name] = true
			}
		}
		localParts := []string{}
		seenLocal := make(map[string]struct{})
		for _, e := range m.sourceEntries() {
			if !e.IsRemote {
				if unavailLocal[e.Name] && e.Count == 0 {
					localParts = append(localParts, fmt.Sprintf("%s (unavailable)", e.Display))
				} else {
					localParts = append(localParts, fmt.Sprintf("%s (%d)", e.Display, e.Count))
				}
				seenLocal[e.Name] = struct{}{}
			}
		}
		for _, st := range m.app.ProviderStatuses {
			if core.ClassifySourceKind(st.Name) != core.SourceKindLocal {
				continue
			}
			if _, ok := seenLocal[st.Name]; ok {
				continue
			}
			if st.Unavailable {
				localParts = append(localParts, fmt.Sprintf("%s (unavailable)", m.formatSourceDisplay(st.Name)))
				seenLocal[st.Name] = struct{}{}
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
	return topBlocks, compact, maxLineWidth
}

func hostsWizardCardWidths(availWidth int, compact bool) (cardW, innerW int) {
	cardW = availWidth - 4
	if compact {
		cardW = availWidth - 2
	}
	if cardW > 78 {
		cardW = 78
	}
	if cardW < 20 {
		cardW = availWidth
	}
	innerW = cardW - 4
	if innerW < 10 {
		innerW = 10
	}
	return cardW, innerW
}

// wrapHostFingerprintLines wraps every scanned key type + SHA-256 fingerprint
// across lines without truncating a single character (F1).
func wrapHostFingerprintLines(keys []sshinit.ScannedKey, innerW int) []string {
	wrapW := innerW - 2
	if wrapW < 8 {
		wrapW = 8
	}
	var out []string
	for _, k := range keys {
		raw := fmt.Sprintf("%s %s", core.SanitizeText(k.KeyType), core.SanitizeText(k.Fingerprint))
		wrapped := wrapHostCardText(raw, wrapW)
		if len(wrapped) == 0 {
			out = append(out, "  "+raw)
			continue
		}
		for _, wl := range wrapped {
			out = append(out, "  "+wl)
		}
	}
	return out
}

// hostsUnknownKeyCanTrust checks whether every scanned fingerprint renders
// untruncated inside the visible viewport at (availWidth, bodyHeight). If the
// terminal is too small and MaxHeight would clip any fingerprint, trust via [y]
// must be blocked until the terminal is enlarged (F1).
func hostsUnknownKeyCanTrust(m Model, availWidth, bodyHeight int) ([]string, bool) {
	insp := m.view.hostsKeyInsp
	if insp == nil || insp.State != sshinit.HostKeyUnknown || len(insp.Keys) == 0 {
		return nil, false
	}
	topBlocks, compact, _ := buildHostsTopBlocks(m, availWidth, bodyHeight)
	_, innerW := hostsWizardCardWidths(availWidth, compact)
	fpLines := wrapHostFingerprintLines(insp.Keys, innerW)
	if innerW < 16 || availWidth < 20 {
		return fpLines, false
	}
	topHeight := lipgloss.Height(lipgloss.JoinVertical(lipgloss.Left, topBlocks...))
	// Count exact card lines in state 3 for HostKeyUnknown:
	// header (1 compact / 3 normal) + target/label (1 compact / 3 normal) +
	// optional initErr + optional initNotice + status (1) + prompt (1) +
	// fpLines + optional known_hosts path (0 compact / 1 normal) +
	// optional blank (0 compact / 1 normal) + actionHint (1) + border (2).
	cardContentLines := 1 + 1 + 1 + 1 + len(fpLines) + 1
	gapLines := 0
	if !compact {
		cardContentLines = 3 + 3 + 1 + 1 + len(fpLines) + 1 + 1 + 1
		gapLines = 1
	}
	if m.view.hostsInitErr != "" {
		cardContentLines++
	}
	if m.view.hostsInitNotice != "" {
		cardContentLines++
	}
	totalHeight := topHeight + gapLines + cardContentLines + 2
	return fpLines, totalHeight <= bodyHeight
}

func renderHostsView(m Model, availWidth, bodyHeight int) string {
	topBlocks, compact, maxLineWidth := buildHostsTopBlocks(m, availWidth, bodyHeight)
	headerLines := lipgloss.Height(topBlocks[0])

	// Add-host wizard panel (steps 1..3)
	if m.view.hostsState >= 1 && m.view.hostsState <= 3 {
		cardW, innerW := hostsWizardCardWidths(availWidth, compact)

		cardTitle := "Add SSH Host (alias, hostname, IP, or user@host)"
		if m.view.hostsInitExisting {
			cardTitle = "Setup SSH Host"
		} else if compact {
			cardTitle = "Add SSH Host"
		}

		var formLines []string
		if compact {
			formLines = append(formLines,
				lipgloss.NewStyle().Foreground(purple).Bold(true).Render(truncateWidth(cardTitle, innerW)),
			)
		} else {
			formLines = append(formLines,
				lipgloss.NewStyle().Foreground(purple).Bold(true).Render(truncateWidth(cardTitle, innerW)),
				mutedTextStyle.Render(truncateWidth("Uses OpenSSH (~/.ssh/config, known_hosts, ssh-agent). Zero credentials stored.", innerW)),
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
				mutedTextStyle.Render(truncateWidth("[Enter] Probe  [Esc] Cancel", innerW)),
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

			actionHint := "[Enter] Save  [t] Retry  [Esc] Cancel"
			if m.view.hostsInitExisting {
				actionHint = "[Enter] Done  [t] Retry  [Esc] Cancel"
			}

			if m.view.hostsInitErr != "" {
				formLines = append(formLines, errorTextStyle.Render(truncateWidth("Error: "+m.view.hostsInitErr, innerW)))
			}
			if m.view.hostsInitNotice != "" {
				formLines = append(formLines, warnTextStyle.Render(truncateWidth(m.view.hostsInitNotice, innerW)))
			}

			if m.view.hostsTesting {
				formLines = append(formLines, warnTextStyle.Render(truncateWidth("Status: probing SSH (BatchMode=yes, StrictHostKeyChecking=yes)...", innerW)))
			} else if m.view.hostsTestResult != nil {
				res := m.view.hostsTestResult
				stStyle := errorTextStyle
				switch res.Kind {
				case core.SSHTestOK:
					stStyle = okTextStyle
				case core.SSHTestPartial, core.SSHTestUnavailable:
					stStyle = warnTextStyle
				}
				formLines = append(formLines, stStyle.Render(truncateWidth("Status: "+res.Summary, innerW)))

				if m.view.hostsInitBusy {
					formLines = append(formLines, warnTextStyle.Render(truncateWidth("Inspecting next onboarding step...", innerW)))
				} else {
					switch res.Kind {
					case core.SSHTestOK:
						if !compact {
							formLines = append(formLines, okTextStyle.Render(truncateWidth("Host ready. Press Enter to save.", innerW)))
						}
					case core.SSHTestPartial, core.SSHTestUnavailable:
						if !compact {
							formLines = append(formLines, warnTextStyle.Render(truncateWidth("Host reachable with partial/unavailable scheduler coverage. Press Enter to save.", innerW)))
						}
					case core.SSHTestHostKey:
						if insp := m.view.hostsKeyInsp; insp != nil {
							switch insp.State {
							case sshinit.HostKeyChanged:
								formLines = append(formLines,
									errorTextStyle.Bold(true).Render(truncateWidth("HOST KEY CHANGED - HARD STOP (no override)", innerW)),
								)
								for _, l := range wrapHostCardText(insp.Error, innerW) {
									formLines = append(formLines, mutedTextStyle.Render(l))
								}
							case sshinit.HostKeyUnknown:
								fpLines, fits := hostsUnknownKeyCanTrust(m, availWidth, bodyHeight)
								if !fits {
									formLines = append(formLines,
										errorTextStyle.Bold(true).Render(truncateWidth("Resize terminal", innerW)),
										warnTextStyle.Render(truncateWidth(fmt.Sprintf("Enlarge to show %d keys", len(insp.Keys)), innerW)),
									)
									actionHint = "[t] Retry  [Enter] Save  [Esc] Cancel"
								} else {
									formLines = append(formLines,
										warnTextStyle.Render(truncateWidth("Unknown host key. Verify ALL fingerprints out-of-band:", innerW)),
									)
									for _, fl := range fpLines {
										formLines = append(formLines,
											lipgloss.NewStyle().Foreground(softWhite).Render(fl),
										)
									}
									if !compact {
										formLines = append(formLines, mutedTextStyle.Render(truncateWidth("Will append to: "+insp.KnownHostsPath, innerW)))
									}
									if len(insp.Keys) > 1 {
										actionHint = fmt.Sprintf("[y] Trust all %d keys  [t] Retry  [Enter] Save  [Esc] Cancel", len(insp.Keys))
									} else {
										actionHint = "[y] Trust key  [t] Retry  [Enter] Save  [Esc] Cancel"
									}
								}
							case sshinit.HostKeyViaProxy:
								formLines = append(formLines,
									warnTextStyle.Render(truncateWidth("Host uses ProxyJump/ProxyCommand; verify via OpenSSH.", innerW)),
								)
								actionHint = "[o] Verify via OpenSSH  [t] Retry  [Enter] Save  [Esc] Cancel"
							default:
								if insp.Error != "" {
									for _, l := range wrapHostCardText("Host key scan failed: "+insp.Error, innerW) {
										formLines = append(formLines, mutedTextStyle.Render(l))
									}
								}
							}
						}
					case core.SSHTestAuthFailed:
						if lk := m.view.hostsLocalKeys; lk != nil {
							candidates := lk.Candidates()
							if len(candidates) > 0 {
								formLines = append(formLines,
									warnTextStyle.Render(truncateWidth("SSH key not yet authorized on remote host.", innerW)),
									mutedTextStyle.Render(truncateWidth("Select one key (-i, IdentitiesOnly=yes; OpenSSH ssh-copy-id):", innerW)),
								)
								cursor := core.ClampInt(m.view.hostsKeyCursor, 0, len(candidates)-1)
								maxShow := 6
								if compact {
									maxShow = 3
								}
								startIdx := 0
								if cursor >= maxShow {
									startIdx = cursor - maxShow + 1
								}
								endIdx := startIdx + maxShow
								if endIdx > len(candidates) {
									endIdx = len(candidates)
								}
								for i := startIdx; i < endIdx; i++ {
									prefix := "  "
									st := mutedTextStyle
									if i == cursor {
										prefix = "> "
										st = lipgloss.NewStyle().Foreground(white).Bold(true)
									}
									line := fmt.Sprintf("%s%d) %s", prefix, i+1, candidates[i].DisplayLine())
									formLines = append(formLines, st.Render(truncateWidth(line, innerW)))
								}
								if len(candidates) > maxShow {
									formLines = append(formLines, mutedTextStyle.Render(truncateWidth(fmt.Sprintf("  (%d/%d keys — j/k to scroll)", cursor+1, len(candidates)), innerW)))
								}
								if len(candidates) > 1 {
									actionHint = "[j/k] Select  [c] Copy key (OpenSSH)  [t] Retry  [Enter] Save  [Esc] Cancel"
								} else {
									actionHint = "[c] Copy key (OpenSSH)  [t] Retry  [Enter] Save  [Esc] Cancel"
								}
							} else {
								formLines = append(formLines,
									warnTextStyle.Render(truncateWidth("No selectable local SSH public key found in ssh-agent or ~/.ssh/.", innerW)),
									mutedTextStyle.Render(truncateWidth("Generate an ed25519 key via OpenSSH ssh-keygen first.", innerW)),
								)
								actionHint = "[k] Generate key (OpenSSH)  [t] Retry  [Enter] Save  [Esc] Cancel"
							}
						}
					case core.SSHTestNoCrolendar:
						if arch := m.view.hostsRemoteArch; arch != nil {
							if arch.InstallCmd != "" {
								formLines = append(formLines,
									warnTextStyle.Render(truncateWidth(fmt.Sprintf("Remote %s/%s: install crolendar-core, then press [t] Retry:", arch.OS, arch.Arch), innerW)),
								)
								for _, l := range wrapHostCardText(arch.InstallCmd, innerW) {
									formLines = append(formLines, lipgloss.NewStyle().Foreground(softWhite).Render(l))
								}
							} else if arch.Note != "" {
								for _, l := range wrapHostCardText(arch.Note, innerW) {
									formLines = append(formLines, mutedTextStyle.Render(l))
								}
							}
						}
					default:
						if !compact {
							formLines = append(formLines, mutedTextStyle.Render(truncateWidth("You can still save this host now and troubleshoot later.", innerW)))
						}
					}
				}
			}
			if !compact {
				formLines = append(formLines, "")
			}
			formLines = append(formLines,
				mutedTextStyle.Render(truncateWidth(actionHint, innerW)),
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
			} else {
				if m.view.hostsTesting && m.view.hostsDraftTarget == r.Target {
					out = append(out, warnTextStyle.PaddingLeft(6).Render(truncateWidth("Status: testing connection...", maxLineWidth-6)))
				} else {
					out = append(out, indStyle.PaddingLeft(6).Render(truncateWidth("Status: "+statusTxt, maxLineWidth-6)))
				}
				if r.Ephemeral {
					out = append(out, detailStyle.Render(truncateWidth("Source: ephemeral --ssh flag", maxLineWidth-6)))
				}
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

func wrapHostCardText(s string, width int) []string {
	s = core.SanitizeText(strings.TrimSpace(s))
	if s == "" || width <= 0 {
		return nil
	}
	var lines []string
	for len(s) > 0 {
		if len(s) <= width {
			lines = append(lines, s)
			break
		}
		cut := width
		if sp := strings.LastIndexByte(s[:width], ' '); sp > width/3 {
			cut = sp
		}
		lines = append(lines, strings.TrimSpace(s[:cut]))
		s = strings.TrimSpace(s[cut:])
	}
	return lines
}
