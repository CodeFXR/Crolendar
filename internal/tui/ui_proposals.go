package tui

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

const (
	inboxModeList         = 0
	inboxModeReview       = 1
	inboxModeK8sPath      = 2
	inboxModeNewTitle     = 3
	inboxModeNewCommand   = 4
	inboxModeNewSchedule  = 5
	inboxModeNewTarget    = 6
	inboxModeConfirmDrift = 7 // explicit drift confirmation before overwrite/remove (EB-9)
	inboxModeRemoteDetail = 8 // read-only remote waiting-on-you instructions (IN-6)
)

type remoteProposalRow struct {
	Host        string
	HostDisplay string
	Item        core.DumpProposalItem
}

type remoteHostInboxNotice struct {
	Host     string
	Severity alertSeverity
	Text     string
}

type remoteInboxSnapshot struct {
	HasRemoteHosts    bool
	Rows              []remoteProposalRow
	Notices           []remoteHostInboxNotice
	RemotePending     int
	HasUnknownOrError bool
}

type proposalsLoadedMsg struct {
	proposals []core.Proposal
	drifts    map[string]core.DriftState
	warnings  []string
	err       error
}

type proposalActionMsg struct {
	action        string
	prop          core.Proposal
	summary       string
	auditWarnings []string
	err           error
}

func loadProposalsCmd(ctx context.Context, store *core.ProposalStore, opts core.ExportOptions) tea.Cmd {
	if store == nil {
		return nil
	}
	return func() tea.Msg {
		ps, warns, err := store.ListContext(ctx)
		warns = append(warns, store.ConsumeAuditWarnings()...)
		if err != nil {
			return proposalsLoadedMsg{warnings: warns, err: err}
		}
		drifts := make(map[string]core.DriftState, len(ps))
		checker := core.NewDriftChecker(opts)
		for _, p := range ps {
			if p.Export != nil {
				d, _ := checker.Check(ctx, p)
				if d != core.DriftNone {
					drifts[p.ID] = d
				}
			}
		}
		return proposalsLoadedMsg{proposals: ps, drifts: drifts, warnings: warns}
	}
}

func approveExportProposalCmd(ctx context.Context, store *core.ProposalStore, id, expectedHash string, opts core.ExportOptions) tea.Cmd {
	return func() tea.Msg {
		approver, err := core.NewHumanApprover("tui")
		if err != nil {
			return proposalActionMsg{action: "approve", err: err}
		}
		p, err := store.ApproveAndExport(ctx, approver, id, expectedHash, opts)
		auditWarns := store.ConsumeAuditWarnings()
		if err != nil {
			return proposalActionMsg{action: "approve", prop: p, auditWarnings: auditWarns, err: err}
		}
		return proposalActionMsg{
			action:        "approve",
			prop:          p,
			summary:       fmt.Sprintf("Exported %s (%s)", p.ID, p.Target),
			auditWarnings: auditWarns,
		}
	}
}

func retryExportProposalCmd(ctx context.Context, store *core.ProposalStore, id, expectedHash string, opts core.ExportOptions) tea.Cmd {
	return func() tea.Msg {
		approver, err := core.NewHumanApprover("tui")
		if err != nil {
			return proposalActionMsg{action: "retry", err: err}
		}
		// Re-bind approval if needed, then re-run idempotent export.
		p, err := store.ApproveAndExport(ctx, approver, id, expectedHash, opts)
		auditWarns := store.ConsumeAuditWarnings()
		if err != nil {
			return proposalActionMsg{action: "retry", prop: p, auditWarnings: auditWarns, err: err}
		}
		return proposalActionMsg{
			action:        "retry",
			prop:          p,
			summary:       fmt.Sprintf("Exported %s (%s)", p.ID, p.Target),
			auditWarnings: auditWarns,
		}
	}
}

func rejectProposalCmd(ctx context.Context, store *core.ProposalStore, id, reason string) tea.Cmd {
	return func() tea.Msg {
		approver, err := core.NewHumanApprover("tui")
		if err != nil {
			return proposalActionMsg{action: "reject", err: err}
		}
		p, err := store.RejectContext(ctx, approver, id, reason)
		return proposalActionMsg{action: "reject", prop: p, summary: fmt.Sprintf("Rejected %s", id), auditWarnings: store.ConsumeAuditWarnings(), err: err}
	}
}

func withdrawProposalCmd(ctx context.Context, store *core.ProposalStore, id string) tea.Cmd {
	return func() tea.Msg {
		approver, err := core.NewHumanApprover("tui")
		if err != nil {
			return proposalActionMsg{action: "withdraw", err: err}
		}
		p, err := store.WithdrawContext(ctx, approver, id)
		return proposalActionMsg{action: "withdraw", prop: p, summary: fmt.Sprintf("Withdrew %s", id), auditWarnings: store.ConsumeAuditWarnings(), err: err}
	}
}

func removeExportProposalCmd(ctx context.Context, store *core.ProposalStore, id string, opts core.ExportOptions) tea.Cmd {
	return func() tea.Msg {
		approver, err := core.NewHumanApprover("tui")
		if err != nil {
			return proposalActionMsg{action: "remove", err: err}
		}
		p, summary, err := store.RemoveExport(ctx, approver, id, opts)
		return proposalActionMsg{action: "remove", prop: p, summary: summary, auditWarnings: store.ConsumeAuditWarnings(), err: err}
	}
}

func createUserProposalCmd(ctx context.Context, store *core.ProposalStore, title, command, schedule string, target core.ExportTargetKind) tea.Cmd {
	return func() tea.Msg {
		p, err := store.ProposeContext(ctx, core.ProposeInput{
			Title:        title,
			Command:      command,
			ScheduleKind: core.ScheduleCron,
			ScheduleExpr: schedule,
			Target:       target,
			Proposer:     "user",
			Channel:      core.AuditChannelTUI,
		})
		return proposalActionMsg{
			action:        "propose",
			prop:          p,
			summary:       fmt.Sprintf("Created pending proposal %s — review and press [a] to approve", p.ID),
			auditWarnings: store.ConsumeAuditWarnings(),
			err:           err,
		}
	}
}

func setK8sOutputPathCmd(ctx context.Context, store *core.ProposalStore, id, outPath string) tea.Cmd {
	return func() tea.Msg {
		approver, err := core.NewHumanApprover("tui")
		if err != nil {
			return proposalActionMsg{action: "k8s_path", err: err}
		}
		p, err := store.SetK8sOutputPathContext(ctx, approver, id, outPath)
		return proposalActionMsg{
			action:        "k8s_path",
			prop:          p,
			summary:       fmt.Sprintf("Confirmed output path for %s (content hash updated)", id),
			auditWarnings: store.ConsumeAuditWarnings(),
			err:           err,
		}
	}
}

// wrapLinesToWidth wraps sanitized text into lines fitting within maxWidth cells
// without ever dropping or truncating characters (critical for approval review).
func wrapLinesToWidth(s string, maxWidth int) []string {
	clean := core.SanitizeText(s)
	if maxWidth <= 0 || clean == "" {
		return []string{""}
	}
	wrapped := ansi.Hardwrap(clean, maxWidth, true)
	return strings.Split(wrapped, "\n")
}

func appendWrappedPlain(dst *[]string, s string, maxWidth int) {
	*dst = append(*dst, wrapLinesToWidth(s, maxWidth)...)
}

func appendWrappedStyled(dst *[]string, s string, style lipgloss.Style, maxWidth int) {
	for _, line := range wrapLinesToWidth(s, maxWidth) {
		*dst = append(*dst, style.Render(line))
	}
}

func (m Model) localPendingProposalCount() int {
	n := 0
	for _, p := range m.view.proposals {
		if p.State == core.ProposalPending {
			n++
		}
	}
	return n
}

func (m Model) remoteInbox() remoteInboxSnapshot {
	var snap remoteInboxSnapshot
	hostSet := make(map[string]struct{})
	for _, h := range m.app.ConfigHosts {
		hostSet[h.Target] = struct{}{}
	}
	for _, eh := range m.app.EphemeralSSHHosts {
		hostSet[eh] = struct{}{}
	}
	statusByHost := make(map[string]core.ProviderStatus)
	for _, st := range m.app.ProviderStatuses {
		if host, ok := strings.CutPrefix(st.Name, "ssh:"); ok {
			hostSet[host] = struct{}{}
			statusByHost[host] = st
		}
	}
	if len(hostSet) == 0 {
		return snap
	}
	snap.HasRemoteHosts = true

	hosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)

	for _, host := range hosts {
		disp := core.SanitizeText(m.formatSourceDisplay("ssh:" + host))
		if disp == "" {
			disp = core.SanitizeText(host)
		}
		st, hasSt := statusByHost[host]
		if !hasSt {
			snap.HasUnknownOrError = true
			snap.Notices = append(snap.Notices, remoteHostInboxNotice{
				Host:     host,
				Severity: alertWarn,
				Text:     fmt.Sprintf("%s: remote inbox unknown (pending reload)", disp),
			})
			continue
		}
		if st.Err != nil {
			snap.HasUnknownOrError = true
			snap.Notices = append(snap.Notices, remoteHostInboxNotice{
				Host:     host,
				Severity: alertWarn,
				Text:     fmt.Sprintf("%s: remote inbox unknown (host probe failed)", disp),
			})
			continue
		}
		sum := st.Proposals
		if sum == nil || sum.State == core.ProposalsSummaryUnknown {
			snap.HasUnknownOrError = true
			snap.Notices = append(snap.Notices, remoteHostInboxNotice{
				Host:     host,
				Severity: alertWarn,
				Text:     fmt.Sprintf("%s: remote inbox unknown (upgrade crolendar-core on host)", disp),
			})
			continue
		}
		if sum.State == core.ProposalsSummaryError {
			snap.HasUnknownOrError = true
			errMsg := core.SanitizeText(sum.Error)
			if errMsg == "" {
				errMsg = "unreadable proposals.json"
			}
			snap.Notices = append(snap.Notices, remoteHostInboxNotice{
				Host:     host,
				Severity: alertError,
				Text:     fmt.Sprintf("%s: proposals.json error (%s)", disp, errMsg),
			})
			continue
		}
		snap.RemotePending += sum.PendingCount
		if sum.Truncated {
			snap.Notices = append(snap.Notices, remoteHostInboxNotice{
				Host:     host,
				Severity: alertWarn,
				Text:     fmt.Sprintf("%s: showing first %d of %d pending (truncated)", disp, len(sum.Items), sum.PendingCount),
			})
		}
		for _, it := range sum.Items {
			snap.Rows = append(snap.Rows, remoteProposalRow{
				Host:        host,
				HostDisplay: disp,
				Item:        it,
			})
		}
	}
	return snap
}

func (m Model) pendingProposalCount() int {
	return m.localPendingProposalCount() + m.remoteInbox().RemotePending
}

func (m Model) inboxSidebarLabel() string {
	localPending := m.localPendingProposalCount()
	remote := m.remoteInbox()
	total := localPending + remote.RemotePending
	switch {
	case total > 0 && remote.HasUnknownOrError:
		return fmt.Sprintf("Inbox(%d+?)", total)
	case total > 0:
		return fmt.Sprintf("Inbox(%d)", total)
	case remote.HasUnknownOrError:
		return "Inbox(?)"
	default:
		return "Inbox"
	}
}

func (m *Model) openProposalReview(idx int) {
	if len(m.view.proposals) == 0 {
		return
	}
	idx = core.ClampInt(idx, 0, len(m.view.proposals)-1)
	m.view.inboxCursor = idx
	p := m.view.proposals[idx]
	m.view.inboxK8sPath = p.K8sOutputPath
	prev, err := core.RenderProposalPreview(p, m.exportOpts, time.Now())
	if err != nil {
		m.view.inboxError = core.SanitizeText(err.Error())
		m.view.inboxPreview = nil
	} else {
		m.view.inboxPreview = &prev
		m.view.inboxError = ""
	}
	m.view.inboxScroll = 0
	m.view.inboxState = inboxModeReview
}

func (m Model) handleInboxListKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	remote := m.remoteInbox()
	totalItems := len(m.view.proposals) + len(remote.Rows)
	switch msg.String() {
	case "up", "k":
		if totalItems > 0 {
			m.view.inboxCursor = (m.view.inboxCursor - 1 + totalItems) % totalItems
			m.view.inboxError = ""
			m.view.inboxNotice = ""
		}
	case "down", "j":
		if totalItems > 0 {
			m.view.inboxCursor = (m.view.inboxCursor + 1) % totalItems
			m.view.inboxError = ""
			m.view.inboxNotice = ""
		}
	case "enter":
		if totalItems == 0 {
			return m, nil
		}
		idx := core.ClampInt(m.view.inboxCursor, 0, totalItems-1)
		if idx < len(m.view.proposals) {
			m.view.inboxK8sPath = ""
			m.view.inboxRemoteSelected = nil
			m.openProposalReview(idx)
		} else {
			row := remote.Rows[idx-len(m.view.proposals)]
			m.view.inboxRemoteSelected = &row
			m.view.inboxScroll = 0
			m.view.inboxError = ""
			m.view.inboxState = inboxModeRemoteDetail
		}
	case "n":
		if m.app.ProposalStore == nil {
			m.view.inboxError = "Proposal store unavailable"
			return m, nil
		}
		m.view.inboxState = inboxModeNewTitle
		m.view.inboxDraftTitle = ""
		m.view.inboxDraftCmd = ""
		m.view.inboxDraftSched = ""
		m.view.inboxError = ""
		m.view.inboxNotice = ""
		m.syncInputWidth()
		m.view.input.CharLimit = 256
		m.view.input.SetValue("")
		return m, m.view.input.Focus()
	case "r":
		var cmds []tea.Cmd
		if m.app.ProposalStore != nil {
			cmds = append(cmds, loadProposalsCmd(m.appCtx, m.app.ProposalStore, m.exportOpts))
		}
		if m.app.ProviderLoader != nil && len(m.app.Providers) > 0 && !m.view.loading {
			m.view.loadGen++
			m.view.loading = true
			cmds = append(cmds, loadProvidersCmd(m.appCtx, m.app.ProviderLoader, m.view.loadGen))
		}
		if len(cmds) > 0 {
			m.view.inboxNotice = "Refreshing local and remote inbox..."
			return m, tea.Batch(cmds...)
		}
	}
	return m, nil
}

func (m Model) handleInboxInput(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	// Text-entry sub-states: K8s output path or New Proposal wizard.
	if m.view.inboxState == inboxModeK8sPath ||
		m.view.inboxState == inboxModeNewTitle ||
		m.view.inboxState == inboxModeNewCommand ||
		m.view.inboxState == inboxModeNewSchedule ||
		m.view.inboxState == inboxModeNewTarget {
		if msg.Type == tea.KeyEsc {
			m.view.input.Blur()
			m.view.input.CharLimit = 48
			if m.view.inboxState == inboxModeK8sPath {
				m.view.inboxState = inboxModeReview
			} else {
				m.view.inboxState = inboxModeList
			}
			m.view.inboxError = ""
			return m, nil
		}
		if msg.Type == tea.KeyEnter {
			val := strings.TrimSpace(m.view.input.Value())
			switch m.view.inboxState {
			case inboxModeK8sPath:
				if val == "" {
					m.view.inboxError = "Output file path is required"
					return m, nil
				}
				m.view.input.Blur()
				m.view.input.CharLimit = 48
				m.view.inboxState = inboxModeReview
				if m.app.ProposalStore != nil && m.view.inboxPreview != nil {
					m.view.inboxWorking = true
					m.view.inboxError = ""
					m.view.inboxNotice = "Saving confirmed output path..."
					return m, setK8sOutputPathCmd(m.appCtx, m.app.ProposalStore, m.view.inboxPreview.Proposal.ID, val)
				}
				m.openProposalReview(m.view.inboxCursor)
				return m, nil
			case inboxModeNewTitle:
				if val == "" {
					m.view.inboxError = "Title is required"
					return m, nil
				}
				m.view.inboxDraftTitle = val
				m.view.inboxError = ""
				m.view.inboxState = inboxModeNewCommand
				m.view.input.CharLimit = 512
				m.view.input.SetValue("")
				return m, nil
			case inboxModeNewCommand:
				if val == "" {
					m.view.inboxError = "Command is required"
					return m, nil
				}
				m.view.inboxDraftCmd = val
				m.view.inboxError = ""
				m.view.inboxState = inboxModeNewSchedule
				m.view.input.CharLimit = 128
				m.view.input.SetValue("0 2 * * *")
				m.view.input.CursorEnd()
				return m, nil
			case inboxModeNewSchedule:
				if val == "" {
					m.view.inboxError = "5-field cron schedule is required"
					return m, nil
				}
				m.view.inboxDraftSched = val
				m.view.inboxError = ""
				m.view.inboxState = inboxModeNewTarget
				m.view.input.CharLimit = 32
				m.view.input.SetValue("systemd")
				m.view.input.CursorEnd()
				return m, nil
			case inboxModeNewTarget:
				target := core.ExportTargetKind(strings.ToLower(val))
				if err := core.ValidateExportTarget(target); err != nil {
					m.view.inboxError = core.SanitizeText(err.Error())
					return m, nil
				}
				m.view.input.Blur()
				m.view.input.CharLimit = 48
				m.view.inboxState = inboxModeList
				m.view.inboxWorking = true
				m.view.inboxNotice = "Creating proposal..."
				return m, createUserProposalCmd(m.appCtx, m.app.ProposalStore, m.view.inboxDraftTitle, m.view.inboxDraftCmd, m.view.inboxDraftSched, target)
			}
		}
		if msg.Type == tea.KeyRunes {
			filtered := make([]rune, 0, len(msg.Runes))
			for _, r := range msg.Runes {
				if !core.IsBlockedControlRune(r) {
					filtered = append(filtered, r)
				}
			}
			if len(filtered) == 0 {
				return m, nil
			}
			msg.Runes = filtered
		}
		var cmd tea.Cmd
		m.view.input, cmd = m.view.input.Update(msg)
		m.sanitizeLiveInput()
		m.view.inboxError = ""
		return m, cmd
	}

	// Read-only remote proposal detail screen (IN-6: zero approve/reject/withdraw/remove actions).
	if m.view.inboxState == inboxModeRemoteDetail {
		switch msg.String() {
		case "esc", "q":
			m.view.inboxState = inboxModeList
			m.view.inboxRemoteSelected = nil
			m.view.inboxScroll = 0
			m.view.inboxError = ""
			return m, nil
		case "up", "k":
			if m.view.inboxScroll > 0 {
				m.view.inboxScroll--
			}
		case "down", "j":
			m.view.inboxScroll++
		case "pgup":
			m.view.inboxScroll -= 8
			if m.view.inboxScroll < 0 {
				m.view.inboxScroll = 0
			}
		case "pgdown":
			m.view.inboxScroll += 8
		}
		return m, nil
	}

	// Explicit drift confirmation modal (EB-9, T-03): scrollable, tracking every
	// actually-rendered wrapped line range in inboxDriftSeen. [y]/Enter stays
	// blocked until every wrapped line has been rendered in the viewport at least
	// once (jumping straight to End skips middle lines and does NOT unlock [y]).
	if m.view.inboxState == inboxModeConfirmDrift {
		bodyH, availW := m.layoutDimensions()
		_, _, scroll, maxScroll, availRows := inboxConfirmDriftLayout(m, availW, bodyH)
		pageStep := availRows - 1
		if pageStep < 1 {
			pageStep = 1
		}
		switch msg.String() {
		case "esc", "n":
			m.view.inboxState = inboxModeReview
			m.view.inboxDriftAction = ""
			m.view.inboxDriftScroll = 0
			m.view.inboxDriftSeen = nil
			m.view.inboxError = ""
			m.view.inboxNotice = "Cancelled drifted artifact operation"
			return m, nil
		case "up", "k":
			if scroll > 0 {
				m.view.inboxDriftScroll = scroll - 1
			}
			m.view.inboxError = ""
			m.markInboxDriftVisibleSeen()
			return m, nil
		case "down", "j":
			next := scroll + 1
			if next > maxScroll {
				next = maxScroll
			}
			m.view.inboxDriftScroll = next
			m.view.inboxError = ""
			m.markInboxDriftVisibleSeen()
			return m, nil
		case "pgup":
			next := scroll - pageStep
			if next < 0 {
				next = 0
			}
			m.view.inboxDriftScroll = next
			m.view.inboxError = ""
			m.markInboxDriftVisibleSeen()
			return m, nil
		case "pgdown":
			next := scroll + pageStep
			if next > maxScroll {
				next = maxScroll
			}
			m.view.inboxDriftScroll = next
			m.view.inboxError = ""
			m.markInboxDriftVisibleSeen()
			return m, nil
		case "home", "g":
			m.view.inboxDriftScroll = 0
			m.view.inboxError = ""
			m.markInboxDriftVisibleSeen()
			return m, nil
		case "end", "G":
			m.view.inboxDriftScroll = maxScroll
			m.view.inboxError = ""
			m.markInboxDriftVisibleSeen()
			return m, nil
		case "y", "enter":
			if unseen := m.inboxConfirmDriftUnseenCount(); unseen > 0 {
				m.view.inboxError = fmt.Sprintf("Scroll through all lines (j/k/PgUp/PgDn): %d line(s) not yet viewed", unseen)
				return m, nil
			}
			if m.view.inboxPreview == nil || m.app.ProposalStore == nil {
				m.view.inboxState = inboxModeList
				return m, nil
			}
			p := m.view.inboxPreview.Proposal
			opts := m.exportOpts
			opts.ForceDrift = true
			if m.view.inboxK8sPath != "" {
				opts.K8sOutputPath = m.view.inboxK8sPath
			}
			action := m.view.inboxDriftAction
			m.view.inboxDriftAction = ""
			m.view.inboxDriftScroll = 0
			m.view.inboxDriftSeen = nil
			m.view.inboxError = ""
			m.view.inboxState = inboxModeReview
			m.view.inboxWorking = true
			if action == "remove" {
				m.view.inboxNotice = "working: removing drifted export..."
				return m, removeExportProposalCmd(m.appCtx, m.app.ProposalStore, p.ID, opts)
			}
			m.view.inboxNotice = "working: re-exporting over drifted artifact..."
			return m, retryExportProposalCmd(m.appCtx, m.app.ProposalStore, p.ID, p.ContentHash, opts)
		}
		return m, nil
	}

	// Review screen (inboxModeReview).
	if m.view.inboxWorking {
		return m, nil
	}
	if m.view.inboxPreview == nil {
		if msg.Type == tea.KeyEsc || msg.String() == "q" {
			m.view.inboxState = inboxModeList
		}
		return m, nil
	}
	p := m.view.inboxPreview.Proposal
	drift := m.view.inboxPreview.Drift

	switch msg.String() {
	case "esc":
		m.view.inboxState = inboxModeList
		m.view.inboxError = ""
		return m, nil
	case "up", "k":
		if m.view.inboxScroll > 0 {
			m.view.inboxScroll--
		}
	case "down", "j":
		m.view.inboxScroll++
	case "pgup":
		m.view.inboxScroll -= 8
		if m.view.inboxScroll < 0 {
			m.view.inboxScroll = 0
		}
	case "pgdown":
		m.view.inboxScroll += 8
	case "o":
		if p.Target == core.ExportTargetK8sYAML && (p.State == core.ProposalPending || p.State == core.ProposalExportFailed) {
			m.view.inboxState = inboxModeK8sPath
			m.syncInputWidth()
			m.view.input.CharLimit = 256
			m.view.input.SetValue(m.view.inboxK8sPath)
			m.view.input.CursorEnd()
			return m, m.view.input.Focus()
		}
	case "a":
		if m.app.ProposalStore == nil {
			m.view.inboxError = "Proposal store unavailable"
			return m, nil
		}
		if p.Target == core.ExportTargetK8sYAML && strings.TrimSpace(m.view.inboxK8sPath) == "" {
			m.view.inboxError = "Press [o] to set and confirm the Kubernetes YAML output file path before approving"
			return m, nil
		}
		if (p.State == core.ProposalExported || p.State == core.ProposalExportFailed) && drift == core.DriftDrifted {
			m.view.inboxDriftAction = "export"
			m.view.inboxDriftScroll = 0
			m.view.inboxDriftSeen = nil
			m.view.inboxError = ""
			m.view.inboxState = inboxModeConfirmDrift
			m.markInboxDriftVisibleSeen()
			return m, nil
		}
		if p.State == core.ProposalExported && drift == core.DriftMissing {
			opts := m.exportOpts
			if p.Target == core.ExportTargetK8sYAML {
				opts.K8sOutputPath = strings.TrimSpace(m.view.inboxK8sPath)
			}
			m.view.inboxWorking = true
			m.view.inboxError = ""
			m.view.inboxNotice = "working: re-exporting missing artifact..."
			return m, retryExportProposalCmd(m.appCtx, m.app.ProposalStore, p.ID, p.ContentHash, opts)
		}
		if p.State != core.ProposalPending && p.State != core.ProposalExportFailed {
			m.view.inboxError = fmt.Sprintf("Cannot approve proposal in state %q", core.UIStatusLabel(p.State, drift))
			return m, nil
		}
		opts := m.exportOpts
		if p.Target == core.ExportTargetK8sYAML {
			opts.K8sOutputPath = strings.TrimSpace(m.view.inboxK8sPath)
		}
		m.view.inboxWorking = true
		m.view.inboxError = ""
		m.view.inboxNotice = "working: approving and exporting..."
		// EB-2: Approval strictly binds to the exact ContentHash rendered on screen.
		return m, approveExportProposalCmd(m.appCtx, m.app.ProposalStore, p.ID, p.ContentHash, opts)
	case "x":
		if m.app.ProposalStore == nil {
			return m, nil
		}
		if p.State != core.ProposalPending && p.State != core.ProposalExportFailed {
			m.view.inboxError = fmt.Sprintf("Cannot reject proposal in state %q", core.UIStatusLabel(p.State, drift))
			return m, nil
		}
		m.view.inboxWorking = true
		m.view.inboxNotice = "Rejecting proposal..."
		return m, rejectProposalCmd(m.appCtx, m.app.ProposalStore, p.ID, "rejected in TUI")
	case "w":
		if m.app.ProposalStore == nil {
			return m, nil
		}
		if p.State != core.ProposalPending && p.State != core.ProposalExportFailed {
			m.view.inboxError = fmt.Sprintf("Cannot withdraw proposal in state %q", core.UIStatusLabel(p.State, drift))
			return m, nil
		}
		m.view.inboxWorking = true
		m.view.inboxNotice = "Withdrawing proposal..."
		return m, withdrawProposalCmd(m.appCtx, m.app.ProposalStore, p.ID)
	case "d":
		if m.app.ProposalStore == nil {
			return m, nil
		}
		if p.State != core.ProposalExported && p.State != core.ProposalExportFailed && p.Export == nil {
			m.view.inboxError = "No exported artifact to remove"
			return m, nil
		}
		if drift == core.DriftDrifted {
			m.view.inboxDriftAction = "remove"
			m.view.inboxDriftScroll = 0
			m.view.inboxDriftSeen = nil
			m.view.inboxError = ""
			m.view.inboxState = inboxModeConfirmDrift
			m.markInboxDriftVisibleSeen()
			return m, nil
		}
		m.view.inboxWorking = true
		m.view.inboxNotice = "working: removing exported artifact..."
		return m, removeExportProposalCmd(m.appCtx, m.app.ProposalStore, p.ID, m.exportOpts)
	}
	return m, nil
}

func formatProposalAge(createdAt, now time.Time) string {
	if createdAt.IsZero() {
		return "?"
	}
	d := now.Sub(createdAt)
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	default:
		return fmt.Sprintf("%dd ago", int(d.Hours()/24))
	}
}

func inboxHeaderLines(m Model, innerW int) []string {
	header := lipgloss.NewStyle().Bold(true).Foreground(purple).Render(truncateWidth("APPROVAL INBOX (Export Bridge)", innerW))
	var lines []string
	lines = append(lines, header)
	if m.view.inboxWorking {
		lines = append(lines, warnTextStyle.Render(truncateWidth("working...", innerW)))
	} else if m.view.inboxError != "" {
		lines = append(lines, errorTextStyle.Render(truncateWidth(m.view.inboxError, innerW)))
	} else if m.view.inboxNotice != "" {
		lines = append(lines, okTextStyle.Render(truncateWidth(m.view.inboxNotice, innerW)))
	} else if m.view.inboxStoreErr != "" {
		lines = append(lines, errorTextStyle.Render(truncateWidth("proposals.json corrupt (writes paused): "+m.view.inboxStoreErr, innerW)))
	}
	if len(m.view.inboxWarnings) > 0 {
		banner := strings.TrimPrefix(m.view.inboxWarnings[0], "proposals store: ")
		if len(m.view.inboxWarnings) > 1 {
			banner = fmt.Sprintf("%s (+%d more — see [8] Alerts)", banner, len(m.view.inboxWarnings)-1)
		}
		if innerW < 40 || m.view.inboxState == inboxModeConfirmDrift {
			lines = append(lines, warnTextStyle.Render(truncateWidth("Store warning: "+banner, innerW)))
		} else {
			appendWrappedStyled(&lines, "Store warning (writes paused if quarantined): "+banner, warnTextStyle, innerW)
		}
	}
	lines = append(lines, lipgloss.NewStyle().Foreground(borderGray).Render(strings.Repeat("─", innerW)))
	return lines
}

// inboxConfirmDriftLayout builds the full wrapped drift-confirmation summary and
// computes the bounded scroll viewport so a long benign command prefix can never
// push the command tail, schedule, hash, Force-drift warning, or action prompt
// off-screen while still accepting [y] (T-03).
func inboxConfirmDriftLayout(m Model, width, height int) (headerLines []string, bodyLines []string, scroll, maxScroll, availRows int) {
	innerW := width - 2
	if innerW < 20 {
		innerW = 20
	}
	headerLines = inboxHeaderLines(m, innerW)
	// Prevent multi-line banners from crowding out body/footer rows on minimum-size terminals.
	const reservedFooter = 2
	for len(headerLines) > 2 && lipgloss.Height(strings.Join(headerLines, "\n"))+1+reservedFooter > height {
		headerLines = append(headerLines[:1], headerLines[2:]...)
	}

	detail := "artifact hash mismatch on disk"
	if m.view.inboxPreview != nil && m.view.inboxPreview.DriftDetail != "" {
		detail = core.SanitizeText(m.view.inboxPreview.DriftDetail)
	}
	opLabel := "overwrite"
	if m.view.inboxDriftAction == "remove" {
		opLabel = "remove"
	}

	appendWrappedStyled(&bodyLines, "DRIFT DETECTED — EXPLICIT CONFIRMATION REQUIRED (EB-9)", errorTextStyle, innerW)
	if prev := m.view.inboxPreview; prev != nil {
		p := prev.Proposal
		appendWrappedPlain(&bodyLines, fmt.Sprintf("ID:          %s   Target: %s", core.SanitizeText(p.ID), core.SanitizeText(string(p.Target))), innerW)
		appendWrappedPlain(&bodyLines, fmt.Sprintf("Title:       %s", core.SanitizeText(p.Job.Title)), innerW)
		appendWrappedPlain(&bodyLines, fmt.Sprintf("Proposer:    %s", core.FormatProposerDisplay(p.Proposer)), innerW)
		appendWrappedPlain(&bodyLines, fmt.Sprintf("Destination: %s", core.SanitizeText(prev.ArtifactTitle)), innerW)
		if p.Target == core.ExportTargetK8sYAML {
			appendWrappedPlain(&bodyLines, fmt.Sprintf("K8s NS:      %s", core.FormatK8sNamespaceDisplay(p.K8sNamespace)), innerW)
			appendWrappedPlain(&bodyLines, fmt.Sprintf("K8s Image:   %s", core.FormatK8sImageDisplay(p.K8sImage)), innerW)
			appendWrappedPlain(&bodyLines, fmt.Sprintf("K8s Defaults: %s", core.K8sManifestDefaultsSummary()), innerW)
		}
		appendWrappedPlain(&bodyLines, fmt.Sprintf("Command:     %s", core.SanitizeText(p.Command)), innerW)
		appendWrappedPlain(&bodyLines, fmt.Sprintf("Schedule:    %s", core.SanitizeText(prev.HumanSchedule)), innerW)
		appendWrappedPlain(&bodyLines, fmt.Sprintf("Hash:        %s", core.SanitizeText(p.ContentHash)), innerW)
	}
	appendWrappedPlain(&bodyLines, "Reason:      "+detail, innerW)
	appendWrappedPlain(&bodyLines, fmt.Sprintf("You edited the exported artifact on disk. Proceed to %s anyway?", opLabel), innerW)
	appendWrappedStyled(&bodyLines, fmt.Sprintf("Force-drift: YES (will %s drifted artifact)", opLabel), warnTextStyle, innerW)

	// Reserve 2 rows below the scroll viewport for scroll indicator + pinned action bar.
	headerHeight := lipgloss.Height(strings.Join(headerLines, "\n"))
	availRows = height - headerHeight - reservedFooter
	if availRows < 1 {
		availRows = 1
	}
	maxScroll = len(bodyLines) - availRows
	if maxScroll < 0 {
		maxScroll = 0
	}
	scroll = core.ClampInt(m.view.inboxDriftScroll, 0, maxScroll)
	return headerLines, bodyLines, scroll, maxScroll, availRows
}

// markInboxDriftVisibleSeen marks every wrapped line currently inside the
// ConfirmDrift viewport as actually rendered so [y]/Enter only unlocks once
// every wrapped line (not just top + bottom after pressing End) has been viewed.
func (m *Model) markInboxDriftVisibleSeen() {
	if m.view.inboxState != inboxModeConfirmDrift || m.view.width <= 0 || m.view.height <= 0 || m.view.inboxPreview == nil {
		return
	}
	bodyH, availW := m.layoutDimensions()
	_, bodyLines, scroll, _, availRows := inboxConfirmDriftLayout(*m, availW, bodyH)
	if len(bodyLines) == 0 {
		return
	}
	if len(m.view.inboxDriftSeen) != len(bodyLines) {
		m.view.inboxDriftSeen = make([]bool, len(bodyLines))
	}
	m.view.inboxDriftScroll = scroll
	end := scroll + availRows
	if end > len(bodyLines) {
		end = len(bodyLines)
	}
	for i := scroll; i < end; i++ {
		m.view.inboxDriftSeen[i] = true
	}
}

func (m Model) inboxConfirmDriftUnseenCount() int {
	if m.view.width <= 0 || m.view.height <= 0 || m.view.inboxPreview == nil {
		return 1
	}
	bodyH, availW := m.layoutDimensions()
	_, bodyLines, scroll, maxScroll, availRows := inboxConfirmDriftLayout(m, availW, bodyH)
	if len(bodyLines) == 0 || maxScroll == 0 {
		return 0
	}
	end := scroll + availRows
	if end > len(bodyLines) {
		end = len(bodyLines)
	}
	unseen := 0
	for i := 0; i < len(bodyLines); i++ {
		if i >= scroll && i < end {
			continue
		}
		if i < len(m.view.inboxDriftSeen) && m.view.inboxDriftSeen[i] {
			continue
		}
		unseen++
	}
	return unseen
}

func (m Model) inboxConfirmDriftCanConfirm() bool {
	return m.inboxConfirmDriftUnseenCount() == 0
}

func renderInboxView(m Model, width, height int) string {
	innerW := width - 2
	if innerW < 20 {
		innerW = 20
	}
	lines := inboxHeaderLines(m, innerW)

	switch m.view.inboxState {
	case inboxModeNewTitle, inboxModeNewCommand, inboxModeNewSchedule, inboxModeNewTarget:
		stepLabel := "Step 1/4 — Job Title:"
		hint := "Human-readable title (no newlines/control chars)"
		switch m.view.inboxState {
		case inboxModeNewCommand:
			stepLabel = "Step 2/4 — Command (/bin/sh -c):"
			hint = "Shell command line to run on schedule"
		case inboxModeNewSchedule:
			stepLabel = "Step 3/4 — 5-Field Cron Schedule:"
			hint = "Example: 0 2 * * * (daily at 02:00)"
		case inboxModeNewTarget:
			stepLabel = "Step 4/4 — Export Target (systemd | crontab | k8s_yaml):"
			hint = "User systemd timer, user crontab, or K8s YAML file"
		}
		lines = append(lines,
			"",
			lipgloss.NewStyle().Bold(true).Foreground(softWhite).Render("New Job Proposal (proposer: user)"),
			mutedTextStyle.Render(stepLabel),
			"  "+m.view.input.View(),
			mutedTextStyle.Render(hint),
			"",
			mutedTextStyle.Render("Enter: next  Esc: cancel"),
		)
		return strings.Join(lines, "\n")

	case inboxModeK8sPath:
		lines = append(lines,
			"",
			lipgloss.NewStyle().Bold(true).Foreground(softWhite).Render("Confirm Kubernetes CronJob YAML Output File Path"),
			mutedTextStyle.Render("File export only — Crolendar never writes to the cluster API."),
			"  "+m.view.input.View(),
			"",
			mutedTextStyle.Render("Enter: confirm path  Esc: cancel"),
		)
		return strings.Join(lines, "\n")

	case inboxModeConfirmDrift:
		headerLines, bodyLines, scroll, maxScroll, availRows := inboxConfirmDriftLayout(m, width, height)
		out := append([]string(nil), headerLines...)
		end := scroll + availRows
		if end > len(bodyLines) {
			end = len(bodyLines)
		}
		out = append(out, bodyLines[scroll:end]...)
		if maxScroll > 0 {
			out = append(out, mutedTextStyle.Render(truncateWidth(
				fmt.Sprintf("Lines %d-%d of %d (scroll through all lines with j/k/PgDn)", scroll+1, end, len(bodyLines)), innerW,
			)))
		} else {
			out = append(out, "")
		}
		unseen := m.inboxConfirmDriftUnseenCount()
		if unseen == 0 {
			prompt := "[y] Proceed   [n/Esc] Cancel"
			if innerW < 28 {
				prompt = "[y] Confirm [n] Back"
			}
			out = append(out, warnTextStyle.Render(truncateWidth(prompt, innerW)))
		} else {
			prompt := fmt.Sprintf("Inspect all lines (%d unseen) for [y]  [n/Esc]", unseen)
			if innerW < 46 {
				prompt = fmt.Sprintf("Read %d unseen [y]", unseen)
			}
			out = append(out, warnTextStyle.Render(truncateWidth(prompt, innerW)))
		}
		return strings.Join(out, "\n")

	case inboxModeRemoteDetail:
		sel := m.view.inboxRemoteSelected
		if sel == nil {
			lines = append(lines, errorTextStyle.Render("Remote proposal no longer selected. Press Esc to return."))
			return strings.Join(lines, "\n")
		}
		host := core.SanitizeText(sel.Host)
		it := sel.Item
		var detailLines []string
		appendWrappedStyled(&detailLines, "REMOTE PROPOSAL (READ-ONLY — APPROVE ON SUBJECT HOST)", warnTextStyle.Bold(true), innerW)
		appendWrappedPlain(&detailLines, fmt.Sprintf("Host:     %s (%s)", core.SanitizeText(sel.HostDisplay), host), innerW)
		appendWrappedPlain(&detailLines, fmt.Sprintf("ID:       %s   Status: %s   Target: %s", core.SanitizeText(it.ID), core.SanitizeText(it.UIStatus), core.SanitizeText(string(it.Target))), innerW)
		if it.Drift != core.DriftNone && it.Drift != core.DriftClean {
			appendWrappedStyled(&detailLines, fmt.Sprintf("Drift:    %s", core.SanitizeText(string(it.Drift))), warnTextStyle, innerW)
		}
		appendWrappedPlain(&detailLines, fmt.Sprintf("Age:      %s", formatProposalAge(it.CreatedAt, time.Now())), innerW)
		appendWrappedPlain(&detailLines, fmt.Sprintf("Title:    %s", core.SanitizeText(it.Title)), innerW)
		appendWrappedPlain(&detailLines, fmt.Sprintf("Schedule: %s", core.SanitizeText(it.Schedule)), innerW)
		detailLines = append(detailLines, "")
		appendWrappedPlain(&detailLines, "Command text and SHA-256 content hash are intentionally omitted from remote --dump summaries (IN-1, IN-2).", innerW)
		appendWrappedPlain(&detailLines, "Review the unmasked artifact and approve directly on the subject host:", innerW)
		detailLines = append(detailLines, "")
		appendWrappedStyled(&detailLines, "  ssh -o UpdateHostKeys=no "+host, lipgloss.NewStyle().Foreground(softWhite).Bold(true), innerW)
		appendWrappedStyled(&detailLines, "  crolendar-inbox show-proposal "+core.SanitizeText(it.ID), lipgloss.NewStyle().Foreground(softWhite).Bold(true), innerW)
		appendWrappedStyled(&detailLines, "  crolendar-inbox approve --hash <hash-from-show-proposal> "+core.SanitizeText(it.ID), lipgloss.NewStyle().Foreground(softWhite).Bold(true), innerW)
		detailLines = append(detailLines, "")
		appendWrappedPlain(&detailLines, "Or, if signed central approval is enabled on this subject host (off by default):", innerW)
		appendWrappedStyled(&detailLines, "  crolendar approve-remote --host "+host+" "+core.SanitizeText(it.ID), lipgloss.NewStyle().Foreground(softWhite).Bold(true), innerW)
		detailLines = append(detailLines, "")
		appendWrappedStyled(&detailLines, "Updated when you reload (press [r]); Crolendar runs no daemon.", mutedTextStyle, innerW)

		availRows := height - len(lines) - 2
		if availRows < 3 {
			availRows = 3
		}
		maxScroll := len(detailLines) - availRows
		if maxScroll < 0 {
			maxScroll = 0
		}
		scroll := core.ClampInt(m.view.inboxScroll, 0, maxScroll)
		end := scroll + availRows
		if end > len(detailLines) {
			end = len(detailLines)
		}
		for _, dl := range detailLines[scroll:end] {
			lines = append(lines, dl)
		}
		return strings.Join(lines, "\n")

	case inboxModeReview:
		if m.view.inboxPreview == nil {
			lines = append(lines, errorTextStyle.Render("Unable to render proposal preview. Press Esc to return."))
			return strings.Join(lines, "\n")
		}
		prev := m.view.inboxPreview
		p := prev.Proposal
		statusStr := core.UIStatusLabel(p.State, prev.Drift)
		hashShort := p.ContentHash
		if len(hashShort) > 16 {
			hashShort = hashShort[:16]
		}

		var detailLines []string
		appendWrappedPlain(&detailLines, fmt.Sprintf("ID:       %s   Status: %s   Target: %s   Hash: %s...", p.ID, statusStr, p.Target, hashShort), innerW)
		appendWrappedPlain(&detailLines, fmt.Sprintf("Proposer: %s   Age: %s", core.FormatProposerDisplay(p.Proposer), formatProposalAge(p.CreatedAt, time.Now())), innerW)
		appendWrappedPlain(&detailLines, fmt.Sprintf("Title:       %s", core.SanitizeText(p.Job.Title)), innerW)
		destDisp := core.SanitizeText(prev.ArtifactTitle)
		if p.Target == core.ExportTargetK8sYAML && strings.TrimSpace(p.K8sOutputPath) == "" {
			destDisp = "<unset — press [o] to set and bind output path>"
		}
		appendWrappedPlain(&detailLines, fmt.Sprintf("Destination: %s", destDisp), innerW)
		if p.Target == core.ExportTargetK8sYAML {
			appendWrappedPlain(&detailLines, fmt.Sprintf("K8s NS:      %s", core.FormatK8sNamespaceDisplay(p.K8sNamespace)), innerW)
			appendWrappedPlain(&detailLines, fmt.Sprintf("K8s Image:   %s", core.FormatK8sImageDisplay(p.K8sImage)), innerW)
			appendWrappedPlain(&detailLines, fmt.Sprintf("K8s Defaults: %s", core.K8sManifestDefaultsSummary()), innerW)
		}
		if p.Reason != "" {
			appendWrappedPlain(&detailLines, fmt.Sprintf("Reason:      %s", core.SanitizeText(p.Reason)), innerW)
		}
		// Full command wrapped without truncation so zero characters can hide off-screen (EB-17).
		appendWrappedPlain(&detailLines, fmt.Sprintf("Command:     %s", core.SanitizeText(p.Command)), innerW)
		appendWrappedPlain(&detailLines, fmt.Sprintf("Schedule:    %s", core.SanitizeText(prev.HumanSchedule)), innerW)
		if prev.Drift == core.DriftDrifted {
			appendWrappedStyled(&detailLines, "Force-drift: required ([a]/[d] opens explicit drift confirmation)", warnTextStyle, innerW)
		} else {
			appendWrappedPlain(&detailLines, "Force-drift: no (clean/protected)", innerW)
		}
		if prev.FirstInPast {
			appendWrappedStyled(&detailLines, "Warning:  first occurrence is already in the past (EB-14)", warnTextStyle, innerW)
		}
		if len(prev.NextRuns) > 0 {
			var rParts []string
			for _, r := range prev.NextRuns {
				rParts = append(rParts, r.Local().Format("2006-01-02 15:04 MST"))
			}
			appendWrappedPlain(&detailLines, "Next 3:   "+strings.Join(rParts, " | "), innerW)
		} else {
			appendWrappedPlain(&detailLines, "Next 3:   (none in next 366 days)", innerW)
		}
		appendWrappedStyled(&detailLines, "Note:     First run is the next scheduled occurrence (never run on enable).", okTextStyle, innerW)
		switch prev.Drift {
		case core.DriftDrifted:
			appendWrappedStyled(&detailLines, "DRIFTED:  "+prev.DriftDetail, errorTextStyle, innerW)
		case core.DriftMissing:
			appendWrappedStyled(&detailLines, "MISSING:  "+prev.DriftDetail, warnTextStyle, innerW)
		case core.DriftUnknown:
			appendWrappedStyled(&detailLines, "UNKNOWN:  "+prev.DriftDetail, warnTextStyle, innerW)
		}
		if p.Export != nil && p.Export.FailedStep != "" {
			appendWrappedStyled(&detailLines, fmt.Sprintf("Failed step: %s (%s)", p.Export.FailedStep, p.Export.FailureError), errorTextStyle, innerW)
			if len(p.Export.WrittenPaths) > 0 {
				appendWrappedStyled(&detailLines, "Written artifacts: "+strings.Join(p.Export.WrittenPaths, ", "), warnTextStyle, innerW)
			}
		}
		detailLines = append(detailLines, "")
		appendWrappedStyled(&detailLines, "Exact Artifact ("+prev.ArtifactTitle+"):", lipgloss.NewStyle().Bold(true).Foreground(purple), innerW)
		for _, al := range strings.Split(strings.TrimRight(prev.ArtifactText, "\n"), "\n") {
			appendWrappedPlain(&detailLines, "  "+core.SanitizeText(al), innerW)
		}

		availRows := height - len(lines) - 2
		if availRows < 3 {
			availRows = 3
		}
		showScrollBar := len(detailLines) > availRows
		if showScrollBar && availRows > 3 {
			availRows--
		}
		maxScroll := len(detailLines) - availRows
		if maxScroll < 0 {
			maxScroll = 0
		}
		scroll := core.ClampInt(m.view.inboxScroll, 0, maxScroll)
		end := scroll + availRows
		if end > len(detailLines) {
			end = len(detailLines)
		}
		for _, dl := range detailLines[scroll:end] {
			lines = append(lines, dl)
		}
		if showScrollBar {
			lines = append(lines, mutedTextStyle.Render(fmt.Sprintf("Lines %d-%d of %d (j/k or PgUp/PgDn to inspect all lines)", scroll+1, end, len(detailLines))))
		}
		return strings.Join(lines, "\n")
	}

	// Default: Inbox list view (inboxModeList).
	remote := m.remoteInbox()
	if remote.HasRemoteHosts {
		lines = append(lines, mutedTextStyle.Render(truncateWidth("Remote inbox is updated when you reload (press [r]); Crolendar runs no daemon.", innerW)))
	}

	totalItems := len(m.view.proposals) + len(remote.Rows)
	if totalItems == 0 && len(remote.Notices) == 0 {
		lines = append(lines,
			"",
			mutedTextStyle.Render("No job proposals yet."),
			mutedTextStyle.Render("Press [n] to create a proposal, or connect an AI agent via `crolendar mcp`."),
		)
		return strings.Join(lines, "\n")
	}

	var listLines []string
	cursor := 0
	if totalItems > 0 {
		cursor = core.ClampInt(m.view.inboxCursor, 0, totalItems-1)
	}
	cursorLineIdx := 0
	now := time.Now()

	if len(m.view.proposals) > 0 {
		if remote.HasRemoteHosts {
			listLines = append(listLines, lipgloss.NewStyle().Bold(true).Foreground(softWhite).Render("LOCAL PROPOSALS"))
		}
		for i, p := range m.view.proposals {
			drift := m.view.proposalDrifts[p.ID]
			status := core.UIStatusLabel(p.State, drift)
			age := formatProposalAge(p.CreatedAt, now)
			prefix := "  "
			rowStyle := lipgloss.NewStyle().Foreground(softWhite)
			if i == cursor {
				prefix = "> "
				rowStyle = lipgloss.NewStyle().Foreground(white).Bold(true)
				cursorLineIdx = len(listLines)
			}
			proposerLabel := core.SanitizeText(p.Proposer)
			if core.ProposerIsSelfAsserted(p.Proposer) {
				proposerLabel = "self-asserted: " + proposerLabel
			}
			row := fmt.Sprintf("%s[%-14s] %-8s %-28s %-7s %s",
				prefix, status, string(p.Target), truncateWidth(proposerLabel, 28), age, core.SanitizeText(p.Job.Title))
			listLines = append(listLines, rowStyle.Render(truncateWidth(row, innerW)))
		}
	}

	if len(remote.Rows) > 0 || len(remote.Notices) > 0 {
		if len(listLines) > 0 {
			listLines = append(listLines, "")
		}
		listLines = append(listLines, lipgloss.NewStyle().Bold(true).Foreground(purple).Render("WAITING ON YOU (REMOTE — read-only)"))
		for _, n := range remote.Notices {
			st := warnTextStyle
			if n.Severity == alertError {
				st = errorTextStyle
			}
			listLines = append(listLines, st.Render(truncateWidth("  ! "+n.Text, innerW)))
		}
		for rIdx, rr := range remote.Rows {
			globalIdx := len(m.view.proposals) + rIdx
			age := formatProposalAge(rr.Item.CreatedAt, now)
			prefix := "  "
			rowStyle := lipgloss.NewStyle().Foreground(softWhite)
			if globalIdx == cursor {
				prefix = "> "
				rowStyle = lipgloss.NewStyle().Foreground(white).Bold(true)
				cursorLineIdx = len(listLines)
			}
			row := fmt.Sprintf("%s[%-12s] [%-14s] %-8s %-7s %s",
				prefix,
				truncateWidth(rr.HostDisplay, 12),
				truncateWidth(rr.Item.UIStatus, 14),
				string(rr.Item.Target),
				age,
				core.SanitizeText(rr.Item.Title),
			)
			listLines = append(listLines, rowStyle.Render(truncateWidth(row, innerW)))
		}
	}

	availRows := height - len(lines) - 1
	if availRows < 1 {
		availRows = 1
	}
	start := 0
	if cursorLineIdx >= availRows {
		start = cursorLineIdx - availRows + 1
	}
	end := start + availRows
	if end > len(listLines) {
		end = len(listLines)
	}
	for i := start; i < end; i++ {
		lines = append(lines, listLines[i])
	}
	return strings.Join(lines, "\n")
}
