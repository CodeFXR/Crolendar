package tui

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
	"github.com/CodeFXR/Crolendar/internal/sshinit"

	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

const (
	sidebarWidth        = 24
	sidebarCompactWidth = 20
	sidebarFullWidth    = sidebarWidth + 1 // sidebar + 1-col right border
	minTermWidth        = 44
	minTermHeight       = 14
)

type sessionState int

const (
	viewAgenda sessionState = iota
	viewMonth
	viewWeek
	viewDay
	viewHistory
	viewHosts
	viewInbox
	viewAlerts
	viewSettings
	viewCount
)

func (s sessionState) String() string {
	switch s {
	case viewAgenda:
		return "Agenda"
	case viewMonth:
		return "Month"
	case viewWeek:
		return "Week"
	case viewDay:
		return "Day"
	case viewHistory:
		return "History"
	case viewSettings:
		return "Settings"
	case viewHosts:
		return "Hosts"
	case viewInbox:
		return "Inbox"
	case viewAlerts:
		return "Alerts"
	default:
		return "Unknown"
	}
}

type providersLoadedMsg struct {
	gen     uint64
	result  core.ProviderLoadResult
	partial bool
	nextCh  <-chan providersLoadedMsg
}

type configSavedMsg struct {
	gen uint64
	err error
}

type hostTestMsg struct {
	gen    uint64
	target string
	res    core.SSHTestResult
}

type hostKeyInspMsg struct {
	gen    uint64
	target string
	insp   sshinit.HostKeyInspection
}

type hostKeyTrustMsg struct {
	gen     uint64
	target  string
	warning string
	err     error
}

type hostLocalKeysMsg struct {
	gen    uint64
	target string
	keys   sshinit.LocalKeyInfo
}

type hostRemoteArchMsg struct {
	gen    uint64
	target string
	info   sshinit.RemoteArchInfo
}

type hostExecDoneMsg struct {
	gen    uint64
	target string
	action string // "copy-id", "keygen", "host-key"
	err    error
}

// ViewState holds TUI-only layout, navigation, viewport, and Settings/Hosts edit state,
// cleanly separated from client-agnostic core.AppState.
type ViewState struct {
	state                         sessionState
	width, height                 int
	cursor                        time.Time
	cursorAnchorDay               int
	focusGrid                     bool
	viewport                      viewport.Model
	ready                         bool
	stickyHeader                  string
	loading                       bool
	loadingRemote                 bool
	loadGen                       uint64
	dataGen                       uint64
	saveGen                       uint64
	cache                         *tuiRenderCache
	input                         textinput.Model
	settingsState                 int // 0: Tree, 1: EditAlias, 2: EditColor, 3: EditGroupColor, 4: EditCentralPubKey, 5: ConfirmCentralApproval
	settingsCursor                int
	settingsExpanded              map[string]bool
	settingsEditKey               core.JobKey
	settingsEditGroupKey          string
	settingsInitialAlias          string
	settingsInitialColor          string
	settingsDraftAlias            string
	settingsCentralRotate         bool
	settingsCentralConfirmDisable bool
	settingsCentralDraftPub       string
	settingsCentralDraftFP        string
	settingsCentralDraftHostID    string
	settingsCentralExpectedPrev   core.CentralApprovalConfig
	settingsError                 string
	settingsNotice                string
	historyCursor                 int
	historyFailuresOnly           bool
	alertsCursor                  int
	alertsNotice                  string
	alertsGen                     uint64
	alertsCache                   *alertsCollectionCache
	alertSources                  map[string]string
	hostsState                    int // 0: List, 1: AddTarget, 2: AddLabel, 3: AddConfirm, 4: Relabel
	hostsCursor                   int
	hostsDraftTarget              string
	hostsDraftLabel               string
	hostsTesting                  bool
	hostTestGen                   uint64
	hostsTestResult               *core.SSHTestResult
	hostsInitBusy                 bool
	hostsInitExisting             bool
	hostsKeyInsp                  *sshinit.HostKeyInspection
	hostsLocalKeys                *sshinit.LocalKeyInfo
	hostsKeyCursor                int
	hostsRemoteArch               *sshinit.RemoteArchInfo
	hostsInitNotice               string
	hostsInitErr                  string
	hostLastResults               map[string]core.SSHTestResult
	hostsError                    string
	hostsNotice                   string
	sourceFilter                  string // "" means All scheduler sources; otherwise "cron", "systemd", "crolendar", "k8s"
	hostFilter                    string // "" means All hosts (local + remotes/clusters); otherwise "ssh:<host>" or "k8s:<ctx>"
	namespaceFilter               string // "" means All namespaces; filters inside cluster jobs (U-2)
	hideSystemDefaults            bool   // toggles visibility of OS-shipped system default timers
	mcpCronTitleMode              string // controls MCP cron title exposure: program (default), scrubbed, full (THR-02)
	showHelp                      bool
	showInspector                 bool
	showKubeConfirm               bool
	inspectorIdx                  int
	proposals                     []core.Proposal
	proposalDrifts                map[string]core.DriftState
	inboxState                    int
	inboxCursor                   int
	inboxScroll                   int
	inboxWorking                  bool
	inboxPreview                  *core.ProposalPreview
	inboxRemoteSelected           *remoteProposalRow
	inboxK8sPath                  string
	inboxDraftTitle               string
	inboxDraftCmd                 string
	inboxDraftSched               string
	inboxDriftAction              string
	inboxDriftScroll              int
	inboxDriftSeen                []bool
	inboxError                    string
	inboxNotice                   string
	inboxStoreErr                 string
	inboxWarnings                 []string
}

// Model is the Bubble Tea TUI client wrapping client-agnostic core.AppState
// alongside terminal-specific ViewState.
type Model struct {
	app                core.AppState
	view               ViewState
	appCtx             context.Context
	appCancel          context.CancelFunc
	hostTester         func(ctx context.Context, target string) core.SSHTestResult
	hostKeyInspector   func(ctx context.Context, target string) sshinit.HostKeyInspection
	hostKeyTruster     func(insp sshinit.HostKeyInspection) error
	localKeyInspector  func(ctx context.Context, target string) sshinit.LocalKeyInfo
	remoteArchDetector func(ctx context.Context, target, version string) sshinit.RemoteArchInfo
	execProcessFn      func(cmd *exec.Cmd, fn tea.ExecCallback) tea.Cmd
	exportOpts         core.ExportOptions
}

// NewModel constructs a Bubble Tea TUI model for the given client-agnostic AppState.
func NewModel(ctx context.Context, app core.AppState) Model {
	if ctx == nil {
		ctx = context.Background()
	}
	appCtx, appCancel := context.WithCancel(ctx)
	ti := textinput.New()
	ti.Cursor.Style = lipgloss.NewStyle().Foreground(purple)
	ti.CharLimit = 48
	ti.Width = 24

	if app.Overrides == nil {
		app.Overrides = make(map[core.JobKey]core.JobOverride)
	}
	if app.GroupOverrides == nil {
		app.GroupOverrides = make(map[string]string)
	}
	if app.ProviderLoader == nil && len(app.Providers) > 0 {
		app.ProviderLoader = core.NewProviderLoader(app.Providers)
	}

	titleMode, _ := core.NormalizeMCPCronTitleMode(app.MCPCronTitleMode)
	app.MCPCronTitleMode = titleMode
	m := Model{
		app:       app,
		appCtx:    appCtx,
		appCancel: appCancel,
		view: ViewState{
			state:              viewAgenda,
			cursor:             time.Now(),
			input:              ti,
			hideSystemDefaults: app.HideSystemDefaults,
			mcpCronTitleMode:   titleMode,
			cache:              &tuiRenderCache{},
			alertsCache:        &alertsCollectionCache{},
		},
	}
	if len(app.Providers) > 0 {
		m.view.loading = true
		m.view.loadGen = 1
	}
	if kp := m.pendingKubeConfirmProvider(); kp != nil {
		m.view.showKubeConfirm = true
		_ = core.DefaultSecurityAuditLogger().Emit(core.SecurityAuditInput{
			Event:      core.AuditEventK8sPreUse,
			Outcome:    core.AuditOutcomeAttempted,
			Channel:    core.AuditChannelTUI,
			TargetRef:  kubeProviderAuditTarget(kp),
			ReasonCode: "scope_warned",
		})
	}
	return m
}

func kubeProviderAuditTarget(kp core.PreUseConfirmableProvider) string {
	if jp, ok := kp.(core.JobProvider); ok && strings.TrimSpace(jp.Name()) != "" {
		return jp.Name()
	}
	return "k8s:pending"
}

func (m Model) pendingKubeConfirmProvider() core.PreUseConfirmableProvider {
	for _, p := range m.app.Providers {
		if cp, ok := p.(core.PreUseConfirmableProvider); ok && cp.NeedsPreUseConfirm() {
			return cp
		}
	}
	return nil
}

func renderKubeConfirmOverlay(m Model, availWidth, bodyHeight int) string {
	innerW := availWidth - 4
	if innerW < 24 {
		innerW = 24
	}
	warnText := "Kubernetes context pending confirmation."
	if kp := m.pendingKubeConfirmProvider(); kp != nil {
		if w := strings.TrimSpace(core.SanitizeText(kp.PreUseScopeWarning())); w != "" {
			warnText = w
		}
	}
	var lines []string
	appendWrappedStyled(&lines, "KUBERNETES PRE-USE SCOPE NOTICE", warnTextStyle.Bold(true), innerW)
	lines = append(lines, "")
	appendWrappedPlain(&lines, warnText, innerW)
	lines = append(lines, "")
	appendWrappedPlain(&lines, "Confirming here is a local TTY friction guard before Crolendar's first fetch for this context. It does not sandbox credential plugins or verify cluster identity.", innerW)
	lines = append(lines, "")
	appendWrappedStyled(&lines, "[y] Confirm read-only fetch   [n/Esc] Skip Kubernetes for now   [q] Quit", okTextStyle.Bold(true), innerW)
	return lipgloss.NewStyle().
		Width(availWidth).
		Height(bodyHeight).
		MaxHeight(bodyHeight).
		Padding(1, 2).
		Render(strings.Join(lines, "\n"))
}

// Run launches the interactive Bubble Tea alt-screen TUI client on top of app.
func Run(ctx context.Context, app core.AppState) error {
	m := NewModel(ctx, app)
	p := tea.NewProgram(m, tea.WithAltScreen())
	_, err := p.Run()
	return err
}

func newModel(jobs []core.JobSpec) Model {
	return NewModel(context.Background(), core.NewAppState(jobs, nil))
}

func newModelWithProviders(jobs []core.JobSpec, providers []core.JobProvider) Model {
	return NewModel(context.Background(), core.NewAppState(jobs, providers))
}

func loadProvidersCmd(ctx context.Context, loader *core.ProviderLoader, gen uint64) tea.Cmd {
	if ctx == nil {
		ctx = context.Background()
	}
	return func() tea.Msg {
		if loader == nil {
			return providersLoadedMsg{gen: gen}
		}
		return providersLoadedMsg{
			gen:    gen,
			result: loader.Load(ctx),
		}
	}
}

func loadProvidersProgressiveCmd(ctx context.Context, loader *core.ProviderLoader, gen uint64) tea.Cmd {
	if ctx == nil {
		ctx = context.Background()
	}
	return func() tea.Msg {
		if loader == nil {
			return providersLoadedMsg{gen: gen}
		}
		ch := make(chan providersLoadedMsg, 2)
		go func() {
			defer close(ch)
			final := loader.LoadProgressive(ctx, func(partial core.ProviderLoadResult) {
				ch <- providersLoadedMsg{
					gen:     gen,
					result:  partial,
					partial: true,
					nextCh:  ch,
				}
			})
			ch <- providersLoadedMsg{
				gen:    gen,
				result: final,
			}
		}()
		msg, ok := <-ch
		if !ok {
			return nil
		}
		return msg
	}
}

func waitProvidersMsgCmd(ch <-chan providersLoadedMsg) tea.Cmd {
	return func() tea.Msg {
		msg, ok := <-ch
		if !ok {
			return nil
		}
		return msg
	}
}

func saveConfigCmd(store *core.ConfigStore, gen uint64) tea.Cmd {
	return func() tea.Msg {
		return configSavedMsg{
			gen: gen,
			err: store.Flush(gen),
		}
	}
}

func testSSHHostCmd(ctx context.Context, tester func(context.Context, string) core.SSHTestResult, gen uint64, target string) tea.Cmd {
	if ctx == nil {
		ctx = context.Background()
	}
	if tester == nil {
		tester = core.TestSSHHost
	}
	return func() tea.Msg {
		res := tester(ctx, target)
		return hostTestMsg{
			gen:    gen,
			target: target,
			res:    res,
		}
	}
}

func inspectHostKeyCmd(ctx context.Context, fn func(context.Context, string) sshinit.HostKeyInspection, gen uint64, target string) tea.Cmd {
	if ctx == nil {
		ctx = context.Background()
	}
	if fn == nil {
		fn = sshinit.InspectHostKey
	}
	return func() tea.Msg {
		return hostKeyInspMsg{
			gen:    gen,
			target: target,
			insp:   fn(ctx, target),
		}
	}
}

func trustHostKeysCmd(fn func(sshinit.HostKeyInspection) error, gen uint64, target string, insp sshinit.HostKeyInspection) tea.Cmd {
	if fn != nil {
		return func() tea.Msg {
			return hostKeyTrustMsg{
				gen:    gen,
				target: target,
				err:    fn(insp),
			}
		}
	}
	return func() tea.Msg {
		warn, err := sshinit.TrustHostKeysWithActorResult(insp, "user:tui")
		return hostKeyTrustMsg{
			gen:     gen,
			target:  target,
			warning: warn,
			err:     err,
		}
	}
}

func inspectLocalKeysCmd(ctx context.Context, fn func(context.Context, string) sshinit.LocalKeyInfo, gen uint64, target string) tea.Cmd {
	if ctx == nil {
		ctx = context.Background()
	}
	if fn == nil {
		fn = sshinit.InspectLocalKeys
	}
	return func() tea.Msg {
		return hostLocalKeysMsg{
			gen:    gen,
			target: target,
			keys:   fn(ctx, target),
		}
	}
}

func detectRemoteArchCmd(ctx context.Context, fn func(context.Context, string, string) sshinit.RemoteArchInfo, gen uint64, target, version string) tea.Cmd {
	if ctx == nil {
		ctx = context.Background()
	}
	if fn == nil {
		fn = sshinit.DetectRemoteArch
	}
	return func() tea.Msg {
		return hostRemoteArchMsg{
			gen:    gen,
			target: target,
			info:   fn(ctx, target, version),
		}
	}
}

func (m *Model) resetHostsInitState() {
	m.view.hostsInitBusy = false
	m.view.hostsKeyInsp = nil
	m.view.hostsLocalKeys = nil
	m.view.hostsKeyCursor = 0
	m.view.hostsRemoteArch = nil
	m.view.hostsInitNotice = ""
	m.view.hostsInitErr = ""
}

func jobLipglossColor(j core.JobSpec) lipgloss.Color {
	return lipgloss.Color(j.DisplayColor())
}

// truncateWidth truncates s to fit within maxWidth terminal cells using
// grapheme-cluster width calculation matching Lipgloss, adding an ellipsis when cut.
func truncateWidth(s string, maxWidth int) string {
	s = core.SanitizeText(s)
	if maxWidth <= 0 || s == "" {
		return ""
	}
	if ansi.StringWidth(s) <= maxWidth {
		return s
	}
	if maxWidth == 1 {
		return ansi.Truncate(s, 1, "")
	}
	return ansi.Truncate(s, maxWidth, "…")
}

// DemoJobs returns generic in-memory sample jobs for TUI preview (--demo),
// delegating to core.DemoJobs so headless and non-TUI clients share the same fixtures.
func DemoJobs() []core.JobSpec {
	return core.DemoJobs()
}

func (m *Model) sanitizeLiveInput() {
	raw := m.view.input.Value()
	if raw == "" {
		return
	}
	clean := core.StripUnsafeInput(raw)
	if clean == raw {
		return
	}
	rawRunes := []rune(raw)
	pos := core.ClampInt(m.view.input.Position(), 0, len(rawRunes))
	cleanPrefix := core.StripUnsafeInput(string(rawRunes[:pos]))
	m.view.input.Reset()
	m.view.input.SetValue(clean)
	m.view.input.SetCursor(len([]rune(cleanPrefix)))
}

func (m Model) Init() tea.Cmd {
	cmds := []tea.Cmd{tea.Tick(time.Minute, func(t time.Time) tea.Msg { return t })}
	if len(m.app.Providers) > 0 {
		if len(m.app.Jobs) == 0 {
			cmds = append(cmds, loadProvidersProgressiveCmd(m.appCtx, m.app.ProviderLoader, m.view.loadGen))
		} else {
			cmds = append(cmds, loadProvidersCmd(m.appCtx, m.app.ProviderLoader, m.view.loadGen))
		}
	}
	if m.app.ProposalStore != nil {
		cmds = append(cmds, loadProposalsCmd(m.appCtx, m.app.ProposalStore, m.exportOpts))
	}
	return tea.Batch(cmds...)
}

func (m Model) currentSidebarWidth() int {
	if m.view.width > 0 && m.view.width < 60 {
		return sidebarCompactWidth
	}
	return sidebarWidth
}

func (m Model) layoutDimensions() (bodyHeight, availWidth int) {
	bodyHeight = m.view.height - 2 // reserve 2 lines for footer (border + status)
	if bodyHeight < 1 {
		bodyHeight = 1
	}
	availWidth = m.view.width - (m.currentSidebarWidth() + 1)
	if availWidth < 1 {
		availWidth = 1
	}
	return bodyHeight, availWidth
}

func (m Model) viewportHeight() int {
	bodyHeight, _ := m.layoutDimensions()
	vpHeight := bodyHeight - 3 // sticky Week/Day header is 3 lines
	if vpHeight < 1 {
		vpHeight = 1
	}
	return vpHeight
}

func (m *Model) syncInputWidth() {
	_, availWidth := m.layoutDimensions()
	w := availWidth - 17
	if w < 5 {
		w = 5
	}
	maxW := 48
	if m.view.settingsState == settingsModeEditCentralPubKey {
		maxW = 56
	}
	if w > maxW {
		w = maxW
	}
	if m.view.input.Width != w {
		m.view.input.Width = w
		if m.view.settingsState != 0 {
			pos := m.view.input.Position()
			val := m.view.input.Value()
			m.view.input.Reset()
			m.view.input.SetValue(val)
			m.view.input.SetCursor(pos)
		}
	}
}

func updateViewContent(m Model) Model {
	if !m.view.ready || m.view.width < minTermWidth || m.view.height < minTermHeight {
		return m
	}
	_, availWidth := m.layoutDimensions()
	switch m.view.state {
	case viewWeek:
		h, b := renderWeekView(m, availWidth)
		m.view.stickyHeader = h
		m.view.viewport.SetContent(b)
	case viewDay:
		h, b := renderDayView(m, availWidth)
		m.view.stickyHeader = h
		m.view.viewport.SetContent(b)
	default:
		m.view.stickyHeader = ""
	}
	return m
}

func (m Model) switchView(next sessionState, scrollToNow bool) Model {
	m.view.state = next
	m.view.settingsState = 0
	m.view.settingsEditKey = core.JobKey{}
	m.view.settingsEditGroupKey = ""
	m.view.settingsInitialAlias = ""
	m.view.settingsInitialColor = ""
	m.view.settingsDraftAlias = ""
	m.view.settingsError = ""
	m.view.settingsNotice = ""
	m.view.alertsNotice = ""
	m.view.hostsState = 0
	m.view.hostsDraftTarget = ""
	m.view.hostsDraftLabel = ""
	m.view.hostsTesting = false
	m.view.hostsTestResult = nil
	m.view.hostsInitExisting = false
	m.resetHostsInitState()
	m.view.hostsError = ""
	m.view.hostsNotice = ""
	m.view.input.CharLimit = 48
	m.view.input.Blur()
	if m.view.ready {
		_, availWidth := m.layoutDimensions()
		m.view.viewport.Width = availWidth
		m.view.viewport.Height = m.viewportHeight()
		m.syncInputWidth()
		m = updateViewContent(m)
		if scrollToNow && (m.view.state == viewWeek || m.view.state == viewDay) {
			m.scrollViewportToCurrentHour()
		}
	}
	return m
}

func (m *Model) scrollViewportToCurrentHour() {
	hour := time.Now().Hour() - 1
	if hour < 0 {
		hour = 0
	}
	m.view.viewport.SetYOffset(hour * 3)
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case providersLoadedMsg:
		if msg.gen < m.view.loadGen {
			return m, nil
		}
		var prevRowKey string
		var prevSelectedJobKey core.JobKey
		prevRows := m.settingsTreeRows()
		if len(prevRows) > 0 {
			pIdx := core.ClampInt(m.view.settingsCursor, 0, len(prevRows)-1)
			prevRowKey = prevRows[pIdx].key
			if prevRows[pIdx].kind == settingsRowJob {
				prevSelectedJobKey = prevRows[pIdx].jobKey
			}
		}

		if msg.partial {
			m.view.loading = true
			m.view.loadingRemote = true
		} else {
			m.view.loading = false
			m.view.loadingRemote = false
		}
		m.app.ApplyReload(msg.result)
		// Clear stale manual host-test snapshots for any SSH host whose live
		// provider status just refreshed, so a clean reload immediately replaces
		// prior failure text (e.g. after installing crolendar-core remotely).
		if len(m.view.hostLastResults) > 0 {
			for _, st := range msg.result.Statuses {
				if target, ok := strings.CutPrefix(st.Name, "ssh:"); ok {
					delete(m.view.hostLastResults, target)
				}
			}
		}
		if !msg.partial {
			m.view.hostsError = ""
		}
		m.view.dataGen++
		m.reconcileSourceFilter()

		// Re-track Settings tree cursor and any active inline edit across reload.
		if m.view.settingsState == settingsModeEditAlias || m.view.settingsState == settingsModeEditColor {
			if idx, ok := m.app.FindJobIndexByKey(m.view.settingsEditKey); ok {
				hk, sk := core.JobGroupKeys(m.app.Jobs[idx])
				m.ensureSettingsExpandedMap()
				m.view.settingsExpanded[hk] = true
				m.view.settingsExpanded[sk] = true
				rows := m.settingsTreeRows()
				if rIdx := m.findSettingsRowByJobKey(rows, m.view.settingsEditKey); rIdx >= 0 {
					m.view.settingsCursor = rIdx
				}
				if m.view.settingsState == settingsModeEditColor {
					ov, hadOv := m.app.Overrides[m.view.settingsEditKey]
					if (!hadOv || ov.Color == "") && m.view.input.Value() == m.view.settingsInitialColor {
						freshColor := m.app.EffectiveJob(m.app.Jobs[idx]).DisplayColor()
						if freshColor != m.view.settingsInitialColor {
							m.view.settingsInitialColor = freshColor
							m.view.input.SetValue(freshColor)
							m.view.input.CursorEnd()
						}
					}
				}
			} else {
				rows := m.settingsTreeRows()
				m.view.settingsCursor = core.ClampInt(m.view.settingsCursor, 0, len(rows)-1)
				m.view.settingsState = settingsModeTree
				m.view.settingsEditKey = core.JobKey{}
				m.view.settingsInitialAlias = ""
				m.view.settingsInitialColor = ""
				m.view.settingsDraftAlias = ""
				m.view.settingsError = "Job removed during refresh"
				m.view.input.Blur()
			}
		} else if m.view.settingsState == settingsModeEditGroupColor {
			rows := m.settingsTreeRows()
			if rIdx := m.findSettingsRowByKey(rows, m.view.settingsEditGroupKey); rIdx >= 0 {
				m.view.settingsCursor = rIdx
			} else {
				m.view.settingsCursor = core.ClampInt(m.view.settingsCursor, 0, len(rows)-1)
				m.view.settingsState = settingsModeTree
				m.view.settingsEditGroupKey = ""
				m.view.settingsInitialColor = ""
				m.view.input.Blur()
			}
		} else {
			rows := m.settingsTreeRows()
			if prevSelectedJobKey.ID != "" {
				if rIdx := m.findSettingsRowByJobKey(rows, prevSelectedJobKey); rIdx >= 0 {
					m.view.settingsCursor = rIdx
				} else {
					m.view.settingsCursor = core.ClampInt(m.view.settingsCursor, 0, len(rows)-1)
				}
			} else if prevRowKey != "" {
				if rIdx := m.findSettingsRowByKey(rows, prevRowKey); rIdx >= 0 {
					m.view.settingsCursor = rIdx
				} else {
					m.view.settingsCursor = core.ClampInt(m.view.settingsCursor, 0, len(rows)-1)
				}
			} else {
				m.view.settingsCursor = core.ClampInt(m.view.settingsCursor, 0, len(rows)-1)
			}
		}

		// Phone-style alert pruning: on a complete reload, drop any dismissed
		// alert fingerprint whose underlying issue is no longer active.
		var cmds []tea.Cmd
		if !msg.partial && m.syncDismissedAlerts() {
			if saveCmd := m.persistConfigIfAllowed(); saveCmd != nil {
				cmds = append(cmds, saveCmd)
			}
		}

		m = updateViewContent(m)
		if msg.partial && msg.nextCh != nil {
			cmds = append(cmds, waitProvidersMsgCmd(msg.nextCh))
		}
		if len(cmds) == 1 {
			return m, cmds[0]
		}
		if len(cmds) > 1 {
			return m, tea.Batch(cmds...)
		}
		return m, nil

	case configSavedMsg:
		if msg.gen < m.view.saveGen {
			return m, nil
		}
		if msg.err != nil {
			m.app.ConfigErr = core.SanitizeText(msg.err.Error())
			m.view.settingsError = "Save failed: " + m.app.ConfigErr
			m.view.settingsNotice = ""
			m.view.hostsError = "Save failed: " + m.app.ConfigErr
			m.view.hostsNotice = ""
		} else {
			m.app.ConfigErr = ""
			m.app.ConfigWarnings = nil
			m.view.settingsError = ""
			m.view.hostsError = ""
			if m.view.state == viewSettings {
				m.view.settingsNotice = "Saved settings"
			} else if m.view.state == viewHosts && m.view.hostsNotice == "Saving hosts..." {
				m.view.hostsNotice = "Saved hosts"
			}
		}
		return m, nil

	case hostTestMsg:
		if msg.gen < m.view.hostTestGen {
			return m, nil
		}
		m.view.hostsTesting = false
		resCopy := msg.res
		if m.view.hostLastResults == nil {
			m.view.hostLastResults = make(map[string]core.SSHTestResult)
		}
		m.view.hostLastResults[msg.target] = resCopy
		if m.view.hostsState == 3 && m.view.hostsDraftTarget == msg.target {
			m.view.hostsTestResult = &resCopy
			m.resetHostsInitState()
			switch resCopy.Kind {
			case core.SSHTestHostKey:
				m.view.hostsInitBusy = true
				return m, inspectHostKeyCmd(m.appCtx, m.hostKeyInspector, m.view.hostTestGen, msg.target)
			case core.SSHTestAuthFailed:
				m.view.hostsInitBusy = true
				return m, inspectLocalKeysCmd(m.appCtx, m.localKeyInspector, m.view.hostTestGen, msg.target)
			case core.SSHTestNoCrolendar:
				m.view.hostsInitBusy = true
				return m, detectRemoteArchCmd(m.appCtx, m.remoteArchDetector, m.view.hostTestGen, msg.target, m.app.Version)
			}
		} else if m.view.state == viewHosts {
			if resCopy.Kind == core.SSHTestOK || resCopy.Kind == core.SSHTestPartial || resCopy.Kind == core.SSHTestUnavailable {
				m.view.hostsNotice = fmt.Sprintf("%s: %s", msg.target, resCopy.Summary)
				m.view.hostsError = ""
			} else {
				m.view.hostsError = fmt.Sprintf("%s: %s", msg.target, resCopy.Summary)
				m.view.hostsNotice = ""
			}
		}
		return m, nil

	case hostKeyInspMsg:
		if msg.gen < m.view.hostTestGen || m.view.hostsState != 3 || m.view.hostsDraftTarget != msg.target {
			return m, nil
		}
		m.view.hostsInitBusy = false
		inspCopy := msg.insp
		m.view.hostsKeyInsp = &inspCopy
		return m, nil

	case hostKeyTrustMsg:
		if msg.gen < m.view.hostTestGen || m.view.hostsState != 3 || m.view.hostsDraftTarget != msg.target {
			return m, nil
		}
		m.view.hostsInitBusy = false
		if msg.err != nil {
			m.view.hostsInitErr = core.SanitizeText(msg.err.Error())
			return m, nil
		}
		m.resetHostsInitState()
		if msg.warning != "" {
			m.view.hostsInitNotice = core.SanitizeText(msg.warning) + " Re-testing SSH..."
		} else {
			m.view.hostsInitNotice = "Host key saved to known_hosts; re-testing SSH..."
		}
		m.view.hostsTesting = true
		m.view.hostsTestResult = nil
		m.view.hostTestGen++
		return m, testSSHHostCmd(m.appCtx, m.hostTester, m.view.hostTestGen, msg.target)

	case hostLocalKeysMsg:
		if msg.gen < m.view.hostTestGen || m.view.hostsState != 3 || m.view.hostsDraftTarget != msg.target {
			return m, nil
		}
		m.view.hostsInitBusy = false
		keysCopy := msg.keys
		m.view.hostsLocalKeys = &keysCopy
		m.view.hostsKeyCursor = 0
		return m, nil

	case hostRemoteArchMsg:
		if msg.gen < m.view.hostTestGen || m.view.hostsState != 3 || m.view.hostsDraftTarget != msg.target {
			return m, nil
		}
		m.view.hostsInitBusy = false
		infoCopy := msg.info
		m.view.hostsRemoteArch = &infoCopy
		return m, nil

	case hostExecDoneMsg:
		if msg.gen < m.view.hostTestGen || m.view.hostsState != 3 || m.view.hostsDraftTarget != msg.target {
			return m, nil
		}
		m.view.hostsInitBusy = false
		if msg.action == "keygen" {
			if msg.err != nil {
				m.view.hostsInitErr = fmt.Sprintf("ssh-keygen exited with error: %s", core.SanitizeText(msg.err.Error()))
				return m, nil
			}
			m.view.hostsInitErr = ""
			m.view.hostsInitNotice = "SSH key generated; checking local keys..."
			m.view.hostsInitBusy = true
			return m, inspectLocalKeysCmd(m.appCtx, m.localKeyInspector, m.view.hostTestGen, msg.target)
		}
		if msg.err != nil {
			m.view.hostsInitErr = fmt.Sprintf("OpenSSH (%s) exited with error: %s", msg.action, core.SanitizeText(msg.err.Error()))
		} else {
			m.view.hostsInitErr = ""
			m.view.hostsInitNotice = "OpenSSH completed; re-testing SSH..."
		}
		m.view.hostsTesting = true
		m.view.hostsTestResult = nil
		m.view.hostTestGen++
		return m, testSSHHostCmd(m.appCtx, m.hostTester, m.view.hostTestGen, msg.target)

	case proposalsLoadedMsg:
		m.view.inboxWarnings = core.SanitizeAndCapWarnings(msg.warnings)
		m.view.alertsGen++
		if msg.err != nil {
			m.view.inboxStoreErr = core.SanitizeText(msg.err.Error())
		} else {
			m.view.inboxStoreErr = ""
			m.view.proposals = msg.proposals
			m.view.proposalDrifts = msg.drifts
			if m.view.inboxCursor >= len(m.view.proposals) && len(m.view.proposals) > 0 {
				m.view.inboxCursor = len(m.view.proposals) - 1
			}
			if m.view.inboxState == inboxModeReview && len(m.view.proposals) > 0 {
				m.openProposalReview(m.view.inboxCursor)
			}
		}
		return m, nil

	case proposalActionMsg:
		m.view.inboxWorking = false
		warnSuffix := ""
		if len(msg.auditWarnings) > 0 {
			warnSuffix = " | WARNING: " + core.SanitizeText(strings.Join(msg.auditWarnings, "; "))
		}
		if msg.err != nil {
			m.view.inboxError = core.SanitizeText(msg.err.Error()) + warnSuffix
			m.view.inboxNotice = ""
		} else {
			m.view.inboxError = ""
			m.view.inboxNotice = core.SanitizeText(msg.summary) + warnSuffix
		}
		var cmds []tea.Cmd
		if m.app.ProposalStore != nil {
			cmds = append(cmds, loadProposalsCmd(m.appCtx, m.app.ProposalStore, m.exportOpts))
		}
		if len(m.app.Providers) > 0 && !m.view.loading {
			m.view.loadGen++
			m.view.loading = true
			cmds = append(cmds, loadProvidersCmd(m.appCtx, m.app.ProviderLoader, m.view.loadGen))
		}
		return m, tea.Batch(cmds...)

	case time.Time:
		m = updateViewContent(m)
		return m, tea.Tick(time.Minute, func(t time.Time) tea.Msg { return t })

	case tea.WindowSizeMsg:
		m.view.width, m.view.height = msg.Width, msg.Height
		m.view.inboxDriftSeen = nil
		if m.view.state == viewInbox && m.view.inboxState == inboxModeConfirmDrift {
			m.markInboxDriftVisibleSeen()
		}
		_, availWidth := m.layoutDimensions()
		vpHeight := m.viewportHeight()

		if !m.view.ready {
			m.view.viewport = viewport.New(availWidth, vpHeight)
			m.view.ready = true
			m.syncInputWidth()
			m = updateViewContent(m)
			if m.view.state == viewWeek || m.view.state == viewDay {
				m.scrollViewportToCurrentHour()
			}
		} else {
			m.view.viewport.Width = availWidth
			m.view.viewport.Height = vpHeight
			m.syncInputWidth()
			m = updateViewContent(m)
		}
		return m, nil

	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			if m.appCancel != nil {
				m.appCancel()
			}
			return m, tea.Quit
		}

		// Handle Settings / Hosts inline text editing first so keys like 'q' or numbers type normally.
		if m.view.state == viewSettings && m.view.settingsState != 0 {
			return m.handleSettingsInput(msg)
		}
		if m.view.state == viewHosts && m.view.hostsState != 0 {
			return m.handleHostsInput(msg)
		}
		if m.view.state == viewInbox && m.view.inboxState != inboxModeList {
			return m.handleInboxInput(msg)
		}

		// Handle modal overlays (Kube pre-use confirm / Help / Job Inspector) before normal navigation.
		if m.view.showKubeConfirm {
			switch msg.String() {
			case "y", "Y", "enter":
				if kp := m.pendingKubeConfirmProvider(); kp != nil {
					if aErr := core.DefaultSecurityAuditLogger().Emit(core.SecurityAuditInput{
						Event:      core.AuditEventK8sPreUse,
						Outcome:    core.AuditOutcomeSuccess,
						Channel:    core.AuditChannelTUI,
						TargetRef:  kubeProviderAuditTarget(kp),
						ReasonCode: "tty_confirmed",
					}); aErr != nil {
						m.view.alertsNotice = "Refused Kubernetes fetch: required security audit write failed"
						m.view.showKubeConfirm = false
						return m, nil
					}
					kp.ConfirmPreUse()
				}
				m.view.showKubeConfirm = false
				if m.app.ProviderLoader != nil && len(m.app.Providers) > 0 {
					m.view.loadGen++
					m.view.loading = true
					m.view.loadingRemote = false
					return m, loadProvidersCmd(m.appCtx, m.app.ProviderLoader, m.view.loadGen)
				}
			case "n", "N", "esc":
				if kp := m.pendingKubeConfirmProvider(); kp != nil {
					if aErr := core.DefaultSecurityAuditLogger().Emit(core.SecurityAuditInput{
						Event:      core.AuditEventK8sPreUse,
						Outcome:    core.AuditOutcomeDenied,
						Channel:    core.AuditChannelTUI,
						TargetRef:  kubeProviderAuditTarget(kp),
						ReasonCode: "tty_declined",
					}); aErr != nil {
						m.view.alertsNotice = "Security audit warning (k8s.preuse_decision): " + core.FormatSafeError(aErr)
					}
				}
				m.view.showKubeConfirm = false
			case "q":
				if m.appCancel != nil {
					m.appCancel()
				}
				return m, tea.Quit
			}
			return m, nil
		}
		if m.view.showHelp {
			switch msg.String() {
			case "?", "esc", "enter", "q":
				m.view.showHelp = false
			}
			return m, nil
		}
		if m.view.showInspector {
			jobs := m.inspectableJobs()
			switch msg.String() {
			case "i", "esc", "enter":
				m.view.showInspector = false
			case "q":
				if m.appCancel != nil {
					m.appCancel()
				}
				return m, tea.Quit
			case "j", "down", "n", "right", "l":
				if len(jobs) > 1 {
					m.view.inspectorIdx = (m.view.inspectorIdx + 1) % len(jobs)
				}
			case "k", "up", "p", "left", "h":
				if len(jobs) > 1 {
					m.view.inspectorIdx = (m.view.inspectorIdx - 1 + len(jobs)) % len(jobs)
				}
			}
			return m, nil
		}

		switch msg.String() {
		case "q":
			if m.appCancel != nil {
				m.appCancel()
			}
			return m, tea.Quit
		case "?":
			m.view.showHelp = true
			return m, nil
		case "K":
			if kp := m.pendingKubeConfirmProvider(); kp != nil {
				m.view.showKubeConfirm = true
				_ = core.DefaultSecurityAuditLogger().Emit(core.SecurityAuditInput{
					Event:      core.AuditEventK8sPreUse,
					Outcome:    core.AuditOutcomeAttempted,
					Channel:    core.AuditChannelTUI,
					TargetRef:  kubeProviderAuditTarget(kp),
					ReasonCode: "scope_warned",
				})
			}
			return m, nil
		case "i":
			m.view.showInspector = true
			m.view.inspectorIdx = 0
			return m, nil
		case "f":
			m.cycleSourceFilter(1)
			m = updateViewContent(m)
			return m, nil
		case "F":
			m.cycleSourceFilter(-1)
			m = updateViewContent(m)
			return m, nil
		case "g":
			m.cycleHostFilter(1)
			m = updateViewContent(m)
			return m, nil
		case "G":
			m.cycleHostFilter(-1)
			m = updateViewContent(m)
			return m, nil
		case "n":
			if m.view.state == viewInbox {
				m.view.focusGrid = true
				return m.handleInboxListKey(msg)
			}
			if len(m.clusterNamespaces()) > 0 {
				m.cycleNamespaceFilter(1)
				m = updateViewContent(m)
			}
			return m, nil
		case "N":
			if len(m.clusterNamespaces()) > 0 {
				m.cycleNamespaceFilter(-1)
				m = updateViewContent(m)
			}
			return m, nil
		case "0":
			if m.view.sourceFilter != "" || m.view.hostFilter != "" || m.view.namespaceFilter != "" {
				m.view.sourceFilter = ""
				m.view.hostFilter = ""
				m.view.namespaceFilter = ""
				m.view.inspectorIdx = 0
				m = updateViewContent(m)
			}
			return m, nil
		case "s":
			m.view.hideSystemDefaults = !m.view.hideSystemDefaults
			m.app.HideSystemDefaults = m.view.hideSystemDefaults
			m.view.inspectorIdx = 0
			m = updateViewContent(m)
			if m.app.ConfigStore != nil && !m.app.ConfigLoadFailed {
				m.view.saveGen++
				m.app.ConfigStore.EnqueueFull(m.view.saveGen, m.app.ConfigSnapshot())
				return m, saveConfigCmd(m.app.ConfigStore, m.view.saveGen)
			}
			return m, nil
		case "1":
			return m.switchView(viewAgenda, false), nil
		case "2":
			return m.switchView(viewMonth, false), nil
		case "3":
			return m.switchView(viewWeek, true), nil
		case "4":
			return m.switchView(viewDay, true), nil
		case "5":
			m = m.switchView(viewHistory, false)
			m.view.focusGrid = true
			return m, nil
		case "6":
			m = m.switchView(viewHosts, false)
			m.view.focusGrid = true
			return m, nil
		case "7":
			m = m.switchView(viewInbox, false)
			m.view.focusGrid = true
			if m.app.ProposalStore != nil {
				return m, loadProposalsCmd(m.appCtx, m.app.ProposalStore, m.exportOpts)
			}
			return m, nil
		case "8":
			m = m.switchView(viewAlerts, false)
			m.view.focusGrid = true
			return m, nil
		case "9":
			m = m.switchView(viewSettings, false)
			m.view.focusGrid = true
			return m, nil
		case "r":
			var cmds []tea.Cmd
			if len(m.app.Providers) > 0 && !m.view.loading {
				m.view.loadGen++
				m.view.loading = true
				cmds = append(cmds, loadProvidersCmd(m.appCtx, m.app.ProviderLoader, m.view.loadGen))
			}
			if m.app.ProposalStore != nil {
				cmds = append(cmds, loadProposalsCmd(m.appCtx, m.app.ProposalStore, m.exportOpts))
			}
			if len(cmds) > 0 {
				return m, tea.Batch(cmds...)
			}
			return m, nil
		case "t":
			if m.view.state == viewHosts {
				return m.triggerSelectedHostTest()
			}
			if m.view.state != viewSettings {
				m.view.cursor = time.Now()
				m.view.cursorAnchorDay = 0
				m = updateViewContent(m)
				if m.view.state == viewWeek || m.view.state == viewDay {
					m.scrollViewportToCurrentHour()
				}
			}
			return m, nil
		case "tab":
			m.view.focusGrid = !m.view.focusGrid
			m.view.settingsError = ""
			m.view.settingsNotice = ""
			m = updateViewContent(m)
			return m, nil
		}

		if !m.view.focusGrid {
			return m.handleSidebarKey(msg)
		}
		return m.handleGridKey(msg)

	default:
		if (m.view.state == viewSettings && m.view.settingsState != 0) ||
			(m.view.state == viewHosts && (m.view.hostsState == 1 || m.view.hostsState == 2 || m.view.hostsState == 4)) ||
			(m.view.state == viewInbox && (m.view.inboxState >= inboxModeK8sPath && m.view.inboxState <= inboxModeNewTarget)) {
			var cmd tea.Cmd
			m.view.input, cmd = m.view.input.Update(msg)
			m.sanitizeLiveInput()
			return m, cmd
		}
	}
	return m, nil
}

func (m Model) handleSettingsInput(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.Type == tea.KeyEsc {
		m.view.settingsState = settingsModeTree
		m.view.settingsEditKey = core.JobKey{}
		m.view.settingsEditGroupKey = ""
		m.view.settingsInitialAlias = ""
		m.view.settingsInitialColor = ""
		m.view.settingsDraftAlias = ""
		m.view.settingsCentralRotate = false
		m.view.settingsCentralConfirmDisable = false
		m.view.settingsCentralDraftPub = ""
		m.view.settingsCentralDraftFP = ""
		m.view.settingsCentralDraftHostID = ""
		m.view.settingsCentralExpectedPrev = core.CentralApprovalConfig{}
		m.view.settingsError = ""
		m.view.input.CharLimit = 48
		m.view.input.Blur()
		return m, nil
	}

	if msg.Type == tea.KeyEnter {
		if m.view.settingsState == settingsModeEditCentralPubKey {
			return m.submitCentralApprovalPubKey()
		}
		if m.view.settingsState == settingsModeConfirmCentralApproval {
			return m.confirmCentralApprovalChange()
		}
		if m.view.settingsState == settingsModeEditGroupColor {
			rawVal := strings.TrimSpace(m.view.input.Value())
			if m.app.GroupOverrides == nil {
				m.app.GroupOverrides = make(map[string]string)
			}
			if rawVal == "" {
				delete(m.app.GroupOverrides, m.view.settingsEditGroupKey)
			} else {
				hex, ok := core.NormalizeHexColor(rawVal)
				if !ok {
					m.view.settingsError = "Invalid color: use #RGB or #RRGGBB"
					return m, nil
				}
				m.app.GroupOverrides[m.view.settingsEditGroupKey] = hex
			}
			m.view.dataGen++
			m.view.settingsEditGroupKey = ""
			m.view.settingsInitialColor = ""
			m.view.settingsError = ""
			m.view.settingsState = settingsModeTree
			m.view.input.CharLimit = 48
			m.view.input.Blur()
			if cmd := m.persistConfigIfAllowed(); cmd != nil {
				m.view.settingsNotice = "Saving settings..."
				return m, cmd
			}
			if m.app.ConfigStore != nil && m.app.ConfigLoadFailed {
				m.view.settingsNotice = "Updated in-memory only (fix config error first)"
				return m, nil
			}
			m.view.settingsNotice = "Updated group color"
			return m, nil
		}

		rawJob, ok := m.app.FindJobByKey(m.view.settingsEditKey)
		if !ok {
			m.view.settingsState = settingsModeTree
			m.view.settingsEditKey = core.JobKey{}
			m.view.settingsInitialAlias = ""
			m.view.settingsInitialColor = ""
			m.view.settingsDraftAlias = ""
			m.view.settingsError = "Job no longer available"
			m.view.input.CharLimit = 48
			m.view.input.Blur()
			return m, nil
		}
		job := m.app.EffectiveJob(rawJob)
		if m.view.settingsState == settingsModeEditAlias {
			m.view.settingsDraftAlias = core.SanitizeText(m.view.input.Value())
			m.view.settingsInitialColor = job.DisplayColor()
			m.view.settingsError = ""
			m.view.settingsState = settingsModeEditColor
			m.view.input.CharLimit = 16
			m.view.input.SetValue(m.view.settingsInitialColor)
			m.view.input.CursorEnd()
			return m, nil
		}
		if m.view.settingsState == settingsModeEditColor {
			rawColor := strings.TrimSpace(m.view.input.Value())
			var hex string
			if rawColor != "" {
				var ok bool
				hex, ok = core.NormalizeHexColor(rawColor)
				if !ok {
					m.view.settingsError = "Invalid color: use #RGB or #RRGGBB"
					return m, nil
				}
			}
			if m.app.Overrides == nil {
				m.app.Overrides = make(map[core.JobKey]core.JobOverride)
			}
			prevOv, hadPrev := m.app.Overrides[m.view.settingsEditKey]
			hasAlias := true
			aliasVal := m.view.settingsDraftAlias
			if m.view.settingsDraftAlias == core.SanitizeText(m.view.settingsInitialAlias) {
				if hadPrev {
					hasAlias = prevOv.HasAlias
					aliasVal = prevOv.Alias
				} else {
					hasAlias = false
					aliasVal = ""
				}
			} else if m.view.settingsDraftAlias == "" {
				hasAlias = core.SanitizeText(rawJob.Alias) != ""
				aliasVal = ""
			}
			colorVal := hex
			if rawColor != "" && hex == m.view.settingsInitialColor {
				if hadPrev {
					colorVal = prevOv.Color
				} else {
					colorVal = ""
				}
			}
			if !hasAlias && colorVal == "" {
				delete(m.app.Overrides, m.view.settingsEditKey)
			} else {
				m.app.Overrides[m.view.settingsEditKey] = core.JobOverride{
					Alias:    aliasVal,
					HasAlias: hasAlias,
					Color:    colorVal,
				}
			}
			m.view.dataGen++
			if rIdx := m.findSettingsRowByJobKey(m.settingsTreeRows(), m.view.settingsEditKey); rIdx >= 0 {
				m.view.settingsCursor = rIdx
			}
			m.view.settingsEditKey = core.JobKey{}
			m.view.settingsInitialAlias = ""
			m.view.settingsInitialColor = ""
			m.view.settingsDraftAlias = ""
			m.view.settingsError = ""
			m.view.settingsState = settingsModeTree
			m.view.input.CharLimit = 48
			m.view.input.Blur()
			if m.app.ConfigStore != nil && !m.app.ConfigLoadFailed {
				m.view.saveGen++
				m.app.ConfigStore.EnqueueFull(m.view.saveGen, m.app.ConfigSnapshot())
				m.view.settingsNotice = "Saving settings..."
				return m, saveConfigCmd(m.app.ConfigStore, m.view.saveGen)
			}
			if m.app.ConfigStore != nil && m.app.ConfigLoadFailed {
				m.view.settingsNotice = "Updated in-memory only (fix config error first)"
				return m, nil
			}
			m.view.settingsNotice = "Updated in-memory settings"
			return m, nil
		}
	}

	if msg.Type == tea.KeyRunes && len(msg.Runes) > 0 {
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
	m.view.settingsError = ""
	return m, cmd
}

func (m Model) handleSidebarKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "up", "k":
		next := sessionState((int(m.view.state) - 1 + int(viewCount)) % int(viewCount))
		m = m.switchView(next, true)
		if next == viewInbox && m.app.ProposalStore != nil {
			return m, loadProposalsCmd(m.appCtx, m.app.ProposalStore, m.exportOpts)
		}
		return m, nil
	case "down", "j":
		next := sessionState((int(m.view.state) + 1) % int(viewCount))
		m = m.switchView(next, true)
		if next == viewInbox && m.app.ProposalStore != nil {
			return m, loadProposalsCmd(m.appCtx, m.app.ProposalStore, m.exportOpts)
		}
		return m, nil
	case "enter", "right", "l":
		m.view.focusGrid = true
		m = updateViewContent(m)
		return m, nil
	case "a", "e", "d", "x":
		if m.view.state == viewHosts {
			m.view.focusGrid = true
			return m.handleHostsListKey(msg)
		}
		if m.view.state == viewAlerts && (msg.String() == "d" || msg.String() == "x") {
			m.view.focusGrid = true
			return m.handleAlertsListKey(msg)
		}
		if m.view.state == viewHistory && msg.String() == "e" {
			m.view.focusGrid = true
			return m.handleHistoryListKey(msg)
		}
	case "c", "C":
		if m.view.state == viewAlerts {
			m.view.focusGrid = true
			return m.handleAlertsListKey(msg)
		}
	case "n":
		if m.view.state == viewInbox {
			m.view.focusGrid = true
			return m.handleInboxListKey(msg)
		}
	}
	return m, nil
}

func (m Model) triggerSelectedHostTest() (tea.Model, tea.Cmd) {
	rows := m.hostRows()
	if len(rows) == 0 {
		return m, nil
	}
	idx := core.ClampInt(m.view.hostsCursor, 0, len(rows)-1)
	target := rows[idx].Target
	m.view.hostsDraftTarget = target
	m.view.hostsTesting = true
	m.view.hostTestGen++
	m.view.hostsError = ""
	m.view.hostsNotice = fmt.Sprintf("Testing %s...", target)
	return m, testSSHHostCmd(m.appCtx, m.hostTester, m.view.hostTestGen, target)
}

func (m Model) handleHostsInput(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if msg.Type == tea.KeyEsc {
		m.view.hostsState = 0
		m.view.hostsDraftTarget = ""
		m.view.hostsDraftLabel = ""
		m.view.hostsTesting = false
		m.view.hostsTestResult = nil
		m.view.hostsInitExisting = false
		m.resetHostsInitState()
		m.view.hostsError = ""
		m.view.input.CharLimit = 48
		m.view.input.Blur()
		return m, nil
	}

	if m.view.hostsState == 3 {
		execFn := m.execProcessFn
		if execFn == nil {
			execFn = tea.ExecProcess
		}
		switch msg.String() {
		case "t":
			m.view.hostsTesting = true
			m.view.hostsTestResult = nil
			m.resetHostsInitState()
			m.view.hostTestGen++
			return m, testSSHHostCmd(m.appCtx, m.hostTester, m.view.hostTestGen, m.view.hostsDraftTarget)
		case "y":
			// Strictly allowed ONLY when host key is genuinely unknown (never on HostKeyChanged, TR-1)
			// AND the terminal is large enough to render every scanned fingerprint untruncated (F1).
			if m.view.hostsKeyInsp != nil && m.view.hostsKeyInsp.State == sshinit.HostKeyUnknown && !m.view.hostsInitBusy {
				bodyHeight, availWidth := m.layoutDimensions()
				if _, fits := hostsUnknownKeyCanTrust(m, availWidth, bodyHeight); !fits {
					m.view.hostsInitErr = fmt.Sprintf("Terminal too small to display all %d host-key fingerprint(s) untruncated; enlarge terminal before trusting.", len(m.view.hostsKeyInsp.Keys))
					return m, nil
				}
				m.view.hostsInitBusy = true
				m.view.hostsInitErr = ""
				m.view.hostsInitNotice = "Appending host key to known_hosts..."
				insp := *m.view.hostsKeyInsp
				return m, trustHostKeysCmd(m.hostKeyTruster, m.view.hostTestGen, m.view.hostsDraftTarget, insp)
			}
			return m, nil
		case "o":
			if m.view.hostsKeyInsp != nil && m.view.hostsKeyInsp.State == sshinit.HostKeyViaProxy && !m.view.hostsInitBusy {
				if err := sshinit.RecordProxyHostKeyHandoff(m.view.hostsDraftTarget, m.view.hostsKeyInsp.KnownHostsPath, "user:tui"); err != nil {
					m.view.hostsInitErr = "Audit log error: " + core.FormatSafeError(err)
					return m, nil
				}
				cmd, err := sshinit.BuildInteractiveHostKeyCmd(m.view.hostsDraftTarget)
				if err != nil {
					m.view.hostsInitErr = core.SanitizeText(err.Error())
					return m, nil
				}
				gen := m.view.hostTestGen
				target := m.view.hostsDraftTarget
				m.view.hostsInitBusy = true
				m.view.hostsInitErr = ""
				return m, execFn(cmd, func(err error) tea.Msg {
					return hostExecDoneMsg{gen: gen, target: target, action: "host-key", err: err}
				})
			}
			return m, nil
		case "up":
			if m.view.hostsTestResult != nil && m.view.hostsTestResult.Kind == core.SSHTestAuthFailed &&
				m.view.hostsLocalKeys != nil && !m.view.hostsInitBusy {
				cands := m.view.hostsLocalKeys.Candidates()
				if len(cands) > 1 {
					m.view.hostsKeyCursor = (m.view.hostsKeyCursor - 1 + len(cands)) % len(cands)
				}
			}
			return m, nil
		case "down", "j":
			if m.view.hostsTestResult != nil && m.view.hostsTestResult.Kind == core.SSHTestAuthFailed &&
				m.view.hostsLocalKeys != nil && !m.view.hostsInitBusy {
				cands := m.view.hostsLocalKeys.Candidates()
				if len(cands) > 1 {
					m.view.hostsKeyCursor = (m.view.hostsKeyCursor + 1) % len(cands)
				}
			}
			return m, nil
		case "c":
			if m.view.hostsTestResult != nil && m.view.hostsTestResult.Kind == core.SSHTestAuthFailed &&
				m.view.hostsLocalKeys != nil && !m.view.hostsInitBusy {
				cands := m.view.hostsLocalKeys.Candidates()
				if len(cands) == 0 {
					m.view.hostsInitErr = "No selectable single SSH public key available."
					return m, nil
				}
				idx := core.ClampInt(m.view.hostsKeyCursor, 0, len(cands)-1)
				cmd, cleanup, err := sshinit.PrepareCopyIDCmd(m.view.hostsDraftTarget, cands[idx])
				if err != nil {
					m.view.hostsInitErr = core.SanitizeText(err.Error())
					return m, nil
				}
				gen := m.view.hostTestGen
				target := m.view.hostsDraftTarget
				m.view.hostsInitBusy = true
				m.view.hostsInitErr = ""
				return m, execFn(cmd, func(err error) tea.Msg {
					cleanup()
					return hostExecDoneMsg{gen: gen, target: target, action: "copy-id", err: err}
				})
			}
			return m, nil
		case "k":
			if m.view.hostsTestResult != nil && m.view.hostsTestResult.Kind == core.SSHTestAuthFailed &&
				m.view.hostsLocalKeys != nil && !m.view.hostsInitBusy {
				cands := m.view.hostsLocalKeys.Candidates()
				if len(cands) > 1 {
					m.view.hostsKeyCursor = (m.view.hostsKeyCursor - 1 + len(cands)) % len(cands)
					return m, nil
				}
				if len(cands) == 0 {
					cmd, err := sshinit.BuildKeygenCmd(m.view.hostsLocalKeys.DefaultPath)
					if err != nil {
						m.view.hostsInitErr = core.SanitizeText(err.Error())
						return m, nil
					}
					gen := m.view.hostTestGen
					target := m.view.hostsDraftTarget
					m.view.hostsInitBusy = true
					m.view.hostsInitErr = ""
					return m, execFn(cmd, func(err error) tea.Msg {
						return hostExecDoneMsg{gen: gen, target: target, action: "keygen", err: err}
					})
				}
			}
			return m, nil
		case "enter":
			target := m.view.hostsDraftTarget
			label := m.view.hostsDraftLabel
			existing := m.view.hostsInitExisting
			if !existing {
				if _, err := m.app.UpsertConfigHost(target, label); err != nil {
					m.view.hostsError = core.SanitizeText(err.Error())
					return m, nil
				}
				m.view.alertsGen++
			}
			m.view.hostsState = 0
			m.view.hostsDraftTarget = ""
			m.view.hostsDraftLabel = ""
			m.view.hostsTesting = false
			m.view.hostsTestResult = nil
			m.view.hostsInitExisting = false
			m.resetHostsInitState()
			m.view.hostsError = ""
			m.view.input.CharLimit = 48
			rows := m.hostRows()
			for i, r := range rows {
				if r.Target == target {
					m.view.hostsCursor = i
					break
				}
			}

			var cmds []tea.Cmd
			if !existing {
				if m.app.ConfigStore != nil && !m.app.ConfigLoadFailed {
					m.view.saveGen++
					m.app.ConfigStore.EnqueueFull(m.view.saveGen, m.app.ConfigSnapshot())
					m.view.hostsNotice = "Saving hosts..."
					cmds = append(cmds, saveConfigCmd(m.app.ConfigStore, m.view.saveGen))
				} else if m.app.ConfigStore != nil && m.app.ConfigLoadFailed {
					m.view.hostsNotice = fmt.Sprintf("Added %s in-memory only (fix config error first)", target)
				} else {
					m.view.hostsNotice = fmt.Sprintf("Added %s", target)
				}
			} else {
				m.view.hostsNotice = fmt.Sprintf("Finished setup for %s", target)
			}
			if m.app.ProviderLoader != nil && len(m.app.Providers) > 0 {
				m.view.loadGen++
				m.view.loading = true
				m.view.loadingRemote = false
				cmds = append(cmds, loadProvidersCmd(m.appCtx, m.app.ProviderLoader, m.view.loadGen))
			}
			return m, tea.Batch(cmds...)
		}
		return m, nil
	}

	if msg.Type == tea.KeyEnter {
		if m.view.hostsState == 1 {
			target := strings.TrimSpace(core.SanitizeText(m.view.input.Value()))
			if err := core.ValidateSSHHost(target); err != nil {
				m.view.hostsError = core.SanitizeText(err.Error())
				return m, nil
			}
			for _, h := range m.app.ConfigHosts {
				if h.Target == target {
					m.view.hostsError = fmt.Sprintf("Host %q already configured (use [e] to relabel)", target)
					return m, nil
				}
			}
			m.view.hostsDraftTarget = target
			m.view.hostsDraftLabel = ""
			m.view.hostsError = ""
			m.view.hostsState = 2
			m.view.input.CharLimit = 48
			m.view.input.SetValue("")
			m.view.input.CursorEnd()
			return m, nil
		}
		if m.view.hostsState == 2 {
			m.view.hostsDraftLabel = strings.TrimSpace(core.SanitizeText(m.view.input.Value()))
			m.view.hostsError = ""
			m.view.hostsState = 3
			m.view.hostsTesting = true
			m.view.hostsTestResult = nil
			m.view.hostTestGen++
			m.view.input.Blur()
			return m, testSSHHostCmd(m.appCtx, m.hostTester, m.view.hostTestGen, m.view.hostsDraftTarget)
		}
		if m.view.hostsState == 4 {
			target := m.view.hostsDraftTarget
			newLabel := strings.TrimSpace(core.SanitizeText(m.view.input.Value()))
			if _, err := m.app.UpsertConfigHost(target, newLabel); err != nil {
				m.view.hostsError = core.SanitizeText(err.Error())
				return m, nil
			}
			m.view.alertsGen++
			m.view.hostsState = 0
			m.view.hostsDraftTarget = ""
			m.view.hostsDraftLabel = ""
			m.view.hostsError = ""
			m.view.input.CharLimit = 48
			m.view.input.Blur()
			if m.app.ConfigStore != nil && !m.app.ConfigLoadFailed {
				m.view.saveGen++
				m.app.ConfigStore.EnqueueFull(m.view.saveGen, m.app.ConfigSnapshot())
				m.view.hostsNotice = fmt.Sprintf("Updated label for %s", target)
				return m, saveConfigCmd(m.app.ConfigStore, m.view.saveGen)
			}
			if m.app.ConfigStore != nil && m.app.ConfigLoadFailed {
				m.view.hostsNotice = fmt.Sprintf("Updated label for %s in-memory only (fix config error first)", target)
				return m, nil
			}
			m.view.hostsNotice = fmt.Sprintf("Updated label for %s", target)
			return m, nil
		}
	}

	if msg.Type == tea.KeyRunes && len(msg.Runes) > 0 {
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
	m.view.hostsError = ""
	return m, cmd
}

func (m Model) handleHostsListKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	rows := m.hostRows()
	switch msg.String() {
	case "up", "k":
		if len(rows) > 0 {
			m.view.hostsCursor = (m.view.hostsCursor - 1 + len(rows)) % len(rows)
			m.view.hostsError = ""
			m.view.hostsNotice = ""
		}
	case "down", "j":
		if len(rows) > 0 {
			m.view.hostsCursor = (m.view.hostsCursor + 1) % len(rows)
			m.view.hostsError = ""
			m.view.hostsNotice = ""
		}
	case "a":
		m.view.hostsState = 1
		m.view.hostsDraftTarget = ""
		m.view.hostsDraftLabel = ""
		m.view.hostsTesting = false
		m.view.hostsTestResult = nil
		m.view.hostsInitExisting = false
		m.resetHostsInitState()
		m.view.hostsError = ""
		m.view.hostsNotice = ""
		m.syncInputWidth()
		m.view.input.CharLimit = 200
		m.view.input.SetValue("")
		m.view.input.CursorEnd()
		return m, m.view.input.Focus()
	case "i":
		if len(rows) == 0 {
			return m, nil
		}
		idx := core.ClampInt(m.view.hostsCursor, 0, len(rows)-1)
		r := rows[idx]
		m.view.hostsState = 3
		m.view.hostsDraftTarget = r.Target
		m.view.hostsDraftLabel = r.Label
		m.view.hostsInitExisting = !r.Ephemeral
		m.view.hostsTesting = true
		m.view.hostsTestResult = nil
		m.resetHostsInitState()
		m.view.hostsError = ""
		m.view.hostsNotice = ""
		m.view.hostTestGen++
		return m, testSSHHostCmd(m.appCtx, m.hostTester, m.view.hostTestGen, r.Target)
	case "e", "enter":
		if len(rows) == 0 {
			return m, nil
		}
		idx := core.ClampInt(m.view.hostsCursor, 0, len(rows)-1)
		r := rows[idx]
		if r.Ephemeral {
			m.view.hostsError = "Ephemeral --ssh flag host; press [a] to save it in config"
			m.view.hostsNotice = ""
			return m, nil
		}
		m.view.hostsState = 4
		m.view.hostsDraftTarget = r.Target
		m.view.hostsError = ""
		m.view.hostsNotice = ""
		m.syncInputWidth()
		m.view.input.CharLimit = 48
		m.view.input.SetValue(r.Label)
		m.view.input.CursorEnd()
		return m, m.view.input.Focus()
	case "d", "x":
		if len(rows) == 0 {
			return m, nil
		}
		idx := core.ClampInt(m.view.hostsCursor, 0, len(rows)-1)
		r := rows[idx]
		if r.Ephemeral {
			m.view.hostsError = "Ephemeral --ssh flag host; remove it from CLI flags"
			m.view.hostsNotice = ""
			return m, nil
		}
		removed, err := m.app.RemoveConfigHost(r.Target)
		if err != nil {
			m.view.hostsError = core.SanitizeText(err.Error())
			return m, nil
		}
		delete(m.view.hostLastResults, r.Target)
		if removed {
			m.view.dataGen++
			m.view.alertsGen++
			m.reconcileSourceFilter()
			newRows := m.hostRows()
			if len(newRows) == 0 {
				m.view.hostsCursor = 0
			} else if m.view.hostsCursor >= len(newRows) {
				m.view.hostsCursor = len(newRows) - 1
			}
			m.view.hostsError = ""
			var cmds []tea.Cmd
			if m.app.ConfigStore != nil && !m.app.ConfigLoadFailed {
				m.view.saveGen++
				m.app.ConfigStore.EnqueueFull(m.view.saveGen, m.app.ConfigSnapshot())
				m.view.hostsNotice = fmt.Sprintf("Removed %s (saved job overrides preserved)", r.Target)
				cmds = append(cmds, saveConfigCmd(m.app.ConfigStore, m.view.saveGen))
			} else if m.app.ConfigStore != nil && m.app.ConfigLoadFailed {
				m.view.hostsNotice = fmt.Sprintf("Removed %s in-memory only (overrides preserved; fix config error first)", r.Target)
			} else {
				m.view.hostsNotice = fmt.Sprintf("Removed %s (saved job overrides preserved)", r.Target)
			}
			if m.app.ProviderLoader != nil && len(m.app.Providers) > 0 {
				m.view.loadGen++
				m.view.loading = true
				m.view.loadingRemote = false
				cmds = append(cmds, loadProvidersCmd(m.appCtx, m.app.ProviderLoader, m.view.loadGen))
			}
			return m, tea.Batch(cmds...)
		}
	}
	return m, nil
}

func (m Model) handleGridKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.view.state == viewHistory {
		return m.handleHistoryListKey(msg)
	}
	if m.view.state == viewHosts {
		return m.handleHostsListKey(msg)
	}
	if m.view.state == viewInbox {
		return m.handleInboxListKey(msg)
	}
	if m.view.state == viewAlerts {
		return m.handleAlertsListKey(msg)
	}
	if m.view.state == viewSettings {
		return m.handleSettingsTreeKey(msg)
	}

	if m.view.state == viewWeek || m.view.state == viewDay {
		switch msg.String() {
		case "up", "down", "k", "j", "pgup", "pgdown":
			var cmd tea.Cmd
			m.view.viewport, cmd = m.view.viewport.Update(msg)
			return m, cmd
		case "H", "[":
			m.view.cursor = m.view.cursor.AddDate(0, 0, -7)
			m.view.cursorAnchorDay = 0
			m = updateViewContent(m)
			return m, nil
		case "L", "]":
			m.view.cursor = m.view.cursor.AddDate(0, 0, 7)
			m.view.cursorAnchorDay = 0
			m = updateViewContent(m)
			return m, nil
		}
	}

	switch msg.String() {
	case "left", "h":
		m.view.cursor = m.view.cursor.AddDate(0, 0, -1)
		m.view.cursorAnchorDay = 0
		m = updateViewContent(m)
	case "right", "l":
		m.view.cursor = m.view.cursor.AddDate(0, 0, 1)
		m.view.cursorAnchorDay = 0
		m = updateViewContent(m)
	case "up", "k":
		m.view.cursor = m.view.cursor.AddDate(0, 0, -7)
		m.view.cursorAnchorDay = 0
		m = updateViewContent(m)
	case "down", "j":
		m.view.cursor = m.view.cursor.AddDate(0, 0, 7)
		m.view.cursorAnchorDay = 0
		m = updateViewContent(m)
	case "pgup":
		if m.view.cursorAnchorDay == 0 {
			m.view.cursorAnchorDay = m.view.cursor.Day()
		}
		m.view.cursor = core.AddMonthsWithAnchor(m.view.cursor, -1, m.view.cursorAnchorDay)
		m = updateViewContent(m)
	case "pgdown":
		if m.view.cursorAnchorDay == 0 {
			m.view.cursorAnchorDay = m.view.cursor.Day()
		}
		m.view.cursor = core.AddMonthsWithAnchor(m.view.cursor, 1, m.view.cursorAnchorDay)
		m = updateViewContent(m)
	}
	return m, nil
}

type footerHint struct {
	label string
	key   string
}

func renderFooterHints(items []footerHint, maxWidth int) string {
	if maxWidth <= 0 || len(items) == 0 {
		return ""
	}
	labelStyle := lipgloss.NewStyle().Foreground(blue).Bold(true)
	sepStyle := mutedTextStyle
	keyStyle := lipgloss.NewStyle().Foreground(softWhite)

	var parts []string
	used := 0
	for i, it := range items {
		plain := it.label + ": " + it.key
		w := ansi.StringWidth(plain)
		gap := 0
		if i > 0 {
			gap = 2
		}
		if used+gap+w > maxWidth {
			if i == 0 {
				return truncateWidth(plain, maxWidth)
			}
			break
		}
		parts = append(parts, labelStyle.Render(it.label)+sepStyle.Render(": ")+keyStyle.Render(it.key))
		used += gap + w
	}
	return strings.Join(parts, "  ")
}

func (m Model) renderFooter() string {
	focusLabel := "SIDEBAR"
	focusColor := purple
	if m.view.focusGrid {
		focusLabel = "GRID"
		focusColor = blue
	}
	badge := lipgloss.NewStyle().
		Foreground(white).
		Background(focusColor).
		Bold(true).
		Padding(0, 1).
		Render(focusLabel)

	hasRemotes := len(m.hostEntries()) > 0
	calendarHints := func(withReload bool) []footerHint {
		h := []footerHint{
			{label: "move", key: "hjkl"},
			{label: "today", key: "t"},
			{label: "source", key: "f"},
		}
		if hasRemotes {
			h = append(h, footerHint{label: "host", key: "g"})
		}
		h = append(h,
			footerHint{label: "system", key: "s"},
			footerHint{label: "inspect", key: "i"},
		)
		if withReload {
			h = append(h, footerHint{label: "reload", key: "r"})
		}
		h = append(h,
			footerHint{label: "help", key: "?"},
			footerHint{label: "quit", key: "q"},
		)
		return h
	}

	hints := calendarHints(false)
	if m.view.showKubeConfirm {
		hints = []footerHint{
			{label: "confirm k8s", key: "y"},
			{label: "skip", key: "n/Esc"},
		}
	} else if m.view.showHelp {
		hints = []footerHint{{label: "close", key: "?/Esc"}}
	} else if m.view.showInspector {
		hints = []footerHint{
			{label: "move", key: "j/k"},
			{label: "close", key: "i/Esc"},
		}
	} else if m.view.state == viewHistory {
		hints = []footerHint{
			{label: "move", key: "j/k"},
			{label: "failures", key: "e"},
			{label: "inspect", key: "Enter/i"},
			{label: "source", key: "f"},
		}
		if hasRemotes {
			hints = append(hints, footerHint{label: "host", key: "g"})
		}
		hints = append(hints,
			footerHint{label: "reload", key: "r"},
			footerHint{label: "help", key: "?"},
			footerHint{label: "quit", key: "q"},
		)
	} else if m.view.state == viewAlerts {
		hints = []footerHint{
			{label: "move", key: "j/k"},
			{label: "clear", key: "d"},
			{label: "clear all", key: "c"},
			{label: "reload", key: "r"},
			{label: "help", key: "?"},
			{label: "quit", key: "q"},
		}
	} else if m.view.state == viewHosts {
		if m.view.hostsState == 3 {
			hints = []footerHint{}
			if m.view.hostsKeyInsp != nil && m.view.hostsKeyInsp.State == sshinit.HostKeyUnknown {
				bodyHeight, availWidth := m.layoutDimensions()
				if _, fits := hostsUnknownKeyCanTrust(m, availWidth, bodyHeight); fits {
					hints = append(hints, footerHint{label: "trust key", key: "y"})
				}
			} else if m.view.hostsKeyInsp != nil && m.view.hostsKeyInsp.State == sshinit.HostKeyViaProxy {
				hints = append(hints, footerHint{label: "verify ssh", key: "o"})
			} else if m.view.hostsTestResult != nil && m.view.hostsTestResult.Kind == core.SSHTestAuthFailed && m.view.hostsLocalKeys != nil {
				if cands := m.view.hostsLocalKeys.Candidates(); len(cands) > 0 {
					if len(cands) > 1 {
						hints = append(hints, footerHint{label: "select", key: "j/k"})
					}
					hints = append(hints, footerHint{label: "copy key", key: "c"})
				} else {
					hints = append(hints, footerHint{label: "gen key", key: "k"})
				}
			}
			saveLbl := "save"
			if m.view.hostsInitExisting {
				saveLbl = "done"
			}
			hints = append(hints,
				footerHint{label: saveLbl, key: "Enter"},
				footerHint{label: "retry", key: "t"},
				footerHint{label: "cancel", key: "Esc"},
			)
		} else if m.view.hostsState != 0 {
			hints = []footerHint{
				{label: "next", key: "Enter"},
				{label: "cancel", key: "Esc"},
			}
		} else {
			hints = []footerHint{
				{label: "add", key: "a"},
				{label: "setup", key: "i"},
				{label: "relabel", key: "e"},
				{label: "test", key: "t"},
				{label: "remove", key: "d"},
				{label: "reload", key: "r"},
				{label: "help", key: "?"},
				{label: "quit", key: "q"},
			}
		}
	} else if m.view.state == viewInbox {
		if m.view.inboxState == inboxModeReview {
			hints = []footerHint{
				{label: "approve", key: "a"},
				{label: "reject", key: "x"},
				{label: "withdraw", key: "w"},
				{label: "remove", key: "d"},
				{label: "k8s path", key: "o"},
				{label: "scroll", key: "j/k"},
				{label: "back", key: "Esc"},
			}
		} else if m.view.inboxState == inboxModeRemoteDetail {
			hints = []footerHint{
				{label: "scroll", key: "j/k"},
				{label: "back", key: "Esc"},
			}
		} else if m.view.inboxState == inboxModeConfirmDrift {
			if m.inboxConfirmDriftCanConfirm() {
				hints = []footerHint{
					{label: "scroll", key: "j/k"},
					{label: "confirm", key: "y"},
					{label: "cancel", key: "n/Esc"},
				}
			} else {
				hints = []footerHint{
					{label: "inspect all lines", key: "j/k/PgDn"},
					{label: "cancel", key: "n/Esc"},
				}
			}
		} else if m.view.inboxState != inboxModeList {
			hints = []footerHint{
				{label: "next", key: "Enter"},
				{label: "cancel", key: "Esc"},
			}
		} else {
			hints = []footerHint{
				{label: "move", key: "j/k"},
				{label: "review", key: "Enter"},
				{label: "new", key: "n"},
				{label: "reload", key: "r"},
				{label: "help", key: "?"},
				{label: "quit", key: "q"},
			}
		}
	} else if m.view.state == viewSettings {
		if m.view.settingsState != settingsModeTree {
			hints = []footerHint{
				{label: "save", key: "Enter"},
				{label: "cancel", key: "Esc"},
			}
		} else {
			hints = []footerHint{
				{label: "move", key: "j/k"},
				{label: "open/edit", key: "Enter"},
				{label: "color", key: "c"},
				{label: "clear", key: "x"},
				{label: "inspect", key: "i"},
			}
			if len(m.app.Providers) > 0 {
				hints = append(hints, footerHint{label: "reload", key: "r"})
			}
			hints = append(hints,
				footerHint{label: "help", key: "?"},
				footerHint{label: "quit", key: "q"},
			)
		}
	} else if m.view.state == viewWeek || m.view.state == viewDay {
		hints = calendarHints(true)
	} else if len(m.app.Providers) > 0 {
		hints = calendarHints(true)
	}

	// Append compact Alerts hint when unread alerts exist (outside modal overlays and Alerts view)
	// without ever hiding the control hints.
	alertCount, alertSev := m.activeAlertSummary()
	if alertCount > 0 && !m.view.showKubeConfirm && !m.view.showHelp && !m.view.showInspector && m.view.state != viewAlerts && m.view.settingsState == settingsModeTree && m.view.hostsState == 0 && m.view.inboxState == inboxModeList {
		hints = append([]footerHint{{label: fmt.Sprintf("alerts(%d)", alertCount), key: "8"}}, hints...)
	}
	if m.pendingKubeConfirmProvider() != nil && !m.view.showKubeConfirm && !m.view.showHelp && !m.view.showInspector {
		hints = append([]footerHint{{label: "confirm k8s", key: "K"}}, hints...)
	}

	statusNote := ""
	if m.view.loading {
		if m.view.loadingRemote {
			statusNote = "Loading remote sources..."
		} else {
			statusNote = "Loading..."
		}
	}
	_ = alertSev

	dateInfo := lipgloss.NewStyle().Foreground(softWhite).Render(m.view.cursor.Format("Mon 02 Jan 2006"))
	contentWidth := m.view.width - 2 // Padding(0, 1)
	if contentWidth < 1 {
		contentWidth = 1
	}
	leftW := lipgloss.Width(badge)
	rightW := lipgloss.Width(dateInfo)
	centerWidth := contentWidth - leftW - rightW - 2 // 1-space gap on left & right

	var line string
	if centerWidth <= 0 {
		// Ultra-narrow terminal fallback: keep badge + date bounded cleanly.
		combined := badge + " " + dateInfo
		if lipgloss.Width(combined) <= contentWidth {
			gap := contentWidth - lipgloss.Width(badge) - lipgloss.Width(dateInfo)
			line = badge + strings.Repeat(" ", gap) + dateInfo
		} else {
			line = ansi.Truncate(badge, contentWidth, "")
		}
	} else {
		var centerContent string
		if statusNote != "" {
			renderedNote := truncateWidth(statusNote, centerWidth)
			centerContent = okTextStyle.Render(renderedNote)
		} else {
			centerContent = renderFooterHints(hints, centerWidth)
		}
		centered := lipgloss.NewStyle().Width(centerWidth).Align(lipgloss.Center).Render(centerContent)
		line = badge + " " + centered + " " + dateInfo
	}
	return footerStyle.
		Width(m.view.width).
		MaxHeight(2).
		Render(line)
}

func (m Model) View() string {
	if !m.view.ready {
		return "Initializing..."
	}
	if m.view.width < minTermWidth || m.view.height < minTermHeight {
		msg := fmt.Sprintf("Terminal too small (%dx%d). Minimum: %dx%d.", m.view.width, m.view.height, minTermWidth, minTermHeight)
		return lipgloss.NewStyle().
			Width(m.view.width).
			Height(m.view.height).
			Align(lipgloss.Center, lipgloss.Center).
			Foreground(mutedGray).
			Render(msg)
	}

	bodyHeight, availWidth := m.layoutDimensions()
	sidebar := renderSidebar(m, bodyHeight)

	var content string
	if m.view.showKubeConfirm {
		content = renderKubeConfirmOverlay(m, availWidth, bodyHeight)
	} else if m.view.showHelp {
		content = renderHelpOverlay(availWidth, bodyHeight)
	} else if m.view.showInspector {
		content = renderInspectorOverlay(m, availWidth, bodyHeight)
	} else {
		switch m.view.state {
		case viewAgenda:
			content = renderAgendaView(m, availWidth, bodyHeight)
		case viewMonth:
			content = renderMonthView(m, availWidth, bodyHeight)
		case viewWeek, viewDay:
			content = lipgloss.JoinVertical(lipgloss.Left, m.view.stickyHeader, m.view.viewport.View())
		case viewHistory:
			content = renderHistoryView(m, availWidth, bodyHeight)
		case viewSettings:
			content = renderSettingsView(m, availWidth, bodyHeight)
		case viewHosts:
			content = renderHostsView(m, availWidth, bodyHeight)
		case viewInbox:
			content = renderInboxView(m, availWidth, bodyHeight)
		case viewAlerts:
			content = renderAlertsView(m, availWidth, bodyHeight)
		}
	}

	mainPanel := mainPanelStyle.
		Width(availWidth).
		Height(bodyHeight).
		MaxHeight(bodyHeight).
		Align(lipgloss.Left, lipgloss.Top).
		Render(content)

	body := lipgloss.JoinHorizontal(lipgloss.Top, sidebar, mainPanel)
	return lipgloss.JoinVertical(lipgloss.Left, body, m.renderFooter())
}
