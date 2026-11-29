package tui

import (
	"context"
	"fmt"
	"time"

	"crolendar/internal/core"

	"github.com/charmbracelet/bubbles/textinput"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

const (
	sidebarWidth     = 20
	sidebarFullWidth = sidebarWidth + 1 // sidebar + 1-col right border
	minTermWidth     = 44
	minTermHeight    = 14
)

type sessionState int

const (
	viewAgenda sessionState = iota
	viewMonth
	viewWeek
	viewDay
	viewSettings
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
	case viewSettings:
		return "Settings"
	default:
		return "Unknown"
	}
}

type providersLoadedMsg struct {
	gen    uint64
	result core.ProviderLoadResult
}

type configSavedMsg struct {
	gen uint64
	err error
}

// ViewState holds TUI-only layout, navigation, viewport, and Settings edit state,
// cleanly separated from client-agnostic core.AppState.
type ViewState struct {
	state                sessionState
	width, height        int
	cursor               time.Time
	cursorAnchorDay      int
	focusGrid            bool
	viewport             viewport.Model
	ready                bool
	stickyHeader         string
	loading              bool
	loadGen              uint64
	saveGen              uint64
	input                textinput.Model
	settingsState        int // 0: List, 1: EditAlias, 2: EditColor
	settingsCursor       int
	settingsEditKey      core.JobKey
	settingsInitialAlias string
	settingsInitialColor string
	settingsDraftAlias   string
	settingsError        string
	settingsNotice       string
}

// Model is the Bubble Tea TUI client wrapping client-agnostic core.AppState
// alongside terminal-specific ViewState.
type Model struct {
	app       core.AppState
	view      ViewState
	appCtx    context.Context
	appCancel context.CancelFunc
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
	if app.ProviderLoader == nil && len(app.Providers) > 0 {
		app.ProviderLoader = core.NewProviderLoader(app.Providers)
	}

	m := Model{
		app:       app,
		appCtx:    appCtx,
		appCancel: appCancel,
		view: ViewState{
			state:  viewAgenda,
			cursor: time.Now(),
			input:  ti,
		},
	}
	if len(app.Providers) > 0 {
		m.view.loading = true
		m.view.loadGen = 1
	}
	return m
}

// Run launches the interactive Bubble Tea alt-screen TUI client on top of app.
func Run(ctx context.Context, app core.AppState) error {
	m := NewModel(ctx, app)
	p := tea.NewProgram(m, tea.WithAltScreen())
	_, err := p.Run()
	return err
}

func newModel(jobs []core.JobItem) Model {
	return NewModel(context.Background(), core.NewAppState(jobs, nil))
}

func newModelWithProviders(jobs []core.JobItem, providers []core.JobProvider) Model {
	return NewModel(context.Background(), core.NewAppState(jobs, providers))
}

func loadProvidersCmd(ctx context.Context, loader *core.ProviderLoader, gen uint64) tea.Cmd {
	if ctx == nil {
		ctx = context.Background()
	}
	return func() tea.Msg {
		return providersLoadedMsg{
			gen:    gen,
			result: loader.Load(ctx),
		}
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

func jobLipglossColor(j core.JobItem) lipgloss.Color {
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

// DemoJobs returns generic in-memory sample jobs for TUI preview (--demo).
func DemoJobs() []core.JobItem {
	return []core.JobItem{
		{
			ID:            "demo-backup",
			Title:         "Database Snapshot",
			Alias:         "DB Backup",
			Source:        "task",
			ScheduleLabel: "Daily 02:00",
			Color:         "#0052D4",
			MatchesDay:    func(d time.Time) bool { return true },
			MatchesHour:   func(h time.Time) bool { return h.Hour() == 2 },
		},
		{
			ID:            "demo-cert-check",
			Title:         "TLS Certificate Renewal Check",
			Source:        "service",
			ScheduleLabel: "Mon, Thu 09:00",
			Color:         "#10B981",
			MatchesDay: func(d time.Time) bool {
				return d.Weekday() == time.Monday || d.Weekday() == time.Thursday
			},
			MatchesHour: func(h time.Time) bool {
				return (h.Weekday() == time.Monday || h.Weekday() == time.Thursday) && h.Hour() == 9
			},
		},
		{
			ID:            "demo-maint",
			Title:         "System Maintenance & Prune",
			Alias:         "System Maint",
			Source:        "system",
			ScheduleLabel: "Fri 10:00",
			Color:         "#F59E0B",
			MatchesDay:    func(d time.Time) bool { return d.Weekday() == time.Friday },
			MatchesHour:   func(h time.Time) bool { return h.Weekday() == time.Friday && h.Hour() == 10 },
		},
		{
			ID:            "demo-sync",
			Title:         "Artifact Mirror Sync",
			Source:        "worker",
			ScheduleLabel: "Weekdays 14:00",
			Color:         "#EC4899",
			MatchesDay: func(d time.Time) bool {
				return d.Weekday() >= time.Monday && d.Weekday() <= time.Friday
			},
			MatchesHour: func(h time.Time) bool {
				return h.Weekday() >= time.Monday && h.Weekday() <= time.Friday && h.Hour() == 14
			},
		},
		{
			ID:            "demo-report",
			Title:         "Weekly Digest",
			Source:        "pipeline",
			ScheduleLabel: "Fri 10:00",
			Color:         "#7D56F4",
			MatchesDay:    func(d time.Time) bool { return d.Weekday() == time.Friday },
			MatchesHour:   func(h time.Time) bool { return h.Weekday() == time.Friday && h.Hour() == 10 },
		},
	}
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
	tick := tea.Tick(time.Minute, func(t time.Time) tea.Msg { return t })
	if len(m.app.Providers) > 0 {
		return tea.Batch(tick, loadProvidersCmd(m.appCtx, m.app.ProviderLoader, m.view.loadGen))
	}
	return tick
}

func (m Model) layoutDimensions() (bodyHeight, availWidth int) {
	bodyHeight = m.view.height - 2 // reserve 2 lines for footer (border + status)
	if bodyHeight < 1 {
		bodyHeight = 1
	}
	availWidth = m.view.width - sidebarFullWidth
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
	if w > 48 {
		w = 48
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
	m.view.settingsInitialAlias = ""
	m.view.settingsInitialColor = ""
	m.view.settingsDraftAlias = ""
	m.view.settingsError = ""
	m.view.settingsNotice = ""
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
		var prevSelectedKey core.JobKey
		if len(m.app.Jobs) > 0 {
			idx := core.ClampInt(m.view.settingsCursor, 0, len(m.app.Jobs)-1)
			if m.app.Jobs[idx].HasStableKey() {
				prevSelectedKey = m.app.Jobs[idx].Key()
			}
		}

		m.view.loading = false
		m.app.ApplyReload(msg.result)

		if len(m.app.Jobs) == 0 {
			m.view.settingsCursor = 0
		} else if m.view.settingsState != 0 {
			if idx, ok := m.app.FindJobIndexByKey(m.view.settingsEditKey); ok {
				m.view.settingsCursor = idx
				if m.view.settingsState == 2 {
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
				m.view.settingsCursor = core.ClampInt(m.view.settingsCursor, 0, len(m.app.Jobs)-1)
				m.view.settingsState = 0
				m.view.settingsEditKey = core.JobKey{}
				m.view.settingsInitialAlias = ""
				m.view.settingsInitialColor = ""
				m.view.settingsDraftAlias = ""
				m.view.settingsError = "Job removed during refresh"
				m.view.input.Blur()
			}
		} else if idx, ok := m.app.FindJobIndexByKey(prevSelectedKey); ok {
			m.view.settingsCursor = idx
		} else {
			m.view.settingsCursor = core.ClampInt(m.view.settingsCursor, 0, len(m.app.Jobs)-1)
		}
		if len(m.app.Jobs) == 0 && m.view.settingsState != 0 {
			m.view.settingsState = 0
			m.view.settingsEditKey = core.JobKey{}
			m.view.settingsInitialAlias = ""
			m.view.settingsInitialColor = ""
			m.view.settingsDraftAlias = ""
			m.view.settingsError = "Job removed during refresh"
			m.view.input.Blur()
		}
		m = updateViewContent(m)
		return m, nil

	case configSavedMsg:
		if msg.gen < m.view.saveGen {
			return m, nil
		}
		if msg.err != nil {
			m.app.ConfigErr = core.SanitizeText(msg.err.Error())
			m.view.settingsError = "Save failed: " + m.app.ConfigErr
			m.view.settingsNotice = ""
		} else {
			m.app.ConfigErr = ""
			m.app.ConfigWarnings = nil
			m.view.settingsError = ""
			if m.view.state == viewSettings {
				m.view.settingsNotice = "Saved settings"
			}
		}
		return m, nil

	case time.Time:
		m = updateViewContent(m)
		return m, tea.Tick(time.Minute, func(t time.Time) tea.Msg { return t })

	case tea.WindowSizeMsg:
		m.view.width, m.view.height = msg.Width, msg.Height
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

		// Handle Settings inline text editing first so keys like 'q' or numbers type normally.
		if m.view.state == viewSettings && m.view.settingsState != 0 {
			return m.handleSettingsInput(msg)
		}

		switch msg.String() {
		case "q":
			if m.appCancel != nil {
				m.appCancel()
			}
			return m, tea.Quit
		case "1":
			return m.switchView(viewAgenda, false), nil
		case "2":
			return m.switchView(viewMonth, false), nil
		case "3":
			return m.switchView(viewWeek, true), nil
		case "4":
			return m.switchView(viewDay, true), nil
		case "5":
			return m.switchView(viewSettings, false), nil
		case "r":
			if len(m.app.Providers) > 0 && !m.view.loading {
				m.view.loadGen++
				m.view.loading = true
				return m, loadProvidersCmd(m.appCtx, m.app.ProviderLoader, m.view.loadGen)
			}
			return m, nil
		case "t":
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
		if m.view.state == viewSettings && m.view.settingsState != 0 {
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
		m.view.settingsState = 0
		m.view.settingsEditKey = core.JobKey{}
		m.view.settingsInitialAlias = ""
		m.view.settingsInitialColor = ""
		m.view.settingsDraftAlias = ""
		m.view.settingsError = ""
		m.view.input.Blur()
		return m, nil
	}

	if msg.Type == tea.KeyEnter {
		rawJob, ok := m.app.FindJobByKey(m.view.settingsEditKey)
		if !ok {
			m.view.settingsState = 0
			m.view.settingsEditKey = core.JobKey{}
			m.view.settingsInitialAlias = ""
			m.view.settingsInitialColor = ""
			m.view.settingsDraftAlias = ""
			m.view.settingsError = "Job no longer available"
			m.view.input.Blur()
			return m, nil
		}
		job := m.app.EffectiveJob(rawJob)
		if m.view.settingsState == 1 {
			m.view.settingsDraftAlias = core.SanitizeText(m.view.input.Value())
			m.view.settingsInitialColor = job.DisplayColor()
			m.view.settingsError = ""
			m.view.settingsState = 2
			m.view.input.SetValue(m.view.settingsInitialColor)
			m.view.input.CursorEnd()
			return m, nil
		}
		if m.view.settingsState == 2 {
			hex, ok := core.NormalizeHexColor(m.view.input.Value())
			if !ok {
				m.view.settingsError = "Invalid color: use #RGB or #RRGGBB"
				return m, nil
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
			if hex == m.view.settingsInitialColor {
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
			m.view.settingsEditKey = core.JobKey{}
			m.view.settingsInitialAlias = ""
			m.view.settingsInitialColor = ""
			m.view.settingsDraftAlias = ""
			m.view.settingsError = ""
			m.view.settingsState = 0
			m.view.input.Blur()
			if m.app.ConfigStore != nil && !m.app.ConfigLoadFailed {
				m.view.saveGen++
				m.app.ConfigStore.Enqueue(m.view.saveGen, m.app.Overrides)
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
		next := sessionState((int(m.view.state) - 1 + 5) % 5)
		return m.switchView(next, true), nil
	case "down", "j":
		next := sessionState((int(m.view.state) + 1) % 5)
		return m.switchView(next, true), nil
	case "enter", "right", "l":
		m.view.focusGrid = true
		m = updateViewContent(m)
		return m, nil
	}
	return m, nil
}

func (m Model) handleGridKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.view.state == viewSettings {
		switch msg.String() {
		case "up", "k":
			if len(m.app.Jobs) > 0 {
				m.view.settingsCursor = (m.view.settingsCursor - 1 + len(m.app.Jobs)) % len(m.app.Jobs)
				m.view.settingsError = ""
				m.view.settingsNotice = ""
			}
		case "down", "j":
			if len(m.app.Jobs) > 0 {
				m.view.settingsCursor = (m.view.settingsCursor + 1) % len(m.app.Jobs)
				m.view.settingsError = ""
				m.view.settingsNotice = ""
			}
		case "enter":
			if len(m.app.Jobs) > 0 {
				idx := core.ClampInt(m.view.settingsCursor, 0, len(m.app.Jobs)-1)
				m.view.settingsCursor = idx
				rawJob := m.app.Jobs[idx]
				if !rawJob.HasStableKey() {
					m.view.settingsError = "Cannot edit job without ID"
					m.view.settingsNotice = ""
					return m, nil
				}
				if m.app.HasDuplicateKey(rawJob.Key()) {
					m.view.settingsError = "Duplicate job key; cannot edit"
					m.view.settingsNotice = ""
					return m, nil
				}
				job := m.app.EffectiveJob(rawJob)
				prefill := ansi.Truncate(job.DisplayName(), m.view.input.CharLimit, "")
				m.view.settingsState = 1
				m.view.settingsEditKey = rawJob.Key()
				m.view.settingsInitialAlias = prefill
				m.view.settingsDraftAlias = job.DisplayName()
				m.view.settingsError = ""
				m.view.settingsNotice = ""
				m.syncInputWidth()
				m.view.input.SetValue(prefill)
				m.view.input.CursorEnd()
				return m, m.view.input.Focus()
			}
		}
		return m, nil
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

	hints := "Tab: focus  1-5: view  t: today  Arrows/hjkl: move  q: quit"
	if m.view.state == viewSettings {
		if m.view.settingsState != 0 {
			hints = "Enter: next/save  Esc: cancel"
		} else if len(m.app.Providers) > 0 {
			hints = "Tab: focus  1-5: view  j/k: select  Enter: edit  r: reload  q: quit"
		} else {
			hints = "Tab: focus  1-5: view  j/k: select  Enter: edit  q: quit"
		}
	} else if m.view.state == viewWeek || m.view.state == viewDay {
		hints = "Tab: focus  1-5: view  t: today  h/l: day  j/k: scroll  q: quit"
	} else if len(m.app.Providers) > 0 {
		hints = "Tab: focus  1-5: view  t: today  r: reload  hjkl: move  q: quit"
	}

	statusNote := ""
	statusIsErr := false
	statusIsWarn := false
	if m.view.loading {
		statusNote = "Loading..."
	} else {
		for _, st := range m.app.ProviderStatuses {
			if st.Err != nil {
				statusNote = fmt.Sprintf("%s error: %s", st.Name, core.SanitizeText(st.Err.Error()))
				statusIsErr = true
				break
			}
		}
		if !statusIsErr && m.app.ConfigErr != "" {
			statusNote = "config error: " + m.app.ConfigErr
			statusIsErr = true
		}
		if !statusIsErr {
			for _, st := range m.app.ProviderStatuses {
				if len(st.Warnings) > 0 {
					statusNote = fmt.Sprintf("%s: %d warning(s) (%s)", st.Name, len(st.Warnings), core.SanitizeText(st.Warnings[0]))
					statusIsWarn = true
					break
				}
			}
		}
		if !statusIsErr && !statusIsWarn && len(m.app.ConfigWarnings) > 0 {
			statusNote = fmt.Sprintf("config: %d warning(s) (%s)", len(m.app.ConfigWarnings), core.SanitizeText(m.app.ConfigWarnings[0]))
			statusIsWarn = true
		}
	}

	dateInfo := lipgloss.NewStyle().Foreground(softWhite).Render(m.view.cursor.Format("Mon 02 Jan 2006"))
	prefix := fmt.Sprintf(" %s  %s  ", badge, dateInfo)
	contentWidth := m.view.width - 2 // Padding(0, 1)
	if contentWidth < 1 {
		contentWidth = 1
	}
	remWidth := contentWidth - lipgloss.Width(prefix)
	var line string
	if remWidth <= 0 {
		line = ansi.Truncate(prefix, contentWidth, "")
	} else if statusNote != "" {
		renderedNote := truncateWidth(statusNote, remWidth)
		if statusIsErr {
			line = prefix + errorTextStyle.Render(renderedNote)
		} else if statusIsWarn {
			line = prefix + warnTextStyle.Render(renderedNote)
		} else {
			line = prefix + okTextStyle.Render(renderedNote)
		}
	} else {
		line = prefix + truncateWidth(hints, remWidth)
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
	switch m.view.state {
	case viewAgenda:
		content = renderAgendaView(m, availWidth, bodyHeight)
	case viewMonth:
		content = renderMonthView(m, availWidth, bodyHeight)
	case viewWeek, viewDay:
		content = lipgloss.JoinVertical(lipgloss.Left, m.view.stickyHeader, m.view.viewport.View())
	case viewSettings:
		content = renderSettingsView(m, availWidth, bodyHeight)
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
