package tui

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

func mustCronSched(t *testing.T, expr, tz string) core.Schedule {
	t.Helper()
	s, err := core.NewCronSchedule(expr, tz)
	if err != nil {
		t.Fatalf("NewCronSchedule(%q, %q): %v", expr, tz, err)
	}
	return s
}

func mustOnceSched(t *testing.T, ts ...time.Time) core.Schedule {
	t.Helper()
	s, err := core.NewOnceSchedule(ts...)
	if err != nil {
		t.Fatalf("NewOnceSchedule: %v", err)
	}
	return s
}

func mustCalSched(t *testing.T, exprs ...string) core.Schedule {
	t.Helper()
	s, _, err := core.NewCalendarSchedule(exprs, nil)
	if err != nil {
		t.Fatalf("NewCalendarSchedule(%v): %v", exprs, err)
	}
	return s
}

func TestSanitizeTextStripsEscapesControlsAndUnicodeSpoofing(t *testing.T) {
	dirty := "\x1b[31mEvil\x1b[0m\x1b]0;TitleHijack\x07\x1bPignored\x1b\\\u009B31mc1\u202Espoof\u200B\u2066\uFEFF\n\tNext\rLine\x00"
	got := core.SanitizeText(dirty)
	for _, r := range []rune{'\x1b', '\x9B', '\n', '\r', '\x00', '\u202E', '\u200B', '\u2066', '\uFEFF'} {
		if strings.ContainsRune(got, r) {
			t.Fatalf("sanitizeText leaked rune %U in %q", r, got)
		}
	}
	if got != "Evilc1spoof Next Line" {
		t.Fatalf("unexpected sanitized output: %q", got)
	}

	family := core.SanitizeText("👨‍👩‍👧‍👦 family")
	if !strings.ContainsRune(family, '\u200D') {
		t.Fatalf("expected sanitizeText to preserve ZWJ in %q", family)
	}
	if w := ansi.StringWidth("👨‍👩‍👧‍👦"); w != 2 {
		t.Fatalf("expected family emoji width 2, got %d", w)
	}
}

func TestTruncateWidthMatchesLipglossAcrossGraphemes(t *testing.T) {
	cases := []string{
		"Database — Backup 日本語",
		"🇺🇸 flag",
		"👍🏽 thumb",
		"e\u0301\u0301 combining",
		"👨‍👩‍👧‍👦 family",
	}
	for _, in := range cases {
		for _, max := range []int{4, 6, 8, 12} {
			got := truncateWidth(in, max)
			if lipgloss.Width(got) > max {
				t.Fatalf("lipgloss.Width(%q)=%d exceeds max=%d (input=%q)", got, lipgloss.Width(got), max, in)
			}
			if ansi.StringWidth(got) > max {
				t.Fatalf("ansi.StringWidth(%q)=%d exceeds max=%d", got, ansi.StringWidth(got), max)
			}
		}
	}
	if truncateWidth("abc", 0) != "" {
		t.Fatalf("expected empty string for maxWidth 0")
	}
	if truncateWidth("abc", 1) != "a" {
		t.Fatalf("expected single char for maxWidth 1, got %q", truncateWidth("abc", 1))
	}
}

func TestNormalizeHexColor(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"#abc", "#AABBCC", true},
		{" #7d56f4 ", "#7D56F4", true},
		{"#GGGGGG", "", false},
		{"0052D4", "", false},
		{"#12345", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := core.NormalizeHexColor(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("core.NormalizeHexColor(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestRenderAllViewsAcrossSizesBoundedAndMonthComplete(t *testing.T) {
	sizes := [][2]int{
		{20, 8},   // smaller than min
		{44, 14},  // exact minimum
		{60, 24},  // narrow terminal (compact month)
		{63, 14},  // threshold width but short height (must compact month)
		{65, 14},  // wide enough for colWidth=6, short height (must compact month)
		{80, 18},  // standard width, short height
		{80, 24},  // standard terminal
		{140, 42}, // wide terminal
	}
	views := []sessionState{viewAgenda, viewMonth, viewWeek, viewDay, viewHistory, viewHosts, viewInbox, viewAlerts, viewSettings}
	cursors := []time.Time{
		time.Date(2026, 1, 15, 10, 0, 0, 0, time.Local), // 5-week month
		time.Date(2026, 5, 15, 10, 0, 0, 0, time.Local), // 6-week month
	}

	for _, jobs := range [][]core.JobSpec{nil, DemoJobs()} {
		for _, sz := range sizes {
			for _, cur := range cursors {
				for _, v := range views {
					m := newModel(jobs)
					m.view.cursor = cur
					next, _ := m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
					m = next.(Model)
					m = m.switchView(v, true)

					out := m.View()
					if out == "" {
						t.Fatalf("empty output for view=%v size=%v", v, sz)
					}
					if sz[0] >= minTermWidth && sz[1] >= minTermHeight {
						if h := lipgloss.Height(out); h > sz[1] {
							t.Fatalf("view %v overflowed height at %dx%d: got %d lines", v, sz[0], sz[1], h)
						}
						if w := lipgloss.Width(out); w > sz[0] {
							t.Fatalf("view %v overflowed width at %dx%d: got %d cols", v, sz[0], sz[1], w)
						}
						if v == viewMonth {
							plainLines := strings.Split(ansi.Strip(out), "\n")
							gridOnly := ""
							if len(plainLines) > 2 {
								gridOnly = strings.Join(plainLines[2:], "\n")
							}
							for day := 1; day <= 31; day++ {
								re := regexp.MustCompile(fmt.Sprintf(`\b%d\b`, day))
								if !re.MatchString(gridOnly) {
									t.Fatalf("month view (%s) at %dx%d missing day %d in grid", cur.Format("2006-01"), sz[0], sz[1], day)
								}
							}
						}
					}
				}
			}
		}
	}

	// Agenda with maxEventLines==1 and multiple jobs must still indicate overflow inline.
	dailySched := mustCronSched(t, "0 0 * * *", "")
	mAgenda := newModel([]core.JobSpec{
		{ID: "a1", Title: "Alpha", ScheduleLabel: "Daily", Schedule: dailySched},
		{ID: "a2", Title: "Beta", ScheduleLabel: "Daily", Schedule: dailySched},
		{ID: "a3", Title: "Gamma", ScheduleLabel: "Daily", Schedule: dailySched},
	})
	mAgenda.view.cursor = time.Date(2026, 1, 15, 10, 0, 0, 0, time.Local)
	next, _ := mAgenda.Update(tea.WindowSizeMsg{Width: 44, Height: 14})
	mAgenda = next.(Model)
	outAgenda := ansi.Strip(mAgenda.View())
	if !strings.Contains(outAgenda, "(+2") {
		t.Fatalf("expected inline overflow marker on 44x14 Agenda, got:\n%s", outAgenda)
	}
}

func TestWeekAndDayGridUniformRowHeightsAndNegativeGuard(t *testing.T) {
	// Must never panic even if formatHourSlotLines receives negative width.
	l1, l2 := formatHourSlotLines(DemoJobs(), -1, false)
	if l1 != "" || l2 != "" {
		t.Fatalf("expected empty lines for negative width, got %q %q", l1, l2)
	}

	m := newModel(DemoJobs())
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = next.(Model)

	_, availW := m.layoutDimensions()
	wh, wb := renderWeekView(m, availW)
	if lipgloss.Height(wh) != 3 || lipgloss.Height(wb) != 73 {
		t.Fatalf("unexpected week dimensions: header=%d body=%d", lipgloss.Height(wh), lipgloss.Height(wb))
	}

	dh, db := renderDayView(m, availW)
	if lipgloss.Height(dh) != 3 || lipgloss.Height(db) != 73 {
		t.Fatalf("unexpected day dimensions: header=%d body=%d", lipgloss.Height(dh), lipgloss.Height(db))
	}
}

func TestMonthClampAndDSTWallHour(t *testing.T) {
	jan31 := time.Date(2026, 1, 31, 9, 0, 0, 0, time.UTC)
	feb := core.AddMonths(jan31, 1)
	if feb.Month() != time.February || feb.Day() != 28 {
		t.Fatalf("expected Feb 28 from Jan 31 + 1 month, got %v", feb)
	}
	mar31 := time.Date(2026, 3, 31, 9, 0, 0, 0, time.UTC)
	febBack := core.AddMonths(mar31, -1)
	if febBack.Month() != time.February || febBack.Day() != 28 {
		t.Fatalf("expected Feb 28 from Mar 31 - 1 month, got %v", febBack)
	}

	denver, err := time.LoadLocation("America/Denver")
	if err != nil {
		t.Skipf("America/Denver tzdata unavailable: %v", err)
	}
	springForwardDay := time.Date(2026, 3, 8, 0, 0, 0, 0, denver)
	if _, ok := core.WallHourTime(springForwardDay, 2); ok {
		t.Fatalf("expected nonexistent 02:00 spring-forward hour to return ok=false")
	}
	if slot, ok := core.WallHourTime(springForwardDay, 3); !ok || slot.Hour() != 3 {
		t.Fatalf("expected 03:00 spring-forward hour to be valid, got %v ok=%v", slot, ok)
	}
}

func expandAndSelectSettingsJob(t *testing.T, m Model, jobIdx int) Model {
	t.Helper()
	if jobIdx < 0 || jobIdx >= len(m.app.Jobs) {
		t.Fatalf("jobIdx %d out of bounds (len=%d)", jobIdx, len(m.app.Jobs))
	}
	hk, sk := core.JobGroupKeys(m.app.Jobs[jobIdx])
	m.ensureSettingsExpandedMap()
	m.view.settingsExpanded[hk] = true
	m.view.settingsExpanded[sk] = true
	rows := m.settingsTreeRows()
	for i, r := range rows {
		if r.kind == settingsRowJob && r.jobIdx == jobIdx {
			m.view.settingsCursor = i
			return m
		}
	}
	t.Fatalf("could not find jobIdx %d in settings tree rows", jobIdx)
	return m
}

func TestSettingsAtomicCancelAndKeyedOverrides(t *testing.T) {
	// Empty jobs must never crash or underflow settingsCursor.
	mEmpty := newModel(nil)
	next, _ := mEmpty.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	mEmpty = next.(Model)
	mEmpty.view.state = viewSettings
	mEmpty.view.focusGrid = true
	next, _ = mEmpty.Update(tea.KeyMsg{Type: tea.KeyUp})
	mEmpty = next.(Model)
	if mEmpty.view.settingsCursor != len(mEmpty.settingsTreeRows())-1 {
		t.Fatalf("expected settingsCursor to wrap to last toggle row (%d) on empty jobs, got %d", len(mEmpty.settingsTreeRows())-1, mEmpty.view.settingsCursor)
	}

	m := newModel(DemoJobs())
	next, _ = m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m = next.(Model)
	m = m.switchView(viewSettings, false)
	m.view.focusGrid = true
	m = expandAndSelectSettingsJob(t, m, 0)

	// Start editing job 0 alias -> change to "Temp", advance to color, then press Esc.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.view.input.SetValue("Temp Alias")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.view.settingsState != 2 {
		t.Fatalf("expected settingsState 2, got %d", m.view.settingsState)
	}
	// Esc must discard the pending alias draft.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(Model)
	if m.view.settingsState != 0 || m.app.EffectiveJob(m.app.Jobs[0]).DisplayName() != "DB Backup" {
		t.Fatalf("expected Esc to rollback draft alias, got state=%d name=%q", m.view.settingsState, m.app.EffectiveJob(m.app.Jobs[0]).DisplayName())
	}

	// Now complete a full edit and confirm override survives job reordering.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.view.input.SetValue("Renamed Backup")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.view.input.SetValue("#3af")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.view.settingsState != 0 {
		t.Fatalf("expected settingsState 0 after valid save, got %d", m.view.settingsState)
	}

	// Reorder jobs slice (simulate provider refresh): override follows Source+ID, not index.
	m.app.Jobs[0], m.app.Jobs[1] = m.app.Jobs[1], m.app.Jobs[0]
	eff := m.app.EffectiveJob(m.app.Jobs[1])
	if eff.DisplayName() != "Renamed Backup" || eff.Color != "#33AAFF" {
		t.Fatalf("expected override keyed by (Source, ID) to follow reordered job, got %+v", eff)
	}
}

func TestJobItemDefaultsAndHourOnlyOccurrence(t *testing.T) {
	j := core.JobSpec{Title: "\x1b[31mTest\x1b[0m", Color: "bad"}
	if j.DisplayName() != "Test" {
		t.Fatalf("expected sanitized DisplayName Test, got %q", j.DisplayName())
	}
	if j.DisplayColor() != core.DefaultJobColor {
		t.Fatalf("expected fallback color %s, got %s", core.DefaultJobColor, j.DisplayColor())
	}
	if j.OccursOnDay(time.Now()) || j.OccursInHour(time.Now()) {
		t.Fatalf("expected false when matchers are nil")
	}

	// Daily 15:00 job must surface in day queries (Month/Agenda).
	hourOnly := core.JobSpec{
		ID:       "h1",
		Source:   "cron",
		Title:    "Hourly Task",
		Schedule: mustCronSched(t, "0 15 * * *", ""),
	}
	if !hourOnly.OccursOnDay(time.Now()) {
		t.Fatalf("expected daily 15:00 job to report OccursOnDay=true")
	}

	// Wednesday 00:00 job must surface in Week/Day (00:00 slot).
	dayOnly := core.JobSpec{
		ID:       "d1",
		Source:   "cron",
		Title:    "Day Only",
		TimeZone: "UTC",
		Schedule: mustCronSched(t, "0 0 * * 3", "UTC"),
	}
	wed := time.Date(2026, 1, 14, 0, 0, 0, 0, time.UTC)
	if !dayOnly.OccursInHour(wed) {
		t.Fatalf("expected day-only job to match 00:00 hour slot")
	}
	weekStart := time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC) // Sunday
	wGrid := core.IndexWeekJobs([]core.JobSpec{dayOnly}, weekStart)
	if len(wGrid[3][0]) != 1 {
		t.Fatalf("expected day-only job on Wednesday 00:00 in indexWeekJobs, got %d", len(wGrid[3][0]))
	}
}

func TestDSTWeekIndexingAndFallBackFoldConsistency(t *testing.T) {
	denver, err := time.LoadLocation("America/Denver")
	if err != nil {
		t.Skipf("America/Denver tzdata unavailable: %v", err)
	}

	// Spring-forward week (2026-03-08): 23-hour Sunday must not shift Mon/Tue 00:00 backward.
	springStart := time.Date(2026, 3, 8, 0, 0, 0, 0, denver)
	springMonMidnight := time.Date(2026, 3, 9, 0, 0, 0, 0, denver)
	springTueMidnight := time.Date(2026, 3, 10, 0, 0, 0, 0, denver)
	springJob := core.JobSpec{
		ID:       "spring",
		Source:   "cron",
		Schedule: mustOnceSched(t, springMonMidnight, springTueMidnight),
	}
	sGrid := core.IndexWeekJobs([]core.JobSpec{springJob}, springStart)
	if len(sGrid[0][0]) != 0 || len(sGrid[1][0]) != 1 || len(sGrid[2][0]) != 1 {
		t.Fatalf("spring-forward column shift: sun=%d mon=%d tue=%d", len(sGrid[0][0]), len(sGrid[1][0]), len(sGrid[2][0]))
	}

	// Fall-back week (2026-11-01): 25-hour Sunday must not shift 23:30 into Monday,
	// and second fold (01:30 MST -07:00) must match both Week and OccursInHour.
	fallStart := time.Date(2026, 11, 1, 0, 0, 0, 0, denver)
	fallSunLate := time.Date(2026, 11, 1, 23, 30, 0, 0, denver)
	fallSecondFold := time.Date(2026, 11, 1, 1, 30, 0, 0, denver).Add(time.Hour) // 01:30 MST (-07:00)
	fallJob := core.JobSpec{
		ID:       "fall",
		Source:   "cron",
		Schedule: mustOnceSched(t, fallSecondFold, fallSunLate),
	}
	fGrid := core.IndexWeekJobs([]core.JobSpec{fallJob}, fallStart)
	if len(fGrid[0][23]) != 1 || len(fGrid[1][23]) != 0 {
		t.Fatalf("fall-back column shift for 23:30: sun=%d mon=%d", len(fGrid[0][23]), len(fGrid[1][23]))
	}
	if len(fGrid[0][1]) != 1 {
		t.Fatalf("expected fall-back second fold in indexWeekJobs[0][1], got %d", len(fGrid[0][1]))
	}
	if !fallJob.OccursInHour(time.Date(2026, 11, 1, 1, 0, 0, 0, denver)) {
		t.Fatalf("expected OccursInHour to detect second fall-back fold 01:30 MST")
	}
}

func TestWeekAndDayCurrentHourPreservesMultipleJobs(t *testing.T) {
	now := time.Now()
	nowSlot := time.Date(now.Year(), now.Month(), now.Day(), now.Hour(), 0, 0, 0, now.Location())
	jobs := []core.JobSpec{
		{
			ID: "j1", Title: "AlphaJob", Color: "#FF0000",
			Schedule: mustOnceSched(t, nowSlot),
		},
		{
			ID: "j2", Title: "BetaJob", Color: "#00FF00",
			Schedule: mustOnceSched(t, nowSlot),
		},
	}
	m := newModel(jobs)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	m = next.(Model)

	_, dayBody := renderDayView(m, 79)
	plainDay := ansi.Strip(dayBody)
	if !strings.Contains(plainDay, "AlphaJob") || !strings.Contains(plainDay, "BetaJob") {
		t.Fatalf("expected both jobs to remain visible during current hour in Day view")
	}

	_, weekBody := renderWeekView(m, 79)
	plainWeek := ansi.Strip(weekBody)
	if !strings.Contains(plainWeek, "AlphaJob") && !strings.Contains(plainWeek, "Alpha") {
		t.Fatalf("expected first job visible in Week view")
	}
	if !strings.Contains(plainWeek, "Beta") && !strings.Contains(plainWeek, "+1") {
		t.Fatalf("expected second job or +N more preserved during current hour in Week view")
	}
}

func TestSettingsKeyCaptureBlankAliasNoIDAndResizeDuringEdit(t *testing.T) {
	// Non-ID job must be rejected safely in Settings.
	mNoID := newModel([]core.JobSpec{{Title: "NoIDJob", Source: "cron"}})
	next, _ := mNoID.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	mNoID = next.(Model)
	mNoID = mNoID.switchView(viewSettings, false)
	mNoID.view.focusGrid = true
	mNoID = expandAndSelectSettingsJob(t, mNoID, 0)
	next, _ = mNoID.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mNoID = next.(Model)
	if mNoID.view.settingsState != 0 || mNoID.view.settingsError == "" {
		t.Fatalf("expected job without ID to block edit cleanly, got state=%d err=%q", mNoID.view.settingsState, mNoID.view.settingsError)
	}

	jobs := []core.JobSpec{
		{ID: "1", Source: "cron", Title: "Raw Title One", Alias: "Provider Alias One"},
		{ID: "2", Source: "systemd", Title: "Raw Title Two"},
	}
	m := newModel(jobs)
	next, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 30})
	m = next.(Model)
	m = m.switchView(viewSettings, false)
	m.view.focusGrid = true
	m = expandAndSelectSettingsJob(t, m, 0)

	// Start editing job 0 -> enter edit -> clear alias -> BiDi rune filtered -> reorder jobs mid-edit -> save.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'\u202E'}})
	m = next.(Model)
	if strings.ContainsRune(m.view.input.Value(), '\u202E') {
		t.Fatalf("expected BiDi rune to be filtered from live textinput")
	}
	m.view.input.SetValue("")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)

	// Reorder slice AND shrink terminal to minimum 44x14 mid-edit.
	m.app.Jobs[0], m.app.Jobs[1] = m.app.Jobs[1], m.app.Jobs[0]
	next, _ = m.Update(tea.WindowSizeMsg{Width: 44, Height: 14})
	m = next.(Model)
	outMin := m.View()
	if lipgloss.Width(outMin) > 44 || lipgloss.Height(outMin) > 14 {
		t.Fatalf("resize during Settings edit overflowed 44x14: got %dx%d", lipgloss.Width(outMin), lipgloss.Height(outMin))
	}

	m.view.input.SetValue("#123456")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)

	// Override must have updated key ("cron", "1") now at index 1, clearing provider alias back to Title.
	eff1 := m.app.EffectiveJob(m.app.Jobs[1])
	if eff1.DisplayName() != "Raw Title One" || eff1.Color != "#123456" {
		t.Fatalf("expected blank alias to clear provider alias on captured key, got %+v", eff1)
	}
	eff0 := m.app.EffectiveJob(m.app.Jobs[0])
	if eff0.DisplayName() != "Raw Title Two" || eff0.Color != "" {
		t.Fatalf("expected unrelated job untouched after mid-edit reorder, got %+v", eff0)
	}
}

func TestTimeZoneDurationCapZWNJAndMonthAnchor(t *testing.T) {
	// Preserve ZWNJ (U+200C) in non-Latin titles while blocking BiDi overrides.
	persian := core.SanitizeText("نیم\u200Cفاصله\u202E")
	if !strings.ContainsRune(persian, '\u200C') || strings.ContainsRune(persian, '\u202E') {
		t.Fatalf("expected ZWNJ preserved and RLO stripped, got %q", persian)
	}

	// Job with TimeZone="UTC" running at 00:00 UTC must appear at 17:00 MST in Denver.
	denver, err := time.LoadLocation("America/Denver")
	if err != nil {
		t.Skipf("America/Denver tzdata unavailable: %v", err)
	}
	utcJob := core.JobSpec{
		ID:       "utc-job",
		Source:   "k8s",
		Title:    "UTC Midnight",
		TimeZone: "UTC",
		Schedule: mustCronSched(t, "0 0 * * *", "UTC"),
	}
	denverDay := time.Date(2026, 1, 15, 0, 0, 0, 0, denver) // MST = UTC-7
	dayHours := core.IndexDayHourJobs([]core.JobSpec{utcJob}, denverDay)
	if len(dayHours[17]) != 1 || len(dayHours[0]) != 0 {
		t.Fatalf("expected UTC 00:00 job at 17:00 Denver, got h17=%d h0=%d", len(dayHours[17]), len(dayHours[0]))
	}

	// Job starting at 23:00 with Duration=3h must overlap 23:00 on day 0 plus 00:00 and 01:00 on day 1.
	spanStart := time.Date(2026, 1, 15, 23, 0, 0, 0, time.UTC)
	durJob := core.JobSpec{
		ID:       "long-job",
		Source:   "systemd",
		Title:    "Long Compaction",
		Duration: 3 * time.Hour,
		Schedule: mustOnceSched(t, spanStart),
	}
	nextDayGrid := core.IndexDayHourJobs([]core.JobSpec{durJob}, time.Date(2026, 1, 16, 0, 0, 0, 0, time.UTC))
	if len(nextDayGrid[0]) != 1 || len(nextDayGrid[1]) != 1 || len(nextDayGrid[2]) != 0 {
		t.Fatalf("expected 3h job from 23:00 to cover 00:00 & 01:00 next day, got h0=%d h1=%d h2=%d",
			len(nextDayGrid[0]), len(nextDayGrid[1]), len(nextDayGrid[2]))
	}
	if !durJob.OccursOnDay(time.Date(2026, 1, 16, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("expected 3h job from Jan 15 23:00 to report OccursOnDay=true for Jan 16")
	}

	// Bounded occurrences cap must stop high-frequency schedules cleanly without panicking.
	floodJob := core.JobSpec{
		ID:       "flood",
		Source:   "systemd",
		Schedule: mustCalSched(t, "*-*-* *:*:* UTC"),
	}
	if got := len(floodJob.BoundedOccurrences(spanStart, spanStart.Add(48*time.Hour))); got != core.MaxOccurrencesPerQuery {
		t.Fatalf("expected BoundedOccurrences cap %d, got %d", core.MaxOccurrencesPerQuery, got)
	}

	// Month anchor preservation: Jan 31 -> PgDown (Feb 28) -> PgDown (Mar 31).
	m := newModel(nil)
	m.view.cursor = time.Date(2026, 1, 31, 10, 0, 0, 0, time.UTC)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m = next.(Model)
	m = m.switchView(viewMonth, false)
	m.view.focusGrid = true
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyPgDown})
	m = next.(Model)
	if m.view.cursor.Month() != time.February || m.view.cursor.Day() != 28 {
		t.Fatalf("expected Feb 28 after Jan 31 PgDown, got %v", m.view.cursor)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyPgDown})
	m = next.(Model)
	if m.view.cursor.Month() != time.March || m.view.cursor.Day() != 31 {
		t.Fatalf("expected Mar 31 restored from anchor after Feb 28 PgDown, got %v", m.view.cursor)
	}
}

func TestRound3EdgeCasesDenseC1DSTCombosClipboardAndDuplicates(t *testing.T) {
	// 1. 8-bit C1 DCS/SOS/PM/APC sequences must be stripped with their payloads.
	c1Dirty := "\u0090secret-dcs\u009C\u0098secret-sos\u009C\u009Epm\u009C\u009Fapc\u009Cok"
	if got := core.SanitizeText(c1Dirty); got != "ok" {
		t.Fatalf("expected 8-bit C1 string sequences stripped, got %q", got)
	}

	// 2. Dense 15-min schedule across 42-day grid (4032 > 2048 occurrences) must not drop day 41.
	start42 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	denseJob := core.JobSpec{
		ID:       "dense-15m",
		Source:   "cron",
		TimeZone: "UTC",
		Schedule: mustCronSched(t, "*/15 * * * *", "UTC"),
	}
	dayGrid42 := core.IndexDayJobs([]core.JobSpec{denseJob}, start42, 42)
	if len(dayGrid42[41]) != 1 {
		t.Fatalf("expected dense 15m job still present on day 42, got %d", len(dayGrid42[41]))
	}

	// 3. Multi-week Duration (10 days) must still show on day 10.
	longStart := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	tenDayJob := core.JobSpec{
		ID:       "ten-day",
		Source:   "ops",
		Duration: 10 * 24 * time.Hour,
		Schedule: mustOnceSched(t, longStart),
	}
	if !tenDayJob.OccursOnDay(time.Date(2026, 1, 10, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("expected 10-day Duration job starting Jan 1 to occur on Jan 10")
	}

	// 4. Monday 09:00 UTC schedule must match Monday 09:00 only, not Sunday.
	comboJob := core.JobSpec{
		ID:       "combo",
		Source:   "cron",
		TimeZone: "UTC",
		Schedule: mustCronSched(t, "0 9 * * 1", "UTC"),
	}
	weekSun := time.Date(2026, 1, 11, 0, 0, 0, 0, time.UTC) // Sunday
	wCombo := core.IndexWeekJobs([]core.JobSpec{comboJob}, weekSun)
	if len(wCombo[0][9]) != 0 || len(wCombo[1][9]) != 1 {
		t.Fatalf("Monday 09:00 mismatch in week grid: sun=%d mon=%d", len(wCombo[0][9]), len(wCombo[1][9]))
	}
	if comboJob.OccursInHour(time.Date(2026, 1, 11, 9, 0, 0, 0, time.UTC)) {
		t.Fatalf("expected combined job to return false on Sunday 09:00")
	}

	// 5. Denver fall-back 01:00 second-fold 2h Duration propagation.
	denver, err := time.LoadLocation("America/Denver")
	if err == nil {
		// 2026-11-01 01:00 MST (-07:00) == 2026-11-01 08:00 UTC
		secondFoldInstant := time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC)
		secondFoldOnly := core.JobSpec{
			ID:       "fold2-2h",
			Source:   "cron",
			Duration: 2 * time.Hour,
			Schedule: mustOnceSched(t, secondFoldInstant),
		}
		fallDay := time.Date(2026, 11, 1, 0, 0, 0, 0, denver)
		fHours := core.IndexDayHourJobs([]core.JobSpec{secondFoldOnly}, fallDay)
		if len(fHours[1]) != 1 || len(fHours[2]) != 1 || len(fHours[3]) != 0 {
			t.Fatalf("expected second-fold 2h job at 01:00 and 02:00 only, got h1=%d h2=%d h3=%d", len(fHours[1]), len(fHours[2]), len(fHours[3]))
		}
		// Invalid nonblank TimeZone must fall back to caller fallback, not time.Local.
		badTZJob := core.JobSpec{TimeZone: "Invalid/Zone"}
		if badTZJob.EffectiveLocation(denver) != denver {
			t.Fatalf("expected invalid TimeZone to fall back to caller fallback %v, got %v", denver, badTZJob.EffectiveLocation(denver))
		}
	}

	// 6. Half-hour DST (Australia/Lord_Howe): fall-back hour 1 must stop before 02:00.
	lordHowe, err := time.LoadLocation("Australia/Lord_Howe")
	if err == nil {
		lhFall := time.Date(2026, 4, 5, 12, 0, 0, 0, lordHowe)
		s1, e1, ok1 := core.WallHourSpan(lhFall, 1)
		s2, _, ok2 := core.WallHourSpan(lhFall, 2)
		if !ok1 || !ok2 || !e1.Equal(s2) || e1.Sub(s1) != 90*time.Minute {
			t.Fatalf("unexpected Lord_Howe fall-back hour 1 span: [%v..%v) vs h2=%v", s1, e1, s2)
		}
	}

	// 7. Canonical cross-TZ Decision B placement: job-local midnight 00:00 maps to one viewer day.
	if denver != nil {
		if _, kerr := time.LoadLocation("Pacific/Kiritimati"); kerr == nil {
			kiritiJob := core.JobSpec{
				ID:       "kiriti-jan15",
				TimeZone: "Pacific/Kiritimati",
				Schedule: mustCronSched(t, "0 0 15 * *", "Pacific/Kiritimati"),
			}
			// Kiritimati Jan 15 00:00 (+14) is Denver Jan 14 03:00 MST -> Denver Jan 14 only.
			if !kiritiJob.OccursOnDay(time.Date(2026, 1, 14, 0, 0, 0, 0, denver)) {
				t.Fatalf("expected Pacific/Kiritimati Jan 15 midnight to map to Denver Jan 14")
			}
			if kiritiJob.OccursOnDay(time.Date(2026, 1, 15, 0, 0, 0, 0, denver)) {
				t.Fatalf("expected Pacific/Kiritimati Jan 15 not to double-place onto Denver Jan 15")
			}
		}
		if _, nerr := time.LoadLocation("America/New_York"); nerr == nil {
			nyMon := core.JobSpec{
				ID:       "ny-mon",
				TimeZone: "America/New_York",
				Schedule: mustCronSched(t, "0 0 * * 1", "America/New_York"),
			}
			// NY Mon 2026-01-12 00:00 EST is Denver Sun 2026-01-11 22:00 MST -> Sunday only.
			if !nyMon.OccursOnDay(time.Date(2026, 1, 11, 0, 0, 0, 0, denver)) {
				t.Fatalf("expected NY Monday midnight to map to Denver Sunday")
			}
			if nyMon.OccursOnDay(time.Date(2026, 1, 12, 0, 0, 0, 0, denver)) {
				t.Fatalf("expected NY Monday not to double-place onto Denver Monday")
			}
		}
	}

	// 8. Duplicate (Source, ID) must be rejected before Settings edit, and sanitizeLiveInput preserves cursor prefix.
	mDup := newModel([]core.JobSpec{
		{ID: "same", Source: "cron", Title: "First"},
		{ID: "same", Source: "cron", Title: "Second"},
		{ID: "unique", Source: "cron", Title: "Third", Alias: "OrigAlias"},
	})
	next, _ := mDup.Update(tea.WindowSizeMsg{Width: 44, Height: 14})
	mDup = next.(Model)
	mDup = mDup.switchView(viewSettings, false)
	mDup.view.focusGrid = true
	mDup = expandAndSelectSettingsJob(t, mDup, 0)
	next, _ = mDup.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mDup = next.(Model)
	if mDup.view.settingsState != 0 || mDup.view.settingsError == "" {
		t.Fatalf("expected duplicate key edit blocked, got state=%d err=%q", mDup.view.settingsState, mDup.view.settingsError)
	}
	mDup = expandAndSelectSettingsJob(t, mDup, 2)
	next, _ = mDup.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mDup = next.(Model)
	// Put unsafe runes both before and after cursor and verify exact sanitized cursor index.
	mDup.view.input.SetValue("a\u202Eb_after\u200B")
	mDup.view.input.SetCursor(4) // "a\u202Eb_"
	mDup.sanitizeLiveInput()
	if mDup.view.input.Value() != "ab_after" || mDup.view.input.Position() != 3 {
		t.Fatalf("expected value=ab_after pos=3, got %q pos=%d", mDup.view.input.Value(), mDup.view.input.Position())
	}
	// Wide CJK input at minimum 44x14 terminal must never overflow width.
	mDup.view.input.SetValue("日本語タイトルテスト文字列")
	mDup.view.input.CursorEnd()
	outWide := mDup.View()
	if lipgloss.Width(outWide) > 44 || lipgloss.Height(outWide) > 14 {
		t.Fatalf("wide CJK Settings edit overflowed 44x14: got %dx%d", lipgloss.Width(outWide), lipgloss.Height(outWide))
	}
	// Clear provider alias, save, then do a color-only edit -> cleared alias must stay cleared (not pinned to Title).
	mDup.view.input.SetValue("")
	next, _ = mDup.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mDup = next.(Model)
	mDup.view.input.SetValue("#112233")
	next, _ = mDup.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mDup = next.(Model)
	// Second edit: leave alias unchanged (showing "Third"), update color only.
	next, _ = mDup.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mDup = next.(Model)
	next, _ = mDup.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mDup = next.(Model)
	mDup.view.input.SetValue("#445566")
	next, _ = mDup.Update(tea.KeyMsg{Type: tea.KeyEnter})
	mDup = next.(Model)
	mDup.app.Jobs[2].Title = "Updated Upstream Title"
	eff := mDup.app.EffectiveJob(mDup.app.Jobs[2])
	if eff.DisplayName() != "Updated Upstream Title" || eff.Color != "#445566" {
		t.Fatalf("expected cleared alias to stay cleared after color-only edit so upstream title flows through, got %+v", eff)
	}
}

type flakyNameProvider struct {
	panicName bool
}

func (f *flakyNameProvider) Name() string {
	if f.panicName {
		panic("boom in Name()")
	}
	return "flaky"
}

func (f *flakyNameProvider) ListJobs(ctx context.Context) (core.ProviderResult, error) {
	return core.ProviderResult{Jobs: []core.JobSpec{{ID: "f1", Title: "Flaky Job"}}}, nil
}

func TestSettingsReloadCursorTrackingColorReconciliationAndNamePanicFallback(t *testing.T) {
	// 1. Settings cursor tracks selected core.JobKey across reloads (browsing and editing),
	//    untouched color does not pin stale provider color, and cleared alias renders (default) in step 2.
	m := newModel([]core.JobSpec{
		{ID: "j1", Source: "cron", Title: "Job One", Color: "#111111"},
		{ID: "j2", Source: "systemd", Title: "Job Two", Alias: "Old Alias", Color: "#222222"},
	})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 26})
	m = next.(Model)
	m = m.switchView(viewSettings, false)
	m.view.focusGrid = true
	m = expandAndSelectSettingsJob(t, m, 1) // selects ("systemd", "j2")

	// Reload prepends two new jobs while browsing -> cursor must still point to ("systemd", "j2").
	next, _ = m.Update(providersLoadedMsg{
		gen: m.view.loadGen,
		result: core.ProviderLoadResult{
			Jobs: []core.JobSpec{
				{ID: "j0a", Source: "cron", Title: "Prepended A", Color: "#AAAAAA"},
				{ID: "j0b", Source: "cron", Title: "Prepended B", Color: "#BBBBBB"},
				{ID: "j1", Source: "cron", Title: "Job One", Color: "#111111"},
				{ID: "j2", Source: "systemd", Title: "Job Two", Alias: "Old Alias", Color: "#222222"},
			},
		},
	})
	m = next.(Model)
	rowsAfter := m.settingsTreeRows()
	if m.view.settingsCursor < 0 || m.view.settingsCursor >= len(rowsAfter) || rowsAfter[m.view.settingsCursor].jobKey != (core.JobKey{Source: "systemd", ID: "j2"}) {
		t.Fatalf("expected settingsCursor to follow j2 across reload, got cursor=%d row=%+v", m.view.settingsCursor, rowsAfter[core.ClampInt(m.view.settingsCursor, 0, len(rowsAfter)-1)])
	}

	// Enter edit on j2, clear alias -> step 2 must show "(default)" instead of stale "Old Alias".
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	m.view.input.SetValue("")
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	if m.view.settingsState != 2 {
		t.Fatalf("expected settingsState 2, got %d", m.view.settingsState)
	}
	step2Plain := ansi.Strip(m.View())
	if !strings.Contains(step2Plain, "Job Two (default)") {
		t.Fatalf("expected cleared alias in step 2 to show default title, got:\n%s", step2Plain)
	}

	// While in step 2 with untouched color, reload reorders j2 to index 0 and changes its provider color to #33AA33.
	// Cursor must re-pin to j2, and untouched color input must refresh to #33AA33.
	next, _ = m.Update(providersLoadedMsg{
		gen: m.view.loadGen,
		result: core.ProviderLoadResult{
			Jobs: []core.JobSpec{
				{ID: "j2", Source: "systemd", Title: "Job Two", Alias: "Old Alias", Color: "#33AA33"},
				{ID: "j1", Source: "cron", Title: "Job One", Color: "#111111"},
			},
		},
	})
	m = next.(Model)
	rowsEdit := m.settingsTreeRows()
	if m.view.settingsCursor < 0 || m.view.settingsCursor >= len(rowsEdit) || rowsEdit[m.view.settingsCursor].jobKey != (core.JobKey{Source: "systemd", ID: "j2"}) {
		t.Fatalf("expected editing cursor to re-pin to j2, got idx=%d", m.view.settingsCursor)
	}
	if m.view.input.Value() != "#33AA33" {
		t.Fatalf("expected untouched color draft to refresh to #33AA33, got %q", m.view.input.Value())
	}

	// Save without modifying color -> override must NOT pin Color, so future upstream color updates flow through.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = next.(Model)
	ov, ok := m.app.Overrides[core.JobKey{Source: "systemd", ID: "j2"}]
	if !ok || !ov.HasAlias || ov.Alias != "" || ov.Color != "" {
		t.Fatalf("expected alias-clear override with empty Color (unpinned), got ok=%v ov=%+v", ok, ov)
	}
	m.app.Jobs[0].Color = "#9900FF"
	if gotColor := m.app.EffectiveJob(m.app.Jobs[0]).DisplayColor(); gotColor != "#9900FF" {
		t.Fatalf("expected unpinned color to follow upstream #9900FF, got %q", gotColor)
	}

	// 2. ProviderLoader Name() panic on reload preserves lastName so core.MergeReloadJobs retains prior jobs.
	fp := &flakyNameProvider{}
	loader := core.NewProviderLoader([]core.JobProvider{fp})
	res1 := loader.Load(context.Background())
	if len(res1.Jobs) != 1 || res1.Statuses[0].Name != "flaky" {
		t.Fatalf("initial flaky load failed: %+v", res1)
	}
	fp.panicName = true
	res2 := loader.Load(context.Background())
	if len(res2.Statuses) != 1 || res2.Statuses[0].Name != "flaky" || res2.Statuses[0].Err == nil {
		t.Fatalf("expected panic in Name() to preserve fallback name 'flaky', got %+v", res2.Statuses)
	}
	merged := core.MergeReloadJobs(res1.Jobs, res2)
	if len(merged) != 1 || merged[0].ID != "f1" {
		t.Fatalf("expected core.MergeReloadJobs to retain prior job on Name() panic, got %+v", merged)
	}

	// 3. Footer width never exceeds m.view.width even at tight widths.
	for _, w := range []int{20, 44, 80, 120} {
		m.view.width = w
		if got := lipgloss.Width(m.renderFooter()); got > w {
			t.Fatalf("renderFooter width=%d exceeded terminal width=%d", got, w)
		}
	}
}

func TestSidebarSourcesFilteringOverlaysAndOverlapPolish(t *testing.T) {
	nextRun := time.Date(2026, 6, 15, 9, 0, 0, 0, time.UTC)
	jobs := []core.JobSpec{
		{
			SchemaVersion: core.CurrentJobSpecSchemaVersion,
			ID:            "c1",
			Source:        "cron",
			Title:         "local-backup",
			RawSchedule:   "0 9 * * *",
			ScheduleLabel: "0 9 * * *",
			RawSourceRef:  "/etc/crontab",
			TimeZone:      "UTC",
			Color:         "#0052D4",
			Schedule:      mustCronSched(t, "0 9 * * *", "UTC"),
		},
		{
			SchemaVersion: core.CurrentJobSpecSchemaVersion,
			ID:            "s1",
			Source:        "systemd",
			Title:         "logrotate.timer",
			Owner:         "system",
			RawSchedule:   "daily",
			ScheduleLabel: "system · daily",
			TimeZone:      "UTC",
			NextRun:       &nextRun,
			Color:         "#10B981",
			Schedule:      mustCronSched(t, "0 9 * * *", "UTC"),
		},
		{
			SchemaVersion: core.CurrentJobSpecSchemaVersion,
			ID:            "cron:r1",
			Source:        "ssh:prod-web-1",
			Title:         "remote-sync \x1b[31mred\x1b[0m",
			Owner:         "cron",
			RawSchedule:   "0 9 * * *",
			ScheduleLabel: "0 9 * * *",
			RawSourceRef:  "prod-web-1:crontab",
			TimeZone:      "Europe/Berlin",
			Color:         "#F59E0B",
			Schedule:      mustCronSched(t, "0 9 * * *", "UTC"),
		},
	}

	app := core.NewAppState(jobs, nil)
	app.ProviderStatuses = []core.ProviderStatus{
		{Name: "cron", Count: 1},
		{Name: "systemd", Count: 1, Warnings: []string{"1 inactive timer"}},
		{Name: "ssh:prod-web-1", Count: 1},
		{Name: "ssh:dead-node", Err: errors.New("unreachable")},
	}
	m := NewModel(context.Background(), app)
	m.view.cursor = time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	next, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 34})
	m = next.(Model)

	// 1. Sidebar separates SOURCES (cron, systemd) and HOSTS (@prod-web-1, @dead-node — no Local row) cleanly within bounds.
	sb := renderSidebar(m, 34)
	if !strings.Contains(sb, "SOURCES") || !strings.Contains(sb, "HOSTS") || !strings.Contains(sb, "@prod-web-1") || !strings.Contains(sb, "@dead-node") {
		t.Fatalf("expected sidebar SOURCES and HOSTS with remote hosts, got:\n%s", sb)
	}
	for _, he := range m.hostEntries() {
		if strings.EqualFold(he.Name, "local") || strings.EqualFold(he.Display, "local") {
			t.Fatalf("HOSTS section must not include a Local entry, got %+v", m.hostEntries())
		}
	}
	if w := lipgloss.Width(sb); w > sidebarFullWidth {
		t.Fatalf("sidebar width=%d exceeded sidebarFullWidth=%d", w, sidebarFullWidth)
	}
	if h := lipgloss.Height(sb); h > 34 {
		t.Fatalf("sidebar height=%d exceeded bodyHeight=34", h)
	}

	// Minimum terminal 44x14 must never overflow sidebar or full view.
	next, _ = m.Update(tea.WindowSizeMsg{Width: minTermWidth, Height: minTermHeight})
	m = next.(Model)
	minView := m.View()
	if lipgloss.Width(minView) > minTermWidth || lipgloss.Height(minView) > minTermHeight {
		t.Fatalf("min view %dx%d exceeded %dx%d", lipgloss.Width(minView), lipgloss.Height(minView), minTermWidth, minTermHeight)
	}

	// Restore comfortable size for filter & overlay checks.
	next, _ = m.Update(tea.WindowSizeMsg{Width: 110, Height: 34})
	m = next.(Model)

	// 2. Press 'f' to cycle SOURCES (scheduler type): "" -> "cron" (2 jobs: local + remote cron!) -> "systemd" (1 job).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'f'}})
	m = next.(Model)
	if m.view.sourceFilter != "cron" || len(m.visibleJobs()) != 2 {
		t.Fatalf("expected sourceFilter='cron' with 2 jobs (local + remote cron), got filter=%q jobs=%d", m.view.sourceFilter, len(m.visibleJobs()))
	}
	// Compose with 'g' (HOSTS): source='cron' + host='ssh:prod-web-1' -> ONLY the 1 remote cron job on prod-web-1!
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'g'}})
	m = next.(Model)
	if m.view.hostFilter != "ssh:prod-web-1" || len(m.visibleJobs()) != 1 || m.visibleJobs()[0].Source != "ssh:prod-web-1" {
		t.Fatalf("expected composable cron + ssh:prod-web-1 (1 job), got src=%q host=%q jobs=%+v", m.view.sourceFilter, m.view.hostFilter, m.visibleJobs())
	}
	// Agenda view header should show the active filter tag @prod-web-1 and cron.
	if v := m.View(); !strings.Contains(v, "@prod-web-1") {
		t.Fatalf("expected active filter tag @prod-web-1 in Agenda view")
	}
	// Step host backward with 'G' -> back to All hosts; step source forward with 'f' -> "systemd" (1 job).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'G'}})
	m = next.(Model)
	if m.view.hostFilter != "" {
		t.Fatalf("expected G to step hostFilter back to All, got %q", m.view.hostFilter)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'f'}})
	m = next.(Model)
	if m.view.sourceFilter != "systemd" || len(m.visibleJobs()) != 1 {
		t.Fatalf("expected f to step to systemd (1 job), got filter=%q jobs=%d", m.view.sourceFilter, len(m.visibleJobs()))
	}
	// Press 'F' to step backward -> "cron", then '0' to reset to All (3 jobs).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'F'}})
	m = next.(Model)
	if m.view.sourceFilter != "cron" {
		t.Fatalf("expected F to step back to cron, got %q", m.view.sourceFilter)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'0'}})
	m = next.(Model)
	if m.view.sourceFilter != "" || m.view.hostFilter != "" || len(m.visibleJobs()) != 3 {
		t.Fatalf("expected 0 to reset filters to All (3 jobs), got src=%q host=%q jobs=%d", m.view.sourceFilter, m.view.hostFilter, len(m.visibleJobs()))
	}

	// 3. Day view same-hour overlap badge when 3 jobs hit 09:00 UTC.
	_, dayBody := renderDayView(m, 89)
	if !strings.Contains(dayBody, "overlapping") {
		t.Fatalf("expected Day view overlap indicator for 3 jobs in same hour")
	}
	if lines := len(strings.Split(dayBody, "\n")); lines != 73 {
		t.Fatalf("expected uniform 73-line Day body, got %d", lines)
	}

	// 4. Job Inspector overlay ('i', 'j' to step, 'esc' to close) + ANSI stripping.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m = next.(Model)
	if !m.view.showInspector {
		t.Fatal("expected 'i' to open job inspector")
	}
	inspView := m.View()
	if !strings.Contains(inspView, "Job Inspector (1/3)") || !strings.Contains(inspView, "local-backup") {
		t.Fatalf("expected Job Inspector (1/3) with local-backup, got:\n%s", inspView)
	}
	// Step twice to remote job and verify ANSI escape was stripped.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'j'}})
	m = next.(Model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'j'}})
	m = next.(Model)
	insp3 := m.View()
	if !strings.Contains(insp3, "Job Inspector (3/3)") || !strings.Contains(insp3, "Europe/Berlin") {
		t.Fatalf("expected Job Inspector (3/3) with Europe/Berlin, got:\n%s", insp3)
	}
	if strings.Contains(insp3, "\x1b[31m") {
		t.Fatal("unsanitized ANSI escape leaked into Job Inspector")
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(Model)
	if m.view.showInspector {
		t.Fatal("expected Esc to close job inspector")
	}

	// 5. Help overlay ('?' open, '?' close) + strict min-size bounds.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	m = next.(Model)
	if !m.view.showHelp {
		t.Fatal("expected '?' to open help overlay")
	}
	if hv := m.View(); !strings.Contains(hv, "Keyboard Reference") {
		t.Fatalf("expected Keyboard Reference in help overlay")
	}
	next, _ = m.Update(tea.WindowSizeMsg{Width: minTermWidth, Height: minTermHeight})
	m = next.(Model)
	hvMin := m.View()
	if lipgloss.Width(hvMin) > minTermWidth || lipgloss.Height(hvMin) > minTermHeight {
		t.Fatalf("min help overlay %dx%d exceeded %dx%d", lipgloss.Width(hvMin), lipgloss.Height(hvMin), minTermWidth, minTermHeight)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'?'}})
	m = next.(Model)
	if m.view.showHelp {
		t.Fatal("expected '?' to close help overlay")
	}

	// 6. Reload reconciliation clears stale hostFilter and sourceFilter when sources disappear.
	m.view.hostFilter = "ssh:prod-web-1"
	m.view.sourceFilter = "systemd"
	m.view.loadGen = 2
	next, _ = m.Update(providersLoadedMsg{
		gen: 2,
		result: core.ProviderLoadResult{
			Jobs:     []core.JobSpec{jobs[0]},
			Statuses: []core.ProviderStatus{{Name: "cron", Count: 1}},
		},
	})
	m = next.(Model)
	if m.view.hostFilter != "" || m.view.sourceFilter != "" {
		t.Fatalf("expected stale hostFilter and sourceFilter to reset on reload, got host=%q src=%q", m.view.hostFilter, m.view.sourceFilter)
	}
}

func TestJournalHistoryMonthFailuresAndInspectorStates(t *testing.T) {
	day := time.Date(2026, 6, 15, 0, 0, 0, 0, time.Local)
	failStart := time.Date(2026, 6, 15, 3, 0, 0, 0, time.Local)
	failEnd := failStart.Add(2500 * time.Millisecond)

	failedJob := core.JobSpec{
		SchemaVersion: core.CurrentJobSpecSchemaVersion,
		ID:            "system:backup.timer",
		Source:        "systemd",
		Owner:         "system",
		Title:         "backup.timer",
		RawSchedule:   "daily",
		ScheduleLabel: "system · daily",
		Color:         "#0052D4",
		LastRun: &core.RunRecord{
			Start:       failStart,
			End:         &failEnd,
			Duration:    2500 * time.Millisecond,
			HasDuration: true,
			Outcome:     core.RunOutcomeFailure,
		},
		RecentRuns: []core.RunRecord{{
			Start:       failStart,
			End:         &failEnd,
			Duration:    2500 * time.Millisecond,
			HasDuration: true,
			Outcome:     core.RunOutcomeFailure,
		}},
		Schedule: mustCronSched(t, "0 3 * * *", ""),
	}
	noRunJob := core.JobSpec{
		SchemaVersion: core.CurrentJobSpecSchemaVersion,
		ID:            "cron-1",
		Source:        "cron",
		Title:         "/usr/local/bin/unmatched",
		RawSchedule:   "0 4 * * *",
		ScheduleLabel: "0 4 * * *",
		Color:         "#10B981",
		Schedule:      mustCronSched(t, "0 4 * * *", ""),
	}

	// 1. Available journald: Month view highlights failures, Inspector shows failure + "No runs recorded" + unattributed count.
	app := core.NewAppState([]core.JobSpec{failedJob, noRunJob}, nil)
	app.LocalHistory = core.HistorySummary{
		Availability:     core.HistoryAvailable,
		CoveredSources:   []string{"systemd", "cron"},
		UnattributedRuns: 3,
		WindowDays:       31,
	}
	m := NewModel(context.Background(), app)
	m.view.cursor = day
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = next.(Model)

	m = m.switchView(viewMonth, false)
	monthOut := ansi.Strip(m.View())
	if !strings.Contains(monthOut, "! 15") && !strings.Contains(monthOut, "× backup.timer") {
		t.Fatalf("expected failure marker on day 15 in Month view, got:\n%s", monthOut)
	}

	// Compact 44x14 Month view also stays within bounds with failure marker.
	next, _ = m.Update(tea.WindowSizeMsg{Width: minTermWidth, Height: minTermHeight})
	m = next.(Model)
	compactMonth := m.View()
	if lipgloss.Width(compactMonth) > minTermWidth || lipgloss.Height(compactMonth) > minTermHeight {
		t.Fatalf("compact Month with failures overflowed 44x14: %dx%d", lipgloss.Width(compactMonth), lipgloss.Height(compactMonth))
	}

	// Restore 120x36 and inspect both jobs.
	next, _ = m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = next.(Model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m = next.(Model)
	insp1 := ansi.Strip(m.View())
	if !strings.Contains(insp1, "failure") || !strings.Contains(insp1, "2.5s") || !strings.Contains(insp1, "3 unattributed") {
		t.Fatalf("expected Inspector to show failure, 2.5s duration, and 3 unattributed, got:\n%s", insp1)
	}
	// Step to job 2 (available journald, 0 runs recorded -> distinct from unavailable!).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'j'}})
	m = next.(Model)
	insp2 := ansi.Strip(m.View())
	if !strings.Contains(insp2, "No runs recorded") {
		t.Fatalf("J-1 expected 'No runs recorded' when journald is available, got:\n%s", insp2)
	}

	// 2. Unavailable journald (J-1): Inspector renders distinct "No run history available" state.
	appUnavail := core.NewAppState([]core.JobSpec{noRunJob}, nil)
	appUnavail.LocalHistory = core.HistorySummary{Availability: core.HistoryUnavailable}
	mu := NewModel(context.Background(), appUnavail)
	mu.view.cursor = day
	next, _ = mu.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	mu = next.(Model)
	next, _ = mu.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	mu = next.(Model)
	inspUnavail := ansi.Strip(mu.View())
	if !strings.Contains(inspUnavail, "No run history available") {
		t.Fatalf("J-1 expected 'No run history available' when journald is unavailable, got:\n%s", inspUnavail)
	}

	// 3. Partial journald coverage (SEC-36): systemd covered, cron failed -> inspecting cron job
	//    must NOT falsely say "No runs recorded"; must show partial coverage and warning.
	appPartial := core.NewAppState([]core.JobSpec{noRunJob}, nil)
	appPartial.LocalHistory = core.HistorySummary{
		Availability:   core.HistoryPartial,
		CoveredSources: []string{"systemd"},
		Warnings:       []string{"journald cron: permission denied"},
		WindowDays:     31,
	}
	mp := NewModel(context.Background(), appPartial)
	mp.view.cursor = day
	next, _ = mp.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	mp = next.(Model)
	next, _ = mp.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	mp = next.(Model)
	inspPartial := ansi.Strip(mp.View())
	if strings.Contains(inspPartial, "No runs recorded") {
		t.Fatalf("partial coverage for uncovered cron source must not claim 'No runs recorded', got:\n%s", inspPartial)
	}
	if !strings.Contains(inspPartial, "partial journald coverage") || !strings.Contains(inspPartial, "partial (journald: systemd)") {
		t.Fatalf("expected Inspector to display partial journald coverage & summary, got:\n%s", inspPartial)
	}

	// 4. Partial coverage WITHIN systemd (SEC-37): system scope covered ("systemd" in CoveredSources),
	//    but user-scope or omitted-cap job has HistoryNotCovered=true -> must NOT say "No runs recorded".
	uncoveredSysdJob := core.JobSpec{
		SchemaVersion:     core.CurrentJobSpecSchemaVersion,
		ID:                "user:omitted.timer",
		Source:            "systemd",
		Owner:             "user",
		Title:             "omitted.timer",
		TargetUnit:        "omitted.service",
		HistoryNotCovered: true,
		RawSchedule:       "daily",
		ScheduleLabel:     "user · daily",
		Color:             "#0F766E",
		Schedule:          mustCronSched(t, "0 5 * * *", ""),
	}
	appSysdPartial := core.NewAppState([]core.JobSpec{uncoveredSysdJob}, nil)
	appSysdPartial.LocalHistory = core.HistorySummary{
		Availability:   core.HistoryPartial,
		CoveredSources: []string{"systemd"},
		Warnings:       []string{"journald user: user journal inaccessible"},
		WindowDays:     31,
	}
	msp := NewModel(context.Background(), appSysdPartial)
	msp.view.cursor = day
	next, _ = msp.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	msp = next.(Model)
	next, _ = msp.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	msp = next.(Model)
	inspSysdPartial := ansi.Strip(msp.View())
	if strings.Contains(inspSysdPartial, "No runs recorded") {
		t.Fatalf("SEC-37 uncovered systemd job must not claim 'No runs recorded', got:\n%s", inspSysdPartial)
	}
	if !strings.Contains(inspSysdPartial, "partial journald coverage") {
		t.Fatalf("SEC-37 expected 'partial journald coverage' for uncovered systemd job, got:\n%s", inspSysdPartial)
	}
}

func TestK8sClusterSidebarTaxonomyNamespaceFilterSuspendedPolicyAndPrunedHistory(t *testing.T) {
	day := time.Date(2026, 6, 15, 0, 0, 0, 0, time.Local)
	nextRun := time.Date(2026, 6, 15, 9, 0, 0, 0, time.UTC)
	prunedSched := time.Date(2026, 6, 14, 1, 0, 0, 0, time.UTC)
	deadline := int64(60)

	jobs := []core.JobSpec{
		{
			SchemaVersion:           core.CurrentJobSpecSchemaVersion,
			ID:                      "payments/billing-sync",
			Source:                  "k8s:prod",
			Namespace:               "payments",
			Owner:                   "payments",
			Title:                   "billing-sync",
			RawSchedule:             "0 9 * * *",
			ScheduleLabel:           "payments · 0 9 * * *",
			TimeZone:                "UTC",
			NextRun:                 &nextRun,
			ConcurrencyPolicy:       "Forbid",
			StartingDeadlineSeconds: &deadline,
			Color:                   "#0284C7",
			Schedule:                mustCronSched(t, "0 9 * * *", "UTC"),
		},
		{
			SchemaVersion: core.CurrentJobSpecSchemaVersion,
			ID:            "payments/nightly-cleanup",
			Source:        "k8s:prod",
			Namespace:     "payments",
			Owner:         "payments",
			Title:         "nightly-cleanup",
			RawSchedule:   "30 3 * * *",
			ScheduleLabel: "payments · 30 3 * * * (suspended)",
			TimeZone:      "UTC",
			Suspended:     true,
			Color:         "#0284C7",
			Schedule:      mustCronSched(t, "30 3 * * *", "UTC"),
		},
		{
			SchemaVersion:    core.CurrentJobSpecSchemaVersion,
			ID:               "ops/db-vacuum",
			Source:           "k8s:prod",
			Namespace:        "ops",
			Owner:            "ops",
			Title:            "db-vacuum",
			RawSchedule:      "0 2 * * *",
			ScheduleLabel:    "ops · 0 2 * * *",
			TimeZone:         "UTC",
			HistoryPruned:    true,
			LastScheduleTime: &prunedSched,
			Color:            "#0284C7",
			Schedule:         mustCronSched(t, "0 2 * * *", "UTC"),
		},
	}

	app := core.NewAppState(jobs, nil)
	app.ProviderStatuses = []core.ProviderStatus{
		{
			Name:  "k8s:prod",
			Kind:  core.SourceKindCluster,
			Count: 3,
			History: &core.HistorySummary{
				Availability:            core.HistoryAvailable,
				CoveredSources:          []string{"kubernetes"},
				UnattributedRuns:        2,
				UnattributedByNamespace: map[string]int{"payments": 2},
			},
		},
	}

	m := NewModel(context.Background(), app)
	m.view.cursor = day
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = next.(Model)

	// U-2: One sidebar entry per cluster regardless of namespace count (2 namespaces -> 1 entry).
	entries := m.sourceEntries()
	if len(entries) != 1 || entries[0].Name != "k8s:prod" || entries[0].Kind != core.SourceKindCluster || entries[0].Count != 3 {
		t.Fatalf("U-2 expected 1 cluster sidebar entry with 3 jobs, got %+v", entries)
	}

	// Agenda view shows active scheduled jobs with [sched] badge AND suspended summary without scheduling nightly-cleanup.
	agendaOut := ansi.Strip(m.View())
	if !strings.Contains(agendaOut, "CLUSTERS") || !strings.Contains(agendaOut, "k8s:prod") {
		t.Fatalf("expected CLUSTERS and k8s:prod in sidebar, got:\n%s", agendaOut)
	}
	if !strings.Contains(agendaOut, "[sched:deadline]") {
		t.Fatalf("K-4 expected [sched:deadline] indicator on past deadline-affected date in Agenda, got:\n%s", agendaOut)
	}
	// On a future date, billing-sync should show [sched] (not [sched:deadline]).
	mFuture := m
	mFuture.view.cursor = time.Now().AddDate(0, 0, 2)
	agendaFuture := ansi.Strip(mFuture.View())
	if !strings.Contains(agendaFuture, "[sched]") || strings.Contains(agendaFuture, "[sched:deadline]") {
		t.Fatalf("K-4 expected [sched] (without :deadline) on future date in Agenda, got:\n%s", agendaFuture)
	}
	if !strings.Contains(agendaOut, "Suspended (1): nightly-cleanup") {
		t.Fatalf("K-3 expected Suspended summary line in Agenda, got:\n%s", agendaOut)
	}

	// Host/cluster filter ('g') + Namespace filter ('n') cycles inside cluster namespaces (ops -> payments -> All) and '0' resets.
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'g'}})
	m = next.(Model)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	m = next.(Model)
	if m.view.hostFilter != "k8s:prod" || m.view.namespaceFilter != "ops" || len(m.visibleJobs()) != 1 {
		t.Fatalf("expected namespace filter 'ops' (1 job), got host=%q ns=%q jobs=%d", m.view.hostFilter, m.view.namespaceFilter, len(m.visibleJobs()))
	}
	if !strings.Contains(m.formatFilterSuffix(), "k8s:prod/ops") {
		t.Fatalf("expected filter suffix k8s:prod/ops, got %q", m.formatFilterSuffix())
	}

	// Inspect ops/db-vacuum -> K-6 must show "History pruned", NOT "No runs recorded".
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m = next.(Model)
	inspOps := ansi.Strip(m.View())
	if !strings.Contains(inspOps, "History pruned") || strings.Contains(inspOps, "No runs recorded") {
		t.Fatalf("K-6 expected 'History pruned' in Inspector, got:\n%s", inspOps)
	}
	if !strings.Contains(inspOps, "k8s jobs") || !strings.Contains(inspOps, "2 unattributed") {
		t.Fatalf("expected k8s jobs history summary + 2 unattributed, got:\n%s", inspOps)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(Model)

	// Step to payments namespace -> inspect billing-sync (K-4 policy/deadline) and Settings inspect suspended job (K-3).
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'n'}})
	m = next.(Model)
	if m.view.namespaceFilter != "payments" {
		t.Fatalf("expected namespaceFilter 'payments', got %q", m.view.namespaceFilter)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m = next.(Model)
	inspPay := ansi.Strip(m.View())
	if !strings.Contains(inspPay, "Forbid") || !strings.Contains(inspPay, "scheduled, not certain") || !strings.Contains(inspPay, "deadline 60s") {
		t.Fatalf("K-4 expected Forbid + deadline 60s (scheduled, not certain) in Inspector, got:\n%s", inspPay)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(Model)

	// Switch to Settings (9), select suspended job (index 1), inspect -> K-3 "None (suspended)".
	m = m.switchView(viewSettings, true)
	m = expandAndSelectSettingsJob(t, m, 1)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m = next.(Model)
	inspSusp := ansi.Strip(m.View())
	if !strings.Contains(inspSusp, "Suspended") || !strings.Contains(inspSusp, "None (suspended)") {
		t.Fatalf("K-3 expected Suspended + None (suspended) in Inspector, got:\n%s", inspSusp)
	}
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyEsc})
	m = next.(Model)

	// Verify 44x14 compact bounds across Agenda + Inspector with K8s cluster jobs.
	m = m.switchView(viewAgenda, false)
	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'0'}})
	m = next.(Model)
	if m.view.sourceFilter != "" || m.view.hostFilter != "" || m.view.namespaceFilter != "" {
		t.Fatalf("expected '0' to reset all filters, got src=%q host=%q ns=%q", m.view.sourceFilter, m.view.hostFilter, m.view.namespaceFilter)
	}
	next, _ = m.Update(tea.WindowSizeMsg{Width: minTermWidth, Height: minTermHeight})
	m = next.(Model)
	minOut := m.View()
	if lipgloss.Width(minOut) > minTermWidth || lipgloss.Height(minOut) > minTermHeight {
		t.Fatalf("K8s Agenda overflowed 44x14: %dx%d", lipgloss.Width(minOut), lipgloss.Height(minOut))
	}

	// SEC-39: (1) non-cluster jobs with Namespace do NOT leak into clusterNamespaces();
	// (2) K8s job with unknown/empty TimeZone renders "Invalid / unknown" (not "Local") in Inspector;
	// (3) deadline-affected past occurrence renders [sched:deadline] in Agenda.
	pastDay := time.Now().AddDate(0, 0, -2)
	sec39Jobs := []core.JobSpec{
		{
			SchemaVersion:           core.CurrentJobSpecSchemaVersion,
			ID:                      "payments/past-deadline",
			Source:                  "k8s:prod",
			Namespace:               "payments",
			Title:                   "past-deadline",
			RawSchedule:             "0 1 * * *",
			ScheduleLabel:           "payments · 0 1 * * *",
			TimeZone:                "UTC",
			ConcurrencyPolicy:       "Forbid",
			StartingDeadlineSeconds: &deadline,
			Schedule:                mustCronSched(t, "0 1 * * *", "UTC"),
		},
		{
			SchemaVersion: core.CurrentJobSpecSchemaVersion,
			ID:            "ops/bad-tz",
			Source:        "k8s:prod",
			Namespace:     "ops",
			Title:         "bad-tz",
			RawSchedule:   "0 5 * * *",
			ScheduleLabel: "ops · 0 5 * * * (invalid TZ)",
			TimeZone:      "",
			Schedule:      core.Schedule{Kind: core.ScheduleNone},
		},
		{
			SchemaVersion: core.CurrentJobSpecSchemaVersion,
			ID:            "remote-ns-job",
			Source:        "ssh:bastion",
			Namespace:     "remote-only-ns",
			Title:         "remote-ns-job",
			Schedule:      mustCronSched(t, "0 3 * * *", "UTC"),
		},
	}
	m39 := NewModel(context.Background(), core.NewAppState(sec39Jobs, nil))
	m39.view.cursor = pastDay
	next, _ = m39.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m39 = next.(Model)
	// Non-cluster ssh:bastion namespace must NOT appear in clusterNamespaces().
	for _, ns := range m39.clusterNamespaces() {
		if ns == "remote-only-ns" {
			t.Fatalf("U-2 non-cluster namespace leaked into clusterNamespaces(): %v", m39.clusterNamespaces())
		}
	}
	// Past day with deadline-affected occurrence shows [sched:deadline].
	agendaPast := ansi.Strip(m39.View())
	if !strings.Contains(agendaPast, "[sched:deadline]") {
		t.Fatalf("K-4 expected [sched:deadline] on past deadline-affected day, got:\n%s", agendaPast)
	}
	// Inspector for invalid-TZ K8s job in Settings shows "Invalid / unknown", never "Local (".
	m39 = m39.switchView(viewSettings, true)
	m39 = expandAndSelectSettingsJob(t, m39, 1)
	next, _ = m39.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m39 = next.(Model)
	inspBadTZ := ansi.Strip(m39.View())
	if strings.Contains(inspBadTZ, "Local (") || !strings.Contains(inspBadTZ, "Invalid / unknown") {
		t.Fatalf("K-2 expected 'Invalid / unknown' for empty K8s timezone in Inspector, got:\n%s", inspBadTZ)
	}
}

func TestOwnJobsRenderInTUIAgendaSidebarAndInspector(t *testing.T) {
	day := time.Date(2026, 6, 15, 0, 0, 0, 0, time.Local)
	jobs := []core.JobSpec{
		{
			SchemaVersion: core.CurrentJobSpecSchemaVersion,
			ID:            "ny-report",
			Source:        core.OwnJobsSource,
			Owner:         core.OwnJobsSource,
			Title:         "Daily NY Report",
			RawSchedule:   "30 6 * * *",
			ScheduleLabel: "30 6 * * *",
			TimeZone:      "America/New_York",
			Color:         "#7D56F4",
			Schedule:      mustCronSched(t, "30 6 * * *", "America/New_York"),
		},
		{
			SchemaVersion: core.CurrentJobSpecSchemaVersion,
			ID:            "paused-sync",
			Source:        core.OwnJobsSource,
			Owner:         core.OwnJobsSource,
			Title:         "Paused Warehouse Sync",
			RawSchedule:   "0 2 * * *",
			ScheduleLabel: "0 2 * * * (suspended)",
			TimeZone:      "UTC",
			Suspended:     true,
			Color:         "#7D56F4",
			Schedule:      mustCronSched(t, "0 2 * * *", "UTC"),
		},
	}
	app := core.NewAppState(jobs, nil)
	app.ProviderStatuses = []core.ProviderStatus{
		{Name: core.OwnJobsSource, Kind: core.SourceKindLocal, Count: 2, History: &core.HistorySummary{Availability: core.HistoryUnavailable}},
	}
	m := NewModel(context.Background(), app)
	m.view.cursor = day
	next, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	m = next.(Model)

	agendaOut := ansi.Strip(m.View())
	if !strings.Contains(agendaOut, "crolendar") || !strings.Contains(agendaOut, "Daily NY Report") {
		t.Fatalf("expected own job + crolendar source in TUI Agenda/Sidebar, got:\n%s", agendaOut)
	}
	if !strings.Contains(agendaOut, "Suspended (1): Paused Warehouse Sync") {
		t.Fatalf("expected suspended own job summary in Agenda, got:\n%s", agendaOut)
	}

	next, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m = next.(Model)
	insp := ansi.Strip(m.View())
	if !strings.Contains(insp, "own job; no executor") || !strings.Contains(insp, "Own jobs (no executor yet)") {
		t.Fatalf("expected honest own-jobs history message in Inspector, got:\n%s", insp)
	}
}

func TestAuditR2_W1_AlertCollectionCachingAndNonWarningCaps(t *testing.T) {
	hugeErr := strings.Repeat("E", 10*1024)
	var jobs []core.JobSpec
	for i := 0; i < 400; i++ {
		jobs = append(jobs, core.JobSpec{
			SchemaVersion: core.CurrentJobSpecSchemaVersion,
			ID:            fmt.Sprintf("susp-%03d", i),
			Source:        "k8s:prod",
			Title:         fmt.Sprintf("suspended-cronjob-number-%03d", i),
			Suspended:     true,
		})
	}
	app := core.NewAppState(jobs, nil)
	app.ProviderStatuses = []core.ProviderStatus{
		{Name: "ssh:prod-1", Err: errors.New(hugeErr)},
	}
	app.ConfigErr = strings.Repeat("C", 10*1024)

	m := NewModel(context.Background(), app)
	m.view.inboxStoreErr = strings.Repeat("I", 10*1024)
	m.view.width = 100
	m.view.height = 34
	m.view.ready = true

	alerts := m.activeAlerts()
	if len(alerts) < 4 {
		t.Fatalf("W1: expected at least 4 alerts (provider/config/inbox/suspended), got %d", len(alerts))
	}
	foundSuspendedTrunc := false
	for _, a := range alerts {
		if len(a.Message) > maxAlertMessageBytes {
			t.Fatalf("W1: alert %q message exceeded %dB cap: got %dB", a.Title, maxAlertMessageBytes, len(a.Message))
		}
		if a.Source == "suspended" && strings.Contains(a.Message, "more") {
			foundSuspendedTrunc = true
		}
	}
	if !foundSuspendedTrunc {
		t.Fatalf("W1: expected 400 suspended jobs summary to cap with '+N more', got alerts=%+v", alerts)
	}

	// Caching check: repeated activeAlerts, activeAlertSummary, and renderAlertsView calls
	// MUST hit the cache with zero recomputation.
	if m.view.alertsCache.computes != 1 {
		t.Fatalf("W1: expected 1 compute after first activeAlerts, got %d", m.view.alertsCache.computes)
	}
	for i := 0; i < 5; i++ {
		_ = m.activeAlerts()
		_, _ = m.activeAlertSummary()
		_ = renderAlertsView(m, 95, 30)
	}
	if m.view.alertsCache.computes != 1 {
		t.Fatalf("W1: expected alerts collection cache hit across repeated renders (computes=1), got %d", m.view.alertsCache.computes)
	}

	// Dismissing an alert invalidates the cache and triggers exactly 1 recompute.
	m.view.state = viewAlerts
	m.view.focusGrid = true
	m2, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'d'}})
	m = m2.(Model)
	after := m.activeAlerts()
	if len(after) != len(alerts)-1 {
		t.Fatalf("W1: expected %d alerts after dismiss, got %d", len(alerts)-1, len(after))
	}
	if m.view.alertsCache.computes != 2 {
		t.Fatalf("W1: expected cache recompute on dismiss (computes=2), got %d", m.view.alertsCache.computes)
	}

	// Relabeling a host in Hosts (6) MUST invalidate the alerts cache immediately
	// so alert titles update without waiting for a reload (W1).
	m.app.DismissedAlerts = nil
	if _, err := m.app.UpsertConfigHost("prod-1", "OldName"); err != nil {
		t.Fatal(err)
	}
	m.view.alertsGen++
	beforeRelabel := m.activeAlerts()
	foundOld := false
	for _, a := range beforeRelabel {
		if strings.Contains(a.Title, "OldName") {
			foundOld = true
		}
	}
	if !foundOld {
		t.Fatalf("W1: expected OldName in alert title before relabel, got %+v", beforeRelabel)
	}
	m.view.state = viewHosts
	m.view.hostsState = 4
	m.view.hostsDraftTarget = "prod-1"
	m.view.input.SetValue("NewProdLabel")
	m2, _ = m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = m2.(Model)
	afterRelabel := m.activeAlerts()
	foundNew := false
	for _, a := range afterRelabel {
		if strings.Contains(a.Title, "NewProdLabel") {
			foundNew = true
		}
	}
	if !foundNew {
		t.Fatalf("W1: host relabel left stale alert title cached: %+v", afterRelabel)
	}
}

func TestSidebarHidesUnavailableCronUnlessRemoteCronJobsExist(t *testing.T) {
	app := core.NewAppState(nil, nil)
	app.ProviderStatuses = []core.ProviderStatus{
		{Name: "cron", Kind: core.SourceKindLocal, Count: 0, Unavailable: true},
		{Name: "systemd", Kind: core.SourceKindLocal, Count: 1},
	}
	app.Jobs = []core.JobSpec{
		{ID: "user:backup.timer", Source: "systemd", Title: "backup.timer"},
	}
	m := NewModel(context.Background(), app)
	m.view.loading = false

	// 1. No alerts and `cron` omitted from sidebar SOURCES when unavailable locally and 0 remote cron jobs.
	if alerts := m.activeAlerts(); len(alerts) != 0 {
		t.Fatalf("expected 0 alerts for unavailable cron, got %+v", alerts)
	}
	entries := m.schedulerEntries()
	for _, e := range entries {
		if e.Name == "cron" {
			t.Fatalf("expected unavailable cron hidden from sidebar SOURCES when no remote cron jobs exist, got %+v", entries)
		}
	}

	// 2. Adding a remote SSH cron job surfaces `cron` cleanly (green, count 1, no error).
	m.app.Jobs = append(m.app.Jobs, core.JobSpec{
		ID:     "remote-cron-1",
		Source: "ssh:prod-1",
		Owner:  "cron:root",
		Title:  "remote-cron",
	})
	entriesWithRemote := m.schedulerEntries()
	foundCron := false
	for _, e := range entriesWithRemote {
		if e.Name == "cron" {
			foundCron = true
			if e.Count != 1 || e.HasErr || e.HasWarn {
				t.Fatalf("expected healthy cron count=1 from remote SSH job, got %+v", e)
			}
		}
	}
	if !foundCron {
		t.Fatalf("expected cron to appear in sidebar SOURCES when remote SSH host has cron jobs, got %+v", entriesWithRemote)
	}
}

func TestRC2_Item3_TUIUnavailableHostRowAlertsAndLocalDistinction(t *testing.T) {
	app := core.NewAppState(nil, nil)
	app.ConfigHosts = []core.HostConfig{
		{Target: "box-unavail", Label: "Box Unavail"},
		{Target: "box-partial", Label: "Box Partial"},
	}
	app.ProviderStatuses = []core.ProviderStatus{
		{Name: "cron", Kind: core.SourceKindLocal, Count: 0, Unavailable: true},
		{Name: "systemd", Kind: core.SourceKindLocal, Count: 1},
		{Name: "ssh:box-unavail", Kind: core.SourceKindHost, Count: 0, Unavailable: true, UnavailableSources: []string{"cron", "systemd"}},
		{Name: "ssh:box-partial", Kind: core.SourceKindHost, Count: 1, UnavailableSources: []string{"cron"}},
	}
	app.Jobs = []core.JobSpec{
		{ID: "user:backup.timer", Source: "systemd", Title: "backup.timer"},
		{ID: "systemd:web.timer", Source: "ssh:box-partial", Title: "web.timer"},
	}
	m := NewModel(context.Background(), app)
	m.view.loading = false
	m2, _ := m.Update(tea.WindowSizeMsg{Width: 110, Height: 30})
	m = m2.(Model)
	m.view.state = viewHosts

	// 1. Remote host rows must NEVER say "● ok" when Unavailable or UnavailableSources is non-empty.
	rows := m.hostRows()
	if len(rows) != 2 {
		t.Fatalf("expected 2 host rows, got %d", len(rows))
	}
	icon0, _, sum0 := formatHostStatusSummary(rows[0])
	if icon0 != "!" || !strings.Contains(sum0, "unavailable") || strings.HasPrefix(sum0, "ok") {
		t.Fatalf("RC Item 3: expected unavailable host row to render ! unavailable, got icon=%q summary=%q", icon0, sum0)
	}
	icon1, _, sum1 := formatHostStatusSummary(rows[1])
	if icon1 != "!" || !strings.Contains(sum1, "partial") || !strings.Contains(sum1, "cron") || strings.HasPrefix(sum1, "ok") {
		t.Fatalf("RC Item 3: expected partial host row to render ! partial naming cron, got icon=%q summary=%q", icon1, sum1)
	}

	// 2. Sidebar hostEntries must flag both hosts with HasWarn=true.
	for _, he := range m.hostEntries() {
		if !he.HasWarn {
			t.Fatalf("RC Item 3: expected sidebar host entry %q to set HasWarn=true, got %+v", he.Name, he)
		}
	}

	// 3. Alerts view must surface warnings for both unavailable and partial remote hosts.
	alerts := m.activeAlerts()
	if len(alerts) < 2 {
		t.Fatalf("RC Item 3: expected alerts for unavailable and partial remote hosts, got %+v", alerts)
	}
	var sawUnavailAlert, sawPartialAlert bool
	for _, a := range alerts {
		if a.Source == "ssh:box-unavail" && strings.Contains(a.Title, "unavailable") {
			sawUnavailAlert = true
		}
		if a.Source == "ssh:box-partial" && strings.Contains(a.Message, "cron") {
			sawPartialAlert = true
		}
	}
	if !sawUnavailAlert || !sawPartialAlert {
		t.Fatalf("RC Item 3: missing remote unavailable/partial alerts in %+v", alerts)
	}

	// 4. Hosts view local summary bar must distinguish local cron (unavailable) from cron (0),
	//    even when the unavailable local scheduler also carries warnings.
	m.app.ProviderStatuses[0].Warnings = []string{"crontab binary absent"}
	m.view.dataGen++
	hostsView := m.View()
	if !strings.Contains(hostsView, "cron (unavailable)") || strings.Contains(hostsView, "cron (0)") {
		t.Fatalf("RC Item 3: expected Hosts view Local summary to show 'cron (unavailable)' even with warnings:\n%s", hostsView)
	}
	m.app.ProviderStatuses[0].Warnings = nil

	// Flip local cron to available-but-empty (0 jobs) -> Hosts view shows "cron (0)".
	m.app.ProviderStatuses[0].Unavailable = false
	m.view.dataGen++
	hostsViewEmpty := m.View()
	if !strings.Contains(hostsViewEmpty, "cron (0)") || strings.Contains(hostsViewEmpty, "cron (unavailable)") {
		t.Fatalf("RC Item 3: expected Hosts view Local summary to show 'cron (0)' when cron is installed and empty:\n%s", hostsViewEmpty)
	}
}

func TestPhase5_3A_TUIAnacronAndAtSidebarSettingsAndHistoryCoverage(t *testing.T) {
	// 1. Unavailable local anacron/at with 0 jobs stay hidden from sidebar schedulerEntries;
	//    active anacron/at appear cleanly.
	app := core.NewAppState(nil, nil)
	app.ProviderStatuses = []core.ProviderStatus{
		{Name: "cron", Count: 1},
		{Name: "anacron", Unavailable: true},
		{Name: "at", Unavailable: true},
	}
	m := NewModel(context.Background(), app)
	entries := m.schedulerEntries()
	for _, e := range entries {
		if e.Name == "anacron" || e.Name == "at" {
			t.Fatalf("unavailable local %q with 0 jobs/errors should stay hidden in TUI sidebar, got %+v", e.Name, entries)
		}
	}

	atJobs, _ := core.ParseAtqOutputWithWarnings("42\tTue Dec 22 09:15:00 2026 a jvm\n", time.UTC)
	anacronJobs, _ := core.ParseAnacrontabWithWarnings("1 5 cron.daily /bin/true\n", "", time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC))
	app.Jobs = append(anacronJobs, atJobs...)
	app.ProviderStatuses = []core.ProviderStatus{
		{Name: "cron", Count: 0},
		{Name: "anacron", Count: 1},
		{Name: "at", Count: 1},
	}
	m = NewModel(context.Background(), app)
	seen := make(map[string]int)
	for _, e := range m.schedulerEntries() {
		seen[e.Name] = e.Count
	}
	if seen["anacron"] != 1 || seen["at"] != 1 {
		t.Fatalf("expected active anacron (1) and at (1) in sidebar schedulerEntries, got %+v", seen)
	}

	// 2. sourceHistoryCovered: anacron covered when in CoveredSources; at always false.
	hist := core.HistorySummary{
		Availability:   core.HistoryAvailable,
		CoveredSources: []string{"cron", "systemd", "anacron"},
	}
	if !sourceHistoryCovered(anacronJobs[0], hist) {
		t.Fatalf("expected anacron job to be history-covered when journald covers anacron")
	}
	if sourceHistoryCovered(atJobs[0], hist) {
		t.Fatalf("expected at job to NEVER be history-covered")
	}

	// 3. settingsSchedSortRank ordering.
	if !(settingsSchedSortRank("cron") < settingsSchedSortRank("systemd") &&
		settingsSchedSortRank("systemd") < settingsSchedSortRank("anacron") &&
		settingsSchedSortRank("anacron") < settingsSchedSortRank("at") &&
		settingsSchedSortRank("at") < settingsSchedSortRank("launchd") &&
		settingsSchedSortRank("launchd") < settingsSchedSortRank(core.OwnJobsSource)) {
		t.Fatalf("unexpected settingsSchedSortRank ordering")
	}
}

func TestPhase5_3B_TUILaunchdSystemDefaultToggleSidebarAndHistoryCoverage(t *testing.T) {
	userJob := core.JobSpec{
		SchemaVersion:     core.CurrentJobSpecSchemaVersion,
		ID:                "user-agent:com.example.user",
		Source:            "launchd",
		Owner:             "user-agent",
		Title:             "com.example.user",
		HistoryNotCovered: true,
		Schedule:          core.NewNoneSchedule(),
	}
	sysJob := core.JobSpec{
		SchemaVersion:     core.CurrentJobSpecSchemaVersion,
		ID:                "system-daemon:com.apple.sysmaint",
		Source:            "launchd",
		Owner:             "system-daemon",
		Title:             "com.apple.sysmaint",
		HistoryNotCovered: true,
		Schedule:          core.NewNoneSchedule(),
	}
	remoteSysJob := core.JobSpec{
		SchemaVersion:     core.CurrentJobSpecSchemaVersion,
		ID:                "launchd:system-agent:com.apple.agent",
		Source:            "ssh:mac-mini",
		Owner:             "launchd/system-agent",
		Title:             "com.apple.agent",
		HistoryNotCovered: true,
		Schedule:          core.NewNoneSchedule(),
	}

	if isSystemDefaultJob(userJob) {
		t.Fatalf("user-agent launchd job must NOT be classified as system default")
	}
	if !isSystemDefaultJob(sysJob) || !isSystemDefaultJob(remoteSysJob) {
		t.Fatalf("/System/Library/* launchd jobs (local and remote ssh:) must be classified as system defaults")
	}

	app := core.NewAppState([]core.JobSpec{userJob, sysJob, remoteSysJob}, nil)
	app.HideSystemDefaults = true
	m := NewModel(context.Background(), app)
	vis := m.visibleJobs()
	if len(vis) != 1 || vis[0].ID != userJob.ID {
		t.Fatalf("HideSystemDefaults must hide /System/Library/* launchd jobs while keeping user-agent, got %+v", vis)
	}

	hist := core.HistorySummary{Availability: core.HistoryAvailable, CoveredSources: []string{"cron", "systemd", "anacron"}}
	if sourceHistoryCovered(userJob, hist) {
		t.Fatalf("launchd jobs must NEVER report sourceHistoryCovered=true")
	}
}
