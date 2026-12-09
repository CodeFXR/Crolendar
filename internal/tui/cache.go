package tui

import (
	"sync"
	"time"

	"github.com/CodeFXR/Crolendar/internal/core"
)

type renderFilterKey struct {
	dataGen            uint64
	jobsLen            int
	sourceFilter       string
	hostFilter         string
	namespaceFilter    string
	hideSystemDefaults bool
}

type dayIndexKey struct {
	filter  renderFilterKey
	year    int
	month   time.Month
	day     int
	numDays int
	loc     *time.Location
}

type weekSlotKey struct {
	filter renderFilterKey
	year   int
	month  time.Month
	day    int
	loc    *time.Location
}

type daySlotKey struct {
	filter renderFilterKey
	year   int
	month  time.Month
	day    int
	loc    *time.Location
}

// tuiRenderCache holds bounded, single-slot-per-view schedule index caches
// shared across value copies of Model so repeated View() calls, cursor moves
// within the same calendar window, and rapid view switches reuse computed grids.
type tuiRenderCache struct {
	mu sync.Mutex

	visibleValid bool
	visibleKey   renderFilterKey
	visibleJobs  []core.JobSpec

	agendaValid    bool
	agendaKey      dayIndexKey
	agendaGrid     [][]core.JobSpec
	agendaFailures []int

	monthValid    bool
	monthKey      dayIndexKey
	monthGrid     [][]core.JobSpec
	monthFailures []int

	weekValid bool
	weekKey   weekSlotKey
	weekSlots [7][24]core.HourSlotSummary

	dayValid bool
	dayKey   daySlotKey
	daySlots [24]core.HourSlotSummary
}

func (m Model) filterCacheKey() renderFilterKey {
	return renderFilterKey{
		dataGen:            m.view.dataGen,
		jobsLen:            len(m.app.Jobs),
		sourceFilter:       m.view.sourceFilter,
		hostFilter:         m.view.hostFilter,
		namespaceFilter:    m.view.namespaceFilter,
		hideSystemDefaults: m.view.hideSystemDefaults,
	}
}

func normalizeCacheLoc(loc *time.Location) *time.Location {
	if loc == nil {
		return time.Local
	}
	return loc
}

func (m Model) cachedAgendaIndex(startDate time.Time, numDays int) ([][]core.JobSpec, []int) {
	if m.view.cache == nil {
		visible := m.visibleJobs()
		return core.IndexDayJobs(visible, startDate, numDays), core.IndexDayFailures(visible, startDate, numDays)
	}
	key := dayIndexKey{
		filter:  m.filterCacheKey(),
		year:    startDate.Year(),
		month:   startDate.Month(),
		day:     startDate.Day(),
		numDays: numDays,
		loc:     normalizeCacheLoc(startDate.Location()),
	}
	c := m.view.cache
	c.mu.Lock()
	if c.agendaValid && c.agendaKey == key {
		grid, failures := c.agendaGrid, c.agendaFailures
		c.mu.Unlock()
		return grid, failures
	}
	c.mu.Unlock()

	visible := m.visibleJobs()
	grid := core.IndexDayJobs(visible, startDate, numDays)
	failures := core.IndexDayFailures(visible, startDate, numDays)

	c.mu.Lock()
	c.agendaKey = key
	c.agendaGrid = grid
	c.agendaFailures = failures
	c.agendaValid = true
	c.mu.Unlock()
	return grid, failures
}

func (m Model) cachedMonthIndex(firstDay time.Time, numDays int) ([][]core.JobSpec, []int) {
	if m.view.cache == nil {
		visible := m.visibleJobs()
		return core.IndexDayJobs(visible, firstDay, numDays), core.IndexDayFailures(visible, firstDay, numDays)
	}
	key := dayIndexKey{
		filter:  m.filterCacheKey(),
		year:    firstDay.Year(),
		month:   firstDay.Month(),
		day:     firstDay.Day(),
		numDays: numDays,
		loc:     normalizeCacheLoc(firstDay.Location()),
	}
	c := m.view.cache
	c.mu.Lock()
	if c.monthValid && c.monthKey == key {
		grid, failures := c.monthGrid, c.monthFailures
		c.mu.Unlock()
		return grid, failures
	}
	c.mu.Unlock()

	visible := m.visibleJobs()
	grid := core.IndexDayJobs(visible, firstDay, numDays)
	failures := core.IndexDayFailures(visible, firstDay, numDays)

	c.mu.Lock()
	c.monthKey = key
	c.monthGrid = grid
	c.monthFailures = failures
	c.monthValid = true
	c.mu.Unlock()
	return grid, failures
}

func (m Model) cachedWeekSlots(startOfWeek time.Time) [7][24]core.HourSlotSummary {
	if m.view.cache == nil {
		return core.IndexWeekHourSlots(m.visibleJobs(), startOfWeek)
	}
	key := weekSlotKey{
		filter: m.filterCacheKey(),
		year:   startOfWeek.Year(),
		month:  startOfWeek.Month(),
		day:    startOfWeek.Day(),
		loc:    normalizeCacheLoc(startOfWeek.Location()),
	}
	c := m.view.cache
	c.mu.Lock()
	if c.weekValid && c.weekKey == key {
		slots := c.weekSlots
		c.mu.Unlock()
		return slots
	}
	c.mu.Unlock()

	slots := core.IndexWeekHourSlots(m.visibleJobs(), startOfWeek)

	c.mu.Lock()
	c.weekKey = key
	c.weekSlots = slots
	c.weekValid = true
	c.mu.Unlock()
	return slots
}

func (m Model) cachedDaySlots(day time.Time) [24]core.HourSlotSummary {
	if m.view.cache == nil {
		return core.IndexDayHourSlots(m.visibleJobs(), day)
	}
	key := daySlotKey{
		filter: m.filterCacheKey(),
		year:   day.Year(),
		month:  day.Month(),
		day:    day.Day(),
		loc:    normalizeCacheLoc(day.Location()),
	}
	c := m.view.cache
	c.mu.Lock()
	if c.dayValid && c.dayKey == key {
		slots := c.daySlots
		c.mu.Unlock()
		return slots
	}
	c.mu.Unlock()

	slots := core.IndexDayHourSlots(m.visibleJobs(), day)

	c.mu.Lock()
	c.dayKey = key
	c.daySlots = slots
	c.dayValid = true
	c.mu.Unlock()
	return slots
}
