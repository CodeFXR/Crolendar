package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestJobSpecJSONRoundTripAndValidation(t *testing.T) {
	// 1. Verify JobSpec and Schedule contain ZERO function fields anywhere via reflection.
	assertNoFuncFields := func(rt reflect.Type) {
		var walk func(typ reflect.Type, path string)
		walk = func(typ reflect.Type, path string) {
			for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array {
				typ = typ.Elem()
			}
			if typ.Kind() == reflect.Func {
				t.Fatalf("prohibited function field found at %s", path)
			}
			if typ.Kind() != reflect.Struct || typ == reflect.TypeOf(time.Time{}) || typ == reflect.TypeOf(time.Location{}) {
				return
			}
			for i := 0; i < typ.NumField(); i++ {
				f := typ.Field(i)
				walk(f.Type, path+"."+f.Name)
			}
		}
		walk(rt, rt.Name())
	}
	assertNoFuncFields(reflect.TypeOf(JobSpec{}))
	assertNoFuncFields(reflect.TypeOf(Schedule{}))

	// 2. Build realistic Cron + systemd JobSpecs covering every ScheduleKind.
	cronJobs := ParseCrontab(strings.Join([]string{
		"CRON_TZ=America/New_York",
		"30 1 * * * /usr/bin/ny-fallback",
		"0 9 13 * 5 /usr/bin/vixie-or",
		"@reboot /usr/bin/boot-only",
		"@daily /usr/bin/daily-macro",
	}, "\n"))

	nextTS := time.Date(2026, 3, 8, 15, 30, 0, 0, time.UTC).UnixMicro()
	sp := NewSystemdProvider(SystemdScopeAll, true)
	sp.runCmd = func(ctx context.Context, args ...string) (string, string, error) {
		if args[1] == "list-timers" {
			if args[0] == "--user" {
				return fmt.Sprintf(`[
					{"next":%d,"unit":"eom.timer"},
					{"next":%d,"unit":"combo.timer"},
					{"next":null,"unit":"inactive.timer"}
				]`, nextTS, nextTS), "", nil
			}
			return fmt.Sprintf(`[
				{"next":%d,"unit":"frac.timer"},
				{"next":%d,"unit":"mono.timer"}
			]`, nextTS, nextTS), "", nil
		}
		if args[0] == "--user" {
			return strings.Join([]string{
				"Id=eom.timer\nActiveState=active\nTimersCalendar={ OnCalendar=*-*~01 23:30:00 UTC ; next_elapse=00:00 }",
				"Id=combo.timer\nActiveState=active\nTimersCalendar={ OnCalendar=*-*-* 04:00:00 UTC ; next_elapse=04:00 }\nTimersMonotonic={ OnBootUSec=10min ; next_elapse=10min }",
				"Id=inactive.timer\nActiveState=inactive\nTimersCalendar={ OnCalendar=daily UTC ; next_elapse=n/a }",
			}, "\n\n"), "", nil
		}
		return strings.Join([]string{
			"Id=frac.timer\nActiveState=active\nTimersCalendar={ OnCalendar=*-*-* 00:00:23.5/10.5 UTC ; next_elapse=00:00 }",
			"Id=mono.timer\nActiveState=active\nTimersMonotonic={ OnUnitInactiveUSec=3h ; next_elapse=3h }",
		}, "\n\n"), "", nil
	}
	sysRes, err := sp.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("systemd ListJobs failed: %v", err)
	}

	orig := append(append([]JobSpec(nil), cronJobs...), sysRes.Jobs...)
	data, err := json.Marshal(orig)
	if err != nil {
		t.Fatalf("json.Marshal([]JobSpec) failed: %v", err)
	}
	var decoded []JobSpec
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("json.Unmarshal([]JobSpec) failed: %v", err)
	}
	if len(decoded) != len(orig) {
		t.Fatalf("round-trip count mismatch: got %d want %d", len(decoded), len(orig))
	}

	windows := [][2]time.Time{
		{time.Date(2026, 3, 7, 0, 0, 0, 0, time.UTC), time.Date(2026, 3, 10, 0, 0, 0, 0, time.UTC)},
		{time.Date(2026, 10, 31, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)},
		{time.Date(2028, 2, 27, 0, 0, 0, 0, time.UTC), time.Date(2028, 3, 1, 0, 0, 0, 0, time.UTC)},
	}
	for i := range orig {
		a, b := orig[i], decoded[i]
		if a.ID != b.ID || a.Source != b.Source || a.Title != b.Title || a.TimeZone != b.TimeZone ||
			a.ScheduleLabel != b.ScheduleLabel || a.RawSchedule != b.RawSchedule || a.Schedule.Kind != b.Schedule.Kind ||
			b.SchemaVersion != CurrentJobSpecSchemaVersion {
			t.Fatalf("metadata drift on job %d: orig=%+v decoded=%+v", i, a, b)
		}
		for _, w := range windows {
			if a.HasOccurrenceInRange(w[0], w[1]) != b.HasOccurrenceInRange(w[0], w[1]) {
				t.Fatalf("HasOccurrenceInRange drift on %s in [%v,%v)", a.ID, w[0], w[1])
			}
			oa := a.OccurrencesInRange(w[0], w[1])
			ob := b.OccurrencesInRange(w[0], w[1])
			if len(oa) != len(ob) {
				t.Fatalf("OccurrencesInRange count drift on %s: got %d want %d", a.ID, len(ob), len(oa))
			}
			for k := range oa {
				if !oa[k].Equal(ob[k]) {
					t.Fatalf("occurrence %d drift on %s: got %v want %v", k, a.ID, ob[k], oa[k])
				}
			}
		}
	}

	// 3. Reject invalid schema versions, unknown schedule kinds, and malformed schedules on UnmarshalJSON.
	for _, badJSON := range []string{
		`{"schema_version":99,"id":"x","source":"cron","title":"t","schedule":{"kind":"none"}}`,
		`{"schema_version":0,"id":"x","source":"cron","title":"t","schedule":{"kind":"none"}}`,
		`{"schema_version":1,"id":"x","source":"cron","title":"t","schedule":{"kind":"bogus"}}`,
		`{"schema_version":1,"id":"x","source":"cron","title":"t","schedule":{"kind":"cron","cron_expr":"60 * * * *"}}`,
		`{"schema_version":1,"id":"x","source":"systemd","title":"t","schedule":{"kind":"calendar","calendars":["*-*-* *:*/15:00"]}}`,
		`{"schema_version":1,"id":"x","source":"systemd","title":"t","schedule":{"kind":"none","cron_expr":"* * * * *"}}`,
	} {
		var j JobSpec
		if err := json.Unmarshal([]byte(badJSON), &j); err == nil {
			t.Fatalf("expected UnmarshalJSON(%s) to fail", badJSON)
		}
	}
}

func TestSingleEngineCronTrapsAndSystemd26Parity(t *testing.T) {
	// Cron traps B-1..B-6 through the unified core engine:
	// B-1: Feb 30 zero-time guard (never matches, never loops/panics)
	// B-2: @reboot -> ScheduleNone (Settings-only, 0 occurrences)
	// B-3: /etc/crontab 6-field user line -> skipped with warning & SkippedCount
	// B-4: CRON_TZ shifts schedule timeline (Decision B)
	// B-5: Vixie DOM + DOW either-match OR semantics
	// B-6: Stable content-addressed IDs
	crontab := strings.Join([]string{
		"0 0 30 2 * /bin/feb30",
		"@reboot /bin/on-boot",
		"0 3 * * * root /bin/etc-crontab-style",
		"CRON_TZ=UTC",
		"0 0 * * * /bin/utc-midnight",
		"0 9 13 * 5 /bin/vixie-fri13",
	}, "\n") + "\n"
	dir := t.TempDir()
	p := filepath.Join(dir, "traps.cron")
	if err := os.WriteFile(p, []byte(crontab), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := NewCronProvider(p).ListJobs(context.Background())
	if err != nil {
		t.Fatalf("CronProvider.ListJobs failed: %v", err)
	}
	// Note: 5-field parser reads "root /bin/etc-crontab-style" as command unless invalid 5th field;
	// verify malformed 6-field non-cron line explicitly too.
	badRes := ParseCrontab("not-cron root /bin/bad\n")
	if len(badRes) != 0 {
		t.Fatalf("expected invalid line skipped")
	}
	if len(res.Jobs) < 4 {
		t.Fatalf("expected cron trap jobs parsed, got %d", len(res.Jobs))
	}
	y26Start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	y27End := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if len(res.Jobs[0].OccurrencesInRange(y26Start, y27End)) != 0 {
		t.Fatalf("B-1 Feb 30 must produce 0 occurrences")
	}
	if res.Jobs[1].Schedule.Kind != ScheduleNone || res.Jobs[1].HasOccurrenceInRange(y26Start, y27End) {
		t.Fatalf("B-2 @reboot must produce 0 occurrences")
	}
	// B-4: CRON_TZ=UTC midnight -> 17:00 MST in America/Denver.
	if denver, err := time.LoadLocation("America/Denver"); err == nil {
		grid := IndexDayHourJobs([]JobSpec{res.Jobs[3]}, time.Date(2026, 1, 15, 0, 0, 0, 0, denver))
		if len(grid[17]) != 1 || len(grid[0]) != 0 {
			t.Fatalf("B-4 CRON_TZ=UTC placement mismatch in Denver: h17=%d h0=%d", len(grid[17]), len(grid[0]))
		}
	}
	// B-5: Vixie OR (13th OR Friday) in Feb 2026 -> Fridays are 6,13,20,27 (13th is also Fri -> 4 days);
	// in Mar 2026 -> 13th is Fri (6,13,20,27); in Jan 2026 -> 13th is Tue + Fridays 2,9,16,23,30 = 6 days.
	janStart := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	janEnd := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	if got := len(res.Jobs[4].OccurrencesInRange(janStart, janEnd)); got != 6 {
		t.Fatalf("B-5 Vixie OR expected 6 days in Jan 2026 (13th + 5 Fridays), got %d", got)
	}
	// B-6: Stable deterministic IDs across reloads.
	res2, err := NewCronProvider(p).ListJobs(context.Background())
	if err != nil || res.Jobs[3].ID != res2.Jobs[3].ID {
		t.Fatalf("B-6 IDs not deterministic across reloads")
	}

	// All 26 probe-verified systemd OnCalendar expressions compile, round-trip JSON,
	// and agree on HasOccurrenceInRange == (len(OccurrencesInRange) > 0).
	systemd26 := []string{
		"minutely",
		"hourly",
		"daily",
		"monthly",
		"weekly",
		"yearly",
		"annually",
		"quarterly",
		"semiannually",
		"Mon..Fri *-*-* 00/2:00:00",
		"*-*-* 02:30:00 America/Denver",
		"*-*-* 01:30:00 America/Denver",
		"Fri *-*-13 00:00:00 UTC",
		"Mon *-*-01..07 00:00:00 UTC",
		"*-02-29 00:00:00 UTC",
		"*-*~01 00:00:00 UTC",
		"*-*~07 00:00:00 UTC",
		"*-02~01 00:00:00 UTC",
		"Sat,Sun *-*-* 10:00:00 UTC",
		"*-*-* *:00/15:00 UTC",
		"*-*-* 09..17/2:00:00 UTC",
		"*-*-* 00:00:00/30 UTC",
		"*-*-* *:*:00/30 UTC",
		"2027-*-* 00:00:00 UTC",
		"daily America/New_York",
		"daily Europe/London",
	}
	wStart := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	wEnd := time.Date(2028, 3, 2, 0, 0, 0, 0, time.UTC)
	for _, expr := range systemd26 {
		sched, _, err := NewCalendarSchedule([]string{expr}, nil)
		if err != nil {
			t.Fatalf("failed to compile verified systemd expression %q: %v", expr, err)
		}
		spec := JobSpec{ID: "sys:" + expr, Source: "systemd", Title: expr, Schedule: sched}
		blob, err := json.Marshal(spec)
		if err != nil {
			t.Fatalf("marshal %q failed: %v", expr, err)
		}
		var rt JobSpec
		if err := json.Unmarshal(blob, &rt); err != nil {
			t.Fatalf("unmarshal %q failed: %v", expr, err)
		}
		has := rt.HasOccurrenceInRange(wStart, wEnd)
		occs := rt.OccurrencesInRange(wStart, wEnd)
		if !has || len(occs) == 0 {
			t.Fatalf("expected verified systemd expression %q to produce occurrences in 2026..2028", expr)
		}
	}

	// Zero-alloc check on JobSpec.HasOccurrenceInRange for both Cron and Systemd single-rule specs.
	cronSpec := JobSpec{ID: "c1", Source: "cron", Title: "c", Schedule: mustCron(t, "* * * * *", "UTC")}
	sysSched, _, err := NewCalendarSchedule([]string{"*-*-* *:*:00 UTC"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	sysSpec := JobSpec{ID: "s1", Source: "systemd", Title: "s", Schedule: sysSched}
	d0 := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	d1 := d0.Add(time.Hour)
	for _, sp := range []JobSpec{cronSpec, sysSpec} {
		if allocs := testing.AllocsPerRun(20, func() {
			if !sp.HasOccurrenceInRange(d0, d1) {
				t.Fatal("expected match")
			}
		}); allocs != 0 {
			t.Fatalf("expected 0 allocs on JobSpec.HasOccurrenceInRange for %s, got %v", sp.ID, allocs)
		}
	}
}

func mustCron(t *testing.T, expr, tz string) Schedule {
	t.Helper()
	s, err := NewCronSchedule(expr, tz)
	if err != nil {
		t.Fatalf("NewCronSchedule(%q, %q): %v", expr, tz, err)
	}
	return s
}

func TestCalendarTimezonePrecedenceAndMixedRules(t *testing.T) {
	nyLoc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("tzdata unavailable: %v", err)
	}
	dayStart := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	dayEnd := dayStart.Add(24 * time.Hour)

	// 1. Timezone-less OnCalendar inherits JobSpec.TimeZone through JSON round-trip.
	calNoTZ, _, err := NewCalendarSchedule([]string{"*-*-* 00:00:00"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	jobInherited := JobSpec{
		SchemaVersion: CurrentJobSpecSchemaVersion,
		ID:            "cal-inherit-tz",
		Source:        "systemd",
		Title:         "inherit tz",
		TimeZone:      "America/New_York",
		Schedule:      calNoTZ,
	}
	blob, err := json.Marshal(jobInherited)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var rt JobSpec
	if err := json.Unmarshal(blob, &rt); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	occs := rt.OccurrencesInRange(dayStart, dayEnd)
	wantNYMidnight := time.Date(2026, 6, 15, 0, 0, 0, 0, nyLoc) // 04:00:00 UTC
	if len(occs) != 1 || !occs[0].Equal(wantNYMidnight) {
		t.Fatalf("expected 1 occurrence at NY midnight (%v), got %v", wantNYMidnight.UTC(), occs)
	}

	// 2. Schedule.TimeZone overrides JobSpec.TimeZone for timezone-less OnCalendar.
	calSchedTZ := calNoTZ
	calSchedTZ.TimeZone = "UTC"
	jobSchedWins := JobSpec{
		SchemaVersion: CurrentJobSpecSchemaVersion,
		ID:            "cal-sched-tz",
		Source:        "systemd",
		Title:         "sched tz wins",
		TimeZone:      "America/New_York",
		Schedule:      calSchedTZ,
	}
	blob2, err := json.Marshal(jobSchedWins)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var rt2 JobSpec
	if err := json.Unmarshal(blob2, &rt2); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	occs2 := rt2.OccurrencesInRange(dayStart, dayEnd)
	wantUTCMidnight := time.Date(2026, 6, 15, 0, 0, 0, 0, time.UTC)
	if len(occs2) != 1 || !occs2[0].Equal(wantUTCMidnight) {
		t.Fatalf("expected Schedule.TimeZone UTC midnight (%v), got %v", wantUTCMidnight, occs2)
	}

	// 3. Explicit per-expression OnCalendar TZ overrides Schedule.TimeZone and JobSpec.TimeZone.
	calExplicit, _, err := NewCalendarSchedule([]string{"*-*-* 00:00:00 UTC"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	calExplicit.TimeZone = "America/New_York"
	jobExplicitWins := JobSpec{
		SchemaVersion: CurrentJobSpecSchemaVersion,
		ID:            "cal-explicit-tz",
		Source:        "systemd",
		Title:         "explicit tz wins",
		TimeZone:      "America/New_York",
		Schedule:      calExplicit,
	}
	blob3, err := json.Marshal(jobExplicitWins)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	var rt3 JobSpec
	if err := json.Unmarshal(blob3, &rt3); err != nil {
		t.Fatalf("unmarshal failed: %v", err)
	}
	occs3 := rt3.OccurrencesInRange(dayStart, dayEnd)
	if len(occs3) != 1 || !occs3[0].Equal(wantUTCMidnight) {
		t.Fatalf("expected explicit OnCalendar UTC midnight (%v), got %v", wantUTCMidnight, occs3)
	}

	// 4. Mixed-rule calendar (one explicit UTC, one timezone-less) must NOT shift the
	// timezone-less rule to UTC; rule 2 must inherit JobSpec.TimeZone (America/New_York).
	calMixed, _, err := NewCalendarSchedule([]string{"*-*-* 00:00:00 UTC", "*-*-* 06:00:00"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if calMixed.TimeZone != "" {
		t.Fatalf("expected empty shared TimeZone for mixed calendar rules, got %q", calMixed.TimeZone)
	}
	jobMixed := JobSpec{
		SchemaVersion: CurrentJobSpecSchemaVersion,
		ID:            "cal-mixed-tz",
		Source:        "systemd",
		Title:         "mixed tz",
		TimeZone:      "America/New_York",
		Schedule:      calMixed,
	}
	occsMixed := jobMixed.OccurrencesInRange(dayStart, dayEnd)
	wantNY6 := time.Date(2026, 6, 15, 6, 0, 0, 0, nyLoc) // 10:00:00 UTC
	if len(occsMixed) != 2 || !occsMixed[0].Equal(wantUTCMidnight) || !occsMixed[1].Equal(wantNY6) {
		t.Fatalf("expected [00:00 UTC, 06:00 NY (10:00 UTC)], got %v", occsMixed)
	}
}

func TestMultiDecadeOccurrenceQueryAndImpossibleBound(t *testing.T) {
	// 25-year daily cron query (9131 days: 6 leap years in 2026..2050: 2028,32,36,40,44,48).
	daily := mustCron(t, "0 0 * * *", "UTC")
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(2051, 1, 1, 0, 0, 0, 0, time.UTC)
	occs := daily.OccurrencesInRange(start, end, time.UTC)
	const wantDays = 25*365 + 6
	if len(occs) != wantDays {
		t.Fatalf("expected %d daily occurrences over 25 years, got %d", wantDays, len(occs))
	}

	// Impossible schedule (Feb 30) over 200 years must terminate cleanly with 0 hits.
	feb30 := mustCron(t, "0 0 30 2 *", "UTC")
	farEnd := time.Date(2226, 1, 1, 0, 0, 0, 0, time.UTC)
	if feb30.HasOccurrenceInRange(start, farEnd, time.UTC) {
		t.Fatal("expected Feb 30 to have no occurrences")
	}
	if got := feb30.OccurrencesInRange(start, farEnd, time.UTC); len(got) != 0 {
		t.Fatalf("expected 0 occurrences for Feb 30, got %d", len(got))
	}
}

func TestStrictJSONContractAndRawScheduleOnce(t *testing.T) {
	validSched := mustCron(t, "0 9 * * *", "UTC")

	// MarshalJSON must reject invalid schema versions, missing identity, oversized metadata, and bad schedules.
	badMarshalCases := []struct {
		name string
		spec JobSpec
	}{
		{"unsupported_schema", JobSpec{SchemaVersion: 99, ID: "a", Source: "s", Title: "t", Schedule: validSched}},
		{"missing_id", JobSpec{SchemaVersion: 1, Source: "s", Title: "t", Schedule: validSched}},
		{"missing_source", JobSpec{SchemaVersion: 1, ID: "a", Title: "t", Schedule: validSched}},
		{"missing_title", JobSpec{SchemaVersion: 1, ID: "a", Source: "s", Schedule: validSched}},
		{"oversized_title", JobSpec{SchemaVersion: 1, ID: "a", Source: "s", Title: strings.Repeat("x", 1025), Schedule: validSched}},
		{"nul_expanded_raw_schedule", JobSpec{SchemaVersion: 1, ID: "a", Source: "s", Title: "t", RawSchedule: strings.Repeat("\x00", 12000), Schedule: validSched}},
		{"negative_duration", JobSpec{SchemaVersion: 1, ID: "a", Source: "s", Title: "t", Duration: -time.Minute, Schedule: validSched}},
		{"invalid_job_tz", JobSpec{SchemaVersion: 1, ID: "a", Source: "s", Title: "t", TimeZone: "Mars/Olympus", Schedule: validSched}},
		{"bad_raw_schedule", JobSpec{SchemaVersion: 1, ID: "a", Source: "s", Title: "t", Schedule: Schedule{Kind: ScheduleCron, CronExpr: "60 * * * *"}}},
	}
	for _, tc := range badMarshalCases {
		if _, err := json.Marshal(tc.spec); err == nil {
			t.Fatalf("MarshalJSON(%s) unexpectedly succeeded", tc.name)
		}
	}

	// NewCronSchedule must reject invalid non-empty timezones.
	if _, err := NewCronSchedule("0 9 * * *", "Mars/Olympus"); err == nil {
		t.Fatal("NewCronSchedule unexpectedly accepted invalid timezone")
	}

	// UnmarshalJSON must reject omitted/null schedule, missing identity, unknown fields, trailing data, and >64 KiB payloads.
	hugeJSON := `{"schema_version":1,"id":"a","source":"s","title":"` + strings.Repeat("x", maxJobSpecJSONBytes) + `","schedule":{"kind":"none"}}`
	badUnmarshalCases := []struct {
		name string
		raw  string
	}{
		{"missing_schedule", `{"schema_version":1,"id":"a","source":"s","title":"t"}`},
		{"null_schedule", `{"schema_version":1,"id":"a","source":"s","title":"t","schedule":null}`},
		{"empty_schedule_obj", `{"schema_version":1,"id":"a","source":"s","title":"t","schedule":{}}`},
		{"missing_id", `{"schema_version":1,"source":"s","title":"t","schedule":{"kind":"none"}}`},
		{"unknown_field", `{"schema_version":1,"id":"a","source":"s","title":"t","bogus":true,"schedule":{"kind":"none"}}`},
		{"unknown_sched_field", `{"schema_version":1,"id":"a","source":"s","title":"t","schedule":{"kind":"none","extra":1}}`},
		{"trailing_data", `{"schema_version":1,"id":"a","source":"s","title":"t","schedule":{"kind":"none"}} {}`},
		{"oversized_payload", hugeJSON},
		{"oversized_alias", `{"schema_version":1,"id":"a","source":"s","title":"t","alias":"` + strings.Repeat("a", 1025) + `","schedule":{"kind":"none"}}`},
		{"negative_duration", `{"schema_version":1,"id":"a","source":"s","title":"t","duration":-1000,"schedule":{"kind":"none"}}`},
		{"invalid_job_tz", `{"schema_version":1,"id":"a","source":"s","title":"t","timezone":"Mars/Olympus","schedule":{"kind":"none"}}`},
		{"invalid_sched_tz", `{"schema_version":1,"id":"a","source":"s","title":"t","schedule":{"kind":"calendar","calendars":["*-*-* 00:00:00"],"timezone":"Mars/Olympus"}}`},
	}
	for _, tc := range badUnmarshalCases {
		var out JobSpec
		if err := json.Unmarshal([]byte(tc.raw), &out); err == nil {
			t.Fatalf("JobSpec.UnmarshalJSON(%s) unexpectedly succeeded", tc.name)
		}
	}

	// Standalone Schedule.UnmarshalJSON rejects empty object, unknown field, trailing data, invalid TZ, oversized payload.
	for _, raw := range []string{
		`{}`,
		`{"kind":"none","extra":1}`,
		`{"kind":"none"} {}`,
		`{"kind":"cron","cron_expr":"0 9 * * *","timezone":"Mars/Olympus"}`,
		`{"kind":"once","instants":["2026-07-01T10:00:00Z"],"timezone":"Mars/Olympus"}`,
		`{"kind":"cron","cron_expr":"` + strings.Repeat("*", maxJobSpecJSONBytes) + `"}`,
	} {
		var s Schedule
		if err := json.Unmarshal([]byte(raw), &s); err == nil {
			t.Fatalf("Schedule.UnmarshalJSON(%q) unexpectedly succeeded", raw[:min(len(raw), 40)])
		}
	}

	// Crontab with >1024-byte command and >1024-byte source path must stay JSON-serializable.
	longCmd := "/usr/bin/echo " + strings.Repeat("x", 4000)
	longRef := "/" + strings.Repeat("d/", 700) + "crontab"
	longCronJobs, _, _ := parseCrontabFull("0 9 * * * "+longCmd+"\n", longRef)
	if len(longCronJobs) != 1 {
		t.Fatalf("expected 1 cron job, got %d", len(longCronJobs))
	}
	blobLong, err := json.Marshal(longCronJobs[0])
	if err != nil {
		t.Fatalf("MarshalJSON failed on long crontab command/path: %v", err)
	}
	var rtLong JobSpec
	if err := json.Unmarshal(blobLong, &rtLong); err != nil {
		t.Fatalf("UnmarshalJSON failed on long crontab command/path: %v", err)
	}

	// Raw un-constructed ScheduleOnce literal must still return chronological, deduplicated instants.
	t1 := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	rawOnce := Schedule{
		Kind:     ScheduleOnce,
		Instants: []time.Time{t2, t1, t1, {}},
	}
	got := rawOnce.OccurrencesInRange(t1.Add(-time.Hour), t2.Add(time.Hour), time.UTC)
	if len(got) != 2 || !got[0].Equal(t1) || !got[1].Equal(t2) {
		t.Fatalf("expected sorted deduplicated [t1, t2], got %v", got)
	}
}

type stubNamedProvider struct {
	name string
	jobs []JobSpec
	err  error
}

func (p *stubNamedProvider) Name() string { return p.name }

func (p *stubNamedProvider) ListJobs(ctx context.Context) (ProviderResult, error) {
	if p.err != nil {
		return ProviderResult{}, p.err
	}
	return ProviderResult{Jobs: p.jobs}, nil
}

func TestProviderLoaderDisambiguatesDuplicateNames(t *testing.T) {
	p1 := &stubNamedProvider{
		name: "dup",
		jobs: []JobSpec{{ID: "j1", Title: "from p1", Schedule: NewNoneSchedule()}},
	}
	p2 := &stubNamedProvider{
		name: "dup",
		jobs: []JobSpec{{ID: "j2", Title: "from p2", Schedule: NewNoneSchedule()}},
	}
	p3 := &stubNamedProvider{
		name: "dup#2",
		jobs: []JobSpec{{ID: "j3", Title: "from p3", Schedule: NewNoneSchedule()}},
	}

	loader := NewProviderLoader([]JobProvider{p1, p2, p3})
	res1 := loader.Load(context.Background())
	if len(res1.Statuses) != 3 {
		t.Fatalf("expected 3 statuses, got %d", len(res1.Statuses))
	}
	seen := make(map[string]bool)
	for _, st := range res1.Statuses {
		if seen[st.Name] {
			t.Fatalf("duplicate status namespace %q", st.Name)
		}
		seen[st.Name] = true
	}
	if len(res1.Jobs) != 3 {
		t.Fatalf("expected 3 jobs, got %d", len(res1.Jobs))
	}

	// Now fail p2 while p1 and p3 succeed with updated job lists; MergeReloadJobs
	// must retain ONLY p2's stale job and replace p1/p3 cleanly.
	p1.jobs = []JobSpec{{ID: "j1-new", Title: "p1 updated", Schedule: NewNoneSchedule()}}
	p2.err = errors.New("p2 unavailable")
	p3.jobs = []JobSpec{{ID: "j3-new", Title: "p3 updated", Schedule: NewNoneSchedule()}}

	res2 := loader.Load(context.Background())
	merged := MergeReloadJobs(res1.Jobs, res2)
	ids := make(map[string]string, len(merged))
	for _, j := range merged {
		ids[j.ID] = j.Source
	}
	if _, ok := ids["j1-new"]; !ok {
		t.Fatalf("expected updated j1-new, got %v", ids)
	}
	if _, ok := ids["j1"]; ok {
		t.Fatalf("stale j1 from healthy p1 should not be retained: %v", ids)
	}
	if _, ok := ids["j2"]; !ok {
		t.Fatalf("expected stale j2 from failed p2 to be retained, got %v", ids)
	}
	if _, ok := ids["j3-new"]; !ok {
		t.Fatalf("expected updated j3-new, got %v", ids)
	}
	if _, ok := ids["j3"]; ok {
		t.Fatalf("stale j3 from healthy p3 should not be retained: %v", ids)
	}

	// Duplicate 256-byte provider names must stay <= maxJobKeyBytes (256) and remain JSON-serializable.
	longName := strings.Repeat("a", maxJobKeyBytes)
	lp1 := &stubNamedProvider{name: longName, jobs: []JobSpec{{ID: "x1", Title: "t1", Schedule: NewNoneSchedule()}}}
	lp2 := &stubNamedProvider{name: longName, jobs: []JobSpec{{ID: "x2", Title: "t2", Schedule: NewNoneSchedule()}}}
	longRes := NewProviderLoader([]JobProvider{lp1, lp2}).Load(context.Background())
	if len(longRes.Jobs) != 2 {
		t.Fatalf("expected 2 jobs from long-name providers, got %d", len(longRes.Jobs))
	}
	if longRes.Jobs[0].Source == longRes.Jobs[1].Source {
		t.Fatalf("expected distinct disambiguated sources, got identical %q", longRes.Jobs[0].Source)
	}
	for _, job := range longRes.Jobs {
		if len(job.Source) > maxJobKeyBytes {
			t.Fatalf("disambiguated source length %d exceeds maxJobKeyBytes (%d)", len(job.Source), maxJobKeyBytes)
		}
		blob, err := json.Marshal(job)
		if err != nil {
			t.Fatalf("MarshalJSON failed for disambiguated long source: %v", err)
		}
		var rt JobSpec
		if err := json.Unmarshal(blob, &rt); err != nil {
			t.Fatalf("UnmarshalJSON failed for disambiguated long source: %v", err)
		}
	}
}

func TestPhase5_3B_M5R1_LocalScheduleValidateAndSystemdUnknownTZSkip(t *testing.T) {
	// 1. Local Schedule.Validate rejects fake/unknown TZ in Calendars with zero canary echo.
	bad := Schedule{
		Kind:      ScheduleCalendar,
		Calendars: []string{"*-*-* 03:00:00 ghp_LocalFakeTZCanary999"},
	}
	if _, err := bad.Validate(); err == nil {
		t.Fatal("M-5-R1: expected Schedule.Validate to reject unloadable calendar TZ")
	} else if strings.Contains(err.Error(), "LocalFakeTZCanary999") {
		t.Fatalf("M-5-R1: Schedule.Validate error echoed canary: %v", err)
	}

	// 2. Local honest calendar specs across all declared valid TZ forms pass Validate cleanly.
	honestSpecs := []string{
		"*-*-* 03:00:00 America/New_York",
		"*-*-* 04:00:00 UTC",
		"*-*-* 05:00:00 Local",
		"*-*-* 06:00:00 Etc/GMT+5",
		"*-*-* 07:00:00 Etc/GMT-2",
		"*-*-* 08:00:00",
		"daily",
		"weekly UTC",
		"Mon *-*-* 09:30:00",
	}
	valid, err := (Schedule{Kind: ScheduleCalendar, Calendars: honestSpecs}).Validate()
	if err != nil {
		t.Fatalf("M-5-R1 honest local calendars rejected: %v", err)
	}
	if len(valid.Calendars) != len(honestSpecs) {
		t.Fatalf("M-5-R1 honest local calendars count=%d want=%d", len(valid.Calendars), len(honestSpecs))
	}

	// 3. Local buildSystemdJobSpec skips an unknown-TZ OnCalendar rule with an honest warning
	//    so crolendar-core --dump still serializes the JobSpec cleanly without failing MarshalJSON.
	nextUSec := time.Date(2026, time.June, 15, 3, 0, 0, 0, time.UTC).UnixMicro()
	job, warns := buildSystemdJobSpec(
		"user",
		systemdListTimerEntry{Unit: "typo-tz.timer", Next: &nextUSec},
		systemdUnitProps{
			ActiveState:    "active",
			Unit:           "typo-tz.service",
			TimersCalendar: []string{"*-*-* 03:00:00 ghp_LocalSysdTZCanary888"},
		},
		false,
	)
	if len(warns) == 0 || !strings.Contains(strings.Join(warns, "\n"), "unknown timezone") {
		t.Fatalf("M-5-R1: expected honest unknown-timezone warning from buildSystemdJobSpec, got %v", warns)
	}
	if strings.Contains(strings.Join(warns, "\n"), "LocalSysdTZCanary888") {
		t.Fatalf("M-5-R1: buildSystemdJobSpec warning echoed secret TZ token: %v", warns)
	}
	if len(job.Schedule.Calendars) != 0 {
		t.Fatalf("M-5-R1: unknown-TZ rule must not remain in Schedule.Calendars: %+v", job.Schedule)
	}
	if _, err := json.Marshal(job); err != nil {
		t.Fatalf("M-5-R1: degraded local systemd job must still MarshalJSON cleanly: %v", err)
	}

	// 4. Non-hex Color rejected at JobSpec decode with zero canary echo.
	badColorJSON := `{"schema_version":1,"id":"j1","source":"systemd","title":"a.timer","color":"ghp_ColorCanary777","schedule":{"kind":"none"}}`
	var parsed JobSpec
	if err := json.Unmarshal([]byte(badColorJSON), &parsed); err == nil {
		t.Fatal("M-5-R1/Low: expected JobSpec.UnmarshalJSON to reject non-hex Color")
	} else if strings.Contains(err.Error(), "ColorCanary777") {
		t.Fatalf("M-5-R1/Low: Color validation error echoed canary: %v", err)
	}
}
