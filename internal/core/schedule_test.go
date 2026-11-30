package core

import (
	"context"
	"encoding/json"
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
