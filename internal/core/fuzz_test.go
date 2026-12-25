package core

import (
	"testing"
	"time"
)

func FuzzParseCronExpression(f *testing.F) {
	seeds := []string{
		"* * * * *",
		"0 2 * * *",
		"15 3 1,15 * 1-5",
		"*/5 9-17 * JAN-DEC MON,WED,FRI",
		"@hourly",
		"@daily",
		"@weekly",
		"@monthly",
		"@yearly",
		"@every_minute",
		"@every_second",
		"@300",
		"@reboot",
		"0 0 29 2 *",
		"0 0 31 2 *",
		"60 25 32 13 8",
		"*/0 * * * *",
		"",
		"not a cron",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 0, 7)
	f.Fuzz(func(t *testing.T, expr string) {
		sched, err := NewCronSchedule(expr, "UTC")
		if err != nil {
			return
		}
		_, _ = sched.NextNOccurrences(start, end, 5, time.UTC)
	})
}

func FuzzParseCrontab(f *testing.F) {
	seeds := []string{
		"",
		"# comment\nCRON_TZ=UTC\n15 2 * * * /usr/bin/backup\n",
		"TZ=America/New_York\nCRON_TZ=Europe/Berlin\n0 9 * * 1-5 /bin/cmd % stdin\\%escaped\n",
		"@reboot /usr/local/bin/boot\n@daily /usr/local/bin/daily\n",
		"@every_minute -q /usr/local/bin/tick\n@every_second -n /usr/local/bin/sec\n@300 -n -q /usr/local/bin/sync\n",
		"1 3 * * * root:wheel/daemon -n periodic daily\n",
		"bad line\n* * * * *\n99 99 99 99 99 /bin/false\n",
		"CRON_TZ=Mars/Olympus\n0 1 * * * /bin/x\n",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 64*1024 {
			return
		}
		_, _, _ = parseCrontabFull(raw, "fuzz-crontab")
		_, _, _ = parseCrontabFullWithOptions(raw, "/etc/crontab", cronParseOptions{systemFormat: true})
	})
}

func FuzzParseSystemdOnCalendar(f *testing.F) {
	seeds := []string{
		"hourly",
		"daily",
		"weekly",
		"monthly",
		"*-*-* 03:10:00 UTC",
		"Mon..Fri *-*-* 07:30:00 America/New_York",
		"*-*-~01 23:59:00",
		"2026-02-28 12:00:00.500000",
		"*-*-01..07/2 00:00:00",
		"Sat,Sun *-*-* 04:00/2:00",
		"",
		"invalid calendar expr",
		"9999-99-99 99:99:99",
		"*-*-* 03:00:00 ghp_FuzzFakeTZ1234",
		"*-*-* 03:00:00 Mars/Olympus",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	end := start.AddDate(0, 0, 7)
	f.Fuzz(func(t *testing.T, expr string) {
		sched, _, err := NewCalendarSchedule([]string{expr}, nil)
		if err != nil {
			return
		}
		_, _ = sched.NextNOccurrences(start, end, 5, time.UTC)
	})
}

func FuzzDecodeDumpEnvelope(f *testing.F) {
	seeds := [][]byte{
		[]byte(`{"schema_version":1,"host_timezone":"UTC","jobs":[]}`),
		[]byte(`{"schema_version":1,"host_timezone":"UTC","jobs":[{"schema_version":1,"id":"j1","source":"cron","title":"t","schedule":{"kind":"cron","cron_expr":"0 1 * * *","timezone":"UTC"}}]}`),
		[]byte(`{"schema_version":1,"host_timezone":"UTC","jobs":[{"schema_version":1,"id":"j2","source":"systemd","title":"a.timer","schedule":{"kind":"calendar","calendars":["*-*-* 03:00:00 ghp_FuzzFakeTZ1234"]}}]}`),
		[]byte(`{"schema_version":1,"Schema_Version":2,"jobs":[]}`),
		[]byte(`{"schema_version":2,"jobs":[]}`),
		[]byte(`{"schema_version":1,"jobs":[],"extra":true}`),
		[]byte(`{}`),
		[]byte(``),
		[]byte(`not json`),
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		_, _ = DecodeDumpEnvelope(data)
	})
}
