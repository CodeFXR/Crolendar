package core

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeExecutableScript(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestFreeBSD_PeriodicStockInstallDisabledEditedRemovedCrontabAndUnknown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable bits and Unix O_NOFOLLOW semantics")
	}
	tmp := t.TempDir()
	baseDir := filepath.Join(tmp, "etc", "periodic")
	localDir := filepath.Join(tmp, "usr", "local", "etc", "periodic")
	defaultsConf := filepath.Join(tmp, "etc", "defaults", "periodic.conf")
	etcConf := filepath.Join(tmp, "etc", "periodic.conf")
	localConf := filepath.Join(tmp, "etc", "periodic.conf.local")
	usrLocalConf := filepath.Join(tmp, "usr", "local", "etc", "periodic.conf")
	etcCrontab := filepath.Join(tmp, "etc", "crontab")

	for _, d := range []string{filepath.Dir(defaultsConf), filepath.Dir(usrLocalConf)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Stock-like /etc/defaults/periodic.conf with conditional gpart block + local_periodic.
	defaultsBody := strings.Join([]string{
		`local_periodic="` + localDir + `"`,
		`daily_clean_disks_enable="NO"`,
		`daily_status_disks_enable="YES"`,
		`daily_status_security_enable="YES"`,
		`weekly_locate_enable="YES"`,
		`weekly_status_security_enable="YES"`,
		`monthly_accounting_enable="YES"`,
		`if [ $(sysctl -n security.jail.jailed) = 0 ]; then`,
		`        daily_backup_gpart_enable="YES"`,
		`else`,
		`        daily_backup_gpart_enable="NO"`,
		`fi`,
		`security_status_chksetuid_enable="YES"`,
		`security_status_chksetuid_period="daily"`,
		`security_status_loginfail_enable="YES"`,
		`security_status_loginfail_period="weekly"`,
		`security_status_pfdenied_enable="YES"`,
		`security_status_pfdenied_period="NO"`,
	}, "\n") + "\n"
	if err := os.WriteFile(defaultsConf, []byte(defaultsBody), 0o644); err != nil {
		t.Fatal(err)
	}
	// /etc/periodic.conf disables weekly_locate_enable and enables a local pkg script.
	if err := os.WriteFile(etcConf, []byte("weekly_locate_enable=\"NO\"\ndaily_pkg_audit_enable=\"YES\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// /etc/periodic.conf.local contains a secret canary value that must NEVER leak into output.
	const confCanary = "ghp_PeriodicConfSecret123456"
	if err := os.WriteFile(localConf, []byte("daily_output=\"admin-"+confCanary+"@example.com\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(usrLocalConf, []byte("# localbase override\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Real stock /etc/crontab.
	stockCrontab := strings.Join([]string{
		"SHELL=/bin/sh",
		"1\t3\t*\t*\t*\troot\tperiodic daily",
		"15\t4\t*\t*\t6\troot\tperiodic weekly",
		"30\t5\t1\t*\t*\troot\tperiodic monthly",
	}, "\n") + "\n"
	if err := os.WriteFile(etcCrontab, []byte(stockCrontab), 0o644); err != nil {
		t.Fatal(err)
	}

	// Scripts:
	// 1. Enabled daily script.
	writeExecutableScript(t, filepath.Join(baseDir, "daily", "400.status-disks"), "#!/bin/sh\ncase \"$daily_status_disks_enable\" in [Yy][Ee][Ss]) echo ok;; esac\n")
	// 2. Disabled daily script (NO in defaults).
	writeExecutableScript(t, filepath.Join(baseDir, "daily", "100.clean-disks"), "#!/bin/sh\ncase \"$daily_clean_disks_enable\" in [Yy][Ee][Ss]) echo ok;; esac\n")
	// 3. Conditional enable script (if-block in defaults -> unknown).
	writeExecutableScript(t, filepath.Join(baseDir, "daily", "221.backup-gpart"), "#!/bin/sh\ncase \"$daily_backup_gpart_enable\" in [Yy][Ee][Ss]) echo ok;; esac\n")
	// 4. Custom script with no *_enable variable -> unknown.
	writeExecutableScript(t, filepath.Join(baseDir, "daily", "999.local"), "#!/bin/sh\n[ -r /etc/daily.local ] && . /etc/daily.local\n")
	// 5. Non-executable file must be ignored completely (matches /usr/sbin/periodic).
	if err := os.WriteFile(filepath.Join(baseDir, "daily", "README"), []byte("not executable\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 6. Disabled weekly script (overridden to NO in /etc/periodic.conf).
	writeExecutableScript(t, filepath.Join(baseDir, "weekly", "310.locate"), "#!/bin/sh\ncase \"$weekly_locate_enable\" in [Yy][Ee][Ss]) echo ok;; esac\n")
	// 7. Enabled monthly script.
	writeExecutableScript(t, filepath.Join(baseDir, "monthly", "200.accounting"), "#!/bin/sh\ncase \"$monthly_accounting_enable\" in [Yy][Ee][Ss]) echo ok;; esac\n")
	// 8. Security scripts: daily period (armed via daily 450.status-security), weekly period, and NO period (disabled).
	writeExecutableScript(t, filepath.Join(baseDir, "security", "100.chksetuid"), "#!/bin/sh\ncheck_yesno_period 'security_status_chksetuid_enable'\n")
	writeExecutableScript(t, filepath.Join(baseDir, "security", "800.loginfail"), "#!/bin/sh\ncheck_yesno_period 'security_status_loginfail_enable'\n")
	writeExecutableScript(t, filepath.Join(baseDir, "security", "520.pfdenied"), "#!/bin/sh\ncheck_yesno_period 'security_status_pfdenied_enable'\n")
	// 9. Localbase pkg script under /usr/local/etc/periodic/daily.
	writeExecutableScript(t, filepath.Join(localDir, "daily", "410.pkg-audit"), "#!/bin/sh\ncase \"$daily_pkg_audit_enable\" in [Yy][Ee][Ss]) echo ok;; esac\n")
	// 10. Marker-writing trap script: MUST NEVER BE EXECUTED by PeriodicProvider!
	markerFile := filepath.Join(tmp, "executed.marker")
	writeExecutableScript(t, filepath.Join(localDir, "daily", "900.trap"), "#!/bin/sh\ntouch "+markerFile+"\n")

	makeProvider := func() *PeriodicProvider {
		p := NewPeriodicProvider(nil)
		p.baseDir = baseDir
		p.confFiles = []string{defaultsConf, etcConf, localConf, usrLocalConf}
		p.crontabFiles = []string{etcCrontab}
		return p
	}

	res, err := makeProvider().ListJobs(context.Background())
	if err != nil {
		t.Fatalf("PeriodicProvider.ListJobs failed: %v", err)
	}
	if res.Unavailable {
		t.Fatalf("expected Unavailable=false")
	}
	if _, statErr := os.Stat(markerFile); !os.IsNotExist(statErr) {
		t.Fatalf("PeriodicProvider executed a periodic script (marker file %s exists)", markerFile)
	}

	byTitle := make(map[string]JobSpec, len(res.Jobs))
	for _, j := range res.Jobs {
		byTitle[j.Title] = j
		if strings.Contains(j.Title+j.ScheduleLabel+j.RawSchedule+j.RawSourceRef+j.Owner, confCanary) {
			t.Fatalf("periodic.conf secret canary leaked into JobSpec: %+v", j)
		}
	}
	if strings.Contains(strings.Join(res.Warnings, "\n"), confCanary) {
		t.Fatalf("periodic.conf secret canary leaked into warnings: %v", res.Warnings)
	}
	if _, hasReadme := byTitle["periodic/daily/README"]; hasReadme {
		t.Fatalf("non-executable README must not be listed")
	}

	// Enabled daily -> armed at 1 3 * * * from /etc/crontab.
	disks := byTitle["periodic/daily/400.status-disks"]
	if disks.Schedule.Kind != ScheduleCron || disks.RawSchedule != "1 3 * * *" || disks.Suspended {
		t.Fatalf("expected 400.status-disks armed at 1 3 * * *, got %+v", disks)
	}
	// Disabled daily -> NEVER armed.
	cleanDisks := byTitle["periodic/daily/100.clean-disks"]
	if cleanDisks.Schedule.Kind != ScheduleNone || !cleanDisks.Suspended || !strings.Contains(cleanDisks.ScheduleLabel, "(disabled)") {
		t.Fatalf("disabled 100.clean-disks must not be armed: %+v", cleanDisks)
	}
	// Overridden disabled weekly -> NEVER armed.
	locate := byTitle["periodic/weekly/310.locate"]
	if locate.Schedule.Kind != ScheduleNone || !locate.Suspended || !strings.Contains(locate.ScheduleLabel, "(disabled)") {
		t.Fatalf("disabled 310.locate must not be armed: %+v", locate)
	}
	// Conditional gpart & 999.local -> stated as unknown, never armed.
	gpart := byTitle["periodic/daily/221.backup-gpart"]
	if gpart.Schedule.Kind != ScheduleNone || !strings.Contains(gpart.ScheduleLabel, "enable state unknown") {
		t.Fatalf("conditional 221.backup-gpart must state enable state unknown and not arm: %+v", gpart)
	}
	local999 := byTitle["periodic/daily/999.local"]
	if local999.Schedule.Kind != ScheduleNone || !strings.Contains(local999.ScheduleLabel, "enable state unknown") {
		t.Fatalf("999.local must state enable state unknown and not arm: %+v", local999)
	}
	// Security: daily period -> 1 3 * * *, weekly period -> 15 4 * * 6, NO period -> disabled.
	chksetuid := byTitle["periodic/security/100.chksetuid"]
	if chksetuid.Schedule.Kind != ScheduleCron || chksetuid.RawSchedule != "1 3 * * *" {
		t.Fatalf("expected 100.chksetuid armed on daily crontab schedule, got %+v", chksetuid)
	}
	loginfail := byTitle["periodic/security/800.loginfail"]
	if loginfail.Schedule.Kind != ScheduleCron || loginfail.RawSchedule != "15 4 * * 6" {
		t.Fatalf("expected 800.loginfail armed on weekly crontab schedule, got %+v", loginfail)
	}
	pfdenied := byTitle["periodic/security/520.pfdenied"]
	if pfdenied.Schedule.Kind != ScheduleNone || !pfdenied.Suspended {
		t.Fatalf("expected 520.pfdenied (period=NO) disabled/not armed, got %+v", pfdenied)
	}
	// Localbase script armed.
	pkgAudit := byTitle["periodic/daily/410.pkg-audit"]
	if pkgAudit.Schedule.Kind != ScheduleCron || pkgAudit.RawSchedule != "1 3 * * *" {
		t.Fatalf("expected local_periodic 410.pkg-audit armed, got %+v", pkgAudit)
	}

	// Edited /etc/crontab: move daily to 45 2 * * * and REMOVE weekly entirely!
	editedCrontab := strings.Join([]string{
		"SHELL=/bin/sh",
		"45\t2\t*\t*\t*\troot\t-n periodic daily",
		"# periodic weekly removed",
		"30\t5\t1\t*\t*\troot\tperiodic monthly",
	}, "\n") + "\n"
	if err := os.WriteFile(etcCrontab, []byte(editedCrontab), 0o644); err != nil {
		t.Fatal(err)
	}
	res2, err := makeProvider().ListJobs(context.Background())
	if err != nil {
		t.Fatalf("edited crontab PeriodicProvider.ListJobs failed: %v", err)
	}
	byTitle2 := make(map[string]JobSpec, len(res2.Jobs))
	for _, j := range res2.Jobs {
		byTitle2[j.Title] = j
	}
	if byTitle2["periodic/daily/400.status-disks"].RawSchedule != "45 2 * * *" {
		t.Fatalf("expected edited daily schedule 45 2 * * *, got %+v", byTitle2["periodic/daily/400.status-disks"])
	}
	// Weekly security script must now be NOT SCHEDULED (never hardcoded to 4:15 Sat!).
	lf2 := byTitle2["periodic/security/800.loginfail"]
	if lf2.Schedule.Kind != ScheduleNone || !strings.Contains(lf2.ScheduleLabel, "(not scheduled)") {
		t.Fatalf("removed weekly crontab line must leave 800.loginfail unscheduled, got %+v", lf2)
	}

	// Remove ALL periodic lines from /etc/crontab -> daily must also become (not scheduled).
	if err := os.WriteFile(etcCrontab, []byte("SHELL=/bin/sh\n0 * * * * root newsyslog\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res3, err := makeProvider().ListJobs(context.Background())
	if err != nil {
		t.Fatalf("empty periodic crontab ListJobs failed: %v", err)
	}
	for _, j := range res3.Jobs {
		if j.Schedule.Kind != ScheduleNone {
			t.Fatalf("with no periodic crontab lines, no periodic script may be armed: %+v", j)
		}
		if j.Title == "periodic/daily/400.status-disks" && !strings.Contains(j.ScheduleLabel, "(not scheduled)") {
			t.Fatalf("expected (not scheduled) for 400.status-disks, got %q", j.ScheduleLabel)
		}
	}
}

func TestFreeBSD_PeriodicSymlinkRefusalSecretFilenamesAndNeverExecutes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX symlinks and executable bits")
	}
	tmp := t.TempDir()
	dailyDir := filepath.Join(tmp, "periodic", "daily")
	if err := os.MkdirAll(dailyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Secret-bearing filename (embedded canary after '.').
	const fnCanary = "ghp_PeriodicScriptName123456"
	writeExecutableScript(t, filepath.Join(dailyDir, "100."+fnCanary), "#!/bin/sh\necho hi\n")

	// Symlinked script inside daily dir must be refused via O_NOFOLLOW.
	outside := filepath.Join(tmp, "outside.sh")
	writeExecutableScript(t, outside, "#!/bin/sh\necho outside\n")
	_ = os.Symlink(outside, filepath.Join(dailyDir, "200.symlink"))

	// Symlinked explicit root directory must be refused without echoing path.
	symRoot := filepath.Join(tmp, "sym-root-"+fnCanary)
	_ = os.Symlink(filepath.Join(tmp, "periodic"), symRoot)

	pBad := NewPeriodicProvider([]string{symRoot})
	pBad.confFiles = []string{filepath.Join(tmp, "missing.conf")}
	pBad.crontabFiles = []string{filepath.Join(tmp, "missing.crontab")}
	if _, err := pBad.ListJobs(context.Background()); err == nil || strings.Contains(err.Error(), fnCanary) {
		t.Fatalf("expected symlinked explicit periodic dir error without path echo, got %v", err)
	}

	p := NewPeriodicProvider([]string{filepath.Join(tmp, "periodic")})
	p.confFiles = []string{filepath.Join(tmp, "missing.conf")}
	p.crontabFiles = []string{filepath.Join(tmp, "missing.crontab")}
	res, err := p.ListJobs(context.Background())
	if err != nil {
		t.Fatalf("PeriodicProvider.ListJobs failed: %v", err)
	}
	if len(res.Jobs) != 1 {
		t.Fatalf("expected 1 regular periodic script (symlink skipped), got %d: %+v", len(res.Jobs), res.Jobs)
	}
	if !strings.Contains(res.Jobs[0].Title, "script#") {
		t.Fatalf("expected secret-named periodic script hashed to script#<hex>, got %q", res.Jobs[0].Title)
	}
	if strings.Contains(res.Jobs[0].Title+res.Jobs[0].ID+res.Jobs[0].RawSourceRef, fnCanary) {
		t.Fatalf("secret filename canary leaked in JobSpec: %+v", res.Jobs[0])
	}
	if strings.Contains(strings.Join(res.Warnings, "\n"), fnCanary) {
		t.Fatalf("secret filename canary leaked in warnings: %v", res.Warnings)
	}
}

func TestFreeBSD_PeriodicStaticReadOnlyNoExecInProvider(t *testing.T) {
	// AST guard: provider_periodic.go must NEVER import os/exec or syscall.Exec.
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "provider_periodic.go", nil, 0)
	if err != nil {
		t.Fatalf("parse provider_periodic.go: %v", err)
	}
	for _, imp := range file.Imports {
		if strings.Trim(imp.Path.Value, `"`) == "os/exec" {
			t.Fatal("provider_periodic.go must never import os/exec (periodic provider is strictly read-only)")
		}
	}
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if ok && sel.Sel.Name == "Exec" {
			t.Fatalf("provider_periodic.go must never call Exec")
		}
		return true
	})
}

func TestFreeBSD_PeriodicUnavailableWhenAbsent(t *testing.T) {
	tmp := t.TempDir()
	// Explicitly clear local_periodic so this unit test stays isolated even when
	// executed natively on a real FreeBSD host where /usr/local/etc/periodic exists.
	confPath := filepath.Join(tmp, "periodic.conf")
	if err := os.WriteFile(confPath, []byte("local_periodic=\"\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := NewPeriodicProvider(nil)
	p.baseDir = filepath.Join(tmp, "no-etc-periodic")
	p.confFiles = []string{confPath}
	p.crontabFiles = []string{filepath.Join(tmp, "no-crontab")}

	res, err := p.ListJobs(context.Background())
	if err != nil || !res.Unavailable || len(res.Jobs) != 0 {
		t.Fatalf("expected Unavailable=true when periodic dirs absent, got res=%+v err=%v", res, err)
	}
}

func FuzzParsePeriodicConf(f *testing.F) {
	f.Add("daily_status_disks_enable=\"YES\"\nlocal_periodic=\"/usr/local/etc/periodic\"\n")
	f.Add("if [ $(sysctl -n security.jail.jailed) = 0 ]; then\n daily_backup_gpart_enable=\"YES\"\nelse\n daily_backup_gpart_enable=\"NO\"\nfi\n")
	f.Add("daily_output=\"ghp_FuzzPeriodicSecret123456\"\n")
	f.Add("security_status_chksetuid_enable=\"YES\"\nsecurity_status_chksetuid_period=\"weekly\"\n")
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 64*1024 {
			return
		}
		_, _, _ = ParsePeriodicConfWithWarnings(input)
		// Also verify crontab periodic schedule extraction never panics.
		_ = extractPeriodicCategoriesFromCommand(input)
		_ = time.Now()
	})
}
