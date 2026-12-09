package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigGroupOverridesAndDismissedAlertsPersistenceAndGuards(t *testing.T) {
	dir := privateTempDir(t)
	cfgPath := filepath.Join(dir, "config.json")
	store, err := NewConfigStore(cfgPath)
	if err != nil {
		t.Fatalf("NewConfigStore: %v", err)
	}

	// 1. Round-trip persistence of GroupOverrides and DismissedAlerts.
	orig := ConfigData{
		Overrides: map[JobKey]JobOverride{
			{Source: "ssh:rocky-lab", ID: "systemd:user:special.timer"}: {Color: "#f97316"},
		},
		GroupOverrides: map[string]string{
			"ssh:rocky-lab":         "#3b82f6",
			"ssh:rocky-lab|systemd": "#22c55e",
		},
		DismissedAlerts:    []string{"0123456789abcdef", "fedcba9876543210"},
		HideSystemDefaults: true,
	}
	if err := store.SaveFull(orig); err != nil {
		t.Fatalf("SaveFull: %v", err)
	}
	loaded, warns, err := store.LoadFull()
	if err != nil {
		t.Fatalf("LoadFull: %v", err)
	}
	if len(warns) != 0 {
		t.Fatalf("unexpected warnings: %v", warns)
	}
	if loaded.GroupOverrides["ssh:rocky-lab"] != "#3B82F6" || loaded.GroupOverrides["ssh:rocky-lab|systemd"] != "#22C55E" {
		t.Fatalf("expected normalized group overrides, got %+v", loaded.GroupOverrides)
	}
	if len(loaded.DismissedAlerts) != 2 || loaded.DismissedAlerts[0] != "0123456789abcdef" || loaded.DismissedAlerts[1] != "fedcba9876543210" {
		t.Fatalf("expected sorted dismissed alerts preserved, got %+v", loaded.DismissedAlerts)
	}

	// 2. EffectiveJob color precedence: per-job > host|sched > host > default.
	app := NewAppState(nil, nil)
	app.AttachConfigStore(store)
	if app.ConfigLoadFailed {
		t.Fatalf("expected clean AttachConfigStore, got err=%q", app.ConfigErr)
	}
	rockyCron := JobSpec{ID: "cron:job1", Source: "ssh:rocky-lab", Title: "Rocky Cron"}
	rockySysA := JobSpec{ID: "systemd:user:backup.timer", Source: "ssh:rocky-lab", Title: "Rocky Backup"}
	rockySysSpecial := JobSpec{ID: "systemd:user:special.timer", Source: "ssh:rocky-lab", Title: "Rocky Special"}
	localCron := JobSpec{ID: "cron:local1", Source: "cron", Title: "Local Cron"}

	if got := app.EffectiveJob(rockyCron).DisplayColor(); got != "#3B82F6" {
		t.Fatalf("expected rocky cron to inherit host color #3B82F6, got %q", got)
	}
	if got := app.EffectiveJob(rockySysA).DisplayColor(); got != "#22C55E" {
		t.Fatalf("expected rocky systemd to inherit host|sched color #22C55E, got %q", got)
	}
	if got := app.EffectiveJob(rockySysSpecial).DisplayColor(); got != "#F97316" {
		t.Fatalf("expected per-job color #F97316 to override group color, got %q", got)
	}
	if got := app.EffectiveJob(localCron).DisplayColor(); got != DefaultJobColor {
		t.Fatalf("expected unrelated local job to keep default color %q, got %q", DefaultJobColor, got)
	}

	// 3. Corrupt group_overrides (non-object or duplicate key) pauses disk writes (HM-2).
	badGroupPath := filepath.Join(dir, "bad_group.json")
	if err := os.WriteFile(badGroupPath, []byte(`{"version":2,"overrides":[],"group_overrides":{"local":"#112233","local":"#445566"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	badGroupStore, _ := NewConfigStore(badGroupPath)
	appBadG := NewAppState(nil, nil)
	appBadG.AttachConfigStore(badGroupStore)
	if !appBadG.ConfigLoadFailed || len(appBadG.GroupOverrides) != 0 {
		t.Fatalf("expected duplicate group_overrides key to pause writes and clear group overrides, got failed=%v groups=%+v", appBadG.ConfigLoadFailed, appBadG.GroupOverrides)
	}

	// 4. Corrupt dismissed_alerts (non-array) pauses disk writes (HM-2); invalid fingerprints skipped cleanly.
	badAlertsPath := filepath.Join(dir, "bad_alerts.json")
	if err := os.WriteFile(badAlertsPath, []byte(`{"version":2,"overrides":[],"dismissed_alerts":"not-an-array"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	badAlertsStore, _ := NewConfigStore(badAlertsPath)
	appBadA := NewAppState(nil, nil)
	appBadA.AttachConfigStore(badAlertsStore)
	if !appBadA.ConfigLoadFailed {
		t.Fatalf("expected malformed dismissed_alerts to pause disk writes")
	}

	mixedAlertsPath := filepath.Join(dir, "mixed_alerts.json")
	if err := os.WriteFile(mixedAlertsPath, []byte(`{"version":2,"overrides":[],"dismissed_alerts":["../evil","SHORT","UPPER12345678","0123456789abcdef"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mixedStore, _ := NewConfigStore(mixedAlertsPath)
	mixedData, mixedWarns, err := mixedStore.LoadFull()
	if err != nil {
		t.Fatalf("LoadFull mixed alerts: %v", err)
	}
	if len(mixedData.DismissedAlerts) != 1 || mixedData.DismissedAlerts[0] != "0123456789abcdef" {
		t.Fatalf("expected only valid hex fingerprint kept, got %+v", mixedData.DismissedAlerts)
	}
	if len(mixedWarns) < 3 {
		t.Fatalf("expected warnings for 3 rejected fingerprints, got %v", mixedWarns)
	}
}
