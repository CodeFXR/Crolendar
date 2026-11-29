package core

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestResolveConfigPathXDGAndValidation(t *testing.T) {
	dir := t.TempDir()

	// 1. Valid absolute XDG_CONFIG_HOME is honored.
	t.Setenv("XDG_CONFIG_HOME", dir)
	got, err := ResolveConfigPath("")
	if err != nil {
		t.Fatalf("ResolveConfigPath with valid XDG failed: %v", err)
	}
	want := filepath.Join(dir, "crolendar", "config.json")
	if got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}

	// 2. Relative XDG_CONFIG_HOME is ignored per XDG Base Directory spec.
	t.Setenv("XDG_CONFIG_HOME", filepath.Join("relative", "xdg"))
	gotRel, err := ResolveConfigPath("")
	if err != nil {
		t.Fatalf("ResolveConfigPath with relative XDG fallback failed: %v", err)
	}
	if !filepath.IsAbs(gotRel) || strings.Contains(gotRel, filepath.Join("relative", "xdg")) {
		t.Fatalf("expected relative XDG_CONFIG_HOME to be ignored, got %q", gotRel)
	}

	// 3. Control-character XDG_CONFIG_HOME is ignored safely.
	t.Setenv("XDG_CONFIG_HOME", "/tmp/bad\npath")
	gotCtrl, err := ResolveConfigPath("")
	if err != nil {
		t.Fatalf("ResolveConfigPath with control-char XDG fallback failed: %v", err)
	}
	if strings.Contains(gotCtrl, "bad") {
		t.Fatalf("expected control-char XDG_CONFIG_HOME to be ignored, got %q", gotCtrl)
	}

	// 4. Explicit override path validation rejects control chars/NUL/root.
	for _, bad := range []string{"/tmp/bad\x00.json", "/tmp/bad\n.json", "/tmp/bad\x1b.json", string(filepath.Separator)} {
		if _, err := validateConfigPath(bad); err == nil {
			t.Fatalf("expected validateConfigPath(%q) to fail", bad)
		}
	}
}

func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	return dir
}

func TestConfigSaveLoadRoundTripAndSanitization(t *testing.T) {
	dir := privateTempDir(t)
	cfgPath := filepath.Join(dir, "crolendar", "config.json")

	// Missing file returns empty map without error.
	empty, warns, err := LoadConfig(cfgPath)
	if err != nil || len(empty) != 0 || len(warns) != 0 {
		t.Fatalf("expected clean empty load on missing file, got map=%v warns=%v err=%v", empty, warns, err)
	}

	// Round-trip normal alias, explicit blank-alias clear, and color-only override.
	in := map[JobKey]JobOverride{
		{Source: "cron", ID: "cron-bbb"}:        {Alias: "Nightly DB", HasAlias: true, Color: "#7D56F4"},
		{Source: "cron", ID: "cron-aaa"}:        {Alias: "", HasAlias: true, Color: "#0052D4"},
		{Source: "systemd", ID: "backup.timer"}: {Alias: "", HasAlias: false, Color: "#ff8800"},
	}
	if err := SaveConfig(cfgPath, in); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}
	bytes1, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	// Repeat save to confirm deterministic sorted JSON output.
	if err := SaveConfig(cfgPath, in); err != nil {
		t.Fatalf("second SaveConfig failed: %v", err)
	}
	bytes2, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("second ReadFile failed: %v", err)
	}
	if string(bytes1) != string(bytes2) {
		t.Fatalf("expected deterministic JSON output across saves")
	}

	out, warns, err := LoadConfig(cfgPath)
	if err != nil || len(warns) != 0 {
		t.Fatalf("LoadConfig round-trip failed: warns=%v err=%v", warns, err)
	}
	if len(out) != 3 {
		t.Fatalf("expected 3 overrides, got %d (%+v)", len(out), out)
	}
	if got := out[JobKey{Source: "cron", ID: "cron-aaa"}]; !got.HasAlias || got.Alias != "" || got.Color != "#0052D4" {
		t.Fatalf("explicit alias-clear round-trip mismatch: %+v", got)
	}
	if got := out[JobKey{Source: "systemd", ID: "backup.timer"}]; got.HasAlias || got.Color != "#FF8800" {
		t.Fatalf("color-only override round-trip mismatch: %+v", got)
	}

	// Hand-edited JSON: omitted has_alias with non-empty alias, ANSI/bidi/overlong alias, bad hex, missing id.
	longAlias := strings.Repeat("a", 80)
	handEdited := `{
  "version": 1,
  "overrides": [
    {"source": "cron", "id": "j1", "alias": "\u001b[31m\u202e` + longAlias + `\u001b[0m", "color": "not-a-color"},
    {"source": "cron", "id": "", "alias": "Bad"},
    {"source": "cron", "id": "j2", "alias": "Hand Edited", "color": "#abc"}
  ]
}`
	handPath := filepath.Join(dir, "hand.json")
	if err := os.WriteFile(handPath, []byte(handEdited), 0o600); err != nil {
		t.Fatalf("write hand.json failed: %v", err)
	}
	parsed, pWarns, err := LoadConfig(handPath)
	if err != nil {
		t.Fatalf("LoadConfig hand.json failed: %v", err)
	}
	if len(pWarns) != 2 {
		t.Fatalf("expected 2 warnings (bad hex + empty id), got %d: %v", len(pWarns), pWarns)
	}
	j1 := parsed[JobKey{Source: "cron", ID: "j1"}]
	if !j1.HasAlias || len([]rune(j1.Alias)) != maxAliasRunes || j1.Color != "" {
		t.Fatalf("expected sanitized 48-rune alias and dropped invalid hex, got %+v", j1)
	}
	j2 := parsed[JobKey{Source: "cron", ID: "j2"}]
	if !j2.HasAlias || j2.Alias != "Hand Edited" || j2.Color != "#AABBCC" {
		t.Fatalf("expected hand-edited alias with normalized #AABBCC, got %+v", j2)
	}

	// Reject malformed JSON, root null, root array, missing/zero/unsupported version, duplicate root keys, trailing garbage, and >1 MiB file.
	for name, content := range map[string]string{
		"corrupt.json":       `{"version": 1, "overrides": [`,
		"null.json":          `null`,
		"array.json":         `[]`,
		"missing_ver.json":   `{"overrides": []}`,
		"zero_ver.json":      `{"version": 0, "overrides": []}`,
		"future_ver.json":    `{"version": 99, "overrides": []}`,
		"neg_ver.json":       `{"version": -1, "overrides": []}`,
		"dup_overrides.json": `{"version": 1, "overrides": [], "overrides": []}`,
		"dup_version.json":   `{"version": 1, "version": 1, "overrides": []}`,
		"trailing.json":      `{"version": 1, "overrides": []} trailing`,
		"oversized.json":     strings.Repeat(" ", maxConfigBytes+10),
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s failed: %v", name, err)
		}
		if _, _, err := LoadConfig(p); err == nil {
			t.Fatalf("expected LoadConfig(%s) to fail", name)
		}
	}

	// Accept UTF-8 BOM and arbitrary key order (overrides before version).
	bomContent := "\xef\xbb\xbf" + `{"overrides":[{"source":"cron","id":"key  with spaces","alias":"BOM Job","color":"#123456"}],"version":1}`
	bomPath := filepath.Join(dir, "bom.json")
	if err := os.WriteFile(bomPath, []byte(bomContent), 0o600); err != nil {
		t.Fatalf("write bom.json failed: %v", err)
	}
	bomParsed, bomWarns, err := LoadConfig(bomPath)
	if err != nil || len(bomWarns) != 0 {
		t.Fatalf("expected BOM + reversed-key JSON to load cleanly, got warns=%v err=%v", bomWarns, err)
	}
	if got := bomParsed[JobKey{Source: "cron", ID: "key  with spaces"}]; got.Alias != "BOM Job" || got.Color != "#123456" {
		t.Fatalf("expected raw key with double spaces preserved byte-for-byte, got %+v", bomParsed)
	}

	// SaveConfig refuses > maxConfigOverrides without silent truncation.
	tooManyExact := make(map[JobKey]JobOverride, maxConfigOverrides+1)
	for i := 0; i <= maxConfigOverrides; i++ {
		tooManyExact[JobKey{Source: "cron", ID: filepath.Join("id", strings.Repeat("a", i%3+1), string(rune(0x100+i)))}] = JobOverride{
			Alias: "A", HasAlias: true, Color: "#111111",
		}
	}
	if err := SaveConfig(filepath.Join(dir, "toomany.json"), tooManyExact); err == nil {
		t.Fatalf("expected SaveConfig to reject > %d overrides", maxConfigOverrides)
	}
	// SaveConfig refuses invalid Source/ID keys rather than silently dropping them.
	if err := SaveConfig(filepath.Join(dir, "badkey.json"), map[JobKey]JobOverride{
		{Source: "cron", ID: "bad\nkey"}: {Alias: "X", HasAlias: true, Color: "#111111"},
	}); err == nil {
		t.Fatalf("expected SaveConfig to reject invalid key with control character")
	}

	// Streaming cap handles large empty-object arrays in bounded memory and still validates version.
	var emptyObjs strings.Builder
	emptyObjs.WriteString(`{"overrides":[`)
	for i := 0; i < maxConfigOverrides+500; i++ {
		if i > 0 {
			emptyObjs.WriteByte(',')
		}
		emptyObjs.WriteString(`{}`)
	}
	emptyObjs.WriteString(`],"version":1}`)
	ampPath := filepath.Join(dir, "amp.json")
	if err := os.WriteFile(ampPath, []byte(emptyObjs.String()), 0o600); err != nil {
		t.Fatalf("write amp.json failed: %v", err)
	}
	_, ampWarns, err := LoadConfig(ampPath)
	if err != nil {
		t.Fatalf("LoadConfig streaming-capped empty-object array failed: %v", err)
	}
	if len(ampWarns) != maxConfigWarnings+1 {
		t.Fatalf("expected capped %d warnings on oversized empty-object array, got %d", maxConfigWarnings+1, len(ampWarns))
	}

	// Warning cap on 100 invalid entries.
	entries := make([]configOverrideEntry, 100)
	for i := range entries {
		entries[i] = configOverrideEntry{Source: "cron", ID: ""}
	}
	rawCap, _ := json.Marshal(configFileData{Version: 1, Overrides: entries})
	capPath := filepath.Join(dir, "many_warn.json")
	if err := os.WriteFile(capPath, rawCap, 0o600); err != nil {
		t.Fatalf("write many_warn.json failed: %v", err)
	}
	_, capWarns, err := LoadConfig(capPath)
	if err != nil {
		t.Fatalf("LoadConfig many_warn failed: %v", err)
	}
	if len(capWarns) != maxConfigWarnings+1 || capWarns[maxConfigWarnings] != formatSuppressedWarnings(100-maxConfigWarnings) {
		t.Fatalf("expected capped %d warnings with canonical summary, got %+v", maxConfigWarnings+1, capWarns)
	}
}

func TestConfigStoreConcurrencyGenerationRetryAndDuplicates(t *testing.T) {
	dir := privateTempDir(t)

	// 1. SaveSerialized drops stale generations and stays race-free under concurrent calls.
	racePath := filepath.Join(dir, "race.json")
	raceStore, err := NewConfigStore(racePath)
	if err != nil {
		t.Fatalf("NewConfigStore race failed: %v", err)
	}
	if err := raceStore.SaveSerialized(5, map[JobKey]JobOverride{
		{Source: "cron", ID: "k"}: {Alias: "Gen5", HasAlias: true, Color: "#555555"},
	}); err != nil {
		t.Fatalf("SaveSerialized gen 5 failed: %v", err)
	}
	if err := raceStore.SaveSerialized(3, map[JobKey]JobOverride{
		{Source: "cron", ID: "k"}: {Alias: "StaleGen3", HasAlias: true, Color: "#333333"},
	}); err != nil {
		t.Fatalf("SaveSerialized stale gen 3 failed: %v", err)
	}
	loadedRace, _, err := raceStore.Load()
	if err != nil || loadedRace[JobKey{Source: "cron", ID: "k"}].Alias != "Gen5" {
		t.Fatalf("expected stale gen 3 to be ignored and Gen5 preserved, got %+v err=%v", loadedRace, err)
	}

	var wg sync.WaitGroup
	for g := uint64(6); g <= 25; g++ {
		wg.Add(1)
		gen := g
		go func() {
			defer wg.Done()
			_ = raceStore.SaveSerialized(gen, map[JobKey]JobOverride{
				{Source: "cron", ID: "k"}: {Alias: "Concurrent", HasAlias: true, Color: "#112233"},
			})
		}()
	}
	wg.Wait()
	if err := raceStore.CloseAndFlush(); err != nil {
		t.Fatalf("CloseAndFlush after concurrent saves failed: %v", err)
	}
	if _, _, err := raceStore.Load(); err != nil {
		t.Fatalf("concurrent saves left unreadable config: %v", err)
	}

	// 5. High-water generation guard (deterministic in-flight interleaving):
	// Gen 10 is popped by Flush (hasPending == false) and paused mid-I/O while stale Gen 4
	// is enqueued. Both when Gen 10 succeeds AND when Gen 10 fails, stale Gen 4 must NEVER
	// be written.
	for _, failHighGen := range []bool{false, true} {
		hwPath := filepath.Join(dir, "highwater_inflight.json")
		_ = os.Remove(hwPath)
		hwStore, err := NewConfigStore(hwPath)
		if err != nil {
			t.Fatalf("NewConfigStore highwater failed: %v", err)
		}
		entered := make(chan struct{})
		release := make(chan struct{})
		var muCalls sync.Mutex
		var writtenAliases []string
		firstCall := true
		hwStore.saveFn = func(path string, overrides map[JobKey]JobOverride) error {
			muCalls.Lock()
			isFirst := firstCall
			firstCall = false
			writtenAliases = append(writtenAliases, overrides[JobKey{Source: "cron", ID: "k"}].Alias)
			muCalls.Unlock()
			if isFirst {
				close(entered)
				<-release
				if failHighGen {
					return errors.New("simulated transient write failure")
				}
			}
			return SaveConfig(path, overrides)
		}

		hwStore.Enqueue(10, map[JobKey]JobOverride{
			{Source: "cron", ID: "k"}: {Alias: "Gen10", HasAlias: true, Color: "#101010"},
		})
		flushDone := make(chan error, 1)
		go func() {
			flushDone <- hwStore.Flush(10)
		}()
		<-entered // Gen 10 has been popped (hasPending == false) and is in-flight in saveFn.
		hwStore.Enqueue(4, map[JobKey]JobOverride{
			{Source: "cron", ID: "k"}: {Alias: "StaleGen4", HasAlias: true, Color: "#040404"},
		})
		close(release)
		flushErr := <-flushDone
		if failHighGen && flushErr == nil {
			t.Fatalf("expected simulated failure on Gen10")
		}
		if !failHighGen && flushErr != nil {
			t.Fatalf("unexpected flush error on Gen10: %v", flushErr)
		}
		if err := hwStore.CloseAndFlush(); err != nil {
			t.Fatalf("highwater CloseAndFlush (failHighGen=%v) failed: %v", failHighGen, err)
		}
		muCalls.Lock()
		for _, a := range writtenAliases {
			if a == "StaleGen4" {
				t.Fatalf("stale Gen4 was written during/after in-flight Gen10 (failHighGen=%v): %v", failHighGen, writtenAliases)
			}
		}
		muCalls.Unlock()
		hwLoaded, _, err := hwStore.Load()
		if err != nil || hwLoaded[JobKey{Source: "cron", ID: "k"}].Alias != "Gen10" {
			t.Fatalf("expected Gen10 persisted (failHighGen=%v), got %+v err=%v", failHighGen, hwLoaded, err)
		}
	}

	// 6. Failed async Flush retains the unpersisted snapshot so CloseAndFlush retries and
	// propagates failure if still unpersistable, or recovers if the obstacle clears.
	failDir := filepath.Join(dir, "fail_retry")
	if err := os.Mkdir(failDir, 0o700); err != nil {
		t.Fatalf("mkdir failDir failed: %v", err)
	}
	failPath := filepath.Join(failDir, "config.json")
	// Place a directory at failPath so SaveConfig fails.
	if err := os.Mkdir(failPath, 0o700); err != nil {
		t.Fatalf("mkdir obstacle failed: %v", err)
	}
	failStore, err := NewConfigStore(failPath)
	if err != nil {
		t.Fatalf("NewConfigStore failStore failed: %v", err)
	}
	failStore.Enqueue(1, map[JobKey]JobOverride{
		{Source: "cron", ID: "k"}: {Alias: "Recovered", HasAlias: true, Color: "#224466"},
	})
	if err := failStore.Flush(1); err == nil {
		t.Fatalf("expected initial Flush to fail with directory obstacle")
	}
	// While obstacle remains, CloseAndFlush MUST still return an error (not silent nil).
	if err := failStore.CloseAndFlush(); err == nil {
		t.Fatalf("expected CloseAndFlush to propagate unpersisted failure")
	}
	// Remove obstacle: a subsequent CloseAndFlush retries and recovers the retained edit.
	if err := os.Remove(failPath); err != nil {
		t.Fatalf("remove obstacle failed: %v", err)
	}
	if err := failStore.CloseAndFlush(); err != nil {
		t.Fatalf("expected CloseAndFlush retry to recover once obstacle cleared, got %v", err)
	}
	recLoaded, _, err := failStore.Load()
	if err != nil || recLoaded[JobKey{Source: "cron", ID: "k"}].Alias != "Recovered" {
		t.Fatalf("expected recovered edit on disk, got %+v err=%v", recLoaded, err)
	}

	// 7. Duplicate keys in hand-edited JSON emit a non-fatal warning while keeping latest.
	dupPath := filepath.Join(dir, "dup.json")
	dupJSON := `{"version":1,"overrides":[{"source":"cron","id":"k","alias":"First"},{"source":"cron","id":"k","alias":"Second"}]}`
	if err := os.WriteFile(dupPath, []byte(dupJSON), 0o600); err != nil {
		t.Fatalf("write dup.json failed: %v", err)
	}
	dupLoaded, dupWarns, err := LoadConfig(dupPath)
	if err != nil {
		t.Fatalf("LoadConfig dup.json failed: %v", err)
	}
	if dupLoaded[JobKey{Source: "cron", ID: "k"}].Alias != "Second" || len(dupWarns) != 1 || !strings.Contains(dupWarns[0], "duplicate key") {
		t.Fatalf("expected duplicate key warning and latest value Second, got map=%+v warns=%v", dupLoaded, dupWarns)
	}
}
