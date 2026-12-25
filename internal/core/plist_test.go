package core

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

// encodeTestBplist00 builds a minimal valid Apple binary plist (bplist00) for
// unit/fuzz test fixtures without external dependencies.
func encodeTestBplist00(t *testing.T, objects [][]byte, top uint64) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString("bplist00")
	offsets := make([]uint64, len(objects))
	for i, obj := range objects {
		offsets[i] = uint64(buf.Len())
		buf.Write(obj)
	}
	offsetTableOff := uint64(buf.Len())
	for _, off := range offsets {
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(off))
		buf.Write(b[:])
	}
	var trailer [32]byte
	trailer[6] = 2 // offsetIntSize = 2
	trailer[7] = 1 // objectRefSize = 1
	binary.BigEndian.PutUint64(trailer[8:16], uint64(len(objects)))
	binary.BigEndian.PutUint64(trailer[16:24], top)
	binary.BigEndian.PutUint64(trailer[24:32], offsetTableOff)
	buf.Write(trailer[:])
	return buf.Bytes()
}

func bplistASCII(s string) []byte {
	n := len(s)
	if n < 15 {
		return append([]byte{0x50 | byte(n)}, []byte(s)...)
	}
	if n <= 0xff {
		out := []byte{0x5f, 0x10, byte(n)}
		return append(out, []byte(s)...)
	}
	out := []byte{0x5f, 0x11, byte(n >> 8), byte(n)}
	return append(out, []byte(s)...)
}

func bplistInt1(v byte) []byte {
	return []byte{0x10, v}
}

func bplistInt2(v uint16) []byte {
	return []byte{0x11, byte(v >> 8), byte(v)}
}

func bplistInt8Signed(v int64) []byte {
	var b [9]byte
	b[0] = 0x13
	binary.BigEndian.PutUint64(b[1:], uint64(v))
	return b[:]
}

func TestPhase5_3B_PlistXMLAndBinaryParsingAndAdversarialBounds(t *testing.T) {
	// 1. Valid XML plist with dict, array, int, bool, string, data, date, comments, DOCTYPE.
	xmlSample := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- header comment -->
<plist version="1.0">
<dict>
  <key>Label</key><string>com.example.backup</string>
  <key>Disabled</key><true/>
  <key>StartInterval</key><integer>300</integer>
  <key>StartCalendarInterval</key>
  <array>
    <dict>
      <key>Hour</key><integer>010</integer>
      <key>Minute</key><integer>30</integer>
    </dict>
  </array>
  <key>OpaqueData</key><data>AAAA</data>
  <key>Stamp</key><date>2026-06-01T00:00:00Z</date>
  <key>FloatVal</key><real>1.5</real>
</dict>
</plist>
<!-- trailing comment -->`
	val, err := parsePlist([]byte(xmlSample))
	if err != nil {
		t.Fatalf("parsePlist(XML) failed: %v", err)
	}
	if val.kind != plistDict || val.dictVal["Label"].strVal != "com.example.backup" || !val.dictVal["Disabled"].boolVal || val.dictVal["StartInterval"].intVal != 300 {
		t.Fatalf("unexpected XML plist decode: %+v", val)
	}
	// Leading-zero decimal integer "010" MUST decode as decimal 10 (not octal 8).
	if arr := val.dictVal["StartCalendarInterval"]; arr.kind != plistArray || len(arr.arrVal) != 1 || arr.arrVal[0].dictVal["Hour"].intVal != 10 {
		t.Fatalf("expected decimal 10 for <integer>010</integer>, got %+v", arr)
	}

	// 2. Valid Apple binary plist (bplist00) with ASCII + int + bool + nested dict + negative 8-byte int.
	topDict := []byte{0xD5, 7, 8, 9, 10, 13, 1, 2, 3, 4, 14}
	calDict := []byte{0xD2, 11, 12, 5, 6}
	binData := encodeTestBplist00(t, [][]byte{
		topDict,
		bplistASCII("com.example.bin"),
		calDict,
		{0x08},
		bplistInt2(600),
		bplistInt1(14),
		bplistInt1(45),
		bplistASCII("Label"),
		bplistASCII("StartCalendarInterval"),
		bplistASCII("Disabled"),
		bplistASCII("StartInterval"),
		bplistASCII("Hour"),
		bplistASCII("Minute"),
		bplistASCII("NegVal"),
		bplistInt8Signed(-42),
	}, 0)
	bVal, err := parsePlist(binData)
	if err != nil {
		t.Fatalf("parsePlist(bplist00) failed: %v", err)
	}
	if bVal.kind != plistDict || bVal.dictVal["Label"].strVal != "com.example.bin" || bVal.dictVal["StartInterval"].intVal != 600 || bVal.dictVal["Disabled"].boolVal || bVal.dictVal["NegVal"].intVal != -42 {
		t.Fatalf("unexpected bplist00 decode: %+v", bVal)
	}
	if c := bVal.dictVal["StartCalendarInterval"]; c.kind != plistDict || c.dictVal["Hour"].intVal != 14 || c.dictVal["Minute"].intVal != 45 {
		t.Fatalf("unexpected bplist00 StartCalendarInterval: %+v", c)
	}

	// 3. Adversarial bplist00 reference cycle (array containing itself) MUST fail closed.
	cyclic := encodeTestBplist00(t, [][]byte{{0xA1, 0}}, 0)
	if _, err := parsePlist(cyclic); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle rejection on self-referential bplist00, got err=%v", err)
	}

	// 4. Adversarial XML depth bomb (>16 nested arrays) MUST fail closed.
	deepXML := `<plist version="1.0">` + strings.Repeat("<array>", maxPlistDepth+5) + strings.Repeat("</array>", maxPlistDepth+5) + `</plist>`
	if _, err := parsePlist([]byte(deepXML)); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("expected nesting depth rejection on XML plist, got err=%v", err)
	}

	// 5. Oversized plist (>256 KiB) MUST be rejected before parsing.
	oversized := bytes.Repeat([]byte("a"), maxPlistBytes+1)
	if _, err := parsePlist(oversized); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("expected 256 KiB limit rejection, got err=%v", err)
	}
}

func TestPhase5_3B_M3_M4_PlistStrictTruncationDuplicatesTrailingAndLows(t *testing.T) {
	now := time.Date(2026, time.June, 14, 12, 0, 0, 0, time.UTC)

	// M-3a: XML string > 4096 bytes MUST be rejected (never silently truncated).
	longStr := strings.Repeat("a", maxPlistStringBytes+10)
	xmlOverStr := `<plist version="1.0"><dict><key>Label</key><string>` + longStr + `</string><key>StartInterval</key><integer>60</integer></dict></plist>`
	if _, err := parsePlist([]byte(xmlOverStr)); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("M-3: XML string >4096 must fail closed (not silently truncate), got err=%v", err)
	}
	// M-3b: Two XML keys sharing a 4096-byte prefix MUST fail closed (no prefix collision overwrite).
	keyA := strings.Repeat("k", maxPlistStringBytes) + "A"
	keyB := strings.Repeat("k", maxPlistStringBytes) + "B"
	xmlKeyCollision := `<plist version="1.0"><dict><key>Label</key><string>com.example.ok</string><key>` + keyA + `</key><string>one</string><key>` + keyB + `</key><string>two</string></dict></plist>`
	if _, err := parsePlist([]byte(xmlKeyCollision)); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("M-3: XML key >4096 prefix collision must fail closed, got err=%v", err)
	}
	// M-3c: Duplicate Label keys in XML MUST fail closed (never silent last-wins).
	xmlDupLabel := `<plist version="1.0"><dict><key>Label</key><string>com.example.first</string><key>Label</key><string>com.example.second</string><key>StartInterval</key><integer>60</integer></dict></plist>`
	if _, err := parsePlist([]byte(xmlDupLabel)); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("M-3: XML duplicate Label must fail closed, got err=%v", err)
	}
	if _, _, _, err := ParseLaunchdPlist([]byte(xmlDupLabel), "user-agent", "dup.plist", now); err == nil {
		t.Fatalf("M-3: ParseLaunchdPlist must reject duplicate Label plist")
	}

	// M-3d: bplist00 string > 4096 bytes MUST fail closed (never silently truncated).
	bpOverStr := encodeTestBplist00(t, [][]byte{
		{0xD1, 1, 2},
		bplistASCII("Label"),
		bplistASCII(longStr),
	}, 0)
	if _, err := parsePlist(bpOverStr); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("M-3: bplist00 string >4096 must fail closed, got err=%v", err)
	}
	// M-3e: bplist00 duplicate dictionary keys MUST fail closed (never silent last-wins).
	bpDupLabel := encodeTestBplist00(t, [][]byte{
		{0xD2, 1, 1, 2, 3},
		bplistASCII("Label"),
		bplistASCII("com.example.first"),
		bplistASCII("com.example.second"),
	}, 0)
	if _, err := parsePlist(bpDupLabel); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("M-3: bplist00 duplicate Label must fail closed, got err=%v", err)
	}

	// M-3f: Exact-limit 4096-byte string/key still succeeds cleanly.
	exactStr := strings.Repeat("x", maxPlistStringBytes)
	xmlExact := `<plist version="1.0"><dict><key>Label</key><string>com.example.exact</string><key>Note</key><string>` + exactStr + `</string><key>StartInterval</key><integer>60</integer></dict></plist>`
	if v, err := parsePlist([]byte(xmlExact)); err != nil || len(v.dictVal["Note"].strVal) != maxPlistStringBytes {
		t.Fatalf("M-3 honest boundary: 4096-byte string should succeed, got len=%d err=%v", len(v.dictVal["Note"].strVal), err)
	}

	// M-4: XML document structure strictness (missing </plist>, trailing garbage, second root, prologue junk, namespaces).
	m4Rejects := []struct {
		name string
		xml  string
	}{
		{"missing_close_plist", `<plist version="1.0"><dict><key>Label</key><string>com.example.a</string><key>StartInterval</key><integer>60</integer></dict>`},
		{"second_root_inside_plist", `<plist version="1.0"><dict><key>Label</key><string>com.example.a</string></dict><dict><key>Label</key><string>com.example.b</string></dict></plist>`},
		{"trailing_garbage_text", `<plist version="1.0"><dict><key>Label</key><string>com.example.a</string></dict></plist>GARBAGE`},
		{"trailing_second_document", `<plist version="1.0"><dict><key>Label</key><string>com.example.a</string></dict></plist><plist version="1.0"><dict/></plist>`},
		{"prologue_junk", `JUNK<plist version="1.0"><dict><key>Label</key><string>com.example.a</string></dict></plist>`},
		{"default_namespace", `<plist xmlns="http://evil.example/ns" version="1.0"><dict><key>Label</key><string>com.example.a</string></dict></plist>`},
		{"prefixed_namespace", `<p:plist xmlns:p="http://evil.example/ns" version="1.0"><p:dict/></p:plist>`},
		{"unused_xmlns_attr", `<plist xmlns:x="http://evil.example/ns" version="1.0"><dict><key>Label</key><string>com.example.a</string></dict></plist>`},
		{"truncated_mid_value", `<plist version="1.0"><dict><key>Label</key><string>com.example.a`},
		{"true_with_body_junk", `<plist version="1.0"><dict><key>Disabled</key><true>junk</true></dict></plist>`},
		{"hex_integer", `<plist version="1.0"><dict><key>StartInterval</key><integer>0x10</integer></dict></plist>`},
		{"binary_integer", `<plist version="1.0"><dict><key>StartInterval</key><integer>0b10</integer></dict></plist>`},
		{"underscore_integer", `<plist version="1.0"><dict><key>StartInterval</key><integer>1_000</integer></dict></plist>`},
		{"bad_real_nan", `<plist version="1.0"><dict><key>R</key><real>NaN</real></dict></plist>`},
		{"bad_date", `<plist version="1.0"><dict><key>D</key><date>not-a-date</date></dict></plist>`},
		{"bad_data_chars", `<plist version="1.0"><dict><key>B</key><data>not!base64$</data></dict></plist>`},
	}
	for _, tc := range m4Rejects {
		if _, err := parsePlist([]byte(tc.xml)); err == nil {
			t.Fatalf("M-4/%s: expected rejection, but parsed cleanly: %s", tc.name, tc.xml)
		}
		if _, hasSched, _, err := ParseLaunchdPlist([]byte(tc.xml), "user-agent", tc.name+".plist", now); err == nil || hasSched {
			t.Fatalf("M-4/%s: ParseLaunchdPlist must reject, got hasSched=%v err=%v", tc.name, hasSched, err)
		}
	}

	// Low: Malformed XML integer error MUST NOT echo raw attacker/secret text.
	xmlSecretInt := `<plist version="1.0"><dict><key>Label</key><string>com.example.ok</string><key>Bad</key><integer>sk-live-ParserSecretCanary999</integer></dict></plist>`
	_, err := parsePlist([]byte(xmlSecretInt))
	if err == nil {
		t.Fatal("expected invalid integer error")
	}
	if strings.Contains(err.Error(), "ParserSecretCanary999") {
		t.Fatalf("parser error leaked raw integer secret: %v", err)
	}

	// Low: bplist00 DAG amplification (1x 4096-byte string referenced 200 times -> ~819 KiB > 512 KiB budget) MUST fail closed.
	bigChunk := bplistASCII(strings.Repeat("D", maxPlistStringBytes))
	arrHeader := []byte{0xAF, 0x10, 200}
	for i := 0; i < 200; i++ {
		arrHeader = append(arrHeader, 1) // all 200 array slots reference object 1
	}
	dagBplist := encodeTestBplist00(t, [][]byte{arrHeader, bigChunk}, 0)
	if _, err := parsePlist(dagBplist); err == nil || !strings.Contains(err.Error(), "decoded byte budget") {
		t.Fatalf("Low DAG bomb: expected decoded byte budget rejection, got err=%v", err)
	}

	// Low: bplist00 extended-length reading past offsetTable MUST fail closed.
	// Object 0 sits 2 bytes before offsetTable: [0x5f, 0x11] where 2-byte extended count would overlap offsetTable!
	var overlapBuf bytes.Buffer
	overlapBuf.WriteString("bplist00")
	overlapBuf.Write([]byte{0x5f, 0x11}) // off=8, len=2, offsetTable=10 -> readDataUintAt(10, 2) overlaps offsetTable!
	offTab := uint64(overlapBuf.Len())
	overlapBuf.Write([]byte{0x08}) // 1-byte offset entry = 8
	var tr [32]byte
	tr[6] = 1
	tr[7] = 1
	binary.BigEndian.PutUint64(tr[8:16], 1)
	binary.BigEndian.PutUint64(tr[16:24], 0)
	binary.BigEndian.PutUint64(tr[24:32], offTab)
	overlapBuf.Write(tr[:])
	if _, err := parsePlist(overlapBuf.Bytes()); err == nil {
		t.Fatal("Low bplist extended-length offset-table overlap must be rejected")
	}

	// Low: bplist00 trailing gap between offset table and trailer MUST be rejected.
	gapBplist := encodeTestBplist00(t, [][]byte{{0xD1, 1, 2}, bplistASCII("Label"), bplistASCII("ok")}, 0)
	// Insert 4 junk bytes between offset table and trailer (preserving offsetTableOffset, breaking contiguity).
	trailerStart := len(gapBplist) - 32
	withGap := append(append([]byte{}, gapBplist[:trailerStart]...), []byte{0, 0, 0, 0}...)
	withGap = append(withGap, gapBplist[trailerStart:]...)
	if _, err := parsePlist(withGap); err == nil {
		t.Fatal("M-4/Low: bplist00 gap between offset table and trailer must be rejected")
	}

	// Low parser tails: prologue PI/directive strictness, Unicode whitespace rejection,
	// arbitrary element attributes rejection, bplist00 0x5 non-ASCII and 0x6 unpaired surrogate rejection.
	lowXMLRejects := []struct {
		name string
		xml  string
	}{
		{"arbitrary_prologue_pi", `<?evil target?><plist version="1.0"><dict><key>Label</key><string>com.example.a</string></dict></plist>`},
		{"duplicate_xml_decl", `<?xml version="1.0"?><?xml version="1.0"?><plist version="1.0"><dict/></plist>`},
		{"entity_directive", `<!ENTITY foo "bar"><plist version="1.0"><dict/></plist>`},
		{"internal_dtd_subset", `<!DOCTYPE plist [<!ENTITY x "y">]><plist version="1.0"><dict/></plist>`},
		{"unicode_nbsp_in_dict", `<plist version="1.0"><dict>` + "\u00A0" + `<key>Label</key><string>com.example.a</string></dict></plist>`},
		{"unicode_nbsp_in_int", `<plist version="1.0"><dict><key>StartInterval</key><integer>` + "\u00A060" + `</integer></dict></plist>`},
		{"extra_plist_attr", `<plist version="1.0" extra="1"><dict/></plist>`},
		{"attr_on_string", `<plist version="1.0"><dict><key>Label</key><string foo="bar">com.example.a</string></dict></plist>`},
		{"attr_on_dict", `<plist version="1.0"><dict id="1"/></plist>`},
	}
	for _, tc := range lowXMLRejects {
		if _, err := parsePlist([]byte(tc.xml)); err == nil {
			t.Fatalf("Low parser/%s: expected rejection, but parsed cleanly", tc.name)
		}
	}
	// bplist00 0x5 non-ASCII UTF-8 byte rejected.
	bpNonASCII := encodeTestBplist00(t, [][]byte{
		{0xD1, 1, 2},
		bplistASCII("Label"),
		{0x53, 'a', 0xC3, 0xA9}, // UTF-8 "aé" inside ASCII marker 0x5
	}, 0)
	if _, err := parsePlist(bpNonASCII); err == nil {
		t.Fatal("Low parser: bplist00 0x5 marker with non-ASCII byte must be rejected")
	}
	// bplist00 0x6 unpaired UTF-16 high surrogate rejected.
	bpUnpairedSurr := encodeTestBplist00(t, [][]byte{
		{0xD1, 1, 2},
		bplistASCII("Label"),
		{0x61, 0xD8, 0x00}, // single unpaired high surrogate U+D800
	}, 0)
	if _, err := parsePlist(bpUnpairedSurr); err == nil {
		t.Fatal("Low parser: bplist00 0x6 marker with unpaired UTF-16 surrogate must be rejected")
	}
	// Honest valid bplist00 0x6 UTF-16BE string (including non-ASCII BMP char) still parses cleanly.
	bpValidUTF16 := encodeTestBplist00(t, [][]byte{
		{0xD1, 1, 2},
		bplistASCII("Label"),
		{0x62, 0x00, 'a', 0x00, 0xE9}, // "aé"
	}, 0)
	if v, err := parsePlist(bpValidUTF16); err != nil || v.dictVal["Label"].strVal != "aé" {
		t.Fatalf("Low parser honest UTF-16BE failed: v=%+v err=%v", v, err)
	}
}

func FuzzParsePlist(f *testing.F) {
	f.Add([]byte(`<plist version="1.0"><dict><key>Label</key><string>com.example.test</string><key>StartCalendarInterval</key><dict><key>Hour</key><integer>9</integer><key>Minute</key><integer>0</integer></dict></dict></plist>`))
	f.Add([]byte("bplist00\xd1\x01\x02\x55Label\x54test\x08\x0b\x11\x00\x00\x00\x00\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x16"))
	f.Add([]byte("bplist00"))
	// M-3 / M-4 adversarial seeds:
	f.Add([]byte(`<plist version="1.0"><dict><key>Label</key><string>a</string><key>Label</key><string>b</string></dict></plist>`))
	f.Add([]byte(`<plist version="1.0"><dict><key>Label</key><string>a</string></dict>`))
	f.Add([]byte(`<plist version="1.0"><dict><key>Label</key><string>a</string></dict></plist><extra/>`))
	f.Add([]byte(`<plist xmlns="http://example.com"><dict><key>N</key><integer>010</integer></dict></plist>`))
	f.Add([]byte(`<plist version="1.0"><dict><key>T</key><true>junk</true><key>N</key><integer>0x10</integer></dict></plist>`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxPlistBytes+64 {
			return
		}
		_, _ = parsePlist(data)
	})
}
