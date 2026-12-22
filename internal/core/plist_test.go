package core

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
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
	if len(s) < 15 {
		return append([]byte{0x50 | byte(len(s))}, []byte(s)...)
	}
	out := []byte{0x5f, 0x10, byte(len(s))}
	return append(out, []byte(s)...)
}

func bplistInt1(v byte) []byte {
	return []byte{0x10, v}
}

func bplistInt2(v uint16) []byte {
	return []byte{0x11, byte(v >> 8), byte(v)}
}

func TestPhase5_3B_PlistXMLAndBinaryParsingAndAdversarialBounds(t *testing.T) {
	// 1. Valid XML plist with dict, array, int, bool, string, data, date.
	xmlSample := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.example.backup</string>
  <key>Disabled</key><true/>
  <key>StartInterval</key><integer>300</integer>
  <key>StartCalendarInterval</key>
  <array>
    <dict>
      <key>Hour</key><integer>9</integer>
      <key>Minute</key><integer>30</integer>
    </dict>
  </array>
  <key>OpaqueData</key><data>AAAA</data>
  <key>Stamp</key><date>2026-06-01T00:00:00Z</date>
</dict>
</plist>`
	val, err := parsePlist([]byte(xmlSample))
	if err != nil {
		t.Fatalf("parsePlist(XML) failed: %v", err)
	}
	if val.kind != plistDict || val.dictVal["Label"].strVal != "com.example.backup" || !val.dictVal["Disabled"].boolVal || val.dictVal["StartInterval"].intVal != 300 {
		t.Fatalf("unexpected XML plist decode: %+v", val)
	}
	if arr := val.dictVal["StartCalendarInterval"]; arr.kind != plistArray || len(arr.arrVal) != 1 || arr.arrVal[0].dictVal["Hour"].intVal != 9 {
		t.Fatalf("unexpected StartCalendarInterval decode: %+v", arr)
	}

	// 2. Valid Apple binary plist (bplist00) with UTF-16BE string + extended ASCII + int + bool + nested dict.
	// Object 0: top dict {Label: 1, StartCalendarInterval: 2, Disabled: 3, StartInterval: 4}
	// Object 1: ASCII "com.example.bin"
	// Object 2: dict {Hour: 5, Minute: 6}
	// Object 3: false (0x08)
	// Object 4: int 600
	// Object 5: int 14
	// Object 6: int 45
	// Keys: 7="Label", 8="StartCalendarInterval", 9="Disabled", 10="StartInterval", 11="Hour", 12="Minute"
	topDict := []byte{0xD4, 7, 8, 9, 10, 1, 2, 3, 4}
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
	}, 0)
	bVal, err := parsePlist(binData)
	if err != nil {
		t.Fatalf("parsePlist(bplist00) failed: %v", err)
	}
	if bVal.kind != plistDict || bVal.dictVal["Label"].strVal != "com.example.bin" || bVal.dictVal["StartInterval"].intVal != 600 || bVal.dictVal["Disabled"].boolVal {
		t.Fatalf("unexpected bplist00 decode: %+v", bVal)
	}
	if c := bVal.dictVal["StartCalendarInterval"]; c.kind != plistDict || c.dictVal["Hour"].intVal != 14 || c.dictVal["Minute"].intVal != 45 {
		t.Fatalf("unexpected bplist00 StartCalendarInterval: %+v", c)
	}

	// 3. Adversarial bplist00 reference cycle (array containing itself) MUST fail closed!
	cyclic := encodeTestBplist00(t, [][]byte{{0xA1, 0}}, 0)
	if _, err := parsePlist(cyclic); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("expected cycle rejection on self-referential bplist00, got err=%v", err)
	}

	// 4. Adversarial XML depth bomb (>16 nested arrays) MUST fail closed!
	deepXML := `<plist version="1.0">` + strings.Repeat("<array>", maxPlistDepth+5) + strings.Repeat("</array>", maxPlistDepth+5) + `</plist>`
	if _, err := parsePlist([]byte(deepXML)); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("expected nesting depth rejection on XML plist, got err=%v", err)
	}

	// 5. Oversized plist (>256 KiB) MUST be rejected before parsing!
	oversized := bytes.Repeat([]byte("a"), maxPlistBytes+1)
	if _, err := parsePlist(oversized); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("expected 256 KiB limit rejection, got err=%v", err)
	}
}

func FuzzParsePlist(f *testing.F) {
	f.Add([]byte(`<plist version="1.0"><dict><key>Label</key><string>com.example.test</string><key>StartCalendarInterval</key><dict><key>Hour</key><integer>9</integer><key>Minute</key><integer>0</integer></dict></dict></plist>`))
	f.Add([]byte("bplist00\xd1\x01\x02\x55Label\x54test\x08\x0b\x11\x00\x00\x00\x00\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x16"))
	f.Add([]byte("bplist00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxPlistBytes+64 {
			return
		}
		_, _ = parsePlist(data)
	})
}
