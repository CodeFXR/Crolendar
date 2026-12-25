package core

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	maxPlistBytes        = 256 * 1024 // 256 KiB raw plist file ceiling
	maxPlistDepth        = 16         // recursion depth ceiling
	maxPlistNodes        = 4096       // total decoded objects/elements ceiling
	maxPlistStringBytes  = 4096       // strict single string/key UTF-8 byte ceiling (no silent truncation)
	maxPlistDecodedBytes = 512 * 1024 // 512 KiB DAG byte-budget ceiling (counts plistNodeOverhead per visited node + decoded string/key UTF-8 bytes; skipped <data>/<date>/UID payloads count per-node overhead only)
	plistNodeOverhead    = 64         // per-node accounting overhead toward maxPlistDecodedBytes
)

type plistKind uint8

const (
	plistNull plistKind = iota
	plistBool
	plistInt
	plistReal
	plistString
	plistArray
	plistDict
	plistSkipped // <data> or <date> payload validated and intentionally not retained
)

type plistValue struct {
	kind    plistKind
	boolVal bool
	intVal  int64
	strVal  string
	arrVal  []plistValue
	dictVal map[string]plistValue
}

// parsePlist decodes either an Apple binary property list ("bplist00") or an
// XML property list (<plist>) strictly within bounded memory, depth, node,
// decoded-byte, and cycle limits using zero third-party dependencies.
//
// Whole-file strict policy (uniform across XML and bplist00):
//   - Strings or dictionary keys exceeding maxPlistStringBytes (4096 B) fail closed
//     (never silently truncated).
//   - Duplicate dictionary keys fail closed (never silent last-wins).
//   - XML namespaces, non-whitespace prologue/trailing content, missing </plist>,
//     and second root values fail closed.
//   - Parser errors never echo raw attacker-controlled scalar values.
func parsePlist(data []byte) (plistValue, error) {
	if len(data) == 0 {
		return plistValue{}, errors.New("empty plist")
	}
	if len(data) > maxPlistBytes {
		return plistValue{}, fmt.Errorf("plist exceeds %d-byte limit", maxPlistBytes)
	}
	if len(data) >= 8 && bytes.Equal(data[:8], []byte("bplist00")) {
		return parseBinaryPlist(data)
	}
	return parseXMLPlist(data)
}

// -----------------------------------------------------------------------------
// Pure-Go Bounded XML Plist Parser
// -----------------------------------------------------------------------------

type xmlPlistState struct {
	nodes        int
	decodedBytes int
}

func (s *xmlPlistState) accountNode(extraBytes int) error {
	s.nodes++
	if s.nodes > maxPlistNodes {
		return fmt.Errorf("xml plist exceeds max node count (%d)", maxPlistNodes)
	}
	s.decodedBytes += plistNodeOverhead + extraBytes
	if s.decodedBytes > maxPlistDecodedBytes {
		return fmt.Errorf("xml plist exceeds max decoded byte budget (%d)", maxPlistDecodedBytes)
	}
	return nil
}

func isXMLASCIIWhitespaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

func isXMLASCIIWhitespaceOnly(b []byte) bool {
	for _, c := range b {
		if !isXMLASCIIWhitespaceByte(c) {
			return false
		}
	}
	return true
}

func trimXMLASCIIWhitespace(s string) string {
	start := 0
	for start < len(s) && isXMLASCIIWhitespaceByte(s[start]) {
		start++
	}
	end := len(s)
	for end > start && isXMLASCIIWhitespaceByte(s[end-1]) {
		end--
	}
	return s[start:end]
}

func validateXMLElementAttrs(name xml.Name, attrs []xml.Attr, allowPlistVersion bool) error {
	if name.Space != "" {
		return errors.New("xml plist namespaces are not allowed")
	}
	for _, attr := range attrs {
		if attr.Name.Space == "xmlns" || attr.Name.Local == "xmlns" || attr.Name.Space != "" {
			return errors.New("xml plist namespaces are not allowed")
		}
		if allowPlistVersion && attr.Name.Local == "version" {
			continue
		}
		return errors.New("unexpected xml plist element attribute")
	}
	return nil
}

func isAllowedXMLDoctypeDirective(d xml.Directive) bool {
	s := trimXMLASCIIWhitespace(string(d))
	if !strings.HasPrefix(s, "DOCTYPE") {
		return false
	}
	if len(s) <= len("DOCTYPE") || !isXMLASCIIWhitespaceByte(s[len("DOCTYPE")]) {
		return false
	}
	// Reject internal DTD subsets (`<!DOCTYPE plist [ ... ]>`).
	if strings.ContainsRune(s, '[') {
		return false
	}
	return true
}

func parseXMLPlist(data []byte) (plistValue, error) {
	if !utf8.Valid(data) {
		return plistValue{}, errors.New("xml plist contains invalid UTF-8")
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	dec.Entity = map[string]string{} // disable custom XML entity expansion

	var st xmlPlistState

	// 1. Prologue: allow only a single <?xml ...?> declaration, a single
	// <!DOCTYPE ...> without internal DTD subset, comments, and ASCII XML 1.0
	// whitespace before the single <plist> root element.
	seenXMLDecl := false
	seenDoctype := false
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return plistValue{}, errors.New("missing <plist> root element")
			}
			return plistValue{}, errors.New("malformed xml plist prologue")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := validateXMLElementAttrs(t.Name, t.Attr, true); err != nil {
				return plistValue{}, err
			}
			if t.Name.Local != "plist" {
				return plistValue{}, errors.New("unexpected xml root element (expected <plist>)")
			}
			goto foundRoot
		case xml.CharData:
			if !isXMLASCIIWhitespaceOnly(t) {
				return plistValue{}, errors.New("unexpected character data in xml plist prologue")
			}
		case xml.ProcInst:
			if t.Target != "xml" || seenXMLDecl || seenDoctype {
				return plistValue{}, errors.New("unexpected xml processing instruction in plist prologue")
			}
			seenXMLDecl = true
		case xml.Directive:
			if seenDoctype || !isAllowedXMLDoctypeDirective(t) {
				return plistValue{}, errors.New("unexpected xml directive in plist prologue")
			}
			seenDoctype = true
		case xml.Comment:
			// Comments in XML prologue are permitted.
		case xml.EndElement:
			return plistValue{}, errors.New("unexpected closing element in xml plist prologue")
		}
	}

foundRoot:
	// 2. Expect exactly one root value element inside <plist>...</plist>.
	var rootVal plistValue
	hasRootVal := false
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return plistValue{}, errors.New("unclosed <plist> root element")
			}
			return plistValue{}, errors.New("malformed xml plist root")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if err := validateXMLElementAttrs(t.Name, t.Attr, false); err != nil {
				return plistValue{}, err
			}
			if hasRootVal {
				return plistValue{}, errors.New("multiple root values inside <plist>")
			}
			val, err := decodeXMLPlistElement(dec, t.Name.Local, 0, &st)
			if err != nil {
				return plistValue{}, err
			}
			rootVal = val
			hasRootVal = true
		case xml.EndElement:
			if err := validateXMLElementAttrs(t.Name, nil, false); err != nil {
				return plistValue{}, err
			}
			if t.Name.Local != "plist" {
				return plistValue{}, errors.New("mismatched closing element inside <plist>")
			}
			if !hasRootVal {
				return plistValue{}, errors.New("empty <plist> element")
			}
			goto afterRootClose
		case xml.CharData:
			if !isXMLASCIIWhitespaceOnly(t) {
				return plistValue{}, errors.New("unexpected character data inside <plist>")
			}
		case xml.Comment:
			// Comments inside <plist> are permitted.
		case xml.ProcInst, xml.Directive:
			return plistValue{}, errors.New("unexpected xml directive inside <plist>")
		}
	}

afterRootClose:
	// 3. Trailing content after </plist>: allow only ASCII XML whitespace and comments until EOF.
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return rootVal, nil
			}
			return plistValue{}, errors.New("malformed trailing content after </plist>")
		}
		switch t := tok.(type) {
		case xml.CharData:
			if !isXMLASCIIWhitespaceOnly(t) {
				return plistValue{}, errors.New("unexpected trailing character data after </plist>")
			}
		case xml.Comment:
			// Trailing comments after </plist> are permitted.
		default:
			return plistValue{}, errors.New("unexpected trailing element or directive after </plist>")
		}
	}
}

func decodeXMLPlistElement(dec *xml.Decoder, tag string, depth int, st *xmlPlistState) (plistValue, error) {
	if depth > maxPlistDepth {
		return plistValue{}, fmt.Errorf("xml plist exceeds max nesting depth (%d)", maxPlistDepth)
	}
	if err := st.accountNode(0); err != nil {
		return plistValue{}, err
	}

	switch tag {
	case "true":
		if err := requireEmptyXMLElementBody(dec, tag); err != nil {
			return plistValue{}, err
		}
		return plistValue{kind: plistBool, boolVal: true}, nil
	case "false":
		if err := requireEmptyXMLElementBody(dec, tag); err != nil {
			return plistValue{}, err
		}
		return plistValue{kind: plistBool, boolVal: false}, nil
	case "string":
		s, err := readXMLTextStrict(dec, tag, maxPlistStringBytes)
		if err != nil {
			return plistValue{}, err
		}
		st.decodedBytes += len(s)
		if st.decodedBytes > maxPlistDecodedBytes {
			return plistValue{}, fmt.Errorf("xml plist exceeds max decoded byte budget (%d)", maxPlistDecodedBytes)
		}
		return plistValue{kind: plistString, strVal: s}, nil
	case "integer":
		s, err := readXMLTextStrict(dec, tag, 64)
		if err != nil {
			return plistValue{}, err
		}
		v, err := parseStrictDecimalInt64(trimXMLASCIIWhitespace(s))
		if err != nil {
			return plistValue{}, errors.New("invalid xml plist integer")
		}
		return plistValue{kind: plistInt, intVal: v}, nil
	case "real":
		s, err := readXMLTextStrict(dec, tag, 64)
		if err != nil {
			return plistValue{}, err
		}
		trimmed := trimXMLASCIIWhitespace(s)
		if trimmed == "" {
			return plistValue{}, errors.New("invalid xml plist real")
		}
		fv, err := strconv.ParseFloat(trimmed, 64)
		if err != nil || math.IsNaN(fv) || math.IsInf(fv, 0) {
			return plistValue{}, errors.New("invalid xml plist real")
		}
		return plistValue{kind: plistReal}, nil
	case "date":
		s, err := readXMLTextStrict(dec, tag, 64)
		if err != nil {
			return plistValue{}, err
		}
		if _, err := time.Parse(time.RFC3339, trimXMLASCIIWhitespace(s)); err != nil {
			return plistValue{}, errors.New("invalid xml plist date")
		}
		return plistValue{kind: plistSkipped}, nil
	case "data":
		if err := validateXMLBase64Body(dec, tag); err != nil {
			return plistValue{}, err
		}
		return plistValue{kind: plistSkipped}, nil
	case "array":
		var items []plistValue
		for {
			tok, err := dec.Token()
			if err != nil {
				return plistValue{}, errors.New("malformed xml plist array")
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if err := validateXMLElementAttrs(t.Name, t.Attr, false); err != nil {
					return plistValue{}, err
				}
				v, err := decodeXMLPlistElement(dec, t.Name.Local, depth+1, st)
				if err != nil {
					return plistValue{}, err
				}
				items = append(items, v)
			case xml.EndElement:
				if err := validateXMLElementAttrs(t.Name, nil, false); err != nil {
					return plistValue{}, err
				}
				if t.Name.Local == "array" {
					return plistValue{kind: plistArray, arrVal: items}, nil
				}
				return plistValue{}, errors.New("mismatched closing tag inside <array>")
			case xml.CharData:
				if !isXMLASCIIWhitespaceOnly(t) {
					return plistValue{}, errors.New("unexpected character data inside <array>")
				}
			case xml.Comment:
			default:
				return plistValue{}, errors.New("unexpected xml token inside <array>")
			}
		}
	case "dict":
		m := make(map[string]plistValue)
		var pendingKey string
		hasKey := false
		for {
			tok, err := dec.Token()
			if err != nil {
				return plistValue{}, errors.New("malformed xml plist dict")
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if err := validateXMLElementAttrs(t.Name, t.Attr, false); err != nil {
					return plistValue{}, err
				}
				if !hasKey {
					if t.Name.Local != "key" {
						return plistValue{}, errors.New("expected <key> inside <dict>")
					}
					if err := st.accountNode(0); err != nil {
						return plistValue{}, err
					}
					k, err := readXMLTextStrict(dec, "key", maxPlistStringBytes)
					if err != nil {
						return plistValue{}, err
					}
					st.decodedBytes += len(k)
					if st.decodedBytes > maxPlistDecodedBytes {
						return plistValue{}, fmt.Errorf("xml plist exceeds max decoded byte budget (%d)", maxPlistDecodedBytes)
					}
					if _, dup := m[k]; dup {
						return plistValue{}, errors.New("xml plist duplicate dictionary key")
					}
					pendingKey = k
					hasKey = true
				} else {
					if t.Name.Local == "key" {
						return plistValue{}, errors.New("unexpected consecutive <key> inside <dict>")
					}
					v, err := decodeXMLPlistElement(dec, t.Name.Local, depth+1, st)
					if err != nil {
						return plistValue{}, err
					}
					m[pendingKey] = v
					pendingKey = ""
					hasKey = false
				}
			case xml.EndElement:
				if err := validateXMLElementAttrs(t.Name, nil, false); err != nil {
					return plistValue{}, err
				}
				if t.Name.Local == "dict" {
					if hasKey {
						return plistValue{}, errors.New("dangling <key> without value in <dict>")
					}
					return plistValue{kind: plistDict, dictVal: m}, nil
				}
				return plistValue{}, errors.New("mismatched closing tag inside <dict>")
			case xml.CharData:
				if !isXMLASCIIWhitespaceOnly(t) {
					return plistValue{}, errors.New("unexpected character data inside <dict>")
				}
			case xml.Comment:
			default:
				return plistValue{}, errors.New("unexpected xml token inside <dict>")
			}
		}
	default:
		return plistValue{}, errors.New("unsupported xml plist element")
	}
}

// parseStrictDecimalInt64 parses a base-10 signed integer with optional leading
// '+' or '-' and ASCII digits only (rejects octal 010 misinterpretation via
// base-0, 0x hex, 0b binary, and underscore separators).
func parseStrictDecimalInt64(s string) (int64, error) {
	if s == "" {
		return 0, errors.New("empty integer")
	}
	start := 0
	if s[0] == '+' || s[0] == '-' {
		start = 1
	}
	if start >= len(s) {
		return 0, errors.New("missing digits")
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-decimal digit")
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

// readXMLTextStrict reads the full character data of <tag>...</tag>, failing
// closed (never silently truncating) if the payload exceeds limit bytes.
func readXMLTextStrict(dec *xml.Decoder, tag string, limit int) (string, error) {
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", fmt.Errorf("malformed xml plist <%s>", tag)
		}
		switch t := tok.(type) {
		case xml.CharData:
			if b.Len()+len(t) > limit {
				return "", fmt.Errorf("xml plist <%s> exceeds %d-byte limit", tag, limit)
			}
			b.Write(t)
		case xml.EndElement:
			if err := validateXMLElementAttrs(t.Name, nil, false); err != nil {
				return "", err
			}
			if t.Name.Local == tag {
				return b.String(), nil
			}
			return "", fmt.Errorf("mismatched closing tag for <%s>", tag)
		case xml.StartElement:
			return "", fmt.Errorf("unexpected nested element inside <%s>", tag)
		case xml.Comment:
		default:
			return "", fmt.Errorf("unexpected xml token inside <%s>", tag)
		}
	}
}

func requireEmptyXMLElementBody(dec *xml.Decoder, tag string) error {
	for {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("malformed xml plist <%s>", tag)
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if err := validateXMLElementAttrs(t.Name, nil, false); err != nil {
				return err
			}
			if t.Name.Local == tag {
				return nil
			}
			return fmt.Errorf("mismatched closing tag for <%s>", tag)
		case xml.CharData:
			if !isXMLASCIIWhitespaceOnly(t) {
				return fmt.Errorf("unexpected text inside <%s>", tag)
			}
		case xml.Comment:
		default:
			return fmt.Errorf("unexpected nested content inside <%s>", tag)
		}
	}
}

func validateXMLBase64Body(dec *xml.Decoder, tag string) error {
	for {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("malformed xml plist <%s>", tag)
		}
		switch t := tok.(type) {
		case xml.CharData:
			for _, c := range t {
				ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
					c == '+' || c == '/' || c == '=' || c == ' ' || c == '\t' || c == '\r' || c == '\n'
				if !ok {
					return errors.New("invalid xml plist data")
				}
			}
		case xml.EndElement:
			if err := validateXMLElementAttrs(t.Name, nil, false); err != nil {
				return err
			}
			if t.Name.Local == tag {
				return nil
			}
			return fmt.Errorf("mismatched closing tag for <%s>", tag)
		case xml.Comment:
		default:
			return fmt.Errorf("unexpected nested content inside <%s>", tag)
		}
	}
}

// -----------------------------------------------------------------------------
// Pure-Go Bounded Binary Plist (bplist00) Parser
// -----------------------------------------------------------------------------

type bplistParser struct {
	data          []byte
	offsetIntSize int
	objectRefSize int
	numObjects    uint64
	offsetTable   uint64
	inStack       []bool
	decodedNodes  int
	decodedBytes  int
}

func parseBinaryPlist(data []byte) (plistValue, error) {
	if len(data) < 40 {
		return plistValue{}, errors.New("binary plist too short")
	}
	trailer := data[len(data)-32:]
	offsetIntSize := int(trailer[6])
	objectRefSize := int(trailer[7])
	if !isValidBplistIntSize(offsetIntSize) || !isValidBplistIntSize(objectRefSize) {
		return plistValue{}, errors.New("binary plist invalid trailer integer size")
	}
	numObjects := binary.BigEndian.Uint64(trailer[8:16])
	topObject := binary.BigEndian.Uint64(trailer[16:24])
	offsetTableOffset := binary.BigEndian.Uint64(trailer[24:32])

	if numObjects == 0 || numObjects > maxPlistNodes {
		return plistValue{}, fmt.Errorf("binary plist object count %d out of bounds (1..%d)", numObjects, maxPlistNodes)
	}
	if topObject >= numObjects {
		return plistValue{}, errors.New("binary plist top object out of bounds")
	}
	trailerStart := uint64(len(data) - 32)
	if offsetTableOffset < 8 || offsetTableOffset >= trailerStart {
		return plistValue{}, errors.New("binary plist offset table out of bounds")
	}
	tableBytes := numObjects * uint64(offsetIntSize)
	if tableBytes/uint64(offsetIntSize) != numObjects || tableBytes != trailerStart-offsetTableOffset {
		return plistValue{}, errors.New("binary plist offset table size mismatch")
	}

	bp := &bplistParser{
		data:          data,
		offsetIntSize: offsetIntSize,
		objectRefSize: objectRefSize,
		numObjects:    numObjects,
		offsetTable:   offsetTableOffset,
		inStack:       make([]bool, numObjects),
	}
	return bp.decodeObject(topObject, 0)
}

func isValidBplistIntSize(sz int) bool {
	return sz == 1 || sz == 2 || sz == 4 || sz == 8
}

func (p *bplistParser) readUintBounded(off uint64, size int, limit uint64) (uint64, error) {
	if off > limit || uint64(size) > limit-off {
		return 0, errors.New("binary plist read out of bounds")
	}
	b := p.data[off : off+uint64(size)]
	switch size {
	case 1:
		return uint64(b[0]), nil
	case 2:
		return uint64(binary.BigEndian.Uint16(b)), nil
	case 4:
		return uint64(binary.BigEndian.Uint32(b)), nil
	case 8:
		return binary.BigEndian.Uint64(b), nil
	default:
		return 0, errors.New("binary plist unsupported integer width")
	}
}

func (p *bplistParser) readDataUintAt(off uint64, size int) (uint64, error) {
	return p.readUintBounded(off, size, p.offsetTable)
}

func (p *bplistParser) objectOffset(ref uint64) (uint64, error) {
	if ref >= p.numObjects {
		return 0, errors.New("binary plist object ref out of bounds")
	}
	entryOff := p.offsetTable + ref*uint64(p.offsetIntSize)
	objOff, err := p.readUintBounded(entryOff, p.offsetIntSize, uint64(len(p.data)-32))
	if err != nil {
		return 0, err
	}
	if objOff < 8 || objOff >= p.offsetTable {
		return 0, errors.New("binary plist object offset out of data section")
	}
	return objOff, nil
}

func (p *bplistParser) readCount(off uint64, low byte) (count uint64, nextOff uint64, err error) {
	if low != 0x0f {
		return uint64(low), off, nil
	}
	if off >= p.offsetTable {
		return 0, 0, errors.New("binary plist extended length out of bounds")
	}
	marker := p.data[off]
	if marker>>4 != 0x1 {
		return 0, 0, errors.New("binary plist expected integer marker for extended length")
	}
	exp := marker & 0x0f
	if exp > 3 {
		return 0, 0, errors.New("binary plist extended length integer too wide")
	}
	intSize := 1 << exp
	val, err := p.readDataUintAt(off+1, intSize)
	if err != nil {
		return 0, 0, errors.New("binary plist extended length out of bounds")
	}
	if val > maxPlistBytes {
		return 0, 0, errors.New("binary plist extended length exceeds cap")
	}
	return val, off + 1 + uint64(intSize), nil
}

func (p *bplistParser) accountDecodedBytes(extra int) error {
	p.decodedBytes += extra
	if p.decodedBytes > maxPlistDecodedBytes {
		return fmt.Errorf("binary plist exceeds max decoded byte budget (%d)", maxPlistDecodedBytes)
	}
	return nil
}

func (p *bplistParser) decodeObject(ref uint64, depth int) (plistValue, error) {
	if depth > maxPlistDepth {
		return plistValue{}, fmt.Errorf("binary plist exceeds max nesting depth (%d)", maxPlistDepth)
	}
	p.decodedNodes++
	if p.decodedNodes > maxPlistNodes {
		return plistValue{}, fmt.Errorf("binary plist exceeds max node count (%d)", maxPlistNodes)
	}
	if err := p.accountDecodedBytes(plistNodeOverhead); err != nil {
		return plistValue{}, err
	}
	if ref >= p.numObjects {
		return plistValue{}, errors.New("binary plist object ref out of bounds")
	}
	if p.inStack[ref] {
		return plistValue{}, errors.New("binary plist contains reference cycle")
	}
	p.inStack[ref] = true
	defer func() { p.inStack[ref] = false }()

	off, err := p.objectOffset(ref)
	if err != nil {
		return plistValue{}, err
	}
	marker := p.data[off]
	hi := marker >> 4
	lo := marker & 0x0f
	pos := off + 1

	switch hi {
	case 0x0:
		switch lo {
		case 0x0:
			return plistValue{kind: plistNull}, nil
		case 0x8:
			return plistValue{kind: plistBool, boolVal: false}, nil
		case 0x9:
			return plistValue{kind: plistBool, boolVal: true}, nil
		case 0x0f:
			return plistValue{kind: plistNull}, nil
		default:
			return plistValue{}, fmt.Errorf("binary plist unknown singleton 0x%02x", marker)
		}
	case 0x1: // integer (2^lo bytes); per CFBinaryPList.c, 1/2/4-byte ints are unsigned, 8/16-byte are signed two's complement
		if lo > 4 {
			return plistValue{}, errors.New("binary plist integer width out of range")
		}
		intSize := 1 << lo
		if pos > p.offsetTable || uint64(intSize) > p.offsetTable-pos {
			return plistValue{}, errors.New("binary plist integer out of bounds")
		}
		if intSize == 16 {
			// Signed 128-bit big-endian (used by Apple for negative ints in some plists).
			hi64 := int64(binary.BigEndian.Uint64(p.data[pos : pos+8]))
			lo64 := binary.BigEndian.Uint64(p.data[pos+8 : pos+16])
			if (hi64 == 0 && lo64 <= math.MaxInt64) || (hi64 == -1 && lo64 >= 1<<63) {
				return plistValue{kind: plistInt, intVal: int64(lo64)}, nil
			}
			return plistValue{}, errors.New("binary plist 128-bit integer overflows int64")
		}
		u, err := p.readDataUintAt(pos, intSize)
		if err != nil {
			return plistValue{}, err
		}
		return plistValue{kind: plistInt, intVal: int64(u)}, nil
	case 0x2: // real (2^lo bytes)
		if lo != 2 && lo != 3 {
			return plistValue{}, errors.New("binary plist unsupported real width")
		}
		sz := uint64(1 << lo)
		if pos > p.offsetTable || sz > p.offsetTable-pos {
			return plistValue{}, errors.New("binary plist real out of bounds")
		}
		if lo == 2 {
			f := float64(math.Float32frombits(binary.BigEndian.Uint32(p.data[pos : pos+4])))
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return plistValue{}, errors.New("binary plist real is NaN or Inf")
			}
		} else {
			f := math.Float64frombits(binary.BigEndian.Uint64(p.data[pos : pos+8]))
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return plistValue{}, errors.New("binary plist real is NaN or Inf")
			}
		}
		return plistValue{kind: plistReal}, nil
	case 0x3: // date (8 bytes)
		if lo != 3 || pos > p.offsetTable || 8 > p.offsetTable-pos {
			return plistValue{}, errors.New("binary plist invalid date")
		}
		return plistValue{kind: plistSkipped}, nil
	case 0x4: // data (skip safely)
		n, start, err := p.readCount(pos, lo)
		if err != nil {
			return plistValue{}, err
		}
		if start > p.offsetTable || n > p.offsetTable-start {
			return plistValue{}, errors.New("binary plist data out of bounds")
		}
		return plistValue{kind: plistSkipped}, nil
	case 0x5: // ASCII string (strict 7-bit ASCII and strict length cap, never silently truncated)
		n, start, err := p.readCount(pos, lo)
		if err != nil {
			return plistValue{}, err
		}
		if start > p.offsetTable || n > p.offsetTable-start {
			return plistValue{}, errors.New("binary plist ascii string out of bounds")
		}
		if n > maxPlistStringBytes {
			return plistValue{}, fmt.Errorf("binary plist string exceeds %d-byte limit", maxPlistStringBytes)
		}
		raw := p.data[start : start+n]
		for _, c := range raw {
			if c >= 0x80 {
				return plistValue{}, errors.New("binary plist ascii string contains non-ASCII byte")
			}
		}
		if err := p.accountDecodedBytes(int(n)); err != nil {
			return plistValue{}, err
		}
		return plistValue{kind: plistString, strVal: string(raw)}, nil
	case 0x6: // UTF-16BE string (strict surrogate pairing and strict length cap, never silently truncated)
		n, start, err := p.readCount(pos, lo)
		if err != nil {
			return plistValue{}, err
		}
		byteLen := n * 2
		if byteLen/2 != n || start > p.offsetTable || byteLen > p.offsetTable-start {
			return plistValue{}, errors.New("binary plist utf16 string out of bounds")
		}
		if n > maxPlistStringBytes {
			return plistValue{}, fmt.Errorf("binary plist string exceeds %d-byte limit", maxPlistStringBytes)
		}
		u16 := make([]uint16, n)
		for i := uint64(0); i < n; i++ {
			u16[i] = binary.BigEndian.Uint16(p.data[start+i*2 : start+i*2+2])
		}
		for i := 0; i < len(u16); i++ {
			c := u16[i]
			if c >= 0xD800 && c <= 0xDBFF {
				if i+1 >= len(u16) || u16[i+1] < 0xDC00 || u16[i+1] > 0xDFFF {
					return plistValue{}, errors.New("binary plist utf16 string contains unpaired surrogate")
				}
				i++
			} else if c >= 0xDC00 && c <= 0xDFFF {
				return plistValue{}, errors.New("binary plist utf16 string contains unpaired surrogate")
			}
		}
		s := string(utf16.Decode(u16))
		if len(s) > maxPlistStringBytes {
			return plistValue{}, fmt.Errorf("binary plist string exceeds %d-byte limit", maxPlistStringBytes)
		}
		if err := p.accountDecodedBytes(len(s)); err != nil {
			return plistValue{}, err
		}
		return plistValue{kind: plistString, strVal: s}, nil
	case 0x8: // UID (lo+1 bytes)
		sz := uint64(lo) + 1
		if pos > p.offsetTable || sz > p.offsetTable-pos {
			return plistValue{}, errors.New("binary plist uid out of bounds")
		}
		return plistValue{kind: plistSkipped}, nil
	case 0xA: // array
		n, start, err := p.readCount(pos, lo)
		if err != nil {
			return plistValue{}, err
		}
		if n > maxPlistNodes {
			return plistValue{}, errors.New("binary plist array exceeds node cap")
		}
		refBytes := n * uint64(p.objectRefSize)
		if refBytes/uint64(p.objectRefSize) != n || start > p.offsetTable || refBytes > p.offsetTable-start {
			return plistValue{}, errors.New("binary plist array refs out of bounds")
		}
		items := make([]plistValue, 0, n)
		for i := uint64(0); i < n; i++ {
			childRef, err := p.readDataUintAt(start+i*uint64(p.objectRefSize), p.objectRefSize)
			if err != nil {
				return plistValue{}, err
			}
			v, err := p.decodeObject(childRef, depth+1)
			if err != nil {
				return plistValue{}, err
			}
			items = append(items, v)
		}
		return plistValue{kind: plistArray, arrVal: items}, nil
	case 0xD: // dict
		n, start, err := p.readCount(pos, lo)
		if err != nil {
			return plistValue{}, err
		}
		if n > maxPlistNodes {
			return plistValue{}, errors.New("binary plist dict exceeds node cap")
		}
		pairBytes := n * 2 * uint64(p.objectRefSize)
		if pairBytes/(2*uint64(p.objectRefSize)) != n || start > p.offsetTable || pairBytes > p.offsetTable-start {
			return plistValue{}, errors.New("binary plist dict refs out of bounds")
		}
		valBase := start + n*uint64(p.objectRefSize)
		m := make(map[string]plistValue, n)
		for i := uint64(0); i < n; i++ {
			kRef, err := p.readDataUintAt(start+i*uint64(p.objectRefSize), p.objectRefSize)
			if err != nil {
				return plistValue{}, err
			}
			vRef, err := p.readDataUintAt(valBase+i*uint64(p.objectRefSize), p.objectRefSize)
			if err != nil {
				return plistValue{}, err
			}
			kVal, err := p.decodeObject(kRef, depth+1)
			if err != nil {
				return plistValue{}, err
			}
			if kVal.kind != plistString {
				return plistValue{}, errors.New("binary plist dict key must be string")
			}
			if _, dup := m[kVal.strVal]; dup {
				return plistValue{}, errors.New("binary plist duplicate dictionary key")
			}
			vVal, err := p.decodeObject(vRef, depth+1)
			if err != nil {
				return plistValue{}, err
			}
			m[kVal.strVal] = vVal
		}
		return plistValue{kind: plistDict, dictVal: m}, nil
	default:
		return plistValue{}, fmt.Errorf("binary plist unsupported object marker 0x%02x", marker)
	}
}
