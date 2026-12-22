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
	"unicode/utf16"
)

const (
	maxPlistBytes       = 256 * 1024 // 256 KiB per plist file
	maxPlistDepth       = 16         // recursion depth ceiling
	maxPlistNodes       = 4096       // total decoded objects/elements ceiling
	maxPlistStringBytes = 4096       // single string/key byte ceiling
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
	plistSkipped // <data> or <date> payload intentionally not retained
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
// XML property list (<plist>) strictly within bounded memory, depth, node, and
// cycle limits using zero third-party dependencies.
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

func parseXMLPlist(data []byte) (plistValue, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	dec.Entity = map[string]string{} // disable custom XML entity expansion

	nodes := 0
	// Locate root <plist> element.
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return plistValue{}, errors.New("missing <plist> root element")
			}
			return plistValue{}, fmt.Errorf("xml plist decode: %w", err)
		}
		if se, ok := tok.(xml.StartElement); ok {
			if se.Name.Local != "plist" {
				return plistValue{}, fmt.Errorf("unexpected XML root element <%s>", sanitizeText(se.Name.Local))
			}
			break
		}
	}

	// Expect one root value element inside <plist>.
	for {
		tok, err := dec.Token()
		if err != nil {
			return plistValue{}, fmt.Errorf("xml plist root value: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			val, err := decodeXMLPlistElement(dec, t.Name.Local, 0, &nodes)
			if err != nil {
				return plistValue{}, err
			}
			return val, nil
		case xml.EndElement:
			if t.Name.Local == "plist" {
				return plistValue{}, errors.New("empty <plist> element")
			}
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return plistValue{}, errors.New("unexpected character data inside <plist>")
			}
		}
	}
}

func decodeXMLPlistElement(dec *xml.Decoder, tag string, depth int, nodes *int) (plistValue, error) {
	if depth > maxPlistDepth {
		return plistValue{}, fmt.Errorf("xml plist exceeds max nesting depth (%d)", maxPlistDepth)
	}
	*nodes++
	if *nodes > maxPlistNodes {
		return plistValue{}, fmt.Errorf("xml plist exceeds max node count (%d)", maxPlistNodes)
	}

	switch tag {
	case "true":
		if err := skipXMLElementBody(dec, tag); err != nil {
			return plistValue{}, err
		}
		return plistValue{kind: plistBool, boolVal: true}, nil
	case "false":
		if err := skipXMLElementBody(dec, tag); err != nil {
			return plistValue{}, err
		}
		return plistValue{kind: plistBool, boolVal: false}, nil
	case "string":
		s, err := readXMLTextBounded(dec, tag, maxPlistStringBytes)
		if err != nil {
			return plistValue{}, err
		}
		return plistValue{kind: plistString, strVal: s}, nil
	case "integer":
		s, err := readXMLTextBounded(dec, tag, 64)
		if err != nil {
			return plistValue{}, err
		}
		trimmed := strings.TrimSpace(s)
		v, err := strconv.ParseInt(trimmed, 0, 64)
		if err != nil {
			return plistValue{}, fmt.Errorf("invalid xml plist integer: %w", err)
		}
		return plistValue{kind: plistInt, intVal: v}, nil
	case "real":
		if err := skipXMLElementBody(dec, tag); err != nil {
			return plistValue{}, err
		}
		return plistValue{kind: plistReal}, nil
	case "data", "date":
		if err := skipXMLElementBody(dec, tag); err != nil {
			return plistValue{}, err
		}
		return plistValue{kind: plistSkipped}, nil
	case "array":
		var items []plistValue
		for {
			tok, err := dec.Token()
			if err != nil {
				return plistValue{}, fmt.Errorf("xml plist array: %w", err)
			}
			switch t := tok.(type) {
			case xml.StartElement:
				v, err := decodeXMLPlistElement(dec, t.Name.Local, depth+1, nodes)
				if err != nil {
					return plistValue{}, err
				}
				items = append(items, v)
			case xml.EndElement:
				if t.Name.Local == "array" {
					return plistValue{kind: plistArray, arrVal: items}, nil
				}
				return plistValue{}, fmt.Errorf("unexpected closing </%s> inside <array>", sanitizeText(t.Name.Local))
			case xml.CharData:
				if len(bytes.TrimSpace(t)) > 0 {
					return plistValue{}, errors.New("unexpected character data inside <array>")
				}
			}
		}
	case "dict":
		m := make(map[string]plistValue)
		var pendingKey string
		hasKey := false
		for {
			tok, err := dec.Token()
			if err != nil {
				return plistValue{}, fmt.Errorf("xml plist dict: %w", err)
			}
			switch t := tok.(type) {
			case xml.StartElement:
				if !hasKey {
					if t.Name.Local != "key" {
						return plistValue{}, fmt.Errorf("expected <key> inside <dict>, got <%s>", sanitizeText(t.Name.Local))
					}
					*nodes++
					if *nodes > maxPlistNodes {
						return plistValue{}, fmt.Errorf("xml plist exceeds max node count (%d)", maxPlistNodes)
					}
					k, err := readXMLTextBounded(dec, "key", maxPlistStringBytes)
					if err != nil {
						return plistValue{}, err
					}
					pendingKey = k
					hasKey = true
				} else {
					if t.Name.Local == "key" {
						return plistValue{}, errors.New("unexpected consecutive <key> inside <dict>")
					}
					v, err := decodeXMLPlistElement(dec, t.Name.Local, depth+1, nodes)
					if err != nil {
						return plistValue{}, err
					}
					m[pendingKey] = v
					pendingKey = ""
					hasKey = false
				}
			case xml.EndElement:
				if t.Name.Local == "dict" {
					if hasKey {
						return plistValue{}, errors.New("dangling <key> without value in <dict>")
					}
					return plistValue{kind: plistDict, dictVal: m}, nil
				}
				return plistValue{}, fmt.Errorf("unexpected closing </%s> inside <dict>", sanitizeText(t.Name.Local))
			case xml.CharData:
				if len(bytes.TrimSpace(t)) > 0 {
					return plistValue{}, errors.New("unexpected character data inside <dict>")
				}
			}
		}
	default:
		return plistValue{}, fmt.Errorf("unsupported xml plist element <%s>", sanitizeText(tag))
	}
}

func readXMLTextBounded(dec *xml.Decoder, tag string, limit int) (string, error) {
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", fmt.Errorf("xml plist <%s>: %w", tag, err)
		}
		switch t := tok.(type) {
		case xml.CharData:
			if b.Len()+len(t) > limit {
				// Bound retained string bytes without failing on benign long ProgramArguments;
				// keep prefix up to limit while draining remaining tokens.
				if rem := limit - b.Len(); rem > 0 {
					b.Write(t[:rem])
				}
			} else {
				b.Write(t)
			}
		case xml.EndElement:
			if t.Name.Local == tag {
				return b.String(), nil
			}
			return "", fmt.Errorf("mismatched closing tag </%s> for <%s>", sanitizeText(t.Name.Local), tag)
		case xml.StartElement:
			return "", fmt.Errorf("unexpected nested element <%s> inside <%s>", sanitizeText(t.Name.Local), tag)
		}
	}
}

func skipXMLElementBody(dec *xml.Decoder, tag string) error {
	for {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("xml plist <%s>: %w", tag, err)
		}
		switch t := tok.(type) {
		case xml.EndElement:
			if t.Name.Local == tag {
				return nil
			}
			return fmt.Errorf("mismatched closing tag </%s> for <%s>", sanitizeText(t.Name.Local), tag)
		case xml.StartElement:
			return fmt.Errorf("unexpected nested element <%s> inside <%s>", sanitizeText(t.Name.Local), tag)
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
	if tableBytes/uint64(offsetIntSize) != numObjects || tableBytes > trailerStart-offsetTableOffset {
		return plistValue{}, errors.New("binary plist offset table overflows file")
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

func (p *bplistParser) readUintAt(off uint64, size int) (uint64, error) {
	if off > uint64(len(p.data)) || uint64(size) > uint64(len(p.data))-off {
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

func (p *bplistParser) objectOffset(ref uint64) (uint64, error) {
	if ref >= p.numObjects {
		return 0, errors.New("binary plist object ref out of bounds")
	}
	entryOff := p.offsetTable + ref*uint64(p.offsetIntSize)
	objOff, err := p.readUintAt(entryOff, p.offsetIntSize)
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
	val, err := p.readUintAt(off+1, intSize)
	if err != nil {
		return 0, 0, err
	}
	if val > maxPlistBytes {
		return 0, 0, errors.New("binary plist extended length exceeds cap")
	}
	return val, off + 1 + uint64(intSize), nil
}

func (p *bplistParser) decodeObject(ref uint64, depth int) (plistValue, error) {
	if depth > maxPlistDepth {
		return plistValue{}, fmt.Errorf("binary plist exceeds max nesting depth (%d)", maxPlistDepth)
	}
	p.decodedNodes++
	if p.decodedNodes > maxPlistNodes {
		return plistValue{}, fmt.Errorf("binary plist exceeds max node count (%d)", maxPlistNodes)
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
	case 0x1: // integer (2^lo bytes)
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
		u, err := p.readUintAt(pos, intSize)
		if err != nil {
			return plistValue{}, err
		}
		if intSize == 8 {
			return plistValue{kind: plistInt, intVal: int64(u)}, nil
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
	case 0x5: // ASCII string
		n, start, err := p.readCount(pos, lo)
		if err != nil {
			return plistValue{}, err
		}
		if start > p.offsetTable || n > p.offsetTable-start {
			return plistValue{}, errors.New("binary plist ascii string out of bounds")
		}
		keep := n
		if keep > maxPlistStringBytes {
			keep = maxPlistStringBytes
		}
		return plistValue{kind: plistString, strVal: string(p.data[start : start+keep])}, nil
	case 0x6: // UTF-16BE string
		n, start, err := p.readCount(pos, lo)
		if err != nil {
			return plistValue{}, err
		}
		byteLen := n * 2
		if byteLen/2 != n || start > p.offsetTable || byteLen > p.offsetTable-start {
			return plistValue{}, errors.New("binary plist utf16 string out of bounds")
		}
		keepUnits := n
		if keepUnits > maxPlistStringBytes {
			keepUnits = maxPlistStringBytes
		}
		u16 := make([]uint16, keepUnits)
		for i := uint64(0); i < keepUnits; i++ {
			u16[i] = binary.BigEndian.Uint16(p.data[start+i*2 : start+i*2+2])
		}
		s := string(utf16.Decode(u16))
		return plistValue{kind: plistString, strVal: TruncateUTF8Bytes(s, maxPlistStringBytes)}, nil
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
			childRef, err := p.readUintAt(start+i*uint64(p.objectRefSize), p.objectRefSize)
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
			kRef, err := p.readUintAt(start+i*uint64(p.objectRefSize), p.objectRefSize)
			if err != nil {
				return plistValue{}, err
			}
			vRef, err := p.readUintAt(valBase+i*uint64(p.objectRefSize), p.objectRefSize)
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
