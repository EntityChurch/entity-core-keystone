package cbor

import (
	"bytes"
	"errors"
	"math"
	"unicode/utf8"
)

// Decode errors.
var (
	// ErrTruncated signals input that ends mid-item.
	ErrTruncated = errors.New("cbor: truncated input")
	// ErrTagRejected signals a CBOR major-type-6 (tag) item appearing in a
	// data position; rejected per §6.3 (maps to 400 non_canonical_ecf).
	ErrTagRejected = errors.New("cbor: tag rejected (non_canonical_ecf)")
	// ErrIndefinite signals an indefinite-length item; canonical ECF is
	// definite-length only (Rule 3).
	ErrIndefinite = errors.New("cbor: indefinite length not permitted")
	// ErrInvalidUTF8 signals a malformed text string (§9.2 rule 5).
	ErrInvalidUTF8 = errors.New("cbor: invalid utf-8 in text string")
	// ErrTrailing signals bytes left over after a complete top-level item.
	ErrTrailing = errors.New("cbor: trailing bytes after item")
	// ErrReserved signals a reserved/unsupported simple value.
	ErrReserved = errors.New("cbor: reserved or unsupported simple value")
	// ErrUndefined signals `undefined` (0xF7): well-formed CBOR, and not an ECF value
	// (post-0.8.3.23 proposal P-6: "encoders MUST NOT emit it; decoders refuse it").
	ErrUndefined = errors.New("cbor: undefined (0xf7) is not an ECF value")
	// ErrNonCanonical is the CLASS, not a cause: bytes that DO decode as CBOR and
	// are not canonical ECF (§1.11, §4.7, ENTITY-CBOR-ENCODING §9.2) — a tag, a
	// non-minimal integer or length, an indefinite length, keys out of order, a
	// duplicate key, a non-shortest or non-canonical float, a simple value ECF does
	// not have. Every member takes one code, 400 non_canonical_ecf, because every
	// member takes one remedy: re-encode canonically. Test with errors.Is; the
	// member's own error (ErrTagRejected, ErrIndefinite, ...) stays reachable
	// through errors.Is / Unwrap for diagnostics.
	ErrNonCanonical = errors.New("cbor: non-canonical ECF")
	// errIllFormed signals bytes that are not well-formed CBOR at all (a lone or
	// misplaced break, an indefinite-length head on a type that has none, a
	// mismatched chunk in an indefinite string, a two-byte simple value below 32).
	errIllFormed = errors.New("cbor: not well-formed")
	// errNotReencoded is the catch-all member found by re-encode-and-compare.
	errNotReencoded = errors.New("cbor: bytes differ from their canonical re-encoding")
	// ErrTooDeep signals a received item nested past MaxDepth (core §4.10(d), the
	// post-0.8.3.23 proposal's P-7). The bytes may be perfectly well-formed; the
	// responder declines to walk them. → 400 invalid_request, pre-admission.
	ErrTooDeep = errors.New("cbor: nesting depth exceeds the received-depth bound")
)

// MaxDepth is THE declared bound on the nesting depth of a received item (core
// §4.10(d) as proposed post-0.8.3.23, P-7: "a finite, declared bound … enforced at
// or before EVERY walk of the received bytes"; ECF §10.2's 64). Each array, map and
// tag HEAD is one level and the outermost item is depth 1; a scalar adds no level,
// so `0x81`×64 `0x00` is depth 64 (admitted) and `0x81`×65 `0x00` is depth 65.
//
// It is declared ONCE, here, and every walk of received bytes counts against it:
// the well-formedness pass (liberalItem — which is also DecodeSalvage, the request_id
// salvage walk), the strict pass (decodeItem — also DecodeFirst). The re-encode
// pass and every later reader walk a Value the two passes already bounded.
//
// BEFORE (2026-10-03 probe, unchanged peer): the 20 000-deep frame answered
// 400 invalid_request and the peer survived — Go grows goroutine stacks — but a
// 16 777 215-deep frame (16 MiB, under MaxFrame) blew liberalItem's 1 GB stack
// limit: `fatal error: stack overflow`, the PROCESS died, pre-authentication.
const MaxDepth = 64

// nonCanonicalError carries the member that made a decodable frame non-canonical.
type nonCanonicalError struct{ cause error }

func (e nonCanonicalError) Error() string        { return "cbor: non-canonical ECF: " + e.cause.Error() }
func (e nonCanonicalError) Unwrap() error        { return e.cause }
func (e nonCanonicalError) Is(target error) bool { return target == ErrNonCanonical }

// decoder walks a byte slice producing Values. decodeItem is the STRICT pass
// (canonical ECF only, tags rejected at any position per §6.3); liberalItem is
// the well-formedness pass (any well-formed CBOR, for Decode's partition and for
// DecodeSalvage).
type decoder struct {
	b     []byte
	pos   int
	depth int // container heads open on the current path (MaxDepth bounds it)
}

// enter opens one nesting level (an array, map or tag head) and refuses the item
// that would exceed MaxDepth BEFORE walking any of its content.
func (d *decoder) enter() error {
	d.depth++
	if d.depth > MaxDepth {
		return ErrTooDeep
	}
	return nil
}

// Decode parses exactly one canonical-ECF data item from b. It answers in two
// classes, because §4.7 / §4.11 give them two codes and two remedies:
//
//   - bytes that are NOT WELL-FORMED (RFC 8949 §3) — truncated (including after a
//     tag head), a reserved additional-info value 28–30, a two-byte simple value
//     below 32, a misplaced break — or that nest past MaxDepth, or that leave
//     trailing bytes after the item, return their own error (→ 400 invalid_request);
//   - bytes that DO decode and are not canonical ECF return an error that
//     errors.Is(err, ErrNonCanonical) (→ 400 non_canonical_ecf).
//
// The order is the partition: a well-formedness pass first, so a frame that is
// both truncated and non-canonical is the framing arm ("your bytes are truncated"
// is not "re-encode"). Then the strict pass, which names the member it meets (a tag
// at any depth, §6.3; Rule 1; Rule 3; Rule 5). Then §10.3's detection rule itself —
// re-encode and COMPARE (ENTITY-CBOR-ENCODING §9.2, §5.4 (a)) — which is the only
// thing that sees keys out of Rule 2 order, a float wider than Rule 4 allows, or a
// NaN that is not Rule 4a's F9 7E00. Until 0.8.3.23's sweep those three were
// ADMITTED, and every other member except the tag answered invalid_request.
func Decode(b []byte) (Value, error) {
	l := &decoder{b: b}
	if _, err := l.liberalItem(); err != nil {
		return Value{}, err
	}
	if l.pos != len(b) {
		return Value{}, ErrTrailing
	}
	d := &decoder{b: b}
	v, err := d.decodeItem()
	if err != nil {
		return Value{}, nonCanonicalError{err}
	}
	if e, err := Encode(v); err != nil || !bytes.Equal(e, b) {
		return Value{}, nonCanonicalError{errNotReencoded}
	}
	return v, nil
}

// DecodeSalvage parses b for the sole purpose of REPORTING a rejection, not of
// accepting one: it is the well-formedness pass of Decode, which reads every
// non-canonical member liberally — a tag yields a KindTag Value, a non-minimal or
// indefinite head is read for its value, a duplicate or out-of-order key is kept —
// so the caller can locate the request_id of a frame Decode refused.
//
// Why this exists (§4.11, and it is a conformance requirement rather than a
// convenience): a pre-admission refusal owes a coded frame "correlated by
// request_id where the id is available", and the strict decoder cannot reach the
// request_id in a frame it refuses to parse. This function recovers exactly that
// much and nothing more.
//
// This is NOT a weakening of any reject. The frame is still rejected; a salvaged
// Value is never converted to an Entity, never stored, never forwarded, and never
// interpreted — §6.3's "MUST NOT silently strip / MUST NOT preserve / MUST NOT
// attempt to interpret" all still hold. Trailing bytes are not checked here.
func DecodeSalvage(b []byte) (Value, error) {
	d := &decoder{b: b}
	return d.liberalItem()
}

// DecodeFirst parses one item and returns the number of bytes consumed, leaving
// trailing bytes to the caller (used for decoding a CBOR array of vectors).
func DecodeFirst(b []byte) (Value, int, error) {
	d := &decoder{b: b}
	v, err := d.decodeItem()
	if err != nil {
		return Value{}, 0, err
	}
	return v, d.pos, nil
}

func (d *decoder) decodeItem() (Value, error) {
	if d.pos >= len(d.b) {
		return Value{}, ErrTruncated
	}
	ib := d.b[d.pos]
	mt := ib & 0xe0
	ai := ib & 0x1f
	d.pos++

	switch mt {
	case mtUint:
		arg, err := d.readArg(ai)
		if err != nil {
			return Value{}, err
		}
		return Value{Kind: KindUint, Uint: arg}, nil
	case mtNint:
		arg, err := d.readArg(ai)
		if err != nil {
			return Value{}, err
		}
		return Value{Kind: KindNint, Nint: arg}, nil
	case mtBytes:
		n, err := d.readLen(ai)
		if err != nil {
			return Value{}, err
		}
		raw, err := d.readN(n)
		if err != nil {
			return Value{}, err
		}
		bs := make([]byte, len(raw))
		copy(bs, raw)
		return Value{Kind: KindBytes, Bytes: bs}, nil
	case mtText:
		n, err := d.readLen(ai)
		if err != nil {
			return Value{}, err
		}
		raw, err := d.readN(n)
		if err != nil {
			return Value{}, err
		}
		if !utf8.Valid(raw) {
			return Value{}, ErrInvalidUTF8
		}
		return Value{Kind: KindText, Text: string(raw)}, nil
	case mtArray:
		if err := d.enter(); err != nil {
			return Value{}, err
		}
		defer func() { d.depth-- }()
		n, err := d.readLen(ai)
		if err != nil {
			return Value{}, err
		}
		arr := make([]Value, 0, n)
		for i := uint64(0); i < n; i++ {
			el, err := d.decodeItem()
			if err != nil {
				return Value{}, err
			}
			arr = append(arr, el)
		}
		return Value{Kind: KindArray, Array: arr}, nil
	case mtMap:
		if err := d.enter(); err != nil {
			return Value{}, err
		}
		defer func() { d.depth-- }()
		n, err := d.readLen(ai)
		if err != nil {
			return Value{}, err
		}
		pairs := make([]Pair, 0, n)
		seen := make(map[string]struct{}, n)
		for i := uint64(0); i < n; i++ {
			k, err := d.decodeItem()
			if err != nil {
				return Value{}, err
			}
			// Rule 5: reject duplicate keys (compare on canonical key
			// encoding so equal keys of any string type collide).
			ke, err := Encode(k)
			if err != nil {
				return Value{}, err
			}
			if _, dup := seen[string(ke)]; dup {
				return Value{}, ErrDuplicateKey
			}
			seen[string(ke)] = struct{}{}
			v, err := d.decodeItem()
			if err != nil {
				return Value{}, err
			}
			pairs = append(pairs, Pair{Key: k, Val: v})
		}
		return Value{Kind: KindMap, Map: pairs}, nil
	case mtTag:
		// §6.3 / N2 (1.10): a major-type-6 item ANYWHERE in the frame — data,
		// envelope, entity wrapper, or wrapping the whole frame — is rejected.
		// We do not interpret, strip, or preserve.
		return Value{}, ErrTagRejected
	case mtSimp:
		return d.decodeSimple(ai)
	}
	return Value{}, errors.New("cbor: unreachable major type")
}

// readArg reads the argument for a value-bearing head (mt 0/1), rejecting
// non-minimal and indefinite encodings (Rule 1 / Rule 3 on the decode side).
func (d *decoder) readArg(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		raw, err := d.readN(1)
		if err != nil {
			return 0, err
		}
		v := uint64(raw[0])
		if v < 24 {
			return 0, errNonMinimal
		}
		return v, nil
	case ai == 25:
		raw, err := d.readN(2)
		if err != nil {
			return 0, err
		}
		v := uint64(raw[0])<<8 | uint64(raw[1])
		if v <= 0xff {
			return 0, errNonMinimal
		}
		return v, nil
	case ai == 26:
		raw, err := d.readN(4)
		if err != nil {
			return 0, err
		}
		v := uint64(raw[0])<<24 | uint64(raw[1])<<16 | uint64(raw[2])<<8 | uint64(raw[3])
		if v <= 0xffff {
			return 0, errNonMinimal
		}
		return v, nil
	case ai == 27:
		raw, err := d.readN(8)
		if err != nil {
			return 0, err
		}
		var v uint64
		for i := 0; i < 8; i++ {
			v = v<<8 | uint64(raw[i])
		}
		if v <= 0xffffffff {
			return 0, errNonMinimal
		}
		return v, nil
	case ai == 31:
		return 0, ErrIndefinite
	}
	return 0, errReservedAI
}

var (
	errNonMinimal = errors.New("cbor: non-minimal integer encoding")
	errReservedAI = errors.New("cbor: reserved additional-info value")
)

// readLen reads a length argument for strings/arrays/maps, rejecting
// indefinite lengths (Rule 3).
func (d *decoder) readLen(ai byte) (uint64, error) {
	if ai == 31 {
		return 0, ErrIndefinite
	}
	return d.readArg(ai)
}

func (d *decoder) readN(n uint64) ([]byte, error) {
	if uint64(len(d.b)-d.pos) < n {
		return nil, ErrTruncated
	}
	raw := d.b[d.pos : d.pos+int(n)]
	d.pos += int(n)
	return raw, nil
}

func (d *decoder) decodeSimple(ai byte) (Value, error) {
	switch ai {
	case 20:
		return Value{Kind: KindBool, Bool: false}, nil
	case 21:
		return Value{Kind: KindBool, Bool: true}, nil
	case 22:
		return Value{Kind: KindNull}, nil
	case 23:
		// undefined — not an ECF value (P-6); well-formed, so non_canonical_ecf.
		return Value{}, ErrUndefined
	case 25:
		raw, err := d.readN(2)
		if err != nil {
			return Value{}, err
		}
		h := uint16(raw[0])<<8 | uint16(raw[1])
		return Value{Kind: KindFloat, Float: halfToFloat64(h)}, nil
	case 26:
		raw, err := d.readN(4)
		if err != nil {
			return Value{}, err
		}
		bits := uint32(raw[0])<<24 | uint32(raw[1])<<16 | uint32(raw[2])<<8 | uint32(raw[3])
		return Value{Kind: KindFloat, Float: float64(math.Float32frombits(bits))}, nil
	case 27:
		raw, err := d.readN(8)
		if err != nil {
			return Value{}, err
		}
		var bits uint64
		for i := 0; i < 8; i++ {
			bits = bits<<8 | uint64(raw[i])
		}
		return Value{Kind: KindFloat, Float: math.Float64frombits(bits)}, nil
	case 24:
		// simple value in next byte (values 32..255); not used in ECF.
		return Value{}, ErrReserved
	}
	// Simple values 0..19 in the additional info (ai < 20) are unassigned in
	// ECF; reject.
	return Value{}, ErrReserved
}

// halfToFloat64 decodes an IEEE-754 half-precision (float16) bit pattern.
func halfToFloat64(h uint16) float64 {
	sign := uint64(h&0x8000) << 48
	exp := int(h>>10) & 0x1f
	mant := uint64(h & 0x3ff)

	switch exp {
	case 0:
		if mant == 0 {
			return math.Float64frombits(sign) // +/- 0
		}
		// Subnormal: value = mant * 2^-24 (with sign).
		f := float64(mant) * math.Pow(2, -24)
		if sign != 0 {
			f = -f
		}
		return f
	case 0x1f:
		if mant == 0 {
			if sign != 0 {
				return math.Inf(-1)
			}
			return math.Inf(1)
		}
		return math.NaN()
	default:
		// Normal: rebias exponent (15 -> 1023) and widen mantissa.
		bits := sign | (uint64(exp-15+1023) << 52) | (mant << 42)
		return math.Float64frombits(bits)
	}
}

// ── the well-formedness pass ────────────────────────────────────────────────

// liberalItem reads one well-formed CBOR item (RFC 8949 §3, Appendix C) and
// nothing stricter: non-minimal heads, indefinite lengths, tags, duplicate and
// out-of-order keys, every float width and every simple value are READ. What it
// refuses is what does not decode: truncation, additional-info 28–30, a break
// outside an indefinite item, an indefinite head on a major type that has none, a
// chunk of the wrong type inside an indefinite string, a two-byte simple value
// below 32.
//
// INVALID UTF-8 IS READ HERE (post-0.8.3.23 proposal P-6, recipe Q-6). The line
// between the two codes is RFC 8949 §3 WELL-FORMEDNESS, and invalid UTF-8 in a text
// string is a §5.3.1 VALIDITY failure of a well-formed item: its extent is fixed by
// its head, so the walk continues past it, the request_id stays salvageable, and the
// strict pass refuses it as a non-ECF member (→ 400 non_canonical_ecf, correlated).
// Telling it from a malformed frame costs nothing — no second pass: utf8.Valid runs
// on bytes the head has already delimited. BEFORE (0.8.3.23 sweep): this pass
// refused it, so it answered 400 invalid_request, uncorrelated.
func (d *decoder) liberalItem() (Value, error) {
	if d.pos >= len(d.b) {
		return Value{}, ErrTruncated
	}
	ib := d.b[d.pos]
	mt := ib & 0xe0
	ai := ib & 0x1f
	d.pos++
	if ai >= 28 && ai <= 30 {
		return Value{}, errReservedAI
	}

	switch mt {
	case mtUint, mtNint:
		if ai == 31 {
			return Value{}, errIllFormed
		}
		arg, err := d.liberalArg(ai)
		if err != nil {
			return Value{}, err
		}
		if mt == mtUint {
			return Value{Kind: KindUint, Uint: arg}, nil
		}
		return Value{Kind: KindNint, Nint: arg}, nil
	case mtBytes, mtText:
		var raw []byte
		if ai == 31 {
			for {
				if d.pos >= len(d.b) {
					return Value{}, ErrTruncated
				}
				cb := d.b[d.pos]
				if cb == 0xff {
					d.pos++
					break
				}
				if cb&0xe0 != mt || cb&0x1f == 31 || (cb&0x1f >= 28) {
					return Value{}, errIllFormed
				}
				d.pos++
				n, err := d.liberalArg(cb & 0x1f)
				if err != nil {
					return Value{}, err
				}
				chunk, err := d.readN(n)
				if err != nil {
					return Value{}, err
				}
				raw = append(raw, chunk...)
			}
		} else {
			n, err := d.liberalArg(ai)
			if err != nil {
				return Value{}, err
			}
			if raw, err = d.readN(n); err != nil {
				return Value{}, err
			}
		}
		if mt == mtText {
			return Value{Kind: KindText, Text: string(raw)}, nil // validity is the strict pass's
		}
		return Value{Kind: KindBytes, Bytes: append([]byte(nil), raw...)}, nil
	case mtArray, mtMap:
		if err := d.enter(); err != nil {
			return Value{}, err
		}
		defer func() { d.depth-- }()
		var n uint64
		indef := ai == 31
		if !indef {
			var err error
			if n, err = d.liberalArg(ai); err != nil {
				return Value{}, err
			}
		}
		var arr []Value
		var pairs []Pair
		for i := uint64(0); indef || i < n; i++ {
			if indef {
				if d.pos >= len(d.b) {
					return Value{}, ErrTruncated
				}
				if d.b[d.pos] == 0xff {
					d.pos++
					break
				}
			}
			el, err := d.liberalItem()
			if err != nil {
				return Value{}, err
			}
			if mt == mtArray {
				arr = append(arr, el)
				continue
			}
			val, err := d.liberalItem()
			if err != nil {
				return Value{}, err
			}
			pairs = append(pairs, Pair{Key: el, Val: val})
		}
		if mt == mtArray {
			return Value{Kind: KindArray, Array: arr}, nil
		}
		return Value{Kind: KindMap, Map: pairs}, nil
	case mtTag:
		if ai == 31 {
			return Value{}, errIllFormed
		}
		if err := d.enter(); err != nil {
			return Value{}, err
		}
		defer func() { d.depth-- }()
		tagNum, err := d.liberalArg(ai)
		if err != nil {
			return Value{}, err
		}
		inner, err := d.liberalItem()
		if err != nil {
			return Value{}, err
		}
		return Value{Kind: KindTag, Tag: tagNum, TagItem: &inner}, nil
	}
	// mtSimp
	switch {
	case ai == 20:
		return Value{Kind: KindBool, Bool: false}, nil
	case ai == 21:
		return Value{Kind: KindBool, Bool: true}, nil
	case ai == 31:
		return Value{}, errIllFormed // a break with no indefinite item open
	case ai == 24:
		raw, err := d.readN(1)
		if err != nil {
			return Value{}, err
		}
		if raw[0] < 32 {
			return Value{}, errIllFormed // RFC 8949 §3.3: not well-formed
		}
		return Value{Kind: KindNull}, nil // a well-formed simple value ECF does not have
	case ai == 25, ai == 26, ai == 27:
		raw, err := d.readN(uint64(1) << (ai - 24))
		if err != nil {
			return Value{}, err
		}
		_ = raw
		return Value{Kind: KindFloat}, nil
	}
	// null, undefined, and the unassigned simple values 0..19: well-formed.
	return Value{Kind: KindNull}, nil
}

// liberalArg reads a head argument for its value, minimal or not.
func (d *decoder) liberalArg(ai byte) (uint64, error) {
	if ai < 24 {
		return uint64(ai), nil
	}
	if ai > 27 {
		return 0, errReservedAI
	}
	raw, err := d.readN(uint64(1) << (ai - 24))
	if err != nil {
		return 0, err
	}
	var v uint64
	for _, c := range raw {
		v = v<<8 | uint64(c)
	}
	return v, nil
}
