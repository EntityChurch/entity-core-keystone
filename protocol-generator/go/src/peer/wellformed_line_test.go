package peer

// Q-6 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — the invalid_request /
// non_canonical_ecf line is RFC 8949 WELL-FORMEDNESS (the post-0.8.3.23 proposal's P-6).
// NOT well-formed → 400 invalid_request: truncated (including after a tag head),
// additional-information 28–30, a two-byte simple value below 32, a stray break.
// Well-formed but not ECF → 400 non_canonical_ecf, CORRELATED by request_id: a tag,
// an indefinite length, a non-minimal head, a non-shortest float, a non-canonical NaN,
// keys out of order, duplicate keys, invalid UTF-8 in a text string, `undefined`, any
// unassigned simple value (e0–f3, f8 20–f8 ff).
//
// ONE FRAME PER MEMBER, over a socket: each member is spliced into an otherwise-valid
// hello (the `xint` params field, MUST-ignore, or the named site), so the member is the
// only defect; truncation members are whole-frame payloads. After every refusal the same
// connection serves a canonical hello (the length prefix kept the stream framed).
//
// REPORT (arch asks): go's decoder tells invalid UTF-8 from a malformed frame with NO
// second pass — a text string's extent is fixed by its head, so the well-formedness walk
// steps over it and utf8.Valid runs on bytes already delimited (the strict pass does it).
// BEFORE (2026-10-03): invalid UTF-8 answered 400 invalid_request, uncorrelated; every
// other member was already on its P-6 side.
//
// PLANTS (each must redden a named test):
//   E1 invalid UTF-8 → invalid_request        → TestQ6WellFormednessLine (+ TestRxWireNonCanonicalMembers, TestQ6CodecNamesEachMember)
//   E2 `undefined` admitted (decodes as null) → TestQ6CodecNamesEachMember; on the wire only with the
//                                               re-encode compare also removed (E2b) — the compare
//                                               alone refuses f7 ≠ f6 with the right code
//   E3 a two-byte simple below 32 → non_canonical_ecf → TestQ6WellFormednessLine, TestQ6CodecNamesEachMember

import (
	"errors"
	"net"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

type q6Row struct {
	member string
	frame  []byte
	code   string
	rid    string // required correlation ("" = none required)
}

func q6Rows(t *testing.T) []q6Row {
	t.Helper()
	xint := append(enc(cbor.Text("xint")), 0x05)
	at := func(rid string, repl ...byte) []byte { // the member as xint's value
		return splice(t, rxHello(t, rid), xint, append(enc(cbor.Text("xint")), repl...))
	}
	var rs []q6Row
	nc := func(member, rid string, frame []byte) {
		rs = append(rs, q6Row{member, frame, "non_canonical_ecf", rid})
	}
	ir := func(member string, frame []byte) { rs = append(rs, q6Row{member, frame, "invalid_request", ""}) }

	// ── not well-formed → invalid_request
	ir("truncated (bare: text head 62, one byte)", []byte{0x62, 'a'})
	ir("truncated after a tag head (bare: c0)", []byte{0xc0})
	ir("truncated after a tag head (bare: c0 62 61)", []byte{0xc0, 0x62, 'a'})
	whole := rxHello(t, "q6-trunc")
	ir("truncated (a hello missing its last 3 bytes)", whole[:len(whole)-3])
	ir("additional-information 28 (uint, 1c)", at("q6-ai28", 0x1c))
	ir("additional-information 29 (bytes, 5d)", at("q6-ai29", 0x5d))
	ir("additional-information 30 (simple, fe)", at("q6-ai30", 0xfe))
	ir("two-byte simple below 32 (f8 00)", at("q6-f800", 0xf8, 0x00))
	ir("two-byte simple below 32 (f8 1f)", at("q6-f81f", 0xf8, 0x1f))
	ir("stray break (ff)", at("q6-brk", 0xff))

	// ── well-formed, not ECF → non_canonical_ecf, correlated
	nc("tag (c0 05)", "q6-tag", at("q6-tag", 0xc0, 0x05))
	nc("indefinite length (5f 41 00 ff)", "q6-ind", at("q6-ind", 0x5f, 0x41, 0x00, 0xff))
	nc("non-minimal head (18 05)", "q6-nmh", at("q6-nmh", 0x18, 0x05))
	b := rxHello(t, "q6-flt")
	nc("non-shortest float (1.5 as fb)", "q6-flt", splice(t, b, []byte{0xf9, 0x3e, 0x00}, []byte{0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0}))
	b = rxHello(t, "q6-nan")
	nc("non-canonical NaN (f9 7e01)", "q6-nan", splice(t, b, []byte{0xf9, 0x7e, 0x00}, []byte{0xf9, 0x7e, 0x01}))
	mut := func(rid string, f func(d *cbor.Value)) []byte {
		v, err := cbor.Decode(rxHello(t, rid))
		if err != nil {
			t.Fatal(err)
		}
		f(mapAt(t, mapAt(t, mapAt(t, mapAt(t, &v, "root"), "data"), "params"), "data"))
		return rawEnc(t, v)
	}
	nc("keys out of order (params.data reversed)", "q6-ord", mut("q6-ord", func(d *cbor.Value) { d.Map = reversed(d.Map) }))
	nc("duplicate keys (params.data nonce twice)", "q6-dup", mut("q6-dup", func(d *cbor.Value) {
		d.Map = append(d.Map, cbor.Entry("nonce", *mapAt(t, d, "nonce")))
	}))
	nc("invalid UTF-8 in a text string (61 ff)", "q6-utf", at("q6-utf", 0x61, 0xff))
	nc("invalid UTF-8, overlong (62 c0 80)", "q6-utf2", at("q6-utf2", 0x62, 0xc0, 0x80))
	nc("undefined (f7)", "q6-und", at("q6-und", 0xf7))
	nc("unassigned simple (e0)", "q6-e0", at("q6-e0", 0xe0))
	nc("unassigned simple (f3)", "q6-f3", at("q6-f3", 0xf3))
	nc("unassigned simple (f8 20)", "q6-f820", at("q6-f820", 0xf8, 0x20))
	nc("unassigned simple (f8 ff)", "q6-f8ff", at("q6-f8ff", 0xf8, 0xff))
	return rs
}

// TestQ6WellFormednessLine drives every P-6 member over a socket. PLANTS E1, E3.
func TestQ6WellFormednessLine(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xE6))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := p.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	// control: the base frame is admitted
	{
		c, _ := net.Dial("tcp", ln.Addr().String())
		if a := rxSend(t, c, rxHello(t, "q6-ok")); !a.got || a.status != 200 {
			t.Fatalf("control hello answered %s", a)
		}
		c.Close()
	}
	for _, r := range q6Rows(t) {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		a := rxSend(t, c, r.frame)
		ok := a.got && a.status == 400 && a.code == r.code && (r.rid == "" || a.rid == r.rid)
		after := rxSend(t, c, rxHello(t, "q6-after"))
		if !after.got || after.status != 200 || after.rid != "q6-after" {
			ok = false
		}
		t.Logf("| %-46s | %-40s | after: %s", r.member, a, after)
		if !ok {
			want := "400 " + r.code
			if r.rid != "" {
				want += " rid=" + r.rid
			}
			t.Errorf("%s: answered %s (then %s), want %s then 200", r.member, a, after, want)
		}
		c.Close()
	}
}

// TestQ6CodecNamesEachMember pins each member's NAMED cause and class at the codec,
// so a member reached only by the re-encode compare is distinguishable. PLANTS E1, E2, E3.
func TestQ6CodecNamesEachMember(t *testing.T) {
	for _, c := range []struct {
		what  string
		b     []byte
		nc    bool
		cause error // nil = class only
	}{
		{"invalid UTF-8", []byte{0x61, 0xff}, true, cbor.ErrInvalidUTF8},
		{"undefined", []byte{0xf7}, true, cbor.ErrUndefined},
		{"unassigned simple e0", []byte{0xe0}, true, cbor.ErrReserved},
		{"unassigned simple f8 20", []byte{0xf8, 0x20}, true, cbor.ErrReserved},
		{"two-byte simple below 32 (f8 00)", []byte{0xf8, 0x00}, false, nil},
		{"two-byte simple below 32 (f8 1f)", []byte{0xf8, 0x1f}, false, nil},
		{"AI 30", []byte{0x1e}, false, nil},
		{"stray break", []byte{0xff}, false, nil},
		{"truncated after a tag head", []byte{0xc0}, false, nil},
	} {
		_, err := cbor.Decode(c.b)
		if err == nil {
			t.Errorf("%s: ADMITTED", c.what)
			continue
		}
		if got := errors.Is(err, cbor.ErrNonCanonical); got != c.nc {
			t.Errorf("%s: non-canonical class = %v (%v), want %v", c.what, got, err, c.nc)
		}
		if c.cause != nil && !errors.Is(err, c.cause) {
			t.Errorf("%s: cause %v, want %v", c.what, err, c.cause)
		}
	}
}
