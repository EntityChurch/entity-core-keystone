package peer

// R-x of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 — every non-canonical ECF frame is 400
// non_canonical_ecf (§1.11, §4.7, §4.11 arm 5a; ENTITY-CBOR-ENCODING §6.3, §9.2;
// required since 0.8.2.27, tag positions widened to the whole frame at 0.8.3.23).
// Bytes that DECODE as CBOR and are not canonical ECF take that code wherever the
// defect sits; bytes that do NOT decode stay 400 invalid_request; a correlated coded
// frame wherever the request_id survives, and the stream stays synchronized.
//
// DRIVEN OVER A SOCKET: each frame is written raw to a listening peer and the coded
// response read back, so the transport/admission path a frame actually takes is what
// answers — not the decoder function alone. The base frame is a valid `hello`
// EXECUTE, which the peer admits pre-authentication (the control row answers 200).
// After each refusal the SAME connection is sent a canonical hello, which must be
// served: the stream stayed synchronized.
//
// PLANTS (each must redden a named test):
//   X1 map one member back to invalid_request          → TestRxWireNonCanonicalMembers
//   X2 let a non-minimal integer decode                → TestRxWireNonCanonicalMembers, TestRxDecoderClassifies
//   X3 check tags in `data` only                       → TestRxWireNonCanonicalMembers

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"net"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// rawEnc encodes v with minimal heads but writes every map's pairs IN THE GIVEN
// ORDER and keeps duplicates — the one thing cbor.Encode refuses to do. Scalars go
// through cbor.Encode. rawEnc(Decode(canonical)) == canonical (asserted below).
func rawEnc(t *testing.T, v cbor.Value) []byte {
	t.Helper()
	head := func(mt byte, n int) []byte {
		b, _ := cbor.Encode(cbor.Uint(uint64(n)))
		b[0] = (b[0] & 0x1f) | mt
		return b
	}
	switch v.Kind {
	case cbor.KindArray:
		out := head(0x80, len(v.Array))
		for _, e := range v.Array {
			out = append(out, rawEnc(t, e)...)
		}
		return out
	case cbor.KindMap:
		out := head(0xa0, len(v.Map))
		for _, p := range v.Map {
			out = append(out, rawEnc(t, p.Key)...)
			out = append(out, rawEnc(t, p.Val)...)
		}
		return out
	}
	b, err := cbor.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// mapAt returns a pointer to m's value at key (decoded order), for mutation.
func mapAt(t *testing.T, m *cbor.Value, key string) *cbor.Value {
	t.Helper()
	for i := range m.Map {
		if m.Map[i].Key.Kind == cbor.KindText && m.Map[i].Key.Text == key {
			return &m.Map[i].Val
		}
	}
	t.Fatalf("no key %q", key)
	return nil
}

func reversed(ps []cbor.Pair) []cbor.Pair {
	out := make([]cbor.Pair, len(ps))
	for i := range ps {
		out[len(ps)-1-i] = ps[i]
	}
	return out
}

// rxHello is the base frame: a valid `connect:renew` EXECUTE with request_id rid,
// answered 200 on an established session (0.8.3.26: the hello request is gone; renew
// is the connect operation an established session admits without author or
// capability, and its params are not evaluated). `xfloat` (1.5), `xint` (5) and `xnan`
// (NaN) are unknown params fields — MUST-ignore — that give the float, NaN and
// small-integer members a unique splice site inside `data`. The NaN row splices one
// NaN for another, so the content_hash still verifies and the only defect left is the
// encoding (a value change would be hash_mismatch).
func rxHello(t *testing.T, rid string) []byte {
	t.Helper()
	me, _ := MakeIdentity(fixedSeed(0xC1))
	params := mustEntity("primitive/any", cbor.NewMap(
		cbor.Entry("peer_id", cbor.Text(me.PeerID())),
		cbor.Entry("xbytes", cbor.Bytes(bytes.Repeat([]byte{0x5a}, 32))),
		cbor.Entry("protocols", strList("entity-core/1.0")),
		cbor.Entry("timestamp", cbor.Uint(1_700_000_000_000)), // fixed: frames are compared byte-for-byte
		cbor.Entry("xfloat", cbor.Float(1.5)),
		cbor.Entry("xint", cbor.Uint(5)),
		cbor.Entry("xnan", cbor.Float(math.NaN())),
	))
	return frameOf(t, NewEnvelope(MakeExecute(rid, "system/protocol/connect", "renew", params)))
}

func enc(v cbor.Value) []byte { b, _ := cbor.Encode(v); return b }

// rxCase is one frame and what it must be answered with.
type rxCase struct {
	member, position string
	frame            []byte
	code             string // 400 <code>; "" = admitted (the hello answers 200)
	rid              string // the request_id the answer must carry ("" = uncorrelated allowed)
}

func rxCases(t *testing.T) []rxCase {
	t.Helper()
	var cs []rxCase
	add := func(member, position, rid string, frame []byte, code string) {
		cs = append(cs, rxCase{member, position, frame, code, rid})
	}
	// mutate decodes the canonical base frame, applies f, and re-encodes raw.
	mutate := func(rid string, f func(env *cbor.Value)) []byte {
		v, err := cbor.Decode(rxHello(t, rid))
		if err != nil {
			t.Fatal(err)
		}
		f(&v)
		return rawEnc(t, v)
	}
	execData := func(env *cbor.Value) *cbor.Value { return mapAt(t, mapAt(t, env, "root"), "data") }
	paramsData := func(env *cbor.Value) *cbor.Value { return mapAt(t, mapAt(t, execData(env), "params"), "data") }
	ridText := func(rid string) []byte { return enc(cbor.Text(rid)) }
	proto := enc(cbor.Text("entity-core/1.0"))
	uri := enc(cbor.Text("system/protocol/connect"))

	// control + the two non-members
	add("canonical (control)", "-", "rx-ok", rxHello(t, "rx-ok"), "")
	if b := rxHello(t, "rx-self"); !bytes.Equal(mutate("rx-self", func(*cbor.Value) {}), b) {
		t.Fatal("rawEnc does not reproduce the canonical frame — every key-order row would be meaningless")
	}
	trunc := rxHello(t, "rx-trunc")
	add("truncated item (does not decode)", "whole frame", "", trunc[:len(trunc)-3], "invalid_request")
	add("trailing bytes (does not decode)", "whole frame", "", append(rxHello(t, "rx-trail"), 0x00), "invalid_request")

	// tag (major type 6)
	b := rxHello(t, "rx-tag-d")
	add("tag", "data (params.protocols[0])", "rx-tag-d", splice(t, b, proto, append([]byte{0xc0}, proto...)), "non_canonical_ecf")
	b = rxHello(t, "rx-tag-e")
	add("tag", "envelope (tag 32 on uri)", "rx-tag-e", splice(t, b, uri, append([]byte{0xd8, 0x20}, uri...)), "non_canonical_ecf")
	b = rxHello(t, "rx-tag-e2")
	add("tag", "envelope (tag on request_id)", "rx-tag-e2", splice(t, b, ridText("rx-tag-e2"), append([]byte{0xc0}, ridText("rx-tag-e2")...)), "non_canonical_ecf")
	add("tag 55799", "whole frame", "rx-tag-f", append([]byte{0xd9, 0xd9, 0xf7}, rxHello(t, "rx-tag-f")...), "non_canonical_ecf")

	// non-minimal integer
	b = rxHello(t, "rx-nmi-d")
	xint := append(enc(cbor.Text("xint")), 0x05)
	add("non-minimal integer", "data (xint 5 as 18 05)", "rx-nmi-d", splice(t, b, xint, append(enc(cbor.Text("xint")), 0x18, 0x05)), "non_canonical_ecf")
	// non-minimal length
	b = rxHello(t, "rx-nml-d")
	add("non-minimal length", "data (protocols array 98 01)", "rx-nml-d", splice(t, b, append([]byte{0x81}, proto...), append([]byte{0x98, 0x01}, proto...)), "non_canonical_ecf")
	b = rxHello(t, "rx-nml-e")
	add("non-minimal length", "envelope (request_id text 78 len)", "rx-nml-e", splice(t, b, ridText("rx-nml-e"), append([]byte{0x78, 8}, []byte("rx-nml-e")...)), "non_canonical_ecf")
	b = rxHello(t, "rx-nml-f")
	add("non-minimal length", "whole frame (top map b8 n)", "rx-nml-f", append([]byte{0xb8, b[0] & 0x1f}, b[1:]...), "non_canonical_ecf")

	// indefinite length
	b = rxHello(t, "rx-ind-d")
	add("indefinite length", "data (protocols 9f..ff)", "rx-ind-d", splice(t, b, append([]byte{0x81}, proto...), append(append([]byte{0x9f}, proto...), 0xff)), "non_canonical_ecf")
	b = rxHello(t, "rx-ind-e")
	add("indefinite length", "envelope (request_id 7f..ff)", "rx-ind-e", splice(t, b, ridText("rx-ind-e"), append(append([]byte{0x7f}, ridText("rx-ind-e")...), 0xff)), "non_canonical_ecf")
	b = rxHello(t, "rx-ind-f")
	add("indefinite length", "whole frame (top map bf..ff)", "rx-ind-f", append(append([]byte{0xbf}, b[1:]...), 0xff), "non_canonical_ecf")

	// keys out of ECF order
	add("keys out of order", "data (params.data reversed)", "rx-ord-d", mutate("rx-ord-d", func(env *cbor.Value) {
		d := paramsData(env)
		d.Map = reversed(d.Map)
	}), "non_canonical_ecf")
	add("keys out of order", "envelope (execute data reversed)", "rx-ord-e", mutate("rx-ord-e", func(env *cbor.Value) {
		d := execData(env)
		d.Map = reversed(d.Map)
	}), "non_canonical_ecf")
	add("keys out of order", "entity wrapper (root reversed)", "rx-ord-w", mutate("rx-ord-w", func(env *cbor.Value) {
		r := mapAt(t, env, "root")
		r.Map = reversed(r.Map)
	}), "non_canonical_ecf")

	// duplicate map key
	add("duplicate key", "data (params.data xbytes twice)", "rx-dup-d", mutate("rx-dup-d", func(env *cbor.Value) {
		d := paramsData(env)
		d.Map = append(d.Map, cbor.Entry("xbytes", *mapAt(t, d, "xbytes")))
	}), "non_canonical_ecf")
	add("duplicate key", "envelope (request_id twice)", "rx-dup-e", mutate("rx-dup-e", func(env *cbor.Value) {
		d := execData(env)
		d.Map = append(d.Map, cbor.Entry("request_id", cbor.Text("rx-dup-e")))
	}), "non_canonical_ecf")

	// non-shortest float
	b = rxHello(t, "rx-flt-d")
	add("non-shortest float", "data (1.5 as fb)", "rx-flt-d", splice(t, b, []byte{0xf9, 0x3e, 0x00}, []byte{0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0}), "non_canonical_ecf")
	b = rxHello(t, "rx-nan-d")
	add("non-canonical NaN", "data (xnan f9 7e00 → f9 7e01)", "rx-nan-d", splice(t, b, []byte{0xf9, 0x7e, 0x00}, []byte{0xf9, 0x7e, 0x01}), "non_canonical_ecf")

	// Members the 0.8.3.23 text left unsure, now placed by the post-0.8.3.23 P-6 line.
	// Invalid UTF-8 is well-formed and not ECF (post-0.8.3.23 proposal P-6, recipe Q-6;
	// it was this file's unsure invalid_request until then): non_canonical_ecf, correlated.
	b = rxHello(t, "rx-utf-d")
	bad := append([]byte(nil), proto...)
	bad[len(bad)-1] = 0xff
	add("invalid UTF-8 (P-6: well-formed, not ECF)", "data (protocols[0])", "rx-utf-d", splice(t, b, proto, bad), "non_canonical_ecf")
	// A well-formed simple value ECF has no value for decodes as CBOR: non-canonical.
	b = rxHello(t, "rx-und-d")
	add("undefined f7 (P-6: non-canonical)", "data (xint → f7)", "rx-und-d", splice(t, b, xint, append(enc(cbor.Text("xint")), 0xf7)), "non_canonical_ecf")
	b = rxHello(t, "rx-smp-d")
	add("simple(16) f0 (P-6: non-canonical)", "data (xint → f0)", "rx-smp-d", splice(t, b, xint, append(enc(cbor.Text("xint")), 0xf0)), "non_canonical_ecf")
	return cs
}

type rxAnswer struct {
	status uint64
	code   string
	rid    string
	got    bool // a frame came back at all
}

func (a rxAnswer) String() string {
	if !a.got {
		return "NO FRAME"
	}
	return itoa(int(a.status)) + " " + a.code + " rid=" + a.rid
}

func rxSend(t *testing.T, c net.Conn, payload []byte) rxAnswer {
	t.Helper()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := c.Write(append(hdr[:], payload...)); err != nil {
		return rxAnswer{}
	}
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	resp, err := ReadFrame(c)
	if err != nil {
		return rxAnswer{}
	}
	env, err := EnvelopeOfFrame(resp)
	if err != nil {
		return rxAnswer{got: true, code: "UNDECODABLE RESPONSE"}
	}
	a := rxAnswer{got: true}
	a.status, _ = env.Root.Uint("status")
	a.rid, _ = env.Root.Text("request_id")
	if res, ok := env.Root.SubEntity("result"); ok && a.status != 200 {
		a.code, _ = res.Text("code")
	}
	return a
}

// TestRxWireNonCanonicalMembers drives every member at every position through a
// real socket. -v prints the table (the R-x deliverable). PLANTS X1, X2, X3.
func TestRxWireNonCanonicalMembers(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xC0))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := p.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for _, c := range rxCases(t) {
		conn, err := wireTo(t, ln)
		if err != nil {
			t.Fatal(err)
		}
		a := rxSend(t, conn, c.frame)
		want := "200"
		ok := a.got
		if c.code == "" {
			ok = ok && a.status == 200
		} else {
			want = "400 " + c.code
			ok = ok && a.status == 400 && a.code == c.code
		}
		if c.rid != "" {
			want += " rid=" + c.rid
			ok = ok && a.rid == c.rid
		}
		// The stream stays synchronized: a canonical hello on the same connection is
		// served — unless the refusal was a truncation, which desynchronizes it.
		after := "-"
		if c.member != "truncated item (does not decode)" && c.code != "" {
			b := rxSend(t, conn, rxHello(t, "rx-after"))
			after = b.String()
			if !b.got || b.status != 200 || b.rid != "rx-after" {
				ok = false
			}
		}
		t.Logf("| %-34s | %-36s | %-40s | after: %s", c.member, c.position, a, after)
		if !ok {
			t.Errorf("%s @ %s: answered %s (then %s), want %s", c.member, c.position, a, after, want)
		}
		conn.Close()
	}
}

// TestRxDecoderClassifies pins the partition at the codec: does-not-decode errors
// are NOT the non-canonical class; every member IS. PLANT X2.
func TestRxDecoderClassifies(t *testing.T) {
	for _, c := range []struct {
		what string
		b    []byte
		nc   bool
	}{
		{"non-minimal uint 18 05", []byte{0x18, 0x05}, true},
		{"non-minimal nint 38 05", []byte{0x38, 0x05}, true},
		{"non-minimal length 78 01 61", []byte{0x78, 0x01, 'a'}, true},
		{"indefinite array 9f 01 ff", []byte{0x9f, 0x01, 0xff}, true},
		{"indefinite text 7f 61 61 ff", []byte{0x7f, 0x61, 'a', 0xff}, true},
		{"keys out of order {bb, a}", []byte{0xa2, 0x62, 'b', 'b', 0x01, 0x61, 'a', 0x02}, true},
		{"duplicate key", []byte{0xa2, 0x61, 'a', 0x01, 0x61, 'a', 0x02}, true},
		{"tag 0", []byte{0xc0, 0x60}, true},
		{"float 1.0 as fa", []byte{0xfa, 0x3f, 0x80, 0, 0}, true},
		{"NaN payload f9 7e01", []byte{0xf9, 0x7e, 0x01}, true},
		{"unassigned simple value 0xf0 (simple 16)", []byte{0xf0}, true},
		{"undefined 0xf7", []byte{0xf7}, true},
		{"truncated text", []byte{0x62, 'a'}, false},
		{"reserved additional info 0x1c", []byte{0x1c}, false},
		{"lone break 0xff", []byte{0xff}, false},
		{"simple value < 32 in f8", []byte{0xf8, 0x10}, false},
		{"invalid UTF-8 (P-6: non-canonical)", []byte{0x61, 0xff}, true},
		{"trailing bytes", []byte{0x01, 0x01}, false},
		{"indefinite text with a byte-string chunk", []byte{0x7f, 0x41, 'a', 0xff}, false},
		{"tag then truncation", []byte{0xc0, 0x62, 'a'}, false},
	} {
		_, err := cbor.Decode(c.b)
		if err == nil {
			t.Errorf("%s: ACCEPTED", c.what)
			continue
		}
		if got := errors.Is(err, cbor.ErrNonCanonical); got != c.nc {
			t.Errorf("%s: non-canonical = %v (%v), want %v", c.what, got, err, c.nc)
		}
	}
	// Antecedent: canonical bytes decode — 1.0 as f9 3c00, a sorted map.
	for _, b := range [][]byte{{0xf9, 0x3c, 0x00}, {0xa2, 0x61, 'a', 0x02, 0x62, 'b', 'b', 0x01}, {0xf6}} {
		if _, err := cbor.Decode(b); err != nil {
			t.Errorf("canonical %x refused: %v", b, err)
		}
	}
}
