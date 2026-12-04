package peer

// R-v of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 — `hello.timestamp` is REQUIRED and its
// value is never refused (§4.6, §4.7 step 4, 0.8.3.22). §3.8 declares `timestamp`
// primitive/uint without `optional: true`, and step 4 owes every such field at every
// §2.11 level: absent or not an unsigned integer → 400 invalid_request, after step
// 3's state refusal and before step 5's protocols. 0, a far-future value and any skew
// are admitted. No oracle has 0.8.3.22; these are the gate.
//
// PLANTS (each must redden a named test):
//   V1 make timestamp optional (absent → 200)          → TestRvTimestampAbsentIsStructure
//   V2 refuse a timestamp of 0 or skewed               → TestRvTimestampValueIsNeverRefused
//   V3 check it after protocols (step 5)               → TestRvTimestampIsStepFour

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func TestRvTimestampAbsentIsStructure(t *testing.T) {
	f := newRF(t)
	s, c := f.run("hello", f.helloWith(nil, "timestamp"), nil)
	f.want("hello with no timestamp", s, c, 400, "invalid_request")
}

func TestRvTimestampWrongTypeIsStructure(t *testing.T) {
	for what, v := range map[string]cbor.Value{
		`text "1"`:     cbor.Text("1"),
		"negative int": cbor.Int(-1),
		"float 1.5":    cbor.Float(1.5),
		"null":         cbor.Null(),
		"bytes":        cbor.Bytes([]byte{1}),
	} {
		f := newRF(t)
		s, c := f.run("hello", f.helloWith(map[string]cbor.Value{"timestamp": v}), nil)
		f.want("hello timestamp "+what, s, c, 400, "invalid_request")
	}
}

// PLANT V2: the value is never a refusal reason.
func TestRvTimestampValueIsNeverRefused(t *testing.T) {
	for what, v := range map[string]uint64{
		"0":            0,
		"2^63":         1 << 63,
		"2^64-1":       ^uint64(0),
		"a year ago":   nowMillis() - 365*24*3600*1000,
		"a year ahead": nowMillis() + 365*24*3600*1000,
	} {
		f := newRF(t)
		s, c := f.run("hello", f.helloWith(map[string]cbor.Value{"timestamp": cbor.Uint(v)}), nil)
		f.want("hello timestamp "+what, s, c, 200, "")
	}
}

// Step 4 is both members: no timestamp AND empty protocols is one 400
// invalid_request; and no timestamp with a NON-intersecting protocols set answers
// step 4, not step 5's incompatible_protocol. PLANT V3.
func TestRvTimestampIsStepFour(t *testing.T) {
	f := newRF(t)
	s, c := f.run("hello", f.helloWith(map[string]cbor.Value{"protocols": strList()}, "timestamp"), nil)
	f.want("no timestamp AND empty protocols", s, c, 400, "invalid_request")
	g := newRF(t)
	s, c = g.run("hello", g.helloWith(map[string]cbor.Value{"protocols": strList("entity-core/9.9")}, "timestamp"), nil)
	g.want("no timestamp AND non-intersecting protocols", s, c, 400, "invalid_request")
}

// State before structure: a second hello with no timestamp on an ESTABLISHED
// connection is 409, its parameters not evaluated.
func TestRvStateBeforeTimestamp(t *testing.T) {
	f := newRF(t)
	f.establish()
	s, c := f.run("hello", f.helloWith(nil, "timestamp"), nil)
	f.want("second hello, no timestamp, established", s, c, 409, "connection_already_established")
}

// Every other §3.8-declared optional list is typed too (0.8.3.22: §3.8's
// declarations define membership).
func TestRvOptionalListsAreTyped(t *testing.T) {
	for _, k := range []string{"compression", "encryption", "hash_formats", "key_types"} {
		f := newRF(t)
		s, c := f.run("hello", f.helloWith(map[string]cbor.Value{k: cbor.Text("x")}), nil)
		f.want("hello "+k+" not a text array", s, c, 400, "invalid_request")
	}
}

// Our hello carries it both ways: the response leg, and the dialer's outbound hello
// (a loopback handshake against this peer, which now refuses a hello without one).
func TestRvOwnHelloCarriesTimestamp(t *testing.T) {
	f := newRF(t)
	out := f.h.handleOp("hello", &dispatchCtx{exec: MakeExecute("rv", "system/protocol/connect", "hello", f.helloWith(nil)), conn: f.c})
	if _, ok := out.result.Uint("timestamp"); !ok {
		t.Error("the hello response carries no unsigned timestamp")
	}
	responder, err := NewPeer(fixedSeed(0xB0))
	if err != nil {
		t.Fatal(err)
	}
	me, _ := MakeIdentity(fixedSeed(0xB1))
	ln, err := responder.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cc, err := Dial("127.0.0.1", ln.Port())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	if err := cc.Handshake(me); err != nil {
		t.Errorf("our own outbound hello was refused: %v", err)
	}
}

// Half-open `ping` (0.8.3.22): 409 only from a responder that implements ping. This
// one does not, so it is 501 unsupported_operation — step 2 precedes step 3.
// Verified, not changed.
func TestRvHalfOpenPingIs501(t *testing.T) {
	f := newRF(t)
	f.hello()
	s, c := f.run("ping", EmptyParams(), nil)
	f.want("ping on a half-open connection", s, c, 501, "unsupported_operation")
}
