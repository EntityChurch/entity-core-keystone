package peer

// `timestamp` is REQUIRED in both declarations and its value is never refused (§3.8,
// §4.6 Hardening, §4.7 step 4). Since 0.8.3.26 the two declarations are the
// initiator's `authenticate` (refused by the responder at step 4) and the responder's
// first-frame `hello` (checked by the initiator under §4.7's eighth check).
//
// PLANTS (each must redden a named test):
//   V1 make timestamp optional (absent → 200)          → TestRvTimestampAbsentIsStructure
//   V2 refuse a timestamp of 0 or skewed               → TestRfTimestampValueNeverRefused
//   V3 check it after protocols (step 5)               → TestRvTimestampIsStepFour

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func TestRvTimestampAbsentIsStructure(t *testing.T) {
	f := newRF(t)
	s, c := f.auth(nil, "timestamp")
	f.want("authenticate with no timestamp", s, c, 400, "invalid_request")
	for what, v := range map[string]cbor.Value{
		"text":     cbor.Text("1700000000000"),
		"negative": cbor.Int(-1),
		"float":    cbor.Float(1.5),
		"bytes":    cbor.Bytes([]byte{1}),
	} {
		g := newRF(t)
		s, c := g.auth(map[string]cbor.Value{"timestamp": v})
		g.want("authenticate timestamp "+what, s, c, 400, "invalid_request")
	}
}

// Step 4 precedes step 5: no timestamp AND disjoint protocols is structure.
func TestRvTimestampIsStepFour(t *testing.T) {
	f := newRF(t)
	s, c := f.auth(map[string]cbor.Value{"protocols": strList("entity-core/9.9")}, "timestamp")
	f.want("no timestamp, protocols disjoint", s, c, 400, "invalid_request")
}

// Our declarations carry it: the first frame's hello (with skew_ms, §5.5), checked by
// our own initiator, and the dialer's authenticate, checked by our own responder.
func TestRvOwnDeclarationsCarryTimestamp(t *testing.T) {
	responder, err := NewPeer(fixedSeed(0xB0))
	if err != nil {
		t.Fatal(err)
	}
	first := responder.responderFirstFrame("ecs", randomBytes(32))
	if _, ok := first.Root.Uint("timestamp"); !ok {
		t.Error("the first frame's hello carries no unsigned timestamp")
	}
	if s, ok := first.Root.Uint("skew_ms"); !ok || s != VALIDITY_SKEW_MS {
		t.Errorf("the first frame's hello declares skew_ms %d (%v), want %d", s, ok, VALIDITY_SKEW_MS)
	}
	me, _ := MakeIdentity(fixedSeed(0xB1))
	ln, err := responder.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cc, err := Dial("127.0.0.1", ln.Port(), responder.LocalPeer())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	if err := cc.Handshake(me); err != nil {
		t.Errorf("our own handshake was refused: %v", err)
	}
}
