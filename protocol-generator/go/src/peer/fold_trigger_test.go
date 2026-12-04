package peer

// The fold trigger (F113; channel DRAFT 4 §3/§10, carried-request §3a "emit first,
// enforce second"; go A-79). On dev FoldTrigger is OFF: over a SECURE binding (ecs) a
// response with neither a signature nor `request` is heard by its request_id, and a
// session proof without K-1's `channel` / K-2's `declarations` is accepted, so a seat
// that has not built the drafts stays audible. Over `plain` both are refused from the
// first build. With the trigger ON both are refused on every binding.
//
// PLANTS (each must redden a named row):
//   FT1 enforced() returns true unconditionally (the spike's check) → TestFoldTriggerResponse "ecs, trigger off"
//                                                                    and TestFoldTriggerProof "ecs, trigger off"
//   FT2 enforced() ignores FoldTrigger                              → the "trigger on" rows of both tests
//   FT3 enforced() treats plain as secure                           → the "plain" rows of both tests

import (
	"net"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// triggerPipe is rhPipe over the binding named.
func triggerPipe(t *testing.T, channel string) (*transportIO, net.Conn) {
	t.Helper()
	var a, b session.Channel
	if channel == session.ChannelPlain {
		a, b = plainSessionPair(t)
	} else {
		ea, eb := sessionPair(t)
		a, b = ea, eb
	}
	w := &sessWire{Conn: b.Raw(), sc: b}
	tio := newTransportIO(a)
	tio.c = &conn{remotePeer: rhRemote.PeerEntity()}
	go tio.readLoop(func(Envelope) {})
	t.Cleanup(func() { tio.closeIO(); w.Close() })
	return tio, w
}

func withTrigger(t *testing.T, on bool) {
	t.Helper()
	was := FoldTrigger
	FoldTrigger = on
	t.Cleanup(func() { FoldTrigger = was })
}

func TestFoldTriggerResponse(t *testing.T) {
	bare := func(req Envelope) []byte { // what a seat without §3a writes: no signature, no request
		id, _ := req.Root.Text("request_id")
		b, _ := FrameOfEnvelope(NewEnvelope(MakeResponse(id, 200, EmptyParams())))
		return b
	}
	namedUnsigned := func(req Envelope) []byte {
		id, _ := req.Root.Text("request_id")
		b, _ := FrameOfEnvelope((&transportIO{}).sealResponse(NewEnvelope(MakeResponse(id, 200, EmptyParams())), req.Name()))
		return b
	}
	for _, row := range []struct {
		what    string
		channel string
		trigger bool
		answer  func(Envelope) []byte
		accept  bool
	}{
		{"ecs, trigger off: a bare response is heard", session.ChannelECS, false, bare, true},
		{"ecs, trigger off: a named unsigned response is held to both", session.ChannelECS, false, namedUnsigned, false},
		{"ecs, trigger off: control, signed and named", session.ChannelECS, false, func(r Envelope) []byte { return rhAnswer(r, 200) }, true},
		{"ecs, trigger on: a bare response is discarded", session.ChannelECS, true, bare, false},
		{"plain, trigger off: a bare response is discarded", session.ChannelPlain, false, bare, false},
		{"plain, trigger off: control, signed and named", session.ChannelPlain, false, func(r Envelope) []byte { return rhAnswer(r, 200) }, true},
	} {
		withTrigger(t, row.trigger)
		tio, remote := triggerPipe(t, row.channel)
		go func() {
			payload, err := ReadFrame(remote)
			if err != nil {
				return
			}
			req, _ := EnvelopeOfFrame(payload)
			_ = WriteFrame(remote, row.answer(req))
		}()
		_, ok, timedOut := tio.outboundWithin(rhRequest("ft"), 400*time.Millisecond)
		if row.accept && (!ok || timedOut) {
			t.Errorf("%s: not accepted (ok=%v timedOut=%v)", row.what, ok, timedOut)
		}
		if !row.accept && !timedOut {
			t.Errorf("%s: accepted, want discarded", row.what)
		}
	}
}

func TestFoldTriggerProof(t *testing.T) {
	strip := func(m map[string]cbor.Value) { delete(m, "channel"); delete(m, "declarations") }
	for _, row := range []struct {
		what    string
		channel string
		trigger bool
		accept  bool
	}{
		{"ecs, trigger off: a proof with neither field is accepted", session.ChannelECS, false, true},
		{"ecs, trigger on: a proof with neither field fails", session.ChannelECS, true, false},
		{"plain, trigger off: a proof with neither field fails", session.ChannelPlain, false, false},
	} {
		withTrigger(t, row.trigger)
		p, err := NewPeer(fixedSeed(0x65))
		if err != nil {
			t.Fatal(err)
		}
		h := randomBytes(32)
		// The initiator's check of the responder's first frame.
		_, why := authenticateResponder(firstFrameWith(p, h, nil, strip), p.localPeer, row.channel, h)
		if row.accept != (why == "") {
			t.Errorf("initiator, %s: why=%q", row.what, why)
		}
		// The responder's check of the initiator's proof.
		me, _ := MakeIdentity(fixedSeed(0x66))
		c := &conn{onSession: true, binding: randomBytes(32), channel: row.channel}
		auth := authEntity(authFields(me))
		inc := make(Included)
		proof := proofWith("initiator", me.PeerID(), c.binding, nil, nil)
		inc.Add(me.PeerEntity())
		inc.Add(proof)
		inc.Add(me.SignEntity(proof))
		o := authenticateOn(p, c, auth, inc)
		if row.accept != (o.status == 200) {
			t.Errorf("responder, %s: %d %q", row.what, o.status, ocCode(o))
		}
	}
}
