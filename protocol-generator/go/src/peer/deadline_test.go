package peer

// R-h of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — GUIDE-CONFORMANCE §7a.1b's
// `deadline_ms` on dispatch-outbound, enforced at the REQUEST layer (§6.11(c);
// CONFORMANCE-MATRIX fn ¹⁴(b), at 0 of 46 before this). Two layers:
//   - transport: a per-call timer on transportIO.outboundWithin, over a session;
//   - handler: param validation, the deadline reaching the seam, expiry -> 503
//     recv_timeout.
// Every timing assertion is bounded so a regression fails rather than hangs.

import (
	"net"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func rhRequest(id string) Envelope {
	return NewEnvelope(MakeExecute(id, "system/validate/echo", "echo", mustEntity("primitive/any", emptyMap())))
}

// A transportIO over one end of a session, its read loop routing responses; the
// other end is returned as a frame-stream net.Conn for the test to play the remote.
func rhPipe(t *testing.T) (*transportIO, net.Conn) {
	t.Helper()
	a, sb := sessionPair(t)
	b := &sessWire{Conn: sb.Raw(), sc: sb}
	tio := newTransportIO(a)
	// §3a (SPIKE plain): the caller accepts only a response signed by the session's peer
	// and naming its request — the pipe's far end is rhRemote.
	tio.c = &conn{remotePeer: rhRemote.PeerEntity()}
	go tio.readLoop(func(Envelope) {})
	t.Cleanup(func() { tio.closeIO(); b.Close() })
	return tio, b
}

// rhRemote is the identity the pipe's far end answers as (§3a).
var rhRemote, _ = MakeIdentity(fixedSeed(0x7E))

// rhAnswer is a response to req, sealed as a responder signs it (§3a).
func rhAnswer(req Envelope, status uint64) []byte {
	id, _ := req.Root.Text("request_id")
	signer := &transportIO{signer: &rhRemote}
	resp, _ := FrameOfEnvelope(signer.sealResponse(NewEnvelope(MakeResponse(id, status, mustEntity("primitive/any", emptyMap()))), req.Name()))
	return resp
}

func rhPendingCount(tio *transportIO) int {
	tio.pendingMu.Lock()
	defer tio.pendingMu.Unlock()
	return len(tio.pending)
}

// (1) anti-vacuity: a target that never answers times out NEAR the deadline, and
// its pending entry is gone. PLANT: ignore d (call outbound) — the call then hangs,
// and the bound below fails it.
func TestRhDeadlineExpiresNearD(t *testing.T) {
	tio, remote := rhPipe(t)
	go func() { // read and never answer
		for {
			if _, err := ReadFrame(remote); err != nil {
				return
			}
		}
	}()
	d := 150 * time.Millisecond
	done := make(chan [2]bool, 1)
	start := time.Now()
	go func() {
		_, ok, timedOut := tio.outboundWithin(rhRequest("rh-1"), d)
		done <- [2]bool{ok, timedOut}
	}()
	select {
	case r := <-done:
		el := time.Since(start)
		if !r[1] || r[0] {
			t.Fatalf("want timedOut, got ok=%v timedOut=%v", r[0], r[1])
		}
		if el < d || el > d+time.Second {
			t.Fatalf("expired after %v, want near %v", el, d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a request with a 150ms deadline to a silent target did not return within 3s")
	}
	if n := rhPendingCount(tio); n != 0 {
		t.Fatalf("expired request left %d pending entr(y/ies) — a late reply would be mis-routed", n)
	}
}

// (2) the discriminator: two STAGGERED deadlines on ONE connection, the second
// answered between them — the first expires, the second succeeds.
// PLANT: a connection-wide deadline (SetReadDeadline on the shared socket).
func TestRhStaggeredDeadlinesAreIndependent(t *testing.T) {
	tio, remote := rhPipe(t)
	go func() { // answer only rh-late, ~100ms after it arrives
		for {
			payload, err := ReadFrame(remote)
			if err != nil {
				return
			}
			env, err := EnvelopeOfFrame(payload)
			if err != nil {
				continue
			}
			if id, _ := env.Root.Text("request_id"); id == "rh-late" {
				time.Sleep(100 * time.Millisecond)
				_ = WriteFrame(remote, rhAnswer(env, 200))
			}
		}
	}()
	type res struct{ ok, timedOut bool }
	short, long := make(chan res, 1), make(chan res, 1)
	go func() {
		_, ok, to := tio.outboundWithin(rhRequest("rh-short"), 250*time.Millisecond)
		short <- res{ok, to}
	}()
	time.Sleep(20 * time.Millisecond)
	go func() { _, ok, to := tio.outboundWithin(rhRequest("rh-late"), 2*time.Second); long <- res{ok, to} }()
	for name, ch := range map[string]chan res{"short": short, "late": long} {
		select {
		case r := <-ch:
			if name == "short" && !r.timedOut {
				t.Errorf("short-deadline request did not expire (ok=%v)", r.ok)
			}
			if name == "late" && (!r.ok || r.timedOut) {
				t.Errorf("answered request failed (ok=%v timedOut=%v) — its deadline is not its own", r.ok, r.timedOut)
			}
		case <-time.After(4 * time.Second):
			t.Fatalf("%s request did not return within 4s", name)
		}
	}
}

// A late reply to an expired request is dropped, not delivered to someone else.
func TestRhLateReplyIsDropped(t *testing.T) {
	tio, remote := rhPipe(t)
	ids := make(chan string, 4)
	go func() {
		for {
			payload, err := ReadFrame(remote)
			if err != nil {
				return
			}
			if env, err := EnvelopeOfFrame(payload); err == nil {
				id, _ := env.Root.Text("request_id")
				ids <- id
			}
		}
	}()
	expired := make(chan bool, 1)
	go func() { _, _, to := tio.outboundWithin(rhRequest("rh-gone"), 50*time.Millisecond); expired <- to }()
	select {
	case to := <-expired:
		if !to {
			t.Fatal("precondition: the request should have expired")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a 50ms-deadline request did not return within 3s")
	}
	<-ids
	resp, _ := FrameOfEnvelope(NewEnvelope(MakeResponse("rh-gone", 200, mustEntity("primitive/any", emptyMap()))))
	_ = WriteFrame(remote, resp)
	time.Sleep(50 * time.Millisecond)
	if n := rhPendingCount(tio); n != 0 {
		t.Fatalf("pending table holds %d entr(y/ies) after a late reply", n)
	}
}

// --- handler layer ----------------------------------------------------------

type rhSeam struct {
	gotD      time.Duration
	usedPlain bool
	expire    bool
	reply     *Entity // the response root the seam returns; nil = a well-formed 200
}

func (s *rhSeam) answer() Envelope {
	if s.reply != nil {
		return NewEnvelope(*s.reply)
	}
	return NewEnvelope(MakeResponse("x", 200, mustEntity("primitive/any", emptyMap())))
}

func rhHandlerCall(t *testing.T, deadline *cbor.Value, seam *rhSeam) outcome {
	t.Helper()
	p, err := NewPeer(make([]byte, 32), WithConformance())
	if err != nil {
		t.Fatal(err)
	}
	pattern := "/" + p.localPeer + "/system/validate/dispatch-outbound"
	own, ok := p.validateOwnGrant(pattern)
	if !ok {
		t.Fatal("precondition: dispatch-outbound grant does not validate")
	}
	pairs := []cbor.Pair{
		cbor.Entry("target", cbor.Text("system/validate/echo")),
		cbor.Entry("operation", cbor.Text("echo")),
		cbor.Entry("value", cbor.NewMap(cbor.Entry("x", cbor.Uint(1)))),
	}
	if deadline != nil {
		pairs = append(pairs, cbor.Entry("deadline_ms", *deadline))
	}
	exec := MakeExecute("rh", pattern, "dispatch", mustEntity("primitive/any", cbor.NewMap(pairs...)))
	c := &conn{
		outbound: func(Envelope) (Envelope, bool) {
			seam.usedPlain = true
			return seam.answer(), true
		},
		outboundWithin: func(_ Envelope, d time.Duration) (Envelope, bool, bool) {
			seam.gotD = d
			if seam.expire {
				return Envelope{}, false, true
			}
			return seam.answer(), true, false
		},
	}
	return dispatchOutboundHandler{p}.handleOp("dispatch",
		&dispatchCtx{exec: exec, conn: c, included: make(Included), pattern: pattern, ownGrant: own})
}

func cv(v cbor.Value) *cbor.Value { return &v }

// (3)+(4) 0, a non-integer, and a value above the ceiling are 400 invalid_params.
// PLANT: clamp an over-ceiling value instead of refusing it.
func TestRhInvalidDeadlinesAreRefused(t *testing.T) {
	for name, v := range map[string]cbor.Value{
		"zero":         cbor.Uint(0),
		"non-integer":  cbor.Text("250"),
		"over-ceiling": cbor.Uint(maxDeadlineMs + 1),
	} {
		var seam rhSeam
		out := rhHandlerCall(t, cv(v), &seam)
		code, _ := out.result.Text("code")
		if out.status != 400 || code != "invalid_params" {
			t.Errorf("deadline_ms %s: answered %d %q, want 400 invalid_params", name, out.status, code)
		}
		if seam.gotD != 0 || seam.usedPlain {
			t.Errorf("deadline_ms %s: the request was SENT — a refused deadline must not dispatch", name)
		}
	}
}

// The deadline reaches the seam unchanged; absent, the plain seam is used.
// PLANT: ignore deadline_ms (pass 0 to outboundDispatch).
func TestRhDeadlineReachesTheSeam(t *testing.T) {
	var seam rhSeam
	if out := rhHandlerCall(t, cv(cbor.Uint(250)), &seam); out.status != 200 {
		t.Fatalf("deadline_ms 250: answered %d", out.status)
	}
	if seam.gotD != 250*time.Millisecond || seam.usedPlain {
		t.Fatalf("seam saw deadline %v (plain=%v), want 250ms on the deadline seam", seam.gotD, seam.usedPlain)
	}
	var none rhSeam
	if out := rhHandlerCall(t, nil, &none); out.status != 200 || !none.usedPlain || none.gotD != 0 {
		t.Fatalf("absent deadline_ms changed behaviour (status %d, plain=%v, d=%v)", out.status, none.usedPlain, none.gotD)
	}
}

// Expiry surfaces as 503 recv_timeout. PLANT: map expiry to the generic service_unavailable.
func TestRhExpirySurfacesAsRecvTimeout(t *testing.T) {
	seam := rhSeam{expire: true}
	out := rhHandlerCall(t, cv(cbor.Uint(250)), &seam)
	code, _ := out.result.Text("code")
	if out.status != 503 || code != "recv_timeout" {
		t.Fatalf("expired deadline answered %d %q, want 503 recv_timeout", out.status, code)
	}
}

// §6.12 protocol_error (core 0.8.3.27): a response the transport accepted (§3.3's tests
// passed) that is malformed — a required §3.3 field missing, or an error status with no
// `code` — surfaces as 502 protocol_error; a well-formed error is passed through.
// PLANT P12: drop the malformed-response test in dispatchOutboundHandler.
func TestFoldAcceptedMalformedResponseIsProtocolError(t *testing.T) {
	m := func(pairs ...cbor.Pair) *Entity { e := mustEntity("system/protocol/execute/response", cbor.NewMap(pairs...)); return &e }
	errRes := ErrorResult("capability_denied", "").ToCbor()
	noCode := mustEntity("system/protocol/error", cbor.NewMap(cbor.Entry("message", cbor.Text("x")))).ToCbor()
	for _, row := range []struct {
		what   string
		reply  *Entity
		status uint64
	}{
		{"no status", m(cbor.Entry("request_id", cbor.Text("x")), cbor.Entry("result", EmptyParams().ToCbor())), 502},
		{"no result", m(cbor.Entry("request_id", cbor.Text("x")), cbor.Entry("status", cbor.Uint(200))), 502},
		{"an error status with no code", m(cbor.Entry("request_id", cbor.Text("x")), cbor.Entry("status", cbor.Uint(403)), cbor.Entry("result", noCode)), 502},
		{"control: a well-formed error", m(cbor.Entry("request_id", cbor.Text("x")), cbor.Entry("status", cbor.Uint(403)), cbor.Entry("result", errRes)), 200},
		{"control: a well-formed 200", nil, 200},
	} {
		seam := rhSeam{reply: row.reply}
		out := rhHandlerCall(t, nil, &seam)
		code, _ := out.result.Text("code")
		if out.status != row.status || (row.status == 502 && code != "protocol_error") {
			t.Errorf("%s: %d %q, want %d", row.what, out.status, code, row.status)
		}
	}
}
