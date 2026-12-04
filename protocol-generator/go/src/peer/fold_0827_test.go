package peer

// The fold: ENTITY-CORE-PROTOCOL 0.8.3.27, built at the vendored 0.8.3.28 text (which
// changes no rule), arch's ROUTING-2026-10-16-d §2.1 items 1–7. One test per rule
// changed; each names its section. These replace TestFoldTriggerResponse and
// TestFoldTriggerProof (plants FT1–FT3), retired with the switch they measured: there
// is no off arm left to plant into.
//
// PLANTS (each applied to a scratch copy of the peer source, run, and restored; each
// must redden the named test):
//   F1 routeResponse delivers a response with no `request` to calls[0]   → TestFoldResponsesHeldOnEveryBinding
//   F2 proofNamesThis accepts an absent `channel`                         → TestFoldProofFieldsOnEveryBinding
//   F3 proofNamesThis accepts an absent `declarations`                    → TestFoldProofFieldsOnEveryBinding
//   F4 the `once` step before operation-existence (DRAFT 7's place)      → TestFoldOnceAfterOperationExistence
//   F5 `once: false` read as `once: true`                                 → TestFoldOnceFalseIsAbsent
//   F6 onceWithoutAuthor ahead of the address gate on every path (AL-2)   → TestFoldOnceNoAuthorAfterTheAddress
//   F7 the included-key bind skipped for an entry nothing references     → TestFoldUnreferencedMisKeyedEntry
//   F8 a response accepted on any signature by the session's peer         → TestFoldResponseSignatureIsOverItsRoot
//   F9 a response to nothing outstanding dropped without being counted    → TestFoldResponseToNothingIsCounted
//   F10 a second answer to an answered call delivered (the answered mark dropped) → TestFoldSecondAnswerIsDiscarded
//   EN the entity-native `once` step ahead of "no runnable body"          → TestFoldOnceEntityNative
//   MT1 `deliver_to` not typed (k291_align_test.go)                       → TestAL6MistypedExecute
//   MT2 `deliver_token` typed again (AL-6's pre-fold reading)             → TestAL6MistypedExecute

import (
	"bytes"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// pipeOn is rhPipe over the binding named: a transportIO whose read loop routes
// responses, and the far end as a frame stream answering as rhRemote.
func pipeOn(t *testing.T, channel string) (*transportIO, net.Conn) {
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

// answerOnce reads the one request the far end receives and writes answer(req) back.
func answerOnce(remote net.Conn, answer func(Envelope) []byte) {
	go func() {
		payload, err := ReadFrame(remote)
		if err != nil {
			return
		}
		req, _ := EnvelopeOfFrame(payload)
		_ = WriteFrame(remote, answer(req))
	}()
}

// §3.3 "A caller accepts a response only when [MUST] … its signature verifies … and its
// `request` names an envelope the caller sent … A response that fails any of these
// tests is discarded, on every binding — an unsigned response and one with no
// `request` included"; §2.1 item 1 (the switch). Over ecs, plain (the session pairs
// the unit tests run; tls13 shares this code path, transportIO.routeResponse).
func TestFoldResponsesHeldOnEveryBinding(t *testing.T) {
	id := func(req Envelope) string { s, _ := req.Root.Text("request_id"); return s }
	bare := func(req Envelope) []byte {
		b, _ := FrameOfEnvelope(NewEnvelope(MakeResponse(id(req), 200, EmptyParams())))
		return b
	}
	signedUnnamed := func(req Envelope) []byte {
		b, _ := FrameOfEnvelope((&transportIO{signer: &rhRemote}).sealResponse(NewEnvelope(MakeResponse(id(req), 200, EmptyParams())), nil))
		return b
	}
	namedUnsigned := func(req Envelope) []byte {
		b, _ := FrameOfEnvelope((&transportIO{}).sealResponse(NewEnvelope(MakeResponse(id(req), 200, EmptyParams())), req.Name()))
		return b
	}
	for _, ch := range []string{session.ChannelECS, session.ChannelPlain} {
		for _, row := range []struct {
			what   string
			answer func(Envelope) []byte
			accept bool
		}{
			{"neither a signature nor request", bare, false},
			{"signed, no request", signedUnnamed, false},
			{"named, unsigned", namedUnsigned, false},
			{"control: signed and named", func(r Envelope) []byte { return rhAnswer(r, 200) }, true},
		} {
			tio, remote := pipeOn(t, ch)
			answerOnce(remote, row.answer)
			before := DiscardedResponses.Load()
			_, ok, timedOut := tio.outboundWithin(rhRequest("fold-r"), 400*time.Millisecond)
			if row.accept && (!ok || timedOut) {
				t.Errorf("%s, %s: not accepted (ok=%v timedOut=%v)", ch, row.what, ok, timedOut)
			}
			if !row.accept {
				if !timedOut {
					t.Errorf("%s, %s: accepted, want discarded and the request outstanding", ch, row.what)
				}
				if DiscardedResponses.Load() <= before {
					t.Errorf("%s, %s: discarded but not counted", ch, row.what)
				}
			}
		}
	}
}

// §4.6 step 1 "A proof with no `channel` or no `declarations` fails this step, on every
// binding (0.8.3.27)"; §4.7 (the initiator's check, the same two fields); §2.1 item 1.
func TestFoldProofFieldsOnEveryBinding(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x65))
	if err != nil {
		t.Fatal(err)
	}
	me, _ := MakeIdentity(fixedSeed(0x66))
	for _, ch := range threeChannels {
		for _, row := range []struct {
			what   string
			drop   []string
			accept bool
		}{
			{"no channel", []string{"channel"}, false},
			{"no declarations", []string{"declarations"}, false},
			{"neither", []string{"channel", "declarations"}, false},
			{"control: both", nil, true},
		} {
			h := randomBytes(32)
			edit := func(m map[string]cbor.Value) {
				m["channel"] = cbor.Text(ch)
				for _, k := range row.drop {
					delete(m, k)
				}
			}
			if _, why := authenticateResponder(firstFrameWith(p, h, nil, edit), p.localPeer, ch, h); row.accept != (why == "") {
				t.Errorf("initiator, %s, %s: why=%q", ch, row.what, why)
			}
			c := &conn{onSession: true, binding: randomBytes(32), channel: ch}
			auth := authEntity(authFields(me))
			var chp *string
			var decl []byte
			if !contains(row.drop, "channel") {
				chp = &ch
			}
			if !contains(row.drop, "declarations") {
				decl = auth.Hash
			}
			proof := proofWith("initiator", me.PeerID(), c.binding, chp, decl)
			inc := make(Included)
			inc.Add(me.PeerEntity())
			inc.Add(proof)
			inc.Add(me.SignEntity(proof))
			o := authenticateOn(p, c, auth, inc)
			want := uint64(401)
			if row.accept {
				want = 200
			}
			if o.status != want || (!row.accept && ocCode(o) != "authentication_failed") {
				t.Errorf("responder, %s, %s: %d %q, want %d", ch, row.what, o.status, ocCode(o), want)
			}
		}
	}
}

// Re-derived at 0.8.3.40 (`once` leaves the core; §2.10): `once` is an unknown member and
// is ignored, so §5.2's order ends at operation-existence → the handler. On an
// unimplemented operation `once` is 501 unsupported_operation (operation-existence); on an
// implemented one it is served, 200; and the same (author, request_id) runs again —
// nothing is recorded, and a repeat is never refused for repeating.
// BEFORE (0.8.3.27 until 2026-12-01): `once` on an implemented operation was 501
// once_unsupported (the `once` step, last before the handler).
func TestFoldOnceAfterOperationExistence(t *testing.T) {
	for _, ch := range []string{session.ChannelECS, session.ChannelPlain} {
		f := newRDOn(t, ch, WithOpenGrants())
		tree := "/" + f.p.localPeer + "/system/tree"
		target := ResourceTarget("system/type/system/peer")
		later := nowMillis() + 60000
		send := func(op, rid string, once bool) (uint64, string) {
			env := f.cc.BuildExecute(f.me, tree, op, EmptyParams(),
				ExecOptions{ExpiresAt: later, Once: once, RequestID: rid, Resource: target, HasResource: true})
			r, ok, _ := f.cc.SendWithin(env, 5*time.Second)
			if !ok || !f.cc.ResponseVerifies(r, env.Name()) {
				t.Fatalf("%s, %s: no verified response", ch, op)
			}
			return ResponseStatus(r), responseCode(r)
		}
		for _, row := range []struct {
			what, op, rid string
			once          bool
			status        uint64
			code          string
		}{
			{"once on an unimplemented operation", "frobnicate", "once-x", true, 501, "unsupported_operation"},
			{"once on an implemented operation: served as if absent", "get", "once-g", true, 200, ""},
			{"the same (author, request_id) again, once: served", "get", "once-g", true, 200, ""},
			{"the same (author, request_id) as the first, valid operation, no once: runs", "get", "once-x", false, 200, ""},
			{"control: unimplemented operation, no once", "frobnicate", "plain-x", false, 501, "unsupported_operation"},
		} {
			if st, code := send(row.op, row.rid, row.once); st != row.status || code != row.code {
				t.Errorf("%s, %s: %d %q, want %d %q", ch, row.what, st, code, row.status, row.code)
			}
		}
		f.done()
	}
}

// The same order at an entity-native handler: operation-existence (`501
// unsupported_operation`, a handler with no runnable body included) is the last refusal.
// A bodiless handler with `once` is 501 unsupported_operation; a runnable one is served
// with or without `once` (0.8.3.40, §2.10). BEFORE (until 2026-12-01): a runnable one with
// `once` was 501 once_unsupported.
func TestFoldOnceEntityNative(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	f.entityNative("fo-nobody", "")
	f.p.store.Bind("/"+f.p.localPeer+"/app/fo-lit-expr", mustEntity("compute/literal", cbor.NewMap(cbor.Entry("value", cbor.Uint(7)))))
	f.entityNative("fo-lit", "app/fo-lit-expr")
	for _, row := range []struct {
		what, rel string
		once      bool
		status    uint64
		code      string
	}{
		{"no runnable body, once", "app/fo-nobody", true, 501, "unsupported_operation"},
		{"a runnable body, once (ignored)", "app/fo-lit", true, 200, ""},
		{"control: a runnable body, no once", "app/fo-lit", false, 200, ""},
	} {
		env := f.cc.BuildExecute(f.me, "/"+f.p.localPeer+"/"+row.rel, "run",
			mustEntity("primitive/any", emptyMap()), ExecOptions{ExpiresAt: nowMillis() + 60000, Once: row.once})
		r, ok, _ := f.cc.SendWithin(env, 5*time.Second)
		if !ok {
			t.Fatalf("%s: no response", row.what)
		}
		if ResponseStatus(r) != row.status || responseCode(r) != row.code {
			t.Errorf("%s: %d %q, want %d %q", row.what, ResponseStatus(r), responseCode(r), row.status, row.code)
		}
	}
}

// §3.2 / §5.2 "`once: false` is the same request as no `once` and is never refused for
// it". Over ecs an own request without expires_at runs, with or without `once: false`;
// over plain both are unprotected and refused 400 alike; `renew` with `once: false`
// runs (it has no author, and `once: false` asks for nothing).
func TestFoldOnceFalseIsAbsent(t *testing.T) {
	for _, ch := range []string{session.ChannelECS, session.ChannelPlain} {
		f := newRDOn(t, ch, WithOpenGrants())
		tree := "/" + f.p.localPeer + "/system/tree"
		target := ResourceTarget("system/type/system/peer")
		want := map[string]uint64{session.ChannelECS: 200, session.ChannelPlain: 400}[ch]
		for _, withFalse := range []bool{false, true} {
			env := f.cc.BuildExecute(f.me, tree, "get", EmptyParams(),
				ExecOptions{ExpiresAt: NoExpiry, Resource: target, HasResource: true})
			if withFalse {
				env = withExecField(t, f.me, env, cbor.Entry("once", cbor.Bool(false)))
			}
			r, ok, _ := f.cc.SendWithin(env, 5*time.Second)
			if !ok {
				t.Fatalf("%s: no response", ch)
			}
			if ResponseStatus(r) != want {
				t.Errorf("%s, own get, no expires_at, once:false=%v: %d %q, want %d", ch, withFalse, ResponseStatus(r), responseCode(r), want)
			}
		}
		renew := connectWith(f.cc, "renew", cbor.Entry("once", cbor.Bool(false)))
		r, ok, _ := f.cc.SendWithin(renew, 5*time.Second)
		if !ok || ResponseStatus(r) != 200 {
			t.Errorf("%s, renew with once:false: %d %q, want 200", ch, ResponseStatus(r), responseCode(r))
		}
		f.done()
	}
}

// withExecField re-signs env's root as author with one more member in its data.
func withExecField(t *testing.T, author Identity, env Envelope, extra cbor.Pair) Envelope {
	t.Helper()
	pairs := append(append([]cbor.Pair(nil), env.Root.Data.Map...), extra)
	root := mustEntity(env.Root.Type, cbor.NewMap(pairs...))
	out := Envelope{Root: root, Included: make(Included)}
	for k, e := range env.Included {
		if e.Type == "system/signature" {
			if tg, _ := e.Bytes("target"); bytes.Equal(tg, env.Root.Hash) {
				continue
			}
		}
		out.Included[k] = e
	}
	out.Included.Add(author.SignEntity(root))
	return out
}

// Re-derived at 0.8.3.40: §5.2's structure step no longer refuses `once` (it is an unknown
// member, §2.10), and §4.7 step 4 no longer refuses it on a connect operation. So an
// invalid path carrying `once: true` and no author is still 400 invalid_path (the
// address gate), a local path is what an unauthored non-connect EXECUTE always is — 401
// authentication_failed, the signature step — and renew is served, 200.
// BEFORE (until 2026-12-01): the local path was 400 invalid_request (structure: `once`
// with no author) and renew 400 invalid_request (D-7).
func TestFoldOnceNoAuthorAfterTheAddress(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	mk := func(uri string) Envelope {
		return execWith(
			cbor.Entry("request_id", cbor.Text(f.cc.nextRequestID())), cbor.Entry("uri", cbor.Text(uri)),
			cbor.Entry("operation", cbor.Text("get")), cbor.Entry("params", EmptyParams().ToCbor()),
			cbor.Entry("once", cbor.Bool(true)), cbor.Entry("expires_at", cbor.Uint(nowMillis()+60000)))
	}
	for _, row := range []struct {
		what   string
		env    Envelope
		status uint64
		code   string
	}{
		{"invalid path, once, no author", mk("/foo/system/tree"), 400, "invalid_path"},
		{"local path, once, no author", mk("/" + f.p.localPeer + "/system/tree"), 401, "authentication_failed"},
		{"renew, once, no author", connectWith(f.cc, "renew", cbor.Entry("once", cbor.Bool(true))), 200, ""},
	} {
		r, ok, _ := f.cc.SendWithin(row.env, 5*time.Second)
		if !ok {
			t.Fatalf("%s: no response", row.what)
		}
		if ResponseStatus(r) != row.status || responseCode(r) != row.code {
			t.Errorf("%s: %d %q, want %d %q", row.what, ResponseStatus(r), responseCode(r), row.status, row.code)
		}
	}
}

// §1.8 item 1 "An unreferenced mis-keyed `included` entry has one answer [MUST]
// (0.8.3.27): the frame is refused `400 hash_mismatch` with no `request`"; §5.2a's
// receive-boundary row. On an authored request that would otherwise run 200.
func TestFoldUnreferencedMisKeyedEntry(t *testing.T) {
	for _, ch := range threeChannels {
		f := newRDOn(t, ch, WithOpenGrants())
		tree := "/" + f.p.localPeer + "/system/tree"
		target := ResourceTarget("system/type/system/peer")
		env := f.cc.BuildExecute(f.me, tree, "get", EmptyParams(),
			ExecOptions{ExpiresAt: nowMillis() + 60000, Resource: target, HasResource: true})
		stray := mustEntity("test/stray", cbor.NewMap(cbor.Entry("n", cbor.Uint(1))))
		// Control: the stray entry under its own hash is carried and ignored.
		ctl := Envelope{Root: env.Root, Included: make(Included)}
		for k, e := range env.Included {
			ctl.Included[k] = e
		}
		ctl.Included.Add(stray)
		r, ok, _ := f.cc.SendWithin(ctl, 5*time.Second)
		if !ok || ResponseStatus(r) != 200 || !f.cc.ResponseVerifies(r, ctl.Name()) {
			t.Fatalf("%s, control: %d %q", ch, ResponseStatus(r), responseCode(r))
		}
		// The same entry under a key that is not its hash: refused at the boundary.
		v := ctl.ToCbor()
		inc, _ := MapField(v, "included") // shares v's pairs: the edit below is v's (Encode re-sorts)
		for i := range inc.Map {
			if bytes.Equal(inc.Map[i].Key.Bytes, stray.Hash) {
				k := append([]byte(nil), stray.Hash...)
				k[len(k)-1] ^= 0xff
				inc.Map[i].Key = cbor.Bytes(k)
			}
		}
		payload, err := cbor.Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan Envelope, 1)
		prev := ResponseTap
		ResponseTap = func(e Envelope) {
			if rid, _ := e.Root.Text("request_id"); rid == "" || rid == mustText(env.Root, "request_id") {
				select {
				case got <- e:
				default:
				}
			}
		}
		if err := f.cc.WriteRawFrame(payload); err != nil {
			t.Fatal(err)
		}
		select {
		case e := <-got:
			if ResponseStatus(e) != 400 || responseCode(e) != "hash_mismatch" {
				t.Errorf("%s, unreferenced mis-keyed entry: %d %q, want 400 hash_mismatch", ch, ResponseStatus(e), responseCode(e))
			}
			if _, named := e.Root.Field("request"); named {
				t.Errorf("%s, unreferenced mis-keyed entry: the refusal carries `request`", ch)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s, unreferenced mis-keyed entry: no refusal", ch)
		}
		ResponseTap = prev
		f.done()
	}
}

func mustText(e Entity, k string) string { s, _ := e.Text(k); return s }

// §3.3 "The signature is one whose `target` is the response's root; any other
// signature in `included`, such as one on a grant token the response carries, is not
// the response's and decides nothing here" (F127).
func TestFoldResponseSignatureIsOverItsRoot(t *testing.T) {
	other := mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("n", cbor.Uint(7))))
	for _, row := range []struct {
		what   string
		answer func(req Envelope) Envelope
		accept bool
	}{
		{"named; the responder's signature is over a token it carries, none over the root", func(req Envelope) Envelope {
			id, _ := req.Root.Text("request_id")
			root := mustEntity("system/protocol/execute/response", cbor.NewMap(append(
				MakeResponse(id, 200, EmptyParams()).Data.Map, cbor.Entry("request", cbor.Bytes(req.Name())))...))
			return NewEnvelope(root, other, rhRemote.SignEntity(other))
		}, false},
		{"control: named and signed over the root, the token's signature beside it", func(req Envelope) Envelope {
			id, _ := req.Root.Text("request_id")
			root := mustEntity("system/protocol/execute/response", cbor.NewMap(append(
				MakeResponse(id, 200, EmptyParams()).Data.Map, cbor.Entry("request", cbor.Bytes(req.Name())))...))
			return NewEnvelope(root, other, rhRemote.SignEntity(other), rhRemote.SignEntity(root))
		}, true},
	} {
		tio, remote := pipeOn(t, session.ChannelECS)
		answerOnce(remote, func(req Envelope) []byte { b, _ := FrameOfEnvelope(row.answer(req)); return b })
		_, ok, timedOut := tio.outboundWithin(rhRequest("f127"), 400*time.Millisecond)
		if row.accept && (!ok || timedOut) {
			t.Errorf("%s: not accepted", row.what)
		}
		if !row.accept && !timedOut {
			t.Errorf("%s: accepted, want discarded", row.what)
		}
	}
}

// §3.3 "A response is never answered [MUST] … discarded and counted, and nothing is
// written back"; a genuine signed response to a request this end never sent fails
// "`request` names an envelope the caller sent", so it is counted, and the far end
// receives nothing.
func TestFoldResponseToNothingIsCounted(t *testing.T) {
	tio, remote := pipeOn(t, session.ChannelECS)
	_ = tio
	frames := framesWithin(remote)
	before := DiscardedResponses.Load()
	_ = WriteFrame(remote, rhAnswer(rhRequest("never-sent"), 200))
	deadline := time.Now().Add(3 * time.Second)
	for DiscardedResponses.Load() <= before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if DiscardedResponses.Load() <= before {
		t.Error("a response to nothing outstanding was not counted")
	}
	select {
	case b := <-frames:
		e, _ := EnvelopeOfFrame(b)
		t.Errorf("a frame was written back to a response: %d %q", ResponseStatus(e), responseCode(e))
	case <-time.After(300 * time.Millisecond):
	}
}

// §3.3 "its `request` names an envelope the caller sent and has not had answered": a
// second, identical, valid answer to a request already answered is discarded and
// counted, whenever it arrives.
func TestFoldSecondAnswerIsDiscarded(t *testing.T) {
	tio, remote := pipeOn(t, session.ChannelECS)
	answerOnce(remote, func(req Envelope) []byte { return rhAnswer(req, 200) })
	req := rhRequest("twice")
	// Register the call by hand so its second answer meets it still outstanding.
	ch := make(chan Envelope, 1)
	pc := pendingCall{ch: ch, req: req.Name(), answered: new(atomic.Bool)}
	tio.pendingMu.Lock()
	tio.pending["twice"] = []pendingCall{pc}
	tio.pendingMu.Unlock()
	_ = tio.writeFramed(req) // the far end answers once (answerOnce) …
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatal("the first answer was not accepted")
	}
	before := DiscardedResponses.Load()
	_ = WriteFrame(remote, rhAnswer(req, 200)) // … and the same answer again
	deadline := time.Now().Add(3 * time.Second)
	for DiscardedResponses.Load() <= before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if DiscardedResponses.Load() <= before {
		t.Error("a second answer to an answered request was not discarded and counted")
	}
	select {
	case <-ch:
		t.Error("a second answer was delivered to the call")
	default:
	}
}
