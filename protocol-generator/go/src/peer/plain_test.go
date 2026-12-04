package peer

// SPIKE plain — K-2, `plain`, signed responses (§3a) and the carried request at the
// peer (spike file SPIKE-2026-10-15-plain-and-signed-responses-what-the-spike-builds
// §1–§4, §7). The layer A and S rows run over all three bindings.
//
// PLANTS (each must redden a named test):
//   K2r drop the declarations comparison from initiatorProof   → TestK2ResponderRefusesOtherDeclarations
//   S3a send responses unsigned (SignResponses = false)        → TestEveryResponseIsSignedAndNamesItsRequest
//   S3v accept every response (responseHolds returns true)     → TestCallerDiscardsUnverifiedResponses
//   PCL resolveNotAdmitted on plain too                        → TestCloseProvesNotAdmittedOnlyOnASecureBinding
//   CEX drop the carried-request expiry refusal                → TestCarriedRequestRules
//   O5  execute a `once` request — WITHDRAWN at 0.8.3.40: `once` is ignored (§2.10), and
//       TestCarriedRequestRules asserts it is served

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// readEnvOn reads one frame on a raw session as an envelope.
func readEnvOn(t *testing.T, w *sessWire) Envelope {
	t.Helper()
	_ = w.Conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	w.sc.BeginFrame()
	payload, _, err := readFrameDeclared(w.sc)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	env, err := EnvelopeOfFrame(payload)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	return env
}

// The loopback on every binding: handshake, authenticate, a granted request, renew,
// a clean close; the connection record names the binding.
func TestPlainSessionLoopback(t *testing.T) {
	for _, ch := range threeChannels {
		f := newRDOn(t, ch)
		if s, c := f.do("system/tree", "get", ResourceTarget("system/handler/system/tree")); s != 200 {
			t.Errorf("%s: tree get %d %s", ch, s, c)
		}
		if r, ok := f.cc.Renew(); !ok || ResponseStatus(r) != 200 {
			t.Errorf("%s: renew", ch)
		}
		var recorded string
		for _, e := range f.p.store.BoundEntities("/" + f.p.localPeer + "/system/connection/") {
			params, _ := e.Field("parameters")
			if v, ok := MapField(params, "channel"); ok {
				recorded = v.Text
			}
		}
		if recorded != ch {
			t.Errorf("%s: connection record parameters.channel %q", ch, recorded)
		}
		if !f.cc.CloseAndWait(10 * time.Second) {
			t.Errorf("%s: the close was not clean", ch)
		}
		f.done()
	}
}

// K-2 at the responder, every binding: a proof whose declarations is not the hash of
// the authenticate it arrived with — or that has none — is 401 authentication_failed.
// An absent `declarations` fails on every binding (§4.6 step 1, core 0.8.3.27).
// BEFORE (2026-10-16): absentStatus read FoldTrigger, and absence passed over ecs/tls13.

func TestK2ResponderRefusesOtherDeclarations(t *testing.T) {
	for _, ch := range threeChannels {
		p, err := NewPeer(fixedSeed(0x70))
		if err != nil {
			t.Fatal(err)
		}
		ln, err := p.ListenChannel(0, ch)
		if err != nil {
			t.Fatal(err)
		}
		me, _ := MakeIdentity(fixedSeed(0x71))
		for _, row := range []struct {
			what   string
			decl   func(auth Entity) []byte // nil result: no declarations at all
			status uint64
		}{
			{"control: the authenticate's own hash", func(a Entity) []byte { return a.Hash }, 200},
			{"another authenticate's hash", func(a Entity) []byte { return authEntity(authFields(me), "key_types").Hash }, 401},
			{"absent", func(a Entity) []byte { return nil }, 401},
		} {
			w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
			auth := authEntity(authFields(me))
			exec := MakeExecute("auth", "system/protocol/connect", "authenticate", auth)
			var inc Included
			if d := row.decl(auth); d != nil {
				inc = proofIncludedOn(ch, me, me.PeerID(), "initiator", w.sc.Binding(), d)
			} else {
				proof := mustEntity("system/protocol/connect/session-proof", cbor.NewMap(
					cbor.Entry("role", cbor.Text("initiator")),
					cbor.Entry("peer_id", cbor.Text(me.PeerID())),
					cbor.Entry("binding", cbor.Bytes(w.sc.Binding())),
					cbor.Entry("channel", cbor.Text(ch)),
				))
				inc = NewEnvelope(proof, me.PeerEntity(), me.SignEntity(proof)).Included
				inc.Add(proof)
			}
			a := rxSend(t, w, frameOf(t, Envelope{Root: exec, Included: inc}))
			if !a.got || a.status != row.status || (row.status == 401 && a.code != "authentication_failed") {
				t.Errorf("%s, %s: %s, want %d", ch, row.what, a, row.status)
			}
			_ = w.Close()
		}
		ln.Close()
	}
}

// §3a, every binding: every response the peer sends names the envelope it answers and
// carries the responder's signature over its root (DRAFT 6: the envelope's name).
func TestEveryResponseIsSignedAndNamesItsRequest(t *testing.T) {
	for _, ch := range threeChannels {
		p, ln := sessPeerOn(t, ch, 0x72)
		me, _ := MakeIdentity(fixedSeed(0x73))
		w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
		check := func(what string, env Envelope, req []byte) {
			t.Helper()
			got, has := env.Root.Bytes("request")
			if req == nil && has {
				t.Errorf("%s, %s: an uncorrelated refusal names a request", ch, what)
			}
			if req != nil && (!has || !bytes.Equal(got, req)) {
				t.Errorf("%s, %s: request %x, want %x", ch, what, got, req)
			}
			if _, ok := signatureVerifies(env.Root.Hash, p.identity.IdentityHash(), p.identity.PeerEntity(), env.Included); !ok {
				t.Errorf("%s, %s: no valid responder signature over the response", ch, what)
			}
		}
		auth := authEntity(authFields(me))
		exec := MakeExecute("auth", "system/protocol/connect", "authenticate", auth)
		authEnv := Envelope{Root: exec, Included: proofIncludedOn(ch, me, me.PeerID(), "initiator", w.sc.Binding(), auth.Hash)}
		f := frameOf(t, authEnv)
		_, _ = w.Write(append(lenPrefix(f), f...))
		check("authenticate", readEnvOn(t, w), authEnv.Name())
		ren := NewEnvelope(MakeExecute("r1", "system/protocol/connect", "renew", EmptyParams()))
		f = frameOf(t, ren)
		_, _ = w.Write(append(lenPrefix(f), f...))
		check("renew", readEnvOn(t, w), ren.Name())
		bad := NewEnvelope(MakeExecute("r2", "/"+p.LocalPeer()+"/system/tree", "get", EmptyParams()))
		f = frameOf(t, bad)
		_, _ = w.Write(append(lenPrefix(f), f...))
		check("a 401 refusal", readEnvOn(t, w), bad.Name())
		// A third root type passed the receive boundary, so its refusal names the
		// envelope (DRAFT 6 §3a).
		oddRoot := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("request_id", cbor.Text("r3"))))
		odd := frameOf(t, NewEnvelope(oddRoot))
		_, _ = w.Write(append(lenPrefix(odd), odd...))
		check("a root that is no EXECUTE", readEnvOn(t, w), NewEnvelope(oddRoot).Name())
		_ = w.Close()
		ln.Close()
	}
}

// sessPeerOn is sessPeer listening on the named binding.
func sessPeerOn(t *testing.T, ch string, seed byte, opts ...Option) (*Peer, *Listener) {
	t.Helper()
	p, err := NewPeer(fixedSeed(seed), opts...)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := p.ListenChannel(0, ch)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return p, ln
}

// §3a at the caller: a response that is unsigned, signed by another key, or names
// another request is discarded, and the request waits on until its deadline; a valid
// one is accepted.
func TestCallerDiscardsUnverifiedResponses(t *testing.T) {
	other, _ := MakeIdentity(fixedSeed(0x74))
	for _, row := range []struct {
		what        string
		answer      func(req Envelope) []byte
		accept      bool
		undecodable bool
	}{
		{"control: signed, naming the request", func(req Envelope) []byte { return rhAnswer(req, 200) }, true, false},
		{"unsigned", func(req Envelope) []byte {
			id, _ := req.Root.Text("request_id")
			b, _ := FrameOfEnvelope((&transportIO{}).sealResponse(NewEnvelope(MakeResponse(id, 200, EmptyParams())), req.Name()))
			return b
		}, false, false},
		{"signed by another key", func(req Envelope) []byte {
			id, _ := req.Root.Text("request_id")
			b, _ := FrameOfEnvelope((&transportIO{signer: &other}).sealResponse(NewEnvelope(MakeResponse(id, 200, EmptyParams())), req.Name()))
			return b
		}, false, false},
		{"names another request", func(req Envelope) []byte {
			return rhAnswer(NewEnvelope(MakeExecute(func() string { id, _ := req.Root.Text("request_id"); return id }(), "x", "y", EmptyParams())), 200)
		}, false, false},
		{"names no request", func(req Envelope) []byte {
			id, _ := req.Root.Text("request_id")
			b, _ := FrameOfEnvelope((&transportIO{signer: &rhRemote}).sealResponse(NewEnvelope(MakeResponse(id, 200, EmptyParams())), nil))
			return b
		}, false, false},
		// DRAFT 6 §3a: no response is matched by request_id alone (DRAFT 4's id-only arm).
		{"a signed refusal with no request", func(req Envelope) []byte {
			id, _ := req.Root.Text("request_id")
			b, _ := FrameOfEnvelope((&transportIO{signer: &rhRemote}).sealResponse(NewEnvelope(MakeResponse(id, 400, ErrorResult("invalid_request", ""))), nil))
			return b
		}, false, false},
		// F120: what a DRAFT 3–5 responder writes for a broken copy of this request,
		// which shares its root.
		{"names the root's hash", func(req Envelope) []byte {
			id, _ := req.Root.Text("request_id")
			b, _ := FrameOfEnvelope((&transportIO{signer: &rhRemote}).sealResponse(NewEnvelope(MakeResponse(id, 401, ErrorResult("authentication_failed", ""))), req.Root.Hash))
			return b
		}, false, false},
		// DRAFT 7 §3.1: a caller discards a response whose wrapper is not closed.
		{"an extra key in the response's envelope map", func(req Envelope) []byte {
			v, _ := cbor.Decode(rhAnswer(req, 200))
			v = cbor.NewMap(append(append([]cbor.Pair(nil), v.Map...), cbor.Entry("zz", cbor.Uint(1)))...)
			b, _ := cbor.Encode(v)
			return b
		}, false, true},
	} {
		tio, remote := rhPipe(t)
		go func() {
			payload, err := ReadFrame(remote)
			if err != nil {
				return
			}
			req, _ := EnvelopeOfFrame(payload)
			_ = WriteFrame(remote, row.answer(req))
		}()
		before := DiscardedResponses.Load()
		_, ok, timedOut := tio.outboundWithin(rhRequest("rq"), 400*time.Millisecond)
		if row.accept && (!ok || timedOut) {
			t.Errorf("%s: not accepted (ok=%v timedOut=%v)", row.what, ok, timedOut)
		}
		if !row.accept && !timedOut {
			t.Errorf("%s: accepted, want discarded and the request timed out", row.what)
		}
		// A frame that fails the receive boundary never reaches routing, so it is
		// discarded by the decode path and not counted there (the count is a SHOULD).
		if !row.accept && !row.undecodable && DiscardedResponses.Load() == before {
			t.Errorf("%s: not counted as discarded", row.what)
		}
	}
}

// What CLOSE proves (channel DRAFT 3 §3): on ecs a request outstanding at the other
// end's CLOSE was not admitted; on plain — where anyone on the path can write a CLOSE
// — its outcome is unknown, reported as connection_broken is.
func TestCloseProvesNotAdmittedOnlyOnASecureBinding(t *testing.T) {
	for _, ch := range []string{session.ChannelECS, session.ChannelPlain} {
		var ini, res session.Channel
		if ch == session.ChannelECS {
			ini, res = sessionPair(t)
		} else {
			ini, res = plainSessionPair(t)
		}
		tio := newTransportIO(ini)
		tio.c = &conn{remotePeer: rhRemote.PeerEntity()}
		go tio.readLoop(func(Envelope) {})
		go func() {
			res.BeginFrame()
			if _, err := ReadFrame(&sessWire{Conn: res.Raw(), sc: res}); err == nil {
				_ = res.SendClose()
			}
		}()
		env, ok, timedOut := tio.outboundWithin(rhRequest("rq"), 3*time.Second)
		switch ch {
		case session.ChannelECS:
			if !ok || ResponseStatus(env) != 503 || responseCode(env) != "session_closing" {
				t.Errorf("ecs: ok=%v %d %q, want not admitted (503 session_closing)", ok, ResponseStatus(env), responseCode(env))
			}
		default:
			if ok || timedOut {
				t.Errorf("plain: ok=%v timedOut=%v status %d, want outcome-unknown (connection_broken)", ok, timedOut, ResponseStatus(env))
			}
		}
		tio.closeIO()
		_ = res.Close()
	}
}

// plainSessionPair is sessionPair over `plain`.
func plainSessionPair(t *testing.T) (session.Channel, session.Channel) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan session.Channel, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			ch <- nil
			return
		}
		sc, _ := session.AcceptPlain(raw, -1)
		ch <- sc
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ini, err := session.InitiatePlain(raw, -1)
	if err != nil {
		t.Fatal(err)
	}
	return ini, <-ch
}

// The carried request, `expires_at` and `once` (carried-request DRAFT 2 §4.2a, §4.2b;
// spike file §4), on ecs and plain: not_session_author is gone; a carried request
// needs its author's deadline and runs under its own capability only; on plain every
// authored request is carried; an expired one is 403 request_expired. `once` left the
// core at 0.8.3.40: it is an unknown member, ignored (§2.10) — the request is answered as
// it would be without it. BEFORE (until 2026-12-01): `once` with no expires_at was 400 and
// `once` otherwise 501 once_unsupported after authorization.
func TestCarriedRequestRules(t *testing.T) {
	tree := func(p *Peer) string { return "/" + p.localPeer + "/system/tree" }
	target := ResourceTarget("system/handler/system/tree")
	for _, ch := range []string{session.ChannelECS, session.ChannelPlain} {
		f := newRDOn(t, ch)
		// B dials its own session, takes its grant, and closes.
		b, _ := MakeIdentity(fixedSeed(0x75))
		ccB, err := DialAddress(f.cc.channelAddress(), f.p.LocalPeer())
		if err != nil {
			t.Fatal(err)
		}
		if err := ccB.Handshake(b); err != nil {
			t.Fatal(err)
		}
		tokB, chainB := ccB.Grant()
		ccB.CloseAndWait(5 * time.Second)

		now := nowMillis()
		later := now + 60000
		past := now - 10*VALIDITY_SKEW_MS - 60000
		carrierTok, carrierChain := f.cc.Grant()
		for _, row := range []struct {
			what   string
			by     Identity
			o      ExecOptions
			forge  bool
			status uint64
			code   string
		}{
			{"own, no expires_at", f.me, ExecOptions{ExpiresAt: NoExpiry}, false,
				map[string]uint64{session.ChannelECS: 200, session.ChannelPlain: 400}[ch], map[string]string{session.ChannelPlain: "invalid_request"}[ch]},
			{"own, expires_at ahead", f.me, ExecOptions{ExpiresAt: later}, false, 200, ""},
			{"own, expired", f.me, ExecOptions{ExpiresAt: past}, false, 403, "request_expired"},
			{"own, expired, bad signature (401 first)", f.me, ExecOptions{ExpiresAt: past}, true, 401, "authentication_failed"},
			{"once (ignored), no expires_at: as own, no expires_at", f.me, ExecOptions{ExpiresAt: NoExpiry, Once: true}, false,
				map[string]uint64{session.ChannelECS: 200, session.ChannelPlain: 400}[ch], map[string]string{session.ChannelPlain: "invalid_request"}[ch]},
			{"once (ignored)", f.me, ExecOptions{ExpiresAt: later, Once: true}, false, 200, ""},
			{"carried under B's grant", b, ExecOptions{ExpiresAt: later, Capability: &tokB, CapabilityChain: chainB}, false, 200, ""},
			{"carried, no expires_at", b, ExecOptions{ExpiresAt: NoExpiry, Capability: &tokB, CapabilityChain: chainB}, false, 400, "invalid_request"},
			{"carried under the carrier's grant (M-2)", b, ExecOptions{ExpiresAt: later, Capability: &carrierTok, CapabilityChain: carrierChain}, false, 403, "capability_denied"},
			{"once (ignored) under the carrier's grant: 403", b, ExecOptions{ExpiresAt: later, Once: true, Capability: &carrierTok, CapabilityChain: carrierChain}, false, 403, "capability_denied"},
		} {
			row.o.Resource, row.o.HasResource = target, true
			env := f.cc.BuildExecute(row.by, tree(f.p), "get", EmptyParams(), row.o)
			if row.forge {
				for k, e := range env.Included {
					if e.Type == "system/signature" {
						if tg, _ := e.Bytes("target"); bytes.Equal(tg, env.Root.Hash) {
							delete(env.Included, k)
						}
					}
				}
				other, _ := MakeIdentity(fixedSeed(0x76))
				s := other.SignEntity(env.Root)
				sb, _ := s.Bytes("signature")
				env.Included.Add(mustEntity("system/signature", cbor.NewMap(
					cbor.Entry("target", cbor.Bytes(env.Root.Hash)), cbor.Entry("signer", cbor.Bytes(row.by.IdentityHash())),
					cbor.Entry("algorithm", cbor.Text("ed25519")), cbor.Entry("signature", cbor.Bytes(sb)))))
			}
			r, ok := f.cc.Send(env)
			if !ok {
				t.Fatalf("%s, %s: no response", ch, row.what)
			}
			if ResponseStatus(r) != row.status || (row.code != "" && responseCode(r) != row.code) {
				t.Errorf("%s, %s: %d %q, want %d %q", ch, row.what, ResponseStatus(r), responseCode(r), row.status, row.code)
			}
		}

		// Two authors on one session under one request_id: each response reaches its
		// own request, told apart by `request` (§3a).
		var wg sync.WaitGroup
		got := make([]uint64, 2)
		for i, by := range []Identity{f.me, b} {
			o := ExecOptions{ExpiresAt: later, RequestID: "same", Resource: target, HasResource: true}
			if i == 1 {
				o.Capability, o.CapabilityChain = &tokB, chainB
			}
			env := f.cc.BuildExecute(by, tree(f.p), "get", EmptyParams(), o)
			wg.Add(1)
			go func(i int, env Envelope) {
				defer wg.Done()
				r, ok, _ := f.cc.SendWithin(env, 5*time.Second)
				if ok {
					if req, _ := r.Root.Bytes("request"); bytes.Equal(req, env.Name()) {
						got[i] = ResponseStatus(r)
					}
				}
			}(i, env)
		}
		wg.Wait()
		if got[0] != 200 || got[1] != 200 {
			t.Errorf("%s: two authors, one request_id: %v, want both 200 to their own request", ch, got)
		}
		f.done()
	}
}

// An ecs listener that reads "ECP" closes with no byte: plain is accepted only where
// its operator named it.
func TestEcsListenerRefusesPlain(t *testing.T) {
	_, ln := sessPeerOn(t, session.ChannelECS, 0x77)
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, _ = raw.Write(append([]byte("ECP\x01"), make([]byte, 32)...))
	_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _ := raw.Read(make([]byte, 1)); n != 0 {
		t.Fatal("an ecs listener answered a plain offer")
	}
	// And a plain dial to it fails, and is not retried on another binding.
	cc, err := DialAddress("plain://"+ln.Addr().String(), "x")
	if err == nil {
		if herr := cc.Handshake(rhRemote); herr == nil {
			t.Fatal("a plain dial completed against an ecs listener")
		}
		if cc.Channel() != session.ChannelPlain {
			t.Fatalf("the failed plain dial ran %q", cc.Channel())
		}
	}
}

// F108 (keystone review of carried-request DRAFT 2 §3a): a signed response names the
// request's BYTES, not the presentation it answers. A caller told 503 session_closing
// ("not admitted, MAY send it on another session", 0.8.3.26 §4.0 Close (1)) resends the
// identical request on a new connection; a party on a plain path that kept the first
// answer writes it over the second, and §3a's two tests both pass. This test PINS THE
// GAP: it passes while the drafts leave it open. The second row is fix (a): a resend
// under a new request_id has a new hash, so the stored answer is discarded.
func TestF108StoredAnswerIsAcceptedForAnIdenticalResend(t *testing.T) {
	req := rhRequest("rq-f108")
	// Presentation 1: the responder is draining and answers a signed 503.
	stored := rhAnswer(req, 503)
	for _, row := range []struct {
		what   string
		resend Envelope
		accept bool
	}{
		{"identical resend: the stored 503 is accepted (the gap)", rhRequest("rq-f108"), true},
		{"fix (a), resend under a new request_id: the stored 503 is discarded", rhRequest("rq-f108-2"), false},
	} {
		if !bytes.Equal(row.resend.Name(), req.Name()) && row.accept {
			t.Fatalf("%s: the resend's hash differs; the row does not test F108", row.what)
		}
		tio, remote := rhPipe(t)
		go func() {
			if _, err := ReadFrame(remote); err != nil {
				return
			}
			// The responder admitted and ran presentation 2; its 200 is dropped on the
			// path and the stored answer is written in its place.
			_ = WriteFrame(remote, stored)
		}()
		resp, ok, timedOut := tio.outboundWithin(row.resend, 400*time.Millisecond)
		got, _ := resp.Root.Uint("status")
		if row.accept && (!ok || timedOut || got != 503) {
			t.Errorf("%s: want the stored 503 accepted, got ok=%v timedOut=%v status=%d", row.what, ok, timedOut, got)
		}
		if !row.accept && !timedOut {
			t.Errorf("%s: accepted (status %d), want discarded and the request timed out", row.what, got)
		}
	}
}
