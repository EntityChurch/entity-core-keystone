package peer

// The session at the peer, over loopback (core 0.8.3.26): §4.1/§4.2 the connect
// exchange and what is admitted before establishment, §4.2a what a session carries,
// §4.1 symmetry, §4.0 *Close*, §3.13 session records, §4.10 (e)–(h).
//
// PLANTS (each must redden a named test):
//   S1 answer a non-authenticate first frame        → TestSessPreEstablishmentOnlyAuthenticate
//   S2 admit what is pipelined behind a refusal     → TestSessRefusedAuthenticateIsAnsweredThenDrained
//   S3 drop the not_session_author gate             → TestSessWhatASessionCarries
//   S3b admit a non-connect EXECUTE with no author  → TestSessWhatASessionCarries
//   S4 skip the audience gate                       → TestSessWhatASessionCarries
//   S5 keep admitting while closing                 → TestSessShutdownDrains
//   S6 count no pre-establishment bytes             → TestSessPreEstablishmentByteBound

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// readFrameOn reads the next frame on w as a frame boundary; ok=false with the error
// when the session ended (session.ErrPeerClosed: the responder's CLOSE).
func readFrameOn(t *testing.T, w *sessWire) (rxAnswer, error) {
	t.Helper()
	_ = w.Conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	w.sc.BeginFrame()
	payload, _, err := readFrameDeclared(w.sc)
	if err != nil {
		return rxAnswer{}, err
	}
	env, err := EnvelopeOfFrame(payload)
	if err != nil {
		return rxAnswer{got: true, code: "UNDECODABLE"}, nil
	}
	a := rxAnswer{got: true}
	a.status, _ = env.Root.Uint("status")
	a.rid, _ = env.Root.Text("request_id")
	if res, ok := env.Root.SubEntity("result"); ok && a.status != 200 {
		a.code, _ = res.Text("code")
	}
	return a, nil
}

func sessPeer(t *testing.T, seed byte, opts ...Option) (*Peer, *Listener) {
	t.Helper()
	p, err := NewPeer(fixedSeed(seed), opts...)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := p.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return p, ln
}

func renewFrame(t *testing.T, rid string) []byte {
	return frameOf(t, NewEnvelope(MakeExecute(rid, "system/protocol/connect", "renew", EmptyParams())))
}

// §4.2 / §6.5: before establishment the responder accepts only `authenticate`;
// anything else ends the session with no frame.
func TestSessPreEstablishmentOnlyAuthenticate(t *testing.T) {
	p, ln := sessPeer(t, 0xD0)
	me, _ := MakeIdentity(fixedSeed(0xD1))
	frames := map[string][]byte{
		"connect:renew":            renewFrame(t, "r"),
		"connect:hello (no op)":    frameOf(t, NewEnvelope(MakeExecute("h", "system/protocol/connect", "hello", EmptyParams()))),
		"connect:ping":             frameOf(t, NewEnvelope(MakeExecute("p", "system/protocol/connect", "ping", EmptyParams()))),
		"tree get, unsigned":       frameOf(t, NewEnvelope(MakeExecute("g", "system/tree", "get", EmptyParams()))),
		"an EXECUTE_RESPONSE root": frameOf(t, NewEnvelope(MakeResponse("x", 200, EmptyParams()))),
		"a hello root":             frameOf(t, p.responderFirstFrame("ecs", randomBytes(32))),
	}
	for what, f := range frames {
		w := rawSession(t, ln.Addr().String(), p.LocalPeer())
		if _, err := w.Write(append(lenPrefix(f), f...)); err != nil {
			t.Fatal(err)
		}
		if a, err := readFrameOn(t, w); err == nil {
			t.Errorf("%s before authenticate: answered %s, want the session ended with no frame", what, a)
		}
		w.Close()
	}
	// Admit twin: authenticate is accepted.
	w := dialEstablished(t, ln.Addr().String(), p.LocalPeer(), me)
	w.Close()
}

func lenPrefix(b []byte) []byte {
	n := len(b)
	return []byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

// A refused authenticate is answered (coded, before anything else), then the responder
// sends CLOSE; what was pipelined behind it is discarded, never admitted (§4.2, §4.6).
func TestSessRefusedAuthenticateIsAnsweredThenDrained(t *testing.T) {
	p, ln := sessPeer(t, 0xD2)
	me, _ := MakeIdentity(fixedSeed(0xD3))
	w := rawSession(t, ln.Addr().String(), p.LocalPeer())
	defer w.Close()
	auth := authEntity(authFields(me))
	exec := MakeExecute("auth", "system/protocol/connect", "authenticate", auth)
	bad := frameOf(t, Envelope{Root: exec, Included: proofIncluded(me, me.PeerID(), "initiator", randomBytes(32), auth.Hash)})
	piped := renewFrame(t, "piped")
	w.Write(append(append(lenPrefix(bad), bad...), append(lenPrefix(piped), piped...)...))
	a, err := readFrameOn(t, w)
	if err != nil || a.status != 401 || a.code != "authentication_failed" || a.rid != "auth" {
		t.Fatalf("refused authenticate: %s (%v), want 401 authentication_failed rid=auth", a, err)
	}
	if a, err := readFrameOn(t, w); err != session.ErrPeerClosed {
		t.Errorf("after the refusal: %s (%v), want the responder's CLOSE and nothing else", a, err)
	}
}

// What is pipelined behind an ACCEPTED authenticate is served.
func TestSessPipelinedBehindAuthenticateIsServed(t *testing.T) {
	p, ln := sessPeer(t, 0xD4)
	me, _ := MakeIdentity(fixedSeed(0xD5))
	w := rawSession(t, ln.Addr().String(), p.LocalPeer())
	defer w.Close()
	auth := authFrame(t, w, me, "auth")
	piped := renewFrame(t, "piped")
	w.Write(append(append(lenPrefix(auth), auth...), append(lenPrefix(piped), piped...)...))
	for _, rid := range []string{"auth", "piped"} {
		a, err := readFrameOn(t, w)
		if err != nil || a.status != 200 || a.rid != rid {
			t.Fatalf("%s: %s (%v), want 200", rid, a, err)
		}
	}
	// A second authenticate on the established session is 409 (§4.7 step 3).
	if a := rxSend(t, w, authFrame(t, w, me, "again")); a.status != 409 || a.code != "connection_already_established" {
		t.Errorf("second authenticate: %s, want 409 connection_already_established", a)
	}
	// An unimplemented connect operation is 501 (§4.7 step 2).
	if a := rxSend(t, w, frameOf(t, NewEnvelope(MakeExecute("ping", "system/protocol/connect", "ping", EmptyParams())))); a.status != 501 || a.code != "unsupported_operation" {
		t.Errorf("ping: %s, want 501 unsupported_operation", a)
	}
}

// -41-B G1: before establishment only an `authenticate` — a frame whose `uri` and
// `operation` say so — refused at the boundary is answered with its coded frame (§4.11),
// then drained and CLOSEd. A frame whose `uri` and `operation` cannot be read (bytes that
// do not decode) ends the session with NO BYTE, not even a CLOSE.
// BEFORE (until 2026-12-01): the undecodable frame was answered 400 invalid_request and
// CLOSEd.
func TestSessFirstFramePreAdmissionRefusal(t *testing.T) {
	p, ln := sessPeer(t, 0xD6)
	w := rawSession(t, ln.Addr().String(), p.LocalPeer())
	defer w.Close()
	junk := []byte{0xff}
	w.Write(append(lenPrefix(junk), junk...))
	if a, err := readFrameOn(t, w); err == nil || err == session.ErrPeerClosed {
		t.Fatalf("undecodable first frame: %s (%v), want the session ended with no byte", a, err)
	}
}

// §4.2a and §4.7's address table: invalid_path 400 → foreign namespace / audience 400
// invalid_request → §5.2a. SPIKE plain (carried-request DRAFT 2): not_session_author is
// gone; a request authored by another than the session's peer is CARRIED — it must
// carry expires_at (400 without), and it runs under its own capability only (the
// carrier's grant names the carrier: 403).
func TestSessWhatASessionCarries(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	L := f.p.LocalPeer()
	other, _ := MakeIdentity(fixedSeed(0x63))
	cc := f.cc
	send := func(by Identity, uri string, opts []execOpt, forge bool) rxAnswer {
		t.Helper()
		exec := MakeExecute(cc.nextRequestID(), uri, "get", EmptyParams(), opts...)
		sig := by.SignEntity(exec)
		if forge {
			sb, _ := sig.Bytes("signature")
			bad := append([]byte(nil), sb...)
			bad[0] ^= 1
			sig = mustEntity("system/signature", cbor.NewMap(
				cbor.Entry("target", cbor.Bytes(exec.Hash)), cbor.Entry("signer", cbor.Bytes(by.IdentityHash())),
				cbor.Entry("algorithm", cbor.Text("ed25519")), cbor.Entry("signature", cbor.Bytes(bad))))
		}
		r, ok := cc.send(NewEnvelope(exec, cc.capability, cc.granterPeer, cc.capSignature, by.PeerEntity(), sig))
		if !ok {
			t.Fatal("no response")
		}
		return rxAnswer{got: true, status: ResponseStatus(r), code: responseCode(r)}
	}
	tree := "/" + L + "/system/tree"
	full := func(by Identity, aud string) []execOpt {
		o := []execOpt{withAuthor(by.IdentityHash()), withCapability(cc.capability.Hash)}
		if aud != "" {
			o = append(o, withAudience(aud))
		}
		return o
	}
	for _, r := range []struct {
		what   string
		by     Identity
		uri    string
		opts   []execOpt
		forge  bool
		status uint64
		code   string
	}{
		{"control: own author, audience local", f.me, tree, full(f.me, L), false, 200, ""},
		{"audience absent with author", f.me, tree, full(f.me, ""), false, 400, "invalid_request"},
		{"audience another peer", f.me, tree, full(f.me, other.PeerID()), false, 400, "invalid_request"},
		// BEFORE (SPIKE plain): both rows were 401 not_session_author (0.8.3.26 §4.2a).
		{"author not the session's peer (carried), no expires_at", other, tree, full(other, L), false, 400, "invalid_request"},
		{"author not the session's peer (carried), bad signature, no expires_at", other, tree, full(other, L), true, 400, "invalid_request"},
		{"carried with expires_at, bad signature", other, tree, append(full(other, L), withExpiresAt(nowMillis()+60000)), true, 401, "authentication_failed"},
		{"carried with expires_at, the carrier's grant (M-2)", other, tree, append(full(other, L), withExpiresAt(nowMillis()+60000)), false, 403, "capability_denied"},
		{"author not the session's peer, invalid path", other, "/foo/system/tree", full(other, L), false, 400, "invalid_path"},
		{"author not the session's peer, foreign namespace", other, "/" + other.PeerID() + "/system/tree", full(other, L), false, 400, "invalid_request"},
		{"author not the session's peer, audience another peer", other, tree, full(other, other.PeerID()), false, 400, "invalid_request"},
		{"own author, bad signature", f.me, tree, full(f.me, L), true, 401, "authentication_failed"},
		// §4.2a / §5.2 (close-out B, C-14): no `author` and not system/protocol/connect →
		// 401 authentication_failed, after the address gate; with `author` = the session's
		// peer it proceeds (the control).
		{"no author (non-connect), own namespace", f.me, tree, []execOpt{withCapability(cc.capability.Hash)}, false, 401, "authentication_failed"},
		{"no author (non-connect), foreign namespace", f.me, "/" + other.PeerID() + "/system/tree", []execOpt{withCapability(cc.capability.Hash)}, false, 400, "invalid_request"},
		{"no author (non-connect), invalid path", f.me, "/foo/system/tree", []execOpt{withCapability(cc.capability.Hash)}, false, 400, "invalid_path"},
	} {
		a := send(r.by, r.uri, r.opts, r.forge)
		if a.status != r.status || (r.code != "" && a.code != r.code) {
			t.Errorf("%s: %d %q, want %d %q", r.what, a.status, a.code, r.status, r.code)
		}
	}
}

// An EXECUTE_RESPONSE answering nothing outstanding on the session is discarded
// (§4.2a); the session carries on.
func TestSessUncorrelatedResponseIsDiscarded(t *testing.T) {
	p, ln := sessPeer(t, 0xD8)
	me, _ := MakeIdentity(fixedSeed(0xD9))
	w := dialEstablished(t, ln.Addr().String(), p.LocalPeer(), me)
	defer w.Close()
	stray := frameOf(t, NewEnvelope(MakeResponse("nobody", 200, EmptyParams())))
	ren := renewFrame(t, "after")
	w.Write(append(append(lenPrefix(stray), stray...), append(lenPrefix(ren), ren...)...))
	a, err := readFrameOn(t, w)
	if err != nil || a.rid != "after" || a.status != 200 {
		t.Fatalf("after a stray response: %s (%v), want the renew's 200 and nothing for the stray", a, err)
	}
}

// §4.1 symmetry: either end sends EXECUTEs once established. B (a serving peer) dials
// A; A sends `connect:renew` to B on that session and B answers it; B's authenticate
// carried `grant` (§4.4), recorded by A.
func TestSessSymmetric(t *testing.T) {
	a, ln := sessPeer(t, 0xDA)
	b, err := NewPeer(fixedSeed(0xDB))
	if err != nil {
		t.Fatal(err)
	}
	cc, err := b.Dial("127.0.0.1", ln.Port(), a.LocalPeer())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	if err := cc.Handshake(b.identity); err != nil {
		t.Fatal(err)
	}
	var tio *transportIO
	for i := 0; i < 100 && tio == nil; i++ {
		a.sessions().mu.Lock()
		for x := range a.sessions().live {
			tio = x
		}
		a.sessions().mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	if tio == nil {
		t.Fatal("A has no live session")
	}
	if tio.c.receivedGrant.Type != "system/capability/grant" {
		t.Error("a serving peer's dial carried no grant (§4.4)")
	}
	r, ok := tio.outbound(NewEnvelope(MakeExecute("from-a", "system/protocol/connect", "renew", EmptyParams())))
	if !ok || ResponseStatus(r) != 200 {
		t.Fatalf("A → B renew on B's session: ok=%v status=%d %q", ok, ResponseStatus(r), responseCode(r))
	}
	res, _ := ResponseResult(r)
	tokH, _ := res.Bytes("token")
	tok, _ := r.Included.Get(tokH)
	if g, _ := tok.Bytes("granter"); !bytesEqual(g, b.identity.IdentityHash()) {
		t.Error("B's answer is not B's grant")
	}
}

// §4.0 *Close* at the end that intends to close: stop admitting (503
// session_closing), answer what was admitted, send CLOSE; the other end then knows its
// later requests were not admitted.
func TestSessShutdownDrains(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	slow := installSlow(f)
	pending := executeAsync(f, "app/slow", "wait")
	select {
	case <-slow.started:
	case <-time.After(10 * time.Second):
		t.Fatal("the slow request never started")
	}
	done := make(chan struct{})
	go func() { f.p.Shutdown(); close(done) }()
	time.Sleep(100 * time.Millisecond)
	if r := await(t, executeAsync(f, "system/validate/echo", "echo"), "while closing"); !r.ok || r.status != 503 {
		t.Errorf("an EXECUTE while closing: ok=%v %d, want 503 session_closing", r.ok, r.status)
	}
	close(slow.release)
	if r := await(t, pending, "admitted"); !r.ok || r.status != 200 {
		t.Errorf("the admitted request: ok=%v %d, want its 200", r.ok, r.status)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("shutdown did not finish")
	}
	if r := await(t, executeAsync(f, "system/validate/echo", "echo"), "after CLOSE"); r.ok && r.status != 503 {
		t.Errorf("after the responder's CLOSE: %d, want not admitted", r.status)
	}
}

// A transport that ends without the CLOSE exchange is truncated: the outstanding
// request fails as connection_broken (ok=false), outcome unknown (§4.0 (4), §6.12).
func TestSessTruncatedIsConnectionBroken(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	slow := installSlow(f)
	pending := executeAsync(f, "app/slow", "wait")
	<-slow.started
	f.p.sessions().mu.Lock()
	for x := range f.p.sessions().live {
		x.sc.Raw().Close()
	}
	f.p.sessions().mu.Unlock()
	if r := await(t, pending, "outstanding"); r.ok {
		t.Errorf("an outstanding request on a truncated session answered %d", r.status)
	}
	close(slow.release)
}

// §3.13 (close-out B, C-2): system/connection/{peer_id}/{session} lives exactly as long
// as its session — present ("active") while live, absent after close, none kept, and
// none held by a freshly booted peer.
func TestSessConnectionRecords(t *testing.T) {
	p, ln := sessPeer(t, 0xDC)
	me, _ := MakeIdentity(fixedSeed(0xDD))
	all := "/" + p.LocalPeer() + "/system/connection/"
	prefix := all + me.PeerID() + "/"
	if n := len(p.store.BoundEntities(all)); n != 0 {
		t.Fatalf("a freshly booted peer holds %d system/connection entries, want 0", n)
	}
	cc, err := Dial("127.0.0.1", ln.Port(), p.LocalPeer())
	if err != nil {
		t.Fatal(err)
	}
	if err := cc.Handshake(me); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(p.store.BoundEntities(prefix)) == 1 }, "the live session's record")
	recs := p.store.BoundEntities(prefix)
	if s, _ := recs[0].Text("status"); s != "active" {
		t.Errorf("status %q, want active", s)
	}
	params, _ := recs[0].Field("parameters")
	if suite, _ := MapField(params, "suite"); suite.Text != session.Suite {
		t.Errorf("parameters.suite %q", suite.Text)
	}
	cc.Close()
	waitFor(t, func() bool { return len(p.store.BoundEntities(all)) == 0 }, "the record removed at close")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		c2, _ := Dial("127.0.0.1", ln.Port(), p.LocalPeer())
		if err := c2.Handshake(me); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() { defer wg.Done(); c2.Close() }()
	}
	wg.Wait()
	waitFor(t, func() bool { return len(p.store.BoundEntities(all)) == 0 }, "no closed records kept")
	// Failure: the transport drops with no close — the record goes all the same.
	c3, _ := Dial("127.0.0.1", ln.Port(), p.LocalPeer())
	if err := c3.Handshake(me); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(p.store.BoundEntities(prefix)) == 1 }, "the third session's record")
	_ = c3.raw.Close()
	waitFor(t, func() bool { return len(p.store.BoundEntities(all)) == 0 }, "the record removed at failure")
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// §4.10 (g): past 64 KiB before establishment the session is closed with no byte.
func TestSessPreEstablishmentByteBound(t *testing.T) {
	p, ln := sessPeer(t, 0xDE)
	w := rawSession(t, ln.Addr().String(), p.LocalPeer())
	defer w.Close()
	big := bytes.Repeat([]byte{0}, PreEstablishmentBytes)
	go w.Write(append(lenPrefix(big), big...)) // one frame larger than the bound, never completed in time
	if a, err := readFrameOn(t, w); err == nil {
		t.Errorf("past the pre-establishment byte bound: answered %s, want no byte", a)
	}
	// Admit twin: a frame under the bound is answered.
	me, _ := MakeIdentity(fixedSeed(0xDF))
	w2 := dialEstablished(t, ln.Addr().String(), p.LocalPeer(), me)
	w2.Close()
}

// §4.10 (f): no verified authenticate in time → closed with no byte.
func TestSessAuthenticateDeadline(t *testing.T) {
	old := AuthenticateDeadline
	AuthenticateDeadline = 300 * time.Millisecond
	defer func() { AuthenticateDeadline = old }()
	p, ln := sessPeer(t, 0xE0)
	w := rawSession(t, ln.Addr().String(), p.LocalPeer())
	defer w.Close()
	start := time.Now()
	if _, err := readFrameOn(t, w); err == nil || time.Since(start) > 3*time.Second {
		t.Errorf("an idle unauthenticated session: err=%v after %v, want closed near the deadline", err, time.Since(start))
	}
}

// §4.10 (h): past the handshake rate a new connection is closed with no byte.
func TestSessHandshakeRate(t *testing.T) {
	p, ln := sessPeer(t, 0xE1)
	for p.takeHandshake() {
	}
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := session.Initiate(raw, -1); err == nil {
		t.Error("a handshake past the rate bound completed")
	}
}

// §4.10 (e): past MaxUnauthenticatedSessions the OLDEST unauthenticated session is
// closed.
func TestSessUnauthenticatedBoundDropsTheOldest(t *testing.T) {
	_, ln := sessPeer(t, 0xE2)
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	for i := 0; i <= MaxUnauthenticatedSessions; i++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		if i == 0 {
			time.Sleep(50 * time.Millisecond) // the first is registered first
		}
	}
	_ = conns[0].SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := conns[0].Read(make([]byte, 1)); err == nil || n != 0 {
		t.Errorf("the oldest unauthenticated session was not closed (read %d, %v)", n, err)
	}
	_ = conns[len(conns)-1].SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := conns[len(conns)-1].Read(make([]byte, 1)); err == nil {
		t.Error("the newest session was closed instead")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Errorf("the newest session was closed instead (%v)", err)
	}
}

// The connect URI in any §1.4 spelling naming this peer reaches the connect handler —
// the validator authenticates at entity://{peer}/system/protocol/connect — and one
// naming another peer does not (before establishment: no frame).
func TestSessConnectURISpellings(t *testing.T) {
	p, ln := sessPeer(t, 0xE3)
	me, _ := MakeIdentity(fixedSeed(0xE4))
	other, _ := MakeIdentity(fixedSeed(0xE5))
	for _, r := range []struct {
		uri string
		ok  bool
	}{
		{"system/protocol/connect", true},
		{"/" + p.LocalPeer() + "/system/protocol/connect", true},
		{"entity://" + p.LocalPeer() + "/system/protocol/connect", true},
		{"entity://" + other.PeerID() + "/system/protocol/connect", false},
	} {
		w := rawSession(t, ln.Addr().String(), p.LocalPeer())
		auth := authEntity(authFields(me))
		exec := MakeExecute("auth", r.uri, "authenticate", auth)
		f := frameOf(t, Envelope{Root: exec, Included: proofIncluded(me, me.PeerID(), "initiator", w.sc.Binding(), auth.Hash)})
		w.Write(append(lenPrefix(f), f...))
		a, err := readFrameOn(t, w)
		if r.ok && (err != nil || a.status != 200) {
			t.Errorf("authenticate at %s: %s (%v), want 200", r.uri, a, err)
		}
		if !r.ok && err == nil {
			t.Errorf("authenticate at %s: answered %s, want no frame", r.uri, a)
		}
		w.Close()
	}
}
