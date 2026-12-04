package peer

// SPIKE tls13 — layers A and S over both channel bindings (spike file §6): K-1's
// `channel` in the session proof and its mismatch refusal at both ends, the tls13
// loopback (handshake, authenticate, a request, a clean close), the ecs loopback
// unchanged apart from K-1, and a peer that drops the transport after close_notify
// but before CLOSE.
//
// PLANTS (each must redden a named test):
//   K1r drop the channel comparison from initiatorProof        → TestK1ResponderRefusesAChannelMismatch
//   K1i drop the channel comparison from authenticateResponder → TestK1InitiatorRefusesAChannelMismatch
//   K1c sign the proof without `channel`                       → TestChannelLoopback (proof carries channel)

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

var bothChannels = []string{session.ChannelECS, session.ChannelTLS13}

func otherChannel(ch string) string {
	if ch == session.ChannelECS {
		return session.ChannelTLS13
	}
	return session.ChannelECS
}

func addrOn(channel string, ln *Listener) string {
	switch channel {
	case session.ChannelTLS13:
		return "tls13://" + ln.Addr().String()
	case session.ChannelPlain:
		return "plain://" + ln.Addr().String()
	}
	return ln.Addr().String()
}

// threeChannels is every registered binding (SPIKE plain): the same layer A and S
// rows run over each.
var threeChannels = []string{session.ChannelECS, session.ChannelTLS13, session.ChannelPlain}

// newRDOn is newRD over the named binding.
func newRDOn(t *testing.T, channel string, opts ...Option) rdFixture {
	t.Helper()
	p, err := NewPeer(fixedSeed(0x61), append([]Option{WithConformance()}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	me, err := MakeIdentity(fixedSeed(0x62))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := p.ListenChannel(0, channel)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := DialAddress(addrOn(channel, ln), p.LocalPeer())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	if err := cc.Handshake(me); err != nil {
		cc.Close()
		ln.Close()
		t.Fatal(err)
	}
	return rdFixture{t: t, p: p, me: me, cc: cc, done: func() { cc.Close(); ln.Close() }}
}

// The loopback on each binding: handshake, authenticate, a granted request, renew, and
// a clean close (CLOSE each way; on tls13 then close_notify). The same layer A and S
// code runs over both.
func TestChannelLoopback(t *testing.T) {
	for _, ch := range bothChannels {
		f := newRDOn(t, ch)
		if f.cc.Channel() != ch || f.cc.c.channel != ch {
			t.Errorf("%s: the session runs %q", ch, f.cc.c.channel)
		}
		if s, c := f.do("system/tree", "get", ResourceTarget("system/handler/system/tree")); s != 200 {
			t.Errorf("%s: tree get %d %s", ch, s, c)
		}
		r, ok := f.cc.Renew()
		if !ok || ResponseStatus(r) != 200 {
			t.Errorf("%s: renew ok=%v %d", ch, ok, ResponseStatus(r))
		}
		// The session record names what the binding negotiated.
		var suite string
		for _, e := range f.p.store.BoundEntities("/" + f.p.localPeer + "/system/connection/") {
			params, _ := e.Field("parameters")
			if v, ok := MapField(params, "suite"); ok {
				suite = v.Text
			}
		}
		if want := map[string]string{session.ChannelECS: session.Suite, session.ChannelTLS13: "TLS_"}[ch]; len(suite) < len(want) || suite[:len(want)] != want {
			t.Errorf("%s: connection record suite %q", ch, suite)
		}
		if !f.cc.CloseAndWait(10 * time.Second) {
			t.Errorf("%s: the close was not clean", ch)
		}
		f.done()
	}
	// K1c: the proofs both ends sign carry channel.
	p, _ := NewPeer(fixedSeed(0x63))
	for _, ch := range bothChannels {
		env := p.responderFirstFrame(ch, randomBytes(32))
		for _, e := range env.Included {
			if e.Type == "system/protocol/connect/session-proof" {
				if got, ok := e.Text("channel"); !ok || got != ch {
					t.Errorf("%s: the responder's proof carries channel %q", ch, got)
				}
			}
		}
	}
}

// K-1 at the responder: a proof whose channel is not the binding this session runs
// fails §4.6 step 1 — 401 authentication_failed — on both bindings.
func TestK1ResponderRefusesAChannelMismatch(t *testing.T) {
	for _, ch := range bothChannels {
		p, err := NewPeer(fixedSeed(0x64))
		if err != nil {
			t.Fatal(err)
		}
		ln, err := p.ListenChannel(0, ch)
		if err != nil {
			t.Fatal(err)
		}
		me, _ := MakeIdentity(fixedSeed(0x65))
		for _, row := range []struct {
			proofChannel string
			status       uint64
		}{{ch, 200}, {otherChannel(ch), 401}, {"", 401}} { // absence fails on every binding (§4.6 step 1, core 0.8.3.27; 200 under FoldTrigger OFF)
			w := rawSessionOn(t, ch, ln.Addr().String(), p.LocalPeer())
			auth := authEntity(authFields(me))
			exec := MakeExecute("auth", "system/protocol/connect", "authenticate", auth)
			var inc Included
			if row.proofChannel == "" { // no channel at all
				inc = make(Included)
				proof := mustEntity("system/protocol/connect/session-proof", cbor.NewMap(
					cbor.Entry("role", cbor.Text("initiator")),
					cbor.Entry("peer_id", cbor.Text(me.PeerID())),
					cbor.Entry("binding", cbor.Bytes(w.sc.Binding())),
				))
				inc.Add(me.PeerEntity())
				inc.Add(proof)
				inc.Add(me.SignEntity(proof))
			} else {
				inc = proofIncludedOn(row.proofChannel, me, me.PeerID(), "initiator", w.sc.Binding(), auth.Hash)
			}
			a := rxSend(t, w, frameOf(t, Envelope{Root: exec, Included: inc}))
			if !a.got || a.status != row.status || (row.status == 401 && a.code != "authentication_failed") {
				t.Errorf("%s session, proof channel %q: %s, want %d", ch, row.proofChannel, a, row.status)
			}
			_ = w.Close()
		}
		ln.Close()
	}
}

// K-1 at the initiator: a responder whose proof names the other binding (or none) is
// not authenticated, and the initiator ends the session with no frame — both bindings.
func TestK1InitiatorRefusesAChannelMismatch(t *testing.T) {
	cert, err := session.NewTLS13Certificate()
	if err != nil {
		t.Fatal(err)
	}
	for _, ch := range bothChannels {
		for _, bad := range []string{otherChannel(ch)} { // absence is TestFoldProofFieldsOnEveryBinding
			p, err := NewPeer(fixedSeed(0x66))
			if err != nil {
				t.Fatal(err)
			}
			me, _ := MakeIdentity(fixedSeed(0x67))
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			got := make(chan string, 1)
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					got <- "accept"
					return
				}
				_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
				var sc session.Channel
				if ch == session.ChannelTLS13 {
					sc, err = session.AcceptTLS13(raw, cert, -1)
				} else {
					sc, err = session.Accept(raw, -1)
				}
				if err != nil {
					got <- "session"
					return
				}
				defer sc.Close()
				frame := firstFrameWith(p, sc.Binding(), nil, func(m map[string]cbor.Value) {
					if bad == "" {
						delete(m, "channel")
					} else {
						m["channel"] = cbor.Text(bad)
					}
				})
				w := &sessWire{Conn: raw, sc: sc}
				_ = WriteFrame(w, frameOf(t, frame))
				sc.BeginFrame()
				if _, err := sc.Read(make([]byte, 1)); err == session.ErrTruncated {
					got <- "closed"
				} else {
					got <- "frame or other: " + errString(err)
				}
			}()
			addr := ln.Addr().String()
			if ch == session.ChannelTLS13 {
				addr = "tls13://" + addr
			}
			cc, err := DialAddress(addr, p.LocalPeer())
			if err != nil {
				t.Fatal(err)
			}
			if err := cc.Handshake(me); err == nil {
				t.Errorf("%s session: the initiator authenticated a proof with channel %q", ch, bad)
			}
			if g := <-got; g != "closed" {
				t.Errorf("%s session, proof channel %q: the initiator sent %s, want nothing", ch, bad, g)
			}
			ln.Close()
		}
	}
}

// A peer that drops the TCP connection after a close_notify but before CLOSE: the
// stream was truncated — the outstanding request fails as connection_broken (ok=false),
// never "not admitted".
func TestTLS13CloseNotifyBeforeCLOSEIsConnectionBroken(t *testing.T) {
	f := newRDOn(t, session.ChannelTLS13, WithOpenGrants())
	defer f.done()
	slow := installSlow(f)
	pending := executeAsync(f, "app/slow", "wait")
	select {
	case <-slow.started:
	case <-time.After(10 * time.Second):
		t.Fatal("the slow request never started")
	}
	f.p.sessions().mu.Lock()
	for x := range f.p.sessions().live {
		tc, ok := x.sc.(*session.TLSConn)
		if !ok {
			t.Fatalf("the live session runs %T", x.sc)
		}
		_ = tc.TLS().CloseWrite() // close_notify, no CLOSE
		_ = x.sc.Raw().Close()
	}
	f.p.sessions().mu.Unlock()
	if r := await(t, pending, "outstanding"); r.ok {
		t.Errorf("an outstanding request on a truncated tls13 session answered %d", r.status)
	}
	if f.cc.io.peerClosed.Load() {
		t.Error("close_notify was read as the other end's CLOSE")
	}
	close(slow.release)
}

// The listener serves one binding: an ecs initiator at a tls13 listener, and a tls13
// initiator at an ecs listener, get no channel.
func TestChannelListenerServesOneBinding(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x68))
	if err != nil {
		t.Fatal(err)
	}
	me, _ := MakeIdentity(fixedSeed(0x69))
	for _, ch := range bothChannels {
		ln, err := p.ListenChannel(0, ch)
		if err != nil {
			t.Fatal(err)
		}
		other := otherChannel(ch)
		addr := ln.Addr().String()
		if other == session.ChannelTLS13 {
			addr = "tls13://" + addr
		}
		cc, err := DialAddress(addr, p.LocalPeer())
		if err != nil {
			t.Fatal(err)
		}
		_ = cc.raw.SetDeadline(time.Now().Add(5 * time.Second))
		if err := cc.Handshake(me); err == nil {
			t.Errorf("a %s initiator was served by a %s listener", other, ch)
		}
		ln.Close()
	}
	// No client certificate is requested at a tls13 listener.
	ln, _ := p.ListenChannel(0, session.ChannelTLS13)
	defer ln.Close()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	cfg := session.TLS13ClientConfig()
	asked := false
	cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		asked = true
		return &tls.Certificate{}, nil
	}
	if _, err := session.InitiateTLS13With(raw, -1, cfg); err != nil {
		t.Fatal(err)
	}
	if asked {
		t.Error("the tls13 listener requested a client certificate")
	}
}
