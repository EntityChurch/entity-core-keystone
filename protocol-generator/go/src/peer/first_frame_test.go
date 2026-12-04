package peer

// The initiator authenticates the responder before it identifies itself (§4.7,
// 0.8.3.26): eight checks on the responder's first frame, in order, and any failure
// ends the session with no frame. Frames are built here and signed by the responder's
// own key, so each row fails exactly the check it names.
//
// PLANTS (each must redden a named test):
//   I1 skip the binding comparison             → TestFirstFrameChecks ("binding of another session")
//   I2 skip §3.8's hello declarations          → TestFirstFrameChecks ("hello without timestamp")
//   I3 send authenticate after a failed check  → TestInitiatorSendsNothingAfterABadFirstFrame

import (
	"net"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// firstFrameWith is p's first frame for binding h, with the hello's fields and the
// proof's fields editable before they are minted and signed.
func firstFrameWith(p *Peer, h []byte, editHello, editProof func(map[string]cbor.Value)) Envelope {
	hello := map[string]cbor.Value{
		"peer_id":      cbor.Text(p.localPeer),
		"protocols":    strList("entity-core/1.0"),
		"timestamp":    cbor.Uint(nowMillis()),
		"hash_formats": strList("ecfv1-sha256"),
		"key_types":    strList("ed25519"),
		"skew_ms":      cbor.Uint(VALIDITY_SKEW_MS),
	}
	proof := map[string]cbor.Value{
		"role":    cbor.Text("responder"),
		"peer_id": cbor.Text(p.localPeer),
		"binding": cbor.Bytes(h),
		"channel": cbor.Text(session.ChannelECS),
	}
	mk := func(typ string, m map[string]cbor.Value) Entity {
		var ps []cbor.Pair
		for k, v := range m {
			ps = append(ps, cbor.Entry(k, v))
		}
		return mustEntity(typ, cbor.NewMap(ps...))
	}
	if editHello != nil {
		editHello(hello)
	}
	he := mk("system/protocol/connect/hello", hello)
	proof["declarations"] = cbor.Bytes(he.Hash) // K-2 (SPIKE plain §1)
	if editProof != nil {
		editProof(proof)
	}
	pr := mk("system/protocol/connect/session-proof", proof)
	return NewEnvelope(he, p.identity.PeerEntity(), pr, p.identity.SignEntity(pr))
}

func TestFirstFrameChecks(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x4E))
	if err != nil {
		t.Fatal(err)
	}
	other, _ := MakeIdentity(fixedSeed(0x4F))
	h := randomBytes(32)
	good := func() Envelope { return firstFrameWith(p, h, nil, nil) }
	if _, why := authenticateResponder(good(), p.localPeer, session.ChannelECS, h); why != "" {
		t.Fatalf("control: an honest first frame fails: %s", why)
	}
	without := func(k string) func(map[string]cbor.Value) {
		return func(m map[string]cbor.Value) { delete(m, k) }
	}
	set := func(k string, v cbor.Value) func(map[string]cbor.Value) {
		return func(m map[string]cbor.Value) { m[k] = v }
	}
	rows := []struct {
		what   string
		env    func() Envelope
		dialed string
	}{
		{"(1) root not a hello", func() Envelope {
			e := good()
			e.Root = MakeResponse("x", 200, EmptyParams())
			return e
		}, ""},
		{"(2) a peer other than the one dialed", good, other.PeerID()},
		{"(3) no system/peer for the dialed peer", func() Envelope {
			e := good()
			delete(e.Included, hexOf(p.identity.IdentityHash()))
			return e
		}, ""},
		{"(5) role initiator", func() Envelope { return firstFrameWith(p, h, nil, set("role", cbor.Text("initiator"))) }, ""},
		{"(5) binding of another session", func() Envelope { return firstFrameWith(p, h, nil, set("binding", cbor.Bytes(randomBytes(32)))) }, ""},
		{"(6) no signature", func() Envelope {
			e := good()
			for k, x := range e.Included {
				if x.Type == "system/signature" {
					delete(e.Included, k)
				}
			}
			return e
		}, ""},
		{"(6) proof signed by another key", func() Envelope {
			e := good()
			for k, x := range e.Included {
				if x.Type == "system/signature" {
					delete(e.Included, k)
				}
				if x.Type == "system/protocol/connect/session-proof" {
					e.Included.Add(other.SignEntity(x))
				}
			}
			return e
		}, ""},
		{"(5) no session-proof (§4.7: exactly one)", func() Envelope {
			e := good()
			for k, x := range e.Included {
				if x.Type == "system/protocol/connect/session-proof" {
					delete(e.Included, k)
				}
			}
			return e
		}, ""},
		{"(5) two session-proofs, one valid (§4.7: exactly one)", func() Envelope {
			e := good()
			for _, x := range firstFrameWith(p, h, nil, set("binding", cbor.Bytes(randomBytes(32)))).Included {
				e.Included.Add(x)
			}
			return e
		}, ""},
		// K-2 (SPIKE plain §1): the proof covers the hello it arrived with.
		// (5) a proof WITHOUT channel or declarations fails on every binding: TestFoldProofFieldsOnEveryBinding.
		{"(5) K-2 proof covers another hello", func() Envelope {
			return firstFrameWith(p, h, nil, set("declarations", cbor.Bytes(randomBytes(33))))
		}, ""},
		{"(5) K-2 hello altered after its proof", func() Envelope {
			e := good()
			e.Root = firstFrameWith(p, h, set("protocols", strList("entity-core/1.0", "entity-core/9.9")), nil).Root
			return e
		}, ""},
		{"(7) hello peer_id is another peer", func() Envelope { return firstFrameWith(p, h, set("peer_id", cbor.Text(other.PeerID())), nil) }, ""},
		{"(8) hello without timestamp", func() Envelope { return firstFrameWith(p, h, without("timestamp"), nil) }, ""},
		{"(8) hello timestamp as text", func() Envelope { return firstFrameWith(p, h, set("timestamp", cbor.Text("1")), nil) }, ""},
		{"(8) hello without protocols", func() Envelope { return firstFrameWith(p, h, without("protocols"), nil) }, ""},
		{"(8) hello protocols empty", func() Envelope { return firstFrameWith(p, h, set("protocols", strList()), nil) }, ""},
		{"(8) hello key_types not an array", func() Envelope { return firstFrameWith(p, h, set("key_types", cbor.Text("ed25519")), nil) }, ""},
		{"(8) hello skew_ms as text", func() Envelope { return firstFrameWith(p, h, set("skew_ms", cbor.Text("30")), nil) }, ""},
	}
	for _, r := range rows {
		dialed := p.localPeer
		if r.dialed != "" {
			dialed = r.dialed
		}
		if _, why := authenticateResponder(r.env(), dialed, session.ChannelECS, h); why == "" {
			t.Errorf("%s: the initiator accepted the responder", r.what)
		}
	}
	// Optional members may be absent.
	if _, why := authenticateResponder(firstFrameWith(p, h, func(m map[string]cbor.Value) {
		delete(m, "hash_formats")
		delete(m, "key_types")
		delete(m, "skew_ms")
	}, nil), p.localPeer, session.ChannelECS, h); why != "" {
		t.Errorf("a hello without its optional members was refused: %s", why)
	}
}

// End to end: an initiator whose responder sends a bad first frame ends the session
// with no frame — the responder reads nothing but the transport ending.
func TestInitiatorSendsNothingAfterABadFirstFrame(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x4E))
	if err != nil {
		t.Fatal(err)
	}
	me, _ := MakeIdentity(fixedSeed(0x50))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			got <- "accept"
			return
		}
		sc, err := session.Accept(raw, -1)
		if err != nil {
			got <- "session"
			return
		}
		defer sc.Close()
		bad := firstFrameWith(p, sc.Binding(), nil, func(m map[string]cbor.Value) { m["binding"] = cbor.Bytes(randomBytes(32)) })
		w := &sessWire{Conn: raw, sc: sc}
		_ = WriteFrame(w, frameOf(t, bad))
		_ = raw.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, _, err := sc.ReadMessage(); err == session.ErrTruncated {
			got <- "closed"
		} else {
			got <- "frame or other: " + errString(err)
		}
	}()
	cc, err := Dial("127.0.0.1", ln.Addr().(*net.TCPAddr).Port, p.LocalPeer())
	if err != nil {
		t.Fatal(err)
	}
	if err := cc.Handshake(me); err == nil {
		t.Fatal("the initiator authenticated a responder whose proof binds another session")
	}
	if g := <-got; g != "closed" {
		t.Errorf("after a bad first frame the initiator sent: %s, want nothing", g)
	}
}

func errString(err error) string {
	if err == nil {
		return "a message"
	}
	return err.Error()
}
