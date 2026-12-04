package peer

// Shared fixtures for the session era (core 0.8.3.26 §4): an in-process conn as the
// session transport hands it to the connect handler, the initiator's `authenticate`
// with its proof, and a raw established session for frame-level wire tests.

import (
	"net"
	"testing"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// newSessConn is a conn on an `ecs` session whose binding is h (a fresh random value).
func newSessConn() *conn {
	return &conn{onSession: true, binding: randomBytes(32), channel: session.ChannelECS}
}

// authFields is a valid authenticate for me, as a field map to override.
func authFields(me Identity) map[string]cbor.Value {
	return map[string]cbor.Value{
		"peer_id":      cbor.Text(me.PeerID()),
		"public_key":   cbor.Bytes(me.PublicKey()),
		"key_type":     cbor.Text("ed25519"),
		"protocols":    strList("entity-core/1.0"),
		"timestamp":    cbor.Uint(nowMillis()),
		"hash_formats": strList("ecfv1-sha256"),
		"key_types":    strList("ed25519"),
	}
}

func authEntity(fields map[string]cbor.Value, drop ...string) Entity {
	var es []cbor.Pair
	for k, v := range fields {
		skip := false
		for _, d := range drop {
			skip = skip || d == k
		}
		if !skip {
			es = append(es, cbor.Entry(k, v))
		}
	}
	return mustEntity("system/protocol/connect/authenticate", cbor.NewMap(es...))
}

// proofIncluded is `included` for an authenticate on an `ecs` session: the signer's
// system/peer, a session-proof {role, peer_id: claimed, binding: h, channel: "ecs"} and
// the signer's signature over it.
//
// K-2 (SPIKE plain §1): decl is the content hash of the authenticate params the proof
// covers.
func proofIncluded(signer Identity, claimed, role string, h, decl []byte) Included {
	return proofIncludedOn(session.ChannelECS, signer, claimed, role, h, decl)
}

// proofIncludedOn is proofIncluded with the proof's `channel` given (K-1).
func proofIncludedOn(channel string, signer Identity, claimed, role string, h, decl []byte) Included {
	inc := make(Included)
	proof := sessionProof(channel, role, claimed, h, decl)
	inc.Add(signer.PeerEntity())
	inc.Add(proof)
	inc.Add(signer.SignEntity(proof))
	return inc
}

// legacyProof is a 0.8.3.26 proof with neither K-1's `channel` nor K-2's
// `declarations`: absence is still accepted on dev (A-79), so the helpers that do not
// hold the authenticate params build this form. TestK1K2* drive the two fields.
func legacyProof(role, peerID string, h []byte) Entity {
	return mustEntity("system/protocol/connect/session-proof", cbor.NewMap(
		cbor.Entry("role", cbor.Text(role)),
		cbor.Entry("peer_id", cbor.Text(peerID)),
		cbor.Entry("binding", cbor.Bytes(h)),
	))
}

// authenticateOn runs the connect handler's authenticate on c.
func authenticateOn(p *Peer, c *conn, auth Entity, inc Included) outcome {
	return connectHandler{p}.handleOp("authenticate", &dispatchCtx{
		exec: MakeExecute("a", "system/protocol/connect", "authenticate", auth), conn: c, included: inc})
}

// establishIn authenticates me on a fresh session conn and returns it.
func establishIn(t *testing.T, p *Peer, me Identity) (*conn, outcome) {
	t.Helper()
	c := newSessConn()
	auth := authEntity(authFields(me))
	o := authenticateOn(p, c, auth, proofIncluded(me, me.PeerID(), "initiator", c.binding, auth.Hash))
	if o.status != 200 {
		t.Fatalf("authenticate: %d %q", o.status, ocCode(o))
	}
	return c, o
}

// ── a raw established session, for frame-level wire tests ──────────────────

// sessWire is an established session presented as a net.Conn over the decrypted §1.6
// frame stream: Write seals one DATA message, Read is the frame stream. A test writes
// raw frame bytes with it — including bytes no conformant encoder produces.
type sessWire struct {
	net.Conn
	sc session.Channel
}

func (w *sessWire) Read(b []byte) (int, error) { return w.sc.Read(b) }
func (w *sessWire) Write(b []byte) (int, error) {
	if err := w.sc.WriteData(b); err != nil {
		return 0, err
	}
	return len(b), nil
}
func (w *sessWire) Close() error { return w.sc.Close() }

// rawSession runs §4.0 to M2 against addr and verifies the responder's first frame.
// It does NOT authenticate.
func rawSession(t *testing.T, addr, peerID string) *sessWire {
	t.Helper()
	return rawSessionOn(t, session.ChannelECS, addr, peerID)
}

// rawSessionOn is rawSession over the named binding.
func rawSessionOn(t *testing.T, channel, addr, peerID string) *sessWire {
	t.Helper()
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	var sc session.Channel
	if channel == session.ChannelTLS13 {
		sc, err = session.InitiateTLS13(raw, -1)
	} else if channel == session.ChannelPlain {
		sc, err = session.InitiatePlain(raw, -1)
	} else {
		sc, err = session.Initiate(raw, -1)
	}
	if err != nil {
		t.Fatalf("session: %v", err)
	}
	sc.BeginFrame()
	payload, _, err := readFrameDeclared(sc)
	if err != nil {
		t.Fatalf("first frame: %v", err)
	}
	first, err := EnvelopeOfFrame(payload)
	if err != nil {
		t.Fatalf("first frame: %v", err)
	}
	if _, why := authenticateResponder(first, peerID, sc.ChannelName(), sc.Binding()); why != "" {
		t.Fatalf("first frame: %s", why)
	}
	_ = raw.SetDeadline(time.Time{})
	return &sessWire{Conn: raw, sc: sc}
}

// authFrame is a framed authenticate EXECUTE for me on w's session.
func authFrame(t *testing.T, w *sessWire, me Identity, rid string) []byte {
	t.Helper()
	auth := authEntity(authFields(me))
	exec := MakeExecute(rid, "system/protocol/connect", "authenticate", auth)
	inc := proofIncludedOn(w.sc.ChannelName(), me, me.PeerID(), "initiator", w.sc.Binding(), auth.Hash)
	env := Envelope{Root: exec, Included: inc}
	return frameOf(t, env)
}

// dialEstablished is rawSession plus a successful authenticate as me.
func dialEstablished(t *testing.T, addr, peerID string, me Identity) *sessWire {
	t.Helper()
	w := rawSession(t, addr, peerID)
	a := rxSend(t, w, authFrame(t, w, me, "auth"))
	if !a.got || a.status != 200 {
		t.Fatalf("authenticate on a raw session: %s", a)
	}
	return w
}

// renewFrame is a canonical connect:renew — the session's own operation, answered 200
// on an established session — carrying unknown (MUST-ignore) params fields, so a test
// has a valid admitted frame to mutate.
func renewParams(extra ...cbor.Pair) Entity {
	return mustEntity("primitive/any", cbor.NewMap(extra...))
}

// sessionPair is an established §4.0 session over loopback TCP: (initiator, responder).
func sessionPair(t *testing.T) (*session.Conn, *session.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ch := make(chan *session.Conn, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			ch <- nil
			return
		}
		sc, _ := session.Accept(raw, -1)
		ch <- sc
	}()
	raw, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ini, err := session.Initiate(raw, -1)
	if err != nil {
		t.Fatal(err)
	}
	res := <-ch
	if res == nil {
		t.Fatal("accept failed")
	}
	t.Cleanup(func() { ini.Close(); res.Close() })
	return ini, res
}

// wireTo is an authenticated raw session to ln's peer, as a frame-stream net.Conn
// (identity 0xC1). It stands where a plaintext net.Dial stood before 0.8.3.26.
func wireTo(t *testing.T, ln *Listener) (net.Conn, error) {
	t.Helper()
	me, _ := MakeIdentity(fixedSeed(0xC1))
	return dialEstablished(t, ln.Addr().String(), ln.peer.LocalPeer(), me), nil
}
