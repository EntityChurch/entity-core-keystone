package peer

// K-1 and K-2 (channel DRAFT 3 §3; go oracle 03e8b27): the session proof names the
// binding its value came from (`channel`) and covers the declaration entity it is sent
// with (`declarations`). Both are emitted by both ends; a MISMATCH is a failed proof at
// either end, and so is an ABSENCE, on every binding (§4.6 step 1 and §4.7, core
// 0.8.3.27). BEFORE (2026-10-16): absence was accepted on dev (A-79, FoldTrigger OFF);
// the two absence rows below are inverted in place.
//
// PLANTS (each must redden a named test):
//   KR drop proofNamesThis at the responder (handlers.go)   → TestK1K2Responder
//   KI drop proofNamesThis at the initiator (transport.go)  → TestK1K2Initiator
//   KE emit no `declarations` (sessionProof)                → TestK1K2Emitted

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func proofWith(role, peerID string, h []byte, ch *string, decl []byte) Entity {
	ps := []cbor.Pair{
		cbor.Entry("role", cbor.Text(role)),
		cbor.Entry("peer_id", cbor.Text(peerID)),
		cbor.Entry("binding", cbor.Bytes(h)),
	}
	if ch != nil {
		ps = append(ps, cbor.Entry("channel", cbor.Text(*ch)))
	}
	if decl != nil {
		ps = append(ps, cbor.Entry("declarations", cbor.Bytes(decl)))
	}
	return mustEntity("system/protocol/connect/session-proof", cbor.NewMap(ps...))
}

func TestK1K2Responder(t *testing.T) {
	ecs, tls := "ecs", "tls13"
	other := authEntity(map[string]cbor.Value{"peer_id": cbor.Text("x")})
	for _, row := range []struct {
		what   string
		ch     *string
		decl   func(auth Entity) []byte
		status uint64
	}{
		{"both fields, naming this session", &ecs, func(a Entity) []byte { return a.Hash }, 200},
		{"neither field (fails at the fold)", nil, func(Entity) []byte { return nil }, 401},
		{"another binding", &tls, func(a Entity) []byte { return a.Hash }, 401},
		{"other declarations", &ecs, func(Entity) []byte { return other.Hash }, 401},
	} {
		p, err := NewPeer(fixedSeed(0x61))
		if err != nil {
			t.Fatal(err)
		}
		me, _ := MakeIdentity(fixedSeed(0x62))
		c := newSessConn()
		auth := authEntity(authFields(me))
		inc := make(Included)
		proof := proofWith("initiator", me.PeerID(), c.binding, row.ch, row.decl(auth))
		inc.Add(me.PeerEntity())
		inc.Add(proof)
		inc.Add(me.SignEntity(proof))
		o := authenticateOn(p, c, auth, inc)
		if o.status != row.status {
			t.Errorf("%s: %d %q, want %d", row.what, o.status, ocCode(o), row.status)
		}
		if row.status == 401 && ocCode(o) != "authentication_failed" {
			t.Errorf("%s: code %q, want authentication_failed", row.what, ocCode(o))
		}
	}
}

func TestK1K2Initiator(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x63))
	if err != nil {
		t.Fatal(err)
	}
	h := randomBytes(32)
	if _, why := authenticateResponder(p.responderFirstFrame("ecs", h), p.localPeer, "ecs", h); why != "" {
		t.Fatalf("control: our own first frame fails: %s", why)
	}
	set := func(k string, v cbor.Value) func(map[string]cbor.Value) {
		return func(m map[string]cbor.Value) { m[k] = v }
	}
	if _, why := authenticateResponder(firstFrameWith(p, h, nil, func(m map[string]cbor.Value) { delete(m, "channel"); delete(m, "declarations") }), p.localPeer, "ecs", h); why == "" {
		t.Errorf("a proof with neither field: the initiator accepted the first frame (it fails at the fold)")
	}
	for _, row := range []struct {
		what string
		edit func(map[string]cbor.Value)
	}{
		{"another binding", set("channel", cbor.Text("tls13"))},
		{"other declarations", set("declarations", cbor.Bytes(randomBytes(33)))},
	} {
		if _, why := authenticateResponder(firstFrameWith(p, h, nil, row.edit), p.localPeer, "ecs", h); why == "" {
			t.Errorf("%s: the initiator accepted the first frame", row.what)
		}
	}
}

func TestK1K2Emitted(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x64))
	if err != nil {
		t.Fatal(err)
	}
	env := p.responderFirstFrame("ecs", randomBytes(32))
	for _, e := range env.Included {
		if e.Type != "system/protocol/connect/session-proof" {
			continue
		}
		if ch, ok := e.Text("channel"); !ok || ch != "ecs" {
			t.Errorf("responder proof channel = %q, want ecs", ch)
		}
		if d, ok := e.Bytes("declarations"); !ok || !bytesEqual(d, env.Root.Hash) {
			t.Errorf("responder proof declarations do not name the hello")
		}
		return
	}
	t.Fatal("no session-proof in the first frame")
}
