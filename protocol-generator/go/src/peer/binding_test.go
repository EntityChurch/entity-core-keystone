package peer

// R-i of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13, as REVERSED by R-u of
// SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 (§1.5 one form per key_type, 0.8.3.21). §4.6
// step 3 derives and compares in the ONE form: a SHA-256-form peer_id for the
// presented key never reaches it — 400 unsupported_key_type at step 3's place — and
// 401 identity_mismatch means only different key material. At 0.8.2.29–0.8.3.20 the
// SHA-256 form BOUND and was canonicalized on acceptance; rows (1) and (3) asserted
// that and are inverted here, row (2)'s SHA-256 arm likewise.
//
// Driven through the connect handler in-process, so the STORED remote id — the
// half the wire cannot see — is asserted directly. Each test names its PLANT.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// handshakeAs runs hello then authenticate on a fresh conn with the given
// peer_id spellings, signing with `signer`'s key. Returns the authenticate status,
// code and the connection's stored remote id.
func handshakeAs(t *testing.T, signer Identity, helloID, authID string) (uint64, string, string) {
	t.Helper()
	p, err := NewPeer(fixedSeed(0x90))
	if err != nil {
		t.Fatal(err)
	}
	h := connectHandler{p}
	c := &conn{}
	hello := mustEntity("system/protocol/connect/hello", cbor.NewMap(
		cbor.Entry("peer_id", cbor.Text(helloID)),
		cbor.Entry("nonce", cbor.Bytes(randomBytes(32))),
		cbor.Entry("protocols", strList("entity-core/1.0")),
		cbor.Entry("timestamp", cbor.Uint(nowMillis())),
		cbor.Entry("hash_formats", strList("ecfv1-sha256")),
		cbor.Entry("key_types", strList("ed25519")),
	))
	out := h.handleOp("hello", &dispatchCtx{exec: MakeExecute("h", "system/protocol/connect", "hello", hello), conn: c})
	if out.status != 200 {
		t.Fatalf("hello answered %d", out.status)
	}
	auth := mustEntity("system/protocol/connect/authenticate", cbor.NewMap(
		cbor.Entry("peer_id", cbor.Text(authID)),
		cbor.Entry("public_key", cbor.Bytes(signer.PublicKey())),
		cbor.Entry("key_type", cbor.Text("ed25519")),
		cbor.Entry("nonce", cbor.Bytes(c.issuedNonce)),
	))
	inc := make(Included)
	inc.Add(signer.SignEntity(auth))
	inc.Add(signer.PeerEntity())
	out = h.handleOp("authenticate", &dispatchCtx{
		exec: MakeExecute("a", "system/protocol/connect", "authenticate", auth), conn: c, included: inc})
	code := ""
	if out.status != 200 {
		code, _ = out.result.Text("code")
	}
	return out.status, code, c.helloPeerID
}

// (1) a SHA-256-form peer_id for the presented key is refused 400
// unsupported_key_type, and nothing is stored. PLANT: bind it (the 0.8.2.29 code).
func TestRiSha256FormIsRefusedNotBound(t *testing.T) {
	me, _ := MakeIdentity(fixedSeed(0x91))
	status, code, stored := handshakeAs(t, me, me.PeerID(), sha256Form(me))
	if status != 400 || code != "unsupported_key_type" {
		t.Fatalf("SHA-256-form authenticate peer_id for the presented key: %d %q, want 400 unsupported_key_type", status, code)
	}
	if stored != me.PeerID() {
		t.Fatalf("stored remote id %q was rewritten (want the hello's %q) — there is no canonicalize-on-acceptance", stored, me.PeerID())
	}
}

// (1′) antecedent: the canonical form binds, and the stored remote id is the
// presented string.
func TestRiCanonicalFormBinds(t *testing.T) {
	me, _ := MakeIdentity(fixedSeed(0x91))
	status, code, stored := handshakeAs(t, me, me.PeerID(), me.PeerID())
	if status != 200 || stored != me.PeerID() {
		t.Fatalf("canonical handshake: %d %q, stored %q", status, code, stored)
	}
}

// (2) attack row: a canonical peer_id for ANOTHER key is identity_mismatch; the
// other key's SHA-256 form is not a peer-id at all and never reaches step 3.
// PLANT: compare only the key-type, or accept any well-formed id.
func TestRiOtherKeyIsIdentityMismatch(t *testing.T) {
	me, _ := MakeIdentity(fixedSeed(0x91))
	other, _ := MakeIdentity(fixedSeed(0x92))
	if status, code, _ := handshakeAs(t, me, other.PeerID(), other.PeerID()); status != 401 || code != "identity_mismatch" {
		t.Fatalf("peer_id for another key answered %d %q, want 401 identity_mismatch", status, code)
	}
	if status, code, _ := handshakeAs(t, me, me.PeerID(), sha256Form(other)); status != 400 || code != "unsupported_key_type" {
		t.Fatalf("SHA-256 form of another key answered %d %q, want 400 unsupported_key_type", status, code)
	}
}

// (3′) hello naming a DIFFERENT identity still mismatches.
// PLANT: skip the hello comparison.
func TestRiHelloForAnotherKeyMismatches(t *testing.T) {
	me, _ := MakeIdentity(fixedSeed(0x91))
	other, _ := MakeIdentity(fixedSeed(0x92))
	if status, code, _ := handshakeAs(t, me, other.PeerID(), me.PeerID()); status != 401 || code != "identity_mismatch" {
		t.Fatalf("hello for another key answered %d %q, want 401 identity_mismatch", status, code)
	}
}
