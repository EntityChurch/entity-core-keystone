package peer

// R-i of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — §4.6 step 3 tests the BINDING, not
// the FORM (0.8.2.29; CONFORMANCE-MATRIX fn ¹⁴(c)): a well-formed non-canonical
// peer_id that decodes to the presented key binds and is canonicalized on
// acceptance; 401 identity_mismatch is for different key material only.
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

// (1) a SHA-256-form peer_id for the presented key binds, and the stored remote id
// is CANONICAL. PLANT: compare the presented string to the canonical derivation
// (the pre-fix code) → 401 identity_mismatch.
func TestRiSha256FormBindsAndIsCanonicalized(t *testing.T) {
	me, _ := MakeIdentity(fixedSeed(0x91))
	s := sha256Form(me)
	status, code, stored := handshakeAs(t, me, s, s)
	if status != 200 {
		t.Fatalf("SHA-256-form peer_id for the presented key refused: %d %s", status, code)
	}
	if stored != me.PeerID() {
		t.Fatalf("stored remote id %q is not canonical (want %q) — canonicalize on acceptance", stored, me.PeerID())
	}
}

// (2) attack row / antecedent: a peer_id for ANOTHER key is identity_mismatch.
// PLANT: compare only the key-type, or accept any well-formed id.
func TestRiOtherKeyIsIdentityMismatch(t *testing.T) {
	me, _ := MakeIdentity(fixedSeed(0x91))
	other, _ := MakeIdentity(fixedSeed(0x92))
	for _, id := range []string{other.PeerID(), sha256Form(other)} {
		if status, code, _ := handshakeAs(t, me, id, id); status != 401 || code != "identity_mismatch" {
			t.Fatalf("peer_id %q for another key answered %d %q, want 401 identity_mismatch", id, status, code)
		}
	}
}

// (3) hello canonical, authenticate SHA-256 form, same key → one identity.
// PLANT: compare hello and authenticate peer_ids as strings.
func TestRiHelloAndAuthenticateCompareCanonically(t *testing.T) {
	me, _ := MakeIdentity(fixedSeed(0x91))
	if status, code, _ := handshakeAs(t, me, me.PeerID(), sha256Form(me)); status != 200 {
		t.Fatalf("hello canonical + authenticate SHA-256 form, same key: %d %s", status, code)
	}
}

// (3′) antecedent: hello naming a DIFFERENT identity still mismatches.
// PLANT: skip the hello comparison.
func TestRiHelloForAnotherKeyMismatches(t *testing.T) {
	me, _ := MakeIdentity(fixedSeed(0x91))
	other, _ := MakeIdentity(fixedSeed(0x92))
	if status, code, _ := handshakeAs(t, me, other.PeerID(), me.PeerID()); status != 401 || code != "identity_mismatch" {
		t.Fatalf("hello for another key answered %d %q, want 401 identity_mismatch", status, code)
	}
}
