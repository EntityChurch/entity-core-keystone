package peer

// R-b of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — peer_id_of (§7.4, 0.8.3.1): a
// system/peer's peer_id is DERIVED from (public_key, key_type) through the table
// this peer verifies with, and an unsupported key_type has none — a root check
// denies, ingestion does not bind.
//
// The discriminating fixture carries the LOCAL public key under key_type "ed448":
// every signature over it still verifies (the key IS the local Ed25519 key), so the
// only thing that can refuse it is the key_type rule. The proposal's other
// discriminator — a non-Ed25519 signer whose signature is bound and found at one
// path — is NOT APPLICABLE: this peer verifies Ed25519 only, so there is no
// non-Ed25519 signature to bind. Stated rather than faked.

import (
	"crypto/ed25519"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func peerEntityAs(pub []byte, keyType string) Entity {
	return mustEntity("system/peer", cbor.NewMap(
		cbor.Entry("public_key", cbor.Bytes(pub)),
		cbor.Entry("key_type", cbor.Text(keyType)),
	))
}

// A signature by the local KEY, attributed to `signer` (a peer entity's hash).
func signAs(p *Peer, seed []byte, target Entity, signer Entity) Entity {
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), target.Hash)
	return mustEntity("system/signature", cbor.NewMap(
		cbor.Entry("target", cbor.Bytes(target.Hash)),
		cbor.Entry("signer", cbor.Bytes(signer.Hash)),
		cbor.Entry("algorithm", cbor.Text("ed25519")),
		cbor.Entry("signature", cbor.Bytes(sig)),
	))
}

// A capability rooted at `granter`, granted to the local identity, plus its chain.
func chainRootedAt(t *testing.T, p *Peer, seed []byte, granter Entity) (Entity, Included) {
	t.Helper()
	tok := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(granter.Hash)),
		cbor.Entry("grantee", cbor.Bytes(p.identity.IdentityHash())),
		cbor.Entry("grants", treeGrant([]string{"get"}, "app/*")),
		cbor.Entry("created_at", cbor.Uint(nowMillis())),
	))
	inc := make(Included)
	inc.Add(tok)
	inc.Add(granter)
	inc.Add(signAs(p, seed, tok, granter))
	inc.Add(p.identity.PeerEntity())
	return tok, inc
}

func rbPeer(t *testing.T) (*Peer, []byte) {
	t.Helper()
	seed := fixedSeed(0x71)
	p, err := NewPeer(seed)
	if err != nil {
		t.Fatal(err)
	}
	return p, seed
}

// (a) antecedent: the same key under "ed25519" roots the chain locally.
func TestRbEd25519RootVerifies(t *testing.T) {
	p, seed := rbPeer(t)
	tok, inc := chainRootedAt(t, p, seed, peerEntityAs(p.identity.PublicKey(), "ed25519"))
	if v := verifyCapabilityChain(p.localPeer, p.store, tok, inc); v != VerdictAllow {
		t.Fatalf("antecedent: an ed25519 root carrying the local key did not verify (%v)", v)
	}
}

// (a) the local key under an unsupported key_type has no peer_id, so it is not the
// local root. PLANT: ignore key_type in peerIDOf (derive Ed25519 regardless).
func TestRbUnsupportedKeyTypeRootDenies(t *testing.T) {
	p, seed := rbPeer(t)
	tok, inc := chainRootedAt(t, p, seed, peerEntityAs(p.identity.PublicKey(), "ed448"))
	if v := verifyCapabilityChain(p.localPeer, p.store, tok, inc); v == VerdictAllow {
		t.Fatal("a root whose system/peer has key_type ed448 verified as the local root — peer_id was derived without key_type")
	}
}

// (b) ingestion binds a signer's signature under its peer_id; antecedent first.
func rbIngest(t *testing.T, keyType string) bool {
	t.Helper()
	p, seed := rbPeer(t)
	signer := peerEntityAs(p.identity.PublicKey(), keyType)
	target := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("rb", cbor.Text(keyType))))
	sig := signAs(p, seed, target, signer)
	inc := make(Included)
	inc.Add(signer)
	inc.Add(sig)
	// The root is a DIFFERENT entity: a signature over the root is the envelope's
	// own and is not ingested (R-o, 0.8.3.18), which is not what this row asks.
	root := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("rb-root", cbor.Text(keyType))))
	p.ingestSignatures(Envelope{Root: root, Included: inc})
	_, bound := p.store.GetAt("/" + p.localPeer + "/system/signature/" + hexOf(target.Hash))
	return bound
}

func TestRbEd25519SignerIsBound(t *testing.T) {
	if !rbIngest(t, "ed25519") {
		t.Fatal("antecedent: an ed25519 signer's signature was not bound under its peer_id")
	}
}

// PLANT: same as (a) — derive from public_key alone.
func TestRbUnsupportedKeyTypeSignerIsNotBound(t *testing.T) {
	if rbIngest(t, "ed448") {
		t.Fatal("an ed448 signer's signature was bound — ingestion must not bind a signer with no peer_id")
	}
}
