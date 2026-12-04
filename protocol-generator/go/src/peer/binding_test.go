package peer

// R-i of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13, as REVERSED by R-u of
// SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 (§1.5 one form per key_type, 0.8.3.21). §4.6
// step 3 derives and compares in the ONE form: a SHA-256-form peer_id for the
// presented key never reaches it — 400 unsupported_key_type at step 3's place — and
// 401 identity_mismatch means only different key material. At 0.8.2.29–0.8.3.20 the
// SHA-256 form BOUND and was canonicalized on acceptance; rows (1) and (3) asserted
// that and are inverted here, row (2)'s SHA-256 arm likewise.
//
// Driven through the connect handler in-process (authenticate on a session conn,
// core 0.8.3.26), so the STORED remote id — the
// half the wire cannot see — is asserted directly. Each test names its PLANT.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// handshakeAs runs authenticate on a fresh session conn with authID as the claimed
// peer_id, proven (proof + signature) by `signer`. Returns the status, code and the
// session's stored remote id ("" unless it established).
func handshakeAs(t *testing.T, signer Identity, authID string) (uint64, string, string) {
	t.Helper()
	p, err := NewPeer(fixedSeed(0x90))
	if err != nil {
		t.Fatal(err)
	}
	c := newSessConn()
	fields := authFields(signer)
	fields["peer_id"] = cbor.Text(authID)
	auth := authEntity(fields)
	out := authenticateOn(p, c, auth, proofIncluded(signer, authID, "initiator", c.binding, auth.Hash))
	code := ""
	if out.status != 200 {
		code, _ = out.result.Text("code")
	}
	return out.status, code, c.remotePeerID
}

// (1) a SHA-256-form peer_id for the presented key is refused 400
// unsupported_key_type, and nothing is stored. PLANT: bind it (the 0.8.2.29 code).
func TestRiSha256FormIsRefusedNotBound(t *testing.T) {
	me, _ := MakeIdentity(fixedSeed(0x91))
	status, code, stored := handshakeAs(t, me, sha256Form(me))
	if status != 400 || code != "unsupported_key_type" {
		t.Fatalf("SHA-256-form authenticate peer_id for the presented key: %d %q, want 400 unsupported_key_type", status, code)
	}
	if stored != "" {
		t.Fatalf("a refused authenticate stored remote id %q", stored)
	}
}

// (1′) antecedent: the canonical form binds, and the stored remote id is the
// presented string.
func TestRiCanonicalFormBinds(t *testing.T) {
	me, _ := MakeIdentity(fixedSeed(0x91))
	status, code, stored := handshakeAs(t, me, me.PeerID())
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
	if status, code, _ := handshakeAs(t, me, other.PeerID()); status != 401 || code != "identity_mismatch" {
		t.Fatalf("peer_id for another key answered %d %q, want 401 identity_mismatch", status, code)
	}
	if status, code, _ := handshakeAs(t, me, sha256Form(other)); status != 400 || code != "unsupported_key_type" {
		t.Fatalf("SHA-256 form of another key answered %d %q, want 400 unsupported_key_type", status, code)
	}
}

// (3′, DELETED with the hello request, 0.8.3.26: the initiator sends no hello.
// A proof naming another key is TestRfSessionBinding's "proof names another key".)
