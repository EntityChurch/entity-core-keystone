package peer

// R-m of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 — a peer_id's code is its key_type AND
// its hash_type (0.8.3.16). §1.5 allocates hash_type 0x00 and 0x01 only; any other
// is 400 unsupported_key_type — at step 7 for hello, at §4.6 step 3's place (AFTER
// the signature) for authenticate. 400 invalid_request is kept for a peer_id that
// does not decode (§7.4: not Base58, a malformed varint, an empty digest). A digest of
// the wrong length DECODES and is step 7, 400 unsupported_key_type (post-0.8.3.24
// proposal rev 1, X-6; until 2026-10-05 it was invalid_request here, per §1.2).
//
// PLANTS:
//   M1 accept any hash_type that parses                  → TestRmUnallocatedHashType*
//   M2 refuse the hash_type at authenticate step 0       → TestRmAuthenticateHashTypeAfterSignature
//   M3 (retired by X-6: the length check left the decode) → TestRmWrongDigestLengthIsStepSeven

import (
	"testing"

	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func hashTypeForm(id Identity, h uint64) string {
	return entitycore.PeerID{KeyType: entitycore.KeyTypeEd25519, HashType: h, Digest: id.PublicKey()}.Format()
}

func TestRmUnallocatedHashTypeAtHello(t *testing.T) {
	f := newRF(t)
	s, c := f.run("hello", f.helloWith(map[string]cbor.Value{"peer_id": cbor.Text(hashTypeForm(f.me, 0x7f))}), nil)
	f.want("hello peer_id hash_type 0x7f", s, c, 400, "unsupported_key_type")
}

func TestRmUnallocatedHashTypeAtAuthenticate(t *testing.T) {
	f := newRF(t)
	f.hello()
	a, inc := f.authWith(true, map[string]cbor.Value{"peer_id": cbor.Text(hashTypeForm(f.me, 0x7f))})
	s, c := f.run("authenticate", a, inc)
	f.want("signed authenticate, peer_id hash_type 0x7f", s, c, 400, "unsupported_key_type")
}

// The hash_type fact sits at step 3's place: an UNSIGNED authenticate carrying it is
// refused at step 2 first.
func TestRmAuthenticateHashTypeAfterSignature(t *testing.T) {
	f := newRF(t)
	f.hello()
	a, inc := f.authWith(false, map[string]cbor.Value{"peer_id": cbor.Text(hashTypeForm(f.me, 0x7f))})
	s, c := f.run("authenticate", a, inc)
	f.want("unsigned authenticate, peer_id hash_type 0x7f", s, c, 401, "authentication_failed")
}

func TestRmWrongDigestLengthIsStepSeven(t *testing.T) {
	f := newRF(t)
	short := entitycore.PeerID{KeyType: entitycore.KeyTypeEd25519, HashType: entitycore.HashTypeIdentity, Digest: make([]byte, 31)}.Format()
	s, c := f.run("hello", f.helloWith(map[string]cbor.Value{"peer_id": cbor.Text(short)}), nil)
	f.want("hello peer_id with a 31-byte identity digest", s, c, 400, "unsupported_key_type")
}
