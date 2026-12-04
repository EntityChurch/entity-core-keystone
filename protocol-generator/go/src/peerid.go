package entitycore

import (
	"crypto/sha256"
	"errors"

	"github.com/entity-core/entity-core-protocol-go/internal/base58"
	"github.com/entity-core/entity-core-protocol-go/internal/varint"
)

// Key types (V7 §1.5).
const (
	KeyTypeEd25519 = 0x01
	KeyTypeEd448   = 0x02
	KeyTypeMLDSA65 = 0x03
)

// Hash types (V7 §1.5 canonical-form table).
const (
	HashTypeIdentity = 0x00 // identity-multihash: digest IS the raw key (no hash)
	HashTypeSHA256   = 0x01 // SHA-256-form: digest = SHA-256(key)
)

// ErrBadPeerID is returned when a peer-id string cannot be parsed.
var ErrBadPeerID = errors.New("entitycore: malformed peer-id")

// PeerID holds the abstract components of an Entity Core peer identifier.
type PeerID struct {
	KeyType  uint64
	HashType uint64
	Digest   []byte
}

// Format encodes the peer-id to its canonical Base58 string form (V7 §1.2/§7.3):
//
//	Base58( varint(key_type) || varint(hash_type) || digest )
//
// The key_type and hash_type are LEB128 varints (N1) so codes >= 0x80 produce
// multi-byte prefixes.
func (p PeerID) Format() string {
	buf := varint.EncodeTo(p.KeyType)
	buf = varint.Encode(buf, p.HashType)
	buf = append(buf, p.Digest...)
	return base58.Encode(buf)
}

// ParsePeerID is §7.4's decode_peer_id: Base58 → varint key_type → varint
// hash_type → the remainder as the digest, which MUST be non-empty (0.8.3.21).
// It does NOT check the form; IsCanonicalPeerID does.
func ParsePeerID(s string) (PeerID, error) {
	raw, err := base58.Decode(s)
	if err != nil {
		return PeerID{}, ErrBadPeerID
	}
	keyType, n1, err := varint.Decode(raw)
	if err != nil {
		return PeerID{}, ErrBadPeerID
	}
	hashType, n2, err := varint.Decode(raw[n1:])
	if err != nil {
		return PeerID{}, ErrBadPeerID
	}
	if len(raw)-n1-n2 == 0 {
		return PeerID{}, ErrBadPeerID
	}
	digest := make([]byte, len(raw)-n1-n2)
	copy(digest, raw[n1+n2:])
	return PeerID{KeyType: keyType, HashType: hashType, Digest: digest}, nil
}

// CanonicalHashType is §1.5's canonical-form table for the ALLOCATED key types —
// Production, Validated, and Allocated-validation-deferred (§1.2's Status column).
// Reserved codes have a canonical form fixed in advance but are not usable, and the
// experimental 0xFE / 0xF0–0xFD range is deployment-local and refused here; neither
// is a peer-id this peer recognizes. ok == false: not allocated.
func CanonicalHashType(keyType uint64) (uint64, bool) {
	switch keyType {
	case KeyTypeEd25519:
		return HashTypeIdentity, true
	case KeyTypeEd448, KeyTypeMLDSA65:
		return HashTypeSHA256, true
	}
	return 0, false
}

// DeclaredHashType is §1.5's canonical-form table AS DECLARED — has_declared_form
// and canonical_hash_type of the post-0.8.3.23 proposal's P-3 — for every code the
// table of the implemented protocol version (0.8.3.23) lists: 0x01–0x0A and 0xFE,
// Reserved codes included, because their form is "fixed in advance … so that
// allocation needs no second decision". ok == false: no declared form.
//
// It is NOT CanonicalHashType. That one answers "is this a peer-id this peer
// recognizes" (allocated = 0x01/0x02/0x03; is_canonical_peer_id). This one answers
// "is this a second spelling of a key whose spelling is known" — the only question
// §5.4's path guard may ask, since a path is an address, not an authentication, and
// an older peer must still address a future algorithm's namespace (§1.4, §1.5).
func DeclaredHashType(keyType uint64) (uint64, bool) {
	switch keyType {
	case 0x01, 0x04, 0x09, 0x0A: // Ed25519, SLH-DSA-SHA2-128s, secp256k1, P-256
		return HashTypeIdentity, true
	case 0x02, 0x03, 0x05, 0x06, 0x07, 0x08, 0xFE: // Ed448, ML-DSA-65/44/87, FALCON-512, SLH-DSA-SHA2-192s, experimental-test
		return HashTypeSHA256, true
	}
	return 0, false
}

// IsCanonicalPeerID is §5.2's is_canonical_peer_id (0.8.3.21): s decodes, its
// key_type is allocated, and its hash_type is the canonical one for that key_type.
// One form per key_type (§1.5): a value that decodes in any other form — the
// SHA-256 form of an Ed25519 key, say — is not a peer-id.
func IsCanonicalPeerID(s string) bool {
	id, err := ParsePeerID(s)
	if err != nil {
		return false
	}
	h, ok := CanonicalHashType(id.KeyType)
	return ok && id.HashType == h
}

// PeerIDFromPublicKey is §7.4's derive_peer_id: the hash_type is
// canonical_hash_type(key_type) from the §1.5 table — NEVER chosen by key size —
// so Ed25519 -> (0x01, 0x00, pubkey) and Ed448 -> (0x02, 0x01, sha256(pubkey)).
// Implementations MUST NOT construct a non-canonical id (§1.5, 0.8.3.21): until
// then this chose the form by key length, so an Ed25519 system/peer carrying a
// key longer than 32 bytes derived the SHA-256 form. An unallocated key_type has
// no canonical form and derives nothing: "".
func PeerIDFromPublicKey(pub []byte, keyType uint64) string {
	h, ok := CanonicalHashType(keyType)
	if !ok {
		return ""
	}
	if h == HashTypeIdentity {
		return PeerID{KeyType: keyType, HashType: HashTypeIdentity, Digest: pub}.Format()
	}
	d := sha256.Sum256(pub)
	return PeerID{KeyType: keyType, HashType: HashTypeSHA256, Digest: d[:]}.Format()
}
