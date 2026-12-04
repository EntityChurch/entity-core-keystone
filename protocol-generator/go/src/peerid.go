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

// declaredForm is one row of §1.5's canonical-form table (0.8.3.24): the canonical
// hash_type for a key_type and the public-key size, from which the digest length
// that form fixes follows — the key itself for identity-multihash (0x00), 32 bytes
// for SHA-256-form (0x01). `allocated` is §1.5's seed-table status: listed with a
// status other than Reserved — Production / Validated / Allocated-validation-deferred
// (0x01–0x03) and Experimental (0xFE). Reserved codes carry a form fixed in advance
// and are not allocated. The experimental range 0xF0–0xFD is allocated too but has no
// row here (no declared form): see Allocated.
//
// BEFORE (post-0.8.3.24 proposal rev 1, X-5; until 2026-10-05): 0xFE was marked
// unallocated "because this peer does not implement it", so a declared-form 0xFE id
// was not a peer-id HERE and a received grant excluding one was void on this peer
// while honoured on a peer implementing 0xFE — an ALLOW split on the same bytes.
type declaredForm struct {
	hashType  uint64
	pubkey    int
	allocated bool
}

// canonicalFormTable is §1.5's canonical-form table, declared ONCE, as data. Every
// question about a peer-id's form — has_declared_form, canonical_hash_type,
// declared_digest_length, in_declared_form, "allocated" — reads this map. It is a
// function of the protocol version, never of which algorithms this peer implements
// (post-0.8.3.24 rev 1, X-5): that set is the handshake's (§4.7 step 7) alone.
var canonicalFormTable = map[uint64]declaredForm{
	0x01: {HashTypeIdentity, 32, true},  // Ed25519
	0x02: {HashTypeSHA256, 57, true},    // Ed448
	0x03: {HashTypeSHA256, 1952, true},  // ML-DSA-65
	0x04: {HashTypeIdentity, 32, false}, // SLH-DSA-SHA2-128s (Reserved)
	0x05: {HashTypeSHA256, 1312, false}, // ML-DSA-44 (Reserved)
	0x06: {HashTypeSHA256, 2592, false}, // ML-DSA-87 (Reserved)
	0x07: {HashTypeSHA256, 897, false},  // FALCON-512 (Reserved)
	0x08: {HashTypeSHA256, 48, false},   // SLH-DSA-SHA2-192s (Reserved)
	0x09: {HashTypeIdentity, 33, false}, // secp256k1 (Reserved)
	0x0A: {HashTypeIdentity, 33, false}, // P-256 (Reserved)
	0xFE: {HashTypeSHA256, 64, true},    // experimental-test (Experimental: allocated)
}

// Allocated is §1.5's "allocated" as is_canonical_peer_id reads it (0.8.3.24; post-
// 0.8.3.24 rev 1, X-5): listed in the key_type seed table with a status other than
// Reserved — 0x01, 0x02, 0x03, the experimental range 0xF0–0xFD and 0xFE. Whether
// THIS peer implements the algorithm is not asked here.
func Allocated(keyType uint64) bool {
	if f, ok := canonicalFormTable[keyType]; ok {
		return f.allocated
	}
	return keyType >= 0xF0 && keyType <= 0xFD
}

// CanonicalHashType is canonical_hash_type for an ALLOCATED key_type that has a
// declared form (§1.5): 0x01–0x03 and 0xFE. Reserved codes have a form fixed in
// advance but are not usable, and 0xF0–0xFD have no declared form. ok == false:
// not allocated, or no declared form.
func CanonicalHashType(keyType uint64) (uint64, bool) {
	f, ok := canonicalFormTable[keyType]
	if !ok || !f.allocated {
		return 0, false
	}
	return f.hashType, true
}

// DeclaredHashType is §1.5's canonical-form table AS DECLARED — has_declared_form
// and canonical_hash_type (§5.2, 0.8.3.24) — for every code the table lists:
// 0x01–0x0A and 0xFE, Reserved codes included, because their form is "fixed in
// advance … so that allocation needs no second decision". ok == false: no declared
// form.
//
// It is NOT CanonicalHashType. That one answers "is this an allocated code's form"
// (allocated = 0x01–0x03, 0xFE; is_canonical_peer_id). This one answers
// "is this a second spelling of a key whose spelling is known" — the only question
// §5.4's path guard may ask, since a path is an address, not an authentication, and
// an older peer must still address a future algorithm's namespace (§1.4, §1.5).
func DeclaredHashType(keyType uint64) (uint64, bool) {
	f, ok := canonicalFormTable[keyType]
	return f.hashType, ok
}

// DeclaredDigestLength is §5.2's declared_digest_length (0.8.3.24): the digest
// length key_type's canonical hash_type fixes — the public-key size for
// identity-multihash, 32 for SHA-256-form. ok == false: no declared form.
func DeclaredDigestLength(keyType uint64) (int, bool) {
	f, ok := canonicalFormTable[keyType]
	if !ok {
		return 0, false
	}
	if f.hashType == HashTypeIdentity {
		return f.pubkey, true
	}
	return sha256.Size, true
}

// InDeclaredForm is §5.2's in_declared_form (0.8.3.24): the hash_type is key_type's
// canonical one AND the digest is the length that hash_type fixes. A digest of any
// other length names no key. False for a key_type with no declared form.
func InDeclaredForm(id PeerID) bool {
	h, ok := DeclaredHashType(id.KeyType)
	if !ok || id.HashType != h {
		return false
	}
	n, _ := DeclaredDigestLength(id.KeyType)
	return len(id.Digest) == n
}

// IsCanonicalPeerID is §5.2's is_canonical_peer_id (0.8.3.24): s decodes, its
// key_type is allocated, and it is in_declared_form — the canonical hash_type AND
// the digest length that form fixes (§1.5 "One form per key_type"). A value that
// decodes in any other form — the SHA-256 form of an Ed25519 key, or an Ed25519
// identity-form digest of 31 or 33 bytes — is not a peer-id.
//
// BEFORE (0.8.3.21–.23 text, until 2026-10-05): only the hash_type was compared, so
// Base58(01 00 ‖ 33 B) was a canonical peer-id — minted into `peers`, stored as a
// policy peer_pattern, and readable in a received grant.
//
// 0xFE (post-0.8.3.24 proposal rev 1, X-5, 2026-10-05): a function of §1.5's tables
// and the value, never of the algorithms this peer implements — two peers MUST decide
// one grant's readability identically. A declared-form 0xFE id (fe 01 ‖ 01 ‖ 32 B) is
// a peer-id here although this peer does not implement 0xFE; "a peer that does not
// implement one still refuses it" binds only where the peer must VERIFY the identity,
// a `peer_id` field at hello/authenticate (§4.7 step 7, §1.5 "Where this binds"),
// which asks the implemented set (connect handler), never this predicate. 0xF0–0xFD
// are allocated with no declared form, so they stay false.
func IsCanonicalPeerID(s string) bool {
	id, err := ParsePeerID(s)
	if err != nil {
		return false
	}
	if !Allocated(id.KeyType) {
		return false
	}
	return InDeclaredForm(id)
}

// PeerIDFromPublicKey is §7.4's derive_peer_id: the hash_type is
// canonical_hash_type(key_type) from the §1.5 table — NEVER chosen by key size —
// so Ed25519 -> (0x01, 0x00, pubkey) and Ed448 -> (0x02, 0x01, sha256(pubkey)).
// Implementations MUST NOT construct a non-canonical id (§1.5, 0.8.3.21): until
// then this chose the form by key length, so an Ed25519 system/peer carrying a
// key longer than 32 bytes derived the SHA-256 form. An unallocated key_type has
// no canonical form and derives nothing: "". Nor does a key whose identity-form
// digest would not be the declared length (0.8.3.24, in_declared_form): until
// 2026-10-05 a 40-byte "Ed25519" key derived a 40-byte identity-form id.
func PeerIDFromPublicKey(pub []byte, keyType uint64) string {
	h, ok := CanonicalHashType(keyType)
	if !ok {
		return ""
	}
	if n, _ := DeclaredDigestLength(keyType); h == HashTypeIdentity && len(pub) != n {
		return ""
	}
	if h == HashTypeIdentity {
		return PeerID{KeyType: keyType, HashType: HashTypeIdentity, Digest: pub}.Format()
	}
	d := sha256.Sum256(pub)
	return PeerID{KeyType: keyType, HashType: HashTypeSHA256, Digest: d[:]}.Format()
}
