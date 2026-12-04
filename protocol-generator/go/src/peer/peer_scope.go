package peer

import (
	"crypto/sha256"

	entitycore "github.com/entity-core/entity-core-protocol-go"
)

// peerEntities returns every system/peer in the content store (the public keys
// this peer has on hand). A scan: the store keeps no type index, and the callers
// are the resolution of a SHA-256-form peer-id, which is rare.
func (s *Store) peerEntities() []Entity {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Entity
	for _, e := range s.content {
		if e.Type == "system/peer" {
			out = append(out, e)
		}
	}
	return out
}

// canonicalPeerID is §1.5 FORM canonicalization of one peer-id value, for
// resolve_peer_scope (§5.2, 0.8.2.29). Identity form (hash_type 0x00) is canonical
// and resolves to itself. A SHA-256-form id resolves only if the public key is on
// hand — a stored system/peer whose key hashes to its digest. Anything else —
// unparseable, another key type (this peer verifies Ed25519 only, the R-b table), a
// SHA-256 handle for a peer never contacted — is unresolvable: ok == false.
func canonicalPeerID(p string, store *Store) (string, bool) {
	id, err := entitycore.ParsePeerID(p)
	if err != nil || id.KeyType != entitycore.KeyTypeEd25519 {
		return "", false
	}
	switch id.HashType {
	case entitycore.HashTypeIdentity:
		return id.Format(), true
	case entitycore.HashTypeSHA256:
		if store == nil {
			return "", false
		}
		for _, pe := range store.peerEntities() {
			pk, ok := pe.Bytes("public_key")
			if !ok {
				continue
			}
			if d := sha256.Sum256(pk); bytesEqual(d[:], id.Digest) {
				return peerIDOf(pe)
			}
		}
	}
	return "", false
}

// resolvePeerScope is §5.2's resolve_peer_scope (0.8.2.29), applied before every
// `peers` match. FAIL-CLOSED ASYMMETRIC, and the asymmetry is the point:
//   - an UNRESOLVABLE INCLUDE is DROPPED — the grant is narrower than its author
//     wrote; if nothing is left the grant has no peers and is skipped;
//   - an UNRESOLVABLE EXCLUDE REFUSES THE GRANT (ok == false) — "cannot tell" read
//     as "does not match" would carve out nothing and admit the excluded peer.
//
// `*` passes through on both sides.
func resolvePeerScope(s scope, store *Store) (scope, bool) {
	var out scope
	for _, p := range s.incl {
		if p == "*" {
			out.incl = append(out.incl, p)
			continue
		}
		if c, ok := canonicalPeerID(p, store); ok {
			out.incl = append(out.incl, c)
		}
	}
	if len(out.incl) == 0 {
		return scope{}, false
	}
	for _, p := range s.excl {
		if p == "*" {
			out.excl = append(out.excl, p)
			continue
		}
		c, ok := canonicalPeerID(p, store)
		if !ok {
			return scope{}, false
		}
		out.excl = append(out.excl, c)
	}
	return out, true
}
