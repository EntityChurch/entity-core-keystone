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

// canonicalPeerID is §5.2's canonical_peer_id (0.8.3.20): §1.5 FORM
// canonicalization of one peer-id value, used for BOTH operands of the `peers`
// match. Identity form (hash_type 0x00) is canonical and resolves to itself. A
// SHA-256-form id resolves only when its public key is ON HAND, which is exactly
// two cases: (a) a stored system/peer whose key hashes to its digest; (b) an
// identity-form value in scopeValues — the raw include + exclude of the scope under
// evaluation — whose embedded key hashes to it. (b) needs no stored state and is not
// §1.5's prohibited correlation: the SHA-256 form is a function of the value.
// Anything else — unparseable, another key type (this peer verifies Ed25519 only,
// the R-b table), a SHA-256 handle with no key on hand — is unresolvable: ok == false.
func canonicalPeerID(p string, store *Store, scopeValues []string) (string, bool) {
	id, err := entitycore.ParsePeerID(p)
	if err != nil || id.KeyType != entitycore.KeyTypeEd25519 {
		return "", false
	}
	switch id.HashType {
	case entitycore.HashTypeIdentity:
		return id.Format(), true
	case entitycore.HashTypeSHA256:
		if store != nil { // (a) recorded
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
		for _, q := range scopeValues { // (b) embedded in the scope under evaluation
			if q == "*" {
				continue
			}
			qid, err := entitycore.ParsePeerID(q)
			if err != nil || qid.KeyType != id.KeyType || qid.HashType != entitycore.HashTypeIdentity {
				continue
			}
			if d := sha256.Sum256(qid.Digest); bytesEqual(d[:], id.Digest) {
				return qid.Format(), true
			}
		}
	}
	return "", false
}

// scopeValues is the include + exclude of a raw `peers` scope: the values whose
// embedded keys are on hand for canonical_peer_id (§5.2, 0.8.3.20).
func scopeValues(s scope) []string {
	return append(append([]string{}, s.incl...), s.excl...)
}

// peersMatch is Dimension 4 at every call site (§5.2 check_permission, the §1.4
// PD-2 gate, its relaxation): resolve the grant's scope, then canonicalize the
// TARGET against the same raw values, and match. A null scope or a target that
// cannot be canonicalized does not satisfy the grant (§3.6 rule 4's third
// fail-closed arm, 0.8.3.20). Matched raw, an exclude of Y missed Y's SHA-256 form
// and admitted it (register F91). One function, so no call site can canonicalize
// one operand only.
func peersMatch(localPeer, targetPeer string, raw scope, store *Store) bool {
	rp, ok := resolvePeerScope(raw, store)
	if !ok {
		return false
	}
	t, ok := canonicalPeerID(targetPeer, store, scopeValues(raw))
	if !ok {
		return false
	}
	return matchesScope(localPeer, t, rp, kindID)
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
	values := scopeValues(s)
	var out scope
	for _, p := range s.incl {
		if p == "*" {
			out.incl = append(out.incl, p)
			continue
		}
		if c, ok := canonicalPeerID(p, store, values); ok {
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
		c, ok := canonicalPeerID(p, store, values)
		if !ok {
			return scope{}, false
		}
		out.excl = append(out.excl, c)
	}
	return out, true
}
