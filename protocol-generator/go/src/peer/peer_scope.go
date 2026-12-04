package peer

import (
	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// One form per key_type (§1.5, 0.8.3.21). A value that decodes as a peer-id in any
// hash_type other than its key_type's canonical one is NOT a peer-id, so each
// identity has exactly one peer-id string and every comparison of peer-ids is byte
// equality. Nothing here needs a public key.
//
// This file used to hold §5.2's canonical_peer_id (0.8.3.20) and resolve_peer_scope
// (0.8.2.29): a SHA-256-form value was resolved through a RECORDED system/peer or an
// identity-form value EMBEDDED in the scope under evaluation, an unresolvable include
// was dropped and an unresolvable exclude refused the grant. 0.8.3.21 withdrew all of
// it — there is no second spelling left to resolve — and so `{include:[X SHA-256]}`
// against target X now DENIES where 0.8.3.20 allowed it.

// isCanonicalPeerID is §5.2's is_canonical_peer_id: p decodes (§7.4 decode_peer_id),
// its key_type is allocated (§1.5), and its hash_type is that key_type's canonical one.
func isCanonicalPeerID(p string) bool { return entitycore.IsCanonicalPeerID(p) }

// peersScopeReadable is §5.2's peers_scope_readable: every value, include AND
// exclude, is `*` or a peer-id (§3.6 rule 2). A grant whose scope fails it satisfies
// no dispatch — an unreadable exclude must not carve out nothing, and an unreadable
// include must not grant. A received capability is signed; it is not repaired.
func peersScopeReadable(s scope) bool {
	if s.illTyped { // a non-text value, or a side that is not an array
		return false
	}
	for _, p := range s.incl {
		if p != "*" && !isCanonicalPeerID(p) {
			return false
		}
	}
	for _, p := range s.excl {
		if p != "*" && !isCanonicalPeerID(p) {
			return false
		}
	}
	return true
}

// peersMatch is Dimension 4 at every call site (§5.2 check_permission, the §1.4
// PD-2 gate and its relaxation), per grant and in the text's order:
// peers_scope_readable → is_canonical_peer_id(target) → matches_scope, the last
// being the id-scope literal match. One function, so no call site can skip a step.
func peersMatch(localPeer, targetPeer string, s scope) bool {
	if !peersScopeReadable(s) {
		return false
	}
	if !isCanonicalPeerID(targetPeer) {
		return false
	}
	return matchesScope(localPeer, targetPeer, s, kindID)
}

// mintPeersRefusal is §3.6 rule 1 at mint (`configure`, `request`, `delegate`): a
// `peers` value that is neither `*` nor a peer-id is refused — 400 invalid_request
// when it does not decode as a peer-id (or is not a text string at all), 400
// unsupported_key_type when it decodes in a form §1.5 does not admit. Stored policy
// and minted capabilities therefore carry only peer-ids. ok == false: nothing to refuse.
func mintPeersRefusal(grants cbor.Value) (outcome, bool) {
	for _, g := range asList(grants) {
		pv, ok := MapField(g, "peers")
		if !ok {
			continue
		}
		for _, side := range []string{"include", "exclude"} {
			vs, ok := MapField(pv, side)
			if !ok {
				continue
			}
			// A side that is present and not an array is refused too (cohort
			// reconciliation 2026-10-02): asList used to read it as empty and mint.
			if vs.Kind != cbor.KindArray {
				return errOutcome(400, "invalid_request", "peers: "+side+" is not an array"), true
			}
			for _, v := range vs.Array {
				if v.Kind != cbor.KindText {
					return errOutcome(400, "invalid_request", "peers: not a text value"), true
				}
				if v.Text == "*" || isCanonicalPeerID(v.Text) {
					continue
				}
				if _, err := entitycore.ParsePeerID(v.Text); err != nil {
					return errOutcome(400, "invalid_request", "peers: "+v.Text), true
				}
				return errOutcome(400, "unsupported_key_type", "peers: "+v.Text), true
			}
		}
	}
	return outcome{}, false
}
