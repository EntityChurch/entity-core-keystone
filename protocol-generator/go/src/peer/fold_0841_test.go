package peer

import "sort"

// Core 0.8.3.41 (spec-data/v0.8.3.41), the rows a generated peer owes:
//
//	B1 (§4.2) "When the granter records a freshly minted handshake token for a remote
//	   identity (at `authenticate` or `renew`), it revokes (§5.1), in the same step, every
//	   handshake token it has recorded for that identity that is unexpired and unrevoked.
//	   Whether an earlier token's response was delivered does not matter."
//	   → withdrawn by core -F (fold_f_test.go)
//	B3 (§5.7) no new obligation: an unknown `delegation_caveats` key already denies the
//	   link (delegationCaveatsReadable, since 0.8.3.26).
//	B4 (PLAIN §5) none on a peer.
//

// issuedRecords lists the hex hashes bound under the peer's issuance-record prefix.
func issuedRecords(p *Peer) []string {
	var out []string
	for _, e := range p.store.BoundEntities("/" + p.localPeer + "/system/capability/issued/") {
		out = append(out, hexOf(e.Hash))
	}
	sort.Strings(out)
	return out
}

// B1 was withdrawn with -P by core -F (2026-12-07); its test is inverted in fold_f_test.go
// (TestF1AMintWritesNoMarkerAndKeepsEveryRecord).
