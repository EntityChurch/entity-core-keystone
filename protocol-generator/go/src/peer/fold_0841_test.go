package peer

import (
	"sort"
	"testing"
)

// Core 0.8.3.41 (spec-data/v0.8.3.41), the rows a generated peer owes:
//
//	B1 (§4.2) "When the granter records a freshly minted handshake token for a remote
//	   identity (at `authenticate` or `renew`), it revokes (§5.1), in the same step, every
//	   handshake token it has recorded for that identity that is unexpired and unrevoked.
//	   Whether an earlier token's response was delivered does not matter."
//	   → TestFold41FailedReplacementMarkerUnbindsTheFreshRecord
//	B3 (§5.7) no new obligation: an unknown `delegation_caveats` key already denies the
//	   link (delegationCaveatsReadable, since 0.8.3.26).
//	B4 (PLAIN §5) none on a peer.
//
// Plant: drop the Unbind in mintHandshakeToken's marker-failure arm → exactly
// TestFold41FailedReplacementMarkerUnbindsTheFreshRecord goes red.

// issuedRecords lists the hex hashes bound under the peer's issuance-record prefix.
func issuedRecords(p *Peer) []string {
	var out []string
	for _, e := range p.store.BoundEntities("/" + p.localPeer + "/system/capability/issued/") {
		out = append(out, hexOf(e.Hash))
	}
	sort.Strings(out)
	return out
}

// B1: record and revocation are one step, both or neither. The replaced token's marker
// does not land, so the mint fails AND the fresh token's issuance record is unbound —
// before 0.8.3.41's fix it stayed bound: recorded, live, undelivered, beside the token it
// should have replaced. The replaced token stays the one live token, and the next mint
// that does land revokes it.
func TestFold41FailedReplacementMarkerUnbindsTheFreshRecord(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xD4)
		old := f.tok
		before := issuedRecords(f.p)
		f.p.store.SetFault(func(op, path string) error {
			if indexOf(path, "/system/capability/revocations/") >= 0 {
				return ErrStorage
			}
			return nil
		})
		xid, _ := peerIDOf(f.x.PeerEntity())
		if _, _, err := f.p.mintHandshakeToken(f.x.PeerEntity(), xid); err == nil {
			t.Fatal("the replaced token's marker failed and the mint still delivered a token")
		}
		f.p.store.SetFault(nil)
		after := issuedRecords(f.p)
		if len(after) != len(before) {
			t.Errorf("B1: a failed replacement left %d issuance record(s) where there were %d: the fresh record was not unbound (before %v, after %v)", len(after), len(before), before, after)
		}
		for i := range before {
			if i < len(after) && before[i] != after[i] {
				t.Errorf("B1: issuance records moved across a failed mint: before %v, after %v", before, after)
				break
			}
		}
		if revocationMarkerExists(f.p.localPeer, f.p.store, old.Hash) {
			t.Error("B1: the failed mint revoked the token it was to replace")
		}
		f.served(f.get(old.Hash, f.inc), "the replaced token stays live when its replacement failed")

		// The next mint that lands revokes it (the control: the rule still fires).
		_, o := establishIn(t, f.p, f.x)
		fresh := o.included[0]
		if !revocationMarkerExists(f.p.localPeer, f.p.store, old.Hash) {
			t.Error("B1 control: a landed replacement did not revoke the earlier token")
		}
		f.served(f.get(fresh.Hash, kInc(o.included...)), "the fresh handshake token")
	})
}
