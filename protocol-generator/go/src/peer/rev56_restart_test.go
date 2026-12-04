package peer

// Post-0.8.3.25 rev 6 S-7 (d): the quota count is private state, never in the tree, and
// it SURVIVES A RESTART — rebuilt at start from `charged_to` on the markers under
// system/capability/revocations/ and the withdrawals under system/capability/withdrawals/.
// A "restart" here is a new Peer over the same store (WithStore): M1's store is the
// in-memory tree, so this is the most a process-local peer can mean by it.

import "testing"

func TestRev56QuotaCountSurvivesRestart(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	links := r4Fan(t, c, 3)
	for _, l := range links {
		r4Expect(t, r4Dispatch(p, c.f.y, l.Hash, l.Hash, c.inc), 200, "", "Y revokes a link it granted")
	}
	xKey := hexOf(c.f.x.IdentityHash())
	yKey := hexOf(c.f.y.IdentityHash())
	if p.chargeCount[xKey] != 3 || p.caseBCount[yKey] != 3 {
		t.Fatalf("antecedent: root-grantee count %d, per-revoker %d, want 3 and 3", p.chargeCount[xKey], p.caseBCount[yKey])
	}
	p2, err := NewPeer(fixedSeed(0x80), WithStore(p.store))
	if err != nil {
		t.Fatal(err)
	}
	if p2.chargeCount[xKey] != 3 {
		t.Errorf("after restart the root grantee's count is %d, want 3 (rebuilt from charged_to)", p2.chargeCount[xKey])
	}
	if p2.caseBCount[yKey] != 3 {
		t.Errorf("after restart the per-revoker sub-limit count is %d, want 3", p2.caseBCount[yKey])
	}
}
