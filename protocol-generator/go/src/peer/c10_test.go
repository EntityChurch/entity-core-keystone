package peer

// Core post-0.8.3.25 B C-10 (DRAFT 3, ruled): S-15's link is `minted_under`, and a
// presented capability that carries it is refused 403 capability_denied (§5.2 step 3),
// at every link (go 03e8b27's reading). The same token with no `minted_under` is the
// positive control.
//
// PLANT: drop the minted_under refusal in verifyCapabilityChainRootedAt → TestC10.
//
// Core draft POST-0.8.3.33-A item 1 (2026-11-12): the outright refusal is now three
// clauses and a walk (post833a_test.go). This row still holds — its token's minted_under
// is 33 random bytes, which this peer does not hold — so it is refused by clause 3.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func TestC10PresentedMintedUnderIsRefused(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x71))
	if err != nil {
		t.Fatal(err)
	}
	caller, _ := MakeIdentity(fixedSeed(0x72))
	grants := grantsCbor(p.ownerGrants()...)
	for _, row := range []struct {
		what string
		link []byte
		want Verdict
	}{
		{"control: no minted_under", nil, VerdictAllow},
		{"carries minted_under", randomBytes(33), VerdictAuthzDeny},
	} {
		var tok, sig Entity
		if row.link == nil {
			tok, sig = p.mintTokenAt(nowMillis(), caller.IdentityHash(), grants, nil, nil)
		} else {
			tok, sig = p.mintTokenMintedUnder(nowMillis(), caller.IdentityHash(), grants, row.link, nil)
		}
		inc := make(Included)
		inc.Add(p.identity.PeerEntity())
		inc.Add(caller.PeerEntity())
		inc.Add(tok)
		inc.Add(sig)
		if got := verifyCapabilityChain(p.localPeer, p.store, tok, inc); got != row.want {
			t.Errorf("%s: verdict %v, want %v", row.what, got, row.want)
		}
	}
	// VerdictAuthzDeny is §5.2's 403 capability_denied (dispatch, peer.go).
	_ = cbor.Text
}
