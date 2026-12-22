package peer

// Post-0.8.3.25 rev 3 S-7 — revocation at every link, and a repeat revoke never
// overwrites its marker (K-23). The wire arms (intermediate, leaf) are driven by the
// oracle's K-23 checks; this file holds the in-process statement of them.
//
// Revision 11 (2026-10-11) DELETED the other two arms with the code: a granter revoking
// its own link with no revoke capability (case (b) — refused now, see rev11_test.go's
// TestRev11RevokeIsTheOrdinaryCapabilityCheck), and the grow-only marker subtree (a
// covering token may write or delete there, TestRev11FormerlyReservedPathsAreOrdinary).
//
// BEFORE (measured 2026-10-06, oracle go@20c1751 -category security, all five M1
// peers): revocation_intermediate_link_denied FAIL, revocation_leaf_link_denied PASS.
// isRevoked read only the presented token and the root.
//
// PLANT (run 2026-10-06 in output/scratch/plant-s7): R1 isRevoked checks only the
// presented token and the root → TestS7IntermediateLink.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func s7Grant(rootPeer string) cbor.Value {
	return cbor.NewMap(
		cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"/" + rootPeer + "/*"}, nil)),
		cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
	)
}

func s7Token(t *testing.T, rootPeer string, granter, grantee Identity, parent []byte) Entity {
	t.Helper()
	pairs := []cbor.Pair{
		cbor.Entry("granter", cbor.Bytes(granter.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(grantee.IdentityHash())),
		cbor.Entry("grants", valList(s7Grant(rootPeer))),
	}
	if parent != nil {
		pairs = append(pairs, cbor.Entry("parent", cbor.Bytes(parent)))
	}
	e, err := MakeEntity("system/capability/token", cbor.NewMap(pairs...))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

type s7Chain struct {
	f            rgFixture
	z            Identity
	root, l1, l2 Entity
	inc          Included
}

// local → X (root) → Y (l1) → Z (l2), every link signed by its granter.
func newS7(t *testing.T) s7Chain {
	f := newRG(t)
	z, _ := MakeIdentity(fixedSeed(0x83))
	L := f.p.identity
	root := s7Token(t, L.PeerID(), L, f.x, nil)
	l1 := s7Token(t, L.PeerID(), f.x, f.y, root.Hash)
	l2 := s7Token(t, L.PeerID(), f.y, z, l1.Hash)
	inc := make(Included)
	for _, e := range []Entity{L.PeerEntity(), f.x.PeerEntity(), f.y.PeerEntity(), z.PeerEntity(), root, l1, l2,
		L.SignEntity(root), f.x.SignEntity(l1), f.y.SignEntity(l2)} {
		inc.Add(e)
	}
	return s7Chain{f: f, z: z, root: root, l1: l1, l2: l2, inc: inc}
}

// revoke is the peer's own revoke of token — since -F Am. 3 F13 (K-07f-1 K6) through the
// peer-level road, peerAct(); `by` no longer selects anything (it was the author of an
// in-process call with no capability, which revoke now denies).
func (c s7Chain) revoke(by Identity, token Entity) {
	_ = by
	params := mustEntity("system/capability/revoke-request", cbor.NewMap(cbor.Entry("token", cbor.Bytes(token.Hash))))
	c.f.p.peerAct("revoke", params)
}

func TestS7IntermediateLink(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	if fixtureVerifyChain(p.localPeer, p.store, c.l2, c.inc) != VerdictAllow {
		t.Fatal("antecedent: the three-link chain must verify")
	}
	if isRevoked(p.localPeer, p.store, c.l2, c.inc) {
		t.Fatal("antecedent: nothing revoked yet")
	}
	c.revoke(p.identity, c.l1)
	if !isRevoked(p.localPeer, p.store, c.l2, c.inc) {
		t.Error("a marker on the intermediate link l1 must revoke the chain presented at l2")
	}
	if isRevoked(p.localPeer, p.store, c.root, c.inc) {
		t.Error("revoking l1 must not revoke its parent")
	}
}

func TestS7UnresolvableLinkIsRevoked(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	thin := make(Included)
	thin.Add(c.l2) // l1 is not resolvable anywhere
	if !isRevoked(p.localPeer, p.store, c.l2, thin) {
		t.Error("a link that does not resolve must read as revoked (fail closed)")
	}
}

// `revoke` never overwrites an existing marker: a repeat revoke is idempotent. (This is
// the handler's own rule — kept by revision 11 — not a reservation on the path.)
func TestS7RepeatRevokeKeepsTheMarker(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	c.revoke(p.identity, c.l1)
	path := revocationMarkerPath(p.localPeer, c.l1.Hash)
	before := p.store.HashAt(path)
	if before == "" {
		t.Fatal("antecedent: revoke must bind a marker")
	}
	c.revoke(c.f.x, c.l1)
	if p.store.HashAt(path) != before {
		t.Error("a second revoke must not overwrite the marker")
	}
}
