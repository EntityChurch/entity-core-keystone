package peer

// Post-0.8.3.25 rev 3 S-7 — revocation at every link, markers grow-only, and a granter
// may revoke what it granted (K-23). The wire arms (intermediate, leaf, marker delete)
// are driven by the oracle's K-23 checks; this file holds the arm the oracle does not
// drive — (b), a granter revoking its own link with no revoke capability — plus the
// in-process statement of the other three.
//
// BEFORE (measured 2026-10-06, oracle go@20c1751 -category security, all five M1
// peers): revocation_intermediate_link_denied FAIL, revocation_leaf_link_denied PASS,
// revocation_marker_delete_refused FAIL. isRevoked read only the presented token and
// the root; tree put bound anything under revocations/.
//
// PLANTS (run 2026-10-06 in output/scratch/plant-s7; R1, R3, R4 redden this file):
//   R1 isRevoked checks only the presented token and the root → TestS7IntermediateLink
//   R2 drop the inRevocationSubtree guard in tree put           → NOT caught here (verified
//      2026-10-06): this file never drives tree put; the oracle's wire check
//      revocation_marker_delete_refused is that guard's only test
//   R3 granterMayRevoke returns false                           → TestS7GranterRevokesOwnLink
//   R4 granterMayRevoke matches the grantee as well             → TestS7GranterRevokesOwnLink (grantee row)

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

func (c s7Chain) revokeExec(by Identity, token Entity) Entity {
	params := mustEntity("system/capability/revoke-request", cbor.NewMap(cbor.Entry("token", cbor.Bytes(token.Hash))))
	return MakeExecute("s7", "system/capability", "revoke", params, withAuthor(by.IdentityHash()))
}

func (c s7Chain) revoke(by Identity, token Entity) {
	capabilityHandler{c.f.p}.handleOp("revoke", &dispatchCtx{exec: c.revokeExec(by, token), included: c.inc})
}

func TestS7IntermediateLink(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	if verifyCapabilityChain(p.localPeer, p.store, c.l2, c.inc) != VerdictAllow {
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

func TestS7MarkerSubtreeGrowOnly(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	c.revoke(p.identity, c.l1)
	path := revocationMarkerPath(p.localPeer, c.l1.Hash)
	before := p.store.HashAt(path)
	if before == "" {
		t.Fatal("antecedent: revoke must bind a marker")
	}
	// A second revoke never overwrites the marker.
	c.revoke(c.f.x, c.l1)
	if p.store.HashAt(path) != before {
		t.Error("a second revoke must not overwrite the marker")
	}
	if !inRevocationSubtree(p.localPeer, path) {
		t.Error("the marker path must be inside the grow-only subtree")
	}
	if inRevocationSubtree(p.localPeer, "/"+p.localPeer+"/system/capability/revocationsX") {
		t.Error("a sibling path that merely shares the prefix is not in the subtree")
	}
}

func TestS7GranterRevokesOwnLink(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	rows := []struct {
		by    Identity
		token Entity
		want  bool
		why   string
	}{
		{c.f.x, c.l1, true, "X granted l1"},
		{c.f.x, c.l2, true, "X granted a link above l2"},
		{c.f.y, c.l2, true, "Y granted l2"},
		{c.f.y, c.l1, false, "Y is l1's grantee, not a granter at or above it"},
		{c.z, c.l2, false, "Z is l2's grantee and granted nothing"},
		{c.z, c.root, false, "Z granted nothing on root's chain"},
	}
	for _, r := range rows {
		got := granterMayRevoke(p.localPeer, p.store, c.revokeExec(r.by, r.token), c.inc)
		if got != r.want {
			t.Errorf("granterMayRevoke = %v, want %v: %s", got, r.want, r.why)
		}
	}
}
