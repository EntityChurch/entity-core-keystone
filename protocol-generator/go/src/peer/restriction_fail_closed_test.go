package peer

// Post-0.8.3.25 rev 3 S-13 — a restriction a verifier does not understand denies
// (K-29), the delegation_caveats half. Landed §5.7 said unknown caveat fields are
// "not enforced by peers that do not understand them"; S-13 replaces that: a link
// carrying a delegation_caveats field this peer does not implement is denied. The
// constraints half (a constraint key the handler does not declare) is held: S-13's
// "fields that only add remain MUST-ignore" asks a verifier to classify a field it
// does not know, and that is routed back (our packet -06-c, L-17).
//
// SUPERSEDED by -K K1 (core 0.8.4.13 §5.7, 2026-12-09): the rule is read per parent→child
// step again — "an unknown key in a link's caveats denies every link delegated from it
// … The carrier itself is not denied for its own caveats." (Until then it was read per
// LINK, so an unknown caveat on the presented token itself denied it.)
//
// Malformed is unreadable too: a delegation_caveats that is not a map, or a known
// caveat of the wrong type, used to read as "no caveat" (fail open).
//
// BEFORE (this file against the pre-fix tree, 2026-10-06): all five deny rows
// verified Allow; the antecedents passed.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func s13Chain(t *testing.T, rootCaveats, leafCaveats *cbor.Value) (s7Chain, Entity) {
	t.Helper()
	c := newS7(t)
	L := c.f.p.identity
	mk := func(granter, grantee Identity, parent []byte, cav *cbor.Value) Entity {
		pairs := []cbor.Pair{
			cbor.Entry("granter", cbor.Bytes(granter.IdentityHash())),
			cbor.Entry("grantee", cbor.Bytes(grantee.IdentityHash())),
			cbor.Entry("grants", valList(s7Grant(L.PeerID()))),
		}
		if parent != nil {
			pairs = append(pairs, cbor.Entry("parent", cbor.Bytes(parent)))
		}
		if cav != nil {
			pairs = append(pairs, cbor.Entry("delegation_caveats", *cav))
		}
		e, err := MakeEntity("system/capability/token", cbor.NewMap(pairs...))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	root := mk(L, c.f.x, nil, rootCaveats)
	leaf := mk(c.f.x, c.f.y, root.Hash, leafCaveats)
	for _, e := range []Entity{root, leaf, L.SignEntity(root), c.f.x.SignEntity(leaf)} {
		c.inc.Add(e)
	}
	return c, leaf
}

func TestS13DelegationCaveatsFailClosed(t *testing.T) {
	unknown := kv(cbor.Entry("max_hops_by_region", cbor.Uint(1)))
	known := kv(cbor.Entry("max_delegation_depth", cbor.Uint(5)))
	illTyped := kv(cbor.Entry("max_delegation_depth", cbor.Text("5")))
	notMap := vp(cbor.Text("no_delegation"))
	ndFalse := kv(cbor.Entry("no_delegation", cbor.Bool(false)))
	ndIllTyped := kv(cbor.Entry("no_delegation", cbor.Uint(0)))
	nullKnown := kv(cbor.Entry("max_delegation_depth", cbor.Null()))
	rows := []struct {
		root, leaf *cbor.Value
		want       Verdict
		why        string
	}{
		{nil, nil, VerdictAllow, "antecedent: no caveats anywhere"},
		{known, nil, VerdictAllow, "antecedent: a known, well-typed caveat the child satisfies"},
		{ndFalse, nil, VerdictAllow, "antecedent: no_delegation false"},
		{nil, known, VerdictAllow, "antecedent: a known caveat on the presented token"},
		{nullKnown, nil, VerdictAllow, "antecedent: a known caveat that is null reads as absent (§5.7)"},
		{unknown, nil, VerdictAuthzDeny, "an unknown caveat on a parent"},
		// -K K1 (core 0.8.4.13 §5.7): the carrier is not denied for its own caveats; they
		// deny every link delegated from it. INVERTED 2026-12-09 (was VerdictAuthzDeny,
		// S-13's per-link reading) — and the malformed shapes on the leaf likewise.
		{nil, unknown, VerdictAllow, "an unknown caveat on the presented token: no link is delegated from it"},
		{nil, notMap, VerdictAllow, "a non-map delegation_caveats on the presented token"},
		{nil, ndIllTyped, VerdictAllow, "no_delegation not a bool on the presented token"},
		{illTyped, nil, VerdictAuthzDeny, "a known caveat of the wrong type"},
		{ndIllTyped, nil, VerdictAuthzDeny, "no_delegation that is not a bool"},
		{notMap, nil, VerdictAuthzDeny, "delegation_caveats that is not a map"},
	}
	for _, r := range rows {
		c, leaf := s13Chain(t, r.root, r.leaf)
		p := c.f.p
		if got := fixtureVerifyChain(p.localPeer, p.store, leaf, c.inc); got != r.want {
			t.Errorf("verify = %v, want %v: %s", got, r.want, r.why)
		}
	}
}
