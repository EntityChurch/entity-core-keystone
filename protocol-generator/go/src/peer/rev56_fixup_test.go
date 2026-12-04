package peer

// Rev 5 + 6 fix-up after the first census at go 7f10079:
//
//   A  (deleted 2026-10-11 with the MultiGranterAudienceRev6 switch: the `audience`
//      rule is the only behaviour, pinned in rev56_test.go and rev11_test.go.)
//   B  S-8's delegation edits (revision 5, §5.7): a link is refused when its created_at
//      is later than F + S (403 capability_not_yet_valid since 2026-10-11, G-2), or its
//      expires_at later than its parent's; under a
//      max_delegation_ttl caveat a link with no expires_at is refused and child_ttl is
//      measured from min(created_at, F + S); outside that caveat a link with no
//      expires_at under a parent that has one is ACCEPTED; the parent's created_at is
//      not compared.
//   D  go's authz.authz_expired_1 reproduced: an expired child of the connection grant,
//      created before its parent — capability_expired in the local frame; a relative
//      `*` granted by the connection is out of scope (§5.5a) and answers denied first.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// ── A ───────────────────────────────────────────────────────────────────────

// ── B ───────────────────────────────────────────────────────────────────────

// r56Chain: root L→X (rootExtra), link X→Y (leafExtra); Y presents the link.
func r56Chain(t *testing.T, f rgFixture, rootExtra, leafExtra []cbor.Pair) outcome {
	t.Helper()
	L := f.p.identity
	w := s7Grant(L.PeerID())
	root := r56Token(t, L, f.x, L.PeerID(), nil, w, rootExtra...)
	leaf := r56Token(t, f.x, f.y, L.PeerID(), root.Hash, w, leafExtra...)
	inc := make(Included)
	for _, e := range []Entity{root, leaf, L.PeerEntity(), f.x.PeerEntity(), f.y.PeerEntity(), L.SignEntity(root), f.x.SignEntity(leaf)} {
		inc.Add(e)
	}
	return r56Get(f.p, f.y, leaf.Hash, inc)
}

func at(k string, v uint64) cbor.Pair { return cbor.Entry(k, cbor.Uint(v)) }

func ttlCaveat(ms uint64) cbor.Pair {
	return cbor.Entry("delegation_caveats", cbor.NewMap(cbor.Entry("max_delegation_ttl", cbor.Uint(ms))))
}

func TestRev56DelegationNoExpiryUnderFiniteParentAccepted(t *testing.T) {
	f := newRG(t)
	now := nowMillis()
	r56Served(t, r56Chain(t, f, []cbor.Pair{at("expires_at", now+3_600_000)}, []cbor.Pair{at("created_at", now)}),
		"rev 5: a link with no expires_at under a parent that has one (no max_delegation_ttl caveat)")
	// The link is dead when its parent is: every link is checked.
	r4Expect(t, r56Chain(t, f, []cbor.Pair{at("expires_at", now-120_000)}, []cbor.Pair{at("created_at", now-600_000)}),
		403, "capability_expired", "no expires_at under an EXPIRED parent")
	// expires_at later than the parent's is still refused (two fields, compared exactly).
	r4Expect(t, r56Chain(t, f, []cbor.Pair{at("expires_at", now+3_600_000)}, []cbor.Pair{at("expires_at", now+3_600_001)}),
		403, "capability_denied", "a child expires_at one ms after its parent's")
}

func TestRev56DelegationNoExpiryUnderTTLCaveatRefused(t *testing.T) {
	f := newRG(t)
	now := nowMillis()
	r4Expect(t, r56Chain(t, f, []cbor.Pair{ttlCaveat(600_000)}, []cbor.Pair{at("created_at", now)}),
		403, "capability_denied", "under max_delegation_ttl a link with no expires_at")
	r56Served(t, r56Chain(t, f, []cbor.Pair{ttlCaveat(600_000)}, []cbor.Pair{at("created_at", now), at("expires_at", now+600_000)}),
		"positive control: child_ttl == max_delegation_ttl")
	r4Expect(t, r56Chain(t, f, []cbor.Pair{ttlCaveat(600_000)}, []cbor.Pair{at("created_at", now), at("expires_at", now+600_001)}),
		403, "capability_denied", "child_ttl one ms over max_delegation_ttl")
}

func TestRev56DelegationTTLMeasuredFromMinCreatedAtFS(t *testing.T) {
	f := newRG(t)
	now := nowMillis()
	// No created_at: child_ttl is measured from min(created_at, F + S) = F + S, so a
	// lifetime ten times the caveat is refused (it was admitted: "cannot bound").
	r4Expect(t, r56Chain(t, f, []cbor.Pair{ttlCaveat(600_000)}, []cbor.Pair{at("expires_at", now+6_000_000)}),
		403, "capability_denied", "no created_at, expires_at far past F + S + max_delegation_ttl")
	r56Served(t, r56Chain(t, f, []cbor.Pair{ttlCaveat(600_000)}, []cbor.Pair{at("expires_at", now+300_000)}),
		"no created_at, expires_at within the caveat of F + S")
}

func TestRev56DelegationFutureCreatedAtRefused(t *testing.T) {
	f := newRG(t)
	now := nowMillis()
	// created_at later than F + S, with a not_before that is already valid: the link's
	// own validity interval passes, the future-dating rule refuses it.
	// G-2 (revision 11): 403 capability_not_yet_valid — BEFORE: any 403 (it was denied).
	r4Expect(t, r56Chain(t, f, nil, []cbor.Pair{at("created_at", now+3_600_000), at("not_before", now-60_000)}),
		403, "capability_not_yet_valid", "a future-dated link (created_at = F + 1 h)")
	// Inside S it is not future-dated.
	r56Served(t, r56Chain(t, f, nil, []cbor.Pair{at("created_at", now+10_000), at("not_before", now-60_000)}),
		"created_at 10 s ahead, inside S")
}

func TestRev56DelegationParentCreatedAtNotCompared(t *testing.T) {
	f := newRG(t)
	now := nowMillis()
	r56Served(t, r56Chain(t, f, []cbor.Pair{at("created_at", now)},
		[]cbor.Pair{at("created_at", now-7_200_000), at("not_before", now-7_100_000), at("expires_at", now+600_000)}),
		"a child created and valid from BEFORE its parent was created")
}

// ── D ───────────────────────────────────────────────────────────────────────

// go's authz.authz_expired_1, as the fix-up brief describes it: the connection's own
// identity delegates, from the grant a fresh connection receives, `system/tree get` to
// itself, created 1 h 2 min ago, valid from 1 h 1 min ago, expired 1 h ago; used against
// system/type/system/peer.
//
// A1 (2026-10-08): after B the chain verifies (signatures, grantee, attenuation, caveats
// all pass, and the child created BEFORE its parent is not compared). With the resource
// written as a RELATIVE `*`, what denies is the SCOPE step: §5.5a canonicalizes a link's
// relative patterns in its GRANTER's frame, and this link's granter is the connection
// (X), so `*` is /X/* — which does not cover /{local}/system/type/system/peer. S-5's
// order puts scope before expiry, so the expired child answers capability_denied, and so
// does the unexpired one. Written in the local peer's frame (`/*/*`), the same child is
// served live and answers 403 capability_expired expired.
func TestRev56AuthzExpired1Reproduced(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x80), WithOpenGrants())
	if err != nil {
		t.Fatal(err)
	}
	x, _ := MakeIdentity(fixedSeed(0x81))
	xp := x.PeerEntity()
	parent, parentSig := p.mintToken(xp.Hash, p.deriveSeedGrants(xp, x.PeerID()), nil, nil)
	now := nowMillis()
	mk := func(res string, exp uint64) Entity {
		grant := cbor.NewMap(
			cbor.Entry("handlers", scopeCbor([]string{"system/tree"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"get"}, nil)),
			cbor.Entry("resources", scopeCbor([]string{res}, nil)),
			cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
		)
		return r56Token(t, x, x, p.localPeer, parent.Hash, grant,
			at("created_at", now-3_720_000), at("not_before", now-3_660_000), at("expires_at", exp))
	}
	run := func(child Entity) outcome {
		inc := make(Included)
		for _, e := range []Entity{parent, parentSig, child, x.SignEntity(child), p.identity.PeerEntity()} {
			inc.Add(e)
		}
		exec := MakeExecute("ae1", "/"+p.localPeer+"/system/tree", "get", EmptyParams(),
			withAuthor(x.IdentityHash()), withCapability(child.Hash), withResource(ResourceTarget("system/type/system/peer")))
		return r4Run(p, exec, inc, x)
	}
	r56Served(t, run(mk("/*/*", now+3_600_000)), "positive control: `/*/*`, not yet expired")
	r4Expect(t, run(mk("/*/*", now-3_600_000)), 403, "capability_expired", "authz_expired_1 (`/*/*`): expired an hour ago")
	// The mechanism pinned: a relative `*` is the granter's (X's) namespace (§5.5a).
	r4Expect(t, run(mk("*", now+3_600_000)), 403, "capability_denied", "relative `*` granted by X: scope, live")
	r4Expect(t, run(mk("*", now-3_600_000)), 403, "capability_denied", "relative `*` granted by X: scope answers before expiry")
}
