package peer

// Post-0.8.3.25 proposal REVISIONS 5 + 6 (entity-core-protocol dev @ 2bb6a16), built on
// the M1 rev-4 tree, as revision 11's analysis leaves them (2026-10-11). Kept:
//
//   1  S-6 / L-18 / S-8: expiry → 403 capability_expired, not yet valid → 403
//      capability_not_yet_valid, revoked → 403 capability_revoked; chain, scope and
//      expiry answer before revocation; S-8's one predicate with the declared skew S.
//   4  a marker's expires_at is the EARLIEST on the target's chain.
//   8  the K-of-N count is over the signatures in `included` (first use admitted).
//
// DELETED with the code (revision 12, 2026-10-11): item 5 (S-9 peer key revocation —
// authenticate / authorship / every link, deny entries, the wire) and item 6 (the
// multi-granter `audience`). rev12_test.go pins their absence.
//
// DELETED with the code (revision 11, D1/D3/D4/D6/D7): items 3 and 7 (the withdrawal
// record, the quota charged to the root grantee, the held group, pre-threshold
// withdrawals), the three retention tiers and the cache, and the grow-only reservation
// on system/peer/revocations/. Item 2 (unregister removes no signature) is
// TestS10RegisterBindsVerifiedGrantSignatureAndUnregisterKeepsIt.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// ── fixtures ────────────────────────────────────────────────────────────────

func r56Token(t *testing.T, granter, grantee Identity, rootPeer string, parent []byte, grant cbor.Value, extra ...cbor.Pair) Entity {
	t.Helper()
	pairs := []cbor.Pair{
		cbor.Entry("granter", cbor.Bytes(granter.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(grantee.IdentityHash())),
		cbor.Entry("grants", valList(grant)),
	}
	if parent != nil {
		pairs = append(pairs, cbor.Entry("parent", cbor.Bytes(parent)))
	}
	pairs = append(pairs, extra...)
	e, err := MakeEntity("system/capability/token", cbor.NewMap(pairs...))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func r56CapOnly(rootPeer string) cbor.Value {
	return cbor.NewMap(
		cbor.Entry("handlers", scopeCbor([]string{"system/capability"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"/" + rootPeer + "/*"}, nil)),
		cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
	)
}

// r56Get: `by` presents capH and gets app/x (unbound → 404 when authorized).
func r56Get(p *Peer, by Identity, capH []byte, inc Included) outcome {
	exec := MakeExecute("r56", "/"+p.localPeer+"/system/tree", "get", EmptyParams(),
		withAuthor(by.IdentityHash()), withCapability(capH), withResource(ResourceTarget("app/x")))
	return r4Run(p, exec, inc, by)
}

func r56Served(t *testing.T, o outcome, why string) {
	t.Helper()
	if o.status != 404 && o.status != 200 {
		t.Errorf("%s: answered %d %q, want it served (404 not_found on app/x)", why, o.status, ocCode(o))
	}
}

// r56Root: a multi-granter root. aud == nil → no audience field.
func r56Root(t *testing.T, signers []Identity, thr uint64, grantee Identity, aud *cbor.Value, extra ...cbor.Pair) Entity {
	t.Helper()
	sh := make([]cbor.Value, len(signers))
	for i, s := range signers {
		sh[i] = cbor.Bytes(s.IdentityHash())
	}
	gp := []cbor.Pair{cbor.Entry("signers", msArray(sh...)), cbor.Entry("threshold", cbor.Uint(thr))}
	if aud != nil {
		gp = append(gp, cbor.Entry("audience", *aud))
	}
	pairs := []cbor.Pair{
		cbor.Entry("granter", cbor.NewMap(gp...)),
		cbor.Entry("grantee", cbor.Bytes(grantee.IdentityHash())),
		cbor.Entry("grants", valList(s7Grant(signers[0].PeerID()))),
	}
	pairs = append(pairs, extra...)
	e, err := MakeEntity("system/capability/token", cbor.NewMap(pairs...))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func r56Inc(root Entity, ids []Identity, signBy ...Identity) Included {
	inc := make(Included)
	inc.Add(root)
	for _, s := range ids {
		inc.Add(s.PeerEntity())
	}
	for _, s := range signBy {
		inc.Add(s.SignEntity(root))
	}
	return inc
}

func audOf(id Identity) *cbor.Value { v := cbor.Bytes(id.IdentityHash()); return &v }

// ── item 1 ──────────────────────────────────────────────────────────────────

func TestRev56ValidityCodes(t *testing.T) {
	f := newRG(t)
	p := f.p
	L := p.identity
	now := nowMillis()
	tok := func(g cbor.Value, extra ...cbor.Pair) (Entity, Included) {
		e := r56Token(t, L, f.y, L.PeerID(), nil, g, extra...)
		inc := make(Included)
		inc.Add(e)
		inc.Add(L.PeerEntity())
		inc.Add(L.SignEntity(e))
		return e, inc
	}
	wide := s7Grant(L.PeerID())
	// Antecedent.
	e, inc := tok(wide)
	r56Served(t, r56Get(p, f.y, e.Hash, inc), "antecedent: a live wildcard token")

	// Expired, past the skew S.
	e, inc = tok(wide, cbor.Entry("expires_at", cbor.Uint(now-120_000)))
	r4Expect(t, r56Get(p, f.y, e.Hash, inc), 403, "capability_expired", "expires_at 120 s ago")
	// Expired 10 s ago: within S = 30 s, still valid (S-8: expired iff max(F,R) ≥ end + S).
	e, inc = tok(wide, cbor.Entry("expires_at", cbor.Uint(now-10_000)))
	r56Served(t, r56Get(p, f.y, e.Hash, inc), "expires_at 10 s ago, inside S")
	// Not yet valid.
	e, inc = tok(wide, cbor.Entry("not_before", cbor.Uint(now+600_000)))
	r4Expect(t, r56Get(p, f.y, e.Hash, inc), 403, "capability_not_yet_valid", "not_before 10 min ahead")
	e, inc = tok(wide, cbor.Entry("not_before", cbor.Uint(now+10_000)))
	r56Served(t, r56Get(p, f.y, e.Hash, inc), "not_before 10 s ahead, inside S")
	// start = created_at when not_before is absent.
	e, inc = tok(wide, cbor.Entry("created_at", cbor.Uint(now+600_000)))
	r4Expect(t, r56Get(p, f.y, e.Hash, inc), 403, "capability_not_yet_valid", "created_at 10 min ahead, no not_before")
	// A delegated chain expires with its links. (S-8's rev-5 relaxation — a child with
	// no expires_at under a parent that has one — is pinned in rev56_fixup_test.go.)
	root := r56Token(t, L, f.x, L.PeerID(), nil, wide, cbor.Entry("expires_at", cbor.Uint(now-120_000)))
	leaf := r56Token(t, f.x, f.y, L.PeerID(), root.Hash, wide, cbor.Entry("expires_at", cbor.Uint(now-120_000)))
	inc = make(Included)
	for _, x := range []Entity{root, leaf, L.PeerEntity(), f.x.PeerEntity(), f.y.PeerEntity(), L.SignEntity(root), f.x.SignEntity(leaf)} {
		inc.Add(x)
	}
	r4Expect(t, r56Get(p, f.y, leaf.Hash, inc), 403, "capability_expired", "an expired delegated chain")

	// Chain, scope and expiry answer before revocation; scope before expiry (S-5's order).
	e, inc = tok(r56CapOnly(L.PeerID()), cbor.Entry("expires_at", cbor.Uint(now-120_000)))
	r4Expect(t, r56Get(p, f.y, e.Hash, inc), 403, "capability_denied", "expired AND out of scope")
}

func TestRev56RevokedIsCapabilityRevoked(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L := p.identity
	r56Served(t, r56Get(p, c.z, c.l2.Hash, c.inc), "antecedent: Z presents l2")
	c.revoke(L, c.l1)
	r4Expect(t, r56Get(p, c.z, c.l2.Hash, c.inc), 403, "capability_revoked", "a marker on l1")

	// Revoked AND out of scope → capability_denied (scope answers first).
	narrow := r56Token(t, c.f.y, c.z, L.PeerID(), c.l1.Hash, r56CapOnly(L.PeerID()))
	c.inc.Add(narrow)
	c.inc.Add(c.f.y.SignEntity(narrow))
	r4Expect(t, r56Get(p, c.z, narrow.Hash, c.inc), 403, "capability_denied", "revoked AND out of scope")

	// Revoked AND expired → capability_expired (expiry answers first).
	dead := r56Token(t, c.f.y, c.z, L.PeerID(), c.l1.Hash, s7Grant(L.PeerID()),
		cbor.Entry("expires_at", cbor.Uint(nowMillis()-120_000)))
	c.inc.Add(dead)
	c.inc.Add(c.f.y.SignEntity(dead))
	r4Expect(t, r56Get(p, c.z, dead.Hash, c.inc), 403, "capability_expired", "revoked AND expired")
}

// ── items 3 and 4 ───────────────────────────────────────────────────────────

// Item 4: a marker's expires_at is the earliest on the target's chain. (None carries
// charged_to — there is no case (b) — and, revision 12, none carries revoked_by.)
func TestRev56MarkerEarliestExpiry(t *testing.T) {
	f := newRG(t)
	p := f.p
	L := p.identity
	z, _ := MakeIdentity(fixedSeed(0x83))
	w := s7Grant(L.PeerID())
	now := nowMillis()
	root := r56Token(t, L, f.x, L.PeerID(), nil, w, cbor.Entry("expires_at", cbor.Uint(now+5_000_000)))
	l1 := r56Token(t, f.x, f.y, L.PeerID(), root.Hash, w, cbor.Entry("expires_at", cbor.Uint(now+1_000_000)))
	l2 := r56Token(t, f.y, z, L.PeerID(), l1.Hash, w, cbor.Entry("expires_at", cbor.Uint(now+3_000_000)))
	inc := make(Included)
	for _, e := range []Entity{L.PeerEntity(), f.x.PeerEntity(), f.y.PeerEntity(), z.PeerEntity(), root, l1, l2,
		L.SignEntity(root), f.x.SignEntity(l1), f.y.SignEntity(l2)} {
		inc.Add(e)
	}
	// L's owner capability covers revoke; it revokes l2.
	owner, _ := p.store.GetAt("/" + p.localPeer + "/system/capability/policy/" + hexOf(L.IdentityHash()))
	inc.Add(owner)
	inc.Add(L.SignEntity(owner))
	r4Expect(t, r4Dispatch(p, L, owner.Hash, l2.Hash, inc), 200, "", "revoke of l2 by the owner")
	m, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, l2.Hash))
	if !ok {
		t.Fatal("no marker")
	}
	if ex, _ := m.Uint("expires_at"); ex != now+1_000_000 {
		t.Errorf("marker expires_at = %d, want the chain's earliest %d (l1's), not l2's own", ex, now+1_000_000)
	}
	if _, ok := m.Field("revoked_by"); ok {
		t.Error("revision 12: no marker carries revoked_by")
	}
	if _, ok := m.Field("charged_to"); ok {
		t.Error("no marker carries charged_to")
	}
}
