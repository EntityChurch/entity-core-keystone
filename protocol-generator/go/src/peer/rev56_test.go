package peer

// Post-0.8.3.25 proposal REVISIONS 5 + 6 (entity-core-protocol dev @ 2bb6a16), built on
// the M1 rev-4 tree. Items (the build brief's numbering):
//
//   1  S-6 / L-18 / S-8: expiry → 403 capability_expired, not yet valid → 403
//      capability_not_yet_valid, revoked → 403 capability_revoked; chain, scope and
//      expiry answer before revocation; S-8's one predicate with the declared skew S.
//   3  the withdrawal record carries expires_at (the root's) and charged_to.
//   4  a marker's expires_at is the EARLIEST on the target's chain; charged_to on a
//      case-(b) marker (the root grantee), absent on case (a).
//   5  S-9 peer key revocation: accepted from any envelope's `included`, retained by
//      authority tier, enforced at authenticate / authorship / every link, ends live
//      sessions; system/peer/revocations/ is grow-only; deny entries.
//   6  rev 6 multi-granter `audience`: required, system/hash, a member of signers, the
//      local peer's system/peer.
//   7  quota charged to the chain's root grantee; a held group; pre-threshold
//      withdrawals charged to the constituent.
//   8  the K-of-N count is over the signatures in `included` (first use admitted).
//
// Item 2 (unregister removes no signature) is TestS10RegisterBindsVerifiedGrantSignature-
// AndUnregisterKeepsIt, inverted in place. The restart half of item 7 is in
// rev56_restart_test.go.

import (
	"bytes"
	"sort"
	"testing"
	"time"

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

// r56GroupEntity: the §3.6 multi-granter {signers sorted ascending, threshold}.
func r56GroupEntity(signers []Identity, thr uint64) Entity {
	hs := make([][]byte, len(signers))
	for i, s := range signers {
		hs[i] = s.IdentityHash()
	}
	sort.Slice(hs, func(i, j int) bool { return bytes.Compare(hs[i], hs[j]) < 0 })
	vs := make([]cbor.Value, len(hs))
	for i, h := range hs {
		vs[i] = cbor.Bytes(h)
	}
	return mustEntity("system/capability/multi-granter", cbor.NewMap(
		cbor.Entry("signers", msArray(vs...)),
		cbor.Entry("threshold", cbor.Uint(thr)),
	))
}

func r56HoldGroup(p *Peer, g Entity) {
	p.store.Bind("/"+p.localPeer+"/system/capability/multi-granters/"+hexOf(g.Hash), g)
}

// r56Revocation: K's own signed system/peer/revocation, and the signature.
func r56Revocation(k Identity, signer Identity) (Entity, Entity) {
	r := mustEntity("system/peer/revocation", cbor.NewMap(
		cbor.Entry("peer", cbor.Bytes(k.IdentityHash())),
		cbor.Entry("revoked_at", cbor.Uint(nowMillis())),
		cbor.Entry("reason", cbor.Text("key compromised")),
	))
	return r, signer.SignEntity(r)
}

func r56PeerRevPath(p *Peer, k Identity) string {
	return "/" + p.localPeer + "/system/peer/revocations/" + hexOf(k.IdentityHash())
}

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

func TestRev56MarkerEarliestExpiryAndChargedTo(t *testing.T) {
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
	// Case (b): Y revokes l2 carrying it as the target.
	r4Expect(t, r4Dispatch(p, f.y, l2.Hash, l2.Hash, inc), 200, "", "Y revokes l2 (case b)")
	m, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, l2.Hash))
	if !ok {
		t.Fatal("no marker")
	}
	if ex, _ := m.Uint("expires_at"); ex != now+1_000_000 {
		t.Errorf("marker expires_at = %d, want the chain's earliest %d (l1's), not l2's own", ex, now+1_000_000)
	}
	if ct, ok := m.Bytes("charged_to"); !ok || !bytesEqual(ct, f.x.IdentityHash()) {
		t.Error("a case-(b) marker records charged_to = the root link's grantee (X)")
	}
	// Case (a): L's owner capability covers revoke; it revokes l1. No charged_to.
	owner, _ := p.store.GetAt("/" + p.localPeer + "/system/capability/policy/" + hexOf(L.IdentityHash()))
	inc.Add(owner)
	inc.Add(L.SignEntity(owner))
	r4Expect(t, r4Dispatch(p, L, owner.Hash, l1.Hash, inc), 200, "", "case (a) revoke of l1 by the owner")
	m, ok = p.store.GetAt(revocationMarkerPath(p.localPeer, l1.Hash))
	if !ok {
		t.Fatal("case (a): no marker")
	}
	if _, ok := m.Field("charged_to"); ok {
		t.Error("a case-(a) marker carries no charged_to")
	}
	if ex, _ := m.Uint("expires_at"); ex != now+1_000_000 {
		t.Errorf("case (a) marker expires_at = %d, want %d", ex, now+1_000_000)
	}
}

func TestRev56WithdrawalRecordFields(t *testing.T) {
	gr := newR4Group(t)
	L := gr.p.identity
	ids := []Identity{L, gr.b, gr.c}
	exp := nowMillis() + 7_000_000
	root := r56Root(t, ids, 2, gr.g, audOf(L), cbor.Entry("expires_at", cbor.Uint(exp)))
	inc := r56Inc(root, append(ids, gr.g), L, gr.b, gr.c)
	r4Expect(t, r4Dispatch(gr.p, gr.b, root.Hash, root.Hash, inc), 200, "", "b withdraws from a valid root")
	w, ok := gr.p.store.GetAt(r4WithdrawalPath(gr.p, root.Hash, gr.b))
	if !ok {
		t.Fatal("no withdrawal bound")
	}
	if w.Type != "system/capability/withdrawal" {
		t.Errorf("withdrawal type %q", w.Type)
	}
	if ex, _ := w.Uint("expires_at"); ex != exp {
		t.Errorf("withdrawal expires_at = %d, want the root's %d", ex, exp)
	}
	if ct, ok := w.Bytes("charged_to"); !ok || !bytesEqual(ct, gr.g.IdentityHash()) {
		t.Error("a post-validity withdrawal is charged to the root grantee (g)")
	}
	if _, ok := w.Uint("revoked_at"); !ok {
		t.Error("revoked_at is handler-set")
	}
	// A tree:get of that exact path answers the record (the A1 trace of the oracle row).
	wide := r4Link(t, L.PeerID(), L, gr.b, nil)
	inc.Add(wide)
	inc.Add(L.SignEntity(wide))
	rel := "system/capability/withdrawals/" + hexOf(root.Hash) + "/" + hexOf(gr.b.IdentityHash())
	exec := MakeExecute("r56", "/"+gr.p.localPeer+"/system/tree", "get", EmptyParams(),
		withAuthor(gr.b.IdentityHash()), withCapability(wide.Hash), withResource(ResourceTarget(rel)))
	g := r4Run(gr.p, exec, inc, gr.b)
	if g.status != 200 || g.result.Type != "system/capability/withdrawal" {
		t.Errorf("tree:get of the withdrawal path: %d %q", g.status, g.result.Type)
	}
}

// ── item 6 ──────────────────────────────────────────────────────────────────

func TestRev56MultiGranterAudience(t *testing.T) {
	withAudienceRev6(t) // the held rev-6 rule, pinned with the switch on
	gr := newR4Group(t)
	L := gr.p.identity
	ids := []Identity{L, gr.b, gr.c}
	all := append(append([]Identity{}, ids...), gr.g)
	run := func(aud *cbor.Value) outcome {
		root := r56Root(t, ids, 2, gr.g, aud)
		return r56Get(gr.p, gr.g, root.Hash, r56Inc(root, all, L, gr.b, gr.c))
	}
	r56Served(t, run(audOf(L)), "positive control: audience = the local peer")
	r4Expect(t, run(nil), 403, "capability_denied", "audience absent")
	r4Expect(t, run(audOf(gr.b)), 403, "capability_denied", "audience = another constituent")
	r4Expect(t, run(audOf(gr.d)), 403, "capability_denied", "audience not a member of signers")
	pid := cbor.Text(L.PeerID())
	r4Expect(t, run(&pid), 403, "capability_denied", "rev-5 audience form (a peer-id, not a system/hash)")
}

// ── items 1 + 7: the withdrawal-killed root, and K-of-N over included (item 8) ─

func TestRev56WithdrawalKilledRootIsRevoked(t *testing.T) {
	gr := newR4Group(t)
	L := gr.p.identity
	ids := []Identity{L, gr.b}
	root := r56Root(t, ids, 2, gr.g, audOf(L))
	inc := r56Inc(root, append(ids, gr.g), L, gr.b)
	// Item 8: first use, every signature only in `included`, nothing bound in the store.
	if _, ok := gr.p.store.GetAt("/" + gr.b.PeerID() + "/system/signature/" + hexOf(root.Hash)); ok {
		t.Fatal("precondition: b's signature must not be bound before the request")
	}
	r56Served(t, r56Get(gr.p, gr.g, root.Hash, inc), "a valid 2-of-2 root on first use, signatures only in included")
	r4Expect(t, r4Dispatch(gr.p, gr.b, root.Hash, root.Hash, inc), 200, "", "b withdraws")
	r4Expect(t, r56Get(gr.p, gr.g, root.Hash, inc), 403, "capability_revoked", "a withdrawal-killed root")
}

// ── item 7 ──────────────────────────────────────────────────────────────────

func TestRev56PreThresholdWithdrawal(t *testing.T) {
	withAudienceRev6(t) // the held rev-6 rule, pinned with the switch on
	gr := newR4Group(t)
	L := gr.p.identity
	ids := []Identity{L, gr.b, gr.c}
	all := append(append([]Identity{}, ids...), gr.g)
	charged := func(root Entity, s Identity) []byte {
		w, ok := gr.p.store.GetAt(r4WithdrawalPath(gr.p, root.Hash, s))
		if !ok {
			return nil
		}
		ct, _ := w.Bytes("charged_to")
		return ct
	}

	// Pre-threshold (only b signed), group NOT held → 403.
	root := r56Root(t, ids, 2, gr.g, audOf(L))
	inc := r56Inc(root, all, gr.b)
	r4Expect(t, r4Dispatch(gr.p, gr.b, root.Hash, root.Hash, inc), 403, "capability_denied", "pre-threshold, group not held")

	// A binding under the right key with DIFFERENT content is not the group.
	grp := r56GroupEntity(ids, 2)
	other := r56GroupEntity(ids, 3)
	gr.p.store.Bind("/"+gr.p.localPeer+"/system/capability/multi-granters/"+hexOf(grp.Hash), other)
	r4Expect(t, r4Dispatch(gr.p, gr.b, root.Hash, root.Hash, inc), 403, "capability_denied", "a wrong entity at the group's path")

	// Group held → accepted, charged to the CONSTITUENT.
	r56HoldGroup(gr.p, grp)
	r4Expect(t, r4Dispatch(gr.p, gr.b, root.Hash, root.Hash, inc), 200, "", "pre-threshold, group held")
	if ct := charged(root, gr.b); !bytesEqual(ct, gr.b.IdentityHash()) {
		t.Error("a pre-threshold withdrawal is charged to the withdrawing constituent")
	}
	// The author must have signed, and be in signers.
	root2 := r56Root(t, ids, 2, gr.g, audOf(L), cbor.Entry("created_at", cbor.Uint(2)))
	inc2 := r56Inc(root2, all, gr.b)
	r4Expect(t, r4Dispatch(gr.p, gr.c, root2.Hash, root2.Hash, inc2), 403, "capability_denied", "c did not sign")
	inc2.Add(gr.d.PeerEntity())
	inc2.Add(gr.d.SignEntity(root2))
	r4Expect(t, r4Dispatch(gr.p, gr.d, root2.Hash, root2.Hash, inc2), 403, "capability_denied", "d not in signers")
	// audience not local → 403 even with the group held.
	root3 := r56Root(t, ids, 2, gr.g, audOf(gr.b))
	r4Expect(t, r4Dispatch(gr.p, gr.b, root3.Hash, root3.Hash, r56Inc(root3, all, gr.b)), 403, "capability_denied",
		"audience is not the local peer")

	// OUR READING: threshold OTHER constituents signed (b and c) but the local peer did
	// not — the root is not valid here (M6), so it is still pre-threshold: group needed,
	// charged to the constituent, not the root grantee.
	root4 := r56Root(t, ids, 2, gr.g, audOf(L), cbor.Entry("created_at", cbor.Uint(4)))
	inc4 := r56Inc(root4, all, gr.b, gr.c)
	r4Expect(t, r4Dispatch(gr.p, gr.b, root4.Hash, root4.Hash, inc4), 200, "", "threshold signed without the local peer")
	if ct := charged(root4, gr.b); !bytesEqual(ct, gr.b.IdentityHash()) {
		t.Error("a root threshold OTHER constituents signed (local did not) is pre-threshold here: charged to the constituent")
	}
	// The same, with the group not held → 403.
	g2 := r56Root(t, []Identity{L, gr.b, gr.h}, 2, gr.g, audOf(L))
	inc5 := r56Inc(g2, []Identity{L, gr.b, gr.h, gr.g}, gr.b, gr.h)
	r4Expect(t, r4Dispatch(gr.p, gr.b, g2.Hash, g2.Hash, inc5), 403, "capability_denied",
		"threshold signed without the local peer, group not held")
}

func TestRev56QuotaChargedToRootGrantee(t *testing.T) {
	const perRevoker, perRoot = 1024, 2048 // CASE_B_QUOTA_PER_REVOKER, CHAIN_QUOTA_PER_ROOT_GRANTEE
	c := newS7(t)
	p := c.f.p
	L := p.identity
	// Each revoke carries only its own chain (c.inc) plus the one link and its signature,
	// so the run stays linear.
	revoke := func(by, granter Identity, parent []byte, i int) outcome {
		l := r4Link(t, L.PeerID(), granter, c.z, parent, cbor.Entry("created_at", cbor.Uint(uint64(i))))
		inc := make(Included)
		for k, e := range c.inc {
			inc[k] = e
		}
		inc.Add(l)
		inc.Add(granter.SignEntity(l))
		return r4Dispatch(p, by, l.Hash, l.Hash, inc)
	}
	// Y revokes perRevoker links it granted under l1; X revokes perRevoker links it
	// granted under root. Every one of these chains is rooted at L→X: root grantee X.
	for i := 0; i < perRevoker; i++ {
		if o := revoke(c.f.y, c.f.y, c.l1.Hash, i+1); o.status != 200 {
			t.Fatalf("Y revoke %d: %d %q", i, o.status, ocCode(o))
		}
		if o := revoke(c.f.x, c.f.x, c.root.Hash, 10_000+i); o.status != 200 {
			t.Fatalf("X revoke %d: %d %q", i, o.status, ocCode(o))
		}
	}
	// A third revoker (L, granter of root) under the same root grantee: past perRoot.
	last := r4Link(t, L.PeerID(), c.f.x, c.z, c.root.Hash, cbor.Entry("created_at", cbor.Uint(99_999)))
	inc := make(Included)
	for k, e := range c.inc {
		inc[k] = e
	}
	inc.Add(last)
	inc.Add(c.f.x.SignEntity(last))
	r4Expect(t, r4Dispatch(p, L, last.Hash, last.Hash, inc), 429, "rate_limited",
		"a third revoker under the same root grantee, past the root-grantee quota")
	if _, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, last.Hash)); ok {
		t.Error("past the quota nothing is written")
	}
	// A different chain (root grantee Y) is unaffected.
	other := r4Link(t, L.PeerID(), L, c.f.y, nil, cbor.Entry("created_at", cbor.Uint(7)))
	below := r4Link(t, L.PeerID(), c.f.y, c.z, other.Hash)
	for _, e := range []Entity{other, below, L.SignEntity(other), c.f.y.SignEntity(below)} {
		inc.Add(e)
	}
	r4Expect(t, r4Dispatch(p, L, below.Hash, below.Hash, inc), 200, "", "another root grantee's chain")
}

// ── item 5: S-9 ─────────────────────────────────────────────────────────────

// A request carrying K's revocation; `by` presents capH. The request itself may fail.
func r56Carry(p *Peer, by Identity, capH []byte, inc Included, extra ...Entity) outcome {
	inc2 := make(Included)
	for k, e := range inc {
		inc2[k] = e
	}
	for _, e := range extra {
		inc2.Add(e)
	}
	return r56Get(p, by, capH, inc2)
}

func TestRev56PeerRevocationRetention(t *testing.T) {
	// Floor-only: K is a fresh key nothing here names. Carried by Y → cached, not bound.
	c := newS7(t)
	p := c.f.p
	k, _ := MakeIdentity(fixedSeed(0xA1))
	rv, sg := r56Revocation(k, k)
	r56Carry(p, c.f.y, c.l1.Hash, c.inc, rv, sg, k.PeerEntity())
	if _, ok := p.store.GetAt(r56PeerRevPath(p, k)); ok {
		t.Error("a floor-only key's revocation is cached, never bound (anyone could grow the store)")
	}

	// A revocation NOT signed by the key it names is ignored, whatever authority it names.
	rvZ, _ := r56Revocation(c.z, c.z)
	forged := c.f.y.SignEntity(rvZ)
	r56Carry(p, c.f.y, c.l1.Hash, c.inc, rvZ, forged)
	r56Served(t, r56Get(p, c.z, c.l2.Hash, c.inc), "a revocation of Z signed by Y does not count")

	// The chain beside it names the key (Z holds l2): bound, and the request Z authors
	// in that same envelope is refused 403 peer_revoked.
	rvZ2, sgZ := r56Revocation(c.z, c.z)
	o := r56Carry(p, c.z, c.l2.Hash, c.inc, rvZ2, sgZ)
	r4Expect(t, o, 403, "peer_revoked", "a request authored by a revoked key")
	if _, ok := p.store.GetAt(r56PeerRevPath(p, c.z)); !ok {
		t.Error("a revocation beside a verifying chain that names the key is bound")
	}
	if n := p.chargeCount[hexOf(c.f.x.IdentityHash())]; n != 1 {
		t.Errorf("a revocation bound because a chain names the key is charged to that chain's root grantee (count %d)", n)
	}
	// Y's chain (l1) does not hold or grant from Z → served; a chain whose link Z holds → revoked.
	r56Served(t, r56Get(p, c.f.y, c.l1.Hash, c.inc), "Y's own chain does not name Z")

	// A policy entry naming the key → durable, bound.
	c = newS7(t)
	p = c.f.p
	k2, _ := MakeIdentity(fixedSeed(0xA2))
	p.store.Bind("/"+p.localPeer+"/system/capability/policy/"+k2.PeerID(), mustEntity("system/capability/policy-entry",
		cbor.NewMap(cbor.Entry("peer_pattern", cbor.Text(k2.PeerID())), cbor.Entry("grants", valList()))))
	rv2, sg2 := r56Revocation(k2, k2)
	r56Carry(p, c.f.y, c.l1.Hash, c.inc, rv2, sg2, k2.PeerEntity())
	if _, ok := p.store.GetAt(r56PeerRevPath(p, k2)); !ok {
		t.Error("a key named in a policy entry: its revocation is bound")
	}
	// A stored link (bound in this peer's tree) naming the key → bound.
	k3, _ := MakeIdentity(fixedSeed(0xA3))
	stored := r56Token(t, p.identity, k3, p.localPeer, nil, s7Grant(p.localPeer))
	p.store.Bind("/"+p.localPeer+"/app/caps/k3", stored)
	rv3, sg3 := r56Revocation(k3, k3)
	r56Carry(p, c.f.y, c.l1.Hash, c.inc, rv3, sg3, k3.PeerEntity())
	if _, ok := p.store.GetAt(r56PeerRevPath(p, k3)); !ok {
		t.Error("a key holding a stored capability link: its revocation is bound")
	}
	// Content-store presence is NOT storage (rev 6).
	k4, _ := MakeIdentity(fixedSeed(0xA4))
	p.store.PutEntity(r56Token(t, p.identity, k4, p.localPeer, nil, s7Grant(p.localPeer)))
	rv4, sg4 := r56Revocation(k4, k4)
	r56Carry(p, c.f.y, c.l1.Hash, c.inc, rv4, sg4, k4.PeerEntity())
	if _, ok := p.store.GetAt(r56PeerRevPath(p, k4)); ok {
		t.Error("a link only in the content store is not a stored link: cached, not bound")
	}
}

func TestRev56PeerRevocationEnforcedOnEveryLink(t *testing.T) {
	// A granter's key revoked: the chain is revoked (capability_revoked) for its holder.
	c := newS7(t)
	p := c.f.p
	rv, sg := r56Revocation(c.f.y, c.f.y)
	r56Carry(p, c.f.x, c.root.Hash, c.inc, rv, sg) // X carries Y's revocation
	r4Expect(t, r56Get(p, c.z, c.l2.Hash, c.inc), 403, "capability_revoked", "a link granted by a revoked key")
	r56Served(t, r56Get(p, c.f.x, c.root.Hash, c.inc), "X's own root does not name Y")

	// Multi-granter: a revoked constituent's signature stops counting; it does not kill
	// a root with slack, and kills one at exactly threshold.
	gr := newR4Group(t)
	L := gr.p.identity
	ids := []Identity{L, gr.b, gr.c}
	slack := r56Root(t, ids, 2, gr.g, audOf(L))
	incS := r56Inc(slack, append(ids, gr.g), L, gr.b, gr.c)
	exact := r56Root(t, []Identity{L, gr.b}, 2, gr.g, audOf(L))
	incE := r56Inc(exact, []Identity{L, gr.b, gr.g}, L, gr.b)
	rb, sb := r56Revocation(gr.b, gr.b)
	// b's revocation is delivered beside the slack root (which names b) by its grantee.
	r56Carry(gr.p, gr.g, slack.Hash, incS, rb, sb)
	r56Served(t, r56Get(gr.p, gr.g, slack.Hash, incS), "2-of-3, one constituent key revoked: slack survives")
	r4Expect(t, r56Get(gr.p, gr.g, exact.Hash, incE), 403, "capability_revoked", "2-of-2, one constituent key revoked")

	// A deny entry with `before`: links naming the key created at or before it are revoked.
	// Every link carries created_at (a link without one is covered — fail closed).
	c = newS7(t)
	p = c.f.p
	L = p.identity
	w := s7Grant(L.PeerID())
	at := func(ms uint64) cbor.Pair { return cbor.Entry("created_at", cbor.Uint(ms)) }
	dRoot := r56Token(t, L, c.f.x, L.PeerID(), nil, w, at(2000))
	dL1 := r56Token(t, c.f.x, c.f.y, L.PeerID(), dRoot.Hash, w, at(2000))
	old := r56Token(t, c.f.y, c.z, L.PeerID(), dL1.Hash, w, at(500))
	young := r56Token(t, c.f.y, c.z, L.PeerID(), dL1.Hash, w, at(5000))
	for _, e := range []Entity{dRoot, dL1, old, young, L.SignEntity(dRoot), c.f.x.SignEntity(dL1),
		c.f.y.SignEntity(old), c.f.y.SignEntity(young)} {
		c.inc.Add(e)
	}
	r56Served(t, r56Get(p, c.z, old.Hash, c.inc), "antecedent: no deny entry yet")
	p.store.Bind("/"+p.localPeer+"/system/peer/deny/"+hexOf(c.f.y.IdentityHash()), mustEntity("system/peer/deny",
		cbor.NewMap(cbor.Entry("peer", cbor.Bytes(c.f.y.IdentityHash())), cbor.Entry("before", cbor.Uint(1000)))))
	r4Expect(t, r56Get(p, c.z, old.Hash, c.inc), 403, "capability_revoked", "a link Y granted before the deny's `before`")
	r56Served(t, r56Get(p, c.z, young.Hash, c.inc), "a link Y granted after the deny's `before`")
}

func TestRev56PeerRevocationsGrowOnly(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L := p.identity
	wide := r4Link(t, L.PeerID(), L, c.f.y, nil)
	c.inc.Add(wide)
	c.inc.Add(L.SignEntity(wide))
	k, _ := MakeIdentity(fixedSeed(0xA5))
	put := func(rel string, e Entity, extra ...Entity) outcome {
		params := mustEntity("system/tree/put-request", cbor.NewMap(cbor.Entry("entity", e.ToCbor())))
		exec := MakeExecute("r56", "/"+p.localPeer+"/system/tree", "put", params,
			withAuthor(c.f.y.IdentityHash()), withCapability(wide.Hash), withResource(ResourceTarget(rel)))
		inc := make(Included)
		for kk, v := range c.inc {
			inc[kk] = v
		}
		for _, x := range extra {
			inc.Add(x)
		}
		return r4Run(p, exec, inc, c.f.y)
	}
	rel := "system/peer/revocations/" + hexOf(k.IdentityHash())
	rv, sg := r56Revocation(k, k)
	r4Expect(t, put(rel, rv, sg, k.PeerEntity()), 200, "", "a tree:put of a valid self-signed revocation, authorized like any put")
	rvB, sgB := r56Revocation(k, k)
	rvB = mustEntity("system/peer/revocation", cbor.NewMap(cbor.Entry("peer", cbor.Bytes(k.IdentityHash())),
		cbor.Entry("revoked_at", cbor.Uint(1))))
	sgB = k.SignEntity(rvB)
	r4Expect(t, put(rel, rvB, sgB, k.PeerEntity()), 403, "permission_denied", "overwriting a bound peer revocation")
	r4Expect(t, put(rel, EmptyParams()), 403, "permission_denied", "replacing a bound peer revocation with junk")
	if e, ok := p.store.GetAt("/" + p.localPeer + "/" + rel); !ok || !bytesEqual(e.Hash, rv.Hash) {
		t.Error("the first revocation must stay bound")
	}
	r4Expect(t, put("system/peer/revocationsX/a", EmptyParams()), 200, "", "a sibling sharing the prefix is not reserved")
	// unregister cannot unbind it.
	exec := MakeExecute("r56", "/"+p.localPeer+"/system/handler", "unregister", EmptyParams(),
		withAuthor(c.f.y.IdentityHash()), withCapability(wide.Hash), withResource(ResourceTarget("system/handler/"+rel)))
	r4Expect(t, r4Run(p, exec, c.inc, c.f.y), 403, "permission_denied", "unregister at a peer revocation")
}

// The wire: authenticate after another peer carried the key's revocation, and a live
// session ended by it.
func TestRev56PeerRevocationWire(t *testing.T) {
	responder, err := NewPeer(fixedSeed(0xB0))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := responder.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dial := func(id Identity) (*ClientConnection, error) {
		cc, err := Dial("127.0.0.1", ln.Port())
		if err != nil {
			t.Fatal(err)
		}
		return cc, cc.Handshake(id)
	}
	floorGet := func(cc *ClientConnection, id Identity) (Envelope, bool) {
		return cc.Execute(id, "/"+responder.LocalPeer()+"/system/tree", "get", EmptyParams(),
			ResourceTarget("system/handler/system/tree"))
	}
	carry := func(by Identity, cc *ClientConnection, extra ...Entity) {
		exec := MakeExecute(cc.nextRequestID(), "/"+responder.LocalPeer()+"/system/tree", "get", EmptyParams(),
			withAuthor(by.IdentityHash()), withCapability(cc.capability.Hash), withResource(ResourceTarget("system/handler/system/tree")))
		ents := append([]Entity{cc.capability, cc.granterPeer, by.PeerEntity(), cc.capSignature, by.SignEntity(exec)}, extra...)
		if _, ok := cc.send(NewEnvelope(exec, ents...)); !ok {
			t.Fatal("the carrier's request got no response")
		}
	}
	k, _ := MakeIdentity(fixedSeed(0xB1))
	b, _ := MakeIdentity(fixedSeed(0xB2))

	// Positive control: K authenticates and is served.
	kc, err := dial(k)
	if err != nil {
		t.Fatalf("antecedent: K authenticates: %v", err)
	}
	if r, ok := floorGet(kc, k); !ok || ResponseStatus(r) != 200 {
		t.Fatalf("antecedent: K is served on its session")
	}
	bc, err := dial(b)
	if err != nil {
		t.Fatal(err)
	}
	rv, sg := r56Revocation(k, k)
	carry(b, bc, rv, sg, k.PeerEntity())

	// K's live session ends.
	deadline := time.Now().Add(2 * time.Second)
	served := true
	for time.Now().Before(deadline) {
		r, ok := floorGet(kc, k)
		if !ok || ResponseStatus(r) != 200 {
			served = false
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if served {
		t.Error("a key whose revocation another peer carried is still served on its live session")
	}
	// K's next authenticate → 401 peer_revoked.
	_, err = dial(k)
	he, ok := err.(*HandshakeError)
	if !ok || he.Status != 401 || he.Code != "peer_revoked" {
		t.Errorf("K's authenticate after the revocation: %v, want 401 peer_revoked", err)
	}
	// B is unaffected.
	if r, ok := floorGet(bc, b); !ok || ResponseStatus(r) != 200 {
		t.Error("the carrier must still be served")
	}

	// A deny entry without `before` refuses authenticate too.
	d, _ := MakeIdentity(fixedSeed(0xB3))
	responder.store.Bind("/"+responder.LocalPeer()+"/system/peer/deny/"+hexOf(d.IdentityHash()),
		mustEntity("system/peer/deny", cbor.NewMap(cbor.Entry("peer", cbor.Bytes(d.IdentityHash())))))
	_, err = dial(d)
	if he, ok := err.(*HandshakeError); !ok || he.Status != 401 || he.Code != "peer_revoked" {
		t.Errorf("a denied key's authenticate: %v, want 401 peer_revoked", err)
	}
}
