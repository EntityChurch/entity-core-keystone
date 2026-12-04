package peer

// Post-0.8.3.25 proposal REVISIONS 5 + 6 (entity-core-protocol dev @ 2bb6a16), built on
// the M1 rev-4 tree, as revision 11's analysis leaves them (2026-10-11). Kept:
//
//   1  S-6 / L-18 / S-8: expiry → 403 capability_expired, not yet valid → 403
//      capability_not_yet_valid, revoked → 403 capability_revoked; chain, scope and
//      expiry answer before revocation; S-8's one predicate with the declared skew S.
//   4  a marker's expires_at is the EARLIEST on the target's chain.
//   5  S-9 peer key revocation: enforced at authenticate / authorship / every link;
//      deny entries. (Retention is revision 11's one sentence: rev11_test.go.)
//   6  the multi-granter `audience`: required, system/hash, a member of signers, the
//      local peer's system/peer — now the only behaviour.
//   8  the K-of-N count is over the signatures in `included` (first use admitted).
//
// DELETED with the code (revision 11, D1/D3/D4/D6/D7): items 3 and 7 (the withdrawal
// record, the quota charged to the root grantee, the held group, pre-threshold
// withdrawals), the three retention tiers and the cache, and the grow-only reservation
// on system/peer/revocations/. Item 2 (unregister removes no signature) is
// TestS10RegisterBindsVerifiedGrantSignatureAndUnregisterKeepsIt.

import (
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

// Item 4: a marker's expires_at is the earliest on the target's chain. (Revision 11:
// every marker carries revoked_by and none carries charged_to — there is no case (b).)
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
	if by, _ := m.Bytes("revoked_by"); !bytesEqual(by, L.IdentityHash()) {
		t.Error("the marker records revoked_by = the revoking caller")
	}
	if _, ok := m.Field("charged_to"); ok {
		t.Error("no marker carries charged_to")
	}
}

// ── item 6 ──────────────────────────────────────────────────────────────────

func TestRev56MultiGranterAudience(t *testing.T) {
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

// ── item 7 ──────────────────────────────────────────────────────────────────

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

// A revocation NOT signed by the key it names is not its statement and counts for
// nothing, whatever it names (S-10). Retention itself is rev11_test.go's.
func TestRev56ForgedPeerRevocationIgnored(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	rvZ, _ := r56Revocation(c.z, c.z)
	forged := c.f.y.SignEntity(rvZ)
	r56Served(t, r56Carry(p, c.z, c.l2.Hash, c.inc, rvZ, forged), "a revocation of Z signed by Y, carried in Z's own request")
	if _, ok := p.store.GetAt(r56PeerRevPath(p, c.z)); ok {
		t.Error("a forged revocation was bound")
	}
	// The genuine one, carried in the same request, refuses Z's request.
	rvZ2, sgZ := r56Revocation(c.z, c.z)
	r4Expect(t, r56Carry(p, c.z, c.l2.Hash, c.inc, rvZ2, sgZ), 403, "peer_revoked", "a request authored by a key revoked in it")
}

// Enforcement on every link. Revision 11: a carried revocation denies the key for the
// request that carries it, so each row carries it in the request it tests.
func TestRev56PeerRevocationEnforcedOnEveryLink(t *testing.T) {
	// A granter's key revoked: the chain is revoked (capability_revoked) for its holder.
	c := newS7(t)
	p := c.f.p
	rv, sg := r56Revocation(c.f.y, c.f.y)
	r4Expect(t, r56Carry(p, c.z, c.l2.Hash, c.inc, rv, sg), 403, "capability_revoked", "a link granted by a revoked key")
	r56Served(t, r56Carry(p, c.f.x, c.root.Hash, c.inc, rv, sg), "X's own root does not name Y")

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
	r56Served(t, r56Carry(gr.p, gr.g, slack.Hash, incS, rb, sb), "2-of-3, one constituent key revoked: slack survives")
	r4Expect(t, r56Carry(gr.p, gr.g, exact.Hash, incE, rb, sb), 403, "capability_revoked", "2-of-2, one constituent key revoked")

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

// The wire: another peer carries the key's revocation — persisted, and the key's live
// session ended, only while something here depends on the key (revision 11), a live
// session with it included (the rev-11 fix-up).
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

	// No dependency: K's session has closed and nothing here names K, so B's carrying
	// K's revocation persists nothing (it denied K only inside B's request, which K did
	// not author) and K authenticates again.
	// BEFORE (until the rev-11 fix-up, 2026-10-11): this arm ran with K's session OPEN
	// and asserted it stayed served — S-9's retention sentence lacked its live-session
	// term. A live session is now a dependency (F2), so the dependency-free arm needs
	// the session gone first.
	kc.Close()
	for gone := time.Now().Add(2 * time.Second); responder.hasLiveSession(k.IdentityHash()); {
		if time.Now().After(gone) {
			t.Fatal("antecedent: K's closed session is still tracked")
		}
		time.Sleep(10 * time.Millisecond)
	}
	carry(b, bc, rv, sg, k.PeerEntity())
	if _, ok := responder.store.GetAt(peerRevocationPath(responder.LocalPeer(), k.IdentityHash())); ok {
		t.Error("a revocation nothing here depends on was persisted")
	}
	kc, err = dial(k)
	if err != nil {
		t.Fatalf("K's authenticate after an unpersisted revocation: %v, want 200", err)
	}

	// K's live session is a dependency: the same carried revocation is persisted, K's
	// session ends, and its next authenticate is 401.
	carry(b, bc, rv, sg, k.PeerEntity())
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
		t.Error("a key whose revocation is now bound is still served on its live session")
	}
	_, err = dial(k)
	he, ok := err.(*HandshakeError)
	if !ok || he.Status != 401 || he.Code != "peer_revoked" {
		t.Errorf("K's authenticate after the revocation is bound: %v, want 401 peer_revoked", err)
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
