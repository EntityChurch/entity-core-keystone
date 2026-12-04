package peer

// Post-0.8.3.25 proposal REVISION 4 — the S-7 and S-13 moves under work already built
// (rev 3: every-link is_revoked, grow-only markers, delegation_caveats fail-closed).
//
//   item 1  case (b) is CARRIED AS THE TARGET: a revoke whose `capability` equals
//           params.token is decided by the case-(b) predicate — the target's chain
//           verifies by signature and root only (no expiry, no revocation) and the
//           author granted a single-granter link at or above it — INSTEAD of normal
//           chain verification. A revoke carrying any other capability is case (a);
//           the rev-3 "fall back to case (b) after a Deny" path is gone.
//   item 2  a constituent of a multi-granter root withdraws its own signature:
//           system/capability/withdrawals/{hex(root)}/{hex(signer)}, no marker. A
//           constituent is NOT a granter of any link below the group root.
//   item 3  a multi-granter root counts only unwithdrawn verifying signatures; and
//           landed M6 (local peer in signers AND signed) — the local-signed half was
//           never checked here.
//   item 5  case-(b) markers and withdrawals count against a per-revoker quota → 429.
//   item 6  the withdrawals subtree is grow-only, through tree put AND through
//           handlers/unregister (which deleted a revocation marker — the F-1 class).
//   item 7  S-13 constraints: an undeclared constraint key makes THAT ENTRY unreadable
//           (skip, not deny); constraint_keys is carried from the manifest.
//
// BEFORE (this file against the rev-3 tree, 2026-10-07): see the report; every
// non-antecedent row below was measured red there.

import (
	"sync"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// r4Link builds a single-granter token with optional extra fields.
func r4Link(t *testing.T, rootPeer string, granter, grantee Identity, parent []byte, extra ...cbor.Pair) Entity {
	t.Helper()
	pairs := []cbor.Pair{
		cbor.Entry("granter", cbor.Bytes(granter.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(grantee.IdentityHash())),
		cbor.Entry("grants", valList(s7Grant(rootPeer))),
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

// r4Dispatch sends a signed revoke of tokenH presenting capH, through runChain on an
// established connection. inc is copied; the exec, its signature and the author's
// system/peer are added.
func r4Dispatch(p *Peer, by Identity, capH, tokenH []byte, inc Included) outcome {
	params := mustEntity("system/capability/revoke-request", cbor.NewMap(cbor.Entry("token", cbor.Bytes(tokenH))))
	uri := "/" + p.localPeer + "/system/capability"
	exec := MakeExecute("r4", uri, "revoke", params, withAuthor(by.IdentityHash()), withCapability(capH))
	return r4Run(p, exec, inc, by)
}

func r4Run(p *Peer, exec Entity, inc Included, by Identity) outcome {
	ents := []Entity{by.PeerEntity(), by.SignEntity(exec)}
	for _, e := range inc {
		ents = append(ents, e)
	}
	uri, _ := exec.Text("uri")
	return p.runChain(&conn{established: true}, NewEnvelope(exec, ents...), exec, uri)
}

func ocCode(o outcome) string { c, _ := o.result.Text("code"); return c }

func r4WithdrawalPath(p *Peer, root []byte, signer Identity) string {
	return "/" + p.localPeer + "/system/capability/withdrawals/" + hexOf(root) + "/" + hexOf(signer.IdentityHash())
}

func r4Expect(t *testing.T, o outcome, status uint64, code, why string) {
	t.Helper()
	if o.status != status || (code != "" && ocCode(o) != code) {
		t.Errorf("%s: answered %d %q, want %d %q", why, o.status, ocCode(o), status, code)
	}
}

// ── item 1 ──────────────────────────────────────────────────────────────────

func TestS7r4CaseBCarriedAsTarget(t *testing.T) {
	// Y granted l2 and revokes it presenting l2 itself: accepted, marker by Y.
	c := newS7(t)
	p := c.f.p
	r4Expect(t, r4Dispatch(p, c.f.y, c.l2.Hash, c.l2.Hash, c.inc), 200, "", "Y revokes the link it granted, carried as the target")
	if m, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, c.l2.Hash)); !ok {
		t.Error("case (b) must bind a marker")
	} else if by, _ := m.Bytes("revoked_by"); !bytesEqual(by, c.f.y.IdentityHash()) {
		t.Error("the marker must record revoked_by = the author")
	}

	// An upstream granter (X granted l1, above l2).
	c = newS7(t)
	r4Expect(t, r4Dispatch(c.f.p, c.f.x, c.l2.Hash, c.l2.Hash, c.inc), 200, "", "X granted a link above l2")

	// A HOLDER revoking its own token while presenting it (Q-31; go-the-reference
	// decides it the same way): the grantee is not a granter, so the case-(b)
	// predicate fails and the request is CASE (A) — ordinary verification plus
	// check_permission on that same token. l2 is wildcard, so it covers revoke on
	// itself: 200, a marker by Z, and no case-(b) quota charge.
	//
	// BEFORE (2026-10-07, M1 rev 4): every revoke carrying its target was decided by
	// the case-(b) predicate alone, so this row answered 403 capability_denied.
	c = newS7(t)
	r4Expect(t, r4Dispatch(c.f.p, c.z, c.l2.Hash, c.l2.Hash, c.inc), 200, "", "Z presents l2 (covers revoke) to revoke l2")
	if m, ok := c.f.p.store.GetAt(revocationMarkerPath(c.f.p.localPeer, c.l2.Hash)); !ok {
		t.Error("a case-(a) self-held revoke must bind a marker")
	} else if by, _ := m.Bytes("revoked_by"); !bytesEqual(by, c.z.IdentityHash()) {
		t.Error("the self-held marker must record revoked_by = Z")
	}
	if n := c.f.p.caseBCount[hexOf(c.z.IdentityHash())]; n != 0 || len(c.f.p.caseBCount) != 0 {
		t.Errorf("a case-(a) revoke must not be charged to the case-(b) quota (count %v)", c.f.p.caseBCount)
	}
	// Y holds l1 (wildcard) and is not a granter at or above it: case (a), 200.
	r4Expect(t, r4Dispatch(c.f.p, c.f.y, c.l1.Hash, c.l1.Hash, c.inc), 200, "", "Y presents l1 (covers revoke) to revoke l1")

	// A self-held token WITHOUT revoke scope: case (b) fails (not a granter), case (a)
	// fails (check_permission: system/tree only) — 403, nothing written.
	c = newS7(t)
	narrow, _ := MakeEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(c.f.y.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(c.z.IdentityHash())),
		cbor.Entry("parent", cbor.Bytes(c.l1.Hash)),
		cbor.Entry("grants", valList(cbor.NewMap(
			cbor.Entry("handlers", scopeCbor([]string{"system/tree"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("resources", scopeCbor([]string{"/" + c.f.p.localPeer + "/*"}, nil)),
			cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
		))),
	))
	c.inc.Add(narrow)
	c.inc.Add(c.f.y.SignEntity(narrow))
	r4Expect(t, r4Dispatch(c.f.p, c.z, narrow.Hash, narrow.Hash, c.inc), 403, "capability_denied",
		"Z presents its own tree-only token to revoke it")
	if _, ok := c.f.p.store.GetAt(revocationMarkerPath(c.f.p.localPeer, narrow.Hash)); ok {
		t.Error("a refused self-held revoke must write nothing")
	}

	// Expiry is not checked: an expired target is still revocable, expires_at copied.
	c = newS7(t)
	L := c.f.p.identity
	dead := r4Link(t, L.PeerID(), c.f.y, c.z, c.l1.Hash, cbor.Entry("expires_at", cbor.Uint(1000)))
	c.inc.Add(dead)
	c.inc.Add(c.f.y.SignEntity(dead))
	r4Expect(t, r4Dispatch(c.f.p, c.f.y, dead.Hash, dead.Hash, c.inc), 200, "", "an expired target")
	if m, ok := c.f.p.store.GetAt(revocationMarkerPath(c.f.p.localPeer, dead.Hash)); !ok {
		t.Error("expired target: no marker")
	} else if ex, _ := m.Uint("expires_at"); ex != 1000 {
		t.Errorf("expired target: marker expires_at = %d, want 1000 (copied from the target)", ex)
	}

	// Revocation is not checked: l1 already revoked, Y still revokes l2.
	c = newS7(t)
	r4Expect(t, r4Dispatch(c.f.p, c.f.x, c.l1.Hash, c.l1.Hash, c.inc), 200, "", "antecedent: X revokes l1")
	r4Expect(t, r4Dispatch(c.f.p, c.f.y, c.l2.Hash, c.l2.Hash, c.inc), 200, "", "a target whose chain is already revoked")

	// The target's chain must verify by signature: drop l2's signature.
	c = newS7(t)
	thin := make(Included)
	for k, e := range c.inc {
		if e.Type == "system/signature" {
			if tg, _ := e.Bytes("target"); bytesEqual(tg, c.l2.Hash) {
				continue
			}
		}
		thin[k] = e
	}
	r4Expect(t, r4Dispatch(c.f.p, c.f.y, c.l2.Hash, c.l2.Hash, thin), 403, "capability_denied", "l2 unsigned")

	// ... and by root: a chain rooted at a foreign granter (X self-issued).
	c = newS7(t)
	fr := r4Link(t, c.f.p.localPeer, c.f.x, c.f.y, nil)
	c.inc.Add(fr)
	c.inc.Add(c.f.x.SignEntity(fr))
	r4Expect(t, r4Dispatch(c.f.p, c.f.x, fr.Hash, fr.Hash, c.inc), 403, "capability_denied", "a chain not rooted here")

	// The rev-3 fallback is gone: Y presents its OWN capability (not the target),
	// which does not cover revoke. That is case (a), and it is refused.
	c = newS7(t)
	treeOnly, _ := MakeEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(L.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(c.f.y.IdentityHash())),
		cbor.Entry("grants", valList(cbor.NewMap(
			cbor.Entry("handlers", scopeCbor([]string{"system/tree"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("resources", scopeCbor([]string{"/" + L.PeerID() + "/*"}, nil)),
		))),
	))
	c.inc.Add(treeOnly)
	c.inc.Add(L.SignEntity(treeOnly))
	r4Expect(t, r4Dispatch(c.f.p, c.f.y, treeOnly.Hash, c.l2.Hash, c.inc), 403, "capability_denied",
		"Y presenting a non-target capability that does not cover revoke (no case-(b) fallback)")

	// Case (a) is unchanged: Y holds a capability covering revoke and revokes l1,
	// which it did not grant.
	c = newS7(t)
	wide := r4Link(t, L.PeerID(), L, c.f.y, nil)
	c.inc.Add(wide)
	c.inc.Add(L.SignEntity(wide))
	r4Expect(t, r4Dispatch(c.f.p, c.f.y, wide.Hash, c.l1.Hash, c.inc), 200, "", "case (a): a capability covering revoke")
}

// ── items 2 and 3 ───────────────────────────────────────────────────────────

type r4Group struct {
	p       *Peer
	b, c, d Identity
	g, h    Identity
}

func newR4Group(t *testing.T) r4Group {
	f := newRG(t)
	return r4Group{p: f.p, b: f.x, c: f.y, d: msIdentity(t, 0x91), g: msIdentity(t, 0x92), h: msIdentity(t, 0x93)}
}

// root: signers {local, b, c}, threshold thr, granted to g, signed by signBy.
func (gr r4Group) root(t *testing.T, thr uint64, signBy ...Identity) (Entity, Included) {
	root, inc := msBuild(t, []Identity{gr.p.identity, gr.b, gr.c}, thr, gr.g, signBy)
	inc.Add(root)
	return root, inc
}

func TestS7r4MultiGranterWithdrawal(t *testing.T) {
	gr := newR4Group(t)
	L := gr.p.identity
	root, inc := gr.root(t, 2, L, gr.b, gr.c)

	r4Expect(t, r4Dispatch(gr.p, gr.b, root.Hash, root.Hash, inc), 200, "", "constituent b withdraws from the root")
	w, ok := gr.p.store.GetAt(r4WithdrawalPath(gr.p, root.Hash, gr.b))
	if !ok {
		t.Fatal("a constituent's case-(b) revoke of the root must bind a withdrawal")
	}
	if s, _ := w.Bytes("signer"); !bytesEqual(s, gr.b.IdentityHash()) {
		t.Error("the withdrawal must record its signer")
	}
	if tk, _ := w.Bytes("token"); !bytesEqual(tk, root.Hash) {
		t.Error("the withdrawal must record its token")
	}
	if _, ok := gr.p.store.GetAt(revocationMarkerPath(gr.p.localPeer, root.Hash)); ok {
		t.Error("a withdrawal must not write a revocation marker")
	}
	// Not in signers.
	r4Expect(t, r4Dispatch(gr.p, gr.d, root.Hash, root.Hash, inc), 403, "capability_denied", "d is not a constituent")
	// The grantee is not a constituent.
	r4Expect(t, r4Dispatch(gr.p, gr.g, root.Hash, root.Hash, inc), 403, "capability_denied", "g is the root's grantee")

	// In signers but did not sign.
	root2, inc2 := gr.root(t, 2, L, gr.b)
	r4Expect(t, r4Dispatch(gr.p, gr.c, root2.Hash, root2.Hash, inc2), 403, "capability_denied", "c is a constituent with no signature")

	// A constituent is not a granter of a link below the group root.
	root3, inc3 := gr.root(t, 2, L, gr.b, gr.c)
	below := r4Link(t, L.PeerID(), gr.g, gr.h, root3.Hash)
	inc3.Add(below)
	inc3.Add(gr.g.SignEntity(below))
	inc3.Add(gr.h.PeerEntity())
	r4Expect(t, r4Dispatch(gr.p, gr.b, below.Hash, below.Hash, inc3), 403, "capability_denied", "constituent b revoking a link below the group root")
	r4Expect(t, r4Dispatch(gr.p, gr.g, below.Hash, below.Hash, inc3), 200, "", "antecedent: g granted the link below the root")
}

func TestS7r4MultiGranterCount(t *testing.T) {
	gr := newR4Group(t)
	L := gr.p.identity
	withdraw := func(root Entity, s Identity) {
		gr.p.store.BindIfAbsent(r4WithdrawalPath(gr.p, root.Hash, s), mustEntity("primitive/any", emptyMap()))
	}
	// Rev 5/6: the chain step counts every verifying signature; withdrawals are the
	// revocation step's (one live count), so a withdrawal-killed root is REVOKED
	// (capability_revoked), not a chain failure. BEFORE (rev 4): the chain step skipped
	// withdrawn signatures and the root answered capability_denied.
	verdict := func(root Entity, inc Included) Verdict {
		v := verifyCapabilityChain(gr.p.localPeer, gr.p.store, root, inc)
		if v == VerdictAllow && isRevoked(gr.p.localPeer, gr.p.store, root, inc) {
			return VerdictRevoked
		}
		return v
	}

	// Signed by 3 of threshold 2: survives one withdrawal, dies at the second.
	root, inc := gr.root(t, 2, L, gr.b, gr.c)
	if verdict(root, inc) != VerdictAllow {
		t.Fatal("antecedent: a 2-of-3 root signed by all three verifies")
	}
	withdraw(root, gr.b)
	if verdict(root, inc) != VerdictAllow {
		t.Error("one withdrawal from a root with slack must not kill it")
	}
	withdraw(root, gr.c)
	if verdict(root, inc) != VerdictRevoked {
		t.Error("a root with fewer than threshold unwithdrawn signatures must not verify")
	}

	// Signed by exactly threshold: one withdrawal kills it. (3-of-3: a 2-of-3 with the
	// same signers and grantee would be the SAME entity as `root` above.)
	exact, incE := gr.root(t, 3, L, gr.b, gr.c)
	if verdict(exact, incE) != VerdictAllow {
		t.Fatal("antecedent: a 3-of-3 root signed by all three verifies")
	}
	withdraw(exact, gr.b)
	if verdict(exact, incE) != VerdictRevoked {
		t.Error("a root signed by exactly threshold dies when one constituent withdraws")
	}

	// Landed M6: the local peer is in signers AND HAS SIGNED.
	unsignedLocal, incU := gr.root(t, 2, gr.b, gr.c)
	if verdict(unsignedLocal, incU) != VerdictAuthzDeny {
		t.Error("M6: a root the local peer is in but did not sign must not verify")
	}
}

// ── item 5 ──────────────────────────────────────────────────────────────────

// r4Fan: CASE_B_QUOTA_PER_REVOKER+extra links granted by Y under l1, each signed.
func r4Fan(t *testing.T, c s7Chain, n int) []Entity {
	t.Helper()
	L := c.f.p.identity
	out := make([]Entity, n)
	for i := 0; i < n; i++ {
		l := r4Link(t, L.PeerID(), c.f.y, c.z, c.l1.Hash, cbor.Entry("created_at", cbor.Uint(uint64(i+1))))
		c.inc.Add(l)
		c.inc.Add(c.f.y.SignEntity(l))
		out[i] = l
	}
	return out
}

func TestS7r4CaseBQuota(t *testing.T) {
	const quota = 1024 // CASE_B_QUOTA_PER_REVOKER; literal so this file compiles against the rev-3 tree
	c := newS7(t)
	p := c.f.p
	links := r4Fan(t, c, quota+1)
	// A multi-granter root Y is a constituent of, for the withdrawal arm.
	gRoot, gInc := msBuild(t, []Identity{p.identity, c.f.y, c.f.x}, 2, c.z, []Identity{p.identity, c.f.y, c.f.x})
	gInc.Add(gRoot)
	for k, e := range gInc {
		c.inc[k] = e
	}
	for i := 0; i < quota; i++ {
		if o := r4Dispatch(p, c.f.y, links[i].Hash, links[i].Hash, c.inc); o.status != 200 {
			t.Fatalf("revoke %d under the quota: %d %q", i, o.status, ocCode(o))
		}
	}
	r4Expect(t, r4Dispatch(p, c.f.y, links[quota].Hash, links[quota].Hash, c.inc), 429, "rate_limited", "past the quota")
	if _, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, links[quota].Hash)); ok {
		t.Error("a revoke past the quota must write nothing")
	}
	r4Expect(t, r4Dispatch(p, c.f.y, gRoot.Hash, gRoot.Hash, c.inc), 429, "rate_limited", "a withdrawal counts against the same quota")
	if _, ok := p.store.GetAt(r4WithdrawalPath(p, gRoot.Hash, c.f.y)); ok {
		t.Error("a withdrawal past the quota must write nothing")
	}
	// The quota is per revoker: X (upstream granter) is unaffected.
	r4Expect(t, r4Dispatch(p, c.f.x, links[quota].Hash, links[quota].Hash, c.inc), 200, "", "another revoker")
	r4Expect(t, r4Dispatch(p, c.f.x, gRoot.Hash, gRoot.Hash, c.inc), 200, "", "another revoker's withdrawal")
}

func TestS7r4CaseBQuotaConcurrent(t *testing.T) {
	const quota, extra = 1024, 76
	c := newS7(t)
	p := c.f.p
	links := r4Fan(t, c, quota+extra)
	var mu sync.Mutex
	counts := map[uint64]int{}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for _, l := range links {
		wg.Add(1)
		sem <- struct{}{}
		go func(l Entity) {
			defer wg.Done()
			defer func() { <-sem }()
			o := r4Dispatch(p, c.f.y, l.Hash, l.Hash, c.inc)
			mu.Lock()
			counts[o.status]++
			mu.Unlock()
		}(l)
	}
	wg.Wait()
	if counts[200] != quota || counts[429] != extra {
		t.Errorf("concurrent revokes: %v, want %d×200 and %d×429", counts, quota, extra)
	}
	bound := 0
	for _, l := range links {
		if _, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, l.Hash)); ok {
			bound++
		}
	}
	if bound != quota {
		t.Errorf("markers bound = %d, want exactly %d", bound, quota)
	}
}

// ── item 6 ──────────────────────────────────────────────────────────────────

func r4Put(c s7Chain, wide Entity, rel string) outcome {
	p := c.f.p
	params := mustEntity("system/tree/put-request", cbor.NewMap(cbor.Entry("entity", EmptyParams().ToCbor())))
	exec := MakeExecute("r4", "/"+p.localPeer+"/system/tree", "put", params,
		withAuthor(c.f.y.IdentityHash()), withCapability(wide.Hash), withResource(ResourceTarget(rel)))
	return r4Run(p, exec, c.inc, c.f.y)
}

func TestS7r4WithdrawalsGrowOnly(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L := p.identity
	wide := r4Link(t, L.PeerID(), L, c.f.y, nil)
	c.inc.Add(wide)
	c.inc.Add(L.SignEntity(wide))
	r4Expect(t, r4Put(c, wide, "app/ok"), 200, "", "antecedent: Y may put")
	r4Expect(t, r4Put(c, wide, "system/capability/withdrawals/aa/bb"), 403, "permission_denied", "tree put under withdrawals/")
	r4Expect(t, r4Put(c, wide, "system/capability/withdrawals"), 403, "permission_denied", "tree put AT withdrawals")
	r4Expect(t, r4Put(c, wide, "system/capability/revocations/aa"), 403, "permission_denied", "tree put under revocations/ (rev 3)")
	r4Expect(t, r4Put(c, wide, "system/capability/withdrawalsX/a"), 200, "", "a sibling sharing the prefix is not grow-only")
}

// handlers/unregister unbinds abs(pattern) with no reserved-path test: it deleted a
// revocation marker (and would a withdrawal). The reservation binds every write path.
func TestS7r4UnregisterCannotUnbindGrowOnly(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L := p.identity
	wide := r4Link(t, L.PeerID(), L, c.f.y, nil)
	c.inc.Add(wide)
	c.inc.Add(L.SignEntity(wide))
	r4Expect(t, r4Dispatch(p, c.f.x, c.l1.Hash, c.l1.Hash, c.inc), 200, "", "antecedent: X revokes l1")
	markerRel := "system/capability/revocations/" + hexOf(c.l1.Hash)
	gRoot, gInc := msBuild(t, []Identity{L, c.f.y, c.f.x}, 2, c.z, []Identity{L, c.f.y, c.f.x})
	gInc.Add(gRoot)
	for k, e := range gInc {
		c.inc[k] = e
	}
	r4Expect(t, r4Dispatch(p, c.f.x, gRoot.Hash, gRoot.Hash, c.inc), 200, "", "antecedent: X withdraws")
	wRel := "system/capability/withdrawals/" + hexOf(gRoot.Hash) + "/" + hexOf(c.f.x.IdentityHash())
	for _, rel := range []string{markerRel, wRel} {
		exec := MakeExecute("r4", "/"+p.localPeer+"/system/handler", "unregister", EmptyParams(),
			withAuthor(c.f.y.IdentityHash()), withCapability(wide.Hash), withResource(ResourceTarget("system/handler/"+rel)))
		r4Expect(t, r4Run(p, exec, c.inc, c.f.y), 403, "permission_denied", "unregister at "+rel)
		if _, ok := p.store.GetAt("/" + p.localPeer + "/" + rel); !ok {
			t.Errorf("unregister unbound the grow-only entry at %s", rel)
		}
	}
	if !isRevoked(p.localPeer, p.store, c.l2, c.inc) {
		t.Error("l2 must stay revoked")
	}
}

// ── item 7 ──────────────────────────────────────────────────────────────────

func r4ConstrainedGrant(rootPeer string, handlers []string, constraints cbor.Value) cbor.Value {
	return cbor.NewMap(
		cbor.Entry("handlers", scopeCbor(handlers, nil)),
		cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"/" + rootPeer + "/*"}, nil)),
		cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("constraints", constraints),
	)
}

func TestS13r4ConstraintsSkipNotDeny(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L := p.identity
	region := cbor.NewMap(cbor.Entry("region", cbor.Text("eu")))
	color := cbor.NewMap(cbor.Entry("color", cbor.Text("red")))

	// Register app/geo declaring `region` (L's own authority, in-process).
	man := mustEntity("system/handler/register-request", cbor.NewMap(cbor.Entry("manifest", cbor.NewMap(
		cbor.Entry("name", cbor.Text("geo")),
		cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))),
		cbor.Entry("constraint_keys", strList("region")),
	))))
	reg := MakeExecute("r4", "/"+p.localPeer+"/system/handler", "register", man,
		withResource(ResourceTarget("system/handler/app/geo")))
	if o := (handlersHandler{p}).register(&dispatchCtx{exec: reg}); o.status != 200 {
		t.Fatalf("register app/geo: %d", o.status)
	}
	he, _ := p.store.GetAt("/" + p.localPeer + "/app/geo")
	if ck, ok := he.Field("constraint_keys"); !ok || ck.Kind != cbor.KindArray || len(ck.Array) != 1 {
		t.Error("register must carry the manifest's constraint_keys onto the stored system/handler")
	}

	token := func(grants ...cbor.Value) Entity {
		tok, _ := MakeEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(L.IdentityHash())),
			cbor.Entry("grantee", cbor.Bytes(c.f.y.IdentityHash())),
			cbor.Entry("grants", valList(grants...)),
		))
		c.inc.Add(tok)
		c.inc.Add(L.SignEntity(tok))
		return tok
	}
	call := func(tok Entity, rel, op string) outcome {
		exec := MakeExecute("r4", "/"+p.localPeer+"/"+rel, op, EmptyParams(),
			withAuthor(c.f.y.IdentityHash()), withCapability(tok.Hash))
		return r4Run(p, exec, c.inc, c.f.y)
	}
	notDenied := func(o outcome, why string) {
		t.Helper()
		if o.status == 403 && ocCode(o) == "capability_denied" {
			t.Errorf("%s: 403 capability_denied, want it authorized", why)
		}
	}

	// Built-in handler (system/tree) declares none.
	r4Expect(t, call(token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, region)), "system/tree", "get"),
		403, "capability_denied", "a constraint key system/tree does not declare")
	notDenied(call(token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, region), s7Grant(L.PeerID())), "system/tree", "get"),
		"an unreadable entry is skipped and a sibling authorizes")
	notDenied(call(token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, emptyMap())), "system/tree", "get"),
		"antecedent: empty constraints")

	// A registered handler declaring `region`.
	notDenied(call(token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, region)), "app/geo", "run"),
		"a declared constraint key")
	r4Expect(t, call(token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, color)), "app/geo", "run"),
		403, "capability_denied", "a key app/geo does not declare")

	// L2: check_path_permission's target handler is the tree handler — declares none.
	constrained := token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, region))
	if checkPathPermission(p.localPeer, "get", "/"+p.localPeer+"/app/x", constrained, "/"+p.localPeer+"/system/tree") {
		t.Error("L2: an entry with a constraint the tree handler does not declare must not authorize")
	}
	both := token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, region), s7Grant(L.PeerID()))
	if !checkPathPermission(p.localPeer, "get", "/"+p.localPeer+"/app/x", both, "/"+p.localPeer+"/system/tree") {
		t.Error("L2: the readable sibling entry must still authorize")
	}
}
