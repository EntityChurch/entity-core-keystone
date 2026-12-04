package peer

// k_draft2_test.go — core post-0.8.3.33 -K DRAFT 2 (with §11.1) and -I DRAFT 1 (amended
// 2026-11-17), written FROM THE CONTRACT: -K §8's table and -I §6's, each row driven
// against an injected failure or an injected restart where the row needs one, never
// from one kernel's observed behaviour (-K §8's closing instruction).
//
// Every test here switches the fixture's signing act off (withoutFixtureRecords), so the
// only records in a store are the ones the peer's own operations wrote, or the ones the
// test writes as the off-protocol signer.
//
// PLANT (run 2026-11-19, reported in the commit's hand-back): delete the marker pin in
// verifyCapabilityChainRootedAt (`if isRevoked(...) { return VerdictRevokedInChain }`)
// → TestK2MarkedRootRecordDroppedIsRevoked goes RED (capability_denied); restored, green.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// kFix: an open-grants peer P (its handshake token covers everything) and a holder X
// that authenticated to it, holding the handshake token P minted and recorded.
type kFix struct {
	t   *testing.T
	p   *Peer
	x   Identity
	tok Entity
	inc Included
}

func newKFix(t *testing.T, seed byte) kFix {
	t.Helper()
	p, err := NewPeer(fixedSeed(seed), WithOpenGrants())
	if err != nil {
		t.Fatal(err)
	}
	x, _ := MakeIdentity(fixedSeed(seed + 1))
	_, o := establishIn(t, p, x)
	return kFix{t: t, p: p, x: x, tok: o.included[0], inc: kInc(o.included...)}
}

func kInc(es ...Entity) Included {
	inc := make(Included)
	for _, e := range es {
		inc.Add(e)
	}
	return inc
}

// get presents capH for a get of app/x: authorized is 404 not_found (nothing bound).
func (f kFix) get(capH []byte, inc Included) outcome {
	return r56Get(f.p, f.x, capH, inc)
}

func (f kFix) recordPath(h []byte) string { return issuedPath(f.p.localPeer, h) }

func (f kFix) served(o outcome, why string) {
	f.t.Helper()
	r56Served(f.t, o, why)
}

// ── K3: the record is written by the operation that signs ─────────────────────

func TestK3AuthenticateRecordsItsToken(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xA0)
		if f.p.store.HashAt(f.recordPath(f.tok.Hash)) != hexOf(f.tok.Hash) {
			t.Fatal("authenticate returned a token whose issuance record is not bound")
		}
		f.served(f.get(f.tok.Hash, f.inc), "the handshake token, recorded at mint")
	})
}

func TestK3BootstrapRecordsOwnerAndHandlerGrants(t *testing.T) {
	withoutFixtureRecords(func() {
		p, err := NewPeer(fixedSeed(0xA2), WithConformance())
		if err != nil {
			t.Fatal(err)
		}
		owner, ok := p.store.GetAt("/" + p.localPeer + "/system/capability/policy/" + hexOf(p.identity.IdentityHash()))
		if !ok || !holdsIssuanceRecord(p.localPeer, p.store, owner.Hash) {
			t.Error("the L0 owner capability (§6.9a item 4) has no issuance record")
		}
		for _, pat := range []string{"system/handler", "system/capability", "system/validate/dispatch-outbound"} {
			g, ok := p.store.GetAt(grantPathFor(p.localPeer, pat))
			if !ok || !holdsIssuanceRecord(p.localPeer, p.store, g.Hash) {
				t.Errorf("the handler grant of %s has no issuance record", pat)
			}
		}
	})
}

// ── §8 rows 3–5: drop, re-bind, the marker pin ────────────────────────────────

func TestK2DroppedRecordIsDenied(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xA4)
		f.served(f.get(f.tok.Hash, f.inc), "antecedent: recorded")
		f.p.store.Unbind(f.recordPath(f.tok.Hash))
		r4Expect(t, f.get(f.tok.Hash, f.inc), 403, "capability_denied", "the record dropped (no marker)")
		f.p.store.Bind(f.recordPath(f.tok.Hash), f.tok)
		f.served(f.get(f.tok.Hash, f.inc), "the record re-bound")
		// The record must bind THE ROOT: a record path bound to some other entity is no record.
		f.p.store.Bind(f.recordPath(f.tok.Hash), f.p.identity.PeerEntity())
		r4Expect(t, f.get(f.tok.Hash, f.inc), 403, "capability_denied", "the record path binds another entity")
	})
}

func TestK4MarkedRootRecordReboundIsRevoked(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xA6)
		r4Expect(t, r4Dispatch(f.p, f.x, f.tok.Hash, f.tok.Hash, f.inc), 200, "", "X revokes its own token")
		if f.p.store.HashAt(f.recordPath(f.tok.Hash)) != hexOf(f.tok.Hash) {
			t.Fatal("K4: revoke unbound the issuance record")
		}
		r4Expect(t, f.get(f.tok.Hash, f.inc), 403, "capability_revoked", "marked, record held")
		f.p.store.Unbind(f.recordPath(f.tok.Hash))
		f.p.store.Bind(f.recordPath(f.tok.Hash), f.tok)
		r4Expect(t, f.get(f.tok.Hash, f.inc), 403, "capability_revoked", "marked, record re-bound: a record never un-revokes")
	})
}

// The DRAFT 2 delta, and the row the plant reddens: BOTH revoked AND its record dropped.
func TestK2MarkedRootRecordDroppedIsRevoked(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xA8)
		r4Expect(t, r4Dispatch(f.p, f.x, f.tok.Hash, f.tok.Hash, f.inc), 200, "", "X revokes its own token")
		f.p.store.Unbind(f.recordPath(f.tok.Hash))
		r4Expect(t, f.get(f.tok.Hash, f.inc), 403, "capability_revoked", "marked AND record dropped")

		// Every link: the marker on a delegated CHILD, the root's record dropped. P → X
		// (root R), X → X2 (child C, signed by X), C presented by X2.
		x2, _ := MakeIdentity(fixedSeed(0xA9 + 0x10))
		grant := s7Grant(f.p.localPeer) // absolute resources: one frame on both links
		root := r56Token(t, f.p.identity, f.x, f.p.localPeer, nil, grant)
		child := r56Token(t, f.x, x2, f.p.localPeer, root.Hash, grant)
		inc := kInc(root, child, f.p.identity.SignEntity(root), f.x.SignEntity(child),
			f.p.identity.PeerEntity(), f.x.PeerEntity(), x2.PeerEntity())
		recordAt(f.p, root)
		r56Served(t, r56Get(f.p, x2, child.Hash, inc), "antecedent: the two-link chain, root recorded")
		f.p.store.Bind(revocationMarkerPath(f.p.localPeer, child.Hash), mustEntity("system/capability/revocation",
			cbor.NewMap(cbor.Entry("token", cbor.Bytes(child.Hash)), cbor.Entry("revoked_at", cbor.Uint(nowMillis())))))
		f.p.store.Unbind(issuedPath(f.p.localPeer, root.Hash))
		r4Expect(t, r56Get(f.p, x2, child.Hash, inc), 403, "capability_revoked", "marker on the child, root record dropped")
	})
}

func recordAt(p *Peer, root Entity) { p.store.Bind(issuedPath(p.localPeer, root.Hash), root) }

// ── §8: a failed record write fails the mint and delivers nothing ───────────

func faultIssued(err error) StoreFault {
	return func(op, path string) error {
		if startsWith("/", path) && indexOf(path, "/system/capability/issued/") >= 0 {
			return err
		}
		return nil
	}
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestK3AuthenticateRecordWriteFails(t *testing.T) {
	withoutFixtureRecords(func() {
		for _, r := range []struct {
			err    error
			status uint64
			code   string
		}{{ErrStorage, 500, "storage_error"}, {ErrStorageFull, 507, "storage_full"}} {
			p, _ := NewPeer(fixedSeed(0xB0), WithOpenGrants())
			x, _ := MakeIdentity(fixedSeed(0xB1))
			issued := "/" + p.localPeer + "/system/capability/issued/"
			before := len(p.store.Listing(issued))
			p.store.SetFault(faultIssued(r.err))
			c := newSessConn()
			auth := authEntity(authFields(x))
			o := authenticateOn(p, c, auth, proofIncluded(x, x.PeerID(), "initiator", c.binding, auth.Hash))
			r4Expect(t, o, r.status, r.code, "authenticate with the record write failing")
			if len(o.included) != 0 || c.established {
				t.Errorf("%s: a token was delivered (%d included) or the session established (%v)", r.code, len(o.included), c.established)
			}
			if after := len(p.store.Listing(issued)); after != before {
				t.Errorf("%s: records %d → %d across a failed mint", r.code, before, after)
			}
		}
	})
}

func TestK3RenewRecordWriteFails(t *testing.T) {
	withoutFixtureRecords(func() {
		p, _ := NewPeer(fixedSeed(0xB2), WithOpenGrants())
		x, _ := MakeIdentity(fixedSeed(0xB3))
		c, _ := establishIn(t, p, x)
		p.store.SetFault(faultIssued(ErrStorage))
		o := connectHandler{p}.handleOp("renew", &dispatchCtx{
			exec: MakeExecute("r", "system/protocol/connect", "renew", EmptyParams()), conn: c})
		r4Expect(t, o, 500, "storage_error", "renew with the record write failing")
		if len(o.included) != 0 {
			t.Error("renew delivered a token whose record was not written")
		}
	})
}

func TestK3RequestRecordsItsTokenAndFailsWithoutIt(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xB4)
		g := cbor.NewMap(
			cbor.Entry("handlers", scopeCbor([]string{"system/tree"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"get"}, nil)),
			cbor.Entry("resources", scopeCbor([]string{"app/*"}, nil)),
		)
		f.p.store.SetFault(faultIssued(ErrStorage))
		o := r14Request(f.p, f.x, f.tok.Hash, f.inc, g)
		r4Expect(t, o, 500, "storage_error", "request with the record write failing")
		if len(o.included) != 0 {
			t.Error("request delivered a token whose record was not written")
		}
		f.p.store.SetFault(nil)
		o = r14Request(f.p, f.x, f.tok.Hash, f.inc, g)
		r4Expect(t, o, 200, "", "request, store healthy")
		if len(o.included) == 0 {
			t.Fatal("request delivered no token")
		}
		t2 := o.included[0]
		if !holdsIssuanceRecord(f.p.localPeer, f.p.store, t2.Hash) {
			t.Fatal("the request token has no issuance record")
		}
		inc := kInc(o.included...)
		f.served(f.get(t2.Hash, inc), "the request token, recorded")
		f.p.store.Unbind(f.recordPath(t2.Hash))
		r4Expect(t, f.get(t2.Hash, inc), 403, "capability_denied", "the request token, record dropped")
	})
}

func TestK3DelegateChildIsNotRecorded(t *testing.T) {
	withoutFixtureRecords(func() {
		p, _ := NewPeer(fixedSeed(0xB6))
		me := p.identity
		owner, _ := p.store.GetAt("/" + p.localPeer + "/system/capability/policy/" + hexOf(me.IdentityHash()))
		ownerSig, _ := p.store.GetAt("/" + p.localPeer + "/system/signature/" + hexOf(owner.Hash))
		inc := kInc(owner, ownerSig)
		g := cbor.NewMap(
			cbor.Entry("handlers", scopeCbor([]string{"system/tree"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"get"}, nil)),
			cbor.Entry("resources", scopeCbor([]string{"app/*"}, nil)),
			cbor.Entry("peers", scopeCbor([]string{p.localPeer}, nil)),
		)
		exec := MakeExecute("d", "/"+p.localPeer+"/system/capability", "delegate",
			mustEntity("system/capability/delegate-request", cbor.NewMap(
				cbor.Entry("grants", valList(g)), cbor.Entry("parent", cbor.Bytes(owner.Hash)))),
			withAuthor(me.IdentityHash()), withCapability(owner.Hash))
		o := r4Run(p, exec, inc, me)
		r4Expect(t, o, 200, "", "delegate under the owner capability")
		if len(o.included) == 0 {
			t.Fatal("delegate delivered no token")
		}
		if holdsIssuanceRecord(p.localPeer, p.store, o.included[0].Hash) {
			t.Error("a delegated child was recorded: children are not (K3)")
		}
	})
}

// ── §8 rows 7–8: the off-protocol road ───────────────────────────────────────

func TestK3OffProtocolRootDeniedThenRecordedAccepted(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xB8)
		// The key holder signs a root outside any operation of the peer.
		root, sig := f.p.mintToken(f.x.IdentityHash(), grantsCbor(grantSpec{
			handlers: []string{"system/tree"}, operations: []string{"get"}, resources: []string{"app/*"},
		}), nil, nil)
		inc := kInc(root, sig, f.p.identity.PeerEntity())
		r4Expect(t, f.get(root.Hash, inc), 403, "capability_denied", "the off-protocol root, unrecorded")
		// An authorized writer tree:puts its record — an ordinary write.
		r4Expect(t, r11Put(f.p, f.x, f.tok.Hash, "system/capability/issued/"+hexOf(root.Hash), root, f.inc),
			200, "", "tree:put of the record by an authorized writer")
		f.served(f.get(root.Hash, inc), "the off-protocol root, recorded")

		// The multi-sig co-signature (GUIDE-MULTISIG §5: the signer's own act): P and Q
		// sign a 2-of-2 root for X. Refused here until P's record is written.
		// 0.8.3.34: the record is §5.2 step 4b, after revocation — the chain step verifies
		// the quorum root either way, and the request is refused at the record step.
		q, _ := MakeIdentity(fixedSeed(0xB9 + 0x20))
		ms := r56Root(t, []Identity{f.p.identity, q}, 2, f.x, nil)
		msInc := kInc(ms, f.p.identity.SignEntity(ms), q.SignEntity(ms),
			f.p.identity.PeerEntity(), q.PeerEntity(), f.x.PeerEntity())
		if v := verifyCapabilityChain(f.p.localPeer, f.p.store, ms, msInc); v != VerdictAllow {
			t.Errorf("the co-signed root's chain, unrecorded: verdict %d, want allow (the record is not a chain step)", v)
		}
		r4Expect(t, f.get(ms.Hash, msInc), 403, "capability_denied", "the co-signed root, unrecorded")
		recordAt(f.p, ms)
		f.served(f.get(ms.Hash, msInc), "the co-signed root, recorded")
	})
}

// ── §8 rows 1–2 and K5: a restart under the same key, the tree lost ─────────────

func TestK5RestartSameKeyDeniesEveryEarlierRoot(t *testing.T) {
	withoutFixtureRecords(func() {
		seed := fixedSeed(0xC0)
		p1, _ := NewPeer(seed, WithOpenGrants())
		x, _ := MakeIdentity(fixedSeed(0xC1))
		_, o1 := establishIn(t, p1, x)
		live := o1.included[0]
		_, o2 := establishIn(t, p1, x)
		revoked := o2.included[0]
		incR := kInc(o2.included...)
		r4Expect(t, r4Dispatch(p1, x, revoked.Hash, revoked.Hash, incR), 200, "", "revoke before the restart")

		// The restart: same key, fresh memory (this peer is memory-only).
		p2, _ := NewPeer(seed, WithOpenGrants())
		if p2.localPeer != p1.localPeer {
			t.Fatal("not the same key")
		}
		if n := len(p2.store.Listing("/" + p2.localPeer + "/system/capability/revocations/")); n != 0 {
			t.Errorf("K5: %d markers survived a memory-only restart", n)
		}
		for _, tok := range []Entity{live, revoked} {
			if holdsIssuanceRecord(p2.localPeer, p2.store, tok.Hash) {
				t.Errorf("K5: a record of a pre-restart token survived")
			}
		}
		r4Expect(t, r56Get(p2, x, live.Hash, kInc(o1.included...)), 403, "capability_denied", "an unrevoked token issued before the restart")
		r4Expect(t, r56Get(p2, x, revoked.Hash, incR), 403, "capability_denied", "a revoked token issued before the restart")
		// The holder re-establishes.
		_, o3 := establishIn(t, p2, x)
		r56Served(t, r56Get(p2, x, o3.included[0].Hash, kInc(o3.included...)), "re-authenticated after the restart")
	})
}

// ── §3.2 the record sweep (SHOULD) ───────────────────────────────────────────

func TestK3SweepDropsOnlyRecordsPastExpiryPlusS(t *testing.T) {
	withoutFixtureRecords(func() {
		p, _ := NewPeer(fixedSeed(0xC4))
		x, _ := MakeIdentity(fixedSeed(0xC5))
		now := nowMillis()
		long := now - VALIDITY_SKEW_MS - 60_000
		inSkew := now - VALIDITY_SKEW_MS/2
		expired, _ := p.mintToken(x.IdentityHash(), valList(), nil, &long)
		recent, _ := p.mintToken(x.IdentityHash(), valList(), nil, &inSkew)
		forever, _ := p.mintTokenAt(now-1, x.IdentityHash(), valList(), nil, nil)
		for _, e := range []Entity{expired, recent, forever} {
			recordAt(p, e)
		}
		before := len(p.store.Listing("/" + p.localPeer + "/system/capability/issued/"))
		if n := p.SweepIssuanceRecords(now); n != 1 {
			t.Errorf("swept %d, want 1", n)
		}
		if holdsIssuanceRecord(p.localPeer, p.store, expired.Hash) {
			t.Error("a record past expires_at + S was kept")
		}
		if !holdsIssuanceRecord(p.localPeer, p.store, recent.Hash) || !holdsIssuanceRecord(p.localPeer, p.store, forever.Hash) {
			t.Error("a record within expires_at + S, or of a root with no expires_at, was dropped")
		}
		if after := len(p.store.Listing("/" + p.localPeer + "/system/capability/issued/")); after != before-1 {
			t.Errorf("records %d → %d, want one dropped", before, after)
		}
	})
}

// ── K7: a Phase 1 consumer's halt is 207, the binding present ────────────────

func TestK7ConsumerHaltIs207BindingPresent(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xC8)
		halt := false
		f.p.store.RegisterHaltingTreeConsumer(func(TreeEvent) error {
			if halt {
				return ErrStorage
			}
			return nil
		})
		e := mustEntity("primitive/any", cbor.Text("v"))
		r4Expect(t, r11Put(f.p, f.x, f.tok.Hash, "app/k7", e, f.inc), 200, "", "a write, no halt")
		halt = true
		e2 := mustEntity("primitive/any", cbor.Text("w"))
		r4Expect(t, r11Put(f.p, f.x, f.tok.Hash, "app/k7", e2, f.inc), 207, "", "a write whose consumer halted")
		if f.p.store.HashAt("/"+f.p.localPeer+"/app/k7") != hexOf(e2.Hash) {
			t.Error("207 without the binding present")
		}
		params := mustEntity("system/tree/put-request", cbor.NewMap())
		exec := MakeExecute("k7", "/"+f.p.localPeer+"/system/tree", "put", params,
			withAuthor(f.x.IdentityHash()), withCapability(f.tok.Hash), withResource(ResourceTarget("app/k7")))
		r4Expect(t, r4Run(f.p, exec, f.inc, f.x), 207, "", "a removal whose consumer halted")
		if f.p.store.HashAt("/"+f.p.localPeer+"/app/k7") != "" {
			t.Error("the removal was reversed by the halt")
		}
	})
}

// ── -I DRAFT 1 §6: what the sender checks, and what it sends ──────────────────

func TestIDraft1SenderChecksOriginOnly(t *testing.T) {
	local, remote := twoPeers(t)
	third, _ := NewPeer(fixedSeed(0xD0), WithConformance())
	own, ok := local.store.GetAt(grantPathFor(local.localPeer, "system/validate/dispatch-outbound"))
	if !ok {
		t.Fatal("no own grant")
	}
	echo := "system/validate/echo"
	resource := ResourceTarget("system/handler/" + echo)
	covering := func(over map[string]*cbor.Value) cbor.Value {
		base := map[string]*cbor.Value{
			"handlers":   ptr(scopeCbor([]string{echo}, nil)),
			"operations": ptr(scopeCbor([]string{"echo"}, nil)),
			"peers":      nil,
		}
		for k, v := range over {
			base[k] = v
		}
		return qrGrant("*", base)
	}
	cred := func(by *Peer, grantee []byte, g cbor.Value, exp *uint64) (Entity, Included) {
		c, sig := by.mintToken(grantee, valList(g), nil, exp)
		return c, kInc(by.identity.PeerEntity(), sig)
	}
	gate := func(op string, c Entity, inc Included) bool {
		return checkOutboundSubDispatch(local.localPeer, remote.localPeer, echo, op, local.store, own, resource, c, true, inc)
	}
	me := local.identity.IdentityHash()
	past := nowMillis() - 3_600_000

	// Antecedent: the ambient arm refuses — Dimension 4 defaults to the local peer.
	if checkOutboundSubDispatch(local.localPeer, remote.localPeer, echo, "echo", local.store, own, resource, Entity{}, false, nil) {
		t.Fatal("antecedent: the ambient arm admitted a foreign target")
	}
	type row struct {
		what string
		c    Entity
		inc  Included
		op   string
		want bool
	}
	var rows []row
	add := func(what string, c Entity, inc Included, op string, want bool) {
		rows = append(rows, row{what, c, inc, op, want})
	}
	c, inc := cred(remote, me, covering(nil), nil)
	add("control: the target minted it, covering", c, inc, "echo", true)
	c, inc = cred(remote, me, covering(nil), &past)
	add("SENT: target-minted, EXPIRED", c, inc, "echo", true)
	c, inc = cred(remote, me, covering(nil), nil)
	local.store.Bind(revocationMarkerPath(local.localPeer, c.Hash), mustEntity("system/capability/revocation",
		cbor.NewMap(cbor.Entry("token", cbor.Bytes(c.Hash)), cbor.Entry("revoked_at", cbor.Uint(nowMillis())))))
	add("SENT: target-minted, a marker held at the SENDER", c, inc, "echo", true)
	c, inc = cred(remote, me, covering(map[string]*cbor.Value{
		"handlers":   ptr(scopeCbor([]string{"app/other"}, nil)),
		"operations": ptr(scopeCbor([]string{"other"}, nil)),
		"resources":  ptr(scopeCbor([]string{"app/nothing"}, nil)),
		"peers":      ptr(scopeCbor([]string{third.localPeer}, nil)),
	}), nil)
	add("SENT: target-minted, NOT covering on any of its own dimensions", c, inc, "echo", true)
	c, inc = cred(remote, me, covering(map[string]*cbor.Value{"peers": ptr(scopeCbor([]string{"garbage", "*"}, nil))}), nil)
	add("SENT: target-minted single grant, UNREADABLE peers", c, inc, "echo", true)
	c, inc = cred(remote, me, covering(map[string]*cbor.Value{"constraints": ptr(cbor.Uint(7))}), nil)
	add("SENT: target-minted single grant, UNREADABLE constraints", c, inc, "echo", true)
	// Not relaxed.
	c, inc = cred(third, me, covering(nil), nil)
	add("NOT SENT: rooted at a peer other than the target", c, inc, "echo", false)
	c, inc = cred(remote, third.identity.IdentityHash(), covering(nil), nil)
	inc.Add(third.identity.PeerEntity())
	add("NOT SENT: leaf grantee is not this peer", c, inc, "echo", false)
	c, inc = cred(remote, me, covering(nil), nil)
	add("NOT SENT: COMPOSE — the handler's own grant does not cover the operation", c, inc, "other", false)
	// A delegated credential: remote → Y (root), Y → local (child). An unreadable grant
	// on the CHILD fails attenuation, so it is not presented authority (-I §6 last row).
	y, _ := MakeIdentity(fixedSeed(0xD2))
	// Absolute resources, so the child (granter Y's frame) and the root (the target's) agree.
	rootG := covering(map[string]*cbor.Value{"resources": ptr(scopeCbor([]string{"/" + remote.localPeer + "/*"}, nil))})
	root, rootSig := remote.mintToken(y.IdentityHash(), valList(rootG), nil, nil)
	for _, cr := range []struct {
		what string
		g    cbor.Value
		want bool
	}{
		{"control: delegated, readable child", rootG, true},
		{"NOT SENT: delegated, UNREADABLE child link", covering(map[string]*cbor.Value{
			"resources":   ptr(scopeCbor([]string{"/" + remote.localPeer + "/*"}, nil)),
			"constraints": ptr(cbor.Uint(7)),
		}), false},
	} {
		child := r56Token(t, y, local.identity, remote.localPeer, root.Hash, cr.g)
		dinc := kInc(root, rootSig, child, y.SignEntity(child), remote.identity.PeerEntity(), y.PeerEntity(), local.identity.PeerEntity())
		add(cr.what, child, dinc, "echo", cr.want)
	}
	for _, r := range rows {
		if got := gate(r.op, r.c, r.inc); got != r.want {
			t.Errorf("%s: PD-2 gate = %v, want %v", r.what, got, r.want)
		}
	}
}
