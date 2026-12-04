package peer

// Post-0.8.3.25 proposal rev 4, S-10 — "a signed statement counts only when its
// signature does". The §3.5 *Signature storage* edit:
//
//   "A signature is bound at its invariant pointer only after it verifies. A slot
//    holding a signature that does not verify is reclaimed by one that does; a
//    verified binding is never displaced."
//
// The invariant pointer is keyed by SIGNER: /{signer}/system/signature/{hex(target)}.
// The check is made at the ONE choke point every bind passes through — Store.bindWhen —
// so tree:put, the carried signatures a bind takes with it (bindCarriedSignatures), and
// every handler that binds are covered by the same test. (Envelope ingestion is gone,
// 2026-10-11: carrying a thing persists nothing.) A refused bind through tree:put answers 400 signature_path_conflict (post-0.8.3.29 DRAFT 2 D-17; until 2026-10-20 403 permission_denied, the
// reservation's code, confirmed by arch).
//
// K-28 (oracle candidate go@6e786f7, signature_junk_does_not_suppress_genuine): junk
// first, then the genuine signature, then junk again — the genuine one ends up bound
// and junk never displaces it.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// s10Target is a fresh entity to sign.
func s10Target(tag string) Entity {
	return mustEntity("test/s10-target", cbor.NewMap(cbor.Entry("at", cbor.Text(tag))))
}

// s10Sig builds a system/signature over target, signed by `key` and attributed to
// `signer`; sigBytes nil means the genuine Ed25519 signature, otherwise those bytes.
func s10Sig(key Identity, signer Entity, target Entity, algorithm string, sigBytes []byte) Entity {
	if sigBytes == nil {
		g := key.SignEntity(target)
		sigBytes, _ = g.Bytes("signature")
	}
	pairs := []cbor.Pair{
		cbor.Entry("target", cbor.Bytes(target.Hash)),
		cbor.Entry("signer", cbor.Bytes(signer.Hash)),
	}
	if algorithm != "" {
		pairs = append(pairs, cbor.Entry("algorithm", cbor.Text(algorithm)))
	}
	pairs = append(pairs, cbor.Entry("signature", cbor.Bytes(sigBytes)))
	return mustEntity("system/signature", cbor.NewMap(pairs...))
}

func s10Junk(id Identity, target Entity) Entity {
	return s10Sig(id, id.PeerEntity(), target, "ed25519", make([]byte, 64))
}

func s10Slot(peerID string, target Entity) string {
	return "/" + peerID + "/system/signature/" + hexOf(target.Hash)
}

// s10PutSig is a tree:put of sig at `rel` by Y, through runChain on an established
// connection, presenting `capTok`.
func s10PutSig(c s7Chain, capTok Entity, rel string, sig Entity) outcome {
	p := c.f.p
	params := mustEntity("system/tree/put-request", cbor.NewMap(cbor.Entry("entity", sig.ToCbor())))
	exec := MakeExecute("s10", "/"+p.localPeer+"/system/tree", "put", params,
		withAuthor(c.f.y.IdentityHash()), withCapability(capTok.Hash), withResource(ResourceTarget(rel)))
	return r4Run(p, exec, c.inc, c.f.y)
}

func s10Wide(t *testing.T, c s7Chain) Entity {
	t.Helper()
	L := c.f.p.identity
	wide := r4Link(t, L.PeerID(), L, c.f.y, nil)
	c.inc.Add(wide)
	c.inc.Add(L.SignEntity(wide))
	return wide
}

// K-28 through dispatch: junk → genuine → junk at a signer's slot via tree:put.
// PLANT: drop the verify in Store.bindWhen (junk binds and then displaces).
func TestS10JunkGenuineJunkThroughTreePut(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L := p.identity
	wide := s10Wide(t, c)
	target := s10Target("k28-tree")
	rel := "system/signature/" + hexOf(target.Hash)
	slot := s10Slot(L.PeerID(), target)
	junk, genuine := s10Junk(L, target), L.SignEntity(target)

	r4Expect(t, s10PutSig(c, wide, "app/s10-ok", genuine), 200, "", "antecedent: Y may put elsewhere")
	r4Expect(t, s10PutSig(c, wide, rel, junk), 400, "signature_path_conflict", "junk first")
	if _, ok := p.store.GetAt(slot); ok {
		t.Error("junk was bound before it verified")
	}
	r4Expect(t, s10PutSig(c, wide, rel, genuine), 200, "", "genuine after junk (no suppression)")
	r4Expect(t, s10PutSig(c, wide, rel, junk), 400, "signature_path_conflict", "junk again (no displacement)")
	if e, ok := p.store.GetAt(slot); !ok || !bytesEqual(e.Hash, genuine.Hash) {
		t.Error("the genuine signature must remain bound at the signer's slot")
	}
	r4Expect(t, s10PutSig(c, wide, rel, genuine), 200, "", "re-putting the bound signature is idempotent")
}

// The oracle's shape: the CALLER puts its own signature at its own slot. Y's
// system/peer reaches the content store from the request's `included`.
// PLANT: same as above.
func TestS10CallerOwnSlotThroughTreePut(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L, Y := p.identity, c.f.y
	capAll := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(L.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(Y.IdentityHash())),
		cbor.Entry("grants", valList(cbor.NewMap(
			cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("resources", scopeCbor([]string{"/*"}, nil)),
			cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
		))),
	))
	c.inc.Add(capAll)
	c.inc.Add(L.SignEntity(capAll))
	target := s10Target("k28-own")
	slot := s10Slot(Y.PeerID(), target)
	junk, genuine := s10Junk(Y, target), Y.SignEntity(target)

	o := s10PutSig(c, capAll, slot, junk)
	if o.status == 403 && ocCode(o) == "capability_denied" {
		t.Fatalf("the fixture's capability does not reach %s — unmeasured", slot)
	}
	r4Expect(t, o, 400, "signature_path_conflict", "junk first at the caller's own slot")
	r4Expect(t, s10PutSig(c, capAll, slot, genuine), 200, "", "genuine after junk")
	r4Expect(t, s10PutSig(c, capAll, slot, junk), 400, "signature_path_conflict", "junk again")
	if e, ok := p.store.GetAt(slot); !ok || !bytesEqual(e.Hash, genuine.Hash) {
		t.Error("the caller's genuine signature must remain bound")
	}
}

// A bind's carried signatures (S-10 rev 9: an operation that binds an entity also binds
// the verified signatures its `included` carries over it) go through the same choke
// point. PLANT: bind in bindCarriedSignatures without the store's check (a raw write).
func TestS10CarriedJunkGenuineJunk(t *testing.T) {
	f := newRG(t)
	p, X := f.p, f.x
	target := s10Target("k28-carried")
	slot := s10Slot(X.PeerID(), target)
	carry := func(sig Entity) {
		inc := make(Included)
		inc.Add(X.PeerEntity())
		inc.Add(sig)
		p.bindCarriedSignatures(target, inc)
	}
	junk, genuine := s10Junk(X, target), X.SignEntity(target)
	carry(junk)
	if _, ok := p.store.GetAt(slot); ok {
		t.Error("an unverified carried signature was bound")
	}
	carry(genuine)
	carry(junk)
	if e, ok := p.store.GetAt(slot); !ok || !bytesEqual(e.Hash, genuine.Hash) {
		t.Error("the genuine signature must be bound and stay bound")
	}
}

// F-1: a signature at ANOTHER peer's slot — the path's {signer} is not the
// signature's signer — does not verify there, whoever writes it.
// PLANT: skip the peerIDOf(signer) == slot comparison.
func TestS10WrongSignerSlotRefused(t *testing.T) {
	f := newRG(t)
	p, X := f.p, f.x
	target := s10Target("f1")
	genuineByX := X.SignEntity(target)
	p.store.PutEntity(X.PeerEntity())
	if p.store.Bind(s10Slot(p.localPeer, target), genuineByX) {
		t.Error("X's signature was bound at the LOCAL peer's slot (F-1)")
	}
	if !p.store.Bind(s10Slot(X.PeerID(), target), genuineByX) {
		t.Error("antecedent: X's signature must bind at X's own slot")
	}
}

// The slot's {hex(target)} must be the signature's target; the signer must resolve;
// `algorithm`, when present, must be the signer's key_type (never an entity type).
// PLANT: drop the target/slot comparison, or the algorithm comparison.
func TestS10SlotTargetSignerAndAlgorithm(t *testing.T) {
	f := newRG(t)
	p, X := f.p, f.x
	L := p.identity
	t1, t2 := s10Target("t1"), s10Target("t2")
	if p.store.Bind(s10Slot(L.PeerID(), t2), L.SignEntity(t1)) {
		t.Error("a signature over t1 was bound at t2's slot")
	}
	if p.store.Bind(s10Slot(X.PeerID(), t1), X.SignEntity(t1)) {
		t.Error("a signature whose signer does not resolve in the content store was bound")
	}
	if p.store.Bind(s10Slot(L.PeerID(), t1), s10Sig(L, L.PeerEntity(), t1, "system/peer", nil)) {
		t.Error("a signature whose algorithm is an entity type name was bound")
	}
	if p.store.Bind(s10Slot(L.PeerID(), t1), mustEntity("primitive/any", cbor.NewMap(cbor.Entry("x", cbor.Uint(1))))) {
		t.Error("a non-signature entity was bound at a signature slot")
	}
	if !p.store.Bind(s10Slot(L.PeerID(), t1), s10Sig(L, L.PeerEntity(), t1, "", nil)) {
		t.Error("antecedent: a genuine signature with no algorithm field must bind")
	}
}

// "A verified binding is never displaced" — not even by another VERIFYING entity;
// and "a slot holding a signature that does not verify is reclaimed by one that does".
// PLANT: let a verifying signature overwrite a verified one / refuse to reclaim.
func TestS10VerifiedNeverDisplacedAndJunkReclaimed(t *testing.T) {
	f := newRG(t)
	p := f.p
	L := p.identity
	target := s10Target("displace")
	slot := s10Slot(L.PeerID(), target)
	withAlg, noAlg := L.SignEntity(target), s10Sig(L, L.PeerEntity(), target, "", nil)
	if !p.store.Bind(slot, withAlg) {
		t.Fatal("antecedent: genuine bind")
	}
	if p.store.Bind(slot, noAlg) {
		t.Error("a second verifying signature displaced the verified binding")
	}
	if e, _ := p.store.GetAt(slot); !bytesEqual(e.Hash, withAlg.Hash) {
		t.Error("the first verified binding must remain")
	}
	// A slot squatted by junk (state from before this rule — planted raw) is reclaimed.
	other := s10Target("reclaim")
	oslot := s10Slot(L.PeerID(), other)
	s10RawBind(p.store, oslot, s10Junk(L, other))
	if !p.store.Bind(oslot, L.SignEntity(other)) {
		t.Error("a genuine signature did not reclaim a slot holding junk")
	}
}

// s10RawBind writes the tree directly, BYPASSING the S-10 choke point. Test-only: it
// is how a fixture plants a state the production write paths can no longer produce.
func s10RawBind(s *Store, path string, e Entity) {
	s.PutEntity(e)
	s.mu.Lock()
	s.tree[path] = hexOf(e.Hash)
	s.mu.Unlock()
}

// §6.2/§6.13(a) unregister as post-0.8.3.25 rev 5 S-7 amends it: it unbinds the
// manifest, the interface and the grant, and REMOVES NO SIGNATURE — a signature is not
// authority (markers are) and a verified binding is never displaced (S-10). Register's
// own bind passes the S-10 check.
//
// BEFORE (until rev 5, 2026-10-08): the landed text removed the grant signature at the
// LOCAL slot (Q-33 asked arch to rule), and this test pinned that removal.
func TestS10RegisterBindsVerifiedGrantSignatureAndUnregisterKeepsIt(t *testing.T) {
	f := newRG(t)
	p := f.p
	man := mustEntity("system/handler/register-request", cbor.NewMap(cbor.Entry("manifest", cbor.NewMap(
		cbor.Entry("name", cbor.Text("s10")),
		cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))),
	))))
	res := withResource(ResourceTarget("system/handler/app/s10"))
	reg := MakeExecute("s10", "/"+p.localPeer+"/system/handler", "register", man, res)
	if o := (handlersHandler{p}).register(&dispatchCtx{exec: reg}); o.status != 200 {
		t.Fatalf("register: %d %q", o.status, ocCode(o))
	}
	g, ok := p.store.GetAt(grantPathFor(p.localPeer, "app/s10"))
	if !ok {
		t.Fatal("register bound no grant")
	}
	if _, ok := p.store.GetAt(s10Slot(p.localPeer, g)); !ok {
		t.Fatal("register's grant signature was not bound at the local slot")
	}
	if _, ok := p.validateOwnGrant("app/s10"); !ok {
		t.Error("the registered grant must validate")
	}
	for _, rel := range []string{"app/s10", "system/handler/app/s10"} {
		if _, ok := p.store.GetAt("/" + p.localPeer + "/" + rel); !ok {
			t.Fatalf("antecedent: register bound nothing at %s", rel)
		}
	}
	un := MakeExecute("s10", "/"+p.localPeer+"/system/handler", "unregister", EmptyParams(), res)
	if o := (handlersHandler{p}).unregister(&dispatchCtx{exec: un}); o.status != 200 {
		t.Fatalf("unregister: %d %q", o.status, ocCode(o))
	}
	if _, ok := p.store.GetAt(s10Slot(p.localPeer, g)); !ok {
		t.Error("rev 5: unregister removes no signature, and the grant's verified signature was removed")
	}
	if _, ok := p.store.GetAt(grantPathFor(p.localPeer, "app/s10")); ok {
		t.Error("unregister must still unbind the grant")
	}
	// Revision 12 S-7 (C2): it unbinds the manifest and the interface too.
	for _, rel := range []string{"app/s10", "system/handler/app/s10"} {
		if _, ok := p.store.GetAt("/" + p.localPeer + "/" + rel); ok {
			t.Errorf("unregister must unbind %s", rel)
		}
	}
}
