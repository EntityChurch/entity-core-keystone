package peer

// Proposal C (post-0.8.3.30, PROPOSAL-POST-0.8.3.30-C-A-SIGNATURE-MEANS-WHAT-ITS-
// MATH-SAYS-AND-THE-INVARIANT-POINTER-IS-WHERE-YOU-LOOK, entity-core-protocol), built to
// DRAFT 2 then brought to DRAFT 5 (read 2026-10-25). The rows of its §6 that are
// observable in-process, plus the read recipe (§2 item 2) at every reader of a pointer this
// peer has:
//
//   §6 No write rule          → TestCNoWriteRuleAtAPointer
//   §6 Carrying persists nothing → TestCCarryingPersistsNothing (+ the chain-persist
//                                  ingestion: TestCStoredAuthorityKeepsOnlyExpectedSigners)
//   §6 `algorithm` is ignored / item 7a removed → TestCAlgorithmIgnored
//   §6 Strictness             → TestCStrictVerificationRefusesSPlusL
//   §6 Strictness, the exact set → TestCStrictVectors (c5_test.go)
//   §2 item 2 (fields locate, math judges), §6 not found is not unsigned, §6.8/§6.9a
//                             → TestCReadRecipeFieldsLocateMathJudges
//   §6 keep rows (item 3c)    → TestCKeep* (c5_test.go)
//
// Retired with DRAFT 2: TestPost29D17SignaturePathConflict and six S-10 tests
// (s10_verify_before_bind_test.go's header names them). Rewritten for DRAFT 3+:
// TestCReadRecipeNotFoundHere (a relabel at a pointer was "not found"; it is now the
// signer's signature) → TestCReadRecipeFieldsLocateMathJudges.

import (
	"math/big"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// cCapAll is a root L → Y covering every handler, operation and path (`/*`).
func cCapAll(c s7Chain) Entity {
	L, Y := c.f.p.identity, c.f.y
	return mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(L.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(Y.IdentityHash())),
		cbor.Entry("grants", valList(cbor.NewMap(
			cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("resources", scopeCbor([]string{"/*"}, nil)),
			cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
		))),
	))
}

// cRelabel is L's genuine signature bytes over target with `signer` rewritten to
// another identity's hash — F173's relabel.
func cRelabel(L Identity, other Entity, target Entity) Entity {
	return s10Sig(L, other, target, "ed25519", nil)
}

// cPlusL returns sig with its S half replaced by S + L (RFC 8032's group order) — the
// F175 malleation anyone can compute from public bytes.
func cPlusL(t *testing.T, sig Entity) Entity {
	t.Helper()
	raw, _ := sig.Bytes("signature")
	L := new(big.Int).Lsh(big.NewInt(1), 252)
	L.Add(L, mustBig("27742317777372353535851937790883648493"))
	le := func(b []byte) []byte { // little-endian <-> big-endian
		out := make([]byte, len(b))
		for i := range b {
			out[len(b)-1-i] = b[i]
		}
		return out
	}
	S := new(big.Int).SetBytes(le(raw[32:]))
	S.Add(S, L)
	sb := S.Bytes()
	if len(sb) > 32 {
		t.Fatal("fixture: S + L does not fit 32 bytes")
	}
	padded := make([]byte, 32)
	copy(padded[32-len(sb):], sb)
	mal := append(append([]byte{}, raw[:32]...), le(padded)...)
	target, _ := sig.Bytes("target")
	signer, _ := sig.Bytes("signer")
	return mustEntity("system/signature", cbor.NewMap(
		cbor.Entry("target", cbor.Bytes(target)),
		cbor.Entry("signer", cbor.Bytes(signer)),
		cbor.Entry("signature", cbor.Bytes(mal)),
	))
}

func mustBig(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic(s)
	}
	return v
}

// §6 "No write rule. A tree:put of any entity at /{p}/system/signature/{hex(t)} by a
// caller whose capability covers that path → 200. Control: a caller whose capability
// does not → 403." Each put is followed by reading back exactly what it wrote: nothing is
// permanent at a pointer, so the last write is what is there.
// PLANT: restore the S-10 verify-before-bind in Store.bindWhen (the refusals come back).
func TestCNoWriteRuleAtAPointer(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L, Y, Z := p.identity, c.f.y, c.z
	capAll := cCapAll(c)
	c.inc.Add(capAll)
	c.inc.Add(L.SignEntity(capAll))
	t1, t2 := s10Target("c-t"), s10Target("c-t-prime")
	localPtr, ownPtr := s10Slot(L.PeerID(), t1), s10Slot(Y.PeerID(), t1)
	genuine := L.SignEntity(t1)
	variant := s10Sig(L, L.PeerEntity(), t1, "ed25519", nil) // verifies, another content hash (a leftover `algorithm`)
	if bytesEqual(variant.Hash, genuine.Hash) {
		t.Fatal("fixture: the variant must have another content hash")
	}
	rows := []struct {
		why  string
		path string
		e    Entity
	}{
		{"a stranger's genuine signature at the local pointer", localPtr, Z.SignEntity(t1)},
		{"a signature over t′ at t's pointer", localPtr, L.SignEntity(t2)},
		{"a non-signature at a pointer", localPtr, t1},
		{"a signature that does not verify", localPtr, s10Junk(L, t1)},
		{"a relabel of L's signature (signer rewritten)", localPtr, cRelabel(L, Z.PeerEntity(), t1)},
		{"the local peer's own signature", localPtr, genuine},
		{"a different verifying signature over a verified one", localPtr, variant},
		{"junk over it again (nothing is permanent)", localPtr, s10Junk(L, t1)},
		{"junk at the caller's own pointer", ownPtr, s10Junk(Y, t1)},
	}
	for _, r := range rows {
		o := s10PutSig(c, capAll, r.path, r.e)
		r4Expect(t, o, 200, "", r.why)
		if got, ok := p.store.GetAt(r.path); !ok || !bytesEqual(got.Hash, r.e.Hash) {
			t.Errorf("%s: the pointer does not hold what was written", r.why)
		}
	}
	// Control: a capability that does not cover the pointer.
	narrow := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(L.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(Y.IdentityHash())),
		cbor.Entry("grants", treeGrant([]string{"put"}, "/"+L.PeerID()+"/app/*")),
	))
	c.inc.Add(narrow)
	c.inc.Add(L.SignEntity(narrow))
	r4Expect(t, s10PutSig(c, narrow, "app/c-narrow", t1), 200, "", "control's antecedent: the narrow capability writes where it covers")
	before := p.store.HashAt(localPtr)
	if o := s10PutSig(c, narrow, localPtr, genuine); o.status != 403 {
		t.Errorf("a put at a pointer the capability does not cover: answered %d %q, want 403", o.status, ocCode(o))
	}
	if p.store.HashAt(localPtr) != before {
		t.Error("a refused put changed the pointer")
	}
}

// §6 "Carrying persists nothing. A tree:put carrying N verifying signatures over the put
// entity, each by a fresh key, → 200, and afterwards no signature and no identity from
// `included` is stored. Control: the same put with the signature written by the caller at
// its pointer, under a capability covering that path, stores it."
// PLANT: re-insert bindCarriedSignatures after tree:put's bind.
func TestCCarryingPersistsNothing(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L, Y := p.identity, c.f.y
	capAll := cCapAll(c)
	c.inc.Add(capAll)
	c.inc.Add(L.SignEntity(capAll))
	target := s10Target("c-carried")
	const n = 6
	var fresh []Identity
	var sigs []Entity
	for i := 0; i < n; i++ {
		id, err := MakeIdentity(fixedSeed(byte(0xC0 + i)))
		if err != nil {
			t.Fatal(err)
		}
		fresh = append(fresh, id)
		s := id.SignEntity(target)
		sigs = append(sigs, s)
		c.inc.Add(id.PeerEntity())
		c.inc.Add(s)
	}
	// Y's own signature over the target is carried too: carrying it persists nothing either.
	ySig := Y.SignEntity(target)
	c.inc.Add(ySig)
	r4Expect(t, s10PutSig(c, capAll, "app/c-carried", target), 200, "", "a put carrying N fresh-key signatures over its entity")
	if _, ok := p.store.GetAt("/" + L.PeerID() + "/app/c-carried"); !ok {
		t.Fatal("antecedent: the put entity is bound")
	}
	for i, id := range fresh {
		if _, ok := p.store.GetAt(s10Slot(id.PeerID(), target)); ok {
			t.Errorf("fresh key %d: its carried signature was bound at its pointer", i)
		}
		if _, ok := p.store.GetByHash(sigs[i].Hash); ok {
			t.Errorf("fresh key %d: its carried signature reached the content store", i)
		}
		if _, ok := p.store.GetByHash(id.PeerEntity().Hash); ok {
			t.Errorf("fresh key %d: its carried identity reached the content store", i)
		}
	}
	if _, ok := p.store.GetAt(s10Slot(Y.PeerID(), target)); ok {
		t.Error("the caller's carried signature was bound at its pointer")
	}
	if _, ok := p.store.GetByHash(Y.PeerEntity().Hash); ok {
		t.Error("the caller's carried identity reached the content store")
	}
	// Control: the caller writes its signature at its pointer itself.
	ptr := s10Slot(Y.PeerID(), target)
	r4Expect(t, s10PutSig(c, capAll, ptr, ySig), 200, "", "control: the caller's own signature written at its pointer")
	if e, ok := p.store.GetAt(ptr); !ok || !bytesEqual(e.Hash, ySig.Hash) {
		t.Error("control: the signature written at the pointer is not stored")
	}
}

// §6.5's remaining bullet — "a handler that stores authority for later persists what
// verifying it needs" — at chainPersistPlan (register / configure / revoke). The store
// checks nothing at a pointer now, so the ingestion checks target, signer and math, and
// keeps one signature per signer the link names: N verifying signatures by fresh keys
// over every link add nothing to what is persisted.
// PLANT: chainPersistPlan ranges over every verifying signature in `included` again.
func TestCStoredAuthorityKeepsOnlyExpectedSigners(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	plan, ok := p.chainPersistPlan(&dispatchCtx{hasCap: true, callerCap: c.l2, included: c.inc})
	if !ok || len(plan.sigs) != 3 {
		t.Fatalf("antecedent: a 3-link chain persists %d signatures (ok=%v), want 3", len(plan.sigs), ok)
	}
	want := map[string]bool{}
	for _, s := range plan.sigs {
		want[hexOf(s.identity.Hash)+"="+hexOf(s.sig.Hash)] = true
	}
	inc := p29Copy(c.inc)
	var strangers []Identity
	for i := 0; i < 4; i++ {
		id, _ := MakeIdentity(fixedSeed(byte(0xD0 + i)))
		strangers = append(strangers, id)
		inc.Add(id.PeerEntity())
		for _, link := range []Entity{c.root, c.l1, c.l2} {
			inc.Add(id.SignEntity(link))
		}
	}
	// A relabel of the root granter's signature (signer → a stranger) is not the
	// granter's either.
	inc.Add(cRelabel(p.identity, strangers[0].PeerEntity(), c.root))
	plan2, ok := p.chainPersistPlan(&dispatchCtx{hasCap: true, callerCap: c.l2, included: inc})
	if !ok || len(plan2.sigs) != 3 {
		t.Fatalf("with stranger signatures carried: %d signatures persisted, want 3", len(plan2.sigs))
	}
	for _, s := range plan2.sigs {
		if !want[hexOf(s.identity.Hash)+"="+hexOf(s.sig.Hash)] {
			t.Errorf("persisted a signature the chain's signers did not make: signer %s", hexOf(s.identity.Hash))
		}
	}
	// Item 20 (DRAFT 7): keep stores only the identity of a signature it keeps, so a
	// carried stranger identity is never stored once the plan is applied.
	owner := s10Target("c-stored-authority-owner") // C DRAFT 10 item 3c: retained while bound
	plan2.retain(p, owner)
	p.store.Bind("/"+p.localPeer+"/test/c-owner", owner)
	plan2.keepSigs(p)
	for _, id := range strangers {
		if _, ok := p.store.GetByHash(id.PeerEntity().Hash); ok {
			t.Error("persisted a stranger's identity")
		}
	}
	// The links are retained (C DRAFT 6/7's declared retention), so each is held.
	for _, link := range plan2.links {
		if !p.store.Held(link.Hash) {
			t.Errorf("a stored chain link is not held: %s", hexOf(link.Hash))
		}
	}
}

// §2 item 7a (DRAFT 5): "the `algorithm` field is removed … A received system/signature
// that still carries the member is decoded under the core's MUST-ignore rule for unknown
// members; nothing reads it." §6: "A request whose capability's signature is carried with
// an `algorithm` member (any value) → verified the same as without it." This peer never
// emits it (SignEntity) and its type registry no longer defines it.
// PLANT: any check of `algorithm` in VerifySignature (value != key_type → false); or
// SignEntity emitting it again.
func TestCAlgorithmIgnored(t *testing.T) {
	L0, _ := MakeIdentity(fixedSeed(0x5A))
	if _, has := L0.SignEntity(s10Target("c-alg-emit")).Field("algorithm"); has {
		t.Error("SignEntity emits `algorithm`")
	}
	for _, td := range coreTypeDefs() {
		if td.name == "system/signature" {
			if fs, ok := td.entity().Field("fields"); ok {
				if _, has := MapField(fs, "algorithm"); has {
					t.Error("the system/signature type still defines `algorithm`")
				}
			}
		}
	}
	for _, alg := range []string{"ed25519", "ed448", "system/peer", ""} {
		name := alg
		if name == "" {
			name = "absent"
		}
		t.Run(name, func(t *testing.T) {
			c := newS7(t)
			p := c.f.p
			L := p.identity
			tgt := s10Target("c-alg")
			sig := s10Sig(L, L.PeerEntity(), tgt, alg, nil)
			if _, has := sig.Field("algorithm"); has != (alg != "") {
				t.Fatal("fixture: algorithm presence")
			}
			if !VerifySignature(sig, L.PeerEntity()) {
				t.Error("VerifySignature refused it")
			}
			inc := make(Included)
			inc.Add(sig)
			if _, ok := signatureVerifies(tgt.Hash, L.IdentityHash(), L.PeerEntity(), inc); !ok {
				t.Error("signature_verifies refused it")
			}
			p.store.Bind(s10Slot(L.PeerID(), tgt), sig)
			if _, ok := signatureAtPointer(p.store, L.PeerEntity(), tgt.Hash); !ok {
				t.Error("the read recipe did not find it at the pointer")
			}
			// A request whose capability's signature is carried with this algorithm.
			capAll := cCapAll(c)
			c.inc.Add(capAll)
			c.inc.Add(s10Sig(L, L.PeerEntity(), capAll, alg, nil))
			r4Expect(t, s10PutSig(c, capAll, "app/c-alg", tgt), 200, "", "a request whose capability signature carries algorithm="+name)
			// The request's own signature with this algorithm.
			Y := c.f.y
			exec := MakeExecute("c-alg", "/"+p.localPeer+"/system/tree", "get", EmptyParams(),
				withAuthor(Y.IdentityHash()), withCapability(capAll.Hash))
			env := Envelope{Root: exec, Included: p29Copy(c.inc, Y.PeerEntity(), s10Sig(Y, Y.PeerEntity(), exec, alg, nil))}
			if v := verifyRequest(p.localPeer, p.store, env); v == VerdictAuthnFail {
				t.Error("verify_request refused the request's own signature")
			}
			// A signed response.
			peerID, _ := MakeIdentity(fixedSeed(0x97))
			tio := &transportIO{c: &conn{remotePeer: peerID.PeerEntity()}}
			root := MakeResponse("r", 200, EmptyParams())
			if !tio.signedBySessionPeer(NewEnvelope(root, s10Sig(peerID, peerID.PeerEntity(), root, alg, nil))) {
				t.Error("a signed response was discarded")
			}
		})
	}
}

// §2 item 7 / §6 "Strictness. A request signed with S + L → 401. Control: the same
// request with S → admitted." crypto/ed25519 (Go 1.25.12) refuses S ≥ L by decoding S
// with edwards25519.Scalar.SetCanonicalBytes — this pins it.
// PLANT: reduce S mod L before verifying (a lenient verifier).
func TestCStrictVerificationRefusesSPlusL(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L, Y := p.identity, c.f.y
	tgt := s10Target("c-strict")
	honest := L.SignEntity(tgt)
	mal := cPlusL(t, honest)
	if !VerifySignature(honest, L.PeerEntity()) {
		t.Fatal("control: S verifies")
	}
	if VerifySignature(mal, L.PeerEntity()) {
		t.Error("S + L verified (a lenient verifier)")
	}
	// The wire: a request signed with S + L.
	capAll := cCapAll(c)
	c.inc.Add(capAll)
	c.inc.Add(L.SignEntity(capAll))
	params := mustEntity("system/tree/put-request", cbor.NewMap(cbor.Entry("entity", tgt.ToCbor())))
	exec := MakeExecute("c-strict", "/"+p.localPeer+"/system/tree", "put", params,
		withAuthor(Y.IdentityHash()), withCapability(capAll.Hash), withResource(ResourceTarget("app/c-strict")))
	run := func(sig Entity) outcome {
		ents := []Entity{Y.PeerEntity(), sig}
		for _, e := range c.inc {
			ents = append(ents, e)
		}
		uri, _ := exec.Text("uri")
		return p.runChain(&conn{established: true}, NewEnvelope(exec, ents...), exec, uri)
	}
	r4Expect(t, run(cPlusL(t, Y.SignEntity(exec))), 401, "", "a request signed with S + L")
	r4Expect(t, run(Y.SignEntity(exec)), 200, "", "control: the same request with S")
	// The capability's signature with S + L (and nothing else over it) is refused too.
	c2 := newS7(t)
	cap2 := cCapAll(c2)
	c2.inc.Add(cap2)
	c2.inc.Add(cPlusL(t, c2.f.p.identity.SignEntity(cap2)))
	if o := s10PutSig(c2, cap2, "app/c-strict", tgt); o.status == 200 {
		t.Error("a capability whose only signature is S + L was honoured")
	}
}

// §2 item 2 (DRAFT 5), the read recipe: "verify its `signature` bytes over H under B's
// key, dispatched from B's key_type. The fields locate; the math judges. At a pointer no
// field of the entity is compared … If the path is empty, or the bytes do not verify, B's
// signature was not found there. That is not a finding that B did not sign." Every reader
// of a pointer in this peer goes through signatureAtPointer: §6.8's own-grant check
// (validateOwnGrantCode, §2 item 5a: a replaced signature fails closed) and the §6.9a seed
// entry (seedEntryGrants). §3: "F173 … The relabel's bytes verify over H under B's key, so
// it IS B's signature over H" — at the recipe, at §6.8 and at §6.9a alike. §6 "Not found is
// not unsigned": junk at the pointer does not stop an operation that carries the genuine
// signature.
// PLANT: restore signatureAtPointer's signer comparison (the relabel rows go red), or verify
// over the entity's own `target` instead of the asked hash (the relabelled-target row).
// BEFORE (DRAFT 2, TestCReadRecipeNotFoundHere): a relabel at the pointer was NOT found.
func TestCReadRecipeFieldsLocateMathJudges(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L, X := p.identity, c.f.x
	tgt, other := s10Target("c-read"), s10Target("c-read-other")
	ptr := s10Slot(L.PeerID(), tgt)
	recipe := func() bool { _, ok := signatureAtPointer(p.store, L.PeerEntity(), tgt.Hash); return ok }
	if recipe() {
		t.Error("an empty pointer was found")
	}
	// relabelTarget is L's genuine bytes over tgt with `target` rewritten to another hash.
	sb, _ := L.SignEntity(tgt).Bytes("signature")
	relabelTarget := mustEntity("system/signature", cbor.NewMap(
		cbor.Entry("target", cbor.Bytes(other.Hash)),
		cbor.Entry("signer", cbor.Bytes(L.IdentityHash())),
		cbor.Entry("signature", cbor.Bytes(sb)),
	))
	for _, r := range []struct {
		why   string
		e     Entity
		found bool
	}{
		{"not a signature", tgt, false},
		{"L's signature over another target", L.SignEntity(other), false},
		{"X's own genuine signature at L's pointer", X.SignEntity(tgt), false},
		{"bytes that do not verify", s10Junk(L, tgt), false},
		{"S + L", cPlusL(t, L.SignEntity(tgt)), false},
		{"a relabel (L's bytes, signer rewritten to X)", cRelabel(L, X.PeerEntity(), tgt), true},
		{"a relabel (L's bytes, target rewritten)", relabelTarget, true},
		{"a leftover algorithm member", s10Sig(L, L.PeerEntity(), tgt, "ed448", nil), true},
		{"L's genuine signature", L.SignEntity(tgt), true},
	} {
		p.store.Bind(ptr, r.e)
		if recipe() != r.found {
			t.Errorf("read recipe: %s: found=%v, want %v", r.why, !r.found, r.found)
		}
	}

	// §6.8: the peer's own grant signature at its pointer. (The subject is
	// system/capability: since 2026-12-07 system/tree, whose grant scope is empty and
	// which declares max_scope alone, receives no grant — §6.2 0.8.3.27.)
	const own = "system/capability"
	g, ok := p.store.GetAt(grantPathFor(p.localPeer, own))
	if !ok {
		t.Fatal("antecedent: system/capability has a grant")
	}
	gptr := s10Slot(L.PeerID(), g)
	genuineG, _ := p.store.GetAt(gptr)
	if _, code := p.validateOwnGrantCode(own); code != "" {
		t.Fatalf("antecedent: the bootstrap grant validates (%q)", code)
	}
	for _, r := range []struct {
		why  string
		e    Entity
		want string
	}{
		{"X's genuine signature over the grant", X.SignEntity(g), "permission_denied"},
		{"L's signature over another entity", L.SignEntity(other), "permission_denied"},
		{"junk", s10Junk(L, g), "permission_denied"},
		{"a relabel (L's bytes, signer rewritten)", cRelabel(L, X.PeerEntity(), g), ""},
	} {
		p.store.Bind(gptr, r.e)
		if _, code := p.validateOwnGrantCode(own); code != r.want {
			t.Errorf("§6.8 own grant with %s at its pointer: %q, want %q", r.why, code, r.want)
		}
	}
	p.store.Bind(gptr, genuineG)
	if _, code := p.validateOwnGrantCode(own); code != "" {
		t.Errorf("§6.8 own grant, genuine signature restored: %q, want valid", code)
	}

	// §6.9a: the self-owner seed token (token-shaped policy entry), its pointer replaced.
	owner, ok := p.store.GetAt("/" + p.localPeer + "/system/capability/policy/" + hexOf(L.IdentityHash()))
	if !ok || owner.Type != "system/capability/token" {
		t.Fatal("antecedent: the self-owner seed token")
	}
	optr := s10Slot(L.PeerID(), owner)
	genuineO, _ := p.store.GetAt(optr)
	if _, ok := p.seedEntryGrants(owner); !ok {
		t.Fatal("antecedent: the seed token grants")
	}
	for _, r := range []struct {
		why    string
		e      Entity
		grants bool
	}{
		{"X's genuine signature over the token", X.SignEntity(owner), false},
		{"L's signature over another entity", L.SignEntity(other), false},
		{"a relabel (L's bytes, signer rewritten)", cRelabel(L, X.PeerEntity(), owner), true},
	} {
		p.store.Bind(optr, r.e)
		if _, ok := p.seedEntryGrants(owner); ok != r.grants {
			t.Errorf("§6.9a seed token with %s at its pointer: grants=%v, want %v", r.why, ok, r.grants)
		}
	}
	p.store.Bind(optr, genuineO)
	if _, ok := p.seedEntryGrants(owner); !ok {
		t.Error("§6.9a seed token, genuine signature restored: grants nothing")
	}

	// §6 "Not found is not unsigned": junk at L's pointer over capAll; a request carrying
	// the genuine signature is admitted. Control: junk alone (nothing carried) → refused.
	capAll := cCapAll(c)
	p.store.Bind(s10Slot(L.PeerID(), capAll), s10Junk(L, capAll))
	c.inc.Add(capAll)
	genuineCap := L.SignEntity(capAll)
	c.inc.Add(genuineCap)
	r4Expect(t, s10PutSig(c, capAll, "app/c-junk", tgt), 200, "", "junk at the pointer, genuine carried")
	delete(c.inc, hexOf(genuineCap.Hash))
	if o := s10PutSig(c, capAll, "app/c-junk", tgt); o.status == 200 {
		t.Error("control: junk at the pointer and nothing carried was honoured")
	}
}
