package peer

// K-C-15 — post-0.8.3.30 C DRAFT 10 item 3c and D DRAFT 3 item 2 (core entity-core-protocol
// @ eed0a1d, not yet folded).
//
// C DRAFT 10 item 3c: "A retention ends when the authority it serves is no longer bound
// [MUST] … the operation that ends it (unregister, a policy entry's removal), a plain
// removal of the binding, or a write that replaces it (a register at the same pattern, a
// configure at the same key …). The release follows the write that ends the binding … It
// is decided per target: a target that an authority still bound relies on stays held."
// Here the authority is the grant register binds and the entry configure binds; each
// stored link is retained against it (Store.Retain's owner).
//
// D DRAFT 3 item 2: put checks the path, then (for a write) admission, then the
// expected_hash precondition, then (for a removal) the binding test.
//
// PLANTS (each must redden the named tests, and nothing else):
//   P1 Store.Held ignores whether an owner is bound (any owner → held) → TestKC15RegisterRetentionEnds,
//                                                                         TestKC15ConfigureRetentionEnds
//   P2 Store.Retain prunes the owner it is recording               → TestKC15RegisterRetentionEnds,
//                                                                     TestKC15ConfigureRetentionEnds (held after the write)
//   P3 treeHandler.put admits after the precondition (the old order) → TestKC15PutAdmissionBeforePrecondition
//   P4 treeHandler.put admits before the path check                → TestKC15PutPathBeforeAdmission
//   P6 registerPattern answers one ambiguous_resource for 0 and >1, no pattern arm → TestKC19RegisterCardinality

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// kc15Chains: Z holds l2 (local → X → Y → Z, so l1 is the delegated link L that nothing
// else holds) and a root `direct` from the local peer whose chain does not contain l1.
func kc15Chains(t *testing.T) (s7Chain, Entity) {
	t.Helper()
	c := newS7(t)
	direct := r14Root(t, c.f.p, c.z, c.inc, s7Grant(c.f.p.localPeer))
	return c, direct
}

// kc15Held asserts every stored link of the chain, not L alone: a planted defect that
// depends on the order links are retained in (P2) is caught whatever the hash order.
//
// -K DRAFT 2 (§3.2 *A record holds its token*): c.root is a root the local key signed, so
// its issuance record binds it and it is held "for as long as it is issued here, whatever
// else releases it" — asserted held whatever the retention says. BEFORE (until
// 2026-11-19): the root's retention ended with the others.
func kc15Held(t *testing.T, c s7Chain, want bool, what string) {
	t.Helper()
	if !c.f.p.store.Held(c.root.Hash) {
		t.Errorf("%s: the recorded root %s is not held", what, hexOf(c.root.Hash)[:12])
	}
	for _, e := range []Entity{c.l1, c.l2} {
		if got := c.f.p.store.Held(e.Hash); got != want {
			t.Errorf("%s: link %s held = %v, want %v", what, hexOf(e.Hash)[:12], got, want)
		}
	}
}

func TestKC15RegisterRetentionEnds(t *testing.T) {
	// unregister ends it.
	c, _ := kc15Chains(t)
	p := c.f.p
	r4Expect(t, r14Register(p, c.z, c.l2.Hash, "h", nil, c.inc), 200, "", "register under a chain containing L")
	kc15Held(t, c, true, "after register")
	r4Expect(t, r15Unregister(p, c.z, c.l2.Hash, "app/h", c.inc), 200, "", "unregister")
	kc15Held(t, c, false, "after unregister")

	// A replacement at the same pattern whose chain does not contain L ends it.
	c, direct := kc15Chains(t)
	p = c.f.p
	r4Expect(t, r14Register(p, c.z, c.l2.Hash, "h", nil, c.inc), 200, "", "register under a chain containing L")
	r4Expect(t, r14Register(p, c.z, direct.Hash, "h", nil, c.inc), 200, "", "re-register at the same pattern under a chain without L")
	kc15Held(t, c, false, "after a replacement without L")

	// Control, per target: a replacement whose chain contains L releases nothing of it.
	c, _ = kc15Chains(t)
	p = c.f.p
	r4Expect(t, r14Register(p, c.z, c.l2.Hash, "h", nil, c.inc), 200, "", "register under a chain containing L")
	// A different requested_scope, so the replacement grant is a different entity (a new owner).
	narrower := valList(s7Grant(p.localPeer))
	r4Expect(t, r14Register(p, c.z, c.l2.Hash, "h", &narrower, c.inc), 200, "", "re-register at the same pattern under the same chain")
	kc15Held(t, c, true, "control: after a replacement with L")
}

func TestKC15ConfigureRetentionEnds(t *testing.T) {
	k, _ := MakeIdentity(fixedSeed(0xE7))
	entryPath := func(p *Peer) string { return "/" + p.localPeer + "/system/capability/policy/" + k.PeerID() }

	// The entry's removal (CAP-3, a plain tree:put removal) ends it.
	c, _ := kc15Chains(t)
	p := c.f.p
	r4Expect(t, r14Configure(p, c.z, c.l2.Hash, k.PeerID(), c.inc, nil), 200, "", "configure under a chain containing L")
	kc15Held(t, c, true, "after configure")
	p.store.Unbind(entryPath(p))
	kc15Held(t, c, false, "after the entry's removal")

	// A configure at the same key whose chain does not contain L ends it.
	c, direct := kc15Chains(t)
	p = c.f.p
	r4Expect(t, r14Configure(p, c.z, c.l2.Hash, k.PeerID(), c.inc, nil), 200, "", "configure under a chain containing L")
	r4Expect(t, r14Configure(p, c.z, direct.Hash, k.PeerID(), c.inc, nil), 200, "", "configure at the same key under a chain without L")
	kc15Held(t, c, false, "after a replacement without L")

	// Control, per target: the same key re-configured under the same chain keeps L.
	c, _ = kc15Chains(t)
	p = c.f.p
	r4Expect(t, r14Configure(p, c.z, c.l2.Hash, k.PeerID(), c.inc, nil), 200, "", "configure under a chain containing L")
	// Different grants, so the replacement entry is a different entity (a new owner).
	r4Expect(t, r14Configure(p, c.z, c.l2.Hash, k.PeerID(), c.inc, []cbor.Value{s7Grant(p.localPeer)}), 200, "", "configure at the same key under the same chain")
	kc15Held(t, c, true, "control: after a replacement with L")
}

// kc15Tampered is a write whose entity does not hash to its content_hash.
func (k kcPut) kc15Tampered(expected []byte) Entity {
	bad := cbor.NewMap(
		cbor.Entry("type", cbor.Text(k.T.Type)),
		cbor.Entry("data", k.T.Data),
		cbor.Entry("content_hash", cbor.Bytes(kcOtherHash())),
	)
	pairs := []cbor.Pair{cbor.Entry("entity", bad)}
	if expected != nil {
		pairs = append(pairs, cbor.Entry("expected_hash", cbor.Bytes(expected)))
	}
	return mustEntity("system/tree/put-request", cbor.NewMap(pairs...))
}

// D DRAFT 3 §4: a caller that may write a bound P sends a write whose entity does not hash
// to its content_hash, with a stale expected_hash → 400 hash_mismatch, not 409.
func TestKC15PutAdmissionBeforePrecondition(t *testing.T) {
	k := newKCPut(t)
	k.bind()
	r4Expect(t, s10PutParams(k.c, k.wide, k.path, k.kc15Tampered(kcOtherHash())), 400, "hash_mismatch", "tampered entity, stale expected_hash")
	if got := k.p.store.HashAt(k.path); got != hexOf(k.T.Hash) {
		t.Error("a refused write changed the binding")
	}
	// Control: a well-formed entity with the same stale expected_hash → 409.
	r4Expect(t, k.wire(k.wide, true, kcOtherHash()), 409, "hash_mismatch", "control: well-formed entity, stale expected_hash")
}

// D DRAFT 3 §4: a caller that may not write P sends a tampered write → 403, at the handler
// seam (on the wire check_permission refuses first). Control: a caller that may → 400.
func TestKC15PutPathBeforeAdmission(t *testing.T) {
	k := newKCPut(t)
	k.bind()
	pattern := "/" + k.p.localPeer + "/system/tree"
	own, ok := k.p.validateOwnGrant(pattern)
	if !ok {
		t.Fatal("precondition: the tree handler's grant does not validate")
	}
	run := func(cap Entity) outcome {
		exec := MakeExecute("kc15", pattern, "put", k.kc15Tampered(nil),
			withAuthor(k.c.f.y.IdentityHash()), withCapability(cap.Hash), withResource(ResourceTarget(k.path)))
		inc := make(Included)
		for h, e := range k.c.inc {
			inc[h] = e
		}
		inc.Add(k.c.f.y.PeerEntity())
		return treeHandler{k.p}.put(&dispatchCtx{exec: exec, conn: &conn{established: true}, included: inc,
			callerCap: cap, hasCap: true, pattern: pattern, ownGrant: own})
	}
	r4Expect(t, run(k.narrow), 403, "", "handler: unwritable caller, tampered entity")
	r4Expect(t, run(k.wide), 400, "hash_mismatch", "control: writable caller, tampered entity")
}

// §6.2: register reads its pattern from effective_targets(EXECUTE.resource, local)[0], so the
// relative, absolute and entity:// spellings of one local path install one pattern; another
// peer's namespace installs nothing. Found by go 06dc70d's C DRAFT 10 register row, the first
// to send the absolute form.
// PLANT P5: registerPattern back to a raw `system/handler/` prefix test on the target as sent.
func TestKC15RegisterPatternIsTheEffectiveTarget(t *testing.T) {
	c, _ := kc15Chains(t)
	p := c.f.p
	reg := func(target string) outcome {
		exec := MakeExecute("kc15", "/"+p.localPeer+"/system/handler", "register",
			mustEntity("system/handler/register-request", cbor.NewMap(cbor.Entry("manifest", cbor.NewMap(
				cbor.Entry("name", cbor.Text("h")),
				cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))),
			)))),
			withAuthor(c.z.IdentityHash()), withCapability(c.l2.Hash), withResource(ResourceTarget(target)))
		return r4Run(p, exec, c.inc, c.z)
	}
	for _, target := range []string{
		"system/handler/app/kc15a",
		"/" + p.localPeer + "/system/handler/app/kc15b",
		"entity://" + p.localPeer + "/system/handler/app/kc15c",
	} {
		r4Expect(t, reg(target), 200, "", "register at "+target)
	}
	for _, rel := range []string{"app/kc15a", "app/kc15b", "app/kc15c"} {
		if _, ok := p.store.GetAt("/" + p.localPeer + "/system/handler/" + rel); !ok {
			t.Errorf("no handler installed at system/handler/%s", rel)
		}
	}
	other, _ := MakeIdentity(fixedSeed(0xE8))
	if o := reg("/" + other.PeerID() + "/system/handler/app/kc15d"); o.status == 200 {
		t.Error("a target in another peer's namespace installed a handler here")
	}
}

// §6.2: "zero — an absent or empty resource, or one target the caller excluded — with 400
// path_required, and a single pattern target with 400 malformed_resource". Found by go
// b66e7eb's register_cardinality rows, run outside --profile core (2026-11-05): zero answered
// ambiguous_resource, and a pattern target installed at 200.
// PLANT P6: registerPattern back to one `len(eff) != 1 → ambiguous_resource` arm, no pattern arm.
func TestKC19RegisterCardinality(t *testing.T) {
	c, _ := kc15Chains(t)
	p := c.f.p
	send := func(op string, res cbor.Value) outcome {
		exec := MakeExecute("kc19", "/"+p.localPeer+"/system/handler", op,
			mustEntity("system/handler/register-request", cbor.NewMap(cbor.Entry("manifest", cbor.NewMap(
				cbor.Entry("name", cbor.Text("h")),
				cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))),
			)))), withAuthor(c.z.IdentityHash()), withCapability(c.l2.Hash), withResource(res))
		return r4Run(p, exec, c.inc, c.z)
	}
	excl := "system/handler/app/kc19x"
	selfExcluded := cbor.NewMap(cbor.Entry("targets", strList(excl)), cbor.Entry("exclude", strList(excl)))
	for _, op := range []string{"register", "unregister"} {
		r4Expect(t, send(op, selfExcluded), 400, "path_required", op+" targets:[P] exclude:[P]")
		r4Expect(t, send(op, ResourceTarget("system/handler/app/kc19a", "system/handler/app/kc19b")), 400, "ambiguous_resource", op+" two targets")
		r4Expect(t, send(op, ResourceTarget("system/handler/app/kc19-*")), 400, "malformed_resource", op+" a pattern target")
		// -E E7: a trailing `/` names a listing, never a binding (§3.3, §1.4).
		r4Expect(t, send(op, ResourceTarget("system/handler/app/kc19c/")), 400, "malformed_resource", op+" a trailing /")
	}
	if _, ok := p.store.GetAt("/" + p.localPeer + "/system/handler/app/kc19-*"); ok {
		t.Error("a pattern target installed a handler")
	}
}
