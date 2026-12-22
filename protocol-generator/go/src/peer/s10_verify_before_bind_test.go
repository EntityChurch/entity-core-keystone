package peer

// What is left of post-0.8.3.25 rev 4's S-10 file: its fixtures (shared by c_test.go,
// grant_dispatch_test.go and post29_test.go) and the register/unregister grant-signature
// test.
//
// RETIRED 2026-10-25 by proposal C DRAFT 2 (post-0.8.3.30, "a signature means what its
// math says, and the invariant pointer is where you look"): the S-10 write rule at a
// signature pointer — verify-before-bind at Store.bindWhen, junk reclaimed, "a verified
// binding is never displaced", the F-1 wrong-signer slot, the slot's target/signer/
// algorithm comparison — and the carried-signature auto-binding (bindCarriedSignatures).
// Six tests went with them: TestS10JunkGenuineJunkThroughTreePut,
// TestS10CallerOwnSlotThroughTreePut, TestS10CarriedJunkGenuineJunk,
// TestS10WrongSignerSlotRefused, TestS10SlotTargetSignerAndAlgorithm,
// TestS10VerifiedNeverDisplacedAndJunkReclaimed. Their replacements, asserting the
// opposite where C rules it, are in c_test.go.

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

// s10RawBind writes the tree directly, bypassing Store.Bind (and its tree events).
// Test-only. (Until 2026-10-25 it bypassed the S-10 choke point, which is withdrawn —
// Store.Bind now writes the same state.)
func s10RawBind(s *Store, path string, e Entity) {
	s.PutEntity(e)
	s.mu.Lock()
	s.tree[path] = hexOf(e.Hash)
	s.mu.Unlock()
}

// §6.2/§6.13(a) unregister as post-0.8.3.25 rev 5 S-7 amends it: it unbinds the
// manifest, the interface and the grant, and "removes no signature" (proposal C DRAFT 2
// §2 item 5 drops the old justification, "a verified binding is never displaced").
// Register stores its grant's signature at the local pointer, where §6.8's read recipe
// finds it.
//
// BEFORE (until rev 5, 2026-10-08): the landed text removed the grant signature at the
// LOCAL slot (Q-33 asked arch to rule), and this test pinned that removal.
func TestS10RegisterBindsVerifiedGrantSignatureAndUnregisterKeepsIt(t *testing.T) {
	f := newRG(t)
	p := f.p
	// REWRITTEN 2026-12-07 (K-07f-1 K9): entity-native (an expression_path), so the peer's
	// own register writes the grant this row is about; a compiled no-scope one gets none.
	man := mustEntity("system/handler/register-request", cbor.NewMap(cbor.Entry("manifest", cbor.NewMap(
		cbor.Entry("name", cbor.Text("s10")),
		cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))),
		cbor.Entry("expression_path", cbor.Text("app/s10-expr")),
	))))
	res := withResource(ResourceTarget("system/handler/app/s10"))
	// F17: the peer's own register is peerActHandlers, never a null capability.
	if o := p.peerActHandlers("register", "system/handler/app/s10", man); o.status != 200 {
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
