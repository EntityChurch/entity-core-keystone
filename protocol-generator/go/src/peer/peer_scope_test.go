package peer

// R-g of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — resolve_peer_scope (§5.2, 0.8.2.29;
// CONFORMANCE-MATRIX fn ¹⁴(a)): §1.5 FORM canonicalization of the `peers`
// dimension before the literal match, fail-closed asymmetric. The 778-check set
// gates none of it; these tests are the gate. Each names its PLANT.

import (
	"crypto/sha256"
	"testing"

	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

type rgFixture struct {
	p    *Peer
	x, y Identity
}

func newRG(t *testing.T) rgFixture {
	t.Helper()
	p, err := NewPeer(fixedSeed(0x80))
	if err != nil {
		t.Fatal(err)
	}
	x, _ := MakeIdentity(fixedSeed(0x81))
	y, _ := MakeIdentity(fixedSeed(0x82))
	return rgFixture{p: p, x: x, y: y}
}

// The SHA-256-form spelling of an Ed25519 identity's peer-id.
func sha256Form(id Identity) string {
	d := sha256.Sum256(id.PublicKey())
	return entitycore.PeerID{KeyType: entitycore.KeyTypeEd25519, HashType: entitycore.HashTypeSHA256, Digest: d[:]}.Format()
}

func peersToken(incl []string, excl []string) Entity {
	ps := cbor.NewMap(cbor.Entry("include", strList(incl...)))
	if excl != nil {
		ps = cbor.NewMap(cbor.Entry("include", strList(incl...)), cbor.Entry("exclude", strList(excl...)))
	}
	g := cbor.NewMap(
		cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"*", "/*/*"}, nil)),
		cbor.Entry("peers", ps),
	)
	return mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(g))))
}

// check_permission for an EXECUTE addressed at `target`'s namespace.
func (f rgFixture) allows(target Identity, tok Entity) bool {
	exec := MakeExecute("rg", "/"+target.PeerID()+"/app/x", "get", mustEntity("primitive/any", emptyMap()))
	return checkPermission(f.p.localPeer, f.p.localPeer, exec, tok, "/"+f.p.localPeer+"/system/tree", f.p.store)
}

// Regression: an identity-form include matches as before.
func TestRgIdentityFormIncludeMatches(t *testing.T) {
	f := newRG(t)
	if !f.allows(f.x, peersToken([]string{f.x.PeerID()}, nil)) {
		t.Fatal("identity-form include of X did not match target X")
	}
}

// (1) a SHA-256-form include RESOLVES when X's key is on hand.
// PLANT: match peers literally (skip resolvePeerScope in checkPermission).
func TestRgSha256FormIncludeResolves(t *testing.T) {
	f := newRG(t)
	f.p.store.PutEntity(f.x.PeerEntity())
	if !f.allows(f.x, peersToken([]string{sha256Form(f.x)}, nil)) {
		t.Fatal("SHA-256-form include of X, X's system/peer stored: refused — the form was not canonicalized")
	}
}

// (3) / antecedent of (1): the same include with X's key NOT on hand is dropped,
// leaving no peers — refused. PLANT: keep an unresolvable include verbatim.
func TestRgUnresolvableIncludeIsDropped(t *testing.T) {
	f := newRG(t)
	if f.allows(f.x, peersToken([]string{sha256Form(f.x)}, nil)) {
		t.Fatal("unresolvable include authorized target X")
	}
}

// (2′) antecedent: `*` minus a RESOLVABLE exclude Y still admits X.
func TestRgResolvableExcludeAdmitsOthers(t *testing.T) {
	f := newRG(t)
	f.p.store.PutEntity(f.y.PeerEntity())
	if !f.allows(f.x, peersToken([]string{"*"}, []string{sha256Form(f.y)})) {
		t.Fatal("antecedent: include * exclude Y (resolvable) refused X")
	}
}

// (2) `*` minus an UNRESOLVABLE exclude refuses the grant — "cannot tell" read as
// "does not match" would admit the excluded peer. PLANT: drop an unresolvable
// exclude instead of returning null (the fail-open the function exists to close).
func TestRgUnresolvableExcludeRefusesTheGrant(t *testing.T) {
	f := newRG(t)
	if f.allows(f.x, peersToken([]string{"*"}, []string{sha256Form(f.y)})) {
		t.Fatal("include * with an UNRESOLVABLE exclude authorized X — the grant must be skipped")
	}
}

// (2) on the RESOLVED exclude path: Y in SHA-256 form, Y stored, target Y → refused.
// PLANT: compare the exclude literally (Y's identity form ≠ its SHA-256 spelling).
func TestRgResolvedExcludeBindsItsPeer(t *testing.T) {
	f := newRG(t)
	f.p.store.PutEntity(f.y.PeerEntity())
	if f.allows(f.y, peersToken([]string{"*"}, []string{sha256Form(f.y)})) {
		t.Fatal("a SHA-256-form exclude of Y, resolvable, did not exclude target Y")
	}
}

// The PD-2 gate's Dimension 4 is a `peers` matcher too. PLANT: skip
// resolvePeerScope on the grant's peers in checkOutboundSubDispatch.
func TestRgOutboundGateResolvesPeers(t *testing.T) {
	f := newRG(t)
	f.p.store.PutEntity(f.x.PeerEntity())
	g := cbor.NewMap(
		cbor.Entry("handlers", scopeCbor([]string{"system/validate/echo"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"echo"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"system/handler/system/validate/echo"}, nil)),
		cbor.Entry("peers", cbor.NewMap(cbor.Entry("include", strList(sha256Form(f.x))))),
	)
	own := mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(g))))
	res := ResourceTarget("system/handler/system/validate/echo")
	if !checkOutboundSubDispatch(f.p.localPeer, f.x.PeerID(), "system/validate/echo", "echo",
		f.p.store, own, res, Entity{}, false, make(Included)) {
		t.Fatal("PD-2 gate: a SHA-256-form peers include of a resolvable X refused the dispatch to X")
	}
}

// (3b) the case that discriminates DROPPING an unresolvable include from KEEPING it
// verbatim: the target is ALSO spelled in X's SHA-256 form, so a verbatim include
// would match it literally. Added after plant G2 (keep the include) survived every
// other row — against an identity-form target the verbatim string can never match.
// PLANT: keep an unresolvable include verbatim instead of dropping it.
func TestRgUnresolvableIncludeDoesNotMatchItsOwnSpelling(t *testing.T) {
	f := newRG(t)
	xs := sha256Form(f.x)
	exec := MakeExecute("rg", "/"+xs+"/app/x", "get", mustEntity("primitive/any", emptyMap()))
	if got := extractPeer(f.p.localPeer, "/"+xs+"/app/x"); got != xs {
		t.Fatalf("precondition: target peer extracted as %q, want the SHA-256 spelling %q", got, xs)
	}
	if checkPermission(f.p.localPeer, f.p.localPeer, exec, peersToken([]string{xs}, nil), "/"+f.p.localPeer+"/system/tree", f.p.store) {
		t.Fatal("an unresolvable include authorized a target spelled the same way — it must be DROPPED, not kept")
	}
}
