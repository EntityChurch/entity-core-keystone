package peer

// R-T of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 — §5.2 canonical_peer_id on the TARGET
// operand of the `peers` match (0.8.3.20, register F91). The five cases are
// PROPOSAL-THE-PEERS-MATCH-CANONICALIZES-ONE-OPERAND-AND-THE-COMMENT-ABOVE-IT-SAYS-BOTH
// §3, each driven at check_permission AND at the §1.4 PD-2 gate. No oracle check
// at either oracle asks any of them; these tests are the gate.
//
// PLANTS (each must redden a named row):
//   T1 match the target raw in peersMatch          → cases 1, 2 go ALLOW
//   T2 drop canonical_peer_id's scope-embedded arm → case 6 goes DENY (case 1 does
//      NOT see it: the fail-closed arm denies an unresolvable target anyway)
//   T3 match the raw target when it is unresolvable → case 5 goes ALLOW
//   T4 deny every grant                             → case 4 goes DENY

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// The two sites, for a target spelled exactly as given.
func (f rgFixture) permits(target string, tok Entity) bool {
	exec := MakeExecute("rt", "/"+target+"/app/x", "get", mustEntity("primitive/any", emptyMap()))
	return checkPermission(f.p.localPeer, f.p.localPeer, exec, tok, "/"+f.p.localPeer+"/system/tree", f.p.store)
}

func (f rgFixture) gateAdmits(target string, incl, excl []string) bool {
	ps := cbor.NewMap(cbor.Entry("include", strList(incl...)))
	if excl != nil {
		ps = cbor.NewMap(cbor.Entry("include", strList(incl...)), cbor.Entry("exclude", strList(excl...)))
	}
	g := cbor.NewMap(
		cbor.Entry("handlers", scopeCbor([]string{"system/validate/echo"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"echo"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"system/handler/system/validate/echo"}, nil)),
		cbor.Entry("peers", ps),
	)
	own := mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(g))))
	return checkOutboundSubDispatch(f.p.localPeer, target, "system/validate/echo", "echo",
		f.p.store, own, ResourceTarget("system/handler/system/validate/echo"), Entity{}, false, make(Included))
}

func (f rgFixture) bothDeny(t *testing.T, what, target string, incl, excl []string) {
	t.Helper()
	if f.permits(target, peersToken(incl, excl)) {
		t.Errorf("%s: check_permission ADMITTED", what)
	}
	if f.gateAdmits(target, incl, excl) {
		t.Errorf("%s: PD-2 gate ADMITTED", what)
	}
}

// Case 1 — the discriminating vector. Y's key is not recorded; the identity-form
// exclude embeds it. PLANTS T1, T2.
func TestRtSha256TargetOfExcludedPeerUnrecordedDenies(t *testing.T) {
	f := newRG(t)
	f.bothDeny(t, "case 1 (Y SHA-256, not recorded)", sha256Form(f.y), []string{"*"}, []string{f.y.PeerID()})
}

// Case 2 — the same with Y's key recorded. PLANT T1.
func TestRtSha256TargetOfExcludedPeerRecordedDenies(t *testing.T) {
	f := newRG(t)
	f.p.store.PutEntity(f.y.PeerEntity())
	f.bothDeny(t, "case 2 (Y SHA-256, recorded)", sha256Form(f.y), []string{"*"}, []string{f.y.PeerID()})
}

// Case 3 — control: Y in identity form. Every seat passed this one.
func TestRtIdentityTargetOfExcludedPeerDenies(t *testing.T) {
	f := newRG(t)
	f.bothDeny(t, "case 3 (Y identity)", f.y.PeerID(), []string{"*"}, []string{f.y.PeerID()})
}

// Case 4 — positive control: Z ≠ Y in canonical form is admitted at both sites,
// so the denials above are not a grant that admits nothing. PLANT T4.
func TestRtOtherPeerIsAdmitted(t *testing.T) {
	f := newRG(t)
	z := f.x.PeerID()
	if !f.permits(z, peersToken([]string{"*"}, []string{f.y.PeerID()})) {
		t.Error("case 4: check_permission refused Z")
	}
	if !f.gateAdmits(z, []string{"*"}, []string{f.y.PeerID()}) {
		t.Error("case 4: PD-2 gate refused Z")
	}
}

// Case 5 — an unresolvable target does not satisfy even `*`. PLANT T3.
func TestRtUnresolvableTargetDenies(t *testing.T) {
	f := newRG(t)
	f.bothDeny(t, "case 5 (unrecorded SHA-256 handle under include *)", sha256Form(f.x), []string{"*"}, nil)
}

// Antecedent of case 5: the SAME handle resolves once its key is recorded, so case 5
// denies for the reason it names and not because a SHA-256 target never matches.
func TestRtRecordedSha256TargetIsAdmitted(t *testing.T) {
	f := newRG(t)
	f.p.store.PutEntity(f.x.PeerEntity())
	if !f.permits(sha256Form(f.x), peersToken([]string{"*"}, nil)) {
		t.Error("check_permission refused a recorded SHA-256-form target under include *")
	}
	if !f.gateAdmits(sha256Form(f.x), []string{"*"}, nil) {
		t.Error("PD-2 gate refused a recorded SHA-256-form target under include *")
	}
}

// Case 6 (ours; not in the proposal's §3) — the ONLY row that sees the scope-embedded
// arm. With the third fail-closed arm in place, every DENY case above denies whether
// or not that arm exists: an unresolvable target is refused anyway. The arm decides
// availability only, so it needs an ALLOW row: include X in identity form, target X
// in SHA-256 form, X's key NOT recorded. Added after plant T2 survived cases 1–5.
// PLANT T2.
func TestRtSha256TargetResolvesFromTheScopesOwnIdentityEntry(t *testing.T) {
	f := newRG(t)
	xs := sha256Form(f.x)
	if !f.permits(xs, peersToken([]string{f.x.PeerID()}, nil)) {
		t.Error("case 6: check_permission refused X's SHA-256 form under include [X identity]")
	}
	if !f.gateAdmits(xs, []string{f.x.PeerID()}, nil) {
		t.Error("case 6: PD-2 gate refused X's SHA-256 form under include [X identity]")
	}
}
