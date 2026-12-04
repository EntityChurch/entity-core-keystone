package peer

// §5.5a grant_subset — constraint and allowance attenuation (0.8.3.23 text, driven
// 2026-10-02). After the four scope dimensions:
//   - parent/child `constraints` default to {} and MUST be maps (non-map → false);
//     every PARENT constraint key must be present in the child with a byte-equal
//     value (dropped or changed → false; a child may ADD constraints).
//   - child/parent `allowances` default to {} and MUST be maps (non-map → false);
//     every CHILD allowance key must be present in the parent with a byte-equal
//     value (added or changed → false; a child may DROP allowances).
// grantSubset is the one function both paths use: chain verification (isAttenuated)
// and the request/delegate mint (mintBounded).
//
// BEFORE (driven 2026-10-02, this file against the pre-fix tree): grantSubset read
// only the four scope dimensions; parseGrant never looked at `constraints` or
// `allowances`. Every refusal row below answered attenuated = TRUE and mint = 200
// (the escalating token was MINTED). The antecedent rows answered true / 200 then
// as now.
//
// `null` on either side reads as absent ({}), per the pseudocode's `x or {}`.
//
// PLANTS (each must redden TestGrantSubsetConstraintsAllowances):
//   C1 drop the constraint-retention loop      → the two constraint escalation rows
//   C2 drop the allowance-containment loop     → the two allowance escalation rows
//   C3 read a non-map constraints/allowances as {} → the four non-map rows

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// caGrant is one grant with fixed, mutually-covering scopes; only constraints and
// allowances vary. nil = the field is absent.
func caGrant(peer string, constraints, allowances *cbor.Value) cbor.Value {
	pairs := []cbor.Pair{
		cbor.Entry("handlers", scopeCbor([]string{"system/tree"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"get"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"app/*"}, nil)),
		cbor.Entry("peers", scopeCbor([]string{peer}, nil)),
	}
	if constraints != nil {
		pairs = append(pairs, cbor.Entry("constraints", *constraints))
	}
	if allowances != nil {
		pairs = append(pairs, cbor.Entry("allowances", *allowances))
	}
	return cbor.NewMap(pairs...)
}

func caToken(g cbor.Value) Entity {
	return mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(g))))
}

// mintUnderGrant drives capability/request (the shared mintBounded path) with
// callerCap = parent and requested grants = [child].
func (f rgFixture) mintUnderGrant(parent Entity, child cbor.Value) (uint64, string) {
	params := mustEntity("system/capability/request", cbor.NewMap(cbor.Entry("grants", valList(child))))
	exec := MakeExecute("ca", "system/capability", "request", params, withAuthor(f.p.identity.IdentityHash()))
	noPolicyCeiling(f.p)
	out := capabilityHandler{f.p}.handleOp("request",
		&dispatchCtx{exec: exec, callerCap: parent, hasCap: true, included: make(Included)})
	code := ""
	if out.status != 200 {
		code, _ = out.result.Text("code")
	}
	return out.status, code
}

func vp(v cbor.Value) *cbor.Value { return &v }

func kv(pairs ...cbor.Pair) *cbor.Value { return vp(cbor.NewMap(pairs...)) }

func TestGrantSubsetConstraintsAllowances(t *testing.T) {
	f := newRG(t)
	L, X := f.p.localPeer, f.x.PeerID()
	a1 := cbor.Entry("max_rate", cbor.Uint(1))
	a2 := cbor.Entry("max_rate", cbor.Uint(2))
	b1 := cbor.Entry("quota", cbor.Uint(1))
	b2 := cbor.Entry("quota", cbor.Uint(2))
	d1 := cbor.Entry("burst", cbor.Text("x"))
	notMaps := []struct {
		what string
		v    cbor.Value
	}{
		{"uint", cbor.Uint(5)},
		{"array", valList(cbor.Text("max_rate"))},
		{"text", cbor.Text("max_rate")},
	}
	type side struct{ c, a *cbor.Value }
	type row struct {
		what          string
		parent, child side
		want          bool
		childNonMap   bool
	}
	rows := []row{
		// Escalations.
		{"child drops a parent constraint", side{c: kv(a1)}, side{}, false, false},
		{"child drops one of two parent constraints", side{c: kv(a1, d1)}, side{c: kv(a1)}, false, false},
		{"child changes a constraint value", side{c: kv(a1)}, side{c: kv(a2)}, false, false},
		{"child adds an allowance", side{}, side{a: kv(b1)}, false, false},
		{"child adds an allowance beyond the parent's", side{a: kv(b1)}, side{a: kv(b1, d1)}, false, false},
		{"child changes an allowance value", side{a: kv(b1)}, side{a: kv(b2)}, false, false},
		// Antecedents.
		{"child carries the parent's constraints byte-equal", side{c: kv(a1)}, side{c: kv(a1)}, true, false},
		{"child adds a constraint (narrows)", side{c: kv(a1)}, side{c: kv(a1, d1)}, true, false},
		{"child carries a subset of the parent's allowances", side{a: kv(b1, d1)}, side{a: kv(b1)}, true, false},
		{"child drops every allowance", side{a: kv(b1)}, side{}, true, false},
		{"none on either side", side{}, side{}, true, false},
		{"empty maps on both sides", side{c: kv(), a: kv()}, side{c: kv(), a: kv()}, true, false},
		{"null on both sides reads as absent", side{c: vp(cbor.Null()), a: vp(cbor.Null())}, side{c: vp(cbor.Null()), a: vp(cbor.Null())}, true, false},
	}
	for _, nm := range notMaps {
		rows = append(rows,
			row{"non-map parent constraints (" + nm.what + ")", side{c: vp(nm.v)}, side{}, false, false},
			row{"non-map child constraints (" + nm.what + ")", side{}, side{c: vp(nm.v)}, false, true},
			row{"non-map parent allowances (" + nm.what + ")", side{a: vp(nm.v)}, side{}, false, false},
			row{"non-map child allowances (" + nm.what + ")", side{}, side{a: vp(nm.v)}, false, true},
		)
	}
	for _, r := range rows {
		// Chain verification: parent token is the parent link, scopes `*`-peers-wide
		// so only constraints/allowances can decide.
		parentTok := caToken(caGrant("*", r.parent.c, r.parent.a))
		childTok := caToken(caGrant(X, r.child.c, r.child.a))
		if got := isAttenuated(L, L, L, childTok, parentTok); got != r.want {
			t.Errorf("%s: attenuated = %v, want %v", r.what, got, r.want)
		}
		// Mint: request under callerCap = parent.
		s, code := f.mintUnderGrant(parentTok, caGrant(X, r.child.c, r.child.a))
		switch {
		case r.want && s != 200:
			t.Errorf("%s: mint %d %q, want 200", r.what, s, code)
		case !r.want && r.childNonMap && (s != 400 || code != "invalid_request"):
			// post-0.8.3.23 P-2 (recipe Q-2): an unreadable REQUESTED grant is
			// malformed, refused before the subset bound.
			t.Errorf("%s: mint %d %q, want 400 invalid_request", r.what, s, code)
		case !r.want && !r.childNonMap && (s != 403 || code != "scope_exceeds_authority"):
			t.Errorf("%s: mint %d %q, want 403 scope_exceeds_authority", r.what, s, code)
		}
	}
}

// The mint path is shared by `delegate` (same-peer, same mintBounded). One escalation
// and one antecedent through delegate, so the shared-path claim is measured, not read.
func TestGrantSubsetConstraintsAllowancesDelegate(t *testing.T) {
	f := newRG(t)
	X := f.x.PeerID()
	// Landed §6.2 (rev-14 B9): the parent is held by the caller (grantee = local) and
	// bounds the child; it resolves from the store.
	parent := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(f.p.identity.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(f.p.identity.IdentityHash())),
		cbor.Entry("grants", valList(caGrant("*", kv(cbor.Entry("max_rate", cbor.Uint(1))), nil)))))
	f.p.store.PutEntity(parent)
	drive := func(child cbor.Value) (uint64, string) {
		params := mustEntity("system/capability/delegate", cbor.NewMap(
			cbor.Entry("parent", cbor.Bytes(parent.Hash)),
			cbor.Entry("grants", valList(child)),
		))
		exec := MakeExecute("cad", "system/capability", "delegate", params, withAuthor(f.p.identity.IdentityHash()))
		out := capabilityHandler{f.p}.handleOp("delegate",
			&dispatchCtx{exec: exec, callerCap: parent, hasCap: true, included: make(Included)})
		code := ""
		if out.status != 200 {
			code, _ = out.result.Text("code")
		}
		return out.status, code
	}
	if s, code := drive(caGrant(X, nil, nil)); s != 403 || code != "scope_exceeds_authority" {
		t.Errorf("delegate dropping the parent constraint: %d %q, want 403 scope_exceeds_authority", s, code)
	}
	if s, code := drive(caGrant(X, kv(cbor.Entry("max_rate", cbor.Uint(1))), kv(cbor.Entry("quota", cbor.Uint(1))))); s != 403 || code != "scope_exceeds_authority" {
		t.Errorf("delegate adding an allowance: %d %q, want 403 scope_exceeds_authority", s, code)
	}
	if s, code := drive(caGrant(X, kv(cbor.Entry("max_rate", cbor.Uint(1))), nil)); s != 200 {
		t.Errorf("delegate keeping the constraint: %d %q, want 200", s, code)
	}
}
