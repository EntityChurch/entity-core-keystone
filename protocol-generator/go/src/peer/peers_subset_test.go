package peer

// §5.5a scope_subset / pattern_covers dispatch on the DIMENSION's scope type
// (2026-10-02). `operations` and `peers` are id-scope: a child pattern is covered by
// a parent pattern under the literal id-scope grammar (`*`, trailing `/*`, else
// equality) with NO §5.4 path transforms (§3.6 "Cap-pattern peer references": "No
// §5.4 path canonicalization applies to a `peers` value ... applying it is the F40
// over-grant"). `handlers` and `resources` stay path-scope.
//
// BEFORE (driven 2026-10-02, this file against the pre-fix tree): scopeSubset
// canonicalized every dimension. Rows that differed (path → literal):
//   peers    parent [/*/*]   child [X]          mint 200 → 403, attenuated true → false
//   peers    parent [X]      child [/{local}/X] attenuated true → false (mint refuses the child)
//   ops      parent [/*/get] child [get]        mint 200 → 403, attenuated true → false
//   ops      parent [/*]     child [get]        mint 200 → 403, attenuated true → false
//   ops      parent [*/x]    child [*/x]        mint 403 → 200, attenuated false → true
//            (the reserved `*/` prefix canonicalized to NEVER_MATCH: over-DENIAL)
// Rows that agreed both ways: peers [*]⊇[X], [X]⊇[X], [X]⊉[Y], exclude [X] not
// inherited; ops [get]⊇[get]; handlers [/{local}/system/tree]⊇[system/tree].
//
// PLANTS (each must redden TestPeersSubsetIsIdScope):
//   Q1 grantSubset passes kindPath for `peers`      → the two peers rows
//   Q2 grantSubset passes kindPath for `operations` → the three ops rows

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

type subsetGrant struct {
	handlers, ops, peers, peersExcl []string
}

func (g subsetGrant) cbor() cbor.Value {
	h, o := g.handlers, g.ops
	if h == nil {
		h = []string{"system/tree"}
	}
	if o == nil {
		o = []string{"get"}
	}
	return cbor.NewMap(
		cbor.Entry("handlers", scopeCbor(h, nil)),
		cbor.Entry("operations", scopeCbor(o, nil)),
		cbor.Entry("resources", scopeCbor([]string{"app/*"}, nil)),
		cbor.Entry("peers", scopeCbor(g.peers, g.peersExcl)),
	)
}

func (g subsetGrant) token() Entity {
	return mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(g.cbor()))))
}

// mintUnder drives capability/request (the shared mintBounded path) with callerCap =
// parent and requested grants = child.
func (f rgFixture) mintUnder(parent, child subsetGrant) (uint64, string) {
	params := mustEntity("system/capability/request", cbor.NewMap(cbor.Entry("grants", valList(child.cbor()))))
	exec := MakeExecute("ps", "system/capability", "request", params, withAuthor(f.p.identity.IdentityHash()))
	noPolicyCeiling(f.p)
	out := capabilityHandler{f.p}.handleOp("request",
		&dispatchCtx{exec: exec, callerCap: parent.token(), hasCap: true, included: make(Included)})
	code := ""
	if out.status != 200 {
		code, _ = out.result.Text("code")
	}
	return out.status, code
}

func TestPeersSubsetIsIdScope(t *testing.T) {
	f := newRG(t)
	L, X, Y := f.p.localPeer, f.x.PeerID(), f.y.PeerID()
	cases := []struct {
		what          string
		parent, child subsetGrant
		want          bool
		mintable      bool // the child passes §3.6 rule 1, so mint reaches the subset check
	}{
		{"peers [/*/*] ⊉ [X] (literal, F40)", subsetGrant{peers: []string{"/*/*"}}, subsetGrant{peers: []string{X}}, false, true},
		{"peers [X] ⊉ [/{local}/X]", subsetGrant{peers: []string{X}}, subsetGrant{peers: []string{"/" + L + "/" + X}}, false, false},
		{"peers [*] ⊇ [X]", subsetGrant{peers: []string{"*"}}, subsetGrant{peers: []string{X}}, true, true},
		{"peers [X] ⊇ [X]", subsetGrant{peers: []string{X}}, subsetGrant{peers: []string{X}}, true, true},
		{"peers [X] ⊉ [Y]", subsetGrant{peers: []string{X}}, subsetGrant{peers: []string{Y}}, false, true},
		{"peers exclude [X] must be inherited", subsetGrant{peers: []string{"*"}, peersExcl: []string{X}}, subsetGrant{peers: []string{"*"}}, false, true},
		{"ops [/*/get] ⊉ [get]", subsetGrant{ops: []string{"/*/get"}, peers: []string{"*"}}, subsetGrant{ops: []string{"get"}, peers: []string{X}}, false, true},
		{"ops [/*] ⊉ [get]", subsetGrant{ops: []string{"/*"}, peers: []string{"*"}}, subsetGrant{ops: []string{"get"}, peers: []string{X}}, false, true},
		{"ops [*/x] ⊇ [*/x] (literal, no NEVER_MATCH)", subsetGrant{ops: []string{"*/x"}, peers: []string{"*"}}, subsetGrant{ops: []string{"*/x"}, peers: []string{X}}, true, true},
		{"ops [get] ⊇ [get]", subsetGrant{peers: []string{"*"}}, subsetGrant{peers: []string{X}}, true, true},
		{"handlers stay path-scope: [/{local}/system/tree] ⊇ [system/tree]",
			subsetGrant{handlers: []string{"/" + L + "/system/tree"}, peers: []string{"*"}}, subsetGrant{peers: []string{X}}, true, true},
	}
	for _, c := range cases {
		if got := isAttenuated(L, L, L, c.child.token(), c.parent.token()); got != c.want {
			t.Errorf("%s: attenuated = %v, want %v", c.what, got, c.want)
		}
		if !c.mintable {
			continue
		}
		s, code := f.mintUnder(c.parent, c.child)
		switch {
		case c.want && s != 200:
			t.Errorf("%s: mint %d %q, want 200", c.what, s, code)
		case !c.want && (s != 403 || code != "scope_exceeds_authority"):
			t.Errorf("%s: mint %d %q, want 403 scope_exceeds_authority", c.what, s, code)
		}
	}
}
