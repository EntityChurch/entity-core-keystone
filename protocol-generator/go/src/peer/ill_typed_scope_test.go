package peer

// Cohort reconciliation (2026-10-02) of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23.
//
// R2 — an ILL-TYPED scope fails CLOSED, on every dimension. A received grant whose
// scope holds a non-text entry, or whose include/exclude is present and not an array,
// satisfies NO dispatch: at check_permission, the §1.4 PD-2 gate, §6.3
// check_path_permission and §5.5a attenuation. §5.2 says "authority is never computed
// from a scope the verifier cannot read" for `peers` only; extending it to handlers,
// operations and resources is the cohort's fail-closed reading (a spec gap, routed to
// arch). This peer has no separate check_grant_covers — §6.3's check is
// checkPathPermission, and the other two sites are the only grant matchers.
//
// BEFORE (driven 2026-10-02, this file against the pre-fix tree): parseScope ran every
// side through textElems, which DROPPED non-text entries and read a non-array side as
// empty. So `{include:["*"], exclude:[42]}` excluded nobody (ALLOW, fail-open) on all
// four dimensions at every site, and `include:["*", 42]` / `exclude: 42` likewise
// ALLOWED; only a non-array INCLUDE denied (empty include covers nothing).
//
// R3 — at mint, a `peers` include or exclude present and not an array, or holding a
// non-text entry, is 400 invalid_request (mintPeersRefusal used to skip a non-array
// side).
//
// PLANTS (each must redden a named test):
//   S1 parseScope stops flagging ill-typed sides → TestReconIllTypedScopeDeniesEveryDimension
//   S2 mintPeersRefusal skips a non-array side   → TestReconMintRefusesIllTypedPeersSide

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// The four ill-typed shapes, each beside a `*` that would otherwise admit.
var illTypedScopes = []struct {
	what string
	v    cbor.Value
}{
	{"exclude:[42]", cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", valList(cbor.Uint(42))))},
	{"include:[*, 42]", cbor.NewMap(cbor.Entry("include", valList(cbor.Text("*"), cbor.Uint(42))))},
	{"exclude: 42 (not an array)", cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", cbor.Uint(42)))},
	{"exclude: \"x\" (not an array)", cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", cbor.Text("x")))},
	{"include: \"*\" (not an array)", cbor.NewMap(cbor.Entry("include", cbor.Text("*")))},
}

// reconGrant builds one grant, every dimension `*`, with `dim` replaced by `bad`.
func reconGrant(dim string, bad *cbor.Value) cbor.Value {
	val := func(d string) cbor.Value {
		if d == dim && bad != nil {
			return *bad
		}
		return scopeCbor([]string{"*"}, nil)
	}
	return cbor.NewMap(
		cbor.Entry("handlers", val("handlers")),
		cbor.Entry("operations", val("operations")),
		cbor.Entry("resources", val("resources")),
		cbor.Entry("peers", val("peers")),
	)
}

func reconToken(dim string, bad *cbor.Value) Entity {
	return mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(reconGrant(dim, bad)))))
}

type reconSites struct{ checkPermission, pd2, pathPermission, attenuation bool }

func reconDrive(f rgFixture, dim string, bad *cbor.Value) reconSites {
	tok := reconToken(dim, bad)
	local := f.p.localPeer
	exec := MakeExecute("r2", "/"+local+"/app/x", "get", mustEntity("primitive/any", emptyMap()),
		withResource(ResourceTarget("app/x")))
	var r reconSites
	r.checkPermission = checkPermission(local, local, exec, tok, "/"+local+"/system/tree", nil)
	r.pd2 = checkOutboundSubDispatch(local, f.x.PeerID(), "system/validate/echo", "echo",
		f.p.store, tok, ResourceTarget("app/x"), Entity{}, false, make(Included))
	r.pathPermission = checkPathPermission(local, "get", "app/x", tok, "/"+local+"/system/tree")
	// §5.5a: the child is a well-formed `*` grant; it is attenuated from the parent
	// only if the parent's (ill-typed) scope can be read.
	r.attenuation = isAttenuated(local, local, local, reconToken("", nil), tok)
	return r
}

func TestReconIllTypedScopeDeniesEveryDimension(t *testing.T) {
	f := newRG(t)
	// Antecedent: the all-`*` grant admits at every site, so each DENY below is the
	// ill-typed scope's doing.
	if r := reconDrive(f, "", nil); !r.checkPermission || !r.pd2 || !r.pathPermission || !r.attenuation {
		t.Fatalf("antecedent: the well-formed `*` grant was refused: %+v", r)
	}
	for _, dim := range []string{"handlers", "operations", "resources", "peers"} {
		for _, c := range illTypedScopes {
			bad := c.v
			r := reconDrive(f, dim, &bad)
			if r.checkPermission {
				t.Errorf("%s %s: check_permission ADMITTED", dim, c.what)
			}
			if r.pd2 {
				t.Errorf("%s %s: PD-2 gate ADMITTED", dim, c.what)
			}
			// §6.3 does not consult `peers`.
			if dim != "peers" && r.pathPermission {
				t.Errorf("%s %s: check_path_permission ADMITTED", dim, c.what)
			}
			if r.attenuation {
				t.Errorf("%s %s: a `*` child was ATTENUATED from an unreadable parent", dim, c.what)
			}
		}
	}
}

func TestReconMintRefusesIllTypedPeersSide(t *testing.T) {
	f := newRG(t)
	peersGrants := func(peers cbor.Value) cbor.Value {
		return valList(cbor.NewMap(
			cbor.Entry("handlers", scopeCbor([]string{"system/tree"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"get"}, nil)),
			cbor.Entry("resources", scopeCbor([]string{"app/*"}, nil)),
			cbor.Entry("peers", peers),
		))
	}
	for _, c := range []struct {
		what string
		v    cbor.Value
	}{
		{"include: \"*\" (not an array)", cbor.NewMap(cbor.Entry("include", cbor.Text("*")))},
		{"exclude: 42 (not an array)", cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", cbor.Uint(42)))},
		{"exclude: {} (not an array)", cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", emptyMap()))},
		{"include:[*, 42]", cbor.NewMap(cbor.Entry("include", valList(cbor.Text("*"), cbor.Uint(42))))},
		{"exclude:[42]", cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", valList(cbor.Uint(42))))},
	} {
		for _, op := range []string{"configure", "request", "delegate"} {
			if s, code := f.mint(t, op, peersGrants(c.v)); s != 400 || code != "invalid_request" {
				t.Errorf("%s with peers %s: %d %q, want 400 invalid_request", op, c.what, s, code)
			}
		}
	}
	// Positive control: well-typed sides mint.
	ok := cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", strList(f.y.PeerID())))
	for _, op := range []string{"configure", "request"} {
		if s, code := f.mint(t, op, peersGrants(ok)); s != 200 {
			t.Errorf("%s with peers {include:[*], exclude:[Y]}: %d %q, want 200", op, s, code)
		}
	}
}
