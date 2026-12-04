package peer

// R-n of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 — §6.3 check_path_permission on a null
// or undecodable authority DENIES, and the Level-2 property (0.8.3.17): for a path
// the caller has no Level-2 authority over, the answer carries no fact about the
// path. An AUDIT: R-a already put row 1 on check_caller_path; these pin it.
//
// PLANTS:
//   N1 treat a null authority as covering everything (peer-root) → TestRnNullAuthorityDenies
//   N1b drop the capability-type check in checkPathPermission    → TestRnNullAuthorityDenies
//   N2 resolve the path before check_caller_path (404 for an absent one) → TestRnNoExistenceOracle

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// (a) a null authority, and one that is not a capability, DENY — and a real grant
// over the same path ALLOWS, so the denial is the authority's and not the path's.
func TestRnNullAuthorityDenies(t *testing.T) {
	p, err := NewPeer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	pat := "/" + p.localPeer + "/system/tree"
	path := "/" + p.localPeer + "/app/a/x"
	if checkPathPermission(p.localPeer, "get", path, Entity{}, pat) {
		t.Error("a null authority was ALLOWED")
	}
	// Carries a COVERING grants array, so only the type can refuse it. (A text
	// `grants`, as this row first had, is refused by parsing and hides a missing type
	// check — found on haskell.)
	notCap := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("grants", treeGrant([]string{"get"}, "app/a/*"))))
	if checkPathPermission(p.localPeer, "get", path, notCap, pat) {
		t.Error("an authority that is not a capability was ALLOWED")
	}
	cap := mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", treeGrant([]string{"get"}, "app/a/*"))))
	if !checkPathPermission(p.localPeer, "get", path, cap, pat) {
		t.Error("antecedent: a grant over app/a/* refused app/a/x")
	}
}

// (b) same caller, no authority over app/a/: an EXISTING path and an ABSENT one get
// byte-identical (status, code). A difference is an existence oracle.
func TestRnNoExistenceOracle(t *testing.T) {
	f := newRA(t, "app/c/*")
	present, absent := f.get("app/a/x"), f.get("app/a/never-bound")
	cp, _ := present.result.Text("code")
	ca, _ := absent.result.Text("code")
	if present.status != absent.status || cp != ca {
		t.Fatalf("existing path answered %d %q, absent path %d %q — the answer depends on existence",
			present.status, cp, absent.status, ca)
	}
	if present.status != 403 {
		t.Fatalf("an uncovered path answered %d, want 403", present.status)
	}
}
