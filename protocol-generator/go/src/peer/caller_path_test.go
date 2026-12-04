package peer

// R-a of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — §6.8 row 1 is TWO authorities:
// check_caller_path (§6.3, 0.8.3.1), the caller's capability AND the serve bound
// (0.8.3.2), at every tree access and every listing entry; and a path the request's
// own resource.exclude covers is omitted from an expansion (§5.4, 0.8.3.1).
//
// Wire-invisible in the both-ALLOW case (proposal §3), and the oracle implements no
// 0.8.3.x rule: these tests are the gate. Each names the PLANT that turns it red.
// The serve bound is narrowed by binding a max_scope onto the tree's own handler
// entity — the tree ships with the default self-grant, which covers every local path.

import (
	"sort"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func treeGrant(ops []string, resources ...string) cbor.Value {
	return valList(grantSpec{handlers: []string{"system/tree"}, operations: ops, resources: resources}.toCbor())
}

type raFixture struct {
	p   *Peer
	cap Entity
}

// A peer with entities bound at app/{a,c}/{x,y}, and a caller capability covering
// `callerRes` for tree get.
func newRA(t *testing.T, callerRes ...string) raFixture {
	t.Helper()
	p, err := NewPeer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"app/a/x", "app/a/y", "app/c/x", "app/c/y"} {
		p.store.Bind("/"+p.localPeer+"/"+path, mustEntity("primitive/any", cbor.NewMap(cbor.Entry("v", cbor.Text(path)))))
	}
	cap := mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", treeGrant([]string{"get"}, callerRes...))))
	return raFixture{p: p, cap: cap}
}

// Narrow the tree's serve bound by declaring a max_scope on its handler entity.
func (f raFixture) declareTreeReach(resources ...string) {
	f.p.store.Bind("/"+f.p.localPeer+"/system/tree", mustEntity("system/handler", cbor.NewMap(
		cbor.Entry("interface", cbor.Text("system/handler/system/tree")),
		cbor.Entry("max_scope", treeGrant([]string{"get", "put"}, resources...)),
	)))
}

func (f raFixture) get(target string, exclude ...string) outcome {
	res := cbor.NewMap(cbor.Entry("targets", strList(target)))
	if len(exclude) > 0 {
		res = cbor.NewMap(cbor.Entry("targets", strList(target)), cbor.Entry("exclude", strList(exclude...)))
	}
	exec := MakeExecute("ra", "/"+f.p.localPeer+"/system/tree", "get",
		mustEntity("system/tree/get-request", emptyMap()), withResource(res))
	ctx := &dispatchCtx{exec: exec, callerCap: f.cap, hasCap: true, pattern: "/" + f.p.localPeer + "/system/tree"}
	return treeHandler{f.p}.get(ctx)
}

func listed(t *testing.T, out outcome) []string {
	t.Helper()
	if out.status != 200 {
		t.Fatalf("listing answered %d", out.status)
	}
	entries, ok := out.result.Field("entries")
	if !ok {
		t.Fatal("listing has no entries")
	}
	var names []string
	for _, kv := range entries.Map {
		names = append(names, kv.Key.Text)
	}
	sort.Strings(names)
	return names
}

// (1′) antecedent: the caller covers P and the bound (the default) covers P.
func TestRaCallerAndBoundAllowServes(t *testing.T) {
	f := newRA(t, "app/a/*")
	if out := f.get("app/a/x"); out.status != 200 {
		t.Fatalf("both authorities cover app/a/x, got %d", out.status)
	}
}

// (1) the ceiling binds: caller covers P, the declared reach does not.
// PLANT: make checkCallerPath return after the first (caller) check.
func TestRaServeBoundBindsTheCaller(t *testing.T) {
	f := newRA(t, "app/a/*")
	f.declareTreeReach("app/c/*")
	if out := f.get("app/a/x"); out.status != 403 {
		t.Fatalf("caller covers app/a/x but the serve bound does not — want 403, got %d", out.status)
	}
}

// R-c case (3): reach never authorizes — the bound covers P, the caller does not.
// PLANT: authorize on the serve bound alone (skip the caller check).
func TestRaReachNeverAuthorizes(t *testing.T) {
	f := newRA(t, "app/c/*")
	f.declareTreeReach("app/a/*")
	if out := f.get("app/a/x"); out.status != 403 {
		t.Fatalf("the serve bound covers app/a/x but the caller does not — want 403, got %d", out.status)
	}
}

// R-c's absolute-pattern hazard: the tree walk hands the handler an ABSOLUTE
// pattern. PLANT: drop the prefix strip in serveBound — the declared reach is then
// silently ignored and the default answers, so (1) goes green for the wrong reason
// (caught here directly).
func TestRaServeBoundReadsMaxScopeFromAbsolutePattern(t *testing.T) {
	f := newRA(t, "app/a/*")
	f.declareTreeReach("app/c/*")
	b, ok := f.p.serveBound("/" + f.p.localPeer + "/system/tree")
	if !ok {
		t.Fatal("no bound from the absolute pattern form")
	}
	recs := grantsOfToken(mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", b))))
	if len(recs) != 1 || len(recs[0].resources.incl) != 1 || recs[0].resources.incl[0] != "app/c/*" {
		t.Fatalf("serve bound from the absolute pattern is not the declared max_scope: %+v", recs)
	}
}

// (2) the listing filter takes both sets, and its antecedent.
// PLANT: filter listing entries on the caller capability only.
func TestRaListingFiltersOnBothAuthorities(t *testing.T) {
	f := newRA(t, "app/a/*")
	if got := listed(t, f.get("app/a/")); len(got) != 2 {
		t.Fatalf("antecedent: both entries should list under the default bound, got %v", got)
	}
	f.declareTreeReach("app/a/y")
	if got := listed(t, f.get("app/a/")); len(got) != 1 || got[0] != "y" {
		t.Fatalf("listing ignored the serve bound — want [y], got %v", got)
	}
}

// (3) the caller's exclude binds the expansion, and its antecedent.
// PLANT: delete the coveredByCallerExclude test from entryVisible.
func TestRaCallerExcludeBindsTheListing(t *testing.T) {
	f := newRA(t, "app/c/*")
	if got := listed(t, f.get("app/c/")); len(got) != 2 {
		t.Fatalf("antecedent: both entries should list with no exclude, got %v", got)
	}
	if got := listed(t, f.get("app/c/", "app/c/x")); len(got) != 1 || got[0] != "y" {
		t.Fatalf("the request's own exclude did not bind the listing — want [y], got %v", got)
	}
}
