package peer

// R-c of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — the serve bound (§6.3 serve_bound,
// 0.8.3.2) and the default self-grant it falls back to (§6.8, 0.8.2.3).
//
// No oracle check sees any of this: the oracle at 6da96a7 implements no 0.8.3.x
// rule. These tests are the gate. Each names the PLANT that must turn it red.

import (
	"bytes"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func encodeOrFail(t *testing.T, v cbor.Value) []byte {
	t.Helper()
	b, err := cbor.Encode(v)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	return b
}

func grantsAt(t *testing.T, p *Peer, pattern string) cbor.Value {
	t.Helper()
	g, ok := p.store.GetAt(grantPathFor(p.localPeer, pattern))
	if !ok {
		t.Fatalf("no own grant for %s", pattern)
	}
	v, ok := g.Field("grants")
	if !ok {
		t.Fatalf("own grant for %s has no grants field", pattern)
	}
	return v
}

func registerDemo(t *testing.T, p *Peer, pattern string, extra ...cbor.Pair) {
	t.Helper()
	pairs := append([]cbor.Pair{cbor.Entry("name", cbor.Text(pattern)), cbor.Entry("operations", emptyMap())}, extra...)
	req := mustEntity("system/handler/register-request", cbor.NewMap(cbor.Entry("manifest", cbor.NewMap(pairs...))))
	exec := MakeExecute("rc", "/"+p.localPeer+"/system/handler", "register", req,
		withResource(ResourceTarget("system/handler/"+pattern)))
	if out := (handlersHandler{p}).register(&dispatchCtx{exec: exec}); out.status != 200 {
		t.Fatalf("register %s: status %d", pattern, out.status)
	}
}

// PLANT: bind `cbor.Value{Kind: cbor.KindArray}` again in bootstrapHandlerEntities.
func TestRcBootstrapTreeTakesTheDefaultSelfGrant(t *testing.T) {
	p, err := NewPeer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := encodeOrFail(t, grantsAt(t, p, "system/tree")), encodeOrFail(t, defaultSelfGrant()); !bytes.Equal(got, want) {
		t.Fatalf("system/tree own grant is not §6.8's default self-grant — an empty grant is the serve bound " +
			"of every handler without max_scope, and refuses every row-1 tree access")
	}
}

// The default is pinned, so its shape is too: peers OMITTED (local only), not "*".
// PLANT: add `peers: []string{"*"}` to defaultSelfGrant.
func TestRcDefaultSelfGrantShape(t *testing.T) {
	recs := grantsOfToken(mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", defaultSelfGrant()))))
	if len(recs) != 1 {
		t.Fatalf("want 1 grant entry, got %d", len(recs))
	}
	g, err := cbor.Encode(defaultSelfGrant())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(g, []byte("peers")) {
		t.Fatalf("default self-grant names `peers`; §6.8 pins it OMITTED so it defaults to the local peer")
	}
	for name, s := range map[string][]string{"handlers": recs[0].handlers.incl, "operations": recs[0].operations.incl, "resources": recs[0].resources.incl} {
		want := "*"
		if name == "resources" {
			want = "/*/*"
		}
		if len(s) != 1 || s[0] != want {
			t.Errorf("%s = %v, want [%q]", name, s, want)
		}
	}
}

// PLANT: initialize grantScope to `cbor.Value{Kind: cbor.KindArray}` in register.
func TestRcRegisterWithNoScopeTakesTheDefault(t *testing.T) {
	p, err := NewPeer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	registerDemo(t, p, "app/rc-default")
	if got, want := encodeOrFail(t, grantsAt(t, p, "app/rc-default")), encodeOrFail(t, defaultSelfGrant()); !bytes.Equal(got, want) {
		t.Fatalf("a handler registered with neither requested_scope nor internal_scope did not get the default self-grant")
	}
}

// Antecedent of the test above: an EXPLICIT empty scope is kept ("MAY be empty").
// PLANT: treat an empty internal_scope as absent.
func TestRcRegisterWithExplicitEmptyScopeKeepsIt(t *testing.T) {
	p, err := NewPeer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	registerDemo(t, p, "app/rc-empty", cbor.Entry("internal_scope", cbor.Value{Kind: cbor.KindArray}))
	if g := grantsAt(t, p, "app/rc-empty"); len(g.Array) != 0 {
		t.Fatalf("explicit internal_scope [] was replaced (%d entries) — the default is for ABSENT, not empty", len(g.Array))
	}
}

// Proposal §7 case (1): a declared reach is the bound, not the own grant.
// PLANT: drop the max_scope arm from serveBound, or stop carrying max_scope in register.
func TestRcServeBoundIsDeclaredMaxScope(t *testing.T) {
	p, err := NewPeer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	reach := valList(grantSpec{handlers: []string{"system/tree"}, operations: []string{"get"}, resources: []string{"app/rc/*"}}.toCbor())
	registerDemo(t, p, "app/rc-reach",
		cbor.Entry("internal_scope", cbor.Value{Kind: cbor.KindArray}),
		cbor.Entry("max_scope", reach))
	got, ok := p.serveBound("app/rc-reach")
	if !ok {
		t.Fatal("serveBound reported no bound for a registered handler")
	}
	if !bytes.Equal(encodeOrFail(t, got), encodeOrFail(t, reach)) {
		t.Fatalf("serve bound is not the declared max_scope")
	}
}

// Proposal §7 case (2), the antecedent of (1): no max_scope -> the own grant.
// PLANT: return "no ceiling" (ok=false or a wildcard) when max_scope is absent —
// the EXTENSION-TREE §8.5 reduction §6.8 names.
func TestRcServeBoundDefaultsToOwnGrant(t *testing.T) {
	p, err := NewPeer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	registerDemo(t, p, "app/rc-own", cbor.Entry("internal_scope", cbor.Value{Kind: cbor.KindArray}))
	got, ok := p.serveBound("app/rc-own")
	if !ok {
		t.Fatal("serveBound reported no bound although the own grant exists")
	}
	if len(got.Array) != 0 {
		t.Fatalf("serve bound without max_scope is not the (empty) own grant: %d entries", len(got.Array))
	}
}

// §6.8: never absent. A handler with no own grant has no bound, which is a
// refusal (R-d), never "unbounded". PLANT: return a wildcard when the grant is missing.
func TestRcServeBoundAbsentGrantIsNotUnbounded(t *testing.T) {
	p, err := NewPeer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	p.store.Unbind(grantPathFor(p.localPeer, "system/tree"))
	if _, ok := p.serveBound("system/tree"); ok {
		t.Fatal("serveBound answered a bound for a handler with no own grant")
	}
}

// Proposal §7 case (3), "reach never authorizes", is an R-a property — it needs
// check_caller_path, which intersects the bound with the caller. It lands with R-a.
// Case (4), standing authority, is N/A: this peer has no continuation extension.
