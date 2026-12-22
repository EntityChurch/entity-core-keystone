package peer

// An empty own grant serves nothing (§6.8 0.8.3.26: a handler with no `max_scope` is
// bounded by its own grant; §6.2: a handler declaring nothing gets an empty grant).
// The serve bound of such a handler is `[]`, and `[]` admits no path — it is never
// read as "no ceiling".

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// s0InstallTree installs the tree's compiled body at rel the way bootstrap installs its
// own, declaring the given max_scope (nil = none) and no grant scope, so it holds no grant
// and its serve bound is its max_scope or nothing. Re-installing rebinds the entity the
// body is bound to (boundBody).
func s0InstallTree(t *testing.T, p *Peer, rel string, maxScope func() cbor.Value) {
	t.Helper()
	spec := bootstrapSpec{pattern: rel, name: rel, ops: []opSpec{{"get", "", ""}, {"put", "", ""}},
		make: func(p *Peer) handler { return treeHandler{p} }, maxScope: maxScope}
	p.handlers[rel] = spec.make(p)
	if err := p.bootstrapHandlerEntities(spec); err != nil {
		t.Fatal(err)
	}
}

// The serve bound of a handler with an EMPTY own grant and no max_scope is present and
// empty. (The subject was system/tree with its max_scope stripped until 2026-12-07; the
// tree now receives no grant at all — §6.2 0.8.3.27, max_scope is not grant scope — so
// the subject is a handler holding an empty grant: one registered with internal_scope [].)
// PLANT: decode an empty `grants` as absent, or treat ok==false as "no ceiling".
func TestS0EmptyOwnGrantIsAnEmptyBound(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x80))
	if err != nil {
		t.Fatal(err)
	}
	// REWRITTEN 2026-12-07 (K-07f-1 K9): entity-native, so the own register writes the
	// empty grant this row needs (a compiled one with an empty scope now gets none).
	registerDemo(t, p, "app/s0-empty", cbor.Entry("internal_scope", cbor.Value{Kind: cbor.KindArray}),
		cbor.Entry("expression_path", cbor.Text("app/s0-empty-expr")))
	if g, ok := p.store.GetAt(grantPathFor(p.localPeer, "app/s0-empty")); !ok {
		t.Fatal("antecedent: app/s0-empty holds a grant")
	} else if v, _ := g.Field("grants"); len(asList(v)) != 0 {
		t.Fatal("antecedent: app/s0-empty's grant is empty")
	}
	b, ok := p.serveBound("app/s0-empty")
	if !ok || b.Kind != cbor.KindArray || len(b.Array) != 0 {
		t.Fatalf("serve bound of a handler declaring nothing: ok=%v kind=%v len=%d, want an empty array", ok, b.Kind, len(b.Array))
	}
}

// End to end: a caller whose token covers the target, through a handler that declares
// nothing, is refused 403 capability_denied (§6.3 check_caller_path: the ceiling
// admits nothing). Admit twin: the same call with the declared max_scope is served.
// PLANT: in callerPathAllowed, skip the ceiling when the bound is empty.
// REWRITTEN 2026-12-07 (K-07f-1 K8): the subject was system/tree with its handler entity
// REBOUND IN THE TREE without max_scope. A handler entity written into the tree at a
// pattern where the peer has a compiled body no longer gets that body (§6.1 / §6.8 item 1:
// it answers 501 — TestK8TreeWrittenCompiledNoScopeIs501 pins that very input), so the
// subject is now the tree's body the peer itself installs at app/s0-tree, declaring a
// max_scope (the twin), then re-installed declaring nothing.
func TestS0HandlerDeclaringNothingServesNothing(t *testing.T) {
	f := newRG(t)
	p := f.p
	L := p.identity
	p.store.Bind("/"+p.localPeer+"/app/x", mustEntity("primitive/any", cbor.NewMap(cbor.Entry("v", cbor.Uint(1)))))
	all := cbor.NewMap(
		cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"*", "/*/*"}, nil)),
		cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
	)
	tok := r56Token(t, L, f.y, L.PeerID(), nil, all)
	inc := make(Included)
	for _, e := range []Entity{L.PeerEntity(), f.y.PeerEntity(), tok, L.SignEntity(tok)} {
		inc.Add(e)
	}
	const rel = "app/s0-tree"
	get := func() outcome {
		return r4Run(p, MakeExecute("s0", "/"+p.localPeer+"/"+rel, "get", EmptyParams(),
			withAuthor(f.y.IdentityHash()), withCapability(tok.Hash), withResource(ResourceTarget("app/x"))), inc, f.y)
	}
	s0InstallTree(t, p, rel, func() cbor.Value {
		return valList(grantSpec{handlers: []string{rel}, operations: []string{"get", "put"},
			resources: []string{"*", "/*/*"}}.toCbor())
	})
	if o := get(); o.status != 200 {
		t.Fatalf("admit twin: with the declared max_scope the covered get answers %d %q", o.status, ocCode(o))
	}
	s0InstallTree(t, p, rel, nil)
	r4Expect(t, get(), 403, "capability_denied", "a handler declaring nothing served a covered caller")
}
