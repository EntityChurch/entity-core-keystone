package peer

// An empty own grant serves nothing (§6.8 0.8.3.26: a handler with no `max_scope` is
// bounded by its own grant; §6.2: a handler declaring nothing gets an empty grant).
// The serve bound of such a handler is `[]`, and `[]` admits no path — it is never
// read as "no ceiling".

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// stripMaxScope rebinds the tree handler's entity without `max_scope`, so the tree
// declares nothing: its serve bound falls to its own grant, and since 2026-12-07 it has
// none (an empty grant scope receives no grant, §6.2 0.8.3.27), so the bound admits nothing.
func stripMaxScope(t *testing.T, p *Peer) {
	t.Helper()
	path := "/" + p.localPeer + "/system/tree"
	h, ok := p.store.GetAt(path)
	if !ok {
		t.Fatal("no tree handler entity")
	}
	var kept []cbor.Pair
	for _, kv := range h.Data.Map {
		if kv.Key.Kind == cbor.KindText && kv.Key.Text == "max_scope" {
			continue
		}
		kept = append(kept, kv)
	}
	p.store.Bind(path, mustEntity(h.Type, cbor.NewMap(kept...)))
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
	registerDemo(t, p, "app/s0-empty", cbor.Entry("internal_scope", cbor.Value{Kind: cbor.KindArray}))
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
	get := func() outcome {
		return r4Run(p, MakeExecute("s0", "/"+p.localPeer+"/system/tree", "get", EmptyParams(),
			withAuthor(f.y.IdentityHash()), withCapability(tok.Hash), withResource(ResourceTarget("app/x"))), inc, f.y)
	}
	if o := get(); o.status != 200 {
		t.Fatalf("admit twin: with the declared max_scope the covered get answers %d %q", o.status, ocCode(o))
	}
	stripMaxScope(t, p)
	r4Expect(t, get(), 403, "capability_denied", "a handler declaring nothing served a covered caller")
}
