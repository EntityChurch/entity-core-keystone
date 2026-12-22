package peer

// R-c of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — the serve bound (§6.3 serve_bound,
// 0.8.3.2). (The default self-grant it fell back to, §6.8 0.8.2.3, is deleted by
// revision 14 S-15.)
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
	// Core -F Am. 5 F17: the peer's own register is the explicit own-act state
	// (peerActHandlers); a null capability is no authority (403 capability_denied).
	if out := p.peerActHandlers("register", "system/handler/"+pattern, req); out.status != 200 {
		t.Fatalf("register %s: status %d", pattern, out.status)
	}
}

// (DELETED 2026-10-12 with the default self-grant, revision 14 S-15:
// TestRcBootstrapTreeTakesTheDefaultSelfGrant, TestRcDefaultSelfGrantShape,
// TestRcRegisterWithNoScopeTakesTheDefault. Their inverses are rev14_test.go's
// TestRev14BuiltinsDeclareTheirScope and TestRev14OwnRegistrationGetsNoDefault.)

// An EXPLICIT empty scope is kept ("MAY be empty").
// PLANT: treat an empty internal_scope as absent.
// REWRITTEN 2026-12-07 (K-07f-1 K9): the handler carries an expression_path. §6.2's "MAY be
// empty" is for a register at a caller's request and for an entity-native handler; the
// peer's own register of a COMPILED handler with an empty grant scope writes no grant.
func TestRcRegisterWithExplicitEmptyScopeKeepsIt(t *testing.T) {
	p, err := NewPeer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	registerDemo(t, p, "app/rc-empty", cbor.Entry("internal_scope", cbor.Value{Kind: cbor.KindArray}),
		cbor.Entry("expression_path", cbor.Text("app/rc-empty-expr")))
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
// REWRITTEN 2026-12-07 (K-07f-1 K9): entity-native (an expression_path), so the own
// register still writes its (empty) grant; a compiled one with an empty scope gets none.
func TestRcServeBoundDefaultsToOwnGrant(t *testing.T) {
	p, err := NewPeer(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	registerDemo(t, p, "app/rc-own", cbor.Entry("internal_scope", cbor.Value{Kind: cbor.KindArray}),
		cbor.Entry("expression_path", cbor.Text("app/rc-own-expr")))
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
	// (system/tree declares max_scope since revision 14, so the subject is a handler
	// with no declared bound.)
	registerDemo(t, p, "app/rc-nogrant", cbor.Entry("internal_scope", cbor.Value{Kind: cbor.KindArray}))
	p.store.Unbind(grantPathFor(p.localPeer, "app/rc-nogrant"))
	if _, ok := p.serveBound("app/rc-nogrant"); ok {
		t.Fatal("serveBound answered a bound for a handler with no own grant")
	}
}

// Proposal §7 case (3), "reach never authorizes", is an R-a property — it needs
// check_caller_path, which intersects the bound with the caller. It lands with R-a.
// Case (4), standing authority, is N/A: this peer has no continuation extension.
