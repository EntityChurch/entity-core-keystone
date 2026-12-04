package peer

// Q-1 / Q-2 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1.
//
// Q-2 (the post-0.8.3.23 proposal's P-2): `configure`, `request` and `delegate`
// refuse a requested grant any of whose dimensions is unreadable (§5.2
// scope_readable), or whose `constraints`/`allowances` is present, not null and not a
// map — 400 invalid_request, BEFORE the subset bound, so 403 scope_exceeds_authority
// is only real excess. A `peers` element that decodes and is not canonical stays 400
// unsupported_key_type. DRIVEN OVER THE WIRE: an open-grants responder (the caller's
// capability is `*` on every dimension), a handshaken client, `cc.Execute` per row.
// `delegate` is same-peer-only here (501 for another author), so its client
// authenticates AS the responder's own identity.
//
// BEFORE (2026-10-03, this file driven against the HEAD tree in a scratch copy):
// at request AND delegate a NON-MAP operations/handlers/resources/peers, and an
// operations map with no `include`, MINTED 200 (an empty scope passed the subset
// bound vacuously); an ill-typed side (`exclude:"delete"`, `include:[7]`) and a
// non-map constraints/allowances answered 403 scope_exceeds_authority; a
// `handlers.exclude: null` answered 403 (over-denial). configure STORED every
// ill-typed row 200 except the `peers` element rows (already 400).
//
// configure has no subset bound (§6.2 states none), so the 403 control row is
// not applicable there; it is asserted to store (200) instead, which pins that the
// readability refusal is not a hidden bound.
//
// PLANTS (each must redden TestQ2MintRefusesUnreadableGrant):
//   M1 readability after the subset bound   → the ill-typed rows at request/delegate go 403
//   M2 readability skipped for `operations` → its three rows go 403 (request/delegate) / 200 (configure)
//   M3 null treated as ill-typed            → the `constraints: null` row goes 400
//
// BEFORE for Q-1 (same drive): `peers: null` denied the local target (no default);
// a non-map dimension as the CHILD of a `*` parent was ATTENUATED (true) on all four
// dimensions; a non-map `resources` ADMITTED a resource-less dispatch; `exclude:
// null` denied. Dispatch on a non-map operations/handlers/peers already denied.
//
// Q-1 (P-1, built at 0.8.3.23 — re-confirmed here, TestQ1ScopeReadability): a present
// null constraints/allowances is ABSENT in grant_subset; an ABSENT `peers` takes its
// default; a PRESENT non-map dimension is unreadable and takes no default — at
// check_permission and on BOTH sides of scope_subset. Plus the proposal's predicate as
// written: an `exclude: null` is readable, and a map with no `include` is not.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// q2Grant is a well-typed grant inside the open-grants `*` cap, with `key` replaced
// by `v` (nil v = the key is removed).
func q2Grant(peer, key string, v *cbor.Value) cbor.Value {
	base := []cbor.Pair{
		cbor.Entry("handlers", scopeCbor([]string{"system/tree"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"get"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"app/*"}, nil)),
		cbor.Entry("peers", scopeCbor([]string{peer}, nil)),
	}
	var out []cbor.Pair
	replaced := false
	for _, p := range base {
		if p.Key.Text == key {
			replaced = true
			if v != nil {
				out = append(out, cbor.Entry(key, *v))
			}
			continue
		}
		out = append(out, p)
	}
	if !replaced && v != nil {
		out = append(out, cbor.Entry(key, *v))
	}
	return cbor.NewMap(out...)
}

type q2Row struct {
	what   string
	grant  func(x string) cbor.Value
	status uint64
	code   string
}

func q2Rows(sha string) []q2Row {
	m := func(pairs ...cbor.Pair) *cbor.Value { v := cbor.NewMap(pairs...); return &v }
	set := func(key string, v cbor.Value) func(string) cbor.Value {
		return func(x string) cbor.Value { return q2Grant(x, key, &v) }
	}
	return []q2Row{
		{"non-map operations", set("operations", cbor.Text("get")), 400, "invalid_request"},
		{"operations.exclude: \"delete\"", set("operations", *m(cbor.Entry("include", strList("*")), cbor.Entry("exclude", cbor.Text("delete")))), 400, "invalid_request"},
		{"operations.include: [7]", set("operations", *m(cbor.Entry("include", valList(cbor.Uint(7))))), 400, "invalid_request"},
		{"non-map handlers", set("handlers", cbor.Uint(1)), 400, "invalid_request"},
		{"non-map resources", set("resources", strList("app/*")), 400, "invalid_request"},
		{"non-map peers", set("peers", cbor.Text("*")), 400, "invalid_request"},
		{"peers.include: [\"foo/*\"]", set("peers", *m(cbor.Entry("include", strList("foo/*")))), 400, "invalid_request"},
		{"non-map constraints", set("constraints", cbor.Uint(5)), 400, "invalid_request"},
		{"non-map allowances", set("allowances", cbor.Text("quota")), 400, "invalid_request"},
		// beyond the recipe's list: the predicate's other two arms
		{"operations map with no include", set("operations", *m(cbor.Entry("exclude", strList("delete")))), 400, "invalid_request"},
		{"handlers.exclude: null (readable: null is absent)", set("handlers", *m(cbor.Entry("include", strList("system/tree")), cbor.Entry("exclude", cbor.Null()))), 200, ""},
		{"constraints: null (absent)", set("constraints", cbor.Null()), 200, ""},
		{"peers: null (absent → default)", set("peers", cbor.Null()), 200, ""},
		{"SHA-256-form peers", func(string) cbor.Value { return q2Grant(sha, "", nil) }, 400, "unsupported_key_type"},
		// control: a well-typed grant exceeding the caller — an allowance the `*` cap
		// does not carry (§5.5a) — still meets the bound.
		{"well-typed, exceeds the caller (adds an allowance)", set("allowances", *m(cbor.Entry("quota", cbor.Uint(1)))), 403, "scope_exceeds_authority"},
	}
}

func TestQ2MintRefusesUnreadableGrant(t *testing.T) {
	responder, err := NewPeer(fixedSeed(0xA2), WithOpenGrants())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := responder.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	other, _ := MakeIdentity(fixedSeed(0xA3))
	dial := func(id Identity) *ClientConnection {
		cc, err := Dial("127.0.0.1", ln.Port(), responder.LocalPeer())
		if err != nil {
			t.Fatal(err)
		}
		if err := cc.Handshake(id); err != nil {
			t.Fatalf("handshake: %v", err)
		}
		return cc
	}
	ccOther := dial(other)
	defer ccOther.Close()
	ccSelf := dial(responder.identity) // delegate is same-peer-only (author == local)
	defer ccSelf.Close()
	// request/configure name the other peer; delegate's caller is the responder's
	// own identity, whose owner cap is scoped to the local peer, so its grants do too.
	peerFor := map[string][2]string{
		"configure": {other.PeerID(), sha256Form(other)},
		"request":   {other.PeerID(), sha256Form(other)},
		"delegate":  {responder.LocalPeer(), sha256Form(responder.identity)},
	}
	uri := "/" + responder.LocalPeer() + "/system/capability"

	send := func(op string, g cbor.Value) (uint64, string) {
		var cc *ClientConnection
		var id Identity
		var params Entity
		switch op {
		case "configure":
			cc, id = ccOther, other
			params = mustEntity("system/capability/policy-entry", cbor.NewMap(
				cbor.Entry("peer_pattern", cbor.Text(parkedPattern())), cbor.Entry("grants", valList(g))))
		case "request":
			cc, id = ccOther, other
			params = mustEntity("system/capability/request", cbor.NewMap(cbor.Entry("grants", valList(g))))
		case "delegate":
			cc, id = ccSelf, responder.identity
			params = mustEntity("system/capability/delegate-request", cbor.NewMap(
				cbor.Entry("parent", cbor.Bytes(ccSelf.capability.Hash)), cbor.Entry("grants", valList(g))))
		}
		r, ok := cc.Execute(id, uri, op, params)
		if !ok {
			t.Fatalf("%s: no response", op)
		}
		return ResponseStatus(r), responseCode(r)
	}
	// Antecedent: the base grant mints / stores at all three.
	for _, op := range []string{"configure", "request", "delegate"} {
		if s, c := send(op, q2Grant(peerFor[op][0], "", nil)); s != 200 {
			t.Fatalf("antecedent: %s of the well-typed base grant answered %d %q", op, s, c)
		}
	}
	for _, op := range []string{"configure", "request", "delegate"} {
		for _, r := range q2Rows(peerFor[op][1]) {
			// configure is bounded like request since S-15 (revision 11, 2026-10-11): an
			// entry beyond the caller's capability is 403 scope_exceeds_authority. BEFORE:
			// configure had no subset bound, and this row expected 200.
			wantS, wantC := r.status, r.code
			s, c := send(op, r.grant(peerFor[op][0]))
			if s != wantS || c != wantC {
				t.Errorf("%s / %s: %d %q, want %d %q", op, r.what, s, c, wantS, wantC)
			}
		}
	}
}

// TestQ1ScopeReadability re-confirms P-1 at check_permission and on both sides of
// scope_subset (isAttenuated), in-process.
func TestQ1ScopeReadability(t *testing.T) {
	f := newRG(t)
	L, X := f.p.localPeer, f.x.PeerID()
	tok := func(g cbor.Value) Entity {
		return mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(g))))
	}
	star := func(key string, v *cbor.Value) cbor.Value {
		g := cbor.NewMap(
			cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("resources", scopeCbor([]string{"*", "/*/*"}, nil)),
		)
		if key != "" {
			var out []cbor.Pair
			for _, p := range g.Map {
				if p.Key.Text != key {
					out = append(out, p)
				}
			}
			if v != nil {
				out = append(out, cbor.Entry(key, *v))
			}
			g = cbor.NewMap(out...)
		}
		return g
	}
	permits := func(target string, g cbor.Value) bool {
		exec := MakeExecute("q1", "/"+target+"/app/x", "get", mustEntity("primitive/any", emptyMap()))
		return checkPermission(L, L, exec, tok(g), "/"+L+"/system/tree", nil)
	}
	// ABSENT peers takes its default {include:[local]}: local admitted, foreign not.
	if !permits(L, star("", nil)) || permits(X, star("", nil)) {
		t.Error("absent peers: want local admitted, foreign refused (the §3.6 default)")
	}
	// peers: null is absent (§1) — the same default.
	null := cbor.Null()
	if !permits(L, star("peers", &null)) || permits(X, star("peers", &null)) {
		t.Error("peers: null: want the default (local admitted, foreign refused)")
	}
	// A PRESENT non-map dimension is unreadable and takes NO default — even for the
	// local target the default would have admitted.
	for _, dim := range []string{"peers", "operations", "handlers", "resources"} {
		for _, bad := range []cbor.Value{cbor.Text("*"), cbor.Uint(0), strList("*"), cbor.NewMap(cbor.Entry("exclude", strList("x")))} {
			b := bad
			if permits(L, star(dim, &b)) {
				t.Errorf("present %s = %s: check_permission ADMITTED the local target", dim, hexOf(enc(bad)))
			}
			// subset, unreadable on EITHER side: as the parent of a `*` child, and as
			// a child of a `*` parent (which used to pass vacuously).
			if isAttenuated(L, L, L, tok(star("", nil)), tok(star(dim, &b))) {
				t.Errorf("present %s = %x: a `*` child ATTENUATED from an unreadable parent", dim, enc(bad))
			}
			if isAttenuated(L, L, L, tok(star(dim, &b)), tok(star("", nil))) {
				t.Errorf("present %s = %x: an unreadable child ATTENUATED from a `*` parent", dim, enc(bad))
			}
		}
	}
	// exclude: null is readable (null is absent); the grant still admits.
	ex := cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", cbor.Null()))
	if !permits(L, star("operations", &ex)) {
		t.Error("operations {include:[*], exclude:null}: refused, want admitted (null exclude is absent)")
	}
	// grant_subset: a present null constraints/allowances is absent.
	c1 := cbor.NewMap(cbor.Entry("max_rate", cbor.Uint(1)))
	withCA := func(c, a *cbor.Value) cbor.Value {
		g := star("", nil)
		if c != nil {
			g.Map = append(g.Map, cbor.Entry("constraints", *c))
		}
		if a != nil {
			g.Map = append(g.Map, cbor.Entry("allowances", *a))
		}
		return g
	}
	if !isAttenuated(L, L, L, tok(withCA(&c1, nil)), tok(withCA(&null, &null))) {
		t.Error("parent constraints/allowances null, child constrained: want attenuated (null imposes nothing)")
	}
	if isAttenuated(L, L, L, tok(withCA(&null, nil)), tok(withCA(&c1, nil))) {
		t.Error("child constraints null under a constrained parent: want NOT attenuated (it drops the parent's key)")
	}
}
