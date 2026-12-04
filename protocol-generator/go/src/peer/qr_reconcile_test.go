package peer

// Q-R of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — the cohort reconciliation
// after the first port (2026-10-03). One reading for all five M1 peers, on the `.23`
// grant type (§3.6): on `system/capability/grant-entry`, `handlers`, `resources` and
// `operations` are REQUIRED; `peers`, `constraints`, `allowances` OPTIONAL; on a scope
// `include` is required and `exclude` optional; §1 makes a present `null` on an
// OPTIONAL field absent — and on nothing required.
//
// Every row is DRIVEN OVER THE WIRE (a listening responder, a real socket); each test
// carries its antecedent control (the same request with the defect removed is admitted).
//
// WAS on go (2026-10-03, this file against the first-port HEAD tree, scratch copy):
//   R1 `peers: null`, `handlers/operations.exclude: null` → 200 at mint, and `peers:
//      null` admitted at dispatch (already). BUT `peers: {include:[p], exclude: null}`
//      → 400 invalid_request at configure/request/delegate (mintPeersRefusal read the
//      null side as "not an array").
//   R2 a MISSING handlers/operations/resources → STORED/MINTED 200 at all three (read
//      as the empty readable scope; the subset bound passed vacuously); a missing
//      `resources` ADMITTED a resource-less dispatch (200); missing handlers/operations
//      → 403 at dispatch (already). A `null` required dimension → 400 / 403 (already).
//   R3 `grants` absent, `7`, `{}`, `null` → 200 at all three (read as []: an empty token
//      minted, an empty entry stored). `grants: [7]` / `["x"]` → 400 (already).
//   R4 one grant with both defects → 400 invalid_request (already); the defects in TWO
//      grants, non-canonical `peers` first → 400 unsupported_key_type (the peers form
//      test answered before a later grant's readability was read).
//   R5 Base58(0x01 0x00 ‖ 1 / 8 / 31 bytes) — 3, 13, 44 chars — STORED 200.
//   R6 every row already 403 (go's first port checked `resources` up front); now one
//      up-front predicate for every dimension.
//   R7 every row 403 except `child [readable, resources missing]` → 200 (the R2 defect).
//   R8 a SIGNED non-connect EXECUTE with a valid capability on a never-handshaken AND a
//      half-open connection was SERVED: tree get 200, capability get 501.
//
// PLANTS (output/plant_copy.py, scratch copies):
//   R1p a null `peers` read as unreadable                 → TestQRR1NullOptionalIsAbsent
//   R2p a missing required dimension read as empty         → TestQRR2MissingRequiredDimensionIsUnreadable
//   R6p readability checked only inside matching           → TestQRR6UnreadableDimensionSatisfiesNothing
//   R7p drop the unreadable grant / side and continue      → TestQRR7ChainWithUnreadableLinkFails
//   R8p serve a signed pre-handshake EXECUTE               → TestQRR8PreHandshakeSignedExecuteIs401

import (
	"net"
	"testing"

	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

type qrFix struct {
	t         *testing.T
	responder *Peer
	ln        *Listener
	x         Identity // the ordinary client
	ccX       *ClientConnection
	ccSelf    *ClientConnection // authenticated as the responder's own identity (delegate)
	uriCap    string
}

func newQR(t *testing.T, seed byte) *qrFix {
	t.Helper()
	responder, err := NewPeer(fixedSeed(seed), WithOpenGrants())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := responder.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := MakeIdentity(fixedSeed(seed + 1))
	f := &qrFix{t: t, responder: responder, ln: ln, x: x, uriCap: "/" + responder.LocalPeer() + "/system/capability"}
	f.ccX = f.dial(x)
	f.ccSelf = f.dial(responder.identity)
	return f
}

func (f *qrFix) close() { f.ccX.Close(); f.ccSelf.Close(); f.ln.Close() }

func (f *qrFix) dial(id Identity) *ClientConnection {
	cc, err := Dial("127.0.0.1", f.ln.Port())
	if err != nil {
		f.t.Fatal(err)
	}
	if err := cc.Handshake(id); err != nil {
		f.t.Fatalf("handshake: %v", err)
	}
	return cc
}

// mint sends configure / request / delegate with `grants` set to the given value
// (nil = the key is absent).
func (f *qrFix) mint(op string, grants *cbor.Value) (uint64, string) {
	f.t.Helper()
	var pairs []cbor.Pair
	cc, id := f.ccX, f.x
	typ := ""
	switch op {
	case "configure":
		typ = "system/capability/policy-entry"
		pairs = append(pairs, cbor.Entry("peer_pattern", cbor.Text(parkedPattern())))
	case "request":
		typ = "system/capability/request"
	case "delegate":
		typ = "system/capability/delegate-request"
		cc, id = f.ccSelf, f.responder.identity
		pairs = append(pairs, cbor.Entry("parent", cbor.Bytes(f.ccSelf.capability.Hash)))
	}
	if grants != nil {
		pairs = append(pairs, cbor.Entry("grants", *grants))
	}
	r, ok := cc.Execute(id, f.uriCap, op, mustEntity(typ, cbor.NewMap(pairs...)))
	if !ok {
		f.t.Fatalf("%s: no response", op)
	}
	return ResponseStatus(r), responseCode(r)
}

// peerFor is the `peers` value a grant at `op` may carry inside the caller's cap.
func (f *qrFix) peerFor(op string) string {
	if op == "delegate" {
		return f.responder.LocalPeer()
	}
	return f.x.PeerID()
}

// qrGrant: every required dimension `*`-wide (inside the open-grants cap), `peers`
// set to `peer`; then each override replaces (or, with a nil value, removes) a key.
func qrGrant(peer string, over map[string]*cbor.Value) cbor.Value {
	// resources `*` (local frame): inside the open-grants cap AND the owner cap (delegate).
	base := []cbor.Pair{
		cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("peers", scopeCbor([]string{peer}, nil)),
	}
	var out []cbor.Pair
	seen := map[string]bool{}
	for _, p := range base {
		seen[p.Key.Text] = true
		if v, ok := over[p.Key.Text]; ok {
			if v != nil {
				out = append(out, cbor.Entry(p.Key.Text, *v))
			}
			continue
		}
		out = append(out, p)
	}
	for k, v := range over {
		if !seen[k] && v != nil {
			out = append(out, cbor.Entry(k, *v))
		}
	}
	return cbor.NewMap(out...)
}

func one(k string, v *cbor.Value) map[string]*cbor.Value { return map[string]*cbor.Value{k: v} }

// dispatchUnder presents `leaf` (plus any further chain links in `extra`) as the
// capability of a signed `get` at the responder's own system/tree — no `resource` —
// on x's established connection.
func (f *qrFix) dispatchUnder(leaf Entity, extra ...Entity) (uint64, string) {
	f.t.Helper()
	exec := MakeExecute(f.ccX.nextRequestID(), "/"+f.responder.LocalPeer()+"/system/tree", "get", EmptyParams(),
		withAuthor(f.x.IdentityHash()), withCapability(leaf.Hash))
	inc := append([]Entity{exec, leaf, f.responder.identity.PeerEntity(), f.x.PeerEntity(), f.x.SignEntity(exec)}, extra...)
	r, ok := f.ccX.send(NewEnvelope(inc[0], inc[1:]...))
	if !ok {
		f.t.Fatal("no response")
	}
	return ResponseStatus(r), responseCode(r)
}

// rootCap is a capability minted and signed by the responder, granted to x.
func (f *qrFix) rootCap(grants ...cbor.Value) (Entity, Entity) {
	return f.responder.mintToken(f.x.IdentityHash(), valList(grants...), nil, nil)
}

func ptr(v cbor.Value) *cbor.Value { return &v }

// ── R1 ──────────────────────────────────────────────────────────────────────

func TestQRR1NullOptionalIsAbsent(t *testing.T) {
	f := newQR(t, 0x51)
	defer f.close()
	null := ptr(cbor.Null())
	exNull := ptr(cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", cbor.Null())))
	for _, op := range []string{"configure", "request", "delegate"} {
		pf := f.peerFor(op)
		// antecedent: the base grant, and the base grant with `peers` ABSENT
		if s, c := f.mint(op, ptr(valList(qrGrant(pf, nil)))); s != 200 {
			t.Fatalf("antecedent: %s of the base grant: %d %q", op, s, c)
		}
		if s, c := f.mint(op, ptr(valList(qrGrant(pf, one("peers", nil))))); s != 200 {
			t.Errorf("antecedent: %s with peers absent: %d %q, want 200", op, s, c)
		}
		rows := []struct {
			what  string
			grant cbor.Value
		}{
			{"peers: null", qrGrant(pf, one("peers", null))},
			{"handlers.exclude: null", qrGrant(pf, one("handlers", exNull))},
			{"operations.exclude: null", qrGrant(pf, one("operations", exNull))},
			{"peers.exclude: null", qrGrant(pf, one("peers", ptr(cbor.NewMap(cbor.Entry("include", strList(pf)), cbor.Entry("exclude", cbor.Null())))))},
		}
		for _, r := range rows {
			if s, c := f.mint(op, ptr(valList(r.grant))); s != 200 {
				t.Errorf("%s / %s: %d %q, want 200 (a null optional field is absent)", op, r.what, s, c)
			}
		}
	}
	// dispatch: `peers: null` takes the default {include:[local]}, which covers this
	// local dispatch; the control `peers: 7` (present, unreadable) does not.
	L := f.responder.LocalPeer()
	for _, r := range []struct {
		what   string
		grant  cbor.Value
		status uint64
	}{
		{"antecedent: peers absent", qrGrant(L, one("peers", nil)), 200},
		{"peers: null", qrGrant(L, one("peers", null)), 200},
		{"operations.exclude: null", qrGrant(L, one("operations", exNull)), 200},
		{"control: peers: 7", qrGrant(L, one("peers", ptr(cbor.Uint(7)))), 403},
	} {
		tok, sig := f.rootCap(r.grant)
		if s, c := f.dispatchUnder(tok, sig); s != r.status {
			t.Errorf("dispatch / %s: %d %q, want %d", r.what, s, c, r.status)
		}
	}
}

// ── R2 ──────────────────────────────────────────────────────────────────────

func TestQRR2MissingRequiredDimensionIsUnreadable(t *testing.T) {
	f := newQR(t, 0x53)
	defer f.close()
	null := ptr(cbor.Null())
	for _, op := range []string{"configure", "request", "delegate"} {
		pf := f.peerFor(op)
		if s, c := f.mint(op, ptr(valList(qrGrant(pf, nil)))); s != 200 {
			t.Fatalf("antecedent: %s of the full grant: %d %q", op, s, c)
		}
		for _, dim := range []string{"handlers", "operations", "resources"} {
			if s, c := f.mint(op, ptr(valList(qrGrant(pf, one(dim, nil))))); s != 400 || c != "invalid_request" {
				t.Errorf("%s / %s MISSING: %d %q, want 400 invalid_request", op, dim, s, c)
			}
			if s, c := f.mint(op, ptr(valList(qrGrant(pf, one(dim, null))))); s != 400 || c != "invalid_request" {
				t.Errorf("%s / %s: null: %d %q, want 400 invalid_request (null on a REQUIRED field is not absent)", op, dim, s, c)
			}
		}
	}
	L := f.responder.LocalPeer()
	tok, sig := f.rootCap(qrGrant(L, nil))
	if s, c := f.dispatchUnder(tok, sig); s != 200 {
		t.Fatalf("antecedent: dispatch under the full grant: %d %q", s, c)
	}
	for _, dim := range []string{"handlers", "operations", "resources"} {
		for _, v := range []*cbor.Value{nil, null} {
			tok, sig := f.rootCap(qrGrant(L, one(dim, v)))
			if s, c := f.dispatchUnder(tok, sig); s != 403 || c != "capability_denied" {
				t.Errorf("dispatch / %s %s: %d %q, want 403 capability_denied (the grant satisfies nothing)",
					dim, map[bool]string{true: "missing", false: "null"}[v == nil], s, c)
			}
		}
	}
}

// ── R3 ──────────────────────────────────────────────────────────────────────

func TestQRR3GrantsShape(t *testing.T) {
	f := newQR(t, 0x55)
	defer f.close()
	for _, op := range []string{"configure", "request", "delegate"} {
		// antecedent: an empty array is a valid grants value (configure's
		// withdrawal form, §6.2 CAP-2; an empty token at request/delegate).
		if s, c := f.mint(op, ptr(valList())); s != 200 {
			t.Errorf("antecedent: %s grants: []: %d %q, want 200", op, s, c)
		}
		for _, r := range []struct {
			what string
			v    *cbor.Value
		}{
			{"grants: [7]", ptr(valList(cbor.Uint(7)))},
			{"grants: [\"x\"]", ptr(valList(cbor.Text("x")))},
			{"grants absent", nil},
			{"grants: 7", ptr(cbor.Uint(7))},
			{"grants: {} (a map)", ptr(cbor.NewMap())},
			{"grants: null", ptr(cbor.Null())},
		} {
			if s, c := f.mint(op, r.v); s != 400 || c != "invalid_request" {
				t.Errorf("%s / %s: %d %q, want 400 invalid_request", op, r.what, s, c)
			}
		}
	}
}

// ── R4 ──────────────────────────────────────────────────────────────────────

func TestQRR4ReadabilityBeforePeersForm(t *testing.T) {
	f := newQR(t, 0x57)
	defer f.close()
	for _, op := range []string{"configure", "request", "delegate"} {
		pf := f.peerFor(op)
		var shaOf Identity = f.x
		if op == "delegate" {
			shaOf = f.responder.identity
		}
		sha := ptr(scopeCbor([]string{sha256Form(shaOf)}, nil))
		// controls: each defect alone answers its own code
		if s, c := f.mint(op, ptr(valList(qrGrant(pf, one("peers", sha))))); s != 400 || c != "unsupported_key_type" {
			t.Errorf("control: %s / non-canonical peers alone: %d %q, want 400 unsupported_key_type", op, s, c)
		}
		if s, c := f.mint(op, ptr(valList(qrGrant(pf, one("operations", ptr(cbor.Uint(7))))))); s != 400 || c != "invalid_request" {
			t.Errorf("control: %s / unreadable operations alone: %d %q, want 400 invalid_request", op, s, c)
		}
		// both: readability answers first
		both := qrGrant(pf, map[string]*cbor.Value{"operations": ptr(cbor.Uint(7)), "peers": sha})
		if s, c := f.mint(op, ptr(valList(both))); s != 400 || c != "invalid_request" {
			t.Errorf("%s / unreadable operations + non-canonical peers: %d %q, want 400 invalid_request", op, s, c)
		}
		// both, in two grants, the non-canonical one FIRST: still readability first
		if s, c := f.mint(op, ptr(valList(qrGrant(pf, one("peers", sha)), qrGrant(pf, one("resources", nil))))); s != 400 || c != "invalid_request" {
			t.Errorf("%s / [non-canonical peers grant, missing-resources grant]: %d %q, want 400 invalid_request", op, s, c)
		}
	}
}

// ── R5 ──────────────────────────────────────────────────────────────────────

func TestQRR5ShortBase58PeerPattern(t *testing.T) {
	f := newQR(t, 0x59)
	defer f.close()
	configure := func(pp string) (uint64, string) {
		params := mustEntity("system/capability/policy-entry", cbor.NewMap(
			cbor.Entry("peer_pattern", cbor.Text(pp)), cbor.Entry("grants", valList())))
		r, ok := f.ccX.Execute(f.x, f.uriCap, "configure", params)
		if !ok {
			t.Fatal("no response")
		}
		return ResponseStatus(r), responseCode(r)
	}
	short := func(n int) string {
		d := make([]byte, n)
		for i := range d {
			d[i] = byte(0xA0 + i)
		}
		s := entitycore.PeerID{KeyType: entitycore.KeyTypeEd25519, HashType: entitycore.HashTypeIdentity, Digest: d}.Format()
		// It decodes in Ed25519's canonical hash_type, with a digest that is not
		// in_declared_form (V-1). is_peer_id's floor is no longer asked at configure
		// (post-0.8.3.24 rev 1, X-7), so it is step 4: 400 unsupported_key_type.
		if _, err := entitycore.ParsePeerID(s); len(s) >= 46 || err != nil {
			t.Fatalf("fixture: %q (len %d) is not a short decoding Base58 string", s, len(s))
		}
		return s
	}
	// antecedent: the client's own canonical peer-id stores
	if s, c := configure(f.x.PeerID()); s != 200 {
		t.Fatalf("antecedent: configure at a canonical Base58 peer-id: %d %q", s, c)
	}
	// RE-POINTED (post-0.8.3.24 rev 1, X-7, 2026-10-05): R5 answered 400
	// invalid_request by the is_peer_id floor; X-7's order does not ask it, and a
	// decoding value in a form §1.5 does not admit is 400 unsupported_key_type.
	for _, n := range []int{1, 8, 31} {
		pp := short(n)
		if s, c := configure(pp); s != 400 || c != "unsupported_key_type" {
			t.Errorf("Base58 %q (len %d, decodes, not in_declared_form): %d %q, want 400 unsupported_key_type", pp, len(pp), s, c)
		}
	}
	// the hex test runs before the decode test: a 66-char lowercase-hex string is
	// classified as hex even where every character is also Base58 — and since X-1 the
	// hex form is `00` + 64 hex, so 66 × 'a' is 400 invalid_request (it was STORED).
	hexAlsoB58 := ""
	for i := 0; i < 66; i++ {
		hexAlsoB58 += "a"
	}
	if s, c := configure(hexAlsoB58); s != 400 || c != "invalid_request" {
		t.Errorf("66 × 'a' (lowercase hex not 00-prefixed, also Base58 alphabet): %d %q, want 400 invalid_request", s, c)
	}
}

// ── R6 ──────────────────────────────────────────────────────────────────────

func TestQRR6UnreadableDimensionSatisfiesNothing(t *testing.T) {
	f := newQR(t, 0x5B)
	defer f.close()
	star := func(dim string, v *cbor.Value) cbor.Value {
		g := cbor.NewMap(
			cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
		)
		if dim != "resources" {
			g.Map = append(g.Map, cbor.Entry("resources", scopeCbor([]string{"*", "/*/*"}, nil)))
		}
		if dim == "resources" && v != nil {
			g.Map = append(g.Map, cbor.Entry("resources", *v))
		}
		if dim == "peers" {
			g.Map = append(g.Map, cbor.Entry("peers", *v))
		}
		return g
	}
	tok, sig := f.rootCap(star("", nil))
	if s, c := f.dispatchUnder(tok, sig); s != 200 {
		t.Fatalf("antecedent: the readable grant: %d %q", s, c)
	}
	rows := []struct {
		what string
		dim  string
		v    *cbor.Value
	}{
		{"resources: 7 (go's input)", "resources", ptr(cbor.Uint(7))},
		{"resources {include:[*], exclude:\"x\"}", "resources", ptr(cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", cbor.Text("x"))))},
		{"resources {include:[*], exclude:[7]}", "resources", ptr(cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", valList(cbor.Uint(7)))))},
		{"resources {exclude:[x]} (no include)", "resources", ptr(cbor.NewMap(cbor.Entry("exclude", strList("x"))))},
		{"peers {include:[*], exclude:[\"not-a-peer\"]}", "peers", ptr(cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", strList("not-a-peer"))))},
	}
	for _, r := range rows {
		tok, sig := f.rootCap(star(r.dim, r.v))
		if s, c := f.dispatchUnder(tok, sig); s != 403 || c != "capability_denied" {
			t.Errorf("%s, EXECUTE with no resource: %d %q, want 403 capability_denied", r.what, s, c)
		}
	}
	// The unreadable grant does not poison its neighbours: beside a readable grant,
	// the readable one still authorizes (readability is per GRANT).
	tok, sig = f.rootCap(star("resources", ptr(cbor.Uint(7))), star("", nil))
	if s, c := f.dispatchUnder(tok, sig); s != 200 {
		t.Errorf("antecedent: [unreadable grant, readable grant]: %d %q, want 200", s, c)
	}
}

// ── R7 ──────────────────────────────────────────────────────────────────────

func TestQRR7ChainWithUnreadableLinkFails(t *testing.T) {
	f := newQR(t, 0x5D)
	defer f.close()
	// resources span every peer's frame: the child link's granter is x, so its `*`
	// canonicalizes to /x/* (§5.5a per-link frame) and needs the parent's /*/*.
	allRes := ptr(scopeCbor([]string{"*", "/*/*"}, nil))
	with := func(k string, v *cbor.Value) cbor.Value {
		return qrGrant("*", map[string]*cbor.Value{"resources": allRes, k: v})
	}
	readable := qrGrant("*", one("resources", allRes))
	opsExclDelete := with("operations", ptr(cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", cbor.Text("delete")))))
	opsExcl7 := with("operations", ptr(cbor.NewMap(cbor.Entry("include", strList("*")), cbor.Entry("exclude", valList(cbor.Uint(7))))))
	noResources := qrGrant("*", one("resources", nil))
	// chain: root (responder → x, parentGrants) ← child (x → x, childGrants)
	drive := func(parentGrants, childGrants []cbor.Value) (uint64, string) {
		root, rootSig := f.rootCap(parentGrants...)
		child := mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(f.x.IdentityHash())),
			cbor.Entry("grantee", cbor.Bytes(f.x.IdentityHash())),
			cbor.Entry("grants", valList(childGrants...)),
			cbor.Entry("created_at", cbor.Uint(nowMillis())),
			cbor.Entry("parent", cbor.Bytes(root.Hash)),
		))
		return f.dispatchUnder(child, f.x.SignEntity(child), root, rootSig)
	}
	if s, c := drive([]cbor.Value{readable}, []cbor.Value{readable}); s != 200 {
		t.Fatalf("antecedent: readable parent, readable child: %d %q", s, c)
	}
	for _, r := range []struct {
		what          string
		parent, child []cbor.Value
	}{
		{"parent operations.exclude: \"delete\", child `*`", []cbor.Value{opsExclDelete}, []cbor.Value{readable}},
		{"parent operations.exclude: [7], child `*`", []cbor.Value{opsExcl7}, []cbor.Value{readable}},
		{"parent resources missing, child `*`", []cbor.Value{noResources}, []cbor.Value{readable}},
		{"child [readable, operations.exclude: [7]]", []cbor.Value{readable}, []cbor.Value{readable, opsExcl7}},
		{"child [readable, resources missing]", []cbor.Value{readable}, []cbor.Value{readable, noResources}},
		{"child [operations.exclude: \"delete\"]", []cbor.Value{readable}, []cbor.Value{opsExclDelete}},
	} {
		if s, c := drive(r.parent, r.child); s != 403 || c != "capability_denied" {
			t.Errorf("%s: %d %q, want 403 capability_denied (scope_subset fails; the chain does not verify)", r.what, s, c)
		}
	}
}

// ── R8 ──────────────────────────────────────────────────────────────────────

func TestQRR8PreHandshakeSignedExecuteIs401(t *testing.T) {
	f := newQR(t, 0x5F)
	defer f.close()
	L := f.responder.LocalPeer()
	other, _ := MakeIdentity(fixedSeed(0x60))
	// A fully signed EXECUTE carrying x's VALID handshake capability.
	signed := func(rid, uri string) Envelope {
		exec := MakeExecute(rid, uri, "get", EmptyParams(),
			withAuthor(f.x.IdentityHash()), withCapability(f.ccX.capability.Hash))
		return NewEnvelope(exec, f.ccX.capability, f.ccX.granterPeer, f.x.PeerEntity(), f.ccX.capSignature, f.x.SignEntity(exec))
	}
	// antecedent: the same request on the established connection is served
	if r, ok := f.ccX.send(signed(f.ccX.nextRequestID(), "/"+L+"/system/tree")); !ok || ResponseStatus(r) != 200 {
		t.Fatalf("antecedent: signed get on the established connection: %d %q", ResponseStatus(r), responseCode(r))
	}
	rows := []struct {
		what, uri string
		status    uint64
		code      string
	}{
		{"own namespace, absolute", "/" + L + "/system/tree", 401, "authentication_failed"},
		{"own namespace, relative", "system/tree", 401, "authentication_failed"},
		{"own namespace, capability handler", "/" + L + "/system/capability", 401, "authentication_failed"},
		// Q-5's invalid-path row and the foreign-namespace row still answer first.
		{"invalid path (Q-5)", "/foo/system/tree", 400, "invalid_path"},
		{"foreign namespace", "/" + other.PeerID() + "/system/tree", 400, "invalid_request"},
	}
	run := func(state string, raw net.Conn) {
		for i, r := range rows {
			rid := "r8-" + state + "-" + itoa(i)
			a := rxSend(t, raw, frameOf(t, signed(rid, r.uri)))
			if !a.got || a.status != r.status || a.code != r.code || a.rid != rid {
				t.Errorf("%s / signed %s (%s): %s, want %d %s", state, r.what, r.uri, a, r.status, r.code)
			}
		}
	}
	// never handshaken
	raw, err := net.Dial("tcp", f.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	run("pre-hello", raw)
	// half-open: hello answered, authenticate never sent
	half, err := net.Dial("tcp", f.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer half.Close()
	hello := mustEntity("system/protocol/connect/hello", cbor.NewMap(
		cbor.Entry("peer_id", cbor.Text(f.x.PeerID())),
		cbor.Entry("nonce", cbor.Bytes(randomBytes(32))),
		cbor.Entry("protocols", strList("entity-core/1.0")),
		cbor.Entry("timestamp", cbor.Uint(nowMillis())),
		cbor.Entry("hash_formats", strList("ecfv1-sha256")),
		cbor.Entry("key_types", strList("ed25519")),
	))
	if a := rxSend(t, half, frameOf(t, NewEnvelope(MakeExecute("h", "system/protocol/connect", "hello", hello)))); a.status != 200 {
		t.Fatalf("half-open: hello answered %s", a)
	}
	run("half-open", half)
}
