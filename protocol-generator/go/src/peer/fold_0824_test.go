package peer

// SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24 (2026-10-05) — the folded text
// 0.8.3.24 against what M1 built from revision 1. Five items, each failing OPEN before:
//
//   V-1 §1.5 "One form per key_type" + §5.2 in_declared_form: a peer-id has the digest
//       length its form fixes (identity-multihash: the public-key size; SHA-256-form:
//       32). §5.4's path guard reads the same test where has_declared_form.
//   V-2 §5.2 grant_readable: a present, non-null, non-map `constraints`/`allowances`
//       makes the grant unreadable at EVERY authority check.
//   V-3 ONE grant_readable at every grant loop: check_path_permission (§6.3, and every
//       listing through check_caller_path) and grant_subset (§5.6, per grant pair).
//   V-4 no rescue of an unreadable grant through the PD-2 target-minted relaxation.
//   V-5 §6.2: a hex peer_pattern of any length other than the active format's → 400
//       invalid_request (row only on go).
//
// WAS on go (before this change, same rows): V1a/V1b/V1g STORED/MINTED 200; V1c 200;
// V1d 400 invalid_request (a foreign namespace, not invalid_path); the Ed448 33 B row
// of V1e likewise; V2a/V2b 200; V2d/V3a listable; V2e/V4 (constraints) admitted; V3b
// covered / chain verified. V1f, V1h, V1i, V2c, V5 green before and after.
//
// PLANTS (scratch copies; see the recipe's SITES ### go):
//   V1p1 drop the length test from InDeclaredForm      → V1 unit, V1a, V1c, V1d, V1g
//   V1p2 length test only for hash_type 0x00            → V1 unit (Ed448 33 B), V1e
//   V2p  drop the constraints/allowances clause         → V2a, V2b, V2d, V2e (V2c green)
//   V3p  skip the `peers` test at the listing site only → V3a (V2d rows stay green)
//   V4p  relaxation before the readability test         → V4a
//   V5p  accept every allocated format's hex length     → V5a

import (
	"bytes"
	"testing"

	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// The oracle corpus's Ed448 vector (crypto-agility key-type-ed448.2.peer_id): the
// canonical (0x02, 0x01) peer_id of NewKeyFromSeed(0x42 × 57).
const ed448VectorPeerID = "3dR1gAppfHXSGMvPRuAfYkkt4P2C1fvnFYpxPBSQP8RLs4"

var ed448VectorPub = []byte{
	0x26, 0x01, 0x85, 0x0d, 0xc7, 0x7a, 0xaf, 0x14, 0x1e, 0x06, 0x5b, 0x2f, 0xe8, 0x3e, 0xcf, 0xe0,
	0x8b, 0x6c, 0x15, 0xba, 0x93, 0x08, 0x86, 0xe9, 0xf1, 0x11, 0xb6, 0xf0, 0xfd, 0x8f, 0x9f, 0x24,
	0x6b, 0x16, 0x7e, 0x03, 0x98, 0xf9, 0x57, 0xdf, 0x61, 0xc9, 0xce, 0xad, 0x93, 0x9c, 0xdf, 0x5b,
	0xc9, 0xfe, 0x43, 0xc9, 0x43, 0x2f, 0x3b, 0x0e, 0x00,
}

// wrongLen re-spells an identity's own peer-id through the peer's encoder with the
// digest lengthened (+1, a trailing 0x00) or shortened (−1).
func wrongLen(t *testing.T, id string, delta int) string {
	t.Helper()
	p, err := entitycore.ParsePeerID(id)
	if err != nil {
		t.Fatal(err)
	}
	d := append([]byte(nil), p.Digest...)
	if delta > 0 {
		d = append(d, 0x00)
	} else {
		d = d[:len(d)-1]
	}
	return entitycore.PeerID{KeyType: p.KeyType, HashType: p.HashType, Digest: d}.Format()
}

func formOf(kt, ht uint64, n int, fill byte) string {
	return entitycore.PeerID{KeyType: kt, HashType: ht, Digest: bytes.Repeat([]byte{fill}, n)}.Format()
}

// ── V-1 ─────────────────────────────────────────────────────────────────────

// TestV1InDeclaredFormLength — is_canonical_peer_id and validate_absolute_path on the
// length axis, plus the positive control (V1i). PLANTS V1p1, V1p2.
func TestV1InDeclaredFormLength(t *testing.T) {
	me, _ := MakeIdentity(fixedSeed(0xA1))
	ed33, ed31 := wrongLen(t, me.PeerID(), +1), wrongLen(t, me.PeerID(), -1)
	ed448long := formOf(0x02, 0x01, 33, 0x42)
	ed448short := formOf(0x02, 0x01, 31, 0x42)
	mldsaLong := formOf(0x03, 0x01, 33, 0x42)
	canon := []struct {
		what string
		id   string
		want bool
	}{
		{"V1a Ed25519 identity, digest 33 B", ed33, false},
		{"V1b Ed25519 identity, digest 31 B", ed31, false},
		{"V1e Ed448 SHA-256-form, digest 33 B", ed448long, false},
		{"V1e Ed448 SHA-256-form, digest 31 B", ed448short, false},
		{"ML-DSA-65 SHA-256-form, digest 33 B", mldsaLong, false},
		{"V1i Ed448 SHA-256-form, digest 32 B", formOf(0x02, 0x01, 32, 0x42), true},
		{"V1i Ed448 oracle vector key-type-ed448.2", ed448VectorPeerID, true},
		{"V1i ML-DSA-65 SHA-256-form, 32 B", formOf(0x03, 0x01, 32, 0x42), true},
	}
	for _, s := range []byte{0x01, 0x51, 0x85, 0xA1, 0xFF} {
		id, _ := MakeIdentity(fixedSeed(s))
		canon = append(canon, struct {
			what string
			id   string
			want bool
		}{"V1i own Ed25519 id", id.PeerID(), true})
	}
	for _, r := range canon {
		if got := isCanonicalPeerID(r.id); got != r.want {
			t.Errorf("is_canonical_peer_id(%s) [%s] = %v, want %v", r.id, r.what, got, r.want)
		}
	}
	if got := entitycore.PeerIDFromPublicKey(ed448VectorPub, entitycore.KeyTypeEd448); got != ed448VectorPeerID {
		t.Errorf("V1i derive_peer_id(Ed448 vector) = %s, want %s", got, ed448VectorPeerID)
	}

	// §5.4's guard. A row under is_peer_id's 46-char floor is refused by that floor
	// whatever the guard does, so it measures nothing about the guard: marked.
	paths := []struct {
		what  string
		seg   string
		valid bool
		floor bool // under 46 chars: refused by is_peer_id, not by the guard
	}{
		{"V1d Ed25519 digest 33 B", ed33, false, false},
		{"V1e Ed448 SHA-256-form digest 33 B", ed448long, false, false},
		{"V1e Ed448 SHA-256-form digest 31 B", ed448short, false, true},
		{"0x04 Reserved identity-form digest 33 B (declared 32)", formOf(0x04, 0x00, 33, 0x42), false, false},
		{"0x09 Reserved identity-form digest 32 B (declared 33)", formOf(0x09, 0x00, 32, 0x42), false, false},
		{"0x09 Reserved identity-form digest 33 B (its declared form)", formOf(0x09, 0x00, 33, 0x42), true, false},
		{"V1f 0x0B (undeclared), digest 33 B", formOf(0x0B, 0x00, 33, 0x42), true, false},
		{"V1f 0x0B (undeclared), digest 40 B", formOf(0x0B, 0x01, 40, 0x42), true, false},
		{"V1f go's fixture 0x00/0x38", uasFixture, true, false},
		{"V1i own Ed25519 id", me.PeerID(), true, false},
	}
	for _, r := range paths {
		if under := len(r.seg) < 46; under != r.floor {
			t.Fatalf("fixture %s is %d chars; floor marker %v is wrong", r.what, len(r.seg), r.floor)
		}
		if got := validAbsolutePath("/" + r.seg + "/system/tree"); got != r.valid {
			t.Errorf("validate_absolute_path [%s] = %v, want %v", r.what, got, r.valid)
		}
	}
}

// TestV1MintRefusesWrongLengthPeers — V1a, V1b: a `peers` value of the wrong digest
// length at configure / request / delegate is 400 unsupported_key_type. PLANT V1p1.
func TestV1MintRefusesWrongLengthPeers(t *testing.T) {
	f := newQR(t, 0xA3)
	defer f.close()
	for _, op := range []string{"configure", "request", "delegate"} {
		pf := f.peerFor(op)
		if s, c := f.mint(op, ptr(valList(qrGrant(pf, nil)))); s != 200 {
			t.Fatalf("antecedent: %s with peers [%s]: %d %q", op, pf, s, c)
		}
		for _, r := range []struct{ what, v string }{
			{"V1a digest 33 B", wrongLen(t, pf, +1)},
			{"V1b digest 31 B", wrongLen(t, pf, -1)},
		} {
			g := qrGrant(pf, one("peers", ptr(scopeCbor([]string{r.v}, nil))))
			if s, c := f.mint(op, ptr(valList(g))); s != 400 || c != "unsupported_key_type" {
				t.Errorf("%s: %s peers [%s] (%d chars): %d %q, want 400 unsupported_key_type", op, r.what, r.v, len(r.v), s, c)
			}
			gx := qrGrant(pf, one("peers", ptr(scopeCbor([]string{pf}, []string{r.v}))))
			if s, c := f.mint(op, ptr(valList(gx))); s != 400 || c != "unsupported_key_type" {
				t.Errorf("%s: %s in peers.exclude: %d %q, want 400 unsupported_key_type", op, r.what, s, c)
			}
		}
	}
}

// TestV1ReceivedGrantWrongLengthPeers — V1c: a received signed grant whose `peers`
// excludes a wrong-length value is unreadable and satisfies nothing. PLANT V1p1.
func TestV1ReceivedGrantWrongLengthPeers(t *testing.T) {
	f := newQR(t, 0xA5)
	defer f.close()
	bad := wrongLen(t, f.x.PeerID(), +1)
	ctl, ctlSig := f.rootCap(qrGrant("*", nil))
	if s, c := f.dispatchUnder(ctl, ctlSig); s != 200 {
		t.Fatalf("antecedent: peers {include:[*]}: %d %q", s, c)
	}
	for _, r := range []struct {
		what string
		v    cbor.Value
	}{
		{"V1c peers {include:[*], exclude:[33 B]}", scopeCbor([]string{"*"}, []string{bad})},
		{"peers {include:[*, 33 B]}", scopeCbor([]string{"*", bad}, nil)},
	} {
		tok, sig := f.rootCap(qrGrant("*", one("peers", &r.v)))
		if s, c := f.dispatchUnder(tok, sig); s != 403 || c != "capability_denied" {
			t.Errorf("%s: %d %q, want 403 capability_denied", r.what, s, c)
		}
	}
}

// TestV1WirePathGuardLength — V1d, V1e, V1f over the wire on an established
// connection. PLANTS V1p1 (V1d), V1p2 (V1e 33 B).
func TestV1WirePathGuardLength(t *testing.T) {
	responder, initiator, cc, done := reconWirePeer(t)
	defer done()
	for _, r := range []struct{ what, seg, want string }{
		{"V1d Ed25519 digest 33 B", wrongLen(t, responder.LocalPeer(), +1), "invalid_path"},
		{"V1e Ed448 SHA-256-form digest 33 B", formOf(0x02, 0x01, 33, 0x42), "invalid_path"},
		{"V1f 0x0B undeclared digest 33 B", formOf(0x0B, 0x00, 33, 0x42), "invalid_request"}, // foreign namespace
	} {
		resp, ok := cc.Execute(initiator, "/"+r.seg+"/system/tree", "get", EmptyParams())
		if !ok {
			t.Fatalf("%s: no response", r.what)
		}
		if s, c := ResponseStatus(resp), responseCode(resp); s != 400 || c != r.want {
			t.Errorf("%s: %d %q, want 400 %s", r.what, s, c, r.want)
		}
	}
}

// TestV1PolicyPatternLength — V1g (400 unsupported_key_type) and V1h (44 chars, under
// the is_peer_id floor). V1h RE-POINTED by post-0.8.3.24 rev 1 X-7 (2026-10-05): the
// floor is not asked at configure, so it is step 4, 400 unsupported_key_type (it was
// 400 invalid_request). PLANT V1p1 (V1g).
func TestV1PolicyPatternLength(t *testing.T) {
	f := newQR(t, 0xA7)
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
	if s, c := configure(f.x.PeerID()); s != 200 {
		t.Fatalf("antecedent: canonical Base58 peer_pattern: %d %q", s, c)
	}
	long, short := wrongLen(t, f.x.PeerID(), +1), wrongLen(t, f.x.PeerID(), -1)
	if s, c := configure(long); s != 400 || c != "unsupported_key_type" {
		t.Errorf("V1g peer_pattern Base58(01 00 ‖ 33 B) (%d chars): %d %q, want 400 unsupported_key_type", len(long), s, c)
	}
	if len(short) >= 46 {
		t.Fatalf("V1h fixture %q is %d chars: not under the is_peer_id floor", short, len(short))
	}
	if s, c := configure(short); s != 400 || c != "unsupported_key_type" {
		t.Errorf("V1h peer_pattern Base58(01 00 ‖ 31 B) (%d chars): %d %q, want 400 unsupported_key_type (X-7 step 4)", len(short), s, c)
	}
}

// ── V-2 ─────────────────────────────────────────────────────────────────────

// TestV2NonMapConstraintsAllowancesUnreadable — V2a, V2b, V2c on a received signed
// grant at dispatch. PLANT V2p (V2a, V2b; V2c stays green).
func TestV2NonMapConstraintsAllowancesUnreadable(t *testing.T) {
	f := newQR(t, 0xA9)
	defer f.close()
	for _, r := range []struct {
		what string
		k    string
		v    cbor.Value
		want uint64
	}{
		{"control: no constraints", "", cbor.Value{}, 200},
		{"control: constraints {}", "constraints", cbor.NewMap(), 200},
		{"V2c constraints: null (absent)", "constraints", cbor.Null(), 200},
		{"V2c allowances: null (absent)", "allowances", cbor.Null(), 200},
		{"V2a constraints: 7", "constraints", cbor.Uint(7), 403},
		{"V2a constraints: [\"x\"]", "constraints", strList("x"), 403},
		{"V2b allowances: \"x\"", "allowances", cbor.Text("x"), 403},
	} {
		var over map[string]*cbor.Value
		if r.k != "" {
			v := r.v
			over = one(r.k, &v)
		}
		tok, sig := f.rootCap(qrGrant("*", over))
		s, c := f.dispatchUnder(tok, sig)
		if s != r.want || (r.want == 403 && c != "capability_denied") {
			t.Errorf("%s: %d %q, want %d", r.what, s, c, r.want)
		}
	}
}

// pathGrant: a grant `*` on handlers/operations/resources, with one key overridden.
func pathGrant(over map[string]*cbor.Value) cbor.Value {
	return qrGrant("*", func() map[string]*cbor.Value {
		m := map[string]*cbor.Value{"peers": nil}
		for k, v := range over {
			m[k] = v
		}
		return m
	}())
}

func tokenOf(g cbor.Value) Entity {
	return mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(g))))
}

// TestV2V3PathPermissionReadability — V2d and V3a: check_path_permission (and the
// listing's check_caller_path, both as principal and as ceiling) calls grant_readable.
// In-process: on the wire the same capability is refused at dispatch first, so a
// listing never sees it there. PLANTS V2p (constraints/allowances rows), V3p (peers rows).
func TestV2V3PathPermissionReadability(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xAB))
	if err != nil {
		t.Fatal(err)
	}
	L := p.LocalPeer()
	bad := wrongLen(t, L, +1)
	path := "/" + L + "/app/notes/a"
	ctl := pathGrant(nil)
	if !checkPathPermission(L, "get", path, tokenOf(ctl), "system/tree") {
		t.Fatal("antecedent: the readable grant does not make the path listable")
	}
	if !checkCallerPath(L, "get", path, tokenOf(ctl), valList(ctl), "system/tree") {
		t.Fatal("antecedent: check_caller_path on the readable grant twice")
	}
	if !checkPathPermission(L, "get", path, tokenOf(pathGrant(one("peers", ptr(scopeCbor([]string{"*"}, nil))))), "system/tree") {
		t.Fatal("antecedent: peers {include:[*]} does not make the path listable")
	}
	for _, r := range []struct {
		what string
		k    string
		v    cbor.Value
	}{
		{"V2d constraints: 7", "constraints", cbor.Uint(7)},
		{"V2d allowances: \"x\"", "allowances", cbor.Text("x")},
		{"V3a peers {include:[\"garbage\"]}", "peers", scopeCbor([]string{"garbage"}, nil)},
		{"V3a peers {include:[*], exclude:[\"garbage\"]}", "peers", scopeCbor([]string{"*"}, []string{"garbage"})},
		{"V3a peers {include:[*], exclude:[33 B]}", "peers", scopeCbor([]string{"*"}, []string{bad})},
	} {
		v := r.v
		g := pathGrant(one(r.k, &v))
		if checkPathPermission(L, "get", path, tokenOf(g), "system/tree") {
			t.Errorf("%s: check_path_permission ALLOWS (the path is listable)", r.what)
		}
		if checkCallerPath(L, "get", path, tokenOf(g), valList(ctl), "system/tree") {
			t.Errorf("%s: check_caller_path ALLOWS with it as the principal", r.what)
		}
		if checkCallerPath(L, "get", path, tokenOf(ctl), valList(g), "system/tree") {
			t.Errorf("%s: check_caller_path ALLOWS with it as the serve bound", r.what)
		}
	}
}

// TestV2PD2GateReadability — V2e: the PD-2 gate refuses a handler grant whose
// `constraints` is not a map. PLANT V2p.
func TestV2PD2GateReadability(t *testing.T) {
	local, remote := twoPeers(t)
	own, ok := local.store.GetAt(grantPathFor(local.localPeer, "system/validate/dispatch-outbound"))
	if !ok {
		t.Fatal("no own grant")
	}
	echo := "system/validate/echo"
	resource := ResourceTarget("system/handler/" + echo)
	cred, credInc := mintReentryCred(t, remote, local.identity.IdentityHash(), []string{echo}, []string{"echo"})
	inc := make(Included)
	for _, e := range credInc {
		inc.Add(e)
	}
	with := func(k string, v cbor.Value) Entity {
		gv, _ := own.Field("grants")
		var gs []cbor.Value
		for _, g := range gv.Array {
			m := cbor.NewMap(append(append([]cbor.Pair(nil), g.Map...), cbor.Entry(k, v))...)
			gs = append(gs, m)
		}
		return mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(gs...))))
	}
	if !checkOutboundSubDispatch(local.localPeer, remote.localPeer, echo, "echo", local.store,
		with("constraints", cbor.NewMap()), resource, cred, true, inc) {
		t.Fatal("antecedent: the own grant plus constraints {} does not admit the compose")
	}
	for _, r := range []struct {
		what string
		k    string
		v    cbor.Value
	}{
		{"V2e handler grant constraints: 7", "constraints", cbor.Uint(7)},
		{"V2e handler grant allowances: \"x\"", "allowances", cbor.Text("x")},
	} {
		if checkOutboundSubDispatch(local.localPeer, remote.localPeer, echo, "echo", local.store,
			with(r.k, r.v), resource, cred, true, inc) {
			t.Errorf("%s: the PD-2 gate ADMITS", r.what)
		}
	}
}

// ── V-3 ─────────────────────────────────────────────────────────────────────

// TestV3GrantSubsetReadsPeers — V3b: grant_subset calls grant_readable on both sides,
// so a child `peers:{include:["garbage"]}` is not covered by a parent `["*"]`, and a
// chain carrying it does not verify. In-process: on the wire the same child is the
// leaf and dispatch refuses it first.
func TestV3GrantSubsetReadsPeers(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xAD))
	if err != nil {
		t.Fatal(err)
	}
	x, _ := MakeIdentity(fixedSeed(0xAE))
	L := p.LocalPeer()
	allRes := ptr(scopeCbor([]string{"*", "/*/*"}, nil))
	peers := func(v cbor.Value) cbor.Value {
		return qrGrant("*", map[string]*cbor.Value{"resources": allRes, "peers": &v})
	}
	parent := peers(scopeCbor([]string{"*"}, nil))
	good := peers(scopeCbor([]string{L}, nil))
	rows := []struct {
		what  string
		child cbor.Value
		want  bool
	}{
		{"control child peers [L]", good, true},
		{"V3b child peers [\"garbage\"]", peers(scopeCbor([]string{"garbage"}, nil)), false},
		{"child peers {include:[*], exclude:[\"garbage\"]}", peers(scopeCbor([]string{"*"}, []string{"garbage"})), false},
		{"V2 child constraints: 7", qrGrant("*", map[string]*cbor.Value{"resources": allRes, "constraints": ptr(cbor.Uint(7))}), false},
	}
	for _, r := range rows {
		if got := grantSubset(L, L, L, parseGrant(r.child), parseGrant(parent)); got != r.want {
			t.Errorf("grant_subset(%s, parent peers [*]) = %v, want %v", r.what, got, r.want)
		}
	}
	// An unreadable parent covers nothing; a readable sibling parent still may (per pair).
	badParent := peers(scopeCbor([]string{"*"}, []string{"garbage"}))
	if grantSubset(L, L, L, parseGrant(good), parseGrant(badParent)) {
		t.Error("grant_subset(child, unreadable parent) = true, want false")
	}
	// The chain: root (p → x, [parent]) ← child (x → x, [child]).
	for _, r := range rows[:2] {
		root, rootSig := p.mintToken(x.IdentityHash(), valList(parent), nil, nil)
		child := mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(x.IdentityHash())),
			cbor.Entry("grantee", cbor.Bytes(x.IdentityHash())),
			cbor.Entry("grants", valList(r.child)),
			cbor.Entry("created_at", cbor.Uint(nowMillis())),
			cbor.Entry("parent", cbor.Bytes(root.Hash)),
		))
		inc := make(Included)
		for _, e := range []Entity{root, rootSig, child, x.SignEntity(child), p.identity.PeerEntity(), x.PeerEntity()} {
			inc.Add(e)
		}
		got := fixtureVerifyChain(L, p.store, child, inc) == VerdictAllow
		if got != r.want {
			t.Errorf("chain verifies [%s] = %v, want %v", r.what, got, r.want)
		}
	}
}

// ── V-4 ─────────────────────────────────────────────────────────────────────

// TestV4RelaxationNeedsReadableGrant — SUPERSEDED by core post-0.8.3.33 -I DRAFT 1 (§6, the
// amended row): a target-minted credential, a single grant whose `peers` or `constraints`
// is unreadable, is SENT — the sender no longer decides authority from the credential's
// grants, so it has no grant to apply §3.6 rule 2 to; the target does, on arrival. Every
// row now relaxes Dimension 4 to the target. BEFORE (V4a, until 2026-11-19): the three
// unreadable rows relaxed nothing (want false). PLANT V4p is retired with them.
func TestV4RelaxationNeedsReadableGrant(t *testing.T) {
	local, remote := twoPeers(t)
	own, ok := local.store.GetAt(grantPathFor(local.localPeer, "system/validate/dispatch-outbound"))
	if !ok {
		t.Fatal("no own grant")
	}
	echo := "system/validate/echo"
	resource := ResourceTarget("system/handler/" + echo)
	mint := func(k string, v *cbor.Value) (Entity, Included) {
		over := map[string]*cbor.Value{
			"handlers":   ptr(scopeCbor([]string{echo}, nil)),
			"operations": ptr(scopeCbor([]string{"echo"}, nil)),
			"peers":      nil,
		}
		if k != "" {
			over[k] = v
		}
		cred, sig := remote.mintToken(local.identity.IdentityHash(), valList(qrGrant("*", over)), nil, nil)
		inc := make(Included)
		inc.Add(remote.identity.PeerEntity())
		inc.Add(sig)
		return cred, inc
	}
	for _, r := range []struct {
		what string
		k    string
		v    *cbor.Value
		want bool
	}{
		{"control: peers absent (→ the target)", "", nil, true},
		{"control: peers {include:[*]}", "peers", ptr(scopeCbor([]string{"*"}, nil)), true},
		{"V4a peers {include:[*], exclude:[\"garbage\"]}", "peers", ptr(scopeCbor([]string{"*"}, []string{"garbage"})), true}, // -I: sent
		{"V4a peers {include:[\"garbage\", *]}", "peers", ptr(scopeCbor([]string{"garbage", "*"}, nil)), true},                // -I: sent
		{"V4a constraints: 7 (peers absent)", "constraints", ptr(cbor.Uint(7)), true},                                         // -I: sent
	} {
		cred, inc := mint(r.k, r.v)
		got := checkOutboundSubDispatch(local.localPeer, remote.localPeer, echo, "echo", local.store,
			own, resource, cred, true, inc)
		if got != r.want {
			t.Errorf("%s: PD-2 gate = %v, want %v", r.what, got, r.want)
		}
	}
}

// ── V-5 ─────────────────────────────────────────────────────────────────────

// TestV5HexPeerPatternActiveLength — V5a: a hex peer_pattern of SHA-384's length (98)
// is 400 invalid_request; V5b: 66 is stored. Since post-0.8.3.24 rev 1 X-1 the width
// is the FLOOR's (`00` + 64 hex) on every home, never the active format's; on this
// SHA-256-only peer the rows are unchanged. PLANT V5p.
func TestV5HexPeerPatternActiveLength(t *testing.T) {
	f := newQR(t, 0xAF)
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
	hexOfLen := func(prefix string, n int) string {
		s := prefix
		for len(s) < n {
			s += "ab"
		}
		return s[:n]
	}
	if s, c := configure(hexOfLen("00", 66)); s != 200 {
		t.Fatalf("V5b (control) 66-char hex: %d %q, want 200", s, c)
	}
	for _, pp := range []string{hexOfLen("01", 98), hexOfLen("00", 98), hexOfLen("00", 64), hexOfLen("00", 68)} {
		if s, c := configure(pp); s != 400 || c != "invalid_request" {
			t.Errorf("V5a %d-char lowercase hex %q: %d %q, want 400 invalid_request", len(pp), pp[:8], s, c)
		}
	}
	// The 98-char lowercase hex with no `0` (also Base58) was reported here as a
	// reading the text did not settle; X-7 settles it — asserted as X7a in
	// TestX7ConfigureClassificationOrder.
}
