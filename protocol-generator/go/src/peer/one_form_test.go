package peer

// R-u of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 — one peer-id per identity (§1.5 "One
// form per key_type", 0.8.3.21). A value that decodes as a peer-id in a hash_type
// other than its key_type's canonical one is NOT a peer-id: refused at authenticate (§4.7
// step 7) and authenticate (§4.6 step 3's place) with 400 unsupported_key_type, at
// mint with 400 unsupported_key_type / invalid_request (§3.6 rule 1), as an absolute
// path's first segment with 400 invalid_path (§5.4), and in a received capability's
// `peers` scope — or as the dispatch target — it satisfies no grant (§3.6 rule 2,
// §5.2). Arch's proposal-§4 cases (1)–(7) plus our (8), each dispatch case at
// check_permission AND the §1.4 PD-2 gate. No oracle has 0.8.3.21; these are the gate.
//
// Replaces target_canonical_test.go (R-T, 0.8.3.20) and peer_scope_test.go (R-g,
// 0.8.2.29), whose ALLOW rows asserted the withdrawn canonicalization — R-T's case 6
// ({include:[X SHA-256]}, target X) is this file's case 4 and now DENIES.
//
// PLANTS (each must redden a named test):
//   U1 accept the SHA-256 form at authenticate               → TestRuHelloSha256FormIsUnsupportedKeyType
//   U2 skip peers_scope_readable on exclude only       → TestRuUnreadableExcludeDeniesEveryone
//   U3 skip the target predicate                       → TestRuSha256TargetOfExcludedPeerDenies
//   U4 keep a canonicalizing arm                       → TestRuSha256IncludeDoesNotReachItsPeer
//   U5 skip the form test in validate_absolute_path    → TestRuNonCanonicalFirstSegmentIsInvalidPath (+ wire)
//   U6 deny everything                                 → TestRuCanonicalIncludeAdmitsItsPeer

import (
	"crypto/sha256"
	"testing"

	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

type rgFixture struct {
	p    *Peer
	x, y Identity
}

func newRG(t *testing.T) rgFixture {
	t.Helper()
	p, err := NewPeer(fixedSeed(0x80))
	if err != nil {
		t.Fatal(err)
	}
	x, _ := MakeIdentity(fixedSeed(0x81))
	y, _ := MakeIdentity(fixedSeed(0x82))
	return rgFixture{p: p, x: x, y: y}
}

// The SHA-256-form spelling of an Ed25519 identity's peer-id — which 0.8.3.21 says
// is not a peer-id at all. Built by hand: nothing in the peer constructs one.
func sha256Form(id Identity) string {
	d := sha256.Sum256(id.PublicKey())
	return entitycore.PeerID{KeyType: entitycore.KeyTypeEd25519, HashType: entitycore.HashTypeSHA256, Digest: d[:]}.Format()
}

func peersScopeCbor(incl, excl []string) cbor.Value {
	if excl != nil {
		return cbor.NewMap(cbor.Entry("include", strList(incl...)), cbor.Entry("exclude", strList(excl...)))
	}
	return cbor.NewMap(cbor.Entry("include", strList(incl...)))
}

func peersToken(incl []string, excl []string) Entity {
	g := cbor.NewMap(
		cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"*", "/*/*"}, nil)),
		cbor.Entry("peers", peersScopeCbor(incl, excl)),
	)
	return mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(g))))
}

// check_permission for an EXECUTE addressed at `target`'s namespace, spelled as given.
func (f rgFixture) permits(target string, tok Entity) bool {
	exec := MakeExecute("ru", "/"+target+"/app/x", "get", mustEntity("primitive/any", emptyMap()))
	return checkPermission(f.p.localPeer, f.p.localPeer, exec, tok, "/"+f.p.localPeer+"/system/tree", nil)
}

// The PD-2 gate's Dimension 4 for a dispatch at `target` under the handler grant's
// `peers` scope (ambient arm: no credential).
func (f rgFixture) gateAdmits(target string, incl, excl []string) bool {
	g := cbor.NewMap(
		cbor.Entry("handlers", scopeCbor([]string{"system/validate/echo"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"echo"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"system/handler/system/validate/echo"}, nil)),
		cbor.Entry("peers", peersScopeCbor(incl, excl)),
	)
	own := mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(g))))
	return checkOutboundSubDispatch(f.p.localPeer, target, "system/validate/echo", "echo",
		f.p.store, own, ResourceTarget("system/handler/system/validate/echo"), Entity{}, false, make(Included))
}

func (f rgFixture) bothDeny(t *testing.T, what, target string, incl, excl []string) {
	t.Helper()
	if f.permits(target, peersToken(incl, excl)) {
		t.Errorf("%s: check_permission ADMITTED", what)
	}
	if f.gateAdmits(target, incl, excl) {
		t.Errorf("%s: PD-2 gate ADMITTED", what)
	}
}

func (f rgFixture) bothAllow(t *testing.T, what, target string, incl, excl []string) {
	t.Helper()
	if !f.permits(target, peersToken(incl, excl)) {
		t.Errorf("%s: check_permission REFUSED", what)
	}
	if !f.gateAdmits(target, incl, excl) {
		t.Errorf("%s: PD-2 gate REFUSED", what)
	}
}

// ── the predicate ───────────────────────────────────────────────────────────

func TestRuIsCanonicalPeerID(t *testing.T) {
	f := newRG(t)
	ed448 := entitycore.PeerID{KeyType: entitycore.KeyTypeEd448, HashType: entitycore.HashTypeSHA256, Digest: make([]byte, 32)}.Format()
	ed448id := entitycore.PeerID{KeyType: entitycore.KeyTypeEd448, HashType: entitycore.HashTypeIdentity, Digest: make([]byte, 57)}.Format()
	reserved := entitycore.PeerID{KeyType: 0x04, HashType: entitycore.HashTypeIdentity, Digest: make([]byte, 32)}.Format()
	empty := entitycore.PeerID{KeyType: entitycore.KeyTypeEd25519, HashType: entitycore.HashTypeIdentity}.Format()
	for _, c := range []struct {
		what string
		p    string
		want bool
	}{
		{"Ed25519 identity form", f.x.PeerID(), true},
		{"Ed25519 SHA-256 form", sha256Form(f.x), false},
		{"Ed448 SHA-256 form (its canonical)", ed448, true},
		{"Ed448 identity form", ed448id, false},
		{"reserved key_type 0x04", reserved, false},
		{"empty digest (does not decode, §7.4)", empty, false},
		{"not Base58", "0OIl", false},
		{"*", "*", false},
	} {
		if got := isCanonicalPeerID(c.p); got != c.want {
			t.Errorf("%s: is_canonical_peer_id = %v, want %v", c.what, got, c.want)
		}
	}
	// derive_peer_id never constructs a non-canonical id (§1.5, §7.4). A 40-byte
	// "Ed25519" key has NO peer-id at 0.8.3.24 (identity form fixes a 32-byte digest),
	// so the derivation answers "" — it used to answer the 40-byte identity form, and
	// before 0.8.3.21 the SHA-256 form (chosen by key size).
	if got := entitycore.PeerIDFromPublicKey(make([]byte, 40), entitycore.KeyTypeEd25519); got != "" {
		t.Errorf("derive_peer_id(Ed25519, 40-byte key) = %q, want \"\" (no peer-id in the declared form)", got)
	}
	if got := entitycore.PeerIDFromPublicKey(make([]byte, 32), entitycore.KeyTypeEd25519); !isCanonicalPeerID(got) {
		t.Errorf("derive_peer_id(Ed25519, 32-byte key) = %q, not canonical", got)
	}
}

// ── (1) / (1b) the handshake ────────────────────────────────────────────────

// (1) PLANT U1.
func TestRuHelloSha256FormIsUnsupportedKeyType(t *testing.T) {
	f := newRF(t)
	s, c := f.auth(map[string]cbor.Value{"peer_id": cbor.Text(sha256Form(f.me))})
	f.want("authenticate with an Ed25519 SHA-256-form peer_id", s, c, 400, "unsupported_key_type")
	if f.c.established {
		t.Error("a refused authenticate established the session")
	}
}

// (1) ordered at step 7: an authenticate that ALSO fails step 6 answers step 6.
func TestRuHelloSha256FormIsStepSeven(t *testing.T) {
	f := newRF(t)
	s, c := f.auth(map[string]cbor.Value{
		"peer_id":      cbor.Text(sha256Form(f.me)),
		"hash_formats": strList("ecfv1-sha384"),
	})
	f.want("SHA-256-form peer_id AND no common hash format", s, c, 400, "incompatible_hash_format")
}

// (1b) at §4.7 step 7, before §4.6's proof (0.8.3.26): never 401 identity_mismatch,
// never 401 authentication_failed, never 200.
func TestRuAuthenticateSha256FormIsUnsupportedKeyType(t *testing.T) {
	f := newRF(t)
	a, inc := f.authWith(true, map[string]cbor.Value{"peer_id": cbor.Text(sha256Form(f.me))})
	s, c := f.run("authenticate", a, inc)
	f.want("signed authenticate, SHA-256-form peer_id for the signing key", s, c, 400, "unsupported_key_type")
	if f.c.established {
		t.Error("the connection was established")
	}
	// Unsigned, the same input is still step 7: the proof is never reached.
	g := newRF(t)
	a, inc = g.authWith(false, map[string]cbor.Value{"peer_id": cbor.Text(sha256Form(g.me))})
	s, c = g.run("authenticate", a, inc)
	g.want("UNSIGNED authenticate, SHA-256-form peer_id", s, c, 400, "unsupported_key_type")
}

// ── (2)–(5), (8) the `peers` match ──────────────────────────────────────────

// (2) PLANT U3: {include:["*"], exclude:[Y]}, target Y spelled in SHA-256 form.
func TestRuSha256TargetOfExcludedPeerDenies(t *testing.T) {
	f := newRG(t)
	f.p.store.PutEntity(f.y.PeerEntity()) // a recorded key changes nothing
	f.bothDeny(t, "case 2 (exclude Y, target Y SHA-256)", sha256Form(f.y), []string{"*"}, []string{f.y.PeerID()})
	f.bothDeny(t, "case 2′ (include *, target X SHA-256)", sha256Form(f.x), []string{"*"}, nil)
}

// (3) PLANT U2: a received {include:["*"], exclude:[Y SHA-256]} satisfies nothing —
// target Z ≠ Y canonical is DENIED (an unreadable exclude must not carve out nobody).
func TestRuUnreadableExcludeDeniesEveryone(t *testing.T) {
	f := newRG(t)
	f.p.store.PutEntity(f.y.PeerEntity())
	f.bothDeny(t, "case 3 (exclude Y SHA-256, target Z)", f.x.PeerID(), []string{"*"}, []string{sha256Form(f.y)})
}

// (3′) antecedent of (3): the same grant with Y canonical admits Z, so (3) denies
// for its unreadable exclude and not because the grant admits no one.
func TestRuReadableExcludeAdmitsOthers(t *testing.T) {
	f := newRG(t)
	f.bothAllow(t, "case 3′ (exclude Y canonical, target Z)", f.x.PeerID(), []string{"*"}, []string{f.y.PeerID()})
}

// (4) PLANT U4: {include:[X SHA-256]}, target X canonical → DENY, X's key recorded
// or not. This is R-T's case 6, reversed (arch -a §1 case 4).
func TestRuSha256IncludeDoesNotReachItsPeer(t *testing.T) {
	f := newRG(t)
	f.bothDeny(t, "case 4 (include X SHA-256, X not recorded)", f.x.PeerID(), []string{sha256Form(f.x)}, nil)
	f.p.store.PutEntity(f.x.PeerEntity())
	f.bothDeny(t, "case 4 (include X SHA-256, X recorded)", f.x.PeerID(), []string{sha256Form(f.x)}, nil)
	// and alongside a canonical X in the same include: the scope is unreadable.
	f.bothDeny(t, "case 4 (include [X, X SHA-256])", f.x.PeerID(), []string{f.x.PeerID(), sha256Form(f.x)}, nil)
}

// (5) positive control, PLANT U6: {include:[X]}, target X, both canonical.
func TestRuCanonicalIncludeAdmitsItsPeer(t *testing.T) {
	f := newRG(t)
	f.bothAllow(t, "case 5 (include X, target X)", f.x.PeerID(), []string{f.x.PeerID()}, nil)
}

// (8) a path-shaped or prefix-shaped `peers` value is not a peer-id: DENY for every
// target. The path-form exclude used to exclude nobody.
func TestRuNonPeerIDScopeValuesDenyEveryTarget(t *testing.T) {
	f := newRG(t)
	for _, target := range []string{f.x.PeerID(), f.y.PeerID(), f.p.localPeer} {
		f.bothDeny(t, "case 8 (include abc/*)", target, []string{"abc/*"}, nil)
		f.bothDeny(t, "case 8 (include *, exclude /x/y)", target, []string{"*"}, []string{"/x/y"})
	}
}

// ── (6) mint ────────────────────────────────────────────────────────────────

func mintGrants(peers ...string) cbor.Value {
	return valList(cbor.NewMap(
		cbor.Entry("handlers", scopeCbor([]string{"system/tree"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"get"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"app/*"}, nil)),
		cbor.Entry("peers", cbor.NewMap(cbor.Entry("include", strList(peers...)))),
	))
}

func (f rgFixture) mint(t *testing.T, op string, grants cbor.Value) (uint64, string) {
	t.Helper()
	h := capabilityHandler{f.p}
	inc := make(Included)
	var params Entity
	switch op {
	case "configure":
		params = mustEntity("system/capability/policy-entry", cbor.NewMap(
			cbor.Entry("peer_pattern", cbor.Text("default")), cbor.Entry("grants", grants)))
	case "request":
		params = mustEntity("system/capability/request", cbor.NewMap(cbor.Entry("grants", grants)))
	case "delegate":
		// Landed §6.2 (rev-14 B9): the caller holds the parent directly, and it resolves
		// through the request's view.
		g, _ := peersToken([]string{"*"}, nil).Field("grants")
		parent := mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(f.p.identity.IdentityHash())),
			cbor.Entry("grantee", cbor.Bytes(f.p.identity.IdentityHash())),
			cbor.Entry("grants", g)))
		inc.Add(parent)
		params = mustEntity("system/capability/delegate-request", cbor.NewMap(
			cbor.Entry("parent", cbor.Bytes(parent.Hash)), cbor.Entry("grants", grants)))
	}
	exec := MakeExecute("ru", "system/capability", op, params, withAuthor(f.p.identity.IdentityHash()))
	noPolicyCeiling(f.p)
	own, _ := f.p.validateOwnGrant("system/capability") // configure writes under it (rev-14 B1)
	out := h.handleOp(op, &dispatchCtx{exec: exec, callerCap: peersToken([]string{"*"}, nil), hasCap: true, included: inc, ownGrant: own})
	code := ""
	if out.status != 200 {
		code, _ = out.result.Text("code")
	}
	return out.status, code
}

func TestRuMintRefusesNonPeerIDPeersValues(t *testing.T) {
	f := newRG(t)
	for _, op := range []string{"configure", "request", "delegate"} {
		if s, c := f.mint(t, op, mintGrants(sha256Form(f.x))); s != 400 || c != "unsupported_key_type" {
			t.Errorf("%s with a SHA-256-form peers value: %d %q, want 400 unsupported_key_type", op, s, c)
		}
		if s, c := f.mint(t, op, mintGrants("foo/*")); s != 400 || c != "invalid_request" {
			t.Errorf("%s with peers \"foo/*\": %d %q, want 400 invalid_request", op, s, c)
		}
		if s, c := f.mint(t, op, mintGrants(f.x.PeerID(), "/x/y")); s != 400 || c != "invalid_request" {
			t.Errorf("%s with peers [X, \"/x/y\"]: %d %q, want 400 invalid_request", op, s, c)
		}
	}
	// Positive controls: a canonical peer-id and `*` mint.
	for _, op := range []string{"configure", "request"} {
		if s, c := f.mint(t, op, mintGrants(f.x.PeerID(), "*")); s != 200 {
			t.Errorf("%s with peers [X, *]: %d %q, want 200", op, s, c)
		}
	}
}

// ── (7) validate_absolute_path ──────────────────────────────────────────────

// (7) PLANT U5: an absolute path whose first segment is an Ed25519 SHA-256-form id
// is invalid — a resource target (pathFlexOK) and a dispatch path alike.
func TestRuNonCanonicalFirstSegmentIsInvalidPath(t *testing.T) {
	f := newRG(t)
	if pathFlexOK("/" + sha256Form(f.x) + "/app/x") {
		t.Error("a resource target under a SHA-256-form first segment was admitted")
	}
	if !pathFlexOK("/" + f.x.PeerID() + "/app/x") {
		t.Error("antecedent: a resource target under a canonical first segment was refused")
	}
	if !nonCanonicalPeerSegment("/"+sha256Form(f.p.identity)+"/system/tree") || nonCanonicalPeerSegment("/"+f.p.localPeer+"/system/tree") {
		t.Error("validate_absolute_path's form test misclassified the local peer's two spellings")
	}
}

// (7) over the wire: an EXECUTE whose uri names the responder in SHA-256 form is
// 400 invalid_path — not the foreign-namespace invalid_request, not a dispatch.
func TestRuWireDispatchPathNonCanonicalIsInvalidPath(t *testing.T) {
	responder, err := NewPeer(fixedSeed(0x83))
	if err != nil {
		t.Fatal(err)
	}
	initiator, _ := MakeIdentity(fixedSeed(0x84))
	ln, err := responder.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cc, err := Dial("127.0.0.1", ln.Port(), responder.LocalPeer())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	if err := cc.Handshake(initiator); err != nil {
		t.Fatal(err)
	}
	r, ok := cc.Execute(initiator, "/"+sha256Form(responder.identity)+"/system/tree", "get", EmptyParams())
	if !ok {
		t.Fatal("no response")
	}
	if s, c := ResponseStatus(r), responseCode(r); s != 400 || c != "invalid_path" {
		t.Errorf("uri under the responder's SHA-256 form: %d %q, want 400 invalid_path", s, c)
	}
	// antecedent: the canonical spelling dispatches.
	r, ok = cc.Execute(initiator, "/"+responder.LocalPeer()+"/system/tree", "get", EmptyParams())
	if !ok || ResponseStatus(r) == 400 {
		t.Errorf("antecedent: canonical uri answered %d", ResponseStatus(r))
	}
}

// responseCode is result.data.code of an EXECUTE_RESPONSE envelope ("" on 200).
func responseCode(env Envelope) string {
	res, ok := ResponseResult(env)
	if !ok {
		return ""
	}
	c, _ := res.Text("code")
	return c
}
