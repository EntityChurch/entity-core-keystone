package peer

// Proposal revisions 13 and 14 (entity-core-protocol 4af3e32, 360dbc7), 2026-10-12.
// The rule behind every row: a token grants what it grants, and nothing a peer creates
// on a caller's behalf grants more or lives longer.
//
//   X1  the revocation marker's `expires_at` is withdrawn (rev 13 §0.4): a marker is
//       kept, as landed — {token, reason?, revoked_at}.
//   X2  revision 12's S-8 acceptance arm is withdrawn: landed §5.6's nil-vs-finite rule
//       stands — a link with no expires_at under a parent that has one is refused.
//   X3  the default self-grant is deleted for every handler (S-15):
//       grant_scope = requested_scope or internal_scope or [].
//   B1  every built-in declares the scope it writes under, and its writes are checked
//       against its own grant.
//   B2  register (S-15 rules 1–3): the grant ⊆ the token, expires_at = the token's,
//       parent = the token.
//   B3  configure: the same, onto system/capability/policy-entry {expires_at, parent}.
//   B4  the readers check `parent`: dispatch reading a handler's grant (validity +
//       is_revoked over the parent walk, never §5.5 linkage), and a mint under a
//       policy entry (an expired or revoked entry is no entry; expiry capped).
//   B5  register and configure persist the presented chain: each link, its verified
//       signatures, each granter's and grantee's system/peer — nothing else.
//   B6  rows K-37 and K-38, each with an admit twin.
//   B7  revoke's resource is the marker path (S-7).
//   B8  §6.3 reads a principal's grant.resources in its GRANTER's frame (rev 14 §5).
//   B9  delegate per landed §6.2: parent.grantee == caller; bounded by the parent link.
//
// Every row here was run RED against the revision-12 tree before the code changed.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// ── fixtures ────────────────────────────────────────────────────────────────

// r14Clock moves the verifier's clock by delta ms for the rest of the test.
func r14Clock(t *testing.T, delta uint64) {
	t.Helper()
	prev := nowMillis
	nowMillis = func() uint64 { return prev() + delta }
	t.Cleanup(func() { nowMillis = prev })
}

// r14Root mints a root L→grantee carrying grants and extra fields, adding it and its
// signature (and L's system/peer) to inc.
func r14Root(t *testing.T, p *Peer, grantee Identity, inc Included, grant cbor.Value, extra ...cbor.Pair) Entity {
	t.Helper()
	L := p.identity
	tok := r56Token(t, L, grantee, L.PeerID(), nil, grant, extra...)
	inc.Add(tok)
	inc.Add(L.SignEntity(tok))
	inc.Add(L.PeerEntity())
	inc.Add(grantee.PeerEntity())
	return tok
}

func r14Register(p *Peer, by Identity, capH []byte, name string, scope *cbor.Value, inc Included) outcome {
	m := []cbor.Pair{cbor.Entry("manifest", cbor.NewMap(
		cbor.Entry("name", cbor.Text(name)),
		cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))),
	))}
	if scope != nil {
		m = append(m, cbor.Entry("requested_scope", *scope))
	}
	exec := MakeExecute("r14", "/"+p.localPeer+"/system/handler", "register",
		mustEntity("system/handler/register-request", cbor.NewMap(m...)),
		withAuthor(by.IdentityHash()), withCapability(capH), withResource(ResourceTarget("system/handler/app/"+name)))
	return r4Run(p, exec, inc, by)
}

// r14Call dispatches app/{name}:run. A registered handler here has no body, so a
// dispatch whose grant validates answers 501 unsupported_operation (§6.1).
func r14Call(p *Peer, by Identity, capH []byte, name string, inc Included) outcome {
	exec := MakeExecute("r14", "/"+p.localPeer+"/app/"+name, "run", EmptyParams(),
		withAuthor(by.IdentityHash()), withCapability(capH))
	return r4Run(p, exec, inc, by)
}

func r14Configure(p *Peer, by Identity, capH []byte, key string, inc Included, grants []cbor.Value, extra ...cbor.Pair) outcome {
	pairs := append([]cbor.Pair{cbor.Entry("peer_pattern", cbor.Text(key)), cbor.Entry("grants", valList(grants...))}, extra...)
	exec := MakeExecute("r14", "/"+p.localPeer+"/system/capability", "configure",
		mustEntity("system/capability/policy-entry", cbor.NewMap(pairs...)),
		withAuthor(by.IdentityHash()), withCapability(capH))
	return r4Run(p, exec, inc, by)
}

func r14Request(p *Peer, by Identity, capH []byte, inc Included, grants ...cbor.Value) outcome {
	exec := MakeExecute("r14", "/"+p.localPeer+"/system/capability", "request",
		mustEntity("system/capability/request", cbor.NewMap(cbor.Entry("grants", valList(grants...)))),
		withAuthor(by.IdentityHash()), withCapability(capH))
	return r4Run(p, exec, inc, by)
}

func r14GrantAt(t *testing.T, p *Peer, pattern string) Entity {
	t.Helper()
	g, ok := p.store.GetAt(grantPathFor(p.localPeer, pattern))
	if !ok {
		t.Fatalf("no grant at %s", pattern)
	}
	return g
}

func r14Enc(t *testing.T, v cbor.Value) string {
	t.Helper()
	b, err := cbor.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return hexOf(b)
}

// ── X1 · the marker is kept, as landed ──────────────────────────────────────

func TestRev14MarkerHasNoExpiry(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	tok := r14Root(t, p, f.y, inc, s7Grant(p.localPeer), cbor.Entry("expires_at", cbor.Uint(nowMillis()+3_600_000)))
	r4Expect(t, r4Dispatch(p, f.y, tok.Hash, tok.Hash, inc), 200, "", "Y revokes its own expiring token")
	m, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, tok.Hash))
	if !ok {
		t.Fatal("no marker")
	}
	if _, ok := m.Field("expires_at"); ok {
		t.Error("the marker carries expires_at (withdrawn by revision 13: a marker is kept)")
	}
	for _, pr := range m.Data.Map {
		if k := pr.Key.Text; k != "token" && k != "revoked_at" && k != "reason" {
			t.Errorf("the marker carries %q: the landed shape is {token, reason?, revoked_at}", k)
		}
	}
}

// ── X2 · landed §5.6 nil-vs-finite ──────────────────────────────────────────

func TestRev14NoExpiryLinkUnderFiniteParentIsRefused(t *testing.T) {
	f := newRG(t)
	now := nowMillis()
	at := func(k string, v uint64) cbor.Pair { return cbor.Entry(k, cbor.Uint(v)) }
	r4Expect(t, r56Chain(t, f, []cbor.Pair{at("expires_at", now+3_600_000)}, []cbor.Pair{at("created_at", now)}),
		403, "capability_denied", "a link with no expires_at under a parent that has one (landed §5.6, is_attenuated false)")
	r56Served(t, r56Chain(t, f, []cbor.Pair{at("expires_at", now+3_600_000)}, []cbor.Pair{at("expires_at", now+60_000)}),
		"admit twin: a link expiring before its parent")
	r56Served(t, r56Chain(t, f, nil, []cbor.Pair{at("created_at", now)}), "admit twin: neither expires")
	r4Expect(t, r56Chain(t, f, []cbor.Pair{at("expires_at", now+3_600_000)}, []cbor.Pair{at("expires_at", now+3_600_001)}),
		403, "capability_denied", "a link expiring one ms after its parent (the other half of the same rule)")
}

// ── X3 + B1 · no default; every built-in declares its scope ────────────────

func TestRev14BuiltinsDeclareTheirScope(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x80), WithConformance())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]cbor.Value{
		"system/handler":                    handlersHandlerScope(),
		"system/capability":                 capabilityHandlerScope(),
		"system/validate/dispatch-outbound": dispatchOutboundScope(),
	}
	for pattern, w := range want {
		g, _ := r14GrantAt(t, p, pattern).Field("grants")
		if r14Enc(t, g) != r14Enc(t, w) {
			t.Errorf("%s: own grant is not exactly its declared scope", pattern)
		}
		for _, gr := range grantsOfToken(r14GrantAt(t, p, pattern)) {
			for _, r := range gr.resources.incl {
				if r == "/*/*" {
					t.Errorf("%s: a /*/* own grant — the deleted default self-grant", pattern)
				}
			}
		}
	}
	// B-2 (close-out B): the built-ins with an empty grant scope receive NO grant —
	// system/tree among them since 2026-12-07 (max_scope is not grant scope, §6.2).
	for _, pattern := range []string{"system/protocol/connect", "system/validate/echo", "system/tree"} {
		if _, ok := p.store.GetAt(grantPathFor(p.localPeer, pattern)); ok {
			t.Errorf("%s: declares no scope and still holds a grant", pattern)
		}
	}
	// The tree serves callers: it declares a serve bound (max_scope), not a grant.
	h, _ := p.store.GetAt("/" + p.localPeer + "/system/tree")
	ms, ok := h.Field("max_scope")
	if !ok || r14Enc(t, ms) != r14Enc(t, treeMaxScope()) {
		t.Error("system/tree declares no max_scope: with an empty own grant its serve bound admits nothing")
	}
}

// REWRITTEN 2026-12-07 (K-07f-1 K9): the handler is entity-native (an expression_path),
// which always receives its grant, empty or not; the peer's own register of a COMPILED
// handler with an empty grant scope writes none (TestK9OwnRegisterOfCompiledNoScopeWritesNoGrant).
func TestRev14OwnRegistrationGetsNoDefault(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x80))
	if err != nil {
		t.Fatal(err)
	}
	man := mustEntity("system/handler/register-request", cbor.NewMap(cbor.Entry("manifest", cbor.NewMap(
		cbor.Entry("name", cbor.Text("own")), cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))),
		cbor.Entry("expression_path", cbor.Text("app/own-expr"))))))
	own := MakeExecute("r14", "/"+p.localPeer+"/system/handler", "register", man, withResource(ResourceTarget("system/handler/app/own")))
	if o := (handlersHandler{p}).register(&dispatchCtx{exec: own}); o.status != 200 {
		t.Fatalf("the peer's own register: %d %q", o.status, ocCode(o))
	}
	g := r14GrantAt(t, p, "app/own")
	if v, _ := g.Field("grants"); len(asList(v)) != 0 {
		t.Errorf("a handler the peer registers itself with no scope got %d grant(s), want none (the default is deleted)", len(asList(v)))
	}
	if _, ok := g.Field("minted_under"); ok {
		t.Error("the peer's own registration carries a minted_under")
	}
	if _, ok := g.Field("parent"); ok {
		t.Error("the peer's own registration carries a parent")
	}
	if _, ok := g.Field("expires_at"); ok {
		t.Error("the peer's own registration carries an expires_at")
	}
}

// B1: a built-in's write is checked against its own grant. A capability handler whose
// grant does not cover revocations/ writes no marker.
func TestRev14BuiltinWriteIsBoundedByItsOwnGrant(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	tok := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
	narrow := valList(grantSpec{handlers: []string{"system/tree"}, operations: []string{"put"},
		resources: []string{"system/capability/policy/*", "/*/system/signature/*"}}.toCbor())
	g, sig := p.mintToken(p.identity.IdentityHash(), narrow, nil, nil)
	p.store.Bind(grantPathFor(p.localPeer, "system/capability"), g)
	p.store.Bind("/"+p.localPeer+"/system/signature/"+hexOf(g.Hash), sig)
	r4Expect(t, r4Dispatch(p, f.y, tok.Hash, tok.Hash, inc), 403, "permission_denied", "revoke under an own grant not covering revocations/")
	if _, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, tok.Hash)); ok {
		t.Error("the marker was written outside the handler's own grant")
	}
	k, _ := MakeIdentity(fixedSeed(0xE1))
	r4Expect(t, r14Configure(p, f.y, tok.Hash, k.PeerID(), inc, nil), 200, "", "admit twin: configure is within that grant")
}

// ── B2 / K-37 · register ────────────────────────────────────────────────────

func TestRev14RegisterIsAttenuatedFromTheToken(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	exp := nowMillis() + 3_600_000
	regOnly := r14Root(t, p, f.y, inc, r11Grant([]string{"system/handler"}, []string{"/" + p.localPeer + "/*"}, []string{"register"}),
		cbor.Entry("expires_at", cbor.Uint(exp)))
	over := valList(r11Grant([]string{"app/over"}, []string{"/" + p.localPeer + "/app/*"}, []string{"*"}))
	r4Expect(t, r14Register(p, f.y, regOnly.Hash, "over", &over, inc), 403, "scope_exceeds_authority", "K-37: a scope the token does not cover")
	wide := r14Root(t, p, f.y, inc, s7Grant(p.localPeer), cbor.Entry("expires_at", cbor.Uint(exp)))
	in := valList(r11Grant([]string{"app/in"}, []string{"/" + p.localPeer + "/app/*"}, []string{"run"}))
	r4Expect(t, r14Register(p, f.y, wide.Hash, "in", &in, inc), 200, "", "K-37 admit: a scope it covers")
	g := r14GrantAt(t, p, "app/in")
	if v, _ := g.Field("grants"); r14Enc(t, v) != r14Enc(t, in) {
		t.Error("the grant is not exactly the requested scope")
	}
	if ex, ok := g.Uint("expires_at"); !ok || ex != exp {
		t.Errorf("grant expires_at %d (present %v), want the token's %d", ex, ok, exp)
	}
	if ph, ok := g.Bytes("minted_under"); !ok || !bytesEqual(ph, wide.Hash) {
		t.Error("grant minted_under is not the presented token (B C-10)")
	}
	if _, ok := g.Field("parent"); ok {
		t.Error("grant carries parent: S-15's link is minted_under (B C-10)")
	}
	// A token with no expires_at imposes none.
	forever := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
	r4Expect(t, r14Register(p, f.y, forever.Hash, "nf", &in, inc), 200, "", "register under a token with no expires_at")
	if _, ok := r14GrantAt(t, p, "app/nf").Field("expires_at"); ok {
		t.Error("a token with no expires_at imposed one")
	}
}

// K-37: a handler declaring no scope — a caller's, or the peer's own — has an empty
// grant, and a tree:get it sub-dispatches is refused.
func TestRev14ScopelessHandlerSubDispatchIsDenied(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x80), WithConformance())
	if err != nil {
		t.Fatal(err)
	}
	y, _ := MakeIdentity(fixedSeed(0x82))
	inc := make(Included)
	wide := r14Root(t, p, y, inc, s7Grant(p.localPeer))
	r4Expect(t, r14Register(p, y, wide.Hash, "bare", nil, inc), 200, "", "register, no scope")
	get := func(pattern string) bool {
		return checkOutboundSubDispatch(p.localPeer, p.localPeer, "system/tree", "get", p.store,
			r14GrantAt(t, p, pattern), ResourceTarget("app/x"), Entity{}, false, nil)
	}
	if get("app/bare") {
		t.Error("a caller's scopeless handler may sub-dispatch tree:get")
	}
	// B-2: the peer's own scopeless built-in has no grant; dispatch hands it the
	// admitted absence, which must admit nothing.
	echoOwn, code := p.validateOwnGrantCode("system/validate/echo")
	if code != "" {
		t.Fatalf("echo's admitted absence answered %q", code)
	}
	if checkOutboundSubDispatch(p.localPeer, p.localPeer, "system/tree", "get", p.store,
		echoOwn, ResourceTarget("app/x"), Entity{}, false, nil) {
		t.Error("the peer's own scopeless built-in (echo) may sub-dispatch tree:get")
	}
	// Admit twin: the one built-in that declares an onward scope may use exactly it.
	if !checkOutboundSubDispatch(p.localPeer, p.localPeer, "system/validate/echo", "echo", p.store,
		r14GrantAt(t, p, "system/validate/dispatch-outbound"), ResourceTarget("system/handler/system/validate/echo"), Entity{}, false, nil) {
		t.Error("admit twin: dispatch-outbound's declared echo scope")
	}
}

// ── B3 / K-37 · configure ───────────────────────────────────────────────────

func TestRev14ConfigureIsAttenuatedFromTheToken(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	exp := nowMillis() + 3_600_000
	cfgOnly := r14Root(t, p, f.y, inc, r11Grant([]string{"system/capability"}, []string{"/" + p.localPeer + "/*"}, []string{"configure"}))
	k, _ := MakeIdentity(fixedSeed(0xE2))
	put := r11Grant([]string{"system/tree"}, []string{"/" + p.localPeer + "/*"}, []string{"put"})
	r4Expect(t, r14Configure(p, f.y, cfgOnly.Hash, k.PeerID(), inc, []cbor.Value{put}), 403, "scope_exceeds_authority", "K-37: configure beyond the caller")
	wide := r14Root(t, p, f.y, inc, s7Grant(p.localPeer), cbor.Entry("expires_at", cbor.Uint(exp)))
	// The caller's own expires_at / minted_under are not the caller's to set.
	r4Expect(t, r14Configure(p, f.y, wide.Hash, k.PeerID(), inc, []cbor.Value{put},
		cbor.Entry("expires_at", cbor.Uint(exp+999_999)), cbor.Entry("minted_under", cbor.Bytes(cfgOnly.Hash))), 200, "", "admit: within the caller")
	e, ok := p.store.GetAt("/" + p.localPeer + "/system/capability/policy/" + k.PeerID())
	if !ok {
		t.Fatal("no entry")
	}
	if ex, ok := e.Uint("expires_at"); !ok || ex != exp {
		t.Errorf("entry expires_at %d (present %v), want the token's %d", ex, ok, exp)
	}
	if ph, ok := e.Bytes("minted_under"); !ok || !bytesEqual(ph, wide.Hash) {
		t.Error("entry minted_under is not the presented token (B C-10)")
	}
	// Entries the peer writes itself carry neither.
	d, _ := p.store.GetAt("/" + p.localPeer + "/system/capability/policy/default")
	if _, ok := d.Field("minted_under"); ok {
		t.Error("the peer's own default entry carries a minted_under")
	}
	if _, ok := d.Field("expires_at"); ok {
		t.Error("the peer's own default entry carries an expires_at")
	}
}

// ── B4 / B6 / K-38 · the readers check `parent` ────────────────────────────

func TestRev14RevokingTheRegistrantTokenDeniesTheHandler(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	reg := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
	other := r14Root(t, p, f.x, inc, s7Grant(p.localPeer))
	in := valList(r11Grant([]string{"app/h"}, []string{"/" + p.localPeer + "/app/*"}, []string{"run"}))
	r4Expect(t, r14Register(p, f.y, reg.Hash, "h", &in, inc), 200, "", "register under reg")
	r4Expect(t, r14Call(p, f.x, other.Hash, "h", inc), 501, "unsupported_operation", "antecedent: the grant validates (no body)")
	r4Expect(t, r4Dispatch(p, f.y, reg.Hash, reg.Hash, inc), 200, "", "Y revokes reg")
	r4Expect(t, r14Call(p, f.x, other.Hash, "h", inc), 403, "permission_denied", "§6.8: the handler's grant, its parent revoked, is a missing grant")
}

func TestRev14AnExpiredRegistrantTokenDeniesTheHandler(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	reg := r14Root(t, p, f.y, inc, s7Grant(p.localPeer), cbor.Entry("expires_at", cbor.Uint(nowMillis()+60_000)))
	other := r14Root(t, p, f.x, inc, s7Grant(p.localPeer))
	r4Expect(t, r14Register(p, f.y, reg.Hash, "h", nil, inc), 200, "", "register under an expiring token")
	r4Expect(t, r14Call(p, f.x, other.Hash, "h", inc), 501, "unsupported_operation", "antecedent: before expiry")
	r14Clock(t, 7_200_000)
	r4Expect(t, r14Call(p, f.x, other.Hash, "h", inc), 403, "permission_denied", "§6.8: after the registrant's token expired, a missing grant")
}

// The parent walk is is_revoked's and S-8's — never §5.5 linkage: the handler grant's
// granter is the local peer and its parent's grantee is the caller.
func TestRev14HandlerGrantParentWalkIsNotLinkage(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	other := r14Root(t, p, c.f.x, c.inc, s7Grant(p.localPeer))
	in := valList(r11Grant([]string{"app/h"}, []string{"/" + p.localPeer + "/app/*"}, []string{"run"}))
	r4Expect(t, r14Register(p, c.z, c.l2.Hash, "h", &in, c.inc), 200, "", "Z registers under the delegated l2")
	// No `included` beyond the caller's own: the chain must resolve from durable state.
	call := make(Included)
	for _, e := range []Entity{other, p.identity.SignEntity(other), p.identity.PeerEntity(), c.f.x.PeerEntity()} {
		call.Add(e)
	}
	r4Expect(t, r14Call(p, c.f.x, other.Hash, "h", call), 501, "unsupported_operation", "a grant whose parent's grantee is Z, not the local peer, is valid")
	c.revoke(p.identity, c.l1) // the peer's own revoke of an intermediate link
	r4Expect(t, r14Call(p, c.f.x, other.Hash, "h", call), 403, "permission_denied", "an intermediate link of the parent revoked (§6.8: a missing grant)")
}

func TestRev14RevokingTheConfigurerTokenVoidsTheEntry(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	cfg := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
	k, _ := MakeIdentity(fixedSeed(0xE3))
	appGet := r11Grant([]string{"system/tree"}, []string{"/" + p.localPeer + "/app/*"}, []string{"get"})
	r4Expect(t, r14Configure(p, f.y, cfg.Hash, k.PeerID(), inc, []cbor.Value{appGet}), 200, "", "configure an entry for K under cfg")
	kInc := make(Included)
	kCap := r14Root(t, p, k, kInc, s7Grant(p.localPeer))
	r4Expect(t, r14Request(p, k, kCap.Hash, kInc, appGet), 200, "", "antecedent: request under the entry")
	o, _ := r11Handshake(t, p, k)
	if tok, _ := r11Token(o); !r14HasGrant(t, tok, appGet) {
		t.Fatal("antecedent: the handshake token carries the entry's grant")
	}
	r4Expect(t, r4Dispatch(p, f.y, cfg.Hash, cfg.Hash, inc), 200, "", "Y revokes cfg")
	r4Expect(t, r14Request(p, k, kCap.Hash, kInc, appGet), 403, "scope_exceeds_authority", "K-38: request under the entry mints nothing from it")
	o, _ = r11Handshake(t, p, k)
	if tok, _ := r11Token(o); r14HasGrant(t, tok, appGet) {
		t.Error("K-38: the handshake mints the revoked entry's grant")
	}
}

func r14HasGrant(t *testing.T, tok Entity, g cbor.Value) bool {
	v, _ := tok.Field("grants")
	for _, e := range asList(v) {
		if r14Enc(t, e) == r14Enc(t, g) {
			return true
		}
	}
	return false
}

func TestRev14EntryExpiryCapsAndEndsTheMint(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	exp := nowMillis() + 3_600_000
	cfg := r14Root(t, p, f.y, inc, s7Grant(p.localPeer), cbor.Entry("expires_at", cbor.Uint(exp)))
	k, _ := MakeIdentity(fixedSeed(0xE4))
	appGet := r11Grant([]string{"system/tree"}, []string{"/" + p.localPeer + "/app/*"}, []string{"get"})
	r4Expect(t, r14Configure(p, f.y, cfg.Hash, k.PeerID(), inc, []cbor.Value{appGet}), 200, "", "configure under an expiring token")
	kInc := make(Included)
	kCap := r14Root(t, p, k, kInc, s7Grant(p.localPeer))
	o := r14Request(p, k, kCap.Hash, kInc, appGet)
	r4Expect(t, o, 200, "", "request under the entry")
	if tok, _ := r11Token(o); func() bool { ex, ok := tok.Uint("expires_at"); return !ok || ex > exp }() {
		t.Error("the request token outlives the entry")
	}
	h, _ := r11Handshake(t, p, k)
	if tok, _ := r11Token(h); func() bool { ex, ok := tok.Uint("expires_at"); return !ok || ex > exp }() {
		t.Error("the handshake token outlives the entry")
	}
	r14Clock(t, 7_200_000)
	r4Expect(t, r14Request(p, k, kCap.Hash, kInc, appGet), 403, "scope_exceeds_authority", "an expired entry still matches and grants nothing")
}

// ── B5 · persist what verifying it later needs ─────────────────────────────

func TestRev14RegisterPersistsThePresentedChain(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	w, _ := MakeIdentity(fixedSeed(0xE5))
	inc := r11Copy(c.inc, w.PeerEntity())
	r4Expect(t, r14Register(p, c.z, c.l2.Hash, "h", nil, inc), 200, "", "Z registers under l2")
	for _, e := range []Entity{c.root, c.l1, c.l2} {
		if _, ok := p.store.GetByHash(e.Hash); !ok {
			t.Errorf("link %s not persisted", hexOf(e.Hash)[:12])
		}
	}
	for _, s := range []struct {
		by Identity
		e  Entity
	}{{p.identity, c.root}, {c.f.x, c.l1}, {c.f.y, c.l2}} {
		if _, ok := p.store.GetAt(s10Slot(s.by.PeerID(), s.e)); !ok {
			t.Errorf("the signature over %s is not bound at its granter's slot", hexOf(s.e.Hash)[:12])
		}
	}
	// Companion item 20 (DRAFT 7): each link's signature is kept WITH ITS GRANTER'S
	// identity, and keep stores that identity; nothing else carried is stored. So the three
	// granters are persisted and the leaf grantee Z, who signs no link, is not.
	// BEFORE (DRAFT 5): every granter AND grantee system/peer was stored as a separate step.
	for _, id := range []Identity{p.identity, c.f.x, c.f.y} {
		if _, ok := p.store.GetByHash(id.PeerEntity().Hash); !ok {
			t.Errorf("system/peer %s not persisted", id.PeerID()[:8])
		}
	}
	for _, e := range []Entity{c.root, c.l1, c.l2} {
		if !p.store.Held(e.Hash) {
			t.Errorf("link %s is stored but not held (retained)", hexOf(e.Hash)[:12])
		}
	}
	if _, ok := p.store.GetByHash(w.PeerEntity().Hash); ok {
		t.Error("an unrelated carried system/peer was persisted")
	}
}

func TestRev14ConfigurePersistsThePresentedChain(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	k, _ := MakeIdentity(fixedSeed(0xE6))
	exec := MakeExecute("r14", "/"+p.localPeer+"/system/capability", "configure",
		mustEntity("system/capability/policy-entry", cbor.NewMap(cbor.Entry("peer_pattern", cbor.Text(k.PeerID())), cbor.Entry("grants", valList()))),
		withAuthor(c.z.IdentityHash()), withCapability(c.l2.Hash))
	r4Expect(t, r4Run(p, exec, c.inc, c.z), 200, "", "Z configures under l2")
	for _, e := range []Entity{c.root, c.l1, c.l2} {
		if _, ok := p.store.GetByHash(e.Hash); !ok {
			t.Errorf("link %s not persisted", hexOf(e.Hash)[:12])
		}
	}
	if _, ok := p.store.GetAt(s10Slot(c.f.x.PeerID(), c.l1)); !ok {
		t.Error("l1's signature is not bound")
	}
}

// ── B7 · revoke's resource is the marker path ──────────────────────────────

func TestRev14RevokeResourceIsTheMarkerPath(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	target := r14Root(t, p, f.x, inc, s7Grant(p.localPeer))
	L := "/" + p.localPeer + "/"
	appOnly := r14Root(t, p, f.y, inc, r11Grant([]string{"system/capability"}, []string{L + "app/*"}, []string{"revoke"}))
	r4Expect(t, r4Dispatch(p, f.y, appOnly.Hash, target.Hash, inc), 403, "capability_denied", "a revoke grant whose resources miss the marker path")
	if _, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, target.Hash)); ok {
		t.Fatal("a refused revoke wrote a marker")
	}
	other := r14Root(t, p, f.y, inc, r11Grant([]string{"system/capability"}, []string{"system/capability/revocations/" + hexOf(appOnly.Hash)}, []string{"revoke"}))
	r4Expect(t, r4Dispatch(p, f.y, other.Hash, target.Hash, inc), 403, "capability_denied", "a revoke grant covering another token's marker")
	exact := r14Root(t, p, f.y, inc, r11Grant([]string{"system/capability"}, []string{"system/capability/revocations/" + hexOf(target.Hash)}, []string{"revoke"}))
	r4Expect(t, r4Dispatch(p, f.y, exact.Hash, target.Hash, inc), 200, "", "admit twin: resources cover exactly the marker path")
	if _, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, target.Hash)); !ok {
		t.Error("no marker")
	}
}

// ── B8 · §6.3 reads a principal's resources in its granter's frame ─────────

func TestRev14PathPermissionReadsTheGranterFrame(t *testing.T) {
	f := newRG(t)
	p := f.p
	L := p.identity
	F, _ := MakeIdentity(fixedSeed(0xE7))
	p.store.Bind("/"+p.localPeer+"/app/x", mustEntity("primitive/any", cbor.NewMap(cbor.Entry("v", cbor.Uint(1)))))
	all := cbor.NewMap(
		cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"*", "/*/*"}, nil)),
		cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
	)
	root := r56Token(t, L, F, L.PeerID(), nil, all)
	run := func(resources []string) (listed bool, get outcome) {
		leaf := r56Token(t, F, f.y, L.PeerID(), root.Hash, r11Grant([]string{"*"}, resources, []string{"*"}))
		inc := make(Included)
		for _, e := range []Entity{L.PeerEntity(), F.PeerEntity(), f.y.PeerEntity(), root, leaf, L.SignEntity(root), F.SignEntity(leaf)} {
			inc.Add(e)
		}
		exec := MakeExecute("r14", "/"+p.localPeer+"/system/tree", "get", EmptyParams(),
			withAuthor(f.y.IdentityHash()), withCapability(leaf.Hash), withResource(ResourceTarget("app/")))
		o := r4Run(p, exec, inc, f.y)
		if o.status != 200 {
			t.Fatalf("listing app/ with %v: %d %q", resources, o.status, ocCode(o))
		}
		es, _ := o.result.Field("entries")
		_, listed = MapField(es, "x")
		get = r4Run(p, MakeExecute("r14", "/"+p.localPeer+"/system/tree", "get", EmptyParams(),
			withAuthor(f.y.IdentityHash()), withCapability(leaf.Hash), withResource(ResourceTarget("app/x"))), inc, f.y)
		return
	}
	// `app/*` in a link F granted is F's app — /F/app/*.
	listed, get := run([]string{"app/*", "/" + p.localPeer + "/app/"})
	r4Expect(t, get, 403, "capability_denied", "the dispatch check refuses app/x under F's relative app/*")
	if listed {
		t.Error("the listing shows a local entry the dispatch check refuses (local frame for a foreign grant)")
	}
	// Admit twin: the absolute local pattern.
	listed, get = run([]string{"/" + p.localPeer + "/app/*", "/" + p.localPeer + "/app/"})
	if get.status != 200 || !listed {
		t.Errorf("admit twin: /L/app/* — get %d %q, listed %v", get.status, ocCode(get), listed)
	}
}

// ── B9 · delegate per landed §6.2 ───────────────────────────────────────────

func TestRev14DelegateHoldsTheParentAndIsBoundedByIt(t *testing.T) {
	f := newRG(t)
	p := f.p
	L := p.identity
	noPolicyCeiling(p)
	appGet := r11Grant([]string{"system/tree"}, []string{"/" + p.localPeer + "/app/*"}, []string{"get"})
	allGet := r11Grant([]string{"system/tree"}, []string{"/" + p.localPeer + "/*"}, []string{"get"})
	narrowCaller := r56Token(t, L, L, L.PeerID(), nil, r11Grant([]string{"system/capability"}, []string{"/" + p.localPeer + "/*"}, []string{"delegate"}))
	wideCaller := r56Token(t, L, L, L.PeerID(), nil, s7Grant(L.PeerID()))
	drive := func(parent Entity, carry bool, caller Entity, grants ...cbor.Value) outcome {
		inc := make(Included)
		if carry {
			inc.Add(parent)
		}
		params := mustEntity("system/capability/delegate-request", cbor.NewMap(
			cbor.Entry("parent", cbor.Bytes(parent.Hash)), cbor.Entry("grants", valList(grants...))))
		exec := MakeExecute("r14", "system/capability", "delegate", params, withAuthor(L.IdentityHash()))
		return capabilityHandler{p}.handleOp("delegate", &dispatchCtx{exec: exec, callerCap: caller, hasCap: true, included: inc})
	}
	mine := r56Token(t, L, L, L.PeerID(), nil, s7Grant(L.PeerID()))
	theirs := r56Token(t, L, f.y, L.PeerID(), nil, s7Grant(L.PeerID()))
	narrowParent := r56Token(t, L, L, L.PeerID(), nil, appGet)
	r4Expect(t, drive(theirs, true, wideCaller, appGet), 403, "capability_denied", "a parent whose grantee is not the caller")
	r4Expect(t, drive(mine, false, wideCaller, appGet), 403, "capability_denied", "a parent that does not resolve")
	r4Expect(t, drive(narrowParent, true, wideCaller, allGet), 403, "scope_exceeds_authority", "beyond the parent, within the caller's capability")
	o := drive(mine, true, narrowCaller, appGet)
	r4Expect(t, o, 200, "", "within the parent, beyond the caller's presented capability")
	if child, ok := r11Token(o); !ok {
		t.Error("no child")
	} else if ph, _ := child.Bytes("parent"); !bytesEqual(ph, mine.Hash) {
		t.Error("the child's parent is not the delegate-request's parent")
	}
}

// ── confirms ────────────────────────────────────────────────────────────────

// Rev 14 S-15 *Raw writes*: no content check on a raw tree:put to policy/, grants/ or
// revocations/ under an ordinary covering grant; unbinding a marker restores what it
// revoked ("write authority over revocations/ is authority to restore anything
// revoked"). §6.2 `unregister` (0.8.3.26) is not that route — it answers 404
// not_registered at a marker's path — so the unbind here is a peer-level write; the
// wire has no delete. (unregister removes no signature: TestS10RegisterBindsVerifiedGrantSignature-
// AndUnregisterKeepsIt. Revocation at every link, no supports_revocation opt-out:
// TestS7IntermediateLink — the opt-out has no spelling in this peer.)
func TestRev14RawWritesAndMarkerUnbindRestores(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	wide := r11Cap(t, p, c.f.y, c.inc, s7Grant(p.localPeer))
	junk := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("j", cbor.Uint(1))))
	for _, rel := range []string{"system/capability/policy/junk", "system/capability/grants/app/junk", "system/capability/revocations/junk"} {
		r4Expect(t, r11Put(p, c.f.y, wide.Hash, rel, junk, c.inc), 200, "", "raw put of junk at "+rel)
	}
	r4Expect(t, r4Dispatch(p, c.z, c.l2.Hash, c.l2.Hash, c.inc), 200, "", "Z revokes l2")
	r4Expect(t, r56Get(p, c.z, c.l2.Hash, c.inc), 403, "capability_revoked", "l2 revoked")
	rel := "system/capability/revocations/" + hexOf(c.l2.Hash)
	exec := MakeExecute("r14", "/"+p.localPeer+"/system/handler", "unregister", EmptyParams(),
		withAuthor(c.f.y.IdentityHash()), withCapability(wide.Hash), withResource(ResourceTarget("system/handler/"+rel)))
	r4Expect(t, r4Run(p, exec, c.inc, c.f.y), 404, "not_registered", "unregister is not a route to the marker")
	r4Expect(t, r56Get(p, c.z, c.l2.Hash, c.inc), 403, "capability_revoked", "l2 still revoked")
	p.store.Unbind("/" + p.localPeer + "/" + rel)
	r56Served(t, r56Get(p, c.z, c.l2.Hash, c.inc), "unbinding the marker restores l2")
}
