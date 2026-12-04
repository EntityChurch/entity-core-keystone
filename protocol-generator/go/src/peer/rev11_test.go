package peer

// M1 back to landed text plus what keystone's revision-11 analysis keeps (2026-10-11).
// The rule: a token grants what it grants. Authorization comes from the token presented
// and nothing else; a record lives as long as what it cancels; no rule decides anything
// by WHO a party is.
//
//   D2  revoke is the ordinary capability check — no case (b)
//   D3  no withdrawals            D4  no held group
//   D5  `audience` always required (the switch is gone)
//   D6  no grow-only reservation (ordinary paths; revoke still never overwrites)
//   D7  no key-revocation cache   D8  carrying a thing persists nothing
//   B1  S-15 at register / configure      B2  the handshake mint takes the entry's ttl_ms
//   B3  S-9 retention: request-scoped denial; persisted only while depended on
//   B4  revoked_by on every marker; expires_at only when the chain resolves
//   B5  the leaf grantee matched to the author first
//   B6  G-2: a future-dated link is 403 capability_not_yet_valid
//
// Every non-antecedent row was run RED against the rev-6 tree (HEAD before this change)
// and GREEN after; the report carries both.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// ── fixtures ────────────────────────────────────────────────────────────────

func r11Copy(inc Included, extra ...Entity) Included {
	out := make(Included, len(inc)+len(extra))
	for k, e := range inc {
		out[k] = e
	}
	for _, e := range extra {
		out.Add(e)
	}
	return out
}

func r11Grant(handlers, resources, operations []string) cbor.Value {
	return cbor.NewMap(
		cbor.Entry("handlers", scopeCbor(handlers, nil)),
		cbor.Entry("operations", scopeCbor(operations, nil)),
		cbor.Entry("resources", scopeCbor(resources, nil)),
		cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
	)
}

// r11Cap: a root L→grantee carrying grants, added (with its signature) to inc.
func r11Cap(t *testing.T, p *Peer, grantee Identity, inc Included, grants ...cbor.Value) Entity {
	t.Helper()
	tok, err := MakeEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(grantee.IdentityHash())),
		cbor.Entry("grants", valList(grants...)),
	))
	if err != nil {
		t.Fatal(err)
	}
	inc.Add(tok)
	inc.Add(p.identity.SignEntity(tok))
	inc.Add(p.identity.PeerEntity())
	return tok
}

func r11Put(p *Peer, by Identity, capH []byte, rel string, e Entity, inc Included) outcome {
	params := mustEntity("system/tree/put-request", cbor.NewMap(cbor.Entry("entity", e.ToCbor())))
	exec := MakeExecute("r11", "/"+p.localPeer+"/system/tree", "put", params,
		withAuthor(by.IdentityHash()), withCapability(capH), withResource(ResourceTarget(rel)))
	return r4Run(p, exec, inc, by)
}

// r11Handshake runs hello then authenticate in-process on a fresh connection, the
// authenticate envelope carrying `extra` beside the proof.
func r11Handshake(t *testing.T, p *Peer, id Identity, extra ...Entity) (outcome, *conn) {
	t.Helper()
	c := &conn{}
	hello := mustEntity("system/protocol/connect/hello", cbor.NewMap(
		cbor.Entry("peer_id", cbor.Text(id.PeerID())),
		cbor.Entry("nonce", cbor.Bytes(randomBytes(32))),
		cbor.Entry("protocols", strList("entity-core/1.0")),
		cbor.Entry("timestamp", cbor.Uint(nowMillis())),
	))
	h := MakeExecute("h1", "system/protocol/connect", "hello", hello)
	o := p.runChain(c, NewEnvelope(h), h, "system/protocol/connect")
	if o.status != 200 {
		t.Fatalf("hello: %d %q", o.status, ocCode(o))
	}
	nonce, _ := o.result.Bytes("nonce")
	auth := mustEntity("system/protocol/connect/authenticate", cbor.NewMap(
		cbor.Entry("peer_id", cbor.Text(id.PeerID())),
		cbor.Entry("public_key", cbor.Bytes(id.PublicKey())),
		cbor.Entry("key_type", cbor.Text("ed25519")),
		cbor.Entry("nonce", cbor.Bytes(nonce)),
	))
	a := MakeExecute("h2", "system/protocol/connect", "authenticate", auth)
	ents := append([]Entity{id.PeerEntity(), id.SignEntity(auth)}, extra...)
	return p.runChain(c, NewEnvelope(a, ents...), a, "system/protocol/connect"), c
}

func r11Token(o outcome) (Entity, bool) {
	for _, e := range o.included {
		if e.Type == "system/capability/token" {
			return e, true
		}
	}
	return Entity{}, false
}

func r11Policy(p *Peer, key string, extra ...cbor.Pair) {
	pairs := []cbor.Pair{cbor.Entry("peer_pattern", cbor.Text(key)), cbor.Entry("grants", valList())}
	p.store.Bind("/"+p.localPeer+"/system/capability/policy/"+key,
		mustEntity("system/capability/policy-entry", cbor.NewMap(append(pairs, extra...)...)))
}

// ── D2 · revoke is the ordinary check ──────────────────────────────────────

func TestRev11RevokeIsTheOrdinaryCapabilityCheck(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	// Y GRANTED l2 and presents l2 to revoke it. l2 is Z's token: Y holds nothing that
	// covers revoke here, so no carve-out admits it. (Was 200, case (b).)
	r4Expect(t, r4Dispatch(p, c.f.y, c.l2.Hash, c.l2.Hash, c.inc), 403, "capability_denied",
		"the granter of l2, presenting l2 (not its own token)")
	r4Expect(t, r4Dispatch(p, c.f.x, c.l2.Hash, c.l2.Hash, c.inc), 403, "capability_denied",
		"an upstream granter, presenting l2")
	if _, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, c.l2.Hash)); ok {
		t.Fatal("a revoke no presented token authorized wrote a marker")
	}
	// A granter whose OWN token does not cover revoke is refused too.
	treeOnly := r11Cap(t, p, c.f.y, c.inc, r11Grant([]string{"system/tree"}, []string{"/" + p.localPeer + "/*"}, []string{"*"}))
	r4Expect(t, r4Dispatch(p, c.f.y, treeOnly.Hash, c.l2.Hash, c.inc), 403, "capability_denied",
		"Y's own token does not cover system/capability:revoke")
	// The holder's own token covers revoke on itself (l2 is a wildcard): ordinary, 200.
	r4Expect(t, r4Dispatch(p, c.z, c.l2.Hash, c.l2.Hash, c.inc), 200, "", "Z presents l2, which covers revoke, to revoke l2")
	if m, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, c.l2.Hash)); !ok {
		t.Error("an authorized revoke binds a marker")
	} else if by, _ := m.Bytes("revoked_by"); !bytesEqual(by, c.z.IdentityHash()) {
		t.Error("revoked_by = the revoking caller")
	}
	if _, ok := m11Field(p, c.l2.Hash, "charged_to"); ok {
		t.Error("no marker carries charged_to")
	}
}

func m11Field(p *Peer, h []byte, k string) (cbor.Value, bool) {
	m, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, h))
	if !ok {
		return cbor.Value{}, false
	}
	return m.Field(k)
}

// ── D3 / D4 / D5 · multi-granter ────────────────────────────────────────────

func TestRev11NoWithdrawalsNoHeldGroup(t *testing.T) {
	gr := newR4Group(t)
	L := gr.p.identity
	ids := []Identity{L, gr.b, gr.c}
	all := append(append([]Identity{}, ids...), gr.g)
	root := r56Root(t, ids, 2, gr.g, audOf(L))
	inc := r56Inc(root, all, L, gr.b, gr.c)
	withdrawals := "/" + gr.p.localPeer + "/system/capability/withdrawals/"
	// A constituent presenting the root (it is g's) is refused; nothing is written.
	r4Expect(t, r4Dispatch(gr.p, gr.b, root.Hash, root.Hash, inc), 403, "capability_denied", "constituent b 'withdraws'")
	// Pre-threshold, with the group bound where the held-group rule read it: still refused.
	pre := r56Root(t, ids, 2, gr.g, audOf(L), cbor.Entry("created_at", cbor.Uint(9)))
	gs := []cbor.Value{}
	for _, id := range ids {
		gs = append(gs, cbor.Bytes(id.IdentityHash()))
	}
	grp := mustEntity("system/capability/multi-granter", cbor.NewMap(
		cbor.Entry("signers", msArray(gs...)), cbor.Entry("threshold", cbor.Uint(2))))
	gr.p.store.Bind("/"+gr.p.localPeer+"/system/capability/multi-granters/"+hexOf(grp.Hash), grp)
	r4Expect(t, r4Dispatch(gr.p, gr.b, pre.Hash, pre.Hash, r56Inc(pre, all, gr.b)), 403, "capability_denied",
		"pre-threshold 'withdrawal', group bound")
	if n := len(gr.p.store.BoundEntities(withdrawals)); n != 0 {
		t.Errorf("%d withdrawal record(s) written", n)
	}
	// The holder revokes the whole root with its own token, as any token is revoked.
	r56Served(t, r56Get(gr.p, gr.g, root.Hash, inc), "antecedent: the 3-signed 2-of-3 root is valid")
	r4Expect(t, r4Dispatch(gr.p, gr.g, root.Hash, root.Hash, inc), 200, "", "g revokes its own root")
	r4Expect(t, r56Get(gr.p, gr.g, root.Hash, inc), 403, "capability_revoked", "the revoked root")
}

func TestRev11AudienceAlwaysRequired(t *testing.T) {
	gr := newR4Group(t)
	L := gr.p.identity
	ids := []Identity{L, gr.b}
	all := []Identity{L, gr.b, gr.g}
	noAud := r56Root(t, ids, 2, gr.g, nil)
	r4Expect(t, r56Get(gr.p, gr.g, noAud.Hash, r56Inc(noAud, all, L, gr.b)), 403, "capability_denied",
		"a root with no audience, fully signed (was admitted with the switch off)")
	other := r56Root(t, ids, 2, gr.g, audOf(gr.b))
	r4Expect(t, r56Get(gr.p, gr.g, other.Hash, r56Inc(other, all, L, gr.b)), 403, "capability_denied",
		"audience = another constituent")
	good := r56Root(t, ids, 2, gr.g, audOf(L))
	r56Served(t, r56Get(gr.p, gr.g, good.Hash, r56Inc(good, all, L, gr.b)), "audience = the local peer")
}

// ── D6 · no reservation ─────────────────────────────────────────────────────

func TestRev11FormerlyReservedPathsAreOrdinary(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	wide := r11Cap(t, p, c.f.y, c.inc, s7Grant(p.localPeer))
	narrow := r11Cap(t, p, c.f.y, c.inc, r11Grant([]string{"system/tree"}, []string{"/" + p.localPeer + "/app/*"}, []string{"*"}))
	junk := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("j", cbor.Uint(1))))
	for _, rel := range []string{"system/capability/revocations/aa", "system/capability/withdrawals/aa/bb"} {
		r4Expect(t, r11Put(p, c.f.y, wide.Hash, rel, junk, c.inc), 200, "", "a covering token writes "+rel)
		r4Expect(t, r11Put(p, c.f.y, narrow.Hash, rel, junk, c.inc), 403, "capability_denied", "a token not covering "+rel)
	}
	// A marker is unbound by unregister for a caller whose token covers it.
	r4Expect(t, r4Dispatch(p, c.z, c.l2.Hash, c.l2.Hash, c.inc), 200, "", "antecedent: Z revokes l2")
	rel := "system/capability/revocations/" + hexOf(c.l2.Hash)
	exec := MakeExecute("r11", "/"+p.localPeer+"/system/handler", "unregister", EmptyParams(),
		withAuthor(c.f.y.IdentityHash()), withCapability(wide.Hash), withResource(ResourceTarget("system/handler/"+rel)))
	r4Expect(t, r4Run(p, exec, c.inc, c.f.y), 200, "", "unregister at a marker path, by a covering token")
	if _, ok := p.store.GetAt("/" + p.localPeer + "/" + rel); ok {
		t.Error("the token covered the path; the write it grants was not made")
	}
	// system/peer/revocations/: ordinary authorization, plus verify-before-bind.
	k, _ := MakeIdentity(fixedSeed(0xC5))
	prel := "system/peer/revocations/" + hexOf(k.IdentityHash())
	rv, sg := r56Revocation(k, k)
	r4Expect(t, r11Put(p, c.f.y, wide.Hash, prel, rv, r11Copy(c.inc, sg, k.PeerEntity())), 200, "", "a valid self-revocation")
	rv2 := mustEntity("system/peer/revocation", cbor.NewMap(cbor.Entry("peer", cbor.Bytes(k.IdentityHash())), cbor.Entry("revoked_at", cbor.Uint(1))))
	r4Expect(t, r11Put(p, c.f.y, wide.Hash, prel, rv2, r11Copy(c.inc, k.SignEntity(rv2), k.PeerEntity())), 200, "",
		"another valid self-revocation over a bound one (no grow-only refusal)")
	r4Expect(t, r11Put(p, c.f.y, wide.Hash, prel, junk, c.inc), 403, "permission_denied", "junk: verify-before-bind")
	rv3 := mustEntity("system/peer/revocation", cbor.NewMap(cbor.Entry("peer", cbor.Bytes(k.IdentityHash())), cbor.Entry("revoked_at", cbor.Uint(3))))
	r4Expect(t, r11Put(p, c.f.y, wide.Hash, prel, rv3, r11Copy(c.inc, c.f.y.SignEntity(rv3), k.PeerEntity())), 403, "permission_denied",
		"a revocation signed by someone other than the key")
}

// ── B3 / D7 · S-9 retention ─────────────────────────────────────────────────

func TestRev11CarriedRevocationDeniesOnlyItsRequest(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	// K: a key nothing here depends on, holding a carried (unstored) root.
	k, _ := MakeIdentity(fixedSeed(0xC1))
	inc := make(Included)
	kc := r11Cap(t, p, k, inc, s7Grant(p.localPeer))
	inc.Add(k.PeerEntity())
	rv, sg := r56Revocation(k, k)
	r4Expect(t, r56Get(p, k, kc.Hash, r11Copy(inc, rv, sg)), 403, "peer_revoked", "a request K authors carrying K's revocation")
	if _, ok := p.store.GetAt(r56PeerRevPath(p, k)); ok {
		t.Error("nothing here depends on K: its revocation is not persisted")
	}
	r56Served(t, r56Get(p, k, kc.Hash, inc), "K's next request, carrying nothing (was refused from the cache)")

	// A chain link's key: Y granted l1→… Z's request carrying Y's revocation is refused;
	// the chain is only carried, so nothing persists, and Z's next request is served.
	rvY, sgY := r56Revocation(c.f.y, c.f.y)
	r4Expect(t, r56Get(p, c.z, c.l2.Hash, r11Copy(c.inc, rvY, sgY)), 403, "capability_revoked", "a link granted by a key revoked in this request")
	r56Served(t, r56Get(p, c.z, c.l2.Hash, c.inc), "the same chain, next request (was bound by the chain-beside tier)")

	// authenticate: carrying its own revocation → 401 peer_revoked; the next one → 200.
	o, _ := r11Handshake(t, p, k, rv, sg)
	r4Expect(t, o, 401, "peer_revoked", "authenticate carrying the key's own revocation")
	o, _ = r11Handshake(t, p, k)
	r4Expect(t, o, 200, "", "the next authenticate, carrying nothing (was refused from the cache)")
}

func TestRev11RevocationPersistedWhileDependedOn(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	carry := func(k Identity) {
		rv, sg := r56Revocation(k, k)
		r56Get(p, c.f.y, c.l1.Hash, r11Copy(c.inc, rv, sg, k.PeerEntity()))
	}
	// A policy entry naming the key.
	k1, _ := MakeIdentity(fixedSeed(0xC2))
	r11Policy(p, k1.PeerID())
	carry(k1)
	if _, ok := p.store.GetAt(r56PeerRevPath(p, k1)); !ok {
		t.Error("a key a policy entry names: persisted")
	}
	// A bound statement the key signed.
	k2, _ := MakeIdentity(fixedSeed(0xC3))
	stmt := s10Target("k2-statement")
	p.store.PutEntity(k2.PeerEntity())
	if !p.store.Bind(s10Slot(k2.PeerID(), stmt), k2.SignEntity(stmt)) {
		t.Fatal("antecedent: bind k2's statement")
	}
	carry(k2)
	if _, ok := p.store.GetAt(r56PeerRevPath(p, k2)); !ok {
		t.Error("a key with a bound statement here: persisted (was cached)")
	}
	// A stored chain naming the key.
	k3, _ := MakeIdentity(fixedSeed(0xC4))
	p.store.Bind("/"+p.localPeer+"/app/caps/k3", r56Token(t, p.identity, k3, p.localPeer, nil, s7Grant(p.localPeer)))
	carry(k3)
	if _, ok := p.store.GetAt(r56PeerRevPath(p, k3)); !ok {
		t.Error("a key a stored link names: persisted")
	}
	// Nothing depends on k4: only the content store holds a link naming it.
	k4, _ := MakeIdentity(fixedSeed(0xC6))
	p.store.PutEntity(r56Token(t, p.identity, k4, p.localPeer, nil, s7Grant(p.localPeer)))
	carry(k4)
	if _, ok := p.store.GetAt(r56PeerRevPath(p, k4)); ok {
		t.Error("content-store presence is not a dependency: not persisted")
	}
	// A persisted revocation ends the key's live session.
	o, kc := r11Handshake(t, p, k1)
	r4Expect(t, o, 401, "peer_revoked", "k1's revocation is bound: authenticate refused")
	_ = kc
	k5, _ := MakeIdentity(fixedSeed(0xC7))
	o, live := r11Handshake(t, p, k5)
	r4Expect(t, o, 200, "", "antecedent: k5 authenticates")
	r11Policy(p, k5.PeerID())
	carry(k5)
	if !live.ended.Load() {
		t.Error("a bound revocation ends the key's live session")
	}
}

// ── D8 · carrying persists nothing ──────────────────────────────────────────

func TestRev11CarriedMaterialPersistsNothing(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	stranger, _ := MakeIdentity(fixedSeed(0xC8))
	other := s10Target("carried-statement")
	extra := []Entity{stranger.PeerEntity(), stranger.SignEntity(other), c.f.x.SignEntity(other)}
	r56Served(t, r56Get(p, c.z, c.l2.Hash, r11Copy(c.inc, extra...)), "antecedent: Z is served")
	for _, e := range append(extra, c.f.x.PeerEntity(), c.f.y.PeerEntity(), c.l1, c.l2, c.f.x.SignEntity(c.l1)) {
		if _, ok := p.store.GetByHash(e.Hash); ok {
			t.Errorf("a carried %s was written to the content store", e.Type)
		}
	}
	for _, slot := range []string{s10Slot(c.f.x.PeerID(), c.l1), s10Slot(c.f.y.PeerID(), c.l2),
		s10Slot(stranger.PeerID(), other), s10Slot(c.f.x.PeerID(), other)} {
		if _, ok := p.store.GetAt(slot); ok {
			t.Errorf("a carried signature was bound at %s", slot)
		}
	}
}

// The reader that used to find a carried entity in the store must now refuse: a second
// request that omits X's system/peer cannot resolve l1's granter, and that is a refusal,
// never a fallback (to the store copy a previous request left, or to the local peer).
func TestRev11FailedResolutionIsARefusal(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	r56Served(t, r56Get(p, c.z, c.l2.Hash, c.inc), "antecedent: the full chain")
	thin := make(Included)
	for k, e := range c.inc {
		if e.Type == "system/peer" && bytesEqual(e.Hash, c.f.x.IdentityHash()) {
			continue
		}
		thin[k] = e
	}
	r4Expect(t, r56Get(p, c.z, c.l2.Hash, thin), 403, "capability_denied",
		"X's system/peer omitted: l1's granter does not resolve in this request's view")
}

func TestRev11PutBindsSignaturesOverThatEntityOnly(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	wide := r11Cap(t, p, c.f.y, c.inc, s7Grant(p.localPeer))
	e, f := s10Target("bound"), s10Target("not-bound")
	inc := r11Copy(c.inc, c.f.x.SignEntity(e), c.f.x.SignEntity(f), s10Junk(c.f.x, e))
	r4Expect(t, r11Put(p, c.f.y, wide.Hash, "app/e", e, inc), 200, "", "Y puts E carrying X's signatures")
	if sg, ok := p.store.GetAt(s10Slot(c.f.x.PeerID(), e)); !ok || !VerifySignature(sg, c.f.x.PeerEntity()) {
		t.Error("the verified signature over the bound entity is bound with it")
	}
	if _, ok := p.store.GetAt(s10Slot(c.f.x.PeerID(), f)); ok {
		t.Error("a carried signature over ANOTHER entity was bound")
	}
}

// ── B1 · S-15 ───────────────────────────────────────────────────────────────

func TestRev11RegisterIsBoundedByTheCaller(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L := "/" + p.localPeer + "/*"
	regOnly := r11Cap(t, p, c.f.y, c.inc, r11Grant([]string{"system/handler"}, []string{L}, []string{"register"}))
	reg := func(cap Entity, name string, scope *cbor.Value) outcome {
		m := []cbor.Pair{cbor.Entry("manifest", cbor.NewMap(
			cbor.Entry("name", cbor.Text(name)),
			cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))),
		))}
		if scope != nil {
			m = append(m, cbor.Entry("requested_scope", *scope))
		}
		exec := MakeExecute("r11", "/"+p.localPeer+"/system/handler", "register",
			mustEntity("system/handler/register-request", cbor.NewMap(m...)),
			withAuthor(c.f.y.IdentityHash()), withCapability(cap.Hash), withResource(ResourceTarget("system/handler/app/"+name)))
		return r4Run(p, exec, c.inc, c.f.y)
	}
	grantsAt := func(name string) []cbor.Value {
		g, ok := p.store.GetAt(grantPathFor(p.localPeer, "app/"+name))
		if !ok {
			return nil
		}
		v, _ := g.Field("grants")
		return asList(v)
	}
	// No requested_scope: an EMPTY grant (was the default self-grant).
	r4Expect(t, reg(regOnly, "bare", nil), 200, "", "register, no scope")
	if g := grantsAt("bare"); len(g) != 0 {
		t.Errorf("a caller-registered handler with no scope got %d grant(s), want none", len(g))
	}
	// A scope beyond the caller's token.
	over := valList(r11Grant([]string{"app/over"}, []string{"/" + p.localPeer + "/app/*"}, []string{"*"}))
	r4Expect(t, reg(regOnly, "over", &over), 403, "scope_exceeds_authority", "requested_scope beyond the caller's token")
	if _, ok := p.store.GetAt("/" + p.localPeer + "/app/over"); ok {
		t.Error("a refused register wrote its manifest")
	}
	// Within the caller's token.
	wide := r11Cap(t, p, c.f.y, c.inc, s7Grant(p.localPeer))
	in := valList(r11Grant([]string{"app/in"}, []string{"/" + p.localPeer + "/app/*"}, []string{"run"}))
	r4Expect(t, reg(wide, "in", &in), 200, "", "requested_scope within the caller's token")
	if g := grantsAt("in"); len(g) != 1 {
		t.Errorf("the within-scope handler's grant has %d entries, want 1", len(g))
	}
	// The operator's `*` covers anything.
	op := r11Cap(t, p, c.f.y, c.inc, grantsCbor(openGrantsScope()...).Array...)
	anyScope := valList(r11Grant([]string{"*"}, []string{"*", "/*/*"}, []string{"*"}))
	r4Expect(t, reg(op, "op", &anyScope), 200, "", "an operator token covering *")
	// The peer's own registration (no caller) keeps the default self-grant.
	man := mustEntity("system/handler/register-request", cbor.NewMap(cbor.Entry("manifest", cbor.NewMap(
		cbor.Entry("name", cbor.Text("own")), cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap())))))))
	own := MakeExecute("r11", "/"+p.localPeer+"/system/handler", "register", man, withResource(ResourceTarget("system/handler/app/own")))
	if o := (handlersHandler{p}).register(&dispatchCtx{exec: own}); o.status != 200 {
		t.Fatalf("the peer's own register: %d", o.status)
	}
	if g := grantsAt("own"); len(g) == 0 {
		t.Error("a handler the peer registers itself keeps the default self-grant")
	}
}

func TestRev11ConfigureIsBoundedByTheCaller(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	cfgOnly := r11Cap(t, p, c.f.y, c.inc, r11Grant([]string{"system/capability"}, []string{"/" + p.localPeer + "/*"}, []string{"configure"}))
	cfg := func(cap Entity, key string, grants ...cbor.Value) outcome {
		params := mustEntity("system/capability/policy-entry", cbor.NewMap(
			cbor.Entry("peer_pattern", cbor.Text(key)), cbor.Entry("grants", valList(grants...))))
		exec := MakeExecute("r11", "/"+p.localPeer+"/system/capability", "configure", params,
			withAuthor(c.f.y.IdentityHash()), withCapability(cap.Hash))
		return r4Run(p, exec, c.inc, c.f.y)
	}
	put := r11Grant([]string{"system/tree"}, []string{"/" + p.localPeer + "/*"}, []string{"put"})
	k, _ := MakeIdentity(fixedSeed(0xC9))
	r4Expect(t, cfg(cfgOnly, k.PeerID(), put), 403, "scope_exceeds_authority", "an entry granting tree:put from a configure-only token")
	if _, ok := p.store.GetAt("/" + p.localPeer + "/system/capability/policy/" + k.PeerID()); ok {
		t.Error("a refused configure wrote the entry")
	}
	r4Expect(t, cfg(cfgOnly, k.PeerID()), 200, "", "an empty entry (CAP-2) from a configure-only token")
	wide := r11Cap(t, p, c.f.y, c.inc, s7Grant(p.localPeer))
	r4Expect(t, cfg(wide, k.PeerID(), put), 200, "", "an entry within the caller's token")
	op := r11Cap(t, p, c.f.y, c.inc, grantsCbor(openGrantsScope()...).Array...)
	r4Expect(t, cfg(op, "default", grantsCbor(openGrantsScope()...).Array...), 200, "", "the operator's * configures *")
}

// ── B2 · the handshake mint's lifetime ──────────────────────────────────────

func TestRev11HandshakeTakesTheMatchedEntrysTTL(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x80))
	if err != nil {
		t.Fatal(err)
	}
	expiry := func(id Identity) (created, expires uint64, has bool) {
		t.Helper()
		o, _ := r11Handshake(t, p, id)
		tok, ok := r11Token(o)
		if o.status != 200 || !ok {
			t.Fatalf("authenticate: %d %q", o.status, ocCode(o))
		}
		created, _ = tok.Uint("created_at")
		expires, has = tok.Uint("expires_at")
		return
	}
	a, _ := MakeIdentity(fixedSeed(0xD1))
	r11Policy(p, a.PeerID(), cbor.Entry("ttl_ms", cbor.Uint(60_000)))
	if cr, ex, ok := expiry(a); !ok || ex != cr+60_000 {
		t.Errorf("exact entry ttl_ms 60 s: expires_at %d (present %v), want created_at+60000 = %d", ex, ok, cr+60_000)
	}
	z, _ := MakeIdentity(fixedSeed(0xD2))
	r11Policy(p, z.PeerID(), cbor.Entry("ttl_ms", cbor.Uint(0)))
	if cr, ex, ok := expiry(z); !ok || ex != cr {
		t.Errorf("ttl_ms 0: expires_at %d (present %v), want created_at %d", ex, ok, cr)
	}
	n, _ := MakeIdentity(fixedSeed(0xD3))
	r11Policy(p, n.PeerID())
	if _, _, ok := expiry(n); ok {
		t.Error("an entry with no ttl_ms: no expires_at")
	}
	// `default` with ttl_ms reaches an unnamed identity.
	r11Policy(p, "default", cbor.Entry("ttl_ms", cbor.Uint(5_000)))
	u, _ := MakeIdentity(fixedSeed(0xD4))
	if cr, ex, ok := expiry(u); !ok || ex != cr+5_000 {
		t.Errorf("default ttl_ms 5 s: expires_at %d (present %v)", ex, ok)
	}
	// No entry matches (no default): the floor only, no expires_at.
	p.store.Unbind("/" + p.localPeer + "/system/capability/policy/default")
	if _, _, ok := expiry(u); ok {
		t.Error("floor only: no expires_at (no forced floor expiry)")
	}
}

func TestRev11HandshakeNeverReturnsARevokedToken(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x80))
	if err != nil {
		t.Fatal(err)
	}
	k, _ := MakeIdentity(fixedSeed(0xD5))
	kp := k.PeerEntity()
	grants := p.deriveSeedGrants(kp, k.PeerID())
	t0 := nowMillis()
	for ms := t0; ms < t0+3_000; ms++ {
		tok, _ := p.mintTokenAt(ms, kp.Hash, grants, nil, nil)
		p.store.Bind(revocationMarkerPath(p.localPeer, tok.Hash), mustEntity("system/capability/revocation",
			cbor.NewMap(cbor.Entry("token", cbor.Bytes(tok.Hash)), cbor.Entry("revoked_at", cbor.Uint(ms)))))
	}
	o, _ := r11Handshake(t, p, k)
	tok, ok := r11Token(o)
	if o.status != 200 || !ok {
		t.Fatalf("authenticate: %d", o.status)
	}
	if revocationMarkerExists(p.localPeer, p.store, tok.Hash) {
		t.Error("the handshake returned a token whose marker is bound")
	}
}

// ── B4 · the marker ─────────────────────────────────────────────────────────

func TestRev11MarkerRevokedByAndResolvedExpiry(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L := p.identity
	// A revocation this peer makes on its own decision names this peer.
	params := mustEntity("system/capability/revoke-request", cbor.NewMap(cbor.Entry("token", cbor.Bytes(c.root.Hash))))
	own := MakeExecute("r11", "system/capability", "revoke", params)
	capabilityHandler{p}.handleOp("revoke", &dispatchCtx{exec: own, included: c.inc})
	if by, ok := m11Field(p, c.root.Hash, "revoked_by"); !ok || !bytesEqual(by.Bytes, L.IdentityHash()) {
		t.Error("a marker this peer writes on its own decision carries revoked_by = this peer")
	}
	// expires_at only when the WHOLE chain resolves here.
	now := nowMillis()
	w := s7Grant(L.PeerID())
	parent := r56Token(t, L, c.f.x, L.PeerID(), nil, w, cbor.Entry("expires_at", cbor.Uint(now+1_000_000)))
	child := r56Token(t, c.f.x, c.f.y, L.PeerID(), parent.Hash, w, cbor.Entry("expires_at", cbor.Uint(now+5_000_000)))
	wide := r11Cap(t, p, c.f.y, c.inc, w)
	thin := r11Copy(c.inc, child) // the parent is not carried and not stored
	r4Expect(t, r4Dispatch(p, c.f.y, wide.Hash, child.Hash, thin), 200, "", "revoke a token whose parent does not resolve")
	if ex, ok := m11Field(p, child.Hash, "expires_at"); ok {
		t.Errorf("an unresolved chain: marker expires_at %d, want absent (permanent)", ex.Uint)
	}
	full := r11Copy(c.inc, child, parent)
	child2 := r56Token(t, c.f.x, c.f.y, L.PeerID(), parent.Hash, w, cbor.Entry("expires_at", cbor.Uint(now+4_000_000)))
	full.Add(child2)
	r4Expect(t, r4Dispatch(p, c.f.y, wide.Hash, child2.Hash, full), 200, "", "revoke a token whose chain resolves")
	if ex, ok := m11Field(p, child2.Hash, "expires_at"); !ok || ex.Uint != now+1_000_000 {
		t.Errorf("a resolved chain: marker expires_at %d, want the earliest %d", ex.Uint, now+1_000_000)
	}
}

// ── B5 · the leaf grantee first ─────────────────────────────────────────────

func TestRev11LeafGranteeMatchedFirst(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	stranger, _ := MakeIdentity(fixedSeed(0xD6))
	// A token for a stranger whose system/peer is NOT carried, presented by Y.
	inc := make(Included)
	tok := r11Cap(t, p, stranger, inc, s7Grant(p.localPeer))
	r4Expect(t, r56Get(p, c.f.y, tok.Hash, inc), 403, "capability_denied",
		"a well-formed grantee that is not the author (was 401 unresolvable_grantee)")
	zero := make([]byte, 33)
	z, _ := MakeEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(zero)),
		cbor.Entry("grants", valList(s7Grant(p.localPeer))),
	))
	inc2 := r11Copy(inc, z, p.identity.SignEntity(z))
	r4Expect(t, r56Get(p, c.f.y, z.Hash, inc2), 401, "unresolvable_grantee", "a zero grantee")
}

// ── B6 · G-2 ────────────────────────────────────────────────────────────────

func TestRev11FutureDatedLinkIsNotYetValid(t *testing.T) {
	f := newRG(t)
	now := nowMillis()
	r4Expect(t, r56Chain(t, f, nil, []cbor.Pair{at("created_at", now+3_600_000), at("not_before", now-60_000)}),
		403, "capability_not_yet_valid", "a link created an hour ahead (was capability_denied)")
	// Scope still answers first.
	L := f.p.identity
	root := r56Token(t, L, f.x, L.PeerID(), nil, s7Grant(L.PeerID()))
	leaf := r56Token(t, f.x, f.y, L.PeerID(), root.Hash, r56CapOnly(L.PeerID()), at("created_at", now+3_600_000))
	inc := make(Included)
	for _, e := range []Entity{root, leaf, L.PeerEntity(), f.x.PeerEntity(), f.y.PeerEntity(), L.SignEntity(root), f.x.SignEntity(leaf)} {
		inc.Add(e)
	}
	r4Expect(t, r56Get(f.p, f.y, leaf.Hash, inc), 403, "capability_denied", "future-dated AND out of scope")
}
