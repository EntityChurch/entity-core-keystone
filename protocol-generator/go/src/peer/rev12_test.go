package peer

// Proposal revision 12 (entity-core-protocol de03092), 2026-10-11. Revision 12 is
// revision 1 plus the defects builds proved real; it WITHDRAWS three things M1 carried:
//
//   X1  S-9 (peer-key revocation), entirely: no system/peer/revocation, no deny entry,
//       no peer_revoked, no any_key_revoked, no retention, no session ended on a key's
//       revocation. A `tree:put` under system/peer/… is an ordinary authorized write.
//       A multi-granter root's count is the constituent signatures that verify (§5.5 M4).
//   X2  `revoked_by` on the system/capability/revocation marker (expires_at is kept).
//   X3  the multi-granter `audience`: landed §5.5 M6 stands — the root is accepted at a
//       peer listed in `signers` whose signature is among the verified ones.
//
// and confirms (C1–C4):
//
//   C1  revoke's scope refusal is 403 capability_denied (S-7), never
//       scope_exceeds_authority (S-15's code for a mint).
//   C3  a handshake mint under an entry with ttl_ms 0 is an empty interval: the token
//       is 403 capability_expired (S-8).
//   C4  delegate: a parent that does not resolve at mint gives no parent expiry term,
//       and that is NOT a fail-open — the chain is verified at every use.
//
// The rule that governs every row: a token grants what it grants; nothing is decided by
// who a party is. Every X row was run RED against the rev-11 fix-up tree (go f5a9db38)
// before the code was deleted.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// r12SelfRevocation is the shape S-9 used to give meaning to: K's own signed statement
// about K. Under revision 12 it is an ordinary entity of a type the core does not define.
func r12SelfRevocation(k Identity) (Entity, Entity) {
	r := mustEntity("system/peer/revocation", cbor.NewMap(
		cbor.Entry("peer", cbor.Bytes(k.IdentityHash())),
		cbor.Entry("revoked_at", cbor.Uint(nowMillis())),
	))
	return r, k.SignEntity(r)
}

// r12PlantPeerState binds, the way a covering token or a host could, both of the entries
// S-9 read for key k: its self-revocation and a deny entry with no `before`.
func r12PlantPeerState(t *testing.T, p *Peer, k Identity) {
	t.Helper()
	rv, sg := r12SelfRevocation(k)
	p.store.PutEntity(k.PeerEntity())
	p.store.Bind("/"+p.localPeer+"/system/peer/revocations/"+hexOf(k.IdentityHash()), rv)
	p.store.Bind(s10Slot(k.PeerID(), rv), sg)
	p.store.Bind("/"+p.localPeer+"/system/peer/deny/"+hexOf(k.IdentityHash()), mustEntity("system/peer/deny",
		cbor.NewMap(cbor.Entry("peer", cbor.Bytes(k.IdentityHash())))))
}

// ── X1 · S-9 withdrawn ──────────────────────────────────────────────────────

func TestRev12AuthenticateReadsNoPeerKeyState(t *testing.T) {
	f := newRG(t)
	p := f.p
	k, _ := MakeIdentity(fixedSeed(0xA1))
	r12PlantPeerState(t, p, k)
	o, _ := r11Handshake(t, p, k)
	r4Expect(t, o, 200, "", "a key with a bound self-revocation and deny entry authenticates (was 401 peer_revoked)")
	j, _ := MakeIdentity(fixedSeed(0xA2))
	rv, sg := r12SelfRevocation(j)
	o, _ = r11Handshake(t, p, j, rv, sg)
	r4Expect(t, o, 200, "", "authenticate carrying the key's own self-revocation (was 401 peer_revoked)")
}

func TestRev12RequestsAndLinksReadNoPeerKeyState(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	// Y granted l2 and holds l1; Z authors with l2. Bind both S-9 entries for Y and Z.
	r12PlantPeerState(t, p, c.f.y)
	r12PlantPeerState(t, p, c.z)
	r56Served(t, r56Get(p, c.z, c.l2.Hash, c.inc), "a chain whose granter and holder have S-9 entries (was 403 capability_revoked / peer_revoked)")
	rvZ, sgZ := r12SelfRevocation(c.z)
	r56Served(t, r56Get(p, c.z, c.l2.Hash, r11Copy(c.inc, rvZ, sgZ)), "a request carrying its author's self-revocation (was 403 peer_revoked)")
	rvY, sgY := r12SelfRevocation(c.f.y)
	r56Served(t, r56Get(p, c.f.y, c.l1.Hash, r11Copy(c.inc, rvY, sgY)), "Y's request carrying Y's self-revocation")
}

func TestRev12CarriedSelfRevocationPersistsNothingEndsNothing(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	k, _ := MakeIdentity(fixedSeed(0xA3))
	o, live := r11Handshake(t, p, k)
	r4Expect(t, o, 200, "", "antecedent: K authenticates")
	tok, _ := r11Token(o)
	// A policy entry names K, K has a live session, and another caller carries K's
	// self-revocation: every S-9 retention dependency at once.
	r11Policy(p, k.PeerID())
	rv, sg := r12SelfRevocation(k)
	r56Served(t, r56Get(p, c.f.y, c.l1.Hash, r11Copy(c.inc, rv, sg, k.PeerEntity())), "the carrier is served")
	if n := len(p.store.BoundEntities("/" + p.localPeer + "/system/peer/revocations/")); n != 0 {
		t.Errorf("%d entit(ies) bound under system/peer/revocations/ for being carried", n)
	}
	exec := MakeExecute("r12", "/"+p.localPeer+"/system/tree", "get", EmptyParams(),
		withAuthor(k.IdentityHash()), withCapability(tok.Hash), withResource(ResourceTarget("system/handler/system/tree")))
	next := p.runChain(live, NewEnvelope(exec, k.PeerEntity(), k.SignEntity(exec), tok, p.identity.PeerEntity(), p.identity.SignEntity(tok)), exec, "/"+p.localPeer+"/system/tree")
	if next.status == 401 {
		t.Errorf("K's next request on its live session: %d %q — a carried self-revocation ended the session", next.status, ocCode(next))
	}
}

func TestRev12PeerSubtreeIsAnOrdinaryWrite(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	wide := r11Cap(t, p, c.f.y, c.inc, s7Grant(p.localPeer))
	narrow := r11Cap(t, p, c.f.y, c.inc, r11Grant([]string{"system/tree"}, []string{"/" + p.localPeer + "/app/*"}, []string{"*"}))
	k, _ := MakeIdentity(fixedSeed(0xA4))
	junk := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("j", cbor.Uint(1))))
	rv, sg := r12SelfRevocation(k)
	forged := c.f.y.SignEntity(rv)
	for _, rel := range []string{"system/peer/revocations/" + hexOf(k.IdentityHash()), "system/peer/deny/" + hexOf(k.IdentityHash())} {
		r4Expect(t, r11Put(p, c.f.y, wide.Hash, rel, junk, c.inc), 200, "", "junk at "+rel+" by a covering token (was 403 permission_denied)")
		r4Expect(t, r11Put(p, c.f.y, wide.Hash, rel, rv, r11Copy(c.inc, forged, k.PeerEntity())), 200, "",
			"a self-revocation signed by someone else at "+rel+": no type-specific meaning")
		r4Expect(t, r11Put(p, c.f.y, wide.Hash, rel, rv, r11Copy(c.inc, sg, k.PeerEntity())), 200, "", "the genuine one at "+rel)
		r4Expect(t, r11Put(p, c.f.y, narrow.Hash, rel, junk, c.inc), 403, "capability_denied", "a token not covering "+rel)
	}
	// Binding there ends nothing and refuses nothing: K still authenticates.
	o, _ := r11Handshake(t, p, k)
	r4Expect(t, o, 200, "", "K authenticates after both paths are bound")
}

func TestRev12MultiGranterCountIsVerifiedSignatures(t *testing.T) {
	gr := newR4Group(t)
	L := gr.p.identity
	verdict := func(root Entity, inc Included) Verdict {
		v := verifyCapabilityChain(gr.p.localPeer, gr.p.store, root, inc)
		if v == VerdictAllow && isRevoked(gr.p.localPeer, gr.p.store, root, inc) {
			return VerdictRevoked
		}
		return v
	}
	exact, inc := msBuild(t, []Identity{L, gr.b}, 2, gr.g, []Identity{L, gr.b})
	inc.Add(exact)
	if verdict(exact, inc) != VerdictAllow {
		t.Fatal("antecedent: a 2-of-2 root signed by both verifies")
	}
	// What S-9 read: b's bound self-revocation, a deny entry, and a carried one.
	r12PlantPeerState(t, gr.p, gr.b)
	rv, sg := r12SelfRevocation(gr.b)
	inc.Add(rv)
	inc.Add(sg)
	if v := verdict(exact, inc); v != VerdictAllow {
		t.Errorf("2-of-2 with S-9 state for one constituent: verdict %v, want Allow (the count is signatures that verify, §5.5 M4)", v)
	}
}

// ── X2 · the marker ─────────────────────────────────────────────────────────

func TestRev12MarkerHasNoRevokedBy(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	r4Expect(t, r4Dispatch(p, c.z, c.l2.Hash, c.l2.Hash, c.inc), 200, "", "Z presents l2, which covers revoke, to revoke l2")
	m, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, c.l2.Hash))
	if !ok {
		t.Fatal("no marker")
	}
	if _, ok := m.Field("revoked_by"); ok {
		t.Error("the marker carries revoked_by (withdrawn by revision 12)")
	}
	if tk, _ := m.Bytes("token"); !bytesEqual(tk, c.l2.Hash) {
		t.Error("marker token")
	}
	if _, ok := m.Uint("revoked_at"); !ok {
		t.Error("marker revoked_at")
	}
	// The peer's own revoke (no author) writes no revoked_by either.
	params := mustEntity("system/capability/revoke-request", cbor.NewMap(cbor.Entry("token", cbor.Bytes(c.l1.Hash))))
	own := MakeExecute("r12", "system/capability", "revoke", params)
	capabilityHandler{p}.handleOp("revoke", &dispatchCtx{exec: own, included: c.inc})
	if _, ok := m11Field(p, c.l1.Hash, "revoked_by"); ok {
		t.Error("a marker the peer writes on its own decision carries revoked_by")
	}
	if _, ok := m11Field(p, c.l1.Hash, "token"); !ok {
		t.Error("the peer's own revoke wrote no marker")
	}
}

// ── X3 · the landed multi-granter root ──────────────────────────────────────

func TestRev12MultiGranterLandedRoot(t *testing.T) {
	gr := newR4Group(t)
	L := gr.p.identity
	ids := []Identity{L, gr.b, gr.c}
	all := append(append([]Identity{}, ids...), gr.g)
	get := func(root Entity, signBy ...Identity) outcome {
		return r56Get(gr.p, gr.g, root.Hash, r56Inc(root, all, signBy...))
	}
	plain := r56Root(t, ids, 2, gr.g, nil)
	r56Served(t, get(plain, L, gr.b), "a landed-shape root, local listed and signed (was 403: audience required)")
	r4Expect(t, get(plain, gr.b, gr.c), 403, "capability_denied", "M6: local listed, threshold met, local did NOT sign")
	outside := r56Root(t, []Identity{gr.b, gr.c, gr.d}, 2, gr.g, nil)
	r4Expect(t, get(outside, gr.b, gr.c), 403, "capability_denied", "M6: local not listed")
	// An `audience` field is no longer read: naming another constituent changes nothing.
	other := r56Root(t, ids, 2, gr.g, audOf(gr.b))
	r56Served(t, get(other, L, gr.b), "a granter map naming audience = b, local listed and signed (was 403)")
}

// ── C1 · revoke's scope refusal ─────────────────────────────────────────────

func TestRev12RevokeScopeRefusalIsCapabilityDenied(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L := "/" + p.localPeer + "/*"
	for _, g := range []cbor.Value{
		r11Grant([]string{"system/capability"}, []string{L}, []string{"request"}),
		r11Grant([]string{"system/tree"}, []string{L}, []string{"*"}),
	} {
		tok := r11Cap(t, p, c.f.y, c.inc, g)
		o := r4Dispatch(p, c.f.y, tok.Hash, c.l2.Hash, c.inc)
		r4Expect(t, o, 403, "capability_denied", "a token not covering system/capability:revoke")
		if ocCode(o) == "scope_exceeds_authority" {
			t.Error("scope_exceeds_authority is a mint's code, never revoke's")
		}
	}
	if _, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, c.l2.Hash)); ok {
		t.Error("a refused revoke wrote a marker")
	}
}

// ── C3 · ttl_ms 0 at the handshake ──────────────────────────────────────────

func TestRev12HandshakeTTLZeroTokenIsExpired(t *testing.T) {
	for _, key := range []string{"exact", "default"} {
		p, err := NewPeer(fixedSeed(0x80))
		if err != nil {
			t.Fatal(err)
		}
		k, _ := MakeIdentity(fixedSeed(0xA5))
		pk := k.PeerID()
		if key == "default" {
			pk = "default"
		}
		r11Policy(p, pk, cbor.Entry("ttl_ms", cbor.Uint(0)))
		o, live := r11Handshake(t, p, k)
		tok, ok := r11Token(o)
		if o.status != 200 || !ok {
			t.Fatalf("%s: authenticate %d", key, o.status)
		}
		cr, _ := tok.Uint("created_at")
		if ex, ok := tok.Uint("expires_at"); !ok || ex != cr {
			t.Errorf("%s ttl_ms 0: expires_at %d (present %v), want created_at %d", key, ex, ok, cr)
		}
		exec := MakeExecute("r12", "/"+p.localPeer+"/system/tree", "get", EmptyParams(),
			withAuthor(k.IdentityHash()), withCapability(tok.Hash), withResource(ResourceTarget("system/handler/system/tree")))
		res := p.runChain(live, NewEnvelope(exec, k.PeerEntity(), k.SignEntity(exec), tok, p.identity.PeerEntity(), p.identity.SignEntity(tok)),
			exec, "/"+p.localPeer+"/system/tree")
		r4Expect(t, res, 403, "capability_expired", key+" ttl_ms 0: start < end fails, the token is expired")
	}
}

// ── C4 · delegate with a parent that does not resolve ───────────────────────

// The lead: parentExpiry drops the parent term when the parent does not resolve at mint.
// It is not a fail-open: verify_capability_chain resolves every link at every use, so
// the child is refused while its parent is missing and is bounded by the parent (and
// S-8's every-link validity) once it is present.
func TestRev12DelegateUnresolvedParentIsNoFailOpen(t *testing.T) {
	f := newRG(t)
	p := f.p
	L := p.identity
	noPolicyCeiling(p)
	now := nowMillis()
	parent := r56Token(t, L, L, L.PeerID(), nil, s7Grant(L.PeerID()), cbor.Entry("expires_at", cbor.Uint(now-120_000)))
	caller := r56Token(t, L, L, L.PeerID(), nil, s7Grant(L.PeerID()))
	params := mustEntity("system/capability/delegate-request", cbor.NewMap(
		cbor.Entry("parent", cbor.Bytes(parent.Hash)), cbor.Entry("grants", valList(s7Grant(L.PeerID())))))
	exec := MakeExecute("r12", "system/capability", "delegate", params, withAuthor(L.IdentityHash()))
	o := capabilityHandler{p}.handleOp("delegate", &dispatchCtx{exec: exec, callerCap: caller, hasCap: true, included: make(Included)})
	child, ok := r11Token(o)
	if o.status != 200 || !ok {
		t.Fatalf("antecedent: delegate mints: %d %q", o.status, ocCode(o))
	}
	if _, ok := child.Uint("expires_at"); ok {
		t.Fatal("antecedent: the unresolved parent contributed an expiry term")
	}
	inc := make(Included)
	for _, e := range o.included {
		inc.Add(e)
	}
	inc.Add(L.PeerEntity())
	r4Expect(t, r56Get(p, L, child.Hash, inc), 403, "capability_denied", "the child, its parent unresolvable at use")
	inc.Add(parent)
	inc.Add(L.SignEntity(parent))
	r4Expect(t, r56Get(p, L, child.Hash, inc), 403, "capability_expired", "the child, its expired parent carried")
}
