package peer

// Landed 0.8.3.26 (ENTITY-CORE-PROTOCOL.md), §6.2 *Mints at a caller's request*,
// *Resolution*, `configure (0.8.3.26)`, `unregister`, §6.8, §3.6 `delegate`, §4.4.
//
//   R1  an entry that is expired, or whose `parent` is expired or revoked, still matches
//       and grants nothing: it suppresses `default` exactly as an empty entry does.
//   R2  §6.8: a handler grant that fails any check — its `parent` revoked, unresolvable
//       or expired, or its own expiry — is a missing grant, 403 permission_denied.
//   R3  `unregister` at a path holding no `system/handler` is 404 not_registered and
//       unbinds nothing.
//   R4  rule 2: a mint whose expires_at is not later than its created_at is refused,
//       403 capability_expired; nothing is stored.
//   R5  `delegate`: "grants are a subset of parent's" — equal is admitted.
//   R6  a token the peer persisted is never a source of a caller's presented capability.
//   R7  `parent` on a policy entry is not a §5.5 chain link (the handler-grant row is
//       TestRev14HandlerGrantParentWalkIsNotLinkage).

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// ── R1 · a dead entry still matches and grants nothing ─────────────────────

func r15Ask(p *Peer, k Identity, kCap Entity, kInc Included, g cbor.Value) outcome {
	return r14Request(p, k, kCap.Hash, kInc, g)
}

// r15DeadEntryRow: a restricting entry for K configured under cfg beside a wider
// `default`; kill(cfg) makes the entry dead; then neither the entry nor `default` mints.
func r15DeadEntryRow(t *testing.T, seed byte, cfgExtra []cbor.Pair, kill func(p *Peer, f rgFixture, cfg Entity, inc Included)) {
	t.Helper()
	f := newRG(t)
	p := f.p
	L := "/" + p.localPeer + "/"
	appGet := r11Grant([]string{"system/tree"}, []string{L + "app/*"}, []string{"get"})
	wideGet := r11Grant([]string{"system/tree"}, []string{L + "*"}, []string{"get"})
	fxPolicy(p, "default", []cbor.Value{wideGet})
	inc := make(Included)
	cfg := r14Root(t, p, f.y, inc, s7Grant(p.localPeer), cfgExtra...)
	k, _ := MakeIdentity(fixedSeed(seed))
	r4Expect(t, r14Configure(p, f.y, cfg.Hash, k.PeerID(), inc, []cbor.Value{appGet}), 200, "", "configure a restricting entry for K")
	kInc := make(Included)
	kCap := r14Root(t, p, k, kInc, s7Grant(p.localPeer))
	// Admit twin: the live entry mints within it, and is K's ceiling (not `default`).
	r4Expect(t, r15Ask(p, k, kCap, kInc, appGet), 200, "", "admit twin: the live entry mints within it")
	r4Expect(t, r15Ask(p, k, kCap, kInc, wideGet), 403, "scope_exceeds_authority", "antecedent: the live entry, not default, is the ceiling")
	kill(p, f, cfg, inc)
	r4Expect(t, r15Ask(p, k, kCap, kInc, appGet), 403, "scope_exceeds_authority", "the dead entry mints nothing from itself")
	r4Expect(t, r15Ask(p, k, kCap, kInc, wideGet), 403, "scope_exceeds_authority", "the dead entry mints nothing from default")
	o, _ := r11Handshake(t, p, k)
	tok, ok := r11Token(o)
	if o.status != 200 || !ok {
		t.Fatalf("authenticate: %d %q", o.status, ocCode(o))
	}
	if r14HasGrant(t, tok, appGet) {
		t.Error("the handshake mints the dead entry's grant")
	}
	if r14HasGrant(t, tok, wideGet) {
		t.Error("the handshake lapses into default under a dead entry")
	}
	// What the floor alone grants is minted with no term from the dead entry's own
	// expires_at: the floor is not withdrawn (§6.2 CAP-2: a withdrawal, not a ban).
	if validityVerdict(tok, nowMillis()) != VerdictAllow {
		t.Error("the floor token minted under a dead entry is not valid now")
	}
}

func TestRev15RevokedEntrySuppressesDefault(t *testing.T) {
	r15DeadEntryRow(t, 0xF1, nil, func(p *Peer, f rgFixture, cfg Entity, inc Included) {
		r4Expect(t, r4Dispatch(p, f.y, cfg.Hash, cfg.Hash, inc), 200, "", "Y revokes cfg, the entry's parent")
	})
}

func TestRev15ExpiredEntrySuppressesDefault(t *testing.T) {
	exp := nowMillis() + 60_000
	r15DeadEntryRow(t, 0xF2, []cbor.Pair{cbor.Entry("expires_at", cbor.Uint(exp))}, func(p *Peer, f rgFixture, cfg Entity, inc Included) {
		r14Clock(t, 7_200_000)
	})
}

// R1′ · §4.4 (0.8.3.26): a handshake mint under a matched entry carries that entry's
// ttl_ms ("what the floor alone grants is minted as above") even when the entry is
// dead; the entry's own expires_at caps a mint only under a LIVE entry (§6.2).
func TestRev15DeadEntryTTLStillBoundsTheFloorToken(t *testing.T) {
	f := newRG(t)
	p := f.p
	L := "/" + p.localPeer + "/"
	appGet := r11Grant([]string{"system/tree"}, []string{L + "app/*"}, []string{"get"})
	wideGet := r11Grant([]string{"system/tree"}, []string{L + "*"}, []string{"get"})
	fxPolicy(p, "default", []cbor.Value{wideGet})
	inc := make(Included)
	cfg := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
	k, _ := MakeIdentity(fixedSeed(0xF6))
	const ttl = 600_000
	r4Expect(t, r14Configure(p, f.y, cfg.Hash, k.PeerID(), inc, []cbor.Value{appGet},
		cbor.Entry("ttl_ms", cbor.Uint(ttl))), 200, "", "configure a restricting entry with ttl_ms")
	r4Expect(t, r4Dispatch(p, f.y, cfg.Hash, cfg.Hash, inc), 200, "", "Y revokes cfg, the entry's parent")
	o, _ := r11Handshake(t, p, k)
	tok, ok := r11Token(o)
	if o.status != 200 || !ok {
		t.Fatalf("authenticate: %d %q", o.status, ocCode(o))
	}
	if r14HasGrant(t, tok, appGet) || r14HasGrant(t, tok, wideGet) {
		t.Error("the handshake mints a grant from the dead entry or default")
	}
	created, _ := tok.Uint("created_at")
	exp, ok := tok.Uint("expires_at")
	if !ok || exp != created+ttl {
		t.Errorf("floor token expires_at = %d (present %v), want created_at+ttl_ms = %d", exp, ok, created+ttl)
	}
}

func TestRev15DeadEntryExpiresAtDoesNotCapTheFloorToken(t *testing.T) {
	f := newRG(t)
	p := f.p
	wideGet := r11Grant([]string{"system/tree"}, []string{"/" + p.localPeer + "/*"}, []string{"get"})
	fxPolicy(p, "default", []cbor.Value{wideGet})
	k, _ := MakeIdentity(fixedSeed(0xF7))
	fxPolicy(p, k.PeerID(), nil, cbor.Entry("expires_at", cbor.Uint(nowMillis()-3_600_000)))
	o, _ := r11Handshake(t, p, k)
	tok, ok := r11Token(o)
	if o.status != 200 || !ok {
		t.Fatalf("authenticate: %d %q", o.status, ocCode(o))
	}
	if r14HasGrant(t, tok, wideGet) {
		t.Error("the handshake lapses into default under a dead entry")
	}
	if exp, ok := tok.Uint("expires_at"); ok {
		t.Errorf("floor token under a dead entry carries its expires_at (%d)", exp)
	}
}

// ── R2 · a handler grant whose parent fails is permission_denied ───────────

// (The revoked-parent and expired-parent rows are TestRev14RevokingTheRegistrantToken-
// DeniesTheHandler and TestRev14AnExpiredRegistrantTokenDeniesTheHandler; the grant's
// own expiry is TestRdExpiredGrantIsPermissionDenied.) This is the unresolvable arm.
func TestRev15HandlerGrantUnresolvableParentIsPermissionDenied(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	reg := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
	other := r14Root(t, p, f.x, inc, s7Grant(p.localPeer))
	r4Expect(t, r14Register(p, f.y, reg.Hash, "h", nil, inc), 200, "", "register under reg")
	r4Expect(t, r14Call(p, f.x, other.Hash, "h", inc), 501, "unsupported_operation", "antecedent: the grant validates (no body)")
	bogus := make([]byte, 33)
	bogus[1] = 0xAB
	g, sig := p.mintToken(p.identity.IdentityHash(), valList(), bogus, nil)
	p.store.Bind(grantPathFor(p.localPeer, "app/h"), g)
	p.store.Bind("/"+p.localPeer+"/system/signature/"+hexOf(g.Hash), sig)
	r4Expect(t, r14Call(p, f.x, other.Hash, "h", inc), 403, "permission_denied", "§6.8: a grant whose parent does not resolve")
}

// ── R3 · unregister at a path holding no system/handler ────────────────────

func r15Unregister(p *Peer, by Identity, capH []byte, rel string, inc Included) outcome {
	exec := MakeExecute("r15", "/"+p.localPeer+"/system/handler", "unregister", EmptyParams(),
		withAuthor(by.IdentityHash()), withCapability(capH), withResource(ResourceTarget("system/handler/"+rel)))
	return r4Run(p, exec, inc, by)
}

func TestRev15UnregisterAtANonHandlerPathIsNotRegistered(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	wide := r11Cap(t, p, c.f.y, c.inc, s7Grant(p.localPeer))
	r4Expect(t, r4Dispatch(p, c.z, c.l2.Hash, c.l2.Hash, c.inc), 200, "", "antecedent: Z revokes l2")
	marker := "system/capability/revocations/" + hexOf(c.l2.Hash)
	r4Expect(t, r15Unregister(p, c.f.y, wide.Hash, marker, c.inc), 404, "not_registered", "unregister at a marker's path")
	if _, ok := p.store.GetAt("/" + p.localPeer + "/" + marker); !ok {
		t.Error("unregister unbound the revocation marker")
	}
	r4Expect(t, r56Get(p, c.z, c.l2.Hash, c.inc), 403, "capability_revoked", "the marker still revokes")
	k, _ := MakeIdentity(fixedSeed(0xF3))
	entry := "system/capability/policy/" + k.PeerID()
	fxPolicy(p, k.PeerID(), nil)
	r4Expect(t, r15Unregister(p, c.f.y, wide.Hash, entry, c.inc), 404, "not_registered", "unregister at a policy entry's path")
	if _, ok := p.store.GetAt("/" + p.localPeer + "/" + entry); !ok {
		t.Error("unregister unbound the policy entry")
	}
	r4Expect(t, r15Unregister(p, c.f.y, wide.Hash, "app/none", c.inc), 404, "not_registered", "unregister at an unbound path")
	// Admit twin: a registered handler is unregistered.
	r4Expect(t, r14Register(p, c.f.y, wide.Hash, "h", nil, c.inc), 200, "", "register app/h")
	r4Expect(t, r15Unregister(p, c.f.y, wide.Hash, "app/h", c.inc), 200, "", "admit twin: unregister a handler")
	for _, rel := range []string{"app/h", "system/handler/app/h", "system/capability/grants/app/h"} {
		if _, ok := p.store.GetAt("/" + p.localPeer + "/" + rel); ok {
			t.Errorf("unregister left %s bound", rel)
		}
	}
}

// ── R4 · never store an empty grant ────────────────────────────────────────

// A token whose expires_at lies inside the skew window: still valid by §5.5
// (F < end + S) but not later than the mint's created_at.
func TestRev15RegisterUnderAnInSkewTokenIsCapabilityExpired(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	stale := r14Root(t, p, f.y, inc, s7Grant(p.localPeer), cbor.Entry("expires_at", cbor.Uint(nowMillis()-VALIDITY_SKEW_MS/3)))
	r4Expect(t, r14Register(p, f.y, stale.Hash, "h", nil, inc), 403, "capability_expired", "rule 2: register under an in-skew token")
	for _, rel := range []string{"app/h", "system/handler/app/h", "system/capability/grants/app/h"} {
		if _, ok := p.store.GetAt("/" + p.localPeer + "/" + rel); ok {
			t.Errorf("a refused register bound %s", rel)
		}
	}
	live := r14Root(t, p, f.y, inc, s7Grant(p.localPeer), cbor.Entry("expires_at", cbor.Uint(nowMillis()+3_600_000)))
	r4Expect(t, r14Register(p, f.y, live.Hash, "h", nil, inc), 200, "", "admit twin: a token expiring in the future")
}

func TestRev15ConfigureUnderAnInSkewTokenIsCapabilityExpired(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	k, _ := MakeIdentity(fixedSeed(0xF4))
	path := "/" + p.localPeer + "/system/capability/policy/" + k.PeerID()
	stale := r14Root(t, p, f.y, inc, s7Grant(p.localPeer), cbor.Entry("expires_at", cbor.Uint(nowMillis()-VALIDITY_SKEW_MS/3)))
	r4Expect(t, r14Configure(p, f.y, stale.Hash, k.PeerID(), inc, nil), 403, "capability_expired", "rule 2: configure under an in-skew token")
	if _, ok := p.store.GetAt(path); ok {
		t.Error("a refused configure wrote the entry")
	}
	live := r14Root(t, p, f.y, inc, s7Grant(p.localPeer), cbor.Entry("expires_at", cbor.Uint(nowMillis()+3_600_000)))
	r4Expect(t, r14Configure(p, f.y, live.Hash, k.PeerID(), inc, nil), 200, "", "admit twin: a token expiring in the future")
}

// ── R5 · delegate's subset is ⊆ ────────────────────────────────────────────

func TestRev15DelegateEqualGrantsAreAdmitted(t *testing.T) {
	f := newRG(t)
	p := f.p
	L := p.identity
	noPolicyCeiling(p)
	appGet := r11Grant([]string{"system/tree"}, []string{"/" + p.localPeer + "/app/*"}, []string{"get"})
	allGet := r11Grant([]string{"system/tree"}, []string{"/" + p.localPeer + "/*"}, []string{"get"})
	caller := r56Token(t, L, L, L.PeerID(), nil, s7Grant(L.PeerID()))
	parent := r56Token(t, L, L, L.PeerID(), nil, appGet)
	drive := func(grants ...cbor.Value) outcome {
		inc := make(Included)
		inc.Add(parent)
		params := mustEntity("system/capability/delegate-request", cbor.NewMap(
			cbor.Entry("parent", cbor.Bytes(parent.Hash)), cbor.Entry("grants", valList(grants...))))
		exec := MakeExecute("r15", "system/capability", "delegate", params, withAuthor(L.IdentityHash()))
		return capabilityHandler{p}.handleOp("delegate", &dispatchCtx{exec: exec, callerCap: caller, hasCap: true, included: inc})
	}
	r4Expect(t, drive(appGet), 200, "", "a child equal to its parent link")
	r4Expect(t, drive(allGet), 403, "scope_exceeds_authority", "a child wider than its parent link")
}

// ── R6 · a persisted token is not a presented capability ───────────────────

func TestRev15PersistedTokenIsNotAPresentedCapability(t *testing.T) {
	f := newRG(t)
	p := f.p
	inc := make(Included)
	tok := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
	r4Expect(t, r14Register(p, f.y, tok.Hash, "h", nil, inc), 200, "", "register under T")
	if _, ok := p.store.GetByHash(tok.Hash); !ok {
		t.Fatal("antecedent: T is persisted as the grant's parent")
	}
	r56Served(t, r56Get(p, f.y, tok.Hash, inc), "antecedent: T carried in included is served")
	bare := make(Included)
	bare.Add(p.identity.PeerEntity())
	bare.Add(p.identity.SignEntity(tok))
	r4Expect(t, r56Get(p, f.y, tok.Hash, bare), 403, "capability_denied", "T presented by hash, not in included")
}

// ── R7 · a policy entry's parent is not a chain link ───────────────────────

// Z configures under the delegated l2 (local → X → Y → Z): the entry's granter is
// the local peer and l2's grantee is Z, so §5.5 linkage across `parent` would always
// fail. The entry is live, and its parent walk is read for validity and revocation.
func TestRev15PolicyEntryParentIsNotLinkage(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L := "/" + p.localPeer + "/"
	appGet := r11Grant([]string{"system/tree"}, []string{L + "app/*"}, []string{"get"})
	k, _ := MakeIdentity(fixedSeed(0xF5))
	r4Expect(t, r14Configure(p, c.z, c.l2.Hash, k.PeerID(), c.inc, []cbor.Value{appGet}), 200, "", "Z configures under l2")
	kInc := make(Included)
	kCap := r14Root(t, p, k, kInc, s7Grant(p.localPeer))
	r4Expect(t, r15Ask(p, k, kCap, kInc, appGet), 200, "", "the entry under a delegated parent is live")
	c.revoke(p.identity, c.l1)
	r4Expect(t, r15Ask(p, k, kCap, kInc, appGet), 403, "scope_exceeds_authority", "an intermediate link of the parent revoked: the entry grants nothing")
}
