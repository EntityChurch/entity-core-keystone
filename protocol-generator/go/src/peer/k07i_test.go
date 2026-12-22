package peer

// k07i_test.go — core -F Amendments 4 and 5 (§13: F-13; §14: F14–F17, rows §14.5) and core -H
// Amendment 1 (§10: H-4), built at go (2026-12-07). Every row carries its control; each plant
// was run in a scratch copy and its result is recorded at the row.
//
//   F17 a register mints under the authority its access runs under; own act is an explicit
//       state, never a null → TestF17HandlerOwnBehalfRegisterIsBoundedByItsGrant (F-17),
//       TestF17NullCapabilityNotOwnActIsCapabilityDenied
//   F14 the naming reads stored authority only, names what it can, reports what it cannot
//       → TestF14NamingReadsStoredAuthorityAndNamesWhatItCan (F-14 (a), (b), + (c)),
//         TestF14dNonMapDataAtAnAuthorityHomeIsUnjudged (F-14 (d), 0.8.4.10 §6.2, 2026-12-08)
//   F15 a policy path bound to an entity this peer does not hold is dead at every reader
//       → TestF15BoundUnheldPolicyEntryIsDead (F-15)
//   F16 a dead entry's ttl_ms that does not decode is absent → TestF16UndecodableTTLIsAbsent (F-16)
//   H-4 a link whose type extends the token type is not a token
//       → TestH4LinkOfATypeExtendingTheTokenIsDenied (H-4)
//   F-13 a marker outlives its token's expiry → TestF13MarkerOutlivesItsTokensExpiry (F-13)

import (
	"strings"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// rootsComplete adapts the F14 naming to the ([]Entity, error) shape the rows written before
// it read: an incomplete naming is the error, listing its unjudged paths. F14's own rows read
// RootsNaming directly.
func rootsComplete(n RootsNaming) ([]Entity, error) {
	if !n.Complete() {
		return n.Roots, errIncomplete(n.Unjudged)
	}
	return n.Roots, nil
}

type errIncomplete []string

func (e errIncomplete) Error() string { return "naming incomplete: " + strings.Join(e, ", ") }

func unjudgedHas(n RootsNaming, path string) bool {
	for _, u := range n.Unjudged {
		if u == path {
			return true
		}
	}
	return false
}

// f17Req is a register-request whose manifest requests scope (internal_scope) and declares
// one operation.
func f17Req(name string, scope cbor.Value) Entity {
	return mustEntity("system/handler/register-request", cbor.NewMap(cbor.Entry("manifest", cbor.NewMap(
		cbor.Entry("name", cbor.Text(name)),
		cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))),
		cbor.Entry("internal_scope", scope),
	))))
}

// f17Nothing reports whether register wrote nothing at app/{name}.
func f17Nothing(t *testing.T, p *Peer, name, why string) {
	t.Helper()
	for _, rel := range []string{"app/" + name, "system/handler/app/" + name, "system/capability/grants/app/" + name} {
		if _, ok := p.store.GetAt("/" + p.localPeer + "/" + rel); ok {
			t.Errorf("%s: something was written at %s", why, rel)
		}
	}
}

// ── F17 ─────────────────────────────────────────────────────────────────────

// F-17 (§14.5): a handler H whose grant covers `register` at P and nothing else, with no
// caller (handlerOwnBehalf, the in-process seat of an autonomous sub-dispatch), registers at
// P a handler requesting system/tree `get` on app/* → 403 scope_exceeds_authority, nothing
// installed. Control: the peer's own act registers the same → installed, its grant carrying
// no minted_under. Further arms, one per branch of the seat:
//   - H's grant does not cover `register` at P' → 403 capability_denied, nothing installed;
//   - a request WITHIN H's grant → installed, minted_under = H's grant's content hash, no
//     expires_at (H's has none), and the grant validates at dispatch (storedAuthorityVerdict
//     walks to H's grant, retained);
//   - an H grant carrying expires_at → the minted grant carries the same expires_at; an H
//     grant already expired → 403 capability_expired, nothing installed (rule 2, the same
//     rules as for a caller's capability).
//
// RED BEFORE (2026-12-07): no seat existed; a register reached with no capability was read
// as the peer's own act — the F-17 input installed, unbounded, with no minted_under.
// PLANT A2 (bound skipped on own behalf: `!ownAct && ctx.hasCap && !grantsWithin…`) → RED.
// PLANT A1 (seat's check_grant_covers dropped) → RED (the does-not-cover arm).
func TestF17HandlerOwnBehalfRegisterIsBoundedByItsGrant(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x90))
	if err != nil {
		t.Fatal(err)
	}
	coversRegisterAt := func(rel string) cbor.Value {
		return valList(grantSpec{handlers: []string{"system/handler"}, operations: []string{"register"},
			resources: []string{"system/handler/" + rel}}.toCbor())
	}
	treeGet := valList(grantSpec{handlers: []string{"system/tree"}, operations: []string{"get"},
		resources: []string{"app/*"}}.toCbor())

	// H: installed by the peer's own act, its grant covering register at app/f17p only.
	r4Expect(t, p.peerActHandlers("register", "system/handler/app/f17h", f17Req("f17h", coversRegisterAt("app/f17p"))),
		200, "", "antecedent: the peer installs H")
	hGrant, code := p.validateOwnGrantCode("/" + p.localPeer + "/app/f17h")
	if code != "" {
		t.Fatalf("antecedent: H's grant does not validate (%s)", code)
	}

	// F-17.
	r4Expect(t, p.handlerOwnBehalf(hGrant, "register", "system/handler/app/f17p", f17Req("f17p", treeGet)),
		403, "scope_exceeds_authority", "F-17: H registers, on its own behalf, a handler requesting system/tree get app/*")
	f17Nothing(t, p, "f17p", "F-17")

	// Seat branch: H's grant does not cover register at P'.
	r4Expect(t, p.handlerOwnBehalf(hGrant, "register", "system/handler/app/f17q", f17Req("f17q", valList())),
		403, "capability_denied", "F17 seat: H's grant does not cover register at P'")
	f17Nothing(t, p, "f17q", "F17 seat")

	// Within H's grant: installed under it.
	r4Expect(t, p.handlerOwnBehalf(hGrant, "register", "system/handler/app/f17p", f17Req("f17p", coversRegisterAt("app/f17p"))),
		200, "", "F17: H registers within its own grant")
	if g, ok := p.store.GetAt(grantPathFor(p.localPeer, "app/f17p")); !ok {
		t.Error("F17 within: no grant installed")
	} else {
		if mu, ok := g.Bytes("minted_under"); !ok || !bytesEqual(mu, hGrant.Hash) {
			t.Error("F17 within: the grant is not minted under H's grant")
		}
		if _, ok := g.Field("expires_at"); ok {
			t.Error("F17 within: an expires_at H's grant does not carry")
		}
		if holdsIssuanceRecord(p.localPeer, p.store, g.Hash) {
			t.Error("F17 within: a grant minted under an authority was recorded as a root")
		}
	}
	if _, code := p.validateOwnGrantCode("/" + p.localPeer + "/app/f17p"); code != "" {
		t.Errorf("F17 within: the grant minted under H's does not validate at dispatch (%s)", code)
	}

	// expires_at follows H's grant; an expired H grant mints nothing.
	future := nowMillis() + 3_600_000
	hExp, _ := p.mintToken(p.identity.IdentityHash(), coversRegisterAt("app/f17e"), nil, &future)
	p.store.PutEntity(hExp)
	r4Expect(t, p.handlerOwnBehalf(hExp, "register", "system/handler/app/f17e", f17Req("f17e", coversRegisterAt("app/f17e"))),
		200, "", "F17: H (expiring) registers within its own grant")
	if g, ok := p.store.GetAt(grantPathFor(p.localPeer, "app/f17e")); !ok {
		t.Error("F17 expiring: no grant installed")
	} else if ex, ok := g.Uint("expires_at"); !ok || ex != future {
		t.Errorf("F17 expiring: expires_at %d (present %v), want H's %d", ex, ok, future)
	}
	past := nowMillis() - 1
	hDead, _ := p.mintToken(p.identity.IdentityHash(), coversRegisterAt("app/f17x"), nil, &past)
	p.store.PutEntity(hDead)
	r4Expect(t, p.handlerOwnBehalf(hDead, "register", "system/handler/app/f17x", f17Req("f17x", valList())),
		403, "capability_expired", "F17: H's grant already expired")
	f17Nothing(t, p, "f17x", "F17 expired")

	// Control: the peer's own act registers the F-17 handler.
	r4Expect(t, p.peerActHandlers("register", "system/handler/app/f17c", f17Req("f17c", treeGet)),
		200, "", "F-17 control: the peer's own act")
	if g, ok := p.store.GetAt(grantPathFor(p.localPeer, "app/f17c")); !ok {
		t.Error("F-17 control: nothing installed")
	} else {
		if _, ok := g.Field("minted_under"); ok {
			t.Error("F-17 control: the own act's grant carries minted_under")
		}
		if !r14HasGrant(t, g, asList(treeGet)[0]) {
			t.Error("F-17 control: the own act's grant does not carry the requested scope")
		}
	}
}

// F17 (§14.4, the pseudocode's `if not own_act and presented is null`): a register with a
// NULL capability that is not the peer's own act is a mint at no authority → 403
// capability_denied, nothing installed. Control: the same request as own act → installed.
// RED BEFORE (2026-12-07): 200 — the null was read as the peer's own act.
// PLANT A3 (`ownAct := ctx.peerAct || !hasAuthority`, the null read as own act) → RED.
func TestF17NullCapabilityNotOwnActIsCapabilityDenied(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x91))
	if err != nil {
		t.Fatal(err)
	}
	scope := valList(grantSpec{handlers: []string{"system/tree"}, operations: []string{"get"},
		resources: []string{"app/*"}}.toCbor())
	exec := MakeExecute("f17n", "/"+p.localPeer+"/system/handler", "register", f17Req("f17n", scope),
		withAuthor(p.identity.IdentityHash()), withResource(ResourceTarget("system/handler/app/f17n")))
	r4Expect(t, (handlersHandler{p}).register(&dispatchCtx{exec: exec, included: make(Included)}),
		403, "capability_denied", "F17: register, null capability, not own act")
	f17Nothing(t, p, "f17n", "F17 null")
	r4Expect(t, p.peerActHandlers("register", "system/handler/app/f17n", f17Req("f17n", scope)),
		200, "", "F17 control: the same register as own act")
	if _, ok := p.store.GetAt(grantPathFor(p.localPeer, "app/f17n")); !ok {
		t.Error("F17 control: own act installed no grant")
	}
}

// ── F14 ─────────────────────────────────────────────────────────────────────

// F-14 (§14.5): R holds T1, recorded. (a) An entity carrying `minted_under` as a text string
// is bound at an `app/` path → the naming for R includes T1 and is COMPLETE (and the same at
// another peer's namespace, the synced-copy form). (b) The same entity at a policy path →
// includes T1 and reports itself INCOMPLETE, listing that path. (c) A policy path bound to a
// hash this peer does not hold → includes T1, incomplete, that path listed (F15's last
// paragraph). Control: nothing unjudged → T1, complete.
// RED BEFORE (2026-12-07): (b) and (c) answered an error and NO roots (F9's fail-closed).
// PLANT B1 (an incomplete naming names nothing: `if len(n.Unjudged) > 0 { n.Roots = nil }`) → RED.
// PLANT B2 (an unjudged entry is skipped silently, not reported) → RED.
func TestF14NamingReadsStoredAuthorityAndNamesWhatItCan(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newRG(t)
		p := f.p
		t1 := recordedRoot(t, p, f.y.IdentityHash(), nil)
		odd := mustEntity("system/capability/policy-entry", cbor.NewMap(
			cbor.Entry("peer_pattern", cbor.Text(f.y.PeerID())), cbor.Entry("grants", valList()),
			cbor.Entry("minted_under", cbor.Text("not-a-hash"))))
		check := func(why string, complete bool, path string) {
			t.Helper()
			nm := p.IssuedRootsFor(f.y.IdentityHash())
			if !rootSet(nm.Roots)[hexOf(t1.Hash)] {
				t.Errorf("F-14 %s: the naming does not include T1", why)
			}
			if nm.Complete() != complete {
				t.Errorf("F-14 %s: complete = %v, want %v (unjudged %v)", why, nm.Complete(), complete, nm.Unjudged)
			}
			if path != "" && !unjudgedHas(nm, path) {
				t.Errorf("F-14 %s: %s is not listed unjudged (%v)", why, path, nm.Unjudged)
			}
		}
		check("control: nothing unjudged", true, "")

		app := "/" + p.localPeer + "/app/f14"
		p.store.Bind(app, odd)
		check("(a) at an app/ path", true, "")
		other := "/1AnotherPeerSyncedCopyF14/system/capability/policy/" + f.y.PeerID()
		p.store.Bind(other, odd)
		check("(a) at another peer's namespace", true, "")
		p.store.Unbind(app)
		p.store.Unbind(other)

		pol := "/" + p.localPeer + "/system/capability/policy/" + f.y.PeerID()
		p.store.Bind(pol, odd)
		check("(b) at a policy path", false, pol)
		p.store.Unbind(pol)

		p.store.mu.Lock()
		p.store.tree[pol] = hexOf(t1.Hash) + "f14c" // bound to a hash nothing holds
		p.store.mu.Unlock()
		check("(c) a policy path bound to a hash not held", false, pol)
		p.store.Unbind(pol)
		check("control: the binding removed", true, "")
	})
}

// ── F15 ─────────────────────────────────────────────────────────────────────

// F-15 (§14.5): `default` grants above the floor; R's policy path is bound to a hash the
// peer does not hold; R authenticates → the FLOOR ONLY, and no expires_at from it. The
// same entry bounds `request` to nothing (requestCeiling: matched, empty). Control: the
// binding removed → default's grants (and request's ceiling is default's).
// RED BEFORE (2026-12-07): R received default's grants (the unheld entry read as no entry).
// PLANT C (matchedPolicyEntry drops the bound-not-held arm) → RED.
func TestF15BoundUnheldPolicyEntryIsDead(t *testing.T) {
	appGet := r11Grant([]string{"system/tree"}, []string{"app/*"}, []string{"get"})
	p, err := NewPeer(fixedSeed(0x92))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := MakeIdentity(fixedSeed(0x93))
	r4Expect(t, p.peerAct("configure", mustEntity("system/capability/policy-entry", cbor.NewMap(
		cbor.Entry("peer_pattern", cbor.Text("default")), cbor.Entry("grants", valList(appGet))))),
		200, "", "antecedent: default grants app/* get, above the floor")
	path := "/" + p.localPeer + "/system/capability/policy/" + r.PeerID()
	p.store.mu.Lock()
	p.store.tree[path] = strings.Repeat("ab", 33) // a hash nothing holds
	p.store.mu.Unlock()
	if _, ok := p.store.GetAt(path); ok {
		t.Fatal("antecedent: the bound entity is held")
	}

	_, o := establishIn(t, p, r)
	tok, _ := r11Token(o)
	g, _ := tok.Field("grants")
	if r14HasGrant(t, tok, appGet) || len(asList(g)) != len(discoveryFloor()) {
		t.Errorf("F-15: R received %d grants (default's: %v), want the floor only", len(asList(g)), r14HasGrant(t, tok, appGet))
	}
	if ex, has := tok.Field("expires_at"); has && ex.Kind != cbor.KindNull {
		t.Error("F-15: the floor token carries an expires_at from an entry it cannot read")
	}
	if c := p.requestCeiling(&dispatchCtx{included: kInc(r.PeerEntity())}, r.IdentityHash()); c == nil || len(c.grants) != 0 {
		t.Error("F-15: request's ceiling for R is not the dead entry's (nothing)")
	}

	p.store.Unbind(path)
	_, o = establishIn(t, p, r)
	tok, _ = r11Token(o)
	if !r14HasGrant(t, tok, appGet) {
		t.Error("F-15 control: the binding removed, R did not receive default's grants")
	}
	if c := p.requestCeiling(&dispatchCtx{included: kInc(r.PeerEntity())}, r.IdentityHash()); c == nil || len(c.grants) != 1 {
		t.Error("F-15 control: request's ceiling for R is not default's")
	}
}

// ── F16 ─────────────────────────────────────────────────────────────────────

// F-16 (§14.5): R's entry is stored with `ttl_ms` a text string; R authenticates → the
// FLOOR ONLY, its token with NO expires_at. Control: `ttl_ms` 60000 and `grants` not an
// array → the floor, expires_at = created_at + 60000. (TestAL3…'s "ttl_ms not uint" row
// asserts the floor for the first input but not the absent expires_at; its AL2 rows use a
// text `minted_under`, not §14.5's `grants` — so this row is added, not named.)
// GREEN BEFORE (2026-12-07): durationTerm reads a non-uint ttl_ms as no term. No plant: the
// behaviour was already in place; the row pins it.
func TestF16UndecodableTTLIsAbsent(t *testing.T) {
	appGet := r11Grant([]string{"system/tree"}, []string{"app/*"}, []string{"get"})
	r, _ := MakeIdentity(fixedSeed(0x95))
	for _, row := range []struct {
		why   string
		pairs []cbor.Pair
		ttl   bool
	}{
		{"ttl_ms a text string", []cbor.Pair{cbor.Entry("grants", valList(appGet)), cbor.Entry("ttl_ms", cbor.Text("60000"))}, false},
		{"control: ttl_ms 60000, grants not an array", []cbor.Pair{cbor.Entry("grants", cbor.Text("x")), cbor.Entry("ttl_ms", cbor.Uint(60000))}, true},
	} {
		p, err := NewPeer(fixedSeed(0x94))
		if err != nil {
			t.Fatal(err)
		}
		pairs := append([]cbor.Pair{cbor.Entry("peer_pattern", cbor.Text(r.PeerID()))}, row.pairs...)
		p.store.Bind("/"+p.localPeer+"/system/capability/policy/"+r.PeerID(), mustEntity("system/capability/policy-entry", cbor.NewMap(pairs...)))
		_, o := establishIn(t, p, r)
		tok, _ := r11Token(o)
		g, _ := tok.Field("grants")
		if r14HasGrant(t, tok, appGet) || len(asList(g)) != len(discoveryFloor()) {
			t.Errorf("F-16 %s: R received %d grants, want the floor only", row.why, len(asList(g)))
		}
		ca, _ := tok.Field("created_at")
		ex, has := tok.Field("expires_at")
		has = has && ex.Kind != cbor.KindNull
		if row.ttl && (!has || ex.Uint != ca.Uint+60000) {
			t.Errorf("F-16 %s: expires_at %v (present %v), want created_at + 60000", row.why, ex.Uint, has)
		}
		if !row.ttl && has {
			t.Errorf("F-16 %s: the token carries an expires_at", row.why)
		}
	}
}

// ── H-4 ─────────────────────────────────────────────────────────────────────

// H-4 (-H §10.1): as H-1, with C of a type DECLARED to extend system/capability/token —
// declared through register's `types` (system/type/app/receipt, `extends`), the road by which
// this peer accepts a type definition — and a token's fields → 403 capability_denied.
// Control: C as a system/capability/token → served. Every link-type test in this peer is a
// string compare against "system/capability/token" (chainIsTokens, storedAuthorityVerdict,
// validateOwnGrantCode, checkGrantCovers, checkPathPermissionIn, delegate's parent); none
// resolves `extends` (typedefs.go only publishes it).
// GREEN BEFORE (2026-12-07): chainIsTokens is exact.
// PLANT H (chainIsTokens also admits the declared extending type — what an is-a reading
// answers for this input) → RED.
func TestH4LinkOfATypeExtendingTheTokenIsDenied(t *testing.T) {
	for _, row := range []struct {
		why    string
		typ    string
		status uint64
		code   string
	}{
		{"C of app/receipt, declared to extend system/capability/token", "app/receipt", 403, "capability_denied"},
		{"control: C a system/capability/token, the same fields", "system/capability/token", 200, ""},
	} {
		f := newRG(t)
		p := f.p
		z, _ := MakeIdentity(fixedSeed(0x96))
		a3Install(t, p, "app/h4", nil, nil)
		decl := mustEntity("system/handler/register-request", cbor.NewMap(
			cbor.Entry("manifest", cbor.NewMap(cbor.Entry("name", cbor.Text("h4types")),
				cbor.Entry("operations", emptyMap()), cbor.Entry("expression_path", cbor.Text("app/h4types-body")))),
			cbor.Entry("types", cbor.NewMap(cbor.Entry("app/receipt", cbor.NewMap(
				cbor.Entry("name", cbor.Text("app/receipt")),
				cbor.Entry("extends", cbor.Text("system/capability/token")))))),
		))
		r4Expect(t, p.peerActHandlers("register", "system/handler/app/h4types", decl), 200, "", "antecedent: declare app/receipt")
		if td, ok := p.store.GetAt("/" + p.localPeer + "/system/type/app/receipt"); !ok {
			t.Fatal("antecedent: app/receipt is not declared")
		} else if ext, _ := MapField(td.Data, "extends"); ext.Text != "system/capability/token" {
			t.Fatal("antecedent: app/receipt does not declare extends system/capability/token")
		}
		inc := make(Included)
		R := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
		C := k07fLink(t, row.typ, p.localPeer, f.y, z, R.Hash)
		inc.Add(C)
		inc.Add(f.y.SignEntity(C))
		inc.Add(z.PeerEntity())
		r4Expect(t, k07fEcho(p, z, C.Hash, "app/h4", inc), row.status, row.code, "H-4: "+row.why)
	}
}

// ── F-13 ────────────────────────────────────────────────────────────────────

// F-13 (-F §13.1), driven through this peer's clock seam (nowMillis): R holds T1 (a root the
// peer signed, recorded, expires_at = now + 60 s); T1 is revoked (the peer-level road); the
// clock is set past T1's expires_at + S; T1's record is held; the peer runs every MARKER
// housekeeping it has — it has none (no runtime code unbinds under
// system/capability/revocations/: the only runtime unbinds are bootstrap's no-scope grants,
// SweepIssuanceRecords (issued/), tree `put`'s authorized removal, register/unregister
// (grants/, the handler, its interface) and the session record), so the row asserts the
// marker is still bound; the clock is set back before expires_at; T1 is presented → 403
// capability_revoked.
// The row's text says "403 capability_denied (revoked)"; core §5.2a / §3.3 (0.8.3.26) make
// revocation `403 capability_revoked` everywhere, and this peer answers that. Status is the
// row's; the code is the core's (reported as a text disagreement, not resolved here).
// Control: T1's record dropped (SweepIssuanceRecords at the late clock — the record
// housekeeping this peer HAS) and no stored entry resting on T1; clock back; T1 presented →
// 403 with the marker kept (capability_revoked: revocation precedes the record step, §5.2's
// order) and 403 capability_denied once the marker is unbound by authority (root trust).
// GREEN BEFORE (2026-12-07): this peer never drops a marker. No plant: there is no code to
// remove; the row is driven all the same (§13.1: "A peer that never drops a marker meets
// F-13 by construction").
func TestF13MarkerOutlivesItsTokensExpiry(t *testing.T) {
	withoutFixtureRecords(func() {
		for _, control := range []bool{false, true} {
			f := newRG(t)
			p := f.p
			a3Install(t, p, "app/f13", nil, nil)
			inc := make(Included)
			exp := nowMillis() + 60_000
			t1 := r14Root(t, p, f.y, inc, s7Grant(p.localPeer), cbor.Entry("expires_at", cbor.Uint(exp)))
			if err := p.recordIssued(t1); err != nil {
				t.Fatal(err)
			}
			r4Expect(t, k07fEcho(p, f.y, t1.Hash, "app/f13", inc), 200, "", "F-13 antecedent: T1 served")
			r4Expect(t, p.peerAct("revoke", mustEntity("system/capability/revoke-request",
				cbor.NewMap(cbor.Entry("token", cbor.Bytes(t1.Hash))))), 200, "", "F-13: revoke T1")

			prev := nowMillis
			nowMillis = func() uint64 { return exp + VALIDITY_SKEW_MS + 1 }
			if control {
				if n := p.SweepIssuanceRecords(nowMillis()); n == 0 || holdsIssuanceRecord(p.localPeer, p.store, t1.Hash) {
					t.Error("F-13 control antecedent: T1's record was not dropped")
				}
			} else if !holdsIssuanceRecord(p.localPeer, p.store, t1.Hash) {
				t.Error("F-13 antecedent: T1's record is not held")
			}
			nowMillis = prev // the clock set back before T1's expires_at

			if _, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, t1.Hash)); !ok {
				t.Fatal("F-13: T1's marker was dropped")
			}
			r4Expect(t, k07fEcho(p, f.y, t1.Hash, "app/f13", inc), 403, "capability_revoked", "F-13: T1 presented after the clock stepped back")
			if control {
				p.store.Unbind(revocationMarkerPath(p.localPeer, t1.Hash)) // an un-revocation by authority
				r4Expect(t, k07fEcho(p, f.y, t1.Hash, "app/f13", inc), 403, "capability_denied",
					"F-13 control: record dropped, marker unbound → root trust")
			}
		}
	})
}

// F-14 (c) as entity-core-formalization's FM-07d-1 states it (`WithdrawalJudgeRenamed`): a
// withdrawal is complete only after a naming that REPORTS ITSELF COMPLETE, and an entry whose
// bytes return is judged by naming again. R holds T1; a handler grant (app/h) is stored minted
// under T1 and is the only entry resting on it; T1's record is dropped; the grant's bytes are
// not held. The first naming does not include T1 and reports itself incomplete, listing the
// grant's path (control: that result alone is not a complete withdrawal). The bytes return;
// naming again includes T1 and is complete; after its revokes, the handler's grant no longer
// validates at dispatch.
// RED BEFORE (2026-12-07): the first naming answered an error and no roots (F9's fail-closed),
// and nothing distinguished a later complete naming from the failed one.
func TestF14cAWithdrawalIsCompleteOnlyAfterACompleteNaming(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newF7(t, 0xA4)
		p := f.p
		p.store.Unbind(f.policyPath(f.q.PeerID())) // the handler grant is the one entry on T1
		f.drop()
		gp := "/" + p.localPeer + "/system/capability/grants/app/h"
		grant, ok := p.store.GetAt(gp)
		if !ok {
			t.Fatal("antecedent: no handler grant at app/h")
		}
		if _, code := p.validateOwnGrantCode("app/h"); code != "" {
			t.Fatalf("antecedent: app/h's grant does not validate (%s)", code)
		}
		p.store.mu.Lock()
		delete(p.store.content, hexOf(grant.Hash))
		p.store.mu.Unlock()
		if _, ok := p.store.GetAt(gp); ok {
			t.Fatal("antecedent: the grant's bytes are still held")
		}

		first := p.IssuedRootsFor(f.x.IdentityHash())
		if rootSet(first.Roots)[hexOf(f.tok.Hash)] {
			t.Error("F-14 (c): the first naming includes T1 with its record dropped and the grant unheld")
		}
		if first.Complete() || !unjudgedHas(first, gp) {
			t.Errorf("F-14 (c) control: the first naming reads complete (unjudged %v)", first.Unjudged)
		}

		p.store.PutEntity(grant) // the bytes return (sync, fetch by hash)
		second := p.IssuedRootsFor(f.x.IdentityHash())
		if !rootSet(second.Roots)[hexOf(f.tok.Hash)] || !second.Complete() {
			t.Fatalf("F-14 (c): naming again does not include T1 and read complete (unjudged %v)", second.Unjudged)
		}
		for _, r := range second.Roots {
			f.revoke(r.Hash)
		}
		if _, code := p.validateOwnGrantCode("app/h"); code == "" {
			t.Error("F-14 (c): the handler's grant still validates after the complete withdrawal")
		}
	})
}

// K-07i-1 alignment (2026-12-07): a root whose `minted_under` is a present NULL is a root
// (§1.3: a present null is absent; K5 — storedHop reads it so), named, and the naming is
// complete. Held at all five (ocaml moved to it).
func TestNamingNullMintedUnderRootIsARoot(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newRG(t)
		p := f.p
		root := mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())), cbor.Entry("grantee", cbor.Bytes(f.y.IdentityHash())),
			cbor.Entry("grants", valList()), cbor.Entry("created_at", cbor.Uint(nowMillis())),
			cbor.Entry("minted_under", cbor.Value{Kind: cbor.KindNull})))
		p.store.PutEntity(root)
		leaf := mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())), cbor.Entry("grantee", cbor.Bytes(p.identity.IdentityHash())),
			cbor.Entry("grants", valList()), cbor.Entry("created_at", cbor.Uint(nowMillis())),
			cbor.Entry("minted_under", cbor.Bytes(root.Hash))))
		p.store.Bind("/"+p.localPeer+"/system/capability/grants/app/nr", leaf)
		nm := p.IssuedRootsFor(f.y.IdentityHash())
		if !rootSet(nm.Roots)[hexOf(root.Hash)] || !nm.Complete() {
			t.Errorf("a null minted_under root: named %v, complete %v (unjudged %v)", rootSet(nm.Roots)[hexOf(root.Hash)], nm.Complete(), nm.Unjudged)
		}
	})
}

// K-07i-1 alignment AL-D (2026-12-07): an entry at an authority home that does not decode, whose
// `minted_under` is bytes, is LISTED unjudged and its root still NAMED (F14: "names every root it
// can judge"). Green at go from the build; ocaml (not walked) and haskell (judged) moved to it.
func TestNamingUndecodableEntryIsListedAndItsRootNamed(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newRG(t)
		p := f.p
		t1 := mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())), cbor.Entry("grantee", cbor.Bytes(f.y.IdentityHash())),
			cbor.Entry("grants", valList()), cbor.Entry("created_at", cbor.Uint(nowMillis()))))
		p.store.PutEntity(t1)
		path := "/" + p.localPeer + "/system/capability/policy/k07i-ald"
		p.store.Bind(path, mustEntity("system/capability/policy-entry", cbor.NewMap(
			cbor.Entry("peer_pattern", cbor.Text("k07i-ald")), cbor.Entry("grants", cbor.Text("not-an-array")),
			cbor.Entry("minted_under", cbor.Bytes(t1.Hash)))))
		nm := p.IssuedRootsFor(f.y.IdentityHash())
		if !rootSet(nm.Roots)[hexOf(t1.Hash)] || nm.Complete() || !unjudgedHas(nm, path) {
			t.Errorf("AL-D: named %v, complete %v, unjudged %v", rootSet(nm.Roots)[hexOf(t1.Hash)], nm.Complete(), nm.Unjudged)
		}
	})
}

// F-14 (d) (core 0.8.4.10 §6.2 *Withdrawal*: an entry "that does not decode (its `data` not a
// map included) ... does not stop it: the naming names every root it can judge and reports that
// it is incomplete"): R holds T1, recorded. A system/capability/token whose `data` is not a map
// is bound at the grants home (a CBOR integer) and, separately, at the policy home (a text, an
// array) → the naming includes T1, is INCOMPLETE, and lists that path. A policy-entry whose
// `data` is not a map at the policy home is listed too (it already was). Control: a well-formed
// own-act token (map data, no `minted_under`) at the grants home is a root by the peer's own act
// — not listed, the naming complete.
// RED BEFORE (2026-12-08): the token rows read complete — policyEntryDecodes tested a token's
// `minted_under` only, which a non-map `data` reads as absent, so the entry was taken for an
// own-act root and skipped.
func TestF14dNonMapDataAtAnAuthorityHomeIsUnjudged(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newRG(t)
		p := f.p
		t1 := recordedRoot(t, p, f.y.IdentityHash(), nil)
		grants := "/" + p.localPeer + "/system/capability/grants/app/f14d"
		policy := "/" + p.localPeer + "/system/capability/policy/f14d"
		check := func(why string, complete bool, path string) {
			t.Helper()
			nm := p.IssuedRootsFor(f.y.IdentityHash())
			if !rootSet(nm.Roots)[hexOf(t1.Hash)] {
				t.Errorf("F-14 (d) %s: the naming does not include T1", why)
			}
			if nm.Complete() != complete {
				t.Errorf("F-14 (d) %s: complete = %v, want %v (unjudged %v)", why, nm.Complete(), complete, nm.Unjudged)
			}
			if path != "" && !unjudgedHas(nm, path) {
				t.Errorf("F-14 (d) %s: %s is not listed unjudged (%v)", why, path, nm.Unjudged)
			}
		}
		check("control: nothing unjudged", true, "")

		own := mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())), cbor.Entry("grantee", cbor.Bytes(p.identity.IdentityHash())),
			cbor.Entry("grants", valList()), cbor.Entry("created_at", cbor.Uint(nowMillis()))))
		p.store.Bind(grants, own)
		check("control: an own-act token at the grants home", true, "")
		p.store.Unbind(grants)

		for _, c := range []struct {
			why, path, typ string
			data           cbor.Value
		}{
			{"a token, data an integer, at the grants home", grants, "system/capability/token", cbor.Uint(7)},
			{"a token, data a text, at the policy home", policy, "system/capability/token", cbor.Text("not-a-map")},
			{"a token, data an array, at the policy home", policy, "system/capability/token", valList()},
			{"a policy-entry, data a text, at the policy home", policy, "system/capability/policy-entry", cbor.Text("not-a-map")},
		} {
			p.store.Bind(c.path, mustEntity(c.typ, c.data))
			check(c.why, false, c.path)
			p.store.Unbind(c.path)
		}
		check("control: the bindings removed", true, "")
	})
}
