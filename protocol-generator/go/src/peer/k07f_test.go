package peer

// k07f_test.go — K-07f-1 (2026-12-07): arch's rulings on the M1 round, built at go.
// Texts: core -H DRAFT 1 (H1, H2; rows H-1, H-2, H-3), core -F Amendment 3 (§12: F10–F13;
// rows F-11, F-12), core -G Amendment 1 (§10: G4; row G-5), and keystone's drifts 1 and 3
// (K8, K9). Every row carries its control; each plant was run in a scratch copy and its
// result is recorded at the row (and in the round's report).
//
//   K1  -H H1/H2: every collected chain link is a system/capability/token
//         → TestH1PresentedLinkOfAnotherTypeIsDenied (H-1), TestH2MiddleLinkOfAnotherTypeIsDenied
//           (H-2), TestH3StoredChainLinkOfAnotherTypeIsPermissionDenied (H-3),
//           TestH2CheckGrantCoversAndPathPermissionReadTheType (H2, green before: evidence)
//   K2  -F F10: the naming names every unrevoked root, expired or not
//         → TestF11NamingCountsAnExpiredRoot (F-11)
//   K3  -F F11: the naming reads every stored entry carrying minted_under
//         → TestK3NamingReadsATokenShapedPolicyEntryCarryingMintedUnder
//   K4  -F F12: a policy entry that does not decode is dead at every reader
//         → TestF12UndecodablePolicyEntryIsDead (F-12)
//   K5  minted_under: null is absent, at every reader → TestK5NullMintedUnderIsAbsent
//   K6  -F F13: a null caller capability at revoke/configure is no authority
//         → TestK6NullCapabilityIsNoAuthorityAtRevokeAndConfigure
//   K7  -G G4: a handler decides from the entry dispatch matched → TestG5HandlerAppliesTheMatchedEntry (G-5)
//   K8  drift 1: a tree-written compiled empty-scope handler with no grant is 501
//         → TestK8TreeWrittenCompiledNoScopeIs501
//   K9  drift 3: the peer's own register of a compiled no-scope handler writes no grant
//         → TestK9OwnRegisterOfCompiledNoScopeWritesNoGrant

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// k07fLink is a link granter → grantee of type typ carrying a token's fields: grants
// [s7Grant(rootPeer)], `parent` when non-nil, plus extra pairs.
func k07fLink(t *testing.T, typ, rootPeer string, granter, grantee Identity, parent []byte, extra ...cbor.Pair) Entity {
	t.Helper()
	pairs := []cbor.Pair{
		cbor.Entry("granter", cbor.Bytes(granter.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(grantee.IdentityHash())),
		cbor.Entry("grants", valList(s7Grant(rootPeer))),
	}
	if parent != nil {
		pairs = append(pairs, cbor.Entry("parent", cbor.Bytes(parent)))
	}
	pairs = append(pairs, extra...)
	e, err := MakeEntity(typ, cbor.NewMap(pairs...))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// k07fEcho dispatches `echo` at /{local}/{rel} as `by` presenting capH.
func k07fEcho(p *Peer, by Identity, capH []byte, rel string, inc Included) outcome {
	return r4Run(p, MakeExecute("k07f", "/"+p.localPeer+"/"+rel, "echo", EmptyParams(),
		withAuthor(by.IdentityHash()), withCapability(capH)), inc, by)
}

// ── K1 ──────────────────────────────────────────────────────────────────────

// H-1: R is the local peer's root to Y; C carries a token's fields and grants within R, is
// signed by R's grantee Y, and is granted to Z. Z presents C. The handler is a compiled echo
// body with no path check of its own, so the chain step is the only test that can refuse.
// RED BEFORE (2026-12-07): the primitive/any C was served 200.
// PLANT (a) drop the type test (chainIsTokens → true, and the stored walk's) → RED.
func TestH1PresentedLinkOfAnotherTypeIsDenied(t *testing.T) {
	for _, row := range []struct {
		why    string
		typ    string
		status uint64
		code   string
	}{
		{"C a primitive/any carrying a token's fields", "primitive/any", 403, "capability_denied"},
		{"control: C a system/capability/token, the same fields", "system/capability/token", 200, ""},
	} {
		f := newRG(t)
		p := f.p
		z, _ := MakeIdentity(fixedSeed(0x71))
		a3Install(t, p, "app/h1", nil, nil)
		inc := make(Included)
		R := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
		C := k07fLink(t, row.typ, p.localPeer, f.y, z, R.Hash)
		inc.Add(C)
		inc.Add(f.y.SignEntity(C))
		inc.Add(z.PeerEntity())
		r4Expect(t, k07fEcho(p, z, C.Hash, "app/h1", inc), row.status, row.code, "H-1: "+row.why)
	}
}

// H-2: R (local → Y), M (Y → Z, parent R), T (Z → W, parent M), T a token; W presents T.
// The middle link M is of another type.
// RED BEFORE (2026-12-07): served 200.
// PLANT (a) → RED. PLANT (b) test only the presented capability → RED (H-1 stays green).
func TestH2MiddleLinkOfAnotherTypeIsDenied(t *testing.T) {
	for _, row := range []struct {
		why    string
		typ    string
		status uint64
		code   string
	}{
		{"M a primitive/any carrying a token's fields", "primitive/any", 403, "capability_denied"},
		{"control: every link a system/capability/token", "system/capability/token", 200, ""},
	} {
		f := newRG(t)
		p := f.p
		z, _ := MakeIdentity(fixedSeed(0x72))
		w, _ := MakeIdentity(fixedSeed(0x73))
		a3Install(t, p, "app/h2", nil, nil)
		inc := make(Included)
		R := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
		M := k07fLink(t, row.typ, p.localPeer, f.y, z, R.Hash)
		T := k07fLink(t, "system/capability/token", p.localPeer, z, w, M.Hash)
		for _, e := range []Entity{M, f.y.SignEntity(M), T, z.SignEntity(T), z.PeerEntity(), w.PeerEntity()} {
			inc.Add(e)
		}
		r4Expect(t, k07fEcho(p, w, T.Hash, "app/h2", inc), row.status, row.code, "H-2: "+row.why)
	}
}

// H-3: a handler grant whose persisted chain has a link of another type is refused at
// dispatch-time grant validation, 403 permission_denied; control: the link a token →
// dispatched (the handler has no body: 501). Two shapes: the capability the grant was
// minted under is of another type, and that capability's `parent` is.
// RED BEFORE (2026-12-07): both rows dispatched (501).
// PLANT (a) → RED.
func TestH3StoredChainLinkOfAnotherTypeIsPermissionDenied(t *testing.T) {
	scoped := cbor.Entry("internal_scope", valList(grantSpec{handlers: []string{"system/tree"},
		operations: []string{"get"}, resources: []string{"app/*"}}.toCbor()))
	for _, row := range []struct {
		why     string
		first   string // the type of the capability minted_under names
		second  string // the type of its parent ("" = it is a root)
		status  uint64
		code    string
		refused bool
	}{
		{"minted_under names a primitive/any", "primitive/any", "", 403, "permission_denied", true},
		{"minted_under's parent is a primitive/any", "system/capability/token", "primitive/any", 403, "permission_denied", true},
		{"control: every persisted link a token", "system/capability/token", "system/capability/token", 501, "unsupported_operation", false},
	} {
		f := newRG(t)
		p := f.p
		z, _ := MakeIdentity(fixedSeed(0x74))
		const pattern = "app/h3"
		registerDemo(t, p, pattern, scoped)
		var under Entity
		if row.second == "" {
			under = k07fLink(t, row.first, p.localPeer, p.identity, f.y, nil)
		} else {
			top := k07fLink(t, row.second, p.localPeer, p.identity, f.y, nil)
			p.store.PutEntity(top)
			under = k07fLink(t, row.first, p.localPeer, f.y, z, top.Hash)
		}
		p.store.PutEntity(under)
		mu := cbor.Bytes(under.Hash)
		a2SignedGrant(t, p, pattern, &mu)

		if _, code := p.validateOwnGrantCode("/" + p.localPeer + "/" + pattern); (code != "") != row.refused {
			t.Errorf("H-3 reader: %s: code %q, refused want %v", row.why, code, row.refused)
		}
		inc := make(Included)
		tok := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
		o := r4Run(p, MakeExecute("h3", "/"+p.localPeer+"/"+pattern, "run", EmptyParams(),
			withAuthor(f.y.IdentityHash()), withCapability(tok.Hash)), inc, f.y)
		r4Expect(t, o, row.status, row.code, "H-3: "+row.why)
	}
}

// H2: check_grant_covers and check_path_permission read "not decodable as a capability"
// with its type. GREEN BEFORE (evidence: both already tested the type, A1 2026-12-07 and
// 0.8.3.17). PLANT: drop the type test in checkGrantCovers and checkPathPermissionIn → RED.
func TestH2CheckGrantCoversAndPathPermissionReadTheType(t *testing.T) {
	f := newRG(t)
	p := f.p
	P := "system/capability/policy/" + f.x.PeerID()
	res := ResourceTarget(P)
	resolve := capResolve(nil, p.store)
	fields := cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(f.y.IdentityHash())),
		cbor.Entry("grants", valList(a1Grant("configure", []string{P}, nil),
			r11Grant([]string{"system/tree"}, []string{"app/*"}, []string{"get"}))))
	for _, row := range []struct {
		why  string
		typ  string
		want bool
	}{
		{"a primitive/any carrying a token's fields", "primitive/any", false},
		{"control: a system/capability/token", "system/capability/token", true},
	} {
		e := mustEntity(row.typ, fields)
		if got := p.checkGrantCovers("system/capability", "configure", &res, e, true, resolve); got != row.want {
			t.Errorf("H2 check_grant_covers: %s: %v, want %v", row.why, got, row.want)
		}
		if got := checkPathPermission(p.localPeer, "get", "/"+p.localPeer+"/app/x", e, "system/tree"); got != row.want {
			t.Errorf("H2 check_path_permission: %s: %v, want %v", row.why, got, row.want)
		}
	}
}

// ── K2 ──────────────────────────────────────────────────────────────────────

// F-11: R holds T1; the peer's clock is set past T1's expires_at (+ S); the naming for R
// includes T1. Control: after `revoke` of T1 (the peer-level road), it does not.
// RED BEFORE (2026-12-07): T1 was filtered as expired.
// PLANT: restore the expiry filter on the root in IssuedRootsFor → RED.
func TestF11NamingCountsAnExpiredRoot(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newRG(t)
		p := f.p
		exp := nowMillis() + 60_000
		t1 := recordedRoot(t, p, f.y.IdentityHash(), &exp)
		r14Clock(t, 60_000+2*VALIDITY_SKEW_MS)
		if v := validityVerdict(t1, nowMillis()); v != VerdictExpired {
			t.Fatalf("antecedent: T1 is not expired at the moved clock (%v)", v)
		}
		roots, err := rootsComplete(p.IssuedRootsFor(f.y.IdentityHash()))
		if err != nil {
			t.Fatal(err)
		}
		if !rootSet(roots)[hexOf(t1.Hash)] {
			t.Error("F-11: the naming for R does not include T1, expired")
		}
		r4Expect(t, p.peerAct("revoke", mustEntity("system/capability/revoke-request",
			cbor.NewMap(cbor.Entry("token", cbor.Bytes(t1.Hash))))), 200, "", "F-11 control: revoke T1")
		roots, err = rootsComplete(p.IssuedRootsFor(f.y.IdentityHash()))
		if err != nil || rootSet(roots)[hexOf(t1.Hash)] {
			t.Errorf("F-11 control: T1 revoked, still named (err %v)", err)
		}
	})
}

// ── K3 ──────────────────────────────────────────────────────────────────────

// F11: the naming reads every stored entry carrying minted_under, whatever its type. A
// token-shaped entry at a policy path carrying minted_under names the root it rests on
// (whose record is not held, so only the stored branch can name it). Controls: the same
// entry as a policy-entry is named (as before), and with no minted_under nothing is.
// RED BEFORE (2026-12-07): the token-shaped entry was skipped ("minted under nothing").
// PLANT: restore the policy-entry type filter on the policy home → RED.
func TestK3NamingReadsATokenShapedPolicyEntryCarryingMintedUnder(t *testing.T) {
	withoutFixtureRecords(func() {
		for _, row := range []struct {
			why   string
			typ   string
			mu    bool
			named bool
		}{
			{"a token-shaped entry carrying minted_under", "system/capability/token", true, true},
			{"control: a policy-entry carrying minted_under", "system/capability/policy-entry", true, true},
			{"control: a token-shaped entry with no minted_under", "system/capability/token", false, false},
		} {
			f := newRG(t)
			p := f.p
			T := r56Token(t, p.identity, f.y, p.localPeer, nil, s7Grant(p.localPeer))
			p.store.PutEntity(T) // held, not recorded
			k, _ := MakeIdentity(fixedSeed(0x75))
			pairs := []cbor.Pair{cbor.Entry("grants", valList())}
			if row.typ == "system/capability/token" {
				pairs = append(pairs, cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())),
					cbor.Entry("grantee", cbor.Bytes(k.IdentityHash())))
			} else {
				pairs = append(pairs, cbor.Entry("peer_pattern", cbor.Text(k.PeerID())))
			}
			if row.mu {
				pairs = append(pairs, cbor.Entry("minted_under", cbor.Bytes(T.Hash)))
			}
			p.store.Bind("/"+p.localPeer+"/system/capability/policy/"+k.PeerID(), mustEntity(row.typ, cbor.NewMap(pairs...)))
			roots, err := rootsComplete(p.IssuedRootsFor(f.y.IdentityHash()))
			if err != nil {
				t.Fatalf("%s: %v", row.why, err)
			}
			if rootSet(roots)[hexOf(T.Hash)] != row.named {
				t.Errorf("K3: %s: T named = %v, want %v", row.why, !row.named, row.named)
			}
		}
	})
}

// ── K4 ──────────────────────────────────────────────────────────────────────

// F-12: `default` grants above the floor; R's entry is stored with minted_under a text
// string; R authenticates → the FLOOR ONLY. Control: R's entry removed → default's grants.
// The same for a token-shaped entry (signed by the peer at its pointer) carrying a text
// minted_under; `request`'s ceiling reads it dead too; and the naming does not crash on it
// (it answers an error: an entry that does not decode fails the naming closed).
// GREEN BEFORE for the policy-entry (A2's storedHop already refused it at policyEntryLive);
// RED BEFORE for the token-shaped entry (policyEntryLive did not read its minted_under).
// PLANT: matchedPolicyEntry reads an undecodable entry as absent → RED.
func TestF12UndecodablePolicyEntryIsDead(t *testing.T) {
	appGet := r11Grant([]string{"system/tree"}, []string{"app/*"}, []string{"get"})
	for _, shape := range []string{"system/capability/policy-entry", "system/capability/token"} {
		p, err := NewPeer(fixedSeed(0x76))
		if err != nil {
			t.Fatal(err)
		}
		r, _ := MakeIdentity(fixedSeed(0x77))
		r4Expect(t, p.peerAct("configure", mustEntity("system/capability/policy-entry", cbor.NewMap(
			cbor.Entry("peer_pattern", cbor.Text("default")), cbor.Entry("grants", valList(appGet))))),
			200, "", "antecedent: default grants app/* get, above the floor")
		path := "/" + p.localPeer + "/system/capability/policy/" + r.PeerID()
		var entry Entity
		if shape == "system/capability/policy-entry" {
			entry = mustEntity(shape, cbor.NewMap(cbor.Entry("peer_pattern", cbor.Text(r.PeerID())),
				cbor.Entry("grants", valList(appGet)), cbor.Entry("minted_under", cbor.Text("not-a-hash"))))
		} else {
			entry = mustEntity(shape, cbor.NewMap(cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())),
				cbor.Entry("grantee", cbor.Bytes(r.IdentityHash())), cbor.Entry("grants", valList(appGet)),
				cbor.Entry("minted_under", cbor.Text("not-a-hash"))))
			p.store.Bind(s10Slot(p.localPeer, entry), p.identity.SignEntity(entry))
		}
		p.store.Bind(path, entry)

		_, o := establishIn(t, p, r)
		tok, _ := r11Token(o)
		g, _ := tok.Field("grants")
		if r14HasGrant(t, tok, appGet) || len(asList(g)) != len(discoveryFloor()) {
			t.Errorf("F-12 (%s): R received %d grants (app/* get: %v), want the floor only", shape, len(asList(g)), r14HasGrant(t, tok, appGet))
		}
		if c := p.requestCeiling(&dispatchCtx{included: kInc(r.PeerEntity())}, r.IdentityHash()); c == nil || len(c.grants) != 0 {
			t.Errorf("F-12 (%s): request's ceiling for R is not the dead entry's (nothing)", shape)
		}
		if _, err := rootsComplete(p.IssuedRootsFor(r.IdentityHash())); err == nil {
			t.Errorf("F-12 (%s): the naming read an entry that does not decode without failing closed", shape)
		}

		p.store.Unbind(path)
		_, o = establishIn(t, p, r)
		tok, _ = r11Token(o)
		if !r14HasGrant(t, tok, appGet) {
			t.Errorf("F-12 control (%s): R's entry removed, R did not receive default's grants", shape)
		}
	}
}

// ── K5 ──────────────────────────────────────────────────────────────────────

// minted_under: null is absent (§1.3), at every reader: the presented chain (a link with
// null does not carry it), dispatch's stored-grant reader, policy resolution and the
// naming. Controls: a text value (refused / dead / an error) and absent.
// RED BEFORE (2026-12-07) for the presented chain only: null refused it 403. GREEN BEFORE at
// the stored readers and the naming (storedHop already read null as absent).
// PLANT: carriesMintedUnder tests presence alone → RED (the presented null row).
// PLANT: storedHop reads a null hop as bad → RED (the stored null rows).
func TestK5NullMintedUnderIsAbsent(t *testing.T) {
	null, text := cbor.Value{Kind: cbor.KindNull}, cbor.Text("x")
	for _, row := range []struct {
		why     string
		mu      *cbor.Value
		refused bool
	}{
		{"minted_under null", &null, false},
		{"control: minted_under a text string", &text, true},
		{"control: minted_under absent", nil, false},
	} {
		// The presented chain: R (local → Y), C (Y → Z, parent R) carrying the value.
		f := newRG(t)
		p := f.p
		z, _ := MakeIdentity(fixedSeed(0x78))
		a3Install(t, p, "app/k5", nil, nil)
		inc := make(Included)
		R := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
		var extra []cbor.Pair
		if row.mu != nil {
			extra = append(extra, cbor.Entry("minted_under", *row.mu))
		}
		C := k07fLink(t, "system/capability/token", p.localPeer, f.y, z, R.Hash, extra...)
		inc.Add(C)
		inc.Add(f.y.SignEntity(C))
		inc.Add(z.PeerEntity())
		if row.refused {
			r4Expect(t, k07fEcho(p, z, C.Hash, "app/k5", inc), 403, "capability_denied", "K5 presented: "+row.why)
		} else {
			r4Expect(t, k07fEcho(p, z, C.Hash, "app/k5", inc), 200, "", "K5 presented: "+row.why)
		}

		// Dispatch's stored-grant reader.
		registerDemo(t, p, "app/k5s", cbor.Entry("internal_scope", valList(grantSpec{handlers: []string{"system/tree"},
			operations: []string{"get"}, resources: []string{"app/*"}}.toCbor())))
		a2SignedGrant(t, p, "app/k5s", row.mu)
		if _, code := p.validateOwnGrantCode("/" + p.localPeer + "/app/k5s"); (code != "") != row.refused {
			t.Errorf("K5 stored grant: %s: code %q, refused want %v", row.why, code, row.refused)
		}
		// Policy resolution.
		pairs := []cbor.Pair{cbor.Entry("peer_pattern", cbor.Text("default")), cbor.Entry("grants", valList())}
		if row.mu != nil {
			pairs = append(pairs, cbor.Entry("minted_under", *row.mu))
		}
		if live := p.policyEntryLive(mustEntity("system/capability/policy-entry", cbor.NewMap(pairs...))); live == row.refused {
			t.Errorf("K5 policy entry: %s: live %v", row.why, live)
		}
		// The naming: a null hop is a root by the peer's own act (skipped, no error).
		if _, err := rootsComplete(p.IssuedRootsFor(f.y.IdentityHash())); (err != nil) != row.refused {
			t.Errorf("K5 naming: %s: err %v, error want %v", row.why, err, row.refused)
		}
	}
}

// ── K6 ──────────────────────────────────────────────────────────────────────

// F13: an in-process revoke or configure with NO capability is no authority: 403
// capability_denied, nothing written. Controls: the peer-level road (peerAct) writes; and
// road (b) — a dispatch presenting the peer's owner capability — writes.
// RED BEFORE (2026-12-07): both answered 200 and wrote (null read as the peer's own act).
// PLANT: `if ctx.hasCap` around check_grant_covers again → RED.
func TestK6NullCapabilityIsNoAuthorityAtRevokeAndConfigure(t *testing.T) {
	f := newRG(t)
	p := f.p
	L := p.identity
	inc := make(Included)
	target := r14Root(t, p, f.x, inc, s7Grant(p.localPeer))
	marker := revocationMarkerPath(p.localPeer, target.Hash)
	entryPath := "/" + p.localPeer + "/system/capability/policy/" + f.y.PeerID()
	revokeP := mustEntity("system/capability/revoke-request", cbor.NewMap(cbor.Entry("token", cbor.Bytes(target.Hash))))
	configureP := mustEntity("system/capability/policy-entry", cbor.NewMap(
		cbor.Entry("peer_pattern", cbor.Text(f.y.PeerID())), cbor.Entry("grants", valList())))
	null := func(op string, params Entity) outcome {
		exec := MakeExecute("k6", "/"+p.localPeer+"/system/capability", op, params, withAuthor(L.IdentityHash()))
		return capabilityHandler{p}.handleOp(op, &dispatchCtx{exec: exec, included: inc})
	}
	r4Expect(t, null("revoke", revokeP), 403, "capability_denied", "K6 revoke, no capability")
	if _, ok := p.store.GetAt(marker); ok {
		t.Error("K6: a revoke with no capability wrote the marker")
	}
	r4Expect(t, null("configure", configureP), 403, "capability_denied", "K6 configure, no capability")
	if _, ok := p.store.GetAt(entryPath); ok {
		t.Error("K6: a configure with no capability wrote the entry")
	}

	// Control (a): the peer-level road.
	r4Expect(t, p.peerAct("revoke", revokeP), 200, "", "K6 control: peerAct revoke")
	if _, ok := p.store.GetAt(marker); !ok {
		t.Error("K6 control: peerAct revoke wrote no marker")
	}
	r4Expect(t, p.peerAct("configure", configureP), 200, "", "K6 control: peerAct configure")
	if e, ok := p.store.GetAt(entryPath); !ok {
		t.Error("K6 control: peerAct configure wrote no entry")
	} else if _, mu := e.Field("minted_under"); mu {
		t.Error("K6 control: the peer's own entry carries minted_under")
	}

	// Control (b): a dispatch presenting the peer's owner capability (bootstrap's root at
	// policy/{hex(L)}) covers both writes.
	owner, ok := p.store.GetAt("/" + p.localPeer + "/system/capability/policy/" + hexOf(L.IdentityHash()))
	if !ok {
		t.Fatal("antecedent: no owner capability")
	}
	sig, _ := p.store.GetAt(s10Slot(p.localPeer, owner))
	oinc := kInc(owner, sig, L.PeerEntity())
	other := r14Root(t, p, f.x, oinc, r11Grant([]string{"system/tree"}, []string{"app/*"}, []string{"get"}))
	r4Expect(t, r4Dispatch(p, L, owner.Hash, other.Hash, oinc), 200, "", "K6 control (b): revoke under the owner capability")
	if _, ok := p.store.GetAt(revocationMarkerPath(p.localPeer, other.Hash)); !ok {
		t.Error("K6 control (b): no marker under the owner capability")
	}
	k, _ := MakeIdentity(fixedSeed(0x79))
	r4Expect(t, r14Configure(p, L, owner.Hash, k.PeerID(), oinc, nil), 200, "", "K6 control (b): configure under the owner capability")
}

// ── K7 ──────────────────────────────────────────────────────────────────────

// g5Recorder is a compiled body that records the entry dispatch handed it.
type g5Recorder struct {
	got *grantRec
	ok  *bool
}

func (h g5Recorder) handleOp(op string, ctx *dispatchCtx) outcome {
	*h.got, *h.ok = ctx.matchedGrant()
	return okOutcome(EmptyParams())
}

// G-5 (in process; this peer has no handler that applies allowances or constraints, so
// the row is written against the matched-entry API dispatch exposes — dispatchCtx.matched,
// read through matchedGrant — at a recording body dispatch runs). The token's grants are
// [B, A]: B is scoped away (`peers: {include: [Q]}`) and carries `allowances.scope:
// content_store`; A passes dispatch with no allowances. The entry the handler receives is A
// (its allowances empty: the most restricted mode). Control: B's `peers` absent, B first
// → B, its allowances.
// RED BEFORE (2026-12-07): dispatch exposed no entry (the API did not exist).
// PLANT: select the entry by `operations`/`handlers` alone → RED (B in the split).
func TestG5HandlerAppliesTheMatchedEntry(t *testing.T) {
	q, _ := MakeIdentity(fixedSeed(0x7A))
	entry := func(peers []string, allow bool) cbor.Value {
		pairs := []cbor.Pair{
			cbor.Entry("handlers", scopeCbor([]string{"app/g5"}, nil)),
			cbor.Entry("operations", scopeCbor([]string{"run"}, nil)),
			cbor.Entry("resources", scopeCbor([]string{"app/*"}, nil)),
		}
		if peers != nil {
			pairs = append(pairs, cbor.Entry("peers", scopeCbor(peers, nil)))
		}
		if allow {
			pairs = append(pairs, cbor.Entry("allowances", cbor.NewMap(cbor.Entry("scope", cbor.Text("content_store")))))
		}
		return cbor.NewMap(pairs...)
	}
	for _, row := range []struct {
		why    string
		bPeers []string
		wantB  bool
	}{
		{"B scoped away to Q, A passes: A's allowances", []string{q.PeerID()}, false},
		{"control: B's peers absent and B first: B's allowances", nil, true},
	} {
		f := newRG(t)
		p := f.p
		var got grantRec
		var ok bool
		spec := bootstrapSpec{pattern: "app/g5", name: "g5", ops: []opSpec{{"run", "", ""}},
			make: func(*Peer) handler { return g5Recorder{got: &got, ok: &ok} }}
		p.handlers[spec.pattern] = spec.make(p)
		if err := p.bootstrapHandlerEntities(spec); err != nil {
			t.Fatal(err)
		}
		L := p.identity
		tok := mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(L.IdentityHash())),
			cbor.Entry("grantee", cbor.Bytes(f.y.IdentityHash())),
			cbor.Entry("grants", valList(entry(row.bPeers, true), entry(nil, false)))))
		inc := kInc(tok, L.SignEntity(tok), L.PeerEntity(), f.y.PeerEntity())
		o := r4Run(p, MakeExecute("g5", "/"+p.localPeer+"/app/g5", "run", EmptyParams(),
			withAuthor(f.y.IdentityHash()), withCapability(tok.Hash)), inc, f.y)
		r4Expect(t, o, 200, "", "G-5 antecedent: "+row.why)
		if !ok {
			t.Fatalf("G-5: %s: dispatch handed the handler no matched entry", row.why)
		}
		_, hasScope := MapField(got.allowances, "scope")
		if hasScope != row.wantB {
			t.Errorf("G-5: %s: the handler received allowances with scope = %v, want %v", row.why, hasScope, row.wantB)
		}
	}
}

// ── K8 ──────────────────────────────────────────────────────────────────────

// Drift 1 (§6.1 *No runnable body*, §6.8 item 1's exception): a compiled handler — no
// expression_path — written into the tree with an empty grant scope and no grant answers
// 501 unsupported_operation after check_permission, not 403. Its body is bound only to a
// handler the peer installed:
//   - at an app/ path → 501;
//   - at system/validate/echo with conformance OFF → 501, and the echo body does not run;
//   - over the installed system/tree entity (a tree write rebinding it) → 501: the tree's
//     body is bound to the entity install wrote, not to whatever is bound there now;
//   - control: a non-empty internal_scope → 403 permission_denied;
//   - control: the installed system/tree → served (a built-in no-scope handler the peer
//     bound is dispatched, A3).
//
// RED BEFORE (2026-12-07): rows 1 and 2 answered 403 permission_denied; row 3 ran the tree
// body, its serve bound empty, 403 capability_denied (row 3 RE-USES the input
// TestS0HandlerDeclaringNothingServesNothing pinned).
// PLANT (a) restrict the exception to installed built-ins again → RED (rows 1, 2, 3; and
// TestK9's dispatch, TestFoldOnceEntityNative).
// PLANT (b) bind bodies by pattern regardless of installation → RED (rows 2, 3).
func TestK8TreeWrittenCompiledNoScopeIs501(t *testing.T) {
	f := newRG(t)
	p := f.p
	p.store.Bind("/"+p.localPeer+"/app/x", mustEntity("primitive/any", cbor.NewMap(cbor.Entry("v", cbor.Uint(1)))))
	all := cbor.NewMap(
		cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"*", "/*/*"}, nil)),
		cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
	)
	inc := make(Included)
	tok := r14Root(t, p, f.y, inc, all)
	call := func(rel, op string, opts ...execOpt) outcome {
		opts = append([]execOpt{withAuthor(f.y.IdentityHash()), withCapability(tok.Hash)}, opts...)
		return r4Run(p, MakeExecute("k8", "/"+p.localPeer+"/"+rel, op, mustEntity("primitive/any",
			cbor.NewMap(cbor.Entry("echoed", cbor.Bool(true)))), opts...), inc, f.y)
	}
	write := func(rel string, extra ...cbor.Pair) {
		pairs := append([]cbor.Pair{cbor.Entry("interface", cbor.Text("system/handler/"+rel))}, extra...)
		p.store.Bind("/"+p.localPeer+"/"+rel, mustEntity("system/handler", cbor.NewMap(pairs...)))
	}

	// Control first: the installed tree is served.
	r4Expect(t, call("system/tree", "get", withResource(ResourceTarget("app/x"))), 200, "", "K8 control: the installed system/tree")

	write("app/k8")
	r4Expect(t, call("app/k8", "run"), 501, "unsupported_operation", "K8 row 1: tree-written compiled empty-scope handler at app/")

	write("system/validate/echo")
	o := call("system/validate/echo", "echo")
	r4Expect(t, o, 501, "unsupported_operation", "K8 row 2: the same entity at system/validate/echo, conformance off")
	if _, echoed := o.result.Field("echoed"); echoed {
		t.Error("K8 row 2: the echo body ran for a tree-written handler entity")
	}

	// AL1 (keystone's choice; §6.1 leaves the binding mechanism to the implementation): a body
	// is bound to the pattern the peer installed, and the entity at that pattern, whoever wrote
	// it, is the manifest it runs under. A tree write over the installed system/tree keeps its body.
	h, _ := p.store.GetAt("/" + p.localPeer + "/system/tree")
	kept := append([]cbor.Pair{}, h.Data.Map...)
	kept = append(kept, cbor.Entry("notes", cbor.Text("re-declared through the tree")))
	p.store.Bind("/"+p.localPeer+"/system/tree", mustEntity("system/handler", cbor.NewMap(kept...)))
	r4Expect(t, call("system/tree", "get", withResource(ResourceTarget("app/x"))), 200, "",
		"K8 row 3 (AL1): a tree-written entity over the installed system/tree keeps its body")

	write("app/k8-scoped", cbor.Entry("internal_scope", valList(grantSpec{handlers: []string{"system/tree"},
		operations: []string{"get"}, resources: []string{"app/*"}}.toCbor())))
	r4Expect(t, call("app/k8-scoped", "run"), 403, "permission_denied", "K8 control: non-empty internal_scope, no grant")
}

// ── K9 ──────────────────────────────────────────────────────────────────────

// Drift 3 (§6.2 register: `no_grant_scope` and "writes 3 and 4 do not occur"): the peer's
// own register of a compiled handler with an empty grant scope writes NO grant (no grant,
// no signature, no issuance record); the handler entity and interface are written, and its
// dispatch answers 501 (no body; the absent grant admits nothing). Controls: an
// expression_path → grant written; a non-empty internal_scope → grant written; a register
// at a caller's request of the same compiled no-scope handler → all five writes.
// RED BEFORE (2026-12-07): the own register wrote an empty grant.
// PLANT: write the grant on the own path anyway → RED.
func TestK9OwnRegisterOfCompiledNoScopeWritesNoGrant(t *testing.T) {
	f := newRG(t)
	p := f.p
	grantAt := func(rel string) (Entity, bool) { return p.store.GetAt(grantPathFor(p.localPeer, rel)) }

	for _, extra := range [][]cbor.Pair{nil, {cbor.Entry("internal_scope", cbor.Value{Kind: cbor.KindArray})},
		{cbor.Entry("internal_scope", cbor.Value{Kind: cbor.KindNull})}} {
		registerDemo(t, p, "app/k9", extra...)
		if g, ok := grantAt("app/k9"); ok {
			t.Errorf("K9: the own register of a compiled no-scope handler (%d extra) wrote a grant %s", len(extra), hexOf(g.Hash)[:12])
			if _, sig := p.store.GetAt(s10Slot(p.localPeer, g)); sig {
				t.Error("K9: …and its signature")
			}
			if holdsIssuanceRecord(p.localPeer, p.store, g.Hash) {
				t.Error("K9: …and its issuance record")
			}
		}
		for _, rel := range []string{"app/k9", "system/handler/app/k9"} {
			if _, ok := p.store.GetAt("/" + p.localPeer + "/" + rel); !ok {
				t.Errorf("K9: the own register wrote nothing at %s", rel)
			}
		}
	}
	inc := make(Included)
	tok := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
	r4Expect(t, r4Run(p, MakeExecute("k9", "/"+p.localPeer+"/app/k9", "run", EmptyParams(),
		withAuthor(f.y.IdentityHash()), withCapability(tok.Hash)), inc, f.y), 501, "unsupported_operation", "K9: its dispatch")

	registerDemo(t, p, "app/k9-expr", cbor.Entry("expression_path", cbor.Text("app/k9-expr-body")))
	if _, ok := grantAt("app/k9-expr"); !ok {
		t.Error("K9 control: an entity-native own register wrote no grant")
	}
	registerDemo(t, p, "app/k9-scoped", cbor.Entry("internal_scope", valList(grantSpec{handlers: []string{"system/tree"},
		operations: []string{"get"}, resources: []string{"app/*"}}.toCbor())))
	if _, ok := grantAt("app/k9-scoped"); !ok {
		t.Error("K9 control: an own register with an internal_scope wrote no grant")
	}
	r4Expect(t, r14Register(p, f.y, tok.Hash, "k9-caller", nil, inc), 200, "", "K9 control: register at a caller's request")
	if g, ok := grantAt("app/k9-caller"); !ok {
		t.Error("K9 control: a register at a caller's request wrote no grant")
	} else if _, ok := p.store.GetAt(s10Slot(p.localPeer, g)); !ok {
		t.Error("K9 control: a register at a caller's request wrote no grant signature")
	}
}

// ── AL2 / AL3 (the alignment after diffing the five) ─────────────────────────

// AL3: "does not decode as a policy entry" is a type-level decode. Each shape is dead —
// R receives the floor only — and the decodable control receives the entry's grants.
// AL2: a dead entry's ttl_ms still sets the minted token's lifetime (§4.4: "A dead entry
// keeps its restrictions — it suppresses default, and its ttl_ms sets the token's lifetime").
// PLANT: policyEntryLive skips policyEntryDecodes → RED (every AL3 shape but minted_under).
// PLANT: the handshake mint drops a dead entry's ttl_ms → RED (AL2).
func TestAL3PolicyEntryDecodeIsTypeLevelAndAL2DeadTTL(t *testing.T) {
	appGet := r11Grant([]string{"system/tree"}, []string{"app/*"}, []string{"get"})
	r, _ := MakeIdentity(fixedSeed(0x7a))
	base := func(extra ...cbor.Pair) []cbor.Pair {
		return append([]cbor.Pair{cbor.Entry("peer_pattern", cbor.Text(r.PeerID())),
			cbor.Entry("grants", valList(appGet))}, extra...)
	}
	for _, row := range []struct {
		why   string
		typ   string
		pairs []cbor.Pair
		dead  bool
	}{
		{"control: decodes", "system/capability/policy-entry", base(), false},
		{"another type", "primitive/any", base(), true},
		{"grants not an array", "system/capability/policy-entry", []cbor.Pair{
			cbor.Entry("peer_pattern", cbor.Text(r.PeerID())), cbor.Entry("grants", cbor.Text("x"))}, true},
		{"peer_pattern not text", "system/capability/policy-entry", []cbor.Pair{
			cbor.Entry("peer_pattern", cbor.Uint(1)), cbor.Entry("grants", valList(appGet))}, true},
		{"expires_at not uint", "system/capability/policy-entry", base(cbor.Entry("expires_at", cbor.Text("x"))), true},
		{"ttl_ms not uint", "system/capability/policy-entry", base(cbor.Entry("ttl_ms", cbor.Text("x"))), true},
		{"minted_under not bytes", "system/capability/policy-entry", base(cbor.Entry("minted_under", cbor.Uint(7))), true},
	} {
		p, err := NewPeer(fixedSeed(0x79))
		if err != nil {
			t.Fatal(err)
		}
		p.store.Bind("/"+p.localPeer+"/system/capability/policy/"+r.PeerID(), mustEntity(row.typ, cbor.NewMap(row.pairs...)))
		_, o := establishIn(t, p, r)
		tok, _ := r11Token(o)
		if got := r14HasGrant(t, tok, appGet); got == row.dead {
			t.Errorf("AL3 %s: R received the entry's grants = %v, want %v", row.why, got, !row.dead)
		}
	}
	for _, row := range []struct {
		why string
		ttl bool
	}{{"dead entry with ttl_ms 60000", true}, {"control: dead entry, no ttl_ms", false}} {
		p, err := NewPeer(fixedSeed(0x79))
		if err != nil {
			t.Fatal(err)
		}
		pairs := base(cbor.Entry("minted_under", cbor.Text("not-a-hash")))
		if row.ttl {
			pairs = append(pairs, cbor.Entry("ttl_ms", cbor.Uint(60000)))
		}
		p.store.Bind("/"+p.localPeer+"/system/capability/policy/"+r.PeerID(), mustEntity("system/capability/policy-entry", cbor.NewMap(pairs...)))
		_, o := establishIn(t, p, r)
		tok, _ := r11Token(o)
		if r14HasGrant(t, tok, appGet) {
			t.Errorf("AL2 %s: the dead entry granted", row.why)
		}
		ca, _ := tok.Field("created_at")
		ex, has := tok.Field("expires_at")
		if row.ttl && (!has || ex.Uint != ca.Uint+60000) {
			t.Errorf("AL2 %s: expires_at = %v (present %v), want created_at+60000", row.why, ex.Uint, has)
		}
		if !row.ttl && has && ex.Kind != cbor.KindNull {
			t.Errorf("AL2 %s: expires_at present", row.why)
		}
	}
}
