package peer

// The M1 alignment round after core -G and -F Amendment 2 (2026-12-07): four items the
// five M1 peers were read to disagree on. Each row names its control and its PLANT; each
// plant was run in a scratch copy and turned the named row red.
//
//   A1  revoke / configure call §5.2's check_grant_covers on P (§6.2, 0.8.3.42)
//         → TestA1RevokeAndConfigureCheckGrantCoversOnP
//         PLANT: drop the `peers` match inside check_grant_covers (grantsCover)
//         GREEN BEFORE THE CHANGE (evidence, not a failure): the synthetic probe EXECUTE
//         checkPermission ran on carried the same tuple, so the peers dimension already
//         bit. The change is that the function §6.2 names now exists and is the one called.
//       → TestA1NonCapabilityPresentedIsDeniedOnP — the one input the two disagreed on
//         (a non-token presented as the capability): RED before the change.
//         PLANT: drop the type test in checkGrantCovers
//   A2  a stored `minted_under` present but not a byte string does not decode: every
//       reader refuses it and the withdrawal naming errors (-F §11.3, keystone's
//       fail-closed reading) → TestA2NonBytesMintedUnderDoesNotDecode
//         PLANT: storedHop reads a non-bytes hop as absent
//   A3  "declares no scope" is requested_scope/internal_scope only; max_scope never
//       counts (§6.2 0.8.3.27/0.8.3.29) → TestA3MaxScopeConfersNoGrant
//         PLANT: declaresNoScope counts max_scope again
//   A4  the no-scope predicate consults only handlers actually installed
//         → TestA4NoScopePredicateSeesOnlyInstalledHandlers
//         PLANT: ownNoScope reads every spec the peer could install, conformance included

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// ── A1 ──────────────────────────────────────────────────────────────────────

// a1Grant: handlers system/capability, operations [op], the given resources and, when
// peers is non-nil, that `peers` scope (nil = absent, the {include:[local]} default).
func a1Grant(op string, resources []string, peers []string) cbor.Value {
	pairs := []cbor.Pair{
		cbor.Entry("handlers", scopeCbor([]string{"system/capability"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{op}, nil)),
		cbor.Entry("resources", scopeCbor(resources, nil)),
	}
	if peers != nil {
		pairs = append(pairs, cbor.Entry("peers", scopeCbor(peers, nil)))
	}
	return cbor.NewMap(pairs...)
}

// Grant 1 passes dispatch (handler and op match; EXECUTE.resource absent, so resources is
// unchecked there; peers `*`) but its resources do not cover P. Grant 2 covers P exactly
// but is scoped to ANOTHER canonical peer-id. No one grant covers handler, op, local peer
// and P together, so check_grant_covers DENIES: 403 capability_denied, nothing written.
// Control: grant 2 with `peers` absent (the local default) → served, written.
func TestA1RevokeAndConfigureCheckGrantCoversOnP(t *testing.T) {
	other, _ := MakeIdentity(fixedSeed(0xA1))
	L := func(p *Peer) string { return "/" + p.localPeer + "/" }

	t.Run("revoke", func(t *testing.T) {
		for _, row := range []struct {
			why    string
			peers  []string
			status uint64
			code   string
		}{
			{"grant 2 covers P but is scoped to another peer", []string{other.PeerID()}, 403, "capability_denied"},
			{"control: grant 2 with peers absent", nil, 200, ""},
		} {
			f := newRG(t)
			p := f.p
			inc := make(Included)
			target := r14Root(t, p, f.x, inc, s7Grant(p.localPeer))
			P := "system/capability/revocations/" + hexOf(target.Hash)
			inc.Add(f.y.PeerEntity())
			two := mustEntity("system/capability/token", cbor.NewMap(
				cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())),
				cbor.Entry("grantee", cbor.Bytes(f.y.IdentityHash())),
				cbor.Entry("grants", valList(
					a1Grant("revoke", []string{L(p) + "app/*"}, []string{"*"}),
					a1Grant("revoke", []string{P}, row.peers))),
			))
			inc.Add(two)
			inc.Add(p.identity.SignEntity(two))
			if err := p.recordIssued(two); err != nil {
				t.Fatal(err)
			}
			// The input reaches the code: grant 1 alone passes the dispatcher's check.
			disp := MakeExecute("a1", "/"+p.localPeer+"/system/capability", "revoke", EmptyParams())
			if !checkPermission(p.localPeer, p.localPeer, disp, two, "/"+p.localPeer+"/system/capability", nil) {
				t.Fatalf("%s: precondition: the token does not pass dispatch", row.why)
			}
			r4Expect(t, r4Dispatch(p, f.y, two.Hash, target.Hash, inc), row.status, row.code, "A1 revoke: "+row.why)
			_, marked := p.store.GetAt(revocationMarkerPath(p.localPeer, target.Hash))
			if marked != (row.status == 200) {
				t.Errorf("A1 revoke: %s: marker written = %v", row.why, marked)
			}
		}
	})

	t.Run("configure", func(t *testing.T) {
		for _, row := range []struct {
			why    string
			peers  []string
			status uint64
			code   string
		}{
			{"grant 2 covers P but is scoped to another peer", []string{other.PeerID()}, 403, "capability_denied"},
			{"control: grant 2 with peers absent", nil, 200, ""},
		} {
			f := newRG(t)
			p := f.p
			inc := make(Included)
			key := other.PeerID()
			P := "system/capability/policy/" + key
			two := mustEntity("system/capability/token", cbor.NewMap(
				cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())),
				cbor.Entry("grantee", cbor.Bytes(f.y.IdentityHash())),
				cbor.Entry("grants", valList(
					a1Grant("configure", []string{L(p) + "app/*"}, []string{"*"}),
					a1Grant("configure", []string{P}, row.peers))),
			))
			inc.Add(two)
			inc.Add(p.identity.SignEntity(two))
			inc.Add(p.identity.PeerEntity())
			inc.Add(f.y.PeerEntity())
			if err := p.recordIssued(two); err != nil {
				t.Fatal(err)
			}
			disp := MakeExecute("a1", "/"+p.localPeer+"/system/capability", "configure", EmptyParams())
			if !checkPermission(p.localPeer, p.localPeer, disp, two, "/"+p.localPeer+"/system/capability", nil) {
				t.Fatalf("%s: precondition: the token does not pass dispatch", row.why)
			}
			r4Expect(t, r14Configure(p, f.y, two.Hash, key, inc, nil), row.status, row.code, "A1 configure: "+row.why)
			_, written := p.store.GetAt("/" + p.localPeer + "/" + P)
			if written != (row.status == 200) {
				t.Errorf("A1 configure: %s: policy entry written = %v", row.why, written)
			}
		}
	})

	// The function itself, on the tuple §6.2 names: handler_path "system/capability".
	f := newRG(t)
	p := f.p
	P := "system/capability/policy/" + other.PeerID()
	res := ResourceTarget(P)
	resolve := capResolve(nil, p.store)
	for _, row := range []struct {
		why   string
		peers []string
		want  bool
	}{
		{"peers scoped away", []string{other.PeerID()}, false},
		{"peers absent (local default)", nil, true},
		{"peers [local]", []string{p.localPeer}, true},
	} {
		tok := mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("grants", valList(a1Grant("configure", []string{P}, row.peers)))))
		if got := p.checkGrantCovers("system/capability", "configure", &res, tok, true, resolve); got != row.want {
			t.Errorf("A1 check_grant_covers: %s: %v, want %v", row.why, got, row.want)
		}
	}
	tok := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("grants", valList(a1Grant("configure", []string{P}, nil)))))
	if p.checkGrantCovers("system/capability", "configure", &res, tok, false, resolve) {
		t.Error("A1 check_grant_covers: an absent capability was not denied")
	}
	if p.checkGrantCovers("system/capability", "configure", &res,
		mustEntity("primitive/any", tok.Data), true, resolve) {
		t.Error("A1 check_grant_covers: a non-capability carrying a covering grants array was not denied")
	}
}

// A1's one input on which the old call (checkPermission on a synthetic probe EXECUTE)
// and check_grant_covers disagree: a presented "capability" that is NOT a
// system/capability/token — here a primitive/any carrying a token's fields, signed by
// the local peer and recorded. When A1 landed this peer's verifyRequest tested no type,
// so it passed the dispatcher and check_grant_covers's first line refused it. Since core
// -H H1 (K-07f-1 K1, 2026-12-07) verifyRequest refuses it first, at the chain step, with
// the same 403 capability_denied — so this row's plant (drop the type test in
// checkGrantCovers) no longer turns it red; TestH2CheckGrantCoversAndPathPermissionReadTheType
// holds check_grant_covers's own type test, in process. BEFORE (driven 2026-12-07 against
// the old call sites): revoke 200 with the marker written, configure 200 with the entry
// written. Control: the same fields as a system/capability/token → 200.
func TestA1NonCapabilityPresentedIsDeniedOnP(t *testing.T) {
	for _, row := range []struct {
		why    string
		typ    string
		status uint64
		code   string
	}{
		{"a primitive/any carrying a token's fields", "primitive/any", 403, "capability_denied"},
		{"control: the same fields as a system/capability/token", "system/capability/token", 200, ""},
	} {
		f := newRG(t)
		p := f.p
		inc := make(Included)
		target := r14Root(t, p, f.x, inc, s7Grant(p.localPeer))
		presented := mustEntity(row.typ, cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())),
			cbor.Entry("grantee", cbor.Bytes(f.y.IdentityHash())),
			cbor.Entry("grants", valList(s7Grant(p.localPeer))),
		))
		inc.Add(presented)
		inc.Add(p.identity.SignEntity(presented))
		inc.Add(f.y.PeerEntity())
		if err := p.recordIssued(presented); err != nil {
			t.Fatal(err)
		}
		r4Expect(t, r4Dispatch(p, f.y, presented.Hash, target.Hash, inc), row.status, row.code, "A1 revoke: "+row.why)
		if _, marked := p.store.GetAt(revocationMarkerPath(p.localPeer, target.Hash)); marked != (row.status == 200) {
			t.Errorf("A1 revoke: %s: marker written = %v", row.why, marked)
		}
		r4Expect(t, r14Configure(p, f.y, presented.Hash, f.x.PeerID(), inc, nil), row.status, row.code, "A1 configure: "+row.why)
		if _, written := p.store.GetAt("/" + p.localPeer + "/system/capability/policy/" + f.x.PeerID()); written != (row.status == 200) {
			t.Errorf("A1 configure: %s: policy entry written = %v", row.why, written)
		}
	}
}

// ── A2 ──────────────────────────────────────────────────────────────────────

// a2SignedGrant is a handler grant the local peer minted and signed, carrying the given
// minted_under (absent when mu is nil), bound at grants/{pattern} with its signature at
// the §3.5 pointer.
func a2SignedGrant(t *testing.T, p *Peer, pattern string, mu *cbor.Value) Entity {
	t.Helper()
	pairs := []cbor.Pair{
		cbor.Entry("granter", cbor.Bytes(p.identity.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(p.identity.IdentityHash())),
		cbor.Entry("created_at", cbor.Uint(nowMillis())),
		cbor.Entry("grants", valList()),
	}
	if mu != nil {
		pairs = append(pairs, cbor.Entry("minted_under", *mu))
	}
	g := mustEntity("system/capability/token", cbor.NewMap(pairs...))
	p.store.Bind(grantPathFor(p.localPeer, pattern), g)
	p.store.Bind(s10Slot(p.localPeer, g), p.identity.SignEntity(g))
	return g
}

func TestA2NonBytesMintedUnderDoesNotDecode(t *testing.T) {
	f := newRG(t)
	p := f.p
	const pattern = "app/a2"
	registerDemo(t, p, pattern, cbor.Entry("internal_scope", cbor.Value{Kind: cbor.KindArray}))
	// A valid token the well-formed control is minted under: stored, unrevoked, granted
	// to Y (so the withdrawal naming for Y names it).
	root := r56Token(t, p.identity, f.y, p.localPeer, nil, s7Grant(p.localPeer))
	p.store.PutEntity(root)
	text, integer, bytes := cbor.Text("not-a-hash"), cbor.Uint(7), cbor.Bytes(root.Hash)

	caller := make(Included)
	callerTok := r14Root(t, p, f.y, caller, s7Grant(p.localPeer))
	if err := p.recordIssued(callerTok); err != nil {
		t.Fatal(err)
	}
	call := func() outcome {
		return r4Run(p, MakeExecute("a2", "/"+p.localPeer+"/"+pattern, "run", EmptyParams(),
			withAuthor(f.y.IdentityHash()), withCapability(callerTok.Hash)), caller, f.y)
	}

	for _, row := range []struct {
		why     string
		mu      *cbor.Value
		refused bool
	}{
		{"minted_under a text string", &text, true},
		{"minted_under an integer", &integer, true},
		{"control: minted_under absent", nil, false},
		{"control: minted_under a valid hash", &bytes, false},
	} {
		a2SignedGrant(t, p, pattern, row.mu)

		// Reader 1: dispatch-time grant validation.
		_, code := p.validateOwnGrantCode("/" + p.localPeer + "/" + pattern)
		if (code != "") != row.refused {
			t.Errorf("A2 dispatch reader: %s: code %q, refused want %v", row.why, code, row.refused)
		}
		// …end to end: a refused grant is 403 permission_denied; an admitted one reaches
		// the (bodiless) handler and answers 501.
		if row.refused {
			r4Expect(t, call(), 403, "permission_denied", "A2 dispatch: "+row.why)
		} else {
			r4Expect(t, call(), 501, "unsupported_operation", "A2 dispatch: "+row.why)
		}

		// Reader 2: policy resolution (policyEntryLive — the same F6 predicate).
		pairs := []cbor.Pair{cbor.Entry("peer_pattern", cbor.Text("default")), cbor.Entry("grants", valList())}
		if row.mu != nil {
			pairs = append(pairs, cbor.Entry("minted_under", *row.mu))
		}
		entry := mustEntity("system/capability/policy-entry", cbor.NewMap(pairs...))
		if live := p.policyEntryLive(entry); live == row.refused {
			t.Errorf("A2 policy reader: %s: live %v, refused want %v", row.why, live, row.refused)
		}

		// The withdrawal naming (F3/F9): an entry that does not decode is an error.
		roots, err := rootsComplete(p.IssuedRootsFor(f.y.IdentityHash()))
		if (err != nil) != row.refused {
			t.Errorf("A2 withdrawal: %s: err %v, error want %v", row.why, err, row.refused)
		}
		if row.mu == &bytes {
			named := false
			for _, r := range roots {
				named = named || bytesEqual(r.Hash, root.Hash)
			}
			if !named {
				t.Errorf("A2 withdrawal: %s: the root the grant was minted under is not named", row.why)
			}
		}
	}
	// The policy-entry arm of the naming, on its own (no grant left over the handler).
	a2SignedGrant(t, p, pattern, nil)
	p.store.Bind("/"+p.localPeer+"/system/capability/policy/a2", mustEntity("system/capability/policy-entry",
		cbor.NewMap(cbor.Entry("peer_pattern", cbor.Text("a2")), cbor.Entry("grants", valList()),
			cbor.Entry("minted_under", text))))
	if _, err := rootsComplete(p.IssuedRootsFor(f.y.IdentityHash())); err == nil {
		t.Error("A2 withdrawal: a stored policy entry whose minted_under is a text string named without error")
	}
}

// ── A3 ──────────────────────────────────────────────────────────────────────

// a3Install installs a compiled (language-native, no expression_path) handler at rel the
// way bootstrap installs its own: echoHandler body, the given grant scope and max_scope.
func a3Install(t *testing.T, p *Peer, rel string, grants, maxScope func() cbor.Value) {
	t.Helper()
	spec := bootstrapSpec{pattern: rel, name: rel, ops: []opSpec{{"echo", "", ""}},
		make: func(p *Peer) handler { return echoHandler{p} }, maxScope: maxScope}
	if grants != nil {
		spec.ownGrants = func(*Peer) cbor.Value { return grants() }
	}
	p.handlers[rel] = spec.make(p)
	if err := p.bootstrapHandlerEntities(spec); err != nil {
		t.Fatal(err)
	}
}

func TestA3MaxScopeConfersNoGrant(t *testing.T) {
	f := newRG(t)
	p := f.p
	appMax := func() cbor.Value {
		return valList(grantSpec{handlers: []string{"app/a3"}, operations: []string{"echo"},
			resources: []string{"app/*"}}.toCbor())
	}
	internal := func() cbor.Value {
		return valList(grantSpec{handlers: []string{"system/tree"}, operations: []string{"get"},
			resources: []string{"app/*"}}.toCbor())
	}
	a3Install(t, p, "app/a3-max", nil, appMax)
	a3Install(t, p, "app/a3-internal", internal, appMax)

	inc := make(Included)
	tok := r14Root(t, p, f.y, inc, s7Grant(p.localPeer))
	if err := p.recordIssued(tok); err != nil {
		t.Fatal(err)
	}
	echo := func(rel string) outcome {
		return r4Run(p, MakeExecute("a3", "/"+p.localPeer+"/"+rel, "echo", EmptyParams(),
			withAuthor(f.y.IdentityHash()), withCapability(tok.Hash)), inc, f.y)
	}

	// Install: empty grant scope beside a non-empty max_scope → NO grant, no signature.
	if g, ok := p.store.GetAt(grantPathFor(p.localPeer, "app/a3-max")); ok {
		t.Errorf("A3 install: an empty grant scope with max_scope received a grant %s", hexOf(g.Hash)[:12])
	}
	if !p.noGrant["app/a3-max"] {
		t.Error("A3 install: not recorded as a no-grant-scope handler")
	}
	// The serve bound is still its max_scope (it serves callers), and nothing of its
	// own is authorized (the absent grant admits nothing).
	if b, ok := p.serveBound("app/a3-max"); !ok || r14Enc(t, b) != r14Enc(t, appMax()) {
		t.Error("A3: the serve bound of a no-grant handler declaring max_scope is not its max_scope")
	}
	// Dispatch with the grant absent: the no-grant-scope exception, served — not 403.
	p.store.Unbind(grantPathFor(p.localPeer, "app/a3-max"))
	r4Expect(t, echo("app/a3-max"), 200, "", "A3 dispatch: empty grant scope, max_scope, grant absent")
	own, code := p.validateOwnGrantCode("/" + p.localPeer + "/app/a3-max")
	if code != "" {
		t.Fatalf("A3: the admitted absence answered %q", code)
	}
	if p.ownPut(&dispatchCtx{hasCap: true, ownGrant: own}, "/"+p.localPeer+"/app/x") {
		t.Error("A3: the absent grant authorized an own put")
	}

	// Control: a non-empty internal_scope (the built-in's grant scope) and the grant
	// absent → 403 permission_denied. Its install wrote the grant (the input reached it).
	if _, ok := p.store.GetAt(grantPathFor(p.localPeer, "app/a3-internal")); !ok {
		t.Fatal("A3 control: a handler with a grant scope received no grant")
	}
	r4Expect(t, echo("app/a3-internal"), 200, "", "A3 control: grant present")
	p.store.Unbind(grantPathFor(p.localPeer, "app/a3-internal"))
	r4Expect(t, echo("app/a3-internal"), 403, "permission_denied", "A3 control: grant scope, grant absent")

	// The built-in this changes: system/tree declares max_scope alone (§6.9 names it).
	if _, ok := p.store.GetAt(grantPathFor(p.localPeer, "system/tree")); ok || !p.noGrant["system/tree"] {
		t.Error("A3: system/tree, whose grant scope is empty, holds a grant")
	}
}

// ── A4 ──────────────────────────────────────────────────────────────────────

func TestA4NoScopePredicateSeesOnlyInstalledHandlers(t *testing.T) {
	const echoRel = "system/validate/echo"
	for _, row := range []struct {
		why       string
		opts      []Option
		installed bool
	}{
		{"conformance off", nil, false},
		{"control: conformance on", []Option{WithConformance()}, true},
	} {
		p, err := NewPeer(fixedSeed(0xA4), row.opts...)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.ownNoScope(echoRel); got != row.installed {
			t.Errorf("A4 %s: ownNoScope(%s) = %v, want %v", row.why, echoRel, got, row.installed)
		}
		_, code := p.validateOwnGrantCode("/" + p.localPeer + "/" + echoRel)
		want := "permission_denied" // as for any path with no installed handler
		if row.installed {
			want = ""
		}
		if code != want {
			t.Errorf("A4 %s: grant validation at %s answered %q, want %q", row.why, echoRel, code, want)
		}
		y, _ := MakeIdentity(fixedSeed(0xA5))
		inc := make(Included)
		tok := r14Root(t, p, y, inc, s7Grant(p.localPeer))
		if err := p.recordIssued(tok); err != nil {
			t.Fatal(err)
		}
		o := r4Run(p, MakeExecute("a4", "/"+p.localPeer+"/"+echoRel, "echo", EmptyParams(),
			withAuthor(y.IdentityHash()), withCapability(tok.Hash)), inc, y)
		if row.installed {
			r4Expect(t, o, 200, "", "A4 "+row.why)
		} else {
			r4Expect(t, o, 404, "handler_not_found", "A4 "+row.why)
		}
	}
}
