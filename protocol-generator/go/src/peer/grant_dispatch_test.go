package peer

// R-d of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — the handler's own grant is validated
// at DISPATCH (§6.5/§6.8, 0.8.3.13): after check_permission, before the handler
// step, for every handler. Missing/invalid → 403 permission_denied; a resolved
// handler with no runnable body → 501 unsupported_operation (§6.1, 0.8.3.6).
//
// Driven over a real loopback connection, so the whole dispatch chain runs. No
// wire seam unbinds a grant and the oracle implements no 0.8.3.x rule: these are
// the gate. Each row names its PLANT. Row numbers follow the recipe's table.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

type rdFixture struct {
	t    *testing.T
	p    *Peer
	me   Identity
	cc   *ClientConnection
	done func()
}

func newRD(t *testing.T, opts ...Option) rdFixture {
	t.Helper()
	p, err := NewPeer(fixedSeed(0x61), append([]Option{WithConformance()}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	me, err := MakeIdentity(fixedSeed(0x62))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := p.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	cc, err := Dial("127.0.0.1", ln.Port())
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	if err := cc.Handshake(me); err != nil {
		cc.Close()
		ln.Close()
		t.Fatal(err)
	}
	return rdFixture{t: t, p: p, me: me, cc: cc, done: func() { cc.Close(); ln.Close() }}
}

// do sends `op` at the local `rel` path and returns (status, code).
func (f rdFixture) do(rel, op string, resource ...cbor.Value) (uint64, string) {
	f.t.Helper()
	env, ok := f.cc.Execute(f.me, "/"+f.p.localPeer+"/"+rel, op,
		mustEntity("primitive/any", cbor.NewMap(cbor.Entry("ping", cbor.Uint(1)))), resource...)
	if !ok {
		f.t.Fatalf("%s %s: no response", rel, op)
	}
	code := ""
	if r, ok := ResponseResult(env); ok {
		code, _ = r.Text("code")
	}
	return ResponseStatus(env), code
}

func (f rdFixture) want(rel, op string, status uint64, code string, why string) {
	f.t.Helper()
	s, c := f.do(rel, op)
	if s != status || (code != "" && c != code) {
		f.t.Fatalf("%s: %s %s answered %d %q, want %d %q", why, rel, op, s, c, status, code)
	}
}

func (f rdFixture) unbindGrant(rel string) {
	f.p.store.Unbind(grantPathFor(f.p.localPeer, rel))
}

// An entity-native handler at app/<name>, optionally with an expression_path.
func (f rdFixture) entityNative(name string, exprPath string) {
	pairs := []cbor.Pair{cbor.Entry("name", cbor.Text(name)), cbor.Entry("operations",
		cbor.NewMap(cbor.Entry("run", emptyMap())))}
	if exprPath != "" {
		pairs = append(pairs, cbor.Entry("expression_path", cbor.Text(exprPath)))
	}
	req := mustEntity("system/handler/register-request", cbor.NewMap(cbor.Entry("manifest", cbor.NewMap(pairs...))))
	exec := MakeExecute("rd", "/"+f.p.localPeer+"/system/handler", "register", req,
		withResource(ResourceTarget("system/handler/app/"+name)))
	if out := (handlersHandler{f.p}).register(&dispatchCtx{exec: exec}); out.status != 200 {
		f.t.Fatalf("register app/%s: %d", name, out.status)
	}
	if exprPath != "" {
		// handler entity written by register; the expression_path is carried there.
		h, _ := f.p.store.GetAt("/" + f.p.localPeer + "/app/" + name)
		if _, ok := h.Text("expression_path"); !ok {
			f.t.Fatalf("precondition: register dropped expression_path")
		}
	}
}

// (A) antecedent: valid grant, body present, caller covered → 200.
func TestRdAntecedentValidGrantServes(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	f.want("system/validate/echo", "echo", 200, "", "antecedent")
}

// (1)/(5) a language-native handler whose grant is absent, caller covered.
// PLANT: skip validateOwnGrant (go's ground-up pass-through shape), or exempt
// language-native handlers from it.
func TestRdMissingGrantOnNativeHandlerIsPermissionDenied(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	f.unbindGrant("system/validate/echo")
	f.want("system/validate/echo", "echo", 403, "permission_denied", "row 1/5")
}

// (2) a valid grant, a caller check_permission refuses → capability_denied. Pairs
// with (1): one code for both would pass either alone.
func TestRdUncoveredCallerIsCapabilityDenied(t *testing.T) {
	f := newRD(t) // default seed policy: the discovery floor does not cover echo
	defer f.done()
	f.want("system/validate/echo", "echo", 403, "capability_denied", "row 2")
}

// (3) caller not covered AND grant missing → capability_denied: validation runs
// AFTER check_permission, so a refused caller learns nothing about the grant.
// PLANT: move validateOwnGrant before checkPermission in runChain.
func TestRdUncoveredCallerBeatsMissingGrant(t *testing.T) {
	f := newRD(t)
	defer f.done()
	f.unbindGrant("system/validate/echo")
	f.want("system/validate/echo", "echo", 403, "capability_denied", "row 3")
}

// (4) covered caller, no grant AND no body → permission_denied, never 501.
// PLANT: test the body before the grant (dispatch entity-native before validating).
func TestRdNoGrantAndNoBodyIsPermissionDenied(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	f.entityNative("rd-nobody", "")
	f.unbindGrant("app/rd-nobody")
	f.want("app/rd-nobody", "run", 403, "permission_denied", "row 4")
}

// (4′) antecedent of (4): grant present, no body → 501 unsupported_operation.
// PLANT: restore the private spelling no_handler_body.
func TestRdNoBodyIsUnsupportedOperation(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	f.entityNative("rd-nobody", "")
	f.want("app/rd-nobody", "run", 501, "unsupported_operation", "row 4′")
}

// (6) the grant is present and its signature is not: invalid is missing.
// PLANT: drop the signature check in validateOwnGrant.
func TestRdUnsignedGrantIsPermissionDenied(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	g, _ := f.p.store.GetAt(grantPathFor(f.p.localPeer, "system/validate/echo"))
	f.p.store.Unbind("/" + f.p.localPeer + "/system/signature/" + hexOf(g.Hash))
	f.want("system/validate/echo", "echo", 403, "permission_denied", "row 6 (signature)")
}

// (6b) a grant signed by the local key for a grant with a DIFFERENT granter.
// PLANT: drop the granter == local check.
func TestRdForeignGranterIsPermissionDenied(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	g, _ := f.p.store.GetAt(grantPathFor(f.p.localPeer, "system/validate/echo"))
	grants, _ := g.Field("grants")
	forged := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(f.me.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(f.p.identity.IdentityHash())),
		cbor.Entry("grants", grants),
		cbor.Entry("created_at", cbor.Uint(nowMillis())),
	))
	f.p.store.Bind(grantPathFor(f.p.localPeer, "system/validate/echo"), forged)
	// Sign the forged grant with the LOCAL key, so only the granter field is wrong.
	f.p.store.Bind("/"+f.p.localPeer+"/system/signature/"+hexOf(forged.Hash), f.p.identity.SignEntity(forged))
	f.want("system/validate/echo", "echo", 403, "permission_denied", "row 6 (granter)")
}

// (6c) an expired grant, correctly signed. PLANT: drop the expires_at check.
// Inverted in place 2026-10-12 (was TestRdExpiredGrantIsPermissionDenied): revision 14
// K-38 — a handler grant out of its validity interval is 403 capability_expired (S-8's
// code), since a grant minted at a caller's request now carries that caller's expiry.
func TestRdExpiredGrantIsCapabilityExpired(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	g, _ := f.p.store.GetAt(grantPathFor(f.p.localPeer, "system/validate/echo"))
	grants, _ := g.Field("grants")
	past := uint64(1)
	tok, sig := f.p.mintToken(f.p.identity.IdentityHash(), grants, nil, &past)
	f.p.store.Bind(grantPathFor(f.p.localPeer, "system/validate/echo"), tok)
	f.p.store.Bind("/"+f.p.localPeer+"/system/signature/"+hexOf(tok.Hash), sig)
	f.want("system/validate/echo", "echo", 403, "capability_expired", "row 6 (expired)")
}

// (7) a valid grant whose expression_path names nothing → 501, never 404.
// PLANT: restore 404 expression_not_found.
func TestRdDanglingExpressionPathIsUnsupportedOperation(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	f.entityNative("rd-dangling", "app/rd-nothing-here")
	f.want("app/rd-dangling", "run", 501, "unsupported_operation", "row 7")
}

// (6d) a signature entity that NAMES the grant and the local signer but whose
// bytes do not verify. Added after plant D6 (drop only the cryptographic verify)
// survived every other row: each of them removed or mis-addressed the signature,
// so the lookup refused before the verify was ever reached.
// PLANT: drop the VerifySignature call in validateOwnGrant.
func TestRdForgedSignatureBytesArePermissionDenied(t *testing.T) {
	f := newRD(t, WithOpenGrants())
	defer f.done()
	g, _ := f.p.store.GetAt(grantPathFor(f.p.localPeer, "system/validate/echo"))
	other := f.p.identity.SignEntity(mustEntity("primitive/any", cbor.NewMap(cbor.Entry("x", cbor.Uint(7)))))
	bad, _ := other.Bytes("signature")
	alg, _ := other.Text("algorithm")
	forged := mustEntity("system/signature", cbor.NewMap(
		cbor.Entry("target", cbor.Bytes(g.Hash)),
		cbor.Entry("signer", cbor.Bytes(f.p.identity.IdentityHash())),
		cbor.Entry("algorithm", cbor.Text(alg)),
		cbor.Entry("signature", cbor.Bytes(bad)),
	))
	// S-10 (2026-10-07): Store.Bind now refuses a signature that does not verify at
	// its slot and never displaces the verified one, so this state is unreachable
	// through any production write path. It is planted RAW, because the row pins
	// validateOwnGrant's own verify (defence in depth) and not the store's.
	s10RawBind(f.p.store, "/"+f.p.localPeer+"/system/signature/"+hexOf(g.Hash), forged)
	f.want("system/validate/echo", "echo", 403, "permission_denied", "row 6 (bad signature bytes)")
}

// R-l′ (SWEEP-RECIPE-0.8.3.13-to-0.8.3.19): a caller check_permission REFUSES, at a
// registered handler with a VALID own grant and NO body → 403 capability_denied,
// never 501. The pair (4′) uses a covered caller, so an early "no body → 501" before
// check_permission survived every other row on two peers: this row is how it is seen.
// PLANT: return 501 for a bodiless entity-native handler before checkPermission.
func TestRlPrimeUncoveredCallerAtBodilessHandlerIsCapabilityDenied(t *testing.T) {
	f := newRD(t) // default seed policy: the caller is not covered for app/rd-nobody
	defer f.done()
	f.entityNative("rd-nobody", "")
	f.want("app/rd-nobody", "run", 403, "capability_denied", "row R-l′")
}
