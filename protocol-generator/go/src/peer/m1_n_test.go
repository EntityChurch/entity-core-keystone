package peer

// core 0.8.4.18 folds -N (2026-12-21): "a mint at a caller's request passes on no more than
// the capability could". Read as text in protocol-generator/shared/spec-data/v0.8.4.18/
// ENTITY-CORE-PROTOCOL.md: §5.7 `mint_caveats`, §6.2 *Mints at a caller's request* rule 4,
// `request` steps 2a and 4, `configure`'s Order, `register`'s pseudocode, §4.4's handshake
// paragraph. Ported from ocaml's test/m1_n.ml, row for row.
//
//	U  mintCaveats itself: the depth a minted token carries is the least, over the chain, of
//	   D_j - (j + 1); the ttl bound is the least max_delegation_ttl; a denial (no_delegation,
//	   a depth exhausted at any link, a caveat not understood on the leaf) carries depth 0
//	   and keeps the ttl (Am. 5).
//	R  `request` (step 2a), over a loopback session: a denying chain is 403
//	   capability_denied with no token, unless the ask's grants are empty, which mint and
//	   carry depth 0; an admitted chain's token carries the depth that remains. No oracle
//	   row drives the empty-grants request.
//	G  `register` under a denying chain: no oracle row drives its refusal (K-21a-1).
//
// PLANTS (measured 2026-12-21; each one src/ edit, `go test ./peer/ -run 'TestN'`, src/ restored):
//
//	P-N-OFF0  mintCaveats' depth term D_j - j                   -> 6 red (5 U depth, R depth-2)
//	P-N-OFF2  mintCaveats' depth term D_j - (j + 2)             -> 6 red (5 U depth, R depth-2)
//	P-N-DEN0  a denial carries no depth                         -> 6 red (5 U denial, R empty ask)
//	P-N-REQ   mintBounded's rule-4 refusal dropped              -> 2 red (R deny, R ORDER)
//	P-N-EMPTY the refusal applied to an empty ask too           -> 1 red (R empty ask)
//	P-N-REGD  register's rule-4 refusal dropped                 -> 2 red (G deny, G nothing installed; no oracle row)
//	P-V-HOP   storedHop's minted_under read at the first hop only -> 1 red (V: the H2 and H3 rows; no oracle row)
//
// Measured by the oracle instead (census of the planted tree, capability category):
//
//	P-N-CFG   configure's rule-4 arm dropped   -> caveat_mint_configure_under_no_delegation_refused
//	P-N-REG   register's ttl term dropped      -> caveat_mint_ttl_clamp_binds_what_is_held_never_the_entry
//	P-N-HS    the handshake carries nothing    -> caveat_mint_handshake_* rows
//	P-N-HS0   a denial carries no depth        -> caveat_mint_handshake_under_a_denying_chain_carries_depth_zero

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func nTok(caveats ...cbor.Pair) Entity {
	pairs := []cbor.Pair{cbor.Entry("created_at", cbor.Uint(1))}
	if len(caveats) > 0 {
		pairs = append(pairs, cbor.Entry("delegation_caveats", cbor.NewMap(caveats...)))
	}
	return mustEntity("system/capability/token", cbor.NewMap(pairs...))
}

func nDepth(d uint64) cbor.Pair { return cbor.Entry("max_delegation_depth", cbor.Uint(d)) }
func nTTL(t uint64) cbor.Pair   { return cbor.Entry("max_delegation_ttl", cbor.Uint(t)) }

var nNoDeleg = cbor.Entry("no_delegation", cbor.Bool(true))

// nWant is a carry's three facts; -1 is "absent".
type nWant struct {
	denied     bool
	ttl, depth int64
}

func nCarry(chain ...Entity) nWant {
	now := nowMillis()
	c := mintCaveats(chain, now, now)
	w := nWant{denied: c.denied, ttl: -1, depth: -1}
	if c.hasTTL {
		w.ttl = int64(c.ttl)
	}
	if c.hasDepth {
		w.depth = int64(c.depth)
	}
	return w
}

func TestNMintCaveats(t *testing.T) {
	for _, row := range []struct {
		name string
		got  nWant
		want nWant
	}{
		{"no caveats on any link -> admitted, no ttl, no depth", nCarry(nTok(), nTok()), nWant{false, -1, -1}},
		{"leaf max_delegation_depth 2 -> the token carries 1", nCarry(nTok(nDepth(2)), nTok()), nWant{false, -1, 1}},
		{"leaf max_delegation_depth 1 -> the token carries 0", nCarry(nTok(nDepth(1)), nTok()), nWant{false, -1, 0}},
		{"leaf max_delegation_depth 0 -> denied, depth 0", nCarry(nTok(nDepth(0))), nWant{true, -1, 0}},
		{"a link one hop above the leaf at depth 2 -> the token carries 0 (2 - 2)",
			nCarry(nTok(), nTok(nDepth(2)), nTok()), nWant{false, -1, 0}},
		{"... at depth 3 -> the token carries 1 (3 - 2, CAVEAT-MINT-5b)",
			nCarry(nTok(), nTok(nDepth(3)), nTok()), nWant{false, -1, 1}},
		{"... at depth 1 -> denied (the mint would stand two hops below it)",
			nCarry(nTok(), nTok(nDepth(1)), nTok()), nWant{true, -1, 0}},
		{"the least term over the chain: leaf 5, the link above it 2 -> 0",
			nCarry(nTok(nDepth(5)), nTok(nDepth(2))), nWant{false, -1, 0}},
		{"leaf no_delegation -> denied, depth 0", nCarry(nTok(nNoDeleg)), nWant{true, -1, 0}},
		{"the ttl bound is the least max_delegation_ttl over the chain, and is not a depth",
			nCarry(nTok(nTTL(60000)), nTok(nTTL(30000))), nWant{false, 30000, -1}},
		{"a denial keeps the ttl (Am. 5): no_delegation with max_delegation_ttl 5000",
			nCarry(nTok(nNoDeleg, nTTL(5000))), nWant{true, 5000, 0}},
		{"a caveat not understood on the leaf (an unknown key) -> denied",
			nCarry(nTok(cbor.Entry("x_unknown", cbor.Bool(true)))), nWant{true, -1, 0}},
	} {
		if row.got != row.want {
			t.Errorf("N U %s: got %+v, want %+v", row.name, row.got, row.want)
		}
	}
}

// nRoot is a root P -> C granting [data(app/*), mint] with the given caveats, and its chain.
func (e *x12Env) nRoot(caveats ...cbor.Pair) (Entity, []Entity) {
	P := e.p.identity
	pairs := []cbor.Pair{
		cbor.Entry("granter", cbor.Bytes(P.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(e.c.IdentityHash())),
		cbor.Entry("grants", valList(x12GData("app/*"), x12GMint(e.P))),
		cbor.Entry("created_at", cbor.Uint(nowMillis())),
	}
	if len(caveats) > 0 {
		pairs = append(pairs, cbor.Entry("delegation_caveats", cbor.NewMap(caveats...)))
	}
	R := mustEntity("system/capability/token", cbor.NewMap(pairs...))
	return R, []Entity{P.SignEntity(R), P.PeerEntity()}
}

// nRequest asks for asks under cap: (status, code) and the minted token's
// max_delegation_depth (-2: no token; -1: absent).
func (e *x12Env) nRequest(capTok Entity, chain []Entity, asks ...cbor.Value) (uint64, string, int64) {
	params := mustEntity("system/capability/request", cbor.NewMap(cbor.Entry("grants", valList(asks...))))
	r := e.send("system/capability", "request", params, nil, capTok, chain)
	depth := int64(-2)
	if res, ok := ResponseResult(r); ok {
		if th, ok := res.Bytes("token"); ok {
			if tok, ok := r.Included.Get(th); ok {
				depth = -1
				if c, ok := tok.Field("delegation_caveats"); ok {
					if d, ok := MapField(c, "max_delegation_depth"); ok && d.Kind == cbor.KindUint {
						depth = int64(d.Uint)
					}
				}
			}
		}
	}
	return ResponseStatus(r), responseCode(r), depth
}

func TestNRequest(t *testing.T) {
	e := newX12(t, 0x61)
	row := func(name string, st uint64, code string, depth int64, wSt uint64, wCode string, wDepth int64) {
		t.Helper()
		if st != wSt || code != wCode || depth != wDepth {
			t.Errorf("N R %s: got %d %q depth %d, want %d %q depth %d", name, st, code, depth, wSt, wCode, wDepth)
		}
	}
	outside := x12GData("/" + e.P + "/other/*") // not within the root's app/*
	inside := x12GData("app/x/*")
	// ORDER: step 2a precedes step 3. An ask outside the presented capability is
	// scope_exceeds_authority under an admitted chain; under a denying one rule 4 answers first.
	cap0, ch0 := e.nRoot()
	st, code, d := e.nRequest(cap0, ch0, outside)
	row("ORDER antecedent: an ask outside the capability, an admitted chain -> 403 scope_exceeds_authority", st, code, d, 403, "scope_exceeds_authority", -2)
	capD, chD := e.nRoot(nDepth(0))
	st, code, d = e.nRequest(capD, chD, outside)
	row("ORDER: the same ask, a denying chain -> 403 capability_denied (step 2a before step 3)", st, code, d, 403, "capability_denied", -2)
	// from here no policy entry matches, so the caller's capability is the only scope bound
	// (step 3 "only enforces bounds that exist")
	e.p.store.Unbind("/" + e.P + "/system/capability/policy/default")
	st, code, d = e.nRequest(capD, chD, inside)
	row("a presented root carrying max_delegation_depth 0: request [data(app/x/*)] -> 403 capability_denied, no token", st, code, d, 403, "capability_denied", -2)
	st, code, d = e.nRequest(capD, chD)
	row("... the same chain, an EMPTY ask -> 200, the token carries max_delegation_depth 0", st, code, d, 200, "", 0)
	cap2, ch2 := e.nRoot(nDepth(2))
	st, code, d = e.nRequest(cap2, ch2, inside)
	row("a presented root at max_delegation_depth 2 -> 200, the token carries 1", st, code, d, 200, "", 1)
	st, code, d = e.nRequest(cap0, ch0, inside)
	row("CONTROL: a presented root with no caveats -> 200, the token carries no delegation_caveats", st, code, d, 200, "", -1)
}

func TestNRegister(t *testing.T) {
	e := newX12(t, 0x71)
	register := func(name string, capTok Entity, chain []Entity, scope ...cbor.Value) (uint64, string, bool) {
		rp := mustEntity("system/handler/register-request", cbor.NewMap(
			cbor.Entry("manifest", cbor.NewMap(cbor.Entry("name", cbor.Text(name)),
				cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))))),
			cbor.Entry("requested_scope", valList(scope...))))
		tgt := ResourceTarget("system/handler/" + name)
		r := e.send("system/handler", "register", rp, &tgt, capTok, chain)
		_, installed := e.p.store.GetAt("/" + e.P + "/" + name)
		return ResponseStatus(r), responseCode(r), installed
	}
	capD, chD := e.nRoot(nDepth(0))
	st, code, installed := register("app/n/g1", capD, chD, x12GData("app/x/*"))
	x12Want(t, "N G a denying chain (max_delegation_depth 0), requested_scope [data] -> 403 capability_denied", st, code, 403, "capability_denied")
	if installed {
		t.Error("N G ... a refused register installed its handler")
	}
	st, code, _ = register("app/n/g2", capD, chD)
	x12Want(t, "N G ... the same chain, an EMPTY requested_scope -> 200 (an empty grant passes nothing on)", st, code, 200, "")
	cap0, ch0 := e.nRoot()
	st, code, installed = register("app/n/g3", cap0, ch0, x12GData("app/x/*"))
	x12Want(t, "N G CONTROL: an admitted chain (no caveats), requested_scope [data] -> 200", st, code, 200, "")
	if !installed {
		t.Error("N G CONTROL: ... an admitted register installed nothing")
	}
}

// TestNOwnBehalfHops (decided 2026-12-21, storedMintChain): a caller holding C with
// max_delegation_depth 2 registers H1 (grant G1, minted under C). H1, on its own behalf, registers
// H2 (chain [G1, C]: C at depth 1, admitted; G2 minted under G1). H2, on its own behalf, asks to
// register H3: read transitively the chain is [G2, G1, C], C at depth 2 — denied, 403
// capability_denied; read as the named token's §5.5 chain alone it is [G2, G1] and C's caveat drops
// out (200). No oracle row drives it: own-behalf has no wire road.
func TestNOwnBehalfHops(t *testing.T) {
	e := newX12(t, 0x81)
	mint := x12GMint(e.P)
	C, ch := e.nRoot(nDepth(2))
	reqOf := func(name string, scope ...cbor.Value) Entity {
		return mustEntity("system/handler/register-request", cbor.NewMap(
			cbor.Entry("manifest", cbor.NewMap(cbor.Entry("name", cbor.Text(name)),
				cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))))),
			cbor.Entry("requested_scope", valList(scope...))))
	}
	tgt := ResourceTarget("system/handler/app/n/h1")
	r := e.send("system/handler", "register", reqOf("app/n/h1", mint), &tgt, C, ch)
	x12Want(t, "N H antecedent: the caller registers H1 under C (depth 2)", ResponseStatus(r), responseCode(r), 200, "")
	g1, ok := e.p.store.GetAt("/" + e.P + "/system/capability/grants/app/n/h1")
	if !ok {
		t.Fatal("N H: H1 holds no grant")
	}
	o := e.p.handlerOwnBehalf(g1, "register", "system/handler/app/n/h2", reqOf("app/n/h2", mint))
	x12Want(t, "N H H1 on its own behalf registers H2 (chain [G1, C], C at depth 1)", o.status, outCode(o), 200, "")
	g2, ok := e.p.store.GetAt("/" + e.P + "/system/capability/grants/app/n/h2")
	if !ok {
		t.Fatal("N H: H2 holds no grant")
	}
	o = e.p.handlerOwnBehalf(g2, "register", "system/handler/app/n/h3", reqOf("app/n/h3", mint))
	x12Want(t, "N H H2 on its own behalf, a non-empty grant: chain [G2, G1, C], C at depth 2 -> 403 capability_denied",
		o.status, outCode(o), 403, "capability_denied")
	o = e.p.handlerOwnBehalf(g2, "register", "system/handler/app/n/h4", reqOf("app/n/h4"))
	x12Want(t, "N H CONTROL: ... an EMPTY grant scope -> 200", o.status, outCode(o), 200, "")
}

// V (decided 2026-12-21): rule 3's provenance read follows `minted_under` at every hop
// (storedAuthorityVerdict through storedHop), as rule 4's walk does (F370). A caller holding C
// registers H1 (G1, minted under C); H1 on its own behalf registers H2 (G2, minted under G1); H2
// registers H3 (G3, minted under G2). C is revoked: every one of the three grants is refused, 403
// permission_denied. Read as the named token's §5.5 chain alone, G2's chain is [G1], which is
// neither revoked nor expired, and H2 still runs on authority its caller has lost. No oracle row
// drives it: own-behalf has no wire road.
// PLANT P-V-HOP (storedHop reads `minted_under` at the first hop only) -> the H2 and H3 rows red.
func TestNProvenanceThroughOwnBehalfHops(t *testing.T) {
	e := newX12(t, 0x82)
	mint := x12GMint(e.P)
	C, ch := e.nRoot()
	reqOf := func(name string, scope ...cbor.Value) Entity {
		return mustEntity("system/handler/register-request", cbor.NewMap(
			cbor.Entry("manifest", cbor.NewMap(cbor.Entry("name", cbor.Text(name)),
				cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))))),
			cbor.Entry("requested_scope", valList(scope...))))
	}
	grant := func(pat string) Entity {
		g, ok := e.p.store.GetAt("/" + e.P + "/system/capability/grants/" + pat)
		if !ok {
			t.Fatalf("N V: %s holds no grant", pat)
		}
		return g
	}
	tgt := ResourceTarget("system/handler/app/n/v1")
	r := e.send("system/handler", "register", reqOf("app/n/v1", mint), &tgt, C, ch)
	x12Want(t, "N V antecedent: the caller registers H1 under C", ResponseStatus(r), responseCode(r), 200, "")
	o := e.p.handlerOwnBehalf(grant("app/n/v1"), "register", "system/handler/app/n/v2", reqOf("app/n/v2", mint))
	x12Want(t, "N V antecedent: H1 on its own behalf registers H2", o.status, outCode(o), 200, "")
	o = e.p.handlerOwnBehalf(grant("app/n/v2"), "register", "system/handler/app/n/v3", reqOf("app/n/v3", mint))
	x12Want(t, "N V antecedent: H2 on its own behalf registers H3", o.status, outCode(o), 200, "")
	if _, code := e.p.validateOwnGrantCode("app/n/v3"); code != "" {
		t.Errorf("N V CONTROL: before the revocation H3's grant is live; got %q", code)
	}
	e.p.store.Bind(revocationMarkerPath(e.p.localPeer, C.Hash), mustEntity("system/capability/revocation",
		cbor.NewMap(cbor.Entry("token", cbor.Bytes(C.Hash)), cbor.Entry("revoked_at", cbor.Uint(nowMillis())))))
	for _, c := range []struct{ pat, name string }{
		{"app/n/v1", "H1's grant (minted under C)"},
		{"app/n/v2", "H2's grant (minted under G1, under C)"},
		{"app/n/v3", "H3's grant (three hops below C)"},
	} {
		if _, code := e.p.validateOwnGrantCode(c.pat); code != "permission_denied" {
			t.Errorf("N V C revoked: %s -> 403 permission_denied; got %q", c.name, code)
		}
	}
}
