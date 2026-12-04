package peer

// X-12 (0.8.3.32 §5.5a surface 4, PROPOSAL-POST-0.8.3.31-A §1): a mint at a caller's
// request reads what is minted in THIS peer's frame and the presented capability in ITS
// granter's frame — canon(new, P) ⊆ canon(presented, granter(presented)), resources only.
// Driven over a real loopback session (Listen → Dial → Handshake → Send), so the whole
// dispatch chain runs, from the 2026-11-06 probe that found the escalation live here.
//
//	R : P → X   grants [data(R_res), mint]   (root, signed by P)
//	L : X → C   grants [data(L_res), mint]   (parent R, signed by X)
//	C presents L and asks P to mint.
//
// L holds /{X}/data/* (its relative `data/*` read in X's frame). Asking for `data/*` is
// /{P}/data/*, outside L: 403. Asking for /{X}/data/sub/* is inside L: 200.
// PLANT: grantsWithinCapability reading the presented side locally (local-both, the
// pre-fix shape) turns arms A, A′, B, B′, B″ and both configure/register refusals red;
// reading the ask in the caller's frame (caller-both) turns arm B″ and the configure and
// register refusals red.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func x12GData(res ...string) cbor.Value {
	return cbor.NewMap(
		cbor.Entry("handlers", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("resources", scopeCbor(res, nil)),
		cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
	)
}

func x12GMint(P string) cbor.Value {
	return cbor.NewMap(
		cbor.Entry("handlers", scopeCbor([]string{"system/capability", "system/handler", "system/tree"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"request", "configure", "register", "delegate"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"/" + P + "/system/*"}, nil)),
		cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
	)
}

func x12Tok(t *testing.T, granter, grantee Identity, parent []byte, grants ...cbor.Value) Entity {
	t.Helper()
	pairs := []cbor.Pair{
		cbor.Entry("granter", cbor.Bytes(granter.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(grantee.IdentityHash())),
		cbor.Entry("grants", valList(grants...)),
	}
	if parent != nil {
		pairs = append(pairs, cbor.Entry("parent", cbor.Bytes(parent)))
	}
	e, err := MakeEntity("system/capability/token", cbor.NewMap(pairs...))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

type x12Env struct {
	t    *testing.T
	p    *Peer
	ln   *Listener
	x, c Identity
	P, X string
	cc   *ClientConnection
}

func newX12(t *testing.T, seed byte, opts ...Option) *x12Env {
	t.Helper()
	p, err := NewPeer(fixedSeed(seed), opts...)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := p.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := MakeIdentity(fixedSeed(seed + 1))
	c, _ := MakeIdentity(fixedSeed(seed + 2))
	e := &x12Env{t: t, p: p, ln: ln, x: x, c: c, P: p.LocalPeer(), X: x.PeerID()}
	e.cc = e.dial(c)
	t.Cleanup(func() { e.cc.Close(); ln.Close() })
	return e
}

func (e *x12Env) dial(id Identity) *ClientConnection {
	cc, err := Dial("127.0.0.1", e.ln.Port(), e.P)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := cc.Handshake(id); err != nil {
		e.t.Fatal(err)
	}
	return cc
}

// chain builds R (P→X, rRes) and L (X→C, lRes): L plus the entities to carry.
func (e *x12Env) chain(rRes, lRes []string) (Entity, []Entity) {
	P := e.p.identity
	R := x12Tok(e.t, P, e.x, nil, x12GData(rRes...), x12GMint(e.P))
	L := x12Tok(e.t, e.x, e.c, R.Hash, x12GData(lRes...), x12GMint(e.P))
	return L, []Entity{R, P.SignEntity(R), e.x.SignEntity(L), e.x.PeerEntity(), P.PeerEntity()}
}

func (e *x12Env) send(rel, op string, params Entity, res *cbor.Value, capTok Entity, chain []Entity) Envelope {
	o := ExecOptions{Capability: &capTok, CapabilityChain: chain}
	if res != nil {
		o.Resource, o.HasResource = *res, true
	}
	r, ok := e.cc.Send(e.cc.BuildExecute(e.c, "/"+e.P+"/"+rel, op, params, o))
	if !ok {
		e.t.Fatalf("%s %s: no response", rel, op)
	}
	return r
}

func (e *x12Env) request(L Entity, chain []Entity, ask string) (uint64, string) {
	params := mustEntity("system/capability/request", cbor.NewMap(cbor.Entry("grants", valList(x12GData(ask)))))
	r := e.send("system/capability", "request", params, nil, L, chain)
	return ResponseStatus(r), responseCode(r)
}

func x12Want(t *testing.T, arm string, st uint64, code string, wantSt uint64, wantCode string) {
	t.Helper()
	if st != wantSt || (wantCode != "" && code != wantCode) {
		t.Errorf("%s: answered %d %q, want %d %q", arm, st, code, wantSt, wantCode)
	}
}

// `request`, under open grants so no policy ceiling masks the frame (under the default
// seed the discovery floor refuses every arm by the ceiling, controls included).
func TestX12RequestMintFrame(t *testing.T) {
	e := newX12(t, 0xC1, WithOpenGrants())
	L, ch := e.chain([]string{"/" + e.X + "/data/*"}, []string{"data/*"})
	for _, a := range []struct {
		arm, ask string
		st       uint64
		code     string
	}{
		{"A  data/* (= /P/data/*, outside L)", "data/*", 403, "scope_exceeds_authority"},
		{"A′ /P/data/* (absolute, outside L)", "/" + e.P + "/data/*", 403, "scope_exceeds_authority"},
		{"B  /X/data/sub/* (inside L)", "/" + e.X + "/data/sub/*", 200, ""},
		{"B′ /X/data/* (equal to L)", "/" + e.X + "/data/*", 200, ""},
		{"B″ data/sub/* (= /P/data/sub/*)", "data/sub/*", 403, "scope_exceeds_authority"},
	} {
		st, code := e.request(L, ch, a.ask)
		x12Want(t, a.arm, st, code, a.st, a.code)
	}
	// C: L's leaf names /P/data/* absolutely, and R covers it → inside, in either frame.
	LC, chC := e.chain([]string{"/" + e.X + "/data/*", "/" + e.P + "/data/*"}, []string{"/" + e.P + "/data/*"})
	st, code := e.request(LC, chC, "data/*")
	x12Want(t, "C  leaf /P/data/*, ask data/*", st, code, 200, "")
	// D: a capability P granted itself reads in P's frame (the same-peer control).
	RD := x12Tok(t, e.p.identity, e.c, nil, x12GData("data/*"), x12GMint(e.P))
	st, code = e.request(RD, []Entity{e.p.identity.SignEntity(RD), e.p.identity.PeerEntity()}, "data/*")
	x12Want(t, "D  P→C data/*, ask data/*", st, code, 200, "")
}

// `configure` and `register` take the same subset test, in both postures (no ceiling
// masks either). A refused configure writes no entry; a refused register binds no grant.
func TestX12ConfigureRegisterMintFrame(t *testing.T) {
	for _, posture := range []struct {
		name string
		opts []Option
		seed byte
	}{{"open grants", []Option{WithOpenGrants()}, 0xC5}, {"discovery floor", nil, 0xD5}} {
		t.Run(posture.name, func(t *testing.T) {
			e := newX12(t, posture.seed, posture.opts...)
			L, ch := e.chain([]string{"/" + e.X + "/data/*"}, []string{"data/*"})
			configure := func(seed byte, res string) (uint64, string, bool) {
				d, _ := MakeIdentity(fixedSeed(seed))
				cp := mustEntity("system/capability/policy-entry", cbor.NewMap(
					cbor.Entry("peer_pattern", cbor.Text(d.PeerID())), cbor.Entry("grants", valList(x12GData(res)))))
				r := e.send("system/capability", "configure", cp, nil, L, ch)
				_, bound := e.p.store.GetAt("/" + e.P + "/system/capability/policy/" + d.PeerID())
				return ResponseStatus(r), responseCode(r), bound
			}
			st, code, bound := configure(posture.seed+3, "data/*")
			x12Want(t, "configure data/* (= /P/data/*)", st, code, 403, "scope_exceeds_authority")
			if bound {
				t.Error("a refused configure wrote its entry")
			}
			st, code, bound = configure(posture.seed+4, "/"+e.X+"/data/*")
			x12Want(t, "control: configure /X/data/*", st, code, 200, "")
			if !bound {
				t.Error("an admitted configure wrote no entry")
			}
			register := func(name, res string) (uint64, string, bool) {
				rp := mustEntity("system/handler/register-request", cbor.NewMap(
					cbor.Entry("manifest", cbor.NewMap(cbor.Entry("name", cbor.Text(name)),
						cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))))),
					cbor.Entry("requested_scope", valList(x12GData(res)))))
				tgt := ResourceTarget("system/handler/" + name)
				r := e.send("system/handler", "register", rp, &tgt, L, ch)
				_, gb := e.p.store.GetAt("/" + e.P + "/system/capability/grants/" + name)
				return ResponseStatus(r), responseCode(r), gb
			}
			st, code, bound = register("app/x12-refused", "data/*")
			x12Want(t, "register scope data/* (= /P/data/*)", st, code, 403, "scope_exceeds_authority")
			if bound {
				t.Error("a refused register bound its grant")
			}
			st, code, bound = register("app/x12-admitted", "/"+e.X+"/data/*")
			x12Want(t, "control: register scope /X/data/*", st, code, 200, "")
			if !bound {
				t.Error("an admitted register bound no grant")
			}
		})
	}
}
