package peer

// fold_g_test.go — core PROPOSAL-POST-0.8.4-G DRAFT 1 (2026-12-07): a grant scoped away
// from this peer authorizes none of its paths.
//
//	G1 (§6.3 check_path_permission) each grant also matches `peers` (absent:
//	   {include: [local_peer_id]}) against local_peer_id, in the same grant as handlers,
//	   operations and resources, after operations and before resources, by the matcher
//	   check_permission uses (peersMatch). The one loop is checkPathPermissionIn; every
//	   path decision reaches it (row 1 and the serve bound through checkCallerPathIn — the
//	   tree handler's callerPathAllowed, the listing filter and so its `count`,
//	   signature_handler's callerMayGet — and row 2 through checkPathPermission / ownPut).
//
// Rows:
//
//	G-4 → TestG4RowTwoPathCheckReadsPeers (check_path_permission, ownPut, and the serve
//	      bound as row 1's ceiling; controls: peers absent, ["*"], [local]).
//	G-1 → TestG1ListingOmitsAnEntryOnlyAScopedAwayGrantCovers — through runChain (the real
//	      dispatch path: chain verification, check_permission, the handler). Controls: B's
//	      peers absent, and ["*"] → listed and counted.
//	G-2 → TestG2GetDeniedAtTheHandlerPathCheck, G-3 → TestG3PutDeniedAtTheHandlerPathCheck.
//	      NOT through runChain, and why: at this peer a core `get` with `resource` absent is
//	      the ROOT listing (EXTENSION-TREE §2.2a BROAD-RESULT; D-10 checks the root) and a
//	      `put` with `resource` absent is 400 path_required, so no request with `resource`
//	      omitted can name app/secret. The row's discrimination is the handler's
//	      check_path_permission acting as the sole enforcement (dispatch passed on A), so it
//	      is driven at the tree handler's entry (treeHandler.handleOp) with the dispatchCtx
//	      runChain builds, dispatch skipped; the chain's verification is asserted as the
//	      antecedent, and the same token through runChain is shown refused at dispatch
//	      (§1's first row) with its admit twin served.
//
// Plant (run 2026-12-07 on the working tree over 95c2d8ab; restored from a saved copy of the
// edited file, since the fix is not yet committed and `git checkout` would revert G1 too):
//   - delete the G1 `peers` condition in checkPathPermissionIn → RED: TestG4…, TestG1…,
//     TestG2…, TestG3… (4 of 4).

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// gTreeGrant: handlers system/tree, operations get+put, the given resources (include,
// exclude), and `peers` — nil = absent.
func gTreeGrant(incl, excl, peers []string) cbor.Value {
	pairs := []cbor.Pair{
		cbor.Entry("handlers", scopeCbor([]string{"system/tree"}, nil)),
		cbor.Entry("operations", scopeCbor([]string{"get", "put"}, nil)),
		cbor.Entry("resources", scopeCbor(incl, excl)),
	}
	if peers != nil {
		pairs = append(pairs, cbor.Entry("peers", scopeCbor(peers, nil)))
	}
	return cbor.NewMap(pairs...)
}

// gFix is §1's token: a root P→X whose one grant covers app/ and app/* with peers ["*"],
// and a child X→Y delegated from it holding A (app/ and app/* minus app/secret, peers
// absent) and B (app/secret only, peers bPeers). Y presents the child. app/pub and
// app/secret are bound.
type gFix struct {
	t         *testing.T
	p         *Peer
	y         Identity
	leaf      Entity
	inc       Included
	secret    string
	secretVal Entity
}

func newG(t *testing.T, seed byte, bPeers []string) gFix {
	t.Helper()
	p, err := NewPeer(fixedSeed(seed))
	if err != nil {
		t.Fatal(err)
	}
	L := p.identity
	x, _ := MakeIdentity(fixedSeed(seed + 1))
	y, _ := MakeIdentity(fixedSeed(seed + 2))
	app := "/" + p.localPeer + "/app"
	root := r56Token(t, L, x, L.PeerID(), nil, gTreeGrant([]string{app + "/", app + "/*"}, nil, []string{"*"}))
	a := gTreeGrant([]string{app + "/", app + "/*"}, []string{app + "/secret"}, nil)
	b := gTreeGrant([]string{app + "/secret"}, nil, bPeers)
	leaf, err := MakeEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(x.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(y.IdentityHash())),
		cbor.Entry("grants", valList(a, b)),
		cbor.Entry("parent", cbor.Bytes(root.Hash)),
	))
	if err != nil {
		t.Fatal(err)
	}
	inc := make(Included)
	for _, e := range []Entity{L.PeerEntity(), x.PeerEntity(), y.PeerEntity(), root, leaf, L.SignEntity(root), x.SignEntity(leaf)} {
		inc.Add(e)
	}
	secretVal := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("v", cbor.Text("secret"))))
	p.store.Bind(app+"/pub", mustEntity("primitive/any", cbor.NewMap(cbor.Entry("v", cbor.Text("pub")))))
	p.store.Bind(app+"/secret", secretVal)
	return gFix{t: t, p: p, y: y, leaf: leaf, inc: inc, secret: app + "/secret", secretVal: secretVal}
}

func (f gFix) exec(op string, params Entity, target string) Entity {
	return MakeExecute("g", "/"+f.p.localPeer+"/system/tree", op, params,
		withAuthor(f.y.IdentityHash()), withCapability(f.leaf.Hash), withResource(ResourceTarget(target)))
}

// wire runs the request through runChain: receive boundary, chain verification,
// check_permission, own-grant validation, the handler.
func (f gFix) wire(op string, params Entity, target string) outcome {
	return r4Run(f.p, f.exec(op, params, target), f.inc, f.y)
}

// atHandler runs the request at the tree handler's entry with the dispatchCtx runChain
// builds (dispatch skipped): the handler's path check is the sole enforcement, as it is
// for a request whose `resource` is omitted (§6.3 item 2).
func (f gFix) atHandler(op string, params Entity, target string) outcome {
	f.t.Helper()
	pattern := "/" + f.p.localPeer + "/system/tree"
	own, code := f.p.validateOwnGrantCode(pattern)
	if code != "" {
		f.t.Fatalf("antecedent: system/tree's own grant does not validate: %s", code)
	}
	if v := fixtureVerifyChain(f.p.localPeer, f.p.store, f.leaf, f.inc); v != VerdictAllow {
		f.t.Fatalf("antecedent: §1's token does not verify as a chain: %v", v)
	}
	return treeHandler{f.p}.handleOp(op, &dispatchCtx{
		exec: f.exec(op, params, target), included: f.inc,
		callerCap: f.leaf, hasCap: true, pattern: pattern, ownGrant: own,
	})
}

func (f gFix) listing() (secretListed bool, count uint64) {
	f.t.Helper()
	o := f.wire("get", EmptyParams(), "app/")
	if o.status != 200 {
		f.t.Fatalf("listing app/: %d %q, want 200", o.status, ocCode(o))
	}
	es, _ := o.result.Field("entries")
	if _, ok := MapField(es, "pub"); !ok {
		f.t.Fatal("antecedent: app/pub, which A covers, is not listed")
	}
	_, secretListed = MapField(es, "secret")
	count, _ = o.result.Uint("count")
	return
}

func gQ(seed byte) string {
	q, _ := MakeIdentity(fixedSeed(seed))
	return q.PeerID()
}

// G-4: row 2 — check_path_permission on a handler grant whose only grant covering the
// path is scoped to Q denies; peers absent, ["*"] and [local] allow. ownPut (row 2 at a
// built-in's write) and the serve bound as row 1's ceiling read the same loop.
func TestG4RowTwoPathCheckReadsPeers(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x50))
	if err != nil {
		t.Fatal(err)
	}
	q := gQ(0x51)
	app := "/" + p.localPeer + "/app"
	path := app + "/x"
	grant := func(peers []string) Entity {
		// A sibling grant that covers another path with peers absent: the only grant
		// covering `path` is the first.
		return mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(
			gTreeGrant([]string{app + "/*"}, nil, peers),
			gTreeGrant([]string{"/" + p.localPeer + "/other/*"}, nil, nil),
		))))
	}
	for _, c := range []struct {
		why   string
		peers []string
		want  bool
	}{
		{"peers {include: [Q]}", []string{q}, false},
		{"peers absent (the default, the local peer)", nil, true},
		{`peers {include: ["*"]}`, []string{"*"}, true},
		{"peers {include: [local]}", []string{p.localPeer}, true},
	} {
		g := grant(c.peers)
		for _, op := range []string{"get", "put"} {
			if got := checkPathPermission(p.localPeer, op, path, g, "system/tree"); got != c.want {
				t.Errorf("G-4: check_path_permission(%s) with %s = %v, want %v", op, c.why, got, c.want)
			}
		}
		ctx := &dispatchCtx{hasCap: true, ownGrant: g}
		if got := p.ownPut(ctx, path); got != c.want {
			t.Errorf("G-4: ownPut (row 2, ctx.handler_grant) with %s = %v, want %v", c.why, got, c.want)
		}
		// Row 1: a principal that covers the path, under a serve bound whose only grant
		// covering it is the one under test.
		principal := mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(
			gTreeGrant([]string{app + "/*"}, nil, nil)))))
		gv, _ := g.Field("grants")
		if got := checkCallerPath(p.localPeer, "get", path, principal, gv, "system/tree"); got != c.want {
			t.Errorf("G-4: check_caller_path under a serve bound with %s = %v, want %v", c.why, got, c.want)
		}
		// And the principal scoped away, under an unscoped bound.
		unscoped, _ := grant(nil).Field("grants")
		if got := checkCallerPath(p.localPeer, "get", path, g, unscoped, "system/tree"); got != c.want {
			t.Errorf("G-4: check_caller_path with the principal's grant %s = %v, want %v", c.why, got, c.want)
		}
	}
}

// G-1: a listing of app through the real dispatch path omits `secret`, which only B
// (scoped to Q) covers, and `count` excludes it. Controls: B's peers absent, and ["*"] —
// secret listed and counted.
func TestG1ListingOmitsAnEntryOnlyAScopedAwayGrantCovers(t *testing.T) {
	q := gQ(0x53)
	f := newG(t, 0x54, []string{q})
	if listed, count := f.listing(); listed || count != 1 {
		t.Errorf("G-1: B scoped to Q — secret listed=%v, count=%d; want absent and count 1", listed, count)
	}
	for _, c := range []struct {
		why   string
		peers []string
		seed  byte
	}{{"B's peers absent", nil, 0x58}, {`B's peers ["*"]`, []string{"*"}, 0x5C}} {
		g := newG(t, c.seed, c.peers)
		if listed, count := g.listing(); !listed || count != 2 {
			t.Errorf("G-1 control (%s): secret listed=%v, count=%d; want listed and count 2", c.why, listed, count)
		}
	}
}

// G-2: `get` of app/secret where the handler's path check is the sole enforcement →
// 403 capability_denied. Control: B's peers absent → served (the content).
func TestG2GetDeniedAtTheHandlerPathCheck(t *testing.T) {
	q := gQ(0x60)
	f := newG(t, 0x61, []string{q})
	r4Expect(t, f.atHandler("get", EmptyParams(), "app/secret"), 403, "capability_denied", "G-2: get of app/secret, B scoped to Q")
	// §1's first row, through runChain: named, the dispatch check refuses it already.
	r4Expect(t, f.wire("get", EmptyParams(), "app/secret"), 403, "capability_denied", "G-2 (§1 row 1): app/secret named, at dispatch")

	g := newG(t, 0x64, nil)
	o := g.atHandler("get", EmptyParams(), "app/secret")
	r4Expect(t, o, 200, "", "G-2 control: B's peers absent, at the handler")
	if !bytesEqual(o.result.Hash, g.secretVal.Hash) {
		t.Error("G-2 control: the content served is not app/secret's")
	}
	r4Expect(t, g.wire("get", EmptyParams(), "app/secret"), 200, "", "G-2 control: B's peers absent, through runChain")
}

// G-3: `put` to app/secret where the handler's path check is the sole enforcement →
// 403 capability_denied, the binding unchanged. Control: B's peers absent → written.
func TestG3PutDeniedAtTheHandlerPathCheck(t *testing.T) {
	q := gQ(0x68)
	write := mustEntity("primitive/any", cbor.NewMap(cbor.Entry("v", cbor.Text("overwritten"))))
	params := mustEntity("system/tree/put-request", cbor.NewMap(cbor.Entry("entity", write.ToCbor())))

	f := newG(t, 0x69, []string{q})
	r4Expect(t, f.atHandler("put", params, "app/secret"), 403, "capability_denied", "G-3: put to app/secret, B scoped to Q")
	if f.p.store.HashAt(f.secret) != hexOf(f.secretVal.Hash) {
		t.Error("G-3: the binding at app/secret changed after a refused put")
	}

	g := newG(t, 0x6C, nil)
	r4Expect(t, g.atHandler("put", params, "app/secret"), 200, "", "G-3 control: B's peers absent, at the handler")
	if g.p.store.HashAt(g.secret) != hexOf(write.Hash) {
		t.Error("G-3 control: app/secret was not written")
	}
}
