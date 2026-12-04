package peer

// Post-0.8.3.25 proposal REVISION 4 — the S-7 and S-13 moves, as revision 11's analysis
// leaves them (2026-10-11).
//
//   item 3  a multi-granter root counts only signatures by unrevoked keys; and landed M6
//           (local peer in signers AND signed).
//   item 7  S-13 constraints: an undeclared constraint key makes THAT ENTRY unreadable
//           (skip, not deny); constraint_keys is carried from the manifest.
//
// DELETED with the code (revision 11): item 1 (case (b) carried as the target — revoke is
// the ordinary capability check, rev11_test.go's TestRev11RevokeIsTheOrdinaryCapability-
// Check), item 2 (withdrawals), item 5 (the per-revoker quota) and item 6 (the grow-only
// withdrawals subtree and the unregister guard — TestRev11FormerlyReservedPathsAreOrdinary).

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// r4Link builds a single-granter token with optional extra fields.
func r4Link(t *testing.T, rootPeer string, granter, grantee Identity, parent []byte, extra ...cbor.Pair) Entity {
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
	e, err := MakeEntity("system/capability/token", cbor.NewMap(pairs...))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// r4Dispatch sends a signed revoke of tokenH presenting capH, through runChain on an
// established connection. inc is copied; the exec, its signature and the author's
// system/peer are added.
func r4Dispatch(p *Peer, by Identity, capH, tokenH []byte, inc Included) outcome {
	params := mustEntity("system/capability/revoke-request", cbor.NewMap(cbor.Entry("token", cbor.Bytes(tokenH))))
	uri := "/" + p.localPeer + "/system/capability"
	exec := MakeExecute("r4", uri, "revoke", params, withAuthor(by.IdentityHash()), withCapability(capH))
	return r4Run(p, exec, inc, by)
}

func r4Run(p *Peer, exec Entity, inc Included, by Identity) outcome {
	ents := []Entity{by.PeerEntity(), by.SignEntity(exec)}
	for _, e := range inc {
		ents = append(ents, e)
	}
	uri, _ := exec.Text("uri")
	return p.runChain(&conn{established: true}, NewEnvelope(exec, ents...), exec, uri)
}

func ocCode(o outcome) string { c, _ := o.result.Text("code"); return c }

func r4Expect(t *testing.T, o outcome, status uint64, code, why string) {
	t.Helper()
	if o.status != status || (code != "" && ocCode(o) != code) {
		t.Errorf("%s: answered %d %q, want %d %q", why, o.status, ocCode(o), status, code)
	}
}

// ── item 1 ──────────────────────────────────────────────────────────────────

// ── items 2 and 3 ───────────────────────────────────────────────────────────

type r4Group struct {
	p       *Peer
	b, c, d Identity
	g, h    Identity
}

func newR4Group(t *testing.T) r4Group {
	f := newRG(t)
	return r4Group{p: f.p, b: f.x, c: f.y, d: msIdentity(t, 0x91), g: msIdentity(t, 0x92), h: msIdentity(t, 0x93)}
}

// root: signers {local, b, c}, threshold thr, granted to g, signed by signBy.
func (gr r4Group) root(t *testing.T, thr uint64, signBy ...Identity) (Entity, Included) {
	root, inc := msBuild(t, []Identity{gr.p.identity, gr.b, gr.c}, thr, gr.g, signBy)
	inc.Add(root)
	return root, inc
}

func TestS7r4MultiGranterCount(t *testing.T) {
	gr := newR4Group(t)
	L := gr.p.identity
	// Revision 11: the count is of signatures by keys not revoked here (S-9). A deny
	// entry without `before` revokes a constituent's key at this peer.
	deny := func(s Identity) {
		gr.p.store.Bind("/"+gr.p.localPeer+"/system/peer/deny/"+hexOf(s.IdentityHash()), mustEntity("system/peer/deny",
			cbor.NewMap(cbor.Entry("peer", cbor.Bytes(s.IdentityHash())))))
	}
	verdict := func(root Entity, inc Included) Verdict {
		v := verifyCapabilityChain(gr.p.localPeer, gr.p.store, root, inc)
		if v == VerdictAllow && isRevoked(gr.p.localPeer, gr.p.store, root, inc) {
			return VerdictRevoked
		}
		return v
	}

	// Signed by 3 of threshold 2: survives one revoked key, dies at the second.
	root, inc := gr.root(t, 2, L, gr.b, gr.c)
	if verdict(root, inc) != VerdictAllow {
		t.Fatal("antecedent: a 2-of-3 root signed by all three verifies")
	}
	deny(gr.b)
	if verdict(root, inc) != VerdictAllow {
		t.Error("one revoked constituent key must not kill a root with slack")
	}
	deny(gr.c)
	if verdict(root, inc) != VerdictRevoked {
		t.Error("a root with fewer than threshold signatures by unrevoked keys is revoked")
	}

	// Landed M6: the local peer is in signers AND HAS SIGNED.
	gr = newR4Group(t)
	unsignedLocal, incU := gr.root(t, 2, gr.b, gr.c)
	if verdict(unsignedLocal, incU) != VerdictAuthzDeny {
		t.Error("M6: a root the local peer is in but did not sign must not verify")
	}
}

// ── item 5 ──────────────────────────────────────────────────────────────────

// ── item 6 ──────────────────────────────────────────────────────────────────

// ── item 7 ──────────────────────────────────────────────────────────────────

func r4ConstrainedGrant(rootPeer string, handlers []string, constraints cbor.Value) cbor.Value {
	return cbor.NewMap(
		cbor.Entry("handlers", scopeCbor(handlers, nil)),
		cbor.Entry("operations", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("resources", scopeCbor([]string{"/" + rootPeer + "/*"}, nil)),
		cbor.Entry("peers", scopeCbor([]string{"*"}, nil)),
		cbor.Entry("constraints", constraints),
	)
}

func TestS13r4ConstraintsSkipNotDeny(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	L := p.identity
	region := cbor.NewMap(cbor.Entry("region", cbor.Text("eu")))
	color := cbor.NewMap(cbor.Entry("color", cbor.Text("red")))

	// Register app/geo declaring `region` (L's own authority, in-process).
	man := mustEntity("system/handler/register-request", cbor.NewMap(cbor.Entry("manifest", cbor.NewMap(
		cbor.Entry("name", cbor.Text("geo")),
		cbor.Entry("operations", cbor.NewMap(cbor.Entry("run", emptyMap()))),
		cbor.Entry("constraint_keys", strList("region")),
	))))
	reg := MakeExecute("r4", "/"+p.localPeer+"/system/handler", "register", man,
		withResource(ResourceTarget("system/handler/app/geo")))
	if o := (handlersHandler{p}).register(&dispatchCtx{exec: reg}); o.status != 200 {
		t.Fatalf("register app/geo: %d", o.status)
	}
	he, _ := p.store.GetAt("/" + p.localPeer + "/app/geo")
	if ck, ok := he.Field("constraint_keys"); !ok || ck.Kind != cbor.KindArray || len(ck.Array) != 1 {
		t.Error("register must carry the manifest's constraint_keys onto the stored system/handler")
	}

	token := func(grants ...cbor.Value) Entity {
		tok, _ := MakeEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(L.IdentityHash())),
			cbor.Entry("grantee", cbor.Bytes(c.f.y.IdentityHash())),
			cbor.Entry("grants", valList(grants...)),
		))
		c.inc.Add(tok)
		c.inc.Add(L.SignEntity(tok))
		return tok
	}
	call := func(tok Entity, rel, op string) outcome {
		exec := MakeExecute("r4", "/"+p.localPeer+"/"+rel, op, EmptyParams(),
			withAuthor(c.f.y.IdentityHash()), withCapability(tok.Hash))
		return r4Run(p, exec, c.inc, c.f.y)
	}
	notDenied := func(o outcome, why string) {
		t.Helper()
		if o.status == 403 && ocCode(o) == "capability_denied" {
			t.Errorf("%s: 403 capability_denied, want it authorized", why)
		}
	}

	// Built-in handler (system/tree) declares none.
	r4Expect(t, call(token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, region)), "system/tree", "get"),
		403, "capability_denied", "a constraint key system/tree does not declare")
	notDenied(call(token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, region), s7Grant(L.PeerID())), "system/tree", "get"),
		"an unreadable entry is skipped and a sibling authorizes")
	notDenied(call(token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, emptyMap())), "system/tree", "get"),
		"antecedent: empty constraints")

	// A registered handler declaring `region`.
	notDenied(call(token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, region)), "app/geo", "run"),
		"a declared constraint key")
	r4Expect(t, call(token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, color)), "app/geo", "run"),
		403, "capability_denied", "a key app/geo does not declare")

	// L2: check_path_permission's target handler is the tree handler — declares none.
	constrained := token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, region))
	if checkPathPermission(p.localPeer, "get", "/"+p.localPeer+"/app/x", constrained, "/"+p.localPeer+"/system/tree") {
		t.Error("L2: an entry with a constraint the tree handler does not declare must not authorize")
	}
	both := token(r4ConstrainedGrant(L.PeerID(), []string{"*"}, region), s7Grant(L.PeerID()))
	if !checkPathPermission(p.localPeer, "get", "/"+p.localPeer+"/app/x", both, "/"+p.localPeer+"/system/tree") {
		t.Error("L2: the readable sibling entry must still authorize")
	}
}
