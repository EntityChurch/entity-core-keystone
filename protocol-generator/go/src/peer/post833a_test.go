package peer

// Core draft PROPOSAL-POST-0.8.3.33-A DRAFT 1 — a grant minted for a third party is
// presented at its granter, ends with what it was minted under, and is delivered at the
// handshake. Items 1 and 2, the draft's §5 rows K-1…K-7 and K-10, one joined-order row,
// the wire's chain-step position, and `held` absent on authenticate and renew.
//
// This peer makes no third-party mint, so every mint here is CONSTRUCTED: a token signed
// by the local peer's key, and the retention rule-3's minting peer performs (the
// presented capability and its chain retained in durable state under the mint) done by
// k33Hold. Nothing here is reachable from a caller of this peer except by a token this
// peer signed, which is the draft's safety argument.
//
// PLANTS (2026-11-12, scratch copies under output/, one at a time; each red by an
// assertion with every other test green, the unplanted copy green):
//   P-a  drop clause 2 (granter) of mintedUnderLinkStep   → TestK33K5GranterNotLocalIsDenied
//   P-b  clause 3 (held) answers true                       → TestK33K7NotHeldIsDenied (its
//        content-store row; the included-only row stays refused because the walk resolves
//        from durable state only and finds nothing)
//   P-c  chainRevoked skips the walked heads                → TestK33K2…, K3…, K4…, WireChainStepPosition
//   P-d  nested order (revocation before walked validity)  → TestK33JoinedOrderValidityFirst
//   P-e  the walk's recursive held check removed            → TestK33K4RecursionRevokedAtTheBottom
//   P-f  drop clause 1 (stored authority)                   → TestK33K6StoredAuthorityIsDenied

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// k33Tok is a capability token granted by granter (signed by it) to granteeH, carrying
// s7's wide grants in rootPeer's frame, created an hour ago, plus extra fields.
func k33Tok(t *testing.T, rootPeer string, granter Identity, granteeH []byte, extra ...cbor.Pair) (Entity, Entity) {
	t.Helper()
	pairs := []cbor.Pair{
		cbor.Entry("granter", cbor.Bytes(granter.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(granteeH)),
		cbor.Entry("grants", valList(s7Grant(rootPeer))),
		cbor.Entry("created_at", cbor.Uint(nowMillis()-3_600_000)),
	}
	e, err := MakeEntity("system/capability/token", cbor.NewMap(append(pairs, extra...)...))
	if err != nil {
		t.Fatal(err)
	}
	return e, granter.SignEntity(e)
}

func muOf(h []byte) cbor.Pair     { return cbor.Entry("minted_under", cbor.Bytes(h)) }
func parentOf(h []byte) cbor.Pair { return cbor.Entry("parent", cbor.Bytes(h)) }

// k33Hold is rule 3's retention at the minting peer: every link of the presented
// capability's chain stored and retained under the mint, and the mint bound.
func k33Hold(p *Peer, mint Entity, links ...Entity) {
	for _, l := range links {
		p.store.PutEntity(l)
		p.store.Retain(l.Hash, mint.Hash)
	}
	p.store.Bind("/"+p.localPeer+"/k33/mints/"+hexOf(mint.Hash), mint)
}

// k33Mark writes a §5.1 revocation marker for h.
func k33Mark(p *Peer, h []byte) {
	p.store.Bind(revocationMarkerPath(p.localPeer, h),
		mustEntity("system/capability/revocation", cbor.NewMap(cbor.Entry("token", cbor.Bytes(h)))))
}

// k33Verdict is verify_request's verdict for author presenting capability (the wire
// entry's own function), the chain's links and signatures carried in included.
func k33Verdict(p *Peer, author Identity, capability Entity, carried ...Entity) Verdict {
	exec := MakeExecute("k33", "/"+p.localPeer+"/system/tree", "get", EmptyParams(),
		withAuthor(author.IdentityHash()), withCapability(capability.Hash))
	inc := make(Included)
	for _, e := range append([]Entity{author.PeerEntity(), author.SignEntity(exec), p.identity.PeerEntity(), capability}, carried...) {
		inc.Add(e)
	}
	return verifyRequest(p.localPeer, p.store, Envelope{Root: exec, Included: inc})
}

// k33 is K-1's setup: O (the peer) mints T for B under A's presented capability C_A,
// a root O → A, and retains C_A under T.
type k33 struct {
	p      *Peer
	a, b   Identity
	cA, cS Entity // C_A and O's signature over it
	t, tS  Entity // T and O's signature over it
}

func newK33(t *testing.T) k33 {
	t.Helper()
	p, err := NewPeer(fixedSeed(0xC1))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := MakeIdentity(fixedSeed(0xC2))
	b, _ := MakeIdentity(fixedSeed(0xC3))
	L := p.localPeer
	cA, cS := k33Tok(t, L, p.identity, a.IdentityHash())
	tk, tS := k33Tok(t, L, p.identity, b.IdentityHash(), muOf(cA.Hash))
	k := k33{p: p, a: a, b: b, cA: cA, cS: cS, t: tk, tS: tS}
	k33Hold(p, tk, cA)
	return k
}

func (k k33) presentT() Verdict { return k33Verdict(k.p, k.b, k.t, k.tS) }

// K-1: a third-party mint at its granter, whose minted_under is held → accepted.
func TestK33K1ThirdPartyMintAtItsGranterIsAccepted(t *testing.T) {
	k := newK33(t)
	if v := k.presentT(); v != VerdictAllow {
		t.Fatalf("K-1: T presented by B at O → %v, want allow", v)
	}
}

// K-2: a marker on the minted_under capability → capability_revoked.
func TestK33K2MarkerOnMintedUnderIsRevoked(t *testing.T) {
	k := newK33(t)
	if v := k.presentT(); v != VerdictAllow {
		t.Fatalf("antecedent K-1: %v", v)
	}
	k33Mark(k.p, k.cA.Hash)
	if v := k.presentT(); v != VerdictRevoked {
		t.Errorf("K-2: marker on C_A → %v, want VerdictRevoked (403 capability_revoked)", v)
	}
}

// K-3: C_A is a delegation whose PARENT link is revoked at O → capability_revoked.
func TestK33K3RevokedParentOfMintedUnderIsRevoked(t *testing.T) {
	k := newK33(t)
	p := k.p
	L := p.localPeer
	x, _ := MakeIdentity(fixedSeed(0xC4))
	root, _ := k33Tok(t, L, p.identity, x.IdentityHash())
	cA, _ := k33Tok(t, L, x, k.a.IdentityHash(), parentOf(root.Hash))
	tk, tS := k33Tok(t, L, p.identity, k.b.IdentityHash(), muOf(cA.Hash))
	k33Hold(p, tk, cA, root)
	if v := k33Verdict(p, k.b, tk, tS); v != VerdictAllow {
		t.Fatalf("antecedent: T under a held delegation → %v, want allow", v)
	}
	k33Mark(p, root.Hash)
	if v := k33Verdict(p, k.b, tk, tS); v != VerdictRevoked {
		t.Errorf("K-3: C_A's parent revoked → %v, want VerdictRevoked", v)
	}
}

// K-4: D minted at O for B under T (K-1's), T's minted_under = C_A; marker on C_A →
// D is capability_revoked (the walk recurses through T's own minted_under).
func TestK33K4RecursionRevokedAtTheBottom(t *testing.T) {
	k := newK33(t)
	p := k.p
	d, dS := k33Tok(t, p.localPeer, p.identity, k.b.IdentityHash(), muOf(k.t.Hash))
	k33Hold(p, d, k.t)
	if v := k33Verdict(p, k.b, d, dS); v != VerdictAllow {
		t.Fatalf("antecedent: D under T under C_A, nothing revoked → %v, want allow", v)
	}
	k33Mark(p, k.cA.Hash)
	if v := k33Verdict(p, k.b, d, dS); v != VerdictRevoked {
		t.Errorf("K-4: marker on C_A two levels down → %v, want VerdictRevoked", v)
	}
	// A recursively reached minted_under that is NOT held is refused like a presented
	// one (this peer's reading; the draft states held_locally for presented links only).
	c2, _ := k33Tok(t, p.localPeer, p.identity, k.a.IdentityHash(), cbor.Entry("notes", cbor.Text("unheld")))
	t2, _ := k33Tok(t, p.localPeer, p.identity, k.b.IdentityHash(), muOf(c2.Hash))
	p.store.PutEntity(c2) // in the content store, not held
	d2, d2S := k33Tok(t, p.localPeer, p.identity, k.b.IdentityHash(), muOf(t2.Hash))
	k33Hold(p, d2, t2)
	if v := k33Verdict(p, k.b, d2, d2S); v != VerdictAuthzDeny {
		t.Errorf("K-4 recursion: T2 held, its minted_under not → %v, want VerdictAuthzDeny", v)
	}
}

// K-5 shape: a minted_under link whose granter is not this peer → capability_denied.
// The chain's ROOT is this peer's (O → Q), so the root-trust check passes and only the
// granter clause can refuse: T' is Q → B, parent the root, minted_under a HELD C_A.
func TestK33K5GranterNotLocalIsDenied(t *testing.T) {
	k := newK33(t)
	p := k.p
	L := p.localPeer
	q, _ := MakeIdentity(fixedSeed(0xC5))
	root, rootS := k33Tok(t, L, p.identity, q.IdentityHash())
	tq, tqS := k33Tok(t, L, q, k.b.IdentityHash(), parentOf(root.Hash), muOf(k.cA.Hash))
	k33Hold(p, tq, k.cA)
	// Control: the same delegation without minted_under verifies — the refusal below is
	// the granter clause, not linkage, attenuation or a signature.
	plain, plainS := k33Tok(t, L, q, k.b.IdentityHash(), parentOf(root.Hash))
	if v := k33Verdict(p, k.b, plain, plainS, root, rootS, q.PeerEntity()); v != VerdictAllow {
		t.Fatalf("control: O → Q → B with no minted_under → %v, want allow", v)
	}
	if v := k33Verdict(p, k.b, tq, tqS, root, rootS, q.PeerEntity()); v != VerdictAuthzDeny {
		t.Errorf("K-5: minted_under on a link granted by Q, not O → %v, want VerdictAuthzDeny (403 capability_denied)", v)
	}
}

// K-6 shape: stored authority (grantee = this peer) presented → capability_denied, both
// as the leaf (the peer itself the author) and as an ancestor.
func TestK33K6StoredAuthorityIsDenied(t *testing.T) {
	k := newK33(t)
	p := k.p
	L := p.localPeer
	// The leaf: a handler-grant shape, O → O, minted_under a held C_A, authored by O.
	sa, saS := k33Tok(t, L, p.identity, p.identity.IdentityHash(), muOf(k.cA.Hash))
	k33Hold(p, sa, k.cA)
	if v := k33Verdict(p, p.identity, sa, saS); v != VerdictAuthzDeny {
		t.Errorf("K-6 leaf: stored authority presented by its own grantee → %v, want VerdictAuthzDeny", v)
	}
	// An ancestor: O → O (stored authority) → B, the child carrying no minted_under.
	child, childS := k33Tok(t, L, p.identity, k.b.IdentityHash(), parentOf(sa.Hash))
	if v := k33Verdict(p, k.b, child, childS, sa, saS); v != VerdictAuthzDeny {
		t.Errorf("K-6 ancestor: a delegation from stored authority → %v, want VerdictAuthzDeny", v)
	}
}

// K-7: minted_under only in the request's included, not in durable state → denied.
func TestK33K7NotHeldIsDenied(t *testing.T) {
	k := newK33(t)
	p := k.p
	other, _ := k33Tok(t, p.localPeer, p.identity, k.a.IdentityHash(), cbor.Entry("notes", cbor.Text("not held")))
	tk, tS := k33Tok(t, p.localPeer, p.identity, k.b.IdentityHash(), muOf(other.Hash))
	if v := k33Verdict(p, k.b, tk, tS, other, p.identity.SignEntity(other)); v != VerdictAuthzDeny {
		t.Errorf("K-7: minted_under carried in included only → %v, want VerdictAuthzDeny", v)
	}
	// In the content store but not held (no binding, no retention) is not held either.
	p.store.PutEntity(other)
	if v := k33Verdict(p, k.b, tk, tS); v != VerdictAuthzDeny {
		t.Errorf("K-7: minted_under in the content store, unretained → %v, want VerdictAuthzDeny", v)
	}
	// And once retained under the mint, the same T is accepted.
	k33Hold(p, tk, other)
	if v := k33Verdict(p, k.b, tk, tS); v != VerdictAllow {
		t.Errorf("K-7 control: the same T once C is held → %v, want allow", v)
	}
}

// K-10: the presented chain plus the walked chains past §4.10(b) → chain_depth_exceeded;
// exactly at the bound → accepted. T is one link, so the walked chain may hold
// MaxChainDepth links (MaxChainDepth+1 in all, chainExceedsDepth's comparison).
func TestK33K10WalkPastTheDepthBound(t *testing.T) {
	for _, row := range []struct {
		walked int
		want   Verdict
	}{
		{MaxChainDepth, VerdictAllow},
		{MaxChainDepth + 1, VerdictChainTooDeep},
	} {
		k := newK33(t)
		p := k.p
		L := p.localPeer
		x, _ := MakeIdentity(fixedSeed(0xC6))
		links := []Entity{}
		prev, _ := k33Tok(t, L, p.identity, x.IdentityHash())
		links = append(links, prev)
		for len(links) < row.walked {
			next, _ := k33Tok(t, L, x, x.IdentityHash(), parentOf(prev.Hash), cbor.Entry("notes", cbor.Uint(uint64(len(links)))))
			links = append(links, next)
			prev = next
		}
		head := links[len(links)-1]
		tk, tS := k33Tok(t, L, p.identity, k.b.IdentityHash(), muOf(head.Hash))
		k33Hold(p, tk, links...)
		if v := k33Verdict(p, k.b, tk, tS); v != row.want {
			t.Errorf("K-10: 1 presented + %d walked links → %v, want %v", row.walked, v, row.want)
		}
	}
}

// The joined order: validity of EVERY link (presented and walked) before revocation of
// any. T revoked AND C_A expired → capability_expired, not capability_revoked (a nested
// per-chain verify would answer T's revocation first).
func TestK33JoinedOrderValidityFirst(t *testing.T) {
	k := newK33(t)
	p := k.p
	L := p.localPeer
	now := nowMillis()
	cA, _ := k33Tok(t, L, p.identity, k.a.IdentityHash(), cbor.Entry("expires_at", cbor.Uint(now-1_800_000)))
	tk, tS := k33Tok(t, L, p.identity, k.b.IdentityHash(), muOf(cA.Hash))
	k33Hold(p, tk, cA)
	if v := k33Verdict(p, k.b, tk, tS); v != VerdictExpired {
		t.Fatalf("antecedent: C_A expired alone → %v, want VerdictExpired", v)
	}
	k33Mark(p, tk.Hash)
	if v := k33Verdict(p, k.b, tk, tS); v != VerdictExpired {
		t.Errorf("joined order: T revoked and C_A expired → %v, want VerdictExpired", v)
	}
}

// The chain step's position on the wire (§5.2's order): the walk's refusals answer
// before resource admission, handler resolution and scope — at a path with no handler,
// K-7 and K-5 are 403 capability_denied and K-10 400 chain_depth_exceeded, not 404; at
// the tree handler K-1 is served and K-2 is 403 capability_revoked.
func TestK33WireChainStepPosition(t *testing.T) {
	f := newRDOn(t, session.ChannelECS)
	defer f.done()
	p := f.p
	L := p.localPeer
	tree := "/" + L + "/system/tree"
	none := "/" + L + "/k33-probe/no-handler"
	a, _ := MakeIdentity(fixedSeed(0xC7))
	fresh := func(extra ...cbor.Pair) (Entity, Entity, Entity) {
		cA, _ := k33Tok(t, L, p.identity, a.IdentityHash(), extra...)
		tk, tS := k33Tok(t, L, p.identity, f.me.IdentityHash(), muOf(cA.Hash))
		return cA, tk, tS
	}
	send := func(what, uri string, tok, sig Entity, carried []Entity, ws uint64, wc string) {
		t.Helper()
		env := f.cc.BuildExecute(f.me, uri, "get", EmptyParams(), ExecOptions{
			Resource: ResourceTarget("system/handler/system/tree"), HasResource: true,
			Capability: &tok, CapabilityChain: append([]Entity{p.identity.PeerEntity(), sig}, carried...)})
		s, c := sendStatus(t, f, env, what)
		wantRow(t, "K33 wire "+what, s, c, ws, wc)
	}
	cA, tk, tS := fresh(cbor.Entry("notes", cbor.Text("held")))
	k33Hold(p, tk, cA)
	send("K-1 at the tree handler", tree, tk, tS, nil, 200, "")
	k33Mark(p, cA.Hash)
	send("K-2 at the tree handler", tree, tk, tS, nil, 403, "capability_revoked")
	uA, uT, uS := fresh(cbor.Entry("notes", cbor.Text("unheld")))
	send("K-7 at a path with no handler", none, uT, uS, []Entity{uA, p.identity.SignEntity(uA)}, 403, "capability_denied")
	// K-10 on the wire: the walked chain one past the bound.
	x, _ := MakeIdentity(fixedSeed(0xC8))
	prev, _ := k33Tok(t, L, p.identity, x.IdentityHash())
	links := []Entity{prev}
	for len(links) < MaxChainDepth+1 {
		next, _ := k33Tok(t, L, x, x.IdentityHash(), parentOf(prev.Hash), cbor.Entry("notes", cbor.Uint(uint64(len(links)))))
		links = append(links, next)
		prev = next
	}
	deep, deepS := k33Tok(t, L, p.identity, f.me.IdentityHash(), muOf(prev.Hash))
	k33Hold(p, deep, links...)
	send("K-10 at a path with no handler", none, deep, deepS, nil, 400, "chain_depth_exceeded")
}

// Item 2: `held` on authenticate and renew. This peer holds no third-party mint, so the
// set is empty and the field is ABSENT (an empty `held` is written as absent); the
// enumeration is the one that says so, and the grant type carries the field with the
// oracle's type hash.
func TestK33HeldAbsentOnAuthenticateAndRenew(t *testing.T) {
	f := newRF(t)
	if got := f.p.heldGrantsFor(f.me.IdentityHash()); len(got) != 0 {
		t.Fatalf("heldGrantsFor: %d held, want 0 (no third-party mint here)", len(got))
	}
	a, inc := f.authWith(true, nil)
	out := connectHandler{f.p}.handleOp("authenticate", &dispatchCtx{exec: MakeExecute("rf", "system/protocol/connect", "authenticate", a), conn: f.c, included: inc})
	if out.status != 200 || out.result.Type != "system/capability/grant" {
		t.Fatalf("authenticate: %d %s", out.status, out.result.Type)
	}
	if _, ok := out.result.Field("held"); ok {
		t.Error("authenticate: `held` written though nothing is held (empty is absent)")
	}
	if _, ok := out.result.Bytes("token"); !ok || len(out.included) != 3 {
		t.Errorf("authenticate: token missing or included %d, want 3", len(out.included))
	}
	ren := connectHandler{f.p}.handleOp("renew", &dispatchCtx{exec: MakeExecute("rf", "system/protocol/connect", "renew", EmptyParams()), conn: f.c})
	if ren.status != 200 || ren.result.Type != "system/capability/grant" {
		t.Fatalf("renew: %d %s", ren.status, ren.result.Type)
	}
	if _, ok := ren.result.Field("held"); ok {
		t.Error("renew: `held` written though nothing is held (empty is absent)")
	}
	if MaxHeldGrants != 64 {
		t.Errorf("MaxHeldGrants = %d, want the declared 64", MaxHeldGrants)
	}
	for _, td := range coreTypeDefs() {
		if td.name != "system/capability/grant" {
			continue
		}
		e := td.entity()
		if got := hexOf(e.Hash[1:]); got != "83ebcd4122542ae9f17fe448b4c2f0134a958b5b05142cac1d3c0e2e077eae78" {
			t.Errorf("system/capability/grant type hash %s, want the oracle's 83ebcd41…ae78", got)
		}
		return
	}
	t.Error("system/capability/grant: not in the type floor")
}
