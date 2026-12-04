package peer

// fold_0839_test.go — core 0.8.3.39 (-37-A, spec-data v0.8.3.39): at a sender presenting a
// target-minted credential, the chain checks the credential's bytes fix are kept and every
// check that reads the sender's clock is the target's, the `now + S` bound on `child_ttl`
// included (§1.4, §5.7). Plus GUIDE-CONFORMANCE §7a.1's `reentry_ancestors`, the carrier
// that puts a two-link chain on the wire.
//
// The dating is derived from the .39 text, not from any check set's row: a delegated link
// whose created_at C is later than now + S, with E − C under the parent's max_delegation_ttl
// and E − (now + S) over it. A sender that reads its clock in EITHER half of §5.7 refuses it
// (created_at > now + S; child_ttl from min(C, now + S)); a sender built to .39 relaxes it.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

const f39Cap = 10 * 60 * 1000 // the root's max_delegation_ttl, 10 min

type f39Chain struct {
	local, remote *Peer
	x             Identity // the delegate between the target's root and the local leaf
	root, leaf    Entity
	inc           Included
	carried       []Entity // what dispatch-outbound's params carry beside the leaf
}

// f39Build mints, at remote, a root to x with max_delegation_ttl = f39Cap expiring at
// rootExp, and x's delegation of it to local dated (c, e).
func f39Build(t *testing.T, rootExp, c, e uint64) f39Chain {
	t.Helper()
	local, remote := twoPeers(t)
	x, err := MakeIdentity(fixedSeed(0x39))
	if err != nil {
		t.Fatal(err)
	}
	// An ABSOLUTE resource pattern: §5.5a canonicalizes each link in its granter's frame,
	// so a bare `*` at x is not within the target's `*` and the control would fail closed.
	grants := grantsCbor(grantSpec{handlers: []string{"system/validate/echo"}, operations: []string{"echo"}, resources: []string{"/" + remote.localPeer + "/*"}})
	now := nowMillis()
	root := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(remote.identity.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(x.IdentityHash())),
		cbor.Entry("grants", grants),
		cbor.Entry("created_at", cbor.Uint(now)),
		cbor.Entry("expires_at", cbor.Uint(rootExp)),
		cbor.Entry("delegation_caveats", cbor.NewMap(cbor.Entry("max_delegation_ttl", cbor.Uint(f39Cap)))),
		cbor.Entry("nonce", cbor.Bytes(mintNonce())),
	))
	leaf := mustEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(x.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(local.identity.IdentityHash())),
		cbor.Entry("grants", grants),
		cbor.Entry("created_at", cbor.Uint(c)),
		cbor.Entry("expires_at", cbor.Uint(e)),
		cbor.Entry("parent", cbor.Bytes(root.Hash)),
		cbor.Entry("nonce", cbor.Bytes(mintNonce())),
	))
	ch := f39Chain{local: local, remote: remote, x: x, root: root, leaf: leaf, inc: make(Included)}
	ch.carried = []Entity{root, remote.identity.PeerEntity(), x.PeerEntity(), remote.identity.SignEntity(root), x.SignEntity(leaf)}
	for _, en := range append([]Entity{leaf}, ch.carried...) {
		ch.inc.Add(en)
	}
	return ch
}

// The four rows of -37-A's §4 at the sender, each beside the control it differs from only
// in the delegated link's dates.
// PLANT: drop asSender (child_ttl from min(created_at, now + S) at the sender) → A-b refused.
// PLANT: skip the parent-expiry comparison at the sender → A-c relaxed.
// PLANT: skip max_delegation_ttl at the sender → A-d relaxed.
func TestFold39SenderKeepsTheBytesAndDropsTheClock(t *testing.T) {
	now := nowMillis()
	const min, hour = 60 * 1000, 60 * 60 * 1000
	rootExp := now + 3*hour
	// Each refusing row breaks exactly one byte-fixed check: A-c's link is under the cap
	// (6 min) and outlives a root that expires in 5; A-d's link is inside its root's life
	// and over the cap. Found by the ocaml port: with A-c at rootExp + 1 h it was also over
	// the cap, so the parent-expiry plant stayed green here.
	cases := []struct {
		name          string
		rootExp, c, e uint64
		relaxes       bool
	}{
		{"control: an ordinary link", rootExp, now, now + 5*min, true},
		{"A-b: forward-dated an hour, E − C 5 min under a 10 min cap", rootExp, now + hour, now + hour + 5*min, true},
		{"A-c control: a 4 min link under a root that expires in 5", now + 5*min, now, now + 4*min, true},
		{"A-c: a 6 min link outliving a root that expires in 5", now + 5*min, now, now + 6*min, false},
		{"A-d: E − C is 60 min over a 10 min cap", rootExp, now, now + 70*min, false},
	}
	for _, tc := range cases {
		ch := f39Build(t, tc.rootExp, tc.c, tc.e)
		_, got := targetMintedPeersRelaxation(ch.local.localPeer, ch.remote.localPeer, ch.local.store, ch.leaf, ch.inc)
		if got != tc.relaxes {
			t.Errorf("%s: relaxes=%v, want %v", tc.name, got, tc.relaxes)
		}
	}
}

// The target keeps every clock check: the same forward-dated link, verified where its root
// was minted, is not allowed — §5.7's now + S bound and created_at > now + S both still bind.
// PLANT: key asSender to anything but a foreign root → the target admits A-b's link.
func TestFold39TheTargetStillReadsItsClock(t *testing.T) {
	now := nowMillis()
	const min, hour = 60 * 1000, 60 * 60 * 1000
	ch := f39Build(t, now+3*hour, now+hour, now+hour+5*min)
	if v := verifyCapabilityChainRootedAt(ch.remote.localPeer, ch.remote.localPeer, ch.remote.store, ch.leaf, ch.inc); v == VerdictAllow {
		t.Fatalf("the target allowed a link dated an hour ahead (verdict %v)", v)
	}
	// And the caveat itself, at the target, measures from min(C, now + S).
	if checkDelegationCaveats(ch.root, ch.leaf, 0, now, false) {
		t.Fatal("at the target, E − (now + S) is over the cap and must refuse")
	}
	if !checkDelegationCaveats(ch.root, ch.leaf, 0, now, true) {
		t.Fatal("at the sender, E − C is under the cap and must pass")
	}
}

// f39Call drives dispatch-outbound with the given extra params and returns the outcome and
// the envelope that left, if any.
func f39Call(t *testing.T, ch f39Chain, extra ...cbor.Pair) (outcome, *Envelope) {
	t.Helper()
	p := ch.local
	pattern := "/" + p.localPeer + "/system/validate/dispatch-outbound"
	own, ok := p.store.GetAt(grantPathFor(p.localPeer, "system/validate/dispatch-outbound"))
	if !ok {
		t.Fatal("no own grant")
	}
	pairs := append([]cbor.Pair{
		cbor.Entry("target", cbor.Text("system/validate/echo")),
		cbor.Entry("operation", cbor.Text("echo")),
		cbor.Entry("value", cbor.NewMap(cbor.Entry("x", cbor.Uint(1)))),
	}, extra...)
	exec := MakeExecute("f39", pattern, "dispatch", mustEntity("primitive/any", cbor.NewMap(pairs...)))
	var sent *Envelope
	c := &conn{
		remotePeerID: ch.remote.localPeer,
		outbound: func(e Envelope) (Envelope, bool) {
			sent = &e
			return NewEnvelope(MakeResponse("f39", 200, mustEntity("primitive/any", emptyMap()))), true
		},
	}
	out := dispatchOutboundHandler{p}.handleOp("dispatch",
		&dispatchCtx{exec: exec, conn: c, included: make(Included), pattern: pattern, ownGrant: own})
	return out, sent
}

func f39Arr(vs ...cbor.Value) cbor.Value { return cbor.Value{Kind: cbor.KindArray, Array: vs} }

func f39Triple(ch f39Chain) []cbor.Pair {
	return []cbor.Pair{
		cbor.Entry("reentry_capability", ch.leaf.ToCbor()),
		cbor.Entry("reentry_granters", f39Arr(ch.remote.identity.PeerEntity().ToCbor(), ch.x.PeerEntity().ToCbor())),
		cbor.Entry("reentry_cap_signatures", f39Arr(ch.carried[3].ToCbor(), ch.carried[4].ToCbor())),
	}
}

// §7a.1: reentry_ancestors belongs to the presented arm. Without the triple it is 400
// invalid_params, and so is a value that is not an array of entities. Nothing is sent.
// PLANT: ignore reentry_ancestors when the triple is absent → the ambient arm answers.
func TestFold39AncestorsAreThePresentedArms(t *testing.T) {
	now := nowMillis()
	ch := f39Build(t, now+3*60*60*1000, now, now+5*60*1000)
	for name, v := range map[string]cbor.Value{
		"without the triple": f39Arr(ch.root.ToCbor()),
		"not an array":       ch.root.ToCbor(),
	} {
		extra := []cbor.Pair{cbor.Entry("reentry_ancestors", v)}
		if name == "not an array" {
			extra = append(extra, f39Triple(ch)...)
		}
		out, sent := f39Call(t, ch, extra...)
		code, _ := out.result.Text("code")
		if out.status != 400 || code != "invalid_params" {
			t.Errorf("reentry_ancestors %s: answered %d %q, want 400 invalid_params", name, out.status, code)
		}
		if sent != nil {
			t.Errorf("reentry_ancestors %s: the request was sent", name)
		}
	}
}

// With the triple, the ancestors complete the chain at the sender (the A-b link is sent)
// and ride to the target in `included`, which is the only way it can walk the chain.
// PLANT: leave the ancestors out of the bundle → the chain does not resolve, 403.
// PLANT: leave them out of the outbound `included` → the target cannot resolve the parent.
func TestFold39AncestorsCompleteTheChainAndTravel(t *testing.T) {
	now := nowMillis()
	const min, hour = 60 * 1000, 60 * 60 * 1000
	ch := f39Build(t, now+3*hour, now+hour, now+hour+5*min)
	extra := append(f39Triple(ch), cbor.Entry("reentry_ancestors", f39Arr(ch.root.ToCbor())))
	out, sent := f39Call(t, ch, extra...)
	if out.status != 200 || sent == nil {
		code, _ := out.result.Text("code")
		t.Fatalf("A-b over dispatch-outbound: answered %d %q (sent=%v), want 200 and sent", out.status, code, sent != nil)
	}
	if _, ok := sent.Included.Get(ch.root.Hash); !ok {
		t.Fatal("the parent link did not travel in the outbound envelope's included")
	}
	// The same call without the ancestors: the leaf's parent resolves nowhere.
	if out, sent := f39Call(t, ch, f39Triple(ch)...); out.status != 403 || sent != nil {
		t.Fatalf("without reentry_ancestors the chain cannot resolve: answered %d (sent=%v), want 403", out.status, sent != nil)
	}
}
