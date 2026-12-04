package peer

// fold_0838_test.go — the five core folds 0.8.3.34–.38 (spec-data v0.8.3.38), where this
// build changed what the peer does: -K's record step moved after revocation (.34), the
// token `nonce` (.34), a failed marker is 500 (.34), -M's patterns_overlap (.36), and -P's
// revoke-on-replace (.38). -L (.35) and -I (.37) changed no code here: tree:put binds only
// the entity its params carry, and the PD-2 sender rows were built at -I DRAFT 1.

import (
	"bytes"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// ── .34 §5.2 step 4b: the record is its own step, after validity and revocation ──

func TestFold34RecordStepFollowsValidity(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xC0)
		past := nowMillis() - 10*VALIDITY_SKEW_MS
		root, sig := f.p.mintTokenAt(past-1000, f.x.IdentityHash(), grantsCbor(grantSpec{
			handlers: []string{"system/tree"}, operations: []string{"get"}, resources: []string{"app/*"},
		}), nil, &past)
		inc := kInc(root, sig, f.p.identity.PeerEntity(), f.x.PeerEntity())
		r4Expect(t, f.get(root.Hash, inc), 403, "capability_expired", "an expired root, unrecorded: validity first")
	})
}

func TestFold34RecordStepFollowsScope(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xC2)
		root, sig := f.p.mintToken(f.x.IdentityHash(), grantsCbor(grantSpec{
			handlers: []string{"system/tree"}, operations: []string{"get"}, resources: []string{"other/*"},
		}), nil, nil)
		inc := kInc(root, sig, f.p.identity.PeerEntity(), f.x.PeerEntity())
		f.p.store.Bind(revocationMarkerPath(f.p.localPeer, root.Hash), mustEntity("system/capability/revocation",
			cbor.NewMap(cbor.Entry("token", cbor.Bytes(root.Hash)), cbor.Entry("revoked_at", cbor.Uint(nowMillis())))))
		r4Expect(t, f.get(root.Hash, inc), 403, "capability_denied", "out of scope, revoked, unrecorded: scope first")
		recordAt(f.p, root)
		r4Expect(t, f.get(root.Hash, inc), 403, "capability_denied", "out of scope, revoked, recorded: scope first")
	})
}

func TestFold34RecordStepAnswersDeniedLast(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xC4)
		f.p.store.Unbind(f.recordPath(f.tok.Hash))
		r4Expect(t, f.get(f.tok.Hash, f.inc), 403, "capability_denied", "in scope, valid, unrevoked, unrecorded")
	})
}

// ── .34 §3.6 / §5.1: every runtime mint carries a fresh 16-byte nonce ──────────────

func TestFold34EveryMintCarriesAFreshNonce(t *testing.T) {
	p, err := NewPeer(fixedSeed(0xC6))
	if err != nil {
		t.Fatal(err)
	}
	g := grantsCbor(grantSpec{handlers: []string{"system/tree"}, operations: []string{"get"}, resources: []string{"app/*"}})
	a, _ := p.mintTokenAt(1000, p.identity.IdentityHash(), g, nil, nil)
	b, _ := p.mintTokenAt(1000, p.identity.IdentityHash(), g, nil, nil)
	na, okA := a.Bytes("nonce")
	nb, okB := b.Bytes("nonce")
	if !okA || !okB || len(na) != 16 || len(nb) != 16 {
		t.Fatalf("a runtime mint carries no 16-byte nonce: %x %x", na, nb)
	}
	if bytes.Equal(na, nb) || bytesEqual(a.Hash, b.Hash) {
		t.Error("two mints of the same grant at the same millisecond are the same root")
	}
}

// ── .34 §5.1: a marker that did not land is 500, and the token is not revoked ─────

func TestFold34FailedMarkerIsStorageError(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xC8)
		f.p.store.SetFault(func(op, path string) error {
			if indexOf(path, "/system/capability/revocations/") >= 0 {
				return ErrStorage
			}
			return nil
		})
		r4Expect(t, r4Dispatch(f.p, f.x, f.tok.Hash, f.tok.Hash, f.inc), 500, "storage_error", "the marker write fails")
		f.p.store.SetFault(nil)
		f.served(f.get(f.tok.Hash, f.inc), "the token a failed revoke named is not revoked")
	})
}

// ── .38 §4.2 (-P): a fresh handshake mint revokes the token it replaces ────────────

func TestFold38FreshHandshakeRevokesTheTokenItReplaces(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xCA)
		old := f.tok
		_, o := establishIn(t, f.p, f.x)
		fresh := o.included[0]
		if bytesEqual(fresh.Hash, old.Hash) {
			t.Fatal("the second handshake returned the first token")
		}
		if !revocationMarkerExists(f.p.localPeer, f.p.store, old.Hash) {
			t.Error("the replaced token carries no marker")
		}
		r4Expect(t, f.get(old.Hash, f.inc), 403, "capability_revoked", "the replaced handshake token")
		f.served(f.get(fresh.Hash, kInc(o.included...)), "the fresh handshake token")

		// Another remote's token is not this remote's to replace.
		y, _ := MakeIdentity(fixedSeed(0xCB + 0x10))
		_, oy := establishIn(t, f.p, y)
		if revocationMarkerExists(f.p.localPeer, f.p.store, fresh.Hash) {
			t.Error("a handshake with a different remote revoked X's token")
		}
		_ = oy
	})
}

func TestFold38FailedReplacementMarkerFailsTheMint(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xCC)
		f.p.store.SetFault(func(op, path string) error {
			if indexOf(path, "/system/capability/revocations/") >= 0 {
				return ErrStorage
			}
			return nil
		})
		xid, _ := peerIDOf(f.x.PeerEntity())
		if _, _, err := f.p.mintHandshakeToken(f.x.PeerEntity(), xid); err == nil {
			t.Error("the replaced token's marker failed and the mint still delivered a token")
		}
	})
}

// ── .36 §5.2 (-M): patterns_overlap ────────────────────────────────────────────────

func TestFold36PatternsOverlap(t *testing.T) {
	const P = "/12D3KooWPeerAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"/*/secret", P + "/secret", true},     // the -M hole: a peer wildcard against its peer
		{"/*/secret/*", P + "/secret/*", true}, //
		{P + "/secret", "/*/secret", true},     // either side
		{P + "/secret/*", "/*/secret", false},  // no path is both the leaf and under it
		{"/*/a/*", P + "/b/*", false},          // after the peer, disjoint
		{P + "/a", P + "/a/*", false},          // concrete: `/*` gives no bare-prefix self-match
		{P + "/a/x", P + "/a/*", true},         // concrete, matched
		{"/*", P + "/x", true},                 // every path of every peer
		{"/*", "/*/x/*", true},                 // after_peer("/*") is "*"
		{P + "/sec/*", P + "/secret/*", true},  // character-prefix siblings: the permitted direction
		{"*", P + "/anything/*", true},         // bare `*`
	} {
		if got := patternsOverlap(c.a, c.b); got != c.want {
			t.Errorf("patternsOverlap(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}
