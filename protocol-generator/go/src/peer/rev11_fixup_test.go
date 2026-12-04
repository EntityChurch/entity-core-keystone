package peer

// The fix-up after the rev-11 audited round (2026-10-11).
//
//   F1  capability:request applies the matched policy entry (landed §6.2 request steps
//       3–4): the requested grants ⊆ the entry's grants when an entry matches; the
//       entry's ttl_ms enters the MIN_DEFINED expiry; no entry → no such bound; an
//       EMPTY entry refuses every non-empty request (CAP-2's ceiling reading).
//   F2  S-9 retention gains a term: a LIVE SESSION with the key is a dependency.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// noPolicyCeiling removes the two bootstrap entries (the owner's, keyed by hex, and
// `default`) so a fixture measuring the caller-capability bound of `request` alone runs
// with no entry matched — landed §6.2 step 3 then enforces only the bound that exists.
// Added with F1 (2026-10-11): before it, `request` never read the entry, and these
// fixtures (author = the local identity, whose owner entry is peers [local]) were
// measuring the token bound without saying so.
func noPolicyCeiling(p *Peer) {
	base := "/" + p.localPeer + "/system/capability/policy/"
	p.store.Unbind(base + hexOf(p.identity.IdentityHash()))
	p.store.Unbind(base + "default")
}

// parkedPattern is a policy key naming an identity no test connects as, so a fixture's
// `configure` writes an entry that is never the ceiling of a later `request` (it used to
// write `default`, which F1 makes every unnamed caller's ceiling).
func parkedPattern() string {
	id, _ := MakeIdentity(fixedSeed(0xEF))
	return id.PeerID()
}

// fxPolicy binds a policy-entry at key with exactly `grants` (and any extra pairs).
func fxPolicy(p *Peer, key string, grants []cbor.Value, extra ...cbor.Pair) {
	pairs := []cbor.Pair{cbor.Entry("peer_pattern", cbor.Text(key)), cbor.Entry("grants", valList(grants...))}
	p.store.Bind("/"+p.localPeer+"/system/capability/policy/"+key,
		mustEntity("system/capability/policy-entry", cbor.NewMap(append(pairs, extra...)...)))
}

// fxRequest: k presents callerCap and asks system/capability:request for `grants`.
func fxRequest(p *Peer, k Identity, callerCap Entity, grants ...cbor.Value) outcome {
	params := mustEntity("system/capability/request", cbor.NewMap(cbor.Entry("grants", valList(grants...))))
	exec := MakeExecute("fx", "system/capability", "request", params, withAuthor(k.IdentityHash()))
	inc := make(Included)
	inc.Add(k.PeerEntity())
	return capabilityHandler{p}.handleOp("request",
		&dispatchCtx{exec: exec, callerCap: callerCap, hasCap: true, included: inc})
}

func TestRev11FixupRequestAppliesTheMatchedPolicyEntry(t *testing.T) {
	p, err := NewPeer(fixedSeed(0x80))
	if err != nil {
		t.Fatal(err)
	}
	k, _ := MakeIdentity(fixedSeed(0xE0))
	get := r11Grant([]string{"system/tree"}, []string{"app/*"}, []string{"get"})
	put := r11Grant([]string{"system/tree"}, []string{"app/*"}, []string{"put"})
	both := r11Grant([]string{"system/tree"}, []string{"app/*"}, []string{"get", "put"})
	callerCap := mustEntity("system/capability/token", cbor.NewMap(cbor.Entry("grants", valList(both))))

	// An exact entry narrower than the caller's token: inside it → 200; outside → 403.
	fxPolicy(p, k.PeerID(), []cbor.Value{get})
	r4Expect(t, fxRequest(p, k, callerCap, get), 200, "", "a request inside the entry")
	r4Expect(t, fxRequest(p, k, callerCap, put), 403, "scope_exceeds_authority",
		"a request the caller's token covers but its policy entry does not")
	// The same entry keyed by the hex system/peer hash matches first.
	fxPolicy(p, hexOf(k.IdentityHash()), []cbor.Value{put})
	r4Expect(t, fxRequest(p, k, callerCap, put), 200, "", "the hex-keyed entry matches first")
	r4Expect(t, fxRequest(p, k, callerCap, get), 403, "scope_exceeds_authority", "outside the hex-keyed entry")
	p.store.Unbind("/" + p.localPeer + "/system/capability/policy/" + hexOf(k.IdentityHash()))

	// The entry's ttl_ms caps the minted lifetime (MIN_DEFINED, landed §5.6).
	expiry := func(why string) (uint64, uint64, bool) {
		t.Helper()
		o := fxRequest(p, k, callerCap, get)
		tok, ok := r11Token(o)
		if o.status != 200 || !ok {
			t.Fatalf("%s: %d %q", why, o.status, ocCode(o))
		}
		cr, _ := tok.Uint("created_at")
		ex, has := tok.Uint("expires_at")
		return cr, ex, has
	}
	fxPolicy(p, k.PeerID(), []cbor.Value{both}, cbor.Entry("ttl_ms", cbor.Uint(60_000)))
	if cr, ex, ok := expiry("ttl 60 s"); !ok || ex != cr+60_000 {
		t.Errorf("entry ttl_ms 60 s: expires_at %d (present %v), want created_at+60000 = %d", ex, ok, cr+60_000)
	}
	fxPolicy(p, k.PeerID(), []cbor.Value{both}, cbor.Entry("ttl_ms", cbor.Uint(0)))
	if cr, ex, ok := expiry("ttl 0"); !ok || ex != cr {
		t.Errorf("entry ttl_ms 0: expires_at %d (present %v), want created_at %d", ex, ok, cr)
	}
	fxPolicy(p, k.PeerID(), []cbor.Value{both}, cbor.Entry("ttl_ms", cbor.Uint(^uint64(0))))
	if _, _, ok := expiry("ttl overflow"); ok {
		t.Error("an entry ttl_ms whose sum overflows: the term is dropped, no expires_at")
	}

	// An EMPTY exact entry is the ceiling of nothing: every non-empty request fails.
	fxPolicy(p, k.PeerID(), nil)
	r4Expect(t, fxRequest(p, k, callerCap, get), 403, "scope_exceeds_authority", "an empty entry matched")

	// No exact entry: `default` (the bootstrap floor) is the ceiling.
	p.store.Unbind("/" + p.localPeer + "/system/capability/policy/" + k.PeerID())
	r4Expect(t, fxRequest(p, k, callerCap, put), 403, "scope_exceeds_authority", "the default entry matched")

	// No entry at all: the caller's token is the only bound, and no expiry is forced.
	p.store.Unbind("/" + p.localPeer + "/system/capability/policy/default")
	if _, _, ok := expiry("no entry"); ok {
		t.Error("no entry matched: no expires_at")
	}
	r4Expect(t, fxRequest(p, k, callerCap, put), 200, "", "no entry: the caller's token bounds alone")
	r4Expect(t, fxRequest(p, k, callerCap,
		r11Grant([]string{"system/handler"}, []string{"*"}, []string{"*"})), 403, "scope_exceeds_authority",
		"no entry: still bounded by the caller's token")
}

func TestRev11FixupLiveSessionIsADependency(t *testing.T) {
	c := newS7(t)
	p := c.f.p
	carry := func(k Identity) {
		rv, sg := r56Revocation(k, k)
		r56Get(p, c.f.y, c.l1.Hash, r11Copy(c.inc, rv, sg, k.PeerEntity()))
	}

	// K is connected and nothing else here depends on it.
	k, _ := MakeIdentity(fixedSeed(0xE1))
	o, live := r11Handshake(t, p, k)
	r4Expect(t, o, 200, "", "antecedent: K authenticates")
	tok, _ := r11Token(o)

	// Another peer carries K's self-revocation.
	carry(k)
	if _, ok := p.store.GetAt(r56PeerRevPath(p, k)); !ok {
		t.Error("a key with a live session here: its revocation is persisted")
	}
	if !live.ended.Load() {
		t.Error("binding it ends K's live session")
	}
	exec := MakeExecute("fx", "/"+p.localPeer+"/system/tree", "get", EmptyParams(),
		withAuthor(k.IdentityHash()), withCapability(tok.Hash), withResource(ResourceTarget("app/x")))
	next := p.runChain(live, NewEnvelope(exec, k.PeerEntity(), k.SignEntity(exec), tok), exec, "/"+p.localPeer+"/system/tree")
	r4Expect(t, next, 401, "peer_revoked", "K's next request on its session")
	o, _ = r11Handshake(t, p, k)
	r4Expect(t, o, 401, "peer_revoked", "K's next authenticate")

	// A session that has closed is no longer a dependency.
	j, _ := MakeIdentity(fixedSeed(0xE2))
	o, gone := r11Handshake(t, p, j)
	r4Expect(t, o, 200, "", "antecedent: J authenticates")
	p.untrackConn(gone)
	carry(j)
	if _, ok := p.store.GetAt(r56PeerRevPath(p, j)); ok {
		t.Error("a key whose only session closed: nothing depends on it, not persisted")
	}
}
