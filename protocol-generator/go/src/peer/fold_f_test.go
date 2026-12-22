package peer

// fold_f_test.go — core PROPOSAL-POST-0.8.4-F DRAFT 1 (2026-12-07), the rows a generated
// peer owes:
//
//	F1 (§4.2 [MUST]) a mint revokes nothing: a token minted for an identity, at
//	   authenticate or renew, at either end, leaves every earlier token of that identity
//	   as it was; the granter neither revokes one nor drops its record because it minted
//	   another. → TestF1AFreshHandshakeRevokesNothing, TestF1AMintWritesNoMarkerAndKeepsEveryRecord
//	   (the inversions of fold .38's and .41's tests, whose rule -F withdraws).
//	F3 (§6.2 *Withdrawal*) an implementation MUST be able to name every unexpired,
//	   unrevoked root whose grantee is the identity and whose record it holds, and SHOULD
//	   expose them. → TestF3IssuedRootsForNamesEveryRoot, TestF3IssuedRootsForFailsClosed
//	F2, F4, F5: corrections, nothing at a peer.
//
// Amendment 1 (2026-12-07, -F §10):
//
//	F6 (§10.1; §6.8 item 5 now points at §5.1) a stored entry carrying `minted_under`
//	   does not read its root's issuance record, at EVERY reader: dispatch's handler-grant
//	   validation and policy resolution (authenticate, renew, request) both run the one
//	   predicate, storedAuthorityVerdict. → TestF6BothMintedUnderReadersAgreeOnADroppedRootRecord
//	F3 widened (§10.2) the naming also reads the persisted chains stored `minted_under`
//	   entries rest on, and still fails closed. → TestF3WidenedNamesTheRootAStoredEntryRestsOn,
//	   TestF3WidenedFailsClosedOnStoredEntries
//	F-7 (§10.3) a dropped record ends nothing built under its token; T1 presented is
//	   403 capability_denied; control: revoke ends both. → TestF7DroppedRecordEndsNothingBuiltUnderIt
//	F-8 (§10.3) a withdrawal through IssuedRootsFor reaches what a dropped record leaves.
//	   → TestF8WithdrawalReachesWhatADroppedRecordLeaves
//
// Plant: put the marker back in mintHandshakeToken → both TestF1 tests go red; drop the
// grantee test in IssuedRootsFor → TestF3IssuedRootsForNamesEveryRoot goes red.
// Amendment 1's plants (run 2026-12-07 on 9218616c, each restored green):
//   - re-read the root's record in storedAuthorityVerdict → RED: TestF3WidenedNamesTheRoot…,
//     TestF3WidenedFailsClosed… (its antecedent), TestF6…, TestF7…, TestF8…,
//     TestPost41F9RootRecordReread (6).
//   - remove IssuedRootsFor's stored-entry branch (b) → RED: TestF3WidenedNamesTheRoot…,
//     TestF3WidenedFailsClosed…, TestF8… (3). F-7 stays green by design: it needs no naming.
//
// Amendment 2 (2026-12-07, -F §11):
//
//	F9 (§11.3) the naming reads no reader's verdict: a stored entry its readers refuse (an
//	   interior link revoked) is still walked to its root, and only the root is filtered;
//	   an entry whose chain does not resolve fails the naming closed (error), even though
//	   its readers refuse it. → TestF10NamingCountsAnEntryItsReadersRefuse (F-10, in
//	   process), and TestF3WidenedFailsClosedOnStoredEntries' tail, INVERTED (skip → error).
//	F7 (§11.1) a withdrawal of a delegate ends what this peer issued to it, not what its
//	   delegator delegated. Nothing moves at the peer; the row pins it.
//	   → TestF9WithdrawalOfADelegateLeavesWhatItsDelegatorDelegated (F-9, in process).
//	F8 (§11.2) every link's validity and revocation at both minted_under readers: already
//	   storedAuthorityVerdict's (validityVerdict and isRevoked at every link of the walk),
//	   the one predicate validateOwnGrantCode and policyEntryLive share. Nothing changed.
//
// Amendment 2's plant (run 2026-12-07 on the working tree over 95c2d8ab, restored green):
//   - put back IssuedRootsFor's `if p.storedAuthorityVerdict(se.e) != VerdictAllow
//     { continue }` → RED: TestF10…, TestF3WidenedFailsClosedOnStoredEntries (2).
//     F-9 has no plant: F7 changes no code, and its controls (revoke of L, withdrawal of S
//     → 403 permission_denied) prove the input reaches the handler-grant check.

// Amendment 3 (2026-12-07, -F §12; K-07f-1) — rows in k07f_test.go (F-11, F-12, K3, K6).
// Rewritten here, not added: TestF3IssuedRootsForNamesEveryRoot (an expired root is now
// NAMED: F10 removes "unexpired") and TestF3WidenedNamesTheRootAStoredEntryRestsOn's expiry
// tail (named past expires_at + S); TestF3WidenedFailsClosedOnStoredEntries' grantee-less
// root is a token (-H H1 refuses a revocation entity on the stored walk); ownAct is the
// peer-level road, peerAct() (F13). Plant: restore the root expiry filter → RED: those two
// and TestF11NamingCountsAnExpiredRoot.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// F1: a second handshake by the same remote leaves the first token live and recorded.
func TestF1AFreshHandshakeRevokesNothing(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xCA)
		old := f.tok
		_, o := establishIn(t, f.p, f.x)
		fresh := o.included[0]
		if bytesEqual(fresh.Hash, old.Hash) {
			t.Fatal("the second handshake returned the first token: the mint was not fresh")
		}
		if revocationMarkerExists(f.p.localPeer, f.p.store, old.Hash) {
			t.Error("F1: a fresh handshake mint wrote a marker on the earlier token")
		}
		if !holdsIssuanceRecord(f.p.localPeer, f.p.store, old.Hash) {
			t.Error("F1: a fresh handshake mint dropped the earlier token's record")
		}
		f.served(f.get(old.Hash, f.inc), "the earlier handshake token, after a fresh mint")
		f.served(f.get(fresh.Hash, kInc(o.included...)), "the fresh handshake token")
	})
}

// F1: the mint writes nothing under revocations/ — with every marker write failing, the
// mint still lands, and every earlier record stays. (Under -P/B1 the same fault failed the
// mint and unbound the fresh record: TestFold38FailedReplacementMarkerFailsTheMint and
// TestFold41FailedReplacementMarkerUnbindsTheFreshRecord, until 2026-12-07.)
func TestF1AMintWritesNoMarkerAndKeepsEveryRecord(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xD4)
		before := issuedRecords(f.p)
		f.p.store.SetFault(func(op, path string) error {
			if indexOf(path, "/system/capability/revocations/") >= 0 {
				return ErrStorage
			}
			return nil
		})
		xid, _ := peerIDOf(f.x.PeerEntity())
		for i := 0; i < 2; i++ {
			if _, _, err := f.p.mintHandshakeToken(f.x.PeerEntity(), xid); err != nil {
				t.Fatalf("F1: mint %d failed with marker writes faulted (%v): the mint wrote a marker", i, err)
			}
		}
		f.p.store.SetFault(nil)
		after := issuedRecords(f.p)
		if len(after) != len(before)+2 {
			t.Errorf("F1: %d records after two mints, want %d (before %v, after %v)", len(after), len(before)+2, before, after)
		}
		have := map[string]bool{}
		for _, h := range after {
			have[h] = true
		}
		for _, h := range before {
			if !have[h] {
				t.Errorf("F1: record %s was dropped by a mint", h)
			}
		}
		f.served(f.get(f.tok.Hash, f.inc), "the first token, after two fresh mints")
	})
}

// recordedRoot mints and records a root for grantee, as `request` does (§6.2 step 4).
func recordedRoot(t *testing.T, p *Peer, grantee []byte, expiresAt *uint64) Entity {
	t.Helper()
	root, _ := p.mintToken(grantee, grantsCbor(grantSpec{
		handlers: []string{"system/tree"}, operations: []string{"get"}, resources: []string{"app/*"},
	}), nil, expiresAt)
	if err := p.recordIssued(root); err != nil {
		t.Fatal(err)
	}
	return root
}

func rootSet(roots []Entity) map[string]bool {
	m := map[string]bool{}
	for _, r := range roots {
		m[hexOf(r.Hash)] = true
	}
	return m
}

// F3: every root for the identity — both handshakes' and request's, and (-F Am. 3 F10) an
// expired one still held — and nothing else: not another identity's, not a revoked one.
// REWRITTEN 2026-12-07 (K-07f-1 K2): this row pinned "not an expired one" (F3's
// "unexpired" filter, which F10 removes); the expired root is now named.
func TestF3IssuedRootsForNamesEveryRoot(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xD6)
		t1 := f.tok
		_, o := establishIn(t, f.p, f.x)
		t2 := o.included[0]
		t3 := recordedRoot(t, f.p, f.x.IdentityHash(), nil)
		past := nowMillis() - 10*VALIDITY_SKEW_MS
		expired := recordedRoot(t, f.p, f.x.IdentityHash(), &past)
		revoked := recordedRoot(t, f.p, f.x.IdentityHash(), nil)
		f.p.store.Bind(revocationMarkerPath(f.p.localPeer, revoked.Hash), mustEntity("system/capability/revocation",
			cbor.NewMap(cbor.Entry("token", cbor.Bytes(revoked.Hash)), cbor.Entry("revoked_at", cbor.Uint(nowMillis())))))
		y, _ := MakeIdentity(fixedSeed(0xE6))
		other := recordedRoot(t, f.p, y.IdentityHash(), nil)

		roots, err := rootsComplete(f.p.IssuedRootsFor(f.x.IdentityHash()))
		if err != nil {
			t.Fatal(err)
		}
		got := rootSet(roots)
		for name, e := range map[string]Entity{"T1 (authenticate)": t1, "T2 (a second authenticate)": t2, "T3 (request)": t3,
			"an expired root, still held (F10)": expired} {
			if !got[hexOf(e.Hash)] {
				t.Errorf("F3: %s is not named", name)
			}
		}
		for name, e := range map[string]Entity{"a revoked root": revoked, "another identity's root": other} {
			if got[hexOf(e.Hash)] {
				t.Errorf("F3: %s is named", name)
			}
		}
		if len(roots) != 4 {
			t.Errorf("F3: %d roots named, want 4", len(roots))
		}
	})
}

// F3 fails closed: a record it cannot judge is never a skip.
// REWRITTEN 2026-12-07 (-F Am. 5 F14, §14.1): "fails closed" was an error and NO roots; it
// is now a naming that names every root it can judge and reports itself incomplete,
// listing the record it could not judge. Both shapes keep their input.
func TestF3IssuedRootsForFailsClosed(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xD8)
		// A record whose path names one root and whose binding is another.
		a := recordedRoot(t, f.p, f.x.IdentityHash(), nil)
		b := recordedRoot(t, f.p, f.x.IdentityHash(), nil)
		f.p.store.Bind(issuedPath(f.p.localPeer, a.Hash), b)
		nm := f.p.IssuedRootsFor(f.x.IdentityHash())
		if nm.Complete() || !unjudgedHas(nm, issuedPath(f.p.localPeer, a.Hash)) {
			t.Errorf("F3/F14: a record binding another root was not reported unjudged (%v)", nm.Unjudged)
		}
		if !rootSet(nm.Roots)[hexOf(b.Hash)] || !rootSet(nm.Roots)[hexOf(f.tok.Hash)] {
			t.Error("F14: the roots it can judge were not named beside the unjudged record")
		}
		f.p.store.Bind(issuedPath(f.p.localPeer, a.Hash), a)
		// A record that names no grantee.
		odd := mustEntity("system/capability/revocation", cbor.NewMap(cbor.Entry("token", cbor.Bytes(a.Hash))))
		f.p.store.Bind(issuedPath(f.p.localPeer, odd.Hash), odd)
		nm = f.p.IssuedRootsFor(f.x.IdentityHash())
		if nm.Complete() || !unjudgedHas(nm, issuedPath(f.p.localPeer, odd.Hash)) {
			t.Errorf("F3/F14: a record naming no grantee was not reported unjudged (%v)", nm.Unjudged)
		}
		if got := rootSet(nm.Roots); !got[hexOf(a.Hash)] || !got[hexOf(b.Hash)] {
			t.Error("F14: the roots it can judge were not named beside the grantee-less record")
		}
	})
}

// ── Amendment 1: F6, F3 widened, F-7, F-8 ────────────────────────────────────────────

// f7Fix: kFix (X = the remote R, holding T1 = f.tok, recorded by its authenticate) plus
// what R builds under T1 — a handler app/h it registers, and a policy entry for Q it
// configures, granting Q app/h:run. Run inside withoutFixtureRecords.
type f7Fix struct {
	kFix
	q   Identity
	run cbor.Value
}

func newF7(t *testing.T, seed byte) f7Fix {
	t.Helper()
	f := newKFix(t, seed)
	q, _ := MakeIdentity(fixedSeed(seed + 2))
	run := r11Grant([]string{"app/h"}, []string{"/" + f.p.localPeer + "/app/*"}, []string{"run"})
	r4Expect(t, r14Register(f.p, f.x, f.tok.Hash, "h", &run, f.inc), 200, "", "R registers app/h under T1")
	r4Expect(t, r14Configure(f.p, f.x, f.tok.Hash, q.PeerID(), f.inc, []cbor.Value{run}), 200, "", "R configures Q's entry under T1")
	return f7Fix{kFix: f, q: q, run: run}
}

func (f f7Fix) policyPath(key string) string {
	return "/" + f.p.localPeer + "/system/capability/policy/" + key
}

// drop is the peer operator's §5.1 drop of T1's issuance record — housekeeping, not
// revocation.
func (f f7Fix) drop() {
	f.p.store.Unbind(f.recordPath(f.tok.Hash))
	if holdsIssuanceRecord(f.p.localPeer, f.p.store, f.tok.Hash) {
		f.t.Fatal("antecedent: T1's record is still held after the drop")
	}
}

// ownAct runs a capability operation as the peer's own act: the in-process seat of the
// peer operator. Since -F Am. 3 F13 (K-07f-1 K6) that is the peer-level road, peerAct()
// (§6.8 *Peer-level writes*). BEFORE: a handler call with no caller capability, which
// revoke and configure read as the peer's own act — now 403 capability_denied.
func (f f7Fix) ownAct(op string, params Entity) outcome {
	return f.p.peerAct(op, params)
}

func (f f7Fix) revoke(h []byte) {
	f.t.Helper()
	r4Expect(f.t, f.ownAct("revoke", mustEntity("system/capability/revoke-request",
		cbor.NewMap(cbor.Entry("token", cbor.Bytes(h))))), 200, "", "the peer operator revokes "+hexOf(h)[:12])
}

// qAuth: Q authenticates; answers its token and the included set to present it with.
func (f f7Fix) qAuth() (Entity, Included) {
	_, o := establishIn(f.t, f.p, f.q)
	tok, ok := r11Token(o)
	if !ok {
		f.t.Fatal("Q's authenticate returned no token")
	}
	return tok, kInc(o.included...)
}

func (f f7Fix) expectEntryGrants(tok Entity, why string) {
	f.t.Helper()
	if !r14HasGrant(f.t, tok, f.run) {
		f.t.Errorf("%s: Q's token lacks the entry's grant", why)
	}
}

func (f f7Fix) expectFloorOnly(tok Entity, why string) {
	f.t.Helper()
	g, _ := tok.Field("grants")
	if r14HasGrant(f.t, tok, f.run) || len(asList(g)) != len(discoveryFloor()) {
		f.t.Errorf("%s: Q's token carries %d grants (the entry's: %v), want the floor only (%d)",
			why, len(asList(g)), r14HasGrant(f.t, tok, f.run), len(discoveryFloor()))
	}
}

func (f f7Fix) named(roots []Entity, err error) bool {
	f.t.Helper()
	if err != nil {
		f.t.Fatalf("IssuedRootsFor: %v", err)
	}
	return rootSet(roots)[hexOf(f.tok.Hash)]
}

// F3 widened: with T1's record dropped, the naming still names T1 — through the handler
// grant alone, through the policy entry alone, and not once neither rests on it.
func TestF3WidenedNamesTheRootAStoredEntryRestsOn(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newF7(t, 0xDA)
		if !f.named(rootsComplete(f.p.IssuedRootsFor(f.x.IdentityHash()))) {
			t.Fatal("antecedent: T1, recorded, is not named")
		}
		f.drop()
		if !f.named(rootsComplete(f.p.IssuedRootsFor(f.x.IdentityHash()))) {
			t.Error("F3 widened: T1's record dropped, the root two stored entries rest on is not named")
		}
		grant := r14GrantAt(t, f.p, "app/h")
		entry, _ := f.p.store.GetAt(f.policyPath(f.q.PeerID()))
		f.p.store.Unbind(f.policyPath(f.q.PeerID()))
		if !f.named(rootsComplete(f.p.IssuedRootsFor(f.x.IdentityHash()))) {
			t.Error("F3 widened: T1 not named through the handler grant alone")
		}
		f.p.store.Bind(f.policyPath(f.q.PeerID()), entry)
		f.p.store.Unbind(grantPathFor(f.p.localPeer, "app/h"))
		if !f.named(rootsComplete(f.p.IssuedRootsFor(f.x.IdentityHash()))) {
			t.Error("F3 widened: T1 not named through the policy entry alone")
		}
		f.p.store.Unbind(f.policyPath(f.q.PeerID()))
		if f.named(rootsComplete(f.p.IssuedRootsFor(f.x.IdentityHash()))) {
			t.Error("F3 widened: T1 named with no record and no stored entry resting on it")
		}
		// Grantee and revocation still bind the stored branch: another identity's naming
		// does not name T1, and a revoked T1 is not named. Expiry does not (F10, below).
		f.p.store.Bind(grantPathFor(f.p.localPeer, "app/h"), grant)
		if f.named(rootsComplete(f.p.IssuedRootsFor(f.q.IdentityHash()))) {
			t.Error("F3 widened: T1 (grantee R) named for Q")
		}
		// Expiry (T1 has no expires_at on this open-grants peer): an expiring root R holds
		// only through a stored entry is named before expires_at + S AND at and past it —
		// the naming reads no clock (-F Am. 3 F10). REWRITTEN 2026-12-07 (K-07f-1 K2):
		// this pinned "not named at expires_at + S", the filter F10 removes.
		exp := nowMillis() + 3_600_000
		er := recordedRoot(t, f.p, f.x.IdentityHash(), &exp)
		f.p.store.Unbind(f.recordPath(er.Hash))
		y, _ := MakeIdentity(fixedSeed(0xEE))
		f.p.store.Bind(f.policyPath(y.PeerID()), mustEntity("system/capability/policy-entry", cbor.NewMap(
			cbor.Entry("peer_pattern", cbor.Text(y.PeerID())), cbor.Entry("grants", valList()),
			cbor.Entry("expires_at", cbor.Uint(exp)), cbor.Entry("minted_under", cbor.Bytes(er.Hash)))))
		if roots, err := rootsComplete(f.p.IssuedRootsFor(f.x.IdentityHash())); err != nil || !rootSet(roots)[hexOf(er.Hash)] {
			t.Errorf("F3 widened: an expiring stored-branch root not named before expires_at + S (err %v)", err)
		}
		func() {
			prev := nowMillis
			nowMillis = func() uint64 { return exp + VALIDITY_SKEW_MS + 1 }
			defer func() { nowMillis = prev }()
			if roots, err := rootsComplete(f.p.IssuedRootsFor(f.x.IdentityHash())); err != nil || !rootSet(roots)[hexOf(er.Hash)] {
				t.Errorf("F3 widened (F10): a stored-branch root not named past expires_at + S (err %v)", err)
			}
		}()
		f.revoke(f.tok.Hash)
		if f.named(rootsComplete(f.p.IssuedRootsFor(f.x.IdentityHash()))) {
			t.Error("F3 widened: T1 named after its revoke")
		}
	})
}

// F3 widened fails closed on the stored branch: a listed entry it cannot read, a root that
// names no grantee, and (-F Am. 2 F9) an entry whose chain does not resolve — even though
// every reader already refuses it for exactly that reason — are never skipped.
// REWRITTEN 2026-12-07 (-F Am. 5 F14): each was an error and no roots; each is now an
// unjudged path in an incomplete naming that still names the root it can judge (f.tok,
// recorded).
func TestF3WidenedFailsClosedOnStoredEntries(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newKFix(t, 0xDC)
		y, _ := MakeIdentity(fixedSeed(0xDE))
		incomplete := func(path, why string) {
			t.Helper()
			nm := f.p.IssuedRootsFor(f.x.IdentityHash())
			if nm.Complete() || !unjudgedHas(nm, path) {
				t.Errorf("F3 widened/F14: %s was not reported unjudged (%v)", why, nm.Unjudged)
			}
			if !rootSet(nm.Roots)[hexOf(f.tok.Hash)] {
				t.Errorf("F14: %s: the recorded root it can judge was not named", why)
			}
		}
		// The grantee-less root is a system/capability/token (K-07f-1 K1): it was a
		// system/capability/revocation until 2026-12-07, which -H H1 now refuses at the
		// stored-authority walk, so the antecedent (the reader admits it) no longer held.
		odd := mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(f.p.identity.IdentityHash())), cbor.Entry("grants", valList())))
		f.p.store.PutEntity(odd)
		for _, c := range []struct {
			what, path string
			e          Entity
		}{
			{"a handler grant", grantPathFor(f.p.localPeer, "app/odd/deep"), mustEntity("system/capability/token", cbor.NewMap(
				cbor.Entry("granter", cbor.Bytes(f.p.identity.IdentityHash())), cbor.Entry("grants", valList()),
				cbor.Entry("minted_under", cbor.Bytes(odd.Hash))))},
			{"a policy entry", "/" + f.p.localPeer + "/system/capability/policy/" + y.PeerID(), mustEntity("system/capability/policy-entry", cbor.NewMap(
				cbor.Entry("peer_pattern", cbor.Text(y.PeerID())), cbor.Entry("grants", valList()),
				cbor.Entry("minted_under", cbor.Bytes(odd.Hash))))},
		} {
			if f.p.storedAuthorityVerdict(c.e) != VerdictAllow {
				t.Fatalf("antecedent: %s minted under a grantee-less root is admitted by the reader", c.what)
			}
			f.p.store.Bind(c.path, c.e)
			incomplete(c.path, c.what+" resting on a root that names no grantee")
			f.p.store.Unbind(c.path)
		}
		// Listed, unreadable: the tree names a hash the content store does not hold.
		path := grantPathFor(f.p.localPeer, "app/gone")
		f.p.store.mu.Lock()
		f.p.store.tree[path] = hexOf(odd.Hash) + "00"
		f.p.store.mu.Unlock()
		incomplete(path, "a listed handler grant that cannot be read")
		f.p.store.Unbind(path)
		// An entry the reader already refuses (its minted_under resolves to nothing): an ERROR
		// since -F Am. 2 F9 — the naming reads no reader's verdict, and a chain it cannot walk
		// is one it cannot judge. BEFORE (Am. 1 build, until 2026-12-07): asserted SKIPPED
		// (err == nil), because IssuedRootsFor skipped every entry storedAuthorityVerdict
		// refused before walking it.
		dead := mustEntity("system/capability/token", cbor.NewMap(
			cbor.Entry("granter", cbor.Bytes(f.p.identity.IdentityHash())), cbor.Entry("grants", valList()),
			cbor.Entry("minted_under", cbor.Bytes(append([]byte{0}, make([]byte, 32)...)))))
		f.p.store.Bind(grantPathFor(f.p.localPeer, "app/dead"), dead)
		if f.p.storedAuthorityVerdict(dead) == VerdictAllow {
			t.Fatal("antecedent: an unresolvable minted_under is admitted")
		}
		incomplete(grantPathFor(f.p.localPeer, "app/dead"), "F9: an entry whose chain does not resolve (the naming must not read the reader's verdict)")
	})
}

// F6: dispatch's handler-grant validation and policy resolution read a stored
// `minted_under` entry by one predicate, and agree on a dropped root record — both live —
// and on a revoked root — both dead.
func TestF6BothMintedUnderReadersAgreeOnADroppedRootRecord(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newF7(t, 0xE0)
		entry, ok := f.p.store.GetAt(f.policyPath(f.q.PeerID()))
		if !ok {
			t.Fatal("antecedent: no entry for Q")
		}
		f.drop()
		_, code := f.p.validateOwnGrantCode("app/h")
		live := f.p.policyEntryLive(entry)
		if code != "" || !live {
			t.Errorf("F6: T1's record dropped — dispatch %q, policy entry live=%v; want both live", code, live)
		}
		f.revoke(f.tok.Hash)
		_, code = f.p.validateOwnGrantCode("app/h")
		live = f.p.policyEntryLive(entry)
		if code != "permission_denied" || live {
			t.Errorf("F6: T1 revoked — dispatch %q, policy entry live=%v; want both dead", code, live)
		}
	})
}

// F-7 (§10.3): under T1, R registers a handler and configures an entry for Q; T1's record
// is dropped. The dispatch through the handler is served and Q's authenticate receives the
// entry's grants; T1 itself presented is 403 capability_denied (§5.2 step 4b). Control:
// after `revoke` of T1, the dispatch is 403 permission_denied and Q receives the floor only.
func TestF7DroppedRecordEndsNothingBuiltUnderIt(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newF7(t, 0xE2)
		f.drop()
		qtok, qinc := f.qAuth()
		f.expectEntryGrants(qtok, "F-7: T1's record dropped")
		r4Expect(t, r14Call(f.p, f.q, qtok.Hash, "h", qinc), 501, "unsupported_operation", "F-7: the dispatch through R's handler is served (no body)")
		r4Expect(t, f.get(f.tok.Hash, f.inc), 403, "capability_denied", "F-7: T1 itself presented, its record dropped")

		f.revoke(f.tok.Hash)
		r4Expect(t, r14Call(f.p, f.q, qtok.Hash, "h", qinc), 403, "permission_denied", "F-7 control: T1 revoked, the handler grant minted under it")
		qtok2, _ := f.qAuth()
		f.expectFloorOnly(qtok2, "F-7 control: T1 revoked")
	})
}

// F-8 (§10.3): F-7's setup and drop; then the complete withdrawal of R — the policy write
// (R's entry, empty) and `revoke` of every root IssuedRootsFor names for R. The dispatch is
// 403 permission_denied and Q receives the floor only.
func TestF8WithdrawalReachesWhatADroppedRecordLeaves(t *testing.T) {
	withoutFixtureRecords(func() {
		f := newF7(t, 0xE4)
		f.drop()
		qtok, qinc := f.qAuth()
		f.expectEntryGrants(qtok, "antecedent: T1's record dropped")
		r4Expect(t, r14Call(f.p, f.q, qtok.Hash, "h", qinc), 501, "unsupported_operation", "antecedent: served")

		r4Expect(t, f.ownAct("configure", mustEntity("system/capability/policy-entry", cbor.NewMap(
			cbor.Entry("peer_pattern", cbor.Text(f.x.PeerID())), cbor.Entry("grants", valList())))),
			200, "", "F-8: the policy write — R's entry empty")
		roots, err := rootsComplete(f.p.IssuedRootsFor(f.x.IdentityHash()))
		if !f.named(roots, err) {
			t.Error("F-8: the naming for R does not name T1, whose record was dropped")
		}
		for _, r := range roots {
			f.revoke(r.Hash)
		}
		r4Expect(t, r14Call(f.p, f.q, qtok.Hash, "h", qinc), 403, "permission_denied", "F-8: after the withdrawal, the dispatch through R's handler")
		qtok2, _ := f.qAuth()
		f.expectFloorOnly(qtok2, "F-8: after the withdrawal")
	})
}

// ── Amendment 2: F9 (F-10), F7 (F-9) ─────────────────────────────────────────────────

// delegateLink builds a link `from` delegates to `to` under parent (all of parent's open
// grant), signed by `from`, and adds it, its signature and both system/peers to inc.
func delegateLink(t *testing.T, from, to Identity, parent Entity, inc Included) Entity {
	t.Helper()
	l, err := MakeEntity("system/capability/token", cbor.NewMap(
		cbor.Entry("granter", cbor.Bytes(from.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(to.IdentityHash())),
		cbor.Entry("grants", grantsCbor(openGrantsScope()...)),
		cbor.Entry("parent", cbor.Bytes(parent.Hash)),
	))
	if err != nil {
		t.Fatal(err)
	}
	inc.Add(l)
	inc.Add(from.SignEntity(l))
	inc.Add(from.PeerEntity())
	inc.Add(to.PeerEntity())
	return l
}

// F-10 (-F Am. 2 §11.4, F9): R holds T1; R delegates L from T1 to Z; Z registers a handler
// under L, so the stored chain is grant → L → T1. With T1's record dropped, the naming
// for R names T1 before L's revoke (control) AND after it, when every reader refuses the
// grant (the row); after a revoke of T1 itself it does not.
func TestF10NamingCountsAnEntryItsReadersRefuse(t *testing.T) {
	withoutFixtureRecords(func() {
		k := newKFix(t, 0xF0)
		f := f7Fix{kFix: k}
		z, _ := MakeIdentity(fixedSeed(0xF3))
		inc := r11Copy(f.inc)
		l := delegateLink(t, f.x, z, f.tok, inc)
		run := r11Grant([]string{"app/hz"}, []string{"/" + f.p.localPeer + "/app/*"}, []string{"run"})
		r4Expect(t, r14Register(f.p, z, l.Hash, "hz", &run, inc), 200, "", "antecedent: Z registers app/hz under L (L → T1)")
		if _, code := f.p.validateOwnGrantCode("app/hz"); code != "" {
			t.Fatalf("antecedent: Z's handler grant does not validate: %s", code)
		}
		f.drop()
		if !f.named(rootsComplete(f.p.IssuedRootsFor(f.x.IdentityHash()))) {
			t.Error("F-10 control: before L's revoke, T1 (record dropped) is not named for R")
		}

		f.revoke(l.Hash)
		if _, code := f.p.validateOwnGrantCode("app/hz"); code != "permission_denied" {
			t.Fatalf("antecedent: L revoked, dispatch's reader answers %q for Z's grant, want permission_denied", code)
		}
		if v := f.p.storedAuthorityVerdict(r14GrantAt(t, f.p, "app/hz")); v == VerdictAllow {
			t.Fatal("antecedent: L revoked, storedAuthorityVerdict still admits Z's grant")
		}
		if !f.named(rootsComplete(f.p.IssuedRootsFor(f.x.IdentityHash()))) {
			t.Error("F-10: L revoked and T1's record dropped, the naming for R does not include T1 (it read the reader's verdict)")
		}

		f.revoke(f.tok.Hash)
		if f.named(rootsComplete(f.p.IssuedRootsFor(f.x.IdentityHash()))) {
			t.Error("F-10 control: T1 revoked, T1 is still named")
		}
	})
}

// f9Fix: S (= kFix's X) holds T_S from the peer and delegates L to R; R registers app/hr
// under L (stored chain grant → L → T_S). R and Q have each authenticated; Q holds an open
// handshake token and is the caller of app/hr throughout.
type f9Fix struct {
	f7Fix
	r, q Identity
	l    Entity
	qtok Entity
	qinc Included
}

func newF9(t *testing.T, seed byte) f9Fix {
	t.Helper()
	f := f7Fix{kFix: newKFix(t, seed)}
	r, _ := MakeIdentity(fixedSeed(seed + 2))
	q, _ := MakeIdentity(fixedSeed(seed + 3))
	establishIn(t, f.p, r)
	inc := r11Copy(f.inc)
	l := delegateLink(t, f.x, r, f.tok, inc)
	run := r11Grant([]string{"app/hr"}, []string{"/" + f.p.localPeer + "/app/*"}, []string{"run"})
	r4Expect(t, r14Register(f.p, r, l.Hash, "hr", &run, inc), 200, "", "antecedent: R registers app/hr under L (L → T_S)")
	_, o := establishIn(t, f.p, q)
	qtok, ok := r11Token(o)
	if !ok {
		t.Fatal("Q's authenticate returned no token")
	}
	g := f9Fix{f7Fix: f, r: r, q: q, l: l, qtok: qtok, qinc: kInc(o.included...)}
	g.call(501, "unsupported_operation", "antecedent: the dispatch through R's handler is served")
	return g
}

func (g f9Fix) call(status uint64, code, why string) {
	g.t.Helper()
	r4Expect(g.t, r14Call(g.p, g.q, g.qtok.Hash, "hr", g.qinc), status, code, why)
}

// withdraw is F-5's complete withdrawal of id: the policy write (id's entry, empty), then
// `revoke` of every root IssuedRootsFor names for it. Answers how many it revoked.
func (g f9Fix) withdraw(id Identity) int {
	g.t.Helper()
	r4Expect(g.t, g.ownAct("configure", mustEntity("system/capability/policy-entry", cbor.NewMap(
		cbor.Entry("peer_pattern", cbor.Text(id.PeerID())), cbor.Entry("grants", valList())))),
		200, "", "the policy write — the withdrawn identity's entry, empty")
	roots, err := rootsComplete(g.p.IssuedRootsFor(id.IdentityHash()))
	if err != nil {
		g.t.Fatalf("IssuedRootsFor: %v", err)
	}
	for _, r := range roots {
		g.revoke(r.Hash)
	}
	return len(roots)
}

// F-9 (-F Am. 2 §11.4, F7): a withdrawal of R ends what this peer issued to R, not what S
// delegated to it — the dispatch through R's handler (grant → L → T_S) is still served.
// Controls: a `revoke` of L → 403 permission_denied; separately, a withdrawal of S → 403
// permission_denied.
func TestF9WithdrawalOfADelegateLeavesWhatItsDelegatorDelegated(t *testing.T) {
	withoutFixtureRecords(func() {
		g := newF9(t, 0xF4)
		if n := g.withdraw(g.r); n == 0 {
			t.Error("antecedent: the withdrawal of R revoked nothing (R's own handshake root was not named)")
		}
		if revocationMarkerExists(g.p.localPeer, g.p.store, g.tok.Hash) || revocationMarkerExists(g.p.localPeer, g.p.store, g.l.Hash) {
			t.Error("F-9: the withdrawal of R revoked T_S or L — authority S delegated")
		}
		g.call(501, "unsupported_operation", "F-9: R withdrawn, the dispatch through R's handler (under L → T_S)")

		c := newF9(t, 0xF8)
		c.revoke(c.l.Hash)
		c.call(403, "permission_denied", "F-9 control: L revoked")

		s := newF9(t, 0xFA)
		s.withdraw(s.x)
		s.call(403, "permission_denied", "F-9 control: S withdrawn")
	})
}
