package peer

// k08l_test.go — core 0.8.4.11 §5.5 (-E Am. 3 item 1; arch -08-l §3.1), built at go 2026-12-08:
// the created_at test (created_at > now + S → capability_not_yet_valid, whatever not_before,
// decided before the interval) applies at every link a stored-authority walker judges — the
// entry itself and every link up to the root. go's request path already applied it at every
// link, root included (verifyCollectedChain; TestE6CreatedAtFirstBeforeIntervalTest).
//
// RED FIRST (2026-12-08): before the change every future-dated arm read allow.
// PLANT (run 2026-12-08): drop the created_at test from storedAuthorityVerdict → RED:
// TestK08lStoredWalkerAppliesCreatedAtAtEveryLink (entry, root, and both policyEntryLive arms);
// the controls stay green.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func TestK08lStoredWalkerAppliesCreatedAtAtEveryLink(t *testing.T) {
	f := newKFix(t, 0xF0)
	now := nowMillis()
	future := now + 3_600_000 // well past now + S
	local := f.p.identity.IdentityHash()
	token := func(created uint64, extra ...cbor.Pair) Entity {
		fields := append([]cbor.Pair{
			cbor.Entry("granter", cbor.Bytes(local)), cbor.Entry("grantee", cbor.Bytes(local)),
			cbor.Entry("grants", valList()), cbor.Entry("created_at", cbor.Uint(created)),
			cbor.Entry("not_before", cbor.Uint(now - 3_600_000)), cbor.Entry("expires_at", cbor.Uint(now + 7_200_000)),
		}, extra...)
		return mustEntity("system/capability/token", cbor.NewMap(fields...))
	}

	// Every token here carries a not_before an hour ago, so its interval [not_before, expires_at)
	// is valid now: only the created_at test can refuse it ("whatever its not_before").
	// The entry itself: a stored grant created an hour from now.
	if v := f.p.storedAuthorityVerdict(token(future)); v != VerdictNotYetValid {
		t.Errorf("a stored grant whose created_at is later than now + S: got %v, want not-yet-valid", v)
	}
	if v := f.p.storedAuthorityVerdict(token(now)); v != VerdictAllow {
		t.Errorf("control: a stored grant created now: got %v, want allow", v)
	}

	// The root: an entry minted under a stored token created an hour from now.
	for _, c := range []struct {
		what    string
		created uint64
		want    Verdict
	}{{"a future-dated root", future, VerdictNotYetValid}, {"control: a root created now", now, VerdictAllow}} {
		root := token(c.created)
		f.p.store.PutEntity(root)
		entry := token(now, cbor.Entry("minted_under", cbor.Bytes(root.Hash)))
		if v := f.p.storedAuthorityVerdict(entry); v != c.want {
			t.Errorf("%s under a stored grant: got %v, want %v", c.what, v, c.want)
		}
		pe := mustEntity("system/capability/policy-entry", cbor.NewMap(
			cbor.Entry("peer_pattern", cbor.Text(f.x.PeerID())), cbor.Entry("grants", valList()),
			cbor.Entry("minted_under", cbor.Bytes(root.Hash))))
		if live := f.p.policyEntryLive(pe); live != (c.want == VerdictAllow) {
			t.Errorf("%s under a policy entry: live = %v", c.what, live)
		}
	}
}
