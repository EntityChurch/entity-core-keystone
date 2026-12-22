package peer

// E6 created_at first (§5.5): core §5.5 *Validity* (released 0.8.4, and 0.8.4.10):
// "A link whose `created_at` is later than `now + S` is 403 `capability_not_yet_valid`,
// whatever its `not_before` [MUST] (§5.7's rule, at the same step), and this test is
// decided before the interval test." So a future-dated link whose interval is ALSO
// expired, or empty, answers capability_not_yet_valid, never capability_expired. The
// code is still emitted at validity's step: a link that fails this test and a chain-step
// test (it outlives its parent, §5.7) answers the chain step's capability_denied.
//
// PLANT: in verifyCollectedChain, run validityVerdict before the created_at test (the
// order until 2026-12-08) → the first two rows answer capability_expired.

import (
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func TestE6CreatedAtFirstBeforeIntervalTest(t *testing.T) {
	f := newRG(t)
	now := nowMillis()
	// Future created_at (F + 1 h) AND an expired, non-empty interval [F − 2 h, F − 1 h).
	r4Expect(t, r56Chain(t, f, nil, []cbor.Pair{
		at("created_at", now+3_600_000), at("not_before", now-7_200_000), at("expires_at", now-3_600_000)}),
		403, "capability_not_yet_valid", "E6: future created_at + expired interval (was capability_expired)")
	// Future created_at AND an empty interval (start = created_at ≥ end).
	r4Expect(t, r56Chain(t, f, nil, []cbor.Pair{
		at("created_at", now+3_600_000), at("expires_at", now+3_600_000)}),
		403, "capability_not_yet_valid", "E6: future created_at + empty interval, no not_before (was capability_expired)")
	// Future created_at AND an empty interval set by not_before ≥ expires_at.
	r4Expect(t, r56Chain(t, f, nil, []cbor.Pair{
		at("created_at", now+3_600_000), at("not_before", now+60_000), at("expires_at", now+30_000)}),
		403, "capability_not_yet_valid", "E6: future created_at + empty interval by not_before (was capability_expired)")

	// Controls: created_at inside F + S, the interval decides.
	r4Expect(t, r56Chain(t, f, nil, []cbor.Pair{
		at("created_at", now-7_200_000), at("expires_at", now-3_600_000)}),
		403, "capability_expired", "control: normal created_at + expired interval")
	r4Expect(t, r56Chain(t, f, nil, []cbor.Pair{
		at("created_at", now), at("not_before", now+60_000), at("expires_at", now+30_000)}),
		403, "capability_expired", "control: normal created_at + empty interval")
	r56Served(t, r56Chain(t, f, nil, []cbor.Pair{
		at("created_at", now), at("expires_at", now+3_600_000)}),
		"control: normal created_at, live interval")

	// Emitted at validity's step: future-dated AND outliving its parent (§5.7, a
	// chain-step test) answers the chain step's capability_denied.
	r4Expect(t, r56Chain(t, f, []cbor.Pair{at("expires_at", now+3_600_000)}, []cbor.Pair{
		at("created_at", now+5_400_000), at("expires_at", now+7_200_000)}),
		403, "capability_denied", "future-dated AND outlives its parent: the chain step's code")
	// ... and the same with the link's own interval empty and expired too.
	r4Expect(t, r56Chain(t, f, []cbor.Pair{at("expires_at", now-3_600_000)}, []cbor.Pair{
		at("created_at", now+5_400_000), at("expires_at", now-1_800_000)}),
		403, "capability_denied", "future-dated, empty interval AND outlives its parent: the chain step's code")
}
