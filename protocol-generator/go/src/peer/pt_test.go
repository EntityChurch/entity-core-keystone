package peer

// PT — pseudocode transcription (2026-10-24). One row per arm of three §5.2 functions
// in the pinned v0.8.3.29 ENTITY-CORE-PROTOCOL.md — signature_verifies,
// effective_targets, check_resource_scope — that no existing test already covers
// exactly. Each refusal row sits beside an admitted control differing only in the
// arm's input. Arms already covered elsewhere (not repeated here):
//   SV1          TestPost29F160Item5NoSelectThenJudgeHelper (its control)
//   ET3 ET4 ET5  TestPost29F156UnmatchableCallerExcludeEmpties
//   CRS1 CRS4 CRS11  TestPost29CheckResourceScopeIsThePseudocode
//
// PLANTS (applied to capability.go from a backup under output/scratch/pt/, run red,
// restored byte-identical — sha256 38a3d132… before and after):
//   P-SV    signatureVerifies drops the target comparison          → PT SV3 (+ TestFoldResponseSignatureIsOverItsRoot)
//   P-ET    effectiveSurvivors drops the NEVER_MATCH-first arm      → TestPost29F156… (ET3), TestPost29CheckResourceScope…
//   P-ET6   effectiveSurvivors drops a NEVER_MATCH target           → PT ET6
//   P-CRSa  checkResourceScope drops its up-front grant-exclude arm → PT CRS8
//   P-CRSb  … and the pattern arm's NEVER_MATCH test too            → PT CRS6, PT CRS8
// FIX (2026-10-24): checkResourceScope now follows the pseudocode — no up-front
// grant-exclude test (the concrete arm carries its own, before matches_pattern) and
// no empty-targets refusal. P-CRSa above therefore now means "the concrete arm drops
// its in-loop NEVER_MATCH test". Re-planted against the fix:
//   P-CRSc  re-insert the hoisted grant-exclude test   → PT CRS12
//   P-CRSd  re-insert the `len(targets) == 0` refusal  → PT CRS13

import (
	"reflect"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func TestPT(t *testing.T) {
	// ── signature_verifies(target_hash, signer_id, signer, included) ──
	id, _ := MakeIdentity(fixedSeed(0xA1))
	other, _ := MakeIdentity(fixedSeed(0xA2))
	tgt := s10Target("pt")
	honest := id.SignEntity(tgt)
	sv := func(inc Included) bool {
		_, ok := signatureVerifies(tgt.Hash, id.IdentityHash(), id.PeerEntity(), inc)
		return ok
	}
	inc := func(es ...Entity) Included { return NewEnvelope(tgt, es...).Included }
	control := func(t *testing.T) {
		t.Helper()
		if !sv(inc(honest)) {
			t.Fatal("control: the genuine signature alone → false, want true")
		}
	}

	t.Run("PT SV2 no system/signature in included -> false", func(t *testing.T) {
		control(t)
		if sv(inc()) {
			t.Error("empty included → true, want false")
		}
		if sv(inc(tgt, EmptyParams())) {
			t.Error("included with only other types → true, want false")
		}
	})
	t.Run("PT SV3 target mismatch -> false", func(t *testing.T) {
		control(t)
		x := s10Target("pt-other")
		if sv(inc(id.SignEntity(x))) {
			t.Error("the signer's genuine signature over a different hash → true, want false")
		}
	})
	t.Run("PT SV4 signer field names another identity -> false", func(t *testing.T) {
		if !sv(inc(s10Sig(id, id.PeerEntity(), tgt, "ed25519", nil))) {
			t.Fatal("control: signer field = signer_id, id's bytes over H → false, want true")
		}
		if sv(inc(s10Sig(id, other.PeerEntity(), tgt, "ed25519", nil))) {
			t.Error("signer field = another identity, id's bytes over H → true, want false")
		}
	})
	t.Run("PT SV5 bytes do not verify -> false", func(t *testing.T) {
		control(t)
		if sv(inc(p29Forged(tgt.Hash, id.IdentityHash()))) {
			t.Error("target and signer match, bytes do not verify → true, want false")
		}
	})
	t.Run("PT SV6 non-verifying decoy before or after the genuine -> true", func(t *testing.T) {
		decoy := p29Forged(tgt.Hash, id.IdentityHash())
		var seen orderSeen
		for i := 0; i < orderRuns; i++ {
			in := inc(honest, decoy)
			seen.observe(in, decoy.Hash, honest.Hash)
			if !sv(in) {
				t.Fatalf("run %d: genuine beside a non-verifying decoy → false, want true", i)
			}
		}
		seen.done(t, "PT SV6")
	})
	t.Run("PT SV7 another signer's valid signature first -> true; alone -> false", func(t *testing.T) {
		theirs := other.SignEntity(tgt)
		var seen orderSeen
		for i := 0; i < orderRuns; i++ {
			in := inc(honest, theirs)
			seen.observe(in, theirs.Hash, honest.Hash)
			if !sv(in) {
				t.Fatalf("run %d: genuine beside another signer's valid signature → false, want true", i)
			}
		}
		seen.done(t, "PT SV7")
		if sv(inc(theirs)) {
			t.Error("another signer's valid signature over H alone → true, want false")
		}
	})
	t.Run("PT SV8 another type carrying signature fields is ignored -> false", func(t *testing.T) {
		control(t)
		lookalike := mustEntity("test/not-a-signature", honest.Data)
		if sv(inc(lookalike)) {
			t.Error("a non-system/signature entity with matching target/signer/signature → true, want false")
		}
	})

	// ── effective_targets(resource_target, local_peer_id) ──
	local := "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg"
	execR := func(r *cbor.Value) Entity {
		if r == nil {
			return MakeExecute("pt", "/"+local+"/system/tree", "get", EmptyParams())
		}
		return MakeExecute("pt", "/"+local+"/system/tree", "get", EmptyParams(), withResource(*r))
	}
	res := func(targets []string, excl ...string) *cbor.Value {
		v := cbor.NewMap(cbor.Entry("targets", strList(targets...)), cbor.Entry("exclude", strList(excl...)))
		return &v
	}
	et := func(r *cbor.Value) []string {
		got, _ := effectiveTargets(local, execR(r))
		return got
	}
	eq := func(got, want []string) bool {
		if len(got) == 0 && len(want) == 0 {
			return true
		}
		return reflect.DeepEqual(got, want)
	}

	t.Run("PT ET1 resource absent -> []", func(t *testing.T) {
		if got := et(res([]string{"app/a"})); !eq(got, []string{"app/a"}) {
			t.Fatalf("control: resource {targets:[app/a]} → %v, want [app/a]", got)
		}
		if got := et(nil); !eq(got, nil) {
			t.Errorf("resource absent → %v, want []", got)
		}
	})
	t.Run("PT ET2 targets absent or empty -> []", func(t *testing.T) {
		if got := et(res([]string{"app/a"})); !eq(got, []string{"app/a"}) {
			t.Fatalf("control: targets [app/a] → %v, want [app/a]", got)
		}
		noTargets := cbor.NewMap(cbor.Entry("exclude", strList()))
		if got := et(&noTargets); !eq(got, nil) {
			t.Errorf("targets absent → %v, want []", got)
		}
		if got := et(res([]string{})); !eq(got, nil) {
			t.Errorf("targets empty → %v, want []", got)
		}
	})
	t.Run("PT ET6 a NEVER_MATCH target is not removed by any caller exclude", func(t *testing.T) {
		if got := et(res([]string{"app/a"}, "app/*")); !eq(got, nil) {
			t.Fatalf("control: app/a under exclude app/* → %v, want []", got)
		}
		if got := et(res([]string{"../x"}, "app/*")); !eq(got, []string{"../x"}) {
			t.Errorf("NEVER_MATCH target ../x under exclude app/* → %v, want [../x]", got)
		}
	})
	t.Run("PT ET7 several survivors keep the caller's order", func(t *testing.T) {
		want := []string{"app/c", "app/a", "app/b"}
		if got := et(res(want, "app/zzz")); !eq(got, want) {
			t.Errorf("targets %v → %v, want the same order", want, got)
		}
	})

	// ── check_resource_scope(resource_target, grant_resources_scope, local_peer_id) ──
	rt := func(targets []string, excl ...string) cbor.Value {
		return cbor.NewMap(cbor.Entry("targets", strList(targets...)), cbor.Entry("exclude", strList(excl...)))
	}
	crs := func(r cbor.Value, incl []string, excl ...string) bool {
		return checkResourceScope(local, local, r, scope{incl: incl, excl: excl})
	}
	appAll := []string{"app/*"}
	pair := func(t *testing.T, what string, admitted, refused bool) {
		t.Helper()
		if !admitted {
			t.Fatalf("%s: control → false, want true", what)
		}
		if refused {
			t.Errorf("%s → true, want false", what)
		}
	}

	t.Run("PT CRS2 concrete target failing validate_absolute_path -> false", func(t *testing.T) {
		pair(t, "target app/a\\x01b (C0 byte) under app/*",
			crs(rt([]string{"app/ab"}), appAll), crs(rt([]string{"app/a\x01b"}), appAll))
	})
	t.Run("PT CRS3 target not covered by grant include -> false", func(t *testing.T) {
		pair(t, "target other/x under app/*",
			crs(rt([]string{"app/x"}), appAll), crs(rt([]string{"other/x"}), appAll))
	})
	t.Run("PT CRS5 pattern target, non-overlapping grant exclude -> true", func(t *testing.T) {
		if !crs(rt([]string{"app/*"}), appAll, "data/secret") {
			t.Error("pattern app/* with grant exclude data/secret → false, want true")
		}
	})
	t.Run("PT CRS6 pattern target, NEVER_MATCH grant exclude -> false", func(t *testing.T) {
		pair(t, "pattern app/* with grant exclude ../x",
			crs(rt([]string{"app/*"}), appAll, "data/secret"), crs(rt([]string{"app/*"}), appAll, "../x"))
	})
	t.Run("PT CRS7 concrete target matching a grant exclude -> false", func(t *testing.T) {
		pair(t, "target app/secret with grant exclude app/secret",
			crs(rt([]string{"app/secret"}), appAll, "app/other"), crs(rt([]string{"app/secret"}), appAll, "app/secret"))
	})
	t.Run("PT CRS8 concrete target, NEVER_MATCH grant exclude -> false", func(t *testing.T) {
		pair(t, "target app/x with grant exclude ../x",
			crs(rt([]string{"app/x"}), appAll, "app/other"), crs(rt([]string{"app/x"}), appAll, "../x"))
	})
	t.Run("PT CRS9 a caller-excluded target outside the grant is not checked -> true", func(t *testing.T) {
		if crs(rt([]string{"outside", "app/x"}), appAll) {
			t.Fatal("control: [outside, app/x] with no caller exclude → true, want false")
		}
		if !crs(rt([]string{"outside", "app/x"}, "outside"), appAll) {
			t.Error("[outside, app/x] with caller exclude outside → false, want true")
		}
	})
	t.Run("PT CRS10 one bad effective target among good -> false", func(t *testing.T) {
		pair(t, "[app/x, outside, app/y] under app/*",
			crs(rt([]string{"app/x", "app/y"}), appAll), crs(rt([]string{"app/x", "outside", "app/y"}), appAll))
	})
	// The NEVER_MATCH grant-exclude refusal lives INSIDE the target loop (both arms),
	// so with no effective target it is never reached (2026-10-24).
	t.Run("PT CRS12 empty effective set under a NEVER_MATCH grant exclude -> true", func(t *testing.T) {
		if crs(rt([]string{"app/x", "app/y"}, "app/x"), appAll, "../x") {
			t.Fatal("control: app/y survives the caller exclude, grant exclude ../x → true, want false")
		}
		if !crs(rt([]string{"app/x", "app/y"}, "app/x", "app/y"), appAll, "../x") {
			t.Error("every target caller-excluded, grant exclude ../x → false, want true")
		}
	})
	t.Run("PT CRS13 empty targets list -> true", func(t *testing.T) {
		if !crs(rt([]string{"app/x"}), appAll) {
			t.Fatal("control: covered target app/x → false, want true")
		}
		if crs(rt([]string{"other/x"}), appAll) {
			t.Fatal("control: uncovered target other/x → true, want false")
		}
		if !crs(rt(nil), appAll) {
			t.Error("targets [] → false, want true")
		}
		if !crs(cbor.NewMap(cbor.Entry("exclude", strList())), appAll) {
			t.Error("targets absent → false, want true")
		}
	})
}
