#!/usr/bin/env bash
# S2 codec conformance — entity-core-protocol-lean. Container-bound,
# sealed-offline (--network=none), driven from the HOST like its cohort siblings.
#
# Added 2026-09-02 with the rest of the S2 sweep coverage.
#
# The codec .so mount at /codec is load-bearing, not incidental: lakefile links
# the executables with `-L/codec -lentitycore_codec`, so without the bind mount
# `lake build` fails at the LINK step with
#     ld.lld: error: unable to find library -lentitycore_codec
# after compiling every module successfully — which reads as a toolchain fault
# rather than a missing mount. Same mount run-s4.sh makes; kept identical so the
# two cannot drift.
#
#   ./run-s2.sh          # build + the ECF corpus + the selftest binary
#   ./run-s2.sh build    # lake build only
# Set INCONTAINER=1 to skip the self-relaunch (already inside).
set -eu

CODEC_DIR_HOST_REL="ffi-generator/c-abi/entity-core-codec-ffi-rust/target/release"
CORPUS=/work/protocol-generator/shared/test-vectors/ecf-conformance/conformance-vectors.cbor

if [ "${INCONTAINER:-0}" != "1" ]; then
  HOSTREPO="$(cd "$(dirname "$0")/../.." && pwd)"
  . "$HOSTREPO/tools/podman-caps.sh"
  [ -f "$HOSTREPO/$CODEC_DIR_HOST_REL/libentitycore_codec.so" ] || {
    echo "run-s2: ERROR codec not built: $CODEC_DIR_HOST_REL/libentitycore_codec.so" >&2
    echo "  build it first, inside containers/cargo:" >&2
    echo "  podman run --security-opt label=disable \$PODMAN_RUN_CAPS --rm -v \"$HOSTREPO\":/work \\" >&2
    echo "    -w /work/ffi-generator/c-abi/entity-core-codec-ffi-rust \\" >&2
    echo "    localhost/entity-core-keystone/cargo:latest cargo build --release" >&2
    exit 2; }
  exec podman run $PODMAN_RUN_CAPS --rm --security-opt label=disable --network=none \
    -e INCONTAINER=1 -e PROOF_FLOOR="${PROOF_FLOOR:-}" -e SELFTEST_FLOOR="${SELFTEST_FLOOR:-}" \
    -v "$HOSTREPO":/work \
    -v "$HOSTREPO/$CODEC_DIR_HOST_REL":/codec:ro \
    -w /work/protocol-generator/lean -e LD_LIBRARY_PATH=/codec \
    localhost/entity-core-keystone/lean-toolchain:latest \
    sh /work/protocol-generator/lean/run-s2.sh "$@"
fi

cd /work/protocol-generator/lean
lake build
[ "${1:-test}" = "build" ] && exit 0
echo "── ECF conformance corpus ──"
.lake/build/bin/conformance "$CORPUS"
echo "── uncovered-range selftests (count asserted: selftest-floor.sh) ──"
# The session known-answer rows replay seeded handshakes, which only the TEST-ONLY build of
# the codec can do (build-seeded-codec.sh). It goes first on LD_LIBRARY_PATH for the
# selftest alone; the host and the corpus run against the release library.
SEEDS=/work/protocol-generator/lean/.lake/codec-seeds/release
[ -f "$SEEDS/libentitycore_codec.so" ] || {
  echo "run-s2: ERROR the seeded test codec is not built: run ./build-seeded-codec.sh first" >&2; exit 2; }
LD_LIBRARY_PATH="$SEEDS:${LD_LIBRARY_PATH:-}" sh ./selftest-floor.sh .lake/build/bin/selftest

# ── the proofs: THE proof check, and until 2026-09-03 nothing ran it ──────────
# `lake build EntityCoreProofs` is called "the proof check" in three keystone
# documents (profile.toml, status/PHASE-S2.md, status/PHASE-S3.md) and was
# invoked by NOTHING -- no Makefile, no harness, no CI. run-s2.sh built the peer
# target; run-s4.sh builds `host`. Neither builds the proofs. Found by
# entity-core-formalization (HANDOFF-2026-08-30-LEAN-PROOF-GATE) and verified here.
#
# AND EXIT 0 IS NOT THE CHECK. Measured by formalization in this same pinned
# toolchain: a `sorry` is a WARNING -- lake prints "Build completed successfully"
# and exits 0 -- and a hand-written `axiom` substituted for a proof exits 0 with
# no warning at all. Only a proof that fails to TYPE-CHECK is non-zero. So a gate
# that trusts the exit code catches one failure mode in three, and the two it
# misses are the two a proof check exists for.
#
# What is asserted instead is the AXIOM SET each theorem depends on, which the
# `#print axioms` lines at the bottom of each proof module already emit:
#   - no declaration may depend on `sorryAx` (a hole) or on any axiom outside the
#     Lean-standard three (propext, Classical.choice, Quot.sound);
#   - and the COUNT of graded declarations must meet a floor, because a build that
#     emitted no axiom lines at all would otherwise pass every name check
#     vacuously -- this repo has shipped that defect six times.
echo "── proofs (EntityCoreProofs: build + axiom grading) ──"
# 37 → 40 on 2026-09-06: the three §5.5a companion theorems adopted from
# entity-core-formalization's hframed proposal (absolute-form isolation, absolute-form
# frame-independence, wildcard peer-agnosticism). The floor tracks reality or it stops
# being a floor.
# 40 → 41 on 2026-09-14: `matchesSegNM_trans`, which is what let RULE F (K-6,
# 0.8.2.22) move the §5.4 sentinel onto the attenuation path — `scopeSubset` now
# calls the GUARDED wrapper — without re-deriving the T5a surface. `matchesSeg` is
# untouched, so its five rfl-level arm-characterization lemmas still hold.
# 41 → 44 on 2026-10-02: `attenuationSubset_{iff,trans,refl}` — §5.5a constraint
# retention + allowance containment (0.8.3.23) joined `grantSubset`, and T5a
# (`grantSubset_trans` → `isAttenuated_trans`) now carries it through the chain.
# 44 → 48 on 2026-10-08: S-8 (post-0.8.3.25 rev 5) relaxed §5.7 — a link with no
# `expires_at` under a finite parent is accepted outside a `max_delegation_ttl` caveat — so
# `isAttenuated`'s expiry half no longer composes unconditionally. Split into
# `grantsCovered` + `expiryNotLater`: + `grantsCovered_trans`, `grantsCovered_refl`,
# `expiryNotLater_trans` (the exact condition: a middle link with an expiry), and
# `expiryNotLater_absent_child`; `isAttenuated_trans` carries that condition and the
# capstone `allowed_chain_leaf_atten_root` now concludes `grantsCovered` (time is bounded
# per link by `walk_allow_link_facts`).
# 48 → 48 on 2026-10-12: post-0.8.3.25 rev 14 restores landed §5.6's nil-vs-finite rule, so
# `expiryNotLater_trans` and `isAttenuated_trans` hold unconditionally again (their
# middle-link hypothesis is dropped) and `expiryNotLater_absent_child` (the withdrawn
# acceptance) is replaced by `expiryNotLater_absent_child_finite_parent` (the refusal).
# 48 → 51 on 2026-10-18 (K-31-1, amendment DRAFT 2): BoundaryProofs — `boundaryCause_perm`
# (D-4: the receive boundary's verdict is invariant under every permutation of `included`),
# `authorSigned_perm` (D-5: so is the author-signature test) and `authorSigned_extra` (D-5's
# security half: adding any entry never turns a verifying author signature into none).
# 51 → 66 on 2026-11-27 (K2, formalization's K-4a): `matchesSeg` lost its every-position
# interior-wildcard arm and became a top-level `/*/` step over `matchesLit` (§5.4 has no
# interior wildcard). Every matcher lemma is now gated: + `ml_trail`, `ml_nil_cons`,
# `ml_nil_left`, `ml_cons`, `ml_lit`, `matchesLit_trans`, `matchesLit_refl`, `ms_lead`,
# `ms_trail`, `ms_not_lead`, `ms_nil`, `ms_lit`, `matchesSeg_nil_cons`, `matchesSeg_nil_left`,
# `matchesLit_imp_matchesSeg` (15 graded) and `lead_cases` (gated, but it depends on NO axiom,
# so Lean prints "does not depend on any axioms" and it is not counted here: 67 gated, 66 graded).
# `ms_lead` and `ms_lit` are RESTATED (right-hand side `matchesLit`, was `matchesSeg`).
# 66 → 67 on 2026-11-28: `checkPermission_no_grants_deny_keys` — deny-by-default at every
# `declaredKeys`, since the dispatch site never passes the default `[]` (formalization `-27-a`).
# 67 → 76 on 2026-11-29 (K-10, route 2 — formalization's patch had not landed by the
# re-pin our 09-16 decision named): `IdPatternTrans`/`IdPatternRefl` DISCHARGED, mathlib-free,
# over UTF-8 bytes. + `idp_ba_prefix`, `idp_startsWith_bytes`, `idp_endsWith_slashstar`,
# `idp_dropEnd_one_split`, `idp_last_byte_first`, `idp_wild_bytes`, `idPatternTrans_holds`,
# `idPatternRefl_holds`, `allowed_chain_leaf_atten_root_of_matchable` (9 graded) and
# `idp_bytes_star` (gated; `decide`, no axiom, not counted: 78 gated, 76 graded). No existing
# statement moved. Control: planting `endsWith "*"` (non-transitive on "ab"/"a*"/"a**") turns
# the build red.
PROOF_FLOOR="${PROOF_FLOOR:-}"; [ -n "$PROOF_FLOOR" ] || PROOF_FLOOR=76
proof_log=$(mktemp)
lake build EntityCoreProofs >"$proof_log" 2>&1 || {
  echo "run-s2: ERROR EntityCoreProofs failed to build" >&2; cat "$proof_log" >&2; rm -f "$proof_log"; exit 1; }
graded=$(grep -c "depends on axioms" "$proof_log" || true)
bad=$(grep "depends on axioms" "$proof_log" | grep -cE "sorryAx|Classical\.em|nativeDecide" || true)
# the axiom lines wrap, so scan the JOINED text for anything outside the standard three
stray=$(tr '\n' ' ' <"$proof_log" | grep -oE "depends on axioms: \[[^]]*\]" \
        | grep -vE "^depends on axioms: \[(propext|Classical\.choice|Quot\.sound)(, *(propext|Classical\.choice|Quot\.sound))*\]$" \
        | wc -l)
rm -f "$proof_log"
if [ "$graded" -lt "$PROOF_FLOOR" ]; then
  echo "run-s2: ERROR only $graded declaration(s) graded, floor is $PROOF_FLOOR." >&2
  echo "  A proof module that stopped emitting #print axioms passes every name" >&2
  echo "  check vacuously. Lower the floor deliberately or restore the gate lines." >&2
  exit 1
fi
if [ "$bad" -ne 0 ] || [ "$stray" -ne 0 ]; then
  echo "run-s2: ERROR $bad declaration(s) carry a hole, $stray carry a non-standard axiom." >&2
  exit 1
fi
echo "   proofs OK — $graded declarations graded, all on the Lean-standard axiom set"
