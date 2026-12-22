#!/usr/bin/env bash
# run-s3.sh — S3 (two-peer loopback interop) gate for the turbowarp peer.
#
# THIS PEER HAS NO PEER MACHINERY OF ITS OWN, AND THAT IS A CLAIM THIS SCRIPT CHECKS
# RATHER THAN ASSERTS. It is a thin seam over `typescript`, so the dialer and the dispatch
# chain the S3 axis exists to drive ARE typescript's, and running a second copy of typescript's
# smoke here would measure typescript twice and this peer not at all.
#
# But "it inherits" is exactly the shape of claim this repo keeps finding stale, and a
# NO-GATE row is indistinguishable from a peer that simply has no gate yet — which is how
# 28 peers sat outside the S3 axis while two of them carried a broken dialer nothing ran.
# So, exactly as this peer's run-s2.sh already does for the codec:
#
#   1. VERIFY THE INHERITANCE EDGE still exists. Fork the machinery into this seam and
#      this gate goes RED — which is the point, because at that moment the peer would
#      have an unmeasured dialer.
#   2. Run the LOCAL §1.4 PD-2 gate test (added with the 0.8.2.25 -> 0.8.2.31 sweep).
#   3. Run typescript's S3 gate and report its verdict as this peer's.
#
# WHY STEP 2 IS NOT COVERED BY STEP 1 OR STEP 3, AND IS THE ONLY THING THAT MEASURES ITS
# RULE. §6.8 says the defect §1.4's PD-2 gate closes is WIRE-INVISIBLE — "both readings
# produce a well-formed response and differ only in which authority was consulted" — so
# neither the oracle's `dispatch_outbound_*` checks nor typescript's loopback smoke is
# evidence for it, and `tools/arc-probe` files the PD-2 arm under `notDriven` outright.
# Nothing in the pinned 778-check set drives the discriminating input. Deleting step 2
# turns no number red anywhere in this repo; it SILENTLY STOPS MEASURING A SECURITY RULE.
#
# BOTH MECHANISMS, NOT EITHER — the exit code AND the pass-count floor. A tested exit code
# catches a test that BREAKS and cannot catch a test that is DELETED (nothing goes red and
# the suite exits 0); a floor catches the deletion and not the break. This is the shape
# recorded on `smalltalk`, whose sibling make targets each printed their own "FAILED"
# verdict while nothing read it and the target exited 0.
#
# Invoke from the HOST, like every sibling:  ./run-s3.sh
set -euo pipefail

PEER="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PARENT="$(cd "$PEER/../typescript" && pwd)"
REPO_ROOT="$(cd "$PEER/../.." && pwd)"

# The floor is the case count `src/test/pd2.test.mjs` reports when every case is present.
# Raise it when cases are added; a DROP is the signal it exists for.
PD2_FLOOR="${PD2_FLOOR:-62}"

echo "=============================================================="
echo " S3 peer-machinery gate — entity-core-protocol-turbowarp"
echo " (inherited from typescript; the edge is verified below)"
echo "=============================================================="

echo "── [1/3] inheritance edge ──"
# ANCHOR THE WHOLE ASSIGNMENT, NOT THE SUBSTRING. `grep -q 'protocol-generator/typescript'`
# is satisfied by `protocol-generator/typescriptX` -- so the check was vacuous against
# exactly the mutation it exists to catch, which is what planting it showed (2026-09-08).
# The gate matched, exit 0, "edge verified". Match the full quoted assignment.
if ! grep -qF 'TS="/work/protocol-generator/typescript"' "$PEER/run-s4.sh"; then
  echo "    RED: turbowarp no longer builds its engine from ../typescript."
  echo "    This peer was treated as having no peer machinery of its own BECAUSE of that edge."
  exit 1
fi
echo "    OK: builds its engine from ../typescript (run-s4.sh)"
echo

echo "── [2/3] local §1.4 PD-2 gate test ──"
# The test needs the compiled TS surface it delegates to, so it builds it first and runs
# in the same image the rest of this peer uses. Same idiom as typescript/run-s3.sh.
. "$REPO_ROOT/tools/podman-caps.sh"
PD2_OUT="$(mktemp)"
set +e
podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none \
  -v "$REPO_ROOT":/work \
  entity-core-keystone/node24:latest \
  bash -lc 'cd /work/protocol-generator/typescript \
    && { npm ci --offline --no-audit --no-fund >/dev/null 2>&1 || true; } \
    && npm run --silent build \
    && node /work/protocol-generator/turbowarp/src/test/pd2.test.mjs' 2>&1 | tee "$PD2_OUT"
# PIPESTATUS, not $?: `| tee` makes $? tee's status, which is the "a step whose exit code
# is printed and not tested is a gate that cannot go red" defect in its purest form.
pd2_rc=${PIPESTATUS[0]}
set -e

if [ "$pd2_rc" -ne 0 ]; then
  echo
  echo "    RED: the local PD-2 gate test failed (rc=$pd2_rc)."
  echo "    §1.4's gate is wire-invisible; nothing else in this repo measures it."
  rm -f "$PD2_OUT"
  exit 1
fi

# The floor. A missing count line is ALSO red: it means the harness changed shape and the
# floor silently stopped being computed, which reads identically to a clean run.
pd2_passed="$(sed -n 's/^PD2-PASS-COUNT \([0-9]\{1,\}\)$/\1/p' "$PD2_OUT" | tail -n 1)"
rm -f "$PD2_OUT"
if [ -z "$pd2_passed" ]; then
  echo
  echo "    RED: the PD-2 test exited 0 but printed no PD2-PASS-COUNT line."
  echo "    The floor cannot be computed, so this run measured nothing it can prove."
  exit 1
fi
if [ "$pd2_passed" -lt "$PD2_FLOOR" ]; then
  echo
  echo "    RED: PD-2 pass count $pd2_passed is below the floor $PD2_FLOOR."
  echo "    Cases were DELETED, not broken — the exit code cannot see that, which is"
  echo "    exactly why this floor exists. Raise PD2_FLOOR only when cases are ADDED."
  exit 1
fi
echo "    OK: PD-2 gate test green, $pd2_passed cases (floor $PD2_FLOOR)"
echo

echo "── [3/3] delegating to typescript/run-s3.sh ──"
# No pipe: a `| tail` here would report tail's exit status, not the gate's.
set +e
"$PARENT/run-s3.sh"
rc=$?
set -e
echo
if [ "$rc" -eq 0 ]; then
  echo " S3 GATE: GREEN (PD-2 $pd2_passed cases; loopback inherited from typescript; edge verified)"
else
  echo " S3 GATE: RED (inherited from typescript; typescript/run-s3.sh exited $rc)"
fi
exit "$rc"
