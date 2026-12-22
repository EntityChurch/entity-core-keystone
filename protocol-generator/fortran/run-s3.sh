#!/usr/bin/env bash
# entity-core-protocol-fortran — S3 peer machinery gate: the offline foundation self-test
# + the two-peer loopback smoke, container-bound and sealed-offline (--network=none).
# Loopback is intra-container 127.0.0.1 (works under --network=none), so the WHOLE S3 gate
# stays dependency-sealed. The single-threaded Fortran peer drives the C net-shim's one
# select() loop DIRECTLY via iso_c_binding (no co-process) — structural §7b store-safety.
#
#   ./run-s3.sh            # full S3 gate: make s3 (selftest + two-peer smoke)
#   ./run-s3.sh smoke      # the two-peer loopback smoke only
#   ./run-s3.sh selftest   # the offline foundation self-test only
#
# ⛔ THE SELF-TEST IS THE ONLY THING THAT MEASURES §1.4's PD-2 OUTBOUND SUB-DISPATCH GATE.
# §6.8 says why in terms: "the defect is wire-invisible, because both readings produce a
# well-formed response and differ only in which authority was consulted." So the oracle's
# `dispatch_outbound_reentry` / `concurrency.t1_2` checks going green is NOT evidence for the
# gate, and tools/arc-probe files the PD-2 arm under `notDriven` ("needs a second peer").
# Deleting test/s3_selftest.f90's test_pd2_* subroutines does not turn a conformance number
# red — it SILENTLY STOPS MEASURING A SECURITY RULE.
#
# TWO MECHANISMS, BECAUSE EITHER ALONE IS DEFEATABLE:
#
#   1. EVERY rc REACHES A CONDITION. `set -e` plus the explicit rc checks below: a step whose
#      exit code is printed and not tested is a gate that cannot go red — the shape recorded
#      on `smalltalk`, whose sibling make targets each printed their own "FAILED" verdict
#      while nothing read it and the target exited 0. s3_selftest exits 1 on any failure,
#      `make selftest` propagates it, and run_with_floor tests it.
#   2. A PASS-COUNT FLOOR. An exit code catches a test that BREAKS; it cannot catch a test
#      that is DELETED — nothing goes red and the suite still exits 0. SELFTEST_FLOOR is the
#      `swift` route (its run-s2.sh FLOOR went 69 → 76 for the same reason) and it lives in
#      THIS file, not in the Fortran source, so dropping a test needs an edit in two places.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
IMAGE="entity-core-keystone/fortran-toolchain:latest"
WORKDIR="/work/protocol-generator/fortran"

# The number of `[PASS]` lines test/s3_selftest.f90 emits when every assertion holds:
#   18 pre-PD-2 (keystore 3 · store 4 · entity round-trip 4 · sign/verify 3 · §5.2 chain 4)
# + 53 PD-2    (R3/R4 8 · R1/R2 12 · R7/R8 5 · R9/R6 14 · R10/R14 14)
# Raise it when you add tests; LOWER IT ONLY DELIBERATELY, in the same commit as the removal.
SELFTEST_FLOOR=71

run() {
  podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none -v "$REPO_ROOT":/work -w "$WORKDIR" "$IMAGE" \
    bash -lc "$*"
}

# Run a make target, echo its output, THEN test both the exit code and the self-test floor.
run_with_floor() {
  local out rc=0 n
  out="$(run "$@" 2>&1)" || rc=$?
  printf '%s\n' "$out"
  if [ "$rc" -ne 0 ]; then
    echo "run-s3: FAILED (rc=$rc)" >&2
    return "$rc"
  fi
  n="$(printf '%s\n' "$out" | sed -n 's|^SELFTEST: PASS (\([0-9]\{1,\}\)/.*|\1|p' | tail -1)"
  if [ -z "$n" ]; then
    echo "run-s3: ERROR the self-test printed no 'SELFTEST: PASS (n/n)' line." >&2
    echo "  A green rc with no report is the vacuous case this floor exists to catch." >&2
    return 1
  fi
  if [ "$n" -lt "$SELFTEST_FLOOR" ]; then
    echo "run-s3: ERROR self-test pass count $n is BELOW the floor $SELFTEST_FLOOR." >&2
    echo "  Nothing went red: a test was DROPPED, so the gate stopped measuring instead of" >&2
    echo "  failing. The §1.4 PD-2 gate has no wire-observable surface — a census cannot" >&2
    echo "  substitute for these cases. Restore the test, or lower SELFTEST_FLOOR in" >&2
    echo "  run-s3.sh in the same commit as the removal." >&2
    return 1
  fi
  echo "run-s3: self-test pass count $n >= floor $SELFTEST_FLOOR (PD-2 cases present)"
}

case "${1:-all}" in
  smoke)    run "make smoke" ;;
  selftest) run_with_floor "make selftest" ;;
  *)        run_with_floor "make clean >/dev/null 2>&1; make s3" ;;
esac
