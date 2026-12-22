#!/usr/bin/env bash
# entity-core-protocol-apl — S3 peer machinery gate: the offline foundation self-test + the
# two-peer loopback smoke, container-bound and sealed-offline (--network=none). Loopback is
# intra-container 127.0.0.1 (works under --network=none), so the WHOLE S3 gate stays
# dependency-sealed. Both peers are native GNU APL images on their own ⎕FIO select-pump (no
# C net-shim — A-APL-006); §7b store-safety is structural (one image, one thread).
#
#   ./run-s3.sh            # full S3 gate: make s3 (selftest + two-peer smoke)
#   ./run-s3.sh smoke      # the two-peer loopback smoke only
#   ./run-s3.sh selftest   # the offline foundation self-test only
#
# ⛔ THE SELFTEST STEP IS THE ONLY THING THAT MEASURES §1.4's PD-2 GATE. That rule — a
# handler's own grant decides an outbound sub-dispatch on all four dimensions, and a
# target-minted credential relaxes Dimension 4 and only Dimension 4 — has NO wire-observable
# surface: §6.8 says the defect is wire-invisible, "both readings produce a well-formed
# response and differ only in which authority was consulted". The oracle's
# `dispatch_outbound_reentry` check going green is NOT evidence for it, and the pinned
# 778-check set drives no ambient and no bypass probe at all. Deleting this step does not turn
# a number red; it SILENTLY STOPS MEASURING A SECURITY RULE.
#
# EVERY rc REACHES A CONDITION HERE. `set -e` plus `make`'s own exit status is what reads
# them: `make selftest` greps the log for `SELFTEST: PASS`, so a FAIL fails the target, and
# the suite's own CHECK-COUNT FLOOR (test/s3_selftest.apl, SelfMain) fails it again if a test
# function is silently dropped while the marker still prints. A step whose exit code is
# printed and not tested is a gate that cannot go red.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
IMAGE="entity-core-keystone/apl-toolchain:latest"
WORKDIR="/work/protocol-generator/apl"

run() {
  podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none -v "$REPO_ROOT":/work -w "$WORKDIR" "$IMAGE" \
    bash -lc "$*"
}

case "${1:-all}" in
  smoke)    run "make smoke" ;;
  selftest) run "make selftest" ;;
  *)        run "make clean >/dev/null 2>&1; make s3" ;;
esac
