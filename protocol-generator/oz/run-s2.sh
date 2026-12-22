#!/usr/bin/env bash
# S2 codec conformance + the §1.4 PD-2 unit gate — container-bound, sealed-offline
# (--network=none). Builds the entity-codec-daemon (+ libentitycore_codec if absent),
# runs the pinned v0.8.0 corpus gate (71/71 byte-identical) through the hand-rolled Oz
# harness, then the PD-2 gate (test/pd2.oz).
#
#   ./run-s2.sh          # both gates: make s2 (corpus) && make pd2 (§1.4 PD-2)
#
# WHY PD-2 RIDES THIS HARNESS. §1.4's outbound sub-dispatch gate has NO wire-observable
# surface — §6.8: "the defect is wire-invisible, because both readings produce a
# well-formed response and differ only in which authority was consulted" — so a
# conformance number cannot measure it and it ships with an executable gate or it does
# not ship. This peer has no `run-s3.sh` (one of seven without one), and a make target
# nothing invokes is decoration, so the gate rides the harness the cohort sweep actually
# runs for `oz`.
#
# TWO MAKE RUNS, NOT TWO GOALS, AND `&&` RATHER THAN A WRAPPER: the exit code of each is
# tested, and `make s2 pd2` under some future `-j` could interleave two ozengine runs and
# two daemon builds. The authorities differ and stay separately readable in the output —
# the corpus gate answers to ARCHITECTURE (a vendored digest-pinned fixture corpus), the
# PD-2 gate to US (impl-internal assertions, GUIDE-CONFORMANCE §7.0 row 3, NOT
# conformance). Each prints its own case count, because "all green" and "nothing ran"
# print the same string without one.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
IMAGE="entity-core-keystone/mozart-toolchain:latest"
WORKDIR="/work/protocol-generator/oz"

podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none -v "$REPO_ROOT":/work -w "$WORKDIR" "$IMAGE" \
  bash -lc "make s2 && make pd2"
