#!/usr/bin/env bash
# S3 gate runner — container-bound, sealed-offline (--network=none), capped. The AUTHORED
# LOGIC this peer cannot get a conformance number for, plus the offline KATs whose accept
# paths the live oracle does not reach.
#
#   1. THE PD-2 GATE (make pd2kat) — §1.4's check_permission before a locally-originated
#      sub-dispatch leaves the peer.
#
#      ⛔ IT IS THE ONLY THING THAT MEASURES THAT RULE. §6.8 says the defect the gate closes
#      is WIRE-INVISIBLE — "both readings produce a well-formed response and differ only in
#      which authority was consulted" — so the oracle's `dispatch_outbound_reentry` and
#      `t1_2_concurrent_reentry` checks going green is NOT evidence for it, and
#      `tools/arc-probe` files the PD-2 arm under notDriven ("needs a second peer").
#      Deleting this step does not turn a number red; it SILENTLY STOPS MEASURING A
#      SECURITY RULE.
#
#      EVERY rc REACHES A CONDITION. `set -e` here and inside the container body is what
#      makes the step a gate, and PD2_PASS_FLOOR in test/pd2-offline.c is what makes a
#      DELETED case a failure rather than a smaller number nobody reads. A step whose exit
#      code is printed and not tested is a gate that cannot go red — the shape recorded on
#      `smalltalk`, whose sibling make targets each printed their own "FAILED" verdict while
#      nothing read it and the target exited 0.
#
#   2. THE §4.6 / §5.2 OFFLINE KATs (authkat authzkat authzdenykat authzpeerskat treegetkat)
#      — real captured validate-peer frames replayed through the seam's own primitives, plus
#      the two structural KATs for dimensions the oracle has no coverage of.
#
#   3. THE PATCH GATE (make patchlint, via `external`) — prose in a `#X text` comment is CODE
#      in this file format: an unescaped `,` or `;` ends the record and Pd dispatches the
#      remainder as messages at load time.
#
#   ./run-s3.sh          # every gate above
#   ./run-s3.sh pd2       # the PD-2 gate alone
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
IMAGE="entity-core-keystone/puredata-toolchain:latest"
WORKDIR="/work/protocol-generator/pd"
MODE="${1:-gates}"

run() {
  podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none \
    -e MODE="$MODE" -v "$REPO_ROOT":/work -w "$WORKDIR" "$IMAGE" bash -lc "$1"
}

run '
  set -e
  echo "== S3 gate 1: the PD-2 outbound sub-dispatch gate (make pd2kat) =="
  make pd2kat

  if [ "$MODE" = "pd2" ]; then exit 0; fi

  echo
  echo "== S3 gate 2: the offline KATs (the accept paths the live oracle does not reach) =="
  make authkat
  make authzkat
  make authzdenykat
  make authzpeerskat
  make treegetkat
'
