#!/usr/bin/env bash
# S3 peer machinery — the two-peer loopback smoke (src/Smoke.u, driven by the ucm transcript).
#
# WHY THIS FILE EXISTS. This peer already had the gate below; nothing SWEPT it. The S3
# axis (tools/run-axis-sweep.sh s3) drives `protocol-generator/*/run-s3.sh`, so a peer
# without that exact filename reads as NO-GATE — "a list of tests nobody runs", not a
# peer without tests. Two of this session's defects were dialer bugs the ORACLE cannot
# see (it is always the client), and both were caught by a per-peer gate; the axis is
# where that class is found, so the inventory has to be complete before the coverage
# number means anything. Added 2026-09-08.
#
# THE SUCCESS MARKER IS THE RENDERED RESULT, NOT THE WORD "PASS". A ucm transcript ECHOES
# ITS OWN SOURCE, so grepping the output for PASS/FAIL matches the checker's own definition
# and is green whatever happened (the standing lesson from the 2026-09-02 S2 sweep). The
# transcript ends `run smokeMain` -> "SMOKE 32/32"; that string is the verdict.
#
# ⛔ THE COUNT IS THE FLOOR, AND IT IS THE ONLY THING MEASURING §1.4's PD-2 GATE.
# `SMOKE_EXPECTED` is an EXACT match, not a ">= 8": 21 of the 32 cases are the local PD-2
# unit suite, whose defect class is WIRE-INVISIBLE (§6.8 — "both readings produce a
# well-formed response and differ only in which authority was consulted"), so the oracle's
# `dispatch_outbound_*` checks going green is NOT evidence for them and no census can stand
# in. Silently dropping one would leave a smaller count that a `>=` test or a bare
# "no FAIL" grep would still pass — it would not turn a number red, it would stop measuring
# a security rule. Raising this number is a deliberate act; lowering it needs a reason.
#
#   ./run-s3.sh
set -euo pipefail

SMOKE_EXPECTED="${SMOKE_EXPECTED:-SMOKE 32/32}"

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"

# Every rc reaches a condition: the `&&` chain means a transcript that fails to typecheck, a
# run that produces no verdict, and a verdict short of the floor each exit non-zero through
# podman, and `set -e` stops the script. A step whose result is printed and not tested is a
# gate that cannot go red (the `smalltalk` shape).
podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none \
  -e SMOKE_EXPECTED="$SMOKE_EXPECTED" \
  -v "$REPO_ROOT":/work \
  localhost/entity-core-keystone/unison-toolchain:latest \
  bash -lc 'cd /work/protocol-generator/unison && cp -r transcripts /tmp/s3-tr && ucm transcript /tmp/s3-tr/smoke.md && grep -qF "$SMOKE_EXPECTED" /tmp/s3-tr/smoke.output.md && echo "unison S3 smoke: $SMOKE_EXPECTED"'
