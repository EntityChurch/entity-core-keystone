#!/usr/bin/env bash
# S3 peer machinery — the two-peer loopback smoke (test/smoke.io + src/smoke-peer.io).
#
# WHY THIS FILE EXISTS. This peer already had the gate below; nothing SWEPT it. The S3
# axis (tools/run-axis-sweep.sh s3) drives `protocol-generator/*/run-s3.sh`, so a peer
# without that exact filename reads as NO-GATE — "a list of tests nobody runs", not a
# peer without tests. Two of this session's defects were dialer bugs the ORACLE cannot
# see (it is always the client), and both were caught by a per-peer gate; the axis is
# where that class is found, so the inventory has to be complete before the coverage
# number means anything. Added 2026-09-08.
#
# WHAT `make pd2` ADDS (2026-09-27, the 0.8.2.25 -> .31 sweep). §1.4's PD-2 gate on the
# outbound sub-dispatch seam is WIRE-INVISIBLE — §6.8: "the defect is wire-invisible,
# because both readings produce a well-formed response and differ only in which authority
# was consulted" — and `tools/arc-probe` files the arm under `notDriven` ("needs a second
# peer"). So run-s4.sh cannot measure it and this step is the only thing that does. It is
# also a prerequisite of `unit` and `s2`, so it cannot rot unrun on either axis.
#
#   ./run-s3.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"

podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none \
  -v "$REPO_ROOT":/work \
  entity-core-keystone/io-toolchain:latest \
  bash -lc 'cd /work/protocol-generator/io && make smoke && make pd2'
