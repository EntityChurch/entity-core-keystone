#!/usr/bin/env bash
# entity-core-protocol-smalltalk — S3 peer machinery gate: the peer-layer foundation self-test
# + the two-peer loopback smoke, container-bound and sealed-offline (--network=none).
# Loopback is intra-container 127.0.0.1, which works under --network=none — so the WHOLE S3
# gate stays dependency-sealed and offline (no reference peer needed; Pharo owns the sockets +
# the single-event-loop + crypto in-process via UFFI — A-ST native_sockets / in_process_ffi;
# NO co-process daemon, contrast Rexx).
#
#   ./run-s3.sh            # the full S3 gate: make s3 (selftest + handler-resolution + pd2 + smoke)
#   ./run-s3.sh smoke      # the two-peer loopback smoke only
#   ./run-s3.sh selftest   # the peer-layer foundation self-test only
#   ./run-s3.sh pd2        # the §1.4 PD-2 outbound sub-dispatch gate only
#
# EVERY rc REACHES THE CALLER. `make` stops at the first failing recipe and its status crosses
# `bash -lc` → `podman run` → this script's `set -e`, so a red PD-2 case fails the S3 gate. A
# step whose exit code is PRINTED and not TESTED is a gate that cannot go red — the shape this
# peer is named for in the sweep recipe, where sibling make targets each printed their own
# "FAILED" verdict while nothing read it and the target exited 0. The PD-2 step matters most
# here because it is the ONLY thing that measures §1.4's gate: the defect is wire-invisible, so
# no census reports its absence (and tests/pd2.sh carries a pass-count FLOOR as well, because an
# exit code cannot notice a test that was deleted rather than broken).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
IMAGE="entity-core-keystone/pharo-toolchain:latest"
WORKDIR="/work/protocol-generator/smalltalk"

run() {
  podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none -v "$REPO_ROOT":/work -w "$WORKDIR" "$IMAGE" \
    bash -lc "$*"
}

case "${1:-all}" in
  smoke)    run "make smoke" ;;
  selftest) run "make selftest" ;;
  pd2)      run "make pd2" ;;
  *)        run "make s3" ;;
esac
