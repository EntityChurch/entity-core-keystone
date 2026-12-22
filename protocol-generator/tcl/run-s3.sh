#!/usr/bin/env bash
# S3 peer machinery — the peer-layer foundation self-test + the two-peer loopback
# smoke, container-bound and sealed-offline (--network=none). Loopback is
# intra-container localhost (127.0.0.1), which works under --network=none — so the
# WHOLE S3 gate stays dependency-sealed and offline.
#
#   ./run-s3.sh            # the full S3 gate: make s3 (selftest + pd2 + smoke)
#   ./run-s3.sh smoke      # the two-peer loopback smoke only (13/13)
#   ./run-s3.sh selftest   # the peer-layer foundation self-test only (26/26)
#   ./run-s3.sh pd2        # the §1.4 PD-2 outbound sub-dispatch gate only
#
# EVERY rc REACHES THE CALLER. `make` stops at the first failing recipe and its status
# crosses `bash -lc` → `podman run` → this script's `set -e`, so a red PD-2 case fails the
# S3 gate. A step whose exit code is printed and not tested is a gate that cannot go red —
# the shape recorded on `smalltalk`, whose sibling make targets each printed their own
# "FAILED" verdict while nothing read it and the target exited 0. The PD-2 step is the one
# that matters most here, because it is the ONLY thing that measures §1.4's gate: the
# defect is wire-invisible, so no census reports its absence.
#
# The single-threaded chan-event/vwait event loop (profile [async]) makes the §4.8
# store-safety MUST structural — there is no concurrency to race. Crypto (Ed25519 +
# SHA) crosses the C-ABI via the shim (make shim rebuilds it); everything else is
# pure Tcl in-repo (zero runtime package deps).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
IMAGE="entity-core-keystone/tcl-toolchain:latest"
WORKDIR="/work/protocol-generator/tcl"

run() {
  podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none -v "$REPO_ROOT":/work -w "$WORKDIR" "$IMAGE" \
    bash -lc "$*"
}

case "${1:-all}" in
  smoke)    run "make smoke" ;;
  selftest) run "make selftest" ;;
  pd2)      run "make pd2" ;;
  *)        run "make clean >/dev/null 2>&1; make s3" ;;
esac
