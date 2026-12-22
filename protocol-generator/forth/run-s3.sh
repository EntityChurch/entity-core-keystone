#!/usr/bin/env bash
# entity-core-protocol-forth — S3 peer machinery gate: the peer-layer foundation self-test
# + the two-peer loopback smoke, container-bound and sealed-offline (--network=none).
# Loopback is intra-container 127.0.0.1, which works under --network=none — so the WHOLE S3
# gate stays dependency-sealed and offline (no reference peer needed; unlike Rexx there is no
# co-process daemon — gforth owns the sockets + select loop + crypto in-process, A-FT-008).
#
#   ./run-s3.sh            # the full S3 gate: make s3 (selftest + pd2 + smoke 6/6)
#   ./run-s3.sh smoke      # the two-peer loopback smoke only (6/6)
#   ./run-s3.sh selftest   # the peer-layer foundation self-test only
#   ./run-s3.sh pd2        # §1.4's PD-2 outbound sub-dispatch gate only
#
# ⛔ `pd2` IS THE ONLY THING THAT MEASURES §1.4's PD-2 GATE. §6.8 says the defect is
# WIRE-INVISIBLE in terms — "both readings produce a well-formed response and differ only in
# which authority was consulted" — so run-s4.sh's dispatch_outbound_* checks going green is NOT
# evidence for it, and arc-probe files that arm under `notDriven` because it needs a second
# peer. Dropping this step does not turn a number red; it silently stops measuring a security
# rule. It is a prerequisite of `make s3`, so make reads its exit code; test/pd2.fs exits
# non-zero on a failing case AND on a case count below its own declared floor.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
IMAGE="entity-core-keystone/forth-toolchain:latest"
WORKDIR="/work/protocol-generator/forth"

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
