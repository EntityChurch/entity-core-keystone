#!/usr/bin/env bash
# S3 peer machinery — the S3 verdict-core faithfulness selftest (lake exe selftest).
#
# WHY THIS FILE EXISTS. This peer already had the gate below; nothing SWEPT it. The S3
# axis (tools/run-axis-sweep.sh s3) drives `protocol-generator/*/run-s3.sh`, so a peer
# without that exact filename reads as NO-GATE — "a list of tests nobody runs", not a
# peer without tests. Two of this session's defects were dialer bugs the ORACLE cannot
# see (it is always the client), and both were caught by a per-peer gate; the axis is
# where that class is found, so the inventory has to be complete before the coverage
# number means anything. Added 2026-09-08.
#
# The exit code AND the row count are asserted (selftest-floor.sh, where the floor
# lives): a selftest whose rows were deleted exits 0. R-W, 2026-10-01.
#
#   ./run-s3.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"

podman run $PODMAN_RUN_CAPS --rm --security-opt label=disable --network=none \
  -v "$REPO_ROOT":/work:Z \
  -v "$REPO_ROOT/ffi-generator/c-abi/entity-core-codec-ffi-rust/target/release":/codec:z,ro \
  -e LD_LIBRARY_PATH=/codec -e SELFTEST_FLOOR="${SELFTEST_FLOOR:-}" \
  localhost/entity-core-keystone/lean-toolchain:latest \
  bash -lc 'cd /work/protocol-generator/lean && lake build selftest && S=.lake/codec-seeds/release && { [ -f "$S/libentitycore_codec.so" ] || { echo "run-s3: ERROR the seeded test codec is not built: run ./build-seeded-codec.sh first" >&2; exit 2; }; } && LD_LIBRARY_PATH="$S:/codec" sh ./selftest-floor.sh .lake/build/bin/selftest'
