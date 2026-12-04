#!/bin/sh
# Build the TEST-ONLY seeded codec the selftest's session known-answer rows need.
#
# The session KAT (protocol-generator/shared/test-vectors/session/) fixes every ephemeral,
# so it can be replayed only through the C-ABI's seeded constructor
# (`ec_session_new_seeded`, `ec_session_test_split_keys`), which a release
# libentitycore_codec MUST NOT export (C-ABI §4.7). This builds the Rust implementation
# with its `test-seeds` feature into this peer's own .lake/ (gitignored), from the same
# source and the same Cargo.lock as the release library the peer links. Nothing is written
# outside .lake/: the ffi-generator tree is only read.
#
# The peer never sees this library: the host runs against the release build at /codec,
# where the shim's weak references to the seeded symbols resolve to nothing. Only
# run-s2.sh / run-s3.sh put it first on LD_LIBRARY_PATH, for the selftest alone.
#
# Needs network once (crates.io, every crate pinned by Cargo.lock checksum), like the
# release codec build it mirrors.
set -eu
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
exec timeout 1800 podman run $PODMAN_RUN_CAPS --rm --security-opt label=disable \
  -v "$REPO_ROOT":/work:Z \
  -w /work/ffi-generator/c-abi/entity-core-codec-ffi-rust \
  -e CARGO_TARGET_DIR=/work/protocol-generator/lean/.lake/codec-seeds \
  localhost/entity-core-keystone/cargo:latest \
  cargo build --release --locked --features test-seeds
