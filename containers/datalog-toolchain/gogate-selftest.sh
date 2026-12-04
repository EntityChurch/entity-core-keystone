#!/usr/bin/env bash
# GO-gate self-test — baked into the datalog-toolchain image build (and runnable
# standalone in the image). Asserts the S1 feasibility gate for the Datalog peer
# (protocol-generator/datalog/) in its FAITHFUL host: Rust + Ascent (embedded
# bottom-up Datalog) + libentitycore_codec (the C-ABI codec/crypto seam):
#
#   1. The Ascent engine evaluates a RECURSIVE §5.5 delegation-closure rule to
#      fixpoint (bottom-up, set-oriented, terminating — the SecPAL/Binder shape).
#   2. The host reaches libentitycore_codec — an ec_sha256("abc") known-answer test.
#   3. An 8-bit-clean TCP echo incl. 0x00 / 0xFF (host-owned binary transport).
#
# FATAL (exit 1) on any failure: the image is valid only if all three pass. The
# checks live in the Rust binary (containers/datalog-toolchain/gogate/) so the gate
# runs in the exact substrate the peer will use.
set -eu

GOGATE_DIR="${GOGATE_DIR:-/opt/gogate}"
export ENTITY_CODEC_DIR="${ENTITY_CODEC_DIR:-/opt/entity-codec}"
export LD_LIBRARY_PATH="${ENTITY_CODEC_DIR}:${LD_LIBRARY_PATH:-}"

echo "== building GO-gate crate (cargo, fetches the LOCKED ascent 0.8.0 set) =="
cd "$GOGATE_DIR"
# --locked ON BOTH ARMS, and that is the fix rather than a style preference. This read
# `cargo build --release --offline || cargo build --release`: the fallback resolved the
# transitive set FRESH from crates.io on every cold build, so the versions were whatever
# the registry held that day. `ascent = "=0.8.0"` is an exact pin on the LIBRARY and says
# nothing about its macro sibling, so when `ascent_macro 0.8.1` published, cargo paired a
# 0.8.1 macro with a 0.8.0 library and the expansion referenced
# `ascent::internal::run_rule` — a symbol that does not exist in 0.8.0. The recipe had not
# changed; the registry had. Cargo.lock (derived at image build from the peer's committed
# lock by derive-gogate-lock.py — the whole ascent family at 0.8.0) sits beside this crate,
# and --locked makes a drifted lock a BUILD FAILURE instead of a silent re-resolution.
cargo build --release --offline --locked 2>/dev/null || cargo build --release --locked

echo "== running GO-gate =="
exec ./target/release/datalog-gogate
