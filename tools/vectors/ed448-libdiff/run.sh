#!/bin/sh
# What common Ed448 libraries answer on the ed448-strict corpus (the table in its README).
# Run from the repo root. Reads ../entity-core-go and ../entity-core-py READ-ONLY: the go
# harness also drives go's seat verifier (core/crypto Verify), and the py harness py's
# (verify_for_key_type). Outputs land in output/scratch/ed448-libdiff/ only.
set -eu
CAPS="--memory=4g --memory-swap=4g --pids-limit=2048"
W=output/scratch/ed448-libdiff
mkdir -p "$W"
cp protocol-generator/shared/test-vectors/ed448-strict/ed448-strict-vectors.json "$W/vectors.json"
cp -r tools/vectors/ed448-libdiff/go tools/vectors/ed448-libdiff/rs tools/vectors/ed448-libdiff/py_diff.py "$W/"
echo "== go: circl, and go's seat"
podman run --rm $CAPS --security-opt label=disable -e GOWORK=off -e GOFLAGS=-mod=mod -e GOMODCACHE=/work/.modcache -e GOCACHE=/work/.gocache \
  -v "$PWD/$W:/work:Z" -v "$PWD/../entity-core-go:/go-src:ro,z" -w /work/go \
  localhost/entity-core-keystone/go:latest sh -c 'go mod tidy >/dev/null 2>&1; go run . /work/vectors.json'
echo "== py: OpenSSL through cryptography, and py's seat"
podman run --rm $CAPS --security-opt label=disable -v "$PWD/$W:/work:Z" -v "$PWD/../entity-core-py:/py-src:ro,z" \
  -e PYTHONPATH=/py-src/packages/entity-core/src -w /work --entrypoint python3 \
  localhost/entity-core-py:latest py_diff.py vectors.json
echo "== rust: ed448-goldilocks 0.14.0-pre.15 (rust's seat calls it with nothing in front)"
podman run --rm $CAPS --security-opt label=disable -e CARGO_HOME=/work/.cargo -e CARGO_TARGET_DIR=/work/target -v "$PWD/$W:/work:Z" -w /work/rs \
  localhost/entity-core-rust-toolchain:latest sh -c 'cargo run -q --release -- /work/vectors.json'
