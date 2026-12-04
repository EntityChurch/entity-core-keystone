#!/usr/bin/env bash
# tools/amend-probe/build.sh — build the probe binary into output/amend-probe/bin/amendprobe.
#
# Runs in the go toolchain image, network-less and resource-capped. The tree is mounted
# read-only; a SCRATCH copy of protocol-generator/go/src is made under the build cache and
# the probe's two files are dropped into it (probe/probe_hooks.go → peer/, probe/main.go →
# cmd/amendprobe/), so the go peer itself is never modified. Starts no peer and no listener.
#
#   tools/amend-probe/build.sh
#   IMAGE=localhost/entity-core-keystone/go:latest tools/amend-probe/build.sh
#
# --in-image is the half that runs inside the container.
set -euo pipefail
if [ "${1:-}" = "--in-image" ]; then
    # The cgo CFLAGS in internal/session reach the C-ABI headers by a path relative to the
    # source (../../../../../ffi-generator/c-abi/spec), so the copy keeps the tree's depth.
    S=/build/repo/protocol-generator/go/src
    rm -rf /build/repo && mkdir -p "$S"
    ln -s /work/ffi-generator /build/repo/ffi-generator
    tar -C /work/protocol-generator/go/src --exclude=./output -cf - . | tar -C "$S" -xf -
    cp /work/tools/amend-probe/probe/probe_hooks.go "$S/peer/zz_amend_probe_hooks.go"
    mkdir -p "$S/cmd/amendprobe"
    cp /work/tools/amend-probe/probe/main.go "$S/cmd/amendprobe/main.go"
    cd "$S"
    export GOCACHE=/build/gocache GOPATH=/build/gopath CGO_ENABLED=1 GOWORK=off GOFLAGS=-buildvcs=false
    go vet ./cmd/amendprobe
    go build -o /out/amendprobe ./cmd/amendprobe
    echo "built /out/amendprobe"
    exit 0
fi
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
REPO_ROOT=$ROOT; export REPO_ROOT
. "$ROOT/tools/podman-caps.sh"
IMAGE=${IMAGE:-localhost/entity-core-keystone/go:latest}
OUT=$ROOT/output/amend-probe
mkdir -p "$OUT/bin" "$OUT/build"
# shellcheck disable=SC2086
podman run --rm $PODMAN_RUN_CAPS --network=none --security-opt label=disable \
    -v "$ROOT:/work:ro" -v "$OUT/build:/build" -v "$OUT/bin:/out" \
    "$IMAGE" bash /work/tools/amend-probe/build.sh --in-image
