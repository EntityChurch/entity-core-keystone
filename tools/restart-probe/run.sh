#!/usr/bin/env bash
# Restart probe (F271): does a peer that keeps its key across a restart re-admit a
# capability it revoked before the restart? Not a gate; a reproducible measurement.
#
#   tools/restart-probe/run.sh            # against the generated rust peer (prebuilt host)
#
# Steps: build the probe (Go, pinned image; reuses the peer-contract driver's wire.go) →
# run it in the rust toolchain image, which starts the peer under --name, takes a session
# token T, revokes T, presents T (expect 403), restarts the peer under the same --name,
# presents T again. Speaks the pre-channel framing the peer-contract driver speaks, so it
# reaches the .31-pinned peers, not the .33 rows.
set -euo pipefail
cd "$(dirname "$0")/../.."
. tools/podman-caps.sh
GO_IMAGE="${GO_IMAGE:-entity-core-keystone/go:latest}"
B=output/restart-probe/src; rm -rf "$B"; mkdir -p "$B"
cp tools/restart-probe/main.go tools/peer-contract/driver/wire.go tools/peer-contract/driver/go.mod "$B/"
podman run $PODMAN_RUN_CAPS --rm --network=none --security-opt label=disable \
  -v "$PWD":/work:Z -w "/work/$B" \
  -e CGO_ENABLED=0 -e GOFLAGS= -e GOWORK=off -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/gopath \
  "$GO_IMAGE" go build -o /work/output/restart-probe/probe .
[ -x protocol-generator/rust/target/release/entity-peer-host ] || { echo "build the rust host first (protocol-generator/rust/run-s4.sh)" >&2; exit 2; }
podman run $PODMAN_RUN_CAPS --rm --network=none --security-opt label=disable \
  -v "$PWD":/work:Z entity-core-keystone/rust-toolchain:latest sh /work/tools/restart-probe/run-rust-inner.sh
