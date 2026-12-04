#!/usr/bin/env bash
# S3 peer machinery — the two-peer loopback smoke (src/peer/smoke_test.go).
#
# WHY THIS FILE EXISTS. This peer already had the gate below; nothing SWEPT it. The S3
# axis (tools/run-axis-sweep.sh s3) drives `protocol-generator/*/run-s3.sh`, so a peer
# without that exact filename reads as NO-GATE — "a list of tests nobody runs", not a
# peer without tests. Two of this session's defects were dialer bugs the ORACLE cannot
# see (it is always the client), and both were caught by a per-peer gate; the axis is
# where that class is found, so the inventory has to be complete before the coverage
# number means anything. Added 2026-09-08.
#
#   ./run-s3.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"

podman run $PODMAN_RUN_CAPS --rm --security-opt label=disable --network=none \
  -v "$REPO_ROOT":/work:Z \
  entity-core-keystone/go:latest \
  bash -lc 'cd /work/protocol-generator/go/src && CGO_ENABLED=1 GOFLAGS=-mod=mod go test -tags ecseeds ./peer -run 'Smoke' -v -count=1'

# SPIKE tls13 (branch spike/tls13): the host binary's dial probe (spike file §5), go →
# go, over each binding and each spelling of an address. The host is the release build
# (no seeded symbols); each probe prints its one line, and any non-zero exit fails.
PROBE='set -u; cd /work/protocol-generator/go/src
CGO_ENABLED=1 GOWORK=off go build -o /tmp/go-host ./cmd/host || exit 1
fail=0
n=0
for spec in ecs: ecs:ecs:// tls13:tls13:// plain:plain://; do
  ch=${spec%%:*}; scheme=${spec#*:}; n=$((n+1))
  # SPIKE plain: each listener is bounded by timeout and exits on its own; nothing is
  # signalled (and plain is probed beside the other two).
  timeout 15 /tmp/go-host -channel $ch -port 0 >/tmp/listen-$n 2>/dev/null &
  for i in $(seq 100); do grep -q LISTENING /tmp/listen-$n && break; sleep 0.1; done
  port=$(cut -d" " -f2 /tmp/listen-$n)
  /tmp/go-host -dial-probe ${scheme}127.0.0.1:$port || fail=1
done
wait
exit $fail'
podman run $PODMAN_RUN_CAPS --rm --security-opt label=disable --network=none \
  -v "$REPO_ROOT":/work:Z \
  entity-core-keystone/go:latest \
  bash -lc "$PROBE"
