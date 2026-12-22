#!/usr/bin/env bash
# Run the keystone peer contract suite against one peer and write its report.
#
#   tools/peer-contract/run.sh <peer>              # report to output/scratch/peer-contract/<peer>/
#   tools/peer-contract/run.sh <peer> --to-status  # report to protocol-generator/<peer>/status/
#
# Steps, each one visible: build the shared driver (Go, pinned image) → the peer's own
# run-contract.sh (its container; builds its bare host and contract host, runs the driver and its
# local tests) → report.py. A bare run never writes the tracked report; publishing one is a
# deliberate --to-status (AGENTS.md: a gate must not rewrite a committed artifact).
#
# A peer is brought up to the contract by giving it: protocol-generator/<peer>/run-contract.sh,
# a contract host (FIXTURE-HOST.md), and the local tests the registry names. Nothing here changes.
#
# WHICH WIRE THE DRIVER SPEAKS — selected per peer, never by trying one and then the other.
# The peer DECLARES it as KPC_WIRE in protocol-generator/<peer>/contract/artifacts.env, and its
# run-contract.sh passes it to the driver as -wire:
#   legacy-0.8.2.31    the raw-frame hello/nonce handshake — a peer whose source is still 0.8.2.31
#   session-0.8.4.11   the §4.0 session: the ecs channel, the responder's hello with its session
#                      proof, then authenticate with ours — a peer whose source speaks it
# The declaration is what the peer's SOURCE speaks, which in a catch-up runs ahead of its
# spec_pin in tools/peer-tiers.tsv (the pin moves only when the catch-up closes). The one
# cross-check: a peer pinned at 0.8.4 or later cannot declare the legacy wire. Absent or unknown
# → refused here, before anything builds.
#
# The driver is ONE Go program for every language. Its session wire's channel is entity-core-go's
# own core/session, from a clean `git archive` of ../entity-core-go (GO_REPO) at the commit
# tools/oracle-pin.env pins — the oracle the peers are measured by — and go.sum pins the rest of
# its closure (golang.org/x/crypto, x/sys). The build fetches those modules, so it is the one
# step here with network; every fetch is verified against go.sum.
set -euo pipefail
cd "$(dirname "$0")/../.."
. tools/podman-caps.sh

PEER="${1:?usage: run.sh <peer> [--to-status]}"
TO_STATUS=0; [ "${2:-}" = "--to-status" ] && TO_STATUS=1
SCRIPT="protocol-generator/$PEER/run-contract.sh"
[ -x "$SCRIPT" ] || { echo "peer-contract: $PEER has no $SCRIPT — not brought up to the contract yet" >&2; exit 2; }

# shellcheck disable=SC1090
. "protocol-generator/$PEER/contract/artifacts.env"
case "${KPC_WIRE:-}" in
  legacy-0.8.2.31|session-0.8.4.11) ;;
  *) echo "peer-contract: $PEER declares KPC_WIRE='${KPC_WIRE:-}' in contract/artifacts.env — must be legacy-0.8.2.31 or session-0.8.4.11 (no default)" >&2; exit 2;;
esac
PIN_SPEC="$(awk -F'\t' -v p="$PEER" '$1==p{print $4}' tools/peer-tiers.tsv)"
case "$PIN_SPEC" in
  0.8.2.*|"") ;;
  *) [ "$KPC_WIRE" = session-0.8.4.11 ] || { echo "peer-contract: $PEER is pinned at $PIN_SPEC but declares $KPC_WIRE" >&2; exit 2; };;
esac
echo "peer-contract: $PEER speaks $KPC_WIRE (spec_pin ${PIN_SPEC:-none})"

GO_IMAGE="${GO_IMAGE:-entity-core-keystone/go:latest}"
GO_REPO="${GO_REPO:-$PWD/../entity-core-go}"
GO_REF="$(awk -F'= *' '/^commit/{print $2; exit}' tools/oracle-pin.env | awk '{print $1}')"
[ -n "$GO_REF" ] || { echo "peer-contract: no commit in tools/oracle-pin.env" >&2; exit 3; }
mkdir -p output/peer-contract
rm -rf output/peer-contract/entity-core-go && mkdir -p output/peer-contract/entity-core-go
git -C "$GO_REPO" archive "$GO_REF" core | tar -x -C output/peer-contract/entity-core-go
echo "peer-contract: building the driver (channel: entity-core-go core/session @ $GO_REF)"
podman run $PODMAN_RUN_CAPS --rm --security-opt label=disable \
  -v "$PWD":/work:Z -w /work/tools/peer-contract/driver \
  -e CGO_ENABLED=0 -e GOFLAGS=-mod=readonly -e GOWORK=off -e GOTOOLCHAIN=local \
  -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/gopath \
  "$GO_IMAGE" go build -trimpath \
    -ldflags "-X 'main.sessionImpl=entity-core-go/core/session@$GO_REF'" \
    -o /work/output/peer-contract/kpc-driver .

OUT="output/scratch/peer-contract/$PEER"
rm -rf "$OUT" && mkdir -p "$OUT"
echo "peer-contract: $SCRIPT"
OUT="$OUT" "$SCRIPT"

DEST="$OUT/KEYSTONE-PEER-REPORT.json"
[ "$TO_STATUS" = 1 ] && DEST="protocol-generator/$PEER/status/KEYSTONE-PEER-REPORT.json"
PLANTS=()
[ -f "protocol-generator/$PEER/status/KEYSTONE-PEER-PLANTS.json" ] && PLANTS=(--plants "protocol-generator/$PEER/status/KEYSTONE-PEER-PLANTS.json")
ARTS=()
for a in $KPC_ARTIFACTS; do ARTS+=(--artifact "$a"); done
python3 tools/peer-contract/report.py --peer "$PEER" --cases "$OUT/cases.json" --local "$OUT/local.txt" \
  --image "$KPC_IMAGE" "${ARTS[@]}" "${PLANTS[@]}" --out "$DEST"
