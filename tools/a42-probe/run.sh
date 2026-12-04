#!/usr/bin/env bash
# run.sh — build a42-probe from a clean archive of entity-core-go at the PINNED oracle ref and drive
# -42-A DRAFT 3 §4's rows (what a responder answers before establishment) against a peer.
#
#   tools/a42-probe/run.sh                  # reference peer (entity-core-go @ the ref)
#   tools/a42-probe/run.sh go haskell lean  # generated peers, each through its own run-s4.sh
#
# A probe, not a gate: it never enters a conformance number. It exists because the pinned check
# set has no check for these rows (arch -02-d §0) and go's oracle checks have not landed. Built
# the way k-probe is built: a file dropped into go's cmd/internal/validate at the pinned ref, so
# its transport is the oracle's. Reports land in output/scratch/a42/<peer>.json (gitignored).
set -euo pipefail
cd "$(dirname "$0")/../.."
REPO="$PWD"
. tools/podman-caps.sh
GO_REPO="${GO_REPO:-$REPO/../entity-core-go}"
GO_IMAGE="${GO_IMAGE:-entity-core-keystone/go:latest}"
ORACLE_SUB="${ORACLE_SUB:-s4-oracles}"
REF="${REF:-$(awk -F'= *' '/^ref/{print $2; exit}' "output/$ORACLE_SUB/PROVENANCE.txt" | awk '{print $1}')}"
SRC="$REPO/output/scratch/a42-src"
OUT="$REPO/output/scratch/a42"
mkdir -p "$OUT"

rm -rf "$SRC"; mkdir -p "$SRC"
git -C "$GO_REPO" archive "$REF" | tar -x -C "$SRC"
rm -f "$SRC/mise.toml"
cp tools/a42-probe/a42_probe.go "$SRC/cmd/internal/validate/zz_a42_probe.go"
mkdir -p "$SRC/cmd/a42-probe" && cp tools/a42-probe/main/main.go "$SRC/cmd/a42-probe/main.go"
echo "a42-probe: building at entity-core-go $REF"
podman run $PODMAN_RUN_CAPS --rm --security-opt label=disable -v "$SRC":/src:Z -w /src \
  -e CGO_ENABLED=0 -e GOFLAGS= -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/gopath "$GO_IMAGE" sh -c '
    export GOWORK=off
    for m in core ext cmd; do (cd /src/$m && go mod tidy); done
    unset GOWORK; cd /src/cmd
    go vet ./internal/validate/ >/dev/null 2>&1 || true
    go build -o /src/_out/a42-probe ./a42-probe && go build -o /src/_out/entity-peer ./entity-peer'
cp "$SRC/_out/a42-probe" "$REPO/output/$ORACLE_SUB/a42-probe"

if [ $# -eq 0 ]; then
  echo "=== reference (entity-core-go @ ${REF:0:12}) ==="
  podman run $PODMAN_RUN_CAPS --rm --network=none --security-opt label=disable \
    -v "$REPO":/work:Z -v "$SRC/_out":/bin2:Z -w /work -e HOME=/tmp "$GO_IMAGE" sh -c '
      mkdir -p /tmp/.entity/peers/conformance
      printf "%s\n%s\n%s\n" "-----BEGIN ENTITY PRIVATE KEY-----" "ERERERERERERERERERERERERERERERERERERERERERE=" "-----END ENTITY PRIVATE KEY-----" > /tmp/.entity/peers/conformance/keypair
      /bin2/entity-peer --addr 127.0.0.1:7781 --name conformance --seed-policy-file /work/protocol-generator/shared/seed-policy/examples/debug-open.json >/tmp/p.out 2>/tmp/p.err &
      for i in $(seq 1 100); do grep -q "Ready to accept" /tmp/p.err 2>/dev/null && break; sleep 0.1; done
      grep -q "Ready to accept" /tmp/p.err || { echo "reference peer did not start"; cat /tmp/p.err; exit 0; }
      /bin2/a42-probe -addr 127.0.0.1:7781 -peer reference -json-out /work/output/scratch/a42/reference.json'
  exit 0
fi

for peer in "$@"; do
  h="protocol-generator/$peer/run-s4.sh"
  [ -f "$h" ] || { echo "a42-probe: no harness for $peer — NOT MEASURED" >&2; continue; }
  rm -f "$OUT/$peer.json"
  echo "=== $peer ==="
  args=(-json-out "/work/output/scratch/a42/$peer.json" -peer "$peer")
  if grep -vE '^[[:space:]]*#' "$h" | grep -q 'podman run'; then
    SESSION=1 ORACLE="/work/output/$ORACLE_SUB/a42-probe" bash "$h" "${args[@]}" || true
  else
    img="$(grep -oE 'entity-core-keystone/[A-Za-z0-9._-]+:latest' "$h" | head -1 || true)"
    [ -n "$img" ] || { echo "a42-probe: $peer is container-only and names no image — NOT MEASURED" >&2; continue; }
    podman run $PODMAN_RUN_CAPS --rm --network=none --security-opt label=disable \
      -v "$REPO":/work:Z -w /work -e SESSION=1 -e ORACLE="/work/output/$ORACLE_SUB/a42-probe" \
      "$img" bash "/work/$h" "${args[@]}" || true
  fi
  [ -f "$OUT/$peer.json" ] || echo "a42-probe: $peer wrote no report — NOT MEASURED" >&2
done
