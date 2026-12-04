#!/usr/bin/env bash
# run.sh — build g4-probe from a clean archive of entity-core-go at the PINNED oracle ref
# and drive it: against the reference peer (default, seeded with examples/debug-open.json), or against named generated peers
# through their own run-s4.sh (ORACLE= the probe, the harness otherwise unchanged).
#
# WHY A CLEAN ARCHIVE. g4_probe.go is package `validate`: it reuses the oracle's own wire
# client and token builders, so a result cannot be blamed on a hand-rolled codec. It is
# copied into `git archive <ref>` output under output/scratch/, never into the go tree.
#
#   tools/g4-probe/run.sh                 # reference peer (entity-core-go @ pinned ref)
#   tools/g4-probe/run.sh rust go haskell # generated peers, via their harnesses
#
# Reports: output/scratch/g4/<peer>.json (gitignored). Always exits 0 unless the BUILD fails.
set -euo pipefail
cd "$(dirname "$0")/../.."
REPO="$PWD"
. tools/podman-caps.sh
GO_REPO="${GO_REPO:-$REPO/../entity-core-go}"
GO_IMAGE="${GO_IMAGE:-entity-core-keystone/go:latest}"
REF="${REF:-$(sed -n 's/^ref *= *\([0-9a-f]*\).*/\1/p' tools/oracle-pin.env | tail -1)}"
SRC="$REPO/output/scratch/g4-src"
OUT="$REPO/output/scratch/g4"
mkdir -p "$OUT"

rm -rf "$SRC"; mkdir -p "$SRC"
git -C "$GO_REPO" archive "$REF" | tar -x -C "$SRC"
rm -f "$SRC/mise.toml"
cp tools/g4-probe/g4_probe.go "$SRC/cmd/internal/validate/zz_g4_probe.go"
mkdir -p "$SRC/cmd/g4-probe" && cp tools/g4-probe/main/main.go "$SRC/cmd/g4-probe/main.go"
echo "g4-probe: building at entity-core-go $REF"
podman run $PODMAN_RUN_CAPS --rm --security-opt label=disable -v "$SRC":/src:Z -w /src \
  -e CGO_ENABLED=0 -e GOFLAGS= -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/gopath "$GO_IMAGE" sh -c '
    export GOWORK=off
    for m in core ext cmd; do (cd /src/$m && go mod tidy); done
    unset GOWORK; cd /src/cmd
    go build -o /src/_out/g4-probe ./g4-probe && go build -o /src/_out/entity-peer ./entity-peer'
cp "$SRC/_out/g4-probe" "$REPO/output/s4-oracles/g4-probe"

if [ $# -eq 0 ]; then
  # The reference peer, launched the way the cohort harnesses launch theirs.
  podman run $PODMAN_RUN_CAPS --rm --network=none --security-opt label=disable \
    -v "$REPO":/work:Z -v "$SRC/_out":/bin2:Z -w /work -e HOME=/tmp "$GO_IMAGE" sh -c '
      /bin2/entity-peer --addr 127.0.0.1:7781 --seed-policy-file /work/protocol-generator/shared/seed-policy/examples/debug-open.json >/tmp/p.out 2>/tmp/p.err &
      for i in $(seq 1 100); do grep -q "Ready to accept" /tmp/p.err 2>/dev/null && break; sleep 0.1; done
      grep -q "Ready to accept" /tmp/p.err || { echo "reference peer did not start"; cat /tmp/p.err; exit 0; }
      /bin2/g4-probe -addr 127.0.0.1:7781 -peer "reference(entity-core-go '"$REF"')" -json-out /work/output/scratch/g4/reference.json'
  exit 0
fi

for peer in "$@"; do
  h="protocol-generator/$peer/run-s4.sh"
  [ -f "$h" ] || { echo "g4-probe: no harness for $peer — NOT MEASURED" >&2; continue; }
  echo "=== $peer ==="
  # Harnesses split: some re-exec into their container, some expect to run INSIDE it
  # (f68-probe/run.sh records the split). Discriminate on whether podman is EXECUTED.
  if grep -vE '^[[:space:]]*#' "$h" | grep -q 'podman run'; then
    SESSION=1 ORACLE=/work/output/s4-oracles/g4-probe bash "$h" -json-out "/work/output/scratch/g4/$peer.json" -peer "$peer" || true
  else
    img="$(grep -oE 'entity-core-keystone/[A-Za-z0-9._-]+:latest' "$h" | head -1 || true)"
    [ -n "$img" ] || { echo "g4-probe: $peer is container-only and names no image — NOT MEASURED" >&2; continue; }
    podman run $PODMAN_RUN_CAPS --rm --network=none --security-opt label=disable \
      -v "$REPO":/work:Z -w /work -e SESSION=1 -e ORACLE=/work/output/s4-oracles/g4-probe \
      "$img" bash "/work/$h" -json-out "/work/output/scratch/g4/$peer.json" -peer "$peer" || true
  fi
done
