#!/usr/bin/env bash
# run.sh — build k-probe from a clean archive of entity-core-go at the PINNED oracle ref and drive
# core -K DRAFT 2 across a real restart: phase A in one container, phase B in a second, same peer key.
#
#   tools/k-probe/run.sh                  # reference peer (entity-core-go @ the ref)
#   tools/k-probe/run.sh go haskell lean  # generated peers: each harness runs TWICE (A, then B)
#   ORACLE_SUB=s4-oracles-cand tools/k-probe/run.sh ...   # against a candidate pin's ref
#   tools/k-probe/run.sh --to-status go haskell  # also write protocol-generator/<peer>/status/K-PROBE-REPORT.json
#
# --to-status is how the TRACKED report is made, and the only way: tools/kprobe-gate.py (make lint)
# requires one per M1 peer, measured at the pinned oracle commit, HOLDS in both phases.
#
# Why two runs make a restart: every harness provisions the same peer seed under
# `--name conformance` and keeps the tree in memory, so the second run is the same peer key with
# none of the first run's state; the reference peer is launched the same way. The restart is the
# container ending. Phase B refuses to report if the peer id differs.
#
# Reports: output/scratch/kprobe/<peer>.{A,B}.json (gitignored). Always exits 0 unless the BUILD fails.
set -euo pipefail
cd "$(dirname "$0")/../.."
TO_STATUS=0; [ "${1:-}" = "--to-status" ] && { TO_STATUS=1; shift; }
# Any other flag (`--help` included) is refused BEFORE the build: read as a peer name, it started a
# full oracle build and a :Z run over the repo while builders were editing peers (2026-12-07).
for a in "$@"; do case "$a" in -*) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2;; esac; done
REPO="$PWD"
. tools/podman-caps.sh
GO_REPO="${GO_REPO:-$REPO/../entity-core-go}"
GO_IMAGE="${GO_IMAGE:-entity-core-keystone/go:latest}"
ORACLE_SUB="${ORACLE_SUB:-s4-oracles}"
REF="${REF:-$(awk -F'= *' '/^commit/{print $2; exit}' "output/$ORACLE_SUB/PROVENANCE.txt" | awk '{print $1}')}"
SRC="$REPO/output/scratch/kprobe-src"
OUT="$REPO/output/scratch/kprobe"
mkdir -p "$OUT"

rm -rf "$SRC"; mkdir -p "$SRC"
git -C "$GO_REPO" archive "$REF" | tar -x -C "$SRC"
rm -f "$SRC/mise.toml"
cp tools/k-probe/k_probe.go "$SRC/cmd/internal/validate/zz_k_probe.go"
mkdir -p "$SRC/cmd/k-probe" && cp tools/k-probe/main/main.go "$SRC/cmd/k-probe/main.go"
echo "k-probe: building at entity-core-go $REF"
podman run $PODMAN_RUN_CAPS --rm --security-opt label=disable -v "$SRC":/src:Z -w /src \
  -e CGO_ENABLED=0 -e GOFLAGS= -e GOCACHE=/tmp/gocache -e GOPATH=/tmp/gopath "$GO_IMAGE" sh -c '
    export GOWORK=off
    for m in core ext cmd; do (cd /src/$m && go mod tidy); done
    unset GOWORK; cd /src/cmd
    go build -o /src/_out/k-probe ./k-probe && go build -o /src/_out/entity-peer ./entity-peer'
cp "$SRC/_out/k-probe" "$REPO/output/$ORACLE_SUB/k-probe"

if [ $# -eq 0 ]; then
  rm -f "$OUT/reference.state.json" "$OUT/reference.A.json" "$OUT/reference.B.json"
  for phase in A B; do
    echo "=== reference phase $phase ==="
    podman run $PODMAN_RUN_CAPS --rm --network=none --security-opt label=disable \
      -v "$REPO":/work:Z -v "$SRC/_out":/bin2:Z -w /work -e HOME=/tmp -e PHASE="$phase" "$GO_IMAGE" sh -c '
        mkdir -p /tmp/.entity/peers/conformance
        printf "%s\n%s\n%s\n" "-----BEGIN ENTITY PRIVATE KEY-----" "ERERERERERERERERERERERERERERERERERERERERERE=" "-----END ENTITY PRIVATE KEY-----" > /tmp/.entity/peers/conformance/keypair
        /bin2/entity-peer --addr 127.0.0.1:7781 --name conformance --seed-policy-file /work/protocol-generator/shared/seed-policy/examples/debug-open.json >/tmp/p.out 2>/tmp/p.err &
        for i in $(seq 1 100); do grep -q "Ready to accept" /tmp/p.err 2>/dev/null && break; sleep 0.1; done
        grep -q "Ready to accept" /tmp/p.err || { echo "reference peer did not start"; cat /tmp/p.err; exit 0; }
        /bin2/k-probe -addr 127.0.0.1:7781 -peer reference -phase "$PHASE" -state /work/output/scratch/kprobe/reference.state.json -json-out "/work/output/scratch/kprobe/reference.$PHASE.json"'
  done
  exit 0
fi

for peer in "$@"; do
  h="protocol-generator/$peer/run-s4.sh"
  [ -f "$h" ] || { echo "k-probe: no harness for $peer — NOT MEASURED" >&2; continue; }
  rm -f "$OUT/$peer.state.json" "$OUT/$peer.A.json" "$OUT/$peer.B.json"
  for phase in A B; do
    echo "=== $peer phase $phase ==="
    args=(-json-out "/work/output/scratch/kprobe/$peer.$phase.json" -peer "$peer" -phase "$phase" -state "/work/output/scratch/kprobe/$peer.state.json")
    if grep -vE '^[[:space:]]*#' "$h" | grep -q 'podman run'; then
      SESSION=1 ORACLE="/work/output/$ORACLE_SUB/k-probe" bash "$h" "${args[@]}" || true
    else
      img="$(grep -oE 'entity-core-keystone/[A-Za-z0-9._-]+:latest' "$h" | head -1 || true)"
      [ -n "$img" ] || { echo "k-probe: $peer is container-only and names no image — NOT MEASURED" >&2; break; }
      podman run $PODMAN_RUN_CAPS --rm --network=none --security-opt label=disable \
        -v "$REPO":/work:Z -w /work -e SESSION=1 -e ORACLE="/work/output/$ORACLE_SUB/k-probe" \
        "$img" bash "/work/$h" "${args[@]}" || true
    fi
  done
  if [ "$TO_STATUS" = 1 ]; then
    python3 - "$peer" "$REF" "$OUT" <<'PY'
import json, sys, pathlib
peer, ref, out = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
ph = {}
for p in ("A", "B"):
    f = out / f"{peer}.{p}.json"
    if f.exists():
        ph[p] = json.loads(f.read_text())
dst = pathlib.Path("protocol-generator") / peer / "status" / "K-PROBE-REPORT.json"
dst.write_text(json.dumps({"peer": peer, "oracle_commit": ref, "written_by": "tools/k-probe/run.sh --to-status",
                           "phases": ph}, indent=2) + "\n")
print(f"k-probe: wrote {dst} (phases {''.join(sorted(ph))}) at oracle {ref[:12]}")
PY
  fi
done
