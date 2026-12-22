#!/usr/bin/env bash
# S3 smoke gate — the Datalog peer's live wire surface. Container-bound
# (datalog-toolchain), CAPPED ($PODMAN_RUN_CAPS), OFFLINE (--network=none). Two legs,
# both inside ONE capped container run (the Go entity-peer is a fedora:43 ELF that runs
# in the same image + loopback namespace, so the run stays sealed-offline):
#
#   LEG 0 — the §1.4 PD-2 gate (`cargo test --lib pd2_`). ⛔ THIS IS THE ONLY THING THAT
#           MEASURES THAT RULE. §6.8 says the defect is WIRE-INVISIBLE — "both readings
#           produce a well-formed response and differ only in which authority was
#           consulted" — so the oracle's `dispatch_outbound_reentry` and
#           `t1_2_concurrent_reentry` checks going green is NOT evidence for it, and
#           `tools/arc-probe` files the PD-2 arm under `notDriven` because driving it on
#           the wire needs a second peer. Deleting this step does not turn a number red;
#           it SILENTLY STOPS MEASURING A SECURITY RULE.
#           EVERY rc REACHES A CONDITION, AND SO DOES THE COUNT. A step whose exit code is
#           printed and not tested is a gate that cannot go red; a step that only tests the
#           exit code passes when the filter selects ZERO tests. Both are asserted below.
#   LEG 1 — loopback gate (deterministic, in-tree): two Datalog peers over real TCP →
#           §4.1 handshake BOTH legs + AUTHORIZED 404 + 8-way request_id demux (N7) +
#           teardown. The Ascent §5/§6.6 authority interior is load-bearing end-to-end.
#           This is `cargo test --test loopback`.
#   LEG 2 — cross-impl interop: the Datalog peer (INITIATOR) dials the reference
#           `entity-core-go entity-peer` (RESPONDER, -open-access -validate) and
#           completes the handshake + an authorized 404 — proving byte-level wire
#           interop with an independent implementation.
#
# CARGO_TARGET_DIR is container-local (/tmp), NOT the :Z bind mount (A-DL-009: SELinux
# denies ld writing Ascent's proc-macro dylib onto the relabelled volume). Cargo.lock
# persists to the host (a plain file write next to Cargo.toml).
#
#   ./run-s3.sh          # build + all three legs (the S3 gate)
#   ./run-s3.sh pd2      # leg 0 only (the §1.4 PD-2 gate + its floor)
#   ./run-s3.sh loopback # leg 1 only
#   ./run-s3.sh lint     # fmt --check + clippy -D warnings
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
IMAGE="entity-core-keystone/datalog-toolchain:latest"
WORKDIR="/work/protocol-generator/datalog"

run() {
  podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none -v "$REPO_ROOT":/work -w "$WORKDIR" "$IMAGE" \
    bash -lc "export CARGO_TARGET_DIR=/tmp/dl-target; $*"
}

LOOPBACK='cargo test --release --offline --test loopback -- --nocapture'

# LEG 0 — the §1.4 PD-2 suite, with BOTH mechanisms that keep a test step honest: the exit
# code reaches a condition, AND the pass count is compared against a floor. The floor is
# what makes a silently-dropped test fail: `cargo test <filter>` exits 0 when the filter
# selects nothing, so "rc == 0" alone certifies an empty run. Raise PD2_FLOOR when adding a
# `pd2_` test; never lower it to make a red run green.
PD2='
PD2_FLOOR=27
set +e
out=$(cargo test --release --offline --lib pd2_ -- --nocapture 2>&1)
rc=$?
set -e
printf "%s\n" "$out"
if [ "$rc" -ne 0 ]; then
  echo "run-s3: FAIL — the section 1.4 PD-2 suite exited $rc" >&2
  exit 1
fi
n=$(printf "%s\n" "$out" | sed -n "s/^test result: ok\. \([0-9][0-9]*\) passed.*/\1/p" | head -1)
if [ -z "$n" ]; then
  echo "run-s3: FAIL — no PD-2 pass count in the output; the suite did not run" >&2
  exit 1
fi
if [ "$n" -lt "$PD2_FLOOR" ]; then
  echo "run-s3: FAIL — PD-2 floor is $PD2_FLOOR, only $n ran. A dropped check here does" >&2
  echo "        not turn a conformance number red, it stops measuring a security rule." >&2
  exit 1
fi
echo "run-s3: PD-2 gate OK — $n of >= $PD2_FLOOR section 1.4 checks passed."
'

# Leg 2 in-container script: build the peer + interop bin, boot the Go reference peer,
# wait for LISTENING, run the interop driver, tear down.
INTEROP='
set -e
cargo build --release --offline --bin entity-peer-datalog --bin interop >/dev/null
PORT=7601
/work/output/s4-oracles/entity-peer -addr 127.0.0.1:$PORT -open-access -validate >/tmp/ref.out 2>&1 &
REF=$!
trap "kill $REF 2>/dev/null || true" EXIT
for i in $(seq 1 100); do
  ss -ltn 2>/dev/null | grep -q ":$PORT " && break
  kill -0 $REF 2>/dev/null || { echo "reference peer exited early:"; cat /tmp/ref.out; exit 1; }
  sleep 0.1
done
/tmp/dl-target/release/interop --connect 127.0.0.1:$PORT
'

case "${1:-all}" in
  pd2)      run "$PD2" ;;
  loopback) run "$LOOPBACK" ;;
  interop)  run "$INTEROP" ;;
  lint)     run "cargo fmt --check && cargo clippy --release --offline --all-targets -- -D warnings" ;;
  clean)    run "cargo clean" ;;
  *)
    run "cargo build --release --offline && $LOOPBACK"
    run "$PD2"
    run "$INTEROP"
    ;;
esac
