#!/usr/bin/env bash
# run-s2.sh — S2 (codec / crypto-agility) gate for the asm-arm64 peer.
#
# WHY THIS FILE EXISTS. This peer had a real, substantial codec test surface and no
# entry point on the swept path, so tools/run-s2-sweep.sh reported it NO-GATE and the
# standing explanation was "the hand-authored peers probably have no separate codec
# suite". That was a hypothesis, and it was wrong: it carries a live FFI seam KAT and the
# only regression guard in the tree for the §5.2 `peers` grant dimension. Both had
# simply never been wired to a cohort runner.
#
# The two gates. NOTE this peer has NO native codec.s -- unlike asm-x86_64 it uses the
# FFI codec for the whole canonical-CBOR surface, so there is no `diff` differential to
# run and ffi-smoke IS the codec gate. Saying that explicitly matters: a smaller gate
# here is a property of the peer, not an omission in this script.
#   ffi-smoke        the asm -> C-ABI seam itself (ec_sha256 KAT). If this is red the
#                    peers-scope gate below is measuring nothing.
#   peers-scope-test the §5.2 `peers` grant dimension, which the conformance oracle has
#                    ZERO vectors for (shared/findings/peers-grant-dimension-oracle-gap.md).
#
# Invoke from the HOST, like every sibling:
#   ./run-s2.sh
# It relaunches itself inside the asm-arm64-toolchain container. INCONTAINER=1 skips
# the relaunch. A run-s2.sh that only works inside the container is the prolog trap:
# a host sweep gets `as: command not found`, which reads as a broken toolchain and
# points the reader at the tree instead of at the invocation.
set -euo pipefail

if [ "${INCONTAINER:-0}" != "1" ]; then
  HOSTREPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  . "$HOSTREPO/tools/podman-caps.sh"
  exec podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none \
    -e INCONTAINER=1 \
    -v "$HOSTREPO":/work -w /work/protocol-generator/asm-arm64 \
    entity-core-keystone/asm-arm64-toolchain:latest \
    bash /work/protocol-generator/asm-arm64/run-s2.sh "$@"
fi

cd "$(dirname "${BASH_SOURCE[0]}")"

echo "=============================================================="
echo " S2 codec gate — entity-core-protocol-asm-arm64"
echo "=============================================================="
${CC:-cc} --version 2>/dev/null | head -1 || true
echo

rc_all=0
run_gate() {
  local name="$1"
  echo "── ${name} ──"
  # No pipe: `make ... | tail` would report tail's status, which is the defect that
  # once made a five-peer verification loop print rc=0 for two peers that had failed.
  set +e
  make "$name"
  local rc=$?
  set -e
  echo "    ${name}: rc=${rc}"
  [ "$rc" -ne 0 ] && rc_all=1
  echo
  return 0
}

run_gate ffi-smoke
run_gate peers-scope-test

# pd2-test — §1.4's PD-2 gate on the outbound sub-dispatch seam (the 0.8.2.25 → 0.8.2.31 sweep,
# recipe R16). THIS IS THE ONLY THING THAT MEASURES THE RULE: the defect it guards is
# wire-invisible (§6.8), and the pinned 778-check set declares one positive check on the seam, so
# deleting this step turns no census number red — it silently stops measuring a security rule.
# It rides the S2 harness because this peer has NO run-s3.sh (recipe C17); the authorities stay
# separately readable — this step's own rc/count line is printed apart from the codec gates.
#
# It carries BOTH of R16's mechanisms (recipe C10). The exit code catches a case that BREAKS;
# this floor catches a case that is DELETED, which leaves the binary exiting 0 with nothing red.
# The binary prints `pd2-test: CASES <n>`; the floor lives HERE, not in tools/pd2-test.c whose
# cases it counts (C33), so deleting a case and its floor is two files, not one. The output goes
# to a FILE and the rc is read directly — never through a pipe, which would report the reader's
# status rather than make's (C33).
# PD2_FLOOR = the real case count present (82, 2026-10-25: the sweep's 77 plus the five e2e.inbound_* rows — four caller refusals and their antecedent — added when dispatch-outbound gained its inbound auth + caller-capability check). Raise it when a case is added; never
# lower it to make a run green.
PD2_FLOOR=82
pd2_log="$(mktemp)"
echo "── pd2-test ──"
set +e
make pd2-test >"$pd2_log" 2>&1
pd2_rc=$?
set -e
cat "$pd2_log"
pd2_n="$(sed -n 's/^pd2-test: CASES \([0-9][0-9]*\)$/\1/p' "$pd2_log" | tail -n 1)"
rm -f "$pd2_log"
echo "    pd2-test: rc=${pd2_rc} cases=${pd2_n:-none} floor=${PD2_FLOOR}"
[ "$pd2_rc" -ne 0 ] && rc_all=1
if [ -z "$pd2_n" ] || [ "$pd2_n" -lt "$PD2_FLOOR" ]; then
  echo "    pd2-test: BELOW FLOOR (${pd2_n:-no CASES line} < ${PD2_FLOOR}) — a case was dropped"
  rc_all=1
fi
echo

echo "=============================================================="
if [ "$rc_all" -eq 0 ]; then
  echo " S2 GATE: GREEN (FFI codec seam KAT + peers scope + PD-2 ${pd2_n}/${PD2_FLOOR})"
  exit 0
fi
echo " S2 GATE: RED (see the per-gate rc above)"
exit 1
