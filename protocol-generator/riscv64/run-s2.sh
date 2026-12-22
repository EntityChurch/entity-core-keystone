#!/usr/bin/env bash
# run-s2.sh — S2 (codec / crypto-agility) gate for the riscv64 peer.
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
#   pd2-test         §1.4's outbound sub-dispatch gate (0.8.2.31 sweep, recipe R16) — rc AND a
#                    case-count floor; see the block below.
#
# Invoke from the HOST, like every sibling:
#   ./run-s2.sh
# It relaunches itself inside the riscv64-toolchain container. INCONTAINER=1 skips
# the relaunch. A run-s2.sh that only works inside the container is the prolog trap:
# a host sweep gets `as: command not found`, which reads as a broken toolchain and
# points the reader at the tree instead of at the invocation.
set -euo pipefail

if [ "${INCONTAINER:-0}" != "1" ]; then
  HOSTREPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  . "$HOSTREPO/tools/podman-caps.sh"
  exec podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none \
    -e INCONTAINER=1 \
    -v "$HOSTREPO":/work -w /work/protocol-generator/riscv64 \
    entity-core-keystone/riscv64-toolchain:latest \
    bash /work/protocol-generator/riscv64/run-s2.sh "$@"
fi

cd "$(dirname "${BASH_SOURCE[0]}")"

echo "=============================================================="
echo " S2 codec gate — entity-core-protocol-riscv64"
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

# ── pd2-test — §1.4's outbound sub-dispatch gate (the 0.8.2.31 sweep; recipe R16) ──
# THIS IS THE ONLY THING THAT MEASURES THE RULE. §6.8 calls the defect wire-invisible and the
# pinned 778-check set has one positive probe on the seam, so deleting this step turns no census
# number red — it silently stops measuring a security rule.
#
# BOTH MECHANISMS, because each catches what the other cannot (recipe C10): the EXIT CODE catches
# a case that BREAKS; the FLOOR catches a case that is DELETED (nothing goes red, the suite still
# exits 0). The rc is read DIRECTLY, never through a pipe (C33 — /bin/sh has no pipefail and a
# `| tee | grep` reports the grep's status), and the count is read back from a FILE.
#
# This peer has no run-s3.sh (recipe C17), so the suite rides the S2 harness; the S2 and PD-2
# verdicts stay separately readable because each gate prints its own rc line.
# PD2_FLOOR = the real case count present: 93 (2026-10-25) — the sweep's 88 plus the five
# h_inbound_* rows (four caller refusals and their antecedent) added when dispatch-outbound gained
# its inbound auth + caller-capability check (A-RISCV-010). Raise it with a case; never lower it.
PD2_FLOOR=93
PD2_OUT="${TMPDIR:-/tmp}/riscv64-pd2-test.out"
echo "── pd2-test ──"
set +e
make pd2-test >"$PD2_OUT" 2>&1
pd2_rc=$?
set -e
cat "$PD2_OUT"
pd2_cases="$(sed -n 's/^pd2-test: CASES \([0-9][0-9]*\) .*/\1/p' "$PD2_OUT")"
echo "    pd2-test: rc=${pd2_rc} cases=${pd2_cases:-none} floor=${PD2_FLOOR}"
[ "$pd2_rc" -ne 0 ] && rc_all=1
if [ -z "$pd2_cases" ] || [ "$pd2_cases" -lt "$PD2_FLOOR" ]; then
  echo "    pd2-test: FLOOR VIOLATION — ${pd2_cases:-no} cases counted, floor is ${PD2_FLOOR}."
  echo "    A case was DELETED (or the suite never reached its summary line)."
  rc_all=1
fi
echo

echo "=============================================================="
if [ "$rc_all" -eq 0 ]; then
  echo " S2 GATE: GREEN (FFI codec seam KAT + peers scope + PD-2 ${pd2_cases}/${PD2_FLOOR})"
  exit 0
fi
echo " S2 GATE: RED (see the per-gate rc above)"
exit 1
