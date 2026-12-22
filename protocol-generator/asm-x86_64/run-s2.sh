#!/usr/bin/env bash
# run-s2.sh — S2 (codec / crypto-agility) gate for the asm-x86_64 peer.
#
# WHY THIS FILE EXISTS. This peer had a real, substantial codec test surface and no
# entry point on the swept path, so tools/run-s2-sweep.sh reported it NO-GATE and the
# standing explanation was "the hand-authored peers probably have no separate codec
# suite". That was a hypothesis, and it was wrong: `make diff` is an L2 native-codec
# DIFFERENTIAL against the 3-way-locked (Go x Rust x Python) conformance corpus --
# status/PHASE-L2.md records it at 71 corpus vectors + 4 synthetic, 0 FAIL -- which is
# exactly the axis S2 measures. It had simply never been wired to a cohort runner.
#
# The four gates, and what each is FOR (they do not overlap):
#   ffi-smoke        the asm -> C-ABI seam itself (ec_sha256 KAT). If this is red the
#                    other three are measuring nothing.
#   diff             the native canonical-CBOR encoder vs the pinned corpus goldens.
#                    THE codec gate for this peer.
#   parse-test       ec_peerid_parse accept + reject. The corpus has no peer-id PARSE
#                    vector (peer_id.N are encode_equal only), so nothing else covers it.
#   peers-scope-test the §5.2 `peers` grant dimension, which the conformance oracle has
#                    ZERO vectors for (shared/findings/peers-grant-dimension-oracle-gap.md).
#
# Invoke from the HOST, like every sibling:
#   ./run-s2.sh
# It relaunches itself inside the asm-x86_64-toolchain container. INCONTAINER=1 skips
# the relaunch. A run-s2.sh that only works inside the container is the prolog trap:
# a host sweep gets `as: command not found`, which reads as a broken toolchain and
# points the reader at the tree instead of at the invocation.
set -euo pipefail

if [ "${INCONTAINER:-0}" != "1" ]; then
  HOSTREPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  . "$HOSTREPO/tools/podman-caps.sh"
  exec podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none \
    -e INCONTAINER=1 \
    -v "$HOSTREPO":/work -w /work/protocol-generator/asm-x86_64 \
    entity-core-keystone/asm-x86_64-toolchain:latest \
    bash /work/protocol-generator/asm-x86_64/run-s2.sh "$@"
fi

cd "$(dirname "${BASH_SOURCE[0]}")"

echo "=============================================================="
echo " S2 codec gate — entity-core-protocol-asm-x86_64"
echo "=============================================================="
as --version | head -1
cc --version | head -1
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
run_gate diff
run_gate parse-test
run_gate peers-scope-test

# ── pd2-test — §1.4's PD-2 gate on the outbound sub-dispatch seam (sweep .25 → .31) ──
# THIS IS THE ONLY THING THAT MEASURES THE RULE. The defect it guards is wire-invisible
# (§6.8), and the pinned 778-check set drives exactly one positive on this seam, so the
# census going green says nothing about it. Deleting this step does not turn a census
# number red; it silently stops measuring a security rule.
#
# BOTH MECHANISMS, because each catches what the other cannot (recipe C10): the EXIT CODE
# catches a case that BREAKS; the FLOOR on the self-counted `CASES <n>` line catches a case
# that is DELETED (nothing goes red and the suite exits 0). The rc is read DIRECTLY, with the
# output going to a FILE and the floor read back from that file — never through a pipe, whose
# status would be the last command's (C33). This peer has no run-s3.sh, so the step rides the
# S2 harness (C17); its verdict is printed and gated separately from the codec gates above.
PD2_FLOOR=96
PD2_OUT="$(mktemp)"
echo "── pd2-test ──"
set +e
make pd2-test >"$PD2_OUT" 2>&1
pd2_rc=$?
set -e
cat "$PD2_OUT"
pd2_cases="$(sed -n 's/^CASES \([0-9][0-9]*\)$/\1/p' "$PD2_OUT")"
rm -f "$PD2_OUT"
echo "    pd2-test: rc=${pd2_rc} cases=${pd2_cases:-none} floor=${PD2_FLOOR}"
if [ "$pd2_rc" -ne 0 ]; then
  echo "    pd2-test: RED — a case failed (or the build did)"
  rc_all=1
elif [ -z "$pd2_cases" ] || [ "$pd2_cases" -lt "$PD2_FLOOR" ]; then
  echo "    pd2-test: RED — ${pd2_cases:-no} cases < floor ${PD2_FLOOR}: a case was DELETED"
  rc_all=1
fi
echo

echo "=============================================================="
if [ "$rc_all" -eq 0 ]; then
  echo " S2 GATE: GREEN (ffi-smoke + corpus differential + peerid parse + peers scope + pd2)"
  exit 0
fi
echo " S2 GATE: RED (see the per-gate rc above)"
exit 1
