#!/usr/bin/env bash
# entity-core-protocol-smalltalk — §1.4 PD-2 gate driver (run INSIDE the container).
#
# BOTH MECHANISMS ARE WIRED, AND NEITHER SUBSTITUTES FOR THE OTHER:
#
#   1. THE EXIT CODE. tests/pd2.st raises on any red case, `pharo eval` exits non-zero, and
#      that status is read here (never piped away — a `| tee | grep` pipeline discards it
#      unless pipefail is set, which is how three of this peer's sibling make targets each
#      printed their own "FAILED" verdict while nothing read it and the target exited 0).
#      This catches a case that BREAKS. It CANNOT catch a case that is DELETED: nothing goes
#      red and the suite exits 0.
#
#   2. THE PASS-COUNT FLOOR, and it lives HERE rather than in tests/pd2.st — the file whose
#      cases it counts cannot also be the file that says how many there should be. This
#      catches the deletion. It cannot catch the break.
#
# Raise PD2_FLOOR when you add cases. Lowering it is a decision, not a fix: the rule this
# suite measures has NO wire-observable surface (§6.8 — "the defect is wire-invisible,
# because both readings produce a well-formed response and differ only in which authority
# was consulted"), so a census cannot tell you what was dropped.
set -uo pipefail

PD2_FLOOR=47

ST_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ST_DIR"

CODEC_BUILD="../../ffi-generator/c-abi/entity-core-codec-ffi-c/build"
export LD_LIBRARY_PATH="$(cd "$CODEC_BUILD" && pwd):${LD_LIBRARY_PATH:-}"
PHARO="pharo --headless"
PEERIMG="entity-core.image"

if [ ! -f "$PEERIMG" ]; then
  echo "peer image $PEERIMG missing — run 'make image' first"; exit 1
fi

OUT="$($PHARO ./"$PEERIMG" eval "$(cat tests/pd2.st)" 2>&1)"
RC=$?
printf '%s\n' "$OUT"

if [ "$RC" -ne 0 ]; then
  echo "pd2: *** the driver exited $RC — a PD-2 case went red (or the image failed to run)" >&2
  exit 1
fi

# The verdict line is parsed, not trusted: a driver that died mid-way prints no line at all,
# and "0 pass / 0 fail" is what a driver that examined nothing prints. Both fail the floor.
N="$(printf '%s\n' "$OUT" | sed -n 's|^=== pd2: \([0-9][0-9]*\) pass / 0 fail.*|\1|p' | tail -1)"
if [ -z "$N" ]; then
  echo "pd2: *** no green verdict line (expected '=== pd2: <n> pass / 0 fail')" >&2
  exit 1
fi
if [ "$N" -lt "$PD2_FLOOR" ]; then
  echo "pd2: *** $N passing cases, below the floor of $PD2_FLOOR — a case was deleted or never ran" >&2
  exit 1
fi

echo "pd2: OK — $N passing cases (floor $PD2_FLOOR)"
