#!/bin/sh
# Run the verdict-core selftest and ASSERT ITS COUNT — the one place the floor lives,
# sourced by run-s2.sh and run-s3.sh (R-W of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13,
# added 2026-10-01). Runs INSIDE the lean-toolchain container, from this directory.
#
# WHY A COUNT AND NOT JUST THE EXIT CODE. The 0.8.3.x rules have NO oracle check —
# these selftest rows are the only thing that measures them — and a selftest whose
# rows were DELETED exits 0. So two things are asserted, neither alone:
#   * the exit code, read directly (captured, never through a pipe): catches a BREAK;
#   * the marker `verdict-core selftest: N pass · F fail (of T)`: F must be 0, N must
#     equal T (this suite has no skip arm; were one added, a skip counts as a
#     failure), and N must be >= the floor: catches a DELETION.
# Raise the floor in the same commit that adds rows.
#   76  = the suite before the sweep (2026-10-01 baseline).
#   125 = + R-c 7 · R-a 10 · R-d 15 · R-e 9 · R-b 8.
#   170 = + R-g 14 · R-i 9 · R-k 3 · R-l 2 · R-h 12 · R-j 5.
#   184 = + R-T 14 (0.8.3.20, F91: 6 cases + 1 antecedent, each at check_permission and PD-2).
#   214 = + R-f′ 30 (§4.7 total refusal order, 0.8.3.14: 1 antecedent + 29; R-i's
#         unparseable-peer_id row re-pinned 401 → 400, not counted).
#   223 = + 9 of the 0.8.3.19 sweep: R-m 4 (0.8.3.16 hash_type), R-n 2 (0.8.3.17,
#         audit), R-o 1 (0.8.3.18), R-l′ 1, R-f′ 1 (the 6+7 double's peer_id arm).
#
#   usage: sh selftest-floor.sh <selftest command...>
#   224 = + 1 concurrent outbound request_id row (outIdCases): the §6.11(b) cross-talk race.
SELFTEST_FLOOR="${SELFTEST_FLOOR:-224}"
st_rc=0
st_out=$("$@" 2>&1) || st_rc=$?
printf '%s\n' "$st_out" | grep -E '^(FAIL|verdict-core selftest:)' || true
if [ "$st_rc" -ne 0 ]; then
  echo "selftest-floor: ERROR the selftest exited $st_rc" >&2
  exit 1
fi
marker=$(printf '%s\n' "$st_out" | grep -E '^verdict-core selftest: [0-9]+ pass · [0-9]+ fail \(of [0-9]+\)$' | tail -n 1)
if [ -z "$marker" ]; then
  echo "selftest-floor: ERROR no 'verdict-core selftest:' marker — nothing was counted" >&2
  exit 1
fi
pass=$(printf '%s\n' "$marker" | sed -E 's/^verdict-core selftest: ([0-9]+) pass.*/\1/')
fail=$(printf '%s\n' "$marker" | sed -E 's/.* ([0-9]+) fail .*/\1/')
total=$(printf '%s\n' "$marker" | sed -E 's/.*\(of ([0-9]+)\)$/\1/')
if [ "$fail" -ne 0 ] || [ "$pass" -ne "$total" ]; then
  echo "selftest-floor: ERROR $pass of $total passed, $fail failed" >&2
  exit 1
fi
if [ "$pass" -lt "$SELFTEST_FLOOR" ]; then
  echo "selftest-floor: ERROR $pass rows passed, floor is $SELFTEST_FLOOR — the suite SHRANK" >&2
  exit 1
fi
echo "selftest-floor: OK — $pass of $total passed, 0 failed (floor $SELFTEST_FLOOR)"
