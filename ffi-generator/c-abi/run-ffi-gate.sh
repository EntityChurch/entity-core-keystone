#!/usr/bin/env bash
# run-ffi-gate.sh — the cohort runner for the ffi-generator arm.
#
# WHY THIS EXISTS
#   `tools/run-axis-sweep.sh` sweeps the four per-peer verification axes across
#   `protocol-generator/*`.  The ffi-generator arm is not peer-scoped, so it was
#   in NO sweep and NO `make lint` gate — while 34 peers link the artifact it
#   builds.  That is the standing rule ("an axis with a per-peer harness and no
#   cohort runner is one nobody is measuring") applied to a whole ARM, and the
#   codec leak fixed on 2026-09-04 is the proof: it was on the per-request path
#   of every consumer for months and was found by accident, while measuring a
#   peer, because nothing here was ever run on a schedule.
#
#   S4 is likewise absent from the axis table and that is not an oversight — it
#   has its own runner.  This is that, for this arm.
#
# WHAT IT ASSERTS, AND WHY EACH ONE PRINTS A COUNT
#   A gate whose success message contains no number cannot tell "all green" from
#   "nothing ran" (AGENTS.md, the examined-zero-things class, now at six
#   occurrences).  Every stage below prints what it examined and fails on a floor.
#
#     [1] build both impls
#     [2] C regression_test                  — floor on tests run
#     [3] C conformance_harness vs the vendored ECF corpus — floor on vectors
#     [4] abi_differential C<->Rust          — floor on probes, plus the export
#                                              parity report (which symbols each
#                                              impl exports, and which of them
#                                              this differential actually drives)
#     [5] LEAK GATE: ASan/LSan over the exported ABI only, valid AND malformed
#                    inputs.  This is the stage that would have caught the leak.
#                    A CONTROL is not run here (it needs the pre-fix tree); the
#                    control lives in conformance/leak-probe-with-control.sh and is
#                    cited in the FFI status doc.
#     [6] session vectors (§4.7 DRAFT): each impl reproduces
#                    conformance/session-vectors-draft.json field for field
#     [7] ecs framing (§4.8 DRAFT): each impl's own suite — known answers from
#                    protocol-generator/shared/test-vectors/session/, byte-at-a-time
#                    feeding, the retry and 0xFF, every malformed-flight-1 rule,
#                    CLOSE each way. Interop C<->Rust is in stage [4].
#
# WHAT IT DOES NOT ASSERT, STATED RATHER THAN IMPLIED
#   The Rust impl has NO independent conformance harness in this tree.  Its
#   README documents `./target/release/conformance_harness` and a "69/69" result;
#   there is no `[[bin]]` in its Cargo.toml and `src/bin` has never existed in
#   git history, so that recipe cannot run and that number is not reproducible
#   here.  The Rust impl's only verification is stage [4], which is a MUTUAL
#   check against C — a defect both impls shared would pass it.  Driving the
#   corpus through the ABI (so one harness can grade either impl against
#   architecture's fixture rather than against its sibling) is the owed fix; it
#   is named in ffi-generator/c-abi/status/ and it is not done.
#
# Run from the repo root, on the HOST (it drives podman itself):
#   ffi-generator/c-abi/run-ffi-gate.sh
#
# EXIT  0 all stages met their floors · 1 a stage failed · 2 usage/setup

set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
CABI="$ROOT/ffi-generator/c-abi"
CIMPL="$CABI/entity-core-codec-ffi-c"
RIMPL="$CABI/entity-core-codec-ffi-rust"
CORPUS=/work/protocol-generator/shared/test-vectors/ecf-conformance/conformance-vectors.cbor
CAPS="--memory=4g --memory-swap=4g --pids-limit=2048 --cpus=4"
CIMG=localhost/entity-core-keystone/c-toolchain:latest
RIMG=localhost/entity-core-keystone/cargo:latest

# Floors. Raise them when a suite legitimately grows; NEVER lower one to make a
# run green — that is the "raise -timeout to turn the report green" move in a
# different costume.
FLOOR_REGRESSION="${FLOOR_REGRESSION:-12}"
FLOOR_CORPUS="${FLOOR_CORPUS:-71}"
# 107 since 2026-10-25: +3 strict-Ed25519 probes (seed_to_pubkey, genuine control, S + L refused; C-ABI §3.7).
# 118 since 2026-10-25: +11, one per vector of the ed25519-strict corpus, each a hard check of
# BOTH impls against the vector's `expect` (C-ABI §3.7's exact set; the small-order line that
# used to be reported, never failed, is now one of them).
# 143 since 2026-11-01: +25, one per vector of the ed448-strict corpus, each a hard check of
# BOTH impls against the vector's `expect` (C-ABI §3.8's exact set; before it, C accepted six
# of them and Rust refused two genuine accepts, and no probe here asked).
# 195 since 2026-12-09: +52, the ecs framing (C-ABI §4.8 DRAFT) -- each impl's initiator
# against the other's responder both ways, whole and byte at a time (20), and both impls
# answering every malformed-flight-1 rule, the retry, 0xFF, the flight-2 refusals, the read
# mark, fed_whole, want and the caller errors alike, each at the byte its rule names (32).
FLOOR_DIFFERENTIAL="${FLOOR_DIFFERENTIAL:-195}"
# 60, not 62, since the revision-14 schema (2026-10-12): the set lost key_limit (3) and
# every row's pad (8) and gained retry_k1 (7) and six negatives — a different set, not a
# smaller check. A floor moves only with the schema it counts.
FLOOR_SESSION_FIELDS="${FLOOR_SESSION_FIELDS:-60}"
# ecs framing (§4.8 DRAFT, 2026-12-09): the C suite's checks and the Rust suite's tests.
FLOOR_ECS_C="${FLOOR_ECS_C:-118}"
FLOOR_ECS_RUST="${FLOOR_ECS_RUST:-11}"

fail=0
stage() { printf '\n\033[1m── [%s] %s\033[0m\n' "$1" "$2"; }
bad()   { printf '  FAIL: %s\n' "$1"; fail=1; }
good()  { printf '  ok: %s\n' "$1"; }

cd "$ROOT" || exit 2

stage 1 "build both impls"
podman run $CAPS --security-opt label=disable --rm --network=none -v "$ROOT":/work:Z -w /work "$CIMG" bash -c '
  cmake -S /work/ffi-generator/c-abi/entity-core-codec-ffi-c -B /work/ffi-generator/c-abi/entity-core-codec-ffi-c/build \
        -DCMAKE_BUILD_TYPE=Release >/dev/null 2>&1
  cmake --build /work/ffi-generator/c-abi/entity-core-codec-ffi-c/build -j4 >/dev/null 2>&1
' || bad "C impl build"
[ -f "$CIMPL/build/libentitycore_codec.so" ] && good "C .so present" || bad "C .so absent"

# The Rust impl has no vendored crate closure, so this needs the network. Say so
# rather than failing silently on an air-gapped host: a stage that cannot run is
# reported, never skipped quietly.
if podman run $CAPS --security-opt label=disable --rm -v "$ROOT":/work:Z -v kc-cargo:/cargo "$RIMG" \
     sh -c "cd /work/ffi-generator/c-abi/entity-core-codec-ffi-rust && cargo build --release --locked" >/dev/null 2>&1; then
  good "Rust .so built"
else
  bad "Rust impl build FAILED — note it has no vendored crate closure (kc-cargo is a host-local volume, --offline does not resolve); this stage needs the network"
fi

stage 2 "C regression_test (floor: $FLOOR_REGRESSION)"
OUT=$(podman run $CAPS --security-opt label=disable --rm --network=none -v "$ROOT":/work:Z "$CIMG" \
        /work/ffi-generator/c-abi/entity-core-codec-ffi-c/build/regression_test 2>&1)
N=$(printf '%s\n' "$OUT" | grep -cE '^\s*(ok|PASS)')
printf '  tests observed: %s\n' "$N"
[ "$N" -ge "$FLOOR_REGRESSION" ] && good "regression_test $N >= $FLOOR_REGRESSION" \
  || bad "regression_test ran $N, floor $FLOOR_REGRESSION"
printf '%s\n' "$OUT" | grep -qiE '\bFAIL\b' && bad "regression_test reported a FAIL"

stage 3 "C conformance_harness vs the vendored ECF corpus (floor: $FLOOR_CORPUS)"
OUT=$(podman run $CAPS --security-opt label=disable --rm --network=none -v "$ROOT":/work:Z "$CIMG" \
        /work/ffi-generator/c-abi/entity-core-codec-ffi-c/build/conformance_harness "$CORPUS" 2>&1)
# Parse the harness's OWN count off its `# RESULT: PASS (71/71)` line rather
# than counting output lines. The first cut here counted lines matching
# `^\s*(ok|PASS)` -- which this harness never emits, since it prints a per-
# category table -- so it reported 0 vectors against a 71/71 run. The floor is
# the only reason that was visible, which is the whole argument for having one.
N=$(printf '%s\n' "$OUT" | sed -n 's/^# RESULT: [A-Z]* (\([0-9]*\)\/[0-9]*).*/\1/p')
N="${N:-0}"
printf '  vectors observed: %s\n' "$N"
printf '%s\n' "$OUT" | grep '^# RESULT' | sed 's/^/  /'
[ "$N" -ge "$FLOOR_CORPUS" ] && good "corpus $N >= $FLOOR_CORPUS" \
  || bad "corpus ran $N, floor $FLOOR_CORPUS"
printf '%s\n' "$OUT" | grep -q '^# RESULT: PASS' && good "corpus PASS" \
  || bad "corpus did not report PASS"

stage 4 "abi_differential C<->Rust + export parity (floor: $FLOOR_DIFFERENTIAL probes)"
OUT=$(podman run $CAPS --security-opt label=disable --rm --network=none -v "$ROOT":/work:Z -w /work/ffi-generator/c-abi/conformance "$CIMG" \
        bash -c 'gcc -std=c11 -O2 -Wall -Wextra -o /tmp/diff abi_differential.c -ldl && \
          /tmp/diff /work/ffi-generator/c-abi/entity-core-codec-ffi-c/build/libentitycore_codec.so \
                    /work/ffi-generator/c-abi/entity-core-codec-ffi-rust/target/release/libentitycore_codec.so' 2>&1)
printf '%s\n' "$OUT" | sed -n '/export parity/,/export asymmetries/p' | sed 's/^/  /'
N=$(printf '%s\n' "$OUT" | grep -c '^  ok   ')
printf '  probes observed: %s\n' "$N"
[ "$N" -ge "$FLOOR_DIFFERENTIAL" ] && good "differential $N >= $FLOOR_DIFFERENTIAL" \
  || bad "differential ran $N, floor $FLOOR_DIFFERENTIAL"
printf '%s\n' "$OUT" | grep -q '^# RESULT: PASS' && good "differential PASS" \
  || bad "differential did not report PASS"
# The refusal-input block (spec 4.1b) REPORTS rather than fails, because the C impl may
# not start refusing until its consumers check the return code -- see the migration in
# 4.1b. Reported means reported: surface the count here, every run, or "reports rather
# than fails" degrades into "is not looked at".
NDIV=$(printf '%s\n' "$OUT" | grep -c '^  DIVERGE ')
printf '  failure-set divergences (spec 4.1b, migration steps 3-4 open): %s\n' "$NDIV"
printf '%s\n' "$OUT" | grep '^  DIVERGE ' | sed 's/^/  /'

stage 5 "LEAK GATE — ASan/LSan over the exported ABI (valid + malformed input)"
OUT=$(podman run $CAPS --security-opt label=disable --rm --network=none -v "$ROOT":/work:Z -w /work/ffi-generator/c-abi/conformance "$CIMG" bash -c '
  set -e
  cmake -S /work/ffi-generator/c-abi/entity-core-codec-ffi-c -B /tmp/asan -DCMAKE_BUILD_TYPE=Debug \
    -DCMAKE_C_FLAGS="-fsanitize=address -fno-omit-frame-pointer -g -O1" \
    -DCMAKE_SHARED_LINKER_FLAGS="-fsanitize=address" >/dev/null 2>&1
  LOG=$(cmake --build /tmp/asan --target entitycore_codec -j4 2>&1)
  # "Built target" prints whether or not anything compiled -- assert the compiles.
  NC=$(printf "%s\n" "$LOG" | grep -c "Building C object")
  echo "asan-objects-compiled=$NC"
  [ "$NC" -ge 4 ] || { echo "FATAL: nothing rebuilt under ASan"; exit 3; }
  gcc -std=c11 -O1 -g -fsanitize=address -o /tmp/probe abi_leak_probe.c -ldl
  ASAN_OPTIONS=detect_leaks=1:exitcode=23 /tmp/probe /tmp/asan/libentitycore_codec.so 2>&1
  echo "probe-exit=$?"' 2>&1)
printf '%s\n' "$OUT" | grep -E 'asan-objects-compiled|ABI GAP|ABI:|impl:|probe-exit' | sed 's/^/  /'
NLEAK=$(printf '%s\n' "$OUT" | grep -c 'Direct leak\|Indirect leak')
printf '  leak records: %s\n' "$NLEAK"
[ "$NLEAK" -eq 0 ] && good "no leaks through the exported ABI" || {
  bad "$NLEAK leak record(s) through the exported ABI"
  printf '%s\n' "$OUT" | grep -A6 'Direct leak' | head -14 | sed 's/^/    /'; }

stage 6 "session vectors, §4.7 DRAFT — each impl vs conformance/session-vectors-draft.json (floor: $FLOOR_SESSION_FIELDS fields)"
# Two independently written implementations produced this file and agreed on every
# field (2026-10-06; revision-14 transport 2026-10-12). The stage re-derives it from
# each, so a provider re-pin or an edit that moves one byte of the handshake, the Split
# keys or a transport record turns it red. Go's independent vectors agree on every
# handshake, retry_k1 and transport field (2026-10-12); the negative codes are ours alone.
VEC="$ROOT/output/scratch/session-vectors"
mkdir -p "$VEC"
podman run $CAPS --security-opt label=disable --rm --network=none -v "$ROOT":/work:Z "$CIMG" \
  /work/ffi-generator/c-abi/entity-core-codec-ffi-c/build/session_test /work/output/scratch/session-vectors/gate-c.json \
  >/dev/null 2>&1 || bad "C session_test did not pass"
podman run $CAPS --security-opt label=disable --rm -v "$ROOT":/work:Z -v kc-cargo:/cargo "$RIMG" \
  sh -c "cd /work/ffi-generator/c-abi/entity-core-codec-ffi-rust && cargo test --release --locked --features test-seeds --test session" \
  >/dev/null 2>&1 || bad "Rust session tests did not pass (needs the network for the crate closure, as stage 1)"
for impl in gate-c rust; do
  OUT=$(python3 - "$CABI/conformance/session-vectors-draft.json" "$VEC/$impl.json" <<'PY'
import json, sys
def flat(d, p=""):
    if isinstance(d, dict):
        return {k2: v2 for k, v in d.items() for k2, v2 in flat(v, f"{p}.{k}" if p else k).items()}
    if isinstance(d, list):
        return {k2: v2 for i, v in enumerate(d) for k2, v2 in flat(v, f"{p}[{i}]").items()}
    return {p: d}
want = flat(json.load(open(sys.argv[1]))); got = flat(json.load(open(sys.argv[2])))
want.pop("_note", None); got.pop("impl", None)
bad = [k for k in want if want[k] != got.get(k)] + [k for k in got if k not in want]
print(len(want) - len([k for k in bad if k in want]), len(bad), " ".join(bad[:5]))
PY
  ) || OUT="0 1 unreadable"
  set -- $OUT
  printf '  %s: %s fields match, %s differ %s\n' "$impl" "$1" "$2" "${3:-}"
  [ "$2" -eq 0 ] && [ "$1" -ge "$FLOOR_SESSION_FIELDS" ] && good "$impl reproduces the session vectors" \
    || bad "$impl does not reproduce the session vectors"
done

stage 7 "ecs framing, §4.8 DRAFT — each impl's suite (floors: C $FLOOR_ECS_C checks, Rust $FLOOR_ECS_RUST tests)"
OUT=$(podman run $CAPS --security-opt label=disable --rm --network=none -v "$ROOT":/work:Z "$CIMG" \
        /work/ffi-generator/c-abi/entity-core-codec-ffi-c/build/ecs_test \
        /work/protocol-generator/shared/test-vectors/session/session-vectors.json 2>&1)
N=$(printf '%s\n' "$OUT" | sed -n 's/^# RESULT: [A-Z]* (\([0-9]*\)\/[0-9]*).*/\1/p')
N="${N:-0}"
printf '%s\n' "$OUT" | grep -E '^(# RESULT|FAIL)' | sed 's/^/  C: /'
[ "$N" -ge "$FLOOR_ECS_C" ] && printf '%s\n' "$OUT" | grep -q '^# RESULT: PASS' \
  && good "C ecs_test $N >= $FLOOR_ECS_C, PASS" || bad "C ecs_test ran $N (floor $FLOOR_ECS_C) or did not PASS"
OUT=$(podman run $CAPS --security-opt label=disable --rm -v "$ROOT":/work:Z -v kc-cargo:/cargo "$RIMG" \
  sh -c "cd /work/ffi-generator/c-abi/entity-core-codec-ffi-rust && cargo test --release --locked --features test-seeds --test ecs" 2>&1)
N=$(printf '%s\n' "$OUT" | sed -n 's/^test result: ok\. \([0-9]*\) passed.*/\1/p' | head -1)
N="${N:-0}"
printf '%s\n' "$OUT" | grep -E '^test result|FAILED|panicked' | sed 's/^/  Rust: /'
[ "$N" -ge "$FLOOR_ECS_RUST" ] && good "Rust ecs tests $N >= $FLOOR_ECS_RUST" \
  || bad "Rust ecs tests ran $N (floor $FLOOR_ECS_RUST) or failed (needs the network, as stage 1)"

printf '\n\033[1m══ ffi-generator gate: %s ══\033[0m\n' "$([ $fail -eq 0 ] && echo PASS || echo FAIL)"
exit $fail
