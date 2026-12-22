#!/usr/bin/env bash
# run-cohort-census.sh — re-run every peer's `run-s4.sh --profile core` against
# the PINNED oracle (tools/oracle-pin.env / output/s4-oracles/validate-peer) and
# collect one JSON report per peer under output/scratch/census/.
#
# Why this exists: no cohort-wide driver existed before this (2026-07-28) run —
# every prior sweep drove each peer's run-s4.sh by hand. This is the durable,
# re-runnable version, one commit after AGENTS.md's "the anchor has to actually
# re-run on demand" lesson.
#
# Every run-s4.sh accepts `-profile core -json-out <path>` as CLI passthrough
# EXCEPT python/ruby/prolog, which read the JSON_OUT env var instead (no "$@"
# forwarding in those three) — handled per-peer below.
#
# ---------------------------------------------------------------------------
# TWO DESTINATIONS, ONE DISPATCH TABLE (--to-status, added 2026-08-22)
# ---------------------------------------------------------------------------
# By DEFAULT this script writes only to output/scratch/census/ and never touches
# a peer's tracked status/CONFORMANCE-REPORT.json. That default is deliberate and
# unchanged: a cohort census must not silently rewrite 45 peers' signed-off
# records, and output/ is gitignored so a census leaves the tree clean.
#
# But "never writes them" plus "output/ is gitignored" had a consequence nobody
# had measured until 2026-08-22: the tracked per-peer reports drifted a full
# oracle pin behind the matrix, cohort-wide — 38 peers at the retired de8f807
# 740-check set, 4 at 682, none at the current 755 — while CONFORMANCE-MATRIX.md
# §1 published fresh census numbers. A clone showed each peer's own committed
# report disagreeing with its published row, and no tool could refresh them
# because the only cohort driver structurally refused to.
#
# `--to-status` is that missing capability. It is an EXPLICIT opt-in, never the
# default, and it reuses this file's per-peer dispatch table verbatim rather than
# duplicating it — a second copy of the image/flag/timeout mapping is exactly how
# the two destinations would drift apart again.
#
#   Refreshing a tracked report is a MEASUREMENT, not a file copy. Never
#   hand-copy output/scratch/census/<peer>.json onto a tracked status report:
#   that fabricates the provenance this separation exists to protect. Re-run.
#
# Enforcement that the drift does not silently return: `tools/check-set-gate.py
# --tracked` gates the tracked reports against the pinned check set.
#
# Usage:
#   tools/run-cohort-census.sh                 # every peer on the roster (all 46)
#   tools/run-cohort-census.sh go rust python   # a subset
#   tools/run-cohort-census.sh --to-status go rust   # refresh TRACKED status reports
#   tools/run-cohort-census.sh --to-status --tier M1,M2
#   CONCURRENCY=2 tools/run-cohort-census.sh    # default 1 (see below)
#   ORACLE_FLAGS="-require-open-connection-only"   # extra validate-peer flags, word-split, forwarded on the
#                                                 # run_podman paths and lean's; printed in the header line.
#                                                 # Every other row ignores it (one would need its own forward).
#   SESSION_TIERS=M1 (default)                  # tiers measured in encrypted-session mode (see session_for)
#
# CONCURRENCY defaults to 1, deliberately: every run-s4.sh bind-mounts the repo
# root with `:Z` (an EXCLUSIVE SELinux relabel). Two containers relabeling the
# SAME host path at once race — measured directly (2026-07-28): running
# go+c+python+sql concurrently produced spurious failures (c's build hit
# `Permission denied` mid-`make`, sql's oracle binary transiently failed its `-x`
# check, python's venv transiently lost its module path) that vanished when the
# same three peers were re-run serially. Do not raise CONCURRENCY above 1 without
# first solving the shared-`:Z`-mount race (e.g. per-run worktree copies); a
# "faster" concurrent run that silently manufactures FAILs is worse than a slow
# correct one on a conformance anchor.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"
. tools/podman-caps.sh
OUT="$REPO_ROOT/output/scratch/census"
LOGS="$REPO_ROOT/output/scratch/census-logs"
mkdir -p "$OUT" "$LOGS"
CONCURRENCY="${CONCURRENCY:-1}"

# Destination mode: "census" (default, gitignored scratch) or "status" (the peer's
# TRACKED status/CONFORMANCE-REPORT.json). See the --to-status block in the header.
DEST="${DEST:-census}"

# THIRD DESTINATION: "probe" (--probe [NAME]). Same dispatch table, a different
# tool at the end of it — ORACLE is swapped for a one-off measurement binary and
# the output goes to output/scratch/<NAME>/, NEVER to output/scratch/census/. That
# separation is the whole point: a probe report is not a conformance report, and
# writing one where check-set-gate and tier-status look for the other would be the
# stale/foreign-input defect this repo has already been bitten by three times.
#
# The probe NAME is a parameter (default `p47-probe`, the first one built) rather
# than a hardcode, because the second probe — `put-probe`, for §6.3's 0.8.2.11
# admission ladder — needed this identical dispatch table, and the header above
# already says why a second copy of it is the wrong answer. `--probe put-probe`
# reads `output/s4-oracles/put-probe` and writes `output/scratch/put-probe/`.
PROBE="${PROBE:-p47-probe}"
jout_for() {
  case "$DEST" in
    status) echo "/work/protocol-generator/$1/status/CONFORMANCE-REPORT.json" ;;
    probe)  echo "/work/output/scratch/$PROBE/$1.json" ;;
    *)      echo "/work/output/scratch/census/$1.json" ;;
  esac
}

# Host-side path for the same report (for the post-run summary read).
hostout_for() {
  case "$DEST" in
    status) echo "$REPO_ROOT/protocol-generator/$1/status/CONFORMANCE-REPORT.json" ;;
    probe)  echo "$REPO_ROOT/output/scratch/$PROBE/$1.json" ;;
    *)      echo "$OUT/$1.json" ;;
  esac
}

# Which absolute path the probe binary must be named by, for THIS peer.
#
# Most run-s4.sh scripts run the oracle INSIDE the container, where the repo is
# mounted at /work. A few (unison) resolve it against $REPO_ROOT and run it on the
# HOST. Passing the wrong form makes the peer's own oracle-existence preflight exit
# 3 — which reads as "the probe is missing" and is really "the probe is somewhere
# else". Derived from the script itself rather than from a second dispatch table.
oracle_for() {  # $1 = peer, $2 = binary (default $PROBE); directory is $ORACLE_SUB
  local bin="${2:-$PROBE}" sub="${ORACLE_SUB:-s4-oracles}"
  if grep -q 'ORACLE:-\$REPO_ROOT' "$REPO_ROOT/protocol-generator/$1/run-s4.sh" 2>/dev/null; then
    echo "$REPO_ROOT/output/$sub/$bin"
  else
    echo "/work/output/$sub/$bin"
  fi
}

# Mode A: self-contained run-s4.sh (embeds its own podman run) — invoke directly.
run_direct() {
  local peer="$1"; shift
  ./protocol-generator/"$peer"/run-s4.sh "$@"
}

# Mode A peers that ignore CLI args and read JSON_OUT instead.
run_direct_envjson() {
  local peer="$1"
  JSON_OUT="$(jout_for "$peer")" \
    ./protocol-generator/"$peer"/run-s4.sh
}

# Mode B: no self-relaunch — construct the documented podman invocation.
run_podman() {
  local peer="$1"; local image="$2"; shift 2
  podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm "$@" ${ORACLE:+-e ORACLE="$ORACLE"} ${REFPEER:+-e REFPEER="$REFPEER"} \
    ${SESSION:+-e SESSION="$SESSION"} \
    -v "$REPO_ROOT":/work "$image" \
    sh /work/protocol-generator/"$peer"/run-s4.sh -profile core ${ORACLE_FLAGS:-} \
    -json-out "$(jout_for "$peer")"
}

# Same peer, with an explicit -timeout (see the run_direct case-statement note above).
run_podman_timeout() {
  local peer="$1"; local image="$2"; local budget="$3"; shift 3
  podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm "$@" ${ORACLE:+-e ORACLE="$ORACLE"} ${REFPEER:+-e REFPEER="$REFPEER"} \
    ${SESSION:+-e SESSION="$SESSION"} \
    -v "$REPO_ROOT":/work "$image" \
    sh /work/protocol-generator/"$peer"/run-s4.sh -profile core ${ORACLE_FLAGS:-} -timeout "$budget" \
    -json-out "$(jout_for "$peer")"
}

# ---------------------------------------------------------------------------
# SESSION MODE IS A PROPERTY OF THE PEER'S TIER (added 2026-10-13, the 0.8.3.26 re-pin).
#
# Core 0.8.3.26 §4.0 has no plaintext mode: a peer built to it speaks ONLY the encrypted
# session, so the validator AND the reference peer must both run `-session`. The shared
# refpeer.sh does both when SESSION=1 is in the peer harness's environment. The 41 peers
# below tier M1 are still built to a pre-session spec, speak plaintext only, and stay at
# their retired pin by the tier policy -- running them with SESSION=1 would measure
# nothing but a failed handshake.
#
# So the switch is per peer, derived from tools/peer-tiers.tsv: a peer whose tier is in
# SESSION_TIERS (default "M1") runs with SESSION=1, every other peer runs with SESSION
# unset, exactly as before. Set SESSION_TIERS="" to run everything plaintext, or widen it
# ("M1,M2") as each tier is swept to the session. A caller-supplied SESSION is NOT read:
# one global switch over a mixed roster is how half a census would fail its handshake.
# The executed core check set differs between the two modes (the nonce-handshake
# connectivity probes run only on a plaintext connection), so the mode is part of the pin.
# ---------------------------------------------------------------------------
SESSION_TIERS="${SESSION_TIERS-M1}"
session_for() {  # prints 1 if $1's tier is in SESSION_TIERS, else nothing
  awk -F'\t' -v p="$1" -v want="$SESSION_TIERS" '
    /^#/ || /^peer\t/ || NF < 3 { next }
    $1 == p { n=split(want, T, ","); for (i=1;i<=n;i++) if ($2==T[i]) { print 1; exit } }
  ' "$REPO_ROOT/tools/peer-tiers.tsv"
}

census_one() {
  local peer="$1"
  SESSION="$(session_for "$peer")"; export SESSION
  local log="$LOGS/$peer.log"
  local jout; jout="$(jout_for "$peer")"
  echo "=== $peer starting $(date -u +%H:%M:%S) [dest=$DEST${SESSION:+ session=1}] ===" > "$log"
  if [ "$DEST" = "probe" ]; then ORACLE="$(oracle_for "$peer")"; export ORACLE
  elif [ -n "${CENSUS_PIN:-}" ]; then ORACLE="$(oracle_for "$peer" validate-peer)"; export ORACLE; fi
  # When this run started. Used below to tell "this run wrote a report" from "a report
  # from some EARLIER run is sitting there" -- see the STALE JSON branch.
  local t0; t0=$(date +%s)
  local rc=0 probed=0
  # A probe-only recipe below sets `probed` and FALLS THROUGH to the common tail. Both used
  # to `return` early, which skipped the only line this function prints to stdout: the census
  # announced N peers and printed N-1 summary lines, and the missing one was always lean or
  # unison, whatever its position (entity-system-conformance's KS-A2, 2026-10-01).
  # PROBE-ONLY special case. `lean` and `unison` re-exec into their container, so an
  # ORACLE set in the environment used to be silently DROPPED at that boundary and the
  # inner run fell back to the real validator — invisible, because the run SUCCEEDS and
  # writes a perfectly good conformance report where a probe report was expected.
  #
  # "(Checked across all 46: only these two.)" — that parenthetical was here and it was
  # WRONG. Measured 2026-09-06 by the §6.3 put-admission sweep, which is the first thing
  # to drive a probe through the whole roster: EIGHT peers silently ran the real
  # validator. Five were self-relaunching harnesses with the same defect nobody had
  # looked for (`forth fortran oz rexx smalltalk`) and three were hand-written branches
  # in THIS file that predate run_podman's ${ORACLE:+...} (`prolog rust-wasm
  # rust-wasm-wasmtime`). All eight are fixed at the source now — the harnesses forward
  # their own documented overrides — so this block is belt-and-braces rather than the
  # only thing holding those two up. The lesson is the standing one: a source-read claim
  # about the cohort ("only these two") reads exactly like a measured one, and the
  # discriminator is the OUTPUT SHAPE — a conformance report sitting in the probe
  # directory IS a dropped ORACLE.
  if [ "$DEST" = "probe" ]; then
    case "$peer" in
      lean)
        run_podman "$peer" localhost/entity-core-keystone/lean-toolchain:latest \
          --network=none -e INCONTAINER=1 -e HOME=/root \
          -v "$REPO_ROOT/ffi-generator/c-abi/entity-core-codec-ffi-rust/target/release":/codec:ro \
          -e LD_LIBRARY_PATH=/codec >>"$log" 2>&1; rc=$?; probed=1 ;;
      unison)
        # Entered directly, so the repo is at /work here regardless of what
        # unison's own host-side REPO_ROOT resolution would have chosen.
        ORACLE=/work/output/${ORACLE_SUB:-s4-oracles}/$PROBE; export ORACLE
        run_podman "$peer" localhost/entity-core-keystone/unison-toolchain:latest \
          --network=none -e INCONTAINER=1 >>"$log" 2>&1; rc=$?; probed=1 ;;
    esac
  fi
  [ "$probed" -eq 1 ] || case "$peer" in
    # ---- Mode A: self-contained, CLI passthrough ----
    # NOTE: passing explicit args here overrides EVERY default the script would
    # otherwise substitute (the `if [ "$#" -eq 0 ]` pattern is all-or-nothing) —
    # including a peer's own bumped `-timeout` default. Measured 2026-07-28: this
    # silently starved oz/rexx back to the oracle's 60s default and produced a
    # spurious NEW budget_exhausted (679/681-total short run) that vanished once
    # their historical bump (10m) was passed explicitly. forth/fortran/io/
    # smalltalk (also on AGENTS.md's nine-inflated-timeout list) empirically did
    # NOT need theirs to reach the full 719 — but pass it anyway for parity with
    # the historical measurement conditions, not because this run needs it.
    ada|c|common-lisp|datalog|java|kotlin|pd|sql|unison)
      run_direct "$peer" -profile core -json-out "$jout" >>"$log" 2>&1; rc=$? ;;
    forth|smalltalk|oz|rexx)
      run_direct "$peer" -profile core -timeout 10m -json-out "$jout" >>"$log" 2>&1; rc=$? ;;
    fortran)
      run_direct "$peer" -profile core -timeout 5m -json-out "$jout" >>"$log" 2>&1; rc=$? ;;
    io)
      run_direct "$peer" -profile core -timeout 15m -json-out "$jout" >>"$log" 2>&1; rc=$? ;;
    lean)
      INCONTAINER=0 run_direct "$peer" -profile core ${ORACLE_FLAGS:-} -json-out "$jout" >>"$log" 2>&1; rc=$? ;;
    # ---- Mode A: JSON_OUT env only (no "$@" forwarding) ----
    python|ruby)
      run_direct_envjson "$peer" >>"$log" 2>&1; rc=$? ;;
    # ---- Mode B: external podman run, per-peer image + extra flags ----
    asm-arm64)
      run_podman "$peer" entity-core-keystone/asm-arm64-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    asm-x86_64)
      run_podman "$peer" entity-core-keystone/asm-x86_64-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    riscv64)
      run_podman "$peer" entity-core-keystone/riscv64-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    cobol)
      run_podman "$peer" localhost/entity-core-keystone/cobol-toolchain:latest --network=none \
        -e LD_LIBRARY_PATH=/work/ffi-generator/c-abi/entity-core-codec-ffi-c/build >>"$log" 2>&1; rc=$? ;;
    cpp)
      run_podman "$peer" entity-core-keystone/cpp-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    crystal)
      run_podman "$peer" entity-core-keystone/crystal-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    csharp)
      # Sealed offline since 2026-09-02: the NuGet closure is baked into the image from
      # this peer's own packages.lock.json. It used to run WITH a network namespace and
      # a host-local kc-nuget volume -- the one peer in the census whose result depended
      # on state no adopter has.
      run_podman "$peer" entity-core-keystone/dotnet9:latest --network=none >>"$log" 2>&1; rc=$? ;;
    dart)
      run_podman_timeout "$peer" entity-core-keystone/dart-toolchain:latest 5m --network=none >>"$log" 2>&1; rc=$? ;;
    elixir)
      run_podman "$peer" entity-core-keystone/beam:latest --network=none >>"$log" 2>&1; rc=$? ;;
    go)
      run_podman "$peer" entity-core-keystone/go:latest --network=none --security-opt label=disable >>"$log" 2>&1; rc=$? ;;
    haskell)
      # No CABAL_DIR override: the image carries the dependency closure at
      # /opt/cabal-home, seeded from this peer's own cabal.project.freeze. It
      # used to point at a gitignored in-tree `.cabal-home` that existed only on
      # the machine that warmed it, and only for the library deps.
      run_podman "$peer" entity-core-keystone/ghc-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    julia)
      run_podman "$peer" entity-core-keystone/julia-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    nim)
      run_podman "$peer" entity-core-keystone/nim-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    node-red)
      run_podman "$peer" entity-core-keystone/node24:latest --network=none >>"$log" 2>&1; rc=$? ;;
    ocaml)
      run_podman "$peer" entity-core-keystone/ocaml-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    odin)
      run_podman "$peer" entity-core-keystone/odin-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    php)
      run_podman "$peer" entity-core-keystone/php-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    prolog)
      podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none -v "$REPO_ROOT":/work -w /work \
        ${ORACLE:+-e ORACLE="$ORACLE"} ${REFPEER:+-e REFPEER="$REFPEER"} \
        -e JSON_OUT="$jout" entity-core-keystone/prolog-toolchain:latest \
        protocol-generator/prolog/run-s4.sh >>"$log" 2>&1; rc=$? ;;
    rust)
      run_podman "$peer" entity-core-keystone/rust-toolchain:latest --network=none --security-opt label=disable >>"$log" 2>&1; rc=$? ;;
    rust-wasm)
      podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none \
        ${ORACLE:+-e ORACLE="$ORACLE"} ${REFPEER:+-e REFPEER="$REFPEER"} \
        -v "$REPO_ROOT":/work -v kc-rw-cargo:/cargo localhost/entity-core-keystone/rust-wasm-toolchain:latest \
        sh -c "NOBUILD=1 sh /work/protocol-generator/$peer/run-s4.sh -profile core -json-out $jout" >>"$log" 2>&1; rc=$? ;;
    rust-wasm-wasmtime)
      podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none \
        ${ORACLE:+-e ORACLE="$ORACLE"} ${REFPEER:+-e REFPEER="$REFPEER"} \
        -v "$REPO_ROOT":/work -v kc-rw-cargo:/cargo localhost/entity-core-keystone/rust-wasm-wasmtime-toolchain:latest \
        sh -c "NOBUILD=1 sh /work/protocol-generator/$peer/run-s4.sh -profile core -json-out $jout" >>"$log" 2>&1; rc=$? ;;
    swift)
      run_podman "$peer" entity-core-keystone/swift-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    tcl)
      run_podman "$peer" entity-core-keystone/tcl-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    # The three node peers used to be the last unsealed rows in this census:
    # turbowarp ran with a NETWORK NAMESPACE and `npm install`, and typescript
    # was offline only if a host-local kc-npm volume had been warmed first. Both
    # are the csharp/kc-nuget defect. The closure is now baked into the node24
    # image from their own committed lockfiles, so every row here is --network=none
    # with no volume, and mounting one at /npm-cache would shadow the closure.
    turbowarp)
      run_podman "$peer" entity-core-keystone/node24:latest --network=none >>"$log" 2>&1; rc=$? ;;
    typescript)
      run_podman "$peer" entity-core-keystone/node24:latest --network=none >>"$log" 2>&1; rc=$? ;;
    wasm-wat)
      run_podman "$peer" entity-core-keystone/wasm-wat-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    zig)
      run_podman "$peer" entity-core-keystone/zig-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    apl)
      run_podman "$peer" entity-core-keystone/apl-toolchain:latest --network=none >>"$log" 2>&1; rc=$? ;;
    *)
      echo "unknown peer: $peer" >>"$log"; rc=127 ;;
  esac
  echo "=== $peer done rc=$rc $(date -u +%H:%M:%S) ===" >> "$log"
  local hostout; hostout="$(hostout_for "$peer")"
  if [ -f "$hostout" ]; then
    # A REPORT THAT PREDATES THIS RUN IS NOT THIS RUN'S RESULT. The `-f` test alone cannot
    # tell "the peer wrote a report" from "the write FAILED and an older report is still
    # sitting there", and the difference is invisible in the summary line: it reports the
    # stale file's numbers as though they were the measurement.
    #
    # Measured 2026-09-01: `swift` in a --to-status cohort run died with `permission denied`
    # on both reading its own run-s4.sh and creating its report (a `:Z` SELinux relabel race
    # against unrelated containers on the host -- CONCURRENCY=1 protects this script from
    # itself, not from anything else). It printed
    #   swift: rc=1 P/W/F/S total=755/312/337/0/106
    # which is the committed report from 2026-08-24 at the RETIRED 755-check set, read back
    # and presented as a fresh 756-check measurement. rc=1 was the only signal, and a
    # non-zero rc is easy to skim past in a 46-line log. Re-run alone, swift measured
    # 756 · 314P/336W/0F/106S.
    local mt; mt=$(stat -c %Y "$hostout" 2>/dev/null || echo 0)
    if [ "$mt" -lt "$t0" ]; then
      echo "$peer: rc=$rc STALE JSON — this run wrote NO report; the file on disk predates it (see $log)"
      return $rc
    fi
    local summary
    summary=$(python3 -c "import json,sys; d=json.load(open('$hostout')); s=d.get('summary',{}); print(f\"{s.get('total','?')}/{s.get('passed','?')}/{s.get('warned','?')}/{s.get('failed','?')}/{s.get('skipped','?')}\")" 2>/dev/null || echo "unparseable")
    echo "$peer: rc=$rc P/W/F/S total=$summary"
  else
    echo "$peer: rc=$rc NO JSON PRODUCED (see $log)"
  fi
}
export -f session_for oracle_for census_one run_direct run_direct_envjson run_podman run_podman_timeout jout_for hostout_for
export REPO_ROOT OUT LOGS PODMAN_RUN_CAPS DEST PROBE SESSION_TIERS ORACLE_FLAGS
export ORACLE REFPEER 2>/dev/null || true

# ---------------------------------------------------------------------------
# Peer selection. The maintenance-tier policy (CONFORMANCE-MATRIX.md §4) exists so
# that a re-pin does NOT mean a 45-peer census every time. `--tier` makes that
# policy one command instead of a hand-typed peer list:
#
#   tools/run-cohort-census.sh --tier M1        # the lockstep gate — 5 peers
#   tools/run-cohort-census.sh --tier M1,M2     # after M1 converges
#   tools/run-cohort-census.sh --stale          # only peers behind the current pin
#   tools/run-cohort-census.sh go rust          # explicit, unchanged
#   tools/run-cohort-census.sh                  # everything, unchanged
#
# The roster is tools/peer-tiers.tsv — the single canonical home for the
# assignment. Every peer on it is measured; there are no standing exclusions.
#
# `apl` used to be excluded here, and the exclusion outlived its reason by three
# days. It was added when the peer's image could not be built, then kept as
# "upstream-blocked, standing policy" after the toolchain was fixed on
# 2026-08-27 — so the one peer nobody could measure was also the one peer the
# census would not try. Re-running it on 2026-08-30 took ~90 s and produced a
# valid 755-check measurement on the first attempt. An exclusion is a claim with
# an expiry date; wire it to the thing that justifies it, or delete it.
# ---------------------------------------------------------------------------
roster_peers() {  # $1 = comma-separated tier list, or "" for all; "--stale" handled by caller
  awk -F'\t' -v want="$1" -v ref="$2" '
    /^#/ || /^peer\t/ || NF < 3 { next }
    {
      if (want != "") { ok=0; n=split(want, T, ","); for (i=1;i<=n;i++) if ($2==T[i]) ok=1; if (!ok) next }
      if (ref != "" && $3 == ref) next        # --stale: skip peers already at the pin
      print $1
    }' "$REPO_ROOT/tools/peer-tiers.tsv"
}

TIER_SEL=""; STALE_ONLY=""
ARGS=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --tier) TIER_SEL="$2"; shift 2 ;;
    --tier=*) TIER_SEL="${1#--tier=}"; shift ;;
    --stale) STALE_ONLY=1; shift ;;
    --to-status) DEST=status; shift ;;
    --probe)
      DEST=probe; shift
      # Optional NAME argument. A bare `--probe` keeps the p47 default so the
      # original invocation in the 2026-08-30 session notes still works verbatim.
      case "${1:-}" in ""|-*) : ;; *) PROBE="$1"; shift ;; esac
      # The directory is ORACLE_SUB's, the same one oracle_for hands the peer (2026-11-19: this
      # read output/s4-oracles/ whatever ORACLE_SUB said, so a candidate-pin probe had to have the
      # PINNED binary copied in to pass a check about a binary it would not run).
      [ -n "$PROBE" ] && [ -f "$REPO_ROOT/output/${ORACLE_SUB:-s4-oracles}/$PROBE" ] &&
        [ -x "$REPO_ROOT/output/${ORACLE_SUB:-s4-oracles}/$PROBE" ] || {
        echo "run-cohort-census: no probe BINARY at output/${ORACLE_SUB:-s4-oracles}/${PROBE:-<empty>}" >&2
        echo "  (-f as well as -x: [ -x <directory> ] is true, so an empty name passed)" >&2
        exit 2; }
      mkdir -p "$REPO_ROOT/output/scratch/$PROBE" ;;
    *) ARGS+=("$1"); shift ;;
  esac
done
# PROBE travels with DEST: census_one runs under `xargs bash -c`, so ONLY exported
# vars survive. Unexported, $PROBE was empty inside oracle_for and every peer was
# handed ORACLE=/work/output/s4-oracles/ -- a DIRECTORY, which is why the guard below
# is -f -x and not the -x it started as. `[ -x <dir> ]` is TRUE, so the check that
# existed to catch a missing probe passed vacuously on the emptiest possible name.
export DEST PROBE

# PREFLIGHT — IS ANOTHER CONTAINER ALREADY HOLDING THIS REPO? (added 2026-09-15)
#
# The `:Z` race is documented at the top of this file and was measured in July,
# and CONCURRENCY=1 is the defence. But that default only protects this script
# FROM ITSELF. Nothing protected it from a SWEEP AGENT whose peer harness mounts
# the same repo `:Z` -- 44 of 46 run-s4.sh do -- and during the 0.8.2.25 sweep
# that cost three separate re-runs of `ada`, `rexx` and `io`.
#
# THE FAILURE MODE IS THE WHOLE REASON THIS IS A HARD STOP. Every check RUNS and
# PASSES; only the final report write loses the relabel race:
#
#     Error creating /work/output/scratch/census/<peer>.json: permission denied
#
# ...and the oracle still exits 0. The check-set gate then counts the STALE file
# on disk as conforming -- it happily reported "7 / 7" over a report 20 hours
# old. Only the stale-JSON guard downstream catches it, and only because it
# compares mtimes. A guard that fires after a multi-hour run is not a defence,
# it is a receipt.
#
# Matching is on the podman MOUNT LIST rather than the command line: a wrapper
# whose argv merely CONTAINS the repo path is not a holder, which is the standing
# `pgrep -f` trap (the pattern is in the watcher's own command line) in a second
# form. This process's own containers do not exist yet, so there is nothing to
# exclude.
if command -v podman >/dev/null 2>&1; then
  # `podman ps --format {{.Mounts}}` prints the CONTAINER-side paths (/work, /target),
  # NOT the host source -- so matching the repo root against it can never fire, which
  # is exactly what the first cut of this guard did: it reported "no holders" with
  # fifteen containers running and then lost the report write anyway. `inspect` is
  # the only place the host SOURCE appears. Measured, not assumed.
  HOLDERS="$(podman ps -q 2>/dev/null | xargs -r podman inspect \
               --format '{{.Id}} {{.Config.Image}} {{range .Mounts}}{{.Source}} {{end}}' 2>/dev/null \
             | awk -v r="$REPO_ROOT" 'index($0, r) { printf "    %.12s  %s\n", $1, $2 }')"
  if [ -n "$HOLDERS" ]; then
    echo "census: REFUSING TO START — another container already holds this repo:" >&2
    echo "$HOLDERS" >&2
    echo "" >&2
    echo "  Two containers relabeling the same host path with ':Z' race. Every check" >&2
    echo "  will still pass and the REPORT WRITE will fail with 'permission denied'," >&2
    echo "  while the oracle exits 0 and the stale file on disk reads as a result." >&2
    echo "  Wait for the other run, or set CENSUS_IGNORE_HOLDERS=1 to override." >&2
    [ "${CENSUS_IGNORE_HOLDERS:-0}" = "1" ] || exit 4
    echo "census: CENSUS_IGNORE_HOLDERS=1 — proceeding anyway; treat any" >&2
    echo "        permission-denied failure below as contention, not a peer defect." >&2
  fi
fi

RUN_T0=$(date +%s)   # the roster stamp and the staleness tests key off this
CUR_REF="$(awk -F= '/^ref[ \t]*=/{gsub(/[ \t]/,"",$2); print $2; exit}' "$REPO_ROOT/tools/oracle-pin.env")"
# A probe against another oracle directory is labelled with THAT directory's commit, never the
# pin's: the banner used to stamp a candidate run "@ oracle <pinned ref>" (2026-11-19).
if [ "$DEST" = "probe" ] && [ -n "${ORACLE_SUB:-}" ] && [ -f "$REPO_ROOT/output/$ORACLE_SUB/PROVENANCE.txt" ]; then
  CUR_REF="$(awk -F'= *' '/^commit/{print substr($2,1,7); exit}' "$REPO_ROOT/output/$ORACLE_SUB/PROVENANCE.txt")"
fi

# PREFLIGHT — is the INSTALLED oracle the pinned one? (added 2026-08-23)
#
# `ref` above is used only as a LABEL: it stamps the roster and names the run. Nothing
# here ever compared it to the binary that actually executes, so a census could run a
# stale or wrong oracle end-to-end and stamp all 45 rows "@ c1b0708" regardless.
# Measured the same day in a genuine fresh clone: oracle-bootstrap warned and installed
# a cc1970f build anyway, and that binary is missing all three CAP checks that are this
# release's entire finding — every peer would have come back green.
#
# check-set-gate.py does catch it afterwards, from the reports' executed digest, and
# this script already runs it. But it catches it as "42 peers are not comparable",
# which reads as a peer problem and sends you looking in the wrong place after a
# multi-hour run. Ask the cheap question first, before spending the hours.
#
# CENSUS_PIN=<ref> — measure at a RETIRED pin (added 2026-10-25). The tier policy leaves
# lower tiers behind the pin on purpose, and a backlog sweep is accepted against the set
# its peers' tracked reports were measured at: `0 of N moved` against a different set is
# not a statement. Before this, the only route was ORACLE=<other binary>, which the run
# announced and then stamped the roster with the CURRENT ref anyway, and gated against the
# current digest. This mode makes the retired ref the label, the stamp and the gate:
#   * <ref> must be a `retired_ref_N` in oracle-pin.env, and its executed-set digest is
#     resolved from there and handed to check-set-gate.py (CHECK_SET_EXPECT);
#   * the oracle is output/s4-oracles-<ref>/ (build it with ORACLE_OUT=<that dir> REPIN=1
#     ORACLE_REF=<ref> tools/oracle-bootstrap.sh), and its PROVENANCE commit must be <ref>;
#   * the validator AND the reference peer come from that directory (refpeer.sh follows
#     ORACLE). Exclusive with ORACLE= and with --probe.
CENSUS_PIN="${CENSUS_PIN:-}"
if [ -n "$CENSUS_PIN" ]; then
  [ "$DEST" != "probe" ] || { echo "census: CENSUS_PIN and --probe are exclusive" >&2; exit 2; }
  [ -z "${ORACLE:-}" ] || { echo "census: CENSUS_PIN and ORACLE= are exclusive" >&2; exit 2; }
  RLINE="$(grep -E "^retired_ref_[0-9]+ *= *$CENSUS_PIN( |$)" "$REPO_ROOT/tools/oracle-pin.env" | head -1)"
  [ -n "$RLINE" ] || { echo "census: CENSUS_PIN=$CENSUS_PIN is not a retired_ref in tools/oracle-pin.env" >&2; exit 2; }
  PFX="$(printf '%s' "$RLINE" | sed -n 's/.*core_executed_check_set_digest \([0-9a-f]\{8,\}\).*/\1/p')"
  CHECK_SET_EXPECT="$(awk -F'= *' -v p="$PFX" '/^retired_core_executed_check_set_digest/ { d=$2; sub(/ .*/, "", d); if (p != "" && index(d, p) == 1) { print d; exit } }' "$REPO_ROOT/tools/oracle-pin.env")"
  [ "${#CHECK_SET_EXPECT}" -eq 64 ] || { echo "census: cannot resolve the executed-set digest for $CENSUS_PIN (prefix '${PFX:-none}')" >&2; exit 2; }
  ORACLE_SUB="s4-oracles-$CENSUS_PIN"
  PROV="$REPO_ROOT/output/$ORACLE_SUB/PROVENANCE.txt"
  [ -f "$PROV" ] || { echo "census: no $PROV — build it: ORACLE_OUT=$REPO_ROOT/output/$ORACLE_SUB REPIN=1 ORACLE_REF=$CENSUS_PIN tools/oracle-bootstrap.sh" >&2; exit 3; }
  HAVE_REF="$(awk -F'= *' '/^commit/{print $2; exit}' "$PROV" | awk '{print $1}')"
  case "$HAVE_REF" in "$CENSUS_PIN"*) ;; *)
    echo "census: ERROR output/$ORACLE_SUB holds $HAVE_REF, not $CENSUS_PIN — refusing to run." >&2; exit 3 ;; esac
  CUR_REF="$CENSUS_PIN"
  export CENSUS_PIN ORACLE_SUB CHECK_SET_EXPECT
  echo "census: RETIRED PIN $CENSUS_PIN — oracle output/$ORACLE_SUB, expecting executed set ${CHECK_SET_EXPECT:0:8}…; the roster is stamped @ $CENSUS_PIN"
fi
PIN_CS="$(awk -F'= *' '/^check_set_digest/{print $2; exit}' "$REPO_ROOT/tools/oracle-pin.env" | awk '{print $1}')"
[ -z "$CENSUS_PIN" ] && PROV="$REPO_ROOT/output/s4-oracles/PROVENANCE.txt"
if [ -n "$CENSUS_PIN" ]; then
  :   # verified against its own retired entry above
elif [ -n "$PIN_CS" ] && [ -f "$PROV" ]; then
  HAVE_CS="$(awk -F'= *' '/^check_set_digest/{print $2; exit}' "$PROV" | awk '{print $1}')"
  if [ -n "$HAVE_CS" ] && [ "$HAVE_CS" != "$PIN_CS" ]; then
    echo "census: ERROR the installed oracle is not the pinned oracle — refusing to run." >&2
    echo "  installed (output/s4-oracles/PROVENANCE.txt): $HAVE_CS" >&2
    echo "  pinned    (tools/oracle-pin.env):             $PIN_CS" >&2
    echo "  A census against this binary would produce numbers that are not comparable" >&2
    echo "  to CONFORMANCE-MATRIX.md, and would stamp the roster '@ $CUR_REF' anyway." >&2
    echo "  Run tools/oracle-bootstrap.sh (it now refuses a mismatched build too)." >&2
    exit 3
  fi
elif [ ! -f "$PROV" ]; then
  echo "census: WARN no output/s4-oracles/PROVENANCE.txt — cannot confirm the installed" >&2
  echo "  oracle matches the pin. Run tools/oracle-bootstrap.sh first." >&2
fi

PEERS=("${ARGS[@]+"${ARGS[@]}"}")
if [ "${#PEERS[@]}" -eq 0 ]; then
  if [ -n "$STALE_ONLY" ]; then
    mapfile -t PEERS < <(roster_peers "$TIER_SEL" "$CUR_REF")
    echo "census: --stale -> peers not already measured at $CUR_REF${TIER_SEL:+ in tier(s) $TIER_SEL}"
  else
    mapfile -t PEERS < <(roster_peers "$TIER_SEL" "")
  fi
fi

if [ "${#PEERS[@]}" -eq 0 ]; then
  echo "census: nothing to run${TIER_SEL:+ for tier(s) $TIER_SEL} — every selected peer is already at $CUR_REF"
  exit 0
fi
echo "census: ${#PEERS[@]} peer(s)${TIER_SEL:+, tier(s) $TIER_SEL} @ oracle $CUR_REF${SESSION_TIERS:+ [session mode for tier(s) $SESSION_TIERS]}${ORACLE_FLAGS:+ [oracle flags: $ORACLE_FLAGS]}${ORACLE:+ -- OVERRIDDEN: ORACLE=$ORACLE (the pin above is NOT what ran)}${REFPEER:+ REFPEER=$REFPEER}"

printf '%s\n' "${PEERS[@]}" | xargs -P "$CONCURRENCY" -I{} bash -c 'census_one "$@"' _ {}

# ---------------------------------------------------------------------------
# Check-set gate — a census is a COMPARISON, and a comparison is only valid if
# every peer was scored on the same checks. The one way that silently stops
# being true is the global -timeout expiring mid-suite: the oracle then stops
# emitting the remaining categories and records them as severity SKIP, which is
# indistinguishable in `summary` from a legitimate --profile core carve-out.
# (asm-x86_64/asm-arm64/riscv64 ran 699 checks to the cohort's 740 for four
# consecutive censuses before anyone noticed — hiding 2 core FAILs each.)
#
# This runs automatically so a non-comparable census cannot be reported as one.
# It does not gate the peers' PASS/FAIL — it gates whether their numbers may be
# placed side by side at all.
# ---------------------------------------------------------------------------
echo
echo "=============================================================="
# Gate ONLY the peers this run produced. A tier run must not inherit an unrelated
# peer's stale deviation from a previous full census — otherwise `--tier M1` exits
# non-zero because of a probe nobody re-ran, and the exit code stops meaning anything.
# A probe run produces measurements, not conformance reports. Gating them with
# check-set-gate (which asks "was every peer scored on the identical CHECK SET?")
# is a category error, and the roster stamp below would attribute a probe to the
# oracle pin. Summarize and stop.
if [ "$DEST" = "probe" ]; then
  echo
  echo "probe results (output/scratch/$PROBE/) — NOT a conformance measurement:"
  printf '  %-24s %-8s %-28s %s\n' PEER STATUS CODE TRUSTED
  for peer in "${PEERS[@]}"; do
    f="$(hostout_for "$peer")"
    if [ -f "$f" ]; then
      # The name is the shell's, not the report's: a probe report need not carry a `peer`
      # member, and reading it from there printed an empty PEER column for every success.
      python3 - "$f" "$peer" <<'PYEOF'
import json,sys
d=json.load(open(sys.argv[1]))
print("  %-24s %-8s %-28s %s" % (sys.argv[2], d.get("status",""),
      d.get("code","") or "-", "yes" if d.get("trusted") else "NO — untrusted"))
PYEOF
    else
      printf '  %-24s %-8s %-28s %s\n' "$peer" "-" "-" "NO REPORT"
    fi
  done
  exit 0
fi

GATE_FILES=()
for peer in "${PEERS[@]}"; do
  f="$(hostout_for "$peer")"
  [ -f "$f" ] && GATE_FILES+=("$f")
done
if [ "${#GATE_FILES[@]}" -eq 0 ]; then
  echo "check-set gate: no reports produced — nothing to gate"; gate_rc=2
else
  "$REPO_ROOT/tools/check-set-gate.py" "${GATE_FILES[@]}"
  gate_rc=$?
fi
if [ "$gate_rc" -ne 0 ]; then
  echo
  echo "!! CENSUS NOT COMPARABLE — see above. Do not publish these numbers as a cohort"
  echo "!! comparison until every peer reports the pinned check set."
fi

# ---------------------------------------------------------------------------
# Stamp the roster. `tools/peer-tiers.tsv` records the oracle pin each peer's
# CURRENT verdict was measured at — that is what makes "which tiers are caught
# up" a question with an exact answer (tools/tier-status.py). Updating it by hand
# is how a tier policy quietly rots, so the census does it: every peer that
# produced a report this run is stamped with the current ref.
#
# Only the pin column moves. Tier and note are hand-maintained and never touched.
# ---------------------------------------------------------------------------
# ⛔ FRESHNESS, NOT EXISTENCE. This tested `[ -f ]`, so a peer whose run wrote NO
# report was stamped anyway off the STALE file already on disk -- recording
# "measured at pin X" for a measurement that did not happen. Seen for real during
# the 0.8.2.25 sweep: `rexx` lost its report write to the `:Z` relabel race, the
# stale-JSON guard said so ON THE SAME RUN, and the roster was stamped three lines
# later. Same defect as the check-set gate counting that file as conforming. The
# test is the one the stale-JSON guard already uses: mtime against the run's start.
STAMPED=$(printf '%s\n' "${PEERS[@]}" | while read -r peer; do
  f="$(hostout_for "$peer")"
  [ -f "$f" ] || continue
  mt=$(stat -c %Y "$f" 2>/dev/null || echo 0)
  [ "$mt" -ge "$RUN_T0" ] && echo "$peer"
done | tr '\n' ' ')
if [ -n "$STAMPED" ]; then
  TSV="$REPO_ROOT/tools/peer-tiers.tsv"
  awk -F'\t' -v OFS='\t' -v ref="$CUR_REF" -v list=" $STAMPED " '
    /^#/ || /^peer\t/ || NF < 3 { print; next }
    { if (index(list, " " $1 " ")) $3 = ref; print }
  ' "$TSV" > "$TSV.tmp" && mv "$TSV.tmp" "$TSV"
  echo
  echo "roster stamped @ $CUR_REF: $(echo "$STAMPED" | wc -w) peer(s)"
  echo "  (tools/peer-tiers.tsv — review with 'git diff tools/peer-tiers.tsv')"
fi

echo
"$REPO_ROOT/tools/tier-status.py" || true
exit "$gate_rc"
