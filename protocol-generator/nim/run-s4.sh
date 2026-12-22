#!/bin/sh
# S4 conformance harness — entity-core-protocol-nim.
#
# Runs entirely inside the nim-toolchain container (the Go validate-peer oracle is
# a fedora:43 ELF that runs there too, so oracle + peer share one loopback; stays
# sealed-offline with --network=none). Builds the host (nim c), launches it with
# --debug-open-grants (+ --validate when VALIDATE=1), waits for its LISTENING
# line, points validate-peer at it, tears the host down.
#
# DO NOT launch the container uncapped — the host is a long-running TCP server and
# an uncapped runaway can take the machine down. Invoke from the repo root with
# $PODMAN_RUN_CAPS (memory + zero-swap + pids + cpus):
#
#   . tools/podman-caps.sh
#   podman run --security-opt label=disable $PODMAN_RUN_CAPS --rm --network=none -v "$PWD":/work \
#     entity-core-keystone/nim-toolchain:latest sh /work/protocol-generator/nim/run-s4.sh [validate-peer-args...]
#
# Default args: -profile core (the oracle auto-allowlists the §9.0 extension
# carve-out skips). ORACLE/PORT/NOBUILD/VALIDATE env overrides. PORT defaults to
# 7788 so a sibling S4 run in the same tree does not collide on loopback.
#
# JSON_OUT — WHERE A BARE RUN WRITES ITS REPORT (changed 2026-09-08)
# A bare `./run-s4.sh` used to default `-json-out` to this peer's TRACKED
# status/CONFORMANCE-REPORT.json — the signed-off record the matrix publishes — so a
# human diagnostic run silently republished a number nobody had reviewed. The default is
# now a scratch path. To refresh the tracked report, MEASURE it deliberately:
#     tools/run-cohort-census.sh --to-status <peer>       (preferred)
#     JSON_OUT=<path> ./run-s4.sh                          (explicit)

set -eu
PORT="${PORT:-7788}"
ORACLE="${ORACLE:-/work/output/s4-oracles/validate-peer}"

# Preflight: the oracle must actually be there. The run below ends in `|| true` so a
# conformance FAIL does not abort the harness — but that also swallowed a MISSING
# binary, and the script exited 0 having validated nothing. Measured 2026-08-23: a
# fresh clone with no sibling entity-core-go printed one "No such file or directory"
# line and exited 0, i.e. the documented Quick-start command appeared to succeed.
# $ORACLE is a CONTAINER path -- the repo root is mounted at /work -- so the existence
# test has to be made against the HOST path, or it can never pass. Measured 2026-08-27:
# in this form the guard rejected all 33 peers carrying it. It had never been executed.
ORACLE_HOST="$ORACLE"
case "$ORACLE_HOST" in
  /work/*) ORACLE_HOST="$(cd "$(dirname "$0")/../.." && pwd)/${ORACLE_HOST#/work/}" ;;
esac
[ -x "$ORACLE_HOST" ] || { echo "run-s4: ERROR conformance oracle not found at $ORACLE_HOST" >&2
  echo "  The oracle is a gitignored local tool built from the sibling entity-core-go" >&2
  echo "  repo. Clone it NEXT TO this one, then run tools/oracle-bootstrap.sh." >&2
  echo "  See the Quick start in README.md." >&2
  exit 3; }
PROJ=/work/protocol-generator/nim
cd "$PROJ"

if [ "${NOBUILD:-0}" != "1" ]; then
  # --overflowChecks:on keeps the fixed-width uint64 head-form trap live (the
  # keystone Nim posture); -d:release for the throughput the §7b concurrency
  # category needs. TCP_NODELAY (transport.setNoDelay) fixes the Nagle churn.
  nim c --mm:orc --overflowChecks:on -d:release --hints:off \
    -o:/tmp/host src/host.nim >/tmp/nim-build.log 2>&1 \
    || { cat /tmp/nim-build.log; exit 1; }
fi

# --validate enables the §7a conformance handlers (system/validate/{echo,
# dispatch-outbound}) so the validator's validate_echo_dispatch + origination-core
# dispatch_outbound_reentry probes run live instead of honest-SKIP. ON by default
# (cohort convention); set VALIDATE=0 to exercise the SKIP path. (Off in
# production, where dispatch-outbound is a standing outbound originator.)
# Provision the peer's persistent identity at the standard on-disk location so the
# validator's multisig accept-path probe (valid_2of3_peer_signed_accepted) can
# find the peer's keypair and co-sign AS the peer — genuine K-of-N, not env-skip.
# Seed is a fixed 0x11 x 32 (base64 "ERER…"), so the peer_id is deterministic and
# matches what the Go validator derives. NAME follows the Go entity-peer /
# peer-manager convention: ~/.entity/peers/NAME/keypair.
NAME="${PEERNAME:-conformance}"
KPDIR="${HOME:-/root}/.entity/peers/$NAME"
mkdir -p "$KPDIR"
printf '%s\n%s\n%s\n' \
  '-----BEGIN ENTITY PRIVATE KEY-----' \
  'ERERERERERERERERERERERERERERERERERERERERERE=' \
  '-----END ENTITY PRIVATE KEY-----' > "$KPDIR/keypair"

HOST_ARGS="--port $PORT --name $NAME --debug-open-grants"
if [ "${VALIDATE:-1}" = "1" ]; then
  HOST_ARGS="$HOST_ARGS --validate"
fi

# shellcheck disable=SC2086
/tmp/host $HOST_ARGS >/tmp/host.out 2>/tmp/host.err &
HOST_PID=$!
# Deterministic teardown. kill(1) only DELIVERS the signal, so a fire-and-forget
# trap returns while the peer still owns the listening socket and a second invocation
# in the same container fails to bind. Measured 2026-09-02 -- how long the port kept
# accepting connections AFTER the harness had exited: elixir >400ms (and the next run
# did fail, rc=1), julia ~88ms, smalltalk ~4ms, zig and go 0ms. The window is a
# property of the peer runtime, not of the harness, which is why every peer carries
# this and not only the ones that were seen to fail.
reap_host() {
  if command -v refpeer_reap >/dev/null 2>&1; then refpeer_reap; fi
  [ -n "${HOST_PID:-}" ] || return 0
  kill -0 "$HOST_PID" 2>/dev/null || return 0
  kill -TERM "$HOST_PID" 2>/dev/null || true
  # Poll rather than a bare wait: a peer that ignores TERM is bounded at ~5s and then
  # killed, instead of hanging the run forever.
  j=0
  while [ "$j" -lt 50 ]; do
    kill -0 "$HOST_PID" 2>/dev/null || return 0
    j=$((j + 1))
    sleep 0.1
  done
  kill -KILL "$HOST_PID" 2>/dev/null || true
  wait "$HOST_PID" 2>/dev/null || true
}
trap reap_host EXIT INT TERM

i=0
while [ "$i" -lt "${READY_BUDGET_TICKS:-600}" ]; do
  if grep -q '^LISTENING' /tmp/host.out 2>/dev/null; then break; fi
  if ! kill -0 "$HOST_PID" 2>/dev/null; then
    echo "host exited before LISTENING:" >&2
    cat /tmp/host.err >&2
    exit 1
  fi
  i=$((i + 1))
  sleep 0.1
done
# READINESS IS A DEADLINE, AND MISSING IT IS NOT A CONFORMANCE RESULT.
# This loop used to allow 100 x 0.1s = 10s and then FALL THROUGH SILENTLY, so a peer that
# was merely slow to listen was measured as `connection refused` -> FAIL connectivity.
# Measured 2026-09-27 on this host: the wasm peers need ~12s because WasmEdge JIT-compiles
# the module at startup, so rust-wasm censused as 4 checks / 1 FAIL while the same peer
# scored 778 - 0F when given a longer wait. A slow start and a broken peer were
# indistinguishable, and the difference landed in a published-shaped number.
if ! grep -q '^LISTENING' /tmp/host.out 2>/dev/null; then
  echo "peer never printed LISTENING within ${READY_BUDGET_S:-60}s - refusing to run the oracle" >&2
  echo "This is a HARNESS/ENVIRONMENT result, not a conformance result: an oracle pointed at" >&2
  echo "a closed port reports 'connection refused' and that reads as a peer defect." >&2
  [ -s /tmp/host.err ] && { echo "--- peer stderr ---" >&2; tail -20 /tmp/host.err >&2; }
  exit 1
fi
head -1 /tmp/host.out

if [ "$#" -eq 0 ]; then
  set -- -profile core -json-out "${JSON_OUT:-/tmp/ec-s4-nim.json}"
fi
. /work/protocol-generator/shared/tools/refpeer.sh
refpeer_up
"$ORACLE" -addr "127.0.0.1:$PORT" $REFPEER_FLAG "$@" || true

# SURFACE THE STDERR OF THE PEER ITSELF. /tmp/host.err is a path INSIDE a --rm
# container, so without this the dying words of the peer are discarded with the
# container and a mid-run abort leaves a log reading only "connection refused".
# That is not hypothetical: the zig intermittent survived four investigations
# reported as "no crash, empty stderr" until this line existed on that harness,
# and then produced a stack trace on the first reproduction. Emitted on stderr so
# it cannot be mistaken for oracle output, and only when non-empty so a clean run
# stays quiet.
if [ -s /tmp/host.err ]; then
  echo "--- peer stderr (/tmp/host.err) ---" >&2
  cat /tmp/host.err >&2
fi
