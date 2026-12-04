#!/bin/sh
# SUPERSEDED: tools/channel-interop/ (N peers, each in its own image, every binding; the rows are
# protocol-generator/shared/channel-interop/CHECKS.md). Kept as the spike record it was measured with.
# plain-check-interop.sh — SPIKE (branch spike/plain only). Runs the spike file's -check list (§5.2) for every
# server/client pair of the keystone go and haskell hosts over ecs, plain and tls13, on one loopback.
# Run INSIDE the spike ghc image, with both hosts staged beforehand:
#   GO=/work/output/interop/go-host HS=/work/output/interop/haskell-host sh tools/spike/plain-check-interop.sh
# Each server is bounded by `timeout` and exits on its own; nothing is signalled.
set -u
GO="${GO:-/work/output/interop/go-host}"
HS="${HS:-/work/output/interop/haskell-host}"
LIFE="${LIFE:-40}"
BINDINGS="${BINDINGS:-ecs plain tls13}"
port=7950; pairs_ok=0; pairs_bad=0
bin_for() { case "$1" in go) echo "$GO" ;; haskell) echo "$HS" ;; esac; }
for binding in $BINDINGS; do
  for pair in go:go haskell:haskell go:haskell haskell:go; do
    srv=${pair%%:*}; cli=${pair##*:}; port=$((port + 1))
    out=/tmp/check-$binding-$srv-$cli.srv.log
    timeout "$LIFE" "$(bin_for "$srv")" --port "$port" --debug-open-grants -channel "$binding" >"$out" 2>&1 &
    i=0; while [ $i -lt 100 ] && ! grep -q LISTENING "$out" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    case "$binding" in tls13) addr="tls13://127.0.0.1:$port" ;; plain) addr="plain://127.0.0.1:$port" ;; *) addr="127.0.0.1:$port" ;; esac
    res=/tmp/check-$binding-$srv-$cli.cli.log
    timeout 30 "$(bin_for "$cli")" -check "$addr" >"$res" 2>&1; rc=$?
    done_line=$(grep '^check: done' "$res" | tail -1)
    if [ "$rc" -eq 0 ] && [ -n "$done_line" ]; then pairs_ok=$((pairs_ok + 1)); v=PASS; else pairs_bad=$((pairs_bad + 1)); v=FAIL; fi
    printf '%-5s %-6s server=%-8s client=%-8s %s\n' "$v" "$binding" "$srv" "$cli" "${done_line:-<no done line, rc=$rc>}"
    grep '^check: FAIL' "$res" | sed 's/^/        /'
    wait
  done
done
echo "check-interop: $pairs_ok pairs pass, $pairs_bad fail (of $((pairs_ok + pairs_bad)))"
