#!/bin/sh
# tls13-interop.sh — SPIKE (branch spike/tls13 only). Cross-implementation interop of the two channel
# bindings between the keystone go and haskell hosts, both directions, on one loopback.
# Run INSIDE the spike ghc image, with the go host built beforehand to /work/output/interop/go-host.
# Each server is bounded by `timeout` and exits on its own; nothing is signalled.
#   GO=/work/output/interop/go-host HS=<haskell host> sh tools/spike/tls13-interop.sh
set -u
GO="${GO:-/work/output/interop/go-host}"
HS="${HS:?set HS to the haskell host binary}"
LIFE="${LIFE:-6}"
port=7900; pass=0; fail=0
bin_for() { case "$1" in go) echo "$GO" ;; haskell) echo "$HS" ;; esac; }
for binding in ecs tls13; do
  for pair in go:go haskell:haskell go:haskell haskell:go; do
    srv=${pair%%:*}; cli=${pair##*:}; port=$((port + 1))
    out=/tmp/interop-$binding-$srv-$cli.log
    timeout "$LIFE" "$(bin_for "$srv")" --port "$port" -channel "$binding" >"$out" 2>&1 &
    i=0; while [ $i -lt 50 ] && ! grep -q LISTENING "$out" 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    case "$binding" in tls13) addr="tls13://127.0.0.1:$port" ;; *) addr="127.0.0.1:$port" ;; esac
    line=$(timeout 5 "$(bin_for "$cli")" -dial-probe "$addr" 2>&1 | grep '^dial-probe:' | head -1)
    wait
    case "$line" in "dial-probe: ok"*) pass=$((pass + 1)); v=PASS ;; *) fail=$((fail + 1)); v=FAIL ;; esac
    printf '%-5s %-6s server=%-8s client=%-8s %s\n' "$v" "$binding" "$srv" "$cli" "${line:-<no probe line>}"
  done
done
echo "interop: $pass pass, $fail fail (of $((pass + fail)))"
