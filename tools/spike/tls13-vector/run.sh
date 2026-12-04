#!/bin/sh
# run.sh — SPIKE (branch spike/tls13-vector). Runs the vector: the go initiator against
# the haskell responder, each variant twice, on one loopback, inside the spike ghc
# image (--network=none). Binaries in /out (go: tls13vector; haskell:
# tls13-vector-hs-{patched,stock}); results to /out/run-<variant>-<n>.txt.
# Every input below is fixed, and each is the SHA-256 of the text beside it.
set -u
GO_SEED='entity-core tls13 exporter vector / initiator tls randomness / 1'
HS_DEBUG_SEED=$(printf '%s' 'entity-core tls13 exporter vector / responder tls randomness / 1' | sha256sum | cut -c1-64)
CERT_SEED=$(printf '%s' 'entity-core tls13 exporter vector / responder certificate key / 1' | sha256sum | cut -c1-64)
CERT_SERIAL=0102030405060708
PEER_SEED=$(printf '%s' 'entity-core tls13 exporter vector / responder identity / 1' | sha256sum | cut -c1-64)
TS=1760486400000
port=7950
for variant in patched stock; do
  for n in $(seq 1 ${RUNS:-6}); do
    port=$((port + 1)); o=/out/run-$variant-$n.txt
    timeout 20 /out/tls13-vector-hs-$variant $port $HS_DEBUG_SEED $CERT_SEED $CERT_SERIAL $PEER_SEED $TS >$o.hs 2>&1 &
    i=0; while [ $i -lt 100 ] && ! grep -q LISTENING $o.hs 2>/dev/null; do sleep 0.1; i=$((i + 1)); done
    timeout 15 /out/tls13vector -addr 127.0.0.1:$port -seed "$GO_SEED" -peer-seed $PEER_SEED -timestamp $TS >$o.go 2>&1
    wait
    { echo "inputs: go_seed_text=$GO_SEED hs_debug_seed=$HS_DEBUG_SEED cert_seed=$CERT_SEED cert_serial=$CERT_SERIAL peer_seed=$PEER_SEED timestamp=$TS"
      cat $o.hs $o.go; } > $o
    rm -f $o.hs $o.go
    echo "$variant run $n: $(grep -c . $o) lines, $(grep -c 'error' $o) errors"
  done
done
