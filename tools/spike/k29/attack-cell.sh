#!/bin/bash
# attack-cell.sh <go|gospike|haskell> <ecs|plain|tls13> — K-29-3, the Go spike host's -attack against one seat
set -u; K=/k; export HOME=/tmp/home; mkdir -p $HOME/.entity/peers/conformance; cd /tmp
printf '%s\n%s\n%s\n' '-----BEGIN ENTITY PRIVATE KEY-----' 'ERERERERERERERERERERERERERERERERERERERERERE=' '-----END ENTITY PRIVATE KEY-----' > $HOME/.entity/peers/conformance/keypair
wait_up() { for _ in $(seq 200); do (echo >/dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
seat=$1 b=$2
case $seat in
go) case $b in plain) $K/entity-peer -addr 127.0.0.1:7001 -open-access -accept-plain >$K/atk-$seat-$b.srv.log 2>&1 & ;;
               tls13) $K/entity-peer -addr 127.0.0.1:7001 -open-access >$K/atk-$seat-$b.srv.log 2>&1 & ;;
               *) $K/entity-peer -addr 127.0.0.1:7001 -open-access >$K/atk-$seat-$b.srv.log 2>&1 & ;; esac ;;
gospike) $K/go-host --port 7001 --name conformance --debug-open-grants -channel $b >$K/atk-$seat-$b.srv.log 2>&1 & ;;
haskell) $K/haskell-host-patched --port 7001 --name conformance --debug-open-grants -channel $b >$K/atk-$seat-$b.srv.log 2>&1 & ;;
esac
wait_up 7001
case $b in ecs) a=127.0.0.1:7001;; *) a=$b://127.0.0.1:7001;; esac
timeout 200 $K/go-host -attack $a
