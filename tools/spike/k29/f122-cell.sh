#!/bin/bash
set -u; K=/k; export HOME=/tmp/home; mkdir -p $HOME/.entity/peers/conformance; cd /tmp
printf '%s\n%s\n%s\n' '-----BEGIN ENTITY PRIVATE KEY-----' 'ERERERERERERERERERERERERERERERERERERERERERE=' '-----END ENTITY PRIVATE KEY-----' > $HOME/.entity/peers/conformance/keypair
wait_up() { for _ in $(seq 200); do (echo >/dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
$K/go-host --port 7001 --name conformance --debug-open-grants --validate -channel plain >/dev/null 2>&1 &
$K/entity-peer -addr 127.0.0.1:7002 -open-access -accept-plain >/dev/null 2>&1 &
wait_up 7001; wait_up 7002
python3 $K/relay.py 7003 7001 > $K/f122-relay.log 2>&1 &
wait_up 7003
$K/validate-peer -channel plain -addr 127.0.0.1:7003 -reference-peer 127.0.0.1:7002 -category session_layer > $K/f122-vp.txt 2>&1; echo vp rc=$?
grep -E 'Summary' $K/f122-vp.txt
sort $K/f122-relay.log | uniq -c
