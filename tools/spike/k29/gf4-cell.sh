#!/bin/bash
set -u; K=/k; cd /tmp
wait_up() { for _ in $(seq 200); do (echo >/dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; return 1; }
$K/entity-peer -addr 127.0.0.1:7001 -open-access >/dev/null 2>&1 &
$K/entity-peer -addr 127.0.0.1:7002 -open-access >/dev/null 2>&1 &
wait_up 7001; wait_up 7002
$K/validate-peer -channel ecs -addr 127.0.0.1:7001 -reference-peer 127.0.0.1:7002 -category session_layer -json-out $K/gf4-go.json > $K/gf4-go.txt 2>&1
sed -n 1,8p $K/gf4-go.txt; grep Summary $K/gf4-go.txt; grep -c keepalive $K/gf4-go.json
