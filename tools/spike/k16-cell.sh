#!/bin/bash
# k16-cell.sh — SPIKE (branch spike/plain only). One K-15 or K-16 cell (go ROUTING-2026-10-15-d §4, -15-e §6):
#   k15 <binding> <go|haskell> <once_max_ms>   our -check as client against go's entity-peer
#   k16 <go|haskell> <binding> <session_layer|core>   go's validate-peer against our spike peer
# Runs as the container's main process, so its background servers end with the container (no kill).
# Stage into /k: entity-peer, validate-peer (go oracle), go-host$SFX, haskell-host-patched$SFX; then e.g.
#   podman run --security-opt label=disable --rm $PODMAN_RUN_CAPS --network=none -e SFX=.fix -v <dir>:/k \
#     localhost/entity-core-keystone/ghc-toolchain:spike-tls13 /k/k16-cell.sh k16 go plain core
set -u
K=/k; GOP=$K/entity-peer; VP=$K/validate-peer
export HOME=/tmp/home; mkdir -p $HOME/.entity/peers/conformance; cd /tmp
printf '%s\n%s\n%s\n' '-----BEGIN ENTITY PRIVATE KEY-----' 'ERERERERERERERERERERERERERERERERERERERERERE=' '-----END ENTITY PRIVATE KEY-----' > $HOME/.entity/peers/conformance/keypair
wait_up() { for _ in $(seq 200); do (echo >/dev/tcp/127.0.0.1/$1) 2>/dev/null && return 0; sleep 0.1; done; echo "port $1 not up"; return 1; }
url() { case "$1" in ecs) echo "127.0.0.1:$2";; *) echo "$1://127.0.0.1:$2";; esac; }
SFX=${SFX:-}
bin() { case "$1" in go) echo $K/go-host$SFX;; haskell) echo $K/haskell-host-patched$SFX;; esac; }
mode=$1; shift
case $mode in
k15) b=$1 cli=$2 once=$3; tag=k15-$b-$cli-once$once${SFX}
  $GOP -addr 127.0.0.1:7001 -open-access -accept-plain -once-max-ms $once >$K/$tag.srv.log 2>&1 &
  wait_up 7001
  timeout 60 $(bin $cli) -check "$(url $b 7001)" >$K/$tag.cli.log 2>&1; rc=$?
  printf 'K15 once=%-5s %-6s client=%-8s rc=%s %s\n' $once $b $cli $rc "$(grep '^check: done' $K/$tag.cli.log | tail -1)"
  grep '^check: FAIL' $K/$tag.cli.log | sed 's/^/      /' ;;
k16) srv=$1 b=$2 what=$3; tag=k16-$srv-$b-$what${SFX}
  $GOP -addr 127.0.0.1:7002 -open-access -accept-plain >$K/$tag.ref.log 2>&1 &
  $(bin $srv) --port 7001 --name conformance --debug-open-grants --validate -channel $b >$K/$tag.srv.log 2>&1 &
  wait_up 7001; wait_up 7002
  if [ $what = session_layer ]; then sel=(-category session_layer); else sel=(-profile core); fi
  $VP -channel $b -addr 127.0.0.1:7001 -reference-peer 127.0.0.1:7002 "${sel[@]}" -json-out $K/$tag.json >$K/$tag.txt 2>&1; rc=$?
  echo "K16 $what server=$srv $b rc=$rc"; grep -iE "summary|budget|NEVER RAN" -A2 $K/$tag.txt | head -6 ;;
esac
