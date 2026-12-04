#!/usr/bin/env bash
# tools/channel-interop/run.sh — every ordered server/client pair of the peer hosts in
# peers.tsv × the channel bindings, each host in its own toolchain image, pairs sharing a
# network-less podman pod's loopback. Rows and the host CLI: protocol-generator/shared/
# channel-interop/CHECKS.md. Knobs: PEERS, BINDINGS, NOBUILD=1, SERVER_LIFE, CLIENT_LIFE.
# Writes only under output/channel-interop/. Exit 0 only when every pair passed.
set -euo pipefail
exec python3 "$(dirname "$0")/run.py" "$@"
