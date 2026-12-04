#!/usr/bin/env bash
# Stage the ocaml host for the cross-implementation interop harness: builds bin/host.exe
# (release) in the ocaml-toolchain image and copies it, with the codec C-ABI library it
# links, into OUT (default <repo>/output/interop):
#
#   OUT/ocaml-host               the host (needs libssl/libcrypto 3.5 and OUT on LD_LIBRARY_PATH)
#   OUT/libentitycore_codec.so   the ecs session's Noise state machine
#
# The host serves one binding per listener and runs the shared check list as a client:
#   LD_LIBRARY_PATH=OUT OUT/ocaml-host --port P --debug-open-grants -channel ecs|tls13|plain
#       -> prints "LISTENING <port>"
#   LD_LIBRARY_PATH=OUT OUT/ocaml-host -check tls13://h:p | plain://h:p | ecs://h:p | h:p
#       -> "check: PASS|FAIL <row> ...", then "check: done N pass, M fail"; exit 0 iff all pass
# The binary runs in the ocaml-toolchain image (the codec .so and OpenSSL are there); the
# go host is libc-only, so both can share that image's loopback.
#
# Needs the codec C-ABI built first (ffi-generator/c-abi/entity-core-codec-ffi-c/build).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
OUT="${OUT:-$REPO_ROOT/output/interop}"
case "$OUT" in "$REPO_ROOT"/output/*) ;; *) echo "build-host: OUT must be under $REPO_ROOT/output/" >&2; exit 2 ;; esac
mkdir -p "$OUT"
REL="${OUT#"$REPO_ROOT"/}"
podman run $PODMAN_RUN_CAPS --rm --security-opt label=disable --network=none \
  -v "$REPO_ROOT":/work:Z entity-core-keystone/ocaml-toolchain:latest \
  bash -lc 'set -e; cd /work/protocol-generator/ocaml && . ./codec-env.sh && dune build --release bin/host.exe \
            && cp -f _build/default/bin/host.exe /work/'"$REL"'/ocaml-host \
            && cp -f "$CODEC_DIR/libentitycore_codec.so" /work/'"$REL"'/ && ls -la /work/'"$REL"
