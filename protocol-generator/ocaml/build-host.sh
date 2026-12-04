#!/usr/bin/env bash
# Stage the ocaml host for the cross-implementation interop harness
# (tools/channel-interop/, protocol-generator/shared/channel-interop/CHECKS.md): builds
# bin/host.exe (release) in the ocaml-toolchain image and copies it, with the codec C-ABI
# library it links, into OUT:
#
#   OUT/host                     a launcher: puts OUT on LD_LIBRARY_PATH, execs ocaml-host
#   OUT/ocaml-host               the host (needs libssl/libcrypto 3.5: the ocaml-toolchain image)
#   OUT/libentitycore_codec.so   the ecs session's Noise state machine
#
# The host serves one binding per listener and runs the shared check list as a client:
#   OUT/host --port P --debug-open-grants -channel ecs|tls13|plain   -> "LISTENING <port>"
#   OUT/host -check tls13://h:p | plain://h:p | ecs://h:p | h:p
#       -> "check: PASS|FAIL <row> ...", then "check: done N pass, M fail"; exit 0 iff all pass
#
# Two ways to run it:
#   build-host.sh                       from the host: runs itself in the image, OUT defaults
#                                       to <repo>/output/interop (must be under output/)
#   build-host.sh --in-image OUT BUILD  inside the image (tools/channel-interop/peers.tsv's
#                                       build column): the tree may be read-only; dune builds
#                                       into BUILD, and only OUT and BUILD are written
#
# Needs the codec C-ABI built first (ffi-generator/c-abi/entity-core-codec-ffi-c/build,
# its README); without it codec-env.sh stops the build, and the harness reports a FAIL.
set -euo pipefail

if [ "${1:-}" = "--in-image" ]; then
  OUT="${2:?--in-image OUT BUILD}"; BUILD="${3:?--in-image OUT BUILD}"
  cd "$(dirname "$0")"
  . ./codec-env.sh
  dune build --build-dir "$BUILD/_build" --release bin/host.exe
  mkdir -p "$OUT"
  cp -f "$BUILD/_build/default/bin/host.exe" "$OUT/ocaml-host"
  cp -f "$CODEC_DIR/libentitycore_codec.so" "$OUT/"
  cat > "$OUT/host" <<'LAUNCH'
#!/bin/sh
d="$(dirname "$0")"
LD_LIBRARY_PATH="$d${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" exec "$d/ocaml-host" "$@"
LAUNCH
  chmod +x "$OUT/host" "$OUT/ocaml-host"
  ls -la "$OUT"
  exit 0
fi

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
. "$REPO_ROOT/tools/podman-caps.sh"
OUT="${OUT:-$REPO_ROOT/output/interop}"
case "$OUT" in "$REPO_ROOT"/output/*) ;; *) echo "build-host: OUT must be under $REPO_ROOT/output/" >&2; exit 2 ;; esac
mkdir -p "$OUT" "$REPO_ROOT/output/interop-build/ocaml"
REL="${OUT#"$REPO_ROOT"/}"
podman run $PODMAN_RUN_CAPS --rm --security-opt label=disable --network=none \
  -v "$REPO_ROOT":/work:ro -v "$OUT":/out -v "$REPO_ROOT/output/interop-build/ocaml":/build \
  entity-core-keystone/ocaml-toolchain:latest \
  bash -lc 'bash /work/protocol-generator/ocaml/build-host.sh --in-image /out /build'
echo "build-host: staged in $REL"
