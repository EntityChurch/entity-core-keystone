#!/bin/sh
# Builds the TEST-ONLY seeded session library for the §4.0 known-answer replay
# (test/kat/session_kat.ml). Runs inside containers/c-toolchain (its Koji-pinned
# libsodium 1.0.22 static archive is what the release libentitycore_codec bundles).
# The output goes to /work/output/ocaml-kat/, never into the tree; the peer never
# links it. Invoke from the repo root via run-s2.sh.
set -eu
SRC=/work/ffi-generator/c-abi/entity-core-codec-ffi-c
OUT=/work/output/ocaml-kat
KAT=/work/protocol-generator/ocaml/test/kat
mkdir -p "$OUT"
gcc -std=c11 -O2 -fPIC -shared -include "$KAT/rename.h" \
  -I "$SRC/include" -I /work/ffi-generator/c-abi/spec \
  "$SRC/src/session.c" /usr/lib64/libsodium.a \
  -Wl,--version-script="$KAT/kat.map" -Wl,--exclude-libs,ALL \
  -o "$OUT/libeckat_session.so"
nm -D --defined-only "$OUT/libeckat_session.so" | awk '{print $3}' | grep -v '^kat_' && {
  echo "build-kat-lib: a non-kat_ symbol is exported" >&2; exit 1; } || true
echo "build-kat-lib: $OUT/libeckat_session.so"
