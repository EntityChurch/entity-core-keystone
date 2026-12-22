#!/bin/sh
# build-hs.sh — SPIKE (branch spike/tls13-vector). Builds the RESPONDER half of the
# tls13 exporter vector twice, inside the spike ghc image, offline:
#   patched: tls 2.4.3 + 01 (the F104 one-argument fix) + 02 (log-only instrumentation)
#   stock:   tls 2.4.3 + 02 only — so the vector also pins what stock 2.4.3 computes
# The tls source is the image's own Hackage tarball; nothing is fetched.
#   podman run --security-opt label=disable --rm $PODMAN_RUN_CAPS --network=none -v <worktree>:/work -v <out>:/out \
#     localhost/entity-core-keystone/ghc-toolchain:spike-tls13 sh /work/tools/spike/tls13-vector/build-hs.sh
set -eu
V=/work/tools/spike/tls13-vector
H=/work/protocol-generator/haskell
TAR=/opt/cabal-home/packages/hackage.haskell.org/tls/2.4.3/tls-2.4.3.tar.gz
sha256sum "$TAR"
for variant in patched stock; do
  T=/tmp/tls-$variant
  rm -rf "$T"; mkdir -p "$T"; tar xzf "$TAR" -C "$T"
  (cd "$T/tls-2.4.3"
   if [ "$variant" = patched ]; then git apply -p1 /work/containers/ghc-toolchain/patches/tls-2.4.3-f104-exporter-hash-empty.patch; fi
   git apply -p1 "$V/tls-patches/02-vector-keylog-instrumentation.patch")
  P=/tmp/vec-$variant.project
  { echo "packages: $H $T/tls-2.4.3"
    sed -n '/^index-state/,$p' "$H/cabal.project"; } > "$P"
  cp "$H/cabal.project.freeze" "$P.freeze"
  cabal build --offline --project-file="$P" --builddir="/tmp/bd-$variant" -f tls13-vector exe:tls13-vector
  cp "$(cabal list-bin --offline --project-file="$P" --builddir="/tmp/bd-$variant" -f tls13-vector exe:tls13-vector)" "/out/tls13-vector-hs-$variant"
done
ls -la /out
