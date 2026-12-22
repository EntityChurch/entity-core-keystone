#!/bin/sh
# build-hosts.sh — SPIKE (branch spike/plain only). Builds the two spike hosts the K-15/K-16
# cells (k16-cell.sh) and plain-check-interop.sh stage, inside the spike ghc image, offline:
#   go-host               protocol-generator/go ./cmd/host (CGO, the codec C-ABI's session.c)
#   haskell-host-patched  protocol-generator/haskell exe:host against tls 2.4.3 + the F104
#                         one-argument exporter fix (containers/ghc-toolchain/patches/) ONLY — the
#                         stack the tls13 vector names; stock 2.4.3 is not a tls13 stack (§9)
# The go-host build needs the go image; run the two halves in their own images:
#   podman run --security-opt label=disable --rm $PODMAN_RUN_CAPS --network=none -v <worktree>:/work -v <out>:/out \
#     localhost/entity-core-keystone/go:latest sh /work/tools/spike/build-hosts.sh go
#   podman run --security-opt label=disable --rm $PODMAN_RUN_CAPS --network=none -v <worktree>:/work -v <out>:/out \
#     localhost/entity-core-keystone/ghc-toolchain:spike-tls13 sh /work/tools/spike/build-hosts.sh haskell
# Until 2026-10-16 the patched host was built from a scratch cabal.project.local nobody recorded.
set -eu
case "${1:-}" in
go)
  cd /work/protocol-generator/go/src
  CGO_ENABLED=1 GOWORK=off GOFLAGS=-buildvcs=false go build -o /out/go-host ./cmd/host ;;
haskell)
  V=/work/tools/spike/tls13-vector
  H=/work/protocol-generator/haskell
  TAR=/opt/cabal-home/packages/hackage.haskell.org/tls/2.4.3/tls-2.4.3.tar.gz
  sha256sum "$TAR"
  T=/tmp/tls-patched
  rm -rf "$T"; mkdir -p "$T"; tar xzf "$TAR" -C "$T"
  (cd "$T/tls-2.4.3" && git apply -p1 /work/containers/ghc-toolchain/patches/tls-2.4.3-f104-exporter-hash-empty.patch)
  P=/tmp/hosts.project
  { echo "packages: $H $T/tls-2.4.3"
    sed -n '/^index-state/,$p' "$H/cabal.project"; } > "$P"
  cp "$H/cabal.project.freeze" "$P.freeze"
  cabal build --offline --project-file="$P" --builddir=/tmp/bd-hosts exe:host
  cp "$(cabal list-bin --offline --project-file="$P" --builddir=/tmp/bd-hosts exe:host)" /out/haskell-host-patched ;;
*) echo "usage: build-hosts.sh go|haskell" >&2; exit 2 ;;
esac
ls -la /out
