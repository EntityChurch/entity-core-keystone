# Sourced by every harness that builds or runs this peer, inside the container: the
# peer links libentitycore_codec for the session layer (core §4.0). FFI=c (default)
# or FFI=rust selects the implementation; the two are byte-interchangeable.
case "${FFI:-c}" in
  c)    CODEC_DIR=/work/ffi-generator/c-abi/entity-core-codec-ffi-c/build ;;
  rust) CODEC_DIR=/work/ffi-generator/c-abi/entity-core-codec-ffi-rust/target/release ;;
  *)    echo "unknown FFI impl: ${FFI} (want c|rust)" >&2; exit 2 ;;
esac
if [ ! -f "$CODEC_DIR/libentitycore_codec.so" ]; then
  echo "missing $CODEC_DIR/libentitycore_codec.so -- build the codec C-ABI first" >&2
  exit 3
fi
export LIBRARY_PATH="$CODEC_DIR${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$CODEC_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
