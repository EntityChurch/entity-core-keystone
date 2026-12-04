/*
 * The §4.0 session (core 0.8.3.26): Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256.
 *
 * This peer does not carry its own Noise implementation. It compiles the codec
 * C-ABI's session (ENTITY-CODEC-C-ABI-V1.md §4.7, prototypes in
 * ffi-generator/c-abi/spec/entitycore_session_draft.h) from the C implementation's
 * source, in place, and binds it from Haskell (EntityCore.Session). Built WITHOUT
 * EC_TEST_SEEDS: the seeded constructor and the split-key accessor do not exist in
 * the library or the host. The test suite compiles a second, renamed copy with
 * them (test/cbits/ec_session_seeded.c).
 */
#include "../../../ffi-generator/c-abi/entity-core-codec-ffi-c/src/session.c"
