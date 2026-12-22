/*
 * The §4.0 session's Noise (Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256), and the
 * `ecs` channel's bytes around it.
 *
 * This peer does not carry its own Noise implementation. It compiles the codec
 * C-ABI's session (ENTITY-CODEC-C-ABI-V1.md §4.7, prototypes in
 * ffi-generator/c-abi/spec/entitycore_session_draft.h) from the C implementation's
 * source, in place — the shape the haskell peer's cbits/ec_session.c has. Built
 * WITHOUT EC_TEST_SEEDS: the seeded constructor and the split-key accessor do not
 * exist in the library or the host. The test suite compiles a second, renamed copy
 * with them (test/ecs_session_seeded.c).
 * SPDX-License-Identifier: Apache-2.0
 */
#include "../../../ffi-generator/c-abi/entity-core-codec-ffi-c/src/session.c"
/* ...and the `ecs` channel framing over it (§4.8, ec_ecs_*), likewise in place. */
#include "../../../ffi-generator/c-abi/entity-core-codec-ffi-c/src/ecs_framing.c"
