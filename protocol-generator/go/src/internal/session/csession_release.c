//go:build !ecseeds

/* The codec C-ABI's session (ENTITY-CODEC-C-ABI-V1.md §4.7, entitycore_session_draft.h),
 * compiled in place from the C implementation: the release build, WITHOUT EC_TEST_SEEDS,
 * so the seeded constructor and the split-key accessor do not exist in the peer. */
#include "../../../../../ffi-generator/c-abi/entity-core-codec-ffi-c/src/session.c"
