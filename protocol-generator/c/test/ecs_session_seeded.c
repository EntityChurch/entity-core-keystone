/*
 * TEST ONLY — the codec C-ABI's session compiled WITH EC_TEST_SEEDS, every exported name
 * renamed ec_* -> ects_* so it links beside the release copy the peer carries
 * (src/ecs_session.c) without a clash. Linked into test/session.c only; the peer and the
 * host never see these symbols. Used to replay
 * protocol-generator/shared/test-vectors/session/session-vectors.json.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "ecs_seeded_names.h"
#include "../../../ffi-generator/c-abi/entity-core-codec-ffi-c/src/session.c"
