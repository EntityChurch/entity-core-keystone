/*
 * TEST ONLY — the codec C-ABI's session compiled WITH EC_TEST_SEEDS, every exported
 * name renamed ec_* -> ects_* so it links beside the release copy the library
 * carries (cbits/ec_session.c) without a clash. Linked into the conformance test
 * suite only; the peer and the host never see these symbols. Used to replay
 * protocol-generator/shared/test-vectors/session/session-vectors.json.
 */
#define EC_TEST_SEEDS 1
#define ec_session_new             ects_session_new
#define ec_session_new_seeded      ects_session_new_seeded
#define ec_session_free            ects_session_free
#define ec_session_write_handshake ects_session_write_handshake
#define ec_session_read_handshake  ects_session_read_handshake
#define ec_session_is_established  ects_session_is_established
#define ec_session_handshake_hash  ects_session_handshake_hash
#define ec_session_seal            ects_session_seal
#define ec_session_open            ects_session_open
#define ec_session_counter         ects_session_counter
#define ec_session_test_split_keys ects_session_test_split_keys
#define ec_offer_encode            ects_offer_encode
#define ec_offer_parse             ects_offer_parse
#include "../../../../ffi-generator/c-abi/entity-core-codec-ffi-c/src/session.c"
