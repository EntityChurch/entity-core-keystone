/* Test-only (core §4.0 known-answer replay): the C-ABI session source compiled with
 * EC_TEST_SEEDS under a private prefix, so the seeded build links beside the release
 * libentitycore_codec without either shadowing the other. Force-included ahead of
 * ffi-generator/c-abi/entity-core-codec-ffi-c/src/session.c by build-kat-lib.sh. */
#define EC_TEST_SEEDS 1
#define ec_session_new kat_session_new
#define ec_session_new_seeded kat_session_new_seeded
#define ec_session_free kat_session_free
#define ec_session_write_handshake kat_session_write_handshake
#define ec_session_read_handshake kat_session_read_handshake
#define ec_session_is_established kat_session_is_established
#define ec_session_handshake_hash kat_session_handshake_hash
#define ec_session_seal kat_session_seal
#define ec_session_open kat_session_open
#define ec_session_counter kat_session_counter
#define ec_session_test_split_keys kat_session_test_split_keys
#define ec_offer_encode kat_offer_encode
#define ec_offer_parse kat_offer_parse
