/*
 * TEST ONLY — rename the C-ABI session's exported names ec_* -> ects_* for the seeded
 * copy (test/ecs_session_seeded.c) and its one caller (test/session.c).
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef EC_ECS_SEEDED_NAMES_H
#define EC_ECS_SEEDED_NAMES_H
#define EC_TEST_SEEDS 1
#define ec_session                 ects_session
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
#endif
