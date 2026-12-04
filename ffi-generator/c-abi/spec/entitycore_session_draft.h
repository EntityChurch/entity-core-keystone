/*
 * entitycore_session_draft.h — DRAFT session surface of the Entity Codec C-ABI.
 *
 * Normative text: ENTITY-CODEC-C-ABI-V1.md §4.7 (DRAFT). This header is NOT part of
 * the ABI until §4.7 leaves DRAFT; then these declarations move into
 * entitycore_codec.h and this file is deleted. Both implementations build against it
 * meanwhile so that they implement one set of prototypes.
 *
 * Suite: Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256 (core proposal post-0.8.3.25
 * rev 4, S-1). Token processing: e1 -> EncryptAndHash(ek) (= MixHash, no key yet);
 * ekem1 -> EncryptAndHash(ct) then MixKey(ss). M1 = 1216 bytes, M2 = 1152 bytes.
 * Rekey is signalled (rev 4): sealing/opening a REKEY message runs Rekey(); there is
 * no automatic and no bare rekey.
 */
#ifndef ENTITYCORE_SESSION_DRAFT_H
#define ENTITYCORE_SESSION_DRAFT_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EC_SESSION_FAILED     -10   /* handshake or transport failure; the session is dead */

#define EC_SESSION_INITIATOR    1
#define EC_SESSION_RESPONDER    2
#define EC_SESSION_SEND         1
#define EC_SESSION_RECV         2

#define EC_SESSION_SUITE      "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256"
#define EC_SESSION_M1_LEN     1216
#define EC_SESSION_M2_LEN     1152
#define EC_SESSION_HASH_LEN   32
#define EC_SESSION_MAX_CT     65535
#define EC_SESSION_TAG_LEN    16
#define EC_SESSION_KEY_MAX_MESSAGES 65536u /* per key, the last of which is a REKEY */

#define EC_SESSION_DATA         1
#define EC_SESSION_CLOSE        2
#define EC_SESSION_REKEY        3

typedef struct ec_session ec_session_t;

int32_t ec_session_new(int32_t role, const uint8_t *prologue, size_t prologue_len,
                       ec_session_t **out_session);
void    ec_session_free(ec_session_t *session);

int32_t ec_session_write_handshake(ec_session_t *session, uint8_t *out, size_t out_cap,
                                   size_t *out_len);
int32_t ec_session_read_handshake(ec_session_t *session, const uint8_t *in, size_t in_len);
int32_t ec_session_is_established(const ec_session_t *session);
int32_t ec_session_handshake_hash(const ec_session_t *session, uint8_t *out32);

/* out receives len16be || ciphertext. */
int32_t ec_session_seal(ec_session_t *session, uint8_t type, const uint8_t *body,
                        size_t body_len, size_t pad_len, uint8_t *out, size_t out_cap,
                        size_t *out_len);
/* ct is the ciphertext WITHOUT its 2-byte length prefix. */
int32_t ec_session_open(ec_session_t *session, const uint8_t *ct, size_t ct_len,
                        uint8_t *out_type, uint8_t *body, size_t body_cap, size_t *body_len);
/* Messages the current key in that direction has protected; UINT64_MAX on a bad argument. */
uint64_t ec_session_key_uses(const ec_session_t *session, int32_t direction);
/* The nonce in that direction (continues across Rekey()); UINT64_MAX on a bad argument. */
uint64_t ec_session_counter(const ec_session_t *session, int32_t direction);

/* "ECS" 0x01 || n || n x (len || name). names are (ptr,len) pairs. */
int32_t ec_offer_encode(const uint8_t *const *names, const size_t *name_lens, size_t n,
                        uint8_t *out, size_t out_cap, size_t *out_len);
/* Validates the malformed-offer rules; on success writes the count of names and the
 * number of bytes consumed. Names are not copied out: offsets are re-derivable. */
int32_t ec_offer_parse(const uint8_t *in, size_t in_len, size_t *out_n, size_t *out_consumed);

#ifdef EC_TEST_SEEDS
/* Test-only: replaces the CSPRNG. Responder ignores mlkem_seed64 (it has no KEM key);
 * initiator ignores encaps_coins32. Release artifacts MUST NOT export this, nor the
 * split-key accessor below. */
int32_t ec_session_new_seeded(int32_t role, const uint8_t *prologue, size_t prologue_len,
                              const uint8_t *x25519_ephemeral32, const uint8_t *mlkem_seed64,
                              const uint8_t *encaps_coins32, ec_session_t **out_session);
/* The two Split() keys after the handshake: k1 (initiator->responder), k2. */
int32_t ec_session_test_split_keys(const ec_session_t *session, uint8_t *k1_32, uint8_t *k2_32);
#endif

#ifdef __cplusplus
}
#endif
#endif
