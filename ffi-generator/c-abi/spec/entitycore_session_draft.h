/*
 * entitycore_session_draft.h — DRAFT session surface of the Entity Codec C-ABI.
 *
 * Normative text: ENTITY-CODEC-C-ABI-V1.md §4.7 and §4.8 (DRAFT). This header is NOT part of
 * the ABI until §4.7 leaves DRAFT; then these declarations move into
 * entitycore_codec.h and this file is deleted. Both implementations build against it
 * meanwhile so that they implement one set of prototypes.
 *
 * Suite: Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256 (core proposal post-0.8.3.25
 * rev 14, S-1). Token processing: e1 -> EncryptAndHash(ek) (= MixHash, no key yet);
 * ekem1 -> EncryptAndHash(ct) then MixKey(ss). M1 = 1216 bytes, M2 = 1152 bytes.
 * Transport (rev 14): plaintext = type (1 byte) || body, associated data empty, nonce =
 * messages in that direction from zero. Types DATA and CLOSE only: no REKEY, no padding,
 * no per-key message limit (rev 4's EC_SESSION_REKEY, EC_SESSION_KEY_MAX_MESSAGES,
 * seal's pad_len and ec_session_key_uses are removed).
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
#define EC_SESSION_MIN_CT     17    /* the type byte and the tag */

#define EC_SESSION_DATA         1
#define EC_SESSION_CLOSE        2

typedef struct ec_session ec_session_t;

int32_t ec_session_new(int32_t role, const uint8_t *prologue, size_t prologue_len,
                       ec_session_t **out_session);
void    ec_session_free(ec_session_t *session);

int32_t ec_session_write_handshake(ec_session_t *session, uint8_t *out, size_t out_cap,
                                   size_t *out_len);
int32_t ec_session_read_handshake(ec_session_t *session, const uint8_t *in, size_t in_len);
int32_t ec_session_is_established(const ec_session_t *session);
int32_t ec_session_handshake_hash(const ec_session_t *session, uint8_t *out32);

/* out receives len16be || ciphertext; plaintext is type || body. */
int32_t ec_session_seal(ec_session_t *session, uint8_t type, const uint8_t *body,
                        size_t body_len, uint8_t *out, size_t out_cap, size_t *out_len);
/* ct is the ciphertext WITHOUT its 2-byte length prefix. */
int32_t ec_session_open(ec_session_t *session, const uint8_t *ct, size_t ct_len,
                        uint8_t *out_type, uint8_t *body, size_t body_cap, size_t *body_len);
/* The nonce in that direction (messages carried); UINT64_MAX on a bad argument. */
uint64_t ec_session_counter(const ec_session_t *session, int32_t direction);

/* "ECS" 0x01 || n || n x (len || name). names are (ptr,len) pairs. */
int32_t ec_offer_encode(const uint8_t *const *names, const size_t *name_lens, size_t n,
                        uint8_t *out, size_t out_cap, size_t *out_len);
/* Validates the malformed-offer rules; on success writes the count of names and the
 * number of bytes consumed. Names are not copied out: offsets are re-derivable. */
int32_t ec_offer_parse(const uint8_t *in, size_t in_len, size_t *out_n, size_t *out_consumed);

/* ── §4.8 the `ecs` channel's bytes, sans-IO (ENTITY-CHANNEL-ECS 1.3 §2–§3, core §4.0) ──
 * The library never touches a socket or a clock: feed what arrives, write what is queued.
 * One handle is not locked; the caller serializes calls on it. */
#define EC_ECS_MAX_DATA_BODY  65518u  /* 65,535 less the tag and the type byte */

#define EC_ECS_ESTABLISHED    0x01
#define EC_ECS_FAILED         0x02
#define EC_ECS_CLOSE_RECEIVED 0x04
#define EC_ECS_CLOSE_SENT     0x08
#define EC_ECS_RX_MID_FRAME   0x10    /* the received DATA stream ends inside a §1.6 frame */

typedef struct ec_ecs ec_ecs_t;

/* Initiator: flight 1 (offer of the one suite || len16 || M1, 1,268 bytes) is queued at once. */
int32_t  ec_ecs_new(int32_t role, ec_ecs_t **out);
void     ec_ecs_free(ec_ecs_t *ecs);
/* Any chunking. EC_OK: *consumed = in_len. EC_SESSION_FAILED: *consumed counts through the
 * byte that failed; everything queued is discarded except a responder's 0xFF. */
int32_t  ec_ecs_feed(ec_ecs_t *ecs, const uint8_t *in, size_t in_len, size_t *consumed);
/* Bytes that complete the element being parsed; 0 when no more input is taken. */
size_t   ec_ecs_want(const ec_ecs_t *ecs);
size_t   ec_ecs_pending(const ec_ecs_t *ecs);
/* Moves up to out_cap queued bytes (a partial take is normal). */
int32_t  ec_ecs_take_output(ec_ecs_t *ecs, uint8_t *out, size_t out_cap, size_t *out_len);
/* Bitmask of EC_ECS_* (0 while the exchange runs); EC_INVALID_ARGUMENT for NULL. */
int32_t  ec_ecs_state(const ec_ecs_t *ecs);
/* The final handshake hash h; EC_INVALID_ARGUMENT before establishment. */
int32_t  ec_ecs_binding(const ec_ecs_t *ecs, uint8_t *out32);
/* Every byte fed, from the first; UINT64_MAX for NULL. */
uint64_t ec_ecs_fed(const ec_ecs_t *ecs);
/* ec_ecs_fed less the bytes of a transport message not yet whole (= fed before
 * establishment): §4.10(g)'s floor while the first authenticate's last byte is awaited. */
uint64_t ec_ecs_fed_whole(const ec_ecs_t *ecs);
/* §4.10(g)'s count at the read position: bytes fed through the end of the transport message
 * the last byte read came from, less that message's unread body bytes; UINT64_MAX for NULL. */
uint64_t ec_ecs_read_mark(const ec_ecs_t *ecs);
size_t   ec_ecs_readable(const ec_ecs_t *ecs);
/* Moves up to cap received DATA bytes; *got = 0 with nothing buffered. */
int32_t  ec_ecs_read(ec_ecs_t *ecs, uint8_t *dst, size_t cap, size_t *got);
/* Seals n bytes as DATA messages of at most EC_ECS_MAX_DATA_BODY; n = 0 queues one empty DATA. */
int32_t  ec_ecs_write(ec_ecs_t *ecs, const uint8_t *data, size_t n);
/* Queues CLOSE; EC_INVALID_ARGUMENT when already sent or the sent stream is mid-frame. */
int32_t  ec_ecs_close(ec_ecs_t *ecs);

#ifdef EC_TEST_SEEDS
/* Test-only (§4.8): ec_ecs_new with ec_session_new_seeded's seeds. Release artifacts MUST
 * NOT export it. */
int32_t ec_ecs_new_seeded(int32_t role, const uint8_t *x25519_ephemeral32,
                          const uint8_t *mlkem_seed64, const uint8_t *encaps_coins32,
                          ec_ecs_t **out);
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
