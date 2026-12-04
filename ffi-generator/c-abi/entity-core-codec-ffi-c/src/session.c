/*
 * session.c — the DRAFT session surface of the Entity Codec C-ABI
 * (ENTITY-CODEC-C-ABI-V1.md §4.7; prototypes: spec/entitycore_session_draft.h).
 *
 * Suite: Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256.
 *   -> e, e1
 *   <- e, ee, ekem1
 * Noise rev 34 §5 (CipherState / SymmetricState / HandshakeState), §11.3 Rekey
 * (revision 4: signalled only — sealing/opening a REKEY (type 3) runs it; no automatic
 * and no bare rekey),
 * §12.3 ChaChaPoly nonce, HFS e1/ekem1 with the keystone pinning:
 *   e1    -> EncryptAndHash(ek)          (no key in NN msg 1, so MixHash in effect)
 *   ekem1 -> EncryptAndHash(ct), THEN MixKey(ss)
 * Handshake payloads are empty but are still EncryptAndHash'd (msg 1: MixHash of the
 * empty string; msg 2: a 16-byte tag).
 *
 * Primitives: libsodium (X25519, ChaCha20-Poly1305 IETF, SHA-256, HMAC-SHA256,
 * ML-KEM-768). Derived from the specs only; written independently of every other
 * implementation of this surface.
 *
 * EC_TEST_SEEDS: when defined, the seeded constructor and the split-key accessor are
 * compiled. The release library is built WITHOUT it (CMakeLists.txt) and export.map
 * additionally localizes both names, so neither can reach a release artifact.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <sodium.h>

#include "entitycore_codec.h"
#include "entitycore_session_draft.h"

#define HASHLEN 32
#define KEYLEN 32
#define DHLEN 32
#define MLKEM_EK_LEN crypto_kem_mlkem768_PUBLICKEYBYTES   /* 1184 */
#define MLKEM_DK_LEN crypto_kem_mlkem768_SECRETKEYBYTES   /* 2400 */
#define MLKEM_CT_LEN crypto_kem_mlkem768_CIPHERTEXTBYTES  /* 1088 */
#define MLKEM_SS_LEN crypto_kem_mlkem768_SHAREDSECRETBYTES /* 32 */
#define MLKEM_Q 3329u
#define NONCE_MAX UINT64_MAX /* 2^64-1: reserved for Rekey (Noise §5.1) */

#if MLKEM_EK_LEN != 1184 || MLKEM_CT_LEN != 1088
#error "unexpected ML-KEM-768 sizes"
#endif
#if (DHLEN + MLKEM_EK_LEN) != EC_SESSION_M1_LEN
#error "M1 length mismatch"
#endif
#if (DHLEN + MLKEM_CT_LEN + EC_SESSION_TAG_LEN + EC_SESSION_TAG_LEN) != EC_SESSION_M2_LEN
#error "M2 length mismatch"
#endif

/* ── state ─────────────────────────────────────────────────────────────────── */

typedef struct {
    uint8_t k[KEYLEN];
    int has_key;
    uint64_t n;        /* the nonce: messages carried in this direction */
    uint64_t uses;     /* messages the CURRENT key has protected (reset by Rekey()) */
    int closed;        /* a CLOSE was sealed (send) / opened (recv) in this direction */
} cipher_state;

enum {
    ST_INIT = 0,        /* initiator: before M1 written; responder: before M1 read */
    ST_SENT_M1,         /* initiator: M1 written, waiting for M2 */
    ST_READ_M1,         /* responder: M1 read, M2 to write */
    ST_ESTABLISHED,
    ST_DEAD
};

struct ec_session {
    int32_t role;
    int state;
    /* SymmetricState */
    uint8_t ck[HASHLEN];
    uint8_t h[HASHLEN];
    cipher_state cs;
    /* local ephemerals (inputs kept until used, then wiped) */
    uint8_t e_priv[DHLEN];
    uint8_t e_pub[DHLEN];
    uint8_t mlkem_seed[64];           /* initiator */
    uint8_t mlkem_dk[MLKEM_DK_LEN];   /* initiator */
    uint8_t encaps_coins[32];         /* responder */
    /* remote */
    uint8_t re[DHLEN];
    uint8_t rek[MLKEM_EK_LEN];        /* responder: initiator's ek */
    /* transport */
    cipher_state send, recv;
#ifdef EC_TEST_SEEDS
    uint8_t split_k1[KEYLEN], split_k2[KEYLEN];
#endif
    uint8_t scratch[EC_SESSION_MAX_CT]; /* transport plaintext scratch for open */
};

static int sodium_ready(void) {
    static int ready = 0;
    if (!ready) {
        if (sodium_init() < 0) return 0;
        ready = 1;
    }
    return 1;
}

/* ── hash / HKDF (Noise §4.3, §5.2) ────────────────────────────────────────── */

static void hmac2(const uint8_t key[HASHLEN], const uint8_t *a, size_t alen,
                  const uint8_t *b, size_t blen, uint8_t out[HASHLEN]) {
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, key, HASHLEN);
    if (alen) crypto_auth_hmacsha256_update(&st, a, alen);
    if (blen) crypto_auth_hmacsha256_update(&st, b, blen);
    crypto_auth_hmacsha256_final(&st, out);
    sodium_memzero(&st, sizeof st);
}

/* HKDF(chaining_key, ikm, 2) -> out1, out2 */
static void hkdf2(const uint8_t ck[HASHLEN], const uint8_t *ikm, size_t ikm_len,
                  uint8_t out1[HASHLEN], uint8_t out2[HASHLEN]) {
    uint8_t temp_key[HASHLEN];
    uint8_t one = 0x01, two = 0x02;
    uint8_t o1[HASHLEN];
    hmac2(ck, ikm, ikm_len, NULL, 0, temp_key);
    hmac2(temp_key, &one, 1, NULL, 0, o1);
    hmac2(temp_key, o1, HASHLEN, &two, 1, out2);
    memcpy(out1, o1, HASHLEN);
    sodium_memzero(temp_key, sizeof temp_key);
    sodium_memzero(o1, sizeof o1);
}

static void mix_hash(ec_session_t *s, const uint8_t *data, size_t len) {
    crypto_hash_sha256_state st;
    crypto_hash_sha256_init(&st);
    crypto_hash_sha256_update(&st, s->h, HASHLEN);
    if (len) crypto_hash_sha256_update(&st, data, len);
    crypto_hash_sha256_final(&st, s->h);
}

static void mix_key(ec_session_t *s, const uint8_t *ikm, size_t len) {
    uint8_t tk[HASHLEN];
    hkdf2(s->ck, ikm, len, s->ck, tk);
    memcpy(s->cs.k, tk, KEYLEN); /* HASHLEN == 32: no truncation */
    s->cs.has_key = 1;
    s->cs.n = 0;
    sodium_memzero(tk, sizeof tk);
}

/* ── CipherState (ChaChaPoly) ──────────────────────────────────────────────── */

static void nonce12(uint64_t n, uint8_t out[12]) {
    memset(out, 0, 4);
    for (int i = 0; i < 8; i++) out[4 + i] = (uint8_t)(n >> (8 * i));
}

/* ENCRYPT(k, n, ad, pt) -> ct || tag. ct may alias pt. */
static void aead_enc(const uint8_t k[KEYLEN], uint64_t n, const uint8_t *ad, size_t adlen,
                     const uint8_t *pt, size_t ptlen, uint8_t *out) {
    uint8_t nonce[12];
    unsigned long long clen = 0;
    nonce12(n, nonce);
    crypto_aead_chacha20poly1305_ietf_encrypt(out, &clen, pt, ptlen, ad, adlen, NULL, nonce, k);
}

/* DECRYPT; returns 0 on success, -1 on tag failure. */
static int aead_dec(const uint8_t k[KEYLEN], uint64_t n, const uint8_t *ad, size_t adlen,
                    const uint8_t *ct, size_t ctlen, uint8_t *out) {
    uint8_t nonce[12];
    unsigned long long plen = 0;
    nonce12(n, nonce);
    return crypto_aead_chacha20poly1305_ietf_decrypt(out, &plen, NULL, ct, ctlen, ad, adlen,
                                                     nonce, k) == 0 ? 0 : -1;
}

/* Noise §11.3: REKEY(k) = first 32 bytes of ENCRYPT(k, 2^64-1, zerolen, zeros[32]). */
static void rekey_key(const uint8_t k[KEYLEN], uint8_t out[KEYLEN]) {
    uint8_t zeros[32] = {0};
    uint8_t buf[32 + 16];
    aead_enc(k, NONCE_MAX, NULL, 0, zeros, sizeof zeros, buf);
    memcpy(out, buf, KEYLEN);
    sodium_memzero(buf, sizeof buf);
}

/* EncryptAndHash: out receives len (+16 if keyed) bytes. Returns bytes written. */
static size_t encrypt_and_hash(ec_session_t *s, const uint8_t *pt, size_t len, uint8_t *out) {
    size_t outlen = len;
    if (s->cs.has_key) {
        aead_enc(s->cs.k, s->cs.n, s->h, HASHLEN, pt, len, out);
        s->cs.n++;
        outlen = len + EC_SESSION_TAG_LEN;
    } else if (len) {
        memmove(out, pt, len);
    }
    mix_hash(s, out, outlen);
    return outlen;
}

/* DecryptAndHash: ct of ctlen bytes; plaintext to out. 0 ok, -1 fail. */
static int decrypt_and_hash(ec_session_t *s, const uint8_t *ct, size_t ctlen, uint8_t *out) {
    if (s->cs.has_key) {
        if (ctlen < EC_SESSION_TAG_LEN) return -1;
        if (aead_dec(s->cs.k, s->cs.n, s->h, HASHLEN, ct, ctlen, out) != 0) return -1;
        s->cs.n++;
    } else if (ctlen) {
        memmove(out, ct, ctlen);
    }
    mix_hash(s, ct, ctlen);
    return 0;
}

/* ── primitives ────────────────────────────────────────────────────────────── */

/* X25519 with the all-zero-output abort. 0 ok, -1 abort. */
static int dh(const uint8_t priv[DHLEN], const uint8_t pub[DHLEN], uint8_t out[DHLEN]) {
    int rc = crypto_scalarmult_curve25519(out, priv, pub);
    if (rc != 0 || sodium_is_zero(out, DHLEN)) {
        sodium_memzero(out, DHLEN);
        return -1;
    }
    return 0;
}

/* FIPS 203 §7.2 encapsulation-key modulus check: ByteEncode12(ByteDecode12(ek)) == ek,
 * i.e. every 12-bit coefficient of the 3 x 256 polynomial part is < q. The 32-byte rho
 * tail is unconstrained. ek is public, so this need not be constant-time. */
static int mlkem_ek_modulus_ok(const uint8_t ek[MLKEM_EK_LEN]) {
    const size_t poly_bytes = 384u * 3u; /* 1152 */
    for (size_t i = 0; i < poly_bytes; i += 3) {
        uint32_t b0 = ek[i], b1 = ek[i + 1], b2 = ek[i + 2];
        uint32_t c0 = b0 | ((b1 & 0x0Fu) << 8);
        uint32_t c1 = (b1 >> 4) | (b2 << 4);
        if (c0 >= MLKEM_Q || c1 >= MLKEM_Q) return 0;
    }
    return 1;
}

/* ── lifecycle ─────────────────────────────────────────────────────────────── */

static void wipe(ec_session_t *s) { sodium_memzero(s, sizeof *s); }

static int32_t fail(ec_session_t *s) {
    int32_t role = s->role;
    wipe(s);
    s->role = role;
    s->state = ST_DEAD;
    return EC_SESSION_FAILED;
}

static int32_t session_new_internal(int32_t role, const uint8_t *prologue, size_t prologue_len,
                                    const uint8_t *x25519_ephemeral32,
                                    const uint8_t *mlkem_seed64, const uint8_t *encaps_coins32,
                                    ec_session_t **out_session) {
    if (!out_session) return EC_INVALID_ARGUMENT;
    *out_session = NULL;
    if (role != EC_SESSION_INITIATOR && role != EC_SESSION_RESPONDER) return EC_INVALID_ARGUMENT;
    if (!prologue && prologue_len) return EC_INVALID_ARGUMENT;
    if (!sodium_ready()) return EC_INTERNAL_ERROR;

    ec_session_t *s = (ec_session_t *)calloc(1, sizeof *s);
    if (!s) return EC_INTERNAL_ERROR;
    s->role = role;
    s->state = ST_INIT;

    /* Ephemerals: given (test) or from the OS CSPRNG. */
    if (x25519_ephemeral32) memcpy(s->e_priv, x25519_ephemeral32, DHLEN);
    else randombytes_buf(s->e_priv, DHLEN);
    if (role == EC_SESSION_INITIATOR) {
        if (mlkem_seed64) memcpy(s->mlkem_seed, mlkem_seed64, sizeof s->mlkem_seed);
        else randombytes_buf(s->mlkem_seed, sizeof s->mlkem_seed);
    } else {
        if (encaps_coins32) memcpy(s->encaps_coins, encaps_coins32, sizeof s->encaps_coins);
        else randombytes_buf(s->encaps_coins, sizeof s->encaps_coins);
    }
    if (crypto_scalarmult_curve25519_base(s->e_pub, s->e_priv) != 0) {
        wipe(s);
        free(s);
        return EC_INTERNAL_ERROR;
    }

    /* InitializeSymmetric(protocol_name): 44 bytes > HASHLEN, so h = HASH(name). */
    const char *name = EC_SESSION_SUITE;
    crypto_hash_sha256(s->h, (const unsigned char *)name, strlen(name));
    memcpy(s->ck, s->h, HASHLEN);
    s->cs.has_key = 0;
    s->cs.n = 0;
    /* Initialize(): MixHash(prologue). NN has no pre-messages. */
    mix_hash(s, prologue, prologue_len);

    *out_session = s;
    return EC_OK;
}

int32_t ec_session_new(int32_t role, const uint8_t *prologue, size_t prologue_len,
                       ec_session_t **out_session) {
    return session_new_internal(role, prologue, prologue_len, NULL, NULL, NULL, out_session);
}

#ifdef EC_TEST_SEEDS
int32_t ec_session_new_seeded(int32_t role, const uint8_t *prologue, size_t prologue_len,
                              const uint8_t *x25519_ephemeral32, const uint8_t *mlkem_seed64,
                              const uint8_t *encaps_coins32, ec_session_t **out_session) {
    if (!x25519_ephemeral32) return EC_INVALID_ARGUMENT;
    if (role == EC_SESSION_INITIATOR && !mlkem_seed64) return EC_INVALID_ARGUMENT;
    if (role == EC_SESSION_RESPONDER && !encaps_coins32) return EC_INVALID_ARGUMENT;
    return session_new_internal(role, prologue, prologue_len, x25519_ephemeral32,
                                role == EC_SESSION_INITIATOR ? mlkem_seed64 : NULL,
                                role == EC_SESSION_RESPONDER ? encaps_coins32 : NULL,
                                out_session);
}
#endif

void ec_session_free(ec_session_t *session) {
    if (!session) return;
    wipe(session);
    free(session);
}

/* Split(): k1 = initiator->responder, k2 = responder->initiator. */
static void split(ec_session_t *s) {
    uint8_t k1[HASHLEN], k2[HASHLEN];
    hkdf2(s->ck, NULL, 0, k1, k2);
    cipher_state *c_i2r = (s->role == EC_SESSION_INITIATOR) ? &s->send : &s->recv;
    cipher_state *c_r2i = (s->role == EC_SESSION_INITIATOR) ? &s->recv : &s->send;
    memcpy(c_i2r->k, k1, KEYLEN); c_i2r->has_key = 1; c_i2r->n = 0; c_i2r->uses = 0; c_i2r->closed = 0;
    memcpy(c_r2i->k, k2, KEYLEN); c_r2i->has_key = 1; c_r2i->n = 0; c_r2i->uses = 0; c_r2i->closed = 0;
#ifdef EC_TEST_SEEDS
    memcpy(s->split_k1, k1, KEYLEN);
    memcpy(s->split_k2, k2, KEYLEN);
#endif
    sodium_memzero(k1, sizeof k1);
    sodium_memzero(k2, sizeof k2);
    /* The handshake's symmetric key material and ephemerals are no longer needed. */
    sodium_memzero(s->ck, sizeof s->ck);
    sodium_memzero(&s->cs, sizeof s->cs);
    sodium_memzero(s->e_priv, sizeof s->e_priv);
    sodium_memzero(s->mlkem_seed, sizeof s->mlkem_seed);
    sodium_memzero(s->mlkem_dk, sizeof s->mlkem_dk);
    sodium_memzero(s->encaps_coins, sizeof s->encaps_coins);
    s->state = ST_ESTABLISHED;
}

/* ── handshake ─────────────────────────────────────────────────────────────── */

int32_t ec_session_write_handshake(ec_session_t *s, uint8_t *out, size_t out_cap,
                                   size_t *out_len) {
    if (!s || !out_len) return EC_INVALID_ARGUMENT;
    if (s->state == ST_DEAD) return EC_SESSION_FAILED;

    if (s->role == EC_SESSION_INITIATOR && s->state == ST_INIT) {
        /* -> e, e1 (empty payload) */
        if (out_cap < EC_SESSION_M1_LEN || !out) {
            *out_len = EC_SESSION_M1_LEN;
            return EC_OUT_OF_SPACE;
        }
        size_t off = 0;
        /* e */
        memcpy(out, s->e_pub, DHLEN);
        mix_hash(s, s->e_pub, DHLEN);
        off += DHLEN;
        /* e1: KEM keypair; ek sent via EncryptAndHash (no key yet -> cleartext + MixHash) */
        uint8_t ek[MLKEM_EK_LEN];
        if (crypto_kem_mlkem768_seed_keypair(ek, s->mlkem_dk, s->mlkem_seed) != 0)
            return fail(s);
        sodium_memzero(s->mlkem_seed, sizeof s->mlkem_seed);
        off += encrypt_and_hash(s, ek, MLKEM_EK_LEN, out + off);
        /* payload: EncryptAndHash(empty) */
        off += encrypt_and_hash(s, NULL, 0, out + off);
        if (off != EC_SESSION_M1_LEN) return fail(s);
        *out_len = off;
        s->state = ST_SENT_M1;
        return EC_OK;
    }

    if (s->role == EC_SESSION_RESPONDER && s->state == ST_READ_M1) {
        /* <- e, ee, ekem1 (empty payload) */
        if (out_cap < EC_SESSION_M2_LEN || !out) {
            *out_len = EC_SESSION_M2_LEN;
            return EC_OUT_OF_SPACE;
        }
        size_t off = 0;
        uint8_t shared[DHLEN];
        /* e */
        memcpy(out, s->e_pub, DHLEN);
        mix_hash(s, s->e_pub, DHLEN);
        off += DHLEN;
        /* ee */
        if (dh(s->e_priv, s->re, shared) != 0) return fail(s);
        mix_key(s, shared, DHLEN);
        sodium_memzero(shared, sizeof shared);
        /* ekem1: encapsulate to re1; EncryptAndHash(ct); then MixKey(ss) */
        uint8_t ct[MLKEM_CT_LEN], ss[MLKEM_SS_LEN];
        if (!mlkem_ek_modulus_ok(s->rek)) return fail(s); /* already checked at read */
        if (crypto_kem_mlkem768_enc_deterministic(ct, ss, s->rek, s->encaps_coins) != 0) {
            sodium_memzero(ss, sizeof ss);
            return fail(s);
        }
        sodium_memzero(s->encaps_coins, sizeof s->encaps_coins);
        off += encrypt_and_hash(s, ct, MLKEM_CT_LEN, out + off);
        mix_key(s, ss, MLKEM_SS_LEN);
        sodium_memzero(ss, sizeof ss);
        /* payload */
        off += encrypt_and_hash(s, NULL, 0, out + off);
        if (off != EC_SESSION_M2_LEN) return fail(s);
        *out_len = off;
        split(s);
        return EC_OK;
    }

    return EC_INVALID_ARGUMENT; /* wrong role/state for a write; not terminal */
}

int32_t ec_session_read_handshake(ec_session_t *s, const uint8_t *in, size_t in_len) {
    if (!s || (!in && in_len)) return EC_INVALID_ARGUMENT;
    if (s->state == ST_DEAD) return EC_SESSION_FAILED;

    if (s->role == EC_SESSION_RESPONDER && s->state == ST_INIT) {
        /* -> e, e1 */
        if (in_len != EC_SESSION_M1_LEN) return fail(s);
        size_t off = 0;
        memcpy(s->re, in, DHLEN);
        mix_hash(s, s->re, DHLEN);
        off += DHLEN;
        if (decrypt_and_hash(s, in + off, MLKEM_EK_LEN, s->rek) != 0) return fail(s);
        off += MLKEM_EK_LEN;
        if (!mlkem_ek_modulus_ok(s->rek)) return fail(s);
        uint8_t dummy[1];
        if (decrypt_and_hash(s, in + off, in_len - off, dummy) != 0) return fail(s);
        s->state = ST_READ_M1;
        return EC_OK;
    }

    if (s->role == EC_SESSION_INITIATOR && s->state == ST_SENT_M1) {
        /* <- e, ee, ekem1 */
        if (in_len != EC_SESSION_M2_LEN) return fail(s);
        size_t off = 0;
        uint8_t shared[DHLEN];
        memcpy(s->re, in, DHLEN);
        mix_hash(s, s->re, DHLEN);
        off += DHLEN;
        if (dh(s->e_priv, s->re, shared) != 0) return fail(s);
        mix_key(s, shared, DHLEN);
        sodium_memzero(shared, sizeof shared);
        uint8_t ct[MLKEM_CT_LEN], ss[MLKEM_SS_LEN];
        if (decrypt_and_hash(s, in + off, MLKEM_CT_LEN + EC_SESSION_TAG_LEN, ct) != 0)
            return fail(s);
        off += MLKEM_CT_LEN + EC_SESSION_TAG_LEN;
        if (crypto_kem_mlkem768_dec(ss, ct, s->mlkem_dk) != 0) {
            sodium_memzero(ss, sizeof ss);
            return fail(s);
        }
        mix_key(s, ss, MLKEM_SS_LEN);
        sodium_memzero(ss, sizeof ss);
        uint8_t dummy[1];
        /* payload: exactly a 16-byte tag over an empty plaintext */
        if (in_len - off != EC_SESSION_TAG_LEN) return fail(s);
        if (decrypt_and_hash(s, in + off, in_len - off, dummy) != 0) return fail(s);
        split(s);
        return EC_OK;
    }

    return EC_INVALID_ARGUMENT;
}

int32_t ec_session_is_established(const ec_session_t *s) {
    return (s && s->state == ST_ESTABLISHED) ? 1 : 0;
}

int32_t ec_session_handshake_hash(const ec_session_t *s, uint8_t *out32) {
    if (!s || !out32) return EC_INVALID_ARGUMENT;
    if (s->state == ST_DEAD) return EC_SESSION_FAILED;
    /* Current h: the final binding once established; the running hash before. */
    memcpy(out32, s->h, HASHLEN);
    return EC_OK;
}

#ifdef EC_TEST_SEEDS
int32_t ec_session_test_split_keys(const ec_session_t *s, uint8_t *k1_32, uint8_t *k2_32) {
    if (!s || !k1_32 || !k2_32) return EC_INVALID_ARGUMENT;
    if (s->state == ST_DEAD) return EC_SESSION_FAILED;
    if (s->state != ST_ESTABLISHED) return EC_INVALID_ARGUMENT;
    memcpy(k1_32, s->split_k1, KEYLEN);
    memcpy(k2_32, s->split_k2, KEYLEN);
    return EC_OK;
}
#endif

/* ── transport ─────────────────────────────────────────────────────────────── */

/* Revision 4: rekey is signalled, never counted. A key protects at most
 * EC_SESSION_KEY_MAX_MESSAGES (2^16) messages and the last one it may protect is a
 * REKEY; the REKEY itself counts as one of the key's messages. */
#define KEY_LAST_USE (EC_SESSION_KEY_MAX_MESSAGES - 1u) /* uses before the key's last message */

static void apply_rekey(cipher_state *c) {
    uint8_t k[KEYLEN];
    rekey_key(c->k, k);
    memcpy(c->k, k, KEYLEN);
    sodium_memzero(k, sizeof k);
    c->uses = 0; /* a fresh key; n is NOT reset (Noise §11.3) */
}

int32_t ec_session_seal(ec_session_t *s, uint8_t type, const uint8_t *body, size_t body_len,
                        size_t pad_len, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!s || !out_len || (!body && body_len)) return EC_INVALID_ARGUMENT;
    if (s->state == ST_DEAD) return EC_SESSION_FAILED;
    if (s->state != ST_ESTABLISHED) return EC_INVALID_ARGUMENT;
    if (type != EC_SESSION_DATA && type != EC_SESSION_CLOSE && type != EC_SESSION_REKEY)
        return EC_INVALID_ARGUMENT;
    if (type != EC_SESSION_DATA && body_len != 0) return EC_INVALID_ARGUMENT; /* REKEY/CLOSE: empty */
    cipher_state *c = &s->send;
    if (c->closed) return EC_INVALID_ARGUMENT;          /* CLOSE ends the direction */
    if (c->uses >= KEY_LAST_USE && type != EC_SESSION_REKEY)
        return EC_INVALID_ARGUMENT;                     /* the key's last message must be REKEY */
    /* ciphertext = body + type + pad + tag <= 65535 (overflow-safe) */
    const size_t max_pt = EC_SESSION_MAX_CT - EC_SESSION_TAG_LEN; /* 65519 */
    if (body_len > max_pt - 1 || pad_len > max_pt - 1 - body_len) return EC_INVALID_ARGUMENT;
    size_t pt_len = body_len + 1 + pad_len;
    size_t ct_len = pt_len + EC_SESSION_TAG_LEN;
    size_t need = 2 + ct_len;
    if (!out || out_cap < need) {
        *out_len = need;
        return EC_OUT_OF_SPACE; /* no nonce consumed, no Rekey() applied */
    }
    if (c->n == NONCE_MAX) return fail(s); /* nonce space exhausted: 2^64-1 is reserved */

    uint8_t *p = out + 2;
    if (body_len) memmove(p, body, body_len);
    p[body_len] = type;
    if (pad_len) memset(p + body_len + 1, 0, pad_len);
    aead_enc(c->k, c->n, NULL, 0, p, pt_len, p); /* in place */
    out[0] = (uint8_t)(ct_len >> 8);
    out[1] = (uint8_t)(ct_len & 0xFF);
    c->n++;
    c->uses++;
    if (type == EC_SESSION_REKEY) apply_rekey(c);    /* immediately after encrypting it */
    else if (type == EC_SESSION_CLOSE) c->closed = 1;
    *out_len = need;
    return EC_OK;
}

int32_t ec_session_open(ec_session_t *s, const uint8_t *ct, size_t ct_len, uint8_t *out_type,
                        uint8_t *body, size_t body_cap, size_t *body_len) {
    if (!s || !out_type || !body_len || (!ct && ct_len) || (!body && body_cap))
        return EC_INVALID_ARGUMENT;
    if (s->state == ST_DEAD) return EC_SESSION_FAILED;
    if (s->state != ST_ESTABLISHED) return EC_INVALID_ARGUMENT;
    cipher_state *c = &s->recv;
    if (c->closed) return fail(s); /* anything after a CLOSE in this direction is malformed */
    if (ct_len < EC_SESSION_TAG_LEN + 1 || ct_len > EC_SESSION_MAX_CT) return fail(s);
    if (c->n == NONCE_MAX) return fail(s);

    size_t pt_len = ct_len - EC_SESSION_TAG_LEN;
    if (aead_dec(c->k, c->n, NULL, 0, ct, ct_len, s->scratch) != 0) return fail(s);
    /* strip trailing zeros; the last non-zero byte is the type */
    size_t i = pt_len;
    while (i > 0 && s->scratch[i - 1] == 0) i--;
    if (i == 0) {
        sodium_memzero(s->scratch, pt_len);
        return fail(s); /* all-zero plaintext is malformed */
    }
    uint8_t type = s->scratch[i - 1];
    size_t blen = i - 1;
    int malformed =
        (type != EC_SESSION_DATA && type != EC_SESSION_CLOSE && type != EC_SESSION_REKEY) ||
        (type != EC_SESSION_DATA && blen != 0) ||               /* REKEY/CLOSE carry no body */
        (c->uses >= KEY_LAST_USE && type != EC_SESSION_REKEY);  /* key's 2^16-th not a REKEY */
    if (malformed) {
        sodium_memzero(s->scratch, pt_len);
        return fail(s);
    }
    if (blen > body_cap) {
        /* Refused before commit: nonce and key unchanged, the caller may retry. */
        *body_len = blen;
        sodium_memzero(s->scratch, pt_len);
        return EC_OUT_OF_SPACE;
    }
    *out_type = type;
    if (blen) memcpy(body, s->scratch, blen);
    *body_len = blen;
    sodium_memzero(s->scratch, pt_len);
    c->n++;
    c->uses++;
    if (type == EC_SESSION_REKEY) apply_rekey(c);    /* after decrypting it */
    else if (type == EC_SESSION_CLOSE) c->closed = 1;
    return EC_OK;
}

/* No error channel: a NULL handle or an unknown direction answers UINT64_MAX (§4.7). */
uint64_t ec_session_key_uses(const ec_session_t *s, int32_t direction) {
    if (!s) return UINT64_MAX;
    if (direction == EC_SESSION_SEND) return s->send.uses;
    if (direction == EC_SESSION_RECV) return s->recv.uses;
    return UINT64_MAX;
}

/* No error channel: a NULL handle or an unknown direction answers UINT64_MAX, a
 * value no real counter can reach (§4.7) — never 0, which reads as a fresh session. */
uint64_t ec_session_counter(const ec_session_t *s, int32_t direction) {
    if (!s) return UINT64_MAX;
    if (direction == EC_SESSION_SEND) return s->send.n;
    if (direction == EC_SESSION_RECV) return s->recv.n;
    return UINT64_MAX;
}

/* ── the flight-1 offer ────────────────────────────────────────────────────── */

#define OFFER_MAX_N 16
#define OFFER_MAX_NAME 64

static int name_printable(const uint8_t *p, size_t len) {
    for (size_t i = 0; i < len; i++)
        if (p[i] < 0x21 || p[i] > 0x7E) return 0; /* rev 5 Q-24: no space */
    return 1;
}

int32_t ec_offer_encode(const uint8_t *const *names, const size_t *name_lens, size_t n,
                        uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!out_len || !names || !name_lens) return EC_INVALID_ARGUMENT;
    if (n < 1 || n > OFFER_MAX_N) return EC_ENCODE_ERROR;
    size_t need = 5;
    for (size_t i = 0; i < n; i++) {
        size_t l = name_lens[i];
        if (!names[i]) return EC_INVALID_ARGUMENT;
        if (l < 1 || l > OFFER_MAX_NAME) return EC_ENCODE_ERROR;
        if (!name_printable(names[i], l)) return EC_ENCODE_ERROR;
        for (size_t j = 0; j < i; j++)
            if (name_lens[j] == l && memcmp(names[j], names[i], l) == 0)
                return EC_ENCODE_ERROR;
        need += 1 + l;
    }
    if (!out || out_cap < need) {
        *out_len = need;
        return EC_OUT_OF_SPACE;
    }
    size_t off = 0;
    out[off++] = 'E'; out[off++] = 'C'; out[off++] = 'S'; out[off++] = 0x01;
    out[off++] = (uint8_t)n;
    for (size_t i = 0; i < n; i++) {
        out[off++] = (uint8_t)name_lens[i];
        memcpy(out + off, names[i], name_lens[i]);
        off += name_lens[i];
    }
    *out_len = off;
    return EC_OK;
}

int32_t ec_offer_parse(const uint8_t *in, size_t in_len, size_t *out_n, size_t *out_consumed) {
    if (!out_n || !out_consumed || (!in && in_len)) return EC_INVALID_ARGUMENT;
    if (in_len < 5) return EC_DECODE_ERROR;
    if (in[0] != 'E' || in[1] != 'C' || in[2] != 'S' || in[3] != 0x01) return EC_DECODE_ERROR;
    size_t n = in[4];
    if (n < 1 || n > OFFER_MAX_N) return EC_DECODE_ERROR;
    size_t off = 5;
    size_t starts[OFFER_MAX_N], lens[OFFER_MAX_N];
    for (size_t i = 0; i < n; i++) {
        if (off >= in_len) return EC_DECODE_ERROR; /* truncated */
        size_t l = in[off++];
        if (l < 1 || l > OFFER_MAX_NAME) return EC_DECODE_ERROR;
        if (in_len - off < l) return EC_DECODE_ERROR; /* truncated */
        if (!name_printable(in + off, l)) return EC_DECODE_ERROR;
        for (size_t j = 0; j < i; j++)
            if (lens[j] == l && memcmp(in + starts[j], in + off, l) == 0) return EC_DECODE_ERROR;
        starts[i] = off;
        lens[i] = l;
        off += l;
    }
    *out_n = n;
    *out_consumed = off;
    return EC_OK;
}
