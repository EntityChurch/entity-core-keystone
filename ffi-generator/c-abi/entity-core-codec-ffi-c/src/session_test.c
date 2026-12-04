/*
 * session_test.c — tests for the DRAFT session surface (§4.7), built with EC_TEST_SEEDS.
 *
 *   session_test [vectors.json]
 *
 * 1. libsodium API facts the implementation depends on (ML-KEM seed formats, whether
 *    enc checks ek, X25519 zero output), asserted against FIPS 203 via SHA3.
 * 2. a full initiator<->responder handshake with CSPRNG ephemerals + transport.
 * 3. the seeded vector set (C-ABI-SESSION-VECTORS-DRAFT.md) -> JSON.
 * 4. every negative row returns its EC code (EC_SESSION_FAILED for wire input, after
 *    which the handle is dead; EC_INVALID_ARGUMENT for a caller error, which is not).
 * 5. revision 14's transport: plaintext type || body, DATA/CLOSE only, CLOSE with a
 *    body, CLOSE ending a direction, no REKEY and no key limit — each refusal beside a
 *    control that the same crafted input is otherwise accepted.
 * 6. offer encode/parse + misuse.
 * Prints "ok ..." / "FAIL ..." per check and "# RESULT: PASS (n/m)" at the end.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

#include "entitycore_codec.h"
#include "entitycore_session_draft.h"

static int n_ok = 0, n_fail = 0;
#define CHECK(cond, ...) do { if (cond) { n_ok++; printf("ok   "); } else { n_fail++; printf("FAIL "); } \
    printf(__VA_ARGS__); printf("\n"); } while (0)

static void hex(FILE *f, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) fprintf(f, "%02x", p[i]);
}

/* ── 1. libsodium facts ─────────────────────────────────────────────────── */
static void libsodium_facts(void) {
    uint8_t seed[64], pk[crypto_kem_mlkem768_PUBLICKEYBYTES], sk[crypto_kem_mlkem768_SECRETKEYBYTES];
    memset(seed, 0x33, 32);
    memset(seed + 32, 0x34, 32);
    crypto_kem_mlkem768_seed_keypair(pk, sk, seed);
    /* FIPS 203 dk = dk_PKE(1152) || ek(1184) || H(ek)(32) || z(32) */
    uint8_t hek[32], g[64], dk3[33];
    crypto_hash_sha3256(hek, pk, sizeof pk);
    CHECK(memcmp(sk + 1152, pk, 1184) == 0, "fact: sk embeds ek at [1152,2336)");
    CHECK(memcmp(sk + 2336, hek, 32) == 0, "fact: sk[2336,2368) = SHA3-256(ek)");
    CHECK(memcmp(sk + 2368, seed + 32, 32) == 0, "fact: sk tail = seed[32..64) => seed = d||z (z second)");
    memcpy(dk3, seed, 32);
    dk3[32] = 3; /* K-PKE.KeyGen: (rho, sigma) = G(d || k), k = 3 */
    crypto_hash_sha3512(g, dk3, 33);
    CHECK(memcmp(pk + 1152, g, 32) == 0, "fact: ek rho = SHA3-512(d||0x03)[0:32] => seed[0..32) = d (FIPS 203 final, domain-separated)");

    uint8_t m[32], ct[crypto_kem_mlkem768_CIPHERTEXTBYTES], ss[32], ss2[32], mh[64], kr[64];
    memset(m, 0x44, 32);
    int rc = crypto_kem_mlkem768_enc_deterministic(ct, ss, pk, m);
    memcpy(mh, m, 32);
    memcpy(mh + 32, hek, 32);
    crypto_hash_sha3512(kr, mh, 64); /* (K, r) = G(m || H(ek)) */
    CHECK(rc == 0 && memcmp(ss, kr, 32) == 0, "fact: enc_deterministic seed = m (K = G(m||H(ek))[0:32], no pre-hash of m)");
    rc = crypto_kem_mlkem768_dec(ss2, ct, sk);
    CHECK(rc == 0 && memcmp(ss, ss2, 32) == 0, "fact: dec recovers K");

    /* does enc check the ek modulus? */
    uint8_t bad[crypto_kem_mlkem768_PUBLICKEYBYTES];
    memcpy(bad, pk, sizeof bad);
    bad[0] = 0x01;
    bad[1] = (uint8_t)((bad[1] & 0xF0) | 0x0D); /* coefficient 0 = 0xD01 = q */
    int rc_det = crypto_kem_mlkem768_enc_deterministic(ct, ss, bad, m);
    int rc_rnd = crypto_kem_mlkem768_enc(ct, ss, bad);
    printf("info libsodium %s: enc_deterministic(ek with coeff0=q) -> %d, enc(...) -> %d\n",
           sodium_version_string(), rc_det, rc_rnd);
    CHECK(1, "fact recorded: libsodium enc %s the FIPS 203 §7.2 modulus check (session.c checks regardless)",
          (rc_det != 0 && rc_rnd != 0) ? "PERFORMS" : "does NOT perform");

    /* X25519 low-order point: all-zero output */
    uint8_t zero_pt[32] = {0}, priv[32], out[32];
    memset(priv, 0x11, 32);
    rc = crypto_scalarmult_curve25519(out, priv, zero_pt);
    printf("info crypto_scalarmult_curve25519(priv, 0) -> %d, out all-zero = %d\n", rc, sodium_is_zero(out, 32));
    CHECK(1, "fact recorded: scalarmult returns %d on an all-zero output", rc);
}

/* ── helpers ────────────────────────────────────────────────────────────── */
static int handshake(ec_session_t *i, ec_session_t *r, uint8_t *m1, uint8_t *m2) {
    size_t l1 = 0, l2 = 0;
    if (ec_session_write_handshake(i, m1, EC_SESSION_M1_LEN, &l1) != EC_OK || l1 != EC_SESSION_M1_LEN) return -1;
    if (ec_session_read_handshake(r, m1, l1) != EC_OK) return -2;
    if (ec_session_write_handshake(r, m2, EC_SESSION_M2_LEN, &l2) != EC_OK || l2 != EC_SESSION_M2_LEN) return -3;
    if (ec_session_read_handshake(i, m2, l2) != EC_OK) return -4;
    return 0;
}

/* seal at s, open at d; checks round trip; t receives len16be||ct */
static int xfer(ec_session_t *s, ec_session_t *d, uint8_t type, const uint8_t *body, size_t blen,
                uint8_t *t, size_t tcap, size_t *tlen) {
    uint8_t got[256];
    uint8_t gtype = 0;
    size_t glen = 0;
    if (ec_session_seal(s, type, body, blen, t, tcap, tlen) != EC_OK) return -1;
    size_t ctl = ((size_t)t[0] << 8) | t[1];
    if (ctl + 2 != *tlen) return -2;
    if (ec_session_open(d, t + 2, ctl, &gtype, got, sizeof got, &glen) != EC_OK) return -3;
    if (gtype != type || glen != blen || (blen && memcmp(got, body, blen) != 0)) return -4;
    return 0;
}

/* ENCRYPT(k, n, "", pt) -> ct (pt_len + 16): crafts wire input the seal refuses to make. */
static size_t raw_ct(const uint8_t k[32], uint64_t n, const uint8_t *pt, size_t pt_len, uint8_t *ct) {
    uint8_t nonce[12] = {0};
    unsigned long long cl = 0;
    for (int b = 0; b < 8; b++) nonce[4 + b] = (uint8_t)(n >> (8 * b));
    crypto_aead_chacha20poly1305_ietf_encrypt(ct, &cl, pt, pt_len, NULL, 0, NULL, nonce, k);
    return (size_t)cl;
}

static int open_raw(ec_session_t *d, const uint8_t *ct, size_t ctl, uint8_t *ty) {
    uint8_t body[256];
    size_t bl = 0;
    return ec_session_open(d, ct, ctl, ty, body, sizeof body, &bl);
}

/* ── 2. random handshake ────────────────────────────────────────────────── */
static void random_session(const uint8_t *prologue, size_t plen) {
    ec_session_t *i = NULL, *r = NULL;
    uint8_t m1[EC_SESSION_M1_LEN], m2[EC_SESSION_M2_LEN], hi[32], hr[32];
    CHECK(ec_session_new(EC_SESSION_INITIATOR, prologue, plen, &i) == EC_OK, "random: new initiator");
    CHECK(ec_session_new(EC_SESSION_RESPONDER, prologue, plen, &r) == EC_OK, "random: new responder");
    CHECK(ec_session_is_established(i) == 0, "random: not established before handshake");
    CHECK(ec_session_seal(i, 1, NULL, 0, m1, sizeof m1, &(size_t){0}) == EC_INVALID_ARGUMENT,
          "random: seal before established -> EC_INVALID_ARGUMENT");
    int hs = handshake(i, r, m1, m2);
    CHECK(hs == 0, "random: handshake completes (%d)", hs);
    CHECK(ec_session_is_established(i) == 1 && ec_session_is_established(r) == 1, "random: both established");
    ec_session_handshake_hash(i, hi);
    ec_session_handshake_hash(r, hr);
    CHECK(memcmp(hi, hr, 32) == 0, "random: handshake hashes agree");
    uint8_t k1i[32], k2i[32], k1r[32], k2r[32];
    ec_session_test_split_keys(i, k1i, k2i);
    ec_session_test_split_keys(r, k1r, k2r);
    CHECK(memcmp(k1i, k1r, 32) == 0 && memcmp(k2i, k2r, 32) == 0 && memcmp(k1i, k2i, 32) != 0,
          "random: split keys agree and differ by direction");
    uint8_t t[70000];
    size_t tl;
    int bad = 0;
    for (int k = 0; k < 5; k++) {
        uint8_t body[100];
        randombytes_buf(body, sizeof body);
        body[k] = 0; /* embedded zeros in body are fine */
        if (xfer(i, r, 1, body, 20 + (size_t)k * 10, t, sizeof t, &tl) != 0) bad++;
        if (xfer(r, i, 1, body, 3 + (size_t)k, t, sizeof t, &tl) != 0) bad++;
    }
    if (xfer(r, i, 2, NULL, 0, t, sizeof t, &tl) != 0) bad++;
    CHECK(bad == 0, "random: 11 transport messages round-trip (5 i2r, 6 r2i)");
    CHECK(ec_session_counter(i, EC_SESSION_SEND) == 5 && ec_session_counter(i, EC_SESSION_RECV) == 6 &&
          ec_session_counter(r, EC_SESSION_SEND) == 6 && ec_session_counter(r, EC_SESSION_RECV) == 5,
          "random: counters 5/6");
    /* a body of zeros round-trips: the type is the first byte, and nothing is stripped */
    uint8_t zb[2] = {0x00, 0x00};
    CHECK(xfer(i, r, 1, zb, 2, t, sizeof t, &tl) == 0, "random: body of zeros round-trips (nothing is stripped)");
    CHECK(xfer(i, r, 1, NULL, 0, t, sizeof t, &tl) == 0 && tl == 2 + 17, "random: DATA with an empty body is 17 bytes and round-trips");
    /* max-size ciphertext and over-size refusal */
    static uint8_t big[65535];
    memset(big, 0x5a, sizeof big);
    size_t need = 0;
    CHECK(ec_session_seal(i, 1, big, 65535 - 17, t, sizeof t, &need) == EC_OK && need == 65537,
          "random: ciphertext of exactly 65535 bytes seals (out 65537)");
    uint8_t ty; size_t bl = 0;
    static uint8_t bigbody[65535];
    CHECK(ec_session_open(r, t + 2, 65535, &ty, bigbody, sizeof bigbody, &bl) == EC_OK && bl == 65535 - 17,
          "random: and opens");
    CHECK(ec_session_seal(i, 1, big, 65535 - 16, t, sizeof t, &need) == EC_INVALID_ARGUMENT,
          "random: ciphertext of 65536 bytes refused (EC_INVALID_ARGUMENT, not terminal)");
    CHECK(ec_session_seal(i, 0, big, 1, t, sizeof t, &need) == EC_INVALID_ARGUMENT, "random: type 0 refused");
    CHECK(ec_session_seal(i, 3, NULL, 0, t, sizeof t, &need) == EC_INVALID_ARGUMENT, "random: type 3 (rev 4's REKEY) refused");
    CHECK(ec_session_seal(i, 4, big, 1, t, sizeof t, &need) == EC_INVALID_ARGUMENT, "random: type 4 refused");
    CHECK(ec_session_seal(i, 1, big, 10, t, 5, &need) == EC_OUT_OF_SPACE && need == 2 + 10 + 1 + 16,
          "random: seal OUT_OF_SPACE reports required size");
    /* open OUT_OF_SPACE does not consume the nonce */
    ec_session_seal(i, 1, big, 50, t, sizeof t, &tl);
    uint64_t before = ec_session_counter(r, EC_SESSION_RECV);
    uint8_t small[10];
    int rc = ec_session_open(r, t + 2, tl - 2, &ty, small, sizeof small, &bl);
    CHECK(rc == EC_OUT_OF_SPACE && bl == 50 && ec_session_counter(r, EC_SESSION_RECV) == before,
          "random: open OUT_OF_SPACE reports body size, nonce not consumed");
    CHECK(ec_session_open(r, t + 2, tl - 2, &ty, bigbody, sizeof bigbody, &bl) == EC_OK && bl == 50,
          "random: retry with room succeeds");
    /* replay -> dead */
    CHECK(ec_session_open(r, t + 2, tl - 2, &ty, bigbody, sizeof bigbody, &bl) == EC_SESSION_FAILED,
          "random: replayed message -> EC_SESSION_FAILED");
    CHECK(ec_session_open(r, t + 2, tl - 2, &ty, bigbody, sizeof bigbody, &bl) == EC_SESSION_FAILED &&
          ec_session_is_established(r) == 0 && ec_session_handshake_hash(r, hr) == EC_SESSION_FAILED &&
          ec_session_seal(r, EC_SESSION_CLOSE, NULL, 0, t, sizeof t, &tl) == EC_SESSION_FAILED,
          "random: dead handle refuses every call");
    ec_session_free(i);
    ec_session_free(r);
    ec_session_free(NULL);
    CHECK(1, "random: free(NULL) accepted");
}

/* ── 3/4. seeded vectors ────────────────────────────────────────────────── */
static uint8_t X_I[32], X_R[32], MLKEM_SEED[64], COINS[32];
static uint8_t PROLOGUE[128];
static size_t PROLOGUE_LEN;

static void new_pair(const uint8_t *pi, size_t pil, const uint8_t *pr, size_t prl,
                     ec_session_t **i, ec_session_t **r) {
    if (ec_session_new_seeded(EC_SESSION_INITIATOR, pi, pil, X_I, MLKEM_SEED, NULL, i) != EC_OK ||
        ec_session_new_seeded(EC_SESSION_RESPONDER, pr, prl, X_R, NULL, COINS, r) != EC_OK) {
        fprintf(stderr, "seeded new failed\n");
        exit(2);
    }
}

/* ── 5. revision 14 transport rules ─────────────────────────────────────── */
static void pair_up(ec_session_t **i, ec_session_t **r, uint8_t k1[32], uint8_t k2[32]) {
    uint8_t m1[EC_SESSION_M1_LEN], m2[EC_SESSION_M2_LEN];
    new_pair(PROLOGUE, PROLOGUE_LEN, PROLOGUE, PROLOGUE_LEN, i, r);
    if (handshake(*i, *r, m1, m2) != 0) { fprintf(stderr, "handshake failed\n"); exit(2); }
    ec_session_test_split_keys(*r, k1, k2);
}

/* One crafted ciphertext opened at a fresh responder; returns the EC code and whether
 * the handle is still alive afterwards. */
static int32_t open_crafted(const uint8_t *pt, size_t ptl, int *alive) {
    ec_session_t *i, *r;
    uint8_t k1[32], k2[32], ct[64], ty = 0;
    pair_up(&i, &r, k1, k2);
    size_t cl = raw_ct(k1, 0, pt, ptl, ct);
    int32_t rc = open_raw(r, ct, cl, &ty);
    *alive = ec_session_is_established(r);
    ec_session_free(i); ec_session_free(r);
    return rc;
}

typedef struct { const char *name; int32_t code; } negrow;
static negrow NEG[32];
static size_t NNEG = 0;
static void neg(const char *name, int32_t code) { NEG[NNEG].name = name; NEG[NNEG].code = code; NNEG++; }

/* The transport negatives of C-ABI-SESSION-VECTORS-DRAFT.md, each beside a control that the
 * same construction with the one defect removed is accepted. */
static void rev14_negatives(void) {
    ec_session_t *i, *r;
    uint8_t k1[32], k2[32], ct[64], t[64], ty = 0;
    size_t cl, tl;
    int alive = 1;
    const uint8_t data_a[2] = {0x01, 0x61}, data_e[1] = {0x01}, close_[1] = {0x02};

    /* controls: crafted DATA "a", DATA "", CLOSE "" open at nonce 0 */
    CHECK(open_crafted(data_a, 2, &alive) == EC_OK && alive, "control: crafted 01 61 (DATA \"a\") opens");
    CHECK(open_crafted(data_e, 1, &alive) == EC_OK && alive, "control: crafted 01 (DATA, empty body) opens");
    CHECK(open_crafted(close_, 1, &alive) == EC_OK && alive, "control: crafted 02 (CLOSE) opens");

    /* ciphertext_short: 16 bytes (a tag and no type byte) */
    pair_up(&i, &r, k1, k2);
    cl = raw_ct(k1, 0, data_e, 1, ct);
    int32_t c16 = open_raw(r, ct, 16, &ty);
    CHECK(c16 == EC_SESSION_FAILED && ec_session_is_established(r) == 0, "negative: ciphertext_short (16) -> %d, handle dead", c16);
    neg("ciphertext_short", c16);
    ec_session_free(i); ec_session_free(r);

    /* ciphertext_long: 65536 bytes */
    {
        static uint8_t big[65536];
        uint8_t body[8];
        size_t bl;
        pair_up(&i, &r, k1, k2);
        int32_t cL = ec_session_open(r, big, sizeof big, &ty, body, sizeof body, &bl);
        CHECK(cL == EC_SESSION_FAILED && ec_session_is_established(r) == 0, "negative: ciphertext_long (65536) -> %d", cL);
        neg("ciphertext_long", cL);
        ec_session_free(i); ec_session_free(r);
    }

    /* transport_bad_tag: crafted DATA "a" with its last byte flipped */
    pair_up(&i, &r, k1, k2);
    cl = raw_ct(k1, 0, data_a, 2, ct);
    ct[cl - 1] ^= 0x01;
    int32_t bt = open_raw(r, ct, cl, &ty);
    CHECK(bt == EC_SESSION_FAILED && ec_session_is_established(r) == 0, "negative: transport_bad_tag -> %d", bt);
    neg("transport_bad_tag", bt);
    ec_session_free(i); ec_session_free(r);

    /* replayed: the same DATA opened twice */
    pair_up(&i, &r, k1, k2);
    cl = raw_ct(k1, 0, data_a, 2, ct);
    int first = open_raw(r, ct, cl, &ty) == EC_OK;
    int32_t rp = open_raw(r, ct, cl, &ty);
    CHECK(first && rp == EC_SESSION_FAILED && ec_session_is_established(r) == 0, "negative: replayed -> %d", rp);
    neg("replayed", rp);
    ec_session_free(i); ec_session_free(r);

    /* type_zero: plaintext 00 (rev 4's all-zero plaintext is now just an unknown type) */
    const uint8_t t00[1] = {0x00}, t03[1] = {0x03}, rev4[2] = {0x61, 0x01}, cb[2] = {0x02, 0x61};
    int32_t z = open_crafted(t00, 1, &alive);
    CHECK(z == EC_SESSION_FAILED && !alive, "negative: type_zero (00) -> %d, handle dead", z);
    neg("type_zero", z);
    /* unknown_type: plaintext 03 — revision 4's REKEY */
    int32_t u = open_crafted(t03, 1, &alive);
    CHECK(u == EC_SESSION_FAILED && !alive, "negative: unknown_type (03, rev 4's REKEY) -> %d, handle dead", u);
    neg("unknown_type", u);
    {   /* and 0x04, 0x80, 0xff with a body */
        const uint8_t a4[2] = {0x04, 0x61}, a80[1] = {0x80}, aff[2] = {0xff, 0x00};
        int ok = open_crafted(a4, 2, &alive) == EC_SESSION_FAILED && open_crafted(a80, 1, &alive) == EC_SESSION_FAILED &&
                 open_crafted(aff, 2, &alive) == EC_SESSION_FAILED;
        CHECK(ok, "rev14: open types 04 / 80 / ff -> EC_SESSION_FAILED");
    }
    /* rev4_layout: revision 4's DATA "a" (body || type = 61 01) reads as type 0x61 */
    int32_t l4 = open_crafted(rev4, 2, &alive);
    CHECK(l4 == EC_SESSION_FAILED && !alive, "negative: rev4_layout (61 01) -> %d", l4);
    neg("rev4_layout", l4);
    /* close_with_body: 02 61 */
    int32_t cwb = open_crafted(cb, 2, &alive);
    CHECK(cwb == EC_SESSION_FAILED && !alive, "negative: close_with_body (02 61) -> %d", cwb);
    neg("close_with_body", cwb);

    /* open_after_close: crafted CLOSE (n 0) then DATA "a" (n 1) */
    pair_up(&i, &r, k1, k2);
    cl = raw_ct(k1, 0, close_, 1, ct);
    int c_ok = open_raw(r, ct, cl, &ty) == EC_OK && ty == EC_SESSION_CLOSE;
    cl = raw_ct(k1, 1, data_a, 2, ct);
    int32_t oac = open_raw(r, ct, cl, &ty);
    CHECK(c_ok && oac == EC_SESSION_FAILED && ec_session_is_established(r) == 0,
          "negative: open_after_close -> %d, handle dead", oac);
    neg("open_after_close", oac);
    ec_session_free(i); ec_session_free(r);
    /* control: the same two crafted as DATA, DATA open */
    pair_up(&i, &r, k1, k2);
    cl = raw_ct(k1, 0, data_a, 2, ct);
    int d0 = open_raw(r, ct, cl, &ty);
    cl = raw_ct(k1, 1, data_a, 2, ct);
    CHECK(d0 == EC_OK && open_raw(r, ct, cl, &ty) == EC_OK && ec_session_counter(r, EC_SESSION_RECV) == 2,
          "control: crafted DATA at n 0, 1 open; counter 2");
    ec_session_free(i); ec_session_free(r);

    /* seal-side caller errors: not terminal, consume no nonce */
    pair_up(&i, &r, k1, k2);
    const uint8_t a = 0x61;
    int32_t s3 = ec_session_seal(i, 3, NULL, 0, t, sizeof t, &tl);
    int32_t s0 = ec_session_seal(i, 0, &a, 1, t, sizeof t, &tl);
    int32_t sff = ec_session_seal(i, 0xff, &a, 1, t, sizeof t, &tl);
    int32_t scb = ec_session_seal(i, EC_SESSION_CLOSE, &a, 1, t, sizeof t, &tl);
    CHECK(s3 == EC_INVALID_ARGUMENT && s0 == EC_INVALID_ARGUMENT && sff == EC_INVALID_ARGUMENT && scb == EC_INVALID_ARGUMENT &&
          ec_session_counter(i, EC_SESSION_SEND) == 0 && ec_session_is_established(i) == 1,
          "rev14: seal type 3 / 0 / 0xff / CLOSE+body -> EC_INVALID_ARGUMENT, no nonce, session lives");
    neg("seal_unknown_type", s3);
    neg("seal_close_with_body", scb);
    {
        static uint8_t big[65535], tb[65540];
        size_t need = 0;
        int32_t stl = ec_session_seal(i, EC_SESSION_DATA, big, 65535 - 16, tb, sizeof tb, &need);
        CHECK(stl == EC_INVALID_ARGUMENT && ec_session_counter(i, EC_SESSION_SEND) == 0,
              "negative: seal_too_long (body 65519, ciphertext 65536) -> %d", stl);
        neg("seal_too_long", stl);
    }
    /* seal OUT_OF_SPACE consumes no nonce: the retry is the nonce-0 message */
    size_t need = 0;
    int32_t oos = ec_session_seal(i, EC_SESSION_DATA, &a, 1, t, 5, &need);
    CHECK(oos == EC_OUT_OF_SPACE && need == 2 + 1 + 1 + 16 && ec_session_counter(i, EC_SESSION_SEND) == 0,
          "rev14: seal OUT_OF_SPACE -> required 20, no nonce");
    cl = raw_ct(k1, 0, data_a, 2, ct);
    CHECK(xfer(i, r, EC_SESSION_DATA, &a, 1, t, sizeof t, &tl) == 0 && tl == cl + 2 && memcmp(t + 2, ct, cl) == 0,
          "rev14: after the refusals, DATA \"a\" seals as ENCRYPT(k1, 0, \"\", 01 61) and opens");
    ec_session_free(i); ec_session_free(r);

    /* seal_after_close */
    pair_up(&i, &r, k1, k2);
    CHECK(ec_session_seal(i, EC_SESSION_CLOSE, NULL, 0, t, sizeof t, &tl) == EC_OK, "rev14: seal CLOSE");
    int32_t sac = ec_session_seal(i, EC_SESSION_DATA, &a, 1, t + 32, 32, &cl);
    CHECK(sac == EC_INVALID_ARGUMENT && ec_session_seal(i, EC_SESSION_CLOSE, NULL, 0, t + 32, 32, &cl) == EC_INVALID_ARGUMENT &&
          ec_session_counter(i, EC_SESSION_SEND) == 1 && ec_session_is_established(i) == 1,
          "negative: seal_after_close -> %d (DATA, CLOSE refused; session lives)", sac);
    neg("seal_after_close", sac);
    {   /* CLOSE ends one direction only: the closer still reads, the other end still sends */
        uint8_t body[8];
        size_t bl;
        int ok = ec_session_open(r, t + 2, tl - 2, &ty, body, sizeof body, &bl) == EC_OK && ty == EC_SESSION_CLOSE && bl == 0;
        uint8_t t3[64];
        size_t l3;
        CHECK(ok && xfer(r, i, EC_SESSION_DATA, &a, 1, t3, sizeof t3, &l3) == 0 &&
              xfer(r, i, EC_SESSION_CLOSE, NULL, 0, t3, sizeof t3, &l3) == 0,
              "rev14: after i2r CLOSE, r opens it, r2i DATA and r2i CLOSE still flow");
    }
    ec_session_free(i); ec_session_free(r);

    /* no Rekey() anywhere: nonce 65536 on i2r is still under k1 (rev 4 would have
     * required a REKEY at 65535 and changed the key) */
    pair_up(&i, &r, k1, k2);
    int pbad = 0;
    for (uint32_t k = 0; k < 65536; k++)
        if (xfer(i, r, EC_SESSION_DATA, &a, 1, t, sizeof t, &tl) != 0) { pbad++; break; }
    CHECK(pbad == 0 && xfer(i, r, EC_SESSION_DATA, &a, 1, t, sizeof t, &tl) == 0, "rev14: 65537 DATA under one key round-trip");
    cl = raw_ct(k1, 65536, data_a, 2, ct);
    CHECK(tl == cl + 2 && memcmp(t + 2, ct, cl) == 0 && ec_session_counter(i, EC_SESSION_SEND) == 65537,
          "rev14: message 65537 = ENCRYPT(k1, 65536, \"\", 01 61) — no key limit, no Rekey()");
    ec_session_free(i); ec_session_free(r);
}

typedef struct { const char *dir; uint8_t type; const char *body; size_t blen; } trow;

/* A full handshake from the seeds under prologue p (both ends). */
static void hs_fields(const uint8_t *p, size_t pl, uint8_t m1[EC_SESSION_M1_LEN], uint8_t m2[EC_SESSION_M2_LEN],
                      uint8_t h1[32], uint8_t h[32], uint8_t k1[32], uint8_t k2[32],
                      ec_session_t **io, ec_session_t **ro) {
    ec_session_t *i, *r;
    uint8_t h1r[32], hr[32], k1r[32], k2r[32];
    size_t l = 0;
    new_pair(p, pl, p, pl, &i, &r);
    CHECK(ec_session_write_handshake(i, m1, EC_SESSION_M1_LEN, &l) == EC_OK && l == EC_SESSION_M1_LEN, "vectors: M1 1216");
    ec_session_handshake_hash(i, h1);
    CHECK(ec_session_read_handshake(r, m1, l) == EC_OK, "vectors: responder reads M1");
    ec_session_handshake_hash(r, h1r);
    CHECK(memcmp(h1, h1r, 32) == 0, "vectors: h_after_m1 agrees");
    CHECK(ec_session_write_handshake(r, m2, EC_SESSION_M2_LEN, &l) == EC_OK && l == EC_SESSION_M2_LEN, "vectors: M2 1152");
    CHECK(ec_session_read_handshake(i, m2, l) == EC_OK, "vectors: initiator reads M2");
    ec_session_handshake_hash(i, h);
    ec_session_handshake_hash(r, hr);
    CHECK(memcmp(h, hr, 32) == 0, "vectors: final h agrees");
    ec_session_test_split_keys(i, k1, k2);
    ec_session_test_split_keys(r, k1r, k2r);
    CHECK(memcmp(k1, k1r, 32) == 0 && memcmp(k2, k2r, 32) == 0, "vectors: split keys agree");
    if (io) { *io = i; *ro = r; } else { ec_session_free(i); ec_session_free(r); }
}

static void emit_hs(FILE *f, const char *ind, const uint8_t *p, size_t pl, const uint8_t *m1, const uint8_t *m2,
                    const uint8_t *h1, const uint8_t *h, const uint8_t *k1, const uint8_t *k2) {
    fprintf(f, "%s\"prologue\": \"", ind); hex(f, p, pl);
    fprintf(f, "\",\n%s\"m1\": \"", ind); hex(f, m1, EC_SESSION_M1_LEN);
    fprintf(f, "\",\n%s\"m2\": \"", ind); hex(f, m2, EC_SESSION_M2_LEN);
    fprintf(f, "\",\n%s\"h_after_m1\": \"", ind); hex(f, h1, 32);
    fprintf(f, "\",\n%s\"h\": \"", ind); hex(f, h, 32);
    fprintf(f, "\",\n%s\"k1\": \"", ind); hex(f, k1, 32);
    fprintf(f, "\",\n%s\"k2\": \"", ind); hex(f, k2, 32);
    fprintf(f, "\"");
}

static int seeded(const char *json_path) {
    memset(X_I, 0x11, 32);
    memset(X_R, 0x22, 32);
    memset(MLKEM_SEED, 0x33, 32);
    memset(MLKEM_SEED + 32, 0x34, 32);
    memset(COINS, 0x44, 32);

    /* offer = "ECS" 01 || 01 || 2C || suite ; prologue = "entity-core-session/1" || offer */
    const char *suite = EC_SESSION_SUITE;
    const uint8_t *names[1] = {(const uint8_t *)suite};
    size_t lens[1] = {strlen(suite)};
    uint8_t offer[64];
    size_t olen = 0;
    CHECK(ec_offer_encode(names, lens, 1, offer, sizeof offer, &olen) == EC_OK && olen == 5 + 1 + 44 &&
          offer[4] == 0x01 && offer[5] == 0x2C, "vectors: offer encodes (%zu bytes)", olen);
    size_t pn = 0, pc = 0;
    CHECK(ec_offer_parse(offer, olen, &pn, &pc) == EC_OK && pn == 1 && pc == olen, "vectors: offer parses back");
    const char *pfx = "entity-core-session/1";
    PROLOGUE_LEN = strlen(pfx) + olen;
    memcpy(PROLOGUE, pfx, strlen(pfx));
    memcpy(PROLOGUE + strlen(pfx), offer, olen);

    ec_session_t *i, *r;
    uint8_t m1[EC_SESSION_M1_LEN], m2[EC_SESSION_M2_LEN], h1i[32], hi[32], k1[32], k2[32];
    hs_fields(PROLOGUE, PROLOGUE_LEN, m1, m2, h1i, hi, k1, k2, &i, &r);
    {   /* recompute h_after_m1 from the definitions: h0 = SHA256(name) (44 > HASHLEN);
         * MixHash(prologue); MixHash(e); EncryptAndHash(ek) unkeyed = MixHash(ek);
         * EncryptAndHash(empty payload) = MixHash("") */
        uint8_t h[32], buf[32 + 1184 + 128];
        crypto_hash_sha256(h, (const uint8_t *)EC_SESSION_SUITE, strlen(EC_SESSION_SUITE));
        memcpy(buf, h, 32); memcpy(buf + 32, PROLOGUE, PROLOGUE_LEN); crypto_hash_sha256(h, buf, 32 + PROLOGUE_LEN);
        memcpy(buf, h, 32); memcpy(buf + 32, m1, 32); crypto_hash_sha256(h, buf, 64);
        memcpy(buf, h, 32); memcpy(buf + 32, m1 + 32, 1184); crypto_hash_sha256(h, buf, 32 + 1184);
        memcpy(buf, h, 32); crypto_hash_sha256(h, buf, 32);
        uint8_t epub[32];
        crypto_scalarmult_curve25519_base(epub, X_I);
        CHECK(memcmp(h, h1i, 32) == 0 && memcmp(epub, m1, 32) == 0,
              "vectors: h_after_m1 recomputed from the Noise definitions; M1[0:32] = X25519(0x11*32, 9)");
        uint8_t pk[1184], sk[2400];
        crypto_kem_mlkem768_seed_keypair(pk, sk, MLKEM_SEED);
        CHECK(memcmp(pk, m1 + 32, 1184) == 0, "vectors: M1[32:] = ML-KEM-768 ek from d||z");
    }

    /* retry_k1: the same seeds under P' = P || 0x01 (the derivation only; see the doc) */
    uint8_t rp[129], rm1[EC_SESSION_M1_LEN], rm2[EC_SESSION_M2_LEN], rh1[32], rh[32], rk1[32], rk2[32];
    memcpy(rp, PROLOGUE, PROLOGUE_LEN);
    rp[PROLOGUE_LEN] = 0x01;
    hs_fields(rp, PROLOGUE_LEN + 1, rm1, rm2, rh1, rh, rk1, rk2, NULL, NULL);
    CHECK(memcmp(rm1, m1, sizeof m1) == 0 && memcmp(rk1, k1, 32) == 0 && memcmp(rk2, k2, 32) == 0 &&
          memcmp(rh, hi, 32) != 0 && memcmp(rm2, m2, sizeof m2) != 0,
          "retry_k1: M1 and the Split keys unchanged (the prologue enters h only), h and M2 differ");

    FILE *f = fopen(json_path, "w");
    if (!f) { perror(json_path); return -1; }
    fprintf(f, "{\n  \"impl\": \"%s\",\n", ec_impl_info());
    emit_hs(f, "  ", PROLOGUE, PROLOGUE_LEN, m1, m2, h1i, hi, k1, k2);
    fprintf(f, ",\n  \"retry_k1\": {\n");
    emit_hs(f, "    ", rp, PROLOGUE_LEN + 1, rm1, rm2, rh1, rh, rk1, rk2);
    fprintf(f, "\n  },\n  \"transport\": [\n");

    static const trow rows[] = {
        {"i2r", EC_SESSION_DATA, "a", 1},   {"i2r", EC_SESSION_DATA, "bb", 2}, {"r2i", EC_SESSION_DATA, "", 0},
        {"r2i", EC_SESSION_DATA, "d", 1},   {"i2r", EC_SESSION_DATA, "ccc", 3}, {"r2i", EC_SESSION_CLOSE, "", 0},
        {"i2r", EC_SESSION_CLOSE, "", 0},
    };
    size_t nrows = sizeof rows / sizeof rows[0];
    uint8_t t[512], trec[8][64];
    size_t tl = 0, trecl[8];
    int tbad = 0;
    for (size_t k = 0; k < nrows; k++) {
        const trow *w = &rows[k];
        int i2r = strcmp(w->dir, "i2r") == 0;
        if (xfer(i2r ? i : r, i2r ? r : i, w->type, (const uint8_t *)w->body, w->blen, t, sizeof t, &tl) != 0) tbad++;
        memcpy(trec[k], t, tl); trecl[k] = tl;
        fprintf(f, "    {\"dir\": \"%s\", \"type\": %u, \"body\": \"", w->dir, w->type);
        hex(f, (const uint8_t *)w->body, w->blen);
        fprintf(f, "\", \"t\": \"");
        hex(f, t, tl);
        fprintf(f, "\"}%s\n", k + 1 < nrows ? "," : "");
    }
    fprintf(f, "  ],\n");
    CHECK(tbad == 0, "vectors: 7 transport rows round-trip, ending in a CLOSE each way");
    CHECK(ec_session_counter(i, EC_SESSION_SEND) == 4 && ec_session_counter(r, EC_SESSION_RECV) == 4 &&
          ec_session_counter(r, EC_SESSION_SEND) == 3 && ec_session_counter(i, EC_SESSION_RECV) == 3,
          "vectors: counters i2r 4, r2i 3");
    {   /* every transport row recomputed from k1/k2 by definition: ENCRYPT(k, n, "", type || body) */
        uint8_t ct[64];
        struct { int row; const uint8_t *key; uint64_t n; const char *pt; size_t ptl; } ex[] = {
            {0, k1, 0, "\x01" "a", 2}, {1, k1, 1, "\x01" "bb", 3}, {2, k2, 0, "\x01", 1}, {3, k2, 1, "\x01" "d", 2},
            {4, k1, 2, "\x01" "ccc", 4}, {5, k2, 2, "\x02", 1}, {6, k1, 3, "\x02", 1},
        };
        int xbad = 0;
        for (size_t k = 0; k < sizeof ex / sizeof ex[0]; k++) {
            size_t cl = raw_ct(ex[k].key, ex[k].n, (const uint8_t *)ex[k].pt, ex[k].ptl, ct);
            const uint8_t *tr = trec[ex[k].row];
            if (trecl[ex[k].row] != cl + 2 || tr[0] != (uint8_t)(cl >> 8) || tr[1] != (uint8_t)cl ||
                memcmp(tr + 2, ct, cl) != 0) xbad++;
        }
        CHECK(xbad == 0, "vectors: all 7 transport rows = len16 || ENCRYPT(k, n, \"\", type || body) recomputed independently");
    }
    ec_session_free(i);
    ec_session_free(r);
    CHECK(ec_session_counter(NULL, EC_SESSION_SEND) == UINT64_MAX, "counter: NULL handle answers UINT64_MAX");

    /* negatives — handshake */
    uint8_t bm1[EC_SESSION_M1_LEN], bm2[EC_SESSION_M2_LEN];
    size_t l = 0;
    int32_t c;
    /* ek_not_reduced */
    new_pair(PROLOGUE, PROLOGUE_LEN, PROLOGUE, PROLOGUE_LEN, &i, &r);
    ec_session_write_handshake(i, bm1, sizeof bm1, &l);
    bm1[32] = 0x01;
    bm1[33] = (uint8_t)((bm1[33] & 0xF0) | 0x0D);
    c = ec_session_read_handshake(r, bm1, sizeof bm1);
    CHECK(c == EC_SESSION_FAILED && ec_session_write_handshake(r, bm2, sizeof bm2, &l) == EC_SESSION_FAILED,
          "negative: ek_not_reduced -> %d, handle dead", c);
    neg("ek_not_reduced", c);
    ec_session_free(i); ec_session_free(r);
    /* m1_short */
    new_pair(PROLOGUE, PROLOGUE_LEN, PROLOGUE, PROLOGUE_LEN, &i, &r);
    ec_session_write_handshake(i, bm1, sizeof bm1, &l);
    c = ec_session_read_handshake(r, bm1, sizeof bm1 - 1);
    CHECK(c == EC_SESSION_FAILED && ec_session_read_handshake(r, bm1, sizeof bm1) == EC_SESSION_FAILED,
          "negative: m1_short -> %d, handle dead", c);
    neg("m1_short", c);
    ec_session_free(i); ec_session_free(r);
    /* m2_bad_tag */
    new_pair(PROLOGUE, PROLOGUE_LEN, PROLOGUE, PROLOGUE_LEN, &i, &r);
    ec_session_write_handshake(i, bm1, sizeof bm1, &l);
    ec_session_read_handshake(r, bm1, l);
    ec_session_write_handshake(r, bm2, sizeof bm2, &l);
    CHECK(memcmp(bm2, m2, sizeof m2) == 0, "negative: seeded M2 reproduces");
    bm2[sizeof bm2 - 1] ^= 0x01;
    c = ec_session_read_handshake(i, bm2, sizeof bm2);
    CHECK(c == EC_SESSION_FAILED && ec_session_is_established(i) == 0, "negative: m2_bad_tag -> %d", c);
    neg("m2_bad_tag", c);
    ec_session_free(i); ec_session_free(r);
    /* m2_ekem1_flip: first byte of the encrypted ekem1 = M2[32] */
    new_pair(PROLOGUE, PROLOGUE_LEN, PROLOGUE, PROLOGUE_LEN, &i, &r);
    ec_session_write_handshake(i, bm1, sizeof bm1, &l);
    memcpy(bm2, m2, sizeof m2);
    bm2[32] ^= 0x01;
    c = ec_session_read_handshake(i, bm2, sizeof bm2);
    CHECK(c == EC_SESSION_FAILED, "negative: m2_ekem1_flip -> %d", c);
    neg("m2_ekem1_flip", c);
    ec_session_free(i); ec_session_free(r);
    /* prologue_differs: responder uses prologue || 0x00 */
    uint8_t p2[129];
    memcpy(p2, PROLOGUE, PROLOGUE_LEN);
    p2[PROLOGUE_LEN] = 0x00;
    new_pair(PROLOGUE, PROLOGUE_LEN, p2, PROLOGUE_LEN + 1, &i, &r);
    ec_session_write_handshake(i, bm1, sizeof bm1, &l);
    int rr = ec_session_read_handshake(r, bm1, l);
    int rw = ec_session_write_handshake(r, bm2, sizeof bm2, &l);
    c = ec_session_read_handshake(i, bm2, l);
    CHECK(rr == EC_OK && rw == EC_OK && c == EC_SESSION_FAILED,
          "negative: prologue_differs -> responder proceeds, initiator %d", c);
    neg("prologue_differs", c);
    ec_session_free(i); ec_session_free(r);

    rev14_negatives();
    fprintf(f, "  \"negative\": {\n");
    for (size_t k = 0; k < NNEG; k++)
        fprintf(f, "    \"%s\": %d%s\n", NEG[k].name, NEG[k].code, k + 1 < NNEG ? "," : "");
    fprintf(f, "  }\n}\n");
    fclose(f);
    printf("info vectors written to %s\n", json_path);
    return 0;
}

/* ── 5. offer + misuse ──────────────────────────────────────────────────── */
static void offer_tests(void) {
    size_t n, c, ol;
    uint8_t buf[2048];
    const uint8_t *nm[17];
    size_t ln[17];
    char names[17][8];
    for (int k = 0; k < 17; k++) { snprintf(names[k], sizeof names[k], "s%02d", k); nm[k] = (const uint8_t *)names[k]; ln[k] = 3; }
    CHECK(ec_offer_encode(nm, ln, 16, buf, sizeof buf, &ol) == EC_OK && ol == 5 + 16 * 4, "offer: 16 names encode");
    CHECK(ec_offer_encode(nm, ln, 17, buf, sizeof buf, &ol) == EC_ENCODE_ERROR, "offer: 17 names refused");
    CHECK(ec_offer_encode(nm, ln, 0, buf, sizeof buf, &ol) == EC_ENCODE_ERROR, "offer: 0 names refused");
    CHECK(ec_offer_encode(nm, ln, 2, buf, 3, &ol) == EC_OUT_OF_SPACE && ol == 13, "offer: OUT_OF_SPACE reports 13");
    const uint8_t *dup[2] = {nm[0], nm[0]};
    CHECK(ec_offer_encode(dup, ln, 2, buf, sizeof buf, &ol) == EC_ENCODE_ERROR, "offer: duplicate refused (encode)");
    {
        const uint8_t sp[] = {'a', 0x20, 'b'}, ex[] = {'!', '~'};
        const uint8_t *spn[] = {sp}, *exn[] = {ex};
        size_t spl[] = {3}, exl[] = {2};
        CHECK(ec_offer_encode(spn, spl, 1, buf, sizeof buf, &ol) == EC_ENCODE_ERROR, "offer: a space (0x20) refused (encode)");
        CHECK(ec_offer_encode(exn, exl, 1, buf, sizeof buf, &ol) == EC_OK, "offer: 0x21 and 0x7E accepted (encode)");
    }
    uint8_t ok[] = {'E', 'C', 'S', 1, 2, 1, 'a', 2, 'b', 'c', 0xAA, 0xBB};
    CHECK(ec_offer_parse(ok, sizeof ok, &n, &c) == EC_OK && n == 2 && c == 10, "offer: parse reports consumed 10 of 12");
    uint8_t t1[] = {'E', 'C', 'X', 1, 1, 1, 'a'};
    uint8_t t2[] = {'E', 'C', 'S', 2, 1, 1, 'a'};
    uint8_t t3[] = {'E', 'C', 'S', 1, 0};
    uint8_t t4[] = {'E', 'C', 'S', 1, 17};
    uint8_t t5[] = {'E', 'C', 'S', 1, 1, 0};
    uint8_t t6[] = {'E', 'C', 'S', 1, 1, 65};
    uint8_t t7[] = {'E', 'C', 'S', 1, 1, 2, 'a', 0x7F};
    uint8_t t8[] = {'E', 'C', 'S', 1, 2, 1, 'a', 1, 'a'};
    uint8_t t9[] = {'E', 'C', 'S', 1, 2, 1, 'a'};
    uint8_t t10[] = {'E', 'C', 'S', 1, 1, 3, 'a'};
    uint8_t t11[] = {'E', 'C', 'S', 1, 1, 3, 'a', 0x20, 'b'}; /* rev 5 Q-24: 0x21–0x7E, no space */
    struct { const uint8_t *p; size_t l; const char *what; } bad[] = {
        {t1, sizeof t1, "wrong prefix"}, {t2, sizeof t2, "wrong version"}, {t3, sizeof t3, "n=0"},
        {t4, sizeof t4, "n=17"}, {t5, sizeof t5, "name len 0"}, {t6, sizeof t6, "name len 65"},
        {t7, sizeof t7, "non-printable"}, {t8, sizeof t8, "duplicate"}, {t9, sizeof t9, "truncated (missing name)"},
        {t10, sizeof t10, "truncated (short name)"}, {ok, 4, "truncated (prefix only)"},
        {t11, sizeof t11, "a space (0x20)"},
    };
    for (size_t k = 0; k < sizeof bad / sizeof bad[0]; k++)
        CHECK(ec_offer_parse(bad[k].p, bad[k].l, &n, &c) == EC_DECODE_ERROR, "offer: parse refuses %s", bad[k].what);

    ec_session_t *s = NULL;
    CHECK(ec_session_new(3, NULL, 0, &s) == EC_INVALID_ARGUMENT && s == NULL, "misuse: bad role");
    CHECK(ec_session_new(EC_SESSION_RESPONDER, NULL, 0, &s) == EC_OK, "misuse: empty prologue accepted");
    size_t l;
    CHECK(ec_session_write_handshake(s, buf, sizeof buf, &l) == EC_INVALID_ARGUMENT,
          "misuse: responder write before read -> EC_INVALID_ARGUMENT (not terminal)");
    CHECK(ec_session_seal(s, EC_SESSION_CLOSE, NULL, 0, buf, sizeof buf, &l) == EC_INVALID_ARGUMENT &&
          ec_session_counter(s, EC_SESSION_SEND) == 0, "misuse: CLOSE before established -> EC_INVALID_ARGUMENT");
    ec_session_free(s);
    CHECK(ec_session_new(EC_SESSION_INITIATOR, NULL, 0, &s) == EC_OK, "misuse: initiator");
    CHECK(ec_session_write_handshake(s, buf, 100, &l) == EC_OUT_OF_SPACE && l == 1216, "misuse: M1 OUT_OF_SPACE -> 1216");
    CHECK(ec_session_write_handshake(s, buf, sizeof buf, &l) == EC_OK && l == 1216, "misuse: retry writes M1");
    ec_session_free(s);
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) return 2;
    const char *json = argc > 1 ? argv[1] : "session-vectors.json";
    printf("# impl: %s\n", ec_impl_info());
    libsodium_facts();
    const char *pro = "entity-core-session/1-random";
    random_session((const uint8_t *)pro, strlen(pro));
    if (seeded(json) != 0) n_fail++;
    offer_tests();
    printf("# RESULT: %s (%d/%d)\n", n_fail ? "FAIL" : "PASS", n_ok, n_ok + n_fail);
    return n_fail ? 1 : 0;
}
