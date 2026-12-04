/* Strict Ed448 verification — C-ABI §3.8 (keystone-authored, not vendored).
 *
 * Pure Ed448, empty context (RFC 8032 §5.2, not Ed448ph), verified per RFC 8032
 * §5.2.7 with EXACTLY these refusals and no others:
 *   - S >= L;
 *   - an encoding of A or R that is not canonical (a low bit of its last octet
 *     set, y >= p, or x = 0 with the sign bit set) or that decodes to no point;
 *   - A or R of small order ([4]P is the identity);
 *   - the COFACTORLESS equation [S]B = R + [k]A does not hold,
 *     k = SHAKE256(dom4(0, "") || R || A || M, 114) mod L.
 * A mixed-order A is not refused for its order and prime-order subgroup
 * membership is not tested. S = 0 is not a refusal of its own.
 *
 * WHY THIS IS NOT ossl_ed448_verify: the vendored OpenSSL curve448 verifies on
 * the 4-isogenous twisted curve (Decaf-style), which discards the torsion
 * component of A and R — it cannot evaluate the cofactorless equation on the
 * untwisted points, and it never sees a small-order A or R as such. Measured
 * against protocol-generator/shared/test-vectors/ed448-strict, it accepted six
 * vectors the set refuses. So this file does the arithmetic itself, on the
 * untwisted Edwards curve x^2 + y^2 = 1 + d x^2 y^2, d = -39081, in projective
 * coordinates with the RFC 8032 §5.2.4 addition law (complete for edwards448),
 * which preserves torsion. Field arithmetic (gf_*) and reduction mod L
 * (ossl_curve448_scalar_*) are the vendored upstream code, unmodified.
 *
 * VARIABLE TIME, ON PURPOSE: every input to verification — the public key, the
 * message and the signature — is public, so the double-and-add and the early
 * returns below leak nothing secret. Do not reuse these helpers for signing.
 *
 * Every symbol here is static except ed448_verify, which is not ec_* and so is
 * localized by export.map; the .so's exported surface is unchanged.
 */
#include "ed448_glue.h"
#include "ec_shake256.h"
#include "field.h"
#include "point_448.h"
#include <string.h>

typedef struct { gf x, y, z; } ept;   /* projective (X : Y : Z), x = X/Z, y = Y/Z */

static void fe_d(gf out)               /* d = -39081 mod p */
{
    gf t;
    ossl_gf_mulw_unsigned(t, ONE, 39081);
    gf_sub(out, ZERO, t);
}

/* out = a^e, e a little-endian bit string of nbits; square-and-multiply. */
static void fe_pow(gf out, const gf a, const uint8_t *e, int nbits)
{
    gf acc, t;
    int i;

    gf_copy(acc, ONE);
    for (i = nbits - 1; i >= 0; i--) {
        ossl_gf_sqr(t, acc);
        if ((e[i >> 3] >> (i & 7)) & 1)
            ossl_gf_mul(acc, t, a);
        else
            gf_copy(acc, t);
    }
    gf_copy(out, acc);
}

static void pt_identity(ept *P)
{
    gf_copy(P->x, ZERO);
    gf_copy(P->y, ONE);
    gf_copy(P->z, ONE);
}

/* R = P + Q, RFC 8032 §5.2.4 (a = 1). Unified, so it also doubles. R may alias. */
static void pt_add(ept *R, const ept *P, const ept *Q)
{
    gf A, B, C, D, E, F, G, H, t, u, d;

    fe_d(d);
    ossl_gf_mul(A, P->z, Q->z);
    ossl_gf_sqr(B, A);
    ossl_gf_mul(C, P->x, Q->x);
    ossl_gf_mul(D, P->y, Q->y);
    ossl_gf_mul(t, C, D);
    ossl_gf_mul(E, d, t);
    gf_sub(F, B, E);
    gf_add(G, B, E);
    gf_add(t, P->x, P->y);
    gf_add(u, Q->x, Q->y);
    ossl_gf_mul(H, t, u);
    gf_sub(H, H, C);
    gf_sub(H, H, D);                    /* H = X1Y2 + Y1X2 */
    ossl_gf_mul(t, A, F);
    ossl_gf_mul(R->x, t, H);
    gf_sub(u, D, C);
    ossl_gf_mul(t, A, G);
    ossl_gf_mul(R->y, t, u);
    ossl_gf_mul(R->z, F, G);
}

/* R = [s]P, s a little-endian integer of slen octets. Variable time (public inputs). */
static void pt_mul(ept *R, const uint8_t *s, size_t slen, const ept *P)
{
    ept Q;
    int i;

    pt_identity(&Q);
    for (i = (int)(slen * 8) - 1; i >= 0; i--) {
        pt_add(&Q, &Q, &Q);
        if ((s[i >> 3] >> (i & 7)) & 1)
            pt_add(&Q, &Q, P);
    }
    *R = Q;
}

static int pt_eq(const ept *P, const ept *Q)
{
    gf a, b;
    mask_t ok;

    ossl_gf_mul(a, P->x, Q->z);
    ossl_gf_mul(b, Q->x, P->z);
    ok = gf_eq(a, b);
    ossl_gf_mul(a, P->y, Q->z);
    ossl_gf_mul(b, Q->y, P->z);
    return (ok & gf_eq(a, b)) != 0;
}

static int pt_is_small_order(const ept *P)   /* [4]P is the identity */
{
    ept Q, I;

    pt_add(&Q, P, P);
    pt_add(&Q, &Q, &Q);
    pt_identity(&I);
    return pt_eq(&Q, &I);
}

/* RFC 8032 §5.2.3 decoding, strict: 0 on a non-canonical encoding (a low bit of
 * the last octet set, y >= p, x = 0 with the sign bit set) or one that decodes
 * to no point; 1 and *P set otherwise. */
static int pt_decode_strict(ept *P, const uint8_t enc[57])
{
    uint8_t e[56];
    gf y, yy, u, v, d, x, t, w, u3v, u5v3;
    unsigned sign = enc[56] >> 7;

    if (enc[56] & 0x7f)
        return 0;
    if (!gf_deserialize(y, enc, 1, 0))  /* the 56 octets of y; fails iff y >= p */
        return 0;

    fe_d(d);
    ossl_gf_sqr(yy, y);
    gf_sub(u, yy, ONE);                 /* u = y^2 - 1 */
    ossl_gf_mul(t, d, yy);
    gf_sub(v, t, ONE);                  /* v = d y^2 - 1 */

    /* x = u^3 v (u^5 v^3)^((p-3)/4); (p-3)/4 = 2^446 - 2^222 - 1: bits 0..445
     * set except bit 222. */
    memset(e, 0xff, sizeof(e));
    e[55] = 0x3f;
    e[222 >> 3] &= (uint8_t)~(1u << (222 & 7));
    ossl_gf_sqr(t, u);
    ossl_gf_mul(w, t, u);               /* u^3 */
    ossl_gf_mul(u3v, w, v);             /* u^3 v */
    ossl_gf_mul(w, u3v, t);             /* u^5 v */
    ossl_gf_sqr(t, v);
    ossl_gf_mul(u5v3, w, t);            /* u^5 v^3 */
    fe_pow(t, u5v3, e, 446);
    ossl_gf_mul(x, u3v, t);

    ossl_gf_sqr(t, x);
    ossl_gf_mul(w, v, t);
    if (!gf_eq(w, u))                   /* v x^2 != u: no square root, no point */
        return 0;

    if (gf_eq(x, ZERO)) {
        if (sign)
            return 0;                   /* x = 0 with the sign bit set */
    } else if (((unsigned)gf_lobit(x) & 1u) != sign) {
        gf_sub(x, ZERO, x);
    }

    gf_copy(P->x, x);
    gf_copy(P->y, y);
    gf_copy(P->z, ONE);
    return 1;
}

/* RFC 8032 §5.2's base point B, encoded. */
static const uint8_t B_ENC[57] = {
    0x14, 0xfa, 0x30, 0xf2, 0x5b, 0x79, 0x08, 0x98, 0xad, 0xc8, 0xd7, 0x4e,
    0x2c, 0x13, 0xbd, 0xfd, 0xc4, 0x39, 0x7c, 0xe6, 0x1c, 0xff, 0xd3, 0x3a,
    0xd7, 0xc2, 0xa0, 0x05, 0x1e, 0x9c, 0x78, 0x87, 0x40, 0x98, 0xa3, 0x6c,
    0x73, 0x73, 0xea, 0x4b, 0x62, 0xc7, 0xc9, 0x56, 0x37, 0x20, 0x76, 0x88,
    0x24, 0xbc, 0xb6, 0x6e, 0x71, 0x46, 0x3f, 0x69, 0x00
};

int ed448_verify(const uint8_t pub[57], const uint8_t *msg, size_t msg_len,
                 const uint8_t sig[114])
{
    static const uint8_t DOM4[10] = { 'S', 'i', 'g', 'E', 'd', '4', '4', '8', 0, 0 };
    const uint8_t *R_enc = sig, *S_enc = sig + 57;
    curve448_scalar_t s, k;
    uint8_t h[114], kb[C448_SCALAR_BYTES];
    shake256_ctx c;
    ept A, R, Bp, lhs, rhs;

    /* S >= L. L < 2^446, so the top octet of the 57 must be zero. */
    if (S_enc[56] != 0 || ossl_curve448_scalar_decode(s, S_enc) != C448_SUCCESS)
        return -1;

    /* Encodings of A and R: canonical and decoding to a point. */
    if (!pt_decode_strict(&A, pub) || !pt_decode_strict(&R, R_enc))
        return -1;

    /* Small-order A or R. Mixed-order is NOT tested and NOT refused. */
    if (pt_is_small_order(&A) || pt_is_small_order(&R))
        return -1;

    /* k = SHAKE256(dom4(0, "") || R || A || M, 114) mod L. */
    shake256_init(&c);
    shake256_update(&c, DOM4, sizeof(DOM4));
    shake256_update(&c, R_enc, 57);
    shake256_update(&c, pub, 57);
    shake256_update(&c, msg, msg_len);
    shake256_final_xof(&c, h, sizeof(h));
    ossl_curve448_scalar_decode_long(k, h, sizeof(h));
    ossl_curve448_scalar_encode(kb, k);

    /* The cofactorless equation [S]B = R + [k]A, on the untwisted points. */
    if (!pt_decode_strict(&Bp, B_ENC))
        return -1;                      /* unreachable: B_ENC is canonical */
    pt_mul(&lhs, S_enc, C448_SCALAR_BYTES, &Bp);
    pt_mul(&rhs, kb, sizeof(kb), &A);
    pt_add(&rhs, &R, &rhs);
    return pt_eq(&lhs, &rhs) ? 0 : -1;
}
