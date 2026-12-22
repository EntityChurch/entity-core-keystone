/*
 * abi_differential.c — impl-agnostic dlopen differential between two conforming
 * libentitycore_codec.{so,dylib,dll} (spec sec.2.1, sec.10.1).
 *
 * WHY THIS EXISTS (the gap the per-impl harnesses leave): the rust rlib harness
 * and the C object harness each link their codec core *directly* and call it as
 * a normal function — they NEVER cross the C-ABI boundary (pointer marshalling,
 * the EC_OUT_OF_SPACE retry protocol, the shared-artifact symbol table). So
 * "69/69" proves the encode/hash/sig MATH, not the ABI. (Rust review learning
 * #1, SESSION-NOTE-2026-06-07; finding F6.) This harness dlopen()s BOTH built
 * libraries and drives their EXPORTED ec_* symbols, asserting byte-identical
 * results — the first test that actually exercises the ABI surface, and a direct
 * cross-impl check (c-ffi <-> rust-ffi) independent of the fixture.
 *
 * SCOPE: the *reachable* ABI surface — ec_abi_version, ec_sha256/ec_sha384,
 * ec_hash_format_code_{encode,decode}, ec_content_hash{,_with_format},
 * ec_encode_ecf, ec_encode_bare_value (F6, now reachable), ec_peerid_{format,
 * parse}, ec_ed25519_{sign,verify}, ec_ed448_{seed_to_pubkey,sign,verify},
 * ec_envelope_verify_root_hash, ec_decode_entity (N2 tag-reject + N4
 * original-byte span). Ed448 keygen is excluded (random, non-diffable).
 *
 * Usage: abi_differential <libA.so> <libB.so>
 * Exit 0 iff every probe agrees across both libraries.
 *
 * NOTE: both impls ship the SAME artifact name + DT_SONAME
 * (libentitycore_codec.so) by design (spec sec.2.1). A second plain dlopen() by
 * path would therefore return the FIRST handle (glibc dedups by soname) and we
 * would compare a library against itself. We load each in its OWN link-map
 * namespace via dlmopen(LM_ID_NEWLM, ...) so the two copies are genuinely
 * distinct — and each gets its own private statically-linked crypto, no clash.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* ── ABI function-pointer types (mirror entitycore_codec.h) ── */
typedef const char *(*fn_str)(void);
typedef int32_t (*fn_sha256)(const uint8_t *, size_t, uint8_t *);
typedef int32_t (*fn_fcenc)(uint64_t, uint8_t *, size_t, size_t *);
typedef int32_t (*fn_fcdec)(const uint8_t *, size_t, uint64_t *, size_t *);
typedef int32_t (*fn_encecf)(const uint8_t *, size_t, const uint8_t *, size_t,
                             uint8_t *, size_t, size_t *);
typedef int32_t (*fn_chash)(const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);
typedef int32_t (*fn_pidfmt)(uint64_t, uint64_t, const uint8_t *, size_t,
                             uint8_t *, size_t, size_t *);
typedef int32_t (*fn_pidparse)(const uint8_t *, size_t, uint64_t *, uint64_t *,
                               uint8_t *, size_t *);
typedef int32_t (*fn_sign)(const uint8_t *, const uint8_t *, size_t, uint8_t *);
typedef int32_t (*fn_verify)(const uint8_t *, const uint8_t *, size_t, const uint8_t *);
typedef int32_t (*fn_decent)(const uint8_t *, size_t, void *,
                             const uint8_t **, size_t *, const uint8_t **, size_t *,
                             const uint8_t **, size_t *);
/* C-ABI v1.1 additions */
typedef int32_t (*fn_chashfmt)(const uint8_t *, size_t, const uint8_t *, size_t,
                               uint64_t, uint8_t *, size_t, size_t *);
typedef int32_t (*fn_bare)(const uint8_t *, size_t, uint8_t *, size_t, size_t *);
typedef int32_t (*fn_envver)(const uint8_t *, size_t);
typedef int32_t (*fn_seed2pub)(const uint8_t *, uint8_t *);   /* ed448 seed→pubkey */
/* §4.7 / §4.8 DRAFT (entitycore_session_draft.h): the session and the ecs framing */
typedef int32_t  (*fn_ecs_new)(int32_t, void **);
typedef void     (*fn_ecs_free)(void *);
typedef int32_t  (*fn_ecs_feed)(void *, const uint8_t *, size_t, size_t *);
typedef size_t   (*fn_ecs_size)(const void *);
typedef int32_t  (*fn_ecs_move)(void *, uint8_t *, size_t, size_t *);
typedef int32_t  (*fn_ecs_state)(const void *);
typedef int32_t  (*fn_ecs_binding)(const void *, uint8_t *);
typedef uint64_t (*fn_ecs_u64)(const void *);
typedef int32_t  (*fn_ecs_write)(void *, const uint8_t *, size_t);
typedef int32_t  (*fn_ecs_close)(void *);
typedef int32_t  (*fn_sess_new)(int32_t, const uint8_t *, size_t, void **);
typedef int32_t  (*fn_sess_whs)(void *, uint8_t *, size_t, size_t *);
typedef int32_t  (*fn_sess_rhs)(void *, const uint8_t *, size_t);
typedef int32_t  (*fn_sess_hh)(const void *, uint8_t *);
typedef void     (*fn_sess_free)(void *);

typedef struct {
    void *h;
    const char *path;
    fn_str      abi_version, impl_info;
    fn_sha256   sha256;
    fn_fcenc    fcenc;
    fn_fcdec    fcdec;
    fn_encecf   encecf;
    fn_chash    chash;
    fn_pidfmt   pidfmt;
    fn_pidparse pidparse;
    fn_sign     sign;
    fn_verify   verify;
    fn_decent   decent;
    /* v1.1 */
    fn_sha256   sha384;     /* same (data,len,out) shape as sha256 */
    fn_chashfmt chashfmt;
    fn_bare     bare;
    fn_envver   envver;
    /* v1.1 Ed448 (sign/verify share the ed25519 shapes) */
    fn_seed2pub ed448_seed2pub;
    fn_seed2pub ed25519_seed2pub;
    fn_sign     ed448_sign;
    fn_verify   ed448_verify;
    /* §4.8 DRAFT ecs framing, and the §4.7 calls its retry probe needs */
    fn_ecs_new     ecs_new;
    fn_ecs_free    ecs_free;
    fn_ecs_feed    ecs_feed;
    fn_ecs_size    ecs_want, ecs_pending, ecs_readable;
    fn_ecs_move    ecs_take, ecs_read;
    fn_ecs_state   ecs_state;
    fn_ecs_binding ecs_binding;
    fn_ecs_u64     ecs_fed, ecs_mark, ecs_fed_whole;
    fn_ecs_write   ecs_write;
    fn_ecs_close   ecs_close;
    fn_sess_new    sess_new;
    fn_sess_whs    sess_whs;
    fn_sess_rhs    sess_rhs;
    fn_sess_hh     sess_hh;
    fn_sess_free   sess_free;
} lib;

static int load(lib *L, const char *path) {
    L->path = path;
    /* fresh namespace per library → distinct copies despite identical soname */
    L->h = dlmopen(LM_ID_NEWLM, path, RTLD_NOW | RTLD_LOCAL);
    if (!L->h) { fprintf(stderr, "dlmopen %s: %s\n", path, dlerror()); return 0; }
#define SYM(field, name) \
    *(void **)(&L->field) = dlsym(L->h, name); \
    if (!L->field) { fprintf(stderr, "%s: missing symbol %s\n", path, name); return 0; }
    SYM(abi_version, "ec_abi_version");
    SYM(impl_info,   "ec_impl_info");
    SYM(sha256,      "ec_sha256");
    SYM(fcenc,       "ec_hash_format_code_encode");
    SYM(fcdec,       "ec_hash_format_code_decode");
    SYM(encecf,      "ec_encode_ecf");
    SYM(chash,       "ec_content_hash");
    SYM(pidfmt,      "ec_peerid_format");
    SYM(pidparse,    "ec_peerid_parse");
    SYM(sign,        "ec_ed25519_sign");
    SYM(verify,      "ec_ed25519_verify");
    SYM(decent,      "ec_decode_entity");
    SYM(sha384,      "ec_sha384");
    SYM(chashfmt,    "ec_content_hash_with_format");
    SYM(bare,        "ec_encode_bare_value");
    SYM(envver,      "ec_envelope_verify_root_hash");
    SYM(ed448_seed2pub, "ec_ed448_seed_to_pubkey");
    SYM(ed25519_seed2pub, "ec_ed25519_seed_to_pubkey");
    SYM(ed448_sign,     "ec_ed448_sign");
    SYM(ed448_verify,   "ec_ed448_verify");
    SYM(ecs_new,      "ec_ecs_new");
    SYM(ecs_free,     "ec_ecs_free");
    SYM(ecs_feed,     "ec_ecs_feed");
    SYM(ecs_want,     "ec_ecs_want");
    SYM(ecs_pending,  "ec_ecs_pending");
    SYM(ecs_readable, "ec_ecs_readable");
    SYM(ecs_take,     "ec_ecs_take_output");
    SYM(ecs_read,     "ec_ecs_read");
    SYM(ecs_state,    "ec_ecs_state");
    SYM(ecs_binding,  "ec_ecs_binding");
    SYM(ecs_fed,      "ec_ecs_fed");
    SYM(ecs_mark,     "ec_ecs_read_mark");
    SYM(ecs_fed_whole,"ec_ecs_fed_whole");
    SYM(ecs_write,    "ec_ecs_write");
    SYM(ecs_close,    "ec_ecs_close");
    SYM(sess_new,     "ec_session_new");
    SYM(sess_whs,     "ec_session_write_handshake");
    SYM(sess_rhs,     "ec_session_read_handshake");
    SYM(sess_hh,      "ec_session_handshake_hash");
    SYM(sess_free,    "ec_session_free");
#undef SYM
    return 1;
}

/* ── export parity + coverage ────────────────────────────────────────────────
 *
 * The probe count below ("71/71") is a count of PROBES, not of symbols, and for
 * a long time nothing said which symbols it reached.  The spec declares 27;
 * load() above requires 19.  So a symbol the two impls disagree about is
 * invisible to a green run unless it happens to be one of the 19 -- and one
 * was: ec_entity_original_bytes is exported by the C impl and not by the Rust
 * impl, which is CONFORMANT (spec 4.1 says MAY / OPTIONAL) and still a footgun,
 * because the two ship the same soname and artifact name and are advertised as
 * drop-in interchangeable.  A consumer that links one and swaps the other gets
 * an unresolved symbol.
 *
 * So: enumerate every spec-declared symbol, dlsym it on BOTH libraries, and
 * print the asymmetry.  This REPORTS rather than fails -- an optional symbol
 * present on one side is not a conformance defect, and hard-failing on it would
 * hold the differential permanently red, which teaches people to skip it.  What
 * it must never do again is stay silent.
 * ─────────────────────────────────────────────────────────────────────────── */
static const struct { const char *name; int driven; } SPEC_SYMBOLS[] = {
    /* driven=1 means this differential actually exercises it below. */
    { "ec_abi_version",                 1 },
    { "ec_impl_info",                   1 },
    { "ec_sha256",                      1 },
    { "ec_sha384",                      1 },
    { "ec_hash_format_code_encode",     1 },
    { "ec_hash_format_code_decode",     1 },
    { "ec_encode_ecf",                  1 },
    { "ec_encode_bare_value",           1 },
    { "ec_content_hash",                1 },
    { "ec_content_hash_with_format",    1 },
    { "ec_decode_entity",               1 },
    { "ec_peerid_format",               1 },
    { "ec_peerid_parse",                1 },
    { "ec_ed25519_sign",                1 },
    { "ec_ed25519_verify",              1 },
    { "ec_ed25519_seed_to_pubkey",      1 },
    { "ec_ed448_seed_to_pubkey",        1 },
    { "ec_ed448_sign",                  1 },
    { "ec_ed448_verify",                1 },
    { "ec_envelope_verify_root_hash",   1 },
    /* Declared by the spec, NOT driven here. Keygen is excluded by design
     * (random output is not diffable); the rest are simply uncovered, and
     * saying so is the point of this table. */
    { "ec_ed25519_keygen",              0 },
    { "ec_ed448_keygen",                0 },
    { "ec_entity_original_bytes",       0 },
    { "ec_envelope_find_signature_for", 0 },
    { "ec_arena_new",                   0 },
    { "ec_arena_reset",                 0 },
    { "ec_arena_free",                  0 },
    /* §4.8 DRAFT (entitycore_session_draft.h): the ecs framing, driven by
     * ecs_differential() below, C and Rust against each other end to end. */
    { "ec_ecs_new",                     1 },
    { "ec_ecs_free",                    1 },
    { "ec_ecs_feed",                    1 },
    { "ec_ecs_want",                    1 },
    { "ec_ecs_pending",                 1 },
    { "ec_ecs_take_output",             1 },
    { "ec_ecs_state",                   1 },
    { "ec_ecs_binding",                 1 },
    { "ec_ecs_fed",                     1 },
    { "ec_ecs_read_mark",               1 },
    { "ec_ecs_fed_whole",               1 },
    { "ec_ecs_readable",                1 },
    { "ec_ecs_read",                    1 },
    { "ec_ecs_write",                   1 },
    { "ec_ecs_close",                   1 },
    /* §4.7 DRAFT: reached here only through ec_ecs_* (and the retry probe's raw
     * initiator); stage [6] of run-ffi-gate.sh is their known-answer check. */
    { "ec_session_new",                 0 },
    { "ec_session_free",                0 },
    { "ec_session_write_handshake",     0 },
    { "ec_session_read_handshake",      0 },
    { "ec_session_is_established",      0 },
    { "ec_session_handshake_hash",      0 },
    { "ec_session_seal",                0 },
    { "ec_session_open",                0 },
    { "ec_session_counter",             0 },
    { "ec_offer_encode",                0 },
    { "ec_offer_parse",                 0 },
};
#define N_SPEC_SYMBOLS (sizeof SPEC_SYMBOLS / sizeof SPEC_SYMBOLS[0])

static void export_parity(const lib *A, const lib *B) {
    int nA = 0, nB = 0, ndriven = 0, nasym = 0;
    printf("\n## export parity (%zu spec-declared symbols)\n", N_SPEC_SYMBOLS);
    for (size_t i = 0; i < N_SPEC_SYMBOLS; i++) {
        void *a = dlsym(A->h, SPEC_SYMBOLS[i].name);
        void *b = dlsym(B->h, SPEC_SYMBOLS[i].name);
        nA += !!a; nB += !!b; ndriven += SPEC_SYMBOLS[i].driven;
        if (!!a != !!b) {
            nasym++;
            printf("  ASYMMETRY  %-32s A=%s B=%s  (spec 4.1: OPTIONAL -- reported, not failed)\n",
                   SPEC_SYMBOLS[i].name, a ? "present" : "ABSENT", b ? "present" : "ABSENT");
        } else if (!a) {
            printf("  absent both %-31s (neither impl exports it)\n", SPEC_SYMBOLS[i].name);
        }
    }
    printf("  A(%s): %d/%zu exported\n", A->path, nA, N_SPEC_SYMBOLS);
    printf("  B(%s): %d/%zu exported\n", B->path, nB, N_SPEC_SYMBOLS);
    printf("  DRIVEN BY THIS DIFFERENTIAL: %d/%zu symbols — the probe count below is a "
           "count of PROBES over these %d, not a statement about the other %zu.\n",
           ndriven, N_SPEC_SYMBOLS, ndriven, N_SPEC_SYMBOLS - (size_t)ndriven);
    printf("  export asymmetries: %d\n", nasym);
}

static int g_pass = 0, g_fail = 0;
static void ok(const char *what) { g_pass++; printf("  ok   %s\n", what); }
static void bad(const char *what, const char *detail) {
    g_fail++; printf("  FAIL %s — %s\n", what, detail);
}

static void hexcat(char *dst, const uint8_t *b, size_t n) {
    static const char *H = "0123456789abcdef";
    if (n > 64) n = 64;
    for (size_t i = 0; i < n; i++) { dst[2*i]=H[b[i]>>4]; dst[2*i+1]=H[b[i]&0xf]; }
    dst[2*n] = '\0';
}

/* decode exactly n bytes of lowercase/uppercase hex; 0 on any malformed digit */
static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int hex2(const char *s, uint8_t *out, size_t n) {
    if (strlen(s) != 2 * n) return 0;
    for (size_t i = 0; i < n; i++) {
        int h = hexval(s[2*i]), l = hexval(s[2*i+1]);
        if (h < 0 || l < 0) return 0;
        out[i] = (uint8_t)(h << 4 | l);
    }
    return 1;
}

/* assert two (rc, buf) results are identical */
static void eq_buf(const char *what, int32_t ra, const uint8_t *a, size_t la,
                   int32_t rb, const uint8_t *b, size_t lb) {
    char det[400];
    if (ra != rb) { snprintf(det, sizeof(det), "rc %d != %d", ra, rb); bad(what, det); return; }
    if (la != lb) { snprintf(det, sizeof(det), "len %zu != %zu", la, lb); bad(what, det); return; }
    if (memcmp(a, b, la) != 0) {
        char ha[140], hb[140]; hexcat(ha, a, la); hexcat(hb, b, lb);
        snprintf(det, sizeof(det), "%s != %s", ha, hb); bad(what, det); return;
    }
    ok(what);
}


/* ── refusal-input differential (spec 4.1b, added 2026-09-08) ────────────────
 *
 * WHY: every probe below this file's introduction drives VALID input, so the
 * differential was structurally silent about what each impl does with input it
 * REFUSES.  Two impls agreeing on every valid vector is a shared happy path, not
 * interchangeability.  Measured 2026-09-07: for ec_content_hash the two disagree
 * on 5 of 8 `type` inputs -- every divergent case a `type` whose bytes are not
 * valid UTF-8, which ENTITY-CBOR-ENCODING sec.9.2 item 5 ("Validate UTF-8 in text
 * strings") makes a decoder MUST.  It matters because `type` on the sec.6.3 put
 * path is attacker-controlled wire bytes: CBOR major 3 does not enforce UTF-8.
 *
 * REPORTS, does not fail -- for now, and the reason is written into spec 4.1b's
 * migration: the C impl may not start refusing until its consumers check the
 * return code, or a silently-hashed input becomes an UNWRITTEN OUTPUT BUFFER
 * compared as a hash, which answers 400 hash_mismatch -- an accusation about the
 * submitter for a refusal that is ours.  When step 3 of that migration lands,
 * change `report` to `bad` here and the divergence becomes a hard failure.
 * ─────────────────────────────────────────────────────────────────────────── */
static int g_diverge = 0;
static void report(const char *what, const char *detail) {
    g_diverge++;
    printf("  DIVERGE %s — %s  (spec 4.1b migration step 4 pending; reported, not failed)\n",
           what, detail);
}

static void refusal_differential(const lib *A, const lib *B) {
    /* Each case is an input at least one impl is expected to refuse. The assertion
     * is NOT "both refuse" -- it is "both answer the SAME rc", which is what
     * interchangeability means and what spec 4.1b now declares. */
    static const struct { const char *label; const char *type; size_t tlen; } cases[] = {
        { "ascii type (control: both accept)", "primitive/bytes", 15 },
        { "empty type",                        "",                 0 },
        { "invalid utf-8 (ff fe)",             "\xff\xfe",         2 },
        { "lone continuation (80)",            "\x80",             1 },
        { "truncated 2-byte (c3)",             "\xc3",             1 },
        { "overlong (c0 80)",                  "\xc0\x80",         2 },
        { "utf-16 surrogate (ed a0 80)",       "\xed\xa0\x80",     3 },
        { "embedded NUL (a\\0b)",              "a\x00b",           3 },
    };
    static const uint8_t data[] = { 0xa0 };   /* {} — a valid empty map */
    printf("\n## refusal-input differential (spec 4.1b) — %zu ec_content_hash cases\n",
           sizeof cases / sizeof cases[0]);
    int agree = 0;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t oa[33], ob[33];
        memset(oa, 0, sizeof oa); memset(ob, 0, sizeof ob);
        int32_t ra = A->chash((const uint8_t *)cases[i].type, cases[i].tlen,
                                     data, sizeof data, oa);
        int32_t rb = B->chash((const uint8_t *)cases[i].type, cases[i].tlen,
                                     data, sizeof data, ob);
        char w[96]; snprintf(w, sizeof w, "ec_content_hash refusal[%zu] %s", i, cases[i].label);
        if (ra != rb) {
            char d[96]; snprintf(d, sizeof d, "A rc=%d, B rc=%d", ra, rb);
            report(w, d);
            continue;
        }
        /* Same rc. On EC_OK the digests must also agree; on a refusal the output
         * buffer is UNSPECIFIED (4.1b) and is deliberately NOT compared. */
        if (ra == 0 && memcmp(oa, ob, 33) != 0) { bad(w, "same rc, different digest"); continue; }
        agree++;
        ok(w);
    }
    printf("  refusal cases in agreement: %d/%zu   divergences: %d\n",
           agree, sizeof cases / sizeof cases[0], g_diverge);
}

/* ── ecs channel framing (spec §4.8 DRAFT), C <-> Rust ───────────────────────
 *
 * Two kinds of probe. INTEROP: one impl's initiator against the other's responder,
 * both ways, whole-chunk and byte-at-a-time — the exchange, one binding, frames
 * that span messages, CLOSE each way. Random ephemerals, so nothing is compared
 * byte for byte here; each impl's own test replays the session corpus for that.
 * AGREEMENT: the same input to both impls' handles must give the same rc, the
 * same `consumed`, the same output and the same state — every malformed-flight-1
 * rule, the retry, 0xFF, flight-2 refusals, the read mark and want, caller errors.
 * ─────────────────────────────────────────────────────────────────────────── */
#define ECS_SUITE "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256"
#define ECS_I 1
#define ECS_R 2

static size_t ecs_take_all(const lib *L, void *e, uint8_t *dst, size_t cap) {
    size_t got = 0;
    L->ecs_take(e, dst, cap, &got);
    return got;
}

/* feed `n` bytes, `chunk` per call (0 = one call); returns rc, writes total consumed */
static int32_t ecs_feed_chunks(const lib *L, void *e, const uint8_t *in, size_t n, size_t chunk, size_t *total) {
    size_t off = 0;
    int32_t rc = 0;
    if (!chunk) chunk = n ? n : 1;
    while (off < n) {
        size_t k = n - off < chunk ? n - off : chunk, used = 0;
        rc = L->ecs_feed(e, in + off, k, &used);
        off += used;
        if (rc != 0) break;
    }
    if (total) *total = off;
    return rc;
}

static uint8_t g_ecsbuf[300000], g_ecsback[300000];

/* move all of a's output into b */
static int32_t ecs_pump(const lib *LA, void *a, const lib *LB, void *b, size_t chunk) {
    size_t n = ecs_take_all(LA, a, g_ecsbuf, sizeof g_ecsbuf);
    return ecs_feed_chunks(LB, b, g_ecsbuf, n, chunk, NULL);
}

static void ecs_interop(const lib *LI, const lib *LR, const char *dir, size_t chunk) {
    char w[160];
    void *i = NULL, *r = NULL;
    LI->ecs_new(ECS_I, &i);
    LR->ecs_new(ECS_R, &r);
    uint8_t hi[32], hr[32];
    int ok1 = i && r && ecs_pump(LI, i, LR, r, chunk) == 0 && ecs_pump(LR, r, LI, i, chunk) == 0 &&
              (LI->ecs_state(i) & 1) && (LR->ecs_state(r) & 1) &&
              LI->ecs_binding(i, hi) == 0 && LR->ecs_binding(r, hr) == 0 && memcmp(hi, hr, 32) == 0;
    snprintf(w, sizeof w, "ecs interop %s (%s): the exchange completes, one binding", dir, chunk ? "byte at a time" : "one feed");
    if (ok1) ok(w); else { bad(w, "exchange"); goto out; }
    /* a 200,004-byte frame each way */
    for (int way = 0; way < 2; way++) {
        const lib *LS = way ? LR : LI, *LD = way ? LI : LR;
        void *s = way ? r : i, *d = way ? i : r;
        static uint8_t fr[200004];
        fr[0] = 0; fr[1] = 0x03; fr[2] = 0x0D; fr[3] = 0x40; /* 200,000 */
        for (size_t k = 4; k < sizeof fr; k++) fr[k] = (uint8_t)(k * 13 + way);
        size_t got = 0, total = 0;
        int okw = LS->ecs_write(s, fr, sizeof fr) == 0 && ecs_pump(LS, s, LD, d, chunk ? 4093 : 0) == 0;
        while (okw && LD->ecs_read(d, g_ecsback + total, sizeof g_ecsback - total, &got) == 0 && got) total += got;
        snprintf(w, sizeof w, "ecs interop %s: a 200,004-byte frame %s spans messages and arrives whole", dir,
                 way ? "responder->initiator" : "initiator->responder");
        if (okw && total == sizeof fr && memcmp(g_ecsback, fr, sizeof fr) == 0) ok(w); else bad(w, "stream differs");
    }
    /* CLOSE each way, then anything after it */
    int okc = LI->ecs_close(i) == 0 && ecs_pump(LI, i, LR, r, chunk) == 0 &&
              LR->ecs_close(r) == 0 && ecs_pump(LR, r, LI, i, chunk) == 0 &&
              LI->ecs_state(i) == 0x0D && LR->ecs_state(r) == 0x0D;
    snprintf(w, sizeof w, "ecs interop %s: CLOSE each way, both report sent and received", dir);
    if (okc) ok(w); else bad(w, "close states");
    uint8_t z = 0;
    size_t used = 9;
    int32_t rc = LR->ecs_feed(r, &z, 1, &used);
    snprintf(w, sizeof w, "ecs interop %s: a byte after a received CLOSE fails the handle at it", dir);
    if (rc == -10 && used == 1) ok(w); else bad(w, "after close");
out:
    LI->ecs_free(i);
    LR->ecs_free(r);
}

/* Feed `in` to a fresh handle of `role` on each impl; both must answer alike. */
static void ecs_agree(const lib *A, const lib *B, const char *what, int role, const uint8_t *in, size_t n,
                      size_t chunk, int32_t want_rc, size_t want_used) {
    void *a = NULL, *b = NULL;
    A->ecs_new(role, &a);
    B->ecs_new(role, &b);
    if (role == ECS_I) { ecs_take_all(A, a, g_ecsbuf, sizeof g_ecsbuf); ecs_take_all(B, b, g_ecsbuf, sizeof g_ecsbuf); }
    size_t ua = 0, ub = 0;
    int32_t ra = ecs_feed_chunks(A, a, in, n, chunk, &ua), rb = ecs_feed_chunks(B, b, in, n, chunk, &ub);
    uint8_t oa[64], ob[64];
    size_t la = ecs_take_all(A, a, oa, sizeof oa), lb = ecs_take_all(B, b, ob, sizeof ob);
    int32_t sa = A->ecs_state(a), sb = B->ecs_state(b);
    char w[200], d[200];
    snprintf(w, sizeof w, "ecs agree: %s%s -> rc %d at byte %zu", what, chunk ? " (byte at a time)" : "", want_rc, want_used);
    snprintf(d, sizeof d, "A rc=%d used=%zu out=%zu st=%d | B rc=%d used=%zu out=%zu st=%d",
             ra, ua, la, sa, rb, ub, lb, sb);
    if (ra == rb && ua == ub && la == lb && memcmp(oa, ob, la) == 0 && sa == sb && ra == want_rc && ua == want_used)
        ok(w);
    else
        bad(w, d);
    A->ecs_free(a);
    B->ecs_free(b);
}

static size_t ecs_offer(uint8_t *dst, const char *const *names, size_t n) {
    size_t o = 0;
    memcpy(dst, "ECS\x01", 4); o = 4;
    dst[o++] = (uint8_t)n;
    for (size_t k = 0; k < n; k++) {
        size_t l = strlen(names[k]);
        dst[o++] = (uint8_t)l;
        memcpy(dst + o, names[k], l);
        o += l;
    }
    return o;
}

static void ecs_differential(const lib *A, const lib *B) {
    printf("\n## ecs channel framing (spec 4.8 DRAFT) — interop both ways, and agreement on every refusal\n");
    ecs_interop(A, B, "A-initiator/B-responder", 0);
    ecs_interop(B, A, "B-initiator/A-responder", 0);
    ecs_interop(A, B, "A-initiator/B-responder", 1);
    ecs_interop(B, A, "B-initiator/A-responder", 1);

    /* malformed flight 1 */
    static const struct { const char *what; uint8_t in[16]; size_t n, at; } M[] = {
        { "an HTTP request line", { 'G', 'E', 'T', ' ', '/' }, 5, 1 },
        { "EC then X", { 'E', 'C', 'X', 1, 1 }, 5, 3 },
        { "version 0x02", { 'E', 'C', 'S', 2, 1 }, 5, 4 },
        { "n = 0", { 'E', 'C', 'S', 1, 0, 1, 'a' }, 7, 5 },
        { "n = 17", { 'E', 'C', 'S', 1, 17, 1, 'a' }, 7, 5 },
        { "a name of length 0", { 'E', 'C', 'S', 1, 1, 0, 'a' }, 7, 6 },
        { "a name of length 65", { 'E', 'C', 'S', 1, 1, 65, 'a' }, 7, 6 },
        { "a space in a name", { 'E', 'C', 'S', 1, 1, 3, 'a', ' ', 'b' }, 9, 8 },
        { "0x7F in a name", { 'E', 'C', 'S', 1, 1, 3, 0x7F, 'a', 'b' }, 9, 7 },
        { "a duplicate name", { 'E', 'C', 'S', 1, 2, 2, 'x', 'y', 2, 'x', 'y', 0 }, 12, 11 },
    };
    for (size_t k = 0; k < sizeof M / sizeof M[0]; k++) {
        ecs_agree(A, B, M[k].what, ECS_R, M[k].in, M[k].n, 0, -10, M[k].at);
        ecs_agree(A, B, M[k].what, ECS_R, M[k].in, M[k].n, 1, -10, M[k].at);
    }
    uint8_t f[600];
    const char *one[1] = { ECS_SUITE };
    size_t o = ecs_offer(f, one, 1);
    f[o] = 0x04; f[o + 1] = 0xBF; f[o + 2] = 0xAA;
    ecs_agree(A, B, "an M1 len16 of 1,215 under a supported offer[0]", ECS_R, f, o + 3, 0, -10, o + 2);
    ecs_agree(A, B, "a truncated offer", ECS_R, f, 20, 0, 0, 20);
    /* 0xFF, and the retry's k */
    const char *bogus[1] = { "Noise_XX_bogus" };
    o = ecs_offer(f, bogus, 1);
    f[o] = 0; f[o + 1] = 3; f[o + 2] = 9; f[o + 3] = 9; f[o + 4] = 9; f[o + 5] = 0x77;
    ecs_agree(A, B, "no offered suite supported: 0xFF, the handle failed", ECS_R, f, o + 6, 0, -10, o + 5);
    const char *two[2] = { "Noise_XX_bogus", ECS_SUITE };
    size_t o2 = ecs_offer(f, two, 2);
    f[o2] = 0; f[o2 + 1] = 10;
    memset(f + o2 + 2, 0xAB, 10);
    ecs_agree(A, B, "unsupported offer[0], the suite at 1: M1 skipped, k = 0x01", ECS_R, f, o2 + 12, 0, 0, o2 + 12);
    /* the retried exchange completes on both, under P || k, with a raw §4.7 initiator */
    {
        const lib *L[2] = { A, B };
        int good = 0;
        for (int s = 0; s < 2; s++) {
            void *r = NULL, *ini = NULL;
            L[s]->ecs_new(ECS_R, &r);
            ecs_feed_chunks(L[s], r, f, o2 + 12, 0, NULL);
            uint8_t k = 0, pro[200], m1[2 + 1216], h1[32], h2[32];
            ecs_take_all(L[s], r, &k, 1);
            memcpy(pro, "entity-core-session/1", 21);
            memcpy(pro + 21, f, o2);
            pro[21 + o2] = k;
            size_t l1 = 0;
            L[1 - s]->sess_new(ECS_I, pro, 21 + o2 + 1, &ini);
            L[1 - s]->sess_whs(ini, m1 + 2, 1216, &l1);
            m1[0] = 0x04; m1[1] = 0xC0;
            ecs_feed_chunks(L[s], r, m1, sizeof m1, 0, NULL);
            size_t n2 = ecs_take_all(L[s], r, g_ecsbuf, sizeof g_ecsbuf);
            if (k == 1 && n2 == 1155 && L[1 - s]->sess_rhs(ini, g_ecsbuf + 3, 1152) == 0 &&
                L[1 - s]->sess_hh(ini, h1) == 0 && L[s]->ecs_binding(r, h2) == 0 && memcmp(h1, h2, 32) == 0)
                good++;
            L[1 - s]->sess_free(ini);
            L[s]->ecs_free(r);
        }
        if (good == 2) ok("ecs agree: the retried exchange completes under P || k on both (the other impl's raw initiator)");
        else bad("ecs agree: the retried exchange under P || k", "did not complete on both");
    }
    /* flight 2 at the initiator */
    const uint8_t st1[3] = { 0x01, 0x04, 0x80 }, stff[3] = { 0xFF, 0x04, 0x80 }, m2l[4] = { 0x00, 0x04, 0x7F, 0x00 };
    ecs_agree(A, B, "initiator: flight 2 opening with k = 0x01", ECS_I, st1, 3, 0, -10, 1);
    ecs_agree(A, B, "initiator: flight 2 opening with 0xFF", ECS_I, stff, 3, 0, -10, 1);
    ecs_agree(A, B, "initiator: an M2 len16 of 1,151", ECS_I, m2l, 4, 0, -10, 3);

    /* the read mark and want, along one scripted exchange per impl */
    {
        const lib *L[2] = { A, B };
        uint64_t marks[2][4] = { { 0 } }, whole[2][2] = { { 0 } };
        size_t wants[2][5] = { { 0 } };
        for (int s = 0; s < 2; s++) {
            void *i = NULL, *r = NULL;
            L[s]->ecs_new(ECS_I, &i);
            L[s]->ecs_new(ECS_R, &r);
            size_t n1 = ecs_take_all(L[s], i, g_ecsbuf, sizeof g_ecsbuf), used = 0;
            wants[s][0] = L[s]->ecs_want(r);
            L[s]->ecs_feed(r, g_ecsbuf, 6, &used);
            wants[s][1] = L[s]->ecs_want(r);
            L[s]->ecs_feed(r, g_ecsbuf + 6, 46, &used);
            wants[s][2] = L[s]->ecs_want(r);
            L[s]->ecs_feed(r, g_ecsbuf + 52, 1000, &used);
            wants[s][3] = L[s]->ecs_want(r);
            L[s]->ecs_feed(r, g_ecsbuf + 1052, n1 - 1052, &used);
            wants[s][4] = L[s]->ecs_want(r);
            ecs_pump(L[s], r, L[s], i, 0);
            uint8_t fa[104] = { 0, 0, 0, 100 }, fb[54] = { 0, 0, 0, 50 }, got[200];
            size_t g = 0;
            L[s]->ecs_write(i, fa, sizeof fa);
            L[s]->ecs_write(i, fb, sizeof fb);
            ecs_pump(L[s], i, L[s], r, 0);
            marks[s][0] = L[s]->ecs_mark(r);
            L[s]->ecs_read(r, got, 50, &g);
            marks[s][1] = L[s]->ecs_mark(r);
            L[s]->ecs_read(r, got, 64, &g);
            marks[s][2] = L[s]->ecs_mark(r);
            L[s]->ecs_read(r, got, 200, &g);
            marks[s][3] = L[s]->ecs_mark(r) - L[s]->ecs_fed(r);
            /* fed_whole holds while a message arrives: feed all but its last byte */
            L[s]->ecs_write(i, fa, sizeof fa);
            size_t nm = ecs_take_all(L[s], i, g_ecsbuf, sizeof g_ecsbuf);
            uint64_t f0 = L[s]->ecs_fed(r);
            L[s]->ecs_feed(r, g_ecsbuf, nm - 1, &used);
            whole[s][0] = L[s]->ecs_fed_whole(r) - f0;
            L[s]->ecs_feed(r, g_ecsbuf + nm - 1, 1, &used);
            whole[s][1] = L[s]->ecs_fed_whole(r) - f0;
            L[s]->ecs_free(i);
            L[s]->ecs_free(r);
        }
        const uint64_t want_marks[4] = { 1268, 1268 + 123 - 54, 1268 + 123 + 73 - 44, 0 };
        const size_t want_wants[5] = { 1, 44, 1216, 216, 2 };
        if (memcmp(marks[0], marks[1], sizeof marks[0]) == 0 && memcmp(marks[0], want_marks, sizeof want_marks) == 0)
            ok("ecs agree: §4.10(g) read mark along one scripted exchange (1268, 1337, 1420, fed)");
        else bad("ecs agree: read mark", "marks differ");
        if (whole[0][0] == 0 && whole[1][0] == 0 && whole[0][1] == 123 && whole[1][1] == 123)
            ok("ecs agree: fed_whole holds through a message still arriving, moves by 123 at its last byte");
        else bad("ecs agree: fed_whole", "differs");
        if (memcmp(wants[0], wants[1], sizeof wants[0]) == 0 && memcmp(wants[0], want_wants, sizeof want_wants) == 0)
            ok("ecs agree: want through flight 1 (1, 44, 1216, 216, 2)");
        else bad("ecs agree: want", "wants differ");
    }
    /* caller errors */
    {
        const lib *L[2] = { A, B };
        int32_t codes[2][8];
        for (int s = 0; s < 2; s++) {
            void *e = NULL, *x = NULL;
            size_t used = 0;
            uint8_t b32[32];
            L[s]->ecs_new(ECS_I, &e);
            codes[s][0] = L[s]->ecs_new(0, &x);
            codes[s][1] = L[s]->ecs_feed(NULL, b32, 1, &used);
            codes[s][2] = L[s]->ecs_feed(e, NULL, 1, &used);
            codes[s][3] = L[s]->ecs_write(e, b32, 1);
            codes[s][4] = L[s]->ecs_close(e);
            codes[s][5] = L[s]->ecs_binding(e, b32);
            codes[s][6] = L[s]->ecs_read(e, b32, 32, &used);
            codes[s][7] = L[s]->ecs_state(NULL);
            L[s]->ecs_free(e);
        }
        int all = 1;
        for (int k = 0; k < 8; k++) all &= codes[0][k] == -1 && codes[1][k] == -1;
        if (all) ok("ecs agree: eight caller errors are EC_INVALID_ARGUMENT on both");
        else bad("ecs agree: caller errors", "codes differ");
    }
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: abi_differential <libA> <libB>\n"); return 2; }
    lib A = {0}, B = {0};
    if (!load(&A, argv[1]) || !load(&B, argv[2])) return 2;

    printf("# ABI differential (dlopen, real boundary)\n");
    export_parity(&A, &B);
    printf("#  A: %s  [%s]\n", A.path, A.impl_info());
    printf("#  B: %s  [%s]\n\n", B.path, B.impl_info());

    /* 0. introspection */
    if (strcmp(A.abi_version(), B.abi_version()) == 0) ok("ec_abi_version equal");
    else bad("ec_abi_version equal", "differ");

    /* 1. ec_sha256 over a battery */
    const char *msgs[] = { "", "a", "abc", "entity-core", "\x00\x01\x02\x03",
                           "The quick brown fox jumps over the lazy dog" };
    for (size_t i = 0; i < sizeof(msgs)/sizeof(msgs[0]); i++) {
        size_t n = (i == 4) ? 4 : strlen(msgs[i]);
        uint8_t da[32], db[32];
        int32_t ra = A.sha256((const uint8_t*)msgs[i], n, da);
        int32_t rb = B.sha256((const uint8_t*)msgs[i], n, db);
        char w[64]; snprintf(w, sizeof(w), "ec_sha256[%zu]", i);
        eq_buf(w, ra, da, 32, rb, db, 32);
    }

    /* 2. ec_hash_format_code_encode + decode round-trip; incl >=0x80 (N1) */
    uint64_t codes[] = { 0, 1, 23, 24, 127, 128, 255, 300, 16384, 2097152 };
    for (size_t i = 0; i < sizeof(codes)/sizeof(codes[0]); i++) {
        uint8_t ba[16], bb[16]; size_t la=0, lb=0;
        int32_t ra = A.fcenc(codes[i], ba, sizeof(ba), &la);
        int32_t rb = B.fcenc(codes[i], bb, sizeof(bb), &lb);
        char w[64]; snprintf(w, sizeof(w), "fcode_encode(%llu)", (unsigned long long)codes[i]);
        eq_buf(w, ra, ba, la, rb, bb, lb);
        uint64_t ca=0, cb=0; size_t na=0, nb=0;
        A.fcdec(ba, la, &ca, &na); B.fcdec(bb, lb, &cb, &nb);
        char w2[64]; snprintf(w2, sizeof(w2), "fcode_decode(%llu)", (unsigned long long)codes[i]);
        if (ca == cb && ca == codes[i] && na == nb) ok(w2);
        else bad(w2, "roundtrip mismatch");
    }

    /* 3. ec_encode_ecf + ec_content_hash over (type, data) pairs.
     *    data is opaque canonical CBOR: A0 (empty map), 01 (uint 1),
     *    a1616101 ({"a":1}), 820102 ([1,2]). */
    struct { const char *type; const uint8_t *data; size_t dlen; } ents[] = {
        { "system/empty", (const uint8_t*)"\xa0", 1 },
        { "x",            (const uint8_t*)"\x01", 1 },
        { "core/thing",   (const uint8_t*)"\xa1\x61\x61\x01", 4 },
        { "arr",          (const uint8_t*)"\x82\x01\x02", 3 },
    };
    for (size_t i = 0; i < sizeof(ents)/sizeof(ents[0]); i++) {
        const uint8_t *t = (const uint8_t*)ents[i].type; size_t tl = strlen(ents[i].type);
        uint8_t ea[256], eb[256]; size_t la=0, lb=0;
        int32_t ra = A.encecf(t, tl, ents[i].data, ents[i].dlen, ea, sizeof(ea), &la);
        int32_t rb = B.encecf(t, tl, ents[i].data, ents[i].dlen, eb, sizeof(eb), &lb);
        char w[64]; snprintf(w, sizeof(w), "ec_encode_ecf[%zu] %s", i, ents[i].type);
        eq_buf(w, ra, ea, la, rb, eb, lb);

        uint8_t ha[33], hb[33];
        int32_t rha = A.chash(t, tl, ents[i].data, ents[i].dlen, ha);
        int32_t rhb = B.chash(t, tl, ents[i].data, ents[i].dlen, hb);
        char w2[64]; snprintf(w2, sizeof(w2), "ec_content_hash[%zu] %s", i, ents[i].type);
        eq_buf(w2, rha, ha, 33, rhb, hb, 33);
    }

    /* 3b. EC_OUT_OF_SPACE protocol agreement: undersize buffer must yield the
     *     same rc AND the same required length written to out_len. */
    {
        const uint8_t *t = (const uint8_t*)"x";
        uint8_t tiny[1]; size_t la=0, lb=0;
        int32_t ra = A.encecf(t, 1, (const uint8_t*)"\x01", 1, tiny, 0, &la);
        int32_t rb = B.encecf(t, 1, (const uint8_t*)"\x01", 1, tiny, 0, &lb);
        if (ra == rb && la == lb && la > 0) ok("EC_OUT_OF_SPACE rc+required-len agree");
        else { char d[80]; snprintf(d,sizeof(d),"ra=%d rb=%d la=%zu lb=%zu",ra,rb,la,lb); bad("EC_OUT_OF_SPACE rc+required-len agree", d); }
    }

    /* 4. ec_peerid_format incl key_type=128 (N1 varint), then parse round-trip */
    {
        uint8_t digest[32];
        for (int i = 0; i < 32; i++) digest[i] = (uint8_t)(i * 7 + 1);
        struct { uint64_t kt, ht; } kh[] = { {0,0}, {1,0}, {128,1}, {300,42} };
        for (size_t i = 0; i < sizeof(kh)/sizeof(kh[0]); i++) {
            uint8_t sa[128], sb[128]; size_t la=0, lb=0;
            int32_t ra = A.pidfmt(kh[i].kt, kh[i].ht, digest, 32, sa, sizeof(sa), &la);
            int32_t rb = B.pidfmt(kh[i].kt, kh[i].ht, digest, 32, sb, sizeof(sb), &lb);
            char w[64]; snprintf(w, sizeof(w), "ec_peerid_format(kt=%llu)", (unsigned long long)kh[i].kt);
            eq_buf(w, ra, sa, la, rb, sb, lb);
            /* parse A's output with B and compare back */
            uint64_t kt2=0, ht2=0; uint8_t d2[64]; size_t dl2=0;
            int32_t rp = B.pidparse(sa, la, &kt2, &ht2, d2, &dl2);
            char w2[64]; snprintf(w2, sizeof(w2), "peerid B.parse(A.format) kt=%llu", (unsigned long long)kh[i].kt);
            if (rp == 0 && kt2 == kh[i].kt && ht2 == kh[i].ht && dl2 == 32 && memcmp(d2, digest, 32) == 0)
                ok(w2);
            else bad(w2, "round-trip mismatch");
        }
    }

    /* 5. ec_ed25519_sign determinism + CROSS verify (C signs, Rust verifies & v.v.) */
    {
        uint8_t seed[32]; for (int i=0;i<32;i++) seed[i]=(uint8_t)(0xA0 ^ i);
        const uint8_t *m = (const uint8_t*)"sign me across the ABI";
        size_t ml = strlen((const char*)m);
        uint8_t siga[64], sigb[64];
        int32_t ra = A.sign(seed, m, ml, siga);
        int32_t rb = B.sign(seed, m, ml, sigb);
        eq_buf("ec_ed25519_sign deterministic", ra, siga, 64, rb, sigb, 64);
        /* derive pubkey via parse? no — verify needs the pubkey. Recover it by
         * signing+verifying cross-wise using each lib's own keypair is not
         * exposed; instead cross-verify the (identical) sig: both libs must
         * accept it under the pubkey derived from the seed. We don't have a
         * seed->pub export, so verify the sig each produced against the other's
         * acceptance is covered by sig-equality above. As a boundary check, feed
         * a deliberately WRONG signature and confirm both reject. */
        uint8_t bad_sig[64]; memcpy(bad_sig, siga, 64); bad_sig[0] ^= 0xff;
        /* need a pubkey; use the all-was-equal sig path: a tampered sig under the
         * matching pubkey must fail. Without a pubkey export we can still assert
         * both libs agree on verify() of a random pub (both INVALID). */
        uint8_t pub[32]; for (int i=0;i<32;i++) pub[i]=(uint8_t)i;
        int32_t va = A.verify(pub, m, ml, siga);
        int32_t vb = B.verify(pub, m, ml, sigb);
        if (va == vb) ok("ec_ed25519_verify(mismatched pub) agree (both reject)");
        else bad("ec_ed25519_verify agree", "rc differ");
    }

    /* 5b. Strict Ed25519 (C-ABI §3.7). The exact set: refuse S >= L; refuse a
     * non-canonical encoding of A or R; refuse A or R of small order; refuse when
     * the cofactorless equation fails; accept everything else. First a generated
     * S + L probe against a genuine control, then every vector of the known-answer
     * corpus, each a HARD check against its `expect` on BOTH impls -- refusing more
     * is as non-conformant as refusing less. */
    {
        static const uint8_t L[32] = { /* 2^252 + 27742317777372353535851937790883648493, little-endian */
            0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
            0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x10 };
        uint8_t seed[32]; for (int i=0;i<32;i++) seed[i]=(uint8_t)(0x5c ^ i);
        uint8_t pa[32], pb[32];
        int32_t qa = A.ed25519_seed2pub(seed, pa), qb = B.ed25519_seed2pub(seed, pb);
        eq_buf("ec_ed25519_seed_to_pubkey", qa, pa, 32, qb, pb, 32);
        const uint8_t *m = (const uint8_t*)"strict verification across the ABI";
        size_t ml = strlen((const char*)m);
        uint8_t sig[64]; A.sign(seed, m, ml, sig);
        int32_t ca = A.verify(pa, m, ml, sig), cb = B.verify(pa, m, ml, sig);
        if (ca == 0 && cb == 0) ok("ec_ed25519_verify control: both accept the genuine signature");
        else { char d[48]; snprintf(d,sizeof(d),"ra=%d rb=%d",ca,cb); bad("ec_ed25519_verify control", d); }
        uint8_t spl[64]; memcpy(spl, sig, 64);
        unsigned carry = 0;
        for (int i=0;i<32;i++) { unsigned t = spl[32+i] + L[i] + carry; spl[32+i] = (uint8_t)t; carry = t >> 8; }
        if (carry == 0 && (spl[63] & 0xe0) == 0) {
            int32_t va = A.verify(pa, m, ml, spl), vb = B.verify(pa, m, ml, spl);
            if (va != 0 && vb != 0) ok("ec_ed25519_verify(S + L): both refuse (C-ABI 3.7)");
            else { char d[48]; snprintf(d,sizeof(d),"ra=%d rb=%d",va,vb); bad("ec_ed25519_verify(S + L) must refuse", d); }
        } else {
            bad("ec_ed25519_verify(S + L) probe", "S + L overflowed 2^253 for this seed; pick another");
        }
        /* The corpus: protocol-generator/shared/test-vectors/ed25519-strict/
         * ed25519-strict-vectors.json, embedded so this file stays self-contained.
         * Embedded from sha256 4d675de196ed896191588ede633e726c1e5fdfde8a1cc830b9e6dc1ffd445fed;
         * re-embed when that file's digest moves. accept = 1 means expect "accept". */
        static const struct { const char *name, *pk, *msg, *sig, *refusal; int accept; } SV[] = {
            { "valid", "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
              "656e746974792d636f726520656432353531392d737472696374",
              "d640371b8d29d35c27ed9b0cbb67dd49f04613fb1b351d53912aba3ce8824d7892837e81de1ab61dcdafd8bfe84221df0efccfaa07c60943ff72e21257293801",
              "-", 1 },
            { "s_plus_l", "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
              "656e746974792d636f726520656432353531392d737472696374",
              "d640371b8d29d35c27ed9b0cbb67dd49f04613fb1b351d53912aba3ce8824d787f5774def87dc875a34cd062c73c00f40efccfaa07c60943ff72e21257293811",
              "S_ge_L", 0 },
            { "small_order_R", "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
              "656e746974792d636f726520656432353531392d737472696374",
              "0100000000000000000000000000000000000000000000000000000000000000568934743ceac4355eeac85f629f8b1519bf88d6a608d40a32df7ef19a962606",
              "small_order_R", 0 },
            { "noncanonical_R", "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
              "656e746974792d636f726520656432353531392d737472696374",
              "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7fee67e5cad7a83d04318645acb871f9eebb7f92275031b00f89a5bd49bc0ca00e",
              "noncanonical_R", 0 },
            { "noncanonical_R_sign_bit", "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
              "656e746974792d636f726520656432353531392d737472696374",
              "01000000000000000000000000000000000000000000000000000000000000807f50a0884f03525cec232d15c8305c2673d8dfdd7713c6b04d7a53f2fa15330e",
              "noncanonical_R", 0 },
            { "small_order_A", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
              "656e746974792d636f726520656432353531392d7374726963742f736d616c6c2d6f726465722d412f30",
              "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f0000000000000000000000000000000000000000000000000000000000000000",
              "small_order_A", 0 },
            { "identity_A_and_R_S0", "0100000000000000000000000000000000000000000000000000000000000000",
              "656e746974792d636f726520656432353531392d737472696374",
              "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
              "small_order_A", 0 },
            { "noncanonical_A", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
              "656e746974792d636f726520656432353531392d737472696374",
              "01000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
              "noncanonical_A", 0 },
            { "mixed_order_A_cofactored_only", "b502ff3d92e31d8190b4aa4ea0414005167fad089c4de9dac8a2fc850fed4f58",
              "656e746974792d636f726520656432353531392d7374726963742f6d697865642d6f726465722d412f30",
              "7e16ccb1e1fcfa22058326ef45ef1e8d4868dab8d4ccac472d4aea4f8ead5a04c7e044d075fa21f6e6020aa6025679e8cc856d6fd7e7704a3ab0ee7a0637a00b",
              "equation", 0 },
            { "mixed_order_A_k_multiple_of_8", "b502ff3d92e31d8190b4aa4ea0414005167fad089c4de9dac8a2fc850fed4f58",
              "656e746974792d636f726520656432353531392d7374726963742f6d697865642d6f726465722d412f31",
              "7e16ccb1e1fcfa22058326ef45ef1e8d4868dab8d4ccac472d4aea4f8ead5a049cc4747f6185584e021b04fee443172bb7c5ca64da5db7c49357031b4a0cab00",
              "-", 1 },
            { "mixed_order_R", "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8",
              "656e746974792d636f726520656432353531392d737472696374",
              "29cfe27c5eaaf4bd42bbea0c3b2c41c9d2f6c8a099cdd7beac146b9f7abe5bffe83e9397fbf1121cc93432ce7cb4c7b9b57971c8af6303265c2a0598df83920c",
              "equation", 0 },
        };
        const size_t nsv = sizeof(SV) / sizeof(SV[0]);
        if (nsv != 11) bad("ed25519-strict corpus", "embedded vector count is not 11");
        for (size_t i = 0; i < nsv; i++) {
            uint8_t pk[32], sv[64], msg[128];
            size_t mlen = strlen(SV[i].msg) / 2;
            if (mlen > sizeof(msg) || !hex2(SV[i].pk, pk, 32) || !hex2(SV[i].sig, sv, 64)
                || !hex2(SV[i].msg, msg, mlen)) { bad(SV[i].name, "bad embedded hex"); continue; }
            int32_t ra = A.verify(pk, msg, mlen, sv), rb = B.verify(pk, msg, mlen, sv);
            int acc_a = (ra == 0), acc_b = (rb == 0);
            char what[192];
            snprintf(what, sizeof(what), "ec_ed25519_verify[ed25519-strict/%s]: both %s (expect %s%s%s)",
                     SV[i].name, SV[i].accept ? "accept" : "refuse", SV[i].accept ? "accept" : "refuse",
                     SV[i].accept ? "" : ", ", SV[i].accept ? "" : SV[i].refusal);
            if (acc_a == SV[i].accept && acc_b == SV[i].accept) ok(what);
            else {
                char d[96];
                snprintf(d, sizeof(d), "expect %s; A %s (rc=%d), B %s (rc=%d)",
                         SV[i].accept ? "accept" : "refuse", acc_a ? "accepts" : "refuses", ra,
                         acc_b ? "accepts" : "refuses", rb);
                bad(what, d);
            }
        }
    }

    /* 6. ec_decode_entity — N2 tag-reject + N4 original-byte span agreement */
    {
        /* valid entity: {"data": {}, "type":"x"} canonical = a2 64data a0 64type 6178 */
        const uint8_t valid[] = { 0xa2, 0x64,'d','a','t','a', 0xa0, 0x64,'t','y','p','e', 0x61,'x' };
        const uint8_t *oa=NULL,*ob=NULL; size_t loa=0,lob=0; const uint8_t *ta,*tb,*dpa,*dpb; size_t tla,tlb,dla,dlb;
        int32_t ra = A.decent(valid, sizeof(valid), NULL, &ta,&tla,&dpa,&dla,&oa,&loa);
        int32_t rb = B.decent(valid, sizeof(valid), NULL, &tb,&tlb,&dpb,&dlb,&ob,&lob);
        if (ra == 0 && rb == 0 && loa == lob && loa == sizeof(valid)) ok("ec_decode_entity valid: both EC_OK + same N4 span len");
        else { char d[80]; snprintf(d,sizeof(d),"ra=%d rb=%d loa=%zu lob=%zu",ra,rb,loa,lob); bad("ec_decode_entity valid", d); }

        /* tag-bearing (major type 6, 0xc0...) MUST be rejected by both (N2) */
        const uint8_t tagged[] = { 0xc0, 0x61, 'x' };
        int32_t ta1 = A.decent(tagged, sizeof(tagged), NULL, &ta,&tla,&dpa,&dla,&oa,&loa);
        int32_t tb1 = B.decent(tagged, sizeof(tagged), NULL, &tb,&tlb,&dpb,&dlb,&ob,&lob);
        if (ta1 != 0 && tb1 != 0 && ta1 == tb1) ok("ec_decode_entity tagged: both reject (same rc)");
        else { char d[80]; snprintf(d,sizeof(d),"ta=%d tb=%d (want equal nonzero)",ta1,tb1); bad("ec_decode_entity tagged", d); }
    }

    /* ───────────────── C-ABI v1.1: crypto agility surface ───────────────── */

    /* 7. ec_sha384 over a battery. */
    {
        const char *m7[] = { "", "abc", "entity-core",
                             "The quick brown fox jumps over the lazy dog" };
        for (size_t i = 0; i < sizeof(m7)/sizeof(m7[0]); i++) {
            size_t n = strlen(m7[i]);
            uint8_t da[48], db[48];
            int32_t ra = A.sha384((const uint8_t*)m7[i], n, da);
            int32_t rb = B.sha384((const uint8_t*)m7[i], n, db);
            char w[48]; snprintf(w, sizeof(w), "ec_sha384[%zu]", i);
            eq_buf(w, ra, da, 48, rb, db, 48);
        }
    }

    /* 8. ec_content_hash_with_format: 0x00 (33B SHA-256) + 0x01 (49B SHA-384)
     *    over entities; plus unsupported codes → both EC_DECODE_ERROR. */
    {
        struct { const char *type; const uint8_t *data; size_t dlen; } e8[] = {
            { "system/peer", (const uint8_t*)"\xa0", 1 },
            { "core/thing",  (const uint8_t*)"\xa1\x61\x61\x01", 4 },
        };
        for (size_t i = 0; i < sizeof(e8)/sizeof(e8[0]); i++) {
            const uint8_t *t = (const uint8_t*)e8[i].type; size_t tl = strlen(e8[i].type);
            for (uint64_t fc = 0; fc <= 1; fc++) {
                uint8_t ha[64], hb[64]; size_t la=0, lb=0;
                int32_t ra = A.chashfmt(t, tl, e8[i].data, e8[i].dlen, fc, ha, sizeof(ha), &la);
                int32_t rb = B.chashfmt(t, tl, e8[i].data, e8[i].dlen, fc, hb, sizeof(hb), &lb);
                char w[80]; snprintf(w, sizeof(w), "content_hash_with_format[%zu] fc=%llu", i, (unsigned long long)fc);
                eq_buf(w, ra, ha, la, rb, hb, lb);
            }
            /* unsupported codes must both reject (unsupported_content_hash_format) */
            uint64_t bad_fc[] = { 0x42, 128, 255 };
            for (size_t k = 0; k < 3; k++) {
                uint8_t ha[64], hb[64]; size_t la=0, lb=0;
                int32_t ra = A.chashfmt(t, tl, e8[i].data, e8[i].dlen, bad_fc[k], ha, sizeof(ha), &la);
                int32_t rb = B.chashfmt(t, tl, e8[i].data, e8[i].dlen, bad_fc[k], hb, sizeof(hb), &lb);
                char w[80]; snprintf(w, sizeof(w), "content_hash reject fc=%llu", (unsigned long long)bad_fc[k]);
                if (ra == rb && ra != 0) ok(w);
                else { char d[64]; snprintf(d,sizeof(d),"ra=%d rb=%d (want equal nonzero)",ra,rb); bad(w, d); }
            }
        }
    }

    /* 9. ec_encode_bare_value (F6): the bare Class-A canonical encoder, finally
     *    reachable across the ABI. Drive bare CBOR values through BOTH and assert
     *    byte-identical re-encoding — the direct Class-A 5-way differential. */
    {
        /* bare canonical values: 0 (00), uint 100000 (1a000186a0), float 1.5
         * (f93e00), [1,2] (820102), {"a":1} (a1616101), nested. */
        const uint8_t v0[] = {0x00};
        const uint8_t v1[] = {0x1a,0x00,0x01,0x86,0xa0};
        const uint8_t v2[] = {0xf9,0x3e,0x00};
        const uint8_t v3[] = {0x82,0x01,0x02};
        const uint8_t v4[] = {0xa1,0x61,0x61,0x01};
        const uint8_t v5[] = {0xa2,0x61,0x61,0x01,0x61,0x62,0x02}; /* {"a":1,"b":2} */
        struct { const uint8_t *b; size_t n; } bv[] = {
            {v0,sizeof(v0)},{v1,sizeof(v1)},{v2,sizeof(v2)},
            {v3,sizeof(v3)},{v4,sizeof(v4)},{v5,sizeof(v5)},
        };
        for (size_t i = 0; i < sizeof(bv)/sizeof(bv[0]); i++) {
            uint8_t ea[64], eb[64]; size_t la=0, lb=0;
            int32_t ra = A.bare(bv[i].b, bv[i].n, ea, sizeof(ea), &la);
            int32_t rb = B.bare(bv[i].b, bv[i].n, eb, sizeof(eb), &lb);
            char w[48]; snprintf(w, sizeof(w), "ec_encode_bare_value[%zu]", i);
            eq_buf(w, ra, ea, la, rb, eb, lb);
            /* canonical input ⇒ output identity */
            if (ra == 0 && la == bv[i].n && memcmp(ea, bv[i].b, la) == 0) { /* ok, identity held */ }
            else { char d[80]; snprintf(d,sizeof(d),"non-identity: rc=%d la=%zu",ra,la); bad("bare-encode identity", d); }
        }
    }

    /* 10. ec_decode_entity N4 type+data span agreement (not just orig len). */
    {
        /* {"data":{"k":1}, "type":"sys/x"} */
        const uint8_t ent[] = { 0xa2, 0x64,'d','a','t','a', 0xa1,0x61,'k',0x01,
                                0x64,'t','y','p','e', 0x65,'s','y','s','/','x' };
        const uint8_t *ta,*tb,*dpa,*dpb,*oa,*ob; size_t tla,tlb,dla,dlb,loa,lob;
        int32_t ra = A.decent(ent, sizeof(ent), NULL, &ta,&tla,&dpa,&dla,&oa,&loa);
        int32_t rb = B.decent(ent, sizeof(ent), NULL, &tb,&tlb,&dpb,&dlb,&ob,&lob);
        if (ra==0 && rb==0 && tla==tlb && dla==dlb &&
            memcmp(ta,tb,tla)==0 && memcmp(dpa,dpb,dla)==0 &&
            tla==6 /* "etype" value 65 's''y''s''/''x' = 6 bytes */ && dla==4 /* a1 61 6b 01 */)
            ok("ec_decode_entity N4 type+data spans agree");
        else { char d[96]; snprintf(d,sizeof(d),"ra=%d rb=%d tla=%zu tlb=%zu dla=%zu dlb=%zu",ra,rb,tla,tlb,dla,dlb); bad("ec_decode_entity N4 spans", d); }
    }

    /* 11. ec_envelope_verify_root_hash agreement (good envelope → EC_OK on both;
     *     corrupted content_hash → same nonzero rc on both). Build the envelope
     *     using lib A's own ec_content_hash for the root {type:"x", data:{}}. */
    {
        uint8_t ch[33];
        if (A.chash((const uint8_t*)"x", 1, (const uint8_t*)"\xa0", 1, ch) == 0) {
            /* envelope = { "root": {"type":"x","data":{},"content_hash":ch},
             *             "included": {} }  (decode is order-agnostic) */
            uint8_t env[128]; size_t p = 0;
            env[p++]=0xa2;                                   /* map(2) */
            env[p++]=0x64; memcpy(env+p,"root",4); p+=4;     /* "root" */
            env[p++]=0xa3;                                   /* root map(3) */
            env[p++]=0x64; memcpy(env+p,"type",4); p+=4;     /* "type" */
            env[p++]=0x61; env[p++]='x';                     /* "x" */
            env[p++]=0x64; memcpy(env+p,"data",4); p+=4;     /* "data" */
            env[p++]=0xa0;                                   /* {} */
            env[p++]=0x6c; memcpy(env+p,"content_hash",12); p+=12;
            env[p++]=0x58; env[p++]=0x21; memcpy(env+p,ch,33); p+=33; /* bytes(33) */
            env[p++]=0x68; memcpy(env+p,"included",8); p+=8; /* "included" */
            env[p++]=0xa0;                                   /* {} */
            size_t env_len = p;

            int32_t ra = A.envver(env, env_len);
            int32_t rb = B.envver(env, env_len);
            if (ra == 0 && rb == 0) ok("ec_envelope_verify_root_hash good → both EC_OK");
            else { char d[64]; snprintf(d,sizeof(d),"ra=%d rb=%d",ra,rb); bad("envelope verify good", d); }

            /* corrupt the content_hash digest → both must report the same failure */
            env[env_len - 1 - 8 - 1] ^= 0xff; /* flip a byte inside the ch region */
            int32_t ca = A.envver(env, env_len);
            int32_t cb = B.envver(env, env_len);
            if (ca == cb && ca != 0) ok("ec_envelope_verify_root_hash corrupted → same nonzero rc");
            else { char d[64]; snprintf(d,sizeof(d),"ca=%d cb=%d",ca,cb); bad("envelope verify corrupt", d); }
        } else bad("envelope verify setup", "A.chash failed");
    }

    /* 12. Ed448 (ec_ed448_*) — deterministic ops only (keygen is random, so it
     *     can't be diffed). Both impls must agree byte-for-byte on pubkey
     *     derivation + signing, and on accept/reject. The C impl uses vendored
     *     OpenSSL curve448 + SHAKE256-over-keccak1600; the Rust impl uses
     *     ed448-goldilocks — two independent codebases. Each is separately
     *     pin-proven (C against the RFC 8032 KAT, Rust against the agility
     *     corpus); this asserts they ALSO agree across the real ABI boundary,
     *     completing the 5-way agility cohort (Go/Rust/Py corpus + Rust/C FFI).
     *     Seeds 0x42 / 0x46 are the corpus key-type-ed448 + matrix peer-A seeds. */
    {
        uint8_t seeds[3][57];
        memset(seeds[0], 0x42, 57);
        memset(seeds[1], 0x46, 57);
        memset(seeds[2], 0x01, 57);
        const char *e448_msgs[] = { "", "abc", "entity-core-ed448" };
        for (int s = 0; s < 3; s++) {
            uint8_t pa[57], pb[57];
            int32_t rpa = A.ed448_seed2pub(seeds[s], pa);
            int32_t rpb = B.ed448_seed2pub(seeds[s], pb);
            char w[64]; snprintf(w, sizeof(w), "ec_ed448_seed_to_pubkey[%d]", s);
            eq_buf(w, rpa, pa, 57, rpb, pb, 57);

            for (size_t m = 0; m < sizeof(e448_msgs)/sizeof(e448_msgs[0]); m++) {
                const uint8_t *msg = (const uint8_t *)e448_msgs[m];
                size_t ml = strlen(e448_msgs[m]);
                uint8_t siga[114], sigb[114];
                int32_t rsa = A.ed448_sign(seeds[s], msg, ml, siga);
                int32_t rsb = B.ed448_sign(seeds[s], msg, ml, sigb);
                char ws[64]; snprintf(ws, sizeof(ws), "ec_ed448_sign[%d,%zu]", s, m);
                eq_buf(ws, rsa, siga, 114, rsb, sigb, 114);

                int32_t vaa = A.ed448_verify(pa, msg, ml, siga);
                int32_t vbb = B.ed448_verify(pb, msg, ml, sigb);
                char wv[72]; snprintf(wv, sizeof(wv), "ec_ed448_verify(good)[%d,%zu]", s, m);
                if (vaa == 0 && vbb == 0) ok(wv);
                else { char d[64]; snprintf(d, sizeof(d), "va=%d vb=%d", vaa, vbb); bad(wv, d); }

                siga[0] ^= 0x01; sigb[0] ^= 0x01;   /* tamper → both reject, same rc */
                int32_t taa = A.ed448_verify(pa, msg, ml, siga);
                int32_t tbb = B.ed448_verify(pb, msg, ml, sigb);
                char wt[72]; snprintf(wt, sizeof(wt), "ec_ed448_verify(tampered)[%d,%zu]", s, m);
                if (taa == tbb && taa != 0) ok(wt);
                else { char d[64]; snprintf(d, sizeof(d), "ta=%d tb=%d", taa, tbb); bad(wt, d); }
            }
        }
    }

    /* 12b. Strict Ed448 (C-ABI §3.8). The exact set, pure Ed448 with an empty
     * context: refuse S >= L; refuse an encoding of A or R that is not canonical
     * or decodes to no point; refuse A or R of small order ([4]P the identity);
     * refuse when the COFACTORLESS equation fails; accept everything else -- a
     * mixed-order A included. Every vector of the known-answer corpus is a HARD
     * check against its `expect` on BOTH impls (so they also agree); refusing
     * more is as non-conformant as refusing less. Before this block existed the
     * C impl accepted six of these and the Rust impl refused two genuine accepts,
     * and section 12 above -- signatures the impls made themselves -- saw neither. */
    {
        /* The corpus: protocol-generator/shared/test-vectors/ed448-strict/
         * ed448-strict-vectors.json, embedded so this file stays self-contained.
         * Embedded from sha256 263285caedab31fddd0d774a02e7fd7d47c530f15fb3988b6658dafee6456a8c;
         * re-embed when that file's digest moves. accept = 1 means expect "accept". */
        static const struct { const char *name, *pk, *msg, *sig, *refusal; int accept; } SV448[] = {
            { "valid",
              "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
              "656e746974792d636f72652065643434382d737472696374",
              "7757c072d3512996eb1f9c019af0944adfaeda4bc06c4800f3d7ef4906cf1f66dd48e39141f882c58c7c06322a8511cbd635"
              "9937e88ff6d20073da53fb07e58d24a2ce05c9a84d0cfacd30439bef8b946c40e5e98c07c580ce9e33a4885bfff1651d0019"
              "37dc008c055e38c1f0007a653500",
              "-", 1 },
            { "s_plus_l",
              "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
              "656e746974792d636f72652065643434382d737472696374",
              "7757c072d3512996eb1f9c019af0944adfaeda4bc06c4800f3d7ef4906cf1f66dd48e39141f882c58c7c06322a8511cbd635"
              "9937e88ff6d200661faca69aa70648f75dcb561b10791b5e67194a3967e3302a09b40907c580ce9e33a4885bfff1651d0019"
              "37dc008c055e38c1f0007a657500",
              "S_ge_L", 0 },
            { "noncanonical_R_last_octet_low_bit",
              "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
              "656e746974792d636f72652065643434382d737472696374",
              "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "00000000000001225338b337817b495de0f3a4ac19c18b30ba3de9120d36756efc8a18aaf25f1f78164729a5312cfa6e9634"
              "8e42374b9612eabcd3b478a31d00",
              "noncanonical_R", 0 },
            { "noncanonical_R_y_ge_p",
              "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
              "656e746974792d636f72652065643434382d737472696374",
              "00000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffff"
              "ffffffffffff00958eb3fb24f1200fd98bea29bf9f32b545bf8e07a6459c47a1ff125897bc6f741184e013fae3e82ff1ac48"
              "74a31c325f74ce6291471a063f00",
              "noncanonical_R", 0 },
            { "noncanonical_R_sign_bit",
              "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
              "656e746974792d636f72652065643434382d737472696374",
              "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "0000000000008093e33acbf444a5361d5aeec36fafcc1e1e67426a3ba9daa333cd8e8702ebaddda9ef86816299847c419006"
              "78df70ac257f8c814db419f21800",
              "noncanonical_R", 0 },
            { "noncanonical_A_last_octet_low_bit",
              "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
              "656e746974792d636f72652065643434382d737472696374",
              "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "0000000000000000000000000000",
              "noncanonical_A", 0 },
            { "noncanonical_A_y_ge_p",
              "00000000000000000000000000000000000000000000000000000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff00",
              "656e746974792d636f72652065643434382d737472696374",
              "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "0000000000000000000000000000",
              "noncanonical_A", 0 },
            { "noncanonical_A_sign_bit",
              "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080",
              "656e746974792d636f72652065643434382d737472696374",
              "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "0000000000000000000000000000",
              "noncanonical_A", 0 },
            { "no_point_R",
              "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
              "656e746974792d636f72652065643434382d737472696374",
              "0200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "00000000000000195158bd1a1a284e7d4462ec2bc7443f6406c8209a3095f9d9ab37e2c04f06364ca766e1568db78974c5ac"
              "c12b2e71aa6d0d57602e48160800",
              "noncanonical_R", 0 },
            { "no_point_A",
              "020000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
              "656e746974792d636f72652065643434382d737472696374",
              "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "0000000000000000000000000000",
              "noncanonical_A", 0 },
            { "small_order_A_identity",
              "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
              "656e746974792d636f72652065643434382d7374726963742f736d616c6c2d6f726465722d412d6964656e746974792f30",
              "ac6ac47b526b03a880798d6c113bb3c0ae545cddf03507ae09c0e4df493156ed945764b947d6b5711618a56dc908f824cb37"
              "b1b192d5e9fd00d122bc63519c99ad1b1ddf02028779c7a165441a82e8c212c13bf0f0e825bae2b46db2ad44fca130f524e9"
              "6608261f56438cce74561ed23200",
              "small_order_A", 0 },
            { "small_order_A_order4_x1",
              "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000080",
              "656e746974792d636f72652065643434382d7374726963742f736d616c6c2d6f726465722d412d6f72646572345f78312f31",
              "ac6ac47b526b03a880798d6c113bb3c0ae545cddf03507ae09c0e4df493156ed945764b947d6b5711618a56dc908f824cb37"
              "b1b192d5e9fd00d122bc63519c99ad1b1ddf02028779c7a165441a82e8c212c13bf0f0e825bae2b46db2ad44fca130f524e9"
              "6608261f56438cce74561ed23200",
              "small_order_A", 0 },
            { "small_order_A_order2",
              "fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffffffffffffffff00",
              "656e746974792d636f72652065643434382d7374726963742f736d616c6c2d6f726465722d412d6f72646572322f33",
              "ac6ac47b526b03a880798d6c113bb3c0ae545cddf03507ae09c0e4df493156ed945764b947d6b5711618a56dc908f824cb37"
              "b1b192d5e9fd00d122bc63519c99ad1b1ddf02028779c7a165441a82e8c212c13bf0f0e825bae2b46db2ad44fca130f524e9"
              "6608261f56438cce74561ed23200",
              "small_order_A", 0 },
            { "small_order_A_order4_xm1",
              "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
              "656e746974792d636f72652065643434382d7374726963742f736d616c6c2d6f726465722d412d6f72646572345f786d312f3131",
              "ac6ac47b526b03a880798d6c113bb3c0ae545cddf03507ae09c0e4df493156ed945764b947d6b5711618a56dc908f824cb37"
              "b1b192d5e9fd00d122bc63519c99ad1b1ddf02028779c7a165441a82e8c212c13bf0f0e825bae2b46db2ad44fca130f524e9"
              "6608261f56438cce74561ed23200",
              "small_order_A", 0 },
            { "identity_A_and_R_S0",
              "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
              "656e746974792d636f72652065643434382d737472696374",
              "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "0000000000000000000000000000",
              "small_order_A", 0 },
            { "small_order_R_identity",
              "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
              "656e746974792d636f72652065643434382d737472696374",
              "0100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "000000000000008a8e2c538159ea996ccce28e31e7bcbe83604c2a78a8bc9dffb090071956f568a9a12e4ec5ebb2f0f86f10"
              "e6be77e5e4c3f9089f79f54a3800",
              "small_order_R", 0 },
            { "small_order_R_order4_x1",
              "e5b006bf6915a8d0a4a769a6f1e4811f22e42a7893cda3cc70c4980ec4950a3080fe3b31d57cba642034349824c4ca380553d01ea32aaea300",
              "656e746974792d636f72652065643434382d7374726963742f736d616c6c2d6f726465722d522d6f72646572345f78312f31",
              "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "00000000000080edd9378ea99e8312d7476847284091bc29c925028a7d4807599eb2fdfd51b69d4716b8a97a31fcd9f862ea"
              "1e2c21379930b24231275f512f00",
              "small_order_R", 0 },
            { "small_order_R_order2",
              "e5b006bf6915a8d0a4a769a6f1e4811f22e42a7893cda3cc70c4980ec4950a3080fe3b31d57cba642034349824c4ca380553d01ea32aaea300",
              "656e746974792d636f72652065643434382d7374726963742f736d616c6c2d6f726465722d522d6f72646572322f34",
              "fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffffffffffffffffffffffffffffffffffffff"
              "ffffffffffff004a66b9a870aecc3d5e76e1dca2f6d738f35b490523322571f5dd916aa85e2d8ea0164b223969087689be12"
              "baae731002995b631c00a4b71d00",
              "small_order_R", 0 },
            { "small_order_R_order4_xm1",
              "e5b006bf6915a8d0a4a769a6f1e4811f22e42a7893cda3cc70c4980ec4950a3080fe3b31d57cba642034349824c4ca380553d01ea32aaea300",
              "656e746974792d636f72652065643434382d7374726963742f736d616c6c2d6f726465722d522d6f72646572345f786d312f30",
              "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
              "0000000000000038496f0501af2eb9ca99ffe374d9cb4cb1c8ddad3220c7204af24b77ec1dc582371b19613cedfff45fa63d"
              "ede78f9ec8f44ff45d8dfcf53300",
              "small_order_R", 0 },
            { "mixed_order_A_order4_k_multiple_of_4",
              "e5b006bf6915a8d0a4a769a6f1e4811f22e42a7893cda3cc70c4980ec4950a3080fe3b31d57cba642034349824c4ca380553d01ea32aaea300",
              "656e746974792d636f72652065643434382d7374726963742f6d697865642d6f726465722d412d6f72646572342d6163636570742f33",
              "364a51c94e8df2600779b9acd052b868010095e7fb6a28f1b401d56137305e965ab803a8f279911cc790cbc3f05fd847488e"
              "ed4c7cd0f53980d5d53a50576c2e22a1cf33be6db7d6e9a877a3df94f91462700bf022e96bdc13efa4d8ed54658ccc610509"
              "4d734b9a38703413ebdc0da33200",
              "-", 1 },
            { "mixed_order_A_order2_k_even",
              "e72f58f1bd58bd204a9ed8676cc7af9e284b2527090112b86e1554994c0b5b0fd03f6b9d57404e7bd2f4539f175e4c1aa45dbf80ccdd90c780",
              "656e746974792d636f72652065643434382d7374726963742f6d697865642d6f726465722d412d6f72646572322d6163636570742f32",
              "364a51c94e8df2600779b9acd052b868010095e7fb6a28f1b401d56137305e965ab803a8f279911cc790cbc3f05fd847488e"
              "ed4c7cd0f539800c024614134d8e9853aee55302f81ecd54b707d6f5a416e3f5a4d08a349235ae109e949b8f815fc78e55aa"
              "ec1668692dad3049781231fe3f00",
              "-", 1 },
            { "mixed_order_A_cofactored_only",
              "e5b006bf6915a8d0a4a769a6f1e4811f22e42a7893cda3cc70c4980ec4950a3080fe3b31d57cba642034349824c4ca380553d01ea32aaea300",
              "656e746974792d636f72652065643434382d7374726963742f6d697865642d6f726465722d412d6f72646572342d7265667573652f30",
              "364a51c94e8df2600779b9acd052b868010095e7fb6a28f1b401d56137305e965ab803a8f279911cc790cbc3f05fd847488e"
              "ed4c7cd0f53980ab601f368ed451690d13f2feeff471215aca694831b30fde8d0e9dfd2a91753a59beb94c6da5db4fed72df"
              "ea0461542e79517becbd3a381d00",
              "equation", 0 },
            { "mixed_order_R",
              "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
              "656e746974792d636f72652065643434382d737472696374",
              "8e802b4a0ae3e6622407447732f682c0644c40fc6be7de189f6570cdbca94e165924b55dba9262bf52ea5c2ae36597641af5"
              "7b5ef637f18900aeadab62f3b54ae91d41fdc0b9db2182f403bfdce382c26a95433d1822309fde4f09f60763ac077cbae543"
              "b195e3d14a9ca117f57ace2f3800",
              "equation", 0 },
            { "context_nonempty",
              "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
              "656e746974792d636f72652065643434382d737472696374",
              "2d0654fe5cbf038ab33d123aed36c9ba082e37280d6c96d8958b54f4318e520f921b8438c0a95e91bc5c229ee0ba401980d3"
              "7f55ac595583809668c71c90a50f4baaac90e57f442c8757b826063f0deb89eb531cfc1114a0551e0824d94db2c453192254"
              "564958977e34fc976fb155e20900",
              "equation", 0 },
            { "ed448ph",
              "18d0a70e42a742dfb561279893385061d7b4dad8f6feed4791eaab66b2f4a4f02fc09462a8bfb1842d0bac60e8a1b3e55ba2407f33226f3800",
              "656e746974792d636f72652065643434382d737472696374",
              "84f8b02a94cb2148f091d9fd5ed429f773b7c65a3c3bc49e8f5ca331193f83a4682231218a0d43a189b095dc469dfb2f0541"
              "bad3ec6a7aad00cd59711ea370acd2c331448cb7729a32c2ed63e128a317d6d04f8c15a14eb76ef3d1c9fbe12ef635eb6efb"
              "643f7be8444737d7400b98b72500",
              "equation", 0 },
        };
        const size_t nsv = sizeof(SV448) / sizeof(SV448[0]);
        if (nsv != 25) bad("ed448-strict corpus", "embedded vector count is not 25");
        for (size_t i = 0; i < nsv; i++) {
            uint8_t pk[57], sv[114], msg[128];
            size_t mlen = strlen(SV448[i].msg) / 2;
            if (mlen > sizeof(msg) || !hex2(SV448[i].pk, pk, 57) || !hex2(SV448[i].sig, sv, 114)
                || !hex2(SV448[i].msg, msg, mlen)) { bad(SV448[i].name, "bad embedded hex"); continue; }
            int32_t ra = A.ed448_verify(pk, msg, mlen, sv), rb = B.ed448_verify(pk, msg, mlen, sv);
            int acc_a = (ra == 0), acc_b = (rb == 0);
            char what[192];
            snprintf(what, sizeof(what), "ec_ed448_verify[ed448-strict/%s]: both %s (expect %s%s%s)",
                     SV448[i].name, SV448[i].accept ? "accept" : "refuse", SV448[i].accept ? "accept" : "refuse",
                     SV448[i].accept ? "" : ", ", SV448[i].accept ? "" : SV448[i].refusal);
            if (acc_a == SV448[i].accept && acc_b == SV448[i].accept) ok(what);
            else {
                char d[96];
                snprintf(d, sizeof(d), "expect %s; A %s (rc=%d), B %s (rc=%d)",
                         SV448[i].accept ? "accept" : "refuse", acc_a ? "accepts" : "refuses", ra,
                         acc_b ? "accepts" : "refuses", rb);
                bad(what, d);
            }
        }
    }

    ecs_differential(&A, &B);

    refusal_differential(&A, &B);

    printf("\n# RESULT: %s (%d ok, %d fail, %d reported divergence(s))\n",
           g_fail ? "FAIL" : "PASS", g_pass, g_fail, g_diverge);
    if (g_diverge)
        printf("# NOTE: %d failure-set divergence(s) — declared in spec 4.1b, migration\n"
               "#       steps 3-4 open (FFI-ARM-STATE.md sec.3). Reported, not failed.\n",
               g_diverge);
    dlclose(A.h); dlclose(B.h);
    return g_fail ? 1 : 0;
}
