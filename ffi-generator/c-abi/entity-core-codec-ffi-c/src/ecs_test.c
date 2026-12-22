/*
 * ecs_test.c — tests for the DRAFT `ecs` channel framing (ENTITY-CODEC-C-ABI-V1.md §4.8),
 * built with EC_TEST_SEEDS, driving only the exported ec_ecs_* / ec_session_* symbols.
 *
 *   ecs_test [session-vectors.json]
 *
 * 1. initiator <-> responder in memory: flight sizes, one binding, frames that span
 *    transport messages, records that span feeds, CLOSE each way and anything after it.
 * 2. byte-at-a-time feeding of every flight and message, equal to whole-chunk feeding.
 * 3. known answers: protocol-generator/shared/test-vectors/session/session-vectors.json —
 *    flight 1 = offer || len16 || M1, the responder's 0x00 || len16 || M2, h, and the
 *    transport rows (sealed by ec_ecs_write, opened by ec_ecs_feed).
 * 4. the retry (unsupported offer[0], then the suite at k) and 0xFF (none supported).
 * 5. every malformed-flight-1 rule, each failing at the byte the rule names, with no output.
 * 6. flight 2 refusals at the initiator, transport refusals (short len16, tag, unknown
 *    type, CLOSE with a body, CLOSE mid-frame).
 * 7. §4.10(g)'s read mark, output taken in pieces, want, and caller errors.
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

#define SUITE EC_SESSION_SUITE
#define SUITE_LEN 44u
#define ST(e) ec_ecs_state(e)

/* ── helpers ────────────────────────────────────────────────────────────── */

typedef struct { uint8_t *p; size_t n; } blob;

static blob take_all(ec_ecs_t *e) {
    blob b = { NULL, ec_ecs_pending(e) };
    b.p = (uint8_t *)malloc(b.n ? b.n : 1);
    size_t got = 0;
    ec_ecs_take_output(e, b.p, b.n, &got);
    b.n = got;
    return b;
}

/* Feed `in` to `e`, `chunk` bytes per call (0 = all at once). Returns the last rc and the
 * total consumed. */
static int32_t feed_chunks(ec_ecs_t *e, const uint8_t *in, size_t n, size_t chunk, size_t *total) {
    size_t off = 0;
    int32_t rc = EC_OK;
    if (total) *total = 0;
    if (!chunk) chunk = n ? n : 1;
    while (off < n) {
        size_t k = n - off < chunk ? n - off : chunk, used = 0;
        rc = ec_ecs_feed(e, in + off, k, &used);
        off += used;
        if (total) *total = off;
        if (rc != EC_OK) return rc;
    }
    return rc;
}

/* Move everything a has queued into b. */
static int32_t pump(ec_ecs_t *a, ec_ecs_t *b, size_t chunk) {
    blob o = take_all(a);
    int32_t rc = feed_chunks(b, o.p, o.n, chunk, NULL);
    free(o.p);
    return rc;
}

static int pair(ec_ecs_t **i, ec_ecs_t **r, size_t chunk) {
    if (ec_ecs_new(EC_SESSION_INITIATOR, i) != EC_OK) return -1;
    if (ec_ecs_new(EC_SESSION_RESPONDER, r) != EC_OK) return -2;
    if (pump(*i, *r, chunk) != EC_OK) return -3;
    if (pump(*r, *i, chunk) != EC_OK) return -4;
    return (ST(*i) & EC_ECS_ESTABLISHED) && (ST(*r) & EC_ECS_ESTABLISHED) ? 0 : -5;
}

static uint8_t X_I[32], X_R[32], KEM[64], COINS[32];

static int seeded_pair(ec_ecs_t **i, ec_ecs_t **r, size_t chunk) {
    if (ec_ecs_new_seeded(EC_SESSION_INITIATOR, X_I, KEM, NULL, i) != EC_OK) return -1;
    if (ec_ecs_new_seeded(EC_SESSION_RESPONDER, X_R, NULL, COINS, r) != EC_OK) return -2;
    if (pump(*i, *r, chunk) != EC_OK) return -3;
    if (pump(*r, *i, chunk) != EC_OK) return -4;
    return (ST(*i) & EC_ECS_ESTABLISHED) && (ST(*r) & EC_ECS_ESTABLISHED) ? 0 : -5;
}

/* A §1.6 frame: len32 || payload. */
static size_t frame(uint8_t *dst, const uint8_t *payload, uint32_t n) {
    dst[0] = (uint8_t)(n >> 24); dst[1] = (uint8_t)(n >> 16); dst[2] = (uint8_t)(n >> 8); dst[3] = (uint8_t)n;
    if (n && payload != dst + 4) memmove(dst + 4, payload, n);
    return 4 + (size_t)n;
}

static size_t read_all(ec_ecs_t *e, uint8_t *dst, size_t cap) {
    size_t got = 0;
    ec_ecs_read(e, dst, cap, &got);
    return got;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Value of the first "key": "hex" at or after `from`; malloc'd bytes, length in *n. */
static uint8_t *json_hex(const char *from, const char *key, size_t *n, const char **after) {
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    const char *k = strstr(from, pat);
    if (!k) return NULL;
    const char *q = strchr(k + strlen(pat), '"');
    if (!q) return NULL;
    const char *e = strchr(q + 1, '"');
    if (!e) return NULL;
    size_t hl = (size_t)(e - q - 1);
    uint8_t *b = (uint8_t *)malloc(hl / 2 + 1);
    for (size_t i = 0; i < hl / 2; i++) {
        int hi = hexval(q[1 + 2 * i]), lo = hexval(q[2 + 2 * i]);
        if (hi < 0 || lo < 0) { free(b); return NULL; }
        b[i] = (uint8_t)(hi << 4 | lo);
    }
    *n = hl / 2;
    if (after) *after = e + 1;
    return b;
}

static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *s = (char *)malloc((size_t)n + 1);
    if (fread(s, 1, (size_t)n, f) != (size_t)n) { fclose(f); free(s); return NULL; }
    s[n] = 0;
    fclose(f);
    return s;
}

static size_t build_offer(uint8_t *dst, const char *const *names, size_t n) {
    size_t o = 0;
    memcpy(dst, "ECS\x01", 4); o = 4;
    dst[o++] = (uint8_t)n;
    for (size_t i = 0; i < n; i++) {
        size_t l = strlen(names[i]);
        dst[o++] = (uint8_t)l;
        memcpy(dst + o, names[i], l);
        o += l;
    }
    return o;
}

/* ── 1. in memory ───────────────────────────────────────────────────────── */

static void in_memory(void) {
    printf("## 1. initiator <-> responder in memory\n");
    ec_ecs_t *i = NULL, *r = NULL;
    CHECK(ec_ecs_new(EC_SESSION_INITIATOR, &i) == EC_OK && ec_ecs_new(EC_SESSION_RESPONDER, &r) == EC_OK,
          "new initiator, new responder");
    CHECK(ec_ecs_pending(i) == 1268 && ec_ecs_pending(r) == 0,
          "the initiator queues flight 1 at once (offer 50 + len16 2 + M1 1216 = 1268); the responder nothing");
    CHECK(ST(i) == 0 && ST(r) == 0, "both handshaking: state 0");
    uint8_t b32[32];
    size_t got = 0;
    CHECK(ec_ecs_binding(i, b32) == EC_INVALID_ARGUMENT && ec_ecs_write(i, (const uint8_t *)"x", 1) == EC_INVALID_ARGUMENT &&
          ec_ecs_close(i) == EC_INVALID_ARGUMENT && ec_ecs_read(i, b32, 32, &got) == EC_INVALID_ARGUMENT && ST(i) == 0,
          "binding, write, close and read before establishment: EC_INVALID_ARGUMENT, the handle alive");
    CHECK(pump(i, r, 0) == EC_OK && (ST(r) & EC_ECS_ESTABLISHED) && ec_ecs_pending(r) == 3 + 1152,
          "the responder takes flight 1 and is established; queues 0x00 || len16 || M2 (1155 bytes)");
    CHECK(ec_ecs_fed(r) == 1268 && ec_ecs_read_mark(r) == 1268, "fed and read mark count the exchange (1268)");
    CHECK(pump(r, i, 0) == EC_OK && ST(i) == EC_ECS_ESTABLISHED, "the initiator takes flight 2 and is established");
    uint8_t bi[32], br[32];
    CHECK(ec_ecs_binding(i, bi) == EC_OK && ec_ecs_binding(r, br) == EC_OK && memcmp(bi, br, 32) == 0,
          "one binding value at both ends (C-0)");

    /* a 200,000-byte frame spans four DATA messages */
    size_t n = 200000;
    uint8_t *big = (uint8_t *)malloc(4 + n), *payload = (uint8_t *)malloc(n), *back = (uint8_t *)malloc(4 + n);
    for (size_t k = 0; k < n; k++) payload[k] = (uint8_t)(k * 7 + 3);
    size_t fl = frame(big, payload, (uint32_t)n);
    CHECK(ec_ecs_write(i, big, fl) == EC_OK && ec_ecs_pending(i) == fl + 4 * 19,
          "a 200,004-byte write is four DATA messages (3 x 65,518 + 3,450; 19 bytes of overhead each)");
    blob o = take_all(i);
    /* feed half: the receiver is mid-frame; a record spans the two feeds */
    size_t half = o.n / 2, used = 0;
    CHECK(ec_ecs_feed(r, o.p, half, &used) == EC_OK && used == half && (ST(r) & EC_ECS_RX_MID_FRAME),
          "half the records fed: EC_ECS_RX_MID_FRAME, a record left open across feeds");
    CHECK(ec_ecs_want(r) > 0 && ec_ecs_want(r) < 65535 + 2, "want names the rest of the open record (%zu)", ec_ecs_want(r));
    CHECK(feed_chunks(r, o.p + half, o.n - half, 1000, NULL) == EC_OK && !(ST(r) & EC_ECS_RX_MID_FRAME) &&
          ec_ecs_readable(r) == fl, "the rest in 1,000-byte chunks: the frame is whole, at a boundary");
    size_t total = 0;
    while (total < fl) {
        size_t k = read_all(r, back + total, 7777);
        if (!k) break;
        total += k;
    }
    CHECK(total == fl && memcmp(back, big, fl) == 0, "read in 7,777-byte pieces: one byte stream across messages (C-5)");
    free(o.p);

    /* CLOSE from the initiator */
    CHECK(ec_ecs_close(i) == EC_OK && (ST(i) & EC_ECS_CLOSE_SENT) && ec_ecs_pending(i) == 2 + 17,
          "close queues one 19-byte CLOSE and ends the send direction");
    CHECK(ec_ecs_close(i) == EC_INVALID_ARGUMENT && ec_ecs_write(i, big, 4) == EC_INVALID_ARGUMENT && !(ST(i) & EC_ECS_FAILED),
          "a second close, or a write after CLOSE: EC_INVALID_ARGUMENT, the handle alive");
    blob c = take_all(i);
    CHECK(ec_ecs_feed(r, c.p, c.n, &used) == EC_OK && (ST(r) & EC_ECS_CLOSE_RECEIVED) && ec_ecs_want(r) == 0,
          "the responder receives CLOSE: EC_ECS_CLOSE_RECEIVED, want 0");
    /* the other direction still runs */
    uint8_t fr[16];
    size_t frl = frame(fr, (const uint8_t *)"ok", 2);
    CHECK(ec_ecs_write(r, fr, frl) == EC_OK && pump(r, i, 0) == EC_OK && read_all(i, back, 64) == frl &&
          memcmp(back, fr, frl) == 0, "after a received CLOSE the other direction still delivers");
    CHECK(ec_ecs_close(r) == EC_OK && pump(r, i, 0) == EC_OK &&
          ST(i) == (EC_ECS_ESTABLISHED | EC_ECS_CLOSE_SENT | EC_ECS_CLOSE_RECEIVED) &&
          ST(r) == (EC_ECS_ESTABLISHED | EC_ECS_CLOSE_SENT | EC_ECS_CLOSE_RECEIVED),
          "CLOSE each way: both ends report sent and received");
    uint8_t one = 0x00;
    CHECK(ec_ecs_feed(r, &one, 1, &used) == EC_SESSION_FAILED && used == 1 && (ST(r) & EC_ECS_FAILED),
          "one byte after a received CLOSE fails the handle at that byte");
    CHECK(ec_ecs_write(r, fr, frl) == EC_SESSION_FAILED && ec_ecs_read(r, back, 1, &got) == EC_SESSION_FAILED &&
          ec_ecs_feed(r, &one, 1, &used) == EC_SESSION_FAILED && ec_ecs_pending(r) == 0,
          "a failed handle answers EC_SESSION_FAILED, holds nothing to write");
    ec_ecs_free(i);
    ec_ecs_free(r);
    free(big); free(payload); free(back); free(c.p);

    /* close mid-frame is a caller error; at a boundary it is not */
    CHECK(pair(&i, &r, 0) == 0, "a fresh pair");
    uint8_t part[7] = { 0, 0, 0, 10, 'a', 'b', 'c' };
    CHECK(ec_ecs_write(i, part, sizeof part) == EC_OK && ec_ecs_close(i) == EC_INVALID_ARGUMENT,
          "close with the sent stream mid-frame: EC_INVALID_ARGUMENT");
    CHECK(ec_ecs_write(i, (const uint8_t *)"defghij", 7) == EC_OK && ec_ecs_close(i) == EC_OK,
          "the frame finished (across two writes): close succeeds");
    CHECK(pump(i, r, 0) == EC_OK && (ST(r) & EC_ECS_CLOSE_RECEIVED) && ec_ecs_readable(r) == 14,
          "the receiver takes the frame and the CLOSE at its boundary");
    ec_ecs_free(i);
    ec_ecs_free(r);
}

/* ── 2. byte at a time ──────────────────────────────────────────────────── */

static void bytewise(void) {
    printf("## 2. byte-at-a-time feeding\n");
    ec_ecs_t *i1, *r1, *i2, *r2;
    CHECK(seeded_pair(&i1, &r1, 0) == 0, "seeded pair, whole-chunk feeding");
    /* byte at a time, checking that nothing is queued before a flight's last byte */
    CHECK(ec_ecs_new_seeded(EC_SESSION_INITIATOR, X_I, KEM, NULL, &i2) == EC_OK &&
          ec_ecs_new_seeded(EC_SESSION_RESPONDER, X_R, NULL, COINS, &r2) == EC_OK, "second seeded pair");
    blob f1 = take_all(i2);
    int early = 0, bad = 0;
    for (size_t k = 0; k < f1.n; k++) {
        size_t used = 0;
        if (ec_ecs_feed(r2, f1.p + k, 1, &used) != EC_OK || used != 1) bad++;
        if (k + 1 < f1.n && (ec_ecs_pending(r2) || ST(r2))) early++;
        if (k + 1 < f1.n && ec_ecs_want(r2) == 0) bad++;
    }
    CHECK(!bad && !early && (ST(r2) & EC_ECS_ESTABLISHED), "flight 1 one byte per feed: nothing queued before its last byte");
    blob f2 = take_all(r2);
    bad = 0;
    for (size_t k = 0; k < f2.n; k++) {
        size_t used = 0;
        if (ec_ecs_feed(i2, f2.p + k, 1, &used) != EC_OK || used != 1) bad++;
        if (k + 1 < f2.n && ST(i2)) bad++;
    }
    CHECK(!bad && (ST(i2) & EC_ECS_ESTABLISHED), "flight 2 one byte per feed");
    uint8_t h1[32], h2[32];
    ec_ecs_binding(r1, h1);
    ec_ecs_binding(i2, h2);
    CHECK(memcmp(h1, h2, 32) == 0, "same seeds, any chunking: the same binding");
    /* transport byte by byte, a frame in three writes */
    uint8_t fr[300];
    for (size_t k = 0; k < sizeof fr; k++) fr[k] = (uint8_t)k;
    fr[0] = 0; fr[1] = 0; fr[2] = 1; fr[3] = 40; /* 296-byte payload */
    ec_ecs_write(i1, fr, 10); ec_ecs_write(i1, fr + 10, 200); ec_ecs_write(i1, fr + 210, 90);
    ec_ecs_write(i2, fr, 10); ec_ecs_write(i2, fr + 10, 200); ec_ecs_write(i2, fr + 210, 90);
    ec_ecs_close(i1); ec_ecs_close(i2);
    blob t1 = take_all(i1), t2 = take_all(i2);
    CHECK(t1.n == t2.n && memcmp(t1.p, t2.p, t1.n) == 0, "same seeds: the same sealed records (%zu bytes)", t1.n);
    bad = 0;
    for (size_t k = 0; k < t2.n; k++) {
        size_t used = 0;
        if (ec_ecs_feed(r2, t2.p + k, 1, &used) != EC_OK) bad++;
    }
    uint8_t back[300];
    CHECK(!bad && read_all(r2, back, sizeof back) == 300 && memcmp(back, fr, 300) == 0 &&
          (ST(r2) & EC_ECS_CLOSE_RECEIVED), "records one byte per feed: the frame whole, then CLOSE");
    ec_ecs_free(i1); ec_ecs_free(r1); ec_ecs_free(i2); ec_ecs_free(r2);
    free(f1.p); free(f2.p); free(t1.p); free(t2.p);
}

/* ── 3. known answers ───────────────────────────────────────────────────── */

static void known_answers(const char *path) {
    printf("## 3. known answers: %s\n", path);
    char *doc = slurp(path);
    CHECK(doc != NULL, "corpus readable");
    if (!doc) return;
    size_t l;
    uint8_t *offer = json_hex(doc, "offer", &l, NULL);
    size_t offer_len = l;
    uint8_t *xi = json_hex(doc, "initiator_x25519_private", &l, NULL);
    uint8_t *xr = json_hex(doc, "responder_x25519_private", &l, NULL);
    uint8_t *kem = json_hex(doc, "initiator_mlkem768_seed_d_z", &l, NULL);
    uint8_t *m = json_hex(doc, "responder_encaps_m", &l, NULL);
    const char *hs = strstr(doc, "\"handshake\"");
    size_t m1l = 0, m2l = 0, hl = 0;
    uint8_t *m1 = json_hex(hs, "m1", &m1l, NULL), *m2 = json_hex(hs, "m2", &m2l, NULL);
    const char *hpos = strstr(hs, "\"h\"");
    uint8_t *h = json_hex(hpos, "h", &hl, NULL);
    CHECK(offer && xi && xr && kem && m && m1 && m2 && h && m1l == 1216 && m2l == 1152 && hl == 32,
          "corpus fields present");
    if (!(offer && xi && xr && kem && m && m1 && m2 && h)) { free(doc); return; }
    memcpy(X_I, xi, 32); memcpy(X_R, xr, 32); memcpy(KEM, kem, 64); memcpy(COINS, m, 32);

    ec_ecs_t *i = NULL, *r = NULL;
    ec_ecs_new_seeded(EC_SESSION_INITIATOR, xi, kem, NULL, &i);
    ec_ecs_new_seeded(EC_SESSION_RESPONDER, xr, NULL, m, &r);
    blob f1 = take_all(i);
    uint8_t want1[2048];
    memcpy(want1, offer, offer_len);
    want1[offer_len] = 0x04; want1[offer_len + 1] = 0xC0;
    memcpy(want1 + offer_len + 2, m1, 1216);
    CHECK(f1.n == offer_len + 2 + 1216 && memcmp(f1.p, want1, f1.n) == 0, "flight 1 = offer || 0x04C0 || M1, byte for byte");
    CHECK(feed_chunks(r, f1.p, f1.n, 0, NULL) == EC_OK, "the responder takes it");
    blob f2 = take_all(r);
    CHECK(f2.n == 1155 && f2.p[0] == 0x00 && f2.p[1] == 0x04 && f2.p[2] == 0x80 && memcmp(f2.p + 3, m2, 1152) == 0,
          "the responder's output = 0x00 || 0x0480 || M2, byte for byte");
    CHECK(feed_chunks(i, f2.p, f2.n, 0, NULL) == EC_OK && (ST(i) & EC_ECS_ESTABLISHED), "the initiator takes it");
    uint8_t bi[32], br[32];
    ec_ecs_binding(i, bi);
    ec_ecs_binding(r, br);
    CHECK(memcmp(bi, h, 32) == 0 && memcmp(br, h, 32) == 0, "both bindings = h");

    /* transport rows: seal each by ec_ecs_write in its direction, open each by feeding */
    const char *cur = strstr(doc, "\"transport\"");
    int rows = 0, sealed_ok = 0, opened_ok = 0, close_rows = 0, close_midframe = 0;
    while (cur && (cur = strstr(cur, "\"dir\""))) {
        const char *q = strchr(cur + 5, '"');
        int i2r = q && strncmp(q + 1, "i2r", 3) == 0;
        const char *tp = strstr(cur, "\"type\"");
        int type = tp ? atoi(tp + 7) : 0;
        size_t bl = 0, tl = 0;
        const char *after = NULL;
        uint8_t *body = json_hex(cur, "body", &bl, NULL);
        uint8_t *t = json_hex(cur, "t", &tl, &after);
        rows++;
        ec_ecs_t *snd = i2r ? i : r, *rcv = i2r ? r : i;
        if (type == 1) {
            if (ec_ecs_write(snd, body, bl) == EC_OK) {
                blob o = take_all(snd);
                if (o.n == tl && memcmp(o.p, t, tl) == 0) sealed_ok++;
                free(o.p);
            }
            uint8_t got[64];
            size_t used = 0;
            if (ec_ecs_feed(rcv, t, tl, &used) == EC_OK && used == tl && read_all(rcv, got, sizeof got) == bl &&
                (bl == 0 || memcmp(got, body, bl) == 0))
                opened_ok++;
        } else {
            /* The corpus's DATA bodies (61 6262 636363 / "" 64) are not a §1.6 frame stream,
             * so its CLOSE rows fall mid-frame: the sender refuses to make them and the
             * receiver fails on them (§4.0). The session layer's own test replays their bytes. */
            close_rows++;
            size_t used = 0;
            if (ec_ecs_close(snd) == EC_INVALID_ARGUMENT && ec_ecs_feed(rcv, t, tl, &used) == EC_SESSION_FAILED)
                close_midframe++;
        }
        free(body);
        free(t);
        cur = after;
        if (close_rows) break; /* the receiver of the first CLOSE row is now failed */
    }
    CHECK(rows == 6 && sealed_ok == 5 && opened_ok == 5,
          "transport rows: the five DATA rows before the first CLOSE sealed by ec_ecs_write and opened by ec_ecs_feed, "
          "byte for byte (%d/5 sealed, %d/5 opened)", sealed_ok, opened_ok);
    CHECK(close_rows == 1 && close_midframe == 1,
          "the corpus's r2i CLOSE row arrives mid-frame (its DATA bodies are not §1.6 frames): refused to send, fails on receipt");
    ec_ecs_free(i); ec_ecs_free(r);
    free(f1.p); free(f2.p);
    free(offer); free(xi); free(xr); free(kem); free(m); free(m1); free(m2); free(h); free(doc);
}

/* ── 4. retry and 0xFF ──────────────────────────────────────────────────── */

static void retry(void) {
    printf("## 4. the retry and 0xFF\n");
    for (int variant = 0; variant < 4; variant++) {
        /* 0: [bogus, suite] k=1, skipped M1 of 10 bytes; 1: [b1, b2, suite] k=2;
         * 2: as 0, skipped M1 of 0 bytes; 3: as 0, fed one byte at a time */
        const char *names3[3] = { "Noise_XX_bogus", "Noise_YY_bogus", SUITE };
        const char *names2[2] = { "Noise_XX_bogus", SUITE };
        const char *const *names = variant == 1 ? names3 : names2;
        size_t nn = variant == 1 ? 3 : 2, skip = variant == 2 ? 0 : 10;
        uint8_t f1[512];
        size_t ol = build_offer(f1, names, nn), o = ol;
        f1[o++] = (uint8_t)(skip >> 8); f1[o++] = (uint8_t)skip;
        memset(f1 + o, 0xAB, skip); o += skip;
        ec_ecs_t *r = NULL;
        ec_ecs_new_seeded(EC_SESSION_RESPONDER, X_R, NULL, COINS, &r);
        size_t used = 0;
        int32_t rc = feed_chunks(r, f1, o, variant == 3 ? 1 : 0, &used);
        uint8_t k = 0;
        size_t kl = 0;
        ec_ecs_take_output(r, &k, 1, &kl);
        uint8_t want_k = (uint8_t)(nn - 1);
        CHECK(rc == EC_OK && used == o && kl == 1 && k == want_k && ec_ecs_pending(r) == 0 && ST(r) == 0,
              "retry variant %d: M1 under offer[0] skipped by its len16 (%zu), answer k = %u", variant, skip, want_k);
        uint8_t pro[600];
        memcpy(pro, "entity-core-session/1", 21);
        memcpy(pro + 21, f1, ol);
        pro[21 + ol] = want_k;
        ec_session_t *ini = NULL;
        uint8_t m1[2 + 1216];
        size_t l1 = 0;
        ec_session_new_seeded(EC_SESSION_INITIATOR, pro, 21 + ol + 1, X_I, KEM, NULL, &ini);
        ec_session_write_handshake(ini, m1 + 2, 1216, &l1);
        m1[0] = 0x04; m1[1] = 0xC0;
        rc = feed_chunks(r, m1, sizeof m1, variant == 3 ? 1 : 0, NULL);
        blob f2 = take_all(r);
        uint8_t hh[32], hb[32];
        int ok = rc == EC_OK && f2.n == 1155 && f2.p[0] == 0 && f2.p[1] == 0x04 && f2.p[2] == 0x80 &&
                 ec_session_read_handshake(ini, f2.p + 3, 1152) == EC_OK &&
                 ec_session_handshake_hash(ini, hh) == EC_OK && ec_ecs_binding(r, hb) == EC_OK && memcmp(hh, hb, 32) == 0;
        CHECK(ok, "retry variant %d: M1' under P || k, 0x00 || len16 || M2', one binding", variant);
        free(f2.p);
        ec_session_free(ini);
        ec_ecs_free(r);
    }
    /* a wrong M1' length after a retry */
    {
        const char *names[2] = { "Noise_XX_bogus", SUITE };
        uint8_t f1[256];
        size_t o = build_offer(f1, names, 2);
        f1[o++] = 0; f1[o++] = 0;
        f1[o++] = 0x04; f1[o++] = 0xBF; /* 1215 */
        ec_ecs_t *r = NULL;
        ec_ecs_new(EC_SESSION_RESPONDER, &r);
        size_t used = 0;
        int32_t rc = feed_chunks(r, f1, o, 0, &used);
        CHECK(rc == EC_SESSION_FAILED && used == o && ec_ecs_pending(r) == 0,
              "after a retry, an M1' len16 of 1,215 fails at its second byte; the untaken k is discarded");
        ec_ecs_free(r);
    }
    /* none supported: 0xFF */
    for (int bytewise = 0; bytewise < 2; bytewise++) {
        uint8_t f1[64] = { 'E', 'C', 'S', 0x01, 1, 5, 'a', 'b', 'c', 'd', 'e', 0, 3, 9, 9, 9, 0x77 };
        ec_ecs_t *r = NULL;
        ec_ecs_new(EC_SESSION_RESPONDER, &r);
        size_t used = 0;
        int32_t rc = feed_chunks(r, f1, 17, bytewise, &used);
        uint8_t ff = 0;
        size_t fl = 0;
        int32_t st = ST(r);
        ec_ecs_take_output(r, &ff, 1, &fl);
        CHECK(rc == EC_SESSION_FAILED && used == 16 && st == EC_ECS_FAILED && fl == 1 && ff == 0xFF &&
              ec_ecs_pending(r) == 0,
              "no offered suite supported (%s): 0xFF queued after the skipped M1, the handle failed, the byte after it unread",
              bytewise ? "byte at a time" : "one feed");
        ec_ecs_free(r);
    }
}

/* ── 5. malformed flight 1 ──────────────────────────────────────────────── */

typedef struct { const char *name; uint8_t in[160]; size_t n; size_t fail_at; } mcase;

static void malformed(void) {
    printf("## 5. malformed flight 1: each fails at the byte its rule names, with no byte out\n");
    static mcase cases[16];
    size_t nc = 0;
#define ADD(nm, fa, ...) do { const uint8_t b_[] = { __VA_ARGS__ }; cases[nc].name = nm; \
    memcpy(cases[nc].in, b_, sizeof b_); cases[nc].n = sizeof b_; cases[nc].fail_at = fa; nc++; } while (0)
    ADD("an HTTP request line (the first byte differs)", 1, 'G', 'E', 'T', ' ', '/');
    ADD("\"EC\" then 'X' (the third byte differs)", 3, 'E', 'C', 'X', 0x01, 1);
    ADD("version byte 0x02", 4, 'E', 'C', 'S', 0x02, 1);
    ADD("n = 0", 5, 'E', 'C', 'S', 0x01, 0, 1, 'a');
    ADD("n = 17", 5, 'E', 'C', 'S', 0x01, 17, 1, 'a');
    ADD("a name of length 0", 6, 'E', 'C', 'S', 0x01, 1, 0, 'a');
    ADD("a name of length 65", 6, 'E', 'C', 'S', 0x01, 1, 65, 'a');
    ADD("a name byte 0x20 (space)", 8, 'E', 'C', 'S', 0x01, 1, 3, 'a', ' ', 'b');
    ADD("a name byte 0x7F", 7, 'E', 'C', 'S', 0x01, 1, 3, 0x7F, 'a', 'b');
    ADD("a duplicate name (fails at the byte that completes it)", 11, 'E', 'C', 'S', 0x01, 2, 2, 'x', 'y', 2, 'x', 'y', 0);
#undef ADD
    /* the M1-length rules under a supported offer[0] */
    const char *one[1] = { SUITE };
    uint8_t base[64];
    size_t bo = build_offer(base, one, 1);
    const size_t m1lens[3] = { 1215, 1217, 0 };
    for (int k = 0; k < 3; k++) {
        cases[nc].name = k == 0 ? "M1 len16 1,215 under a supported offer[0]" :
                         k == 1 ? "M1 len16 1,217 under a supported offer[0]" : "M1 len16 0 under a supported offer[0]";
        memcpy(cases[nc].in, base, bo);
        cases[nc].in[bo] = (uint8_t)(m1lens[k] >> 8);
        cases[nc].in[bo + 1] = (uint8_t)m1lens[k];
        cases[nc].in[bo + 2] = 0xAA;
        cases[nc].n = bo + 3;
        cases[nc].fail_at = bo + 2;
        nc++;
    }
    for (size_t c = 0; c < nc; c++) {
        for (int bw = 0; bw < 2; bw++) {
            ec_ecs_t *r = NULL;
            ec_ecs_new(EC_SESSION_RESPONDER, &r);
            size_t used = 0;
            int32_t rc = feed_chunks(r, cases[c].in, cases[c].n, bw, &used);
            CHECK(rc == EC_SESSION_FAILED && used == cases[c].fail_at && ec_ecs_pending(r) == 0 &&
                  ST(r) == EC_ECS_FAILED && ec_ecs_want(r) == 0,
                  "%s (%s): fails at byte %zu, nothing queued (consumed %zu)", cases[c].name,
                  bw ? "byte at a time" : "one feed", cases[c].fail_at, used);
            ec_ecs_free(r);
        }
    }
    /* a truncated offer: no failure, nothing queued, more wanted (the caller sees the end) */
    {
        ec_ecs_t *r = NULL;
        ec_ecs_new(EC_SESSION_RESPONDER, &r);
        size_t used = 0;
        int32_t rc = ec_ecs_feed(r, base, 20, &used);
        CHECK(rc == EC_OK && used == 20 && ec_ecs_pending(r) == 0 && ST(r) == 0 && ec_ecs_want(r) == bo - 20,
              "a truncated offer: taken, nothing queued, want = the rest of the name (%zu)", ec_ecs_want(r));
        ec_ecs_free(r);
    }
    /* an M1 of the right length whose ek fails FIPS 203's check: fails at M1's last byte */
    {
        ec_ecs_t *r = NULL, *i = NULL;
        ec_ecs_new(EC_SESSION_RESPONDER, &r);
        ec_ecs_new(EC_SESSION_INITIATOR, &i);
        blob f1 = take_all(i);
        size_t ek0 = bo + 2 + 32;
        f1.p[ek0] = 0x01;
        f1.p[ek0 + 1] = (uint8_t)((f1.p[ek0 + 1] & 0xF0) | 0x0D); /* coefficient 0 = 0xD01 = q */
        size_t used = 0;
        int32_t rc = feed_chunks(r, f1.p, f1.n, 0, &used);
        CHECK(rc == EC_SESSION_FAILED && used == f1.n && ec_ecs_pending(r) == 0,
              "an M1 whose ek fails the FIPS 203 §7.2 check: fails at M1's last byte, no byte out");
        free(f1.p);
        ec_ecs_free(r);
        ec_ecs_free(i);
    }
}

/* ── 6. flight 2 and transport refusals ─────────────────────────────────── */

static size_t raw_ct(const uint8_t k[32], uint64_t n, const uint8_t *pt, size_t pt_len, uint8_t *t) {
    uint8_t nonce[12] = { 0 };
    unsigned long long cl = 0;
    for (int b = 0; b < 8; b++) nonce[4 + b] = (uint8_t)(n >> (8 * b));
    crypto_aead_chacha20poly1305_ietf_encrypt(t + 2, &cl, pt, pt_len, NULL, 0, NULL, nonce, k);
    t[0] = (uint8_t)(cl >> 8);
    t[1] = (uint8_t)cl;
    return (size_t)cl + 2;
}

static void refusals(void) {
    printf("## 6. flight 2 and transport refusals\n");
    const uint8_t statuses[4] = { 0x01, 0x0F, 0xFF, 0x7E };
    for (int s = 0; s < 4; s++) {
        ec_ecs_t *i = NULL;
        ec_ecs_new(EC_SESSION_INITIATOR, &i);
        uint8_t b[3] = { statuses[s], 0x04, 0x80 };
        size_t used = 0;
        int32_t rc = ec_ecs_feed(i, b, 3, &used);
        CHECK(rc == EC_SESSION_FAILED && used == 1 && ec_ecs_pending(i) == 0,
              "initiator: flight 2 opening 0x%02X fails at its first byte; its untaken flight 1 is discarded", statuses[s]);
        ec_ecs_free(i);
    }
    {
        ec_ecs_t *i = NULL;
        ec_ecs_new(EC_SESSION_INITIATOR, &i);
        uint8_t b[4] = { 0x00, 0x04, 0x7F, 0x00 }; /* 1151 */
        size_t used = 0;
        CHECK(ec_ecs_feed(i, b, 4, &used) == EC_SESSION_FAILED && used == 3, "initiator: an M2 len16 of 1,151 fails at its second byte");
        ec_ecs_free(i);
    }
    {
        ec_ecs_t *i = NULL, *r = NULL;
        ec_ecs_new(EC_SESSION_INITIATOR, &i);
        ec_ecs_new(EC_SESSION_RESPONDER, &r);
        pump(i, r, 0);
        blob f2 = take_all(r);
        f2.p[3 + 100] ^= 0x01; /* inside the encrypted ML-KEM ciphertext */
        size_t used = 0;
        CHECK(feed_chunks(i, f2.p, f2.n, 0, &used) == EC_SESSION_FAILED && used == f2.n && ST(i) == EC_ECS_FAILED,
              "initiator: a tampered M2 fails at its last byte (all of M2 processed)");
        free(f2.p);
        ec_ecs_free(i);
        ec_ecs_free(r);
    }
    /* transport: short len16, tag failure, unknown type, CLOSE with a body, CLOSE mid-frame */
    ec_ecs_t *i = NULL, *r = NULL;
    uint8_t k1[32], k2[32];
    {
        /* the keys of a seeded pair, from a raw §4.7 session with the same seeds and prologue */
        const char *one[1] = { SUITE };
        uint8_t pro[128];
        memcpy(pro, "entity-core-session/1", 21);
        size_t ol = build_offer(pro + 21, one, 1);
        ec_session_t *si = NULL, *sr = NULL;
        uint8_t m1[1216], m2[1152];
        size_t l = 0;
        ec_session_new_seeded(EC_SESSION_INITIATOR, pro, 21 + ol, X_I, KEM, NULL, &si);
        ec_session_new_seeded(EC_SESSION_RESPONDER, pro, 21 + ol, X_R, NULL, COINS, &sr);
        ec_session_write_handshake(si, m1, sizeof m1, &l);
        ec_session_read_handshake(sr, m1, sizeof m1);
        ec_session_write_handshake(sr, m2, sizeof m2, &l);
        ec_session_read_handshake(si, m2, sizeof m2);
        CHECK(ec_session_test_split_keys(si, k1, k2) == EC_OK, "split keys of the seeded pair (raw §4.7)");
        ec_session_free(si);
        ec_session_free(sr);
    }
    struct { const char *name; uint8_t pt[8]; size_t ptl; int short_len; int tamper; } tc[] = {
        { "a len16 of 16 fails at its second byte", { 0 }, 0, 1, 0 },
        { "a message that fails its tag", { 1, 'a' }, 2, 0, 1 },
        { "an unknown type (0x03)", { 3 }, 1, 0, 0 },
        { "an unknown type (0x00)", { 0, 'z' }, 2, 0, 0 },
        { "a CLOSE with a body", { 2, 0 }, 2, 0, 0 },
        { "a CLOSE mid-frame (after DATA 00 00 00 05 'ab')", { 2 }, 1, 0, 0 },
    };
    for (size_t c = 0; c < sizeof tc / sizeof tc[0]; c++) {
        CHECK(seeded_pair(&i, &r, 0) == 0, "seeded pair for: %s", tc[c].name);
        uint8_t t[64];
        size_t tl, used = 0;
        uint64_t nonce = 0;
        if (c == 5) {
            const uint8_t d[8] = { 1, 0, 0, 0, 5, 'a', 'b' };
            tl = raw_ct(k1, nonce++, d, 7, t);
            feed_chunks(r, t, tl, 0, NULL);
        }
        if (tc[c].short_len) {
            t[0] = 0; t[1] = 16; t[2] = 0;
            tl = 3;
        } else {
            tl = raw_ct(k1, nonce, tc[c].pt, tc[c].ptl, t);
            if (tc[c].tamper) t[tl - 1] ^= 0x80;
        }
        int32_t rc = feed_chunks(r, t, tl, 0, &used);
        size_t expect_used = tc[c].short_len ? 2 : tl;
        CHECK(rc == EC_SESSION_FAILED && used == expect_used && ST(r) == (EC_ECS_ESTABLISHED | EC_ECS_FAILED) &&
              ec_ecs_readable(r) == 0, "transport: %s -> EC_SESSION_FAILED at byte %zu, nothing readable", tc[c].name, used);
        ec_ecs_free(i);
        ec_ecs_free(r);
    }
    /* control: the same crafting, well-formed, is accepted (the keys are the session's) */
    CHECK(seeded_pair(&i, &r, 0) == 0, "seeded pair for the control");
    {
        uint8_t t[64], got[8];
        const uint8_t d[8] = { 1, 0, 0, 0, 2, 'o', 'k' };
        size_t tl = raw_ct(k1, 0, d, 7, t);
        size_t used = 0;
        int ok = ec_ecs_feed(r, t, tl, &used) == EC_OK && read_all(r, got, 8) == 6;
        const uint8_t cl[1] = { 2 };
        tl = raw_ct(k1, 1, cl, 1, t);
        ok = ok && ec_ecs_feed(r, t, tl, &used) == EC_OK && (ST(r) & EC_ECS_CLOSE_RECEIVED);
        CHECK(ok, "control: a crafted DATA frame then a crafted CLOSE at its boundary are accepted");
    }
    ec_ecs_free(i);
    ec_ecs_free(r);
}

/* ── 7. read mark, output in pieces, want, misuse ───────────────────────── */

static void marks_and_misuse(void) {
    printf("## 7. §4.10(g) read mark, output in pieces, want, caller errors\n");
    ec_ecs_t *i = NULL, *r = NULL;
    CHECK(pair(&i, &r, 0) == 0, "a pair");
    uint64_t base = ec_ecs_fed(r);
    CHECK(base == 1268 && ec_ecs_read_mark(r) == base, "after the exchange the mark is the exchange (1268)");
    uint8_t a[104], b[54], got[200];
    memset(a, 0x11, sizeof a); memset(b, 0x22, sizeof b);
    frame(a, a + 4, 100);
    frame(b, b + 4, 50);
    ec_ecs_write(i, a, sizeof a); /* message A: 2 + 17 + 104 = 123 */
    ec_ecs_write(i, b, sizeof b); /* message B: 2 + 17 + 54 = 73 */
    pump(i, r, 0);
    CHECK(ec_ecs_fed(r) == base + 123 + 73 && ec_ecs_read_mark(r) == base, "fed counts both messages; the mark has not moved");
    ec_ecs_read(r, got, 50, &(size_t){0});
    CHECK(ec_ecs_read_mark(r) == base + 123 - 54, "50 of A's 104 read: mark = through A, less A's 54 unread");
    ec_ecs_read(r, got, 54, &(size_t){0});
    CHECK(ec_ecs_read_mark(r) == base + 123, "all of A read: mark = through A, none of B");
    ec_ecs_read(r, got, 10, &(size_t){0});
    CHECK(ec_ecs_read_mark(r) == base + 123 + 73 - 44, "10 of B read: mark = through B, less B's 44 unread");
    /* one message carrying both frames */
    uint8_t ab[158];
    memcpy(ab, a, 104); memcpy(ab + 104, b, 54);
    ec_ecs_read(r, got, 200, &(size_t){0});
    uint64_t base2 = ec_ecs_fed(r);
    ec_ecs_write(i, ab, sizeof ab); /* 2 + 17 + 158 = 177 */
    pump(i, r, 0);
    ec_ecs_read(r, got, 104, &(size_t){0});
    CHECK(ec_ecs_read_mark(r) == base2 + 177 - 54,
          "one message carrying frames A and B, A read: through the message and its tag, none of B's bytes");
    ec_ecs_read(r, got, 200, &(size_t){0});
    /* output taken in pieces */
    uint8_t big[5000];
    for (size_t k = 0; k < sizeof big; k++) big[k] = (uint8_t)k;
    frame(big, big + 4, (uint32_t)(sizeof big - 4));
    ec_ecs_write(i, big, sizeof big);
    size_t pend = ec_ecs_pending(i), sum = 0, gl = 0;
    uint8_t piece[333], *all = (uint8_t *)malloc(pend);
    while (ec_ecs_take_output(i, piece, sizeof piece, &gl) == EC_OK && gl) {
        memcpy(all + sum, piece, gl);
        sum += gl;
    }
    uint8_t back[5000];
    CHECK(sum == pend && ec_ecs_pending(i) == 0 && feed_chunks(r, all, sum, 0, NULL) == EC_OK &&
          read_all(r, back, sizeof back) == sizeof big && memcmp(back, big, sizeof big) == 0,
          "output taken 333 bytes at a time is the same stream");
    free(all);
    /* fed_whole: the floor while a frame is unfinished — a message being received does not count yet */
    {
        uint64_t f0 = ec_ecs_fed(r);
        CHECK(ec_ecs_fed_whole(r) == f0, "fed_whole = fed between messages");
        ec_ecs_write(i, a, sizeof a); /* 123 bytes */
        blob m = take_all(i);
        size_t u2 = 0;
        ec_ecs_feed(r, m.p, 1, &u2);
        int ok1 = ec_ecs_fed_whole(r) == f0 && ec_ecs_fed(r) == f0 + 1;
        ec_ecs_feed(r, m.p + 1, 50, &u2);
        ok1 = ok1 && ec_ecs_fed_whole(r) == f0 && ec_ecs_fed(r) == f0 + 51;
        ec_ecs_feed(r, m.p + 51, m.n - 52, &u2);
        ok1 = ok1 && ec_ecs_fed_whole(r) == f0 && ec_ecs_readable(r) == 0;
        ec_ecs_feed(r, m.p + m.n - 1, 1, &u2);
        ok1 = ok1 && ec_ecs_fed_whole(r) == f0 + 123 && ec_ecs_readable(r) == 104;
        CHECK(ok1, "fed_whole holds through a message's len16 and ciphertext, moves at its last byte");
        free(m.p);
        ec_ecs_read(r, got, 200, &(size_t){0});
        uint64_t mk = ec_ecs_read_mark(r);
        ec_ecs_write(i, NULL, 0);
        ec_ecs_write(i, NULL, 0);
        pump(i, r, 0);
        CHECK(ec_ecs_fed_whole(r) == f0 + 123 + 38 && ec_ecs_read_mark(r) == mk && ec_ecs_readable(r) == 0,
              "two empty DATA messages move fed_whole (38 bytes) and not the read mark: they cannot hold the count still");
    }
    ec_ecs_free(i);
    ec_ecs_free(r);

    /* want through the exchange */
    ec_ecs_new(EC_SESSION_RESPONDER, &r);
    ec_ecs_new(EC_SESSION_INITIATOR, &i);
    size_t u = 0;
    int ok = ec_ecs_want(r) == 1 && ec_ecs_want(i) == 1;
    blob f1 = take_all(i);
    ec_ecs_feed(r, f1.p, 6, &u);
    ok = ok && ec_ecs_want(r) == 44;
    ec_ecs_feed(r, f1.p + 6, 44, &u);
    ok = ok && ec_ecs_want(r) == 2;
    ec_ecs_feed(r, f1.p + 50, 2, &u);
    ok = ok && ec_ecs_want(r) == 1216;
    ec_ecs_feed(r, f1.p + 52, 1000, &u);
    ok = ok && ec_ecs_want(r) == 216 && ec_ecs_fed_whole(r) == ec_ecs_fed(r);
    ec_ecs_feed(r, f1.p + 1052, 216, &u);
    ok = ok && ec_ecs_want(r) == 2;
    CHECK(ok, "want: 1 per prefix byte, then a name's length, a len16's 2, M1's 1216 less what is in, then a record's len16");
    free(f1.p);
    ec_ecs_free(i);
    ec_ecs_free(r);

    /* caller errors */
    size_t used = 7;
    ec_ecs_t *x = (ec_ecs_t *)0;
    CHECK(ec_ecs_new(0, &x) == EC_INVALID_ARGUMENT && x == NULL && ec_ecs_new(3, &x) == EC_INVALID_ARGUMENT &&
          ec_ecs_new(EC_SESSION_INITIATOR, NULL) == EC_INVALID_ARGUMENT, "new: a bad role or a NULL out");
    ec_ecs_new(EC_SESSION_RESPONDER, &r);
    CHECK(ec_ecs_feed(NULL, (const uint8_t *)"E", 1, &used) == EC_INVALID_ARGUMENT && used == 0 &&
          ec_ecs_feed(r, NULL, 1, &used) == EC_INVALID_ARGUMENT && ec_ecs_feed(r, (const uint8_t *)"E", 1, NULL) == EC_INVALID_ARGUMENT &&
          ec_ecs_feed(r, NULL, 0, &used) == EC_OK && used == 0 && ST(r) == 0 && ec_ecs_fed(r) == 0,
          "feed: NULL handle, NULL input with a length, NULL consumed -> EC_INVALID_ARGUMENT, nothing taken; an empty feed is EC_OK");
    CHECK(ec_ecs_state(NULL) == EC_INVALID_ARGUMENT && ec_ecs_fed(NULL) == UINT64_MAX && ec_ecs_read_mark(NULL) == UINT64_MAX &&
          ec_ecs_fed_whole(NULL) == UINT64_MAX &&
          ec_ecs_want(NULL) == 0 && ec_ecs_pending(NULL) == 0 && ec_ecs_readable(NULL) == 0,
          "queries on NULL: state EC_INVALID_ARGUMENT, counters UINT64_MAX, sizes 0");
    CHECK(ec_ecs_take_output(r, NULL, 5, &used) == EC_INVALID_ARGUMENT && ec_ecs_take_output(NULL, NULL, 0, &used) == EC_INVALID_ARGUMENT &&
          ec_ecs_take_output(r, NULL, 0, &used) == EC_OK && used == 0, "take_output: NULL with a capacity, a NULL handle; empty take is EC_OK");
    CHECK(ec_ecs_new_seeded(EC_SESSION_INITIATOR, NULL, KEM, NULL, &x) == EC_INVALID_ARGUMENT &&
          ec_ecs_new_seeded(EC_SESSION_INITIATOR, X_I, NULL, NULL, &x) == EC_INVALID_ARGUMENT &&
          ec_ecs_new_seeded(EC_SESSION_RESPONDER, X_R, NULL, NULL, &x) == EC_INVALID_ARGUMENT,
          "new_seeded: the seeds its role needs are required");
    ec_ecs_free(r);
    ec_ecs_free(NULL);
    CHECK(1, "free(NULL) is a no-op");
}

int main(int argc, char **argv) {
    if (sodium_init() < 0) return 2;
    const char *path = argc > 1 ? argv[1] : "/work/protocol-generator/shared/test-vectors/session/session-vectors.json";
    printf("# ecs framing (C-ABI §4.8 DRAFT) — %s\n", ec_impl_info());
    known_answers(path); /* first: loads the corpus seeds the seeded tests reuse */
    in_memory();
    bytewise();
    retry();
    malformed();
    refusals();
    marks_and_misuse();
    printf("\n# RESULT: %s (%d/%d)\n", n_fail ? "FAIL" : "PASS", n_ok, n_ok + n_fail);
    return n_fail ? 1 : 0;
}
