/*
 * session.c — the §4.0 session layer under test: the shared session corpus
 * (protocol-generator/shared/test-vectors/session/session-vectors.json) replayed from both
 * ends with the SEEDED copy of the codec C-ABI's session, and the `ecs` channel this peer
 * runs (src/ecs.c over the RELEASE copy) driven over a socketpair: the exchange, the
 * offer's retry and 0xFF, the malformed-offer close, §4.10(g)'s byte bound, a frame
 * spanning transport messages, CLOSE, and the no-byte failures (a tampered message,
 * anything after CLOSE). Built under ASan/LSan/UBSan.
 *
 *   session-bin [path/to/session-vectors.json]
 * SPDX-License-Identifier: Apache-2.0
 */
#include "ecs.h"

#include "ecs_seeded_names.h"
#include "entitycore_session_draft.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int g_pass = 0, g_fail = 0;

static void check(const char *name, bool ok)
{
    if (ok) { g_pass++; } else { g_fail++; }
    printf("  [%s] %s\n", ok ? "PASS" : "FAIL", name);
}

/* ── a minimal reader for the corpus: hex strings by (section, key) ─────────────── */

static char *slurp(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { return NULL; }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *b = malloc((size_t)n + 1);
    if (b && fread(b, 1, (size_t)n, f) != (size_t)n) { free(b); b = NULL; }
    if (b) { b[n] = 0; }
    fclose(f);
    return b;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') { return c - '0'; }
    if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
    if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
    return -1;
}

/* The string value of `"key":` at or after `from`; *end past it. Hex-decoded. */
static uint8_t *hex_after(const char *from, const char *key, size_t *len, const char **end)
{
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\"", key);
    const char *k = strstr(from, pat);
    if (!k) { return NULL; }
    const char *q = strchr(k + strlen(pat), '"');
    if (!q) { return NULL; }
    q++;
    const char *e = strchr(q, '"');
    if (!e || (e - q) % 2) { return NULL; }
    size_t n = (size_t)(e - q) / 2;
    uint8_t *out = malloc(n ? n : 1);
    for (size_t i = 0; out && i < n; i++) {
        int hi = hexval(q[2 * i]), lo = hexval(q[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(out); return NULL; }
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    *len = n;
    if (end) { *end = e + 1; }
    return out;
}

static uint8_t *hex_in(const char *doc, const char *section, const char *key, size_t *len)
{
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\"", section);
    const char *s = strstr(doc, pat);
    return s ? hex_after(s, key, len, NULL) : NULL;
}

static bool eqb(const uint8_t *a, size_t al, const uint8_t *b, size_t bl)
{
    return a && b && al == bl && memcmp(a, b, al) == 0;
}

/* ── vector replay ──────────────────────────────────────────────────────────────── */

typedef struct pair { ec_session_t *i, *r; } pair;

static bool replay_handshake(const char *doc, const char *section, pair *out)
{
    size_t l_ix, l_rx, l_seed, l_m, l_p, l_m1, l_m2, l_h1, l_h, l_k1, l_k2;
    uint8_t *ix = hex_in(doc, "inputs", "initiator_x25519_private", &l_ix);
    uint8_t *rx = hex_in(doc, "inputs", "responder_x25519_private", &l_rx);
    uint8_t *seed = hex_in(doc, "inputs", "initiator_mlkem768_seed_d_z", &l_seed);
    uint8_t *m = hex_in(doc, "inputs", "responder_encaps_m", &l_m);
    uint8_t *pro = hex_in(doc, section, "prologue", &l_p);
    uint8_t *vm1 = hex_in(doc, section, "m1", &l_m1);
    uint8_t *vm2 = hex_in(doc, section, "m2", &l_m2);
    uint8_t *vh1 = hex_in(doc, section, "h_after_m1", &l_h1);
    uint8_t *vh = hex_in(doc, section, "h", &l_h);
    uint8_t *vk1 = hex_in(doc, section, "k1", &l_k1);
    uint8_t *vk2 = hex_in(doc, section, "k2", &l_k2);
    bool all = ix && rx && seed && m && pro && vm1 && vm2 && vh1 && vh && vk1 && vk2;
    char name[160];
    snprintf(name, sizeof name, "%s: corpus fields present", section);
    check(name, all);
    bool ok = false;
    pair p = { NULL, NULL };
    if (all &&
        ects_session_new_seeded(EC_SESSION_INITIATOR, pro, l_p, ix, seed, NULL, &p.i) == 0 &&
        ects_session_new_seeded(EC_SESSION_RESPONDER, pro, l_p, rx, NULL, m, &p.r) == 0) {
        uint8_t m1[EC_SESSION_M1_LEN], m2[EC_SESSION_M2_LEN], h1[32], h1r[32], hi[32], hr[32];
        uint8_t k1[32], k2[32], k1r[32], k2r[32];
        size_t l1 = 0, l2 = 0;
        bool a = ects_session_write_handshake(p.i, m1, sizeof m1, &l1) == 0 && eqb(m1, l1, vm1, l_m1);
        snprintf(name, sizeof name, "%s: initiator M1 = corpus m1 (1216 bytes)", section);
        check(name, a);
        bool b = ects_session_handshake_hash(p.i, h1) == 0 && eqb(h1, 32, vh1, l_h1) &&
                 ects_session_read_handshake(p.r, vm1, l_m1) == 0 &&
                 ects_session_handshake_hash(p.r, h1r) == 0 && eqb(h1r, 32, vh1, l_h1);
        snprintf(name, sizeof name, "%s: responder reads corpus m1; h_after_m1 at both ends", section);
        check(name, b);
        bool c = ects_session_write_handshake(p.r, m2, sizeof m2, &l2) == 0 && eqb(m2, l2, vm2, l_m2);
        snprintf(name, sizeof name, "%s: responder M2 = corpus m2 (1152 bytes)", section);
        check(name, c);
        bool d = ects_session_read_handshake(p.i, vm2, l_m2) == 0 &&
                 ects_session_handshake_hash(p.i, hi) == 0 && ects_session_handshake_hash(p.r, hr) == 0 &&
                 eqb(hi, 32, vh, l_h) && eqb(hr, 32, vh, l_h);
        snprintf(name, sizeof name, "%s: initiator reads corpus m2; binding value h at both ends", section);
        check(name, d);
        bool e = ec_session_test_split_keys(p.i, k1, k2) == 0 && ec_session_test_split_keys(p.r, k1r, k2r) == 0 &&
                 eqb(k1, 32, vk1, l_k1) && eqb(k2, 32, vk2, l_k2) && eqb(k1r, 32, vk1, l_k1) && eqb(k2r, 32, vk2, l_k2);
        snprintf(name, sizeof name, "%s: Split() keys k1 (initiator->responder), k2", section);
        check(name, e);
        ok = a && b && c && d && e;
    }
    free(ix); free(rx); free(seed); free(m); free(pro); free(vm1); free(vm2);
    free(vh1); free(vh); free(vk1); free(vk2);
    if (out && ok) {
        *out = p;
    } else {
        ects_session_free(p.i);
        ects_session_free(p.r);
    }
    return ok;
}

static void replay_vectors(const char *doc)
{
    printf("Corpus replay (session-vectors.json):\n");
    size_t lo = 0, lp = 0;
    uint8_t *offer = hex_in(doc, "inputs", "offer", &lo);
    uint8_t *pro = hex_in(doc, "handshake", "prologue", &lp);
    uint8_t *rpro = NULL;
    size_t lr = 0;
    rpro = hex_in(doc, "retry_k1", "prologue", &lr);
    check("prologue = \"entity-core-session/1\" || offer",
          offer && pro && lp == 21 + lo && memcmp(pro, "entity-core-session/1", 21) == 0 &&
          memcmp(pro + 21, offer, lo) == 0);
    check("retry prologue = prologue || k (0x01)",
          rpro && pro && lr == lp + 1 && memcmp(rpro, pro, lp) == 0 && rpro[lp] == 0x01);
    uint8_t enc[64];
    size_t el = 0;
    const uint8_t *names[1] = { (const uint8_t *)ECS_SUITE };
    size_t lens[1] = { strlen(ECS_SUITE) };
    check("offer encodes to the corpus offer",
          ects_offer_encode(names, lens, 1, enc, sizeof enc, &el) == 0 && eqb(enc, el, offer, lo));
    free(offer); free(pro); free(rpro);

    (void)replay_handshake(doc, "retry_k1", NULL);
    pair p;
    if (!replay_handshake(doc, "handshake", &p)) { return; }
    /* transport rows, in order, each sealed at its sender and opened at its receiver */
    const char *cur = strstr(doc, "\"transport\"");
    int rows = 0, good = 0;
    while (cur) {
        const char *dir = strstr(cur, "\"dir\"");
        if (!dir) { break; }
        const char *dq = strchr(dir + 5, '"');
        bool i2r = dq && strncmp(dq + 1, "i2r", 3) == 0;
        const char *ty = strstr(dir, "\"type\"");
        int type = ty ? atoi(strchr(ty, ':') + 1) : -1;
        size_t bl = 0, tl = 0;
        const char *after = NULL;
        uint8_t *body = hex_after(dir, "body", &bl, &after);
        uint8_t *t = after ? hex_after(after, "t", &tl, &after) : NULL;
        rows++;
        uint8_t out[256], back[256], gty = 0;
        size_t ol = 0, gl = 0;
        ec_session_t *snd = i2r ? p.i : p.r, *rcv = i2r ? p.r : p.i;
        if (body && t && ects_session_seal(snd, (uint8_t)type, body, bl, out, sizeof out, &ol) == 0 &&
            eqb(out, ol, t, tl) &&
            ects_session_open(rcv, t + 2, tl - 2, &gty, back, sizeof back, &gl) == 0 &&
            gty == type && eqb(back, gl, body, bl)) {
            good++;
        }
        free(body);
        free(t);
        cur = after;
    }
    char name[96];
    snprintf(name, sizeof name, "transport rows: %d/%d = len16 || ChaCha20-Poly1305 (sealed, opened)", good, rows);
    check(name, rows == 7 && good == rows);
    ects_session_free(p.i);
    ects_session_free(p.r);
}

/* ── the channel over a socketpair ────────────────────────────────────────────── */

typedef struct acc { int fd; uint64_t limit; int rc; ecs_chan *ch; } acc;

static void *accept_thread(void *arg)
{
    acc *a = arg;
    a->rc = ecs_accept(a->fd, a->limit, ec_mono_ms() + 5000, &a->ch);
    return NULL;
}

static void *connect_thread(void *arg)
{
    acc *a = arg;
    a->rc = ecs_connect(a->fd, ec_mono_ms() + 5000, &a->ch);
    return NULL;
}

typedef struct sender_args { ecs_chan *ch; const uint8_t *data; size_t n; int rc; } sender_args;

static void *sender_thread(void *arg)
{
    sender_args *a = arg;
    /* the §1.6 length prefix of the frame the data is: a CLOSE may only follow a whole
     * frame (§4.0), and the channel refuses to send one mid-frame */
    const uint8_t pre[4] = { (uint8_t)(a->n >> 24), (uint8_t)(a->n >> 16), (uint8_t)(a->n >> 8), (uint8_t)a->n };
    a->rc = ecs_send(a->ch, pre, 4, a->data, a->n);
    return NULL;
}

static int sp[2];

static void pair_open(void) { socketpair(AF_UNIX, SOCK_STREAM, 0, sp); }
static void pair_close(void) { close(sp[0]); close(sp[1]); }

static void channel_roundtrip(void)
{
    printf("The ecs channel (socketpair):\n");
    pair_open();
    acc r = { sp[0], 64 * 1024, -2, NULL }, i = { sp[1], 0, -2, NULL };
    pthread_t tr, ti;
    pthread_create(&tr, NULL, accept_thread, &r);
    pthread_create(&ti, NULL, connect_thread, &i);
    pthread_join(tr, NULL);
    pthread_join(ti, NULL);
    check("exchange completes at both ends", r.rc == 0 && i.rc == 0);
    if (r.rc != 0 || i.rc != 0) { ecs_free(r.ch); ecs_free(i.ch); pair_close(); return; }
    check("both ends compute one binding value (C-0)", memcmp(ecs_binding(r.ch), ecs_binding(i.ch), 32) == 0);
    check("§4.10(g): the exchange is counted (offer + M1 = 1,268 bytes)", ecs_in_bytes(r.ch) == 50 + 2 + 1216);
    check("§4.10(g): before any read the count is the exchange", ecs_pre_bytes(r.ch) == 50 + 2 + 1216);
    /* a 200,000-byte write spans four DATA messages; the reader sees one byte stream */
    size_t n = 200000;
    uint8_t *big = malloc(n), *got = malloc(n);
    for (size_t k = 0; k < n; k++) { big[k] = (uint8_t)(k * 7); }
    ecs_set_in_limit(r.ch, 0);   /* established: §4.10(g) no longer applies */
    sender_args sa = { i.ch, big, n, -1 };
    pthread_t ts;
    pthread_create(&ts, NULL, sender_thread, &sa);
    const uint8_t pre[4] = { (uint8_t)(n >> 24), (uint8_t)(n >> 16), (uint8_t)(n >> 8), (uint8_t)n };
    uint8_t h[4];
    size_t g = 0;
    bool rd = true;
    while (g < 4 && rd) { ssize_t k = ecs_recv(r.ch, h + g, 4 - g); rd = k > 0; g += k > 0 ? (size_t)k : 0; }
    g = 0;
    while (g < n && rd) { ssize_t k = ecs_recv(r.ch, got + g, n - g); rd = k > 0; g += k > 0 ? (size_t)k : 0; }
    pthread_join(ts, NULL);
    bool sent = sa.rc == 0;
    check("a frame spans transport messages (C-5): 4 + 200,000 bytes delivered whole",
          sent && rd && memcmp(h, pre, 4) == 0 && memcmp(got, big, n) == 0);
    free(big);
    free(got);
    ecs_send_close(i.ch);
    uint8_t one;
    check("CLOSE ends the direction: recv 0, close_received",
          ecs_recv(r.ch, &one, 1) == 0 && ecs_close_received(r.ch) && !ecs_failed(r.ch));
    check("a write after our own CLOSE is refused", ecs_send(i.ch, NULL, 0, &one, 1) != 0);
    /* the other direction still runs, then a tampered message fails with no byte */
    bool back = ecs_send(r.ch, NULL, 0, (const uint8_t *)"ok", 2) == 0;
    uint8_t b2[2];
    check("the other direction still delivers", back && ecs_recv(i.ch, b2, 2) == 2 && memcmp(b2, "ok", 2) == 0);
    ecs_free(r.ch);
    ecs_free(i.ch);
    pair_close();
}

/* responder answers a raw driver: returns the first byte it writes (or -1 for none) */
static void raw_offer_cases(void)
{
    /* an offer naming an unsupported suite first and ours second: retry k = 1 */
    {
        pair_open();
        acc r = { sp[0], 64 * 1024, -2, NULL };
        pthread_t tr;
        pthread_create(&tr, NULL, accept_thread, &r);
        const char *bogus = "Noise_XX_bogus";
        uint8_t f1[256];
        size_t o = 0;
        memcpy(f1, "ECS\x01", 4); o = 4;
        f1[o++] = 2;
        f1[o++] = (uint8_t)strlen(bogus); memcpy(f1 + o, bogus, strlen(bogus)); o += strlen(bogus);
        f1[o++] = (uint8_t)strlen(ECS_SUITE); memcpy(f1 + o, ECS_SUITE, strlen(ECS_SUITE)); o += strlen(ECS_SUITE);
        size_t offer_len = o;
        f1[o++] = 0; f1[o++] = 10;
        memset(f1 + o, 0xAB, 10); o += 10;              /* M1 under offer[0], skipped */
        (void)!write(sp[1], f1, o);
        uint8_t k = 0;
        bool got_k = read(sp[1], &k, 1) == 1 && k == 0x01;
        check("an unsupported offer[0]: M1 skipped by its len16, retry k = 1", got_k);
        /* M1' under offer[1], prologue P || k */
        uint8_t pro[300];
        memcpy(pro, "entity-core-session/1", 21);
        memcpy(pro + 21, f1, offer_len);
        pro[21 + offer_len] = 0x01;
        ec_session_t *ini = NULL;
        uint8_t m1[2 + EC_SESSION_M1_LEN], m2h[3], m2[EC_SESSION_M2_LEN];
        size_t l1 = 0;
        bool ok = got_k && ects_session_new(EC_SESSION_INITIATOR, pro, 21 + offer_len + 1, &ini) == 0 &&
                  ects_session_write_handshake(ini, m1 + 2, EC_SESSION_M1_LEN, &l1) == 0;
        if (ok) {
            m1[0] = (uint8_t)(l1 >> 8); m1[1] = (uint8_t)l1;
            (void)!write(sp[1], m1, 2 + l1);
            size_t g = 0;
            while (g < 3) { ssize_t z = read(sp[1], m2h + g, 3 - g); if (z <= 0) { break; } g += (size_t)z; }
            ok = g == 3 && m2h[0] == 0x00 && ((size_t)m2h[1] << 8 | m2h[2]) == EC_SESSION_M2_LEN;
            g = 0;
            while (ok && g < sizeof m2) { ssize_t z = read(sp[1], m2 + g, sizeof m2 - g); if (z <= 0) { break; } g += (size_t)z; }
            ok = ok && g == sizeof m2 && ects_session_read_handshake(ini, m2, sizeof m2) == 0;
        }
        pthread_join(tr, NULL);
        uint8_t hh[32];
        check("the retried exchange completes under P || k, one binding value",
              ok && r.rc == 0 && ects_session_handshake_hash(ini, hh) == 0 && memcmp(hh, ecs_binding(r.ch), 32) == 0);
        ects_session_free(ini);
        ecs_free(r.ch);
        pair_close();
    }
    /* no offered suite supported: 0xFF, then close */
    {
        pair_open();
        acc r = { sp[0], 64 * 1024, -2, NULL };
        pthread_t tr;
        pthread_create(&tr, NULL, accept_thread, &r);
        uint8_t f1[64] = { 'E', 'C', 'S', 0x01, 1, 5, 'a', 'b', 'c', 'd', 'e', 0, 3, 9, 9, 9 };
        (void)!write(sp[1], f1, 16);
        pthread_join(tr, NULL);
        uint8_t b = 0;
        check("no offered suite supported: 0xFF, then close", r.rc != 0 && read(sp[1], &b, 1) == 1 && b == 0xFF);
        pair_close();
    }
    /* a stream that is not this protocol: refused at the first byte, no byte sent */
    {
        pair_open();
        acc r = { sp[0], 64 * 1024, -2, NULL };
        pthread_t tr;
        pthread_create(&tr, NULL, accept_thread, &r);
        (void)!write(sp[1], "GET / HTTP/1.1\r\n", 16);
        pthread_join(tr, NULL);
        shutdown(sp[0], SHUT_RDWR);
        uint8_t b;
        check("an HTTP request line: closed with no byte", r.rc != 0 && read(sp[1], &b, 1) == 0);
        pair_close();
    }
    /* a malformed offer (a duplicate name): closed with no byte */
    {
        pair_open();
        acc r = { sp[0], 64 * 1024, -2, NULL };
        pthread_t tr;
        pthread_create(&tr, NULL, accept_thread, &r);
        uint8_t f1[] = { 'E', 'C', 'S', 0x01, 2, 1, 'x', 1, 'x' };
        (void)!write(sp[1], f1, sizeof f1);
        pthread_join(tr, NULL);
        shutdown(sp[0], SHUT_RDWR);
        uint8_t b;
        check("a duplicate suite name: closed with no byte", r.rc != 0 && read(sp[1], &b, 1) == 0);
        pair_close();
    }
    /* §4.10(g): a bound below the exchange's cost fails the exchange */
    {
        pair_open();
        acc r = { sp[0], 1000, -2, NULL }, i = { sp[1], 0, -2, NULL };
        pthread_t tr, ti;
        pthread_create(&tr, NULL, accept_thread, &r);
        pthread_create(&ti, NULL, connect_thread, &i);
        pthread_join(tr, NULL);
        shutdown(sp[0], SHUT_RDWR);
        pthread_join(ti, NULL);
        check("§4.10(g): 1,268 bytes past a 1,000-byte bound -> no session", r.rc != 0 && i.rc != 0);
        ecs_free(i.ch);
        ecs_free(r.ch);
        pair_close();
    }
}

static void no_byte_failures(void)
{
    /* a tampered transport message fails the session (no byte) */
    pair_open();
    acc r = { sp[0], 0, -2, NULL }, i = { sp[1], 0, -2, NULL };
    pthread_t tr, ti;
    pthread_create(&tr, NULL, accept_thread, &r);
    pthread_create(&ti, NULL, connect_thread, &i);
    pthread_join(tr, NULL);
    pthread_join(ti, NULL);
    if (r.rc == 0 && i.rc == 0) {
        uint8_t junk[2 + 17] = { 0, 17 };
        memset(junk + 2, 0x5A, 17);
        (void)!write(sp[1], junk, sizeof junk);
        uint8_t b;
        check("a message that fails its tag: recv -1 (no byte), the session is dead",
              ecs_recv(r.ch, &b, 1) == -1 && ecs_failed(r.ch));
        uint8_t shortm[2] = { 0, 5 };
        (void)!write(sp[0], shortm, 2);
        check("a length below 17: the session is dead", ecs_recv(i.ch, &b, 1) == -1);
    } else {
        check("exchange for the no-byte cases", false);
    }
    ecs_free(r.ch);
    ecs_free(i.ch);
    pair_close();
}

int main(int argc, char **argv)
{
    const char *path = argc > 1 ? argv[1]
                                : "../shared/test-vectors/session/session-vectors.json";
    char *doc = slurp(path);
    check("session corpus readable", doc != NULL);
    if (doc) { replay_vectors(doc); }
    free(doc);
    channel_roundtrip();
    raw_offer_cases();
    no_byte_failures();
    printf("\nSESSION: %s (%d/%d)\n", g_fail ? "FAIL" : "PASS", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
