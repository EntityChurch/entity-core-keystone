/*
 * ecs.c — the `ecs` channel (ENTITY-CHANNEL-ECS 1.3 §2–§3) over the codec C-ABI session.
 * See ecs.h. Translated from the python peer's session.py EcsChannel (the closest
 * lineage); the Noise itself is the C-ABI's (session.c), not re-implemented here.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "ecs.h"

#include "entitycore_session_draft.h"

#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define PROLOGUE_LABEL "entity-core-session/1"
#define OFFER_MAX_N    16
#define OFFER_MAX_NAME 64

struct ecs_chan {
    int fd;
    ec_session_t *s;
    uint8_t binding[32];
    uint64_t in_bytes;
    uint64_t in_limit;          /* 0 = none */
    uint64_t deadline_ms;       /* 0 = none */
    uint8_t *buf;               /* delivered, unconsumed plaintext */
    size_t buf_off, buf_len;
    bool close_received, truncated, failed;
    pthread_mutex_t wlock;      /* encrypt-and-write is one step under one lock (ECS §3) */
    bool send_closed;
    uint8_t *wbuf;              /* 2 + 65535 */
};

uint64_t ec_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static ecs_chan *chan_new(int fd, uint64_t in_limit, uint64_t deadline_ms)
{
    ecs_chan *ch = calloc(1, sizeof(*ch));
    if (!ch) { return NULL; }
    ch->wbuf = malloc(2 + 65535);
    if (!ch->wbuf) { free(ch); return NULL; }
    ch->fd = fd;
    ch->in_limit = in_limit;
    ch->deadline_ms = deadline_ms;
    pthread_mutex_init(&ch->wlock, NULL);
    return ch;
}

void ecs_free(ecs_chan *ch)
{
    if (!ch) { return; }
    ec_session_free(ch->s);
    pthread_mutex_destroy(&ch->wlock);
    free(ch->buf);
    free(ch->wbuf);
    free(ch);
}

const uint8_t *ecs_binding(const ecs_chan *ch) { return ch->binding; }
uint64_t ecs_in_bytes(const ecs_chan *ch) { return ch->in_bytes; }
size_t ecs_buffered(const ecs_chan *ch) { return ch->buf_len - ch->buf_off; }
void ecs_set_in_limit(ecs_chan *ch, uint64_t in_limit) { ch->in_limit = in_limit; }
void ecs_set_deadline(ecs_chan *ch, uint64_t deadline_ms) { ch->deadline_ms = deadline_ms; }
bool ecs_close_received(const ecs_chan *ch) { return ch->close_received; }
bool ecs_failed(const ecs_chan *ch) { return ch->failed; }

/* ── raw socket IO, counted ───────────────────────────────────────────────────── */

/* Read exactly n bytes. 1 = done; 0 = the transport ended first; -1 = the session
 * failed (the byte bound passed, the deadline passed). Reads only up to the bound: one
 * byte past it is the failure (§4.10(g)). */
static int raw_exact(ecs_chan *ch, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        size_t want = n - got;
        if (ch->in_limit && ch->in_bytes + want > ch->in_limit) {
            want = (size_t)(ch->in_limit - ch->in_bytes) + 1;
        }
        if (ch->deadline_ms) {
            uint64_t now = ec_mono_ms();
            if (now >= ch->deadline_ms) { return -1; }
            struct pollfd pfd = { ch->fd, POLLIN, 0 };
            int pr = poll(&pfd, 1, (int)(ch->deadline_ms - now));
            if (pr < 0 && errno == EINTR) { continue; }
            if (pr == 0) { return -1; }
            if (pr < 0) { return 0; }
        }
        ssize_t r = recv(ch->fd, buf + got, want, 0);
        if (r < 0 && errno == EINTR) { continue; }
        if (r <= 0) { return 0; }
        ch->in_bytes += (uint64_t)r;
        if (ch->in_limit && ch->in_bytes > ch->in_limit) { return -1; }
        got += (size_t)r;
    }
    return 1;
}

static int raw_write(ecs_chan *ch, const uint8_t *p, size_t n)
{
    size_t put = 0;
    while (put < n) {
        ssize_t w = send(ch->fd, p + put, n - put, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) { continue; }
        if (w <= 0) { return -1; }
        put += (size_t)w;
    }
    return 0;
}

static int raw_byte(ecs_chan *ch, uint8_t *b) { return raw_exact(ch, b, 1) == 1 ? 0 : -1; }

static int raw_len16(ecs_chan *ch, size_t *out)
{
    uint8_t h[2];
    if (raw_exact(ch, h, 2) != 1) { return -1; }
    *out = ((size_t)h[0] << 8) | h[1];
    return 0;
}

/* ── the exchange (ECS §2) ───────────────────────────────────────────────────── */

static int finish(ecs_chan *ch)
{
    if (!ec_session_is_established(ch->s) ||
        ec_session_handshake_hash(ch->s, ch->binding) != 0) {
        return -1;
    }
    return 0;
}

int ecs_accept(int fd, uint64_t in_limit, uint64_t deadline_ms, ecs_chan **out)
{
    ecs_chan *ch = chan_new(fd, in_limit, deadline_ms);
    if (!ch) { return -1; }
    /* prologue = label || offer as sent [|| k]; at most 21 + 5 + 16*65 + 1 */
    uint8_t prologue[21 + 5 + OFFER_MAX_N * (1 + OFFER_MAX_NAME) + 1];
    size_t pl = 0;
    memcpy(prologue, PROLOGUE_LABEL, 21);
    pl = 21;
    /* the offer, checked byte by byte: refused at the first byte that differs */
    static const uint8_t prefix[4] = { 'E', 'C', 'S', 0x01 };
    for (int i = 0; i < 4; i++) {
        uint8_t b;
        if (raw_byte(ch, &b) != 0 || b != prefix[i]) { goto fail; }
        prologue[pl++] = b;
    }
    uint8_t n;
    if (raw_byte(ch, &n) != 0 || n < 1 || n > OFFER_MAX_N) { goto fail; }
    prologue[pl++] = n;
    size_t name_off[OFFER_MAX_N], name_len[OFFER_MAX_N];
    for (int i = 0; i < n; i++) {
        uint8_t ln;
        if (raw_byte(ch, &ln) != 0 || ln < 1 || ln > OFFER_MAX_NAME) { goto fail; }
        prologue[pl++] = ln;
        if (raw_exact(ch, prologue + pl, ln) != 1) { goto fail; }
        for (size_t j = 0; j < ln; j++) {
            if (prologue[pl + j] < 0x21 || prologue[pl + j] > 0x7E) { goto fail; }
        }
        for (int j = 0; j < i; j++) {
            if (name_len[j] == ln && memcmp(prologue + name_off[j], prologue + pl, ln) == 0) {
                goto fail;   /* a duplicate name */
            }
        }
        name_off[i] = pl;
        name_len[i] = ln;
        pl += ln;
    }
    const size_t slen = strlen(ECS_SUITE);
    if (!(name_len[0] == slen && memcmp(prologue + name_off[0], ECS_SUITE, slen) == 0)) {
        /* Unsupported offer[0]: skip M1 by its len16, then retry under the first offered
         * suite we support, or 0xFF and close. */
        size_t skip;
        if (raw_len16(ch, &skip) != 0) { goto fail; }
        uint8_t tmp[512];
        while (skip) {
            size_t k = skip < sizeof tmp ? skip : sizeof tmp;
            if (raw_exact(ch, tmp, k) != 1) { goto fail; }
            skip -= k;
        }
        int k = -1;
        for (int i = 1; i < n; i++) {
            if (name_len[i] == slen && memcmp(prologue + name_off[i], ECS_SUITE, slen) == 0) {
                k = i;
                break;
            }
        }
        if (k < 0) {
            uint8_t ff = 0xFF;
            raw_write(ch, &ff, 1);
            goto fail;
        }
        uint8_t kb = (uint8_t)k;
        if (raw_write(ch, &kb, 1) != 0) { goto fail; }
        prologue[pl++] = kb;
    }
    size_t m1_len;
    if (raw_len16(ch, &m1_len) != 0 || m1_len != EC_SESSION_M1_LEN) { goto fail; }
    uint8_t m1[EC_SESSION_M1_LEN];
    if (raw_exact(ch, m1, sizeof m1) != 1) { goto fail; }
    if (ec_session_new(EC_SESSION_RESPONDER, prologue, pl, &ch->s) != 0) { goto fail; }
    if (ec_session_read_handshake(ch->s, m1, sizeof m1) != 0) { goto fail; }
    uint8_t m2[3 + EC_SESSION_M2_LEN];
    size_t l2 = 0;
    if (ec_session_write_handshake(ch->s, m2 + 3, EC_SESSION_M2_LEN, &l2) != 0 ||
        l2 != EC_SESSION_M2_LEN) {
        goto fail;
    }
    m2[0] = 0x00;
    m2[1] = (uint8_t)(l2 >> 8);
    m2[2] = (uint8_t)l2;
    if (raw_write(ch, m2, sizeof m2) != 0 || finish(ch) != 0) { goto fail; }
    *out = ch;
    return 0;
fail:
    ecs_free(ch);
    return -1;
}

int ecs_connect(int fd, uint64_t deadline_ms, ecs_chan **out)
{
    ecs_chan *ch = chan_new(fd, 0, deadline_ms);
    if (!ch) { return -1; }
    uint8_t offer[5 + 1 + 64];
    size_t ol = 0;
    const uint8_t *names[1] = { (const uint8_t *)ECS_SUITE };
    size_t lens[1] = { strlen(ECS_SUITE) };
    if (ec_offer_encode(names, lens, 1, offer, sizeof offer, &ol) != 0) { goto fail; }
    uint8_t prologue[21 + sizeof offer];
    memcpy(prologue, PROLOGUE_LABEL, 21);
    memcpy(prologue + 21, offer, ol);
    if (ec_session_new(EC_SESSION_INITIATOR, prologue, 21 + ol, &ch->s) != 0) { goto fail; }
    uint8_t f1[sizeof offer + 2 + EC_SESSION_M1_LEN];
    memcpy(f1, offer, ol);
    size_t l1 = 0;
    if (ec_session_write_handshake(ch->s, f1 + ol + 2, EC_SESSION_M1_LEN, &l1) != 0 ||
        l1 != EC_SESSION_M1_LEN) {
        goto fail;
    }
    f1[ol] = (uint8_t)(l1 >> 8);
    f1[ol + 1] = (uint8_t)l1;
    if (raw_write(ch, f1, ol + 2 + l1) != 0) { goto fail; }
    uint8_t status;
    /* A retry to a k we did not offer (we offer one suite), 0xFF, or any other byte. */
    if (raw_byte(ch, &status) != 0 || status != 0x00) { goto fail; }
    size_t m2_len;
    if (raw_len16(ch, &m2_len) != 0 || m2_len != EC_SESSION_M2_LEN) { goto fail; }
    uint8_t m2[EC_SESSION_M2_LEN];
    if (raw_exact(ch, m2, sizeof m2) != 1) { goto fail; }
    if (ec_session_read_handshake(ch->s, m2, sizeof m2) != 0 || finish(ch) != 0) { goto fail; }
    *out = ch;
    return 0;
fail:
    ecs_free(ch);
    return -1;
}

/* ── transport messages (ECS §3, core §4.0) ──────────────────────────────────── */

int ecs_read_message(ecs_chan *ch, uint8_t *type, uint8_t **body, size_t *len)
{
    *body = NULL;
    *len = 0;
    if (ch->failed) { return -1; }
    /* §4.10(g): the bound already passed by what a frame needed fails here; a whole
     * transport message is the unit read before judging, never more. */
    if (ch->in_limit && ch->in_bytes > ch->in_limit) { ch->failed = true; return -1; }
    uint64_t limit = ch->in_limit;
    ch->in_limit = 0;
    int rc;
    uint8_t h[2];
    rc = raw_exact(ch, h, 2);
    if (rc != 1) { goto out; }
    size_t ln = ((size_t)h[0] << 8) | h[1];
    if (ln < EC_SESSION_MIN_CT) { rc = -1; goto out; }
    uint8_t *ct = malloc(ln);
    if (!ct) { rc = -1; goto out; }
    rc = raw_exact(ch, ct, ln);
    if (rc != 1) { free(ct); goto out; }
    uint8_t *b = malloc(ln);   /* body < ct */
    size_t bl = 0;
    uint8_t ty = 0;
    if (!b || ec_session_open(ch->s, ct, ln, &ty, b, ln, &bl) != 0) {
        free(b);
        free(ct);
        rc = -1;
        goto out;
    }
    free(ct);
    if (bl == 0) { free(b); b = NULL; }
    *type = ty;
    *body = b;
    *len = bl;
    rc = 1;
out:
    ch->in_limit = limit;
    if (rc < 0) { ch->failed = true; }
    return rc;
}

ssize_t ecs_recv(ecs_chan *ch, uint8_t *dst, size_t n)
{
    while (ch->buf_off == ch->buf_len) {
        if (ch->failed) { return -1; }
        if (ch->close_received || ch->truncated) { return 0; }
        uint8_t ty;
        uint8_t *b;
        size_t bl;
        int rc = ecs_read_message(ch, &ty, &b, &bl);
        if (rc < 0) { return -1; }
        if (rc == 0) { ch->truncated = true; return 0; }
        if (ty == ECS_CLOSE) { free(b); ch->close_received = true; return 0; }
        if (bl == 0) { continue; }   /* an empty DATA body is well-formed */
        free(ch->buf);
        ch->buf = b;
        ch->buf_off = 0;
        ch->buf_len = bl;
    }
    size_t k = ch->buf_len - ch->buf_off;
    if (k > n) { k = n; }
    memcpy(dst, ch->buf + ch->buf_off, k);
    ch->buf_off += k;
    return (ssize_t)k;
}

static int seal_write(ecs_chan *ch, uint8_t type, const uint8_t *body, size_t len)
{
    size_t ol = 0;
    if (ec_session_seal(ch->s, type, body, len, ch->wbuf, 2 + 65535, &ol) != 0) { return -1; }
    return raw_write(ch, ch->wbuf, ol);
}

int ecs_send(ecs_chan *ch, const uint8_t *pre, size_t pre_len, const uint8_t *data, size_t n)
{
    pthread_mutex_lock(&ch->wlock);
    int rc = 0;
    if (ch->send_closed) { rc = -1; goto out; }
    /* gather pre || data into DATA bodies of at most ECS_MAX_BODY */
    uint8_t *chunk = malloc(ECS_MAX_BODY);
    if (!chunk) { rc = -1; goto out; }
    size_t total = pre_len + n, off = 0;
    do {
        size_t k = total - off;
        if (k > ECS_MAX_BODY) { k = ECS_MAX_BODY; }
        size_t from_pre = off < pre_len ? pre_len - off : 0;
        if (from_pre > k) { from_pre = k; }
        if (from_pre) { memcpy(chunk, pre + off, from_pre); }
        if (k > from_pre) { memcpy(chunk + from_pre, data + (off + from_pre - pre_len), k - from_pre); }
        if (seal_write(ch, ECS_DATA, chunk, k) != 0) { rc = -1; break; }
        off += k;
    } while (off < total);
    free(chunk);
out:
    pthread_mutex_unlock(&ch->wlock);
    return rc;
}

void ecs_send_close(ecs_chan *ch)
{
    pthread_mutex_lock(&ch->wlock);
    if (!ch->send_closed) {
        ch->send_closed = true;
        (void)seal_write(ch, ECS_CLOSE, NULL, 0);
    }
    pthread_mutex_unlock(&ch->wlock);
}
