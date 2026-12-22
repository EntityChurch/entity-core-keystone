/*
 * ecs.c — the `ecs` channel over a socket: thin glue over the codec C-ABI's sans-IO
 * framing (ENTITY-CODEC-C-ABI-V1.md §4.8, ec_ecs_*; compiled in place by
 * src/ecs_session.c). Every byte rule of ENTITY-CHANNEL-ECS 1.3 §2–§3 and of core §4.0's
 * transport messages is the library's. This file owns what the library leaves to its
 * caller: the socket, the deadlines (§4.10 (f), (i)), the value of §4.10 (g)'s bound, and
 * the locking.
 *
 * Locks: `slock` around every ec_ecs_* call, never held across a socket operation;
 * `wlock` from a seal until its bytes are written, so encrypt-and-write is one step and
 * the wire carries the messages in nonce order (ECS §3). The reader feeds under `slock`
 * only, so a writer blocked on a full socket never stalls it.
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

#define CHUNK 65536u

struct ecs_chan {
    int fd;
    ec_ecs_t *e;
    uint8_t binding[32];
    uint64_t in_limit;          /* 0 = none */
    uint64_t deadline_ms;       /* 0 = none */
    bool truncated;             /* the transport ended without a CLOSE */
    bool failed;                /* a deadline, the byte bound, or the socket */
    bool send_closed;
    pthread_mutex_t slock;
    pthread_mutex_t wlock;
    uint8_t *rbuf;              /* the reader's socket buffer (CHUNK) */
};

uint64_t ec_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static ecs_chan *chan_new(int fd, int32_t role, uint64_t in_limit, uint64_t deadline_ms)
{
    ecs_chan *ch = calloc(1, sizeof(*ch));
    if (!ch) { return NULL; }
    ch->rbuf = malloc(CHUNK);
    if (!ch->rbuf || ec_ecs_new(role, &ch->e) != 0) {
        free(ch->rbuf);
        free(ch);
        return NULL;
    }
    ch->fd = fd;
    ch->in_limit = in_limit;
    ch->deadline_ms = deadline_ms;
    pthread_mutex_init(&ch->slock, NULL);
    pthread_mutex_init(&ch->wlock, NULL);
    return ch;
}

void ecs_free(ecs_chan *ch)
{
    if (!ch) { return; }
    ec_ecs_free(ch->e);
    pthread_mutex_destroy(&ch->slock);
    pthread_mutex_destroy(&ch->wlock);
    free(ch->rbuf);
    free(ch);
}

/* Queries take the state lock; the handle is not locked by the library. */
static void lock(const ecs_chan *ch) { pthread_mutex_lock(&((ecs_chan *)ch)->slock); }
static void unlock(const ecs_chan *ch) { pthread_mutex_unlock(&((ecs_chan *)ch)->slock); }

const uint8_t *ecs_binding(const ecs_chan *ch) { return ch->binding; }
uint64_t ecs_in_bytes(const ecs_chan *ch) { lock(ch); uint64_t v = ec_ecs_fed(ch->e); unlock(ch); return v; }
uint64_t ecs_pre_bytes(const ecs_chan *ch) { lock(ch); uint64_t v = ec_ecs_read_mark(ch->e); unlock(ch); return v; }
size_t ecs_buffered(const ecs_chan *ch) { lock(ch); size_t v = ec_ecs_readable(ch->e); unlock(ch); return v; }
void ecs_set_in_limit(ecs_chan *ch, uint64_t in_limit) { ch->in_limit = in_limit; }
void ecs_set_deadline(ecs_chan *ch, uint64_t deadline_ms) { ch->deadline_ms = deadline_ms; }
static int32_t state(const ecs_chan *ch) { lock(ch); int32_t v = ec_ecs_state(ch->e); unlock(ch); return v; }
bool ecs_close_received(const ecs_chan *ch) { return (state(ch) & EC_ECS_CLOSE_RECEIVED) != 0; }
bool ecs_failed(const ecs_chan *ch) { return ch->failed || (state(ch) & EC_ECS_FAILED) != 0; }

/* ── the socket ──────────────────────────────────────────────────────────────── */

/* Up to `cap` bytes. >0 read; 0 the transport ended; -1 the deadline passed. */
static ssize_t raw_read(ecs_chan *ch, uint8_t *buf, size_t cap)
{
    for (;;) {
        if (ch->deadline_ms) {
            uint64_t now = ec_mono_ms();
            if (now >= ch->deadline_ms) { return -1; }
            struct pollfd pfd = { ch->fd, POLLIN, 0 };
            int pr = poll(&pfd, 1, (int)(ch->deadline_ms - now));
            if (pr < 0 && errno == EINTR) { continue; }
            if (pr == 0) { return -1; }
            if (pr < 0) { return 0; }
        }
        ssize_t r = recv(ch->fd, buf, cap, 0);
        if (r < 0 && errno == EINTR) { continue; }
        return r < 0 ? 0 : r;
    }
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

/* Take everything queued (under slock), then write it (not under slock). */
static int flush(ecs_chan *ch)
{
    pthread_mutex_lock(&ch->slock);
    size_t n = ec_ecs_pending(ch->e), got = 0;
    uint8_t *buf = n ? malloc(n) : NULL;
    if (n && buf) { ec_ecs_take_output(ch->e, buf, n, &got); }
    pthread_mutex_unlock(&ch->slock);
    if (n && !buf) { return -1; }
    int rc = got ? raw_write(ch, buf, got) : 0;
    free(buf);
    return rc;
}

/* Read once from the socket and feed it. 1 fed; 0 the transport ended; -1 failed (the
 * library refused the input, a deadline, or the bound).
 *
 * §4.10(g) is judged BEFORE the read, on the count's floor: every byte through the last
 * whole transport message (all of the exchange before establishment). The bytes of a
 * message still arriving are not judged until it is whole, because the first
 * authenticate may end inside it and its later bytes do not count; so the rest of that
 * message is always read. Judging every byte fed instead failed core P4-a/P4-b (an
 * authenticate pipelined with 192 KiB in one 65,537-byte message). */
static bool over_bound(ecs_chan *ch)
{
    if (!ch->in_limit) { return false; }
    lock(ch);
    uint64_t floor = ec_ecs_fed_whole(ch->e);
    unlock(ch);
    return floor > ch->in_limit;
}

static int pull(ecs_chan *ch)
{
    if (over_bound(ch)) { return -1; }
    ssize_t r = raw_read(ch, ch->rbuf, CHUNK);
    if (r < 0) { ch->failed = true; return -1; }
    if (r == 0) { ch->truncated = true; return 0; }
    size_t used = 0;
    lock(ch);
    int32_t rc = ec_ecs_feed(ch->e, ch->rbuf, (size_t)r, &used);
    unlock(ch);
    return rc == 0 ? 1 : -1;
}

/* ── the exchange (ECS §2): the library frames it; this moves the bytes ──────── */

static int established(ecs_chan *ch)
{
    return (state(ch) & EC_ECS_ESTABLISHED) != 0;
}

static int exchange(ecs_chan *ch)
{
    while (!established(ch)) {
        int p = pull(ch);
        /* Every byte of the exchange counts (§4.10(g)), and what follows M1 in the same
         * read precedes the first authenticate: judged before M2 is written. */
        if (p > 0 && over_bound(ch)) { return -1; }
        /* What was queued goes out: a retry's k, 0x00 || len16 || M2, or 0xFF. */
        if (flush(ch) != 0 || p <= 0) { return -1; }
    }
    return ec_ecs_binding(ch->e, ch->binding) == 0 ? 0 : -1;
}

int ecs_accept(int fd, uint64_t in_limit, uint64_t deadline_ms, ecs_chan **out)
{
    ecs_chan *ch = chan_new(fd, EC_SESSION_RESPONDER, in_limit, deadline_ms);
    if (!ch) { return -1; }
    if (exchange(ch) != 0) { ecs_free(ch); return -1; }
    *out = ch;
    return 0;
}

int ecs_connect(int fd, uint64_t deadline_ms, ecs_chan **out)
{
    ecs_chan *ch = chan_new(fd, EC_SESSION_INITIATOR, 0, deadline_ms);
    if (!ch) { return -1; }
    /* flight 1 (one suite offered, never narrowed) is queued by ec_ecs_new */
    if (flush(ch) != 0 || exchange(ch) != 0) { ecs_free(ch); return -1; }
    *out = ch;
    return 0;
}

/* ── the byte stream ─────────────────────────────────────────────────────────── */

ssize_t ecs_recv(ecs_chan *ch, uint8_t *dst, size_t n)
{
    for (;;) {
        size_t got = 0;
        pthread_mutex_lock(&ch->slock);
        int32_t rc = ec_ecs_read(ch->e, dst, n, &got);
        int32_t st = ec_ecs_state(ch->e);
        pthread_mutex_unlock(&ch->slock);
        if (rc != 0 || ch->failed) { return -1; }
        if (got) { return (ssize_t)got; }
        if (st & EC_ECS_CLOSE_RECEIVED) { return 0; }
        if (ch->truncated) { return 0; }
        int p = pull(ch);
        if (p < 0) { ch->failed = true; return -1; }
        if (p == 0) { return 0; }
    }
}

int ecs_drain(ecs_chan *ch)
{
    uint8_t sink[4096];
    for (;;) {
        size_t got = 0;
        pthread_mutex_lock(&ch->slock);
        do { got = 0; ec_ecs_read(ch->e, sink, sizeof sink, &got); } while (got);
        int32_t st = ec_ecs_state(ch->e);
        pthread_mutex_unlock(&ch->slock);
        if (st & EC_ECS_FAILED) { return -1; }
        if (st & EC_ECS_CLOSE_RECEIVED) { return 1; }
        int p = pull(ch);
        if (p <= 0) { return p; }
    }
}

/* Seal under slock, write under wlock: one frame's messages are contiguous. */
static int seal_and_write(ecs_chan *ch, const uint8_t *data, size_t n, bool close_after)
{
    pthread_mutex_lock(&ch->slock);
    int32_t rc = close_after ? ec_ecs_close(ch->e) : ec_ecs_write(ch->e, data, n);
    size_t pend = ec_ecs_pending(ch->e), got = 0;
    uint8_t *buf = pend ? malloc(pend) : NULL;
    if (buf) { ec_ecs_take_output(ch->e, buf, pend, &got); }
    pthread_mutex_unlock(&ch->slock);
    int w = (rc == 0 && got) ? raw_write(ch, buf, got) : -1;
    free(buf);
    return rc == 0 && w == 0 ? 0 : -1;
}

int ecs_send(ecs_chan *ch, const uint8_t *pre, size_t pre_len, const uint8_t *data, size_t n)
{
    uint8_t *all = malloc(pre_len + n ? pre_len + n : 1);
    if (!all) { return -1; }
    if (pre_len) { memcpy(all, pre, pre_len); }
    if (n) { memcpy(all + pre_len, data, n); }
    pthread_mutex_lock(&ch->wlock);
    int rc = ch->send_closed ? -1 : seal_and_write(ch, all, pre_len + n, false);
    pthread_mutex_unlock(&ch->wlock);
    free(all);
    return rc;
}

void ecs_send_close(ecs_chan *ch)
{
    pthread_mutex_lock(&ch->wlock);
    if (!ch->send_closed) {
        ch->send_closed = true;
        (void)seal_and_write(ch, NULL, 0, true);
    }
    pthread_mutex_unlock(&ch->wlock);
}
