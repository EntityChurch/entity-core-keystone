/*
 * ecs_framing.c — the DRAFT `ecs` channel framing of the Entity Codec C-ABI
 * (ENTITY-CODEC-C-ABI-V1.md §4.8; prototypes: spec/entitycore_session_draft.h).
 *
 * Sans-IO: the caller feeds received bytes and writes what is queued; this file owns
 * every byte rule of ENTITY-CHANNEL-ECS 1.3 §2–§3 and of the transport messages of
 * ENTITY-CORE-PROTOCOL 0.8.4.11 §4.0, and none of the IO, clocks or bounds' values. The
 * Noise is §4.7's (session.c), called through its exported symbols only.
 *
 * Parsing is a byte-driven state machine: each phase names the element being read and
 * how many bytes complete it (ec_ecs_want). Fixed-width elements (a len16, M1, M2, a
 * ciphertext) are gathered into `acc`; the offer is checked byte by byte so a malformed
 * one fails at the first byte that cannot continue it.
 *
 * EC_TEST_SEEDS: when defined, ec_ecs_new_seeded is compiled (it needs
 * ec_session_new_seeded). export.map localizes it as well.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <sodium.h>

#include "entitycore_codec.h"
#include "entitycore_session_draft.h"

#define ECSF_LABEL "entity-core-session/1"
#define ECSF_LABEL_LEN 21u
#define ECSF_OFFER_MAX_N 16u
#define ECSF_OFFER_MAX_NAME 64u
#define ECSF_SUITE_LEN 44u
#define ECSF_PROLOGUE_MAX (ECSF_LABEL_LEN + 5u + ECSF_OFFER_MAX_N * (1u + ECSF_OFFER_MAX_NAME) + 1u)
#define ECSF_REC_OVERHEAD (2u + EC_SESSION_MIN_CT) /* len16 + type byte + tag */

enum phase {
    /* responder: the offer */
    PH_PREFIX = 0,
    PH_COUNT,
    PH_NAME_LEN,
    PH_NAME,
    /* responder: M1 (under offer[0] or after a retry), or the skipped M1 */
    PH_M1_LEN,
    PH_M1,
    PH_SKIP_LEN,
    PH_SKIP,
    /* initiator: flight 2 */
    PH_STATUS,
    PH_M2_LEN,
    PH_M2,
    /* both: transport messages */
    PH_T_LEN,
    PH_T_CT,
    PH_DONE /* failed, or a CLOSE was received: no more input is taken */
};

/* §1.6 frames over one direction's DATA bytes: length (4, BE) || payload. Followed only
 * to tell whether a CLOSE falls on a frame boundary (§4.0). */
typedef struct {
    uint8_t hdr[4];
    uint8_t hdr_have; /* 1..3 while inside a length prefix */
    uint64_t left;    /* payload bytes still to come */
} frame_pos;

typedef struct {
    uint64_t pt_end; /* cumulative readable-stream offset at this message's end */
    uint64_t in_end; /* ec_ecs_fed at this message's last byte */
} rx_mark;

typedef struct {
    uint8_t *p;
    size_t cap, head, tail; /* live bytes are p[head, tail) */
} bytebuf;

struct ec_ecs {
    int32_t role;
    int phase;
    int established, failed, close_rcvd, close_sent;
    ec_session_t *s;
    uint8_t binding[EC_SESSION_HASH_LEN];

    int seeded;
    uint8_t seed_x[32], seed_kem[64], seed_coins[32];

    /* responder: the prologue as it is read (label || offer [|| k]) */
    uint8_t prologue[ECSF_PROLOGUE_MAX];
    size_t plen;
    size_t prefix_i, n_names, name_i, name_len, name_got;
    size_t name_off[ECSF_OFFER_MAX_N], name_lens[ECSF_OFFER_MAX_N];

    /* the element being gathered */
    uint8_t acc[EC_SESSION_MAX_CT];
    size_t acc_have, acc_need;
    uint64_t skip_left;

    uint64_t fed;
    uint64_t mark;

    bytebuf rx;      /* readable DATA bytes */
    rx_mark *marks;  /* one per buffered non-empty DATA body */
    size_t mcap, mhead, mtail;
    uint64_t pt_in, pt_out;

    frame_pos rxf, txf;
    bytebuf out;     /* queued for the caller to write */
    uint8_t body[EC_SESSION_MAX_CT];
};

/* ── buffers ─────────────────────────────────────────────────────────────────── */

static size_t buf_len(const bytebuf *b) { return b->tail - b->head; }

/* Room for `extra` more bytes at the tail. 0 ok, -1 out of memory (nothing changed). */
static int buf_reserve(bytebuf *b, size_t extra) {
    if (b->head == b->tail) b->head = b->tail = 0;
    if (b->cap - b->tail >= extra) return 0;
    if (b->head) {
        memmove(b->p, b->p + b->head, b->tail - b->head);
        b->tail -= b->head;
        b->head = 0;
        if (b->cap - b->tail >= extra) return 0;
    }
    size_t need = b->tail + extra;
    if (need < extra) return -1;
    size_t ncap = b->cap ? b->cap : 4096;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2) { ncap = need; break; }
        ncap *= 2;
    }
    uint8_t *np = (uint8_t *)malloc(ncap);
    if (!np) return -1;
    if (b->tail) memcpy(np, b->p, b->tail);
    if (b->p) {
        sodium_memzero(b->p, b->cap);
        free(b->p);
    }
    b->p = np;
    b->cap = ncap;
    return 0;
}

static void buf_wipe(bytebuf *b) {
    if (b->p) {
        sodium_memzero(b->p, b->cap);
        free(b->p);
    }
    b->p = NULL;
    b->cap = b->head = b->tail = 0;
}

static size_t buf_take(bytebuf *b, uint8_t *dst, size_t cap) {
    size_t k = buf_len(b);
    if (k > cap) k = cap;
    if (k) {
        memcpy(dst, b->p + b->head, k);
        sodium_memzero(b->p + b->head, k);
        b->head += k;
    }
    if (b->head == b->tail) b->head = b->tail = 0;
    return k;
}

/* ── frame position (§1.6) ───────────────────────────────────────────────────── */

static void frame_advance(frame_pos *f, const uint8_t *p, size_t n) {
    size_t i = 0;
    while (i < n) {
        if (f->left) {
            uint64_t take = n - i;
            if (take > f->left) take = f->left;
            f->left -= take;
            i += (size_t)take;
            continue;
        }
        f->hdr[f->hdr_have++] = p[i++];
        if (f->hdr_have == 4) {
            f->left = ((uint64_t)f->hdr[0] << 24) | ((uint64_t)f->hdr[1] << 16) |
                      ((uint64_t)f->hdr[2] << 8) | (uint64_t)f->hdr[3];
            f->hdr_have = 0;
        }
    }
}

static int frame_at_boundary(const frame_pos *f) { return f->hdr_have == 0 && f->left == 0; }

/* ── failure ─────────────────────────────────────────────────────────────────── */

/* Terminal: drop the session, everything queued and everything buffered. */
static void die(ec_ecs_t *e) {
    ec_session_free(e->s);
    e->s = NULL;
    buf_wipe(&e->rx);
    buf_wipe(&e->out);
    free(e->marks);
    e->marks = NULL;
    e->mcap = e->mhead = e->mtail = 0;
    sodium_memzero(e->acc, sizeof e->acc);
    sodium_memzero(e->body, sizeof e->body);
    sodium_memzero(e->seed_x, sizeof e->seed_x);
    sodium_memzero(e->seed_kem, sizeof e->seed_kem);
    sodium_memzero(e->seed_coins, sizeof e->seed_coins);
    e->failed = 1;
    e->phase = PH_DONE;
}

static int queue(ec_ecs_t *e, const uint8_t *p, size_t n) {
    if (buf_reserve(&e->out, n) != 0) return -1;
    memcpy(e->out.p + e->out.tail, p, n);
    e->out.tail += n;
    return 0;
}

/* ── construction ────────────────────────────────────────────────────────────── */

static int session_create(ec_ecs_t *e, const uint8_t *prologue, size_t plen) {
#ifdef EC_TEST_SEEDS
    if (e->seeded)
        return ec_session_new_seeded(e->role, prologue, plen, e->seed_x, e->seed_kem,
                                     e->seed_coins, &e->s);
#endif
    return ec_session_new(e->role, prologue, plen, &e->s);
}

static int established(ec_ecs_t *e) {
    if (!ec_session_is_established(e->s) ||
        ec_session_handshake_hash(e->s, e->binding) != EC_OK)
        return -1;
    e->established = 1;
    e->mark = e->fed;
    e->phase = PH_T_LEN;
    e->acc_have = 0;
    e->acc_need = 2;
    return 0;
}

static int32_t initiator_start(ec_ecs_t *e) {
    const uint8_t *names[1] = { (const uint8_t *)EC_SESSION_SUITE };
    size_t lens[1] = { ECSF_SUITE_LEN };
    uint8_t offer[5 + 1 + ECSF_SUITE_LEN];
    size_t ol = 0;
    if (ec_offer_encode(names, lens, 1, offer, sizeof offer, &ol) != EC_OK) return EC_INTERNAL_ERROR;
    uint8_t prologue[ECSF_LABEL_LEN + sizeof offer];
    memcpy(prologue, ECSF_LABEL, ECSF_LABEL_LEN);
    memcpy(prologue + ECSF_LABEL_LEN, offer, ol);
    int32_t rc = session_create(e, prologue, ECSF_LABEL_LEN + ol);
    if (rc != EC_OK) return rc;
    uint8_t m1[EC_SESSION_M1_LEN];
    size_t l1 = 0;
    rc = ec_session_write_handshake(e->s, m1, sizeof m1, &l1);
    if (rc != EC_OK || l1 != EC_SESSION_M1_LEN) return rc != EC_OK ? rc : EC_INTERNAL_ERROR;
    uint8_t len16[2] = { (uint8_t)(l1 >> 8), (uint8_t)l1 };
    if (queue(e, offer, ol) || queue(e, len16, 2) || queue(e, m1, l1)) return EC_INTERNAL_ERROR;
    e->phase = PH_STATUS;
    return EC_OK;
}

static int32_t ecs_new_internal(int32_t role, const uint8_t *x, const uint8_t *kem,
                                const uint8_t *coins, ec_ecs_t **out) {
    if (!out) return EC_INVALID_ARGUMENT;
    *out = NULL;
    if (role != EC_SESSION_INITIATOR && role != EC_SESSION_RESPONDER) return EC_INVALID_ARGUMENT;
    ec_ecs_t *e = (ec_ecs_t *)calloc(1, sizeof *e);
    if (!e) return EC_INTERNAL_ERROR;
    e->role = role;
    if (x) {
        e->seeded = 1;
        memcpy(e->seed_x, x, 32);
        if (kem) memcpy(e->seed_kem, kem, 64);
        if (coins) memcpy(e->seed_coins, coins, 32);
    }
    if (role == EC_SESSION_INITIATOR) {
        int32_t rc = initiator_start(e);
        if (rc != EC_OK) {
            ec_ecs_free(e);
            return rc;
        }
    } else {
        memcpy(e->prologue, ECSF_LABEL, ECSF_LABEL_LEN);
        e->plen = ECSF_LABEL_LEN;
        e->phase = PH_PREFIX;
    }
    *out = e;
    return EC_OK;
}

int32_t ec_ecs_new(int32_t role, ec_ecs_t **out) {
    return ecs_new_internal(role, NULL, NULL, NULL, out);
}

#ifdef EC_TEST_SEEDS
int32_t ec_ecs_new_seeded(int32_t role, const uint8_t *x25519_ephemeral32,
                          const uint8_t *mlkem_seed64, const uint8_t *encaps_coins32,
                          ec_ecs_t **out) {
    if (!x25519_ephemeral32) return EC_INVALID_ARGUMENT;
    if (role == EC_SESSION_INITIATOR && !mlkem_seed64) return EC_INVALID_ARGUMENT;
    if (role == EC_SESSION_RESPONDER && !encaps_coins32) return EC_INVALID_ARGUMENT;
    return ecs_new_internal(role, x25519_ephemeral32, mlkem_seed64, encaps_coins32, out);
}
#endif

void ec_ecs_free(ec_ecs_t *e) {
    if (!e) return;
    ec_session_free(e->s);
    buf_wipe(&e->rx);
    buf_wipe(&e->out);
    free(e->marks);
    sodium_memzero(e, sizeof *e);
    free(e);
}

/* ── the exchange ────────────────────────────────────────────────────────────── */

static int offer0_is_suite(const ec_ecs_t *e) {
    return e->name_lens[0] == ECSF_SUITE_LEN &&
           memcmp(e->prologue + e->name_off[0], EC_SESSION_SUITE, ECSF_SUITE_LEN) == 0;
}

/* After a skipped M1: queue k, or 0xFF and fail. 0 continue, -1 failed (0xFF queued). */
static int answer_retry(ec_ecs_t *e) {
    for (size_t i = 1; i < e->n_names; i++) {
        if (e->name_lens[i] == ECSF_SUITE_LEN &&
            memcmp(e->prologue + e->name_off[i], EC_SESSION_SUITE, ECSF_SUITE_LEN) == 0) {
            uint8_t k = (uint8_t)i;
            if (queue(e, &k, 1)) return -2;
            e->prologue[e->plen++] = k; /* P || k */
            e->phase = PH_M1_LEN;
            e->acc_have = 0;
            e->acc_need = 2;
            return 0;
        }
    }
    die(e);
    uint8_t ff = 0xFF;
    if (queue(e, &ff, 1)) return -2;
    return -1;
}

/* M1 is whole: run the responder's half of §4.7 and queue 0x00 || len16 || M2. */
static int responder_m1(ec_ecs_t *e) {
    if (session_create(e, e->prologue, e->plen) != EC_OK) return -1;
    if (ec_session_read_handshake(e->s, e->acc, EC_SESSION_M1_LEN) != EC_OK) return -1;
    uint8_t f2[3 + EC_SESSION_M2_LEN];
    size_t l2 = 0;
    if (ec_session_write_handshake(e->s, f2 + 3, EC_SESSION_M2_LEN, &l2) != EC_OK ||
        l2 != EC_SESSION_M2_LEN)
        return -1;
    f2[0] = 0x00;
    f2[1] = (uint8_t)(l2 >> 8);
    f2[2] = (uint8_t)l2;
    if (queue(e, f2, sizeof f2)) return -2;
    return established(e);
}

/* A transport message is whole in acc[0, acc_need). 0 ok, -1 failed wire, -2 no memory. */
static int transport_message(ec_ecs_t *e) {
    uint8_t type = 0;
    size_t bl = 0;
    if (ec_session_open(e->s, e->acc, e->acc_need, &type, e->body, sizeof e->body, &bl) != EC_OK)
        return -1;
    if (type == EC_SESSION_CLOSE) {
        if (!frame_at_boundary(&e->rxf)) return -1; /* a CLOSE not on a frame boundary */
        e->close_rcvd = 1;
        e->phase = PH_DONE;
        return 0;
    }
    if (bl) {
        if (buf_reserve(&e->rx, bl) != 0) return -2;
        if (e->mtail == e->mcap) {
            if (e->mhead) {
                memmove(e->marks, e->marks + e->mhead, (e->mtail - e->mhead) * sizeof *e->marks);
                e->mtail -= e->mhead;
                e->mhead = 0;
            }
            if (e->mtail == e->mcap) {
                size_t nc = e->mcap ? e->mcap * 2 : 16;
                rx_mark *nm = (rx_mark *)realloc(e->marks, nc * sizeof *nm);
                if (!nm) return -2;
                e->marks = nm;
                e->mcap = nc;
            }
        }
        memcpy(e->rx.p + e->rx.tail, e->body, bl);
        e->rx.tail += bl;
        frame_advance(&e->rxf, e->body, bl);
        sodium_memzero(e->body, bl);
        e->pt_in += bl;
        e->marks[e->mtail].pt_end = e->pt_in;
        e->marks[e->mtail].in_end = e->fed;
        e->mtail++;
    }
    e->acc_have = 0;
    e->acc_need = 2;
    e->phase = PH_T_LEN;
    return 0;
}

/* Gather into acc until acc_need. Returns bytes taken. */
static size_t gather(ec_ecs_t *e, const uint8_t *in, size_t n) {
    size_t k = e->acc_need - e->acc_have;
    if (k > n) k = n;
    memcpy(e->acc + e->acc_have, in, k);
    e->acc_have += k;
    return k;
}

static size_t len16(const ec_ecs_t *e) { return ((size_t)e->acc[0] << 8) | e->acc[1]; }

/* One step over in[0, n): consumes >= 1 byte. Sets *used. 0 ok; -1 a failing wire input
 * (die() already run; *used counts through the failing byte); -2 out of memory. */
static int step(ec_ecs_t *e, const uint8_t *in, size_t n, size_t *used) {
    static const uint8_t prefix[4] = { 'E', 'C', 'S', 0x01 };
    uint8_t b = in[0];
    *used = 1;
    switch (e->phase) {
    case PH_PREFIX:
        if (b != prefix[e->prefix_i]) return -1;
        e->prologue[e->plen++] = b;
        if (++e->prefix_i == 4) e->phase = PH_COUNT;
        return 0;
    case PH_COUNT:
        if (b < 1 || b > ECSF_OFFER_MAX_N) return -1;
        e->prologue[e->plen++] = b;
        e->n_names = b;
        e->name_i = 0;
        e->phase = PH_NAME_LEN;
        return 0;
    case PH_NAME_LEN:
        if (b < 1 || b > ECSF_OFFER_MAX_NAME) return -1;
        e->prologue[e->plen++] = b;
        e->name_len = b;
        e->name_got = 0;
        e->name_off[e->name_i] = e->plen;
        e->name_lens[e->name_i] = b;
        e->phase = PH_NAME;
        return 0;
    case PH_NAME: {
        if (b < 0x21 || b > 0x7E) return -1;
        e->prologue[e->plen++] = b;
        if (++e->name_got < e->name_len) return 0;
        size_t i = e->name_i, off = e->name_off[i], l = e->name_lens[i];
        for (size_t j = 0; j < i; j++)
            if (e->name_lens[j] == l && memcmp(e->prologue + e->name_off[j], e->prologue + off, l) == 0)
                return -1; /* the byte that completes a duplicate */
        if (++e->name_i < e->n_names) {
            e->phase = PH_NAME_LEN;
            return 0;
        }
        e->phase = offer0_is_suite(e) ? PH_M1_LEN : PH_SKIP_LEN;
        e->acc_have = 0;
        e->acc_need = 2;
        return 0;
    }
    case PH_M1_LEN:
    case PH_SKIP_LEN:
    case PH_M2_LEN:
    case PH_T_LEN:
        e->acc[e->acc_have++] = b;
        if (e->acc_have < 2) return 0;
        e->acc_have = 0;
        if (e->phase == PH_M1_LEN) {
            if (len16(e) != EC_SESSION_M1_LEN) return -1;
            e->acc_need = EC_SESSION_M1_LEN;
            e->phase = PH_M1;
        } else if (e->phase == PH_M2_LEN) {
            if (len16(e) != EC_SESSION_M2_LEN) return -1;
            e->acc_need = EC_SESSION_M2_LEN;
            e->phase = PH_M2;
        } else if (e->phase == PH_T_LEN) {
            if (len16(e) < EC_SESSION_MIN_CT) return -1;
            e->acc_need = len16(e);
            e->phase = PH_T_CT;
        } else {
            e->skip_left = len16(e);
            e->phase = PH_SKIP;
            if (e->skip_left == 0) {
                int r = answer_retry(e);
                return r;
            }
        }
        return 0;
    case PH_SKIP: {
        uint64_t k = n;
        if (k > e->skip_left) k = e->skip_left;
        e->skip_left -= k;
        *used = (size_t)k;
        if (e->skip_left == 0) return answer_retry(e);
        return 0;
    }
    case PH_STATUS:
        if (b != 0x00) return -1; /* a k we did not offer, 0xFF, or any other byte */
        e->phase = PH_M2_LEN;
        e->acc_have = 0;
        e->acc_need = 2;
        return 0;
    case PH_M1:
    case PH_M2:
    case PH_T_CT:
        *used = gather(e, in, n);
        if (e->acc_have < e->acc_need) return 0;
        e->fed += *used; /* the message's last byte is in: marks record it */
        {
            int r;
            if (e->phase == PH_M1) r = responder_m1(e);
            else if (e->phase == PH_M2)
                r = (ec_session_read_handshake(e->s, e->acc, EC_SESSION_M2_LEN) == EC_OK)
                        ? established(e) : -1;
            else r = transport_message(e);
            e->fed -= *used; /* feed() adds it back */
            return r;
        }
    default: /* PH_DONE: failed, or anything after a received CLOSE */
        return -1;
    }
}

int32_t ec_ecs_feed(ec_ecs_t *e, const uint8_t *in, size_t in_len, size_t *consumed) {
    if (consumed) *consumed = 0;
    if (!e || !consumed || (!in && in_len)) return EC_INVALID_ARGUMENT;
    if (e->failed) return EC_SESSION_FAILED;
    size_t i = 0;
    while (i < in_len) {
        size_t used = 0;
        int r = step(e, in + i, in_len - i, &used);
        i += used;
        e->fed += used;
        if (r == 0) continue;
        *consumed = i;
        if (r == -1) {
            if (!e->failed) die(e);
            return EC_SESSION_FAILED;
        }
        die(e);
        return EC_INTERNAL_ERROR;
    }
    *consumed = i;
    return EC_OK;
}

/* ── queries ─────────────────────────────────────────────────────────────────── */

size_t ec_ecs_want(const ec_ecs_t *e) {
    if (!e || e->failed) return 0;
    switch (e->phase) {
    case PH_PREFIX: case PH_COUNT: case PH_NAME_LEN: case PH_STATUS: return 1;
    case PH_NAME: return e->name_len - e->name_got;
    case PH_SKIP: return (size_t)e->skip_left;
    case PH_M1_LEN: case PH_SKIP_LEN: case PH_M2_LEN: case PH_T_LEN:
    case PH_M1: case PH_M2: case PH_T_CT: return e->acc_need - e->acc_have;
    default: return 0;
    }
}

size_t ec_ecs_pending(const ec_ecs_t *e) { return e ? buf_len(&e->out) : 0; }

int32_t ec_ecs_take_output(ec_ecs_t *e, uint8_t *out, size_t out_cap, size_t *out_len) {
    if (!e || !out_len || (!out && out_cap)) return EC_INVALID_ARGUMENT;
    *out_len = buf_take(&e->out, out, out_cap);
    return EC_OK;
}

int32_t ec_ecs_state(const ec_ecs_t *e) {
    if (!e) return EC_INVALID_ARGUMENT;
    int32_t f = 0;
    if (e->established) f |= EC_ECS_ESTABLISHED;
    if (e->failed) return f | EC_ECS_FAILED;
    if (e->close_rcvd) f |= EC_ECS_CLOSE_RECEIVED;
    if (e->close_sent) f |= EC_ECS_CLOSE_SENT;
    if (e->established && !frame_at_boundary(&e->rxf)) f |= EC_ECS_RX_MID_FRAME;
    return f;
}

int32_t ec_ecs_binding(const ec_ecs_t *e, uint8_t *out32) {
    if (!e || !out32) return EC_INVALID_ARGUMENT;
    if (e->failed) return EC_SESSION_FAILED;
    if (!e->established) return EC_INVALID_ARGUMENT;
    memcpy(out32, e->binding, EC_SESSION_HASH_LEN);
    return EC_OK;
}

uint64_t ec_ecs_fed(const ec_ecs_t *e) { return e ? e->fed : UINT64_MAX; }

uint64_t ec_ecs_fed_whole(const ec_ecs_t *e) {
    if (!e) return UINT64_MAX;
    /* the bytes of the transport message being received: its len16 so far, or len16 + ct */
    if (e->phase == PH_T_LEN) return e->fed - e->acc_have;
    if (e->phase == PH_T_CT) return e->fed - 2 - e->acc_have;
    return e->fed;
}

uint64_t ec_ecs_read_mark(const ec_ecs_t *e) {
    if (!e) return UINT64_MAX;
    return e->established ? e->mark : e->fed;
}

size_t ec_ecs_readable(const ec_ecs_t *e) { return e ? buf_len(&e->rx) : 0; }

/* ── the byte stream ─────────────────────────────────────────────────────────── */

int32_t ec_ecs_read(ec_ecs_t *e, uint8_t *dst, size_t cap, size_t *got) {
    if (got) *got = 0;
    if (!e || !got || (!dst && cap)) return EC_INVALID_ARGUMENT;
    if (e->failed) return EC_SESSION_FAILED;
    if (!e->established) return EC_INVALID_ARGUMENT;
    size_t k = buf_take(&e->rx, dst, cap);
    if (k) {
        e->pt_out += k;
        while (e->mhead < e->mtail && e->marks[e->mhead].pt_end < e->pt_out) e->mhead++;
        /* the message the last byte read came from */
        const rx_mark *m = &e->marks[e->mhead];
        e->mark = m->in_end - (m->pt_end - e->pt_out);
        if (m->pt_end == e->pt_out) e->mhead++;
        if (e->mhead == e->mtail) e->mhead = e->mtail = 0;
    }
    *got = k;
    return EC_OK;
}

int32_t ec_ecs_write(ec_ecs_t *e, const uint8_t *data, size_t n) {
    if (!e || (!data && n)) return EC_INVALID_ARGUMENT;
    if (e->failed) return EC_SESSION_FAILED;
    if (!e->established || e->close_sent) return EC_INVALID_ARGUMENT;
    /* n = 0 is one empty DATA: well-formed (§4.0), and the only way to produce one. */
    size_t msgs = n ? n / EC_ECS_MAX_DATA_BODY + (n % EC_ECS_MAX_DATA_BODY != 0) : 1;
    if (msgs > (SIZE_MAX - n) / ECSF_REC_OVERHEAD) return EC_INVALID_ARGUMENT;
    if (buf_reserve(&e->out, n + msgs * ECSF_REC_OVERHEAD) != 0) return EC_INTERNAL_ERROR;
    size_t off = 0;
    for (size_t m = 0; m < msgs; m++) {
        size_t k = n - off;
        if (k > EC_ECS_MAX_DATA_BODY) k = EC_ECS_MAX_DATA_BODY;
        size_t ol = 0;
        int32_t rc = ec_session_seal(e->s, EC_SESSION_DATA, n ? data + off : NULL, k, e->out.p + e->out.tail,
                                     e->out.cap - e->out.tail, &ol);
        if (rc != EC_OK) {
            die(e); /* only the nonce bound reaches here: the session is spent */
            return EC_SESSION_FAILED;
        }
        e->out.tail += ol;
        off += k;
    }
    if (n) frame_advance(&e->txf, data, n);
    return EC_OK;
}

int32_t ec_ecs_close(ec_ecs_t *e) {
    if (!e) return EC_INVALID_ARGUMENT;
    if (e->failed) return EC_SESSION_FAILED;
    if (!e->established || e->close_sent || !frame_at_boundary(&e->txf)) return EC_INVALID_ARGUMENT;
    if (buf_reserve(&e->out, ECSF_REC_OVERHEAD) != 0) return EC_INTERNAL_ERROR;
    size_t ol = 0;
    if (ec_session_seal(e->s, EC_SESSION_CLOSE, NULL, 0, e->out.p + e->out.tail,
                        e->out.cap - e->out.tail, &ol) != EC_OK) {
        die(e);
        return EC_SESSION_FAILED;
    }
    e->out.tail += ol;
    e->close_sent = 1;
    return EC_OK;
}
