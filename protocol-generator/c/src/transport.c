/*
 * transport.c — L4 TCP transport: listener + dialer, one reader thread per connection,
 * §6.11 request_id demux (a hashtable<request_id, condvar-slot> — the reader signals the
 * waiting outbound dispatch via a pthread_cond_t), §4.8 inbound-concurrent-with-outbound
 * dispatch (an inbound EXECUTE is serviced on its OWN dispatch thread so the reader keeps
 * reading + a handler-originated outbound does not block it), §7b TCP_NODELAY on every
 * connection socket, and a per-connection write mutex serializing the shared stream.
 *
 * Concurrency model (profile [concurrency]): pthreads. One reader thread per connection;
 * a blocking recv only blocks that connection's own thread (the Swift cooperative-pool-
 * starvation trap is sidestepped structurally). The demux table maps request_id → a slot
 * carrying the arriving response envelope; the outbound caller parks on the slot's
 * condvar until the reader fills it (or the connection closes).
 *
 * Framing (§1.6): a 4-byte big-endian length prefix then the CBOR envelope payload. The
 * length is checked against EC_MAX_FRAME (16 MiB) BEFORE the body is read (§4.10(a) →
 * 413/clean close; we close on an over-limit prefix).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "transport.h"
#include "wire.h"
#include "capability.h"   /* ec_now_ms */
#include "ecs.h"
#include "handshake.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <errno.h>
#include <time.h>   /* nanosleep — accept() resource-exhaustion backoff */
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdatomic.h>

/* The session ended on a rule that sends no byte (§4.0): a failure of the binding's
 * protection, a malformed transport message, a frame cut by a CLOSE. Internal only. */
#define EC_ERR_SESSION_DEAD ((ec_status)-101)

/* §4.10 (g) — bytes received before establishment, the binding's exchange included. */
#define PRE_ESTABLISHMENT_BYTES (64u * 1024u)
/* §4.10 (f) — time from accept to the decision on the session's first `authenticate`. */
#define AUTHENTICATE_DEADLINE_MS 10000u
/* §4.2 — the declared deadline that ends a refused session's drain, counted from the
 * decision on the `authenticate`, the refusal's write and the CLOSE included. */
#define REFUSED_DRAIN_DEADLINE_MS 10000u
/* §4.0 Close — how long an ending session waits to answer what it admitted. */
#define CLOSE_DRAIN_MS 30000u
/* §4.10 (i) — a dialer's time to a verified `authenticate` response, as ONE deadline. */
#define DIAL_DEADLINE_MS 10000u

/* ── conn helpers ────────────────────────────────────────────────────────────── */

void ec_conn_init(ec_conn *c)
{
    memset(c, 0, sizeof(*c));
    pthread_mutex_init(&c->lock, NULL);
}

void ec_conn_destroy(ec_conn *c)
{
    free(c->remote_peer_id);
    ec_entity_unref(c->remote_peer);
    pthread_mutex_destroy(&c->lock);
}

/* ── request_id demux slot ───────────────────────────────────────────────────── */

typedef struct demux_slot {
    char *request_id;
    uint8_t name[33];           /* §3.3: the name of the envelope this caller wrote */
    bool have_name;
    ec_envelope *response;      /* filled by the reader (+1 ref) */
    bool filled;
    pthread_cond_t cv;
    struct demux_slot *next;
} demux_slot;

struct ec_io {
    int fd;
    ecs_chan *ch;                   /* the session channel (owned); NULL until established */
    const ec_identity *signer;      /* signs every response this end writes (§3.3) */
    pthread_mutex_t write_lock;     /* serialize the shared stream (§4.8) */
    pthread_mutex_t demux_lock;     /* guards the slot list */
    demux_slot *slots;              /* request_id → slot */
    bool closed;
    int out_counter;
    pthread_mutex_t out_lock;
    /* The connection this io serves (borrowed; its remote_peer is the session's peer,
     * recorded at authenticate before any response can be awaited): §3.3's caller test
     * verifies a response's signature under that identity. */
    const ec_conn *conn;
    /* Responses discarded by §3.3's caller test, or answering nothing awaited. */
    atomic_ulong discarded;
};

ec_status ec_io_new(int fd, ec_io **out)
{
    ec_io *io = calloc(1, sizeof(*io));
    if (!io) {
        close(fd);
        return EC_ERR_OOM;
    }
    io->fd = fd;
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));  /* §7b */
    pthread_mutex_init(&io->write_lock, NULL);
    pthread_mutex_init(&io->demux_lock, NULL);
    pthread_mutex_init(&io->out_lock, NULL);
    *out = io;
    return EC_OK;
}

void ec_io_close(ec_io *io)
{
    if (!io) {
        return;
    }
    pthread_mutex_lock(&io->demux_lock);
    io->closed = true;
    /* wake every parked outbound waiter */
    for (demux_slot *s = io->slots; s; s = s->next) {
        pthread_cond_signal(&s->cv);
    }
    pthread_mutex_unlock(&io->demux_lock);
    /* shutdown forces a blocked recv() to return (a bare close of an fd parked in
     * recv() does not reliably wake it on Linux). */
    shutdown(io->fd, SHUT_RDWR);
}

void ec_io_free(ec_io *io)
{
    if (!io) {
        return;
    }
    close(io->fd);
    ecs_free(io->ch);
    /* drain any leftover slots (should be none after a clean teardown) */
    demux_slot *s = io->slots;
    while (s) {
        demux_slot *next = s->next;
        ec_env_free(s->response);
        pthread_cond_destroy(&s->cv);
        free(s->request_id);
        free(s);
        s = next;
    }
    pthread_mutex_destroy(&io->write_lock);
    pthread_mutex_destroy(&io->demux_lock);
    pthread_mutex_destroy(&io->out_lock);
    free(io);
}

/* ── framed read/write ───────────────────────────────────────────────────────── */

/* Read exactly n bytes from the channel's byte-stream face. `*partial` reports whether
 * ANY byte arrived before the stream ended — the discriminator between an ordinary
 * hangup and a §4.11 truncated frame. Returns EC_OK, EC_ERR_TRUNCATED (the direction
 * ended: a CLOSE or the transport), or EC_ERR_SESSION_DEAD (no byte, §4.0). */
static ec_status read_n_p(ec_io *io, uint8_t *buf, size_t n, bool *partial)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = io->ch ? ecs_recv(io->ch, buf + got, n - got) : -1;
        if (r < 0) {
            return EC_ERR_SESSION_DEAD;
        }
        if (r == 0) {
            if (partial) { *partial = (got > 0); }
            return EC_ERR_TRUNCATED;
        }
        got += (size_t)r;
    }
    return EC_OK;
}

/* Read one frame's payload (caller frees). Returns EC_OK + *out NULL at the end of the
 * direction on a frame boundary; EC_ERR_PAYLOAD_TOO_LARGE on an over-limit prefix;
 * EC_ERR_TRUNCATED on a frame that never completed (a frame cut by a CLOSE is
 * EC_ERR_SESSION_DEAD: §4.0 ends that session with no byte); EC_ERR_SESSION_DEAD. */
static ec_status read_frame(ec_io *io, uint8_t **out, size_t *out_len)
{
    *out_len = 0;
    uint8_t hdr[4];
    bool partial = false;
    ec_status st = read_n_p(io, hdr, 4, &partial);
    if (st == EC_ERR_TRUNCATED) {
        if (partial) {
            return ecs_close_received(io->ch) ? EC_ERR_SESSION_DEAD : EC_ERR_TRUNCATED;
        }
        *out = NULL;
        return EC_OK;            /* the direction ended at a frame boundary */
    }
    if (st != EC_OK) {
        return st;
    }
    uint32_t len = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                   ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
    /* §4.10(a): bound the payload BEFORE buffering the body. The prefix COMPLETED, so
     * *out_len carries the declared length: the body can be discarded (§4.11). */
    if (len > EC_MAX_FRAME) {
        *out_len = len;
        return EC_ERR_PAYLOAD_TOO_LARGE;
    }
    uint8_t *buf = malloc(len ? len : 1);
    if (!buf) {
        return EC_ERR_OOM;
    }
    /* A ZERO-LENGTH frame is COMPLETE, not truncated. */
    if (len) {
        st = read_n_p(io, buf, len, NULL);
        if (st != EC_OK) {
            free(buf);
            if (st == EC_ERR_TRUNCATED && ecs_close_received(io->ch)) {
                return EC_ERR_SESSION_DEAD;
            }
            return st;
        }
    }
    *out = buf;
    *out_len = len;
    return EC_OK;
}

/* Read and DISCARD exactly n bytes of a refused frame's body, holding at most one chunk
 * (§4.10(a)'s allocation bound still binds a body already refused). EC_OK, or the
 * read_n_p status of a stream that ended first. */
static ec_status discard_n(ec_io *io, size_t n)
{
    uint8_t chunk[16384];
    while (n > 0) {
        size_t k = n < sizeof chunk ? n : sizeof chunk;
        ec_status st = read_n_p(io, chunk, k, NULL);
        if (st != EC_OK) { return st; }
        n -= k;
    }
    return EC_OK;
}

/* ── §4.11 pre-admission refusal classification (0.8.2.25) ──────────────────── */

/* The (status, code, message) §4.11 assigns a pre-admission failure's CAUSE.
 *
 * "The frame obligation belongs to the class; the CODE belongs to the cause [MUST]" —
 * a single code for the class would answer an honest caller under the wrong reason and
 * send them to the wrong layer.
 *
 *   connect-auth proof-of-possession      -> 401 authentication_failed  (§4.6/§4.7, h_connect's)
 *   envelope over the configured maximum  -> 413 payload_too_large      (§4.10(a), N14)
 *   resolution integrity (mis-keyed)      -> 400 hash_mismatch          (§5.2a, §1.8)
 *   framing / never becomes an Envelope   -> 400 invalid_request        (§4.7, §4.11)
 *   root is neither EXECUTE nor RESPONSE  -> 400 invalid_request        (§3.3, §4.11 — in dispatch)
 *
 * THE TAG ARM KEEPS `non_canonical_ecf` AND THAT IS DELIBERATE. §4.11 rules that code
 * non-conformant "on the framing arm" and gives its reason in the same sentence:
 * ENTITY-CBOR-ENCODING "defines that code for CBOR tag-policy violations specifically",
 * which that document still MUSTs at decode time (§6.3). The two rows are disjoint by
 * CAUSE rather than in conflict: a tag in a DATA-FIELD position is the policy violation
 * with its own code, while a tag in the envelope shape is a structurally invalid frame
 * — the framing arm. Everything else this decoder calls non-canonical (a non-minimal
 * head, an indefinite length, mis-ordered keys) is genuinely "non-canonical CBOR that
 * never becomes an Envelope" and takes `invalid_request`.
 *
 * The messages are a FIXED TABLE, never a rendered internal error: a wire-visible
 * string must stay ASCII (two peers in this cohort have been killed at runtime by a
 * non-ASCII byte in an encoded string), and nothing here echoes attacker-supplied bytes. */
static void pre_admission_refusal(ec_status st, uint64_t *status_out,
                                  const char **code, const char **message)
{
    *status_out = 400;
    switch ((int)st) {
    case EC_ERR_PAYLOAD_TOO_LARGE:
        *status_out = 413; *code = "payload_too_large";
        *message = "inbound frame exceeds the configured maximum size";
        return;
    case EC_ERR_HASH_MISMATCH:
        *code = "hash_mismatch";
        *message = "an entity was addressed by a hash that does not bind to it";
        return;
    case EC_ERR_NON_CANONICAL_ECF:
    case EC_ERR_TAG_REJECTED:
    case EC_ERR_DUPLICATE_KEY:
        *code = "non_canonical_ecf";
        *message = "the frame decodes as CBOR and is not canonical ECF";
        return;
    case EC_ERR_UNSUPPORTED_HASH_FORMAT:
        *code = "unsupported_content_hash_format";
        *message = "a content_hash names a format this peer does not run";
        return;
    default:   /* framing, truncation, nesting depth, the wrapper, the entity test */
        *code = "invalid_request";
        *message = "frame did not decode into an envelope";
        return;
    }
}

/* Whether a read_frame failure is a REFUSAL owed a coded frame (§4.11) rather than an
 * ordinary end of connection. A closed or reset socket refuses nothing and there is
 * nobody left to answer. OOM is ours, not the caller's, and is not a protocol event. */
static bool framing_refusal(ec_status st)
{
    return st == EC_ERR_PAYLOAD_TOO_LARGE || st == EC_ERR_TRUNCATED;
}

static ec_status write_envelope(ec_io *io, const ec_envelope *env)
{
    uint8_t *payload = NULL;
    size_t plen = 0;
    ec_status st = ec_env_to_wire(env, &payload, &plen);
    if (st != EC_OK) {
        return st;
    }
    uint8_t hdr[4] = {
        (uint8_t)(plen >> 24), (uint8_t)(plen >> 16),
        (uint8_t)(plen >> 8), (uint8_t)plen
    };
    pthread_mutex_lock(&io->write_lock);
    bool ok = io->ch && ecs_send(io->ch, hdr, 4, payload, plen) == 0;
    pthread_mutex_unlock(&io->write_lock);
    free(payload);
    return ok ? EC_OK : EC_ERR_TRUNCATED;
}

/* §3.3 at the responder: the response names the envelope it answers (`request`; NULL for
 * a refusal at or before the receive boundary) and carries the responder's signature over
 * its root in `included`. Translated from the python peer's seal_response. */
static ec_status write_response(ec_io *io, const ec_envelope *env, const uint8_t *req_name)
{
    ec_entity *root = ec_entity_ref(env->root);
    if (req_name && strcmp(root->type, "system/protocol/execute/response") == 0 &&
        root->data && root->data->kind == EC_MAP) {
        ec_value *m = ec_map();
        bool ok = m != NULL;
        for (size_t i = 0; ok && i < root->data->as.map.len; i++) {
            const ec_value *k = root->data->as.map.entries[i].key;
            if (k->kind == EC_TEXT && strcmp((const char *)k->as.bytes.p, "request") == 0) { continue; }
            ec_value *ck = ec_value_clone(k), *cv = ec_value_clone(root->data->as.map.entries[i].val);
            if (!ck || !cv || ec_map_put(m, ck, cv) != EC_OK) { ec_value_free(ck); ec_value_free(cv); ok = false; }
        }
        ec_value *rk = ok ? ec_text("request") : NULL, *rv = ok ? ec_bytes(req_name, 33) : NULL;
        if (!rk || !rv || ec_map_put(m, rk, rv) != EC_OK) { ec_value_free(rk); ec_value_free(rv); ok = false; }
        ec_entity *named = NULL;
        if (!ok) { ec_value_free(m); }
        else if (ec_entity_make_owning(root->type, m, &named) == EC_OK) {
            ec_entity_unref(root);
            root = named;
        }
    }
    ec_envelope *out = NULL;
    ec_status st = ec_env_new(root, &out);
    for (size_t i = 0; st == EC_OK && i < env->included_len; i++) { ec_env_add(out, env->included[i].entity); }
    if (st == EC_OK && io->signer) {
        ec_entity *sig = NULL;
        if (ec_identity_sign(io->signer, root, &sig) == EC_OK) {
            ec_env_add(out, sig);
            ec_entity_unref(sig);
        }
    }
    if (st == EC_OK) { st = write_envelope(io, out); }
    ec_env_free(out);
    ec_entity_unref(root);
    return st;
}

/* ── demux: register / route / wait ──────────────────────────────────────────── */

static demux_slot *demux_register(ec_io *io, const char *request_id, const uint8_t *name)
{
    demux_slot *s = calloc(1, sizeof(*s));
    if (!s) {
        return NULL;
    }
    if (name) { memcpy(s->name, name, 33); s->have_name = true; }
    s->request_id = strdup(request_id ? request_id : "");
    pthread_cond_init(&s->cv, NULL);
    pthread_mutex_lock(&io->demux_lock);
    s->next = io->slots;
    io->slots = s;
    pthread_mutex_unlock(&io->demux_lock);
    return s;
}

static void demux_remove(ec_io *io, demux_slot *slot)
{
    pthread_mutex_lock(&io->demux_lock);
    demux_slot **pp = &io->slots;
    while (*pp) {
        if (*pp == slot) {
            *pp = slot->next;
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&io->demux_lock);
    ec_env_free(slot->response);
    pthread_cond_destroy(&slot->cv);
    free(slot->request_id);
    free(slot);
}

/* §3.3's caller test (0.8.4.11): a response is accepted only when a signature over its ROOT
 * verifies under the identity key of the session's peer, AND its `request` names the
 * envelope this caller wrote under that `request_id`. */
static bool response_accepted(const ec_io *io, const ec_envelope *env, const uint8_t name[33])
{
    size_t n = 0;
    const uint8_t *named = ec_ent_bytes(env->root, "request", &n);
    if (!named || n != 33 || memcmp(named, name, 33) != 0) { return false; }
    const ec_entity *remote = io->conn ? io->conn->remote_peer : NULL;
    if (!remote) { return false; }
    return ec_cap_signature_verifies(env->root->hash, remote->hash, 33, remote, env) != NULL;
}

/* Route a response envelope to its awaiting slot (takes ownership of env). §3.3: routed by
 * `request_id`, accepted only by response_accepted; anything else is DISCARDED and counted,
 * and the call it claims to answer waits on — a forged response must not end a wait it
 * could not answer. BEFORE (until 2026-12-10): any response under a waiting request_id was
 * taken. */
static void demux_route(ec_io *io, ec_envelope *env)
{
    const char *rid = ec_ent_text(env->root, "request_id");
    if (!rid) { rid = ""; }
    pthread_mutex_lock(&io->demux_lock);
    for (demux_slot *s = io->slots; s; s = s->next) {
        if (strcmp(s->request_id, rid) == 0 && !s->filled) {
            if (!s->have_name || !response_accepted(io, env, s->name)) { break; }
            s->response = env;
            s->filled = true;
            pthread_cond_signal(&s->cv);
            pthread_mutex_unlock(&io->demux_lock);
            return;
        }
    }
    pthread_mutex_unlock(&io->demux_lock);
    atomic_fetch_add(&io->discarded, 1);
    ec_env_free(env);            /* failed acceptance, or no waiter: discard */
}

/* Wait for a slot to fill or the connection to close. Returns the response (+1 ref,
 * transferred to the caller) or NULL. */
static ec_envelope *demux_wait(ec_io *io, demux_slot *slot)
{
    pthread_mutex_lock(&io->demux_lock);
    while (!slot->filled && !io->closed) {
        pthread_cond_wait(&slot->cv, &io->demux_lock);
    }
    ec_envelope *resp = slot->response;
    slot->response = NULL;       /* transfer ownership out */
    pthread_mutex_unlock(&io->demux_lock);
    return resp;
}

/* The §6.13(b) outbound primitive (used by the dispatch-outbound seam + the session). */
static ec_envelope *io_outbound(ec_io *io, ec_envelope *request)
{
    const char *rid = ec_ent_text(request->root, "request_id");
    uint8_t name[33];
    demux_slot *slot = ec_env_name(request, name) == EC_OK ? demux_register(io, rid, name) : NULL;
    if (!slot) {
        return NULL;
    }
    if (write_envelope(io, request) != EC_OK) {
        demux_remove(io, slot);
        return NULL;
    }
    ec_envelope *resp = demux_wait(io, slot);
    demux_remove(io, slot);
    return resp;
}

/* Public §6.13(b)/§6.11 reentry primitive (the dispatch-outbound seam). */
ec_envelope *ec_io_outbound(ec_io *io, ec_envelope *request)
{
    return io_outbound(io, request);
}

/* ── reader loop (§6.11 demux + §4.8 inbound dispatch) ───────────────────────── */

/* A DETACHED WORKER MUST NOT OUTLIVE THE STATE IT BORROWS.
 *
 * dispatch_thread runs detached and borrows `conn` and `io`, both of which live
 * INSIDE the connection's serve_state. The reader returns the moment the client
 * closes, and the reaper used to join ONLY the reader and then immediately free
 * that serve_state — so any dispatch still in flight was reading and writing
 * freed memory, and writing to an fd that could already have been recycled by a
 * later accept().
 *
 * Not hypothetical, and not a leak: measured 2026-09-02 on the first cohort
 * census after run-s4.sh started keeping the peer's stderr. `c` aborted with
 * `free(): chunks in smallbin corrupted` at t2_2_connection_churn cycle 30 and
 * took 26 downstream checks with it (756 - 288P/335W/27F). 100 open -> request
 * -> close cycles is a loop that closes the connection MID-DISPATCH by
 * construction; a sequential suite never opens that window.
 *
 * This counter is the same shape the zig peer already carries, and the ordering
 * is the whole of it: reserve BEFORE the spawn (the thread can finish before
 * pthread_create returns), release LAST in the worker (the owner may free
 * everything the instant the count hits zero), and drain before the owner frees.
 */
typedef struct conn_inflight {
    pthread_mutex_t lk;
    pthread_cond_t  cv;
    int n;
} conn_inflight;

static void inflight_init(conn_inflight *b)
{
    pthread_mutex_init(&b->lk, NULL);
    pthread_cond_init(&b->cv, NULL);
    b->n = 0;
}

static void inflight_acquire(conn_inflight *b)
{
    if (!b) { return; }
    pthread_mutex_lock(&b->lk);
    b->n++;
    pthread_mutex_unlock(&b->lk);
}

static void inflight_release(conn_inflight *b)
{
    if (!b) { return; }
    pthread_mutex_lock(&b->lk);
    if (--b->n == 0) { pthread_cond_broadcast(&b->cv); }
    pthread_mutex_unlock(&b->lk);
}

static void inflight_drain(conn_inflight *b)
{
    pthread_mutex_lock(&b->lk);
    while (b->n > 0) { pthread_cond_wait(&b->cv, &b->lk); }
    pthread_mutex_unlock(&b->lk);
}

/* Wait (bounded) until every admitted request has been answered (§4.0 Close). */
static void inflight_drain_until(conn_inflight *b, uint64_t deadline_mono_ms)
{
    pthread_mutex_lock(&b->lk);
    while (b->n > 0) {
        uint64_t now = ec_mono_ms();
        if (now >= deadline_mono_ms) { break; }
        uint64_t left = deadline_mono_ms - now;
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += (time_t)(left / 1000u);
        ts.tv_nsec += (long)((left % 1000u) * 1000000u);
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        pthread_cond_timedwait(&b->cv, &b->lk, &ts);
    }
    pthread_mutex_unlock(&b->lk);
}

static void inflight_destroy(conn_inflight *b)
{
    pthread_mutex_destroy(&b->lk);
    pthread_cond_destroy(&b->cv);
}

typedef struct dispatch_job {
    ec_peer *peer;
    ec_conn *conn;
    ec_io *io;
    ec_envelope *env;            /* owned; freed by the job */
    conn_inflight *busy;         /* NULL on a client session (no reaper frees it) */
} dispatch_job;

static void add_responder_identity(ec_envelope *resp, const ec_entity *root, const ec_entity *session_peer,
                                   ec_entity *me);

static void *dispatch_thread(void *arg)
{
    dispatch_job *j = arg;
    /* Held in a local: the slot is released AFTER `j` is gone, and releasing it
     * may let the owner free everything this thread can still see. */
    conn_inflight *busy = j->busy;
    ec_envelope *resp = NULL;
    uint8_t name[33];
    bool named = ec_env_name(j->env, name) == EC_OK;
    if (ec_peer_dispatch(j->peer, j->conn, j->env, &resp) == EC_OK && resp) {
        add_responder_identity(resp, j->env->root, j->conn->remote_peer, ec_peer_identity(j->peer)->peer_entity);
        write_response(j->io, resp, named ? name : NULL);
        ec_env_free(resp);
    }
    ec_env_free(j->env);
    free(j);
    inflight_release(busy);      /* LAST — nothing borrowed may be touched after */
    return NULL;
}

typedef struct reader_args {
    ec_peer *peer;
    ec_conn *conn;
    ec_io *io;
    conn_inflight *busy;         /* the serve_state's counter; NULL for a client session */
} reader_args;

/* Put the coded EXECUTE_RESPONSE §4.11 (0.8.2.25) requires on the wire for a frame
 * refused BEFORE it becomes an admitted request.
 *
 * "A peer that refuses a frame pre-admission MUST put a coded EXECUTE_RESPONSE on the
 * wire [MUST] — correlated by `request_id` where the id is available, and otherwise as
 * a best-effort coded frame carrying no correlation."
 *
 * §4.9(c)'s deliver-or-signal rule is scoped to "every request the peer ADMITS" and
 * therefore reaches none of these, which is why §4.11 exists. The two non-conformant
 * behaviours it names are SEPARATE failures and this peer had one of each: DROPPING the
 * frame (the un-salvageable arm, which fell through to silence — "the weaker of the two
 * precisely because nothing surfaces it"), and CLOSING with no coded frame (the
 * oversize and truncated arms, which ended reader_loop outright). A bare close is
 * indistinguishable from a network fault (§4.6), and on a multiplexed connection it
 * destroys unrelated ADMITTED requests.
 *
 * AN EMPTY `request_id` IS THE BEST-EFFORT FORM, not a bug: it is what the section
 * prescribes where no id can be recovered, and guessing one would correlate the refusal
 * to somebody else's in-flight request.
 *
 * Best-effort throughout — an OOM here degrades to the silence this exists to remove,
 * which is no worse than the behaviour it replaced. */
static void refuse_pre_admission(ec_io *io, const char *request_id, ec_status cause)
{
    ec_entity *err = NULL, *root = NULL;
    ec_envelope *env = NULL;
    uint64_t status = 400;
    const char *code = NULL, *message = NULL;
    pre_admission_refusal(cause, &status, &code, &message);
    if (ec_error_result(code, message, &err) != EC_OK) {
        return;
    }
    if (ec_make_response(request_id ? request_id : "", status, err, &root) == EC_OK) {
        if (ec_env_new(root, &env) == EC_OK) {
            write_response(io, env, NULL);
            ec_env_free(env);
        }
        ec_entity_unref(root);
    }
    ec_entity_unref(err);
}

/* A coded 400 refusal (`code`) for a frame that PASSED the boundary: it names the envelope
 * by `request` (§4.11). */
/* core 0.8.4.20 §3.3 *The responder's identity* (`-M`): a response that carries `request` and
 * answers a request whose `author` is not the session's peer carries the responder's identity
 * entity in `included` — the `202`, and every refusal from member types on. A refusal judged
 * before member types is the session peer's own. The responder decides from its own state: a
 * request with no readable `author`, or a session with no peer yet, is not another author's. */
static void add_responder_identity(ec_envelope *resp, const ec_entity *root, const ec_entity *session_peer,
                                   ec_entity *me)
{
    size_t n = 0;
    const uint8_t *a = ec_ent_bytes(root, "author", &n);
    if (resp && a && n == 33 && session_peer && me && memcmp(a, session_peer->hash, 33) != 0) {
        (void)ec_env_add(resp, me);
    }
}

/* `session_peer`/`me` are given from member types on (§3.3 *The responder's identity*); NULL before. */
static void refuse_named(ec_io *io, const ec_envelope *env, const char *code, const char *message,
                         const ec_entity *session_peer, ec_entity *me)
{
    uint8_t name[33];
    const char *rid = ec_text_of(ec_ent_field(env->root, "request_id"));
    ec_entity *err = NULL, *root = NULL;
    ec_envelope *out = NULL;
    if (ec_env_name(env, name) == EC_OK && ec_error_result(code, message, &err) == EC_OK &&
        ec_make_response(rid ? rid : "", 400, err, &root) == EC_OK && ec_env_new(root, &out) == EC_OK) {
        add_responder_identity(out, env->root, session_peer, me);
        write_response(io, out, name);
    }
    ec_env_free(out);
    ec_entity_unref(root);
    ec_entity_unref(err);
}

/* §4.11: a refused frame whose root reads as an EXECUTE_RESPONSE is discarded, never
 * answered (§3.3); otherwise the request_id read from it (if text) correlates the
 * refusal. */
static void refuse_frame(ec_io *io, const uint8_t *payload, size_t plen, ec_status cause)
{
    char *rtype = NULL, *uri = NULL, *op = NULL, *rid = NULL;
    ec_peek_frame(payload, plen, &rtype, &uri, &op, &rid);
    if (!(rtype && strcmp(rtype, "system/protocol/execute/response") == 0)) {
        refuse_pre_admission(io, rid ? rid : "", cause);
    }
    free(rtype); free(uri); free(op); free(rid);
}

/* The established session's reader (§6.11 demux + §4.8 inbound dispatch). Returns true
 * when the session ended on a rule that sends no byte (§4.0). */
static bool established_loop(reader_args *ra)
{
    const char *mt_code = NULL;
    for (;;) {
        uint8_t *payload = NULL;
        size_t plen = 0;
        ec_status st = read_frame(ra->io, &payload, &plen);
        if (st == EC_ERR_SESSION_DEAD) {
            return true;
        }
        if (st != EC_OK) {
            /* §4.11 (0.8.4.11): an OVERSIZE frame's prefix COMPLETED, so the stream is still
             * synchronized: the coded frame, then its declared body is discarded and the
             * session keeps serving — "Continuing is therefore the only disposition that is
             * conformant on every connection" (with an admitted request in flight the peer
             * MUST NOT close). A TRUNCATED frame leaves no next boundary: the coded frame,
             * then the loop ends. BEFORE (until 2026-12-10): both ended the loop. */
            if (framing_refusal(st)) {
                refuse_pre_admission(ra->io, "", st);
                if (st == EC_ERR_PAYLOAD_TOO_LARGE) {
                    ec_status ds = discard_n(ra->io, plen);
                    if (ds == EC_OK) { continue; }
                    if (ds == EC_ERR_SESSION_DEAD ||
                        (ds == EC_ERR_TRUNCATED && ecs_close_received(ra->io->ch))) {
                        return true;
                    }
                }
            }
            return false;
        }
        if (!payload) {
            return false;        /* the direction ended at a frame boundary */
        }
        ec_envelope *env = NULL;
        st = ec_env_of_wire(payload, plen, &env);
        if (st != EC_OK) {
            /* A COMPLETE frame the boundary refused: answer it and KEEP SERVING. */
            refuse_frame(ra->io, payload, plen, st);
            free(payload);
            continue;
        }
        free(payload);
        if (strcmp(env->root->type, "system/protocol/execute/response") == 0) {
            demux_route(ra->io, env);   /* takes ownership */
        } else if (strcmp(env->root->type, "system/protocol/execute") != 0) {
            refuse_named(ra->io, env, "invalid_request", "root entity is neither EXECUTE nor EXECUTE_RESPONSE",
                         NULL, NULL);
            ec_env_free(env);
        } else if ((mt_code = ec_member_types_refusal(env->root)) != NULL) {
            refuse_named(ra->io, env, mt_code, "member types",   /* §5.2 step 1a */
                         ra->conn->remote_peer, ec_peer_identity(ra->peer)->peer_entity);
            ec_env_free(env);
        } else {
            /* §4.8: dispatch the inbound EXECUTE on its OWN thread so the reader keeps
             * reading + a handler-originated outbound (§6.13(b)) does not block it. */
            dispatch_job *j = malloc(sizeof(*j));
            if (!j) {
                ec_env_free(env);
                continue;
            }
            j->peer = ra->peer;
            j->conn = ra->conn;
            j->io = ra->io;
            j->env = env;
            j->busy = ra->busy;
            pthread_t t;
            /* BEFORE the spawn, not inside the thread: the worker can run to
             * completion before pthread_create() even returns here. */
            inflight_acquire(ra->busy);
            if (pthread_create(&t, NULL, dispatch_thread, j) == 0) {
                pthread_detach(t);
            } else {
                inflight_release(ra->busy);
                ec_env_free(env);
                free(j);
            }
        }
    }
}

/* The client side's reader: the session is already established by ec_client_dial. */
static void *client_reader(void *arg)
{
    reader_args *ra = arg;
    (void)established_loop(ra);
    ec_io_close(ra->io);
    free(ra);
    return NULL;
}

/* ── server: listener + accept loop ──────────────────────────────────────────── */

struct ec_listener {
    ec_peer *peer;
    int server_fd;
    int port;
    pthread_t accept_thread;
    volatile bool stop;
};

/* per-connection serving state (the reader owns it for the connection's lifetime). */
typedef struct serve_state {
    ec_io *io;
    ec_conn conn;
    pthread_t reader;
    conn_inflight busy;          /* detached dispatch threads borrowing io + conn */
} serve_state;

/* §3.13: a `system/connection` record lives exactly as long as its session, and
 * carries `parameters.channel`. Returns the bound path (caller frees) or NULL. */
static char *record_session(ec_peer *p, const ec_conn *cn, int fd)
{
    static atomic_ulong seq;
    if (!cn->remote_peer_id) { return NULL; }
    unsigned long n = atomic_fetch_add(&seq, 1) + 1;
    char addr[80] = "";
    struct sockaddr_in sa;
    socklen_t sl = sizeof(sa);
    if (getpeername(fd, (struct sockaddr *)&sa, &sl) == 0 && sa.sin_family == AF_INET) {
        char ip[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &sa.sin_addr, ip, sizeof ip)) {
            snprintf(addr, sizeof addr, "%s:%u", ip, (unsigned)ntohs(sa.sin_port));
        }
    }
    ec_value *params = ec_map(), *m = ec_map();
    ec_value *k;
    bool bad = !params || !m;
#define KV(map, key, val) do { k = ec_text(key); ec_value *v_ = (val); \
        if (!k || !v_ || ec_map_put((map), k, v_) != EC_OK) { ec_value_free(k); ec_value_free(v_); bad = true; } } while (0)
    if (!bad) {
        KV(params, "channel", ec_text(cn->channel ? cn->channel : ECS_CHANNEL));
        KV(params, "suite", ec_text(ECS_SUITE));
        KV(params, "protocol_version", ec_text("entity-core/1.0"));
        KV(params, "hash_format", ec_text("ecfv1-sha256"));
        KV(m, "peer_id", ec_text(cn->remote_peer_id));
        KV(m, "transport", ec_text("tcp"));
        KV(m, "address", ec_text(addr));
        KV(m, "status", ec_text("active"));
        KV(m, "established_at", ec_int_u(ec_now_ms()));
        if (!bad) {
            k = ec_text("parameters");
            if (!k || ec_map_put(m, k, params) != EC_OK) { ec_value_free(k); bad = true; }
            else { params = NULL; }
        }
    }
#undef KV
    ec_value_free(params);
    ec_entity *rec = NULL;
    if (bad || ec_entity_make_owning("system/connection", m, &rec) != EC_OK) {
        if (bad) { ec_value_free(m); }
        return NULL;
    }
    size_t plen = strlen(ec_peer_local(p)) + strlen(cn->remote_peer_id) + 64;
    char *path = malloc(plen);
    if (path) {
        snprintf(path, plen, "/%s/system/connection/%s/s%lu", ec_peer_local(p), cn->remote_peer_id, n);
        ec_store_bind(ec_peer_store(p), path, rec);
    }
    ec_entity_unref(rec);
    return path;
}

static void drop_record(ec_peer *p, char *path)
{
    if (path) {
        ec_store_unbind(ec_peer_store(p), path);
        free(path);
    }
}

/* A coded refusal envelope (no `request`), for the pre-establishment `authenticate`. */
static ec_envelope *refusal_envelope(const char *request_id, ec_status cause)
{
    uint64_t status = 400;
    const char *code = NULL, *message = NULL;
    pre_admission_refusal(cause, &status, &code, &message);
    ec_entity *err = NULL, *root = NULL;
    ec_envelope *env = NULL;
    if (ec_error_result(code, message, &err) == EC_OK &&
        ec_make_response(request_id ? request_id : "", status, err, &root) == EC_OK) {
        (void)ec_env_new(root, &env);
    }
    ec_entity_unref(root);
    ec_entity_unref(err);
    return env;
}

/* The responder (§4.0–§4.2, §4.10 (d)(f)(g)): every accepted connection is an `ecs`
 * responder (§4.0a: a listening peer accepts `ecs` over TCP). Translated from the
 * python peer's Listener._serve_session. */
static void *serve_thread(void *arg)
{
    reader_args *ra = arg;
    ec_io *io = ra->io;
    ec_peer *p = ra->peer;
    ec_conn *cn = ra->conn;
    uint64_t deadline = ec_mono_ms() + AUTHENTICATE_DEADLINE_MS;
    ecs_chan *ch = NULL;
    ec_envelope *env = NULL, *resp = NULL;
    uint8_t req_name[33];
    bool have_name = false;
    uint8_t *payload = NULL;
    size_t plen = 0;
    if (ecs_accept(io->fd, PRE_ESTABLISHMENT_BYTES, deadline, &ch) != 0) {
        goto end;                /* closed with no byte */
    }
    io->ch = ch;
    memcpy(cn->binding, ecs_binding(ch), 32);
    cn->have_binding = true;
    cn->channel = ECS_CHANNEL;
    cn->on_session = true;

    /* §4.1: as soon as the channel is established, the responder's first frame. */
    {
        ec_envelope *ff = NULL;
        if (ec_hs_responder_first_frame(ec_peer_identity(p), cn->binding, ECS_CHANNEL, &ff) != EC_OK) {
            goto end;
        }
        ec_status wst = write_envelope(io, ff);
        ec_env_free(ff);
        if (wst != EC_OK) { goto end; }
    }

    /* §4.2: before establishment the responder answers ONE frame, the session's first
     * `authenticate`; every other frame, and a CLOSE, ends with no byte. A frame refused
     * for its size ends the session with no byte, whatever it is. */
    if (read_frame(io, &payload, &plen) != EC_OK || !payload) {
        goto end;
    }
    /* §4.10 (g): count through the transport message carrying the frame's last byte,
     * less the bytes of later frames that message carries. */
    if (ecs_pre_bytes(ch) > PRE_ESTABLISHMENT_BYTES) {
        goto end;
    }
    ec_status st = ec_env_of_wire(payload, plen, &env);
    if (st != EC_OK) {
        /* Nesting depth, a refused response, or anything not an `authenticate` ends the
         * session with no byte; a refused `authenticate` is answered with its cause's
         * code and no `request`, then closed. */
        if (ec_wf_check(payload, plen) == 2) { goto end; }
        char *rtype = NULL, *uri = NULL, *op = NULL, *rid = NULL;
        ec_peek_frame(payload, plen, &rtype, &uri, &op, &rid);
        bool is_auth = rtype && strcmp(rtype, "system/protocol/execute") == 0 &&
                       ec_peer_is_connect_uri(p, uri) && op && strcmp(op, "authenticate") == 0;
        if (is_auth) { resp = refusal_envelope(rid ? rid : "", st); }
        free(rtype); free(uri); free(op); free(rid);
        if (!resp) { goto end; }
    } else {
        const ec_entity *root = env->root;
        const ec_value *uv = ec_ent_field(root, "uri");
        const char *op = ec_ent_text(root, "operation");
        if (strcmp(root->type, "system/protocol/execute") != 0 || !uv || uv->kind != EC_TEXT ||
            !ec_peer_is_connect_uri(p, (const char *)uv->as.bytes.p) ||
            !op || strcmp(op, "authenticate") != 0) {
            goto end;
        }
        have_name = ec_env_name(env, req_name) == EC_OK;
        const char *mt = ec_member_types_refusal(root);
        if (mt) {
            /* §4.7 step 1a: every member but uri and operation judged here; refused as
             * this section refuses an `authenticate`. */
            const char *rid = ec_text_of(ec_ent_field(root, "request_id"));
            ec_entity *err = NULL, *rr = NULL;
            if (ec_error_result(mt, "member types", &err) == EC_OK &&
                ec_make_response(rid ? rid : "", 400, err, &rr) == EC_OK) {
                (void)ec_env_new(rr, &resp);
            }
            ec_entity_unref(rr);
            ec_entity_unref(err);
            if (!resp) { goto end; }
        } else if (ec_peer_dispatch(p, cn, env, &resp) != EC_OK || !resp) {
            goto end;
        }
    }
    free(payload);
    payload = NULL;
    /* §4.10 (f) is met at the DECISION, not at the drain. */
    if (ec_mono_ms() >= deadline) { goto end; }
    ecs_set_deadline(ch, 0);
    if (cn->established) {
        ecs_set_in_limit(ch, 0);
        char *rec = record_session(p, cn, io->fd);
        if (write_response(io, resp, have_name ? req_name : NULL) == EC_OK) {
            ec_env_free(resp);
            resp = NULL;
            bool no_byte = established_loop(ra);
            if (!no_byte) {
                /* §4.0 Close: answer what was admitted, then send our own CLOSE. */
                inflight_drain_until(ra->busy, ec_mono_ms() + CLOSE_DRAIN_MS);
                ecs_send_close(ch);
            }
        }
        drop_record(p, rec);
        goto end;
    }
    /* A refused `authenticate`: the coded refusal, then CLOSE, then drain — by transport
     * message, assembling no frame — to a declared deadline (§4.2). */
    {
        ecs_set_deadline(ch, ec_mono_ms() + REFUSED_DRAIN_DEADLINE_MS);
        if (write_response(io, resp, have_name ? req_name : NULL) != EC_OK) { goto end; }
        ecs_set_in_limit(ch, 0);
        ecs_send_close(ch);
        (void)ecs_drain(ch);
    }
end:
    free(payload);
    ec_env_free(env);
    ec_env_free(resp);
    ec_io_close(io);
    free(ra);
    return NULL;
}

/* Joins the connection's reader, DRAINS every dispatch thread still borrowing this
 * connection's io + conn, and only then frees them (so every connection is
 * deterministically reaped → LSan-clean).
 *
 * The drain is load-bearing, not tidiness. Joining the reader alone was the
 * 2026-09-02 heap corruption: the reader returns as soon as the client closes,
 * while a detached dispatch_thread is still inside ec_peer_dispatch holding
 * &ss->conn and ss->io. ec_io_free() also close()s the fd, so without the drain a
 * late write could land on a descriptor number already recycled by a later
 * accept() — a cross-connection write, not just a lost response. */
static void *serve_reaper(void *arg)
{
    serve_state **box = arg;
    serve_state *ss = *box;
    free(box);
    pthread_join(ss->reader, NULL);
    inflight_drain(&ss->busy);
    ec_io_free(ss->io);
    ec_conn_destroy(&ss->conn);
    inflight_destroy(&ss->busy);
    free(ss);
    return NULL;
}

static void *accept_loop(void *arg)
{
    ec_listener *l = arg;
    while (!l->stop) {
        int client = accept(l->server_fd, NULL, NULL);
        if (client < 0) {
            /* A TRANSIENT accept() error MUST NOT end the loop. This used to be
             * `if (errno == EINTR) continue; break;` — the comment said "socket
             * closed -> stop", which is the intent, but the code stopped on every
             * other errno too, and most of them are recoverable:
             *
             *   ECONNABORTED  peer sent SYN then closed before we accepted. Rapid
             *                 open->close churn MANUFACTURES this race (§7b t2_2
             *                 runs 100 such cycles).
             *   EMFILE/ENFILE descriptor table full — clears as connections drain
             *   ENOBUFS/ENOMEM socket-buffer pressure
             *   EAGAIN         non-blocking listener with nothing pending
             *   EPROTO         protocol error on the queued connection
             *
             * Stopping on any of those leaves the PROCESS alive and healthy while
             * it is no longer LISTENING, so every later connection gets
             * connection-refused and the peer reads as crashed. Latent here; the
             * identical defect fired on zig, where a census run failed
             * t2_2_connection_churn at cycle 53 and then failed 27 downstream
             * checks, and an isolated re-run of the same binary passed. */
            if (errno == EINTR || errno == ECONNABORTED || errno == EPROTO
                || errno == EAGAIN || errno == EWOULDBLOCK) { continue; }
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                struct timespec ts = { 0, 10 * 1000 * 1000 };  /* 10ms, do not spin hot */
                nanosleep(&ts, NULL);
                continue;
            }
            break;               /* EBADF / EINVAL — listener gone, stop */
        }
        serve_state *ss = calloc(1, sizeof(*ss));
        if (!ss) {
            close(client);
            continue;
        }
        if (ec_io_new(client, &ss->io) != EC_OK) {
            free(ss);
            continue;
        }
        ec_conn_init(&ss->conn);
        inflight_init(&ss->busy);
        ss->io->signer = ec_peer_identity(l->peer);
        ss->io->conn = &ss->conn;
        ss->conn.io = ss->io;    /* §6.13(b) reentry seam: this is the inbound connection */
        reader_args *ra = malloc(sizeof(*ra));
        serve_state **box = malloc(sizeof(*box));
        if (!ra || !box) {
            free(ra); free(box);
            ec_io_free(ss->io);
            ec_conn_destroy(&ss->conn);
            inflight_destroy(&ss->busy);
            free(ss);
            continue;
        }
        ra->peer = l->peer;
        ra->conn = &ss->conn;
        ra->io = ss->io;
        ra->busy = &ss->busy;
        /* The reader owns ss for the connection's lifetime (it reads via ra->io). A
         * reaper joins the reader then frees ss → every connection is deterministically
         * freed (LSan-clean), without a per-listener registry. */
        if (pthread_create(&ss->reader, NULL, serve_thread, ra) != 0) {
            free(ra); free(box);
            ec_io_free(ss->io);
            ec_conn_destroy(&ss->conn);
            inflight_destroy(&ss->busy);
            free(ss);
            continue;
        }
        *box = ss;
        pthread_t reaper;
        if (pthread_create(&reaper, NULL, serve_reaper, box) == 0) {
            pthread_detach(reaper);
        } else {
            /* reaper failed: detach the reader + accept the connection-state leak (rare) */
            pthread_detach(ss->reader);
            free(box);
        }
    }
    return NULL;
}

ec_status ec_listener_start(ec_peer *peer, int port, ec_listener **out, int *out_port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return EC_ERR_CRYPTO;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 64) < 0) {
        close(fd);
        return EC_ERR_CRYPTO;
    }
    socklen_t alen = sizeof(addr);
    getsockname(fd, (struct sockaddr *)&addr, &alen);
    ec_listener *l = calloc(1, sizeof(*l));
    if (!l) {
        close(fd);
        return EC_ERR_OOM;
    }
    l->peer = peer;
    l->server_fd = fd;
    l->port = ntohs(addr.sin_port);
    if (pthread_create(&l->accept_thread, NULL, accept_loop, l) != 0) {
        close(fd);
        free(l);
        return EC_ERR_CRYPTO;
    }
    *out = l;
    if (out_port) { *out_port = l->port; }
    return EC_OK;
}

void ec_listener_stop(ec_listener *l)
{
    if (!l) {
        return;
    }
    l->stop = true;
    shutdown(l->server_fd, SHUT_RDWR);
    close(l->server_fd);
    pthread_join(l->accept_thread, NULL);
    free(l);
}

/* ── client: the initiator (§4.1, §4.7, §4.10 (i)) ───────────────────────────── */

struct ec_client {
    ec_io *io;
    ec_peer *initiator;
    const ec_identity *local;    /* == ec_peer_identity(initiator) */
    ec_conn conn;
    pthread_t reader;
    bool reader_started;
    char *remote_peer_id;
    ec_entity *capability;       /* +1 ref */
    ec_entity *granter_peer;     /* +1 ref */
    ec_entity *cap_signature;    /* +1 ref */
    int req_counter;
    pthread_mutex_t counter_lock;
    /* A §6.13(b) reentry EXECUTE arriving on this client connection dispatches on a
     * DETACHED thread borrowing io + conn; close drains them before freeing both. */
    conn_inflight busy;
};

static char *next_request_id(ec_client *s)
{
    pthread_mutex_lock(&s->counter_lock);
    int n = ++s->req_counter;
    pthread_mutex_unlock(&s->counter_lock);
    char *id = malloc(32);
    if (id) { snprintf(id, 32, "req-%d", n); }
    return id;
}

static uint64_t resp_status(const ec_envelope *resp)
{
    uint64_t s = 0;
    ec_ent_uint(resp->root, "status", &s);
    return s;
}

uint64_t ec_response_status(const ec_envelope *resp)
{
    return resp ? resp_status(resp) : 0;
}

ec_entity *ec_response_result(const ec_envelope *resp)
{
    return resp ? ec_ent_entity_field(resp->root, "result") : NULL;
}

const char *ec_client_remote_peer(const ec_client *s) { return s->remote_peer_id; }
bool ec_client_has_capability(const ec_client *s) { return s->capability != NULL; }
ec_conn *ec_client_conn(ec_client *s) { return &s->conn; }

/* Build, sign, send an authenticated EXECUTE; await the correlated response. */
ec_status ec_client_execute(ec_client *s, const char *uri, const char *operation,
                            ec_entity *params, ec_value *resource, ec_envelope **out_resp)
{
    char *rid = next_request_id(s);
    if (!rid) {
        ec_value_free(resource);
        return EC_ERR_OOM;
    }
    ec_entity *exec = NULL;
    ec_status st = ec_make_execute_ex(rid, uri, operation, params,
                                      s->local->identity_hash, s->capability->hash, resource,
                                      s->remote_peer_id, NULL, &exec);
    free(rid);
    if (st != EC_OK) {
        return st;
    }
    ec_entity *exec_sig = NULL;
    st = ec_identity_sign(s->local, exec, &exec_sig);
    if (st != EC_OK) {
        ec_entity_unref(exec);
        return st;
    }
    ec_envelope *env = NULL;
    st = ec_env_new(exec, &env);
    ec_entity_unref(exec);
    if (st != EC_OK) {
        ec_entity_unref(exec_sig);
        return st;
    }
    /* §5.8 authority chain travels in included */
    ec_env_add(env, s->capability);
    ec_env_add(env, s->granter_peer);
    ec_env_add(env, (ec_entity *)s->local->peer_entity);
    ec_env_add(env, s->cap_signature);
    ec_env_add(env, exec_sig);
    ec_entity_unref(exec_sig);

    ec_envelope *resp = io_outbound(s->io, env);
    ec_env_free(env);
    *out_resp = resp;
    return EC_OK;
}

/* Read one frame synchronously (before the reader thread exists) and decode it. */
static ec_envelope *read_envelope_sync(ec_io *io)
{
    uint8_t *payload = NULL;
    size_t plen = 0;
    if (read_frame(io, &payload, &plen) != EC_OK || !payload) {
        return NULL;
    }
    ec_envelope *env = NULL;
    if (ec_env_of_wire(payload, plen, &env) != EC_OK) {
        env = NULL;
    }
    free(payload);
    return env;
}

/* The initiator's half above the channel: the responder's first frame checked (§4.7),
 * then `authenticate` (§4.6), then the §4.4 grant parsed. Synchronous, under the
 * channel's one dial deadline (§4.10 (i)); nothing is pipelined behind it. */
static ec_status handshake(ec_client *s, const char *dialed_pid, ec_entity *grant_token,
                           ec_entity *grant_sig)
{
    const ec_identity *local = s->local;
    ec_envelope *first = read_envelope_sync(s->io);
    if (!first) { return EC_ERR_VERIFY_FAILED; }
    ec_entity *remote_peer = NULL;
    /* §4.7: a dial that names a peer checks the responder proves THAT identity; any
     * failure ends the session with no byte. NULL is a discovery dial. */
    bool ok = ec_hs_check_first_frame(first, s->conn.binding, ECS_CHANNEL, dialed_pid, &remote_peer);
    const char *rpid = ok ? ec_ent_text(first->root, "peer_id") : NULL;
    if (ok && rpid) {
        s->remote_peer_id = strdup(rpid);
        s->conn.remote_peer_id = strdup(rpid);
        s->conn.remote_peer = remote_peer;
        remote_peer = NULL;
    }
    ec_entity_unref(remote_peer);
    ec_env_free(first);
    if (!ok || !s->remote_peer_id || !s->conn.remote_peer_id) {
        return EC_ERR_VERIFY_FAILED;   /* any failure ends the session with no byte */
    }

    ec_entity *auth = NULL, *proof = NULL, *proof_sig = NULL, *exec = NULL;
    ec_envelope *env = NULL;
    ec_status st = ec_hs_authenticate_params_grant(local, grant_token ? grant_token->hash : NULL, &auth);
    if (st == EC_OK) {
        st = ec_hs_session_proof(local, "initiator", s->conn.binding, ECS_CHANNEL, auth,
                                 &proof, &proof_sig);
    }
    char *rid = st == EC_OK ? next_request_id(s) : NULL;
    if (st == EC_OK) {
        st = ec_make_execute(rid ? rid : "req-a", "system/protocol/connect", "authenticate", auth,
                             NULL, NULL, NULL, &exec);
    }
    free(rid);
    if (st == EC_OK) { st = ec_env_new(exec, &env); }
    if (st == EC_OK) {
        ec_env_add(env, (ec_entity *)local->peer_entity);
        ec_env_add(env, proof);
        ec_env_add(env, proof_sig);
        if (grant_token && grant_sig) {     /* §4.4: the grant's token and signature */
            ec_env_add(env, grant_token);
            ec_env_add(env, grant_sig);
        }
        st = write_envelope(s->io, env);
    }
    ec_entity_unref(auth);
    ec_entity_unref(proof);
    ec_entity_unref(proof_sig);
    ec_entity_unref(exec);
    ec_env_free(env);
    if (st != EC_OK) { return st; }

    ec_envelope *r2 = read_envelope_sync(s->io);
    if (!r2 || strcmp(r2->root->type, "system/protocol/execute/response") != 0 ||
        resp_status(r2) != 200) {
        ec_env_free(r2);
        return EC_ERR_VERIFY_FAILED;
    }
    /* parse the §4.4 initial capability grant */
    ec_entity *grant = ec_response_result(r2);
    size_t tl = 0;
    const uint8_t *tok_h = grant ? ec_ent_bytes(grant, "token", &tl) : NULL;
    ec_entity *token = (tok_h && tl == 33) ? ec_env_get(r2, tok_h) : NULL;
    if (!token) {
        ec_entity_unref(grant); ec_env_free(r2);
        return EC_ERR_VERIFY_FAILED;
    }
    size_t gl = 0;
    const uint8_t *granter_h = ec_ent_bytes(token, "granter", &gl);
    ec_entity *granter = (granter_h && gl == 33) ? ec_env_get(r2, granter_h) : NULL;
    /* find the cap signature over the token */
    ec_entity *cap_sig = NULL;
    for (size_t i = 0; i < r2->included_len; i++) {
        ec_entity *e = r2->included[i].entity;
        if (strcmp(e->type, "system/signature") == 0) {
            size_t sl = 0;
            const uint8_t *tg = ec_ent_bytes(e, "target", &sl);
            if (tg && sl == 33 && memcmp(tg, token->hash, 33) == 0) {
                cap_sig = e;
                break;
            }
        }
    }
    if (!granter || !cap_sig) {
        ec_entity_unref(grant); ec_env_free(r2);
        return EC_ERR_VERIFY_FAILED;
    }
    s->capability = ec_entity_ref(token);
    s->granter_peer = ec_entity_ref(granter);
    s->cap_signature = ec_entity_ref(cap_sig);
    s->conn.established = true;
    ec_entity_unref(grant);
    ec_env_free(r2);
    return EC_OK;
}

/* A connected TCP socket to host:port (a numeric address or a name the resolver knows),
 * or -1. */
static int connect_host(const char *host, int port)
{
    if (!host || port <= 0 || port > 65535) { return -1; }
    char hbuf[256], pbuf[8];
    size_t hl = strlen(host);
    if (hl >= sizeof hbuf) { return -1; }
    if (hl >= 2 && host[0] == '[' && host[hl - 1] == ']') {   /* [v6]:port */
        memcpy(hbuf, host + 1, hl - 2);
        hbuf[hl - 2] = 0;
    } else {
        memcpy(hbuf, host, hl + 1);
    }
    snprintf(pbuf, sizeof pbuf, "%d", port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(hbuf, pbuf, &hints, &res) != 0) { return -1; }
    int fd = -1;
    for (struct addrinfo *ai = res; ai && fd < 0; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) { continue; }
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) < 0) { close(fd); fd = -1; }
    }
    freeaddrinfo(res);
    return fd;
}

ec_status ec_client_dial(ec_peer *initiator, const char *host, int port, ec_client **out)
{
    return ec_client_dial_named(initiator, host, port, NULL, NULL, NULL, out);
}

ec_status ec_client_dial_named(ec_peer *initiator, const char *host, int port,
                               const char *dialed_pid, ec_entity *grant_token,
                               ec_entity *grant_sig, ec_client **out)
{
    uint64_t deadline = ec_mono_ms() + DIAL_DEADLINE_MS;
    int fd = connect_host(host, port);
    if (fd < 0) {
        return EC_ERR_CRYPTO;
    }
    ec_client *s = calloc(1, sizeof(*s));
    if (!s) {
        close(fd);
        return EC_ERR_OOM;
    }
    s->initiator = initiator;
    s->local = ec_peer_identity(initiator);
    pthread_mutex_init(&s->counter_lock, NULL);
    inflight_init(&s->busy);
    ec_conn_init(&s->conn);
    ec_status st = ec_io_new(fd, &s->io);
    if (st != EC_OK) {
        pthread_mutex_destroy(&s->counter_lock);
        inflight_destroy(&s->busy);
        ec_conn_destroy(&s->conn);
        free(s);
        return st;
    }
    s->conn.io = s->io;
    s->io->conn = &s->conn;
    s->io->signer = s->local;
    s->conn.on_session = true;
    s->conn.channel = ECS_CHANNEL;
    if (ecs_connect(fd, deadline, &s->io->ch) != 0) {
        ec_client_close(s);
        return EC_ERR_VERIFY_FAILED;
    }
    memcpy(s->conn.binding, ecs_binding(s->io->ch), 32);
    s->conn.have_binding = true;
    st = handshake(s, dialed_pid, grant_token, grant_sig);
    if (st != EC_OK) {
        ec_client_close(s);
        return st;
    }
    ecs_set_deadline(s->io->ch, 0);
    /* the client reader: routes responses (demux); an inbound EXECUTE (reentry) would
     * dispatch on its own thread. */
    reader_args *ra = malloc(sizeof(*ra));
    if (!ra) {
        ec_client_close(s);
        return EC_ERR_OOM;
    }
    ra->peer = initiator;
    ra->conn = &s->conn;
    ra->io = s->io;
    ra->busy = &s->busy;
    if (pthread_create(&s->reader, NULL, client_reader, ra) != 0) {
        free(ra);
        ec_client_close(s);
        return EC_ERR_CRYPTO;
    }
    s->reader_started = true;
    *out = s;
    return EC_OK;
}

void ec_client_close(ec_client *s)
{
    if (!s) {
        return;
    }
    if (s->io->ch) {
        ecs_send_close(s->io->ch);
    }
    ec_io_close(s->io);
    if (s->reader_started) {
        pthread_join(s->reader, NULL);
    }
    inflight_drain(&s->busy);    /* before ec_io_free closes the fd */
    ec_io_free(s->io);
    inflight_destroy(&s->busy);
    ec_entity_unref(s->capability);
    ec_entity_unref(s->granter_peer);
    ec_entity_unref(s->cap_signature);
    free(s->remote_peer_id);
    pthread_mutex_destroy(&s->counter_lock);
    ec_conn_destroy(&s->conn);
    free(s);
}

/* ── unit-gate seams (test/catchup_0815.c) ───────────────────────────────────── */

ec_io_wait *ec_io_expect(ec_io *io, const ec_envelope *request)
{
    uint8_t name[33];
    if (ec_env_name(request, name) != EC_OK) { return NULL; }
    return demux_register(io, ec_ent_text(request->root, "request_id"), name);
}

void ec_io_route(ec_io *io, ec_envelope *env) { demux_route(io, env); }

bool ec_io_answered(ec_io *io, ec_io_wait *w)
{
    pthread_mutex_lock(&io->demux_lock);
    bool f = w->filled;
    pthread_mutex_unlock(&io->demux_lock);
    return f;
}

void ec_io_unexpect(ec_io *io, ec_io_wait *w) { demux_remove(io, w); }

unsigned long ec_io_discarded(ec_io *io) { return atomic_load(&io->discarded); }

void ec_io_set_conn(ec_io *io, const ec_conn *c) { io->conn = c; }

ec_status ec_client_send_raw(ec_client *s, uint32_t declared, size_t n)
{
    uint8_t hdr[4] = { (uint8_t)(declared >> 24), (uint8_t)(declared >> 16),
                       (uint8_t)(declared >> 8), (uint8_t)declared };
    uint8_t *body = calloc(1, n ? n : 1);
    if (!body) { return EC_ERR_OOM; }
    pthread_mutex_lock(&s->io->write_lock);
    bool ok = s->io->ch && ecs_send(s->io->ch, hdr, 4, body, n) == 0;
    pthread_mutex_unlock(&s->io->write_lock);
    free(body);
    return ok ? EC_OK : EC_ERR_TRUNCATED;
}

unsigned long ec_client_discarded(ec_client *s) { return ec_io_discarded(s->io); }
