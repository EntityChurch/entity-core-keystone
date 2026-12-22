/*
 * transport.h — L4 TCP transport: listener/dialer, per-connection reader threads, §6.11
 * request_id demux, §4.8 inbound-concurrent-with-outbound dispatch, the §6.13(b) reentry
 * seam. Plus the initiator dialer/handshake that drives the loopback smoke.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef EC_TRANSPORT_H
#define EC_TRANSPORT_H

#include "peer_internal.h"

/* ── per-connection IO (transport-private; opaque to other modules) ──────────── */
typedef struct ec_io ec_io;

/* Build an Io over an already-connected socket fd (sets TCP_NODELAY, §7b). Takes the
 * fd. On EC_OK *out is owned by the caller (free via ec_io_free after the reader joins). */
ec_status ec_io_new(int fd, ec_io **out);
void ec_io_free(ec_io *io);
/* Force a blocked recv() to return + mark closed (idempotent). */
void ec_io_close(ec_io *io);

/*
 * The §6.13(b)/§6.11 outbound primitive over a live connection: write `request` (an
 * EXECUTE envelope) and await its correlated EXECUTE_RESPONSE by request_id (the reader
 * routes it back). Used by the §7a dispatch-outbound reentry seam to originate back to
 * the caller over the SAME inbound connection. Returns the response envelope (+1 ref;
 * caller frees with ec_env_free) or NULL if the connection closed before a reply. Does
 * NOT take ownership of `request`.
 */
ec_envelope *ec_io_outbound(ec_io *io, ec_envelope *request);

/* ── server side ─────────────────────────────────────────────────────────────── */

typedef struct ec_listener ec_listener;

/* Bind 127.0.0.1:port (0 = auto) + spawn the accept loop. *out_port = bound port. */
ec_status ec_listener_start(ec_peer *peer, int port, ec_listener **out, int *out_port);
void ec_listener_stop(ec_listener *l);

/* ── client side: dialer + initiator handshake ───────────────────────────────── */

/* A dialed, authenticated session over `ecs` (§4.1, §4.4): the minted cap token +
 * granter + sig. (Named ec_client, not ec_session: the codec C-ABI's Noise handle is
 * `struct ec_session`.) */
typedef struct ec_client ec_client;

/* Dial host:port over `ecs`, check the responder's first frame (§4.7, a discovery dial),
 * authenticate (§4.6), start the reader thread. Free with ec_client_close (which sends
 * CLOSE). *out set on EC_OK. */
ec_status ec_client_dial(ec_peer *initiator, const char *host, int port, ec_client **out);
/* A dial that NAMES a peer (§4.7): the responder must prove `dialed_pid` (NULL = a discovery
 * dial, as ec_client_dial). `grant_token`/`grant_sig` (both or neither; borrowed) are the
 * capability a SERVING dialer minted for the responder (§4.4), sent as authenticate's
 * `grant` with both in `included`. `host` is numeric or a resolvable name. */
ec_status ec_client_dial_named(ec_peer *initiator, const char *host, int port,
                               const char *dialed_pid, ec_entity *grant_token,
                               ec_entity *grant_sig, ec_client **out);
void ec_client_close(ec_client *s);
/* The session's per-connection state (borrowed): its peer, and the reentry seam a dialed
 * session is SERVED through (an inbound EXECUTE on it dispatches like any other). */
ec_conn *ec_client_conn(ec_client *s);

const char *ec_client_remote_peer(const ec_client *s);   /* borrow */
bool ec_client_has_capability(const ec_client *s);

/*
 * Build, sign, and send an authenticated EXECUTE; await its correlated response
 * (request_id demux, N7). `resource` is an owned value map (CONSUMED) or NULL.
 * On EC_OK *out_resp is the response envelope (+1 ref; caller frees with ec_env_free),
 * or NULL if the connection closed before a reply.
 */
ec_status ec_client_execute(ec_client *s, const char *uri, const char *operation,
                             ec_entity *params, ec_value *resource, ec_envelope **out_resp);

/* response helpers */
uint64_t ec_response_status(const ec_envelope *resp);
ec_entity *ec_response_result(const ec_envelope *resp);     /* +1 ref or NULL */

/* ── unit-gate seams (test/catchup_0815.c) — not used by the peer itself ───────── */
typedef struct demux_slot ec_io_wait;
/* Await `request`'s response by its request_id and §3.3 name (as an outbound does). */
ec_io_wait *ec_io_expect(ec_io *io, const ec_envelope *request);
/* Hand a received response to the demux (takes ownership), as the reader does. */
void ec_io_route(ec_io *io, ec_envelope *env);
bool ec_io_answered(ec_io *io, ec_io_wait *w);
void ec_io_unexpect(ec_io *io, ec_io_wait *w);
/* Responses §3.3's caller test discarded, or that answered nothing awaited. */
unsigned long ec_io_discarded(ec_io *io);
void ec_io_set_conn(ec_io *io, const ec_conn *c);
/* Write a raw frame on a dialed session: the 4-byte prefix declares `declared`, then `n`
 * body bytes (all zero). */
ec_status ec_client_send_raw(ec_client *s, uint32_t declared, size_t n);
unsigned long ec_client_discarded(ec_client *s);

#endif /* EC_TRANSPORT_H */
