/*
 * handshake.h — the session above the channel (core 0.8.4.11 §3.8, §4.1, §4.6, §4.7) and
 * §4.2's lenient well-formedness walk. See handshake.c.
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef EC_HANDSHAKE_H
#define EC_HANDSHAKE_H

#include "peer_internal.h"

#define EC_HS_PROOF_TYPE  "system/protocol/connect/session-proof"
#define EC_HS_HELLO_TYPE  "system/protocol/connect/hello"
#define EC_HS_AUTH_TYPE   "system/protocol/connect/authenticate"
#define EC_HS_PROTOCOL    "entity-core/1.0"
#define EC_HS_HASH_FORMAT "ecfv1-sha256"
#define EC_HS_KEY_TYPE    "ed25519"

/* A session proof {role, peer_id, binding, channel, declarations} and its signature
 * (§4.6). +1 refs out. */
ec_status ec_hs_session_proof(const ec_identity *id, const char *role, const uint8_t binding[32],
                              const char *channel, const ec_entity *declarations,
                              ec_entity **proof_out, ec_entity **sig_out);

/* §4.1: root the responder's hello; included its system/peer, its session-proof
 * (role "responder") and the signature. */
ec_status ec_hs_responder_first_frame(const ec_identity *id, const uint8_t binding[32],
                                      const char *channel, ec_envelope **out);

/* The initiator's authenticate params entity (§3.8). +1 ref out. */
ec_status ec_hs_authenticate_params(const ec_identity *id, ec_entity **out);
/* The same, carrying `grant: {token}` (§4.4) when `grant_token` (33 bytes) is non-NULL. */
ec_status ec_hs_authenticate_params_grant(const ec_identity *id, const uint8_t *grant_token,
                                          ec_entity **out);

/* The one session-proof in included, or NULL when there is not exactly one. Borrowed. */
const ec_entity *ec_hs_single_proof(const ec_envelope *env);

/* §4.6 step 2: a signature in included over `proof`, by the identity built from
 * {pub, ed25519}, that verifies. */
bool ec_hs_proof_signed_by_key(const ec_entity *proof, const uint8_t pub[32],
                               const ec_envelope *env);

/* is_canonical_peer_id (§5.2): parses, and re-formats to the same string. */
bool ec_hs_peer_id_canonical(const char *pid);

/* §4.7: the initiator's check of the responder's first frame. `dialed_pid` NULL is a
 * discovery dial. On success *remote_peer is the identity entity (+1 ref). */
bool ec_hs_check_first_frame(const ec_envelope *env, const uint8_t binding[32],
                             const char *channel, const char *dialed_pid,
                             ec_entity **remote_peer);

#include "wf.h"

#endif /* EC_HANDSHAKE_H */
