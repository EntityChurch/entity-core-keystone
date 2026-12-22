/*
 * handshake.c — the session above the channel (ENTITY-CORE-PROTOCOL 0.8.4.11 §3.8,
 * §4.1, §4.6, §4.7): the responder's first frame, the initiator's `authenticate`, the
 * session proofs both carry, the initiator's §4.7 check of the responder's first frame;
 * and §4.2's "is this frame the `authenticate`?" — a well-formedness walk that tolerates
 * non-canonical CBOR (RFC 8949 §3), with §4.10(d)'s nesting bound enforced by the walk.
 *
 * Translated from the python peer's handshake.py (same lineage).
 * SPDX-License-Identifier: Apache-2.0
 */
#include "handshake.h"

#include "capability.h"   /* ec_now_ms */

#include <stdlib.h>
#include <string.h>

/* put key -> val (consumed) into map; false on OOM (val freed) */
static bool kv(ec_value *m, const char *key, ec_value *val)
{
    ec_value *k = ec_text(key);
    if (!k || !val || ec_map_put(m, k, val) != EC_OK) {
        ec_value_free(k);
        ec_value_free(val);
        return false;
    }
    return true;
}

static ec_value *one_text_array(const char *s)
{
    const char *items[1] = { s };
    return ec_v_text_array(items, 1);
}

ec_status ec_hs_session_proof(const ec_identity *id, const char *role, const uint8_t binding[32],
                              const char *channel, const ec_entity *declarations,
                              ec_entity **proof_out, ec_entity **sig_out)
{
    ec_value *m = ec_map();
    if (!m) { return EC_ERR_OOM; }
    bool ok = kv(m, "role", ec_text(role)) &&
              kv(m, "peer_id", ec_text(id->peer_id)) &&
              kv(m, "binding", ec_bytes(binding, 32)) &&
              kv(m, "channel", ec_text(channel)) &&
              kv(m, "declarations", ec_bytes(declarations->hash, 33));
    if (!ok) { ec_value_free(m); return EC_ERR_OOM; }
    ec_entity *proof = NULL;
    ec_status st = ec_entity_make_owning(EC_HS_PROOF_TYPE, m, &proof);
    if (st != EC_OK) { return st; }
    ec_entity *sig = NULL;
    st = ec_identity_sign(id, proof, &sig);
    if (st != EC_OK) { ec_entity_unref(proof); return st; }
    *proof_out = proof;
    *sig_out = sig;
    return EC_OK;
}

ec_status ec_hs_responder_first_frame(const ec_identity *id, const uint8_t binding[32],
                                      const char *channel, ec_envelope **out)
{
    ec_value *m = ec_map();
    if (!m) { return EC_ERR_OOM; }
    bool ok = kv(m, "peer_id", ec_text(id->peer_id)) &&
              kv(m, "protocols", one_text_array(EC_HS_PROTOCOL)) &&
              kv(m, "timestamp", ec_int_u(ec_now_ms())) &&
              kv(m, "hash_formats", one_text_array(EC_HS_HASH_FORMAT)) &&
              kv(m, "key_types", one_text_array(EC_HS_KEY_TYPE)) &&
              kv(m, "skew_ms", ec_int_u(EC_VALIDITY_SKEW_MS));   /* §5.5: this verifier's declared S */
    if (!ok) { ec_value_free(m); return EC_ERR_OOM; }
    ec_entity *hello = NULL;
    ec_status st = ec_entity_make_owning(EC_HS_HELLO_TYPE, m, &hello);
    if (st != EC_OK) { return st; }
    ec_entity *proof = NULL, *sig = NULL;
    st = ec_hs_session_proof(id, "responder", binding, channel, hello, &proof, &sig);
    ec_envelope *env = NULL;
    if (st == EC_OK) { st = ec_env_new(hello, &env); }
    if (st == EC_OK) {
        if (ec_env_add(env, id->peer_entity) != EC_OK || ec_env_add(env, proof) != EC_OK ||
            ec_env_add(env, sig) != EC_OK) {
            st = EC_ERR_OOM;
        }
    }
    ec_entity_unref(hello);
    ec_entity_unref(proof);
    ec_entity_unref(sig);
    if (st != EC_OK) { ec_env_free(env); return st; }
    *out = env;
    return EC_OK;
}

ec_status ec_hs_authenticate_params(const ec_identity *id, ec_entity **out)
{
    return ec_hs_authenticate_params_grant(id, NULL, out);
}

ec_status ec_hs_authenticate_params_grant(const ec_identity *id, const uint8_t *grant_token,
                                          ec_entity **out)
{
    ec_value *m = ec_map();
    if (!m) { return EC_ERR_OOM; }
    bool ok = kv(m, "peer_id", ec_text(id->peer_id)) &&
              kv(m, "public_key", ec_bytes(id->public_key, 32)) &&
              kv(m, "key_type", ec_text(EC_HS_KEY_TYPE)) &&
              kv(m, "protocols", one_text_array(EC_HS_PROTOCOL)) &&
              kv(m, "timestamp", ec_int_u(ec_now_ms())) &&
              kv(m, "hash_formats", one_text_array(EC_HS_HASH_FORMAT)) &&
              kv(m, "key_types", one_text_array(EC_HS_KEY_TYPE));
    if (ok && grant_token) {
        /* §4.4: "A serving peer that dials sends `grant`" — a system/capability/grant
         * {token}, the token and its signature riding in `included`. */
        ec_value *g = ec_map();
        if (!g || !kv(g, "token", ec_bytes(grant_token, 33))) { ec_value_free(g); ok = false; }
        else { ok = kv(m, "grant", g); }   /* kv frees g on failure */
    }
    if (!ok) { ec_value_free(m); return EC_ERR_OOM; }
    return ec_entity_make_owning(EC_HS_AUTH_TYPE, m, out);
}

/* Some system/signature in the envelope targets `proof`, names `peer_entity` as signer,
 * and verifies against its key (signature_verifies, §5.2). */
static bool proof_signed_by(const ec_entity *proof, const ec_entity *peer_entity,
                            const ec_envelope *env)
{
    size_t pl = 0;
    const uint8_t *pub = ec_ent_bytes(peer_entity, "public_key", &pl);
    if (!pub || pl != 32) { return false; }
    for (size_t i = 0; i < env->included_len; i++) {
        const ec_entity *e = env->included[i].entity;
        if (strcmp(e->type, "system/signature") != 0) { continue; }
        size_t tl = 0, sl = 0, gl = 0;
        const uint8_t *tg = ec_ent_bytes(e, "target", &tl);
        const uint8_t *sg = ec_ent_bytes(e, "signer", &sl);
        if (!tg || tl != 33 || memcmp(tg, proof->hash, 33) != 0) { continue; }
        if (!sg || sl != 33 || memcmp(sg, peer_entity->hash, 33) != 0) { continue; }
        const uint8_t *sb = ec_ent_bytes(e, "signature", &gl);
        if (sb && gl == EC_ED25519_SIG_LEN &&
            ec_ed25519_verify(pub, 32, sb, gl, proof->hash, 33) == EC_OK) {
            return true;
        }
    }
    return false;
}

bool ec_hs_proof_signed_by_key(const ec_entity *proof, const uint8_t pub[32],
                               const ec_envelope *env)
{
    ec_entity *pe = NULL;
    if (ec_peer_entity_of_pubkey(pub, &pe) != EC_OK) { return false; }
    bool ok = proof_signed_by(proof, pe, env);
    ec_entity_unref(pe);
    return ok;
}

/* exactly one session-proof in included, else NULL */
const ec_entity *ec_hs_single_proof(const ec_envelope *env)
{
    const ec_entity *found = NULL;
    for (size_t i = 0; i < env->included_len; i++) {
        const ec_entity *e = env->included[i].entity;
        if (strcmp(e->type, EC_HS_PROOF_TYPE) == 0) {
            if (found) { return NULL; }
            found = e;
        }
    }
    return found;
}

static bool bytes_eq(const ec_entity *e, const char *key, const uint8_t *want, size_t n)
{
    size_t l = 0;
    const uint8_t *b = ec_ent_bytes(e, key, &l);
    return b && l == n && memcmp(b, want, n) == 0;
}

static bool text_eq(const ec_entity *e, const char *key, const char *want)
{
    const char *t = ec_ent_text(e, key);
    return t && want && strcmp(t, want) == 0;
}

bool ec_hs_peer_id_canonical(const char *pid)
{
    uint64_t kt = 0, ht = 0;
    uint8_t *dig = NULL;
    size_t dl = 0;
    if (!pid || ec_peer_id_parse(pid, &kt, &ht, &dig, &dl) != EC_OK) { return false; }
    char *re = NULL;
    bool ok = ec_peer_id_format(kt, ht, dig, dl, &re) == EC_OK && re && strcmp(re, pid) == 0;
    free(re);
    free(dig);
    return ok;
}

bool ec_hs_check_first_frame(const ec_envelope *env, const uint8_t binding[32],
                             const char *channel, const char *dialed_pid,
                             ec_entity **remote_peer)
{
    const ec_entity *hello = env->root;
    if (strcmp(hello->type, EC_HS_HELLO_TYPE) != 0) { return false; }
    const ec_entity *proof = ec_hs_single_proof(env);
    if (!proof) { return false; }
    const char *pid = ec_ent_text(proof, "peer_id");
    if (!pid || (dialed_pid && strcmp(pid, dialed_pid) != 0)) { return false; }
    /* one candidate satisfies all three: floor-hash identity entity deriving pid, a key
     * type we verify, and a signature over the proof by THAT entity */
    const ec_entity *cand = NULL;
    for (size_t i = 0; i < env->included_len && !cand; i++) {
        const ec_entity *e = env->included[i].entity;
        if (strcmp(e->type, "system/peer") != 0) { continue; }
        size_t pl = 0;
        const uint8_t *pub = ec_ent_bytes(e, "public_key", &pl);
        if (!pub || pl != 32 || !text_eq(e, "key_type", EC_HS_KEY_TYPE)) { continue; }
        ec_entity *floor = NULL;
        char *derived = NULL;
        bool ok = ec_peer_entity_of_pubkey(pub, &floor) == EC_OK &&
                  memcmp(floor->hash, e->hash, 33) == 0 &&
                  ec_peer_id_of_pubkey32(pub, &derived) == EC_OK && strcmp(derived, pid) == 0 &&
                  proof_signed_by(proof, e, env);
        ec_entity_unref(floor);
        free(derived);
        if (ok) { cand = e; }
    }
    if (!cand) { return false; }
    if (!text_eq(proof, "role", "responder") || !bytes_eq(proof, "binding", binding, 32) ||
        !text_eq(proof, "channel", channel) || !bytes_eq(proof, "declarations", hello->hash, 33)) {
        return false;
    }
    if (!text_eq(hello, "peer_id", pid) || !ec_hs_peer_id_canonical(pid)) { return false; }
    const ec_value *protos = ec_ent_field(hello, "protocols");
    const ec_value *ts = ec_ent_field(hello, "timestamp");
    if (!protos || protos->kind != EC_ARRAY || !ts || ts->kind != EC_INT || ts->as.i.negative) {
        return false;
    }
    if (remote_peer) { *remote_peer = ec_entity_ref((ec_entity *)cand); }
    return true;
}

