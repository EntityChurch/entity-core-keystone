/*
 * dispatch.c — the peer protocol brain (ENTITY-CORE-PROTOCOL 0.8.4.11): bootstrap (§6.9 /
 * §6.9a), the system handlers (§6.2: connect, tree, handler, capability; §9.5 type), the
 * §6.5 dispatch chain, §6.6 backward handler resolution, §6.8 the handler's own grant,
 * §6.9a seed-policy derivation, the §7a conformance handlers (behind --validate), and the
 * §6.13(b) outbound seam.
 *
 * Catch-up step 1 (0.8.2.31 -> 0.8.4.11): the chain, the mint, the policy and the four
 * handlers are TRANSLATED from the python peer's peer.py / handlers.py (same lineage as
 * this peer; themselves from the M1 go peer's peer.go runChain / handlers.go /
 * serve_bound.go). The §9.5 type:validate body is this peer's own, kept.
 *
 * Idiom: a handler is a function pointer over one dispatch context (ec_dctx) that
 * switches on the operation; an outcome carries (status, result entity, included list),
 * and errors are never unwound — every fallible step returns a status.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "peer_internal.h"
#include "capability.h"
#include "core_typedefs.h"
#include "handshake.h"
#include "transport.h"
#include "wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ── outcome ─────────────────────────────────────────────────────────────────── */

typedef struct ec_outcome {
    uint64_t status;
    ec_entity *result;          /* +1 ref */
    ec_entity **included;       /* +1 refs */
    size_t included_len, included_cap;
} ec_outcome;

static void outcome_init(ec_outcome *o) { memset(o, 0, sizeof(*o)); }

static void outcome_clear(ec_outcome *o)
{
    ec_entity_unref(o->result);
    for (size_t i = 0; i < o->included_len; i++) { ec_entity_unref(o->included[i]); }
    free(o->included);
    memset(o, 0, sizeof(*o));
}

/* OK with `result` (takes the +1 ref). */
static void outcome_ok(ec_outcome *o, ec_entity *result)
{
    o->status = 200;
    o->result = result;
}

static void outcome_err(ec_outcome *o, uint64_t status, const char *code, const char *msg)
{
    ec_entity_unref(o->result);
    o->result = NULL;
    ec_entity *r = NULL;
    if (ec_error_result(code, msg, &r) != EC_OK) {
        o->status = 500;
        return;
    }
    o->status = status;
    o->result = r;
}

static ec_status outcome_add_included(ec_outcome *o, ec_entity *e)
{
    if (o->included_len == o->included_cap) {
        size_t cap = o->included_cap ? o->included_cap * 2 : 4;
        ec_entity **grown = realloc(o->included, cap * sizeof(*grown));
        if (!grown) { return EC_ERR_OOM; }
        o->included = grown;
        o->included_cap = cap;
    }
    o->included[o->included_len++] = ec_entity_ref(e);
    return EC_OK;
}

static void op501(ec_outcome *o, const char *op)
{
    outcome_err(o, 501, "unsupported_operation", op);
}

/* ── the dispatch context + handler table ─────────────────────────────────────── */

struct ec_peer;

typedef struct ec_dctx {
    const ec_envelope *env;          /* the request (its `included`) */
    const ec_entity *exec;
    ec_conn *conn;
    const char *op;
    const ec_entity *caller_cap;     /* borrowed; NULL on the connect path */
    bool has_cap;
    const char *handler_pattern;     /* the peer-relative pattern, e.g. "system/tree" */
    const ec_entity *handler_grant;  /* the handler's own grant (§6.8), or NULL */
    const char *granter_peer;        /* the frame the presented capability is read in */
    const ec_value *matched;         /* the grant entry dispatch matched (-G G4) */
} ec_dctx;

typedef void (*ec_handler_fn)(struct ec_peer *p, const ec_dctx *ctx, ec_outcome *out);

typedef struct handler_row {
    char *pattern;              /* relative pattern e.g. "system/tree" */
    ec_handler_fn fn;
    const char *const *ops;     /* §6.5 operation existence */
    size_t nops;
    bool no_grant;              /* declares no own scope (§6.8: runs with none) */
} handler_row;

struct ec_peer {
    ec_identity *identity;
    ec_store *store;
    char *local;                /* peer_id (== identity->peer_id) */
    bool open_grants;
    bool conformance;
    handler_row *handlers;
    size_t handlers_len, handlers_cap;
    /* Sessions this peer dialed for dispatch-outbound (§4.7): SERVED (an EXECUTE arriving
     * on one dispatches like any other) and kept open after the answer, never pooled for
     * reuse; closed at ec_peer_free. */
    ec_client **dialed;
    size_t dialed_len, dialed_cap;
    pthread_mutex_t dialed_lock;
};

const char *ec_peer_local(const ec_peer *p) { return p->local; }
ec_store *ec_peer_store(ec_peer *p) { return p->store; }
const ec_identity *ec_peer_identity(const ec_peer *p) { return p->identity; }

static const handler_row *lookup_handler(const ec_peer *p, const char *pattern)
{
    for (size_t i = 0; i < p->handlers_len; i++) {
        if (strcmp(p->handlers[i].pattern, pattern) == 0) { return &p->handlers[i]; }
    }
    return NULL;
}

static ec_status register_handler(ec_peer *p, const char *pattern, ec_handler_fn fn,
                                  const char *const *ops, size_t nops)
{
    if (p->handlers_len == p->handlers_cap) {
        size_t cap = p->handlers_cap ? p->handlers_cap * 2 : 8;
        handler_row *grown = realloc(p->handlers, cap * sizeof(*grown));
        if (!grown) { return EC_ERR_OOM; }
        p->handlers = grown;
        p->handlers_cap = cap;
    }
    handler_row *r = &p->handlers[p->handlers_len];
    r->pattern = strdup(pattern);
    if (!r->pattern) { return EC_ERR_OOM; }
    r->fn = fn;
    r->ops = ops;
    r->nops = nops;
    r->no_grant = false;
    p->handlers_len++;
    return EC_OK;
}

/* ── small value builders ────────────────────────────────────────────────────── */

/* "/{local}/{rel}" -> malloc'd. */
static char *abs_path(const ec_peer *p, const char *rel)
{
    size_t n = strlen(p->local) + strlen(rel) + 3;
    char *s = malloc(n);
    if (s) { snprintf(s, n, "/%s/%s", p->local, rel); }
    return s;
}

/* "/{local}/{dir}{hex(h)}" -> malloc'd. */
static char *hex_path(const ec_peer *p, const char *dir, const uint8_t h[33])
{
    char *hex = ec_hex(h, 33);
    if (!hex) { return NULL; }
    size_t n = strlen(p->local) + strlen(dir) + strlen(hex) + 4;
    char *s = malloc(n);
    if (s) { snprintf(s, n, "/%s/%s%s", p->local, dir, hex); }
    free(hex);
    return s;
}

static bool kv(ec_value *m, const char *key, ec_value *val)
{
    ec_value *k = ec_text(key);
    if (!m || !k || !val || ec_map_put(m, k, val) != EC_OK) {
        ec_value_free(k);
        ec_value_free(val);
        return false;
    }
    return true;
}

/* scope map {include:[...]}. owned value out. */
static ec_value *scope_cbor(const char *const *incl, size_t nincl)
{
    ec_value *m = ec_map();
    if (!kv(m, "include", ec_v_text_array(incl, nincl))) { ec_value_free(m); return NULL; }
    return m;
}

/* a grant map {handlers,resources,operations[,peers]} — each dim an include list. */
static ec_value *grant_cbor(const char *const *h, size_t nh, const char *const *r, size_t nr,
                            const char *const *o, size_t no, const char *const *pe, size_t npe)
{
    ec_value *m = ec_map();
    bool ok = kv(m, "handlers", scope_cbor(h, nh)) && kv(m, "resources", scope_cbor(r, nr)) &&
              kv(m, "operations", scope_cbor(o, no)) && (!pe || kv(m, "peers", scope_cbor(pe, npe)));
    if (!ok) { ec_value_free(m); return NULL; }
    return m;
}

static ec_value *one_grant_array(ec_value *g)
{
    ec_value *arr = ec_array();
    if (!arr || !g || ec_array_push(arr, g) != EC_OK) {
        ec_value_free(g);
        ec_value_free(arr);
        return NULL;
    }
    return arr;
}

/* the §4.4 discovery floor (two grants). owned array value out. */
static ec_value *discovery_floor(void)
{
    const char *h1[] = { "system/tree" };
    const char *r1[] = { "system/type/*", "system/handler/*" };
    const char *o1[] = { "get" };
    const char *h2[] = { "system/capability" };
    const char *o2[] = { "request" };
    ec_value *arr = ec_array();
    ec_value *g1 = grant_cbor(h1, 1, r1, 2, o1, 1, NULL, 0);
    ec_value *g2 = grant_cbor(h2, 1, NULL, 0, o2, 1, NULL, 0);
    if (!arr || !g1 || !g2 || ec_array_push(arr, g1) != EC_OK) {
        ec_value_free(g1); ec_value_free(g2); ec_value_free(arr);
        return NULL;
    }
    if (ec_array_push(arr, g2) != EC_OK) { ec_value_free(g2); ec_value_free(arr); return NULL; }
    return arr;
}

/* wide-open admin scope (= --debug-open-grants). owned array value out. */
static ec_value *open_grants_scope(void)
{
    const char *star[] = { "*" };
    const char *res[] = { "*", "/*/*" };
    return one_grant_array(grant_cbor(star, 1, res, 2, star, 1, star, 1));
}

/* full owner authority over the local namespace (§6.9a). owned array value out. */
static ec_value *owner_grants(const ec_peer *p)
{
    const char *star[] = { "*" };
    const char *peers[] = { p->local };
    return one_grant_array(grant_cbor(star, 1, star, 1, star, 1, peers, 1));
}

static bool is_uint_v(const ec_value *v) { return v && v->kind == EC_INT && !v->as.i.negative; }

static const ec_value *params_field(const ec_entity *params, const char *key)
{
    return params ? ec_ent_field(params, key) : NULL;
}

/* "present and not null" */
static const ec_value *present(const ec_value *v) { return (v && v->kind != EC_NULL) ? v : NULL; }

/* ── token mint (§4.4 / §6.9a / §6.2) ────────────────────────────────────────── */

/* Mint + sign a capability token. Every token carries a fresh `nonce` (0.8.3.34).
 * `link_key` is "parent" (a delegation) or "minted_under" (a grant minted at a caller's
 * request, §6.2 rule 3). `record` writes the root's issuance record at
 * system/capability/issued/{hex(h)} (§5.2 step 4b) before the token is returned.
 * `grants` is CONSUMED. On EC_OK *token and *sig are +1 refs. */
static ec_status mint_token_cav(ec_peer *p, const uint8_t grantee[33], ec_value *grants,
                                const uint8_t *parent, const char *link_key,
                                uint64_t created_at, const uint64_t *expires_at, bool record,
                                const uint64_t *carried_depth, ec_entity **token, ec_entity **sig)
{
    uint8_t nonce[16];
    if (ec_random_bytes(nonce, sizeof nonce) != EC_OK) { ec_value_free(grants); return EC_ERR_CRYPTO; }
    ec_value *m = ec_map();
    bool ok = kv(m, "granter", ec_bytes(p->identity->identity_hash, 33)) &&
              kv(m, "grantee", ec_bytes(grantee, 33));
    if (ok) { ok = kv(m, "grants", grants); } else { ec_value_free(grants); }
    ok = ok && kv(m, "created_at", ec_int_u(created_at)) && kv(m, "nonce", ec_bytes(nonce, 16)) &&
         (!expires_at || kv(m, "expires_at", ec_int_u(*expires_at))) &&
         (!parent || kv(m, link_key ? link_key : "parent", ec_bytes(parent, 33)));
    /* core 0.8.4.18 §6.2 rule 4: a token minted at a caller's request carries the delegation
     * restrictions that remain, max_delegation_depth alone (§5.7 mint_caveats). */
    if (ok && carried_depth) {
        ec_value *cav = ec_map();
        ok = cav && kv(cav, "max_delegation_depth", ec_int_u(*carried_depth)) && kv(m, "delegation_caveats", cav);
    }
    if (!ok) { ec_value_free(m); return EC_ERR_OOM; }
    ec_entity *tok = NULL;
    ec_status st = ec_entity_make_owning("system/capability/token", m, &tok);
    if (st != EC_OK) { return st; }
    ec_entity *s = NULL;
    st = ec_identity_sign(p->identity, tok, &s);
    if (st != EC_OK) { ec_entity_unref(tok); return st; }
    if (record) {
        char *ip = ec_cap_issued_path(p->local, tok->hash);
        if (ip) { ec_store_bind(p->store, ip, tok); free(ip); }
    }
    *token = tok;
    *sig = s;
    return EC_OK;
}

static ec_status mint_token_ex(ec_peer *p, const uint8_t grantee[33], ec_value *grants,
                               const uint8_t *parent, const char *link_key,
                               uint64_t created_at, const uint64_t *expires_at, bool record,
                               ec_entity **token, ec_entity **sig)
{
    return mint_token_cav(p, grantee, grants, parent, link_key, created_at, expires_at, record, NULL, token, sig);
}

static ec_status mint_token(ec_peer *p, const uint8_t grantee[33], ec_value *grants,
                            ec_entity **token, ec_entity **sig)
{
    return mint_token_ex(p, grantee, grants, NULL, NULL, ec_now_ms(), NULL, true, token, sig);
}

/* Attach the cap {token, peer-identity, signature} to an outcome's included (§5.8). */
static ec_status outcome_attach_cap(ec_peer *p, ec_outcome *o, ec_entity *token, ec_entity *sig)
{
    ec_status st;
    if ((st = outcome_add_included(o, token)) != EC_OK) { return st; }
    if ((st = outcome_add_included(o, p->identity->peer_entity)) != EC_OK) { return st; }
    return outcome_add_included(o, sig);
}

/* system/capability/grant {token: h} + the cap triple */
static void outcome_grant(ec_peer *p, ec_outcome *o, ec_entity *token, ec_entity *sig)
{
    ec_value *gm = ec_map();
    ec_entity *grant = NULL;
    if (kv(gm, "token", ec_bytes(token->hash, 33)) &&
        ec_entity_make_owning("system/capability/grant", gm, &grant) == EC_OK) {
        outcome_ok(o, grant);
        outcome_attach_cap(p, o, token, sig);
    } else {
        outcome_err(o, 500, "internal_error", NULL);
    }
}

/* ── §3.5 signature pointer, §6.8 stored authority ────────────────────────── */

/* This peer's signature over `target` at its pointer, verifying. */
static bool signature_at_pointer(ec_peer *p, const uint8_t target[33])
{
    char *path = hex_path(p, "system/signature/", target);
    ec_entity *sig = path ? ec_store_get_at(p->store, path) : NULL;
    free(path);
    size_t n = 0;
    const uint8_t *t = sig ? ec_ent_bytes(sig, "target", &n) : NULL;
    bool ok = t && n == 33 && memcmp(t, target, 33) == 0 &&
              ec_verify_signature(sig, p->identity->peer_entity);
    ec_entity_unref(sig);
    return ok;
}

/* (hop, bad): the minted_under or parent a stored grant rests on. */
static const ec_value *stored_hop(const ec_entity *e, bool *bad)
{
    *bad = false;
    static const char *const keys[2] = { "minted_under", "parent" };
    for (int i = 0; i < 2; i++) {
        const ec_value *v = present(ec_ent_field(e, keys[i]));
        if (!v) { continue; }
        if (v->kind != EC_BYTES) { *bad = true; return NULL; }
        return v;
    }
    return NULL;
}

/* §6.8 / §6.2 rule 3: walk a stored grant's authority (store only); every link valid now,
 * none revoked. */
static ec_req_verdict stored_authority_verdict(ec_peer *p, const ec_entity *e)
{
    uint64_t now = ec_now_ms();
    ec_entity **walk = NULL;
    size_t nw = 0;
    ec_req_verdict v = EC_REQ_ALLOW;
    ec_entity *current = ec_entity_ref((ec_entity *)e);
    for (;;) {
        bool seen = false;
        for (size_t i = 0; i < nw && !seen; i++) { seen = memcmp(walk[i]->hash, current->hash, 33) == 0; }
        if (seen) { v = EC_REQ_REVOKED; ec_entity_unref(current); break; }
        ec_entity **g = realloc(walk, (nw + 1) * sizeof(*g));
        if (!g) { v = EC_REQ_AUTHZ_DENY; ec_entity_unref(current); break; }
        walk = g;
        walk[nw++] = current;
        if (!ec_cap_temporal_fields_representable(current)) { v = EC_REQ_AUTHZ_DENY; break; }
        uint64_t cr = 0;
        if (ec_ent_uint(current, "created_at", &cr) && cr > now + EC_VALIDITY_SKEW_MS) {
            v = EC_REQ_NOT_YET_VALID;
            break;
        }
        v = ec_cap_validity_verdict(current, now);
        if (v != EC_REQ_ALLOW) { break; }
        bool bad = false;
        const ec_value *hop = stored_hop(current, &bad);
        if (bad) { v = EC_REQ_AUTHZ_DENY; break; }
        if (!hop) { break; }
        ec_entity *parent = ec_cap_resolve(NULL, p->store, hop->as.bytes.p, hop->as.bytes.len);
        if (!parent) { v = EC_REQ_REVOKED; break; }
        if (strcmp(parent->type, "system/capability/token") != 0) {
            ec_entity_unref(parent);
            v = EC_REQ_AUTHZ_DENY;
            break;
        }
        current = parent;
    }
    if (v == EC_REQ_ALLOW) {
        for (size_t i = 0; i < nw; i++) {
            if (ec_cap_is_revoked(p->local, p->store, walk[i], NULL)) { v = EC_REQ_REVOKED; break; }
        }
    }
    for (size_t i = 0; i < nw; i++) { ec_entity_unref(walk[i]); }
    free(walk);
    return v;
}

/* ── §6.9a seed policy (authenticate-time grant derivation) ─────────────────── */

static bool policy_entry_decodes(const ec_entity *e)
{
    if (!e || !e->data || e->data->kind != EC_MAP) { return false; }
    const ec_value *mu = present(ec_ent_field(e, "minted_under"));
    if (strcmp(e->type, "system/capability/policy-entry") == 0) {
        const ec_value *g = ec_ent_field(e, "grants"), *pp = ec_ent_field(e, "peer_pattern");
        const ec_value *ex = present(ec_ent_field(e, "expires_at")), *ttl = present(ec_ent_field(e, "ttl_ms"));
        return g && g->kind == EC_ARRAY && pp && pp->kind == EC_TEXT && (!ex || is_uint_v(ex)) &&
               (!ttl || is_uint_v(ttl)) && (!mu || mu->kind == EC_BYTES);
    }
    if (strcmp(e->type, "system/capability/token") == 0) {
        return !mu || mu->kind == EC_BYTES;
    }
    return false;
}

static bool policy_entry_live(ec_peer *p, const ec_entity *e)
{
    if (!policy_entry_decodes(e)) { return false; }
    if (strcmp(e->type, "system/capability/policy-entry") == 0) {
        return stored_authority_verdict(p, e) == EC_REQ_ALLOW;
    }
    if (present(ec_ent_field(e, "minted_under"))) {
        return stored_authority_verdict(p, e) == EC_REQ_ALLOW;
    }
    return true;
}

/* The entry's grants as a BORROWED array; *dead = true for a dead entry (matches,
 * grants nothing); NULL with !dead = not usable. */
static const ec_value *seed_entry_grants(ec_peer *p, const ec_entity *e, bool *dead)
{
    *dead = false;
    if (!policy_entry_live(p, e)) { *dead = true; return NULL; }
    const ec_value *g = ec_ent_field(e, "grants");
    if (strcmp(e->type, "system/capability/token") == 0) {
        if (signature_at_pointer(p, e->hash) && g && g->kind == EC_ARRAY) { return g; }
    } else if (strcmp(e->type, "system/capability/policy-entry") == 0) {
        if (g && g->kind == EC_ARRAY) { return g; }
    }
    return NULL;
}

/* The dual-form lookup (hex -> Base58 -> default). +1 ref or NULL; *matched. */
static ec_entity *matched_policy_entry(ec_peer *p, const uint8_t peer_hash[33],
                                       const char *remote_peer_id, bool *matched)
{
    *matched = false;
    char *hex = peer_hash ? ec_hex(peer_hash, 33) : NULL;
    const char *keys[3] = { hex, remote_peer_id, "default" };
    ec_entity *found = NULL;
    for (int i = 0; i < 3 && !*matched; i++) {
        if (!keys[i] || !keys[i][0]) { continue; }
        size_t n = strlen(p->local) + strlen(keys[i]) + 48;
        char *path = malloc(n);
        if (!path) { continue; }
        snprintf(path, n, "/%s/system/capability/policy/%s", p->local, keys[i]);
        found = ec_store_get_at(p->store, path);
        if (found) {
            *matched = true;
        } else {
            char *h = NULL;
            if (ec_store_hash_at(p->store, path, &h) == EC_OK) { *matched = true; }   /* bound, not held */
            free(h);
        }
        free(path);
    }
    free(hex);
    return found;
}

/* §6.9a: the floor UNION the matched entry's grants. owned array out. */
static ec_value *derive_seed_grants(ec_peer *p, const uint8_t peer_hash[33], const char *remote_peer_id)
{
    ec_value *floor = discovery_floor();
    if (!floor) { return NULL; }
    bool matched = false, dead = false;
    ec_entity *entry = matched_policy_entry(p, peer_hash, remote_peer_id, &matched);
    if (matched && entry) {
        const ec_value *g = seed_entry_grants(p, entry, &dead);
        for (size_t i = 0; g && i < g->as.arr.len; i++) {
            ec_value *c = ec_value_clone(g->as.arr.items[i]);
            if (c && ec_array_push(floor, c) != EC_OK) { ec_value_free(c); }
        }
    }
    ec_entity_unref(entry);
    return floor;
}

/* The chain §6.2 rule 4 reads for a STORED entry (core 0.8.4.18, "a hop is a holder"): the
 * token its minted_under names, then each hop -- minted_under where a link carries it, else
 * §5.5's parent (stored_hop) -- resolved from the store. False with no minted_under, or where a
 * hop does not decode or resolve. Every hop (F370). +1 refs in a malloc'd array. */
static bool stored_mint_chain_of(ec_peer *p, const ec_entity *entry, ec_entity ***links_out, size_t *n_out)
{
    *links_out = NULL;
    *n_out = 0;
    const ec_value *mu = present(ec_ent_field(entry, "minted_under"));
    if (!mu || mu->kind != EC_BYTES) { return false; }
    ec_entity *cur = ec_cap_resolve(NULL, p->store, mu->as.bytes.p, mu->as.bytes.len);
    ec_entity **links = NULL;
    size_t n = 0;
    while (cur) {
        ec_entity **g = realloc(links, (n + 1) * sizeof(*g));
        if (!g || n > EC_MAX_CHAIN_DEPTH) { ec_entity_unref(cur); break; }
        links = g;
        links[n++] = cur;
        bool bad = false;
        const ec_value *hop = stored_hop(cur, &bad);
        if (bad) { break; }
        if (!hop) { *links_out = links; *n_out = n; return true; }
        cur = ec_cap_resolve(NULL, p->store, hop->as.bytes.p, hop->as.bytes.len);
    }
    for (size_t i = 0; i < n; i++) { ec_entity_unref(links[i]); }
    free(links);
    return false;
}

/* authenticate's / renew's capability (§4.4 / §6.9a): the floor UNION the matched
 * entry's grants, carrying the matched entry's lifetime (MIN_DEFINED(created_at +
 * ttl_ms, live entry's expires_at)), recorded before it is returned. A mint revokes
 * nothing. */
static ec_status mint_handshake_token(ec_peer *p, const ec_entity *remote_peer,
                                      const char *remote_peer_id, ec_entity **token, ec_entity **sig)
{
    bool matched = false;
    ec_entity *entry = matched_policy_entry(p, remote_peer->hash, remote_peer_id, &matched);
    ec_value *grants = derive_seed_grants(p, remote_peer->hash, remote_peer_id);
    if (!grants) { ec_entity_unref(entry); return EC_ERR_OOM; }
    uint64_t created_at = ec_now_ms(), exp = 0;
    bool have = false;
    uint64_t depth = 0;
    bool carries = false;
    if (matched && entry && strcmp(entry->type, "system/capability/policy-entry") == 0) {
        uint64_t ttl = 0, ex = 0;
        if (ec_ent_uint(entry, "ttl_ms", &ttl) && ttl <= UINT64_MAX - created_at) {
            exp = created_at + ttl;
            have = true;
        }
        if (policy_entry_live(p, entry)) {
            if (ec_ent_uint(entry, "expires_at", &ex)) {
                if (!have || ex < exp) { exp = ex; }
                have = true;
            }
            /* core 0.8.4.18 §4.4 (-N): bounded by the caveats of the chain the live entry was
             * minted under, renew included: the depth §5.7 gives with the token in the child's
             * place, the lifetime within the least max_delegation_ttl. A denial does not
             * refuse: depth 0. No minted_under: none. A dead entry bounds nothing. */
            ec_entity **links = NULL;
            size_t n = 0;
            if (stored_mint_chain_of(p, entry, &links, &n)) {
                ec_mint_carry c;
                if (ec_cap_mint_caveats(links, n, created_at, &c) == EC_OK) {
                    if (c.has_ttl && c.ttl <= UINT64_MAX - created_at) {
                        if (!have || created_at + c.ttl < exp) { exp = created_at + c.ttl; }
                        have = true;
                    }
                    if (c.has_depth) { depth = c.depth; carries = true; }
                }
                for (size_t i = 0; i < n; i++) { ec_entity_unref(links[i]); }
                free(links);
            }
        }
    }
    ec_entity_unref(entry);
    return mint_token_cav(p, remote_peer->hash, grants, NULL, NULL, created_at, have ? &exp : NULL,
                          true, carries ? &depth : NULL, token, sig);
}

/* Unit-gate seam (test/catchup_0815.c): authenticate's mint, recorded like any other. */
ec_status ec_peer_mint_handshake_probe(ec_peer *p, const ec_entity *remote_peer, const char *remote_peer_id,
                                       ec_entity **token, ec_entity **sig)
{
    return mint_handshake_token(p, remote_peer, remote_peer_id, token, sig);
}

/* ── §6.2 *Withdrawal*: naming every root granted to an identity ───────────────── */

static bool naming_unjudged(ec_roots_naming *n, const char *path)
{
    char *c = strdup(path);
    char **g = c ? realloc(n->unjudged, (n->unjudged_len + 1) * sizeof(*g)) : NULL;
    if (!g) { free(c); n->oom = true; return false; }
    n->unjudged = g;
    n->unjudged[n->unjudged_len++] = c;
    return true;
}

/* Judge a root: its grantee the identity and it unrevoked -> named once (by hash). A root
 * whose grantee does not decode is reported at `where`. Borrows `root`. */
static void naming_name(ec_peer *p, ec_roots_naming *n, const uint8_t identity_hash[33],
                        ec_entity *root, const char *where)
{
    const ec_value *g = ec_ent_field(root, "grantee");
    if (!g || g->kind != EC_BYTES) { naming_unjudged(n, where); return; }
    if (g->as.bytes.len != 33 || memcmp(g->as.bytes.p, identity_hash, 33) != 0 ||
        ec_cap_revocation_marker_exists(p->local, p->store, root->hash)) {
        return;
    }
    for (size_t i = 0; i < n->roots_len; i++) {
        if (memcmp(n->roots[i]->hash, root->hash, 33) == 0) { return; }
    }
    ec_entity **r = realloc(n->roots, (n->roots_len + 1) * sizeof(*r));
    if (!r) { n->oom = true; return; }
    n->roots = r;
    n->roots[n->roots_len++] = ec_entity_ref(root);
}

/* Every entity bound under `prefix` (ending '/'), at any depth: appended to paths[] and ents[]
 * (+1 refs); a path bound and not held is reported unjudged. */
static void bound_under(ec_peer *p, const char *prefix, ec_roots_naming *n, char ***paths,
                        ec_entity ***ents, size_t *len)
{
    ec_list_entry *rows = NULL;
    size_t nrows = 0;
    if (ec_store_listing(p->store, prefix, &rows, &nrows) != EC_OK) {
        naming_unjudged(n, prefix);
        return;
    }
    for (size_t i = 0; i < nrows; i++) {
        size_t sz = strlen(prefix) + strlen(rows[i].segment) + 2;
        char *path = malloc(sz);
        if (!path) { n->oom = true; continue; }
        snprintf(path, sz, "%s%s", prefix, rows[i].segment);
        if (rows[i].hash_hex[0]) {
            ec_entity *e = ec_store_get_at(p->store, path);
            if (!e) {
                naming_unjudged(n, path);
            } else {
                char **gp = realloc(*paths, (*len + 1) * sizeof(*gp));
                if (gp) { *paths = gp; }
                ec_entity **ge = gp ? realloc(*ents, (*len + 1) * sizeof(*ge)) : NULL;
                if (ge) { *ents = ge; }
                char *pc = ge ? strdup(path) : NULL;
                if (!pc) { ec_entity_unref(e); n->oom = true; }
                else { (*paths)[*len] = pc; (*ents)[*len] = e; (*len)++; }
            }
        }
        if (rows[i].has_children) {
            path[sz - 2] = '/';
            path[sz - 1] = 0;
            bound_under(p, path, n, paths, ents, len);
        }
        free(path);
    }
    ec_store_listing_free(rows, nrows);
}

/* The root a stored entry's minted_under / parent chain rests on (+1 ref), or NULL when a
 * hop does not decode, does not resolve from the store, or cycles. */
static ec_entity *stored_chain_root(ec_peer *p, const ec_entity *e)
{
    uint8_t (*visited)[33] = NULL;
    size_t nv = 0;
    ec_entity *current = ec_entity_ref((ec_entity *)e);
    for (;;) {
        bool seen = false;
        for (size_t i = 0; i < nv && !seen; i++) { seen = memcmp(visited[i], current->hash, 33) == 0; }
        uint8_t (*g)[33] = seen ? NULL : realloc(visited, (nv + 1) * sizeof(*g));
        if (!g) { break; }
        visited = g;
        memcpy(visited[nv++], current->hash, 33);
        bool bad = false;
        const ec_value *hop = stored_hop(current, &bad);
        if (bad) { break; }
        if (!hop) { free(visited); return current; }
        ec_entity *next = ec_cap_resolve(NULL, p->store, hop->as.bytes.p, hop->as.bytes.len);
        ec_entity_unref(current);
        current = next;
        if (!current) { break; }
    }
    ec_entity_unref(current);
    free(visited);
    return NULL;
}

/* §6.2 *Withdrawal* (normative): "an implementation MUST be able to name every unrevoked
 * root whose grantee is a given remote identity and which it holds, through its issuance
 * record or as a link of a chain a stored entry carrying `minted_under` persisted, whatever
 * the state of that chain's other links". Ported from the keystone python peer (itself the
 * M1 peers' naming): roots deduplicated by hash, and every record or stored entry it could
 * not judge reported, so the naming is never read as complete when it is not. No reader's
 * verdict on a stored entry filters it; only the ROOT is judged (its grantee, unrevoked). */
ec_status ec_peer_issued_roots_for(ec_peer *p, const uint8_t identity_hash[33], ec_roots_naming *out)
{
    memset(out, 0, sizeof *out);
    /* (a) the issuance records */
    char *prefix = abs_path(p, "system/capability/issued/");
    ec_list_entry *rows = NULL;
    size_t nrows = 0;
    if (!prefix) { return EC_ERR_OOM; }
    if (ec_store_listing(p->store, prefix, &rows, &nrows) != EC_OK) {
        naming_unjudged(out, prefix);
    }
    for (size_t i = 0; i < nrows; i++) {
        if (!rows[i].hash_hex[0]) { continue; }
        size_t sz = strlen(prefix) + strlen(rows[i].segment) + 1;
        char *path = malloc(sz);
        if (!path) { out->oom = true; continue; }
        snprintf(path, sz, "%s%s", prefix, rows[i].segment);
        ec_entity *e = ec_store_get_at(p->store, path);
        char *hex = e ? ec_hex(e->hash, 33) : NULL;
        if (!hex || strcmp(hex, rows[i].segment) != 0) {
            naming_unjudged(out, path);  /* bound and not held, or a record binding another root */
        } else {
            naming_name(p, out, identity_hash, e, path);
        }
        free(hex);
        ec_entity_unref(e);
        free(path);
    }
    ec_store_listing_free(rows, nrows);
    free(prefix);

    /* (b) the roots stored `minted_under` entries rest on */
    static const char *const bases[2] = { "system/capability/grants/", "system/capability/policy/" };
    for (int b = 0; b < 2; b++) {
        char *base = abs_path(p, bases[b]);
        if (!base) { out->oom = true; continue; }
        char **paths = NULL;
        ec_entity **ents = NULL;
        size_t len = 0;
        bound_under(p, base, out, &paths, &ents, &len);
        for (size_t i = 0; i < len; i++) {
            ec_entity *e = ents[i];
            bool decodes = policy_entry_decodes(e) &&
                           (b != 0 || strcmp(e->type, "system/capability/token") == 0);
            bool bad = false;
            const ec_value *hop = stored_hop(e, &bad);
            if (!hop && !bad) {
                /* minted by the peer's own act: a root, named through (a) */
                if (!decodes) { naming_unjudged(out, paths[i]); }
                continue;
            }
            ec_entity *root = stored_chain_root(p, e);
            if (!root) {
                naming_unjudged(out, paths[i]);  /* a hop that does not decode, unresolvable, cycles */
                continue;
            }
            if (!decodes) { naming_unjudged(out, paths[i]); }
            naming_name(p, out, identity_hash, root, paths[i]);
            ec_entity_unref(root);
        }
        for (size_t i = 0; i < len; i++) {
            free(paths[i]);
            ec_entity_unref(ents[i]);
        }
        free(paths);
        free(ents);
        free(base);
    }
    return out->oom ? EC_ERR_OOM : EC_OK;
}

void ec_roots_naming_free(ec_roots_naming *n)
{
    for (size_t i = 0; i < n->roots_len; i++) { ec_entity_unref(n->roots[i]); }
    for (size_t i = 0; i < n->unjudged_len; i++) { free(n->unjudged[i]); }
    free(n->roots);
    free(n->unjudged);
    memset(n, 0, sizeof *n);
}

/* ── handler resolution (§6.6) backward tree-walk ────────────────────────────── */

/* The longest prefix of `path` bound to a system/handler. malloc'd or NULL. */
static char *resolve_handler_path(ec_peer *p, const char *path)
{
    char *buf = strdup(path);
    if (!buf) { return NULL; }
    for (;;) {
        ec_entity *e = ec_store_get_at(p->store, buf);
        bool hit = e && strcmp(e->type, "system/handler") == 0;
        ec_entity_unref(e);
        if (hit) { return buf; }
        char *slash = strrchr(buf, '/');
        if (!slash || slash == buf) { free(buf); return NULL; }
        *slash = 0;
    }
}

static const char *strip_local(const ec_peer *p, const char *pattern)
{
    size_t n = strlen(p->local);
    if (pattern[0] == '/' && strncmp(pattern + 1, p->local, n) == 0 && pattern[n + 1] == '/') {
        return pattern + n + 2;
    }
    return pattern;
}

/* The target handler's `constraint_keys` (S-13): a built-in declares none. +1 owned
 * array value (possibly empty). */
static ec_value *declared_constraint_keys(ec_peer *p, const char *pattern)
{
    ec_value *out = ec_array();
    if (!out || lookup_handler(p, strip_local(p, pattern))) { return out; }
    ec_entity *he = ec_store_get_at(p->store, pattern);
    const ec_value *v = he ? ec_ent_field(he, "constraint_keys") : NULL;
    for (size_t i = 0; v && v->kind == EC_ARRAY && i < v->as.arr.len; i++) {
        const ec_value *it = v->as.arr.items[i];
        if (it->kind == EC_TEXT) {
            ec_value *c = ec_value_clone(it);
            if (c && ec_array_push(out, c) != EC_OK) { ec_value_free(c); }
        }
    }
    ec_entity_unref(he);
    return out;
}

/* §5.2 check_grant_covers — the check §6.2 names for `revoke` and `configure`
 * (authorized on the path they write). */
static bool check_grant_covers(ec_peer *p, const char *handler_path, const char *operation,
                               const ec_value *resource, const ec_entity *capability,
                               const ec_envelope *env)
{
    if (!capability || strcmp(capability->type, "system/capability/token") != 0) { return false; }
    char *target_peer = NULL;
    if (ec_extract_peer(p->local, handler_path, &target_peer) != EC_OK) { return false; }
    char *frame = NULL;
    size_t gn = 0;
    if (!ec_ent_bytes(capability, "granter", &gn)) {
        frame = strdup(p->local);
    } else {
        frame = ec_cap_resolve_granter_peer_id(env, p->store, capability);
    }
    ec_value *declared = NULL;
    if (frame && strcmp(target_peer, p->local) == 0) {
        char *path = ec_dispatch_path(p->local, handler_path);
        char *pattern = path ? resolve_handler_path(p, path) : NULL;
        if (pattern) { declared = declared_constraint_keys(p, pattern); }
        free(path);
        free(pattern);
    }
    bool ok = frame && ec_cap_grants_cover_match(p->local, frame, operation, handler_path, target_peer,
                                                 resource, resource && resource->kind == EC_MAP,
                                                 capability, declared) != NULL;
    ec_value_free(declared);
    free(frame);
    free(target_peer);
    return ok;
}

/* ── §6.8 the handler's own grant ──────────────────────────────────────────── */

static bool absent_grant_admitted(ec_peer *p, const char *rel)
{
    const handler_row *r = lookup_handler(p, rel);
    if (r) { return r->no_grant; }
    char *path = abs_path(p, rel);
    ec_entity *he = path ? ec_store_get_at(p->store, path) : NULL;
    free(path);
    bool ok = false;
    if (he && strcmp(he->type, "system/handler") == 0 && !present(ec_ent_field(he, "expression_path"))) {
        const ec_value *is = present(ec_ent_field(he, "internal_scope"));
        const ec_value *rs = present(ec_ent_field(he, "requested_scope"));
        ok = (!is || (is->kind == EC_ARRAY && is->as.arr.len == 0)) &&
             (!rs || (rs->kind == EC_ARRAY && rs->as.arr.len == 0));
    }
    ec_entity_unref(he);
    return ok;
}

/* §6.8: the handler's grant exists at its path, is a token this peer granted, is signed
 * at its §3.5 pointer, and its stored authority holds — else 403 permission_denied. A
 * built-in declaring no scope runs with none. *grant +1 ref or NULL; false = refuse. */
static bool validate_own_grant(ec_peer *p, const char *pattern, ec_entity **grant)
{
    *grant = NULL;
    char *gp = NULL;
    if (ec_cap_grant_path_for(p->local, pattern, &gp) != EC_OK) { return false; }
    ec_entity *g = ec_store_get_at(p->store, gp);
    free(gp);
    if (!g) { return absent_grant_admitted(p, strip_local(p, pattern)); }
    size_t n = 0;
    const uint8_t *gr = ec_ent_bytes(g, "granter", &n);
    bool ok = strcmp(g->type, "system/capability/token") == 0 && gr && n == 33 &&
              memcmp(gr, p->identity->identity_hash, 33) == 0 && signature_at_pointer(p, g->hash) &&
              stored_authority_verdict(p, g) == EC_REQ_ALLOW;
    if (!ok) { ec_entity_unref(g); return false; }
    *grant = g;
    return true;
}

/* §6.3's serve bound: the handler entity's `max_scope`, else its own grant's `grants`.
 * Owned clone or NULL. */
static ec_value *serve_bound(ec_peer *p, const char *pattern)
{
    const char *rel = strip_local(p, pattern);
    char *hp = abs_path(p, rel);
    ec_entity *h = hp ? ec_store_get_at(p->store, hp) : NULL;
    free(hp);
    const ec_value *ms = h ? ec_ent_field(h, "max_scope") : NULL;
    ec_value *out = (ms && ms->kind == EC_ARRAY) ? ec_value_clone(ms) : NULL;
    ec_entity_unref(h);
    if (out) { return out; }
    char *gp = NULL;
    if (ec_cap_grant_path_for(p->local, rel, &gp) != EC_OK) { return NULL; }
    ec_entity *g = ec_store_get_at(p->store, gp);
    free(gp);
    const ec_value *gs = g ? ec_ent_field(g, "grants") : NULL;
    out = (gs && gs->kind == EC_ARRAY) ? ec_value_clone(gs) : NULL;
    ec_entity_unref(g);
    return out;
}

/* a token-shaped entity {grants: bound} (for check_path_permission over the bound) */
static ec_entity *bound_token(ec_value *bound /* consumed */)
{
    ec_value *m = ec_map();
    ec_entity *t = NULL;
    if (!kv(m, "grants", bound)) { ec_value_free(m); return NULL; }
    if (ec_entity_make_owning("system/capability/token", m, &t) != EC_OK) { return NULL; }
    return t;
}

/* ── connect handler (§4.4/§4.6/§4.7) ─────────────────────────────────────────── */

/* The nonce legs and `hello` are gone (0.8.4.11): the channel's binding value, which each
 * session proof signs, replaces the issued nonce (§4.7 "Retired"). */

static bool is_text_list(const ec_value *v)
{
    if (!v || v->kind != EC_ARRAY) { return false; }
    for (size_t i = 0; i < v->as.arr.len; i++) {
        if (!v->as.arr.items[i] || v->as.arr.items[i]->kind != EC_TEXT) { return false; }
    }
    return true;
}

static bool text_list_has(const ec_value *v, const char *want)
{
    for (size_t i = 0; v && i < v->as.arr.len; i++) {
        const char *t = ec_text_of(v->as.arr.items[i]);
        if (t && strcmp(t, want) == 0) { return true; }
    }
    return false;
}

/* §4.7 step 4 on the EXECUTE's own members: a connect operation is the session's own and
 * carries no `author`, `capability`, `audience` or `expires_at` (`once` is an unknown
 * member and ignored). */
static bool connect_structure_bad(const ec_entity *exec, ec_outcome *out)
{
    static const char *const forbidden[] = { "author", "capability", "audience", "expires_at" };
    for (size_t i = 0; i < 4; i++) {
        if (ec_ent_field(exec, forbidden[i])) {
            outcome_err(out, 400, "invalid_request",
                        "a connect operation carries none of author, capability, audience, expires_at");
            return true;
        }
    }
    return false;
}

static void connect_renew(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    ec_conn *c = ctx->conn;
    if (!c || !c->established || !c->remote_peer) {
        outcome_err(out, 401, "authentication_failed", NULL);
        return;
    }
    if (connect_structure_bad(ctx->exec, out)) { return; }
    ec_entity *token = NULL, *sig = NULL;
    if (mint_handshake_token(p, c->remote_peer, c->remote_peer_id, &token, &sig) != EC_OK) {
        outcome_err(out, 500, "internal_error", NULL);
        return;
    }
    outcome_grant(p, out, token, sig);
    ec_entity_unref(token);
    ec_entity_unref(sig);
}

static void connect_authenticate(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    ec_conn *conn = ctx->conn;
    const ec_entity *exec = ctx->exec;
    const ec_envelope *env = ctx->env;
    /* 3 — session state: a second `authenticate` (params not evaluated). */
    if (conn->established) {
        outcome_err(out, 409, "connection_already_established", NULL);
        return;
    }
    /* 4 — structure. */
    if (connect_structure_bad(exec, out)) { return; }
    ec_entity *auth = ec_ent_entity_field(exec, "params");
    if (!auth || strcmp(auth->type, EC_HS_AUTH_TYPE) != 0) {
        ec_entity_unref(auth);
        outcome_err(out, 400, "invalid_request", "authenticate: params is not an authenticate");
        return;
    }
    const ec_value *pidv = ec_ent_field(auth, "peer_id");
    const ec_value *pubv = ec_ent_field(auth, "public_key");
    const ec_value *ktv = ec_ent_field(auth, "key_type");
    const ec_value *protos = ec_ent_field(auth, "protocols");
    const ec_value *ts = ec_ent_field(auth, "timestamp");
    const ec_value *hfs = ec_ent_field(auth, "hash_formats");
    const ec_value *kts = ec_ent_field(auth, "key_types");
    const ec_value *grant = ec_ent_field(auth, "grant");
    const char *why = NULL;
    if (!pidv || pidv->kind != EC_TEXT || !pubv || pubv->kind != EC_BYTES ||
        !ktv || ktv->kind != EC_TEXT) {
        why = "authenticate: a required member is absent or mistyped";
    } else if (!is_text_list(protos) || protos->as.arr.len == 0) {
        why = "authenticate: protocols absent or empty";
    } else if (!is_uint_v(ts)) {
        why = "authenticate: timestamp absent or not a uint";
    } else if ((hfs && !is_text_list(hfs)) || (kts && !is_text_list(kts))) {
        why = "authenticate: hash_formats / key_types is not a text array";
    } else if (grant) {
        /* §3.8: a system/capability/grant RECORD {token: system/hash}, its token a hash
         * that decodes (§1.2). */
        const ec_value *tok = grant->kind == EC_MAP ? ec_map_get(grant, "token") : NULL;
        if (!tok || tok->kind != EC_BYTES || tok->as.bytes.len != 33 || tok->as.bytes.p[0] != 0x00) {
            why = "authenticate: grant is not a system/capability/grant";
        }
    }
    if (!why && auth->hash[0] != 0x00) {
        why = "authenticate: not authored under the floor format";   /* §4.5a item 1b */
    }
    uint64_t pkt = 0, pht = 0;
    uint8_t *pdig = NULL;
    size_t pdl = 0;
    const char *pid = ec_text_of(pidv);
    if (!why && (!pid || ec_peer_id_parse(pid, &pkt, &pht, &pdig, &pdl) != EC_OK)) {
        why = "authenticate: peer_id does not decode";
    }
    free(pdig);
    if (why) {
        ec_entity_unref(auth);
        outcome_err(out, 400, "invalid_request", why);
        return;
    }
    /* 5 — protocols. */
    if (!text_list_has(protos, EC_HS_PROTOCOL)) {
        ec_entity_unref(auth);
        outcome_err(out, 400, "incompatible_protocol", NULL);
        return;
    }
    /* 6 — hash_formats (absent: the floor). */
    if (hfs && !text_list_has(hfs, EC_HS_HASH_FORMAT)) {
        ec_entity_unref(auth);
        outcome_err(out, 400, "incompatible_hash_format", NULL);
        return;
    }
    /* 7 — key types: the key type the peer_id encodes and its form (§1.5), the
     * accept-set (mutual verifiability), and authenticate.key_type itself. */
    const char *kt = ec_text_of(ktv);
    if (pkt != EC_KEY_TYPE_ED25519 || pht != EC_HASH_TYPE_IDENTITY || pdl != 32 ||
        !ec_hs_peer_id_canonical(pid) || (kts && !text_list_has(kts, EC_HS_KEY_TYPE)) ||
        !kt || strcmp(kt, EC_HS_KEY_TYPE) != 0 || pubv->as.bytes.len != 32) {
        ec_entity_unref(auth);
        outcome_err(out, 400, "unsupported_key_type", NULL);
        return;
    }
    /* §4.6 step 1 — session binding: exactly one session-proof, bound to this session. */
    const ec_entity *proof = ec_hs_single_proof(env);
    size_t bl = 0, dl = 0;
    const uint8_t *pb = proof ? ec_ent_bytes(proof, "binding", &bl) : NULL;
    const uint8_t *pd = proof ? ec_ent_bytes(proof, "declarations", &dl) : NULL;
    const char *prole = proof ? ec_ent_text(proof, "role") : NULL;
    const char *ppid = proof ? ec_ent_text(proof, "peer_id") : NULL;
    const char *pch = proof ? ec_ent_text(proof, "channel") : NULL;
    if (!proof || !conn->have_binding || !prole || strcmp(prole, "initiator") != 0 ||
        !ppid || strcmp(ppid, pid) != 0 || !pb || bl != 32 || memcmp(pb, conn->binding, 32) != 0 ||
        !pch || !conn->channel || strcmp(pch, conn->channel) != 0 ||
        !pd || dl != 33 || memcmp(pd, auth->hash, 33) != 0) {
        ec_entity_unref(auth);
        outcome_err(out, 401, "authentication_failed", NULL);
        return;
    }
    /* step 2 — proof of possession. */
    uint8_t pub[32];
    memcpy(pub, pubv->as.bytes.p, 32);
    if (!ec_hs_proof_signed_by_key(proof, pub, env)) {
        ec_entity_unref(auth);
        outcome_err(out, 401, "authentication_failed", NULL);
        return;
    }
    /* step 3 — identity binding. */
    char *derived = NULL;
    bool bound = ec_peer_id_of_pubkey32(pub, &derived) == EC_OK && strcmp(derived, pid) == 0;
    free(derived);
    char *pid_copy = strdup(pid);
    ec_entity_unref(auth);
    if (!bound || !pid_copy) {
        free(pid_copy);
        outcome_err(out, 401, "identity_mismatch", NULL);
        return;
    }
    /* success: mint the §4.4 / §6.9a initial capability for the remote, recorded. */
    ec_entity *remote_peer = NULL;
    ec_entity *token = NULL, *sig = NULL;
    if (ec_peer_entity_of_pubkey(pub, &remote_peer) != EC_OK ||
        mint_handshake_token(p, remote_peer, pid_copy, &token, &sig) != EC_OK) {
        free(pid_copy);
        ec_entity_unref(remote_peer);
        outcome_err(out, 500, "internal_error", NULL);
        return;
    }
    conn->established = true;
    free(conn->remote_peer_id);
    conn->remote_peer_id = pid_copy;
    ec_entity_unref(conn->remote_peer);
    conn->remote_peer = remote_peer;
    outcome_grant(p, out, token, sig);
    ec_entity_unref(token);
    ec_entity_unref(sig);
}

static void h_connect(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    /* §4.7's order on a connect operation (member types, step 1a, ran at the
     * transport): an absent operation name -> 400; 2 — an operation this peer does not
     * implement -> 501, in any state; then the operation's own steps. */
    const char *op = ctx->op;
    if (!op || !op[0]) {
        outcome_err(out, 400, "invalid_request", "connect: operation absent");
        return;
    }
    if (strcmp(op, "authenticate") == 0) { connect_authenticate(p, ctx, out); return; }
    if (strcmp(op, "renew") == 0) { connect_renew(p, ctx, out); return; }
    op501(out, op);
}

bool ec_peer_is_connect_uri(ec_peer *p, const char *uri)
{
    if (!uri) { return false; }
    if (strcmp(uri, "system/protocol/connect") == 0) { return true; }
    char *path = NULL;
    bool yes = false;
    if (ec_canonicalize(p->local, uri, &path) == EC_OK) {
        char *want = abs_path(p, "system/protocol/connect");
        yes = want && strcmp(path, want) == 0;
        free(want);
    }
    free(path);
    return yes;
}

/* ── tree handler (§6.3) ─────────────────────────────────────────────────────── */

static ec_entity *params_entity(const ec_entity *exec) { return ec_ent_entity_field(exec, "params"); }

static bool is_pattern_path(const char *t) { return strchr(t, '*') != NULL; }

static bool ends_with_slash(const char *t) { size_t n = strlen(t); return n > 0 && t[n - 1] == '/'; }

/* Validate a caller-supplied resource target (§1.4 / §5.4): §1.4's path rules (no
 * control character, no empty segment), a peer-id first segment in its declared form
 * when absolute, and no `.`/`..` segment. */
static bool path_flex_ok(const char *target)
{
    if (!ec_path_rules_hold(target)) { return false; }
    const char *body = target;
    if (target[0] == '/') {
        char *seg = ec_first_segment(target);
        bool ok = seg && ec_is_peer_id(seg) && !ec_non_canonical_peer_segment(target);
        free(seg);
        if (!ok) { return false; }
        body = target + 1;
    }
    /* every segment of body; one trailing empty segment is a listing, allowed */
    size_t blen = strlen(body);
    if (blen && body[blen - 1] == '/') { blen--; }
    if (blen == 0) { return body[0] != '/'; }
    size_t st = 0;
    for (;;) {
        size_t e = st;
        while (e < blen && body[e] != '/') { e++; }
        size_t n = e - st;
        if (n == 0 || (n == 1 && body[st] == '.') || (n == 2 && body[st] == '.' && body[st + 1] == '.')) {
            return false;
        }
        if (e >= blen) { break; }
        st = e + 1;
    }
    return true;
}

/* §6.3 / §6.8 row 1: the caller's capability (its patterns in its granter's frame) AND
 * the handler's serve bound (local frame) both cover `path`. */
static bool caller_path_allowed(ec_peer *p, const ec_dctx *ctx, const char *operation, const char *path)
{
    if (!ctx || !ctx->has_cap || !ctx->caller_cap) { return true; }
    ec_value *bound = serve_bound(p, ctx->handler_pattern);
    if (!bound) { return false; }
    ec_entity *bt = bound_token(bound);
    bool ok = bt && ctx->granter_peer &&
              ec_cap_check_path_permission_framed(p->local, operation, path, ctx->caller_cap,
                                                  ctx->handler_pattern, ctx->granter_peer) &&
              ec_cap_check_path_permission(p->local, operation, path, bt, ctx->handler_pattern);
    ec_entity_unref(bt);
    return ok;
}

static bool covered_by_caller_exclude(ec_peer *p, const ec_entity *exec, const char *path)
{
    const ec_value *r = ec_ent_field(exec, "resource");
    const ec_value *x = (r && r->kind == EC_MAP) ? ec_map_get(r, "exclude") : NULL;
    if (!x || x->kind != EC_ARRAY) { return false; }
    char *cp = ec_canon(p->local, path);
    bool hit = false;
    for (size_t i = 0; cp && i < x->as.arr.len && !hit; i++) {
        const char *t = ec_text_of(x->as.arr.items[i]);
        if (!t) { continue; }
        char *ct = ec_canon(p->local, t);
        hit = ct && ec_matches_pattern(cp, ct);
        free(ct);
    }
    free(cp);
    return hit;
}

static bool entry_visible(ec_peer *p, const ec_dctx *ctx, const char *dir, const char *segment)
{
    size_t n = strlen(dir) + strlen(segment) + 2;
    char *child = malloc(n);
    if (!child) { return false; }
    snprintf(child, n, "%s%s%s", dir, ends_with_slash(dir) ? "" : "/", segment);
    bool ok = !covered_by_caller_exclude(p, ctx->exec, child) && caller_path_allowed(p, ctx, "get", child);
    free(child);
    return ok;
}

static void hex_to_bytes(const char *hex, uint8_t *out, size_t n)
{
    for (size_t j = 0; j < n; j++) {
        char b[3] = { hex[j * 2], hex[j * 2 + 1], 0 };
        out[j] = (uint8_t)strtol(b, NULL, 16);
    }
}

/* A directory listing FILTERED per §6.3 (each entry checked; `count` is the filtered
 * count), paged by `limit`/`offset`. An entry is the bare system/tree/listing-entry map,
 * never wrapped as an entity (NTS §2.8). */
static void build_listing(ec_peer *p, const ec_dctx *ctx, const char *path, ec_outcome *out)
{
    uint64_t limit = 0, offset = 0;
    bool has_limit = false;
    ec_entity *params = params_entity(ctx->exec);
    static const char *const keys[2] = { "limit", "offset" };
    for (int i = 0; i < 2; i++) {
        const ec_value *v = present(params_field(params, keys[i]));
        if (!v) { continue; }
        if (!is_uint_v(v)) {
            ec_entity_unref(params);
            outcome_err(out, 400, "invalid_params", i == 0 ? "get: limit is a primitive/uint"
                                                           : "get: offset is a primitive/uint");
            return;
        }
        if (i == 0) { limit = v->as.i.u; has_limit = true; } else { offset = v->as.i.u; }
    }
    ec_entity_unref(params);
    ec_list_entry *rows = NULL;
    size_t nrows = 0;
    if (ec_store_listing(p->store, path, &rows, &nrows) != EC_OK) {
        outcome_err(out, 500, "internal_error", NULL);
        return;
    }
    ec_value *entries = ec_map();
    uint64_t count = 0;
    for (size_t i = 0; entries && i < nrows; i++) {
        if (!entry_visible(p, ctx, path, rows[i].segment)) { continue; }
        uint64_t idx = count++;
        if (idx < offset || (has_limit && idx - offset >= limit)) { continue; }
        ec_value *data = ec_map();
        bool ok = kv(data, "has_children", ec_bool(rows[i].has_children));
        if (ok && rows[i].hash_hex[0]) {
            uint8_t h[33];
            hex_to_bytes(rows[i].hash_hex, h, 33);
            ok = kv(data, "hash", ec_bytes(h, 33));
        }
        if (!ok || !kv(entries, rows[i].segment, data)) {
            if (!ok) { ec_value_free(data); }
        }
    }
    ec_store_listing_free(rows, nrows);
    ec_value *m = ec_map();
    ec_entity *r = NULL;
    bool ok = kv(m, "path", ec_text(path));
    if (ok) { ok = kv(m, "entries", entries); } else { ec_value_free(entries); }
    ok = ok && kv(m, "count", ec_int_u(count)) && kv(m, "offset", ec_int_u(offset));
    if (!ok) { ec_value_free(m); outcome_err(out, 500, "internal_error", NULL); return; }
    if (ec_entity_make_owning("system/tree/listing", m, &r) == EC_OK) {
        outcome_ok(out, r);
    } else {
        outcome_err(out, 500, "internal_error", NULL);
    }
}

/* §6.3's `put` admission ladder: STRUCTURE (a non-empty text type, a PRESENT data, a
 * content_hash that is a well-formed system/hash of its format's width) -> 400
 * invalid_request, an unrun format -> 400 unsupported_content_hash_format; then HASH ->
 * 400 hash_mismatch. The carried hash IS the entity's address. +1 ref out or NULL. */
static ec_entity *admit_put(const ec_value *v, ec_outcome *out)
{
    const char *why = NULL;
    const ec_value *tv = (v && v->kind == EC_MAP) ? ec_map_get(v, "type") : NULL;
    const ec_value *dv = (v && v->kind == EC_MAP) ? ec_map_get(v, "data") : NULL;
    const ec_value *hv = (v && v->kind == EC_MAP) ? ec_map_get(v, "content_hash") : NULL;
    if (!v || v->kind != EC_MAP) { why = "put: entity is not a map"; }
    else if (!tv || tv->kind != EC_TEXT || tv->as.bytes.len == 0) { why = "put: entity.type absent, empty or not a text string"; }
    else if (!dv) { why = "put: entity.data absent"; }
    else if (!hv || hv->kind != EC_BYTES || hv->as.bytes.len == 0) { why = "put: entity.content_hash absent or not a byte string"; }
    if (why) { outcome_err(out, 400, "invalid_request", why); return NULL; }
    ec_hash_class c = ec_classify_hash(hv->as.bytes.p, hv->as.bytes.len);
    if (c == EC_HASH_MALFORMED) {
        outcome_err(out, 400, "invalid_request", "put: entity.content_hash is not a well-formed system/hash");
        return NULL;
    }
    if (c == EC_HASH_UNRUN) {
        outcome_err(out, 400, "unsupported_content_hash_format", "put: unsupported content_hash_format");
        return NULL;
    }
    if (c == EC_HASH_WRONG_WIDTH) {
        outcome_err(out, 400, "invalid_request", "put: content_hash length does not match its format code");
        return NULL;
    }
    char *type = strndup((const char *)tv->as.bytes.p, tv->as.bytes.len);
    ec_entity *e = NULL;
    if (!type || ec_entity_make(type, dv, &e) != EC_OK) {
        free(type);
        outcome_err(out, 500, "internal_error", NULL);
        return NULL;
    }
    free(type);
    if (memcmp(e->hash, hv->as.bytes.p, 33) != 0) {
        ec_entity_unref(e);
        outcome_err(out, 400, "hash_mismatch", "put: content_hash does not match content_hash({type, data})");
        return NULL;
    }
    return e;
}

/* one effective target, or an outcome. `put` refuses the absent case like the empty one. */
static char *single_target(ec_peer *p, const ec_dctx *ctx, bool absent_ok, bool *absent, ec_outcome *out)
{
    ec_effective eff;
    *absent = false;
    if (ec_cap_effective_targets(p->local, ctx->exec, &eff) != EC_OK) {
        ec_cap_effective_free(&eff);
        outcome_err(out, 500, "internal_error", NULL);
        return NULL;
    }
    if (!eff.had_resource && absent_ok) { *absent = true; return NULL; }
    if (!eff.had_resource || eff.len == 0) {
        ec_cap_effective_free(&eff);
        outcome_err(out, 400, "path_required", "tree: effective target list is empty");
        return NULL;
    }
    if (eff.len > 1) {
        ec_cap_effective_free(&eff);
        outcome_err(out, 400, "ambiguous_resource", "tree: more than one effective target");
        return NULL;
    }
    char *t = strdup(eff.items[0].s);
    ec_cap_effective_free(&eff);
    if (!t) { outcome_err(out, 500, "internal_error", NULL); }
    return t;
}

static void tree_get(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    bool absent = false;
    char *target = single_target(p, ctx, true, &absent, out);
    if (absent) {
        /* BROAD-RESULT (EXTENSION-TREE §2.2a): the absent case is the root listing,
         * checked on its prefix, the root, as naming it is. */
        char *root = abs_path(p, "");
        if (!root) { outcome_err(out, 500, "internal_error", NULL); return; }
        if (!caller_path_allowed(p, ctx, "get", root)) {
            outcome_err(out, 403, "capability_denied", root);
        } else {
            build_listing(p, ctx, root, out);
        }
        free(root);
        return;
    }
    if (!target) { return; }
    if (!path_flex_ok(target)) { outcome_err(out, 400, "invalid_path", target); free(target); return; }
    char *path = NULL;
    if (ec_canonicalize(p->local, target, &path) != EC_OK) { path = strdup(target); }
    if (!target[0] || ends_with_slash(target)) {
        build_listing(p, ctx, path, out);
        free(path); free(target);
        return;
    }
    if (is_pattern_path(target)) {
        outcome_err(out, 400, "malformed_resource", target);
        free(path); free(target);
        return;
    }
    free(target);
    if (!caller_path_allowed(p, ctx, "get", path)) {
        outcome_err(out, 403, "capability_denied", path);
        free(path);
        return;
    }
    bool hash_mode = false;
    ec_entity *params = params_entity(ctx->exec);
    const ec_value *mode = present(params_field(params, "mode"));
    if (mode) {
        const char *m = ec_text_of(mode);
        if (!m || (strcmp(m, "entity") != 0 && strcmp(m, "hash") != 0)) {
            ec_entity_unref(params);
            free(path);
            outcome_err(out, 400, "invalid_params", "get: mode is \"entity\" or \"hash\"");
            return;
        }
        hash_mode = strcmp(m, "hash") == 0;
    }
    ec_entity_unref(params);
    ec_entity *e = ec_store_get_at(p->store, path);
    if (!e) { outcome_err(out, 404, "not_found", path); free(path); return; }
    free(path);
    if (hash_mode) {
        ec_entity *h = NULL;
        ec_value *b = ec_bytes(e->hash, 33);
        ec_entity_unref(e);
        if (b && ec_entity_make_owning("system/hash", b, &h) == EC_OK) { outcome_ok(out, h); }
        else { outcome_err(out, 500, "internal_error", NULL); }
        return;
    }
    outcome_ok(out, e);
}

/* core 0.8.4.20 §6.3 *`put`'s result* (`-M`): a `put` that succeeds answers a `system/hash` whose
 * `data` IS the hash now bound at the path (a byte string, never a map carrying it): the written
 * entity's content_hash, or ZERO_HASH (§1.2) after a removal. BEFORE (until 2026-12-21): `{hash: h}`
 * for a write and `system/tree/put-result {removed: true}` for a removal. */
static void put_result(ec_outcome *out, const uint8_t bound[33])
{
    ec_entity *r = NULL;
    if (ec_entity_make_owning("system/hash", ec_bytes(bound, 33), &r) == EC_OK) {
        outcome_ok(out, r);
    } else {
        outcome_err(out, 500, "internal_error", NULL);
    }
}

static void tree_put(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    bool absent = false;
    char *target = single_target(p, ctx, false, &absent, out);
    if (!target) { return; }
    if (!path_flex_ok(target)) { outcome_err(out, 400, "invalid_path", target); free(target); return; }
    if (is_pattern_path(target) || ends_with_slash(target)) {
        outcome_err(out, 400, "malformed_resource", target);
        free(target);
        return;
    }
    char *path = NULL;
    if (ec_canonicalize(p->local, target, &path) != EC_OK) { path = strdup(target); }
    free(target);
    if (!path) { outcome_err(out, 500, "internal_error", NULL); return; }
    if (!caller_path_allowed(p, ctx, "put", path)) {
        outcome_err(out, 403, "capability_denied", path);
        free(path);
        return;
    }
    ec_entity *params = params_entity(ctx->exec);
    const ec_value *raw = present(params_field(params, "entity"));
    ec_entity *entity = NULL;
    if (raw) {
        entity = admit_put(raw, out);
        if (!entity) { ec_entity_unref(params); free(path); return; }
    }
    char *current = NULL;
    if (ec_store_hash_at(p->store, path, &current) != EC_OK) { current = NULL; }
    const ec_value *ev = params ? ec_ent_field(params, "expected_hash") : NULL;
    const char *refuse_code = NULL, *refuse_msg = NULL;
    uint64_t refuse_status = 0;
    if (ev) {
        bool create = false;
        char *evhex = NULL;
        if (ev->kind == EC_NULL) {
            create = true;
        } else if (ev->kind != EC_BYTES) {
            refuse_status = 400; refuse_code = "invalid_params"; refuse_msg = "put: expected_hash is not a system/hash";
        } else if (ev->as.bytes.len == 33 && memcmp(ev->as.bytes.p, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 33) == 0) {
            create = true;
        } else {
            ec_hash_class c = ec_classify_hash(ev->as.bytes.p, ev->as.bytes.len);
            if (c == EC_HASH_MALFORMED || c == EC_HASH_WRONG_WIDTH) {
                refuse_status = 400; refuse_code = "invalid_params"; refuse_msg = "put: expected_hash is not a well-formed system/hash";
            } else if (c == EC_HASH_UNRUN) {
                refuse_status = 400; refuse_code = "unsupported_content_hash_format"; refuse_msg = "put: expected_hash";
            } else {
                evhex = ec_hex(ev->as.bytes.p, ev->as.bytes.len);
            }
        }
        if (!refuse_code) {
            if (create && current) {
                refuse_status = 409; refuse_code = "hash_mismatch"; refuse_msg = path;
            } else if (!create && (!current || !evhex || strcmp(current, evhex) != 0)) {
                refuse_status = 409; refuse_code = "hash_mismatch"; refuse_msg = path;
            }
        }
        free(evhex);
    }
    ec_entity_unref(params);
    if (refuse_code) {
        outcome_err(out, refuse_status, refuse_code, refuse_msg);
    } else if (!entity) {
        if (!current) {
            outcome_err(out, 404, "not_found", path);
        } else {
            ec_store_unbind(p->store, path);
            static const uint8_t zero_hash[33] = {0};
            put_result(out, zero_hash);
        }
    } else {
        ec_store_bind(p->store, path, entity);
        put_result(out, entity->hash);
    }
    ec_entity_unref(entity);
    free(current);
    free(path);
}

static void h_tree(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    if (strcmp(ctx->op, "get") == 0) { tree_get(p, ctx, out); return; }
    if (strcmp(ctx->op, "put") == 0) { tree_put(p, ctx, out); return; }
    op501(out, ctx->op);
}

/* ── capability handler (§6.2) ───────────────────────────────────────────────── */

static bool is_zero_bytes(const uint8_t *h, size_t n)
{
    for (size_t i = 0; i < n; i++) { if (h[i]) { return false; } }
    return true;
}

/* §3.6 rule 1 at mint: a requested grant any of whose dimensions is unreadable, or whose
 * constraints/allowances is present, not null and not a map -> 400. */
static bool mint_readability_refusal(const ec_value *grants, ec_outcome *out)
{
    const char *why = NULL;
    if (!grants || grants->kind != EC_ARRAY) {
        why = "grants: absent or not an array";
    }
    for (size_t i = 0; !why && i < grants->as.arr.len; i++) {
        const ec_value *g = grants->as.arr.items[i];
        if (g->kind != EC_MAP) { why = "grant is not a map"; break; }
        if (!ec_cap_scope_readable(ec_map_get(g, "handlers"))) { why = "handlers: unreadable scope"; }
        else if (!ec_cap_scope_readable(ec_map_get(g, "resources"))) { why = "resources: unreadable scope"; }
        else if (!ec_cap_scope_readable(ec_map_get(g, "operations"))) { why = "operations: unreadable scope"; }
        else if (present(ec_map_get(g, "peers")) && !ec_cap_scope_readable(ec_map_get(g, "peers"))) {
            why = "peers: unreadable scope";
        } else {
            const ec_value *c = present(ec_map_get(g, "constraints")), *a = present(ec_map_get(g, "allowances"));
            if (c && c->kind != EC_MAP) { why = "constraints: not a map"; }
            else if (a && a->kind != EC_MAP) { why = "allowances: not a map"; }
        }
    }
    if (why) { outcome_err(out, 400, "invalid_request", why); return true; }
    return false;
}

/* A peers value that is not "*" and not a canonical peer-id: 400 unsupported_key_type
 * when it decodes in a form §1.5 does not admit, else 400 invalid_request. */
static bool mint_peers_refusal(const ec_value *grants, ec_outcome *out)
{
    for (size_t i = 0; grants && grants->kind == EC_ARRAY && i < grants->as.arr.len; i++) {
        const ec_value *g = grants->as.arr.items[i];
        const ec_value *pv = g->kind == EC_MAP ? ec_map_get(g, "peers") : NULL;
        if (!pv || pv->kind != EC_MAP) { continue; }
        static const char *const sides[2] = { "include", "exclude" };
        for (int s = 0; s < 2; s++) {
            const ec_value *vs = ec_map_get(pv, sides[s]);
            if (!vs || (s == 1 && vs->kind == EC_NULL)) { continue; }
            if (vs->kind != EC_ARRAY) {
                outcome_err(out, 400, "invalid_request", "peers: not an array");
                return true;
            }
            for (size_t k = 0; k < vs->as.arr.len; k++) {
                const char *v = ec_text_of(vs->as.arr.items[k]);
                if (!v) { outcome_err(out, 400, "invalid_request", "peers: not a text value"); return true; }
                if (strcmp(v, "*") == 0 || ec_is_canonical_peer_id(v)) { continue; }
                if (!ec_peer_id_decodes(v)) { outcome_err(out, 400, "invalid_request", "peers"); return true; }
                outcome_err(out, 400, "unsupported_key_type", "peers");
                return true;
            }
        }
    }
    return false;
}

static bool grants_within_framed(const ec_peer *p, const char *parent_frame, const ec_value *grants,
                                 const ec_value *parent_grants)
{
    for (size_t i = 0; grants && grants->kind == EC_ARRAY && i < grants->as.arr.len; i++) {
        bool hit = false;
        for (size_t j = 0; parent_grants && parent_grants->kind == EC_ARRAY &&
                           j < parent_grants->as.arr.len && !hit; j++) {
            hit = ec_cap_grant_subset(p->local, p->local, parent_frame, grants->as.arr.items[i],
                                      parent_grants->as.arr.items[j]);
        }
        if (!hit) { return false; }
    }
    return true;
}

/* the per-link frame of a capability: its granter's peer_id (malloc'd) or NULL */
static char *cap_frame(ec_peer *p, const ec_envelope *env, const ec_entity *cap)
{
    size_t n = 0;
    if (!ec_ent_bytes(cap, "granter", &n)) { return strdup(p->local); }
    return ec_cap_resolve_granter_peer_id(env, p->store, cap);
}

static bool grants_within_capability(ec_peer *p, const ec_value *grants, const ec_entity *cap,
                                     const ec_envelope *env)
{
    if (!cap) { return false; }
    char *frame = cap_frame(p, env, cap);
    bool ok = frame && grants_within_framed(p, frame, grants, ec_ent_field(cap, "grants"));
    free(frame);
    return ok;
}

/* §6.8 row 2: a write the handler makes on its own behalf is covered by its own grant (a
 * handler with no grant covers nothing). */
static bool own_put(ec_peer *p, const ec_dctx *ctx, const char *path)
{
    if (!ctx->has_cap) { return true; }
    return ctx->handler_grant &&
           ec_cap_check_path_permission(p->local, "put", path, ctx->handler_grant, "system/tree");
}

/* Persist the presented authority's chain links, so an entry minted under it resolves its
 * authority later (§6.2 rule 3). False when the chain does not collect. */
static bool retain_chain(ec_peer *p, const ec_dctx *ctx)
{
    if (!ctx->has_cap || !ctx->caller_cap) { return true; }
    ec_entity **links = NULL;
    size_t n = 0;
    if (ec_cap_collect_chain(ctx->caller_cap, ctx->env, p->store, &links, &n) != EC_OK) { return false; }
    for (size_t i = 0; i < n; i++) {
        ec_store_put(p->store, links[i]);
        ec_entity_unref(links[i]);
    }
    free(links);
    return true;
}

/* §5.7 mint_caveats over the PRESENTED capability's chain (§5.5), resolved through the
 * request's view (a chain that does not resolve was refused at verify; read as the leaf alone
 * here, which can only under-count a caveat). Shared by request, configure and register. */
static void presented_carry(ec_peer *p, const ec_dctx *ctx, const ec_entity *presented,
                            uint64_t created_at, ec_mint_carry *out)
{
    ec_entity **links = NULL;
    size_t n = 0;
    if (ec_cap_collect_chain(presented, ctx->env, p->store, &links, &n) == EC_OK) {
        if (ec_cap_mint_caveats(links, n, created_at, out) != EC_OK) { out->denied = true; out->has_depth = true; out->depth = 0; }
        for (size_t i = 0; i < n; i++) { ec_entity_unref(links[i]); }
        free(links);
    } else {
        ec_entity *one = (ec_entity *)presented;
        if (ec_cap_mint_caveats(&one, 1, created_at, out) != EC_OK) { out->denied = true; out->has_depth = true; out->depth = 0; }
    }
}

typedef bool (*within_fn)(ec_peer *p, const ec_dctx *ctx, const ec_value *grants, const void *arg);

/* §6.2 rule 2/3, §5.6 MIN_DEFINED: refuse an unreadable grant (400), a grant beyond the
 * caller's capability or its policy entry (403 scope_exceeds_authority); clamp the expiry
 * to MIN_DEFINED of every defined term; refuse an already-empty interval on a root (403
 * capability_expired); record a root. */
static void mint_bounded(ec_peer *p, const ec_dctx *ctx, const ec_value *req_grants,
                         const uint8_t grantee[33], const uint8_t *parent,
                         bool has_ceiling, const ec_value *ceiling_grants, const ec_entity *entry,
                         within_fn within, const void *within_arg, const uint64_t *parent_term,
                         ec_outcome *out)
{
    if (mint_readability_refusal(req_grants, out) || mint_peers_refusal(req_grants, out)) { return; }
    /* §5.4 (0.8.4.11): a grant pattern that canonicalizes to NEVER_MATCH makes the capability
     * invalid at mint: 400 invalid_path, BEFORE the scope test. BEFORE (until 2026-12-10):
     * the scope test ran first and answered 403 scope_exceeds_authority. */
    const char *never = ec_cap_grants_never_match(p->local, req_grants);
    if (never) { outcome_err(out, 400, "invalid_path", "a grant pattern canonicalizes to NEVER_MATCH"); return; }
    /* core 0.8.4.18 request step 2a (§6.2 rule 4): judged as a delegation from the presented
     * capability, before step 3; a denying chain is 403 capability_denied unless the ask is
     * empty (minted, depth 0). delegate (a parent) is bounded by its parent link. */
    uint64_t created_at = ec_now_ms(), exp = 0, t = 0;
    ec_mint_carry carry = { 0 };
    bool has_carry = !parent && ctx->has_cap && ctx->caller_cap;
    if (has_carry) {
        presented_carry(p, ctx, ctx->caller_cap, created_at, &carry);
        if (carry.denied && req_grants && req_grants->kind == EC_ARRAY && req_grants->as.arr.len > 0) {
            outcome_err(out, 403, "capability_denied", "request: the presented chain forbids the mint (rule 4)");
            return;
        }
    }
    if (!ctx->has_cap || !within(p, ctx, req_grants, within_arg)) {
        outcome_err(out, 403, "scope_exceeds_authority", NULL);
        return;
    }
    if (has_ceiling && !grants_within_framed(p, p->local, req_grants, ceiling_grants)) {
        outcome_err(out, 403, "scope_exceeds_authority", NULL);
        return;
    }
    bool have = false;
#define TERM(v) do { uint64_t v_ = (v); if (!have || v_ < exp) { exp = v_; } have = true; } while (0)
    if (parent_term) { TERM(*parent_term); }
    /* step 4's fourth term: created_at + ttl_in_force (rule 4), dropped where not representable. */
    if (has_carry && carry.has_ttl && carry.ttl <= UINT64_MAX - created_at) { TERM(created_at + carry.ttl); }
    if (ctx->caller_cap && ec_ent_uint(ctx->caller_cap, "expires_at", &t)) { TERM(t); }
    if (entry && strcmp(entry->type, "system/capability/policy-entry") == 0 && policy_entry_live(p, entry)) {
        if (ec_ent_uint(entry, "ttl_ms", &t) && t <= UINT64_MAX - created_at) { TERM(created_at + t); }
        if (ec_ent_uint(entry, "expires_at", &t)) { TERM(t); }
    }
    ec_entity *params = params_entity(ctx->exec);
    if (params && ec_ent_uint(params, "ttl_ms", &t) && t <= UINT64_MAX - created_at) { TERM(created_at + t); }
    ec_entity_unref(params);
#undef TERM
    if (!parent && have && exp <= created_at) {
        outcome_err(out, 403, "capability_expired", "request: the minted interval is empty");
        return;
    }
    ec_value *g = ec_value_clone(req_grants);
    ec_entity *token = NULL, *sig = NULL;
    if (!g || mint_token_cav(p, grantee, g, parent, "parent", created_at, have ? &exp : NULL,
                             parent == NULL, (has_carry && carry.has_depth) ? &carry.depth : NULL,
                             &token, &sig) != EC_OK) {
        outcome_err(out, 500, "internal_error", NULL);
        return;
    }
    outcome_grant(p, out, token, sig);
    ec_entity_unref(token);
    ec_entity_unref(sig);
}

static bool within_capability(ec_peer *p, const ec_dctx *ctx, const ec_value *grants, const void *arg)
{
    (void)arg;
    return grants_within_capability(p, grants, ctx->caller_cap, ctx->env);
}

typedef struct framed_arg { const char *frame; const ec_value *parent_grants; } framed_arg;

static bool within_framed(ec_peer *p, const ec_dctx *ctx, const ec_value *grants, const void *arg)
{
    (void)ctx;
    const framed_arg *a = arg;
    return grants_within_framed(p, a->frame, grants, a->parent_grants);
}

static void cap_request(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    size_t an = 0;
    const uint8_t *author = ec_ent_bytes(ctx->exec, "author", &an);
    if (!author || an != 33) { outcome_err(out, 403, "capability_denied", NULL); return; }
    ec_entity *params = params_entity(ctx->exec);
    const ec_value *req_grants = params_field(params, "grants");
    /* the policy-entry ceiling for THIS caller (§6.2 step 3) */
    ec_entity *sp = ec_cap_resolve(ctx->env, p->store, author, an);
    bool is_peer = sp && strcmp(sp->type, "system/peer") == 0;
    char *pid = is_peer ? ec_cap_peer_id_of(sp) : NULL;
    ec_entity_unref(sp);
    bool matched = false, dead = false;
    ec_entity *entry = matched_policy_entry(p, author, pid ? pid : "", &matched);
    free(pid);
    const ec_value *ceiling = NULL;
    ec_value *empty = ec_array();
    if (matched) {
        ceiling = entry ? seed_entry_grants(p, entry, &dead) : NULL;
        if (!ceiling) { ceiling = empty; }
    }
    mint_bounded(p, ctx, req_grants, author, NULL, matched, ceiling, entry, within_capability, NULL,
                 NULL, out);
    ec_value_free(empty);
    ec_entity_unref(entry);
    ec_entity_unref(params);
}

static void cap_delegate(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    ec_entity *params = params_entity(ctx->exec);
    size_t an = 0, pn = 0;
    const uint8_t *author = ec_ent_bytes(ctx->exec, "author", &an);
    const uint8_t *ph = params ? ec_ent_bytes(params, "parent", &pn) : NULL;
    ec_entity *parent = NULL;
    char *frame = NULL;
    if (!ph) {
        outcome_err(out, 400, "unexpected_params", "delegate: parent required");
    } else if (is_zero_bytes(ph, pn)) {
        outcome_err(out, 400, "unexpected_params", "delegate: zero parent");
    } else if (!author || an != 33 || memcmp(author, p->identity->identity_hash, 33) != 0) {
        outcome_err(out, 501, "unsupported_operation", "delegate: same-peer-only in v1");
    } else if (!(parent = ec_cap_resolve(ctx->env, p->store, ph, pn)) ||
               strcmp(parent->type, "system/capability/token") != 0) {
        outcome_err(out, 403, "capability_denied", "delegate: the parent does not resolve");
    } else {
        size_t gn = 0;
        const uint8_t *pg = ec_ent_bytes(parent, "grantee", &gn);
        if (!pg || gn != an || memcmp(pg, author, an) != 0) {
            outcome_err(out, 403, "capability_denied", "delegate: the caller does not hold the parent");
        } else if (!(frame = cap_frame(p, ctx->env, parent))) {
            outcome_err(out, 403, "capability_denied", "delegate: the parent's granter does not resolve");
        } else {
            framed_arg a = { frame, ec_ent_field(parent, "grants") };
            uint64_t pt = 0;
            bool hpt = ec_ent_uint(parent, "expires_at", &pt);
            uint8_t ph33[33];
            memcpy(ph33, ph, 33);
            mint_bounded(p, ctx, params_field(params, "grants"), author, ph33, false, NULL, NULL,
                         within_framed, &a, hpt ? &pt : NULL, out);
        }
    }
    free(frame);
    ec_entity_unref(parent);
    ec_entity_unref(params);
}

/* revoke is authorized on the marker it writes (§6.2): check_grant_covers over
 * system/capability/revocations/{hex}; written under the handler's own grant. */
static void cap_revoke(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    ec_entity *params = params_entity(ctx->exec);
    size_t tn = 0;
    const uint8_t *th = params ? ec_ent_bytes(params, "token", &tn) : NULL;
    if (!th) { outcome_err(out, 400, "unexpected_params", "revoke: missing token"); ec_entity_unref(params); return; }
    if (is_zero_bytes(th, tn)) { outcome_err(out, 400, "invalid_params", "revoke: zero token") /* -C Am. 5 row 59 */; ec_entity_unref(params); return; }
    char *hex = ec_hex(th, tn);
    size_t rn = (hex ? strlen(hex) : 0) + 48;
    char *marker_rel = malloc(rn);
    if (hex && marker_rel) { snprintf(marker_rel, rn, "system/capability/revocations/%s", hex); }
    free(hex);
    ec_value *res = NULL;
    if (!marker_rel || ec_resource_target(marker_rel, &res) != EC_OK) {
        free(marker_rel); ec_entity_unref(params);
        outcome_err(out, 500, "internal_error", NULL);
        return;
    }
    if (!check_grant_covers(p, "system/capability", "revoke", res, ctx->has_cap ? ctx->caller_cap : NULL, ctx->env)) {
        outcome_err(out, 403, "capability_denied", "revoke: the capability does not cover the marker");
    } else {
        char *path = abs_path(p, marker_rel);
        if (!path || !own_put(p, ctx, path)) {
            outcome_err(out, 403, "permission_denied", "revoke: outside the capability handler's own grant");
        } else {
            char *cur = NULL;
            if (ec_store_hash_at(p->store, path, &cur) != EC_OK) {
                ec_value *m = ec_map();
                ec_entity *mk = NULL;
                if (kv(m, "token", ec_bytes(th, tn)) && kv(m, "revoked_at", ec_int_u(ec_now_ms())) &&
                    ec_entity_make_owning("system/capability/revocation", m, &mk) == EC_OK) {
                    ec_store_bind(p->store, path, mk);
                    ec_entity_unref(mk);
                }
            }
            free(cur);
            ec_entity *empty = NULL;
            if (ec_empty_params(&empty) == EC_OK) { outcome_ok(out, empty); }
            else { outcome_err(out, 500, "internal_error", NULL); }
        }
        free(path);
    }
    ec_value_free(res);
    free(marker_rel);
    ec_entity_unref(params);
}

static bool all_hex_lower(const char *s)
{
    for (; *s; s++) { if (!strchr("0123456789abcdef", *s)) { return false; } }
    return true;
}

/* §6.2 configure: a peer_pattern of one of §6.2's forms; authorized on the policy path it
 * writes; the entry grants no more than the caller's capability, carries its expiry and
 * `minted_under` (rule 3); written under the handler's own grant, the chain persisted. */
static void cap_configure(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    ec_entity *params = params_entity(ctx->exec);
    const char *pp = params ? ec_text_of(ec_ent_field(params, "peer_pattern")) : NULL;
    char *policy_rel = NULL, *path = NULL;
    ec_value *res = NULL;
    if (!pp) { outcome_err(out, 400, "unexpected_params", "configure: missing peer_pattern"); goto done; }
    if (strcmp(pp, "default") == 0 || ec_is_canonical_peer_id(pp)) {
        /* ok */
    } else if (pp[0] && all_hex_lower(pp)) {
        if (!(strlen(pp) == 66 && pp[0] == '0' && pp[1] == '0')) {
            outcome_err(out, 400, "invalid_request", "configure: a hex peer_pattern is 00 + 64 lowercase hex");
            goto done;
        }
    } else {
        if (ec_peer_id_decodes(pp)) { outcome_err(out, 400, "unsupported_key_type", "configure: peer_pattern"); }
        else { outcome_err(out, 400, "invalid_request", "configure: peer_pattern is none of section 6.2's forms"); }
        goto done;
    }
    size_t n = strlen(pp) + 32;
    policy_rel = malloc(n);
    if (!policy_rel) { outcome_err(out, 500, "internal_error", NULL); goto done; }
    snprintf(policy_rel, n, "system/capability/policy/%s", pp);
    if (ec_resource_target(policy_rel, &res) != EC_OK) { outcome_err(out, 500, "internal_error", NULL); goto done; }
    if (!check_grant_covers(p, "system/capability", "configure", res, ctx->has_cap ? ctx->caller_cap : NULL, ctx->env)) {
        outcome_err(out, 403, "capability_denied", "configure: the capability does not cover the policy path");
        goto done;
    }
    const ec_value *g = ec_ent_field(params, "grants");
    if (mint_readability_refusal(g, out) || mint_peers_refusal(g, out)) { goto done; }
    /* core 0.8.4.18 configure's Order: classification, this path's 403, then rule 4 (403
     * capability_denied, an empty entry excepted), then scope_exceeds_authority. The entry
     * carries no caveats: a token minted under it reads them through minted_under (§4.4). */
    if (ctx->has_cap && ctx->caller_cap) {
        ec_mint_carry cc = { 0 };
        presented_carry(p, ctx, ctx->caller_cap, ec_now_ms(), &cc);
        if (cc.denied && g && g->kind == EC_ARRAY && g->as.arr.len > 0) {
            outcome_err(out, 403, "capability_denied", "configure: the presented chain forbids the mint (rule 4)");
            goto done;
        }
    }
    if (ctx->has_cap && !grants_within_capability(p, g, ctx->caller_cap, ctx->env)) {
        outcome_err(out, 403, "scope_exceeds_authority", "configure: the entry grants more than the caller's capability covers");
        goto done;
    }
    /* the entry: params' data less expires_at / parent / minted_under */
    ec_value *data = ec_map();
    for (size_t i = 0; data && params->data->kind == EC_MAP && i < params->data->as.map.len; i++) {
        const char *k = ec_text_of(params->data->as.map.entries[i].key);
        if (k && (strcmp(k, "expires_at") == 0 || strcmp(k, "parent") == 0 || strcmp(k, "minted_under") == 0)) {
            continue;
        }
        ec_value *ck = ec_value_clone(params->data->as.map.entries[i].key);
        ec_value *cv = ec_value_clone(params->data->as.map.entries[i].val);
        if (!ck || !cv || ec_map_put(data, ck, cv) != EC_OK) { ec_value_free(ck); ec_value_free(cv); }
    }
    if (ctx->has_cap && ctx->caller_cap) {
        uint64_t ex = 0;
        if (ec_ent_uint(ctx->caller_cap, "expires_at", &ex)) {
            if (ex <= ec_now_ms()) {
                ec_value_free(data);
                outcome_err(out, 403, "capability_expired",
                            "configure: the presented capability's expires_at is not later than the mint");
                goto done;
            }
            kv(data, "expires_at", ec_int_u(ex));
        }
        kv(data, "minted_under", ec_bytes(ctx->caller_cap->hash, 33));
    }
    ec_entity *entry = NULL;
    if (!data || ec_entity_make_owning("system/capability/policy-entry", data, &entry) != EC_OK) {
        outcome_err(out, 500, "internal_error", NULL);
        goto done;
    }
    path = abs_path(p, policy_rel);
    if (!path || !retain_chain(p, ctx) || !own_put(p, ctx, path)) {
        ec_entity_unref(entry);
        outcome_err(out, 403, "permission_denied", "configure: outside the capability handler's own grant");
        goto done;
    }
    ec_store_bind(p->store, path, entry);
    ec_entity_unref(entry);
    ec_entity *empty = NULL;
    if (ec_empty_params(&empty) == EC_OK) { outcome_ok(out, empty); }
    else { outcome_err(out, 500, "internal_error", NULL); }
done:
    free(path);
    free(policy_rel);
    ec_value_free(res);
    ec_entity_unref(params);
}

static void h_capability(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    const char *op = ctx->op;
    if (strcmp(op, "request") == 0) { cap_request(p, ctx, out); return; }
    if (strcmp(op, "delegate") == 0) { cap_delegate(p, ctx, out); return; }
    if (strcmp(op, "revoke") == 0) { cap_revoke(p, ctx, out); return; }
    if (strcmp(op, "configure") == 0) { cap_configure(p, ctx, out); return; }
    op501(out, op);
}

/* ── handlers handler (§6.2 / §6.13(a)) — register/unregister ────────────────── */

/* The install pattern is the resource's: one effective target, concrete,
 * system/handler/{pattern} (§6.2). malloc'd or NULL with an outcome. */
static char *register_pattern(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    ec_effective eff;
    if (ec_cap_effective_targets(p->local, ctx->exec, &eff) != EC_OK) {
        ec_cap_effective_free(&eff);
        outcome_err(out, 500, "internal_error", NULL);
        return NULL;
    }
    char *r = NULL;
    if (!eff.had_resource || eff.len == 0) {
        outcome_err(out, 400, "path_required", "register/unregister require a resource target");
    } else if (eff.len > 1) {
        outcome_err(out, 400, "ambiguous_resource", "register/unregister require exactly one resource target");
    } else if (is_pattern_path(eff.items[0].s) || ends_with_slash(eff.items[0].s)) {
        outcome_err(out, 400, "malformed_resource", eff.items[0].s);
    } else {
        char *prefix = abs_path(p, "system/handler/");
        char *target = NULL;
        if (prefix && ec_canonicalize(p->local, eff.items[0].s, &target) == EC_OK &&
            ec_startswith(prefix, target) && strlen(target) > strlen(prefix)) {
            r = strdup(target + strlen(prefix));
        } else {
            outcome_err(out, 400, "invalid_resource", "resource target MUST be system/handler/{pattern}");
        }
        free(prefix);
        free(target);
    }
    ec_cap_effective_free(&eff);
    return r;
}

static bool is_reserved_system_pattern(const char *pattern)
{
    return strcmp(pattern, "system") == 0 || ec_startswith("system/", pattern);
}

static char *rel2(const char *dir, const char *rest)
{
    size_t n = strlen(dir) + strlen(rest) + 1;
    char *s = malloc(n);
    if (s) { snprintf(s, n, "%s%s", dir, rest); }
    return s;
}

/* The entity bound at an expression_path, read as dispatch reads it (canonicalized, else
 * as written). +1 ref or NULL. */
static ec_entity *bound_expression(ec_peer *p, const char *expr_path)
{
    if (!expr_path) { return NULL; }
    char *ap = NULL;
    if (ec_canonicalize(p->local, expr_path, &ap) != EC_OK) { ap = strdup(expr_path); }
    ec_entity *e = ap ? ec_store_get_at(p->store, ap) : NULL;
    free(ap);
    return e;
}

static void handlers_register(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    char *pattern = register_pattern(p, ctx, out);
    if (!pattern) { return; }
    ec_entity *req = NULL;
    char *interface_rel = NULL, *grants_rel = NULL;
    char **writes = NULL;
    size_t nwrites = 0;
    ec_entity *token = NULL, *sig = NULL;
    if (is_reserved_system_pattern(pattern)) {
        outcome_err(out, 403, "forbidden_pattern",
                    "section 6.2: user-installed handlers MUST NOT register at system/* paths");
        goto done;
    }
    req = params_entity(ctx->exec);
    if (!req) { outcome_err(out, 400, "unexpected_params", "register: missing params"); goto done; }
    if (strcmp(req->type, "system/handler/register-request") != 0) {
        outcome_err(out, 400, "unexpected_params", "register expects register-request");
        goto done;
    }
    interface_rel = rel2("system/handler/", pattern);
    grants_rel = rel2("system/capability/grants/", pattern);
    const ec_value *manifest = ec_ent_field(req, "manifest");
    if (manifest && manifest->kind != EC_MAP) { manifest = NULL; }
    const ec_value *mp = present(manifest ? ec_map_get(manifest, "pattern") : NULL);
    if (mp && !(ec_text_of(mp) && strcmp(ec_text_of(mp), pattern) == 0)) {
        outcome_err(out, 400, "manifest_pattern_mismatch", "register: manifest.pattern is not the resource's pattern");
        goto done;
    }
    const char *name = manifest ? ec_text_of(ec_map_get(manifest, "name")) : NULL;
    if (!name) { name = pattern; }
    const ec_value *operations = manifest ? ec_map_get(manifest, "operations") : NULL;
    const ec_value *expr_path = manifest ? ec_map_get(manifest, "expression_path") : NULL;
    const ec_value *internal_scope = manifest ? ec_map_get(manifest, "internal_scope") : NULL;
    const ec_value *max_scope = manifest ? ec_map_get(manifest, "max_scope") : NULL;
    const ec_value *ckeys = manifest ? ec_map_get(manifest, "constraint_keys") : NULL;
    const ec_value *rs = ec_ent_field(req, "requested_scope");
    const ec_value *grant_scope = NULL;
    ec_value *empty_scope = ec_array();
    if (rs && rs->kind == EC_ARRAY) { grant_scope = rs; }
    else if (internal_scope && internal_scope->kind == EC_ARRAY) { grant_scope = internal_scope; }
    else { grant_scope = empty_scope; }
    const ec_entity *authority = ctx->has_cap ? ctx->caller_cap : NULL;
    if (!authority) {
        ec_value_free(empty_scope);
        outcome_err(out, 403, "capability_denied", "register: a mint at no authority");
        goto done;
    }
    /* core 0.8.4.18 register's pseudocode (rule 4, §5.7): judged as a delegation from the
     * authority this access runs under, before scope; an empty grant scope is never refused
     * for a caveat. The grant carries no delegation_caveats of its own. */
    uint64_t created_at = ec_now_ms(), expiry = 0;
    ec_mint_carry rc = { 0 };
    presented_carry(p, ctx, authority, created_at, &rc);
    if (rc.denied && grant_scope->kind == EC_ARRAY && grant_scope->as.arr.len > 0) {
        ec_value_free(empty_scope);
        outcome_err(out, 403, "capability_denied", "register: the presented chain forbids the mint (rule 4)");
        goto done;
    }
    if (!grants_within_capability(p, grant_scope, authority, ctx->env)) {
        ec_value_free(empty_scope);
        outcome_err(out, 403, "scope_exceeds_authority", "register: the handler's grant exceeds the authority of this access");
        goto done;
    }
    bool hexp = ec_ent_uint(authority, "expires_at", &expiry);
    /* rules 2 and 4: MIN_DEFINED(presented.expires_at, now + ttl in force), overflow dropped. */
    if (rc.has_ttl && rc.ttl <= UINT64_MAX - created_at && (!hexp || created_at + rc.ttl < expiry)) {
        expiry = created_at + rc.ttl;
        hexp = true;
    }
    if (hexp && expiry <= created_at) {
        ec_value_free(empty_scope);
        outcome_err(out, 403, "capability_expired", "register: the presented capability's expires_at is not later than the mint");
        goto done;
    }
    /* A `register` at a caller's request performs all five writes (§6.2): the grant's
     * `minted_under` is the link back to the token that authorized it. */
    ec_value *gs = ec_value_clone(grant_scope);
    ec_value_free(empty_scope);
    if (!gs || mint_token_ex(p, p->identity->identity_hash, gs, authority->hash, "minted_under",
                             created_at, hexp ? &expiry : NULL, false, &token, &sig) != EC_OK) {
        outcome_err(out, 500, "internal_error", NULL);
        goto done;
    }
    const ec_value *types = ec_ent_field(req, "types");
    size_t ntypes = (types && types->kind == EC_MAP) ? types->as.map.len : 0;
    writes = calloc(3 + ntypes, sizeof(char *));
    if (!writes) { outcome_err(out, 500, "internal_error", NULL); goto done; }
    writes[nwrites++] = abs_path(p, pattern);
    writes[nwrites++] = abs_path(p, interface_rel);
    writes[nwrites++] = abs_path(p, grants_rel);
    for (size_t i = 0; i < ntypes; i++) {
        const char *tn = ec_text_of(types->as.map.entries[i].key);
        if (!tn) { continue; }
        char *r = rel2("system/type/", tn);
        writes[nwrites++] = r ? abs_path(p, r) : NULL;
        free(r);
    }
    bool ok = retain_chain(p, ctx);
    for (size_t i = 0; ok && i < nwrites; i++) { ok = writes[i] && own_put(p, ctx, writes[i]); }
    if (!ok) {
        outcome_err(out, 403, "permission_denied", "register: outside the handlers handler's own grant");
        goto done;
    }
    /* the handler entity */
    ec_value *hd = ec_map();
    bool hok = kv(hd, "interface", ec_text(interface_rel));
    if (hok && expr_path && expr_path->kind == EC_TEXT) {
        hok = kv(hd, "expression_path", ec_value_clone(expr_path));
        /* core -J (0.8.4.13, §6.2 process_registration): `expression` is the hash of the
         * expression bound at expression_path WHEN register ran; absent when none is bound.
         * Dispatch runs only that one (§6.1 step 2, entity_native_dispatch). */
        ec_entity *bound = hok ? bound_expression(p, ec_text_of(expr_path)) : NULL;
        if (bound) { hok = kv(hd, "expression", ec_bytes(bound->hash, 33)); }
        ec_entity_unref(bound);
    }
    if (hok && internal_scope) { hok = kv(hd, "internal_scope", ec_value_clone(internal_scope)); }
    if (hok && max_scope && max_scope->kind == EC_ARRAY) { hok = kv(hd, "max_scope", ec_value_clone(max_scope)); }
    if (hok && ckeys && ckeys->kind == EC_ARRAY) { hok = kv(hd, "constraint_keys", ec_value_clone(ckeys)); }
    ec_entity *he = NULL;
    if (!hok || ec_entity_make_owning("system/handler", hd, &he) != EC_OK) {
        if (!hok) { ec_value_free(hd); }
        outcome_err(out, 500, "internal_error", NULL);
        goto done;
    }
    ec_store_bind(p->store, writes[0], he);
    ec_entity_unref(he);
    for (size_t i = 0, w = 3; i < ntypes; i++) {
        const char *tn = ec_text_of(types->as.map.entries[i].key);
        if (!tn) { continue; }
        const ec_value *tv = types->as.map.entries[i].val;
        ec_value *data;
        if (tv->kind == EC_MAP) {
            data = ec_value_clone(tv);
        } else {
            data = ec_map();
            if (!kv(data, "def", ec_value_clone(tv))) { ec_value_free(data); data = NULL; }
        }
        ec_entity *te = NULL;
        if (data && ec_entity_make_owning("system/type", data, &te) == EC_OK) {
            ec_store_bind(p->store, writes[w], te);
            ec_entity_unref(te);
        }
        w++;
    }
    ec_store_bind(p->store, writes[2], token);
    char *sp = hex_path(p, "system/signature/", token->hash);
    if (sp) { ec_store_bind(p->store, sp, sig); free(sp); }
    ec_value *im = ec_map();
    ec_entity *ie = NULL;
    bool iok = kv(im, "pattern", ec_text(pattern)) && kv(im, "name", ec_text(name)) &&
               kv(im, "operations", operations ? ec_value_clone(operations) : ec_map());
    if (iok && ec_entity_make_owning("system/handler/interface", im, &ie) == EC_OK) {
        ec_store_bind(p->store, writes[1], ie);
        ec_entity_unref(ie);
    } else if (!iok) {
        ec_value_free(im);
    }
    ec_value *rm = ec_map();
    ec_entity *rr = NULL;
    if (kv(rm, "pattern", ec_text(pattern)) && kv(rm, "grant", ec_value_clone(token->data)) &&
        ec_entity_make_owning("system/handler/register-result", rm, &rr) == EC_OK) {
        outcome_ok(out, rr);
    } else {
        outcome_err(out, 500, "internal_error", NULL);
    }
done:
    for (size_t i = 0; i < nwrites; i++) { free(writes[i]); }
    free(writes);
    ec_entity_unref(token);
    ec_entity_unref(sig);
    free(interface_rel);
    free(grants_rel);
    ec_entity_unref(req);
    free(pattern);
}

/* Removes the handler, its interface and its grant; NOT the grant's signature (rev 5:
 * unregister removes no signature). */
static void handlers_unregister(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    char *pattern = register_pattern(p, ctx, out);
    if (!pattern) { return; }
    char *hp = abs_path(p, pattern);
    ec_entity *h = hp ? ec_store_get_at(p->store, hp) : NULL;
    if (!h || strcmp(h->type, "system/handler") != 0) {
        outcome_err(out, 404, "not_registered", "unregister: no system/handler at the pattern");
    } else {
        char *g = rel2("system/capability/grants/", pattern), *i = rel2("system/handler/", pattern);
        char *paths[3] = { g ? abs_path(p, g) : NULL, abs_path(p, pattern), i ? abs_path(p, i) : NULL };
        bool ok = true;
        for (int k = 0; k < 3 && ok; k++) { ok = paths[k] && own_put(p, ctx, paths[k]); }
        if (!ok) {
            outcome_err(out, 403, "permission_denied", "unregister: outside the handlers handler's own grant");
        } else {
            for (int k = 0; k < 3; k++) { ec_store_unbind(p->store, paths[k]); }
            ec_entity *empty = NULL;
            if (ec_empty_params(&empty) == EC_OK) { outcome_ok(out, empty); }
            else { outcome_err(out, 500, "internal_error", NULL); }
        }
        for (int k = 0; k < 3; k++) { free(paths[k]); }
        free(g);
        free(i);
    }
    ec_entity_unref(h);
    free(hp);
    free(pattern);
}

static void h_handlers(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    if (strcmp(ctx->op, "register") == 0) { handlers_register(p, ctx, out); return; }
    if (strcmp(ctx->op, "unregister") == 0) { handlers_unregister(p, ctx, out); return; }
    op501(out, ctx->op);
}

/* ── §9.5 type registry (render-from-model) + system/type:validate ───────────── */

/*
 * Publish the full §9.5 53-type core floor as `system/type` entities under the local
 * namespace, bound at /{peer}/system/type/{name}. The per-type `data` maps come from the
 * GENERATED core_typedefs table (rendered from the cross-impl Go type model in the shared
 * test-vectors); each entity's content_hash is computed by our own S2-green codec over
 * {type,data} (render-from-model, byte-diffed against type-registry-vectors). This is
 * the surface the oracle's type_system category fetches at system/type/<name>.
 */
static ec_status publish_core_types(ec_peer *p)
{
    size_t total = ec_core_typedefs_count + ec_type_handler_typedefs_count;
    for (size_t k = 0; k < total; k++) {
        const ec_core_typedef *td = k < ec_core_typedefs_count
                                    ? &ec_core_typedefs[k]
                                    : &ec_type_handler_typedefs[k - ec_core_typedefs_count];
        ec_value *data = td->build();
        if (!data) {
            return EC_ERR_OOM;
        }
        ec_entity *e = NULL;
        if (ec_entity_make_owning("system/type", data, &e) != EC_OK) {
            return EC_ERR_OOM;       /* data consumed by make_owning */
        }
        size_t n = strlen(p->local) + strlen(td->name) + 32;
        char *path = malloc(n);
        if (!path) {
            ec_entity_unref(e);
            return EC_ERR_OOM;
        }
        snprintf(path, n, "/%s/system/type/%s", p->local, td->name);
        ec_store_bind(p->store, path, e);
        free(path);
        ec_entity_unref(e);
    }
    return EC_OK;
}

/*
 * system/type:validate — a real structural type-validate body (EXTENSION-TYPE floor).
 * Resolves the type definition (explicit `type_path` wins, else the subject entity's own
 * type), then checks required-field presence + reports unevaluated (extra) fields →
 * system/type/validate-result {valid, violations?, unevaluated_fields?}. Mirrors the Java
 * TypeHandler. An unknown type is a verdict (valid:false, kind:unknown_type), not a 4xx —
 * the request itself is well-formed.
 */
static void type_validate(ec_peer *p, ec_conn *conn, const ec_envelope *env,
                          const ec_entity *exec, const ec_entity *caller_cap,
                          const char *op, const char *handler_pattern, ec_outcome *out)
{
    (void)handler_pattern;   /* §6.3's path check is the tree handler's; carried for the interface */
    (void)conn; (void)env; (void)caller_cap;
    if (strcmp(op, "validate") != 0) {
        outcome_err(out, 501, "unsupported_operation", op);
        return;
    }
    ec_entity *req = ec_ent_entity_field(exec, "params");
    if (!req) {
        outcome_err(out, 400, "invalid_params", "validate requires a params entity");
        return;
    }
    ec_entity *subject = ec_ent_entity_field(req, "entity");
    if (!subject) {
        ec_entity_unref(req);
        outcome_err(out, 400, "unexpected_params", "validate-request missing entity");
        return;
    }
    /* §3.10 validate-request: {entity, type_name?} */
    const char *type_path = ec_ent_text(req, "type_name");
    const char *type_name = type_path ? type_path : subject->type;

    /* resolve the type definition from the local registry */
    size_t tpl = strlen(p->local) + strlen(type_name) + 32;
    char *tpath = malloc(tpl);
    ec_entity *typedef_e = NULL;
    if (tpath) {
        snprintf(tpath, tpl, "/%s/system/type/%s", p->local, type_name);
        typedef_e = ec_store_get_at(p->store, tpath);
        free(tpath);
    }

    if (!typedef_e) {
        /* unknown type → verdict (not a 4xx): one unknown_type violation */
        ec_value *m = ec_map();
        ec_value *vs = ec_array();
        ec_value *v = ec_map();
        bool bad = !m || !vs || !v;
        if (!bad) {
            ec_value *k;
            k = ec_text("kind"); bad |= !k || ec_map_put(v, k, ec_text("unknown_type")) != EC_OK;
            k = ec_text("field"); bad |= !k || ec_map_put(v, k, ec_text(type_name)) != EC_OK;
            k = ec_text("reason"); bad |= !k || ec_map_put(v, k, ec_text("no registered type definition")) != EC_OK;
        }
        ec_entity *r = NULL;
        if (!bad && ec_array_push(vs, v) == EC_OK) {
            v = NULL;
            ec_value *k1 = ec_text("valid");
            ec_value *k2 = ec_text("violations");
            if (k1 && k2 && ec_map_put(m, k1, ec_bool(false)) == EC_OK &&
                ec_map_put(m, k2, vs) == EC_OK &&
                ec_entity_make_owning("system/type/validate-result", m, &r) == EC_OK) {
                outcome_ok(out, r);
            } else {
                ec_value_free(k1); ec_value_free(k2); ec_value_free(vs); ec_value_free(m);
                outcome_err(out, 500, "internal_error", NULL);
            }
        } else {
            ec_value_free(v); ec_value_free(vs); ec_value_free(m);
            outcome_err(out, 500, "internal_error", NULL);
        }
        ec_entity_unref(subject);
        ec_entity_unref(req);
        return;
    }

    /* declared fields (a map of field-name → field-spec) + subject data (may be scalar) */
    const ec_value *fields = ec_ent_map_field(typedef_e, "fields");
    const ec_value *subj_data = (subject->data && subject->data->kind == EC_MAP)
                                ? subject->data : NULL;

    ec_value *violations = ec_array();
    ec_value *unevaluated = ec_array();
    bool bad = !violations || !unevaluated;

    /* required-field presence (a field is required unless its spec has optional:true) */
    if (!bad && fields && fields->kind == EC_MAP) {
        for (size_t i = 0; i < fields->as.map.len; i++) {
            const ec_value *fk = fields->as.map.entries[i].key;
            const ec_value *spec = fields->as.map.entries[i].val;
            if (!fk || fk->kind != EC_TEXT) {
                continue;
            }
            const char *fname = (const char *)fk->as.bytes.p;
            bool optional = false;
            if (spec && spec->kind == EC_MAP) {
                const ec_value *opt = ec_map_get(spec, "optional");
                optional = ec_v_is_true(opt);
            }
            bool present = subj_data && ec_map_get(subj_data, fname) != NULL;
            if (!optional && !present) {
                ec_value *viol = ec_map();
                ec_value *k;
                bool vb = !viol;
                k = ec_text("kind"); vb |= !k || ec_map_put(viol, k, ec_text("missing_required_field")) != EC_OK;
                k = ec_text("field"); vb |= !k || ec_map_put(viol, k, ec_text(fname)) != EC_OK;
                k = ec_text("reason"); vb |= !k || ec_map_put(viol, k, ec_text("required field absent")) != EC_OK;
                if (vb || ec_array_push(violations, viol) != EC_OK) {
                    ec_value_free(viol);
                    bad = true;
                    break;
                }
            }
        }
    }

    /* unevaluated (extra) fields not declared by the type — reporting, not a hard fail */
    if (!bad && subj_data) {
        for (size_t i = 0; i < subj_data->as.map.len; i++) {
            const ec_value *sk = subj_data->as.map.entries[i].key;
            if (!sk || sk->kind != EC_TEXT) {
                continue;
            }
            const char *sname = (const char *)sk->as.bytes.p;
            bool declared = fields && fields->kind == EC_MAP && ec_map_get(fields, sname) != NULL;
            if (!declared) {
                ec_value *e = ec_text(sname);
                if (!e || ec_array_push(unevaluated, e) != EC_OK) {
                    ec_value_free(e);
                    bad = true;
                    break;
                }
            }
        }
    }

    ec_entity *result = NULL;
    if (!bad) {
        bool valid = violations->as.arr.len == 0;
        ec_value *m = ec_map();
        ec_value *k = m ? ec_text("valid") : NULL;
        bool mb = !m || !k || ec_map_put(m, k, ec_bool(valid)) != EC_OK;
        if (!mb && violations->as.arr.len > 0) {
            ec_value *kv = ec_text("violations");
            mb = !kv || ec_map_put(m, kv, violations) != EC_OK;
            if (!mb) { violations = NULL; }
        }
        if (!mb && unevaluated->as.arr.len > 0) {
            ec_value *ku = ec_text("unevaluated_fields");
            mb = !ku || ec_map_put(m, ku, unevaluated) != EC_OK;
            if (!mb) { unevaluated = NULL; }
        }
        if (!mb && ec_entity_make_owning("system/type/validate-result", m, &result) == EC_OK) {
            outcome_ok(out, result);
        } else {
            ec_value_free(m);
            outcome_err(out, 500, "internal_error", NULL);
        }
    } else {
        outcome_err(out, 500, "internal_error", NULL);
    }
    ec_value_free(violations);
    ec_value_free(unevaluated);
    ec_entity_unref(typedef_e);
    ec_entity_unref(subject);
    ec_entity_unref(req);
}

static void h_type(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    type_validate(p, ctx->conn, ctx->env, ctx->exec, ctx->caller_cap, ctx->op, ctx->handler_pattern, out);
}

/* ── §7a conformance handlers ────────────────────────────────────────────────── */

static void h_validate_echo(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    (void)p;
    if (strcmp(ctx->op, "echo") != 0) { op501(out, ctx->op); return; }
    ec_entity *params = params_entity(ctx->exec);
    if (params) { outcome_ok(out, params); }
    else { outcome_err(out, 400, "invalid_params", "echo requires a params entity"); }
}

/* §6.11 handler-facing outbound dispatch over the SAME inbound connection (the reentry
 * seam). `carried` go in `included` (§5.5 resolves granters and signers by hash out of
 * it). capability == NULL is the AMBIENT arm: the EXECUTE carries no `capability`. The
 * EXECUTE carries `audience` = the session's peer (§3.2: required with author). */
static ec_envelope *outbound_dispatch(ec_peer *p, ec_conn *conn, const char *uri, const char *operation,
                                      ec_entity *params, const ec_entity *capability,
                                      ec_entity **carried, size_t ncarried, ec_value *resource)
{
    if (!conn || !conn->io) { ec_value_free(resource); return NULL; }
    pthread_mutex_lock(&conn->lock);
    int n = ++conn->out_counter;
    pthread_mutex_unlock(&conn->lock);
    char rid[32];
    snprintf(rid, sizeof(rid), "out-%d", n);
    ec_entity *exec = NULL;
    if (ec_make_execute_ex(rid, uri, operation, params, p->identity->identity_hash,
                           capability ? capability->hash : NULL, resource,
                           conn->remote_peer_id, NULL, &exec) != EC_OK) {
        return NULL;
    }
    ec_entity *exec_sig = NULL;
    ec_envelope *req = NULL;
    if (ec_identity_sign(p->identity, exec, &exec_sig) != EC_OK || ec_env_new(exec, &req) != EC_OK) {
        ec_entity_unref(exec);
        ec_entity_unref(exec_sig);
        return NULL;
    }
    ec_entity_unref(exec);
    if (capability) { ec_env_add(req, (ec_entity *)capability); }
    for (size_t i = 0; i < ncarried; i++) { ec_env_add(req, carried[i]); }
    ec_env_add(req, p->identity->peer_entity);
    ec_env_add(req, exec_sig);
    ec_entity_unref(exec_sig);
    ec_envelope *resp = ec_io_outbound(conn->io, req);
    ec_env_free(req);
    return resp;
}

/* An ARRAY of nested entities at `key` (plural carrier), falling back to the SINGULAR
 * spelling as a list of one. *present_out: the key held an array or the singular held an
 * entity. false = malformed (a member that does not decode). */
static bool entity_list_field(const ec_entity *e, const char *key, const char *singular,
                              ec_entity ***out, size_t *out_len, bool *present_out)
{
    *out = NULL;
    *out_len = 0;
    *present_out = false;
    const ec_value *v = ec_ent_field(e, key);
    if (v && v->kind == EC_ARRAY) {
        *present_out = true;
        size_t n = v->as.arr.len;
        if (n == 0) { return true; }
        ec_entity **items = calloc(n, sizeof(*items));
        if (!items) { return false; }
        for (size_t i = 0; i < n; i++) {
            if (ec_entity_of_cbor(v->as.arr.items[i], &items[i]) != EC_OK || !items[i]) {
                for (size_t j = 0; j < i; j++) { ec_entity_unref(items[j]); }
                free(items);
                return false;
            }
        }
        *out = items;
        *out_len = n;
        return true;
    }
    if (v && v->kind != EC_NULL && !singular) { return false; }
    if (!singular) { return true; }
    ec_entity *one = ec_ent_entity_field(e, singular);
    if (!one) { return true; }
    ec_entity **items = calloc(1, sizeof(*items));
    if (!items) { ec_entity_unref(one); return false; }
    items[0] = one;
    *out = items;
    *out_len = 1;
    *present_out = true;
    return true;
}

static void entity_list_free(ec_entity **items, size_t n)
{
    for (size_t i = 0; i < n; i++) { ec_entity_unref(items[i]); }
    free(items);
}

/* ── §4.7 a dial that names a peer: dispatch-outbound to a THIRD peer ───────────
 * The contract the five M1 peers share (keystone, 2026-12-10), translated from the python
 * peer's Peer.transport_profiles_of / dial_named_peer: a target naming a peer P that is
 * neither this peer nor the caller is reached by DIALING P through P's transport profiles
 * in THIS peer's tree, system/peer/transport/{h}/ ({h}: lowercase hex of P's identity
 * entity's content hash, §3.13), ordered (priority asc — `primary` defaults to 0, any
 * other profile-id to 100 — then profile-id), each dialed expecting P until one
 * establishes; §4.7's initiator checks run in the handshake and refuse an impostor with
 * no byte. The dialer sends `grant` (§4.4: a serving peer that dials). None usable, or
 * none established: 503 service_unavailable. */

static const char *const PROFILE_REQUIRED[] = {
    "peer_id", "transport_type", "endpoint", "supported_ops", "freshness", "nonce_required", "cap_flow",
};

/* P's identity entity, from an identity-form Ed25519 peer_id in its canonical form; +1 ref
 * or NULL. */
static ec_entity *identity_entity_of(const char *peer_id)
{
    uint64_t kt = 0, ht = 0;
    uint8_t *dig = NULL;
    size_t dl = 0;
    ec_entity *pe = NULL;
    if (ec_peer_id_parse(peer_id, &kt, &ht, &dig, &dl) == EC_OK && kt == EC_KEY_TYPE_ED25519 &&
        ht == EC_HASH_TYPE_IDENTITY && dl == 32) {
        char *canon = NULL;
        if (ec_peer_id_of_pubkey32(dig, &canon) == EC_OK && strcmp(canon, peer_id) == 0) {
            (void)ec_peer_entity_of_pubkey(dig, &pe);
        }
        free(canon);
    }
    free(dig);
    return pe;
}

static void transport_profiles_free(ec_tprofile *v, size_t n)
{
    for (size_t i = 0; i < n; i++) { free(v[i].segment); free(v[i].host); }
    free(v);
}

ec_status ec_peer_transport_profiles(ec_peer *p, const char *peer_id, ec_tprofile **out, size_t *out_n)
{
    *out = NULL;
    *out_n = 0;
    ec_entity *pe = identity_entity_of(peer_id);
    if (!pe) { return EC_OK; }
    char *hex = ec_hex(pe->hash, 33);
    ec_entity_unref(pe);
    if (!hex) { return EC_ERR_OOM; }
    size_t bl = strlen(p->local) + strlen(hex) + 32;
    char *base = malloc(bl);
    if (!base) { free(hex); return EC_ERR_OOM; }
    snprintf(base, bl, "/%s/system/peer/transport/%s", p->local, hex);
    free(hex);
    ec_list_entry *rows = NULL;
    size_t nrows = 0;
    ec_tprofile *v = NULL;
    size_t n = 0;
    ec_status st = ec_store_listing(p->store, base, &rows, &nrows);
    if (st != EC_OK) { free(base); return st; }
    v = nrows ? calloc(nrows, sizeof(*v)) : NULL;
    for (size_t i = 0; v && i < nrows; i++) {
        if (!rows[i].hash_hex[0]) { continue; }
        size_t pl = strlen(base) + strlen(rows[i].segment) + 2;
        char *path = malloc(pl);
        if (!path) { continue; }
        snprintf(path, pl, "%s/%s", base, rows[i].segment);
        ec_entity *e = ec_store_get_at(p->store, path);
        free(path);
        const char *pref = "system/peer/transport/";
        bool ok = e && ec_startswith(pref, e->type) && e->data && e->data->kind == EC_MAP;
        const char *suffix = ok ? e->type + strlen(pref) : NULL;
        for (size_t k = 0; ok && k < sizeof PROFILE_REQUIRED / sizeof PROFILE_REQUIRED[0]; k++) {
            ok = ec_ent_field(e, PROFILE_REQUIRED[k]) != NULL;
        }
        /* EXTENSION-NETWORK §6.5.1a D5: a transport_type that does not match its type is
         * rejected; `tcp` over `ecs` is the one transport and binding this peer dials. */
        const char *tt = ok ? ec_text_of(ec_ent_field(e, "transport_type")) : NULL;
        ok = ok && tt && strcmp(tt, suffix) == 0 && strcmp(suffix, "tcp") == 0;
        const ec_value *chv = ok ? ec_ent_field(e, "channel") : NULL;
        ok = ok && (!chv || (ec_text_of(chv) && strcmp(ec_text_of(chv), "ecs") == 0));
        const ec_value *ep = ok ? ec_ent_map_field(e, "endpoint") : NULL;
        const char *url = ep ? ec_text_of(ec_map_get(ep, "url")) : NULL;
        ok = ok && url && ec_startswith("tcp://", url);
        const char *hp = ok ? url + 6 : NULL;
        const char *colon = hp ? strrchr(hp, ':') : NULL;
        long port = 0;
        if (ok && colon && colon > hp && colon[1]) {
            for (const char *c = colon + 1; *c && port <= 65535; c++) {
                if (*c < '0' || *c > '9') { port = -1; break; }
                port = port * 10 + (*c - '0');
            }
        } else {
            ok = false;
        }
        ok = ok && port > 0 && port <= 65535;
        uint64_t prio = strcmp(rows[i].segment, "primary") == 0 ? 0 : 100;
        const ec_value *pv = ok ? ec_ent_field(e, "priority") : NULL;
        if (pv) { ok = is_uint_v(pv); if (ok) { prio = pv->as.i.u; } }
        if (ok) {
            v[n].segment = strdup(rows[i].segment);
            v[n].host = strndup(hp, (size_t)(colon - hp));
            v[n].port = (int)port;
            v[n].priority = prio;
            if (v[n].segment && v[n].host) { n++; }
            else { free(v[n].segment); free(v[n].host); v[n].segment = v[n].host = NULL; }
        }
        ec_entity_unref(e);
    }
    ec_store_listing_free(rows, nrows);
    free(base);
    /* (priority asc, profile-id) — insertion sort, small n */
    for (size_t i = 1; i < n; i++) {
        ec_tprofile t = v[i];
        size_t j = i;
        while (j > 0 && (v[j - 1].priority > t.priority ||
                         (v[j - 1].priority == t.priority && strcmp(v[j - 1].segment, t.segment) > 0))) {
            v[j] = v[j - 1];
            j--;
        }
        v[j] = t;
    }
    if (n == 0) { free(v); v = NULL; }
    *out = v;
    *out_n = n;
    return EC_OK;
}

void ec_peer_transport_profiles_free(ec_tprofile *v, size_t n) { transport_profiles_free(v, n); }

/* Establish a SERVED session with `peer_id` through its profiles, or NULL and *why. The
 * client is kept in p->dialed (closed at ec_peer_free). */
static ec_client *dial_named_peer(ec_peer *p, const char *peer_id, const char **why)
{
    ec_tprofile *prof = NULL;
    size_t np = 0;
    if (ec_peer_transport_profiles(p, peer_id, &prof, &np) != EC_OK || np == 0) {
        *why = "no usable transport profile for the target peer under system/peer/transport/";
        transport_profiles_free(prof, np);
        return NULL;
    }
    ec_entity *remote = identity_entity_of(peer_id);
    ec_entity *tok = NULL, *sig = NULL;
    ec_client *cl = NULL;
    /* §4.4: the grant this serving dialer sends — floor ∪ its policy entry for P. */
    if (!remote || mint_handshake_token(p, remote, peer_id, &tok, &sig) != EC_OK) {
        *why = "could not mint the dialer's grant";
    } else {
        for (size_t i = 0; i < np && !cl; i++) {
            if (ec_client_dial_named(p, prof[i].host, prof[i].port, peer_id, tok, sig, &cl) != EC_OK) {
                cl = NULL;
            }
        }
        if (!cl) { *why = "no session with the target peer established through its profiles"; }
    }
    ec_entity_unref(remote);
    ec_entity_unref(tok);
    ec_entity_unref(sig);
    transport_profiles_free(prof, np);
    if (cl) {
        pthread_mutex_lock(&p->dialed_lock);
        bool kept = false;
        if (p->dialed_len == p->dialed_cap) {
            size_t nc = p->dialed_cap ? p->dialed_cap * 2 : 4;
            ec_client **g = realloc(p->dialed, nc * sizeof(*g));
            if (g) { p->dialed = g; p->dialed_cap = nc; }
        }
        if (p->dialed_len < p->dialed_cap) { p->dialed[p->dialed_len++] = cl; kept = true; }
        pthread_mutex_unlock(&p->dialed_lock);
        if (!kept) { ec_client_close(cl); cl = NULL; *why = "out of memory"; }
    }
    return cl;
}

ec_conn *ec_peer_dial_named(ec_peer *p, const char *peer_id, const char **why)
{
    ec_client *c = dial_named_peer(p, peer_id, why);
    return c ? ec_client_conn(c) : NULL;
}

static void h_validate_dispatch_outbound(ec_peer *p, const ec_dctx *ctx, ec_outcome *out)
{
    if (strcmp(ctx->op, "dispatch") != 0) { op501(out, ctx->op); return; }
    ec_entity *params = params_entity(ctx->exec);
    if (!params) { outcome_err(out, 400, "invalid_params", "dispatch-outbound requires params"); return; }
    const char *target = ec_text_of(ec_ent_field(params, "target"));
    const char *operation = ec_text_of(ec_ent_field(params, "operation"));
    if (!target) { target = ""; }
    if (!operation) { operation = ""; }
    const ec_value *value = present(ec_ent_field(params, "value"));
    ec_entity *capability = ec_ent_entity_field(params, "reentry_capability");
    ec_entity **granters = NULL, **sigs = NULL, **ancestors = NULL;
    size_t ng = 0, ns = 0, na = 0;
    bool pg = false, ps = false, pa = false;
    char *rel_target = NULL, *target_peer = NULL, *gp = NULL;
    ec_envelope *bundle = NULL, *resp = NULL;
    ec_entity *inner = NULL, *own_grant = NULL;
    ec_value *resource = NULL;
    bool g_ok = entity_list_field(params, "reentry_granters", "reentry_granter", &granters, &ng, &pg);
    bool s_ok = entity_list_field(params, "reentry_cap_signatures", "reentry_cap_signature", &sigs, &ns, &ps);
    if (!value) { outcome_err(out, 400, "invalid_params", "dispatch-outbound requires value"); goto done; }
    /* The triple is ALL-OR-NONE (§7a.1); an empty array is partial, not present. */
    int n_present = (capability ? 1 : 0) + (g_ok && ng ? 1 : 0) + (s_ok && ns ? 1 : 0);
    if (!g_ok || !s_ok || (n_present != 0 && n_present != 3)) {
        outcome_err(out, 400, "invalid_params", "dispatch-outbound reentry authority is all-or-none");
        goto done;
    }
    bool has_cred = n_present == 3;
    /* §7a.1: `reentry_ancestors` carries the credential's chain above the leaf. */
    const ec_value *av = present(ec_ent_field(params, "reentry_ancestors"));
    if (av && (av->kind != EC_ARRAY || !entity_list_field(params, "reentry_ancestors", NULL, &ancestors, &na, &pa))) {
        outcome_err(out, 400, "invalid_params", "reentry_ancestors must be an array of capability entities");
        goto done;
    }
    if (na && !has_cred) {
        outcome_err(out, 400, "invalid_params", "reentry_ancestors belongs to the presented arm");
        goto done;
    }
    if (ec_entity_make("primitive/any", value, &inner) != EC_OK) { outcome_err(out, 500, "internal_error", NULL); goto done; }
    if (ec_cap_peer_relative_of(target, &rel_target) != EC_OK) { outcome_err(out, 500, "internal_error", NULL); goto done; }
    {
        char *rt = rel2("system/handler/", rel_target);
        if (!rt || ec_resource_target(rt, &resource) != EC_OK) {
            free(rt);
            outcome_err(out, 500, "internal_error", NULL);
            goto done;
        }
        free(rt);
    }
    /* §1.4 PD-2 on THIS handler's own grant (the one §6.5 resolved), never the credential. */
    if (ctx->handler_grant) {
        own_grant = ec_entity_ref((ec_entity *)ctx->handler_grant);
    } else if (ec_cap_grant_path_for(p->local, ctx->handler_pattern, &gp) == EC_OK) {
        own_grant = ec_store_get_at(p->store, gp);
    }
    if (!own_grant) {
        outcome_err(out, 403, "capability_denied", "no handler grant");
        goto done;
    }
    /* §7a.2a: verify against a bundle merged from the parent envelope's included and the
     * credential nested in params. */
    if (ec_env_new((ec_entity *)ctx->exec, &bundle) != EC_OK) { outcome_err(out, 500, "internal_error", NULL); goto done; }
    for (size_t i = 0; i < ctx->env->included_len; i++) { ec_env_add(bundle, ctx->env->included[i].entity); }
    if (has_cred) {
        ec_env_add(bundle, capability);
        for (size_t i = 0; i < ng; i++) { ec_env_add(bundle, granters[i]); }
        for (size_t i = 0; i < ns; i++) { ec_env_add(bundle, sigs[i]); }
        for (size_t i = 0; i < na; i++) { ec_env_add(bundle, ancestors[i]); }
    }
    if (ec_extract_peer(p->local, target, &target_peer) != EC_OK) { outcome_err(out, 500, "internal_error", NULL); goto done; }
    if (strcmp(target_peer, EC_NO_PEER) == 0) { outcome_err(out, 400, "invalid_path", target); goto done; }
    /* §4.7 (0.8.4.15): a target naming a peer that is neither this peer nor the caller is
     * reached by DIALING it, never over the caller's session — decided after the gate. */
    bool third = strcmp(target_peer, p->local) != 0 &&
                 !(ctx->conn && ctx->conn->remote_peer_id && strcmp(target_peer, ctx->conn->remote_peer_id) == 0);
    if (strcmp(target_peer, p->local) == 0 && ctx->conn && ctx->conn->remote_peer_id) {
        free(target_peer);
        target_peer = strdup(ctx->conn->remote_peer_id);
        if (!target_peer) { outcome_err(out, 500, "internal_error", NULL); goto done; }
    }
    if (!ec_cap_check_outbound_sub_dispatch(p->local, target_peer, rel_target, operation, p->store,
                                            own_grant, resource, has_cred ? capability : NULL, bundle)) {
        outcome_err(out, 403, "capability_denied", "outbound sub-dispatch not authorized by the handler grant");
        goto done;
    }
    ec_conn *via = ctx->conn;
    if (third) {
        const char *why = NULL;
        ec_client *cl = dial_named_peer(p, target_peer, &why);
        if (!cl) { outcome_err(out, 503, "service_unavailable", why); goto done; }
        via = ec_client_conn(cl);
    }
    {
        size_t nc = has_cred ? na + ng + ns : 0;
        ec_entity **carried = nc ? calloc(nc, sizeof(*carried)) : NULL;
        size_t k = 0;
        for (size_t i = 0; carried && i < na; i++) { carried[k++] = ancestors[i]; }
        for (size_t i = 0; carried && i < ng; i++) { carried[k++] = granters[i]; }
        for (size_t i = 0; carried && i < ns; i++) { carried[k++] = sigs[i]; }
        /* The outbound EXECUTE carries NO `resource` (as at the M1 peers, 2026-12-10): §3.2
         * makes it optional and `operation` on `target` names no data path; `resource` above
         * is this peer's §1.4 gate input, never a claim to the target, whose credential
         * (scoped to the handler it names) would not cover `system/handler/...`. */
        resp = outbound_dispatch(p, via, target, operation, inner, has_cred ? capability : NULL,
                                 carried, k, NULL);
        free(carried);
    }
    if (!resp) {
        if (!via || !via->io) {
            outcome_err(out, 503, "service_unavailable", "no live section 6.11 reentry connection");
        } else {
            outcome_err(out, 503, "connection_broken", "the section 6.11 reentry connection closed before the response");
        }
        goto done;
    }
    {
        const ec_value *sv = ec_ent_field(resp->root, "status");
        const ec_value *rv = ec_ent_field(resp->root, "result");
        const ec_value *ridv = ec_ent_field(resp->root, "request_id");
        const ec_value *rdata = (rv && rv->kind == EC_MAP) ? ec_map_get(rv, "data") : NULL;
        bool code_ok = rdata && rdata->kind == EC_MAP && ec_text_of(ec_map_get(rdata, "code"));
        if (!is_uint_v(sv) || !rv || rv->kind != EC_MAP || !ridv || ridv->kind != EC_TEXT ||
            (sv->as.i.u >= 400 && !code_ok)) {
            outcome_err(out, 502, "protocol_error", "the reentry response is malformed");
            goto done;
        }
        ec_value *m = ec_map();
        ec_entity *r = NULL;
        if (kv(m, "status", ec_int_u(sv->as.i.u)) && kv(m, "result", ec_value_clone(rv)) &&
            ec_entity_make_owning("primitive/any", m, &r) == EC_OK) {
            outcome_ok(out, r);
        } else {
            outcome_err(out, 500, "internal_error", NULL);
        }
    }
done:
    ec_env_free(resp);
    ec_env_free(bundle);
    ec_value_free(resource);
    ec_entity_unref(own_grant);
    ec_entity_unref(inner);
    free(gp);
    free(rel_target);
    free(target_peer);
    entity_list_free(granters, ng);
    entity_list_free(sigs, ns);
    entity_list_free(ancestors, na);
    ec_entity_unref(capability);
    ec_entity_unref(params);
}

/* ── entity-native dispatch (§6.13(a)) ─────────────────────────────────────────── */

/* §6.1 *No runnable body*: no expression_path, one naming nothing, or an expression this
 * peer cannot evaluate answers 501 unsupported_operation. The built-in compute/literal
 * floor answers. */
static void entity_native_dispatch(ec_peer *p, const char *handler_path, ec_outcome *out)
{
    ec_entity *he = ec_store_get_at(p->store, handler_path);
    if (!he) { outcome_err(out, 404, "handler_not_found", handler_path); return; }
    const char *expr_path = ec_text_of(ec_ent_field(he, "expression_path"));
    if (!expr_path) {
        ec_entity_unref(he);
        outcome_err(out, 501, "unsupported_operation", "no runnable body");
        return;
    }
    ec_entity *expr = bound_expression(p, expr_path);
    if (!expr) {
        ec_entity_unref(he);
        outcome_err(out, 501, "unsupported_operation", "expression_path names nothing");
        return;
    }
    /* core -J (0.8.4.13, §6.1 step 2): run only the expression `register` recorded. Another
     * hash bound there, or none recorded, is 403 permission_denied, the evaluator not
     * invoked. BEFORE (until 2026-12-10): whatever was bound at expression_path ran. */
    size_t rn = 0;
    const uint8_t *recorded = ec_ent_bytes(he, "expression", &rn);
    bool runs = recorded && rn == 33 && memcmp(recorded, expr->hash, 33) == 0;
    ec_entity_unref(he);
    if (!runs) {
        ec_entity_unref(expr);
        outcome_err(out, 403, "permission_denied", "the expression bound is not the one register recorded");
        return;
    }
    if (strcmp(expr->type, "compute/literal") == 0) {
        const ec_value *v = ec_ent_field(expr, "value");
        if (v) {
            ec_value *m = ec_map();
            ec_entity *r = NULL;
            if (kv(m, "value", ec_value_clone(v)) && kv(m, "expression", ec_bytes(expr->hash, 33)) &&
                ec_entity_make_owning("compute/result", m, &r) == EC_OK) {
                outcome_ok(out, r);
            } else {
                outcome_err(out, 500, "internal_error", NULL);
            }
        } else {
            outcome_err(out, 400, "unexpected_params", "compute/literal missing value");
        }
        ec_entity_unref(expr);
        return;
    }
    ec_entity_unref(expr);
    outcome_err(out, 501, "unsupported_operation", "unsupported expression kind");
}

void ec_peer_entity_native_probe(ec_peer *p, const char *handler_path, uint64_t *status,
                                 char *code, size_t code_len)
{
    ec_outcome o;
    outcome_init(&o);
    entity_native_dispatch(p, handler_path, &o);
    *status = o.status;
    const char *c = (o.status != 200 && o.result) ? ec_ent_text(o.result, "code") : NULL;
    snprintf(code, code_len, "%s", c ? c : "");
    outcome_clear(&o);
}

/* ── §6.5 dispatch chain ─────────────────────────────────────────────────────── */

static ec_status build_response_envelope(const char *request_id, ec_outcome *o, ec_envelope **out)
{
    ec_entity *result = o->result;
    bool made_empty = false;
    if (!result) {
        if (ec_empty_params(&result) != EC_OK) { return EC_ERR_OOM; }
        made_empty = true;
    }
    ec_entity *resp = NULL;
    ec_status st = ec_make_response(request_id, o->status, result, &resp);
    if (made_empty) { ec_entity_unref(result); }
    if (st != EC_OK) { return st; }
    ec_envelope *env = NULL;
    st = ec_env_new(resp, &env);
    ec_entity_unref(resp);
    if (st != EC_OK) { return st; }
    for (size_t i = 0; i < o->included_len; i++) { ec_env_add(env, o->included[i]); }
    *out = env;
    return EC_OK;
}

/* §6.5 resource admission: no entry of resource.targets or resource.exclude, normalized,
 * breaks §1.4's path rules or canonicalizes to NEVER_MATCH -> 400 invalid_path, before 404
 * and 403. The first segment is NOT tested here (scope). */
static bool resource_targets_admissible(ec_peer *p, const ec_entity *exec)
{
    const ec_value *r = ec_ent_field(exec, "resource");
    if (!r || r->kind != EC_MAP) { return true; }
    static const char *const keys[2] = { "targets", "exclude" };
    for (int k = 0; k < 2; k++) {
        const ec_value *lv = ec_map_get(r, keys[k]);
        for (size_t i = 0; lv && lv->kind == EC_ARRAY && i < lv->as.arr.len; i++) {
            const char *t = ec_text_of(lv->as.arr.items[i]);
            if (!t) { continue; }
            char *n = NULL, *c = NULL;
            bool ok = ec_normalize_uri(t, &n) == EC_OK && ec_path_rules_hold(n) &&
                      ec_canonicalize(p->local, n, &c) == EC_OK;
            free(n);
            free(c);
            if (!ok) { return false; }
        }
    }
    return true;
}

static bool op_known(const handler_row *r, const char *op)
{
    for (size_t i = 0; i < r->nops; i++) { if (strcmp(r->ops[i], op) == 0) { return true; } }
    return false;
}

/* §6.6 resolution -> §5.2 check_permission -> the deferred verdicts -> the handler's
 * grant -> operation existence -> body selection. */
static void route(ec_peer *p, ec_conn *conn, const ec_envelope *env, const ec_entity *exec,
                  const char *path, const ec_entity *caller_cap, const char *deferred_code,
                  ec_outcome *out)
{
    const char *op = ec_text_of(ec_ent_field(exec, "operation"));
    if (!op) { op = ""; }
    char *pattern = resolve_handler_path(p, path);
    if (!pattern) { outcome_err(out, 404, "handler_not_found", path); return; }
    char *granter_peer = NULL;
    ec_value *declared = NULL;
    ec_entity *handler_grant = NULL;
    if (!caller_cap) { outcome_err(out, 403, "capability_denied", NULL); goto done; }
    granter_peer = cap_frame(p, env, caller_cap);
    if (!granter_peer || !granter_peer[0]) { outcome_err(out, 403, "capability_denied", NULL); goto done; }
    declared = declared_constraint_keys(p, pattern);
    const ec_value *matched = ec_cap_check_permission_match(p->local, granter_peer, exec, caller_cap,
                                                            pattern, declared);
    if (!matched) { outcome_err(out, 403, "capability_denied", NULL); goto done; }
    if (deferred_code) { outcome_err(out, 403, deferred_code, NULL); goto done; }
    if (!validate_own_grant(p, pattern, &handler_grant)) {
        outcome_err(out, 403, "permission_denied", NULL);
        goto done;
    }
    const char *stripped = strip_local(p, pattern);
    const handler_row *row = lookup_handler(p, stripped);
    if (row) {
        if (!op_known(row, op)) { op501(out, op); goto done; }
        ec_dctx ctx = {
            .env = env, .exec = exec, .conn = conn, .op = op, .caller_cap = caller_cap,
            .has_cap = true, .handler_pattern = stripped, .handler_grant = handler_grant,
            .granter_peer = granter_peer, .matched = matched,
        };
        row->fn(p, &ctx, out);
        goto done;
    }
    entity_native_dispatch(p, pattern, out);
done:
    ec_entity_unref(handler_grant);
    ec_value_free(declared);
    free(granter_peer);
    free(pattern);
}

/* §6.5 / §5.2's order: the address (invalid_path, foreign namespace, audience) ->
 * structure (expires_at) -> the session rules (§4.2a) -> the signature (401) -> the
 * author's deadline (403 request_expired) -> the chain -> resource admission (400
 * invalid_path) -> handler resolution (404) -> scope (403) -> the deferred validity /
 * revocation / issuance verdicts -> the handler's grant (403 permission_denied) ->
 * operation existence (501) -> the handler. */
static void run_chain(ec_peer *p, ec_conn *conn, const ec_envelope *env, const ec_entity *exec,
                      const char *uri, ec_outcome *out)
{
    const char *op = ec_text_of(ec_ent_field(exec, "operation"));
    if (ec_peer_is_connect_uri(p, uri)) {
        ec_dctx ctx = { .env = env, .exec = exec, .conn = conn, .op = op ? op : "",
                        .handler_pattern = "system/protocol/connect" };
        h_connect(p, &ctx, out);
        return;
    }
    char *addr = ec_dispatch_path(p->local, uri);
    if (!addr) { outcome_err(out, 400, "invalid_path", uri); return; }
    char *first = ec_first_segment(addr);
    bool foreign = !first || strcmp(first, p->local) != 0;
    free(first);
    if (foreign) { free(addr); outcome_err(out, 400, "invalid_request", "not local peer"); return; }
    size_t an = 0;
    const uint8_t *author = ec_ent_bytes(exec, "author", &an);
    const ec_value *aud = ec_ent_field(exec, "audience");
    if (aud && aud->kind != EC_TEXT) { free(addr); outcome_err(out, 400, "invalid_request", "audience"); return; }
    const char *audience = ec_text_of(aud);
    if ((audience && strcmp(audience, p->local) != 0) || (conn->on_session && author && !audience)) {
        free(addr);
        outcome_err(out, 400, "invalid_request", "audience");
        return;
    }
    const ec_value *exv = ec_ent_field(exec, "expires_at");
    if (exv && !is_uint_v(exv)) { free(addr); outcome_err(out, 400, "invalid_request", "expires_at"); return; }
    if (conn->on_session && author && !exv &&
        (!conn->remote_peer || an != 33 || memcmp(author, conn->remote_peer->hash, 33) != 0)) {
        free(addr);
        outcome_err(out, 400, "invalid_request", "a carried request carries expires_at");
        return;
    }
    if ((conn->on_session && !author) || !conn->established) {
        free(addr);
        outcome_err(out, 401, "authentication_failed", NULL);
        return;
    }
    ec_req_verdict v = ec_cap_verify_request(p->local, p->store, env);
    const char *deferred = NULL;
    const char *code = NULL;
    uint64_t status = 0;
    if (v == EC_REQ_AUTHN_FAIL) { status = 401; code = "authentication_failed"; }
    else if (v == EC_REQ_AUTHOR_UNSUPPORTED) { status = 400; code = "unsupported_content_hash_format"; }
    else if (v == EC_REQ_AUTHOR_UNSUPPORTED_KEY_TYPE) { status = 400; code = "unsupported_key_type"; }
    else if (exv && ec_now_ms() >= exv->as.i.u &&
             (exv->as.i.u > UINT64_MAX - EC_VALIDITY_SKEW_MS || ec_now_ms() >= exv->as.i.u + EC_VALIDITY_SKEW_MS)) {
        status = 403; code = "request_expired";
    }
    else if (v == EC_REQ_UNRESOLVABLE) { status = 401; code = "unresolvable_grantee"; }
    else if (v == EC_REQ_AUTHZ_DENY) { status = 403; code = "capability_denied"; }
    else if (v == EC_REQ_CHAIN_TOO_DEEP) { status = 400; code = "chain_depth_exceeded"; }
    else if (v == EC_REQ_UNSUPPORTED_FORMAT) { status = 400; code = "unsupported_content_hash_format"; }
    else if (v == EC_REQ_UNSUPPORTED_KEY_TYPE) { status = 400; code = "unsupported_key_type"; }
    else if (v == EC_REQ_EXPIRED) { deferred = "capability_expired"; }
    else if (v == EC_REQ_NOT_YET_VALID) { deferred = "capability_not_yet_valid"; }
    else if (v == EC_REQ_REVOKED) { deferred = "capability_revoked"; }
    else if (v == EC_REQ_NO_ISSUANCE) { deferred = "capability_denied"; }
    else if (v != EC_REQ_ALLOW) { status = 403; code = "capability_denied"; }
    if (code) { free(addr); outcome_err(out, status, code, NULL); return; }
    if (!resource_targets_admissible(p, exec)) {
        free(addr);
        outcome_err(out, 400, "invalid_path", "resource target");
        return;
    }
    size_t cn = 0;
    const uint8_t *cap_h = ec_ent_bytes(exec, "capability", &cn);
    const ec_entity *caller_cap = (cap_h && cn == 33) ? ec_env_get(env, cap_h) : NULL;
    route(p, conn, env, exec, addr, caller_cap, deferred, out);
    free(addr);
}

ec_status ec_peer_dispatch(ec_peer *p, ec_conn *conn, const ec_envelope *env, ec_envelope **out)
{
    const ec_entity *exec = env->root;
    const char *request_id = ec_text_of(ec_ent_field(exec, "request_id"));
    if (!request_id) { request_id = ""; }
    ec_outcome o;
    outcome_init(&o);
    if (strcmp(exec->type, "system/protocol/execute") != 0) {
        outcome_err(&o, 400, "invalid_request", "root entity is neither EXECUTE nor EXECUTE_RESPONSE");
    } else {
        const char *uri = ec_text_of(ec_ent_field(exec, "uri"));
        run_chain(p, conn, env, exec, uri ? uri : "", &o);
    }
    ec_status st = build_response_envelope(request_id, &o, out);
    outcome_clear(&o);
    return st;
}

/* ── bootstrap (§6.9 / §6.9a) ────────────────────────────────────────────────── */

typedef struct op_spec { const char *op; const char *in; const char *out; } op_spec;

static ec_value *operations_map(const op_spec *ops, size_t nops)
{
    ec_value *m = ec_map();
    for (size_t i = 0; m && i < nops; i++) {
        ec_value *spec = ec_map();
        bool ok = spec && (!ops[i].in[0] || kv(spec, "input_type", ec_text(ops[i].in))) &&
                  (!ops[i].out[0] || kv(spec, "output_type", ec_text(ops[i].out)));
        if (!ok || !kv(m, ops[i].op, spec)) {
            if (!ok) { ec_value_free(spec); }
            ec_value_free(m);
            return NULL;
        }
    }
    return m;
}

static ec_value *scope1(const char *v) { const char *a[1] = { v }; return scope_cbor(a, 1); }

/* A handler's OWN grant (§6.8): the authority it spends when it acts onward. A handler
 * declaring none runs with none (no grant is bound). NARROW BY DESIGN for
 * dispatch-outbound (GUIDE-CONFORMANCE §7a.1). NULL = none. */
static ec_value *own_grants_for(const char *pattern)
{
    ec_value *g = NULL;
    if (strcmp(pattern, "system/handler") == 0) {
        g = ec_map();
        if (!(kv(g, "handlers", scope1("system/tree")) && kv(g, "operations", scope1("put")) &&
              kv(g, "resources", scope1("*")))) { ec_value_free(g); return NULL; }
    } else if (strcmp(pattern, "system/capability") == 0) {
        const char *res[2] = { "system/capability/policy/*", "system/capability/revocations/*" };
        g = ec_map();
        if (!(kv(g, "handlers", scope1("system/tree")) && kv(g, "operations", scope1("put")) &&
              kv(g, "resources", scope_cbor(res, 2)))) { ec_value_free(g); return NULL; }
    } else if (strcmp(pattern, "system/validate/dispatch-outbound") == 0) {
        g = ec_map();
        if (!(kv(g, "handlers", scope1("system/validate/echo")) && kv(g, "operations", scope1("echo")) &&
              kv(g, "resources", scope1("system/handler/system/validate/echo")))) { ec_value_free(g); return NULL; }
    } else {
        return NULL;
    }
    return one_grant_array(g);
}

/* The serve bound a handler's entity declares (§6.3 `max_scope`). */
static ec_value *max_scope_for(const char *pattern)
{
    if (strcmp(pattern, "system/tree") != 0) { return NULL; }
    const char *ops[2] = { "get", "put" };
    const char *res[2] = { "*", "/*/*" };
    ec_value *g = ec_map();
    if (!(kv(g, "handlers", scope1("system/tree")) && kv(g, "operations", scope_cbor(ops, 2)) &&
          kv(g, "resources", scope_cbor(res, 2)))) { ec_value_free(g); return NULL; }
    return one_grant_array(g);
}

static ec_status bootstrap_handler(ec_peer *p, const char *pattern, const char *name, ec_handler_fn fn,
                                   const op_spec *ops, size_t nops, const char *const *opnames)
{
    ec_status st = register_handler(p, pattern, fn, opnames, nops);
    if (st != EC_OK) { return st; }
    handler_row *row = &p->handlers[p->handlers_len - 1];
    /* the handler entity at /{local}/{pattern} */
    char *iface = rel2("system/handler/", pattern);
    ec_value *hm = ec_map();
    bool ok = iface && kv(hm, "interface", ec_text(iface));
    ec_value *ms = max_scope_for(pattern);
    if (ok && ms) { ok = kv(hm, "max_scope", ms); } else { ec_value_free(ms); }
    ec_entity *he = NULL;
    if (!ok || ec_entity_make_owning("system/handler", hm, &he) != EC_OK) {
        if (!ok) { ec_value_free(hm); }
        free(iface);
        return EC_ERR_OOM;
    }
    char *path = abs_path(p, pattern);
    if (path) { ec_store_bind(p->store, path, he); free(path); }
    ec_entity_unref(he);
    /* the interface entity at /{local}/system/handler/{pattern} */
    ec_value *im = ec_map();
    ec_entity *ie = NULL;
    ok = kv(im, "pattern", ec_text(pattern)) && kv(im, "name", ec_text(name)) &&
         kv(im, "operations", operations_map(ops, nops));
    if (!ok || ec_entity_make_owning("system/handler/interface", im, &ie) != EC_OK) {
        if (!ok) { ec_value_free(im); }
        free(iface);
        return EC_ERR_OOM;
    }
    char *ipath = abs_path(p, iface);
    if (ipath) { ec_store_bind(p->store, ipath, ie); free(ipath); }
    ec_entity_unref(ie);
    free(iface);
    /* the own grant (§6.8), recorded and signed at its pointer */
    ec_value *grants = own_grants_for(pattern);
    if (!grants) { row->no_grant = true; return EC_OK; }
    ec_entity *token = NULL, *sig = NULL;
    if (mint_token(p, p->identity->identity_hash, grants, &token, &sig) != EC_OK) { return EC_ERR_OOM; }
    char *gp = NULL;
    if (ec_cap_grant_path_for(p->local, pattern, &gp) == EC_OK) { ec_store_bind(p->store, gp, token); free(gp); }
    char *sp = hex_path(p, "system/signature/", token->hash);
    if (sp) { ec_store_bind(p->store, sp, sig); free(sp); }
    ec_entity_unref(token);
    ec_entity_unref(sig);
    return EC_OK;
}

static const op_spec OPS_TREE[] = { { "get", "", "" }, { "put", "", "" } };
static const char *const OPN_TREE[] = { "get", "put" };
static const op_spec OPS_HANDLER[] = {
    { "register", "system/handler/register-request", "system/handler/register-result" },
    { "unregister", "primitive/any", "" },
};
static const char *const OPN_HANDLER[] = { "register", "unregister" };
static const op_spec OPS_CAP[] = {
    { "request", "system/capability/request", "system/capability/grant" },
    { "revoke", "system/capability/revoke-request", "" },
    { "configure", "system/capability/policy-entry", "" },
    { "delegate", "system/capability/delegate-request", "system/capability/grant" },
};
static const char *const OPN_CAP[] = { "request", "revoke", "configure", "delegate" };
static const op_spec OPS_CONNECT[] = {
    { "authenticate", "system/protocol/connect/authenticate", "system/capability/grant" },
    { "renew", "", "system/capability/grant" },
};
static const char *const OPN_CONNECT[] = { "authenticate", "renew" };
static const op_spec OPS_TYPE[] = { { "validate", "system/type/validate-request", "system/type/validate-result" } };
static const char *const OPN_TYPE[] = { "validate" };
static const op_spec OPS_ECHO[] = { { "echo", "", "" } };
static const char *const OPN_ECHO[] = { "echo" };
static const op_spec OPS_DISPATCH[] = { { "dispatch", "", "" } };
static const char *const OPN_DISPATCH[] = { "dispatch" };

ec_status ec_peer_create(const uint8_t seed[32], bool open_grants, bool conformance, ec_peer **out)
{
    ec_status st;
    ec_peer *p = calloc(1, sizeof(*p));
    if (!p) { return EC_ERR_OOM; }
    p->open_grants = open_grants;
    p->conformance = conformance;
    pthread_mutex_init(&p->dialed_lock, NULL);
    st = ec_identity_of_seed(seed, &p->identity);
    if (st != EC_OK) { goto fail; }
    st = ec_store_new(&p->store);
    if (st != EC_OK) { goto fail; }
    p->local = strdup(p->identity->peer_id);
    if (!p->local) { st = EC_ERR_OOM; goto fail; }

    /* local identity entity in the store (root-granter resolution) */
    ec_store_put(p->store, p->identity->peer_entity);

    if ((st = bootstrap_handler(p, "system/tree", "Tree", h_tree, OPS_TREE, 2, OPN_TREE)) != EC_OK ||
        (st = bootstrap_handler(p, "system/handler", "Handlers", h_handlers, OPS_HANDLER, 2, OPN_HANDLER)) != EC_OK ||
        (st = bootstrap_handler(p, "system/capability", "Capability", h_capability, OPS_CAP, 4, OPN_CAP)) != EC_OK ||
        (st = bootstrap_handler(p, "system/protocol/connect", "Connect", h_connect, OPS_CONNECT, 2, OPN_CONNECT)) != EC_OK ||
        (st = bootstrap_handler(p, "system/type", "Type", h_type, OPS_TYPE, 1, OPN_TYPE)) != EC_OK) {
        goto fail;
    }

    /* §9.5 core type-registry floor (system/type/{name}) */
    st = publish_core_types(p);
    if (st != EC_OK) { goto fail; }

    /* §6.9a Peer Authority Bootstrap: the self-owner capability, recorded and signed. */
    {
        ec_entity *token = NULL, *sig = NULL;
        ec_value *og = owner_grants(p);
        if (!og || mint_token(p, p->identity->identity_hash, og, &token, &sig) != EC_OK) {
            st = EC_ERR_OOM;
            goto fail;
        }
        char *pp = hex_path(p, "system/capability/policy/", p->identity->identity_hash);
        if (pp) { ec_store_bind(p->store, pp, token); free(pp); }
        char *sp = hex_path(p, "system/signature/", token->hash);
        if (sp) { ec_store_bind(p->store, sp, sig); free(sp); }
        ec_entity_unref(token);
        ec_entity_unref(sig);
        /* the default policy entry */
        ec_value *dm = ec_map();
        ec_entity *de = NULL;
        if (kv(dm, "peer_pattern", ec_text("default")) &&
            kv(dm, "grants", open_grants ? open_grants_scope() : discovery_floor()) &&
            ec_entity_make_owning("system/capability/policy-entry", dm, &de) == EC_OK) {
            char *path = abs_path(p, "system/capability/policy/default");
            if (path) { ec_store_bind(p->store, path, de); free(path); }
            ec_entity_unref(de);
        } else {
            st = EC_ERR_OOM;
            goto fail;
        }
    }

    /* §7a conformance handlers — only under --validate */
    if (conformance) {
        if ((st = bootstrap_handler(p, "system/validate/echo", "validate-echo", h_validate_echo,
                                    OPS_ECHO, 1, OPN_ECHO)) != EC_OK ||
            (st = bootstrap_handler(p, "system/validate/dispatch-outbound", "validate-dispatch-outbound",
                                    h_validate_dispatch_outbound, OPS_DISPATCH, 1, OPN_DISPATCH)) != EC_OK) {
            goto fail;
        }
    }
    *out = p;
    return EC_OK;
fail:
    ec_peer_free(p);
    return st;
}

void ec_peer_free(ec_peer *p)
{
    if (!p) { return; }
    /* FIRST: a dialed session's reader dispatches into this peer (its store, identity). */
    for (size_t i = 0; i < p->dialed_len; i++) { ec_client_close(p->dialed[i]); }
    free(p->dialed);
    pthread_mutex_destroy(&p->dialed_lock);
    ec_identity_free(p->identity);
    ec_store_free(p->store);
    free(p->local);
    for (size_t i = 0; i < p->handlers_len; i++) { free(p->handlers[i].pattern); }
    free(p->handlers);
    free(p);
}
