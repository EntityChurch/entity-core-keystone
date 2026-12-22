/*
 * catchup_0815.c — unit gate for the rules c's catch-up to ENTITY-CORE-PROTOCOL 0.8.4.15
 * built on 2026-12-10, measured at go's `e76822a4` oracle (which carries rows the retired
 * `227ca862` set did not: c answered every one of these wrong while reading `0F` there).
 * Ported from the python peer's tests/peer/test_0811_completion.py. Every case has a
 * positive control, and each rule was shown red here with its fix removed (a plant)
 * before this file was kept.
 *
 *   1. §5.4    a grant pattern that canonicalizes to NEVER_MATCH -> 400 invalid_path at mint
 *   2. §3.2    request_id, uri, operation and params are not optional (member types)
 *   3. §4.11   an oversize prefix on an established session: 413, body discarded, keep serving
 *   4. §3.3    the caller accepts a response only signed by the session's peer, naming its request
 *   5. §7.3    a varint of more than nine bytes is malformed
 *   6. -J      system/handler `expression`: recorded at register, the only one dispatch runs
 *   7. -K K1   an unreadable caveat denies the child, not its carrier (§5.7)
 *   8. -K K2   M3 is structural, before the format pass (§5.2)
 *   9. -L      an author / single-sig granter of an unverified key type -> unsupported_key_type
 *  10. -L L1   params under an unrun format -> unsupported_content_hash_format, malformed first
 *  11. §4.7    dispatch-outbound to a third peer: its profiles, ordered; a named dial refuses
 *              an impostor
 *  12. §6.2    Withdrawal: every unrevoked root granted to an identity is named, through its
 *              issuance record or a stored minted_under chain, and what it cannot judge reported
 *
 * Built under ASan/LSan/UBSan like every harness here.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "peer_internal.h"
#include "capability.h"
#include "transport.h"
#include "wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0, g_fail = 0;

static void check(const char *name, bool ok)
{
    ok ? g_pass++ : g_fail++;
    printf("  [%s] %s\n", ok ? "PASS" : "FAIL", name);
}

static const char *LOCAL = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg";

/* ── builders ───────────────────────────────────────────────────────────────── */

static void seed_fill(uint8_t s[32], uint8_t b) { memset(s, b, 32); }

static ec_identity *ident(uint8_t b)
{
    uint8_t s[32];
    seed_fill(s, b);
    ec_identity *id = NULL;
    return ec_identity_of_seed(s, &id) == EC_OK ? id : NULL;
}

static ec_value *strlist1(const char *a)
{
    ec_value *v = ec_array();
    ec_array_push(v, ec_text(a));
    return v;
}

static void put(ec_value *m, const char *k, ec_value *v) { ec_map_put(m, ec_text(k), v); }

/* a copy of map `m` without `key` */
static ec_value *map_without(const ec_value *m, const char *key)
{
    ec_value *c = ec_map();
    for (size_t i = 0; i < m->as.map.len; i++) {
        const ec_value *k = m->as.map.entries[i].key;
        if (k->kind == EC_TEXT && strcmp((const char *)k->as.bytes.p, key) == 0) { continue; }
        ec_map_put(c, ec_value_clone(k), ec_value_clone(m->as.map.entries[i].val));
    }
    return c;
}

/* a copy of map `m` with `key` set to `val` (consumed) */
static ec_value *map_with(const ec_value *m, const char *key, ec_value *val)
{
    ec_value *c = map_without(m, key);
    put(c, key, val);
    return c;
}

/* a scope {include: [inc], exclude: [exc]} (exc NULL = none) */
static ec_value *scope2(const char *inc, const char *exc)
{
    ec_value *m = ec_map();
    put(m, "include", strlist1(inc));
    if (exc) { put(m, "exclude", strlist1(exc)); }
    return m;
}

/* [{handlers: {include:[h]}, resources: {include:[r]}, operations: {include:["*"]}}] */
static ec_value *grants1(const char *h, const char *r)
{
    ec_value *g = ec_map();
    put(g, "handlers", scope2(h, NULL));
    put(g, "resources", scope2(r, NULL));
    put(g, "operations", scope2("*", NULL));
    ec_value *a = ec_array();
    ec_array_push(a, g);
    return a;
}

static ec_entity *empty_params(void)
{
    ec_entity *e = NULL;
    ec_empty_params(&e);
    return e;
}

static ec_entity *make_exec(const char *rid)
{
    ec_entity *params = empty_params(), *e = NULL;
    ec_make_execute(rid, "system/validate/echo", "echo", params, NULL, NULL, NULL, &e);
    ec_entity_unref(params);
    return e;
}

/* a copy of `e` with its data replaced by `data` (consumed) */
static ec_entity *reshape(const ec_entity *e, ec_value *data)
{
    ec_entity *r = NULL;
    ec_entity_make_owning(e->type, data, &r);
    return r;
}

/* a system/peer declaring `key_type` over the REAL Ed25519 key of `id`, and a signature by
 * it over `target`: it VERIFIES under Ed25519, so only the key-type test refuses it. */
static ec_entity *peer_as(const ec_identity *id, const char *key_type)
{
    ec_value *m = ec_map();
    put(m, "public_key", ec_bytes(id->public_key, 32));
    put(m, "key_type", ec_text(key_type));
    ec_entity *e = NULL;
    ec_entity_make_owning("system/peer", m, &e);
    return e;
}

static ec_entity *sign_as(const ec_identity *id, const ec_entity *signer_pe, const ec_entity *target)
{
    uint8_t sig[EC_ED25519_SIG_LEN];
    ec_ed25519_sign(id->seed, 32, target->hash, 33, sig);
    ec_value *m = ec_map();
    put(m, "target", ec_bytes(target->hash, 33));
    put(m, "signer", ec_bytes(signer_pe->hash, 33));
    put(m, "signature", ec_bytes(sig, EC_ED25519_SIG_LEN));
    ec_entity *e = NULL;
    ec_entity_make_owning("system/signature", m, &e);
    return e;
}

static ec_entity *sign_by(const ec_identity *id, const ec_entity *target)
{
    ec_entity *s = NULL;
    ec_identity_sign(id, target, &s);
    return s;
}

/* an envelope over `root` carrying the NULL-terminated list (each +1 ref held by it) */
static ec_envelope *env_of(ec_entity *root, ec_entity **inc)
{
    ec_envelope *env = NULL;
    ec_env_new(root, &env);
    for (size_t i = 0; inc && inc[i]; i++) { ec_env_add(env, inc[i]); }
    return env;
}

static void sleep_ms(long ms)
{
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

/* ── 1. §5.4 NEVER_MATCH at mint ─────────────────────────────────────────────── */

static void t_never_match(void)
{
    printf("1. §5.4 a NEVER_MATCH grant pattern is 400 invalid_path at mint:\n");
    static const char *const dims[2] = { "handlers", "resources" };
    for (int d = 0; d < 2; d++) {
        for (int x = 0; x < 2; x++) {
            ec_value *g = ec_map();
            put(g, dims[d], x == 0 ? scope2("*/x", NULL) : scope2("*", "*/x"));
            ec_value *a = ec_array();
            ec_array_push(a, g);
            char name[96];
            snprintf(name, sizeof name, "%s %s */x -> NEVER_MATCH", dims[d], x == 0 ? "include" : "exclude");
            const char *hit = ec_cap_grants_never_match(LOCAL, a);
            check(name, hit && strcmp(hit, "*/x") == 0);
            ec_value_free(a);
        }
    }
    char abs[96];
    snprintf(abs, sizeof abs, "/%s/x", LOCAL);
    ec_value *ok = grants1(abs, "x/*");
    check("control: matchable patterns pass", ec_cap_grants_never_match(LOCAL, ok) == NULL);
    ec_value_free(ok);
}

/* The refusal is wired into `request` itself, AHEAD of the scope test (the oracle saw 403
 * scope_exceeds_authority when scope ran first). Control: a matchable pattern is 200. */
static void t_never_match_session(void)
{
    uint8_t sr[32], si[32];
    seed_fill(sr, 0x11);
    seed_fill(si, 0x22);
    ec_peer *resp = NULL, *init = NULL;
    ec_listener *l = NULL;
    ec_client *cl = NULL;
    int port = 0;
    if (ec_peer_create(sr, false, false, &resp) != EC_OK || ec_peer_create(si, false, false, &init) != EC_OK ||
        ec_listener_start(resp, 0, &l, &port) != EC_OK || ec_client_dial(init, "127.0.0.1", port, &cl) != EC_OK) {
        check("session setup", false);
        goto out;
    }
    char uri[160];
    snprintf(uri, sizeof uri, "/%s/system/capability", ec_client_remote_peer(cl));
    const char *pats[2] = { "*/x", "system/type/*" };
    uint64_t got[2] = { 0, 0 };
    char code[2][48] = { "", "" };
    for (int i = 0; i < 2; i++) {
        ec_value *g = ec_map();
        put(g, "handlers", scope2("system/tree", NULL));
        put(g, "resources", scope2(pats[i], NULL));
        put(g, "operations", scope2("get", NULL));
        ec_value *a = ec_array();
        ec_array_push(a, g);
        ec_value *pm = ec_map();
        put(pm, "grants", a);
        ec_entity *params = NULL;
        ec_entity_make_owning("system/capability/request", pm, &params);
        ec_envelope *r = NULL;
        ec_client_execute(cl, uri, "request", params, NULL, &r);
        got[i] = ec_response_status(r);
        ec_entity *res = ec_response_result(r);
        const char *c = res ? ec_ent_text(res, "code") : NULL;
        snprintf(code[i], sizeof code[i], "%s", c ? c : "");
        ec_entity_unref(res);
        ec_env_free(r);
        ec_entity_unref(params);
    }
    check("over a session: request with resources */x -> 400 invalid_path",
          got[0] == 400 && strcmp(code[0], "invalid_path") == 0);
    check("over a session: control system/type/* -> 200", got[1] == 200);
out:
    ec_client_close(cl);
    ec_listener_stop(l);
    sleep_ms(100);         /* let the responder's serve thread finish with the closed session */
    ec_peer_free(resp);
    ec_peer_free(init);
}

/* ── 2 + 10. member types ───────────────────────────────────────────────────── */

static void t_member_types(void)
{
    printf("2. §3.2 required members; 10. -L L1 params under an unrun format:\n");
    ec_entity *e = make_exec("r-1");
    static const char *const req[4] = { "request_id", "uri", "operation", "params" };
    for (int i = 0; i < 4; i++) {
        ec_entity *x = reshape(e, map_without(e->data, req[i]));
        char name[80];
        snprintf(name, sizeof name, "no %s -> member types refuses (invalid_request)", req[i]);
        const char *c = ec_member_types_refusal(x);
        check(name, !ec_execute_fields_typed(x) && c && strcmp(c, "invalid_request") == 0);
        ec_entity_unref(x);
    }
    check("control: every member present -> typed, no refusal",
          ec_execute_fields_typed(e) && ec_member_types_refusal(e) == NULL);

    /* params whose content_hash is varied */
    const ec_value *pv = ec_map_get(e->data, "params");
    uint8_t unrun[33], wide[34], tenb[42];
    memset(unrun, 0, sizeof unrun);
    unrun[0] = 0x02;                     /* a format this peer does not run, at width */
    memset(wide, 0, sizeof wide);        /* 0x00 at the wrong width */
    memset(tenb, 0, sizeof tenb);
    memset(tenb, 0x80, 9);
    tenb[9] = 0x01;                      /* a ten-byte varint: malformed (§7.3) */
    struct { const char *name; const uint8_t *h; size_t n; const char *want; } rows[] = {
        { "params under an unrun format -> unsupported_content_hash_format", unrun, 33,
          "unsupported_content_hash_format" },
        { "params under 0x00 at the wrong width -> invalid_request (malformed)", wide, 34, "invalid_request" },
        { "params under a ten-byte varint -> invalid_request (malformed)", tenb, 42, "invalid_request" },
    };
    for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
        ec_value *np = map_with(pv, "content_hash", ec_bytes(rows[i].h, rows[i].n));
        ec_entity *x = reshape(e, map_with(e->data, "params", np));
        const char *c = ec_member_types_refusal(x);
        check(rows[i].name, c && strcmp(c, rows[i].want) == 0);
        ec_entity_unref(x);
    }
    {   /* run format, at width, but it does not bind: invalid_request */
        uint8_t h[33];
        memset(h, 0x5a, sizeof h);
        h[0] = 0x00;
        ec_value *np = map_with(pv, "content_hash", ec_bytes(h, 33));
        ec_entity *x = reshape(e, map_with(e->data, "params", np));
        const char *c = ec_member_types_refusal(x);
        check("params under 0x00 that does not bind -> invalid_request", c && strcmp(c, "invalid_request") == 0);
        ec_entity_unref(x);
    }
    {   /* malformed wins: an unrun params AND a mistyped member -> invalid_request */
        ec_value *np = map_with(pv, "content_hash", ec_bytes(unrun, 33));
        ec_value *d1 = map_with(e->data, "params", np);
        ec_value *d2 = map_with(d1, "operation", ec_int_u(5));
        ec_value_free(d1);
        ec_entity *x = reshape(e, d2);
        const char *c = ec_member_types_refusal(x);
        check("malformed wins: unrun params + a mistyped member -> invalid_request",
              c && strcmp(c, "invalid_request") == 0);
        ec_entity_unref(x);
    }
    ec_entity_unref(e);
}

/* ── 3. §4.11 oversize on an established session ─────────────────────────────── */

static void t_oversize_continues(void)
{
    printf("3. §4.11 an oversize prefix on an established session:\n");
    uint8_t sr[32], si[32];
    seed_fill(sr, 0x13);
    seed_fill(si, 0x24);
    ec_peer *resp = NULL, *init = NULL;
    ec_listener *l = NULL;
    ec_client *cl = NULL;
    int port = 0;
    if (ec_peer_create(sr, false, false, &resp) != EC_OK || ec_peer_create(si, false, false, &init) != EC_OK ||
        ec_listener_start(resp, 0, &l, &port) != EC_OK || ec_client_dial(init, "127.0.0.1", port, &cl) != EC_OK) {
        check("session setup", false);
        goto out;
    }
    unsigned long before = ec_client_discarded(cl);
    /* one over the bound, prefix AND body */
    bool sent = ec_client_send_raw(cl, EC_MAX_FRAME + 1u, (size_t)EC_MAX_FRAME + 1u) == EC_OK;
    /* the coded refusal carries no `request`: the caller's demux discards it (§3.3) */
    for (int i = 0; i < 200 && ec_client_discarded(cl) == before; i++) { sleep_ms(25); }
    check("the oversize frame was answered (a coded frame arrived)", sent && ec_client_discarded(cl) > before);
    char uri[160];
    snprintf(uri, sizeof uri, "/%s/system/capability", ec_client_remote_peer(cl));
    ec_value *g = ec_map();
    put(g, "handlers", scope2("system/tree", NULL));
    put(g, "resources", scope2("system/type/*", NULL));
    put(g, "operations", scope2("get", NULL));
    ec_value *a = ec_array();
    ec_array_push(a, g);
    ec_value *pm = ec_map();
    put(pm, "grants", a);
    ec_entity *params = NULL;
    ec_entity_make_owning("system/capability/request", pm, &params);
    ec_envelope *r = NULL;
    ec_client_execute(cl, uri, "request", params, NULL, &r);
    if (!r || ec_response_status(r) != 200) {
        printf("    (the next request: %s, status %llu)\n", r ? "answered" : "no response",
               (unsigned long long)ec_response_status(r));
    }
    check("the session keeps serving: the next request is answered 200", r && ec_response_status(r) == 200);
    ec_env_free(r);
    ec_entity_unref(params);
out:
    ec_client_close(cl);
    ec_listener_stop(l);
    sleep_ms(100);         /* let the responder's serve thread finish with the closed session */
    ec_peer_free(resp);
    ec_peer_free(init);
}

/* ── 4. §3.3 caller acceptance ──────────────────────────────────────────────── */

/* a response to `req` under request_id q-1, naming `name` (NULL = no `request`), signed by
 * `signer` (NULL = unsigned) */
static ec_envelope *response(const uint8_t *name, const ec_identity *signer)
{
    ec_entity *err = NULL, *root = NULL;
    ec_error_result("x", NULL, &err);
    ec_make_response("q-1", 200, err, &root);
    ec_entity_unref(err);
    if (name) {
        ec_entity *named = reshape(root, map_with(root->data, "request", ec_bytes(name, 33)));
        ec_entity_unref(root);
        root = named;
    }
    ec_envelope *env = NULL;
    ec_env_new(root, &env);
    if (signer) {
        ec_entity *s = sign_by(signer, root);
        ec_env_add(env, s);
        ec_entity_unref(s);
    }
    ec_entity_unref(root);
    return env;
}

static void t_caller_acceptance(void)
{
    printf("4. §3.3 the caller accepts only a response signed by its session's peer, naming its request:\n");
    ec_identity *remote = ident(0x22), *other = ident(0x33);
    ec_conn conn;
    ec_conn_init(&conn);
    conn.remote_peer = ec_entity_ref(remote->peer_entity);
    ec_entity *exec = make_exec("q-1");
    ec_envelope *req = env_of(exec, NULL);
    uint8_t name[33], zero[33];
    ec_env_name(req, name);
    memset(zero, 0, sizeof zero);
    struct { const char *label; const uint8_t *n; const ec_identity *s; } forged[] = {
        { "unsigned -> discarded, the call waits on", name, NULL },
        { "signed by another key -> discarded", name, other },
        { "names another request -> discarded", zero, remote },
        { "names no request -> discarded", NULL, remote },
    };
    for (size_t i = 0; i < sizeof forged / sizeof forged[0]; i++) {
        int sv[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        ec_io *io = NULL;
        ec_io_new(sv[0], &io);
        ec_io_set_conn(io, &conn);
        ec_io_wait *w = ec_io_expect(io, req);
        ec_io_route(io, response(forged[i].n, forged[i].s));
        check(forged[i].label, !ec_io_answered(io, w) && ec_io_discarded(io) == 1);
        ec_io_unexpect(io, w);
        ec_io_free(io);
        close(sv[1]);
    }
    {
        int sv[2];
        socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
        ec_io *io = NULL;
        ec_io_new(sv[0], &io);
        ec_io_set_conn(io, &conn);
        ec_io_wait *w = ec_io_expect(io, req);
        ec_io_route(io, response(name, NULL));
        ec_io_route(io, response(name, remote));
        check("control: the honest response after a forgery is accepted",
              ec_io_answered(io, w) && ec_io_discarded(io) == 1);
        ec_io_unexpect(io, w);
        ec_io_free(io);
        close(sv[1]);
    }
    ec_env_free(req);
    ec_entity_unref(exec);
    ec_conn_destroy(&conn);
    ec_identity_free(remote);
    ec_identity_free(other);
}

/* ── 5. §7.3 varints ────────────────────────────────────────────────────────── */

static void t_varint(void)
{
    printf("5. §7.3 a varint of more than nine bytes is malformed:\n");
    uint8_t ten[10], nine[9];
    memset(ten, 0x80, 9);
    ten[9] = 0x01;
    memset(nine, 0xff, 8);
    nine[8] = 0x01;
    uint64_t v = 0;
    size_t used = 0;
    check("80x9 01 (ten bytes) does not decode", ec_varint_decode(ten, 10, &v, &used) != EC_OK);
    check("control: ff x8 01 (nine bytes) decodes to 2^57-1",
          ec_varint_decode(nine, 9, &v, &used) == EC_OK && used == 9 && v == (1ull << 57) - 1);
    uint8_t h[42];
    memset(h, 0, sizeof h);
    memcpy(h, ten, 10);
    check("a content hash under it is MALFORMED, not an unrun format",
          ec_classify_hash(h, sizeof h) == EC_HASH_MALFORMED);
}

/* ── 6. -J: the recorded expression ──────────────────────────────────────────── */

static ec_entity *literal(uint64_t v)
{
    ec_value *m = ec_map();
    put(m, "value", ec_int_u(v));
    ec_entity *e = NULL;
    ec_entity_make_owning("compute/literal", m, &e);
    return e;
}

static void t_expression(void)
{
    printf("6. -J the expression register recorded is the only one dispatch runs:\n");
    uint8_t s[32];
    seed_fill(s, 0x41);
    ec_peer *p = NULL;
    if (ec_peer_create(s, false, false, &p) != EC_OK) { check("peer", false); return; }
    const char *lp = ec_peer_local(p);
    char ep[160], hp[160];
    snprintf(ep, sizeof ep, "/%s/app/expr", lp);
    snprintf(hp, sizeof hp, "/%s/app/h", lp);
    ec_entity *expr = literal(7), *other = literal(8);
    ec_store_bind(ec_peer_store(p), ep, expr);
    const ec_entity *recorded[3] = { expr, other, NULL };
    const char *label[3] = { "control: the recorded expression runs (200)",
                             "another hash recorded -> 403 permission_denied",
                             "none recorded -> 403 permission_denied" };
    for (int i = 0; i < 3; i++) {
        ec_value *d = ec_map();
        put(d, "interface", ec_text("app/iface"));
        put(d, "expression_path", ec_text("app/expr"));
        if (recorded[i]) { put(d, "expression", ec_bytes(recorded[i]->hash, 33)); }
        ec_entity *he = NULL;
        ec_entity_make_owning("system/handler", d, &he);
        ec_store_bind(ec_peer_store(p), hp, he);
        ec_entity_unref(he);
        uint64_t st = 0;
        char code[48];
        ec_peer_entity_native_probe(p, hp, &st, code, sizeof code);
        check(label[i], i == 0 ? st == 200 : (st == 403 && strcmp(code, "permission_denied") == 0));
    }
    ec_entity_unref(expr);
    ec_entity_unref(other);
    ec_peer_free(p);
}

/* register records the hash bound at expression_path WHEN it ran (absent when unbound), and
 * what it registered then runs. */
static void t_register_records(void)
{
    uint8_t sr[32], si[32];
    seed_fill(sr, 0x15);
    seed_fill(si, 0x26);
    ec_peer *resp = NULL, *init = NULL;
    ec_listener *l = NULL;
    ec_client *cl = NULL;
    int port = 0;
    if (ec_peer_create(sr, true, false, &resp) != EC_OK || ec_peer_create(si, false, false, &init) != EC_OK ||
        ec_listener_start(resp, 0, &l, &port) != EC_OK || ec_client_dial(init, "127.0.0.1", port, &cl) != EC_OK) {
        check("session setup", false);
        goto out;
    }
    const char *lp = ec_peer_local(resp);
    char ep[160];
    snprintf(ep, sizeof ep, "/%s/app/expr", lp);
    ec_entity *expr = literal(9);
    ec_store_bind(ec_peer_store(resp), ep, expr);
    const char *pat[2] = { "demo-bound", "demo-unbound" };
    const char *xpath[2] = { "app/expr", "app/nothing" };
    for (int i = 0; i < 2; i++) {
        ec_value *manifest = ec_map();
        put(manifest, "name", ec_text(pat[i]));
        put(manifest, "operations", ec_map());
        put(manifest, "expression_path", ec_text(xpath[i]));
        ec_value *pm = ec_map();
        put(pm, "manifest", manifest);
        ec_entity *req = NULL;
        ec_entity_make_owning("system/handler/register-request", pm, &req);
        char uri[160], tgt[96];
        snprintf(uri, sizeof uri, "/%s/system/handler", lp);
        snprintf(tgt, sizeof tgt, "system/handler/%s", pat[i]);
        ec_value *res = NULL;
        ec_resource_target(tgt, &res);
        ec_envelope *r = NULL;
        ec_client_execute(cl, uri, "register", req, res, &r);
        uint64_t st = ec_response_status(r);
        ec_env_free(r);
        ec_entity_unref(req);
        char hp[160];
        snprintf(hp, sizeof hp, "/%s/%s", lp, pat[i]);
        ec_entity *he = ec_store_get_at(ec_peer_store(resp), hp);
        size_t n = 0;
        const uint8_t *rec = he ? ec_ent_bytes(he, "expression", &n) : NULL;
        if (i == 0) {
            check("register with a bound expression_path -> 200, records its hash",
                  st == 200 && rec && n == 33 && memcmp(rec, expr->hash, 33) == 0);
            uint64_t ds = 0;
            char code[48];
            ec_peer_entity_native_probe(resp, hp, &ds, code, sizeof code);
            check("...and what it registered runs (200)", ds == 200);
        } else {
            check("register with an unbound expression_path -> 200, records none",
                  st == 200 && he && !ec_ent_field(he, "expression"));
        }
        ec_entity_unref(he);
    }
    ec_entity_unref(expr);
out:
    ec_client_close(cl);
    ec_listener_stop(l);
    sleep_ms(100);         /* let the responder's serve thread finish with the closed session */
    ec_peer_free(resp);
    ec_peer_free(init);
}

/* ── chains: 7, 8, 9 ────────────────────────────────────────────────────────── */

static ec_value *abs_grants(const char *local_pid)
{
    char here[96];
    snprintf(here, sizeof here, "/%s/*", local_pid);
    return grants1(here, here);
}

static ec_entity *token(ec_value *m)
{
    ec_entity *e = NULL;
    ec_entity_make_owning("system/capability/token", m, &e);
    return e;
}

/* root (local -> mid_pe) carrying `caveats` (consumed; NULL = none) and leaf (mid_pe ->
 * leafg), signed; root_out and leaf_out get +1 refs; returns the envelope carrying everything. */
static ec_envelope *two_link(const ec_identity *local, const ec_entity *mid_pe, const ec_identity *mid_key,
                             const ec_identity *leafg, ec_value *caveats,
                             ec_entity **root_out, ec_entity **leaf_out)
{
    ec_value *rm = ec_map();
    put(rm, "granter", ec_bytes(local->identity_hash, 33));
    put(rm, "grantee", ec_bytes(mid_pe->hash, 33));
    put(rm, "grants", abs_grants(local->peer_id));
    put(rm, "created_at", ec_int_u(1000));
    if (caveats) { put(rm, "delegation_caveats", caveats); }
    ec_entity *root = token(rm);
    ec_value *lm = ec_map();
    put(lm, "granter", ec_bytes(mid_pe->hash, 33));
    put(lm, "grantee", ec_bytes(leafg->identity_hash, 33));
    put(lm, "grants", abs_grants(local->peer_id));
    put(lm, "created_at", ec_int_u(1000));
    put(lm, "parent", ec_bytes(root->hash, 33));
    ec_entity *leaf = token(lm);
    ec_entity *inc[] = { local->peer_entity, (ec_entity *)mid_pe, leafg->peer_entity, root, leaf,
                         sign_by(local, root), sign_as(mid_key, mid_pe, leaf), NULL };
    ec_envelope *env = env_of(leaf, inc);
    ec_entity_unref(inc[5]);
    ec_entity_unref(inc[6]);
    *root_out = root;
    *leaf_out = leaf;
    return env;
}

static void t_k1_caveats(void)
{
    printf("7. -K K1 an unreadable caveat denies the child, not its carrier:\n");
    ec_identity *local = ident(0x21), *mid = ident(0x22), *leafg = ident(0x23);
    for (int k = 0; k < 3; k++) {
        ec_value *cav;
        const char *what;
        if (k == 0) { cav = ec_map(); put(cav, "unknown", ec_int_u(1)); what = "{unknown: 1}"; }
        else if (k == 1) { cav = ec_int_u(5); what = "5"; }
        else { cav = ec_map(); put(cav, "no_delegation", ec_int_u(1)); what = "{no_delegation: 1}"; }
        ec_entity *root = NULL, *leaf = NULL;
        ec_envelope *env = two_link(local, mid->peer_entity, mid, leafg, cav, &root, &leaf);
        ec_entity *alone[1] = { root }, *both[2] = { leaf, root };
        char n1[96], n2[96];
        snprintf(n1, sizeof n1, "caveats %s: the carrier presented alone is admitted", what);
        snprintf(n2, sizeof n2, "caveats %s: a link delegated from it is denied", what);
        check(n1, ec_cap_verify_collected_chain(local->peer_id, local->peer_id, alone, 1, env, NULL) == EC_REQ_ALLOW);
        check(n2, ec_cap_verify_collected_chain(local->peer_id, local->peer_id, both, 2, env, NULL) == EC_REQ_AUTHZ_DENY);
        ec_env_free(env);
        ec_entity_unref(root);
        ec_entity_unref(leaf);
    }
    {   /* control: no caveats, the two-link chain is admitted */
        ec_entity *root = NULL, *leaf = NULL;
        ec_envelope *env = two_link(local, mid->peer_entity, mid, leafg, NULL, &root, &leaf);
        ec_entity *both[2] = { leaf, root };
        check("control: no caveats, the two-link chain is admitted",
              ec_cap_verify_collected_chain(local->peer_id, local->peer_id, both, 2, env, NULL) == EC_REQ_ALLOW);
        ec_env_free(env);
        ec_entity_unref(root);
        ec_entity_unref(leaf);
    }
    ec_identity_free(local);
    ec_identity_free(mid);
    ec_identity_free(leafg);
}

static ec_entity *multi_root(const ec_identity *a, const uint8_t *b_hash, const ec_identity *grantee,
                             uint64_t threshold)
{
    ec_value *g = ec_map(), *sg = ec_array();
    ec_array_push(sg, ec_bytes(a->identity_hash, 33));
    ec_array_push(sg, ec_bytes(b_hash, 33));
    put(g, "signers", sg);
    put(g, "threshold", ec_int_u(threshold));
    ec_value *m = ec_map();
    put(m, "granter", g);
    put(m, "grantee", ec_bytes(grantee->identity_hash, 33));
    ec_value *all = ec_map();
    put(all, "handlers", scope2("*", NULL));
    put(all, "resources", scope2("*", NULL));
    put(all, "operations", scope2("*", NULL));
    ec_value *ga = ec_array();
    ec_array_push(ga, all);
    put(m, "grants", ga);
    put(m, "created_at", ec_int_u(1000));
    return token(m);
}

static void t_k2_structural(void)
{
    printf("8. -K K2 M3 is structural and precedes the format pass:\n");
    ec_identity *local = ident(0x31), *s2 = ident(0x32);
    ec_entity *bad = multi_root(local, s2->identity_hash, s2, 1), *good = multi_root(local, s2->identity_hash, s2, 2);
    ec_entity *a[1] = { bad }, *b[1] = { good };
    check("a threshold-1 multi-granter link fails the structural pass",
          !ec_cap_chain_structurally_valid(local->peer_id, a, 1));
    check("control: threshold 2 of 2 passes it", ec_cap_chain_structurally_valid(local->peer_id, b, 1));
    ec_entity_unref(bad);
    ec_entity_unref(good);
    ec_identity_free(local);
    ec_identity_free(s2);
}

static void t_key_types(void)
{
    printf("9. -L an author or single-sig granter of an unverified key type:\n");
    ec_identity *i = ident(0x61);
    ec_entity *ml = peer_as(i, "ml-dsa-65"), *e448 = peer_as(i, "ed448");
    check("verifies_key_type(ed25519)", ec_cap_verifies_key_type(i->peer_entity));
    check("not verifies_key_type(ml-dsa-65)", !ec_cap_verifies_key_type(ml));
    check("not verifies_key_type(ed448)", !ec_cap_verifies_key_type(e448));
    ec_entity_unref(ml);
    ec_entity_unref(e448);
    ec_identity_free(i);

    /* single-sig granter at its link (pass 4) */
    ec_identity *local = ident(0x11), *mid = ident(0x12), *leafg = ident(0x13);
    {
        ec_entity *root = NULL, *leaf = NULL;
        ec_envelope *env = two_link(local, mid->peer_entity, mid, leafg, NULL, &root, &leaf);
        ec_entity *both[2] = { leaf, root };
        check("control: an ed25519 granter -> ALLOW",
              ec_cap_verify_collected_chain(local->peer_id, local->peer_id, both, 2, env, NULL) == EC_REQ_ALLOW);
        ec_env_free(env);
        ec_entity_unref(root);
        ec_entity_unref(leaf);
    }
    {
        ec_entity *pe = peer_as(mid, "ml-dsa-65"), *root = NULL, *leaf = NULL;
        ec_envelope *env = two_link(local, pe, mid, leafg, NULL, &root, &leaf);
        ec_entity *both[2] = { leaf, root };
        check("an ml-dsa-65 granter at the delegating link -> UNSUPPORTED_KEY_TYPE",
              ec_cap_verify_collected_chain(local->peer_id, local->peer_id, both, 2, env, NULL) ==
              EC_REQ_UNSUPPORTED_KEY_TYPE);
        ec_env_free(env);
        ec_entity_unref(root);
        ec_entity_unref(leaf);
        ec_entity_unref(pe);
    }
    /* a multi-granter signer of such a type is not counted, and nothing is refused for it */
    {
        ec_identity *l2 = ident(0x01), *s2 = ident(0x02), *g = ident(0x04);
        ec_entity *fake = peer_as(s2, "ml-dsa-65");
        ec_store *st = NULL;
        ec_store_new(&st);
        for (int k = 0; k < 2; k++) {
            const ec_entity *spe = k == 0 ? s2->peer_entity : fake;
            ec_entity *cap = multi_root(l2, spe->hash, g, 2);
            ec_entity *sa = sign_by(l2, cap), *sb = sign_as(s2, spe, cap);
            ec_entity *inc[] = { l2->peer_entity, (ec_entity *)spe, g->peer_entity, sa, sb, NULL };
            ec_envelope *env = env_of(cap, inc);
            ec_req_verdict v = ec_cap_verify_chain(l2->peer_id, st, cap, env);
            if (k == 0) { check("control: both signers ed25519 -> 2 of 2 counted", v != EC_REQ_AUTHZ_DENY &&
                                v != EC_REQ_UNSUPPORTED_KEY_TYPE); }
            else { check("an ml-dsa-65 signer is not counted (1 of 2 -> denied, not 400)", v == EC_REQ_AUTHZ_DENY); }
            ec_env_free(env);
            ec_entity_unref(sa);
            ec_entity_unref(sb);
            ec_entity_unref(cap);
        }
        ec_store_free(st);
        ec_entity_unref(fake);
        ec_identity_free(l2);
        ec_identity_free(s2);
        ec_identity_free(g);
    }
    /* the author, at the signature step */
    {
        ec_store *st = NULL;
        ec_store_new(&st);
        for (int k = 0; k < 2; k++) {
            ec_entity *ape = k == 0 ? ec_entity_ref(mid->peer_entity) : peer_as(mid, "ml-dsa-65");
            ec_entity *params = empty_params(), *exec = NULL;
            uint8_t capz[33];
            memset(capz, 0x07, sizeof capz);
            capz[0] = 0;
            ec_make_execute_ex("a-1", "system/tree", "get", params, ape->hash, capz, NULL, local->peer_id,
                               NULL, &exec);
            ec_entity *sig = sign_as(mid, ape, exec);
            ec_entity *inc[] = { ape, sig, NULL };
            ec_envelope *env = env_of(exec, inc);
            ec_req_verdict v = ec_cap_verify_request(local->peer_id, st, env);
            if (k == 0) { check("control: an ed25519 author passes the signature step (then 403, no capability)",
                                v == EC_REQ_AUTHZ_DENY); }
            else { check("an ml-dsa-65 author -> AUTHOR_UNSUPPORTED_KEY_TYPE (400, not 401)",
                         v == EC_REQ_AUTHOR_UNSUPPORTED_KEY_TYPE); }
            ec_env_free(env);
            ec_entity_unref(sig);
            ec_entity_unref(exec);
            ec_entity_unref(params);
            ec_entity_unref(ape);
        }
        ec_store_free(st);
    }
    ec_identity_free(local);
    ec_identity_free(mid);
    ec_identity_free(leafg);
}

/* ── 11. §4.7 the third-peer dial ── */

static ec_entity *profile(const char *url, const char *ttype, const char *channel, int prio)
{
    ec_value *d = ec_map(), *ep = ec_map();
    put(d, "peer_id", ec_text("x"));
    put(d, "transport_type", ec_text(ttype));
    put(ep, "url", ec_text(url));
    put(d, "endpoint", ep);
    put(d, "supported_ops", strlist1("EXECUTE"));
    put(d, "freshness", ec_text("live"));
    put(d, "nonce_required", ec_bool(true));
    put(d, "cap_flow", ec_text("both"));
    if (channel) { put(d, "channel", ec_text(channel)); }
    if (prio >= 0) { put(d, "priority", ec_int_u((uint64_t)prio)); }
    ec_entity *e = NULL;
    ec_entity_make_owning("system/peer/transport/tcp", d, &e);
    return e;
}

static void bind_profile(ec_peer *a, const ec_identity *b, const char *seg, ec_entity *e)
{
    char *hex = ec_hex(b->identity_hash, 33);
    char path[256];
    snprintf(path, sizeof path, "/%s/system/peer/transport/%s/%s", ec_peer_local(a), hex, seg);
    free(hex);
    ec_store_bind(ec_peer_store(a), path, e);
    ec_entity_unref(e);
}

static void t_profiles(void)
{
    printf("11. §4.7 a dial that names a peer:\n");
    uint8_t s[32];
    seed_fill(s, 0x44);
    ec_peer *a = NULL;
    ec_peer_create(s, false, false, &a);
    ec_identity *b = ident(0x55);
    bind_profile(a, b, "zz", profile("tcp://127.0.0.1:7", "tcp", NULL, 7));
    bind_profile(a, b, "primary", profile("tcp://127.0.0.1:1", "tcp", NULL, -1));
    bind_profile(a, b, "b", profile("tcp://127.0.0.1:3", "tcp", NULL, -1));
    bind_profile(a, b, "mismatch", profile("tcp://h:1", "ws", NULL, -1));
    bind_profile(a, b, "plain", profile("tcp://127.0.0.1:9", "tcp", "plain", -1));
    ec_tprofile *v = NULL;
    size_t n = 0;
    ec_peer_transport_profiles(a, b->peer_id, &v, &n);
    check("profiles read, ordered (primary 0, zz 7, b 100) and the unusable rejected",
          n == 3 && strcmp(v[0].segment, "primary") == 0 && strcmp(v[1].segment, "zz") == 0 &&
          strcmp(v[2].segment, "b") == 0 && v[0].port == 1 && strcmp(v[0].host, "127.0.0.1") == 0);
    ec_peer_transport_profiles_free(v, n);
    ec_peer_transport_profiles(a, ec_peer_local(a), &v, &n);
    check("nothing on file for a peer with no profiles", n == 0);
    ec_peer_transport_profiles_free(v, n);
    ec_identity_free(b);
    ec_peer_free(a);
}

static void t_named_dial(void)
{
    uint8_t sa[32], sb[32], sc[32];
    seed_fill(sa, 0x71);
    seed_fill(sb, 0x72);
    seed_fill(sc, 0x73);
    ec_peer *a = NULL, *b = NULL, *c = NULL;
    ec_listener *lb = NULL, *lc = NULL;
    int pb = 0, pc = 0;
    if (ec_peer_create(sa, false, false, &a) != EC_OK || ec_peer_create(sb, false, false, &b) != EC_OK ||
        ec_peer_create(sc, false, false, &c) != EC_OK || ec_listener_start(b, 0, &lb, &pb) != EC_OK ||
        ec_listener_start(c, 0, &lc, &pc) != EC_OK) {
        check("setup", false);
        goto out;
    }
    ec_identity *bid = NULL;
    ec_identity_of_seed(sb, &bid);
    const char *why = NULL;
    check("no profile on file -> no session (503 at dispatch-outbound)",
          ec_peer_dial_named(a, bid->peer_id, &why) == NULL && why);
    char url[64];
    /* the impostor: B's only profile points at C's listener */
    snprintf(url, sizeof url, "tcp://127.0.0.1:%d", pc);
    bind_profile(a, bid, "primary", profile(url, "tcp", NULL, -1));
    check("a listener answering as another peer is refused (§4.7: no session)",
          ec_peer_dial_named(a, bid->peer_id, &why) == NULL);
    /* the honest profile, after the impostor in order */
    snprintf(url, sizeof url, "tcp://127.0.0.1:%d", pb);
    bind_profile(a, bid, "second", profile(url, "tcp", NULL, -1));
    ec_conn *cn = ec_peer_dial_named(a, bid->peer_id, &why);
    check("control: the next profile reaches B, and the session is B's",
          cn && cn->established && cn->remote_peer_id && strcmp(cn->remote_peer_id, bid->peer_id) == 0);
    ec_identity_free(bid);
out:
    ec_peer_free(a);       /* closes the dialed session before its listener stops */
    ec_listener_stop(lb);
    ec_listener_stop(lc);
    sleep_ms(100);
    ec_peer_free(b);
    ec_peer_free(c);
}

/* ── 12. §6.2 *Withdrawal*: naming every unrevoked root granted to an identity ── */

static bool named(const ec_roots_naming *n, const ec_entity *e)
{
    for (size_t i = 0; i < n->roots_len; i++) {
        if (memcmp(n->roots[i]->hash, e->hash, 33) == 0) { return true; }
    }
    return false;
}

static ec_entity *mint_for(ec_peer *p, const ec_identity *id)
{
    ec_entity *tok = NULL, *sig = NULL;
    if (ec_peer_mint_handshake_probe(p, id->peer_entity, id->peer_id, &tok, &sig) != EC_OK) { return NULL; }
    ec_entity_unref(sig);
    return tok;
}

static void t_withdrawal_names(void)
{
    printf("12. §6.2 Withdrawal: naming every unrevoked root of an identity:\n");
    uint8_t s[32];
    seed_fill(s, 0x71);
    ec_peer *p = NULL;
    ec_peer_create(s, false, false, &p);
    ec_identity *y = ident(0x72), *x = ident(0x73);
    ec_entity *r1 = mint_for(p, y), *r2 = mint_for(p, y), *rx = mint_for(p, x);
    ec_roots_naming n;
    ec_peer_issued_roots_for(p, y->identity_hash, &n);
    check("control: both roots minted for Y are named", r1 && r2 && named(&n, r1) && named(&n, r2));
    check("the naming is complete (nothing it could not judge)", ec_roots_naming_complete(&n));
    check("another identity's root is not named", rx && !named(&n, rx));
    ec_roots_naming_free(&n);
    /* a revoked root is not named */
    char *mp = ec_cap_revocation_marker_path(ec_peer_local(p), r1->hash);
    ec_entity *marker = NULL;
    ec_value *empty = ec_map();
    ec_entity_make_owning("primitive/any", empty, &marker);
    ec_store_bind(ec_peer_store(p), mp, marker);
    ec_peer_issued_roots_for(p, y->identity_hash, &n);
    check("a revoked root is not named", !named(&n, r1));
    check("control: its unrevoked sibling still is", named(&n, r2));
    ec_roots_naming_free(&n);
    ec_entity_unref(marker);
    free(mp);
    ec_entity_unref(r1);
    ec_entity_unref(r2);
    ec_entity_unref(rx);
    ec_identity_free(y);
    ec_identity_free(x);
    ec_peer_free(p);
}

static void t_withdrawal_chain(void)
{
    uint8_t s[32];
    seed_fill(s, 0x74);
    ec_peer *p = NULL;
    ec_peer_create(s, false, false, &p);
    ec_store *st = ec_peer_store(p);
    const ec_identity *me = ec_peer_identity(p);
    ec_identity *y = ident(0x75);
    ec_entity *root = mint_for(p, y);
    /* the issuance record is gone; the root itself stays held */
    char *hex = ec_hex(root->hash, 33);
    char path[256];
    snprintf(path, sizeof path, "/%s/system/capability/issued/%s", ec_peer_local(p), hex);
    free(hex);
    ec_store_unbind(st, path);
    ec_store_put(st, root);
    ec_roots_naming n;
    ec_peer_issued_roots_for(p, y->identity_hash, &n);
    check("control: no record and no stored chain -> the root is not named", !named(&n, root));
    ec_roots_naming_free(&n);
    /* a stored grant still rests on the root */
    ec_value *d = ec_map();
    put(d, "granter", ec_bytes(me->identity_hash, 33));
    put(d, "grantee", ec_bytes(me->identity_hash, 33));
    put(d, "grants", ec_array());
    put(d, "created_at", ec_int_u(1));
    put(d, "minted_under", ec_bytes(root->hash, 33));
    ec_entity *grant = NULL;
    ec_entity_make_owning("system/capability/token", d, &grant);
    snprintf(path, sizeof path, "/%s/system/capability/grants/app/h", ec_peer_local(p));
    ec_store_bind(st, path, grant);
    ec_peer_issued_roots_for(p, y->identity_hash, &n);
    check("a root whose record is gone is named through a stored grant's minted_under", named(&n, root));
    check("control: that naming is complete", ec_roots_naming_complete(&n));
    ec_roots_naming_free(&n);
    ec_entity_unref(grant);
    ec_entity_unref(root);
    ec_identity_free(y);
    ec_peer_free(p);
}

static void t_withdrawal_unjudged(void)
{
    uint8_t s[32];
    seed_fill(s, 0x76);
    ec_peer *p = NULL;
    ec_peer_create(s, false, false, &p);
    ec_identity *y = ident(0x77);
    ec_roots_naming n;
    ec_peer_issued_roots_for(p, y->identity_hash, &n);
    check("control: a fresh peer's naming is complete", ec_roots_naming_complete(&n));
    ec_roots_naming_free(&n);
    ec_value *d = ec_map();
    put(d, "grantee", ec_bytes(y->identity_hash, 33));
    put(d, "minted_under", ec_text("x"));
    ec_entity *bad = NULL;
    ec_entity_make_owning("system/capability/token", d, &bad);
    char path[256];
    snprintf(path, sizeof path, "/%s/system/capability/grants/app/bad", ec_peer_local(p));
    ec_store_bind(ec_peer_store(p), path, bad);
    ec_peer_issued_roots_for(p, y->identity_hash, &n);
    bool reported = false;
    for (size_t i = 0; i < n.unjudged_len; i++) {
        size_t l = strlen(n.unjudged[i]);
        reported = reported || (l >= 8 && strcmp(n.unjudged[i] + l - 8, "/app/bad") == 0);
    }
    check("a stored entry whose minted_under does not decode is reported; the naming is not complete",
          !ec_roots_naming_complete(&n) && reported);
    ec_roots_naming_free(&n);
    ec_entity_unref(bad);
    ec_identity_free(y);
    ec_peer_free(p);
}

/* ── core 0.8.4.18 -N (catch-up 2026-12-21), the rows rust and python carry ─────────
 *   U  ec_cap_mint_caveats itself (§5.7), F372's overflow row included (ours: admitted).
 *   R  request step 2a, through ec_peer_dispatch: 403 capability_denied before step 3 unless
 *      the ask is empty (minted, depth 0); what remains is carried; the lifetime within the ttl.
 *   G  register and configure under a denying chain; the grant carries no caveats, ttl-clamped.
 *   H  the handshake under an entry configured under a depth-2 chain carries depth 1.
 * PLANTS (src/ edit, this gate run, src/ restored by copy): P-N-OFF0, P-N-DEN0, P-N-REQ,
 * P-N-EMPTY, P-N-REGD, P-N-HS. */
static ec_value *n_cav(int64_t depth, int64_t ttl, bool nodeleg, bool unknown)
{
    ec_value *c = ec_map();
    if (depth >= 0) { put(c, "max_delegation_depth", ec_int_u((uint64_t)depth)); }
    if (ttl == -2) { put(c, "max_delegation_ttl", ec_int_u(UINT64_MAX)); }
    else if (ttl >= 0) { put(c, "max_delegation_ttl", ec_int_u((uint64_t)ttl)); }
    if (nodeleg) { put(c, "no_delegation", ec_bool(true)); }
    if (unknown) { put(c, "x_unknown", ec_bool(true)); }
    return c;
}

static ec_entity *n_link(ec_value *cav)   /* cav consumed, NULL = none */
{
    ec_value *m = ec_map();
    put(m, "created_at", ec_int_u(1));
    if (cav) { put(m, "delegation_caveats", cav); }
    return token(m);
}

static bool n_carry(ec_entity **chain, size_t n, bool denied, bool has_ttl, uint64_t ttl, bool has_depth, uint64_t depth)
{
    ec_mint_carry c;
    bool ok = ec_cap_mint_caveats(chain, n, 1000000000000ULL, &c) == EC_OK && c.denied == denied &&
              c.has_ttl == has_ttl && (!has_ttl || c.ttl == ttl) && c.has_depth == has_depth &&
              (!has_depth || c.depth == depth);
    for (size_t i = 0; i < n; i++) { ec_entity_unref(chain[i]); }
    return ok;
}

static void t_n_u(void)
{
    printf("N U: §5.7 mint_caveats:\n");
    { ec_entity *c[] = { n_link(NULL), n_link(NULL) }; check("N U no caveats", n_carry(c, 2, false, false, 0, false, 0)); }
    { ec_entity *c[] = { n_link(n_cav(2, -1, 0, 0)), n_link(NULL) }; check("N U leaf depth 2 -> 1", n_carry(c, 2, false, false, 0, true, 1)); }
    { ec_entity *c[] = { n_link(n_cav(1, -1, 0, 0)), n_link(NULL) }; check("N U leaf depth 1 -> 0", n_carry(c, 2, false, false, 0, true, 0)); }
    { ec_entity *c[] = { n_link(n_cav(0, -1, 0, 0)) }; check("N U leaf depth 0 -> denied, 0", n_carry(c, 1, true, false, 0, true, 0)); }
    { ec_entity *c[] = { n_link(NULL), n_link(n_cav(2, -1, 0, 0)), n_link(NULL) }; check("N U one hop above at 2 -> 0", n_carry(c, 3, false, false, 0, true, 0)); }
    { ec_entity *c[] = { n_link(NULL), n_link(n_cav(3, -1, 0, 0)), n_link(NULL) }; check("N U one hop above at 3 -> 1", n_carry(c, 3, false, false, 0, true, 1)); }
    { ec_entity *c[] = { n_link(NULL), n_link(n_cav(1, -1, 0, 0)), n_link(NULL) }; check("N U one hop above at 1 -> denied", n_carry(c, 3, true, false, 0, true, 0)); }
    { ec_entity *c[] = { n_link(n_cav(5, -1, 0, 0)), n_link(n_cav(2, -1, 0, 0)) }; check("N U the least term", n_carry(c, 2, false, false, 0, true, 0)); }
    { ec_entity *c[] = { n_link(n_cav(-1, -1, 1, 0)) }; check("N U no_delegation -> denied", n_carry(c, 1, true, false, 0, true, 0)); }
    { ec_entity *c[] = { n_link(n_cav(-1, 60000, 0, 0)), n_link(n_cav(-1, 30000, 0, 0)) }; check("N U the least ttl", n_carry(c, 2, false, true, 30000, false, 0)); }
    { ec_entity *c[] = { n_link(n_cav(-1, 5000, 1, 0)) }; check("N U a denial keeps the ttl", n_carry(c, 1, true, true, 5000, true, 0)); }
    { ec_entity *c[] = { n_link(n_cav(-1, -1, 0, 1)) }; check("N U an unknown caveat -> denied", n_carry(c, 1, true, false, 0, true, 0)); }
    { ec_entity *c[] = { n_link(n_cav(-1, -2, 0, 0)) }; check("N U F372: created_at + ttl overflows -> admitted", n_carry(c, 1, false, true, UINT64_MAX, false, 0)); }
}

typedef struct n_resp { uint64_t status; char code[64]; ec_entity *token; } n_resp;

/* A request by the peer itself under a token it granted itself carrying `cav` (consumed, NULL =
 * none) and `held` (consumed), driven through ec_peer_dispatch on an established connection. */
static void n_send(ec_peer *p, ec_value *cav, ec_value *held, const char *rel, const char *op,
                   ec_entity *params, ec_value *resource, n_resp *out)
{
    const ec_identity *me = ec_peer_identity(p);
    uint64_t now = ec_now_ms(), dl = now + 60000;
    ec_value *m = ec_map();
    put(m, "granter", ec_bytes(me->identity_hash, 33));
    put(m, "grantee", ec_bytes(me->identity_hash, 33));
    put(m, "grants", held);
    put(m, "created_at", ec_int_u(now - 1000));
    if (cav) { put(m, "delegation_caveats", cav); }
    ec_entity *cap = token(m), *capsig = sign_by(me, cap), *exec = NULL;
    /* §5.2 step 4b: a root this peer signed is presented only while its issuance record is
     * held. Without it every row here is 403 capability_denied before -N runs -- which the
     * refusal rows would read as a pass; the controls are what showed it (2026-12-21). */
    char *ip = ec_cap_issued_path(ec_peer_local(p), cap->hash);
    if (ip) { ec_store_bind(ec_peer_store(p), ip, cap); free(ip); }
    char uri[160];
    snprintf(uri, sizeof uri, "/%s/%s", ec_peer_local(p), rel);
    ec_make_execute_ex("n", uri, op, params, me->identity_hash, cap->hash, resource, ec_peer_local(p), &dl, &exec);
    ec_entity *esig = sign_by(me, exec);
    ec_entity *inc[] = { me->peer_entity, cap, capsig, esig, NULL };
    ec_envelope *env = env_of(exec, inc), *r = NULL;
    ec_conn c;
    ec_conn_init(&c);
    c.established = true;
    c.remote_peer_id = strdup(ec_peer_local(p));
    c.remote_peer = ec_entity_ref(me->peer_entity);
    ec_peer_dispatch(p, &c, env, &r);
    out->status = r ? ec_response_status(r) : 0;
    out->code[0] = 0;
    out->token = NULL;
    ec_entity *res = r ? ec_response_result(r) : NULL;
    const char *code = res ? ec_ent_text(res, "code") : NULL;
    if (code) { snprintf(out->code, sizeof out->code, "%s", code); }
    size_t tn = 0;
    const uint8_t *th = res ? ec_ent_bytes(res, "token", &tn) : NULL;
    if (th && tn == 33) { ec_entity *b = ec_env_get(r, th); out->token = b ? ec_entity_ref(b) : NULL; }  /* borrowed: keep a ref */
    ec_entity_unref(res);
    ec_env_free(r);
    ec_env_free(env);
    ec_conn_destroy(&c);
    ec_entity_unref(cap);
    ec_entity_unref(capsig);
    ec_entity_unref(exec);
    ec_entity_unref(esig);
}

static bool n_depth(const ec_entity *t, uint64_t *d)
{
    const ec_value *c = t ? ec_ent_field(t, "delegation_caveats") : NULL;
    const ec_value *v = (c && c->kind == EC_MAP) ? ec_map_get(c, "max_delegation_depth") : NULL;
    if (!v || v->kind != EC_INT) { return false; }
    *d = v->as.i.u;
    return true;
}

static ec_value *n_everything(void) { return grants1("*", "*"); }

static void n_ask(ec_peer *p, ec_value *cav, ec_value *ask, n_resp *out)
{
    ec_value *pm = ec_map();
    put(pm, "grants", ask);
    ec_entity *params = NULL;
    ec_entity_make_owning("system/capability/request", pm, &params);
    /* held: the app tree (what an ask may take) and system/capability itself (what dispatch's
     * own check needs to reach the handler); an ask outside the app tree exceeds the root. */
    ec_value *held = grants1("app/*", "app/*");
    ec_value *capg = grants1("system/capability", "*");
    ec_array_push(held, ec_value_clone(capg->as.arr.items[0]));
    ec_value_free(capg);
    n_send(p, cav, held, "system/capability", "request", params, NULL, out);
    ec_entity_unref(params);
}

static void t_n_r(void)
{
    printf("N R: request step 2a:\n");
    uint8_t sd[32];
    seed_fill(sd, 0x52);
    ec_peer *p = NULL;
    if (ec_peer_create(sd, false, false, &p) != EC_OK) { check("N R peer", false); return; }
    n_resp r;
    uint64_t d = 0;
    n_ask(p, n_cav(-1, -1, 1, 0), grants1("other/*", "other/*"), &r);
    check("N R ORDER: 2a precedes step 3 -> 403 capability_denied", r.status == 403 && strcmp(r.code, "capability_denied") == 0);
    ec_entity_unref(r.token);
    n_ask(p, n_cav(-1, -1, 1, 0), grants1("app/*", "app/*"), &r);
    check("N R no_delegation, non-empty ask -> 403 capability_denied, no token",
          r.status == 403 && strcmp(r.code, "capability_denied") == 0 && !r.token);
    ec_entity_unref(r.token);
    n_ask(p, n_cav(-1, -1, 1, 0), ec_array(), &r);
    check("N R an empty ask -> 200, depth 0", r.status == 200 && n_depth(r.token, &d) && d == 0);
    ec_entity_unref(r.token);
    n_ask(p, n_cav(2, -1, 0, 0), grants1("app/*", "app/*"), &r);
    check("N R depth 2 -> the token carries 1", r.status == 200 && n_depth(r.token, &d) && d == 1);
    ec_entity_unref(r.token);
    n_ask(p, n_cav(-1, 60000, 0, 0), grants1("app/*", "app/*"), &r);
    uint64_t cr = 0, ex = 0;
    check("N R ttl 60000 -> the lifetime within it",
          r.status == 200 && r.token && ec_ent_uint(r.token, "created_at", &cr) &&
          ec_ent_uint(r.token, "expires_at", &ex) && ex <= cr + 60000);
    ec_entity_unref(r.token);
    n_ask(p, n_cav(-1, 0, 0, 0), grants1("app/*", "app/*"), &r);
    check("N R ttl 0 -> 403 capability_expired", r.status == 403 && strcmp(r.code, "capability_expired") == 0);
    ec_entity_unref(r.token);
    n_ask(p, NULL, grants1("app/*", "app/*"), &r);
    check("N R CONTROL: no caveats -> 200, carries none", r.status == 200 && r.token && !n_depth(r.token, &d));
    ec_entity_unref(r.token);
    ec_peer_free(p);
}

static void n_reg(ec_peer *p, ec_value *cav, const char *pat, ec_value *scope, n_resp *out)
{
    ec_value *manifest = ec_map();
    put(manifest, "name", ec_text(pat));
    ec_value *ops = ec_map();
    put(ops, "run", ec_map());
    put(manifest, "operations", ops);
    ec_value *pm = ec_map();
    put(pm, "manifest", manifest);
    put(pm, "requested_scope", scope);
    ec_entity *req = NULL;
    ec_entity_make_owning("system/handler/register-request", pm, &req);
    char tgt[96];
    snprintf(tgt, sizeof tgt, "system/handler/%s", pat);
    ec_value *res = NULL;
    ec_resource_target(tgt, &res);
    n_send(p, cav, n_everything(), "system/handler", "register", req, res, out);
    ec_entity_unref(req);
}

static void n_conf(ec_peer *p, ec_value *cav, const char *pattern, ec_value *grants, n_resp *out)
{
    ec_value *pm = ec_map();
    put(pm, "peer_pattern", ec_text(pattern));
    put(pm, "grants", grants);
    ec_entity *params = NULL;
    ec_entity_make_owning("system/capability/policy-entry", pm, &params);
    n_send(p, cav, n_everything(), "system/capability", "configure", params, NULL, out);
    ec_entity_unref(params);
}

static void t_n_g(void)
{
    printf("N G: register and configure under a denying chain:\n");
    uint8_t sd[32];
    seed_fill(sd, 0x53);
    ec_peer *p = NULL;
    if (ec_peer_create(sd, false, false, &p) != EC_OK) { check("N G peer", false); return; }
    n_resp r;
    char hp[160];
    n_reg(p, n_cav(0, -1, 0, 0), "app/n/g1", grants1("system/tree", "app/*"), &r);
    snprintf(hp, sizeof hp, "/%s/system/handler/app/n/g1", ec_peer_local(p));
    ec_entity *h = ec_store_get_at(ec_peer_store(p), hp);
    check("N G register under a denying chain -> 403 capability_denied, nothing installed",
          r.status == 403 && strcmp(r.code, "capability_denied") == 0 && !h);
    ec_entity_unref(h);
    ec_entity_unref(r.token);
    n_reg(p, n_cav(0, -1, 0, 0), "app/n/g2", ec_array(), &r);
    check("N G ... an empty grant scope -> 200", r.status == 200);
    ec_entity_unref(r.token);
    n_reg(p, n_cav(-1, 60000, 0, 0), "app/n/g3", grants1("system/tree", "app/*"), &r);
    snprintf(hp, sizeof hp, "/%s/system/capability/grants/app/n/g3", ec_peer_local(p));
    ec_entity *g = ec_store_get_at(ec_peer_store(p), hp);
    uint64_t cr = 0, ex = 0;
    check("N G CONTROL: register under a ttl -> 200, the grant carries no caveats and is clamped",
          r.status == 200 && g && !ec_ent_field(g, "delegation_caveats") && ec_ent_uint(g, "created_at", &cr) &&
          ec_ent_uint(g, "expires_at", &ex) && ex <= cr + 60000);
    ec_entity_unref(g);
    ec_entity_unref(r.token);
    n_conf(p, n_cav(0, -1, 0, 0), "default", grants1("system/tree", "app/*"), &r);
    check("N G configure under a denying chain -> 403 capability_denied", r.status == 403 && strcmp(r.code, "capability_denied") == 0);
    ec_entity_unref(r.token);
    n_conf(p, n_cav(0, -1, 0, 0), "default", ec_array(), &r);
    check("N G configure: an empty entry -> 200", r.status == 200);
    ec_entity_unref(r.token);
    ec_peer_free(p);
}

static void t_n_h(void)
{
    printf("N H: the handshake carries the configured chain:\n");
    uint8_t sd[32];
    seed_fill(sd, 0x54);
    ec_peer *p = NULL;
    ec_identity *y = ident(0x55);
    if (!y || ec_peer_create(sd, false, false, &p) != EC_OK) { check("N H peer", false); ec_identity_free(y); return; }
    n_resp r;
    n_conf(p, n_cav(2, -1, 0, 0), y->peer_id, grants1("system/tree", "app/*"), &r);
    check("N H configure under depth 2 -> 200", r.status == 200);
    ec_entity_unref(r.token);
    ec_entity *tok = NULL, *sig = NULL;
    uint64_t d = 0;
    bool ok = ec_peer_mint_handshake_probe(p, y->peer_entity, y->peer_id, &tok, &sig) == EC_OK;
    check("N H the handshake token carries depth 1 (2 - 1)", ok && n_depth(tok, &d) && d == 1);
    ec_entity_unref(tok);
    ec_entity_unref(sig);
    ec_identity_free(y);
    ec_peer_free(p);
}

int main(void)
{
    if (ec_crypto_init() != EC_OK) {
        fprintf(stderr, "crypto init failed\n");
        return 1;
    }
    printf("== catch-up to 0.8.4.15 (go e76822a4 rows) ==\n");
    t_never_match();
    t_never_match_session();
    t_member_types();
    t_oversize_continues();
    t_caller_acceptance();
    t_varint();
    t_expression();
    t_register_records();
    t_k1_caveats();
    t_k2_structural();
    t_key_types();
    t_profiles();
    t_named_dial();
    t_withdrawal_names();
    t_withdrawal_chain();
    t_withdrawal_unjudged();
    t_n_u();
    t_n_r();
    t_n_g();
    t_n_h();
    printf("\nTOTAL: %d pass, %d fail\n", g_pass, g_fail);
    /* The COUNT is asserted, not just the failure list: a gate that examined zero things
     * prints the same word as one that examined sixty-six. */
    /* 66 -> 93 (2026-12-21): + core 0.8.4.18 -N (U 13, R 7, G 5, H 2). */
    if (g_pass + g_fail < 93) {
        printf("CATCHUP-0815: FAIL (only %d cases ran, floor is 93)\n", g_pass + g_fail);
        return 1;
    }
    printf("CATCHUP-0815: %s (%d/%d)\n", g_fail == 0 ? "PASS" : "FAIL", g_pass, g_pass + g_fail);
    return g_fail == 0 ? 0 : 1;
}
