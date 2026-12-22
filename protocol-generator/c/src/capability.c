/*
 * capability.c — the §5 capability system, ENTITY-CORE-PROTOCOL 0.8.4.11.
 *
 * Pattern matching (§5.4), request verification (§5.2 verify-request / check-permission),
 * delegation-chain verification (§5.5), attenuation (§5.6), delegation caveats (§5.7),
 * §3.6 K-of-N multi-sig roots, and §1.4's PD-2 outbound gate.
 *
 * PORTED WHOLE (catch-up step 1, recipe note 11) from the python peer's capability.py,
 * itself translated from the M1 go peer's capability.go / peer_scope.go. The 0.8.2.31
 * verify_request differed from 0.8.4.11 in ~15 places; a row-by-row patch would not have
 * enumerated them. The authority for every rule is the vendored spec text.
 *
 * Memory: every function that resolves an entity takes a +1 reference and drops it; a
 * collected chain is an array of +1 references freed with chain_free. Grants, scopes and
 * texts are BORROWED views into the token's value tree.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "capability.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

uint64_t ec_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
}

/* ── value helpers ──────────────────────────────────────────────────────────── */

const char *ec_text_of(const ec_value *v)
{
    if (!v || v->kind != EC_TEXT) { return NULL; }
    const char *s = (const char *)v->as.bytes.p;
    if (strlen(s) != v->as.bytes.len) { return "\x01"; }
    return s;
}

static bool is_uint(const ec_value *v)
{
    return v && v->kind == EC_INT && !v->as.i.negative;
}

static bool has_field(const ec_entity *e, const char *key)
{
    return e && e->data && e->data->kind == EC_MAP && ec_map_get(e->data, key) != NULL;
}

/* bytes_ of a field: NULL unless a byte string */
static const uint8_t *fbytes(const ec_entity *e, const char *key, size_t *n)
{
    return ec_ent_bytes(e, key, n);
}

static bool fuint(const ec_entity *e, const char *key, uint64_t *out)
{
    return ec_ent_uint(e, key, out);
}

/* every element text? (the _text_array test) */
static bool all_text(const ec_value *arr)
{
    if (!arr || arr->kind != EC_ARRAY) { return false; }
    for (size_t i = 0; i < arr->as.arr.len; i++) {
        if (!arr->as.arr.items[i] || arr->as.arr.items[i]->kind != EC_TEXT) { return false; }
    }
    return true;
}

static size_t arr_len(const ec_value *a) { return (a && a->kind == EC_ARRAY) ? a->as.arr.len : 0; }

/* the i-th TEXT element of an array (non-text elements read as NULL: _text_elems skips) */
static const char *arr_text(const ec_value *a, size_t i)
{
    return ec_text_of(a->as.arr.items[i]);
}

/* ── hashes ─────────────────────────────────────────────────────────────────── */

ec_hash_class ec_classify_hash(const uint8_t *h, size_t n)
{
    if (!h || n == 0) { return EC_HASH_MALFORMED; }
    uint64_t code = 0;
    size_t used = 0;
    if (ec_varint_decode(h, n, &code, &used) != EC_OK) { return EC_HASH_MALFORMED; }
    if (used >= n) { return EC_HASH_MALFORMED; }
    if (code != 0) { return EC_HASH_UNRUN; }
    if (n != used + 32) { return EC_HASH_WRONG_WIDTH; }
    return EC_HASH_OK;
}

ec_hash_class ec_classify_hash_value(const ec_value *v)
{
    if (!v || v->kind != EC_BYTES) { return EC_HASH_MALFORMED; }
    return ec_classify_hash(v->as.bytes.p, v->as.bytes.len);
}

static bool is_zero_hash33(const uint8_t *h, size_t n)
{
    if (n != 33) { return false; }
    for (size_t i = 0; i < n; i++) { if (h[i]) { return false; } }
    return true;
}

/* ── §1.4 / §5.4 paths and pattern matching ────────────────────────────────── */

bool ec_startswith(const char *prefix, const char *s)
{
    size_t pl = strlen(prefix);
    return strlen(s) >= pl && strncmp(s, prefix, pl) == 0;
}

static bool endswith(const char *s, const char *suf)
{
    size_t a = strlen(s), b = strlen(suf);
    return a >= b && strcmp(s + a - b, suf) == 0;
}

ec_status ec_normalize_uri(const char *uri, char **out)
{
    char *c;
    if (ec_startswith("entity://", uri)) {
        size_t n = strlen(uri) - 9 + 2;
        c = malloc(n);
        if (c) { snprintf(c, n, "/%s", uri + 9); }
    } else {
        c = strdup(uri);
    }
    if (!c) { return EC_ERR_OOM; }
    *out = c;
    return EC_OK;
}

ec_status ec_canonicalize(const char *local_peer, const char *path, char **out)
{
    char *p = NULL;
    ec_status st = ec_normalize_uri(path, &p);
    if (st != EC_OK) { return st; }
    if (ec_startswith("./", p) || ec_startswith("../", p) || ec_startswith("*/", p)) {
        free(p);
        return EC_ERR_BAD_INPUT;
    }
    if (p[0] == '/') {
        *out = p;
        return EC_OK;
    }
    size_t n = strlen(local_peer) + strlen(p) + 3;
    char *c = malloc(n);
    if (c) { snprintf(c, n, "/%s/%s", local_peer, p); }
    free(p);
    if (!c) { return EC_ERR_OOM; }
    *out = c;
    return EC_OK;
}

char *ec_canon(const char *frame, const char *path)
{
    char *c = NULL;
    ec_status st = ec_canonicalize(frame, path, &c);
    if (st == EC_OK) { return c; }
    if (st == EC_ERR_BAD_INPUT) { return strdup(EC_NEVER_MATCH); }
    return NULL;
}

static bool canon_is_never(const char *frame, const char *path)
{
    char *c = ec_canon(frame, path);
    bool never = !c || strcmp(c, EC_NEVER_MATCH) == 0;
    free(c);
    return never;
}

bool ec_matches_pattern(const char *path, const char *pattern)
{
    if (strcmp(path, EC_NEVER_MATCH) == 0 || strcmp(pattern, EC_NEVER_MATCH) == 0) {
        return false;
    }
    if (strcmp(pattern, "*") == 0) { return true; }
    if (ec_startswith("/*/", pattern)) {
        const char *i = strchr(path + (path[0] ? 1 : 0), '/');
        if (!i || path[0] == 0) { return false; }
        return ec_matches_pattern(i + 1, pattern + 3);
    }
    if (endswith(pattern, "/*")) {
        return strncmp(path, pattern, strlen(pattern) - 1) == 0;
    }
    return strcmp(path, pattern) == 0;
}

static bool matches_id_pattern(const char *value, const char *pattern)
{
    if (strcmp(pattern, "*") == 0) { return true; }
    if (endswith(pattern, "/*")) {
        return strncmp(value, pattern, strlen(pattern) - 1) == 0;
    }
    return strcmp(value, pattern) == 0;
}

/* ── peer-id form (§1.5 canonical-form table; §5.2 is_canonical_peer_id) ────── */

static const char *BASE58_ALPHABET =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

typedef struct form_row { uint64_t kt; uint64_t ht; size_t size; bool allocated; } form_row;
static const form_row CANONICAL_FORM[] = {
    { 0x01, 0x00, 32, true },     /* Ed25519 */
    { 0x02, 0x01, 57, true },     /* Ed448 */
    { 0x03, 0x01, 1952, true },   /* ML-DSA-65 */
    { 0x04, 0x00, 32, false },
    { 0x05, 0x01, 1312, false },
    { 0x06, 0x01, 2592, false },
    { 0x07, 0x01, 897, false },
    { 0x08, 0x01, 48, false },
    { 0x09, 0x00, 33, false },
    { 0x0A, 0x00, 33, false },
    { 0xFE, 0x01, 64, true },     /* experimental-test */
};

static const form_row *form_of(uint64_t kt)
{
    for (size_t i = 0; i < sizeof CANONICAL_FORM / sizeof CANONICAL_FORM[0]; i++) {
        if (CANONICAL_FORM[i].kt == kt) { return &CANONICAL_FORM[i]; }
    }
    return NULL;
}

typedef struct pid_parts { uint64_t kt, ht; size_t dlen; } pid_parts;

static bool parse_pid(const char *s, pid_parts *out)
{
    uint8_t *dig = NULL;
    size_t dl = 0;
    if (!s || ec_peer_id_parse(s, &out->kt, &out->ht, &dig, &dl) != EC_OK) { return false; }
    free(dig);
    out->dlen = dl;
    return dl > 0;
}

static bool allocated_kt(uint64_t kt)
{
    const form_row *f = form_of(kt);
    if (f) { return f->allocated; }
    return kt >= 0xF0 && kt <= 0xFD;
}

static bool in_declared_form(const pid_parts *p)
{
    const form_row *f = form_of(p->kt);
    if (!f || p->ht != f->ht) { return false; }
    size_t want = f->ht == 0x00 ? f->size : 32;
    return p->dlen == want;
}

bool ec_is_canonical_peer_id(const char *s)
{
    pid_parts p;
    return s && parse_pid(s, &p) && allocated_kt(p.kt) && in_declared_form(&p);
}

bool ec_peer_id_decodes(const char *s)
{
    pid_parts p;
    return parse_pid(s, &p);
}

bool ec_is_peer_id(const char *seg)
{
    if (strlen(seg) < 46) { return false; }
    for (const char *c = seg; *c; c++) {
        if (!strchr(BASE58_ALPHABET, *c)) { return false; }
    }
    return true;
}

char *ec_first_segment(const char *uri)
{
    const char *u = uri[0] == '/' ? uri + 1 : uri;
    const char *slash = strchr(u, '/');
    return slash ? strndup(u, (size_t)(slash - u)) : strdup(u);
}

bool ec_non_canonical_peer_segment(const char *path)
{
    if (path[0] != '/') { return false; }
    char *seg = ec_first_segment(path);
    pid_parts p;
    bool r = seg && parse_pid(seg, &p) && form_of(p.kt) && !in_declared_form(&p);
    free(seg);
    return r;
}

bool ec_path_rules_hold(const char *path)
{
    for (const unsigned char *c = (const unsigned char *)path; *c; c++) {
        if (*c <= 0x1F || *c == 0x7F) { return false; }
    }
    return strstr(path, "//") == NULL;
}

bool ec_valid_absolute_path(const char *path)
{
    if (!ec_path_rules_hold(path) || path[0] != '/') { return false; }
    char *seg = ec_first_segment(path);
    bool ok = seg && ec_is_peer_id(seg) && !ec_non_canonical_peer_segment(path);
    free(seg);
    return ok;
}

char *ec_dispatch_path(const char *local_peer, const char *uri)
{
    char *n = NULL;
    if (ec_normalize_uri(uri, &n) != EC_OK) { return NULL; }
    char *c = ec_canon(local_peer, n);
    free(n);
    if (c && ec_valid_absolute_path(c)) { return c; }
    free(c);
    return NULL;
}

ec_status ec_extract_peer(const char *local_peer, const char *uri, char **out)
{
    char *c = ec_dispatch_path(local_peer, uri);
    char *r = c ? ec_first_segment(c) : strdup(EC_NO_PEER);
    free(c);
    if (!r) { return EC_ERR_OOM; }
    *out = r;
    return EC_OK;
}

/* ── scopes (§5.2 scope_readable) ──────────────────────────────────────────── */

typedef struct scope {
    const ec_value *incl;   /* a text array, or NULL (= empty) */
    const ec_value *excl;   /* a text array, or NULL (= empty) */
    bool ill;               /* satisfies nothing at every matcher */
} scope;

static scope parse_scope(const ec_value *v)
{
    scope s = { NULL, NULL, true };
    if (!v || v->kind != EC_MAP) { return s; }
    const ec_value *inc = ec_map_get(v, "include");
    s.ill = !(inc && all_text(inc));
    s.incl = s.ill ? NULL : inc;
    const ec_value *exc = ec_map_get(v, "exclude");
    if (exc && exc->kind != EC_NULL) {
        if (all_text(exc)) { s.excl = exc; } else { s.ill = true; }
    }
    return s;
}

/* The local-peer default peers scope: {include:[local]} built on the fly. */
typedef struct peers_scope {
    bool is_default;
    scope s;
} peers_scope;

static bool covered_id(const char *value, const ec_value *pats)
{
    for (size_t i = 0; i < arr_len(pats); i++) {
        const char *p = arr_text(pats, i);
        if (p && matches_id_pattern(value, p)) { return true; }
    }
    return false;
}

static bool covered_path(const char *frame, const char *value, const ec_value *pats)
{
    if (arr_len(pats) == 0) { return false; }
    char *cv = ec_canon(frame, value);
    bool hit = false;
    for (size_t i = 0; cv && i < arr_len(pats) && !hit; i++) {
        const char *p = arr_text(pats, i);
        if (!p) { continue; }
        char *cp = ec_canon(frame, p);
        hit = cp && ec_matches_pattern(cv, cp);
        free(cp);
    }
    free(cv);
    return hit;
}

static bool exclude_is_unmatchable(const char *frame, const ec_value *excl)
{
    for (size_t i = 0; i < arr_len(excl); i++) {
        const char *p = arr_text(excl, i);
        if (p && canon_is_never(frame, p)) { return true; }
    }
    return false;
}

static bool matches_scope(const char *local_peer, const char *value, scope s, bool path_kind)
{
    if (s.ill) { return false; }
    if (path_kind) {
        if (exclude_is_unmatchable(local_peer, s.excl)) { return false; }
        return covered_path(local_peer, value, s.incl) && !covered_path(local_peer, value, s.excl);
    }
    return covered_id(value, s.incl) && !covered_id(value, s.excl);
}

bool ec_cap_matches_scope(const char *local_peer, const char *value, const ec_value *scope_v,
                          bool path_kind)
{
    return matches_scope(local_peer, value, parse_scope(scope_v), path_kind);
}

static bool peers_scope_readable_s(scope s)
{
    if (s.ill) { return false; }
    const ec_value *sides[2] = { s.incl, s.excl };
    for (int k = 0; k < 2; k++) {
        for (size_t i = 0; i < arr_len(sides[k]); i++) {
            const char *p = arr_text(sides[k], i);
            if (!p || !(strcmp(p, "*") == 0 || ec_is_canonical_peer_id(p))) { return false; }
        }
    }
    return true;
}

bool ec_cap_peers_scope_readable(const ec_value *v) { return peers_scope_readable_s(parse_scope(v)); }

bool ec_cap_scope_readable(const ec_value *v) { return !parse_scope(v).ill; }

/* Dimension 4: peers_scope_readable -> is_canonical_peer_id(target) -> id match. The
 * absent peers scope is {include: [local]}. */
static bool peers_match_s(const char *local_peer, const char *target_peer, const ec_value *peers_v)
{
    if (!peers_v || peers_v->kind == EC_NULL) {
        return ec_is_canonical_peer_id(target_peer) && strcmp(target_peer, local_peer) == 0;
    }
    scope s = parse_scope(peers_v);
    if (!peers_scope_readable_s(s)) { return false; }
    if (!ec_is_canonical_peer_id(target_peer)) { return false; }
    return matches_scope(local_peer, target_peer, s, false);
}

bool ec_cap_peers_match(const char *local_peer, const char *target_peer, const ec_value *scope_v)
{
    return peers_match_s(local_peer, target_peer, scope_v);
}

/* ── grants ─────────────────────────────────────────────────────────────────── */

/* constraints / allowances: absent or null -> {} (NULL here); a non-map survives. */
static const ec_value *grant_raw(const ec_value *g, const char *key)
{
    const ec_value *v = g && g->kind == EC_MAP ? ec_map_get(g, key) : NULL;
    return (v && v->kind == EC_NULL) ? NULL : v;
}

static scope grant_scope(const ec_value *g, const char *dim)
{
    const ec_value *v = g && g->kind == EC_MAP ? ec_map_get(g, dim) : NULL;
    return parse_scope(v);   /* absent -> ill-typed (unreadable) */
}

static const ec_value *grant_peers(const ec_value *g)
{
    const ec_value *v = g && g->kind == EC_MAP ? ec_map_get(g, "peers") : NULL;
    return (v && v->kind == EC_NULL) ? NULL : v;
}

bool ec_cap_grant_readable(const ec_value *g)
{
    if (grant_scope(g, "handlers").ill || grant_scope(g, "resources").ill ||
        grant_scope(g, "operations").ill) {
        return false;
    }
    const ec_value *c = grant_raw(g, "constraints"), *a = grant_raw(g, "allowances");
    if ((c && c->kind != EC_MAP) || (a && a->kind != EC_MAP)) { return false; }
    const ec_value *p = grant_peers(g);
    return !p || peers_scope_readable_s(parse_scope(p));
}

static bool text_in(const char *k, const ec_value *arr)
{
    for (size_t i = 0; i < arr_len(arr); i++) {
        const char *t = arr_text(arr, i);
        if (t && strcmp(t, k) == 0) { return true; }
    }
    return false;
}

/* Every `constraints` key is one the target handler declares (§5.6). */
static bool constraints_declared(const ec_value *g, const ec_value *declared)
{
    const ec_value *c = grant_raw(g, "constraints");
    if (!c) { return true; }
    for (size_t i = 0; i < c->as.map.len; i++) {
        const char *k = ec_text_of(c->as.map.entries[i].key);
        if (!k || !text_in(k, declared)) { return false; }
    }
    return true;
}

static const ec_value *token_grants(const ec_entity *token)
{
    const ec_value *g = ec_ent_field(token, "grants");
    return (g && g->kind == EC_ARRAY) ? g : NULL;
}

/* ── §5.2 effective targets, check_resource_scope ─────────────────────────── */

static bool is_pattern_path(const char *t) { return strchr(t, '*') != NULL; }

static char *after_peer(const char *p)
{
    if (strcmp(p, "*") == 0 || strcmp(p, "/*") == 0) { return strdup("*"); }
    if (!p[0]) { return strdup(""); }
    const char *i = strchr(p + 1, '/');
    return i ? strdup(i + 1) : strdup("");
}

static char *strip_star(const char *p)
{
    if (strcmp(p, "*") == 0) { return strdup(""); }
    if (endswith(p, "/*")) { return strndup(p, strlen(p) - 2); }
    return strdup(p);
}

bool ec_patterns_overlap(const char *a, const char *b)
{
    if (!is_pattern_path(a)) { return ec_matches_pattern(a, b); }
    if (!is_pattern_path(b)) { return ec_matches_pattern(b, a); }
    if (ec_startswith("/*/", a) || ec_startswith("/*/", b)) {
        char *x = after_peer(a), *y = after_peer(b);
        bool r = x && y && ec_patterns_overlap(x, y);
        free(x); free(y);
        return r;
    }
    char *pa = strip_star(a), *pb = strip_star(b);
    bool r = pa && pb && (ec_startswith(pb, pa) || ec_startswith(pa, pb));
    free(pa); free(pb);
    return r;
}

/* effective_survivors: the ONE derivation the authorizer and the handler share. An
 * unmatchable caller exclude covers every target. Survivors normalized, malloc'd. */
static ec_status effective_survivors(const char *local_peer, const ec_value *targets,
                                     const ec_value *caller_excl, ec_effective *out)
{
    out->items = NULL;
    out->len = 0;
    if (exclude_is_unmatchable(local_peer, caller_excl)) { return EC_OK; }
    size_t n = arr_len(targets);
    if (n == 0) { return EC_OK; }
    out->items = calloc(n, sizeof(ec_tgt));
    if (!out->items) { return EC_ERR_OOM; }
    for (size_t i = 0; i < n; i++) {
        const char *t = arr_text(targets, i);
        if (!t) { continue; }
        if (covered_path(local_peer, t, caller_excl)) { continue; }
        char *nt = NULL;
        if (ec_normalize_uri(t, &nt) != EC_OK) { return EC_ERR_OOM; }
        out->items[out->len].s = nt;
        out->items[out->len].len = strlen(nt);
        out->len++;
    }
    return EC_OK;
}

ec_status ec_cap_effective_targets(const char *local_peer, const ec_entity *exec, ec_effective *out)
{
    memset(out, 0, sizeof(*out));
    const ec_value *r = ec_ent_field(exec, "resource");
    if (!r || r->kind != EC_MAP || !ec_map_get(r, "targets")) { return EC_OK; }
    out->had_resource = true;
    return effective_survivors(local_peer, ec_map_get(r, "targets"), ec_map_get(r, "exclude"), out);
}

void ec_cap_effective_free(ec_effective *e)
{
    if (!e) { return; }
    for (size_t i = 0; i < e->len; i++) { free((char *)e->items[i].s); }
    free(e->items);
    e->items = NULL;
    e->len = 0;
}

static bool check_resource_scope_s(const char *local_peer, const char *granter_peer,
                                   const ec_value *resource, scope s)
{
    if (s.ill) { return false; }
    const ec_value *r = (resource && resource->kind == EC_MAP) ? resource : NULL;
    const ec_value *targets = r ? ec_map_get(r, "targets") : NULL;
    const ec_value *caller_excl = r ? ec_map_get(r, "exclude") : NULL;
    ec_effective eff;
    if (effective_survivors(local_peer, targets, caller_excl, &eff) != EC_OK) {
        ec_cap_effective_free(&eff);
        return false;
    }
    bool ok = true;
    for (size_t i = 0; i < eff.len && ok; i++) {
        char *ct = ec_canon(local_peer, eff.items[i].s);
        if (!ct) { ok = false; break; }
        if (!is_pattern_path(ct) && !ec_valid_absolute_path(ct)) { ok = false; }
        else if (!covered_path(granter_peer, ct, s.incl)) { ok = false; }
        else if (is_pattern_path(ct)) {
            for (size_t k = 0; ok && k < arr_len(s.excl); k++) {
                const char *ge = arr_text(s.excl, k);
                if (!ge) { continue; }
                char *cge = ec_canon(granter_peer, ge);
                if (!cge || strcmp(cge, EC_NEVER_MATCH) == 0) { ok = false; }
                else if (ec_patterns_overlap(ct, cge) && !covered_path(local_peer, cge, caller_excl)) {
                    ok = false;
                }
                free(cge);
            }
        } else {
            if (exclude_is_unmatchable(granter_peer, s.excl) || covered_path(granter_peer, ct, s.excl)) {
                ok = false;
            }
        }
        free(ct);
    }
    ec_cap_effective_free(&eff);
    return ok;
}

bool ec_cap_check_resource_scope(const char *local_peer, const char *granter_peer,
                                 const ec_value *resource_map, const ec_value *res_scope)
{
    return check_resource_scope_s(local_peer, granter_peer, resource_map, parse_scope(res_scope));
}

/* ── check_permission (§5.2) ───────────────────────────────────────────────── */

const ec_value *ec_cap_grants_cover_match(const char *local_peer, const char *granter_peer,
                                          const char *operation, const char *handler_pattern,
                                          const char *target_peer, const ec_value *resource,
                                          bool has_resource, const ec_entity *token,
                                          const ec_value *declared)
{
    const ec_value *gs = token_grants(token);
    for (size_t i = 0; i < arr_len(gs); i++) {
        const ec_value *g = gs->as.arr.items[i];
        if (!ec_cap_grant_readable(g)) { continue; }
        if (!constraints_declared(g, declared)) { continue; }
        if (!matches_scope(local_peer, operation, grant_scope(g, "operations"), false)) { continue; }
        if (!matches_scope(local_peer, handler_pattern, grant_scope(g, "handlers"), true)) { continue; }
        if (!peers_match_s(local_peer, target_peer, grant_peers(g))) { continue; }
        if (has_resource &&
            !check_resource_scope_s(local_peer, granter_peer, resource, grant_scope(g, "resources"))) {
            continue;
        }
        return g;
    }
    return NULL;
}

const ec_value *ec_cap_check_permission_match(const char *local_peer, const char *granter_peer,
                                              const ec_entity *exec, const ec_entity *token,
                                              const char *handler_pattern,
                                              const ec_value *declared)
{
    const char *op = ec_text_of(ec_ent_field(exec, "operation"));
    const char *uri = ec_text_of(ec_ent_field(exec, "uri"));
    const ec_value *resource = ec_ent_field(exec, "resource");
    char *tp = NULL;
    if (ec_extract_peer(local_peer, uri ? uri : "", &tp) != EC_OK) { return NULL; }
    const ec_value *g = ec_cap_grants_cover_match(local_peer, granter_peer, op ? op : "",
                                                  handler_pattern, tp, resource,
                                                  resource && resource->kind == EC_MAP, token,
                                                  declared);
    free(tp);
    return g;
}

bool ec_cap_check_permission(const char *local_peer, const char *granter_peer,
                             const ec_entity *exec, const ec_entity *token,
                             const char *handler_pattern, const ec_value *declared)
{
    return ec_cap_check_permission_match(local_peer, granter_peer, exec, token, handler_pattern,
                                         declared) != NULL;
}

bool ec_cap_check_path_permission_framed(const char *local_peer, const char *operation,
                                         const char *path, const ec_entity *token,
                                         const char *handler_pattern, const char *grant_frame)
{
    if (!token || strcmp(token->type, "system/capability/token") != 0) { return false; }
    const char *frame = grant_frame ? grant_frame : local_peer;
    char *cp = ec_canon(local_peer, path);
    if (!cp) { return false; }
    const ec_value *gs = token_grants(token);
    bool ok = false;
    for (size_t i = 0; i < arr_len(gs) && !ok; i++) {
        const ec_value *g = gs->as.arr.items[i];
        if (!ec_cap_grant_readable(g) || !constraints_declared(g, NULL)) { continue; }
        if (!matches_scope(local_peer, handler_pattern, grant_scope(g, "handlers"), true)) { continue; }
        if (!matches_scope(local_peer, operation, grant_scope(g, "operations"), false)) { continue; }
        if (!peers_match_s(local_peer, local_peer, grant_peers(g))) { continue; }
        if (!matches_scope(frame, cp, grant_scope(g, "resources"), true)) { continue; }
        ok = true;
    }
    free(cp);
    return ok;
}

bool ec_cap_check_path_permission(const char *local_peer, const char *operation,
                                  const char *path, const ec_entity *token,
                                  const char *handler_pattern)
{
    return ec_cap_check_path_permission_framed(local_peer, operation, path, token,
                                               handler_pattern, NULL);
}

/* ── resolution and signatures ─────────────────────────────────────────────── */

ec_entity *ec_cap_resolve(const ec_envelope *env, ec_store *store, const uint8_t *h, size_t n)
{
    if (!h || n != 33) { return NULL; }
    ec_entity *e = env ? ec_env_get(env, h) : NULL;
    if (e) { return ec_entity_ref(e); }
    return store ? ec_store_get_by_hash(store, h) : NULL;
}

/* resolve a field holding a hash (+1 ref or NULL) */
static ec_entity *resolve_field(const ec_envelope *env, ec_store *store, const ec_entity *e,
                                const char *key)
{
    size_t n = 0;
    const uint8_t *h = fbytes(e, key, &n);
    return h ? ec_cap_resolve(env, store, h, n) : NULL;
}

const ec_entity *ec_cap_find_signature(const uint8_t target[33], const ec_envelope *env)
{
    for (size_t i = 0; env && i < env->included_len; i++) {
        const ec_entity *e = env->included[i].entity;
        size_t n = 0;
        const uint8_t *t = fbytes(e, "target", &n);
        if (strcmp(e->type, "system/signature") == 0 && t && n == 33 && memcmp(t, target, 33) == 0) {
            return e;
        }
    }
    return NULL;
}

char *ec_cap_peer_id_of(const ec_entity *peer)
{
    if (!peer) { return NULL; }
    const char *kt = ec_text_of(ec_ent_field(peer, "key_type"));
    size_t n = 0;
    const uint8_t *pk = fbytes(peer, "public_key", &n);
    if (!kt || strcmp(kt, "ed25519") != 0 || !pk || n != 32) { return NULL; }
    char *pid = NULL;
    if (ec_peer_id_of_pubkey32(pk, &pid) != EC_OK) { return NULL; }
    return pid;
}

/* §5.2 verifies_key_type, read as the M1 peers read it (go A-GO-0815-1; F368): §1.5 binds the
 * 400 to "a key_type string", so only a key_type that is TEXT and not one this peer verifies is
 * refused; an entity naming no key_type string keeps the site's earlier answer (401 / 403).
 * BEFORE (2026-12-10, same day): judged by the entity's type, as python then did. */
bool ec_cap_verifies_key_type(const ec_entity *peer)
{
    if (!peer) { return true; }
    const char *kt = ec_text_of(ec_ent_field(peer, "key_type"));
    return !kt || strcmp(kt, "ed25519") == 0;
}

const ec_entity *ec_cap_signature_verifies(const uint8_t *target, const uint8_t *signer_id,
                                           size_t signer_len, const ec_entity *signer,
                                           const ec_envelope *env)
{
    if (!signer || !signer_id || signer_len != 33 || memcmp(signer->hash, signer_id, 33) != 0) {
        return NULL;
    }
    const char *kt = ec_text_of(ec_ent_field(signer, "key_type"));
    if (!kt || strcmp(kt, "ed25519") != 0) { return NULL; }
    for (size_t i = 0; env && i < env->included_len; i++) {
        const ec_entity *e = env->included[i].entity;
        if (strcmp(e->type, "system/signature") != 0) { continue; }
        size_t tn = 0, sn = 0;
        const uint8_t *t = fbytes(e, "target", &tn);
        const uint8_t *s = fbytes(e, "signer", &sn);
        if (!t || tn != 33 || memcmp(t, target, 33) != 0) { continue; }
        if (!s || sn != 33 || memcmp(s, signer_id, 33) != 0) { continue; }
        if (ec_verify_signature(e, signer)) { return e; }
    }
    return NULL;
}

char *ec_cap_resolve_granter_peer_id(const ec_envelope *env, ec_store *store, const ec_entity *cap)
{
    ec_entity *g = resolve_field(env, store, cap, "granter");
    char *pid = ec_cap_peer_id_of(g);
    ec_entity_unref(g);
    return pid;
}

/* §5.5a per-link frame = the granter's peer_id; a multi-sig root (no granter hash) is the
 * local frame; an unresolvable granter fails. *out malloc'd. */
static bool link_granter_peer(const ec_envelope *env, ec_store *store, const char *local_peer,
                              const ec_entity *cap, char **out)
{
    size_t n = 0;
    if (!fbytes(cap, "granter", &n)) {
        *out = strdup(local_peer);
        return *out != NULL;
    }
    *out = ec_cap_resolve_granter_peer_id(env, store, cap);
    return *out != NULL;
}

/* ── §5.6 attenuation ──────────────────────────────────────────────────────── */

static bool pattern_covers(const char *outer, const char *inner, bool path_kind,
                           const char *outer_frame, const char *inner_frame)
{
    if (!path_kind) { return matches_id_pattern(inner, outer); }
    char *ci = ec_canon(inner_frame, inner), *co = ec_canon(outer_frame, outer);
    bool r = ci && co && ec_matches_pattern(ci, co);
    free(ci); free(co);
    return r;
}

static bool scope_subset(const char *child_peer, const char *parent_peer, scope child,
                         scope parent, bool path_kind)
{
    if (child.ill || parent.ill) { return false; }
    for (size_t i = 0; i < arr_len(child.incl); i++) {
        const char *cp = arr_text(child.incl, i);
        bool hit = false;
        for (size_t j = 0; cp && j < arr_len(parent.incl) && !hit; j++) {
            const char *pp = arr_text(parent.incl, j);
            hit = pp && pattern_covers(pp, cp, path_kind, parent_peer, child_peer);
        }
        if (!hit) { return false; }
    }
    for (size_t i = 0; i < arr_len(parent.excl); i++) {
        const char *pe = arr_text(parent.excl, i);
        bool hit = false;
        for (size_t j = 0; pe && j < arr_len(child.excl) && !hit; j++) {
            const char *ce = arr_text(child.excl, j);
            hit = ce && pattern_covers(ce, pe, path_kind, child_peer, parent_peer);
        }
        if (!hit) { return false; }
    }
    return true;
}

/* a peers scope as a `scope`, the absent one being {include:[local]} */
static ec_value *default_peers_value(const char *local_peer, const ec_value *g)
{
    const ec_value *p = grant_peers(g);
    if (p) { return ec_value_clone(p); }
    ec_value *m = ec_map();
    const char *items[1] = { local_peer };
    ec_value *k = ec_text("include");
    ec_value *a = ec_v_text_array(items, 1);
    if (!m || !k || !a || ec_map_put(m, k, a) != EC_OK) {
        ec_value_free(m); ec_value_free(k); ec_value_free(a);
        return NULL;
    }
    return m;
}

/* Every key of `sub` is a key of `sup` with a byte-equal (ECF) value. */
static bool map_keys_contained(const ec_value *sub, const ec_value *sup)
{
    if (!sub) { return true; }
    for (size_t i = 0; i < sub->as.map.len; i++) {
        const ec_value *k = sub->as.map.entries[i].key, *v = sub->as.map.entries[i].val;
        uint8_t *ek = NULL, *ev = NULL;
        size_t ekl = 0, evl = 0;
        if (ec_ecf_encode(k, &ek, &ekl) != EC_OK || ec_ecf_encode(v, &ev, &evl) != EC_OK) {
            free(ek); free(ev);
            return false;
        }
        bool found = false;
        for (size_t j = 0; sup && j < sup->as.map.len && !found; j++) {
            uint8_t *sk = NULL, *sv = NULL;
            size_t skl = 0, svl = 0;
            if (ec_ecf_encode(sup->as.map.entries[j].key, &sk, &skl) == EC_OK && skl == ekl &&
                memcmp(sk, ek, ekl) == 0 &&
                ec_ecf_encode(sup->as.map.entries[j].val, &sv, &svl) == EC_OK) {
                found = svl == evl && memcmp(sv, ev, evl) == 0;
                if (!found) { free(sk); free(sv); free(ek); free(ev); return false; }
            }
            free(sk); free(sv);
        }
        free(ek); free(ev);
        if (!found) { return false; }
    }
    return true;
}

bool ec_cap_grant_subset(const char *local_peer, const char *child_peer, const char *parent_peer,
                         const ec_value *child, const ec_value *parent)
{
    if (!ec_cap_grant_readable(child) || !ec_cap_grant_readable(parent)) { return false; }
    if (!scope_subset(local_peer, local_peer, grant_scope(child, "handlers"),
                      grant_scope(parent, "handlers"), true)) { return false; }
    if (!scope_subset(local_peer, local_peer, grant_scope(child, "operations"),
                      grant_scope(parent, "operations"), false)) { return false; }
    if (!scope_subset(child_peer, parent_peer, grant_scope(child, "resources"),
                      grant_scope(parent, "resources"), true)) { return false; }
    ec_value *cp = default_peers_value(local_peer, child), *pp = default_peers_value(local_peer, parent);
    bool ok = cp && pp && scope_subset(local_peer, local_peer, parse_scope(cp), parse_scope(pp), false);
    ec_value_free(cp);
    ec_value_free(pp);
    if (!ok) { return false; }
    const ec_value *cc = grant_raw(child, "constraints"), *pc = grant_raw(parent, "constraints");
    if ((cc && cc->kind != EC_MAP) || (pc && pc->kind != EC_MAP)) { return false; }
    if (!map_keys_contained(pc, cc)) { return false; }
    const ec_value *ca = grant_raw(child, "allowances"), *pa = grant_raw(parent, "allowances");
    if ((ca && ca->kind != EC_MAP) || (pa && pa->kind != EC_MAP)) { return false; }
    return map_keys_contained(ca, pa);
}

static bool is_attenuated(const char *local_peer, const char *child_peer, const char *parent_peer,
                          const ec_entity *child, const ec_entity *parent)
{
    const ec_value *pg = token_grants(parent), *cg = token_grants(child);
    for (size_t i = 0; i < arr_len(cg); i++) {
        bool hit = false;
        for (size_t j = 0; j < arr_len(pg) && !hit; j++) {
            hit = ec_cap_grant_subset(local_peer, child_peer, parent_peer, cg->as.arr.items[i],
                                      pg->as.arr.items[j]);
        }
        if (!hit) { return false; }
    }
    uint64_t pe = 0, ce = 0;
    bool hp = fuint(parent, "expires_at", &pe), hc = fuint(child, "expires_at", &ce);
    if (hp && !hc) { return false; }
    if (hp && hc) { return ce <= pe; }
    return true;
}

bool ec_cap_temporal_fields_representable(const ec_entity *cap)
{
    static const char *const keys[3] = { "expires_at", "not_before", "created_at" };
    for (int i = 0; i < 3; i++) {
        if (has_field(cap, keys[i]) && !is_uint(ec_ent_field(cap, keys[i]))) { return false; }
    }
    return true;
}

bool ec_cap_delegation_caveats_readable(const ec_entity *link)
{
    if (!has_field(link, "delegation_caveats")) { return true; }
    const ec_value *cav = ec_ent_field(link, "delegation_caveats");
    if (cav->kind == EC_NULL) { return true; }
    if (cav->kind != EC_MAP) { return false; }
    for (size_t i = 0; i < cav->as.map.len; i++) {
        const char *k = ec_text_of(cav->as.map.entries[i].key);
        const ec_value *v = cav->as.map.entries[i].val;
        if (!k || !(strcmp(k, "no_delegation") == 0 || strcmp(k, "max_delegation_depth") == 0 ||
                    strcmp(k, "max_delegation_ttl") == 0)) {
            return false;
        }
        if (v->kind == EC_NULL) { continue; }
        if (strcmp(k, "no_delegation") == 0 ? v->kind != EC_BOOL : !is_uint(v)) { return false; }
    }
    return true;
}

static bool check_delegation_caveats(const ec_entity *parent, const ec_entity *child, size_t depth,
                                     uint64_t f, bool as_sender)
{
    const ec_value *cav = ec_ent_field(parent, "delegation_caveats");
    if (!cav || cav->kind != EC_MAP) { return true; }
    const ec_value *nd = ec_map_get(cav, "no_delegation");
    if (nd && nd->kind == EC_BOOL && nd->as.b) { return false; }
    const ec_value *m = ec_map_get(cav, "max_delegation_depth");
    if (is_uint(m) && (uint64_t)depth >= m->as.i.u) { return false; }
    const ec_value *mt = ec_map_get(cav, "max_delegation_ttl");
    if (is_uint(mt)) {
        uint64_t ex = 0, cr = 0;
        if (!fuint(child, "expires_at", &ex)) { return false; }
        uint64_t frm = f + EC_VALIDITY_SKEW_MS;
        bool hc = fuint(child, "created_at", &cr);
        if (as_sender) {
            if (!hc) { return false; }
            frm = cr;
        } else if (hc && cr < frm) {
            frm = cr;
        }
        if (ex > frm && ex - frm > mt->as.i.u) { return false; }
    }
    return true;
}

/* §5.7 mint_caveats(chain, created_at) (core 0.8.4.18, -N), read from the text: `links` is
 * leaf..root (the presented capability's chain, or for stored authority the chain §6.2 rule 4
 * reads). The minted authority stands as a child of the leaf; each link is its parent at depth
 * j. A caveat not understood denies (ec_cap_delegation_caveats_readable). On a denial the
 * carried depth is 0 ("nothing more than 0") and the ttl is kept.
 * OURS, F372 (2026-12-21): where created_at + ttl is not representable the synthetic child's
 * expires_at saturates, so the ttl test passes ("The ttl test passes by construction"); the
 * minted token's own expires_at drops the term (rule 4). As every M1 peer and entity-core-go. */
static bool caveat_uint(const ec_entity *link, const char *k, uint64_t *out)
{
    const ec_value *c = ec_ent_field(link, "delegation_caveats");
    if (!c || c->kind != EC_MAP) { return false; }
    const ec_value *v = ec_map_get(c, k);
    if (!is_uint(v)) { return false; }
    *out = v->as.i.u;
    return true;
}

ec_status ec_cap_mint_caveats(ec_entity *const *links, size_t n, uint64_t created_at, ec_mint_carry *out)
{
    out->denied = false;
    out->has_ttl = false;
    out->has_depth = false;
    out->ttl = out->depth = 0;
    for (size_t j = 0; j < n; j++) {
        uint64_t t = 0;
        if (caveat_uint(links[j], "max_delegation_ttl", &t) && (!out->has_ttl || t < out->ttl)) {
            out->ttl = t;
            out->has_ttl = true;
        }
    }
    ec_value *m = ec_map();
    if (!m) { return EC_ERR_OOM; }
    ec_value *k1 = ec_text("created_at"), *v1 = ec_int_u(created_at);
    if (!k1 || !v1 || ec_map_put(m, k1, v1) != EC_OK) { ec_value_free(m); return EC_ERR_OOM; }
    if (out->has_ttl) {
        uint64_t e = out->ttl > UINT64_MAX - created_at ? UINT64_MAX : created_at + out->ttl;
        ec_value *k2 = ec_text("expires_at"), *v2 = ec_int_u(e);
        if (!k2 || !v2 || ec_map_put(m, k2, v2) != EC_OK) { ec_value_free(m); return EC_ERR_OOM; }
    }
    ec_entity *child = NULL;
    ec_status st = ec_entity_make_owning("system/capability/token", m, &child);
    if (st != EC_OK) { return st; }
    for (size_t j = 0; j < n; j++) {
        if (!ec_cap_delegation_caveats_readable(links[j]) ||
            !check_delegation_caveats(links[j], child, j, created_at, false)) {
            out->denied = true;
            out->has_depth = true;
            out->depth = 0;
            ec_entity_unref(child);
            return EC_OK;
        }
    }
    ec_entity_unref(child);
    /* Admitted: j + 1 <= max_delegation_depth wherever present, so no term is negative. */
    for (size_t j = 0; j < n; j++) {
        uint64_t d = 0;
        if (caveat_uint(links[j], "max_delegation_depth", &d)) {
            uint64_t left = d - (uint64_t)(j + 1);
            if (!out->has_depth || left < out->depth) { out->depth = left; out->has_depth = true; }
        }
    }
    return EC_OK;
}

/* ── §5.5 validity: one predicate, on the verifier's clock ─────────────────── */

ec_req_verdict ec_cap_validity_verdict(const ec_entity *e, uint64_t f)
{
    uint64_t start = 0, end = 0;
    bool hs = fuint(e, "not_before", &start);
    if (!hs) { hs = fuint(e, "created_at", &start); }
    bool he = fuint(e, "expires_at", &end);
    if (hs && he && start >= end) { return EC_REQ_EXPIRED; }
    if (hs && f + EC_VALIDITY_SKEW_MS < start) { return EC_REQ_NOT_YET_VALID; }
    if (he) {
        uint64_t fr = f > EC_DISCARD_RECORD_MS ? f : EC_DISCARD_RECORD_MS;
        if (end <= UINT64_MAX - EC_VALIDITY_SKEW_MS && fr >= end + EC_VALIDITY_SKEW_MS) {
            return EC_REQ_EXPIRED;
        }
    }
    return EC_REQ_ALLOW;
}

/* ── §5.5 chain collection ─────────────────────────────────────────────────── */

typedef struct chain { ec_entity **links; size_t len; } chain;

static void chain_free(chain *c)
{
    for (size_t i = 0; i < c->len; i++) { ec_entity_unref(c->links[i]); }
    free(c->links);
    c->links = NULL;
    c->len = 0;
}

static bool chain_push(chain *c, ec_entity *e)   /* takes the +1 ref */
{
    ec_entity **g = realloc(c->links, (c->len + 1) * sizeof(*g));
    if (!g) { ec_entity_unref(e); return false; }
    c->links = g;
    c->links[c->len++] = e;
    return true;
}

/* Walk to the root via parent hashes (included-first, then store when `store`); false on
 * over-depth or an unreachable parent. */
static bool collect_chain(const ec_entity *cap, const ec_envelope *env, ec_store *store, chain *out)
{
    out->links = NULL;
    out->len = 0;
    if (!chain_push(out, ec_entity_ref((ec_entity *)cap))) { return false; }
    const ec_entity *current = cap;
    size_t depth = 0;
    for (;;) {
        size_t n = 0;
        const uint8_t *ph = fbytes(current, "parent", &n);
        if (!ph) { return true; }
        depth++;
        if (depth > EC_MAX_CHAIN_DEPTH) { chain_free(out); return false; }
        ec_entity *p = ec_cap_resolve(env, store, ph, n);
        if (!p || !chain_push(out, p)) { chain_free(out); return false; }
        current = p;
    }
}

/* The ONE collection over what the request carries: a parent that does not decode ->
 * 403; under an unrun format -> 400 unsupported; past the depth bound -> 400
 * chain_depth_exceeded; not carried -> 403, whatever the store holds. */
static ec_req_verdict collect_carried_chain(const ec_entity *cap, const ec_envelope *env, chain *out)
{
    out->links = NULL;
    out->len = 0;
    if (!chain_push(out, ec_entity_ref((ec_entity *)cap))) { return EC_REQ_AUTHZ_DENY; }
    const ec_entity *current = cap;
    size_t depth = 1;
    for (;;) {
        if (!has_field(current, "parent")) { return EC_REQ_ALLOW; }
        const ec_value *pv = ec_ent_field(current, "parent");
        ec_req_verdict v = EC_REQ_ALLOW;
        if (pv->kind != EC_BYTES) {
            v = EC_REQ_AUTHZ_DENY;
        } else {
            ec_hash_class c = ec_classify_hash(pv->as.bytes.p, pv->as.bytes.len);
            if (c == EC_HASH_UNRUN) { v = EC_REQ_UNSUPPORTED_FORMAT; }
            else if (c != EC_HASH_OK) { v = EC_REQ_AUTHZ_DENY; }
            else if (depth > EC_MAX_CHAIN_DEPTH) { v = EC_REQ_CHAIN_TOO_DEEP; }
        }
        if (v != EC_REQ_ALLOW) { chain_free(out); return v; }
        ec_entity *p = ec_env_get(env, pv->as.bytes.p);
        if (!p) { chain_free(out); return EC_REQ_AUTHZ_DENY; }
        if (!chain_push(out, ec_entity_ref(p))) { chain_free(out); return EC_REQ_AUTHZ_DENY; }
        current = p;
        depth++;
    }
}

static bool unrun_value(const ec_value *v)
{
    return v && v->kind == EC_BYTES && ec_classify_hash(v->as.bytes.p, v->as.bytes.len) == EC_HASH_UNRUN;
}

static bool chain_has_unrun_address(const chain *c)
{
    for (size_t i = 0; i < c->len; i++) {
        const ec_entity *link = c->links[i];
        const ec_value *g = ec_ent_field(link, "granter");
        if (g && g->kind == EC_BYTES) {
            if (unrun_value(g)) { return true; }
        } else if (g && g->kind == EC_MAP) {
            const ec_value *sv = ec_map_get(g, "signers");
            for (size_t k = 0; sv && sv->kind == EC_ARRAY && k < sv->as.arr.len; k++) {
                if (unrun_value(sv->as.arr.items[k])) { return true; }
            }
        }
        if (i > 0 && unrun_value(ec_ent_field(link, "grantee"))) { return true; }
    }
    return false;
}

/* ── §3.6 multi-granter roots (M3/M4/M6) ──────────────────────────────────── */

static bool granter_is_multi(const ec_entity *cap)
{
    const ec_value *g = ec_ent_field(cap, "granter");
    return g && g->kind == EC_MAP;
}

/* signers (borrowed array) + threshold, or false */
static bool multisig_shape(const ec_entity *root, const ec_value **signers, uint64_t *threshold)
{
    const ec_value *g = ec_ent_field(root, "granter");
    if (!g || g->kind != EC_MAP) { return false; }
    const ec_value *sv = ec_map_get(g, "signers"), *tv = ec_map_get(g, "threshold");
    if (!sv || sv->kind != EC_ARRAY || !is_uint(tv)) { return false; }
    for (size_t i = 0; i < sv->as.arr.len; i++) {
        if (sv->as.arr.items[i]->kind != EC_BYTES) { return false; }
    }
    const ec_value *pv = ec_ent_field(root, "parent");
    if (pv && pv->kind == EC_BYTES) { return false; }
    size_t n = sv->as.arr.len;
    uint64_t t = tv->as.i.u;
    if (n < 2 || t < 2 || t > n) { return false; }
    for (size_t i = 0; i < n; i++) {
        for (size_t j = i + 1; j < n; j++) {
            const ec_value *a = sv->as.arr.items[i], *b = sv->as.arr.items[j];
            if (a->as.bytes.len == b->as.bytes.len &&
                memcmp(a->as.bytes.p, b->as.bytes.p, a->as.bytes.len) == 0) {
                return false;
            }
        }
    }
    *signers = sv;
    *threshold = t;
    return true;
}

bool ec_cap_m3_valid(const ec_entity *token)
{
    const ec_value *s;
    uint64_t t;
    return multisig_shape(token, &s, &t);
}

static bool multisig_signed(const ec_envelope *env, ec_store *store, const ec_entity *root,
                            const ec_value *signer)
{
    ec_entity *s = ec_cap_resolve(env, store, signer->as.bytes.p, signer->as.bytes.len);
    bool ok = s && ec_cap_signature_verifies(root->hash, signer->as.bytes.p, signer->as.bytes.len,
                                             s, env) != NULL;
    ec_entity_unref(s);
    return ok;
}

static bool multisig_root_ok(const char *local_peer, const ec_envelope *env, ec_store *store,
                             const ec_entity *root)
{
    const ec_value *signers;
    uint64_t threshold;
    if (!multisig_shape(root, &signers, &threshold)) { return false; }
    bool local_signed = false;
    for (size_t i = 0; i < signers->as.arr.len && !local_signed; i++) {
        const ec_value *s = signers->as.arr.items[i];
        ec_entity *se = ec_cap_resolve(env, store, s->as.bytes.p, s->as.bytes.len);
        char *pid = ec_cap_peer_id_of(se);
        ec_entity_unref(se);
        bool is_local = pid && strcmp(pid, local_peer) == 0;
        free(pid);
        if (is_local && multisig_signed(env, store, root, s)) { local_signed = true; }
    }
    if (!local_signed) { return false; }
    uint64_t count = 0;
    for (size_t i = 0; i < signers->as.arr.len; i++) {
        if (multisig_signed(env, store, root, signers->as.arr.items[i])) { count++; }
    }
    return count >= threshold;
}

/* ── §5.5 per-link verification ────────────────────────────────────────────── */

static bool carries_minted_under(const ec_entity *link)
{
    const ec_value *v = ec_ent_field(link, "minted_under");
    return v && v->kind != EC_NULL;
}

const char *ec_cap_grants_never_match(const char *local_peer, const ec_value *grants)
{
    static const char *const dims[2] = { "handlers", "resources" };
    static const char *const sides[2] = { "include", "exclude" };
    for (size_t i = 0; i < arr_len(grants); i++) {
        const ec_value *g = grants->as.arr.items[i];
        if (g->kind != EC_MAP) { continue; }
        for (int d = 0; d < 2; d++) {
            const ec_value *sc = ec_map_get(g, dims[d]);
            if (!sc || sc->kind != EC_MAP) { continue; }
            for (int s = 0; s < 2; s++) {
                const ec_value *pats = ec_map_get(sc, sides[s]);
                for (size_t k = 0; k < arr_len(pats); k++) {
                    const char *pt = arr_text(pats, k);
                    if (!pt) { continue; }
                    char *c = ec_canon(local_peer, pt);
                    bool never = c && strcmp(c, EC_NEVER_MATCH) == 0;
                    free(c);
                    if (never) { return pt; }
                }
            }
        }
    }
    return NULL;
}

static bool link_has_unmatchable_path_scope(const char *local_peer, const ec_entity *link)
{
    const ec_value *gs = token_grants(link);
    static const char *const dims[2] = { "handlers", "resources" };
    static const char *const sides[2] = { "include", "exclude" };
    for (size_t i = 0; i < arr_len(gs); i++) {
        const ec_value *g = gs->as.arr.items[i];
        if (g->kind != EC_MAP) { continue; }
        for (int d = 0; d < 2; d++) {
            const ec_value *sc = ec_map_get(g, dims[d]);
            if (!sc || sc->kind != EC_MAP) { continue; }
            for (int s = 0; s < 2; s++) {
                const ec_value *pats = ec_map_get(sc, sides[s]);
                if (!pats || pats->kind != EC_ARRAY) { continue; }
                for (size_t k = 0; k < pats->as.arr.len; k++) {
                    const char *p = arr_text(pats, k);
                    if (p && canon_is_never(local_peer, p)) { return true; }
                }
            }
        }
    }
    return false;
}

/* §5.2's FIRST pass over every link (core -K K2, 0.8.4.13): the type (-H H1), M3 (a
 * multi-granter link's shape, §3.6), and a path-scope pattern that canonicalizes to
 * NEVER_MATCH (§5.4) — all before the format pass. BEFORE (until 2026-12-10): M3 was
 * judged at the root-trust step, after the format pass, so a threshold-1 root over a link
 * under an unrun format answered 400 where 403 is owed. */
bool ec_cap_chain_structurally_valid(const char *local_peer, ec_entity *const *links, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        if (strcmp(links[i]->type, "system/capability/token") != 0) { return false; }
    }
    for (size_t i = 0; i < n; i++) {
        if (granter_is_multi(links[i]) && !ec_cap_m3_valid(links[i])) { return false; }
    }
    for (size_t i = 0; i < n; i++) {
        if (link_has_unmatchable_path_scope(local_peer, links[i])) { return false; }
    }
    return true;
}

static bool chain_structurally_valid(const char *local_peer, const chain *c)
{
    return ec_cap_chain_structurally_valid(local_peer, c->links, c->len);
}

static bool hash_field_eq(const ec_entity *a, const char *ka, const ec_entity *b, const char *kb)
{
    size_t na = 0, nb = 0;
    const uint8_t *x = fbytes(a, ka, &na), *y = fbytes(b, kb, &nb);
    return x && y && na == nb && memcmp(x, y, na) == 0;
}

/* §5.5 per-link verification over a collected chain (leaf..root). `store` NULL resolves
 * only from what the request carries. */
ec_req_verdict ec_cap_verify_collected_chain(const char *local_peer, const char *root_peer,
                                             ec_entity *const *links, size_t n,
                                             const ec_envelope *env, ec_store *store)
{
    if (n == 0) { return EC_REQ_AUTHZ_DENY; }
    const chain cc = { (ec_entity **)links, n };
    const chain *c = &cc;
    if (!chain_structurally_valid(local_peer, c)) { return EC_REQ_AUTHZ_DENY; }
    const ec_entity *root = c->links[c->len - 1];
    if (granter_is_multi(root)) {
        if (strcmp(root_peer, local_peer) != 0) { return EC_REQ_AUTHZ_DENY; }
        if (!multisig_root_ok(local_peer, env, store, root)) { return EC_REQ_AUTHZ_DENY; }
    } else {
        char *rp = ec_cap_resolve_granter_peer_id(env, store, root);
        bool ok = rp && strcmp(rp, root_peer) == 0;
        free(rp);
        if (!ok) { return EC_REQ_AUTHZ_DENY; }
    }
    bool as_sender = strcmp(root_peer, local_peer) != 0;
    uint64_t now = ec_now_ms();
    ec_req_verdict temporal = EC_REQ_ALLOW;
    for (size_t i = 0; i < c->len; i++) {
        const ec_entity *current = c->links[i];
        if (carries_minted_under(current)) { return EC_REQ_AUTHZ_DENY; }
        size_t gn = 0;
        const uint8_t *gh = fbytes(current, "granter", &gn);
        if (gh) {
            ec_entity *granter = ec_cap_resolve(env, store, gh, gn);
            if (!granter || gn != 33 || memcmp(granter->hash, gh, 33) != 0) {
                ec_entity_unref(granter);
                return EC_REQ_AUTHZ_DENY;
            }
            /* core -L (0.8.4.14, §5.2 pass 4): a single-sig granter whose key_type this peer
             * does not verify is 400 unsupported_key_type, named at its link. */
            if (!ec_cap_verifies_key_type(granter)) {
                ec_entity_unref(granter);
                return EC_REQ_UNSUPPORTED_KEY_TYPE;
            }
            bool ok = ec_cap_signature_verifies(current->hash, gh, gn, granter, env) != NULL;
            ec_entity_unref(granter);
            if (!ok) { return EC_REQ_AUTHZ_DENY; }
        } else if (!granter_is_multi(current)) {
            return EC_REQ_AUTHZ_DENY;
        }
        ec_entity *grantee = resolve_field(env, store, current, "grantee");
        if (!grantee) { return EC_REQ_UNRESOLVABLE; }
        ec_entity_unref(grantee);
        if (!ec_cap_temporal_fields_representable(current)) { return EC_REQ_AUTHZ_DENY; }
        /* core -K K1 (0.8.4.13, §5.7): a link's own unreadable caveats do not deny IT; they
         * deny a link delegated FROM it (read at the parent below). BEFORE (until
         * 2026-12-10): the carrier itself was denied. */
        if (temporal == EC_REQ_ALLOW) {
            uint64_t cr = 0;
            if (fuint(current, "created_at", &cr) && cr > now + EC_VALIDITY_SKEW_MS) {
                temporal = EC_REQ_NOT_YET_VALID;
            } else {
                temporal = ec_cap_validity_verdict(current, now);
            }
        }
        if (i + 1 < c->len) {
            const ec_entity *parent = c->links[i + 1];
            char *child_peer = NULL, *parent_peer = NULL;
            bool cok = link_granter_peer(env, store, local_peer, current, &child_peer);
            bool pok = link_granter_peer(env, store, local_peer, parent, &parent_peer);
            bool ok = cok && pok && hash_field_eq(parent, "grantee", current, "granter") &&
                      ec_cap_delegation_caveats_readable(parent) &&
                      is_attenuated(local_peer, child_peer, parent_peer, current, parent) &&
                      check_delegation_caveats(parent, current, i, now, as_sender);
            free(child_peer);
            free(parent_peer);
            if (!ok) { return EC_REQ_AUTHZ_DENY; }
        }
    }
    return temporal;
}

ec_status ec_cap_collect_chain(const ec_entity *cap, const ec_envelope *env, ec_store *store,
                               ec_entity ***links, size_t *n)
{
    chain c;
    if (!collect_chain(cap, env, store, &c)) { return EC_ERR_BAD_INPUT; }
    *links = c.links;
    *n = c.len;
    return EC_OK;
}

ec_req_verdict ec_cap_verify_chain_rooted_at(const char *local_peer, const char *root_peer,
                                             ec_store *store, const ec_entity *cap,
                                             const ec_envelope *env)
{
    chain c;
    if (!collect_chain(cap, env, store, &c)) { return EC_REQ_AUTHZ_DENY; }
    ec_req_verdict v = ec_cap_verify_collected_chain(local_peer, root_peer, c.links, c.len, env, store);
    chain_free(&c);
    return v;
}

ec_req_verdict ec_cap_verify_chain(const char *local_peer, ec_store *store, const ec_entity *cap,
                                   const ec_envelope *env)
{
    return ec_cap_verify_chain_rooted_at(local_peer, local_peer, store, cap, env);
}

/* ── revocation and issuance records ───────────────────────────────────────── */

static char *record_path(const char *local_peer, const char *dir, const uint8_t h[33])
{
    char *hex = ec_hex(h, 33);
    if (!hex) { return NULL; }
    size_t n = strlen(local_peer) + strlen(dir) + strlen(hex) + 4;
    char *p = malloc(n);
    if (p) { snprintf(p, n, "/%s/%s%s", local_peer, dir, hex); }
    free(hex);
    return p;
}

char *ec_cap_revocation_marker_path(const char *local_peer, const uint8_t h[33])
{
    return record_path(local_peer, "system/capability/revocations/", h);
}

bool ec_cap_revocation_marker_exists(const char *local_peer, ec_store *store, const uint8_t h[33])
{
    char *p = ec_cap_revocation_marker_path(local_peer, h);
    ec_entity *e = p ? ec_store_get_at(store, p) : NULL;
    free(p);
    bool yes = e != NULL;
    ec_entity_unref(e);
    return yes;
}

char *ec_cap_issued_path(const char *local_peer, const uint8_t h[33])
{
    return record_path(local_peer, "system/capability/issued/", h);
}

bool ec_cap_holds_issuance_record(const char *local_peer, ec_store *store, const uint8_t h[33])
{
    char *p = ec_cap_issued_path(local_peer, h);
    char *hex = NULL, *want = ec_hex(h, 33);
    bool yes = p && want && ec_store_hash_at(store, p, &hex) == EC_OK && strcmp(hex, want) == 0;
    free(p);
    free(hex);
    free(want);
    return yes;
}

/* §5.1 is_revoked: a marker on ANY link; an unresolvable link or a cycle is revoked. */
bool ec_cap_is_revoked(const char *local_peer, ec_store *store, const ec_entity *cap,
                       const ec_envelope *env)
{
    uint8_t (*visited)[33] = NULL;
    size_t nv = 0;
    ec_entity *current = ec_entity_ref((ec_entity *)cap);
    bool revoked = false;
    for (;;) {
        bool seen = false;
        for (size_t i = 0; i < nv && !seen; i++) { seen = memcmp(visited[i], current->hash, 33) == 0; }
        if (seen) { revoked = true; break; }
        uint8_t (*g)[33] = realloc(visited, (nv + 1) * sizeof(*g));
        if (!g) { revoked = true; break; }
        visited = g;
        memcpy(visited[nv++], current->hash, 33);
        if (ec_cap_revocation_marker_exists(local_peer, store, current->hash)) { revoked = true; break; }
        size_t n = 0;
        const uint8_t *ph = fbytes(current, "parent", &n);
        if (!ph) { break; }
        ec_entity *parent = ec_cap_resolve(env, store, ph, n);
        if (!parent) { revoked = true; break; }
        ec_entity_unref(current);
        current = parent;
    }
    ec_entity_unref(current);
    free(visited);
    return revoked;
}

/* ── §5.2 verify-request ───────────────────────────────────────────────────── */

/* The verdict over the request envelope, in the text's order: the author and its
 * signature, the capability, the leaf's grantee (before anything resolves), the ONE
 * carried collection, minted_under, the structural loop, unrun addresses, every other
 * link test, then (deferred) validity, revocation and the root's issuance record. */
ec_req_verdict ec_cap_verify_request(const char *local_peer, ec_store *store,
                                     const ec_envelope *env)
{
    const ec_entity *exec = env->root;
    size_t an = 0;
    const uint8_t *author_h = fbytes(exec, "author", &an);
    if (!author_h) { return EC_REQ_AUTHN_FAIL; }
    if (ec_classify_hash(author_h, an) == EC_HASH_UNRUN) { return EC_REQ_AUTHOR_UNSUPPORTED; }
    const ec_entity *author = an == 33 ? ec_env_get(env, author_h) : NULL;
    if (!author) { return EC_REQ_AUTHN_FAIL; }
    /* core -L (0.8.4.14, §1.5, §5.2 the signature step): an author whose key_type this peer
     * does not verify is 400 unsupported_key_type, before the signature and the deadline.
     * BEFORE (until 2026-12-10): it failed the signature, 401. */
    if (!ec_cap_verifies_key_type(author)) { return EC_REQ_AUTHOR_UNSUPPORTED_KEY_TYPE; }
    if (!ec_cap_signature_verifies(exec->hash, author_h, an, author, env)) {
        return EC_REQ_AUTHN_FAIL;
    }
    size_t cn = 0;
    const uint8_t *cap_h = fbytes(exec, "capability", &cn);
    if (!cap_h) { return EC_REQ_AUTHZ_DENY; }
    if (ec_classify_hash(cap_h, cn) == EC_HASH_UNRUN) { return EC_REQ_UNSUPPORTED_FORMAT; }
    const ec_entity *cap = cn == 33 ? ec_env_get(env, cap_h) : NULL;
    if (!cap) { return EC_REQ_AUTHZ_DENY; }
    size_t gn = 0;
    const uint8_t *leaf_grantee = fbytes(cap, "grantee", &gn);
    if (!leaf_grantee) { return EC_REQ_UNRESOLVABLE; }
    ec_hash_class c = ec_classify_hash(leaf_grantee, gn);
    if (c == EC_HASH_MALFORMED || is_zero_hash33(leaf_grantee, gn)) { return EC_REQ_UNRESOLVABLE; }
    if (c == EC_HASH_UNRUN) { return EC_REQ_UNSUPPORTED_FORMAT; }
    if (c == EC_HASH_WRONG_WIDTH) { return EC_REQ_UNRESOLVABLE; }
    if (gn != an || memcmp(leaf_grantee, author_h, gn) != 0) { return EC_REQ_AUTHZ_DENY; }
    chain ch;
    ec_req_verdict v = collect_carried_chain(cap, env, &ch);
    if (v != EC_REQ_ALLOW) { return v; }
    for (size_t i = 0; i < ch.len; i++) {
        if (carries_minted_under(ch.links[i])) { chain_free(&ch); return EC_REQ_AUTHZ_DENY; }
    }
    if (!chain_structurally_valid(local_peer, &ch)) { chain_free(&ch); return EC_REQ_AUTHZ_DENY; }
    if (chain_has_unrun_address(&ch)) { chain_free(&ch); return EC_REQ_UNSUPPORTED_FORMAT; }
    v = ec_cap_verify_collected_chain(local_peer, local_peer, ch.links, ch.len, env, NULL);
    if (v != EC_REQ_ALLOW) {
        chain_free(&ch);
        if (v == EC_REQ_AUTHZ_DENY || v == EC_REQ_UNRESOLVABLE || v == EC_REQ_EXPIRED ||
            v == EC_REQ_NOT_YET_VALID || v == EC_REQ_UNSUPPORTED_KEY_TYPE) {
            return v;
        }
        return EC_REQ_AUTHZ_DENY;
    }
    for (size_t i = 0; i < ch.len; i++) {
        if (ec_cap_revocation_marker_exists(local_peer, store, ch.links[i]->hash)) {
            chain_free(&ch);
            return EC_REQ_REVOKED;
        }
    }
    bool held = ec_cap_holds_issuance_record(local_peer, store, ch.links[ch.len - 1]->hash);
    chain_free(&ch);
    return held ? EC_REQ_ALLOW : EC_REQ_NO_ISSUANCE;
}

/* ── §1.4 PD-2: outbound sub-dispatch authorization ─────────────────────────── */

ec_status ec_cap_peer_relative_of(const char *uri, char **out)
{
    char *p = NULL;
    if (ec_normalize_uri(uri, &p) != EC_OK) { return EC_ERR_OOM; }
    if (p[0] != '/') { *out = p; return EC_OK; }
    const char *rest = p + 1;
    const char *slash = strchr(rest, '/');
    char *seg = slash ? strndup(rest, (size_t)(slash - rest)) : strdup(rest);
    char *r;
    if (seg && slash && ec_is_peer_id(seg)) {
        r = strdup(slash + 1);
    } else {
        r = strdup(rest);
    }
    free(seg);
    free(p);
    if (!r) { return EC_ERR_OOM; }
    *out = r;
    return EC_OK;
}

ec_status ec_cap_grant_path_for(const char *local_peer, const char *pattern, char **out)
{
    size_t ll = strlen(local_peer);
    const char *rel = pattern;
    if (pattern[0] == '/' && strncmp(pattern + 1, local_peer, ll) == 0 && pattern[ll + 1] == '/') {
        rel = pattern + ll + 2;
    }
    size_t n = ll + strlen(rel) + 32;
    char *p = malloc(n);
    if (!p) { return EC_ERR_OOM; }
    snprintf(p, n, "/%s/system/capability/grants/%s", local_peer, rel);
    *out = p;
    return EC_OK;
}

/* §1.4 presented authority (-I): the chain verifies (temporal verdicts relax), its root
 * is a single-signature root granted by the TARGET, its leaf grantee is the local peer —
 * then Dimension 4 relaxes to THE TARGET and nothing wider. */
static bool target_minted_relaxes(const char *local_peer, const char *target_peer, ec_store *store,
                                  const ec_entity *cred, const ec_envelope *env)
{
    if (strcmp(target_peer, local_peer) == 0) { return false; }
    ec_req_verdict v = ec_cap_verify_chain_rooted_at(local_peer, target_peer, store, cred, env);
    if (!(v == EC_REQ_ALLOW || v == EC_REQ_EXPIRED || v == EC_REQ_NOT_YET_VALID)) { return false; }
    ec_entity *g = resolve_field(env, store, cred, "grantee");
    char *pid = ec_cap_peer_id_of(g);
    ec_entity_unref(g);
    bool ok = pid && strcmp(pid, local_peer) == 0;
    free(pid);
    return ok;
}

bool ec_cap_check_outbound_sub_dispatch(const char *local_peer, const char *target_peer,
                                        const char *handler_pattern, const char *operation,
                                        ec_store *store, const ec_entity *handler_grant,
                                        const ec_value *resource, const ec_entity *cred,
                                        const ec_envelope *env)
{
    bool relax = cred && target_minted_relaxes(local_peer, target_peer, store, cred, env);
    const ec_value *gs = token_grants(handler_grant);
    for (size_t i = 0; i < arr_len(gs); i++) {
        const ec_value *g = gs->as.arr.items[i];
        if (!ec_cap_grant_readable(g)) { continue; }
        if (!matches_scope(local_peer, handler_pattern, grant_scope(g, "handlers"), true)) { continue; }
        if (!matches_scope(local_peer, operation, grant_scope(g, "operations"), false)) { continue; }
        if (!check_resource_scope_s(local_peer, local_peer, resource, grant_scope(g, "resources"))) {
            continue;
        }
        if (peers_match_s(local_peer, target_peer, grant_peers(g))) { return true; }
        if (relax) {
            /* the relaxed scope {include: [target]} */
            if (ec_is_canonical_peer_id(target_peer)) { return true; }
        }
    }
    return false;
}
