/*
 * wire.c — message builders (§3.2 EXECUTE / §3.3 EXECUTE_RESPONSE) + error result +
 * empty-params + resource-target. Framing (the 4-byte BE length prefix + body) lives in
 * transport.c; this file builds the envelope-payload entities.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "wire.h"
#include "capability.h"   /* ec_classify_hash_value */

#include <stdlib.h>
#include <string.h>

/* put a text key + value into a map, taking ownership; returns EC_OK / frees both on err. */
static ec_status put_kv(ec_value *map, const char *key, ec_value *val)
{
    if (!val) {
        return EC_ERR_OOM;
    }
    ec_value *k = ec_text(key);
    if (!k) {
        ec_value_free(val);
        return EC_ERR_OOM;
    }
    ec_status st = ec_map_put(map, k, val);
    if (st != EC_OK) {
        ec_value_free(k);
        ec_value_free(val);
    }
    return st;
}

ec_status ec_make_execute(const char *request_id, const char *uri, const char *operation,
                          ec_entity *params, const uint8_t *author, const uint8_t *capability,
                          ec_value *resource, ec_entity **out)
{
    return ec_make_execute_ex(request_id, uri, operation, params, author, capability, resource,
                              NULL, NULL, out);
}

ec_status ec_make_execute_ex(const char *request_id, const char *uri, const char *operation,
                             ec_entity *params, const uint8_t *author, const uint8_t *capability,
                             ec_value *resource, const char *audience, const uint64_t *expires_at,
                             ec_entity **out)
{
    ec_status st = EC_ERR_OOM;
    ec_value *m = ec_map();
    ec_value *params_cbor = NULL;
    if (!m) {
        goto cleanup;
    }
    if ((st = put_kv(m, "request_id", ec_text(request_id))) != EC_OK) { goto cleanup; }
    if ((st = put_kv(m, "uri", ec_text(uri))) != EC_OK) { goto cleanup; }
    if ((st = put_kv(m, "operation", ec_text(operation))) != EC_OK) { goto cleanup; }
    st = ec_entity_to_cbor(params, &params_cbor);
    if (st != EC_OK) { goto cleanup; }
    if ((st = put_kv(m, "params", params_cbor)) != EC_OK) { goto cleanup; }
    params_cbor = NULL;
    if (author) {
        if ((st = put_kv(m, "author", ec_bytes(author, 33))) != EC_OK) { goto cleanup; }
    }
    if (capability) {
        if ((st = put_kv(m, "capability", ec_bytes(capability, 33))) != EC_OK) { goto cleanup; }
    }
    if (resource) {
        if ((st = put_kv(m, "resource", resource)) != EC_OK) { resource = NULL; goto cleanup; }
        resource = NULL;
    }
    if (audience) {
        if ((st = put_kv(m, "audience", ec_text(audience))) != EC_OK) { goto cleanup; }
    }
    if (expires_at) {
        if ((st = put_kv(m, "expires_at", ec_int_u(*expires_at))) != EC_OK) { goto cleanup; }
    }
    st = ec_entity_make_owning("system/protocol/execute", m, out);
    return st;          /* m consumed by make_owning */
cleanup:
    ec_value_free(params_cbor);
    ec_value_free(resource);
    ec_value_free(m);
    return st;
}

ec_status ec_make_response(const char *request_id, uint64_t status, ec_entity *result,
                           ec_entity **out)
{
    ec_status st = EC_ERR_OOM;
    ec_value *m = ec_map();
    ec_value *result_cbor = NULL;
    if (!m) {
        goto cleanup;
    }
    if ((st = put_kv(m, "request_id", ec_text(request_id))) != EC_OK) { goto cleanup; }
    if ((st = put_kv(m, "status", ec_int_u(status))) != EC_OK) { goto cleanup; }
    st = ec_entity_to_cbor(result, &result_cbor);
    if (st != EC_OK) { goto cleanup; }
    if ((st = put_kv(m, "result", result_cbor)) != EC_OK) { goto cleanup; }
    result_cbor = NULL;
    return ec_entity_make_owning("system/protocol/execute/response", m, out);
cleanup:
    ec_value_free(result_cbor);
    ec_value_free(m);
    return st;
}

ec_status ec_error_result(const char *code, const char *message, ec_entity **out)
{
    ec_status st = EC_ERR_OOM;
    ec_value *m = ec_map();
    if (!m) {
        goto cleanup;
    }
    if ((st = put_kv(m, "code", ec_text(code))) != EC_OK) { goto cleanup; }
    if (message) {
        if ((st = put_kv(m, "message", ec_text(message))) != EC_OK) { goto cleanup; }
    }
    return ec_entity_make_owning("system/protocol/error", m, out);
cleanup:
    ec_value_free(m);
    return st;
}

ec_status ec_empty_params(ec_entity **out)
{
    ec_value *m = ec_map();      /* empty → 0xA0 (N3) */
    if (!m) {
        return EC_ERR_OOM;
    }
    return ec_entity_make_owning("primitive/any", m, out);
}

ec_status ec_resource_target(const char *target, ec_value **out)
{
    ec_value *m = ec_map();
    if (!m) {
        return EC_ERR_OOM;
    }
    ec_value *k = ec_text("targets");
    ec_value *arr = ec_array();
    ec_value *t = ec_text(target);
    if (!k || !arr || !t || ec_array_push(arr, t) != EC_OK) {
        ec_value_free(k); ec_value_free(arr); ec_value_free(t); ec_value_free(m);
        return EC_ERR_OOM;
    }
    if (ec_map_put(m, k, arr) != EC_OK) {
        ec_value_free(k); ec_value_free(arr); ec_value_free(m);
        return EC_ERR_OOM;
    }
    *out = m;
    return EC_OK;
}

/* ── §5.2's member-types step (0.8.4.11) ────────────────────────────────────────
 * Every member §3.2 declares for system/protocol/execute, where present, has its declared
 * type — judged through every type the declaration names (resource, bounds, deliver_to),
 * stopping at params.data, which is the handler's. params is a core/entity whose
 * content_hash binds it. A member §3.2 does not declare is open content (§2.10). It runs
 * on every EXECUTE before signature and authority (§4.7 step 1a on a connect operation
 * too). Translated from the python peer's member_types.py (itself go's member_types.go). */

static bool mt_text(const ec_value *v) { return v && v->kind == EC_TEXT; }
static bool mt_uint(const ec_value *v) { return v && v->kind == EC_INT && !v->as.i.negative; }

static bool mt_text_list(const ec_value *v)
{
    if (!v || v->kind != EC_ARRAY) { return false; }
    for (size_t i = 0; i < v->as.arr.len; i++) {
        if (v->as.arr.items[i]->kind != EC_TEXT) { return false; }
    }
    return true;
}

/* a system/hash that decodes (not malformed; an unrun format decodes) */
static bool mt_hash(const ec_value *v)
{
    if (!v || v->kind != EC_BYTES || v->as.bytes.len == 0) { return false; }
    uint64_t code = 0;
    size_t used = 0;
    return ec_varint_decode(v->as.bytes.p, v->as.bytes.len, &code, &used) == EC_OK &&
           used < v->as.bytes.len;
}

typedef bool (*mt_pred)(const ec_value *);
typedef struct mt_field { const char *key; mt_pred typed; } mt_field;

static bool mt_record(const ec_value *v, const mt_field *fields, size_t n,
                      const char *const *required, size_t nreq)
{
    if (!v || v->kind != EC_MAP) { return false; }
    for (size_t i = 0; i < nreq; i++) {
        if (!ec_map_get(v, required[i])) { return false; }
    }
    for (size_t i = 0; i < n; i++) {
        const ec_value *f = ec_map_get(v, fields[i].key);
        if (f && !fields[i].typed(f)) { return false; }
    }
    return true;
}

static bool mt_resource(const ec_value *v)
{
    static const mt_field f[] = { { "targets", mt_text_list }, { "exclude", mt_text_list } };
    static const char *const req[] = { "targets" };
    if (!mt_record(v, f, 2, req, 1)) { return false; }
    return ec_map_get(v, "targets")->as.arr.len > 0;   /* §3.2: at least one entry */
}

static bool mt_bounds(const ec_value *v)
{
    static const mt_field f[] = {
        { "ttl", mt_uint }, { "budget", mt_uint }, { "chain_id", mt_text },
        { "parent_chain_id", mt_text }, { "cascade_depth", mt_uint }, { "chain_depth", mt_uint },
        { "visited", mt_text_list },
    };
    return mt_record(v, f, 7, NULL, 0);
}

static bool mt_delivery(const ec_value *v)
{
    static const mt_field f[] = { { "uri", mt_text }, { "operation", mt_text } };
    static const char *const req[] = { "uri" };
    return mt_record(v, f, 2, req, 1);
}

/* a content_hash that DECODES: a format this peer runs at its width, or a format it does
 * not run (§5.2: "a `content_hash` that does not decode"; a run format at the wrong width
 * is malformed, §4.11). Whether it BINDS is params_binding_refusal's, after every member
 * is typed. */
static bool mt_decoding_hash(const ec_value *v)
{
    ec_hash_class c = ec_classify_hash_value(v);
    return c == EC_HASH_OK || c == EC_HASH_UNRUN;
}

static bool mt_params(const ec_value *v)
{
    static const mt_field f[] = { { "type", mt_text }, { "content_hash", mt_decoding_hash } };
    static const char *const req[] = { "type", "data", "content_hash" };
    return mt_record(v, f, 2, req, 3);
}

/* §5.2 *How deep member types goes* (core -L L1, 0.8.4.14): a typed `params` under a format
 * this peer does not run is unsupported_content_hash_format, never a hash that does not
 * bind; under one it runs, a hash that does not bind is invalid_request. BEFORE (until
 * 2026-12-10): both were invalid_request, judged inside the member's type test. */
static const char *params_binding_refusal(const ec_value *v)
{
    if (ec_classify_hash_value(ec_map_get(v, "content_hash")) == EC_HASH_UNRUN) {
        return "unsupported_content_hash_format";
    }
    ec_entity *e = NULL;
    if (ec_entity_of_cbor(v, &e) != EC_OK) { return "invalid_request"; }
    ec_entity_unref(e);
    return NULL;
}

static bool mt_non_empty_text(const ec_value *v) { return mt_text(v) && v->as.bytes.len > 0; }

bool ec_execute_fields_typed(const ec_entity *exec)
{
    static const mt_field members[] = {
        { "request_id", mt_non_empty_text },   /* primitive/string, non-empty */
        { "uri", mt_text },                    /* system/tree/path */
        { "operation", mt_text },              /* primitive/string */
        { "resource", mt_resource },           /* system/protocol/resource-target */
        { "params", mt_params },               /* core/entity, its content_hash binding */
        { "bounds", mt_bounds },               /* system/bounds */
        { "deliver_to", mt_delivery },         /* system/delivery-spec */
        { "author", mt_hash },                 /* system/hash */
        { "capability", mt_hash },             /* system/hash */
        /* core 0.8.4.11 §3.2 declares deliver_token: system/hash -- a §3.2 member, judged ahead
         * of the signature (-C Am. 9 row 66). BEFORE (until 2026-12-21): absent here, so
         * deliver_token: 5 under a forged signature answered 401. */
        { "deliver_token", mt_hash },          /* system/hash */
        { "audience", mt_text },               /* system/peer-id */
        { "expires_at", mt_uint },             /* primitive/uint */
    };
    /* §3.2 (0.8.4.11): request_id, uri, operation and params are not optional; member types
     * judges presence first (§5.2, the order's first step). BEFORE (until 2026-12-10): an
     * absent one was not refused here, and the request ran on (200, 404, 501). */
    static const char *const required[] = { "request_id", "uri", "operation", "params" };
    const ec_value *d = exec ? exec->data : NULL;
    if (!d || d->kind != EC_MAP) { return false; }
    return mt_record(d, members, sizeof members / sizeof members[0], required,
                     sizeof required / sizeof required[0]);
}

const char *ec_member_types_refusal(const ec_entity *exec)
{
    if (!ec_execute_fields_typed(exec)) { return "invalid_request"; }
    return params_binding_refusal(ec_map_get(exec->data, "params"));
}
