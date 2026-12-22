/*
 * core_typedefs.c — GENERATED, do not hand-edit. The in-code §9.5 core-type
 * override table (render-from-model, V7 §9.5). 54 core types; each builder
 * returns the `data` ec_value map of a `system/type` entity, whose content_hash
 * is computed by our own S2-green codec over {type,data}. Generated from the
 * shared cross-impl test-vectors (type-registry-shapes.json) by
 * tools/gen-typedefs.py; the rendered hashes are diffed byte-for-byte against
 * type-registry-vectors by the type-registry test. Regenerate on a V7 bump.
 * The shapes are a drift target: OVERRIDES in the generator replace each type that
 * moved to the spec's block WHOLE (test/typereg.c pins their digests), and
 * ec_type_handler_typedefs carries the type handler's three types (§9.5 conditional).
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "peer_internal.h"
#include "core_typedefs.h"

#include <stdbool.h>
#include <stdlib.h>

/* put-text-kv: takes ownership of nothing on success; frees the value on OOM. */
static int put_t(ec_value *m, const char *key, const char *val)
{
    ec_value *k = ec_text(key);
    ec_value *v = ec_text(val);
    if (!k || !v || ec_map_put(m, k, v) != EC_OK) { ec_value_free(k); ec_value_free(v); return 1; }
    return 0;
}
static int put_bool(ec_value *m, const char *key, bool b)
{
    ec_value *k = ec_text(key);
    ec_value *v = ec_bool(b);
    if (!k || !v || ec_map_put(m, k, v) != EC_OK) { ec_value_free(k); ec_value_free(v); return 1; }
    return 0;
}
static int put_u(ec_value *m, const char *key, unsigned long long u)
{
    ec_value *k = ec_text(key);
    ec_value *v = ec_int_u((uint64_t)u);
    if (!k || !v || ec_map_put(m, k, v) != EC_OK) { ec_value_free(k); ec_value_free(v); return 1; }
    return 0;
}
/* put-value-kv: takes ownership of `val` (already built); frees both on OOM. */
static int put_v(ec_value *m, const char *key, ec_value *val)
{
    ec_value *k = ec_text(key);
    if (!k || !val || ec_map_put(m, k, val) != EC_OK) { ec_value_free(k); ec_value_free(val); return 1; }
    return 0;
}

static ec_value *build_primitive_any(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "primitive/any")) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_primitive_bool(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "primitive/bool")) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_primitive_bytes(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "primitive/bytes")) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_primitive_float(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "primitive/float")) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_primitive_int(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "primitive/int")) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_primitive_null(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "primitive/null")) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_primitive_string(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "primitive/string")) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_primitive_uint(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "primitive/uint")) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_entity(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "entity")) goto fail;
    ec_value *t1 = ec_map(); if (!t1) goto fail;
    ec_value *t2 = ec_map(); if (!t2) goto fail;
    if (put_t(t2, "type_ref", "primitive/any")) goto fail;
    if (put_v(t1, "data", t2)) goto fail;
    ec_value *t3 = ec_map(); if (!t3) goto fail;
    if (put_t(t3, "type_ref", "primitive/string")) goto fail;
    if (put_v(t1, "type", t3)) goto fail;
    if (put_v(m, "fields", t1)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_core_entity(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "core/entity")) goto fail;
    ec_value *t4 = ec_map(); if (!t4) goto fail;
    ec_value *t5 = ec_map(); if (!t5) goto fail;
    if (put_t(t5, "type_ref", "system/hash")) goto fail;
    if (put_v(t4, "content_hash", t5)) goto fail;
    ec_value *t6 = ec_map(); if (!t6) goto fail;
    if (put_t(t6, "type_ref", "primitive/any")) goto fail;
    if (put_v(t4, "data", t6)) goto fail;
    ec_value *t7 = ec_map(); if (!t7) goto fail;
    if (put_t(t7, "type_ref", "primitive/string")) goto fail;
    if (put_v(t4, "type", t7)) goto fail;
    if (put_v(m, "fields", t4)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_core_envelope(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "core/envelope")) goto fail;
    ec_value *t8 = ec_map(); if (!t8) goto fail;
    ec_value *t9 = ec_map(); if (!t9) goto fail;
    if (put_bool(t9, "optional", true)) goto fail;
    ec_value *t10 = ec_map(); if (!t10) goto fail;
    if (put_t(t10, "type_ref", "core/entity")) goto fail;
    if (put_v(t9, "map_of", t10)) goto fail;
    if (put_t(t9, "key_type", "system/hash")) goto fail;
    if (put_v(t8, "included", t9)) goto fail;
    ec_value *t11 = ec_map(); if (!t11) goto fail;
    if (put_t(t11, "type_ref", "core/entity")) goto fail;
    if (put_v(t8, "root", t11)) goto fail;
    if (put_v(m, "fields", t8)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_envelope(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/envelope")) goto fail;
    if (put_t(m, "extends", "core/envelope")) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_protocol_envelope(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/protocol/envelope")) goto fail;
    if (put_t(m, "extends", "core/envelope")) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_hash(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/hash")) goto fail;
    ec_value *t12 = ec_map(); if (!t12) goto fail;
    ec_value *t13 = ec_map(); if (!t13) goto fail;
    if (put_t(t13, "type_ref", "primitive/bytes")) goto fail;
    if (put_v(t12, "digest", t13)) goto fail;
    ec_value *t14 = ec_map(); if (!t14) goto fail;
    if (put_t(t14, "type_ref", "primitive/uint")) goto fail;
    if (put_u(t14, "byte_size", 1ULL)) goto fail;
    if (put_v(t12, "format_code", t14)) goto fail;
    if (put_v(m, "fields", t12)) goto fail;
    if (put_t(m, "extends", "primitive/bytes")) goto fail;
    ec_value *t15 = ec_array(); if (!t15) goto fail;
    { ec_value *e = ec_text("format_code"); if (!e || ec_array_push(t15, e) != EC_OK) { ec_value_free(e); goto fail; } }
    { ec_value *e = ec_text("digest"); if (!e || ec_array_push(t15, e) != EC_OK) { ec_value_free(e); goto fail; } }
    if (put_v(m, "layout", t15)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_peer(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/peer")) goto fail;
    ec_value *t16 = ec_map(); if (!t16) goto fail;
    ec_value *t17 = ec_map(); if (!t17) goto fail;
    if (put_t(t17, "type_ref", "primitive/string")) goto fail;
    if (put_v(t16, "key_type", t17)) goto fail;
    ec_value *t18 = ec_map(); if (!t18) goto fail;
    if (put_t(t18, "type_ref", "primitive/bytes")) goto fail;
    if (put_v(t16, "public_key", t18)) goto fail;
    if (put_v(m, "fields", t16)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_peer_id(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/peer-id")) goto fail;
    if (put_t(m, "extends", "primitive/string")) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_signature(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/signature")) goto fail;
    ec_value *t19 = ec_map(); if (!t19) goto fail;
    ec_value *t20 = ec_map(); if (!t20) goto fail;
    if (put_t(t20, "type_ref", "primitive/bytes")) goto fail;
    if (put_v(t19, "signature", t20)) goto fail;
    ec_value *t21 = ec_map(); if (!t21) goto fail;
    if (put_t(t21, "type_ref", "system/hash")) goto fail;
    if (put_v(t19, "signer", t21)) goto fail;
    ec_value *t22 = ec_map(); if (!t22) goto fail;
    if (put_t(t22, "type_ref", "system/hash")) goto fail;
    if (put_v(t19, "target", t22)) goto fail;
    if (put_v(m, "fields", t19)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_protocol_connect_authenticate(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/protocol/connect/authenticate")) goto fail;
    ec_value *t23 = ec_map(); if (!t23) goto fail;
    ec_value *t24 = ec_map(); if (!t24) goto fail;
    if (put_t(t24, "type_ref", "system/capability/grant")) goto fail;
    if (put_bool(t24, "optional", true)) goto fail;
    if (put_v(t23, "grant", t24)) goto fail;
    ec_value *t25 = ec_map(); if (!t25) goto fail;
    if (put_bool(t25, "optional", true)) goto fail;
    ec_value *t26 = ec_map(); if (!t26) goto fail;
    if (put_t(t26, "type_ref", "primitive/string")) goto fail;
    if (put_v(t25, "array_of", t26)) goto fail;
    if (put_v(t23, "hash_formats", t25)) goto fail;
    ec_value *t27 = ec_map(); if (!t27) goto fail;
    if (put_t(t27, "type_ref", "primitive/string")) goto fail;
    if (put_v(t23, "key_type", t27)) goto fail;
    ec_value *t28 = ec_map(); if (!t28) goto fail;
    if (put_bool(t28, "optional", true)) goto fail;
    ec_value *t29 = ec_map(); if (!t29) goto fail;
    if (put_t(t29, "type_ref", "primitive/string")) goto fail;
    if (put_v(t28, "array_of", t29)) goto fail;
    if (put_v(t23, "key_types", t28)) goto fail;
    ec_value *t30 = ec_map(); if (!t30) goto fail;
    if (put_t(t30, "type_ref", "system/peer-id")) goto fail;
    if (put_v(t23, "peer_id", t30)) goto fail;
    ec_value *t31 = ec_map(); if (!t31) goto fail;
    ec_value *t32 = ec_map(); if (!t32) goto fail;
    if (put_t(t32, "type_ref", "primitive/string")) goto fail;
    if (put_v(t31, "array_of", t32)) goto fail;
    if (put_v(t23, "protocols", t31)) goto fail;
    ec_value *t33 = ec_map(); if (!t33) goto fail;
    if (put_t(t33, "type_ref", "primitive/bytes")) goto fail;
    if (put_v(t23, "public_key", t33)) goto fail;
    ec_value *t34 = ec_map(); if (!t34) goto fail;
    if (put_t(t34, "type_ref", "primitive/uint")) goto fail;
    if (put_v(t23, "timestamp", t34)) goto fail;
    if (put_v(m, "fields", t23)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_protocol_connect_hello(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/protocol/connect/hello")) goto fail;
    ec_value *t35 = ec_map(); if (!t35) goto fail;
    ec_value *t36 = ec_map(); if (!t36) goto fail;
    if (put_bool(t36, "optional", true)) goto fail;
    ec_value *t37 = ec_map(); if (!t37) goto fail;
    if (put_t(t37, "type_ref", "primitive/string")) goto fail;
    if (put_v(t36, "array_of", t37)) goto fail;
    if (put_v(t35, "hash_formats", t36)) goto fail;
    ec_value *t38 = ec_map(); if (!t38) goto fail;
    if (put_bool(t38, "optional", true)) goto fail;
    ec_value *t39 = ec_map(); if (!t39) goto fail;
    if (put_t(t39, "type_ref", "primitive/string")) goto fail;
    if (put_v(t38, "array_of", t39)) goto fail;
    if (put_v(t35, "key_types", t38)) goto fail;
    ec_value *t40 = ec_map(); if (!t40) goto fail;
    if (put_t(t40, "type_ref", "system/peer-id")) goto fail;
    if (put_v(t35, "peer_id", t40)) goto fail;
    ec_value *t41 = ec_map(); if (!t41) goto fail;
    ec_value *t42 = ec_map(); if (!t42) goto fail;
    if (put_t(t42, "type_ref", "primitive/string")) goto fail;
    if (put_v(t41, "array_of", t42)) goto fail;
    if (put_v(t35, "protocols", t41)) goto fail;
    ec_value *t43 = ec_map(); if (!t43) goto fail;
    if (put_t(t43, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t43, "optional", true)) goto fail;
    if (put_v(t35, "skew_ms", t43)) goto fail;
    ec_value *t44 = ec_map(); if (!t44) goto fail;
    if (put_t(t44, "type_ref", "primitive/uint")) goto fail;
    if (put_v(t35, "timestamp", t44)) goto fail;
    if (put_v(m, "fields", t35)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_protocol_connect_session_proof(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/protocol/connect/session-proof")) goto fail;
    ec_value *t45 = ec_map(); if (!t45) goto fail;
    ec_value *t46 = ec_map(); if (!t46) goto fail;
    if (put_t(t46, "type_ref", "primitive/bytes")) goto fail;
    if (put_v(t45, "binding", t46)) goto fail;
    ec_value *t47 = ec_map(); if (!t47) goto fail;
    if (put_t(t47, "type_ref", "primitive/string")) goto fail;
    if (put_v(t45, "channel", t47)) goto fail;
    ec_value *t48 = ec_map(); if (!t48) goto fail;
    if (put_t(t48, "type_ref", "system/hash")) goto fail;
    if (put_v(t45, "declarations", t48)) goto fail;
    ec_value *t49 = ec_map(); if (!t49) goto fail;
    if (put_t(t49, "type_ref", "system/peer-id")) goto fail;
    if (put_v(t45, "peer_id", t49)) goto fail;
    ec_value *t50 = ec_map(); if (!t50) goto fail;
    if (put_t(t50, "type_ref", "primitive/string")) goto fail;
    if (put_v(t45, "role", t50)) goto fail;
    if (put_v(m, "fields", t45)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_protocol_error(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/protocol/error")) goto fail;
    ec_value *t51 = ec_map(); if (!t51) goto fail;
    ec_value *t52 = ec_map(); if (!t52) goto fail;
    if (put_t(t52, "type_ref", "primitive/string")) goto fail;
    if (put_v(t51, "code", t52)) goto fail;
    ec_value *t53 = ec_map(); if (!t53) goto fail;
    if (put_t(t53, "type_ref", "primitive/string")) goto fail;
    if (put_bool(t53, "optional", true)) goto fail;
    if (put_v(t51, "message", t53)) goto fail;
    if (put_v(m, "fields", t51)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_protocol_execute(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/protocol/execute")) goto fail;
    ec_value *t54 = ec_map(); if (!t54) goto fail;
    ec_value *t55 = ec_map(); if (!t55) goto fail;
    if (put_t(t55, "type_ref", "system/peer-id")) goto fail;
    if (put_bool(t55, "optional", true)) goto fail;
    if (put_v(t54, "audience", t55)) goto fail;
    ec_value *t56 = ec_map(); if (!t56) goto fail;
    if (put_t(t56, "type_ref", "system/hash")) goto fail;
    if (put_bool(t56, "optional", true)) goto fail;
    if (put_v(t54, "author", t56)) goto fail;
    ec_value *t57 = ec_map(); if (!t57) goto fail;
    if (put_t(t57, "type_ref", "system/bounds")) goto fail;
    if (put_bool(t57, "optional", true)) goto fail;
    if (put_v(t54, "bounds", t57)) goto fail;
    ec_value *t58 = ec_map(); if (!t58) goto fail;
    if (put_t(t58, "type_ref", "system/hash")) goto fail;
    if (put_bool(t58, "optional", true)) goto fail;
    if (put_v(t54, "capability", t58)) goto fail;
    ec_value *t59 = ec_map(); if (!t59) goto fail;
    if (put_t(t59, "type_ref", "system/delivery-spec")) goto fail;
    if (put_bool(t59, "optional", true)) goto fail;
    if (put_v(t54, "deliver_to", t59)) goto fail;
    ec_value *t60 = ec_map(); if (!t60) goto fail;
    if (put_t(t60, "type_ref", "system/hash")) goto fail;
    if (put_bool(t60, "optional", true)) goto fail;
    if (put_v(t54, "deliver_token", t60)) goto fail;
    ec_value *t61 = ec_map(); if (!t61) goto fail;
    if (put_t(t61, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t61, "optional", true)) goto fail;
    if (put_v(t54, "expires_at", t61)) goto fail;
    ec_value *t62 = ec_map(); if (!t62) goto fail;
    if (put_t(t62, "type_ref", "primitive/string")) goto fail;
    if (put_v(t54, "operation", t62)) goto fail;
    ec_value *t63 = ec_map(); if (!t63) goto fail;
    if (put_t(t63, "type_ref", "core/entity")) goto fail;
    if (put_v(t54, "params", t63)) goto fail;
    ec_value *t64 = ec_map(); if (!t64) goto fail;
    if (put_t(t64, "type_ref", "primitive/string")) goto fail;
    if (put_v(t54, "request_id", t64)) goto fail;
    ec_value *t65 = ec_map(); if (!t65) goto fail;
    if (put_t(t65, "type_ref", "system/protocol/resource-target")) goto fail;
    if (put_bool(t65, "optional", true)) goto fail;
    if (put_v(t54, "resource", t65)) goto fail;
    ec_value *t66 = ec_map(); if (!t66) goto fail;
    if (put_t(t66, "type_ref", "system/tree/path")) goto fail;
    if (put_v(t54, "uri", t66)) goto fail;
    if (put_v(m, "fields", t54)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_protocol_execute_response(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/protocol/execute/response")) goto fail;
    ec_value *t67 = ec_map(); if (!t67) goto fail;
    ec_value *t68 = ec_map(); if (!t68) goto fail;
    if (put_t(t68, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t68, "optional", true)) goto fail;
    if (put_v(t67, "budget_consumed", t68)) goto fail;
    ec_value *t69 = ec_map(); if (!t69) goto fail;
    if (put_t(t69, "type_ref", "system/hash")) goto fail;
    if (put_bool(t69, "optional", true)) goto fail;
    if (put_v(t67, "request", t69)) goto fail;
    ec_value *t70 = ec_map(); if (!t70) goto fail;
    if (put_t(t70, "type_ref", "primitive/string")) goto fail;
    if (put_v(t67, "request_id", t70)) goto fail;
    ec_value *t71 = ec_map(); if (!t71) goto fail;
    if (put_t(t71, "type_ref", "core/entity")) goto fail;
    if (put_v(t67, "result", t71)) goto fail;
    ec_value *t72 = ec_map(); if (!t72) goto fail;
    if (put_t(t72, "type_ref", "primitive/uint")) goto fail;
    if (put_v(t67, "status", t72)) goto fail;
    if (put_v(m, "fields", t67)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_protocol_resource_target(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/protocol/resource-target")) goto fail;
    ec_value *t73 = ec_map(); if (!t73) goto fail;
    ec_value *t74 = ec_map(); if (!t74) goto fail;
    if (put_bool(t74, "optional", true)) goto fail;
    ec_value *t75 = ec_map(); if (!t75) goto fail;
    if (put_t(t75, "type_ref", "system/tree/path")) goto fail;
    if (put_v(t74, "array_of", t75)) goto fail;
    if (put_v(t73, "exclude", t74)) goto fail;
    ec_value *t76 = ec_map(); if (!t76) goto fail;
    ec_value *t77 = ec_map(); if (!t77) goto fail;
    if (put_t(t77, "type_ref", "system/tree/path")) goto fail;
    if (put_v(t76, "array_of", t77)) goto fail;
    if (put_v(t73, "targets", t76)) goto fail;
    if (put_v(m, "fields", t73)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_capability_grant(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/capability/grant")) goto fail;
    ec_value *t78 = ec_map(); if (!t78) goto fail;
    ec_value *t79 = ec_map(); if (!t79) goto fail;
    if (put_t(t79, "type_ref", "system/hash")) goto fail;
    if (put_v(t78, "token", t79)) goto fail;
    if (put_v(m, "fields", t78)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_capability_grant_entry(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/capability/grant-entry")) goto fail;
    ec_value *t80 = ec_map(); if (!t80) goto fail;
    ec_value *t81 = ec_map(); if (!t81) goto fail;
    if (put_bool(t81, "optional", true)) goto fail;
    ec_value *t82 = ec_map(); if (!t82) goto fail;
    if (put_t(t82, "type_ref", "primitive/any")) goto fail;
    if (put_v(t81, "map_of", t82)) goto fail;
    if (put_v(t80, "allowances", t81)) goto fail;
    ec_value *t83 = ec_map(); if (!t83) goto fail;
    if (put_bool(t83, "optional", true)) goto fail;
    ec_value *t84 = ec_map(); if (!t84) goto fail;
    if (put_t(t84, "type_ref", "primitive/any")) goto fail;
    if (put_v(t83, "map_of", t84)) goto fail;
    if (put_v(t80, "constraints", t83)) goto fail;
    ec_value *t85 = ec_map(); if (!t85) goto fail;
    if (put_t(t85, "type_ref", "system/capability/path-scope")) goto fail;
    if (put_v(t80, "handlers", t85)) goto fail;
    ec_value *t86 = ec_map(); if (!t86) goto fail;
    if (put_t(t86, "type_ref", "system/capability/id-scope")) goto fail;
    if (put_v(t80, "operations", t86)) goto fail;
    ec_value *t87 = ec_map(); if (!t87) goto fail;
    if (put_t(t87, "type_ref", "system/capability/id-scope")) goto fail;
    if (put_bool(t87, "optional", true)) goto fail;
    if (put_v(t80, "peers", t87)) goto fail;
    ec_value *t88 = ec_map(); if (!t88) goto fail;
    if (put_t(t88, "type_ref", "system/capability/path-scope")) goto fail;
    if (put_v(t80, "resources", t88)) goto fail;
    if (put_v(m, "fields", t80)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_capability_id_scope(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/capability/id-scope")) goto fail;
    ec_value *t89 = ec_map(); if (!t89) goto fail;
    ec_value *t90 = ec_map(); if (!t90) goto fail;
    if (put_bool(t90, "optional", true)) goto fail;
    ec_value *t91 = ec_map(); if (!t91) goto fail;
    if (put_t(t91, "type_ref", "primitive/string")) goto fail;
    if (put_v(t90, "array_of", t91)) goto fail;
    if (put_v(t89, "exclude", t90)) goto fail;
    ec_value *t92 = ec_map(); if (!t92) goto fail;
    ec_value *t93 = ec_map(); if (!t93) goto fail;
    if (put_t(t93, "type_ref", "primitive/string")) goto fail;
    if (put_v(t92, "array_of", t93)) goto fail;
    if (put_v(t89, "include", t92)) goto fail;
    if (put_v(m, "fields", t89)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_capability_path_scope(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/capability/path-scope")) goto fail;
    ec_value *t94 = ec_map(); if (!t94) goto fail;
    ec_value *t95 = ec_map(); if (!t95) goto fail;
    if (put_bool(t95, "optional", true)) goto fail;
    ec_value *t96 = ec_map(); if (!t96) goto fail;
    if (put_t(t96, "type_ref", "system/tree/path")) goto fail;
    if (put_v(t95, "array_of", t96)) goto fail;
    if (put_v(t94, "exclude", t95)) goto fail;
    ec_value *t97 = ec_map(); if (!t97) goto fail;
    ec_value *t98 = ec_map(); if (!t98) goto fail;
    if (put_t(t98, "type_ref", "system/tree/path")) goto fail;
    if (put_v(t97, "array_of", t98)) goto fail;
    if (put_v(t94, "include", t97)) goto fail;
    if (put_v(m, "fields", t94)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_capability_request(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/capability/request")) goto fail;
    ec_value *t99 = ec_map(); if (!t99) goto fail;
    ec_value *t100 = ec_map(); if (!t100) goto fail;
    ec_value *t101 = ec_map(); if (!t101) goto fail;
    if (put_t(t101, "type_ref", "system/capability/grant-entry")) goto fail;
    if (put_v(t100, "array_of", t101)) goto fail;
    if (put_v(t99, "grants", t100)) goto fail;
    ec_value *t102 = ec_map(); if (!t102) goto fail;
    if (put_t(t102, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t102, "optional", true)) goto fail;
    if (put_v(t99, "ttl_ms", t102)) goto fail;
    if (put_v(m, "fields", t99)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_capability_revocation(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/capability/revocation")) goto fail;
    ec_value *t103 = ec_map(); if (!t103) goto fail;
    ec_value *t104 = ec_map(); if (!t104) goto fail;
    if (put_t(t104, "type_ref", "primitive/string")) goto fail;
    if (put_bool(t104, "optional", true)) goto fail;
    if (put_v(t103, "reason", t104)) goto fail;
    ec_value *t105 = ec_map(); if (!t105) goto fail;
    if (put_t(t105, "type_ref", "primitive/uint")) goto fail;
    if (put_v(t103, "revoked_at", t105)) goto fail;
    ec_value *t106 = ec_map(); if (!t106) goto fail;
    if (put_t(t106, "type_ref", "system/hash")) goto fail;
    if (put_v(t103, "token", t106)) goto fail;
    if (put_v(m, "fields", t103)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_capability_revoke_request(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/capability/revoke-request")) goto fail;
    ec_value *t107 = ec_map(); if (!t107) goto fail;
    ec_value *t108 = ec_map(); if (!t108) goto fail;
    if (put_t(t108, "type_ref", "primitive/string")) goto fail;
    if (put_bool(t108, "optional", true)) goto fail;
    if (put_v(t107, "reason", t108)) goto fail;
    ec_value *t109 = ec_map(); if (!t109) goto fail;
    if (put_t(t109, "type_ref", "system/hash")) goto fail;
    if (put_v(t107, "token", t109)) goto fail;
    if (put_v(m, "fields", t107)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_capability_delegate_request(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/capability/delegate-request")) goto fail;
    ec_value *t110 = ec_map(); if (!t110) goto fail;
    ec_value *t111 = ec_map(); if (!t111) goto fail;
    ec_value *t112 = ec_map(); if (!t112) goto fail;
    if (put_t(t112, "type_ref", "system/capability/grant-entry")) goto fail;
    if (put_v(t111, "array_of", t112)) goto fail;
    if (put_v(t110, "grants", t111)) goto fail;
    ec_value *t113 = ec_map(); if (!t113) goto fail;
    if (put_t(t113, "type_ref", "system/hash")) goto fail;
    if (put_v(t110, "parent", t113)) goto fail;
    ec_value *t114 = ec_map(); if (!t114) goto fail;
    if (put_t(t114, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t114, "optional", true)) goto fail;
    if (put_v(t110, "ttl_ms", t114)) goto fail;
    if (put_v(m, "fields", t110)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_capability_delegation_caveats(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/capability/delegation-caveats")) goto fail;
    ec_value *t115 = ec_map(); if (!t115) goto fail;
    ec_value *t116 = ec_map(); if (!t116) goto fail;
    if (put_t(t116, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t116, "optional", true)) goto fail;
    if (put_v(t115, "max_delegation_depth", t116)) goto fail;
    ec_value *t117 = ec_map(); if (!t117) goto fail;
    if (put_t(t117, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t117, "optional", true)) goto fail;
    if (put_v(t115, "max_delegation_ttl", t117)) goto fail;
    ec_value *t118 = ec_map(); if (!t118) goto fail;
    if (put_t(t118, "type_ref", "primitive/bool")) goto fail;
    if (put_bool(t118, "optional", true)) goto fail;
    if (put_v(t115, "no_delegation", t118)) goto fail;
    if (put_v(m, "fields", t115)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_capability_policy_entry(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/capability/policy-entry")) goto fail;
    ec_value *t119 = ec_map(); if (!t119) goto fail;
    ec_value *t120 = ec_map(); if (!t120) goto fail;
    if (put_t(t120, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t120, "optional", true)) goto fail;
    if (put_v(t119, "expires_at", t120)) goto fail;
    ec_value *t121 = ec_map(); if (!t121) goto fail;
    ec_value *t122 = ec_map(); if (!t122) goto fail;
    if (put_t(t122, "type_ref", "system/capability/grant-entry")) goto fail;
    if (put_v(t121, "array_of", t122)) goto fail;
    if (put_v(t119, "grants", t121)) goto fail;
    ec_value *t123 = ec_map(); if (!t123) goto fail;
    if (put_t(t123, "type_ref", "system/hash")) goto fail;
    if (put_bool(t123, "optional", true)) goto fail;
    if (put_v(t119, "minted_under", t123)) goto fail;
    ec_value *t124 = ec_map(); if (!t124) goto fail;
    if (put_t(t124, "type_ref", "primitive/string")) goto fail;
    if (put_bool(t124, "optional", true)) goto fail;
    if (put_v(t119, "notes", t124)) goto fail;
    ec_value *t125 = ec_map(); if (!t125) goto fail;
    if (put_t(t125, "type_ref", "primitive/string")) goto fail;
    if (put_v(t119, "peer_pattern", t125)) goto fail;
    ec_value *t126 = ec_map(); if (!t126) goto fail;
    if (put_t(t126, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t126, "optional", true)) goto fail;
    if (put_v(t119, "ttl_ms", t126)) goto fail;
    if (put_v(m, "fields", t119)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_capability_token(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/capability/token")) goto fail;
    ec_value *t127 = ec_map(); if (!t127) goto fail;
    ec_value *t128 = ec_map(); if (!t128) goto fail;
    if (put_t(t128, "type_ref", "primitive/uint")) goto fail;
    if (put_v(t127, "created_at", t128)) goto fail;
    ec_value *t129 = ec_map(); if (!t129) goto fail;
    if (put_t(t129, "type_ref", "system/capability/delegation-caveats")) goto fail;
    if (put_bool(t129, "optional", true)) goto fail;
    if (put_v(t127, "delegation_caveats", t129)) goto fail;
    ec_value *t130 = ec_map(); if (!t130) goto fail;
    if (put_t(t130, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t130, "optional", true)) goto fail;
    if (put_v(t127, "expires_at", t130)) goto fail;
    ec_value *t131 = ec_map(); if (!t131) goto fail;
    if (put_t(t131, "type_ref", "system/hash")) goto fail;
    if (put_v(t127, "grantee", t131)) goto fail;
    ec_value *t132 = ec_map(); if (!t132) goto fail;
    ec_value *t133 = ec_array(); if (!t133) goto fail;
    ec_value *t134 = ec_map(); if (!t134) goto fail;
    if (put_t(t134, "type_ref", "system/hash")) goto fail;
    if (ec_array_push(t133, t134) != EC_OK) goto fail;
    ec_value *t135 = ec_map(); if (!t135) goto fail;
    if (put_t(t135, "type_ref", "system/capability/multi-granter")) goto fail;
    if (ec_array_push(t133, t135) != EC_OK) goto fail;
    if (put_v(t132, "union_of", t133)) goto fail;
    if (put_v(t127, "granter", t132)) goto fail;
    ec_value *t136 = ec_map(); if (!t136) goto fail;
    ec_value *t137 = ec_map(); if (!t137) goto fail;
    if (put_t(t137, "type_ref", "system/capability/grant-entry")) goto fail;
    if (put_v(t136, "array_of", t137)) goto fail;
    if (put_v(t127, "grants", t136)) goto fail;
    ec_value *t138 = ec_map(); if (!t138) goto fail;
    if (put_t(t138, "type_ref", "system/hash")) goto fail;
    if (put_bool(t138, "optional", true)) goto fail;
    if (put_v(t127, "minted_under", t138)) goto fail;
    ec_value *t139 = ec_map(); if (!t139) goto fail;
    if (put_t(t139, "type_ref", "primitive/bytes")) goto fail;
    if (put_bool(t139, "optional", true)) goto fail;
    if (put_v(t127, "nonce", t139)) goto fail;
    ec_value *t140 = ec_map(); if (!t140) goto fail;
    if (put_t(t140, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t140, "optional", true)) goto fail;
    if (put_v(t127, "not_before", t140)) goto fail;
    ec_value *t141 = ec_map(); if (!t141) goto fail;
    if (put_t(t141, "type_ref", "system/hash")) goto fail;
    if (put_bool(t141, "optional", true)) goto fail;
    if (put_v(t127, "parent", t141)) goto fail;
    ec_value *t142 = ec_map(); if (!t142) goto fail;
    if (put_t(t142, "type_ref", "system/resource-limits")) goto fail;
    if (put_bool(t142, "optional", true)) goto fail;
    if (put_v(t127, "resource_limits", t142)) goto fail;
    if (put_v(m, "fields", t127)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_capability_multi_granter(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/capability/multi-granter")) goto fail;
    ec_value *t143 = ec_map(); if (!t143) goto fail;
    ec_value *t144 = ec_map(); if (!t144) goto fail;
    ec_value *t145 = ec_map(); if (!t145) goto fail;
    if (put_t(t145, "type_ref", "system/hash")) goto fail;
    if (put_v(t144, "array_of", t145)) goto fail;
    if (put_v(t143, "signers", t144)) goto fail;
    ec_value *t146 = ec_map(); if (!t146) goto fail;
    if (put_t(t146, "type_ref", "primitive/uint")) goto fail;
    if (put_v(t143, "threshold", t146)) goto fail;
    if (put_v(m, "fields", t143)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_handler(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/handler")) goto fail;
    ec_value *t147 = ec_map(); if (!t147) goto fail;
    ec_value *t148 = ec_map(); if (!t148) goto fail;
    if (put_bool(t148, "optional", true)) goto fail;
    ec_value *t149 = ec_map(); if (!t149) goto fail;
    if (put_t(t149, "type_ref", "primitive/string")) goto fail;
    if (put_v(t148, "array_of", t149)) goto fail;
    if (put_v(t147, "constraint_keys", t148)) goto fail;
    ec_value *t150 = ec_map(); if (!t150) goto fail;
    if (put_t(t150, "type_ref", "system/hash")) goto fail;
    if (put_bool(t150, "optional", true)) goto fail;
    if (put_v(t147, "expression", t150)) goto fail;
    ec_value *t151 = ec_map(); if (!t151) goto fail;
    if (put_t(t151, "type_ref", "system/tree/path")) goto fail;
    if (put_bool(t151, "optional", true)) goto fail;
    if (put_v(t147, "expression_path", t151)) goto fail;
    ec_value *t152 = ec_map(); if (!t152) goto fail;
    if (put_t(t152, "type_ref", "system/tree/path")) goto fail;
    if (put_v(t147, "interface", t152)) goto fail;
    ec_value *t153 = ec_map(); if (!t153) goto fail;
    if (put_bool(t153, "optional", true)) goto fail;
    ec_value *t154 = ec_map(); if (!t154) goto fail;
    if (put_t(t154, "type_ref", "system/capability/grant-entry")) goto fail;
    if (put_v(t153, "array_of", t154)) goto fail;
    if (put_v(t147, "internal_scope", t153)) goto fail;
    ec_value *t155 = ec_map(); if (!t155) goto fail;
    if (put_bool(t155, "optional", true)) goto fail;
    ec_value *t156 = ec_map(); if (!t156) goto fail;
    if (put_t(t156, "type_ref", "system/capability/grant-entry")) goto fail;
    if (put_v(t155, "array_of", t156)) goto fail;
    if (put_v(t147, "max_scope", t155)) goto fail;
    if (put_v(m, "fields", t147)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_handler_interface(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/handler/interface")) goto fail;
    ec_value *t157 = ec_map(); if (!t157) goto fail;
    ec_value *t158 = ec_map(); if (!t158) goto fail;
    if (put_t(t158, "type_ref", "primitive/string")) goto fail;
    if (put_v(t157, "name", t158)) goto fail;
    ec_value *t159 = ec_map(); if (!t159) goto fail;
    ec_value *t160 = ec_map(); if (!t160) goto fail;
    if (put_t(t160, "type_ref", "system/handler/operation-spec")) goto fail;
    if (put_v(t159, "map_of", t160)) goto fail;
    if (put_v(t157, "operations", t159)) goto fail;
    ec_value *t161 = ec_map(); if (!t161) goto fail;
    if (put_t(t161, "type_ref", "system/tree/path")) goto fail;
    if (put_v(t157, "pattern", t161)) goto fail;
    if (put_v(m, "fields", t157)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_handler_manifest(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/handler/manifest")) goto fail;
    ec_value *t162 = ec_map(); if (!t162) goto fail;
    ec_value *t163 = ec_map(); if (!t163) goto fail;
    if (put_bool(t163, "optional", true)) goto fail;
    ec_value *t164 = ec_map(); if (!t164) goto fail;
    if (put_t(t164, "type_ref", "primitive/string")) goto fail;
    if (put_v(t163, "array_of", t164)) goto fail;
    if (put_v(t162, "constraint_keys", t163)) goto fail;
    ec_value *t165 = ec_map(); if (!t165) goto fail;
    if (put_t(t165, "type_ref", "system/tree/path")) goto fail;
    if (put_bool(t165, "optional", true)) goto fail;
    if (put_v(t162, "expression_path", t165)) goto fail;
    ec_value *t166 = ec_map(); if (!t166) goto fail;
    if (put_bool(t166, "optional", true)) goto fail;
    ec_value *t167 = ec_map(); if (!t167) goto fail;
    if (put_t(t167, "type_ref", "system/capability/grant-entry")) goto fail;
    if (put_v(t166, "array_of", t167)) goto fail;
    if (put_v(t162, "internal_scope", t166)) goto fail;
    ec_value *t168 = ec_map(); if (!t168) goto fail;
    if (put_bool(t168, "optional", true)) goto fail;
    ec_value *t169 = ec_map(); if (!t169) goto fail;
    if (put_t(t169, "type_ref", "system/capability/grant-entry")) goto fail;
    if (put_v(t168, "array_of", t169)) goto fail;
    if (put_v(t162, "max_scope", t168)) goto fail;
    ec_value *t170 = ec_map(); if (!t170) goto fail;
    if (put_t(t170, "type_ref", "primitive/string")) goto fail;
    if (put_v(t162, "name", t170)) goto fail;
    ec_value *t171 = ec_map(); if (!t171) goto fail;
    ec_value *t172 = ec_map(); if (!t172) goto fail;
    if (put_t(t172, "type_ref", "system/handler/operation-spec")) goto fail;
    if (put_v(t171, "map_of", t172)) goto fail;
    if (put_v(t162, "operations", t171)) goto fail;
    ec_value *t173 = ec_map(); if (!t173) goto fail;
    if (put_t(t173, "type_ref", "system/tree/path")) goto fail;
    if (put_bool(t173, "optional", true)) goto fail;
    if (put_v(t162, "pattern", t173)) goto fail;
    if (put_v(m, "fields", t162)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_handler_operation_spec(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/handler/operation-spec")) goto fail;
    ec_value *t174 = ec_map(); if (!t174) goto fail;
    ec_value *t175 = ec_map(); if (!t175) goto fail;
    if (put_t(t175, "type_ref", "system/type/name")) goto fail;
    if (put_bool(t175, "optional", true)) goto fail;
    if (put_v(t174, "input_type", t175)) goto fail;
    ec_value *t176 = ec_map(); if (!t176) goto fail;
    if (put_t(t176, "type_ref", "system/type/name")) goto fail;
    if (put_bool(t176, "optional", true)) goto fail;
    if (put_v(t174, "output_type", t176)) goto fail;
    if (put_v(m, "fields", t174)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_handler_register_request(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/handler/register-request")) goto fail;
    ec_value *t177 = ec_map(); if (!t177) goto fail;
    ec_value *t178 = ec_map(); if (!t178) goto fail;
    if (put_t(t178, "type_ref", "system/handler/manifest")) goto fail;
    if (put_v(t177, "manifest", t178)) goto fail;
    ec_value *t179 = ec_map(); if (!t179) goto fail;
    if (put_bool(t179, "optional", true)) goto fail;
    ec_value *t180 = ec_map(); if (!t180) goto fail;
    if (put_t(t180, "type_ref", "system/capability/grant-entry")) goto fail;
    if (put_v(t179, "array_of", t180)) goto fail;
    if (put_v(t177, "requested_scope", t179)) goto fail;
    ec_value *t181 = ec_map(); if (!t181) goto fail;
    if (put_bool(t181, "optional", true)) goto fail;
    ec_value *t182 = ec_map(); if (!t182) goto fail;
    if (put_t(t182, "type_ref", "system/type")) goto fail;
    if (put_v(t181, "map_of", t182)) goto fail;
    if (put_v(t177, "types", t181)) goto fail;
    if (put_v(m, "fields", t177)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_handler_register_result(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/handler/register-result")) goto fail;
    ec_value *t183 = ec_map(); if (!t183) goto fail;
    ec_value *t184 = ec_map(); if (!t184) goto fail;
    if (put_t(t184, "type_ref", "system/capability/token")) goto fail;
    if (put_v(t183, "grant", t184)) goto fail;
    ec_value *t185 = ec_map(); if (!t185) goto fail;
    if (put_t(t185, "type_ref", "system/tree/path")) goto fail;
    if (put_v(t183, "pattern", t185)) goto fail;
    if (put_v(m, "fields", t183)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_tree_get_request(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/tree/get-request")) goto fail;
    ec_value *t186 = ec_map(); if (!t186) goto fail;
    ec_value *t187 = ec_map(); if (!t187) goto fail;
    if (put_t(t187, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t187, "optional", true)) goto fail;
    if (put_v(t186, "limit", t187)) goto fail;
    ec_value *t188 = ec_map(); if (!t188) goto fail;
    if (put_t(t188, "type_ref", "primitive/string")) goto fail;
    if (put_bool(t188, "optional", true)) goto fail;
    if (put_v(t186, "mode", t188)) goto fail;
    ec_value *t189 = ec_map(); if (!t189) goto fail;
    if (put_t(t189, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t189, "optional", true)) goto fail;
    if (put_v(t186, "offset", t189)) goto fail;
    ec_value *t190 = ec_map(); if (!t190) goto fail;
    if (put_t(t190, "type_ref", "primitive/string")) goto fail;
    if (put_bool(t190, "optional", true)) goto fail;
    if (put_v(t186, "tree_id", t190)) goto fail;
    if (put_v(m, "fields", t186)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_tree_put_request(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/tree/put-request")) goto fail;
    ec_value *t191 = ec_map(); if (!t191) goto fail;
    ec_value *t192 = ec_map(); if (!t192) goto fail;
    if (put_t(t192, "type_ref", "core/entity")) goto fail;
    if (put_bool(t192, "optional", true)) goto fail;
    if (put_v(t191, "entity", t192)) goto fail;
    ec_value *t193 = ec_map(); if (!t193) goto fail;
    if (put_t(t193, "type_ref", "system/hash")) goto fail;
    if (put_bool(t193, "optional", true)) goto fail;
    if (put_v(t191, "expected_hash", t193)) goto fail;
    ec_value *t194 = ec_map(); if (!t194) goto fail;
    if (put_t(t194, "type_ref", "primitive/string")) goto fail;
    if (put_bool(t194, "optional", true)) goto fail;
    if (put_v(t191, "tree_id", t194)) goto fail;
    if (put_v(m, "fields", t191)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_tree_listing(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/tree/listing")) goto fail;
    ec_value *t195 = ec_map(); if (!t195) goto fail;
    ec_value *t196 = ec_map(); if (!t196) goto fail;
    if (put_t(t196, "type_ref", "primitive/uint")) goto fail;
    if (put_v(t195, "count", t196)) goto fail;
    ec_value *t197 = ec_map(); if (!t197) goto fail;
    ec_value *t198 = ec_map(); if (!t198) goto fail;
    if (put_t(t198, "type_ref", "system/tree/listing-entry")) goto fail;
    if (put_v(t197, "map_of", t198)) goto fail;
    if (put_v(t195, "entries", t197)) goto fail;
    ec_value *t199 = ec_map(); if (!t199) goto fail;
    if (put_t(t199, "type_ref", "system/hash")) goto fail;
    if (put_bool(t199, "optional", true)) goto fail;
    if (put_v(t195, "next_page", t199)) goto fail;
    ec_value *t200 = ec_map(); if (!t200) goto fail;
    if (put_t(t200, "type_ref", "primitive/uint")) goto fail;
    if (put_v(t195, "offset", t200)) goto fail;
    ec_value *t201 = ec_map(); if (!t201) goto fail;
    if (put_t(t201, "type_ref", "system/tree/path")) goto fail;
    if (put_v(t195, "path", t201)) goto fail;
    if (put_v(m, "fields", t195)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_tree_listing_entry(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/tree/listing-entry")) goto fail;
    ec_value *t202 = ec_map(); if (!t202) goto fail;
    ec_value *t203 = ec_map(); if (!t203) goto fail;
    if (put_t(t203, "type_ref", "primitive/bool")) goto fail;
    if (put_v(t202, "has_children", t203)) goto fail;
    ec_value *t204 = ec_map(); if (!t204) goto fail;
    if (put_t(t204, "type_ref", "system/hash")) goto fail;
    if (put_bool(t204, "optional", true)) goto fail;
    if (put_v(t202, "hash", t204)) goto fail;
    if (put_v(m, "fields", t202)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_tree_path(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/tree/path")) goto fail;
    if (put_t(m, "extends", "primitive/string")) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_type(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/type")) goto fail;
    ec_value *t205 = ec_map(); if (!t205) goto fail;
    ec_value *t206 = ec_map(); if (!t206) goto fail;
    if (put_t(t206, "type_ref", "system/type/name")) goto fail;
    if (put_bool(t206, "optional", true)) goto fail;
    if (put_v(t205, "extends", t206)) goto fail;
    ec_value *t207 = ec_map(); if (!t207) goto fail;
    if (put_bool(t207, "optional", true)) goto fail;
    ec_value *t208 = ec_map(); if (!t208) goto fail;
    if (put_t(t208, "type_ref", "system/type/field-spec")) goto fail;
    if (put_v(t207, "map_of", t208)) goto fail;
    if (put_v(t205, "fields", t207)) goto fail;
    ec_value *t209 = ec_map(); if (!t209) goto fail;
    if (put_bool(t209, "optional", true)) goto fail;
    ec_value *t210 = ec_map(); if (!t210) goto fail;
    if (put_t(t210, "type_ref", "primitive/string")) goto fail;
    if (put_v(t209, "array_of", t210)) goto fail;
    if (put_v(t205, "layout", t209)) goto fail;
    ec_value *t211 = ec_map(); if (!t211) goto fail;
    if (put_t(t211, "type_ref", "system/type/name")) goto fail;
    if (put_v(t205, "name", t211)) goto fail;
    ec_value *t212 = ec_map(); if (!t212) goto fail;
    if (put_bool(t212, "optional", true)) goto fail;
    ec_value *t213 = ec_map(); if (!t213) goto fail;
    if (put_t(t213, "type_ref", "system/type/name")) goto fail;
    if (put_v(t212, "map_of", t213)) goto fail;
    if (put_v(t205, "type_args", t212)) goto fail;
    ec_value *t214 = ec_map(); if (!t214) goto fail;
    if (put_bool(t214, "optional", true)) goto fail;
    ec_value *t215 = ec_map(); if (!t215) goto fail;
    if (put_t(t215, "type_ref", "primitive/string")) goto fail;
    if (put_v(t214, "array_of", t215)) goto fail;
    if (put_v(t205, "type_params", t214)) goto fail;
    if (put_v(m, "fields", t205)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_type_field_spec(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/type/field-spec")) goto fail;
    ec_value *t216 = ec_map(); if (!t216) goto fail;
    ec_value *t217 = ec_map(); if (!t217) goto fail;
    if (put_t(t217, "type_ref", "system/type/field-spec")) goto fail;
    if (put_bool(t217, "optional", true)) goto fail;
    if (put_v(t216, "array_of", t217)) goto fail;
    ec_value *t218 = ec_map(); if (!t218) goto fail;
    if (put_t(t218, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t218, "optional", true)) goto fail;
    if (put_v(t216, "byte_size", t218)) goto fail;
    ec_value *t219 = ec_map(); if (!t219) goto fail;
    if (put_bool(t219, "optional", true)) goto fail;
    ec_value *t220 = ec_map(); if (!t220) goto fail;
    if (put_t(t220, "type_ref", "core/entity")) goto fail;
    if (put_v(t219, "array_of", t220)) goto fail;
    if (put_v(t216, "constraints", t219)) goto fail;
    ec_value *t221 = ec_map(); if (!t221) goto fail;
    if (put_t(t221, "type_ref", "primitive/any")) goto fail;
    if (put_bool(t221, "optional", true)) goto fail;
    if (put_v(t216, "default", t221)) goto fail;
    ec_value *t222 = ec_map(); if (!t222) goto fail;
    if (put_t(t222, "type_ref", "system/type/name")) goto fail;
    if (put_bool(t222, "optional", true)) goto fail;
    if (put_v(t216, "key_type", t222)) goto fail;
    ec_value *t223 = ec_map(); if (!t223) goto fail;
    if (put_t(t223, "type_ref", "system/type/field-spec")) goto fail;
    if (put_bool(t223, "optional", true)) goto fail;
    if (put_v(t216, "map_of", t223)) goto fail;
    ec_value *t224 = ec_map(); if (!t224) goto fail;
    if (put_t(t224, "type_ref", "primitive/bool")) goto fail;
    if (put_bool(t224, "optional", true)) goto fail;
    if (put_v(t216, "optional", t224)) goto fail;
    ec_value *t225 = ec_map(); if (!t225) goto fail;
    if (put_bool(t225, "optional", true)) goto fail;
    ec_value *t226 = ec_map(); if (!t226) goto fail;
    if (put_t(t226, "type_ref", "system/type/name")) goto fail;
    if (put_v(t225, "map_of", t226)) goto fail;
    if (put_v(t216, "type_args", t225)) goto fail;
    ec_value *t227 = ec_map(); if (!t227) goto fail;
    if (put_t(t227, "type_ref", "primitive/string")) goto fail;
    if (put_bool(t227, "optional", true)) goto fail;
    if (put_v(t216, "type_param", t227)) goto fail;
    ec_value *t228 = ec_map(); if (!t228) goto fail;
    if (put_t(t228, "type_ref", "system/type/name")) goto fail;
    if (put_bool(t228, "optional", true)) goto fail;
    if (put_v(t216, "type_ref", t228)) goto fail;
    ec_value *t229 = ec_map(); if (!t229) goto fail;
    if (put_bool(t229, "optional", true)) goto fail;
    ec_value *t230 = ec_map(); if (!t230) goto fail;
    if (put_t(t230, "type_ref", "system/type/field-spec")) goto fail;
    if (put_v(t229, "array_of", t230)) goto fail;
    if (put_v(t216, "union_of", t229)) goto fail;
    if (put_v(m, "fields", t216)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_type_name(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/type/name")) goto fail;
    if (put_t(m, "extends", "primitive/string")) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_bounds(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/bounds")) goto fail;
    ec_value *t231 = ec_map(); if (!t231) goto fail;
    ec_value *t232 = ec_map(); if (!t232) goto fail;
    if (put_t(t232, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t232, "optional", true)) goto fail;
    if (put_v(t231, "budget", t232)) goto fail;
    ec_value *t233 = ec_map(); if (!t233) goto fail;
    if (put_t(t233, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t233, "optional", true)) goto fail;
    if (put_v(t231, "cascade_depth", t233)) goto fail;
    ec_value *t234 = ec_map(); if (!t234) goto fail;
    if (put_t(t234, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t234, "optional", true)) goto fail;
    if (put_v(t231, "chain_depth", t234)) goto fail;
    ec_value *t235 = ec_map(); if (!t235) goto fail;
    if (put_t(t235, "type_ref", "primitive/string")) goto fail;
    if (put_bool(t235, "optional", true)) goto fail;
    if (put_v(t231, "chain_id", t235)) goto fail;
    ec_value *t236 = ec_map(); if (!t236) goto fail;
    if (put_t(t236, "type_ref", "primitive/string")) goto fail;
    if (put_bool(t236, "optional", true)) goto fail;
    if (put_v(t231, "parent_chain_id", t236)) goto fail;
    ec_value *t237 = ec_map(); if (!t237) goto fail;
    if (put_t(t237, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t237, "optional", true)) goto fail;
    if (put_v(t231, "ttl", t237)) goto fail;
    ec_value *t238 = ec_map(); if (!t238) goto fail;
    if (put_bool(t238, "optional", true)) goto fail;
    ec_value *t239 = ec_map(); if (!t239) goto fail;
    if (put_t(t239, "type_ref", "system/tree/path")) goto fail;
    if (put_v(t238, "array_of", t239)) goto fail;
    if (put_v(t231, "visited", t238)) goto fail;
    if (put_v(m, "fields", t231)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_resource_limits(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/resource-limits")) goto fail;
    ec_value *t240 = ec_map(); if (!t240) goto fail;
    ec_value *t241 = ec_map(); if (!t241) goto fail;
    if (put_t(t241, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t241, "optional", true)) goto fail;
    if (put_v(t240, "max_budget", t241)) goto fail;
    ec_value *t242 = ec_map(); if (!t242) goto fail;
    if (put_t(t242, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t242, "optional", true)) goto fail;
    if (put_v(t240, "max_ttl", t242)) goto fail;
    ec_value *t243 = ec_map(); if (!t243) goto fail;
    if (put_t(t243, "type_ref", "primitive/uint")) goto fail;
    if (put_bool(t243, "optional", true)) goto fail;
    if (put_v(t240, "max_visited_length", t243)) goto fail;
    if (put_v(m, "fields", t240)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_delivery_spec(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/delivery-spec")) goto fail;
    ec_value *t244 = ec_map(); if (!t244) goto fail;
    ec_value *t245 = ec_map(); if (!t245) goto fail;
    if (put_t(t245, "type_ref", "primitive/string")) goto fail;
    if (put_bool(t245, "optional", true)) goto fail;
    if (put_v(t244, "operation", t245)) goto fail;
    ec_value *t246 = ec_map(); if (!t246) goto fail;
    if (put_t(t246, "type_ref", "system/tree/path")) goto fail;
    if (put_v(t244, "uri", t246)) goto fail;
    if (put_v(m, "fields", t244)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_deletion_marker(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/deletion-marker")) goto fail;
    if (put_v(m, "fields", ec_map())) goto fail;   /* F354: publishes fields: {} */
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

const ec_core_typedef ec_core_typedefs[] = {
    { "primitive/any", build_primitive_any },
    { "primitive/bool", build_primitive_bool },
    { "primitive/bytes", build_primitive_bytes },
    { "primitive/float", build_primitive_float },
    { "primitive/int", build_primitive_int },
    { "primitive/null", build_primitive_null },
    { "primitive/string", build_primitive_string },
    { "primitive/uint", build_primitive_uint },
    { "entity", build_entity },
    { "core/entity", build_core_entity },
    { "core/envelope", build_core_envelope },
    { "system/envelope", build_system_envelope },
    { "system/protocol/envelope", build_system_protocol_envelope },
    { "system/hash", build_system_hash },
    { "system/peer", build_system_peer },
    { "system/peer-id", build_system_peer_id },
    { "system/signature", build_system_signature },
    { "system/protocol/connect/authenticate", build_system_protocol_connect_authenticate },
    { "system/protocol/connect/hello", build_system_protocol_connect_hello },
    { "system/protocol/connect/session-proof", build_system_protocol_connect_session_proof },
    { "system/protocol/error", build_system_protocol_error },
    { "system/protocol/execute", build_system_protocol_execute },
    { "system/protocol/execute/response", build_system_protocol_execute_response },
    { "system/protocol/resource-target", build_system_protocol_resource_target },
    { "system/capability/grant", build_system_capability_grant },
    { "system/capability/grant-entry", build_system_capability_grant_entry },
    { "system/capability/id-scope", build_system_capability_id_scope },
    { "system/capability/path-scope", build_system_capability_path_scope },
    { "system/capability/request", build_system_capability_request },
    { "system/capability/revocation", build_system_capability_revocation },
    { "system/capability/revoke-request", build_system_capability_revoke_request },
    { "system/capability/delegate-request", build_system_capability_delegate_request },
    { "system/capability/delegation-caveats", build_system_capability_delegation_caveats },
    { "system/capability/policy-entry", build_system_capability_policy_entry },
    { "system/capability/token", build_system_capability_token },
    { "system/capability/multi-granter", build_system_capability_multi_granter },
    { "system/handler", build_system_handler },
    { "system/handler/interface", build_system_handler_interface },
    { "system/handler/manifest", build_system_handler_manifest },
    { "system/handler/operation-spec", build_system_handler_operation_spec },
    { "system/handler/register-request", build_system_handler_register_request },
    { "system/handler/register-result", build_system_handler_register_result },
    { "system/tree/get-request", build_system_tree_get_request },
    { "system/tree/put-request", build_system_tree_put_request },
    { "system/tree/listing", build_system_tree_listing },
    { "system/tree/listing-entry", build_system_tree_listing_entry },
    { "system/tree/path", build_system_tree_path },
    { "system/type", build_system_type },
    { "system/type/field-spec", build_system_type_field_spec },
    { "system/type/name", build_system_type_name },
    { "system/bounds", build_system_bounds },
    { "system/resource-limits", build_system_resource_limits },
    { "system/delivery-spec", build_system_delivery_spec },
    { "system/deletion-marker", build_system_deletion_marker },
};

const size_t ec_core_typedefs_count = sizeof(ec_core_typedefs) / sizeof(ec_core_typedefs[0]);

static ec_value *build_system_type_validate_request(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/type/validate-request")) goto fail;
    ec_value *t247 = ec_map(); if (!t247) goto fail;
    ec_value *t248 = ec_map(); if (!t248) goto fail;
    if (put_t(t248, "type_ref", "core/entity")) goto fail;
    if (put_v(t247, "entity", t248)) goto fail;
    ec_value *t249 = ec_map(); if (!t249) goto fail;
    if (put_t(t249, "type_ref", "system/type/name")) goto fail;
    if (put_bool(t249, "optional", true)) goto fail;
    if (put_v(t247, "type_name", t249)) goto fail;
    if (put_v(m, "fields", t247)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_type_validate_result(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/type/validate-result")) goto fail;
    ec_value *t250 = ec_map(); if (!t250) goto fail;
    ec_value *t251 = ec_map(); if (!t251) goto fail;
    if (put_t(t251, "type_ref", "primitive/bool")) goto fail;
    if (put_v(t250, "valid", t251)) goto fail;
    ec_value *t252 = ec_map(); if (!t252) goto fail;
    if (put_bool(t252, "optional", true)) goto fail;
    ec_value *t253 = ec_map(); if (!t253) goto fail;
    if (put_t(t253, "type_ref", "system/type/violation")) goto fail;
    if (put_v(t252, "array_of", t253)) goto fail;
    if (put_v(t250, "violations", t252)) goto fail;
    ec_value *t254 = ec_map(); if (!t254) goto fail;
    if (put_bool(t254, "optional", true)) goto fail;
    ec_value *t255 = ec_map(); if (!t255) goto fail;
    if (put_t(t255, "type_ref", "primitive/string")) goto fail;
    if (put_v(t254, "array_of", t255)) goto fail;
    if (put_v(t250, "unevaluated_fields", t254)) goto fail;
    if (put_v(m, "fields", t250)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

static ec_value *build_system_type_violation(void)
{
    ec_value *m = ec_map(); if (!m) goto fail;
    if (put_t(m, "name", "system/type/violation")) goto fail;
    ec_value *t256 = ec_map(); if (!t256) goto fail;
    ec_value *t257 = ec_map(); if (!t257) goto fail;
    if (put_t(t257, "type_ref", "primitive/string")) goto fail;
    if (put_v(t256, "field", t257)) goto fail;
    ec_value *t258 = ec_map(); if (!t258) goto fail;
    if (put_t(t258, "type_ref", "primitive/string")) goto fail;
    if (put_v(t256, "kind", t258)) goto fail;
    ec_value *t259 = ec_map(); if (!t259) goto fail;
    if (put_t(t259, "type_ref", "system/type/name")) goto fail;
    if (put_bool(t259, "optional", true)) goto fail;
    if (put_v(t256, "constraint", t259)) goto fail;
    ec_value *t260 = ec_map(); if (!t260) goto fail;
    if (put_t(t260, "type_ref", "primitive/string")) goto fail;
    if (put_v(t256, "reason", t260)) goto fail;
    if (put_v(m, "fields", t256)) goto fail;
    return m;
fail:
    ec_value_free(m);
    return NULL;
}

const ec_core_typedef ec_type_handler_typedefs[] = {
    { "system/type/validate-request", build_system_type_validate_request },
    { "system/type/validate-result", build_system_type_validate_result },
    { "system/type/violation", build_system_type_violation },
};

const size_t ec_type_handler_typedefs_count =
    sizeof(ec_type_handler_typedefs) / sizeof(ec_type_handler_typedefs[0]);
