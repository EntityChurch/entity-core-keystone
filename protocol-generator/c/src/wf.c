/*
 * wf.c — §4.2's "is this frame the `authenticate`?" and §4.11's receive boundary's first
 * two causes: an RFC 8949 §3 well-formedness walk that tolerates non-canonical CBOR, with
 * §4.10(d)'s nesting bound enforced BY the walk (the outermost item is depth 1; each
 * array, map and tag head counts), so no later walk's cost is chosen by the sender.
 * Translated from the python peer's handshake.py _wf_item. Depends on the codec only.
 * SPDX-License-Identifier: Apache-2.0
 */
#include "wf.h"

#include <stdlib.h>
#include <string.h>

/* ── §4.2: a well-formedness walk that tolerates non-canonical CBOR ──────────── */

typedef struct wf_cur {
    const uint8_t *b;
    size_t len, i;
} wf_cur;

enum { WF_OK = 0, WF_MALFORMED = 1, WF_DEEP = 2 };

static bool utf8_valid(const uint8_t *s, size_t n)
{
    size_t i = 0;
    while (i < n) {
        uint8_t c = s[i];
        size_t k;
        uint32_t cp;
        if (c < 0x80) { i++; continue; }
        else if ((c & 0xE0) == 0xC0) { k = 1; cp = c & 0x1F; }
        else if ((c & 0xF0) == 0xE0) { k = 2; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { k = 3; cp = c & 0x07; }
        else { return false; }
        if (n - i <= k) { return false; }   /* the continuation bytes run past the end */
        for (size_t j = 1; j <= k; j++) {
            if ((s[i + j] & 0xC0) != 0x80) { return false; }
            cp = (cp << 6) | (s[i + j] & 0x3F);
        }
        if ((k == 1 && cp < 0x80) || (k == 2 && cp < 0x800) || (k == 3 && cp < 0x10000) ||
            cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
            return false;
        }
        i += k + 1;
    }
    return true;
}

bool ec_utf8_valid(const uint8_t *s, size_t n) { return utf8_valid(s, n); }

static int wf_arg(wf_cur *c, int info, uint64_t *out)
{
    if (info < 24) { *out = (uint64_t)info; return WF_OK; }
    size_t n = info == 24 ? 1 : info == 25 ? 2 : info == 26 ? 4 : info == 27 ? 8 : 0;
    if (!n || c->len - c->i < n) { return WF_MALFORMED; }
    uint64_t v = 0;
    for (size_t k = 0; k < n; k++) { v = (v << 8) | c->b[c->i + k]; }
    c->i += n;
    *out = v;
    return WF_OK;
}

/* One RFC 8949 §3 well-formed item at depth `depth` (outermost 1). With `out` non-NULL
 * a value is built: text that is not valid UTF-8 builds as null (not text), and a map
 * keeps only its text-keyed entries. Canonical form is not required. */
static int wf_item(wf_cur *c, int depth, ec_value **out)
{
    if (out) { *out = NULL; }
    if (c->i >= c->len) { return WF_MALFORMED; }
    uint8_t ib = c->b[c->i++];
    int major = ib >> 5, info = ib & 0x1F;
    if ((major == 4 || major == 5 || major == 6) && depth > EC_MAX_NESTING) {
        return WF_DEEP;   /* each array, map and tag head counts */
    }
    if (info >= 28 && info <= 30) { return WF_MALFORMED; }
    uint64_t arg = 0;
    int rc;
    switch (major) {
    case 0:
    case 1:
        if (info == 31) { return WF_MALFORMED; }
        if ((rc = wf_arg(c, info, &arg)) != WF_OK) { return rc; }
        if (out) { *out = major == 0 ? ec_int_u(arg) : ec_int_neg(arg); }
        return WF_OK;
    case 2:
    case 3: {
        uint8_t *acc = NULL;
        size_t alen = 0;
        if (info == 31) {
            for (;;) {
                if (c->i >= c->len) { free(acc); return WF_MALFORMED; }
                if (c->b[c->i] == 0xFF) { c->i++; break; }
                uint8_t cb = c->b[c->i++];
                if ((cb >> 5) != major || (cb & 0x1F) == 31 || ((cb & 0x1F) >= 28)) {
                    free(acc);
                    return WF_MALFORMED;
                }
                uint64_t cl;
                if ((rc = wf_arg(c, cb & 0x1F, &cl)) != WF_OK) { free(acc); return rc; }
                if (cl > c->len - c->i) { free(acc); return WF_MALFORMED; }
                if (out) {
                    uint8_t *g = realloc(acc, alen + (size_t)cl + 1);
                    if (!g) { free(acc); return WF_MALFORMED; }
                    acc = g;
                    memcpy(acc + alen, c->b + c->i, (size_t)cl);
                }
                alen += (size_t)cl;
                c->i += (size_t)cl;
            }
        } else {
            if ((rc = wf_arg(c, info, &arg)) != WF_OK) { return rc; }
            if (arg > c->len - c->i) { return WF_MALFORMED; }
            if (out) {
                acc = malloc((size_t)arg + 1);
                if (!acc) { return WF_MALFORMED; }
                memcpy(acc, c->b + c->i, (size_t)arg);
            }
            alen = (size_t)arg;
            c->i += (size_t)arg;
        }
        if (out) {
            if (major == 2) {
                *out = ec_bytes(acc ? acc : (const uint8_t *)"", alen);
            } else if (utf8_valid(acc ? acc : (const uint8_t *)"", alen) &&
                       !memchr(acc ? acc : (const uint8_t *)"", 0, alen)) {
                *out = ec_text_n(acc ? (const char *)acc : "", alen);
            } else {
                *out = ec_null();
            }
        }
        free(acc);
        return WF_OK;
    }
    case 4:
    case 5: {
        bool indef = info == 31;
        uint64_t n = 0;
        if (!indef) {
            if ((rc = wf_arg(c, info, &arg)) != WF_OK) { return rc; }
            n = arg;
        }
        ec_value *agg = out ? (major == 4 ? ec_array() : ec_map()) : NULL;
        for (uint64_t k = 0; indef || k < n; k++) {
            if (indef) {
                if (c->i >= c->len) { ec_value_free(agg); return WF_MALFORMED; }
                if (c->b[c->i] == 0xFF) { c->i++; break; }
            } else if (c->i >= c->len) {
                ec_value_free(agg);
                return WF_MALFORMED;
            }
            ec_value *key = NULL, *val = NULL;
            if ((rc = wf_item(c, depth + 1, agg ? &key : NULL)) != WF_OK) {
                ec_value_free(agg);
                return rc;
            }
            if (major == 5) {
                if ((rc = wf_item(c, depth + 1, agg ? &val : NULL)) != WF_OK) {
                    ec_value_free(key);
                    ec_value_free(agg);
                    return rc;
                }
                if (agg && key && key->kind == EC_TEXT && val) {
                    if (ec_map_put(agg, key, val) != EC_OK) { ec_value_free(key); ec_value_free(val); }
                } else {
                    ec_value_free(key);
                    ec_value_free(val);
                }
            } else if (agg && key) {
                if (ec_array_push(agg, key) != EC_OK) { ec_value_free(key); }
            }
        }
        if (out) { *out = agg; }
        return WF_OK;
    }
    case 6:
        if (info == 31) { return WF_MALFORMED; }
        if ((rc = wf_arg(c, info, &arg)) != WF_OK) { return rc; }
        return wf_item(c, depth + 1, out);
    default: /* 7 */
        if (info == 31) { return WF_MALFORMED; }   /* a break outside an indefinite item */
        if (info == 24) {
            if (c->i >= c->len) { return WF_MALFORMED; }
            if (c->b[c->i] < 32) { return WF_MALFORMED; }
            c->i++;
        } else if (info > 24) {
            if ((rc = wf_arg(c, info, &arg)) != WF_OK) { return rc; }
        }
        if (out) { *out = ec_null(); }
        return WF_OK;
    }
}

int ec_wf_check(const uint8_t *payload, size_t len)
{
    wf_cur c = { payload, len, 0 };
    int rc = wf_item(&c, 1, NULL);
    if (rc != WF_OK) { return rc; }
    return c.i == len ? WF_OK : WF_MALFORMED;
}

static char *dup_text(const ec_value *v)
{
    return (v && v->kind == EC_TEXT) ? strdup((const char *)v->as.bytes.p) : NULL;
}

void ec_peek_frame(const uint8_t *payload, size_t len, char **rtype, char **uri, char **op,
                   char **rid)
{
    *rtype = *uri = *op = *rid = NULL;
    wf_cur c = { payload, len, 0 };
    ec_value *v = NULL;
    if (wf_item(&c, 1, &v) != WF_OK || c.i != len || !v || v->kind != EC_MAP) {
        ec_value_free(v);
        return;
    }
    const ec_value *root = ec_map_get(v, "root");
    const ec_value *data = (root && root->kind == EC_MAP) ? ec_map_get(root, "data") : NULL;
    if (data && data->kind != EC_MAP) { data = NULL; }
    *rtype = dup_text(root && root->kind == EC_MAP ? ec_map_get(root, "type") : NULL);
    *uri = dup_text(data ? ec_map_get(data, "uri") : NULL);
    *op = dup_text(data ? ec_map_get(data, "operation") : NULL);
    *rid = dup_text(data ? ec_map_get(data, "request_id") : NULL);
    ec_value_free(v);
}
