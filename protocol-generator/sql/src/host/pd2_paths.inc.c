/*
 * pd2_paths.inc.c — the three PURE STRING functions §1.4's PD-2 gate needs, in ONE place.
 *
 * WHY A SHARED .inc.c AND NOT A COPY IN EACH TU. The peer host (src/host/peer.c) needs them
 * at dispatch time; the authority harness (src/test/authority_test.c) needs them to TEST
 * them, and neither half of that is optional: the two halves a grep cannot see — the
 * CONDITIONAL peer-id strip in peer_relative_of and the absolute/relative tolerance in
 * grant_path_for — are exactly the halves that broke peers elsewhere in the cohort, and a
 * second copy is a copy that drifts away from its own test. Textually included by both,
 * `static`, no new link unit.
 *
 * These are host functions rather than SQL on purpose and the boundary is the profile's:
 * the authority DECISION is authored as SQL (src/sql/outbound_gate.sql), and these are the
 * §1.4 path SPELLINGS that decision is asked about. A peer-id test needs Base58 + a varint
 * pair, which is the codec seam's job, not the query's.
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/* A bounded copy that STATES the truncation rather than letting a format string imply it:
 * every out buffer below is a caller-sized path buffer, and gcc cannot prove `cap` exceeds
 * the scratch `norm`, so an snprintf("%s") here draws -Wformat-truncation on a property that
 * is not a defect. */
static void pd2_put(char *out, size_t cap, const char *s) {
    if (!cap) return;
    size_t n = s ? strlen(s) : 0; if (n > cap - 1) n = cap - 1;
    if (n) memcpy(out, s, n);
    out[n] = 0;
}

/* §1.4: is `seg` a peer id? A peer_id is Base58(varint(key_type) || varint(hash_type) ||
 * digest) and the only digest length this peer verifies is 32 (§1.5 ed25519/sha256 seed row).
 * The test is DELEGATED to the codec seam — never a length heuristic, which would class an
 * ordinary long path segment as a peer and strip it. */
static int pd2_is_peer_id(const char *seg) {
    if (!seg || !seg[0]) return 0;
    uint64_t kt = 0, ht = 0; unsigned char dg[64]; size_t dl = 0;
    return ec_peerid_parse((const unsigned char *)seg, strlen(seg), &kt, &ht, dg, &dl) == EC_OK
           && dl == 32;
}

/* §1.4 [MUST] (0.8.2.18): map any of the THREE spellings of one address —
 *   `system/tree` · `/{peer}/system/tree` · `entity://{peer}/system/tree`
 * onto the PEER-RELATIVE form. Drop the scheme, then drop the first path segment ONLY IF
 * THAT SEGMENT IS A PEER-ID.
 *
 * THE STRIP IS CONDITIONAL AND THAT IS THE WHOLE FUNCTION. On an outbound sub-dispatch
 * Dimension 1's handler pattern is this value: "A remote peer's handler table is not
 * resolvable from the dispatching peer … so the resolved pattern the §6.6 tree walk
 * supplies on a local sub-dispatch does not exist here, and the check §5.2 obliges would
 * otherwise have no defined input." An UNCONDITIONAL strip turns a peer-relative
 * `system/protocol/connect` into `protocol/connect` and makes every self-minted grant
 * unusable WHILE THE HANDSHAKE STAYS GREEN — the standing defect on `smalltalk` and
 * `forth`. §1.4 names the class: "Leaving the substitute to the implementation is a
 * silent-ALLOW divergence: one that is too permissive passes every probe, because a
 * sub-dispatch that succeeds cannot report that the grant was read too loosely."
 *
 * NOT the same function as rel_pattern() in handlers.inc.c, which strips THIS peer's own
 * id off a §6.6-resolved LOCAL registration path. This one is asked about a FOREIGN
 * target whose peer id is not ours. */
static void pd2_peer_relative_of(const char *uri, char *out, size_t cap) {
    const char *u = uri ? uri : "";
    char norm[640];
    if (strncmp(u, "entity://", 9) == 0) snprintf(norm, sizeof norm, "/%s", u + 9);
    else snprintf(norm, sizeof norm, "%s", u);
    if (norm[0] != '/') { pd2_put(out, cap, norm); return; }          /* already relative */
    const char *body = norm + 1;
    const char *slash = strchr(body, '/');
    size_t fl = slash ? (size_t)(slash - body) : strlen(body);
    char first[160]; if (fl >= sizeof first) fl = sizeof first - 1;
    memcpy(first, body, fl); first[fl] = 0;
    const char *rest = pd2_is_peer_id(first) ? (slash ? slash + 1 : "") : body;
    pd2_put(out, cap, rest);
}

/* §6.8: the store key of a handler's OWN grant, `system/capability/grants/{pattern}`,
 * TOLERANT of `pattern` arriving absolute or peer-relative.
 *
 * The tolerance is the point. §6.6's tree walk answers an ABSOLUTE pattern because store
 * keys are absolute (resolve.sql returns `/{peer}/system/validate/dispatch-outbound`),
 * while the grant path is built from the PEER-RELATIVE one. Concatenating the wrong one
 * yields a DOUBLED peer segment whose lookup misses, fails closed as "no handler grant",
 * and is indistinguishable at the wire from a genuine authority refusal. */
static void pd2_grant_path_for(const char *local, const char *pattern, char *out, size_t cap) {
    char prefix[160]; snprintf(prefix, sizeof prefix, "/%s/", local ? local : "");
    size_t pl = strlen(prefix);
    const char *p = pattern ? pattern : "";
    const char *rel = (strncmp(p, prefix, pl) == 0) ? p + pl : p;
    snprintf(out, cap, "/%s/system/capability/grants/%s", local ? local : "", rel);
}

/* §1.4: `target_peer = extract_peer(uri, local_peer_id)` — the peer the uri NAMES, or the
 * local peer where it names none. The §6.11 fallback to the connection's remote is the
 * CALLER's business (see h_dispatch_outbound); this function only reads the string. */
static void pd2_extract_peer(const char *uri, const char *local, char *out, size_t cap) {
    const char *u = uri ? uri : "";
    char norm[640];
    if (strncmp(u, "entity://", 9) == 0) snprintf(norm, sizeof norm, "/%s", u + 9);
    else snprintf(norm, sizeof norm, "%s", u);
    if (norm[0] == '/') {
        const char *body = norm + 1;
        const char *slash = strchr(body, '/');
        size_t fl = slash ? (size_t)(slash - body) : strlen(body);
        char first[160]; if (fl >= sizeof first) fl = sizeof first - 1;
        memcpy(first, body, fl); first[fl] = 0;
        if (pd2_is_peer_id(first)) { pd2_put(out, cap, first); return; }
    }
    pd2_put(out, cap, local ? local : "");
}
