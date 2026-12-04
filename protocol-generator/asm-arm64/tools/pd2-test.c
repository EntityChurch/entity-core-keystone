/* pd2-test — the LOCAL PD-2 suite for the asm-arm64 peer (0.8.2.25 -> 0.8.2.31 sweep, R16).
 *
 * THIS IS THE ONLY THING THAT MEASURES §1.4's PD-2 GATE ON THIS PEER. §6.8 says the defect the
 * gate closes is wire-invisible ("both readings produce a well-formed response and differ only in
 * which authority was consulted"), and the pinned 778-check set declares exactly ONE check on the
 * seam (`dispatch_outbound_reentry`, the positive). Deleting this suite turns no census number
 * red; it silently stops measuring a security rule. So it carries BOTH of R16's mechanisms
 * (recipe C10): a non-zero exit when a case BREAKS, and a self-counting `pd2-test: CASES <n>` line
 * that run-s2.sh holds to a floor kept in run-s2.sh itself (C33), so a case that is DELETED also
 * goes red.
 *
 * It drives the peer's own aarch64 code in-process under qemu-user: dispatch.o + cbor.o + the real
 * cross-built libentitycore_codec.so (content hashes, Ed25519, peer ids). Nothing here
 * re-implements the peer; the fixtures (identities, capability chains, signatures, envelopes) are
 * built with a small canonical-CBOR encoder below and the codec. host.s is NOT linked (its main
 * would collide with this one), so the data symbols it owns are defined here, and write_all is a
 * CAPTURE: every byte serve_dispatch_outbound / send_error would put on the socket lands in
 * `cap_buf`, which is how the end-to-end rows read the status, the code and the emitted EXECUTE.
 *
 * Every refusal row is paired with a POSITIVE ANTECEDENT through the same call (recipe C26):
 * a predicate that refuses everything must fail the antecedent, not pass the refusal.
 *
 * ⚠ FLAT-MEMORY LAYOUT (the wasm-wat fixture defect, 2026-10-25): every hash, length and entity
 * below lives in its own struct field, never at an offset inside another value.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include "entitycore_codec.h"

/* ---------------- data host.s owns, and the host helpers dispatch.o calls ---------------- */
uint8_t g_peerid[128];
uint64_t g_peerid_len;
uint8_t g_pubkey[64];
uint8_t g_seed[64];
uint64_t g_opengrants;
uint8_t type_table[8];
uint64_t type_table_count;

static uint8_t cap_buf[1 << 20];
static size_t cap_len;
void write_all(uint64_t fd, const uint8_t *buf, uint64_t len)
{
    (void)fd;
    if (cap_len + len <= sizeof cap_buf) { memcpy(cap_buf + cap_len, buf, len); cap_len += len; }
}
void *mcpy(void *dst, const void *src, size_t n) { memmove(dst, src, n); return (char *)dst + n; }

/* ---------------- the peer under test ---------------- */
extern uint64_t peer_relative_of(const void *p, uint64_t len, uint8_t *out);
extern uint64_t grant_path_for(const void *p, uint64_t len, uint8_t *out);
extern void extract_peer_of(const void *p, uint64_t len, uint8_t *out, uint64_t *lenp);
extern uint64_t ent_list_field(const uint8_t *pd, const char *pk, uint64_t pkl,
                               const char *sk, uint64_t skl, uint8_t *tab, uint64_t cap);
extern uint8_t *merge_bundle(const uint8_t *incl, const uint8_t *cap, const uint8_t *capch,
                             uint64_t ngr, uint64_t nsig);
extern uint64_t verify_cap_rooted_at(const uint8_t *capch, const uint8_t *ap, const uint8_t *incl,
                                     const uint8_t *rootpid, uint64_t rootpidl);
extern uint64_t target_minted_relax(const uint8_t *bundle, const uint8_t *capch,
                                    const uint8_t *tp, uint64_t tpl);
extern uint64_t check_outbound_sub_dispatch(const uint64_t *args);
extern void mint_own_grant(const char *pat, uint64_t len, uint64_t narrow);
extern void seed_dispatch_entities(void);
extern void peer_bootstrap(void);
extern uint8_t *store_get(uint64_t unused0, const uint8_t *path, uint64_t unused2, uint64_t len);
extern void store_put(const uint8_t *path, uint64_t len, const uint8_t *blob, uint64_t bloblen);
extern void record_hello_peer(const uint8_t *exec);
extern void serve_dispatch_outbound(const uint8_t *exec);
extern uint8_t *map_find(const uint8_t *map, const char *key, uint64_t keylen);
extern uint8_t g_identity_hash[64];
extern uint8_t b_req[];
extern uint64_t g_relaxp;
extern const uint8_t *g_rid_ptr;
extern uint64_t g_rid_len;
extern uint64_t g_hello_peer_len;
extern uint8_t b_hello_peer[];
extern uint64_t pending_n;
extern uint8_t pd_gr_tab[], pd_sig_tab[];

/* ---------------- the self-counting harness ---------------- */
static int n_cases = 0, n_fail = 0;
static void expect(int cond, const char *name)
{
    n_cases++;
    if (cond) printf("PASS %s\n", name);
    else { n_fail++; printf("FAIL %s\n", name); }
}

/* ---------------- a minimal canonical-CBOR encoder ---------------- */
typedef struct { uint8_t b[16384]; size_t n; } buf_t;
static void put(buf_t *w, const void *p, size_t n)
{
    if (w->n + n > sizeof w->b) { fprintf(stderr, "fixture buffer overflow\n"); exit(2); }
    memcpy(w->b + w->n, p, n); w->n += n;
}
static void head(buf_t *w, int major, uint64_t v)
{
    uint8_t h[9]; size_t k;
    if (v < 24) { h[0] = (uint8_t)(major << 5 | v); k = 1; }
    else if (v < 0x100) { h[0] = (uint8_t)(major << 5 | 24); h[1] = (uint8_t)v; k = 2; }
    else if (v < 0x10000) { h[0] = (uint8_t)(major << 5 | 25); h[1] = (uint8_t)(v >> 8); h[2] = (uint8_t)v; k = 3; }
    else if (v < 0x100000000ull) { h[0] = (uint8_t)(major << 5 | 26); for (int i = 0; i < 4; i++) h[1 + i] = (uint8_t)(v >> (24 - 8 * i)); k = 5; }
    else { h[0] = (uint8_t)(major << 5 | 27); for (int i = 0; i < 8; i++) h[1 + i] = (uint8_t)(v >> (56 - 8 * i)); k = 9; }
    put(w, h, k);
}
static void txt(buf_t *w, const char *s) { head(w, 3, strlen(s)); put(w, s, strlen(s)); }
static void txtn(buf_t *w, const void *s, size_t n) { head(w, 3, n); put(w, s, n); }
static void bst(buf_t *w, const void *p, size_t n) { head(w, 2, n); put(w, p, n); }
static void map(buf_t *w, uint64_t n) { head(w, 5, n); }
static void arr(buf_t *w, uint64_t n) { head(w, 4, n); }
static void raw(buf_t *w, const buf_t *v) { put(w, v->b, v->n); }

/* an entity {data, type, content_hash} — the bytes, and its hash in its OWN field */
typedef struct { buf_t e; uint8_t ch[33]; } ent_t;
static void mk_ent(ent_t *out, const char *type, const buf_t *data)
{
    if (ec_content_hash((const uint8_t *)type, strlen(type), data->b, data->n, out->ch) != 0) {
        fprintf(stderr, "ec_content_hash failed\n"); exit(2);
    }
    out->e.n = 0;
    map(&out->e, 3);
    txt(&out->e, "data"); raw(&out->e, data);
    txt(&out->e, "type"); txt(&out->e, type);
    txt(&out->e, "content_hash"); bst(&out->e, out->ch, 33);
}

/* ---------------- identities ---------------- */
typedef struct { uint8_t seed[32], pub[32]; char pid[128]; size_t pidl; ent_t peer; } ident_t;
static void mk_ident(ident_t *id, uint8_t s)
{
    memset(id->seed, s, 32);
    ec_ed25519_seed_to_pubkey(id->seed, id->pub);
    ec_peerid_format(1, 0, id->pub, 32, (uint8_t *)id->pid, sizeof id->pid, &id->pidl);
    id->pid[id->pidl] = 0;
    buf_t d = { .n = 0 };
    map(&d, 2); txt(&d, "key_type"); txt(&d, "ed25519"); txt(&d, "public_key"); bst(&d, id->pub, 32);
    mk_ent(&id->peer, "system/peer", &d);
}
static ident_t L, T, C, M;   /* local, target, a third peer, a fourth (multi-sig co-signer) */

/* ---------------- capability fixtures ---------------- */
/* one grant entry; NULL = the dimension is absent. Canonical key order:
 * peers(5) < handlers(8) < resources(9) < operations(10). */
static void grant_entry(buf_t *w, const char *peers, const char *handlers, const char *resources,
                        const char *operations)
{
    int n = !!peers + !!handlers + !!resources + !!operations;
    map(w, n);
    if (peers) { txt(w, "peers"); map(w, 1); txt(w, "include"); arr(w, 1); txt(w, peers); }
    if (handlers) { txt(w, "handlers"); map(w, 1); txt(w, "include"); arr(w, 1); txt(w, handlers); }
    if (resources) { txt(w, "resources"); map(w, 1); txt(w, "include"); arr(w, 1); txt(w, resources); }
    if (operations) { txt(w, "operations"); map(w, 1); txt(w, "include"); arr(w, 1); txt(w, operations); }
}
typedef struct { ent_t tok; ent_t sig; ent_t sig2; } cap_t;
static uint64_t g_created_ctr = 1760000000000ull;
/* a single-signature token granted by `gr` to `ge`, signed by `gr`. peers == NULL → absent.
 * nogrants → `grants: []`. */
static void mk_cap(cap_t *c, const ident_t *gr, const ident_t *ge, const char *peers, int nogrants)
{
    buf_t d = { .n = 0 };
    map(&d, 4);
    txt(&d, "grants");
    if (nogrants) arr(&d, 0);
    else { arr(&d, 1); grant_entry(&d, peers, "system/validate/echo", "system/handler/system/validate/echo", "echo"); }
    txt(&d, "grantee"); bst(&d, ge->peer.ch, 33);
    txt(&d, "granter"); bst(&d, gr->peer.ch, 33);
    txt(&d, "created_at"); head(&d, 0, g_created_ctr++);
    mk_ent(&c->tok, "system/capability/token", &d);
    uint8_t sig[64];
    ec_ed25519_sign(gr->seed, c->tok.ch, 33, sig);
    buf_t s = { .n = 0 };
    map(&s, 4);
    txt(&s, "signer"); bst(&s, gr->peer.ch, 33);
    txt(&s, "target"); bst(&s, c->tok.ch, 33);
    txt(&s, "algorithm"); txt(&s, "ed25519");
    txt(&s, "signature"); bst(&s, sig, 64);
    mk_ent(&c->sig, "system/signature", &s);
}
static void mk_sig(ent_t *out, const ident_t *signer, const uint8_t *target)
{
    uint8_t sig[64];
    ec_ed25519_sign(signer->seed, target, 33, sig);
    buf_t s = { .n = 0 };
    map(&s, 4);
    txt(&s, "signer"); bst(&s, signer->peer.ch, 33);
    txt(&s, "target"); bst(&s, target, 33);
    txt(&s, "algorithm"); txt(&s, "ed25519");
    txt(&s, "signature"); bst(&s, sig, 64);
    mk_ent(out, "system/signature", &s);
}
/* a K-of-N (2-of-2) root co-signed by a and b, granted to ge */
static void mk_quorum(cap_t *c, const ident_t *a, const ident_t *b, const ident_t *ge)
{
    buf_t d = { .n = 0 };
    map(&d, 4);
    txt(&d, "grants"); arr(&d, 1);
    grant_entry(&d, NULL, "system/validate/echo", "system/handler/system/validate/echo", "echo");
    txt(&d, "grantee"); bst(&d, ge->peer.ch, 33);
    txt(&d, "granter"); map(&d, 2);
    txt(&d, "signers"); arr(&d, 2); bst(&d, a->peer.ch, 33); bst(&d, b->peer.ch, 33);
    txt(&d, "threshold"); head(&d, 0, 2);
    txt(&d, "created_at"); head(&d, 0, g_created_ctr++);
    mk_ent(&c->tok, "system/capability/token", &d);
    mk_sig(&c->sig, a, c->tok.ch);
    mk_sig(&c->sig2, b, c->tok.ch);
}
/* an `included` map from a list of entities */
static void mk_incl(buf_t *w, const ent_t **es, int n)
{
    w->n = 0;
    map(w, n);
    for (int i = 0; i < n; i++) { bst(w, es[i]->ch, 33); raw(w, &es[i]->e); }
}

/* ---------------- small readers ---------------- */
static int has(const uint8_t *hay, size_t n, const void *needle, size_t m)
{
    if (m > n) return 0;
    for (size_t i = 0; i + m <= n; i++) if (memcmp(hay + i, needle, m) == 0) return 1;
    return 0;
}
static int cap_has(const char *s) { return has(cap_buf, cap_len, s, strlen(s)); }
/* the EXECUTE carries a `capability` KEY: CBOR text head 0x6a + "capability" (the token TYPE
 * string "system/capability/token" never has 0x6a immediately before "capability"). */
static int cap_has_capability_key(void)
{
    static const uint8_t k[] = { 0x6a, 'c', 'a', 'p', 'a', 'b', 'i', 'l', 'i', 't', 'y' };
    return has(cap_buf, cap_len, k, sizeof k);
}
/* the outbound EXECUTE's type is the 23-byte text "system/protocol/execute" (head 0x77); an
 * error RESPONSE carries the 32-byte "system/protocol/execute/response" (head 0x78 0x20), which
 * contains the shorter string — so the head byte is what tells them apart. */
static int emitted_execute(void)
{
    return cap_has("\x77system/protocol/execute") && !cap_has("system/protocol/error");
}
static int refused_with(const char *code) { return cap_has(code) && cap_has("system/protocol/error"); }
static uint8_t *mf(uint8_t *m, const char *k) { return m ? map_find(m, k, strlen(k)) : NULL; }
/* a text array of exactly one member equal to `s` */
static int arr_is_one(const uint8_t *a, const char *s)
{
    size_t n = strlen(s);
    if (a == NULL || a[0] != 0x81) return 0;
    if (n >= 24 || a[1] != (uint8_t)(0x60 | n)) return 0;
    return memcmp(a + 2, s, n) == 0;
}

/* ---------------- end-to-end driver ---------------- */
/* THE INBOUND CALLER. Since 2026-10-25 serve_dispatch_outbound runs the §5.2 ladder (depth, 401
 * auth, 403 caller capability) before anything else, as asm-x86_64 and wasm-wat do, so every
 * e2e request is AUTHORED by the validator's identity T, signed by T over root.content_hash, and
 * carries a session capability L→T (granted by us, the shape §4.4 issues at connect). g_auth
 * selects one defect at a time for the inbound refusal rows; AUTH_OK is every other row's
 * positive antecedent, because every one of them emits through the same ladder. */
enum { AUTH_OK, AUTH_NO_AUTHOR, AUTH_BAD_ROOT_SIG, AUTH_NO_CAPABILITY, AUTH_FOREIGN_ROOTED_CAP };
static int g_auth = AUTH_OK;
static cap_t g_sess, g_sess_foreign;   /* L→T (ours) and C→T (rooted at a third peer) */
static void mk_session(cap_t *c, const ident_t *gr, const ident_t *ge)
{
    buf_t d = { .n = 0 };
    map(&d, 4);
    txt(&d, "grants"); arr(&d, 1);
    map(&d, 3);
    txt(&d, "handlers"); map(&d, 1); txt(&d, "include"); arr(&d, 1); txt(&d, "*");
    txt(&d, "resources"); map(&d, 1); txt(&d, "include"); arr(&d, 1); txt(&d, "*");
    txt(&d, "operations"); map(&d, 1); txt(&d, "include"); arr(&d, 1); txt(&d, "*");
    txt(&d, "grantee"); bst(&d, ge->peer.ch, 33);
    txt(&d, "granter"); bst(&d, gr->peer.ch, 33);
    txt(&d, "created_at"); head(&d, 0, g_created_ctr++);
    mk_ent(&c->tok, "system/capability/token", &d);
    mk_sig(&c->sig, gr, c->tok.ch);
}
/* Builds b_req = {root:{data:<exec>, type:system/protocol/execute, content_hash}, included:<the
 * inbound caller's members, then incl's>} and calls serve_dispatch_outbound on the exec map inside
 * it. `pd_extra` is appended to params.data after target + value (+ operation); `npd_extra`
 * counts its pairs. */
static void e2e(const char *target, const char *operation, const buf_t *pd_extra, int npd_extra,
                const buf_t *incl, int omit_value)
{
    buf_t pd = { .n = 0 };
    map(&pd, (omit_value ? 1 : 2) + (operation ? 1 : 0) + npd_extra);
    if (!omit_value) { txt(&pd, "value"); map(&pd, 1); txt(&pd, "value"); txt(&pd, "hi"); }
    txt(&pd, "target"); txt(&pd, target);
    if (operation) { txt(&pd, "operation"); txt(&pd, operation); }
    if (pd_extra) raw(&pd, pd_extra);
    ent_t params; mk_ent(&params, "primitive/any", &pd);
    const cap_t *sess = g_auth == AUTH_FOREIGN_ROOTED_CAP ? &g_sess_foreign : &g_sess;
    int with_author = g_auth != AUTH_NO_AUTHOR, with_cap = g_auth != AUTH_NO_CAPABILITY;
    buf_t ex = { .n = 0 };
    map(&ex, 4 + with_author + with_cap);
    txt(&ex, "uri"); txt(&ex, "system/validate/dispatch-outbound");
    if (with_author) { txt(&ex, "author"); bst(&ex, T.peer.ch, 33); }
    txt(&ex, "params"); raw(&ex, &params.e);
    txt(&ex, "operation"); txt(&ex, "dispatch");
    if (with_cap) { txt(&ex, "capability"); bst(&ex, sess->tok.ch, 33); }
    txt(&ex, "request_id"); txt(&ex, "rq-1");
    ent_t root; mk_ent(&root, "system/protocol/execute", &ex);
    /* the root signature: by T, or (AUTH_BAD_ROOT_SIG) by C under T's name */
    ent_t rsig;
    if (g_auth == AUTH_BAD_ROOT_SIG) {
        uint8_t sg[64];
        ec_ed25519_sign(C.seed, root.ch, 33, sg);
        buf_t sd = { .n = 0 };
        map(&sd, 4);
        txt(&sd, "signer"); bst(&sd, T.peer.ch, 33);
        txt(&sd, "target"); bst(&sd, root.ch, 33);
        txt(&sd, "algorithm"); txt(&sd, "ed25519");
        txt(&sd, "signature"); bst(&sd, sg, 64);
        mk_ent(&rsig, "system/signature", &sd);
    } else mk_sig(&rsig, &T, root.ch);
    /* included = the caller's five members, then the row's own `incl` members. A duplicate key
     * (T.peer is in most rows' incl too) resolves to identical bytes on a linear scan. */
    static buf_t inc2;
    inc2.n = 0;
    uint64_t extra = 0; size_t off = 0;
    if (incl && incl->n) {
        uint8_t b0 = incl->b[0];
        if ((b0 >> 5) != 5 || (b0 & 31) >= 24) { fprintf(stderr, "e2e: unexpected incl head\n"); exit(2); }
        extra = b0 & 31; off = 1;
    }
    map(&inc2, 5 + extra);
    bst(&inc2, T.peer.ch, 33); raw(&inc2, &T.peer.e);
    bst(&inc2, L.peer.ch, 33); raw(&inc2, &L.peer.e);
    bst(&inc2, sess->tok.ch, 33); raw(&inc2, &sess->tok.e);
    bst(&inc2, sess->sig.ch, 33); raw(&inc2, &sess->sig.e);
    bst(&inc2, rsig.ch, 33); raw(&inc2, &rsig.e);
    if (extra) put(&inc2, incl->b + off, incl->n - off);
    buf_t env = { .n = 0 };
    map(&env, 2);
    txt(&env, "root"); raw(&env, &root.e);
    txt(&env, "included"); raw(&env, &inc2);
    memcpy(b_req, env.b, env.n);
    /* the exec map inside b_req: root → data */
    uint8_t *rootp = map_find(b_req, "root", 4);
    uint8_t *exec = map_find(rootp, "data", 4);
    static const char rid[] = "rq-1";
    g_rid_ptr = (const uint8_t *)rid;
    g_rid_len = 4;
    cap_len = 0;
    pending_n = 0;
    serve_dispatch_outbound(exec);
}
/* params pairs for a presented triple; plural = the 0.8.2.19 array carriers */
static void triple(buf_t *w, int *npairs, const cap_t *c, const ident_t *granter,
                   int plural, int which /* bitmask 1=cap 2=granter 4=sig */)
{
    w->n = 0; *npairs = 0;
    /* canonical order by key length: reentry_granter(15) < reentry_granters(16) <
     * reentry_capability(18) < reentry_cap_signature(21) < reentry_cap_signatures(22).
     * The peer's reader does not depend on order; this is for faithfulness. */
    if (which & 2) {
        if (plural) { txt(w, "reentry_granters"); arr(w, 1); raw(w, &granter->peer.e); }
        else { txt(w, "reentry_granter"); raw(w, &granter->peer.e); }
        (*npairs)++;
    }
    if (which & 1) { txt(w, "reentry_capability"); raw(w, &c->tok.e); (*npairs)++; }
    if (which & 4) {
        if (plural) { txt(w, "reentry_cap_signatures"); arr(w, 1); raw(w, &c->sig.e); }
        else { txt(w, "reentry_cap_signature"); raw(w, &c->sig.e); }
        (*npairs)++;
    }
}

int main(void)
{
    mk_ident(&L, 0x11); mk_ident(&T, 0x22); mk_ident(&C, 0x33); mk_ident(&M, 0x44);
    /* the peer's own identity, derived the way host.s main does it, then peer_bootstrap */
    memcpy(g_seed, L.seed, 32);
    memcpy(g_pubkey, L.pub, 32);
    memcpy(g_peerid, L.pid, L.pidl);
    g_peerid_len = L.pidl;
    peer_bootstrap();
    expect(memcmp(g_identity_hash, L.peer.ch, 33) == 0, "setup.identity_hash_is_the_local_peer_entity_hash");
    seed_dispatch_entities();   /* installs the handlers AND mints their own grants (R14) */
    mk_session(&g_sess, &L, &T);            /* the inbound caller's authority (ours, to T) */
    mk_session(&g_sess_foreign, &C, &T);    /* the same shape rooted at a THIRD peer */

    uint8_t out[2048]; uint64_t n; char s[512];

    /* ---- A. R3 peer_relative_of — the C18 test set (three spellings + the inert one) ---- */
    n = peer_relative_of("system/protocol/connect", 23, out);
    expect(n == 23 && memcmp(out, "system/protocol/connect", 23) == 0, "r3.relative_is_unchanged");
    n = peer_relative_of("/system/tree", 12, out);
    expect(n == 11 && memcmp(out, "system/tree", 11) == 0, "r3_non_peer_id_first_segment_is_not_stripped");
    snprintf(s, sizeof s, "/%s/system/tree", L.pid);
    n = peer_relative_of(s, strlen(s), out);
    expect(n == 11 && memcmp(out, "system/tree", 11) == 0, "r3.absolute_peer_id_segment_is_stripped");
    snprintf(s, sizeof s, "entity://%s/system/validate/echo", T.pid);
    n = peer_relative_of(s, strlen(s), out);
    expect(n == 20 && memcmp(out, "system/validate/echo", 20) == 0, "r3_scheme_and_authority_are_stripped");
    n = peer_relative_of("entity://somehost/system/x", 26, out);
    expect(n == 8 && memcmp(out, "system/x", 8) == 0, "r3.schemed_authority_is_stripped_unconditionally");

    /* ---- B. R4 grant_path_for — both spellings map to ONE key, in the peer's store spelling ---- */
    char want[512]; snprintf(want, sizeof want, "/%s/system/capability/grants/system/validate/dispatch-outbound", L.pid);
    n = grant_path_for("system/validate/dispatch-outbound", 33, out);
    expect(n == strlen(want) && memcmp(out, want, n) == 0, "r4.relative_pattern_builds_the_store_key");
    snprintf(s, sizeof s, "/%s/system/validate/dispatch-outbound", L.pid);
    n = grant_path_for(s, strlen(s), out);
    expect(n == strlen(want) && memcmp(out, want, n) == 0, "r4.absolute_pattern_does_not_double_the_peer_segment");

    /* ---- C. R11 extract_peer_of ---- */
    uint64_t tl = 0;
    snprintf(s, sizeof s, "entity://%s/system/validate/echo", T.pid);
    extract_peer_of(s, strlen(s), out, &tl);
    expect(tl == T.pidl && memcmp(out, T.pid, tl) == 0, "r11.schemed_authority_is_the_target");
    snprintf(s, sizeof s, "/%s/system/validate/echo", T.pid);
    extract_peer_of(s, strlen(s), out, &tl);
    expect(tl == T.pidl && memcmp(out, T.pid, tl) == 0, "r11.absolute_peer_segment_is_the_target");
    extract_peer_of("system/validate/echo", 20, out, &tl);
    expect(tl == L.pidl && memcmp(out, L.pid, tl) == 0, "r11.peer_relative_uri_is_local");
    extract_peer_of("/system/tree", 12, out, &tl);
    expect(tl == L.pidl && memcmp(out, L.pid, tl) == 0, "r11.absolute_non_peer_segment_is_local");

    /* ---- capability fixtures ---- */
    cap_t capT, capTp, capTC, capC, capL, capT0, capTr, capQ, capLT;
    mk_cap(&capT, &T, &L, NULL, 0);        /* target-minted, granted to us, no peers: THE reentry shape */
    mk_cap(&capTp, &T, &L, C.pid, 0);      /* target-minted, but its own peers scope names a THIRD peer */
    mk_cap(&capTC, &T, &C, NULL, 0);       /* target-minted, granted to SOMEONE ELSE */
    mk_cap(&capC, &C, &L, NULL, 0);        /* minted by a THIRD peer, granted to us */
    mk_cap(&capL, &L, &L, NULL, 0);        /* SELF-minted */
    mk_cap(&capT0, &T, &L, NULL, 1);       /* target-minted, NO grant entries */
    mk_cap(&capTr, &T, &L, NULL, 0);       /* target-minted, to be REVOKED */
    mk_cap(&capLT, &L, &T, NULL, 0);       /* the ordinary inbound shape: we minted it for T */
    mk_quorum(&capQ, &L, &T, &L);          /* 2-of-2, CO-SIGNED by local AND target (C3) */

    buf_t inc;
    /* ---- D. R1 ent_list_field — one row per rejection branch (C6) ---- */
    {
        buf_t pd = { .n = 0 };
        map(&pd, 5);
        txt(&pd, "two_good"); arr(&pd, 2); raw(&pd, &T.peer.e); raw(&pd, &C.peer.e);
        txt(&pd, "good_bad"); arr(&pd, 2); raw(&pd, &T.peer.e); txt(&pd, "not-an-entity");
        txt(&pd, "not_array"); raw(&pd, &T.peer.e);
        txt(&pd, "empty"); arr(&pd, 0);
        txt(&pd, "single"); raw(&pd, &T.peer.e);
        uint8_t tab[128];
        expect(ent_list_field(pd.b, "two_good", 8, "nope", 4, tab, 8) == 2 &&
               memcmp(*(uint8_t **)(tab + 8), T.peer.ch, 33) == 0 &&
               memcmp(*(uint8_t **)(tab + 24), C.peer.ch, 33) == 0, "r1.plural_array_of_two_reads_two");
        expect(ent_list_field(pd.b, "good_bad", 8, "single", 6, tab, 8) == 0, "r1.one_good_plus_one_bad_is_absent_never_shorter");
        expect(ent_list_field(pd.b, "not_array", 9, "single", 6, tab, 8) == 0, "r1.plural_not_an_array_is_absent");
        expect(ent_list_field(pd.b, "empty", 5, "single", 6, tab, 8) == 0, "r1.empty_array_is_absent");
        expect(ent_list_field(pd.b, "absent", 6, "single", 6, tab, 8) == 1 &&
               memcmp(*(uint8_t **)(tab + 8), T.peer.ch, 33) == 0, "r1.singular_fallback_is_a_list_of_one");
        expect(ent_list_field(pd.b, "absent", 6, "absent2", 7, tab, 8) == 0, "r1.both_absent_is_absent");
        expect(ent_list_field(pd.b, "absent", 6, "good_bad", 8, tab, 8) == 0, "r1.singular_that_does_not_decode_is_absent");
    }

    /* ---- E. R7 verify_cap_rooted_at — both arms (§9.1), and the THIRD-PEER root ---- */
    { const ent_t *es[] = { &capT.tok, &capT.sig, &T.peer, &L.peer }; mk_incl(&inc, es, 4); }
    expect(verify_cap_rooted_at(capT.tok.ch, L.peer.ch, inc.b, (uint8_t *)T.pid, T.pidl) == 0,
           "r7.target_minted_accepted_in_the_target_frame");
    expect(verify_cap_rooted_at(capT.tok.ch, L.peer.ch, inc.b, (uint8_t *)L.pid, L.pidl) == 403,
           "r7.target_minted_refused_in_the_local_frame");
    { const ent_t *es[] = { &capLT.tok, &capLT.sig, &T.peer, &L.peer }; mk_incl(&inc, es, 4); }
    expect(verify_cap_rooted_at(capLT.tok.ch, T.peer.ch, inc.b, (uint8_t *)L.pid, L.pidl) == 0,
           "r7.local_minted_accepted_in_the_local_frame");
    { const ent_t *es[] = { &capC.tok, &capC.sig, &C.peer, &L.peer }; mk_incl(&inc, es, 4); }
    expect(verify_cap_rooted_at(capC.tok.ch, L.peer.ch, inc.b, (uint8_t *)C.pid, C.pidl) == 0,
           "r7.third_party_root_accepted_in_its_own_frame");
    expect(verify_cap_rooted_at(capC.tok.ch, L.peer.ch, inc.b, (uint8_t *)T.pid, T.pidl) == 403,
           "r7.third_party_root_refused_in_the_target_frame");
    expect(verify_cap_rooted_at(capC.tok.ch, L.peer.ch, inc.b, (uint8_t *)L.pid, L.pidl) == 403,
           "r7.third_party_root_refused_in_the_local_frame");
    { const ent_t *es[] = { &capT.tok, &capT.sig, &T.peer }; mk_incl(&inc, es, 3); }
    expect(verify_cap_rooted_at(capT.tok.ch, L.peer.ch, inc.b, (uint8_t *)T.pid, T.pidl) == 401,
           "r7.unresolvable_leaf_grantee_is_the_401_carve_out");
    { const ent_t *es[] = { &capT.tok, &T.peer, &L.peer }; mk_incl(&inc, es, 3); }
    expect(verify_cap_rooted_at(capT.tok.ch, L.peer.ch, inc.b, (uint8_t *)T.pid, T.pidl) == 403,
           "r6.signature_dropped_from_the_bundle_is_unverifiable");
    { const ent_t *es[] = { &capTr.tok, &capTr.sig, &T.peer, &L.peer }; mk_incl(&inc, es, 4); }
    expect(verify_cap_rooted_at(capTr.tok.ch, L.peer.ch, inc.b, (uint8_t *)T.pid, T.pidl) == 0,
           "r9c3.antecedent_credential_verifies_before_revocation");
    {
        static const char hx[] = "0123456789abcdef";
        char rp[512]; int k = snprintf(rp, sizeof rp, "/%s/system/capability/revocations/", L.pid);
        for (int i = 0; i < 33; i++) { rp[k++] = hx[capTr.tok.ch[i] >> 4]; rp[k++] = hx[capTr.tok.ch[i] & 15]; }
        static const uint8_t marker[] = { 0xa0 };
        store_put((uint8_t *)rp, (uint64_t)k, marker, 1);
    }
    expect(verify_cap_rooted_at(capTr.tok.ch, L.peer.ch, inc.b, (uint8_t *)T.pid, T.pidl) == 403,
           "r9c3.revoked_credential_is_refused_inside_the_walk");

    /* ---- F. R8 — a CO-SIGNED quorum root (both local and target sign) ---- */
    { const ent_t *es[] = { &capQ.tok, &capQ.sig, &capQ.sig2, &T.peer, &L.peer }; mk_incl(&inc, es, 5); }
    expect(verify_cap_rooted_at(capQ.tok.ch, L.peer.ch, inc.b, (uint8_t *)L.pid, L.pidl) == 0,
           "r8.quorum_verifies_in_the_local_frame");
    expect(verify_cap_rooted_at(capQ.tok.ch, L.peer.ch, inc.b, (uint8_t *)T.pid, T.pidl) == 403,
           "r8.quorum_refused_in_the_target_frame");
    cap_len = 0;
    expect(target_minted_relax(inc.b, capQ.tok.ch, (uint8_t *)T.pid, T.pidl) == 0 && cap_len == 0,
           "r8.quorum_credential_relaxes_nothing");

    /* ---- G. R9 target_minted_relax — every clause, each with its antecedent ---- */
    { const ent_t *es[] = { &capT.tok, &capT.sig, &T.peer, &L.peer }; mk_incl(&inc, es, 4); }
    g_relaxp = 0xdead;
    expect(target_minted_relax(inc.b, capT.tok.ch, (uint8_t *)T.pid, T.pidl) == 1 && g_relaxp == 0,
           "r8.single_sig_target_minted_credential_relaxes_to_the_target");
    /* its own buffer: g_relaxp points INTO the bundle, and the C16 gate row reads it later */
    static buf_t incTp;
    { const ent_t *es[] = { &capTp.tok, &capTp.sig, &T.peer, &L.peer }; mk_incl(&incTp, es, 4); }
    expect(target_minted_relax(incTp.b, capTp.tok.ch, (uint8_t *)T.pid, T.pidl) == 1 && g_relaxp != 0,
           "r9.relaxation_carries_the_credentials_own_peers_scope");
    uint64_t relax_C = g_relaxp;   /* {include:[C]} — used by the C16 gate row below */
    {
        cap_t bad = capT;
        /* the signature entity re-made by C but claiming signer T: binds, but does not verify */
        uint8_t sig[64]; ec_ed25519_sign(C.seed, capT.tok.ch, 33, sig);
        buf_t s2 = { .n = 0 };
        map(&s2, 4); txt(&s2, "signer"); bst(&s2, T.peer.ch, 33); txt(&s2, "target"); bst(&s2, capT.tok.ch, 33);
        txt(&s2, "algorithm"); txt(&s2, "ed25519"); txt(&s2, "signature"); bst(&s2, sig, 64);
        mk_ent(&bad.sig, "system/signature", &s2);
        const ent_t *es[] = { &capT.tok, &bad.sig, &T.peer, &L.peer }; mk_incl(&inc, es, 4);
        cap_len = 0;
        expect(target_minted_relax(inc.b, capT.tok.ch, (uint8_t *)T.pid, T.pidl) == 0 && cap_len == 0,
               "r9.a_signature_that_does_not_verify_relaxes_nothing_and_is_not_an_error");
    }
    { const ent_t *es[] = { &capTC.tok, &capTC.sig, &T.peer, &C.peer, &L.peer }; mk_incl(&inc, es, 5); }
    expect(verify_cap_rooted_at(capTC.tok.ch, C.peer.ch, inc.b, (uint8_t *)T.pid, T.pidl) == 0,
           "r9c4.antecedent_granted_to_C_verifies_for_C");
    expect(target_minted_relax(inc.b, capTC.tok.ch, (uint8_t *)T.pid, T.pidl) == 0,
           "r9c4.credential_granted_to_someone_else_relaxes_nothing");
    { const ent_t *es[] = { &capL.tok, &capL.sig, &L.peer }; mk_incl(&inc, es, 3); }
    expect(verify_cap_rooted_at(capL.tok.ch, L.peer.ch, inc.b, (uint8_t *)L.pid, L.pidl) == 0,
           "r9c1.antecedent_self_minted_chain_verifies_in_the_local_frame");
    expect(target_minted_relax(inc.b, capL.tok.ch, (uint8_t *)L.pid, L.pidl) == 0,
           "r9c1.self_minted_credential_with_target_local_relaxes_nothing");
    { const ent_t *es[] = { &capC.tok, &capC.sig, &C.peer, &L.peer }; mk_incl(&inc, es, 4); }
    expect(target_minted_relax(inc.b, capC.tok.ch, (uint8_t *)T.pid, T.pidl) == 0,
           "r9.third_party_minted_credential_relaxes_nothing_toward_the_target");
    { const ent_t *es[] = { &capT0.tok, &capT0.sig, &T.peer, &L.peer }; mk_incl(&inc, es, 4); }
    expect(verify_cap_rooted_at(capT0.tok.ch, L.peer.ch, inc.b, (uint8_t *)T.pid, T.pidl) == 0,
           "r9c5.antecedent_grantless_credential_verifies");
    expect(target_minted_relax(inc.b, capT0.tok.ch, (uint8_t *)T.pid, T.pidl) == 0,
           "r9c5.credential_with_no_grant_entry_relaxes_nothing");
    { const ent_t *es[] = { &capT.tok, &capT.sig, &T.peer }; mk_incl(&inc, es, 3); }
    cap_len = 0;
    expect(target_minted_relax(inc.b, capT.tok.ch, (uint8_t *)T.pid, T.pidl) == 0 && cap_len == 0,
           "c15.the_401_carve_out_is_contained_in_the_relaxation");

    /* ---- R6 merge_bundle: the credential resolves out of the bundle, and the local identity is
     *      a member (C20) — tested THROUGH the relaxation, which is the only consumer ---- */
    {
        buf_t envincl; const ent_t *es[] = { &C.peer }; mk_incl(&envincl, es, 1);   /* unrelated envelope member */
        memcpy(pd_gr_tab, &(const uint8_t *){ T.peer.e.b }, 8);
        memcpy(pd_gr_tab + 8, &(const uint8_t *){ T.peer.ch }, 8);
        memcpy(pd_sig_tab, &(const uint8_t *){ capT.sig.e.b }, 8);
        memcpy(pd_sig_tab + 8, &(const uint8_t *){ capT.sig.ch }, 8);
        uint8_t *bundle = merge_bundle(envincl.b, capT.tok.e.b, capT.tok.ch, 1, 1);
        expect(bundle != NULL &&
               target_minted_relax(bundle, capT.tok.ch, (uint8_t *)T.pid, T.pidl) == 1,
               "r6.credential_resolves_out_of_the_merged_bundle_with_our_identity_in_it");
        bundle = merge_bundle(envincl.b, capT.tok.e.b, capT.tok.ch, 1, 0);
        expect(bundle != NULL && target_minted_relax(bundle, capT.tok.ch, (uint8_t *)T.pid, T.pidl) == 0,
               "r6.bundle_without_the_cap_signature_is_unverifiable");
    }

    /* ---- H. R14 — the minted grants, read back from the store, asserted by VALUE (C11/C28) ---- */
    n = grant_path_for("system/validate/dispatch-outbound", 33, out);
    uint8_t *g = store_get(0, out, 0, n);
    expect(g != NULL, "r14.dispatch_outbound_own_grant_is_bound");
    uint8_t *gtd = g ? map_find(g, "data", 4) : NULL;
    uint8_t *ge = NULL;
    if (gtd) { uint8_t *gr = map_find(gtd, "grants", 6); if (gr && gr[0] == 0x81) ge = gr + 1; }
    expect(ge && arr_is_one(mf(mf(ge, "operations"), "include"), "echo"),
           "r14.operations_include_is_exactly_echo");
    expect(ge && arr_is_one(mf(mf(ge, "handlers"), "include"), "system/validate/echo"),
           "r14.handlers_include_is_exactly_the_echo_pattern");
    {
        uint8_t *ri = mf(mf(ge, "resources"), "include");
        const char *rv = "system/handler/system/validate/echo";
        expect(ri && ri[0] == 0x81 && ri[1] == 0x78 && ri[2] == strlen(rv) && memcmp(ri + 3, rv, strlen(rv)) == 0,
               "r14.resources_include_is_exactly_the_echo_handler");
    }
    expect(ge && map_find(ge, "peers", 5) == NULL, "r14.peers_is_absent_so_dimension_4_defaults_to_local");
    {
        uint8_t *gg = gtd ? map_find(gtd, "granter", 7) : NULL;
        expect(gg && gg[0] == 0x58 && gg[1] == 33 && memcmp(gg + 2, g_identity_hash, 33) == 0,
               "r14.grant_is_granted_by_our_identity");
    }
    n = grant_path_for("system/validate/echo", 20, out);
    {
        uint8_t *eg = store_get(0, out, 0, n);
        uint8_t *ed = eg ? map_find(eg, "data", 4) : NULL;
        uint8_t *egr = ed ? map_find(ed, "grants", 6) : NULL;
        expect(egr && egr[0] == 0x80, "r14.echo_own_grant_is_bound_and_empty");
    }

    /* ---- I. R10 the pure gate, on the MINTED grant. One BYPASS row PER DIMENSION, decoupled
     *      (C2), the D4 row is a credential scope naming a THIRD peer (C16), each with an
     *      antecedent through the same call (C26). ---- */
    const char *hp = "system/validate/echo", *op = "echo", *rs = "system/handler/system/validate/echo";
    uint64_t a[11];
#define GATE(HP, OP, RS, TP, TPL, HR, RX) \
    (a[0] = (uint64_t)gtd, a[1] = (uint64_t)(HP), a[2] = strlen(HP), a[3] = (uint64_t)(OP), a[4] = strlen(OP), \
     a[5] = (uint64_t)(RS), a[6] = strlen(RS), a[7] = (uint64_t)(TP), a[8] = (TPL), a[9] = (HR), a[10] = (RX), \
     check_outbound_sub_dispatch(a))
    expect(GATE(hp, op, rs, T.pid, T.pidl, 1, 0) == 1, "r10.compose_all_four_dimensions_covered_allows");
    expect(GATE("system/validate/other", op, rs, T.pid, T.pidl, 1, 0) == 0, "r10.bypass_dimension_1_handlers_refuses");
    expect(GATE(hp, "other", rs, T.pid, T.pidl, 1, 0) == 0, "r10.bypass_dimension_2_operations_refuses");
    expect(GATE(hp, op, "system/handler/system/validate/other", T.pid, T.pidl, 1, 0) == 0,
           "r10.bypass_dimension_3_resources_refuses");
    {
        cap_t capTT; mk_cap(&capTT, &T, &L, T.pid, 0);
        const ent_t *es[] = { &capTT.tok, &capTT.sig, &T.peer, &L.peer }; mk_incl(&inc, es, 4);
        uint64_t okp = target_minted_relax(inc.b, capTT.tok.ch, (uint8_t *)T.pid, T.pidl);
        uint64_t relax_T = g_relaxp;
        expect(okp == 1 && GATE(hp, op, rs, T.pid, T.pidl, 1, relax_T) == 1,
               "r10.d4_relaxation_scope_naming_the_target_allows");
    }
    expect(GATE(hp, op, rs, T.pid, T.pidl, 1, relax_C) == 0, "r10.bypass_dimension_4_relaxation_names_a_third_peer_refuses");
    expect(GATE(hp, op, rs, T.pid, T.pidl, 0, 0) == 0, "r10.ambient_foreign_target_refuses");
    expect(GATE(hp, op, rs, L.pid, L.pidl, 0, 0) == 1, "r10.ambient_local_target_allows");
    expect(GATE(hp, "other", rs, L.pid, L.pidl, 0, 0) == 0, "r10.ambient_local_bypass_dimension_2_refuses");
    expect(GATE(hp, op, rs, C.pid, C.pidl, 1, 0) == 1 && GATE(hp, op, rs, C.pid, C.pidl, 0, 0) == 0,
           "r10.the_relaxation_is_the_only_thing_that_moves_dimension_4");

    /* ---- J. end to end through serve_dispatch_outbound, against the captured socket ---- */
    char tgtT[512]; snprintf(tgtT, sizeof tgtT, "entity://%s/system/validate/echo", T.pid);
    buf_t px; int np;
    g_hello_peer_len = 0;
    { const ent_t *es[] = { &T.peer }; mk_incl(&inc, es, 1); }
    triple(&px, &np, &capT, &T, 0, 1);
    e2e(tgtT, NULL, &px, np, &inc, 0);
    expect(refused_with("invalid_params") && !emitted_execute(), "e2e.r2_credential_alone_is_400_invalid_params");
    triple(&px, &np, &capT, &T, 0, 1 | 4);
    e2e(tgtT, NULL, &px, np, &inc, 0);
    expect(refused_with("invalid_params") && !emitted_execute(), "e2e.r2_two_of_three_is_400_invalid_params");
    triple(&px, &np, &capT, &T, 0, 7);
    e2e(tgtT, NULL, &px, np, &inc, 0);
    expect(emitted_execute() && cap_has_capability_key() && pending_n == 1,
           "e2e.presented_target_minted_singular_carriers_emit_the_execute");
    /* THE INBOUND LADDER (A-ARM64-004's finding, closed 2026-10-25). The request is the COMPOSE
     * just above, the one row the PD-2 gate ALLOWS, so a refusal here can only come from the
     * inbound check. Each row changes ONE thing about the caller; the row above is the antecedent
     * through the same call, and the row after the four re-runs it to show the ladder still opens.
     * Codes are asm-x86_64's (A-ASM-019): 401 authentication_failed, 403 capability_denied. */
    g_auth = AUTH_NO_AUTHOR;
    e2e(tgtT, NULL, &px, np, &inc, 0);
    expect(refused_with("authentication_failed") && !emitted_execute() && pending_n == 0,
           "e2e.inbound_no_author_is_401_authentication_failed");
    g_auth = AUTH_BAD_ROOT_SIG;
    e2e(tgtT, NULL, &px, np, &inc, 0);
    expect(refused_with("authentication_failed") && !emitted_execute() && pending_n == 0,
           "e2e.inbound_root_signature_by_another_key_is_401_authentication_failed");
    g_auth = AUTH_NO_CAPABILITY;
    e2e(tgtT, NULL, &px, np, &inc, 0);
    expect(refused_with("capability_denied") && !emitted_execute() && pending_n == 0,
           "e2e.inbound_no_caller_capability_is_403_capability_denied");
    g_auth = AUTH_FOREIGN_ROOTED_CAP;
    e2e(tgtT, NULL, &px, np, &inc, 0);
    expect(refused_with("capability_denied") && !emitted_execute() && pending_n == 0,
           "e2e.inbound_caller_capability_not_rooted_at_us_is_403_capability_denied");
    g_auth = AUTH_OK;
    e2e(tgtT, NULL, &px, np, &inc, 0);
    expect(emitted_execute() && pending_n == 1, "e2e.inbound_antecedent_authorized_caller_still_emits");
    triple(&px, &np, &capT, &T, 1, 7);
    e2e(tgtT, NULL, &px, np, &inc, 0);
    expect(emitted_execute() && cap_has_capability_key(), "e2e.presented_target_minted_plural_carriers_emit_the_execute");
    triple(&px, &np, &capT, &T, 0, 7);
    e2e(tgtT, "other", &px, np, &inc, 0);
    expect(refused_with("capability_denied") && !emitted_execute(), "e2e.bypass_dimension_2_via_params_operation_is_403");
    e2e(tgtT, NULL, NULL, 0, &inc, 0);
    expect(refused_with("capability_denied") && !emitted_execute(), "e2e.ambient_foreign_target_is_403_capability_denied");
    e2e("system/validate/echo", NULL, NULL, 0, &inc, 0);
    expect(emitted_execute() && !cap_has_capability_key(), "e2e.r12_ambient_local_execute_carries_no_capability_field");
    {
        buf_t hd = { .n = 0 }; map(&hd, 1); txt(&hd, "peer_id"); txtn(&hd, T.pid, T.pidl);
        ent_t hp_e; mk_ent(&hp_e, "primitive/any", &hd);
        buf_t hx = { .n = 0 }; map(&hx, 1); txt(&hx, "params"); raw(&hx, &hp_e.e);
        record_hello_peer(hx.b);
    }
    e2e("system/validate/echo", NULL, NULL, 0, &inc, 0);
    expect(refused_with("capability_denied") && !emitted_execute(),
           "e2e.r11_peer_relative_target_falls_back_to_the_connection_remote");
    triple(&px, &np, &capT, &T, 0, 7);
    e2e("system/validate/echo", NULL, &px, np, &inc, 0);
    expect(emitted_execute(), "e2e.r11_peer_relative_target_with_target_minted_credential_relaxes");
    g_hello_peer_len = 0;
    triple(&px, &np, &capC, &C, 0, 7);
    e2e(tgtT, NULL, &px, np, &inc, 0);
    expect(refused_with("capability_denied") && !emitted_execute(), "e2e.third_party_minted_credential_is_403");
    {
        buf_t q = { .n = 0 };
        txt(&q, "reentry_granters"); arr(&q, 1); raw(&q, &T.peer.e);
        txt(&q, "reentry_capability"); raw(&q, &capQ.tok.e);
        txt(&q, "reentry_cap_signatures"); arr(&q, 2); raw(&q, &capQ.sig.e); raw(&q, &capQ.sig2.e);
        e2e(tgtT, NULL, &q, 3, &inc, 0);
        expect(refused_with("capability_denied") && !emitted_execute(), "e2e.co_signed_quorum_credential_is_403");
    }
    e2e(tgtT, NULL, NULL, 0, &inc, 1);
    expect(refused_with("invalid_params") && !emitted_execute(), "e2e.value_missing_is_its_own_400");
    {
        /* R5: replace the bound grant with one NOT granted by us (the C32 shape: a grant whose
         * granter is not our identity), then re-mint and confirm the antecedent */
        cap_t foreign; mk_cap(&foreign, &C, &L, NULL, 0);
        n = grant_path_for("system/validate/dispatch-outbound", 33, out);
        store_put(out, n, foreign.tok.e.b, foreign.tok.e.n);
        triple(&px, &np, &capT, &T, 0, 7);
        e2e(tgtT, NULL, &px, np, &inc, 0);
        expect(refused_with("capability_denied") && !emitted_execute(), "e2e.r5_grant_not_granted_by_us_is_403");
        static const uint8_t nodata[] = { 0xa0 };
        store_put(out, n, nodata, 1);
        e2e(tgtT, NULL, &px, np, &inc, 0);
        expect(refused_with("capability_denied") && !emitted_execute(), "e2e.r5_grant_with_no_data_is_403");
        mint_own_grant("system/validate/dispatch-outbound", 33, 1);
        e2e(tgtT, NULL, &px, np, &inc, 0);
        expect(emitted_execute(), "e2e.r5_antecedent_after_re_minting_the_grant_emits");
    }

    printf("pd2-test: CASES %d\n", n_cases);
    printf("-- %d pass, %d fail --\n", n_cases - n_fail, n_fail);
    return n_fail ? 1 : 0;
}
