/* pd2-test.c — the LOCAL PD-2 suite for the riscv64 peer (recipe R16; 0.8.2.25 → 0.8.2.31 sweep).
 *
 * THIS IS THE ONLY THING THAT MEASURES THE RULE. §1.4's outbound sub-dispatch gate has no
 * wire-observable surface — §6.8: "the defect is wire-invisible, because both readings produce a
 * well-formed response and differ only in which authority was consulted" — and the pinned
 * 778-check set declares exactly ONE check on this seam (dispatch_outbound_reentry, the positive
 * arm). Deleting this suite does not turn a census number red; it silently stops measuring a
 * security rule. run-s2.sh therefore reads BOTH its exit code and its self-counted case total
 * against a floor (recipe C10: an exit code catches a case that BREAKS, a floor catches a case
 * that is DELETED — neither alone is enough).
 *
 * WHAT IT LINKS. dispatch.o + cbor.o + typestore.o (the peer's own code, unmodified), the REAL
 * riscv64 codec (content hashes, Ed25519, peer-id format — the chain walk cannot be exercised
 * against stubs), and tools/pd2-support.s in place of host.s (whose `main` would collide). Every
 * function under test is called directly, and the dispatch-outbound handler itself is driven
 * in-process through `dispatch()` with write_all CAPTURING the frames it would have sent.
 *
 * FIXTURES. Four identities: L (this peer), T (the target), C (a THIRD peer — neither target nor
 * local; recipe lesson: on four swept peers the root check was otherwise unmeasured), and A (an
 * inbound author). ⚠ The flat-memory layout trap that cost wasm-wat its first run (lengths stored
 * inside their own hash, entities overlapping) cannot recur here: every hash, length and entity
 * below lives in its OWN struct field.
 *
 * Every refusal row carries a POSITIVE ANTECEDENT through the same call (recipe C26): a predicate
 * that refuses everything passes every refusal row, and only the antecedent tells the two apart.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* ---- the codec C-ABI (the real riscv64 .so) ---- */
int32_t ec_content_hash(const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);
int32_t ec_peerid_format(uint64_t, uint64_t, const uint8_t *, size_t, uint8_t *, size_t, size_t *);
int32_t ec_ed25519_sign(const uint8_t *, const uint8_t *, size_t, uint8_t *);
int32_t ec_ed25519_seed_to_pubkey(const uint8_t *, uint8_t *);

/* ---- pd2-support.s ---- */
extern uint8_t g_seed[64], g_pubkey[64], g_peerid[128];
extern uint64_t g_peerid_len;
extern uint8_t cap_buf[];
extern uint64_t cap_len;

/* ---- dispatch.o (the peer, unmodified) ---- */
extern uint8_t b_req[];
extern uint8_t g_identity_hash[];
extern uint64_t g_relaxp, g_hello_peer_len, pending_n;
extern uint8_t g_gr_tab[], g_sig_tab[];
extern void peer_bootstrap(void);
extern void seed_dispatch_entities(void);
extern void dispatch(void);
extern void record_hello_peer(const uint8_t *exec);
extern uint64_t peer_relative_of(const uint8_t *, uint64_t, uint8_t *);
extern void extract_peer_of(const uint8_t *, uint64_t, uint8_t *, uint64_t *);
extern uint64_t grant_path_for(const uint8_t *, uint64_t, uint8_t *);
extern const uint8_t *ent_ch(const uint8_t *);
extern uint64_t ent_list_field(const uint8_t *pd, const char *pk, uint64_t pkl, const char *sk,
                               uint64_t skl, uint8_t *tab, uint64_t cap);
extern uint8_t *merge_bundle(const uint8_t *incl, const uint8_t *cap, const uint8_t *capch,
                             uint64_t ngr, uint64_t nsig);
extern uint64_t verify_cap_rooted_at(const uint8_t *cap, const uint8_t *author, const uint8_t *incl,
                                     const uint8_t *rootpid, uint64_t rootpidl);
extern uint64_t target_minted_relax(const uint8_t *bundle, const uint8_t *capch,
                                    const uint8_t *tp, uint64_t tpl);
extern uint64_t check_outbound_sub_dispatch(const uint8_t *gd, const uint64_t *args,
                                            uint64_t haverelax, const uint8_t *relax);
extern const uint8_t *included_find_by_key(const uint8_t *incl, const uint8_t *key);
extern uint8_t *store_get(uint64_t unused0, const uint8_t *path, uint64_t unused2, uint64_t len);
extern void store_put(const uint8_t *path, uint64_t len, const uint8_t *blob, uint64_t blen);
extern void store_delete(const uint8_t *path, uint64_t len);
extern uint64_t is_revoked(const uint8_t *h);

static int pass = 0, fail = 0;
#define CHECK(cond, name) do { if (cond) { pass++; printf("PASS %s\n", name); } \
    else { fail++; printf("FAIL %s\n", name); } } while (0)

/* ======================= a small canonical-CBOR writer ======================= */
typedef struct { uint8_t *b; size_t n; } W;
static void wb(W *w, uint8_t x) { w->b[w->n++] = x; }
static void whead(W *w, int major, uint64_t n) {
    if (n < 24) wb(w, (uint8_t)((major << 5) | n));
    else if (n < 256) { wb(w, (uint8_t)((major << 5) | 24)); wb(w, (uint8_t)n); }
    else if (n < 65536) { wb(w, (uint8_t)((major << 5) | 25)); wb(w, (uint8_t)(n >> 8)); wb(w, (uint8_t)n); }
    else { fprintf(stderr, "whead: too large\n"); abort(); }
}
static void wraw(W *w, const void *p, size_t n) { memcpy(w->b + w->n, p, n); w->n += n; }
static void wtext(W *w, const char *s) { size_t n = strlen(s); whead(w, 3, n); wraw(w, s, n); }
static void wtextn(W *w, const uint8_t *s, size_t n) { whead(w, 3, n); wraw(w, s, n); }
static void wbytes(W *w, const uint8_t *p, size_t n) { whead(w, 2, n); wraw(w, p, n); }
static void wmap(W *w, uint64_t n) { whead(w, 5, n); }
static void warr(W *w, uint64_t n) { whead(w, 4, n); }
static void wuint(W *w, uint64_t v) { whead(w, 0, v); }
static void wscope1(W *w, const char *elem) {          /* {include:[elem]} */
    wmap(w, 1); wtext(w, "include"); warr(w, 1); wtext(w, elem);
}

/* ======================= a small CBOR reader (for captured frames) ======================= */
static const uint8_t *rhead(const uint8_t *p, int *major, uint64_t *arg) {
    uint8_t b = *p++; int ai = b & 31; *major = b >> 5;
    if (ai < 24) *arg = (uint64_t)ai;
    else if (ai == 24) *arg = *p++;
    else if (ai == 25) { *arg = ((uint64_t)p[0] << 8) | p[1]; p += 2; }
    else if (ai == 26) { *arg = ((uint64_t)p[0] << 24) | ((uint64_t)p[1] << 16) | ((uint64_t)p[2] << 8) | p[3]; p += 4; }
    else { uint64_t v = 0; for (int i = 0; i < 8; i++) v = (v << 8) | p[i]; *arg = v; p += 8; }
    return p;
}
static const uint8_t *rskip(const uint8_t *p) {
    int m; uint64_t a; p = rhead(p, &m, &a);
    if (m == 2 || m == 3) return p + a;
    if (m == 4) { for (uint64_t i = 0; i < a; i++) p = rskip(p); return p; }
    if (m == 5) { for (uint64_t i = 0; i < 2 * a; i++) p = rskip(p); return p; }
    if (m == 6) return rskip(p);
    return p;
}
static const uint8_t *rfind(const uint8_t *map, const char *key) {
    int m; uint64_t n; const uint8_t *p = rhead(map, &m, &n);
    if (m != 5) return NULL;
    size_t kl = strlen(key);
    for (uint64_t i = 0; i < n; i++) {
        int km; uint64_t klen; const uint8_t *kb = rhead(p, &km, &klen);
        const uint8_t *v = kb + klen;
        if (km == 3 && klen == kl && memcmp(kb, key, kl) == 0) return v;
        p = rskip(v);
    }
    return NULL;
}

/* ======================= identities ======================= */
typedef struct {
    uint8_t seed[32], pub[32];
    uint8_t pid[128]; size_t pidlen;
    uint8_t data[96]; size_t datalen;
    uint8_t ih[33];                 /* identity hash = content_hash(system/peer, data) */
    uint8_t ent[256]; size_t entlen; /* the system/peer entity */
} Peer;

static void ent_build(uint8_t *out, size_t *outlen, const char *type, const uint8_t *data,
                      size_t dlen, const uint8_t *ch) {
    W w = { out, 0 };
    wmap(&w, 3); wtext(&w, "data"); wraw(&w, data, dlen);
    wtext(&w, "type"); wtext(&w, type);
    wtext(&w, "content_hash"); wbytes(&w, ch, 33);
    *outlen = w.n;
}

static void mkpeer(Peer *p, uint8_t seedbyte) {
    memset(p, 0, sizeof(*p));
    memset(p->seed, seedbyte, 32);
    ec_ed25519_seed_to_pubkey(p->seed, p->pub);
    ec_peerid_format(1, 0, p->pub, 32, p->pid, sizeof(p->pid), &p->pidlen);
    W w = { p->data, 0 };
    wmap(&w, 2); wtext(&w, "key_type"); wtext(&w, "ed25519");
    wtext(&w, "public_key"); wbytes(&w, p->pub, 32);
    p->datalen = w.n;
    ec_content_hash((const uint8_t *)"system/peer", 11, p->data, p->datalen, p->ih);
    ent_build(p->ent, &p->entlen, "system/peer", p->data, p->datalen, p->ih);
}

/* ======================= capability tokens ======================= */
typedef struct {
    uint8_t data[1024]; size_t datalen;
    uint8_t ch[33];
    uint8_t ent[1400]; size_t entlen;
    uint8_t sig_data[256]; size_t sig_datalen;   /* the FIRST signature */
    uint8_t sig_ch[33];
    uint8_t sig_ent[512]; size_t sig_entlen;
    uint8_t sig2_data[256]; size_t sig2_datalen; /* a second co-signature (quorum) */
    uint8_t sig2_ch[33];
    uint8_t sig2_ent[512]; size_t sig2_entlen;
} Tok;

static void mksig(const Peer *signer, const uint8_t *target, uint8_t *data, size_t *dlen,
                  uint8_t *ch, uint8_t *ent, size_t *entlen) {
    uint8_t sig[64];
    ec_ed25519_sign(signer->seed, target, 33, sig);
    W w = { data, 0 };
    wmap(&w, 4);
    wtext(&w, "signer"); wbytes(&w, signer->ih, 33);
    wtext(&w, "target"); wbytes(&w, target, 33);
    wtext(&w, "algorithm"); wtext(&w, "ed25519");
    wtext(&w, "signature"); wbytes(&w, sig, 64);
    *dlen = w.n;
    ec_content_hash((const uint8_t *)"system/signature", 16, data, *dlen, ch);
    ent_build(ent, entlen, "system/signature", data, *dlen, ch);
}

/* The scaffold-shaped grant entry: handlers/resources/operations naming echo, and optionally a
 * `peers` scope (peers_elem) — canonical key order peers(5) < handlers(8) < resources(9) <
 * operations(10). ngrants == 0 writes an EMPTY grants array. */
static void wgrants(W *w, int ngrants, const char *peers_elem) {
    wtext(w, "grants");
    if (ngrants == 0) { warr(w, 0); return; }
    warr(w, 1);
    wmap(w, peers_elem ? 4 : 3);
    if (peers_elem) { wtext(w, "peers"); wscope1(w, peers_elem); }
    wtext(w, "handlers"); wscope1(w, "system/validate/echo");
    wtext(w, "resources"); wscope1(w, "system/handler/system/validate/echo");
    wtext(w, "operations"); wscope1(w, "echo");
}

/* single-signature token: granter G, grantee E (created_at = g_created, so two otherwise
 * identical fixtures can be given DISTINCT hashes) */
static uint64_t g_created = 1000;
static void mktok(Tok *t, const Peer *granter, const uint8_t *grantee_ih, int ngrants,
                  const char *peers_elem) {
    memset(t, 0, sizeof(*t));
    W w = { t->data, 0 };
    wmap(&w, 4);
    wgrants(&w, ngrants, peers_elem);
    wtext(&w, "grantee"); wbytes(&w, grantee_ih, 33);
    wtext(&w, "granter"); wbytes(&w, granter->ih, 33);
    wtext(&w, "created_at"); wuint(&w, g_created);
    t->datalen = w.n;
    ec_content_hash((const uint8_t *)"system/capability/token", 23, t->data, t->datalen, t->ch);
    ent_build(t->ent, &t->entlen, "system/capability/token", t->data, t->datalen, t->ch);
    mksig(granter, t->ch, t->sig_data, &t->sig_datalen, t->sig_ch, t->sig_ent, &t->sig_entlen);
}

/* K-of-N (2-of-2) quorum root co-signed by S1 and S2 */
static void mkquorum(Tok *t, const Peer *s1, const Peer *s2, const uint8_t *grantee_ih) {
    memset(t, 0, sizeof(*t));
    W w = { t->data, 0 };
    wmap(&w, 4);
    wgrants(&w, 1, NULL);
    wtext(&w, "grantee"); wbytes(&w, grantee_ih, 33);
    wtext(&w, "granter");
    wmap(&w, 2);
    wtext(&w, "signers"); warr(&w, 2); wbytes(&w, s1->ih, 33); wbytes(&w, s2->ih, 33);
    wtext(&w, "threshold"); wuint(&w, 2);
    wtext(&w, "created_at"); wuint(&w, 1000);
    t->datalen = w.n;
    ec_content_hash((const uint8_t *)"system/capability/token", 23, t->data, t->datalen, t->ch);
    ent_build(t->ent, &t->entlen, "system/capability/token", t->data, t->datalen, t->ch);
    mksig(s1, t->ch, t->sig_data, &t->sig_datalen, t->sig_ch, t->sig_ent, &t->sig_entlen);
    mksig(s2, t->ch, t->sig2_data, &t->sig2_datalen, t->sig2_ch, t->sig2_ent, &t->sig2_entlen);
}

/* an `included`-shaped map {hash: entity, ...} */
typedef struct { uint8_t b[16384]; size_t n; } Incl;
typedef struct { const uint8_t *ch; const uint8_t *ent; size_t entlen; } Member;
static void mkincl(Incl *in, const Member *m, int nm) {
    W w = { in->b, 0 };
    wmap(&w, (uint64_t)nm);
    for (int i = 0; i < nm; i++) { wbytes(&w, m[i].ch, 33); wraw(&w, m[i].ent, m[i].entlen); }
    in->n = w.n;
}

static Peer L, T, C, A;

/* ======================= driving the dispatch-outbound handler ======================= */
/* The dispatch-outbound EXECUTE, as the validator frames it. cred: 0 none, 1 full singular triple,
 * 2 capability only (partial), 3 full PLURAL triple. target_rel: a peer-relative target. */
typedef struct {
    int cred; const Tok *tok; const Peer *granter;
    const char *target;      /* full target spelling */
    const char *op;          /* params.operation, or NULL for the default */
    int omit_value;
} DoReq;

/* THE INBOUND CALLER. Since 2026-10-25 serve_dispatch_outbound runs the §5.2 ladder (depth, 401
 * auth, 403 caller capability) before anything else, as asm-x86_64 and wasm-wat do, so every
 * request is AUTHORED by the validator's identity T, signed by T over root.content_hash, and
 * carries a session capability L→T (granted by us, the shape §4.4 issues at connect). g_auth
 * selects one defect at a time for the h_inbound_* rows; AUTH_OK is every other handler row's
 * positive antecedent, because every one of them runs through the same ladder. */
enum { AUTH_OK, AUTH_NO_AUTHOR, AUTH_BAD_ROOT_SIG, AUTH_NO_CAPABILITY, AUTH_FOREIGN_ROOTED_CAP };
static int g_auth = AUTH_OK;
static Tok g_sess, g_sess_foreign;      /* L→T (ours) and C→T (rooted at a third peer) */
static void mksess(Tok *t, const Peer *granter, const Peer *grantee) {
    memset(t, 0, sizeof(*t));
    W w = { t->data, 0 };
    wmap(&w, 4);
    wtext(&w, "grants"); warr(&w, 1); wmap(&w, 3);
    wtext(&w, "handlers"); wscope1(&w, "*");
    wtext(&w, "resources"); wscope1(&w, "*");
    wtext(&w, "operations"); wscope1(&w, "*");
    wtext(&w, "grantee"); wbytes(&w, grantee->ih, 33);
    wtext(&w, "granter"); wbytes(&w, granter->ih, 33);
    wtext(&w, "created_at"); wuint(&w, g_created++);
    t->datalen = w.n;
    ec_content_hash((const uint8_t *)"system/capability/token", 23, t->data, t->datalen, t->ch);
    ent_build(t->ent, &t->entlen, "system/capability/token", t->data, t->datalen, t->ch);
    mksig(granter, t->ch, t->sig_data, &t->sig_datalen, t->sig_ch, t->sig_ent, &t->sig_entlen);
}

static uint8_t g_frame_tmp[65536];
static void build_dispatch_req(const DoReq *r) {
    uint8_t pd[16384]; W w = { pd, 0 };
    int n = 1 + (r->omit_value ? 0 : 1) + (r->op ? 1 : 0)
          + (r->cred == 1 || r->cred == 3 ? 3 : (r->cred == 2 ? 1 : 0));
    wmap(&w, (uint64_t)n);
    if (!r->omit_value) { wtext(&w, "value"); wmap(&w, 1); wtext(&w, "v"); wuint(&w, 1); }
    wtext(&w, "target"); wtext(&w, r->target);
    if (r->op) { wtext(&w, "operation"); wtext(&w, r->op); }
    if (r->cred == 1 || r->cred == 3) {
        if (r->cred == 1) {
            wtext(&w, "reentry_granter"); wraw(&w, r->granter->ent, r->granter->entlen);
        } else {
            wtext(&w, "reentry_granters"); warr(&w, 1); wraw(&w, r->granter->ent, r->granter->entlen);
        }
        wtext(&w, "reentry_capability"); wraw(&w, r->tok->ent, r->tok->entlen);
        if (r->cred == 1) {
            wtext(&w, "reentry_cap_signature"); wraw(&w, r->tok->sig_ent, r->tok->sig_entlen);
        } else {
            wtext(&w, "reentry_cap_signatures"); warr(&w, 1); wraw(&w, r->tok->sig_ent, r->tok->sig_entlen);
        }
    } else if (r->cred == 2) {
        wtext(&w, "reentry_capability"); wraw(&w, r->tok->ent, r->tok->entlen);
    }
    size_t pdlen = w.n;
    uint8_t pch[33];
    ec_content_hash((const uint8_t *)"primitive/any", 13, pd, pdlen, pch);
    uint8_t pent[17000]; size_t pentlen;
    ent_build(pent, &pentlen, "primitive/any", pd, pdlen, pch);
    /* exec data {uri, author, params, operation, request_id} */
    char uri[256];
    snprintf(uri, sizeof(uri), "entity://%.*s/system/validate/dispatch-outbound", (int)L.pidlen, L.pid);
    const Tok *sess = g_auth == AUTH_FOREIGN_ROOTED_CAP ? &g_sess_foreign : &g_sess;
    int with_author = g_auth != AUTH_NO_AUTHOR, with_cap = g_auth != AUTH_NO_CAPABILITY;
    W e = { g_frame_tmp, 0 };
    wmap(&e, (uint64_t)(4 + with_author + with_cap));
    wtext(&e, "uri"); wtext(&e, uri);
    if (with_author) { wtext(&e, "author"); wbytes(&e, T.ih, 33); }
    wtext(&e, "params"); wraw(&e, pent, pentlen);
    wtext(&e, "operation"); wtext(&e, "dispatch");
    if (with_cap) { wtext(&e, "capability"); wbytes(&e, sess->ch, 33); }
    wtext(&e, "request_id"); wtext(&e, "d1");
    uint8_t ech[33];
    ec_content_hash((const uint8_t *)"system/protocol/execute", 23, g_frame_tmp, e.n, ech);
    uint8_t rootent[20000]; size_t rootlen;
    ent_build(rootent, &rootlen, "system/protocol/execute", g_frame_tmp, e.n, ech);
    /* the root signature: by T, or (AUTH_BAD_ROOT_SIG) by C's key under T's name */
    uint8_t rs_data[256], rs_ch[33], rs_ent[512]; size_t rs_dlen, rs_elen;
    if (g_auth == AUTH_BAD_ROOT_SIG) {
        Peer forged = T; memcpy(forged.seed, C.seed, 32);
        mksig(&forged, ech, rs_data, &rs_dlen, rs_ch, rs_ent, &rs_elen);
    } else mksig(&T, ech, rs_data, &rs_dlen, rs_ch, rs_ent, &rs_elen);
    W env = { b_req, 0 };
    wmap(&env, 2);
    wtext(&env, "root"); wraw(&env, rootent, rootlen);
    wtext(&env, "included"); wmap(&env, 5);
    wbytes(&env, T.ih, 33); wraw(&env, T.ent, T.entlen);
    wbytes(&env, L.ih, 33); wraw(&env, L.ent, L.entlen);
    wbytes(&env, sess->ch, 33); wraw(&env, sess->ent, sess->entlen);
    wbytes(&env, sess->sig_ch, 33); wraw(&env, sess->sig_ent, sess->sig_entlen);
    wbytes(&env, rs_ch, 33); wraw(&env, rs_ent, rs_elen);
}

typedef struct { int ok; const uint8_t *root; const uint8_t *data; char type[64]; uint64_t status; char code[64]; } Frame;
static Frame first_frame(void) {
    Frame f; memset(&f, 0, sizeof(f));
    if (cap_len == (uint64_t)-1 || cap_len < 5) return f;
    const uint8_t *env = cap_buf + 4;
    f.root = rfind(env, "root");
    if (!f.root) return f;
    const uint8_t *ty = rfind(f.root, "type");
    if (ty) { int m; uint64_t n; const uint8_t *s = rhead(ty, &m, &n);
              if (n < sizeof(f.type)) { memcpy(f.type, s, n); f.type[n] = 0; } }
    f.data = rfind(f.root, "data");
    if (!f.data) return f;
    const uint8_t *st = rfind(f.data, "status");
    if (st) { int m; rhead(st, &m, &f.status); }
    const uint8_t *res = rfind(f.data, "result");
    if (res) { const uint8_t *rd = rfind(res, "data");
               if (rd) { const uint8_t *cd = rfind(rd, "code");
                         if (cd) { int m; uint64_t n; const uint8_t *s = rhead(cd, &m, &n);
                                   if (n < sizeof(f.code)) { memcpy(f.code, s, n); f.code[n] = 0; } } } }
    f.ok = 1;
    return f;
}
static Frame drive(const DoReq *r) {
    build_dispatch_req(r);
    cap_len = 0;
    pending_n = 0;
    dispatch();
    return first_frame();
}
static int is_err(const Frame *f, uint64_t st, const char *code) {
    return f->ok && strcmp(f->type, "system/protocol/execute/response") == 0 && f->status == st &&
           strcmp(f->code, code) == 0;
}
static int is_outbound(const Frame *f) {
    return f->ok && strcmp(f->type, "system/protocol/execute") == 0;
}
static int outbound_has_cap(const Frame *f) { return f->data && rfind(f->data, "capability") != NULL; }
static int outbound_op_is(const Frame *f, const char *op) {
    const uint8_t *o = f->data ? rfind(f->data, "operation") : NULL;
    if (!o) return 0; int m; uint64_t n; const uint8_t *s = rhead(o, &m, &n);
    return n == strlen(op) && memcmp(s, op, n) == 0;
}

/* the scaffold grant's canonical store key */
static size_t grant_key(uint8_t *out) {
    size_t n = 0; out[n++] = '/'; memcpy(out + n, L.pid, L.pidlen); n += L.pidlen; out[n++] = '/';
    const char *s = "system/capability/grants/system/validate/dispatch-outbound";
    memcpy(out + n, s, strlen(s)); n += strlen(s); return n;
}

static int text_array_is(const uint8_t *scope, const char *only) {   /* {include:[only]} exactly */
    const uint8_t *inc = scope ? rfind(scope, "include") : NULL;
    if (!inc) return 0; int m; uint64_t n; const uint8_t *p = rhead(inc, &m, &n);
    if (m != 4 || n != 1) return 0;
    uint64_t l; p = rhead(p, &m, &l);
    return m == 3 && l == strlen(only) && memcmp(p, only, l) == 0;
}

int main(void) {
    mkpeer(&L, 0x11); mkpeer(&T, 0x22); mkpeer(&C, 0x33); mkpeer(&A, 0x44);
    memcpy(g_seed, L.seed, 32); memcpy(g_pubkey, L.pub, 32);
    memcpy(g_peerid, L.pid, L.pidlen); g_peerid_len = L.pidlen;
    peer_bootstrap();
    CHECK(memcmp(g_identity_hash, L.ih, 33) == 0, "fixture.identity_hash_matches_peer_bootstrap");
    seed_dispatch_entities();
    mksess(&g_sess, &L, &T);            /* the inbound caller's authority (ours, to T) */
    mksess(&g_sess_foreign, &C, &T);    /* the same shape rooted at a THIRD peer */
    char tgt_T[256], tgt_C[256];
    snprintf(tgt_T, sizeof(tgt_T), "entity://%.*s/system/validate/echo", (int)T.pidlen, T.pid);
    snprintf(tgt_C, sizeof(tgt_C), "entity://%.*s/system/validate/echo", (int)C.pidlen, C.pid);
    uint8_t out[1024]; uint64_t n;

    printf("-- R3 peer_relative_of (C1/C18: schemed authority unconditional, absolute segment conditional) --\n");
    n = peer_relative_of((const uint8_t *)tgt_T, strlen(tgt_T), out);
    CHECK(n == 20 && memcmp(out, "system/validate/echo", 20) == 0, "r3_scheme_and_peer_authority_are_stripped");
    { const char *u = "entity://not-a-peer-id/system/tree";
      n = peer_relative_of((const uint8_t *)u, strlen(u), out);
      CHECK(n == 11 && memcmp(out, "system/tree", 11) == 0, "r3_scheme_and_non_peer_id_authority_are_stripped"); }
    { const char *u = "/system/tree";
      n = peer_relative_of((const uint8_t *)u, strlen(u), out);
      CHECK(n == 11 && memcmp(out, "system/tree", 11) == 0, "r3_non_peer_id_first_segment_is_not_stripped"); }
    { char u[256]; snprintf(u, sizeof(u), "/%.*s/system/tree", (int)T.pidlen, T.pid);
      n = peer_relative_of((const uint8_t *)u, strlen(u), out);
      CHECK(n == 11 && memcmp(out, "system/tree", 11) == 0, "r3_absolute_peer_id_first_segment_is_stripped"); }
    { const char *u = "system/protocol/connect";
      n = peer_relative_of((const uint8_t *)u, strlen(u), out);
      CHECK(n == 23 && memcmp(out, u, 23) == 0, "r3_peer_relative_is_itself"); }

    printf("-- R4 grant_path_for (both spellings, one key) --\n");
    { uint8_t o1[512], o2[512], o3[512]; char abs[256];
      const char *rel = "system/validate/dispatch-outbound";
      snprintf(abs, sizeof(abs), "/%.*s/%s", (int)L.pidlen, L.pid, rel);
      uint64_t n1 = grant_path_for((const uint8_t *)rel, strlen(rel), o1);
      uint64_t n2 = grant_path_for((const uint8_t *)abs, strlen(abs), o2);
      const char *want = "system/capability/grants/system/validate/dispatch-outbound";
      CHECK(n1 == strlen(want) && memcmp(o1, want, n1) == 0, "r4_relative_pattern_key");
      CHECK(n1 == n2 && memcmp(o1, o2, n1) == 0, "r4_absolute_local_pattern_does_not_double_the_peer_segment");
      char fabs[256]; snprintf(fabs, sizeof(fabs), "/%.*s/%s", (int)T.pidlen, T.pid, rel);
      uint64_t n3 = grant_path_for((const uint8_t *)fabs, strlen(fabs), o3);
      CHECK(!(n3 == n1 && memcmp(o3, o1, n1) == 0), "r4_foreign_prefix_is_not_tolerated"); }

    printf("-- R11 extract_peer_of --\n");
    { uint8_t tp[128]; uint64_t tpl = 0;
      extract_peer_of((const uint8_t *)tgt_T, strlen(tgt_T), tp, &tpl);
      CHECK(tpl == T.pidlen && memcmp(tp, T.pid, tpl) == 0, "r11_schemed_target_peer");
      extract_peer_of((const uint8_t *)"system/validate/echo", 20, tp, &tpl);
      CHECK(tpl == L.pidlen && memcmp(tp, L.pid, tpl) == 0, "r11_peer_relative_answers_local");
      extract_peer_of((const uint8_t *)"/system/tree", 12, tp, &tpl);
      CHECK(tpl == L.pidlen && memcmp(tp, L.pid, tpl) == 0, "r11_absolute_non_peer_id_answers_local"); }

    /* the credentials */
    static Tok tT, tTpeersC, tTpeersT, tC, tL, tQ, tQlocal, tTbad, tTelse, tTnog, tTunres, tTrev;
    mktok(&tT, &T, L.ih, 1, NULL);                 /* T-minted, granted to L, no peers: THE reentry shape */
    { /* T-minted whose own peers scope names a THIRD peer C (C16) */
      char pc[160]; snprintf(pc, sizeof(pc), "%.*s", (int)C.pidlen, C.pid);
      mktok(&tTpeersC, &T, L.ih, 1, pc); }
    { char pt[160]; snprintf(pt, sizeof(pt), "%.*s", (int)T.pidlen, T.pid);
      mktok(&tTpeersT, &T, L.ih, 1, pt); }
    mktok(&tC, &C, L.ih, 1, NULL);                 /* minted by a THIRD peer, granted to L */
    mktok(&tL, &L, L.ih, 1, NULL);                 /* SELF-minted (C4) */
    mkquorum(&tQ, &L, &T, L.ih);                   /* 2-of-2 {L,T}, both signed (R8's co-signed root) */
    mkquorum(&tQlocal, &L, &T, A.ih);              /* the same quorum granted to an inbound author */
    mktok(&tTbad, &T, L.ih, 1, NULL);
    tTbad.sig_data[tTbad.sig_datalen - 1] ^= 0x01;  /* forge the signature byte... */
    ec_content_hash((const uint8_t *)"system/signature", 16, tTbad.sig_data, tTbad.sig_datalen, tTbad.sig_ch);
    ent_build(tTbad.sig_ent, &tTbad.sig_entlen, "system/signature", tTbad.sig_data, tTbad.sig_datalen, tTbad.sig_ch);
    mktok(&tTelse, &T, C.ih, 1, NULL);             /* granted to SOMEONE ELSE */
    mktok(&tTnog, &T, L.ih, 0, NULL);              /* no grant entries */
    { uint8_t ghost[33]; memset(ghost, 0x5a, 33); ghost[0] = 0;
      mktok(&tTunres, &T, ghost, 1, NULL); }       /* grantee resolves to nothing (C15) */
    g_created = 1001;
    mktok(&tTrev, &T, L.ih, 1, NULL);              /* its OWN hash, so revoking it revokes nothing else */
    g_created = 1000;

    printf("-- R1 ent_list_field (plural first, singular fallback, absent never shorter) --\n");
    { uint8_t pd[8192]; W w = { pd, 0 };
      wmap(&w, 6);
      wtext(&w, "two_good"); warr(&w, 2); wraw(&w, T.ent, T.entlen); wraw(&w, C.ent, C.entlen);
      wtext(&w, "empty"); warr(&w, 0);
      wtext(&w, "good_bad"); warr(&w, 2); wraw(&w, T.ent, T.entlen); wuint(&w, 7);
      wtext(&w, "notarr"); wraw(&w, T.ent, T.entlen);
      wtext(&w, "single"); wraw(&w, C.ent, C.entlen);
      wtext(&w, "single_bad"); wtext(&w, "x");
      uint8_t tab[256];
      CHECK(ent_list_field(pd, "two_good", 8, "single", 6, tab, 8) == 2 &&
            memcmp(*(uint8_t **)(tab + 24), C.ih, 33) == 0, "r1_plural_two_members_in_order");
      CHECK(ent_list_field(pd, "absent_plural", 13, "single", 6, tab, 8) == 1 &&
            memcmp(*(uint8_t **)(tab + 8), C.ih, 33) == 0, "r1_singular_fallback_is_a_list_of_one");
      CHECK(ent_list_field(pd, "two_good", 8, "single", 6, tab, 1) == 0, "r1_over_capacity_is_absent");
      CHECK(ent_list_field(pd, "empty", 5, "single", 6, tab, 8) == 0, "r1_empty_array_is_absent_not_fallback");
      CHECK(ent_list_field(pd, "good_bad", 8, "single", 6, tab, 8) == 0, "r1_one_good_one_bad_is_absent_never_shorter");
      CHECK(ent_list_field(pd, "notarr", 6, "single", 6, tab, 8) == 0, "r1_plural_not_an_array_is_absent");
      CHECK(ent_list_field(pd, "nope", 4, "single_bad", 10, tab, 8) == 0, "r1_singular_that_does_not_decode_is_absent");
      CHECK(ent_list_field(pd, "nope", 4, "nope2", 5, tab, 8) == 0, "r1_both_keys_absent"); }

    /* a bundle helper: credential tok, granters, sigs, with an envelope `included` */
    #define BUNDLE(tok, gr, s1, s2) ({ \
        uint8_t *tabg = g_gr_tab, *tabs = g_sig_tab; \
        *(const uint8_t **)(tabg + 0) = (gr)->ent; *(const uint8_t **)(tabg + 8) = (gr)->ih; \
        uint64_t ns = 0; \
        if (s1) { *(const uint8_t **)(tabs + 0) = (s1)->ent; *(const uint8_t **)(tabs + 8) = (s1)->ch; ns = 1; } \
        if (s2) { *(const uint8_t **)(tabs + 16) = (s2)->ent; *(const uint8_t **)(tabs + 24) = (s2)->ch; ns = 2; } \
        merge_bundle(NULL, (tok)->ent, (tok)->ch, 1, ns); })
    typedef struct { const uint8_t *ent; const uint8_t *ch; } SigRef;
    SigRef sT = { tT.sig_ent, tT.sig_ch };

    printf("-- R6 merge_bundle (credential + granters + signatures + OUR identity, keyed by hash) --\n");
    { uint8_t *b = BUNDLE(&tT, &T, &sT, (SigRef *)NULL);
      CHECK(b && included_find_by_key(b, tT.ch) != NULL, "r6_credential_resolves_from_the_bundle");
      CHECK(b && included_find_by_key(b, T.ih) != NULL, "r6_granter_resolves_from_the_bundle");
      CHECK(b && included_find_by_key(b, L.ih) != NULL, "r6_c20_own_identity_is_a_bundle_member");
      CHECK(b && verify_cap_rooted_at(tT.ch, L.ih, b, T.pid, T.pidlen) == 0, "r6_antecedent_full_bundle_verifies");
      uint8_t *b2 = BUNDLE(&tT, &T, (SigRef *)NULL, (SigRef *)NULL);
      CHECK(b2 && verify_cap_rooted_at(tT.ch, L.ih, b2, T.pid, T.pidlen) != 0, "r6_signature_dropped_chain_unverifiable");
      /* the envelope half is merged VERBATIM */
      Incl env; Member m[1] = { { C.ih, C.ent, C.entlen } }; mkincl(&env, m, 1);
      *(const uint8_t **)(g_gr_tab + 0) = T.ent; *(const uint8_t **)(g_gr_tab + 8) = T.ih;
      *(const uint8_t **)(g_sig_tab + 0) = tT.sig_ent; *(const uint8_t **)(g_sig_tab + 8) = tT.sig_ch;
      uint8_t *b3 = merge_bundle(env.b, tT.ent, tT.ch, 1, 1);
      CHECK(b3 && included_find_by_key(b3, C.ih) != NULL && included_find_by_key(b3, tT.ch) != NULL,
            "r6_envelope_included_is_carried_into_the_bundle"); }

    printf("-- R7 verify_cap_rooted_at (both arms; and a THIRD peer's root) --\n");
    { uint8_t *b = BUNDLE(&tT, &T, &sT, (SigRef *)NULL);
      CHECK(verify_cap_rooted_at(tT.ch, L.ih, b, T.pid, T.pidlen) == 0, "r7_target_minted_root_ACCEPTED_in_target_frame");
      CHECK(verify_cap_rooted_at(tT.ch, L.ih, b, L.pid, L.pidlen) == 403, "r7_target_minted_root_REFUSED_in_local_frame");
      SigRef sL = { tL.sig_ent, tL.sig_ch };
      uint8_t *bl = BUNDLE(&tL, &L, &sL, (SigRef *)NULL);
      CHECK(verify_cap_rooted_at(tL.ch, L.ih, bl, L.pid, L.pidlen) == 0, "r7_self_minted_root_ACCEPTED_in_local_frame");
      SigRef sC = { tC.sig_ent, tC.sig_ch };
      uint8_t *bc = BUNDLE(&tC, &C, &sC, (SigRef *)NULL);
      CHECK(verify_cap_rooted_at(tC.ch, L.ih, bc, C.pid, C.pidlen) == 0, "r7_third_peer_chain_antecedent_verifies_rooted_at_its_minter");
      CHECK(verify_cap_rooted_at(tC.ch, L.ih, bc, T.pid, T.pidlen) == 403, "r7_third_peer_chain_REFUSED_in_target_frame");
      CHECK(verify_cap_rooted_at(tC.ch, L.ih, bc, L.pid, L.pidlen) == 403, "r7_third_peer_chain_REFUSED_in_local_frame"); }

    printf("-- R8 a multi-signature root never relaxes Dimension 4 (co-signed, three cases) --\n");
    { SigRef q1 = { tQlocal.sig_ent, tQlocal.sig_ch }, q2 = { tQlocal.sig2_ent, tQlocal.sig2_ch };
      /* the bundle carries BOTH signers' peer entities: T as the granter row, L is ours (C20) */
      /* plus A's identity: the quorum here is granted to A, an inbound author */
      uint8_t *bq; Incl env; Member m[1] = { { A.ih, A.ent, A.entlen } }; mkincl(&env, m, 1);
      *(const uint8_t **)(g_gr_tab + 0) = T.ent; *(const uint8_t **)(g_gr_tab + 8) = T.ih;
      *(const uint8_t **)(g_sig_tab + 0) = q1.ent; *(const uint8_t **)(g_sig_tab + 8) = q1.ch;
      *(const uint8_t **)(g_sig_tab + 16) = q2.ent; *(const uint8_t **)(g_sig_tab + 24) = q2.ch;
      bq = merge_bundle(env.b, tQlocal.ent, tQlocal.ch, 1, 2);
      CHECK(bq && verify_cap_rooted_at(tQlocal.ch, A.ih, bq, L.pid, L.pidlen) == 0, "r8a_antecedent_quorum_verifies_in_LOCAL_frame");
      SigRef r1 = { tQ.sig_ent, tQ.sig_ch }, r2 = { tQ.sig2_ent, tQ.sig2_ch };
      uint8_t *bt = BUNDLE(&tQ, &T, &r1, &r2);
      CHECK(bt && verify_cap_rooted_at(tQ.ch, L.ih, bt, T.pid, T.pidlen) == 403, "r8b_same_cosigned_quorum_REFUSED_rooted_at_target");
      CHECK(bt && target_minted_relax(bt, tQ.ch, T.pid, T.pidlen) == 0, "r8b_quorum_relaxes_nothing");
      uint8_t *b = BUNDLE(&tT, &T, &sT, (SigRef *)NULL);
      CHECK(target_minted_relax(b, tT.ch, T.pid, T.pidlen) == 1, "r8c_single_sig_target_minted_DOES_relax"); }

    printf("-- R9 target_minted_relax (every clause fail-closed, never an error) --\n");
    { uint8_t *b = BUNDLE(&tT, &T, &sT, (SigRef *)NULL);
      g_relaxp = 0xdead;
      CHECK(target_minted_relax(b, tT.ch, T.pid, T.pidlen) == 1 && g_relaxp == 0, "r9_valid_absent_peers_relaxes_to_the_target");
      SigRef sP = { tTpeersT.sig_ent, tTpeersT.sig_ch };
      uint8_t *bp = BUNDLE(&tTpeersT, &T, &sP, (SigRef *)NULL);
      CHECK(target_minted_relax(bp, tTpeersT.ch, T.pid, T.pidlen) == 1 && g_relaxp != 0, "r9_valid_explicit_peers_scope_is_returned");
      /* clause 1 — SELF-minted, with its antecedent: the very same chain verifies locally (C4/C26b) */
      SigRef sL = { tL.sig_ent, tL.sig_ch };
      uint8_t *bl = BUNDLE(&tL, &L, &sL, (SigRef *)NULL);
      CHECK(verify_cap_rooted_at(tL.ch, L.ih, bl, L.pid, L.pidlen) == 0, "r9c1_antecedent_self_minted_chain_verifies_locally");
      bl = BUNDLE(&tL, &L, &sL, (SigRef *)NULL);
      CHECK(target_minted_relax(bl, tL.ch, L.pid, L.pidlen) == 0, "r9c1_target_is_local_relaxes_nothing");
      SigRef sB = { tTbad.sig_ent, tTbad.sig_ch };
      uint8_t *bb = BUNDLE(&tTbad, &T, &sB, (SigRef *)NULL);
      cap_len = 0;
      CHECK(target_minted_relax(bb, tTbad.ch, T.pid, T.pidlen) == 0 && cap_len == 0, "r9c2_bad_signature_relaxes_nothing_and_sends_nothing");
      SigRef sE = { tTelse.sig_ent, tTelse.sig_ch };
      Incl env; Member m[1] = { { C.ih, C.ent, C.entlen } }; mkincl(&env, m, 1);
      *(const uint8_t **)(g_gr_tab + 0) = T.ent; *(const uint8_t **)(g_gr_tab + 8) = T.ih;
      *(const uint8_t **)(g_sig_tab + 0) = sE.ent; *(const uint8_t **)(g_sig_tab + 8) = sE.ch;
      uint8_t *be = merge_bundle(env.b, tTelse.ent, tTelse.ch, 1, 1);
      CHECK(target_minted_relax(be, tTelse.ch, T.pid, T.pidlen) == 0, "r9c4_granted_to_someone_else_relaxes_nothing");
      SigRef sU = { tTunres.sig_ent, tTunres.sig_ch };
      uint8_t *bu = BUNDLE(&tTunres, &T, &sU, (SigRef *)NULL);
      cap_len = 0;
      CHECK(target_minted_relax(bu, tTunres.ch, T.pid, T.pidlen) == 0 && cap_len == 0,
            "r9_c15_unresolvable_grantee_is_contained_relaxes_nothing_no_401");
      SigRef sN = { tTnog.sig_ent, tTnog.sig_ch };
      uint8_t *bn = BUNDLE(&tTnog, &T, &sN, (SigRef *)NULL);
      CHECK(target_minted_relax(bn, tTnog.ch, T.pid, T.pidlen) == 0, "r9c5_no_grant_entries_relaxes_nothing");
      SigRef sC = { tC.sig_ent, tC.sig_ch };
      uint8_t *bc = BUNDLE(&tC, &C, &sC, (SigRef *)NULL);
      CHECK(target_minted_relax(bc, tC.ch, T.pid, T.pidlen) == 0, "r9_third_peer_minted_credential_relaxes_nothing_toward_T");
      /* clause 3 (revocation), discharged inside the walk: antecedent unrevoked relaxes */
      SigRef sR = { tTrev.sig_ent, tTrev.sig_ch };
      uint8_t *br = BUNDLE(&tTrev, &T, &sR, (SigRef *)NULL);
      CHECK(target_minted_relax(br, tTrev.ch, T.pid, T.pidlen) == 1, "r9c3_antecedent_unrevoked_relaxes");
      char rp[256]; size_t rn = 0; static const char hx[] = "0123456789abcdef";
      rp[rn++] = '/'; memcpy(rp + rn, L.pid, L.pidlen); rn += L.pidlen;
      memcpy(rp + rn, "/system/capability/revocations/", 31); rn += 31;
      for (int i = 0; i < 33; i++) { rp[rn++] = hx[tTrev.ch[i] >> 4]; rp[rn++] = hx[tTrev.ch[i] & 15]; }
      store_put((const uint8_t *)rp, rn, (const uint8_t *)"\xa0", 1);
      CHECK(is_revoked(tTrev.ch) == 1, "r9c3_fixture_revocation_marker_is_seen");
      br = BUNDLE(&tTrev, &T, &sR, (SigRef *)NULL);
      CHECK(target_minted_relax(br, tTrev.ch, T.pid, T.pidlen) == 0, "r9c3_revoked_relaxes_nothing"); }

    printf("-- R14 the scaffold grant: present, self-issued, NARROW, peers absent --\n");
    uint8_t gk[512]; size_t gkl = grant_key(gk);
    const uint8_t *gblob = store_get(0, gk, 0, gkl);
    const uint8_t *gd = gblob ? rfind(gblob, "data") : NULL;
    CHECK(gd != NULL, "r14_scaffold_grant_is_bound_at_install");
    { const uint8_t *gr = gd ? rfind(gd, "granter") : NULL; int m; uint64_t l;
      const uint8_t *g = gr ? rhead(gr, &m, &l) : NULL;
      CHECK(g && m == 2 && l == 33 && memcmp(g, L.ih, 33) == 0, "r14_c32_granter_is_our_identity_not_zero");
      const uint8_t *grs = gd ? rfind(gd, "grants") : NULL; uint64_t ng = 0;
      const uint8_t *e0 = grs ? rhead(grs, &m, &ng) : NULL;
      CHECK(e0 && m == 4 && ng == 1, "r14_exactly_one_grant_entry");
      CHECK(e0 && text_array_is(rfind(e0, "operations"), "echo"), "r14_c11_operations_value_is_exactly_echo");
      CHECK(e0 && text_array_is(rfind(e0, "handlers"), "system/validate/echo"), "r14_handlers_value_is_exactly_validate_echo");
      CHECK(e0 && text_array_is(rfind(e0, "resources"), "system/handler/system/validate/echo"), "r14_resources_value_is_exact");
      CHECK(e0 && rfind(e0, "peers") == NULL, "r14_c28_peers_is_ABSENT"); }

    printf("-- R10 the four-dimension gate on the REAL scaffold grant (per-dimension rows, C2/C16/C26) --\n");
    { const char *hp = "system/validate/echo", *rs = "system/handler/system/validate/echo";
      #define ARGS(h, o, r, tp, tpl) { (uint64_t)(h), strlen(h), (uint64_t)(o), strlen(o), \
                                       (uint64_t)(r), strlen(r), (uint64_t)(tp), (uint64_t)(tpl) }
      uint64_t a_local[8] = ARGS(hp, "echo", rs, L.pid, L.pidlen);
      CHECK(gd && check_outbound_sub_dispatch(gd, a_local, 0, NULL) == 1, "r10_antecedent_all_four_covered_local_target_ALLOWS");
      uint64_t a_T[8] = ARGS(hp, "echo", rs, T.pid, T.pidlen);
      CHECK(gd && check_outbound_sub_dispatch(gd, a_T, 1, NULL) == 1, "r10_COMPOSE_valid_relaxation_ALLOWS");
      uint64_t a_d2[8] = ARGS(hp, "put", rs, T.pid, T.pidlen);
      CHECK(gd && check_outbound_sub_dispatch(gd, a_d2, 1, NULL) == 0, "r10_BYPASS_D2_operation_not_in_grant_REFUSES");
      uint64_t a_d1[8] = ARGS("system/tree", "echo", rs, T.pid, T.pidlen);
      CHECK(gd && check_outbound_sub_dispatch(gd, a_d1, 1, NULL) == 0, "r10_BYPASS_D1_handler_not_in_grant_REFUSES");
      uint64_t a_d3[8] = ARGS(hp, "echo", "system/handler/system/tree", T.pid, T.pidlen);
      CHECK(gd && check_outbound_sub_dispatch(gd, a_d3, 1, NULL) == 0, "r10_BYPASS_D3_resource_not_in_grant_REFUSES");
      uint64_t a_d1l[8] = ARGS("system/tree", "echo", rs, L.pid, L.pidlen);
      CHECK(gd && check_outbound_sub_dispatch(gd, a_d1l, 0, NULL) == 0, "r10_D1_refuses_on_the_local_antecedent_shape");
      uint64_t a_d3l[8] = ARGS(hp, "echo", "system/handler/system/tree", L.pid, L.pidlen);
      CHECK(gd && check_outbound_sub_dispatch(gd, a_d3l, 0, NULL) == 0, "r10_D3_refuses_on_the_local_antecedent_shape");
      CHECK(gd && check_outbound_sub_dispatch(gd, a_T, 0, NULL) == 0, "r10_AMBIENT_foreign_target_no_credential_REFUSES");
      /* D4's OWN row (C16): a valid relaxation whose peers scope names a THIRD peer → refuse */
      SigRef sPC = { tTpeersC.sig_ent, tTpeersC.sig_ch };
      uint8_t *bpc = BUNDLE(&tTpeersC, &T, &sPC, (SigRef *)NULL);
      uint64_t hr = target_minted_relax(bpc, tTpeersC.ch, T.pid, T.pidlen);
      CHECK(hr == 1 && g_relaxp != 0, "r10_c16_fixture_relaxation_verifies_with_a_peers_scope");
      CHECK(gd && check_outbound_sub_dispatch(gd, a_T, hr, (const uint8_t *)g_relaxp) == 0,
            "r10_c16_D4_relaxation_scope_names_third_peer_REFUSES");
      SigRef sPT = { tTpeersT.sig_ent, tTpeersT.sig_ch };
      uint8_t *bpt = BUNDLE(&tTpeersT, &T, &sPT, (SigRef *)NULL);
      hr = target_minted_relax(bpt, tTpeersT.ch, T.pid, T.pidlen);
      CHECK(gd && hr == 1 && check_outbound_sub_dispatch(gd, a_T, hr, (const uint8_t *)g_relaxp) == 1,
            "r10_c16_antecedent_relaxation_scope_naming_T_ALLOWS");
      uint64_t a_C[8] = ARGS(hp, "echo", rs, C.pid, C.pidlen);
      CHECK(gd && check_outbound_sub_dispatch(gd, a_C, hr, (const uint8_t *)g_relaxp) == 0,
            "r10_relaxation_scope_naming_T_does_not_open_C");
      CHECK(gd && check_outbound_sub_dispatch(gd, a_d1, hr, (const uint8_t *)g_relaxp) == 0,
            "r10_relaxation_does_not_rescue_D1");
      SigRef r1 = { tQ.sig_ent, tQ.sig_ch }, r2 = { tQ.sig2_ent, tQ.sig2_ch };
      uint8_t *bt = BUNDLE(&tQ, &T, &r1, &r2);
      hr = target_minted_relax(bt, tQ.ch, T.pid, T.pidlen);
      CHECK(gd && hr == 0 && check_outbound_sub_dispatch(gd, a_T, hr, (const uint8_t *)g_relaxp) == 0,
            "r10_quorum_credential_gate_REFUSES_relax_none"); }

    printf("-- R10 C23: handlers/resources are PATH scopes, never matched literally --\n");
    { /* a grant whose patterns only a PATH matcher covers: a trailing wildcard, and an
       * ABSOLUTE local spelling. A literal-or-"*" matcher (the inbound grants_permit's shape for
       * `handlers`) refuses both; §3.6 / §5.2 make that "a conformance defect". */
      uint8_t pg[1024]; W w = { pg, 0 }; char absres[256];
      snprintf(absres, sizeof(absres), "/%.*s/system/handler/system/validate/echo", (int)L.pidlen, L.pid);
      wmap(&w, 1); wtext(&w, "grants"); warr(&w, 1); wmap(&w, 3);
      wtext(&w, "handlers"); wscope1(&w, "system/validate/*");
      wtext(&w, "resources"); wscope1(&w, absres);
      wtext(&w, "operations"); wscope1(&w, "echo");
      const char *hp = "system/validate/echo", *rs = "system/handler/system/validate/echo";
      uint64_t a1[8] = { (uint64_t)hp, strlen(hp), (uint64_t)"echo", 4, (uint64_t)rs, strlen(rs),
                         (uint64_t)L.pid, L.pidlen };
      CHECK(check_outbound_sub_dispatch(pg, a1, 0, NULL) == 1, "r10_c23_path_wildcard_and_absolute_patterns_cover");
      const char *hx = "system/tree";
      uint64_t a2[8] = { (uint64_t)hx, strlen(hx), (uint64_t)"echo", 4, (uint64_t)rs, strlen(rs),
                         (uint64_t)L.pid, L.pidlen };
      CHECK(check_outbound_sub_dispatch(pg, a2, 0, NULL) == 0, "r10_c23_path_wildcard_does_not_cover_a_sibling_tree"); }

    printf("-- the dispatch-outbound HANDLER, in process (R2/R5/R11/R12/R13, C14/C31/C32) --\n");
    { DoReq r = { 1, &tT, &T, tgt_T, NULL, 0 };
      Frame f = drive(&r);
      CHECK(is_outbound(&f) && outbound_has_cap(&f) && outbound_op_is(&f, "echo") && pending_n == 1,
            "h_COMPOSE_singular_triple_emits_the_echo_with_the_credential");
      /* THE INBOUND LADDER (A-RISCV-010, closed 2026-10-25). The request is the COMPOSE just
       * above, the one row the PD-2 gate ALLOWS, so a refusal here can only come from the inbound
       * check. Each row changes ONE thing about the caller; the row above is the antecedent
       * through the same call, and the row after the four re-runs it to show the ladder still
       * opens. Codes are asm-x86_64's (A-ASM-019): 401 authentication_failed, 403 capability_denied. */
      g_auth = AUTH_NO_AUTHOR; f = drive(&r);
      CHECK(is_err(&f, 401, "authentication_failed") && pending_n == 0, "h_inbound_no_author_is_401_authentication_failed");
      g_auth = AUTH_BAD_ROOT_SIG; f = drive(&r);
      CHECK(is_err(&f, 401, "authentication_failed") && pending_n == 0,
            "h_inbound_root_signature_by_another_key_is_401_authentication_failed");
      g_auth = AUTH_NO_CAPABILITY; f = drive(&r);
      CHECK(is_err(&f, 403, "capability_denied") && pending_n == 0, "h_inbound_no_caller_capability_is_403_capability_denied");
      g_auth = AUTH_FOREIGN_ROOTED_CAP; f = drive(&r);
      CHECK(is_err(&f, 403, "capability_denied") && pending_n == 0,
            "h_inbound_caller_capability_not_rooted_at_us_is_403_capability_denied");
      g_auth = AUTH_OK; f = drive(&r);
      CHECK(is_outbound(&f) && pending_n == 1, "h_inbound_antecedent_authorized_caller_still_emits");
      DoReq rp = { 3, &tT, &T, tgt_T, NULL, 0 };
      f = drive(&rp);
      CHECK(is_outbound(&f) && outbound_has_cap(&f), "h_COMPOSE_plural_triple_emits_the_echo");
      DoReq r2 = { 2, &tT, &T, tgt_T, NULL, 0 };
      f = drive(&r2);
      CHECK(is_err(&f, 400, "invalid_params"), "h_r2_partial_triple_is_400_invalid_params");
      DoReq rv = { 1, &tT, &T, tgt_T, NULL, 1 };
      f = drive(&rv);
      CHECK(is_err(&f, 400, "invalid_params"), "h_r2_value_missing_is_400_invalid_params");
      DoReq rb = { 1, &tT, &T, tgt_T, "put", 0 };
      f = drive(&rb);
      CHECK(is_err(&f, 403, "capability_denied"), "h_r13_c31_BYPASS_operation_is_403_capability_denied");
      DoReq rbe = { 1, &tT, &T, tgt_T, "echo", 0 };
      f = drive(&rbe);
      CHECK(is_outbound(&f) && outbound_op_is(&f, "echo"), "h_c31_antecedent_explicit_operation_echo_allows");
      DoReq ra = { 0, NULL, NULL, tgt_T, NULL, 0 };
      f = drive(&ra);
      CHECK(is_err(&f, 403, "capability_denied"), "h_c14_AMBIENT_foreign_target_is_403");
      DoReq rl = { 0, NULL, NULL, "system/validate/echo", NULL, 0 };
      g_hello_peer_len = 0;
      f = drive(&rl);
      CHECK(is_outbound(&f) && !outbound_has_cap(&f), "h_r12_AMBIENT_local_emits_EXECUTE_with_NO_capability_field");
      /* R11 — the same peer-relative target over a connection greeted BY T */
      { uint8_t hx[512]; W w = { hx, 0 };
        wmap(&w, 1); wtext(&w, "params"); wmap(&w, 1); wtext(&w, "data");
        wmap(&w, 1); wtext(&w, "peer_id"); wtextn(&w, T.pid, T.pidlen);
        record_hello_peer(hx); }
      f = drive(&rl);
      CHECK(is_err(&f, 403, "capability_denied"), "h_r11_peer_relative_target_falls_back_to_the_connection_remote");
      DoReq rlc = { 1, &tT, &T, "system/validate/echo", NULL, 0 };
      f = drive(&rlc);
      CHECK(is_outbound(&f), "h_r11_antecedent_peer_relative_with_T_credential_allows");
      g_hello_peer_len = 0;
      DoReq rc = { 1, &tC, &C, tgt_T, NULL, 0 };
      f = drive(&rc);
      CHECK(is_err(&f, 403, "capability_denied"), "h_third_peer_credential_toward_T_is_403");
      DoReq rpc = { 1, &tTpeersC, &T, tgt_T, NULL, 0 };
      f = drive(&rpc);
      CHECK(is_err(&f, 403, "capability_denied"), "h_c16_credential_peers_names_third_peer_is_403");
      DoReq rq = { 1, &tTunres, &T, tgt_T, NULL, 0 };
      f = drive(&rq);
      CHECK(is_err(&f, 403, "capability_denied"), "h_c15_unresolvable_grantee_is_403_never_401");
      /* R5 — unbind the handler's own grant: a valid credential does not stand in for it */
      store_delete(gk, gkl);
      f = drive(&r);
      CHECK(is_err(&f, 403, "capability_denied"), "h_r5_handler_grant_ABSENT_is_403_even_with_a_valid_credential");
      seed_dispatch_entities();
      f = drive(&r);
      CHECK(is_outbound(&f), "h_r5_antecedent_rebound_grant_allows_again");
      /* C32 — a grant at the right path whose granter is NOT us (an all-zero identity) */
      { uint8_t td[1024]; W w = { td, 0 }; uint8_t zero[33]; memset(zero, 0, 33);
        wmap(&w, 4); wgrants(&w, 1, NULL);
        wtext(&w, "grantee"); wbytes(&w, zero, 33); wtext(&w, "granter"); wbytes(&w, zero, 33);
        wtext(&w, "created_at"); wuint(&w, 1);
        uint8_t ch[33]; ec_content_hash((const uint8_t *)"system/capability/token", 23, td, w.n, ch);
        uint8_t ent[1400]; size_t el; ent_build(ent, &el, "system/capability/token", td, w.n, ch);
        store_put(gk, gkl, ent, el); }
      f = drive(&r);
      CHECK(is_err(&f, 403, "capability_denied"), "h_c32_grant_not_self_issued_is_403");
      seed_dispatch_entities();
      f = drive(&r);
      CHECK(is_outbound(&f), "h_c32_antecedent_self_issued_grant_allows"); }

    printf("pd2-test: CASES %d PASS %d FAIL %d\n", pass + fail, pass, fail);
    return fail ? 1 : 0;
}
