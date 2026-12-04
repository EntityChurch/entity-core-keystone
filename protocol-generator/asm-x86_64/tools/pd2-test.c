/* pd2-test.c — the local test for §1.4's PD-2 gate on the outbound sub-dispatch seam
 * (sweep 0.8.2.25 → 0.8.2.31, recipe R1–R16). Run via `make pd2-test`; run-s2.sh reads its
 * EXIT CODE directly and checks its self-counted `CASES <n>` line against a FLOOR read from
 * the saved output file, never through a pipe (recipe C10/C21/C33): the exit code catches a
 * case that BREAKS, the floor catches a case that is DELETED.
 *
 * THIS IS THE ONLY THING THAT MEASURES THE RULE. §6.8: "the defect is wire-invisible, because
 * both readings produce a well-formed response and differ only in which authority was
 * consulted." The pinned 778-check set declares exactly one check on this seam
 * (dispatch_outbound_reentry, the positive), so nothing in it drives a BYPASS, an ambient
 * foreign target, a partial credential or a quorum root — literally true, not hedged (C25).
 *
 * WHAT IT DRIVES. The asm under test is linked as-is (dispatch.o cbor.o codec.o typestore.o +
 * the C-ABI .so for Ed25519), and every fixture is a REAL signed entity minted here with the
 * same codec, so a chain that verifies here verifies for the same reason it would on the wire.
 * Three layers:
 *   - pure helpers by direct call: peer_relative_of (R3), grant_path_for (R4), extract_peer_of
 *     (R11), ent_list_field (R1), merge_bundle (R6);
 *   - the chain walk and the gate by direct call: verify_cap_rooted_at (R7/R8),
 *     target_minted_relax (R9), check_outbound_sub_dispatch (R10, one BYPASS row PER
 *     dimension with decoupled inputs — C2/C12/C16);
 *   - the handler END TO END: serve_dispatch_outbound on a fake connection (write_all is
 *     captured), after seed_dispatch_entities minted the real scaffold grant (R14) — R2, R5,
 *     R11's fallback, R12, R13, C31 and C32 live here.
 * EVERY REFUSAL ROW HAS A POSITIVE ANTECEDENT THROUGH THE SAME CALL (recipe C26), named
 * `*_antecedent` or listed beside it, so a predicate that refuses everything reddens a case.
 *
 * FLAT-MEMORY LAYOUT TRAP (wasm-wat's first run): every fixture here is its own malloc'd
 * object — no hash, length or entity shares a slot with another.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>

/* ---- host.s data the asm references (this binary has its own main, so host.o is not
 * linked) ---- */
uint8_t g_peerid[128];
uint64_t g_peerid_len;
uint8_t g_pubkey[64];
uint8_t g_seed[64];
uint64_t g_opengrants;

/* ---- host.s leaf helpers, in ASM, because the asm callers rely on their exact clobber
 * sets (strlen: rax only; mcpy: rax/rcx only). A C replacement would be free to clobber any
 * caller-saved register, which is a different program from the one that ships. write_all
 * saves every caller-saved register around the C capture so it is equally inert. ---- */
__asm__(
    ".text\n"
    ".globl strlen\n.type strlen,@function\nstrlen:\n"
    "  xor %rax,%rax\n1: cmpb $0,(%rdi,%rax)\n  je 2f\n  inc %rax\n  jmp 1b\n2: ret\n"
    ".globl mcpy\n.type mcpy,@function\nmcpy:\n"
    "  xor %rcx,%rcx\n3: cmp %rdx,%rcx\n  jge 4f\n  mov (%rsi,%rcx),%al\n  mov %al,(%rdi,%rcx)\n"
    "  inc %rcx\n  jmp 3b\n4: lea (%rdi,%rdx),%rax\n  ret\n"
    ".globl write_all\n.type write_all,@function\nwrite_all:\n"
    "  push %rax\n push %rcx\n push %rdx\n push %rsi\n push %rdi\n push %r8\n push %r9\n"
    "  push %r10\n push %r11\n push %rbp\n mov %rsp,%rbp\n and $-16,%rsp\n"
    "  call capture_write\n mov %rbp,%rsp\n pop %rbp\n"
    "  pop %r11\n pop %r10\n pop %r9\n pop %r8\n pop %rdi\n pop %rsi\n pop %rdx\n pop %rcx\n"
    "  pop %rax\n  ret\n"
    /* store_get(rsi=path, rcx=len) is not SysV-ordered; give C a thunk */
    ".globl t_store_get\nt_store_get:\n  mov %rsi,%rcx\n  mov %rdi,%rsi\n  jmp store_get\n");

static uint8_t cap_buf[1 << 20];
static size_t cap_len;
void capture_write(int fd, const uint8_t *buf, size_t n)
{
    (void)fd;
    if (cap_len + n <= sizeof cap_buf) { memcpy(cap_buf + cap_len, buf, n); cap_len += n; }
}

/* ---- the C-ABI (codec.o native content hash / peer id; the .so for Ed25519) ---- */
int32_t ec_content_hash(const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);
int32_t ec_peerid_format(uint64_t, uint64_t, const uint8_t *, size_t, uint8_t *, size_t, size_t *);
int32_t ec_ed25519_sign(const uint8_t *, const uint8_t *, size_t, uint8_t *);
int32_t ec_ed25519_seed_to_pubkey(const uint8_t *, uint8_t *);

/* ---- the asm under test ---- */
extern uint8_t b_req[];
extern uint8_t g_identity_hash[];
extern uint8_t b_hello_peer[];
extern uint64_t g_hello_peer_len;
extern uint8_t *g_rid_ptr;
extern uint64_t g_rid_len;
extern uint64_t g_connfd;
extern uint8_t *g_relaxp;
extern uint8_t *g_gr_tab[];
extern uint8_t *g_sig_tab[];
extern void peer_bootstrap(void);
extern void seed_dispatch_entities(void);
extern void serve_dispatch_outbound(const uint8_t *exec);
extern long peer_relative_of(const uint8_t *, size_t, uint8_t *);
extern long grant_path_for(const uint8_t *, size_t, uint8_t *);
extern void extract_peer_of(const uint8_t *, size_t, uint8_t *, uint64_t *);
extern long ent_list_field(const uint8_t *pd, const char *pk, size_t pkl, const char *sk,
                           size_t skl, uint8_t **tab);
extern uint8_t *merge_bundle(const uint8_t *incl, const uint8_t *cap, const uint8_t *capch,
                             long ngr, long nsig);
extern long verify_cap_rooted_at(const uint8_t *capch, const uint8_t *ap, const uint8_t *incl,
                                 const char *rootpid, size_t rootpidl);
extern long target_minted_relax(const uint8_t *bundle, const uint8_t *capch, const char *tp,
                                size_t tpl);
extern long check_outbound_sub_dispatch(const uint8_t *gtd, const uint64_t *args);
extern uint8_t *included_find_by_key(const uint8_t *incl, const uint8_t *key);
extern uint8_t *t_store_get(const char *path, size_t len);
extern void reg_store(const char *path, size_t len, const uint8_t *blob, size_t blen);
extern void store_delete(const char *path, size_t len);

/* ================================ test bookkeeping ================================ */
static int n_pass, n_fail;
static void check(int cond, const char *name)
{
    if (cond) { n_pass++; printf("PASS %s\n", name); }
    else      { n_fail++; printf("FAIL %s\n", name); }
}

/* ================================ canonical CBOR builder ========================== */
typedef struct { uint8_t *p; size_t n; } bv;

static bv bv_new(size_t cap) { bv b = { malloc(cap ? cap : 1), 0 }; return b; }
static void put(bv *b, const void *src, size_t n) { memcpy(b->p + b->n, src, n); b->n += n; }
static void head(bv *b, int major, uint64_t v)
{
    uint8_t h[9]; size_t k = 0;
    if (v < 24) h[k++] = (uint8_t)(major << 5 | v);
    else if (v < 256) { h[k++] = (uint8_t)(major << 5 | 24); h[k++] = (uint8_t)v; }
    else if (v < 65536) { h[k++] = (uint8_t)(major << 5 | 25); h[k++] = v >> 8; h[k++] = v & 0xff; }
    else { h[k++] = (uint8_t)(major << 5 | 26); for (int i = 3; i >= 0; i--) h[k++] = (v >> (8 * i)) & 0xff; }
    put(b, h, k);
}
static bv T(const char *s) { size_t n = strlen(s); bv b = bv_new(n + 9); head(&b, 3, n); put(&b, s, n); return b; }
static bv Tn(const char *s, size_t n) { bv b = bv_new(n + 9); head(&b, 3, n); put(&b, s, n); return b; }
static bv B(const uint8_t *p, size_t n) { bv b = bv_new(n + 9); head(&b, 2, n); put(&b, p, n); return b; }
static bv U(uint64_t v) { bv b = bv_new(9); head(&b, 0, v); return b; }
static bv ARR(int n, ...)
{
    va_list ap; size_t tot = 9; bv items[32];
    va_start(ap, n);
    for (int i = 0; i < n; i++) { items[i] = va_arg(ap, bv); tot += items[i].n; }
    va_end(ap);
    bv b = bv_new(tot); head(&b, 4, n);
    for (int i = 0; i < n; i++) put(&b, items[i].p, items[i].n);
    return b;
}
typedef struct { bv k, v; } kv;
static int kvcmp(const void *a, const void *b)
{
    const kv *x = a, *y = b;
    size_t m = x->k.n < y->k.n ? x->k.n : y->k.n;
    int c = memcmp(x->k.p, y->k.p, m);
    return c ? c : (int)x->k.n - (int)y->k.n;
}
/* MAP(n, key1, val1, ...) with text keys; sorted canonically (encoded-key bytewise). */
static bv MAP(int n, ...)
{
    va_list ap; kv items[32]; size_t tot = 9;
    va_start(ap, n);
    for (int i = 0; i < n; i++) { items[i].k = T(va_arg(ap, const char *)); items[i].v = va_arg(ap, bv);
                                  tot += items[i].k.n + items[i].v.n; }
    va_end(ap);
    qsort(items, n, sizeof(kv), kvcmp);
    bv b = bv_new(tot); head(&b, 5, n);
    for (int i = 0; i < n; i++) { put(&b, items[i].k.p, items[i].k.n); put(&b, items[i].v.p, items[i].v.n); }
    return b;
}
/* an `included`-shaped map keyed by 33-byte content hashes */
typedef struct { const uint8_t *ch; bv ent; } incl_e;
static bv INCL(int n, const incl_e *e)
{
    kv items[32]; size_t tot = 9;
    for (int i = 0; i < n; i++) { items[i].k = B(e[i].ch, 33); items[i].v = e[i].ent; tot += items[i].k.n + e[i].ent.n; }
    qsort(items, n, sizeof(kv), kvcmp);
    bv b = bv_new(tot); head(&b, 5, n);
    for (int i = 0; i < n; i++) { put(&b, items[i].k.p, items[i].k.n); put(&b, items[i].v.p, items[i].v.n); }
    return b;
}

/* an entity {data, type, content_hash}; its hash lands in ch (33, caller-owned) */
typedef struct { uint8_t ch[33]; bv ent; bv data; } ent;
static ent ENT(const char *type, bv data)
{
    ent e; e.data = data;
    if (ec_content_hash((const uint8_t *)type, strlen(type), data.p, data.n, e.ch) != 0) { fprintf(stderr, "content_hash failed\n"); exit(2); }
    e.ent = MAP(3, "data", data, "type", T(type), "content_hash", B(e.ch, 33));
    return e;
}

/* ================================ minimal CBOR reader ============================== */
static const uint8_t *rd(const uint8_t *p, int *maj, uint64_t *v)
{
    uint8_t ib = *p++; *maj = ib >> 5; uint8_t ai = ib & 31;
    if (ai < 24) *v = ai;
    else if (ai == 24) *v = *p++;
    else if (ai == 25) { *v = (uint64_t)p[0] << 8 | p[1]; p += 2; }
    else if (ai == 26) { *v = (uint64_t)p[0] << 24 | (uint64_t)p[1] << 16 | (uint64_t)p[2] << 8 | p[3]; p += 4; }
    else { *v = 0; for (int i = 0; i < 8; i++) *v = *v << 8 | p[i]; p += 8; }
    return p;
}
static const uint8_t *skip(const uint8_t *p)
{
    int m; uint64_t v; p = rd(p, &m, &v);
    if (m == 2 || m == 3) return p + v;
    if (m == 4) { for (uint64_t i = 0; i < v; i++) p = skip(p); return p; }
    if (m == 5) { for (uint64_t i = 0; i < 2 * v; i++) p = skip(p); return p; }
    if (m == 6) return skip(p);
    return p;
}
static const uint8_t *get(const uint8_t *map, const char *key)
{
    int m; uint64_t n; const uint8_t *p = rd(map, &m, &n);
    if (m != 5) return NULL;
    size_t kl = strlen(key);
    for (uint64_t i = 0; i < n; i++) {
        int km; uint64_t klen; const uint8_t *kb = rd(p, &km, &klen);
        const uint8_t *val = kb + klen;
        if (km == 3 && klen == kl && memcmp(kb, key, kl) == 0) return val;
        p = skip(val);
    }
    return NULL;
}
static uint64_t uintv(const uint8_t *p) { int m; uint64_t v; rd(p, &m, &v); return v; }
static int texteq(const uint8_t *p, const char *s)
{
    if (!p) return 0;
    int m; uint64_t n; const uint8_t *b = rd(p, &m, &n);
    return (m == 3 || m == 2) && n == strlen(s) && memcmp(b, s, n) == 0;
}

/* ================================ fixtures: peers, tokens, signatures ============== */
typedef struct { uint8_t seed[32], pub[32]; ent peer; char pid[128]; size_t pidl; } peer;
static peer mkpeer(uint8_t fill)
{
    peer P; memset(P.seed, fill, 32);
    ec_ed25519_seed_to_pubkey(P.seed, P.pub);
    P.peer = ENT("system/peer", MAP(2, "key_type", T("ed25519"), "public_key", B(P.pub, 32)));
    if (ec_peerid_format(1, 0, P.pub, 32, (uint8_t *)P.pid, sizeof P.pid, &P.pidl) != 0) { fprintf(stderr, "peerid\n"); exit(2); }
    P.pid[P.pidl] = 0;
    return P;
}
static ent sig(const peer *signer, const uint8_t *target)
{
    uint8_t s[64];
    ec_ed25519_sign(signer->seed, target, 33, s);
    return ENT("system/signature", MAP(4, "signer", B(signer->peer.ch, 33), "target", B(target, 33),
                                          "algorithm", T("ed25519"), "signature", B(s, 64)));
}
/* the narrow reentry grant a target mints: "you may dispatch back to me", peers absent */
static bv narrow_grants(void)
{
    return ARR(1, MAP(3, "handlers", MAP(1, "include", ARR(1, T("system/validate/echo"))),
                         "resources", MAP(1, "include", ARR(1, T("system/handler/system/validate/echo"))),
                         "operations", MAP(1, "include", ARR(1, T("echo")))));
}
static bv narrow_grants_peers(const char *pid)
{
    return ARR(1, MAP(4, "handlers", MAP(1, "include", ARR(1, T("system/validate/echo"))),
                         "resources", MAP(1, "include", ARR(1, T("system/handler/system/validate/echo"))),
                         "operations", MAP(1, "include", ARR(1, T("echo"))),
                         "peers", MAP(1, "include", ARR(1, T(pid)))));
}
static ent token(const uint8_t *granter, const uint8_t *grantee, bv grants)
{
    return ENT("system/capability/token", MAP(3, "grants", grants, "grantee", B(grantee, 33), "granter", B(granter, 33)));
}

static peer L, Tg, C, A, X;            /* local, target, third peer, inbound author, bystander */

/* ================================ end-to-end harness ================================ */
typedef struct { int is_exec; uint64_t status; char code[64]; const uint8_t *root_data; } outcome;

static uint8_t outv[1 << 20];
static outcome run_dispatch(bv pd, const char *hello_pid)
{
    /* session capability L→A (the CALLER's authority; verify_get_cap's walk, rooted at L) */
    ent sess = token(L.peer.ch, A.peer.ch,
                     ARR(1, MAP(3, "handlers", MAP(1, "include", ARR(1, T("*"))),
                                   "operations", MAP(1, "include", ARR(1, T("*"))),
                                   "resources", MAP(1, "include", ARR(1, T("*"))))));
    ent sess_sig = sig(&L, sess.ch);
    ent params = ENT("primitive/any", pd);
    char uri[256]; snprintf(uri, sizeof uri, "entity://%s/system/validate/dispatch-outbound", L.pid);
    bv exec = MAP(6, "uri", T(uri), "author", B(A.peer.ch, 33), "params", params.ent,
                  "operation", T("dispatch"), "capability", B(sess.ch, 33), "request_id", T("r-dispatch-1"));
    ent root = ENT("system/protocol/execute", exec);
    ent root_sig = sig(&A, root.ch);
    incl_e ie[5] = { { A.peer.ch, A.peer.ent }, { L.peer.ch, L.peer.ent }, { sess.ch, sess.ent },
                     { sess_sig.ch, sess_sig.ent }, { root_sig.ch, root_sig.ent } };
    bv env = MAP(2, "root", root.ent, "included", INCL(5, ie));
    memcpy(b_req, env.p, env.n);
    const uint8_t *exec_in_req = get(get(b_req, "root"), "data");
    static const char rid[] = "r-dispatch-1";
    g_rid_ptr = (uint8_t *)rid; g_rid_len = sizeof rid - 1;
    if (hello_pid) { memcpy(b_hello_peer, hello_pid, strlen(hello_pid)); g_hello_peer_len = strlen(hello_pid); }
    else g_hello_peer_len = 0;
    cap_len = 0;
    serve_dispatch_outbound(exec_in_req);
    outcome o; memset(&o, 0, sizeof o);
    o.status = 999;
    if (cap_len < 4) return o;
    size_t fl = (size_t)cap_buf[0] << 24 | cap_buf[1] << 16 | cap_buf[2] << 8 | cap_buf[3];
    if (fl + 4 != cap_len || fl > sizeof outv) { o.status = 998; return o; }
    memcpy(outv, cap_buf + 4, fl);
    const uint8_t *r = get(outv, "root");
    const uint8_t *rt = r ? get(r, "type") : NULL;
    o.root_data = r ? get(r, "data") : NULL;
    if (texteq(rt, "system/protocol/execute")) { o.is_exec = 1; o.status = 0; return o; }
    if (o.root_data && get(o.root_data, "status")) o.status = uintv(get(o.root_data, "status"));
    const uint8_t *res = o.root_data ? get(o.root_data, "result") : NULL;
    const uint8_t *cd = res ? get(get(res, "data"), "code") : NULL;
    if (cd) { int m; uint64_t n; const uint8_t *b = rd(cd, &m, &n); if (n < sizeof o.code) { memcpy(o.code, b, n); o.code[n] = 0; } }
    return o;
}
static int allowed(outcome o) { return o.is_exec; }
static int refused403(outcome o) { return !o.is_exec && o.status == 403 && strcmp(o.code, "capability_denied") == 0; }
static int refused400(outcome o) { return !o.is_exec && o.status == 400 && strcmp(o.code, "invalid_params") == 0; }

/* the reentry params a TARGET-minted credential produces (R15's shape — granter = the target,
 * grantee = us, narrow, peers absent). `plural` selects the §7a.1 carriers. */
static char tgt_uri[256];
static bv value_v(void) { return MAP(1, "n", U(7)); }
static bv pd_presented(ent *cap, const peer *granter, ent *capsig, int plural, const char *target, const char *op)
{
    bv tgt = T(target ? target : tgt_uri);
    if (plural) {
        if (op) return MAP(6, "target", tgt, "value", value_v(), "operation", T(op), "reentry_capability", cap->ent,
                           "reentry_granters", ARR(1, granter->peer.ent), "reentry_cap_signatures", ARR(1, capsig->ent));
        return MAP(5, "target", tgt, "value", value_v(), "reentry_capability", cap->ent,
                   "reentry_granters", ARR(1, granter->peer.ent), "reentry_cap_signatures", ARR(1, capsig->ent));
    }
    if (op) return MAP(6, "target", tgt, "value", value_v(), "operation", T(op), "reentry_capability", cap->ent,
                       "reentry_granter", granter->peer.ent, "reentry_cap_signature", capsig->ent);
    return MAP(5, "target", tgt, "value", value_v(), "reentry_capability", cap->ent,
               "reentry_granter", granter->peer.ent, "reentry_cap_signature", capsig->ent);
}

/* the gate's args block */
static uint64_t args[10];
static void set_args(const char *hpat, const char *op, const char *res, const char *tp, int haverelax, const uint8_t *relax)
{
    args[0] = (uint64_t)hpat; args[1] = strlen(hpat);
    args[2] = (uint64_t)op;   args[3] = strlen(op);
    args[4] = (uint64_t)res;  args[5] = strlen(res);
    args[6] = (uint64_t)tp;   args[7] = strlen(tp);
    args[8] = haverelax;      args[9] = (uint64_t)relax;
}

static char grant_key[512];
static size_t grant_key_len;

int main(void)
{
    L = mkpeer(0x11); Tg = mkpeer(0x22); C = mkpeer(0x33); A = mkpeer(0x44); X = mkpeer(0x55);
    /* bring the asm up as the local peer L, exactly as host.s main does */
    memcpy(g_seed, L.seed, 32); memcpy(g_pubkey, L.pub, 32);
    memcpy(g_peerid, L.pid, L.pidl); g_peerid_len = L.pidl;
    peer_bootstrap();
    check(memcmp(g_identity_hash, L.peer.ch, 33) == 0, "setup_identity_hash_matches_fixture");
    seed_dispatch_entities();
    snprintf(tgt_uri, sizeof tgt_uri, "entity://%s/system/validate/echo", Tg.pid);

    uint8_t out[1024]; long n;
    char buf[512];

    /* ================= R3 peer_relative_of — the three arms are separate (C1/C18) ======== */
    n = peer_relative_of((const uint8_t *)"system/protocol/connect", 23, out);
    check(n == 23 && memcmp(out, "system/protocol/connect", 23) == 0, "r3_relative_is_itself");
    n = peer_relative_of((const uint8_t *)"/system/tree", 12, out);
    check(n == 11 && memcmp(out, "system/tree", 11) == 0, "r3_non_peer_id_first_segment_is_not_stripped");
    snprintf(buf, sizeof buf, "/%s/system/tree", Tg.pid);
    n = peer_relative_of((const uint8_t *)buf, strlen(buf), out);
    check(n == 11 && memcmp(out, "system/tree", 11) == 0, "r3_absolute_peer_id_segment_is_stripped");
    n = peer_relative_of((const uint8_t *)tgt_uri, strlen(tgt_uri), out);
    check(n == 20 && memcmp(out, "system/validate/echo", 20) == 0, "r3_scheme_and_authority_are_stripped");
    n = peer_relative_of((const uint8_t *)"entity://host/system/x", 22, out);
    check(n == 8 && memcmp(out, "system/x", 8) == 0, "r3_schemed_non_peer_id_authority_is_stripped");

    /* ================= R4 grant_path_for — both spellings, ONE key ====================== */
    {
        uint8_t k1[512], k2[512];
        long a = grant_path_for((const uint8_t *)"system/validate/dispatch-outbound", 33, k1);
        snprintf(buf, sizeof buf, "/%s/system/validate/dispatch-outbound", L.pid);
        long b = grant_path_for((const uint8_t *)buf, strlen(buf), k2);
        snprintf(grant_key, sizeof grant_key, "/%s/system/capability/grants/system/validate/dispatch-outbound", L.pid);
        grant_key_len = strlen(grant_key);
        check(a == (long)grant_key_len && memcmp(k1, grant_key, a) == 0, "r4_relative_pattern_key");
        check(b == a && memcmp(k1, k2, a) == 0, "r4_absolute_pattern_does_not_double_the_peer_segment");
        check(t_store_get(grant_key, grant_key_len) != NULL, "r4_key_is_where_the_grant_is_bound");
    }

    /* ================= R11 extract_peer_of (the fallback is the call site's, below) ====== */
    {
        uint8_t o[128]; uint64_t ol = 0;
        extract_peer_of((const uint8_t *)tgt_uri, strlen(tgt_uri), o, &ol);
        check(ol == Tg.pidl && memcmp(o, Tg.pid, ol) == 0, "r11_schemed_target_names_its_peer");
        extract_peer_of((const uint8_t *)"system/validate/echo", 20, o, &ol);
        check(ol == L.pidl && memcmp(o, L.pid, ol) == 0, "r11_relative_target_answers_local");
        extract_peer_of((const uint8_t *)"/system/validate/echo", 21, o, &ol);
        check(ol == L.pidl && memcmp(o, L.pid, ol) == 0, "r11_absolute_non_peer_id_answers_local");
    }

    /* ================= fixtures for R1/R6/R7/R8/R9 ====================================== */
    ent capT = token(Tg.peer.ch, L.peer.ch, narrow_grants());       /* target-minted, for us */
    ent capT_sig = sig(&Tg, capT.ch);
    ent capC = token(C.peer.ch, L.peer.ch, narrow_grants());        /* minted by a THIRD peer */
    ent capC_sig = sig(&C, capC.ch);
    ent capL = token(L.peer.ch, L.peer.ch, narrow_grants());        /* SELF-minted (C4) */
    ent capL_sig = sig(&L, capL.ch);
    ent capX = token(Tg.peer.ch, X.peer.ch, narrow_grants());       /* granted to someone else */
    ent capX_sig = sig(&Tg, capX.ch);
    ent capPC = token(Tg.peer.ch, L.peer.ch, narrow_grants_peers(C.pid)); /* relaxes to C (C16) */
    ent capPC_sig = sig(&Tg, capPC.ch);
    ent capPT = token(Tg.peer.ch, L.peer.ch, narrow_grants_peers(Tg.pid));
    ent capPT_sig = sig(&Tg, capPT.ch);
    ent capE = token(Tg.peer.ch, L.peer.ch, ARR(0));                  /* no grant entry */
    ent capE_sig = sig(&Tg, capE.ch);
    ent capU = token(Tg.peer.ch, C.peer.ch, narrow_grants());        /* grantee absent from bundle */
    ent capU_sig = sig(&Tg, capU.ch);
    /* quorum root co-signed by BOTH the local peer and the target (C3's discriminating input) */
    ent capQ = ENT("system/capability/token",
                   MAP(3, "grants", narrow_grants(), "grantee", B(L.peer.ch, 33),
                       "granter", MAP(2, "threshold", U(2), "signers", ARR(2, B(L.peer.ch, 33), B(Tg.peer.ch, 33)))));
    ent capQ_sigL = sig(&L, capQ.ch), capQ_sigT = sig(&Tg, capQ.ch);
    ent unrelated_sig = sig(&Tg, capC.ch);                          /* a real sig over the WRONG target */

    /* bundle = what merge_bundle builds from an empty envelope: credential + granters + sigs + us */
    #define BUNDLE(cap, ...) ({ incl_e _e[] = { { (cap).ch, (cap).ent }, __VA_ARGS__, { L.peer.ch, L.peer.ent } }; \
                                INCL((int)(sizeof _e / sizeof _e[0]), _e); })

    /* ================= R1 ent_list_field — one input per absent branch (C6) ============== */
    {
        uint8_t *tab[16];
        bv pd = MAP(1, "reentry_granters", ARR(2, Tg.peer.ent, C.peer.ent));
        check(ent_list_field(pd.p, "reentry_granters", 16, "reentry_granter", 15, tab) == 2 &&
              memcmp(tab[1], Tg.peer.ch, 33) == 0 && memcmp(tab[3], C.peer.ch, 33) == 0, "r1_plural_carrier_two_members");
        pd = MAP(1, "reentry_granter", Tg.peer.ent);
        check(ent_list_field(pd.p, "reentry_granters", 16, "reentry_granter", 15, tab) == 1 &&
              memcmp(tab[1], Tg.peer.ch, 33) == 0, "r1_singular_fallback_is_a_list_of_one");
        pd = MAP(2, "reentry_granters", ARR(1, C.peer.ent), "reentry_granter", Tg.peer.ent);
        check(ent_list_field(pd.p, "reentry_granters", 16, "reentry_granter", 15, tab) == 1 &&
              memcmp(tab[1], C.peer.ch, 33) == 0, "r1_plural_is_read_first");
        pd = MAP(1, "value", U(1));
        check(ent_list_field(pd.p, "reentry_granters", 16, "reentry_granter", 15, tab) == 0, "r1_absent_is_absent");
        pd = MAP(1, "reentry_granters", Tg.peer.ent);
        check(ent_list_field(pd.p, "reentry_granters", 16, "reentry_granter", 15, tab) == 0, "r1_not_an_array_is_absent");
        pd = MAP(1, "reentry_granters", ARR(0));
        check(ent_list_field(pd.p, "reentry_granters", 16, "reentry_granter", 15, tab) == 0, "r1_empty_array_is_absent");
        pd = MAP(1, "reentry_granters", ARR(2, Tg.peer.ent, MAP(1, "data", U(1))));
        check(ent_list_field(pd.p, "reentry_granters", 16, "reentry_granter", 15, tab) == 0,
              "r1_one_good_member_plus_one_bad_is_absent_not_shorter");
    }

    /* ================= R7 verify_cap_rooted_at — both arms, and the third-party root ===== */
    {
        bv bT = BUNDLE(capT, { Tg.peer.ch, Tg.peer.ent }, { capT_sig.ch, capT_sig.ent });
        check(verify_cap_rooted_at(capT.ch, L.peer.ch, bT.p, Tg.pid, Tg.pidl) == 0,
              "r7_target_minted_verifies_in_target_frame");                     /* acceptance arm */
        check(verify_cap_rooted_at(capT.ch, L.peer.ch, bT.p, L.pid, L.pidl) == 1,
              "r7_target_minted_refused_in_local_frame");                       /* refusal arm */
        bv bL = BUNDLE(capL, { capL_sig.ch, capL_sig.ent });
        check(verify_cap_rooted_at(capL.ch, L.peer.ch, bL.p, L.pid, L.pidl) == 0,
              "r7_local_rooted_verifies_in_local_frame");                       /* default path unchanged */
        bv bC = BUNDLE(capC, { C.peer.ch, C.peer.ent }, { capC_sig.ch, capC_sig.ent });
        check(verify_cap_rooted_at(capC.ch, L.peer.ch, bC.p, C.pid, C.pidl) == 0,
              "r7_third_party_root_verifies_in_its_own_frame_antecedent");
        check(verify_cap_rooted_at(capC.ch, L.peer.ch, bC.p, Tg.pid, Tg.pidl) == 1,
              "r7_third_party_root_refused_in_target_frame");                   /* wasm-wat case 55 */
        bv bNoSig = BUNDLE(capT, { Tg.peer.ch, Tg.peer.ent }, { unrelated_sig.ch, unrelated_sig.ent });
        check(verify_cap_rooted_at(capT.ch, L.peer.ch, bNoSig.p, Tg.pid, Tg.pidl) == 1,
              "r6_dropped_cap_signature_makes_the_chain_unverifiable");
        check(verify_cap_rooted_at(capT.ch, X.peer.ch, bT.p, Tg.pid, Tg.pidl) == 1,
              "r7_leaf_grantee_must_be_the_named_party");
        bv bU = BUNDLE(capU, { Tg.peer.ch, Tg.peer.ent }, { capU_sig.ch, capU_sig.ent });
        check(verify_cap_rooted_at(capU.ch, C.peer.ch, bU.p, Tg.pid, Tg.pidl) == 2,
              "r7_unresolvable_grantee_is_a_verdict_not_a_frame");
        check(cap_len == 0, "r7_the_walk_emits_nothing");                      /* C15 */
    }

    /* ================= R8 — the quorum root, co-signed by local AND target ============== */
    {
        bv bQ = BUNDLE(capQ, { Tg.peer.ch, Tg.peer.ent }, { capQ_sigL.ch, capQ_sigL.ent }, { capQ_sigT.ch, capQ_sigT.ent });
        check(verify_cap_rooted_at(capQ.ch, L.peer.ch, bQ.p, L.pid, L.pidl) == 0,
              "r8_quorum_verifies_in_local_frame_antecedent");                  /* (a) */
        check(verify_cap_rooted_at(capQ.ch, L.peer.ch, bQ.p, Tg.pid, Tg.pidl) == 1,
              "r8_quorum_refused_in_target_frame");                             /* (b) */
        check(target_minted_relax(bQ.p, capQ.ch, Tg.pid, Tg.pidl) == 0, "r8_quorum_relaxes_nothing");
        bv bT = BUNDLE(capT, { Tg.peer.ch, Tg.peer.ent }, { capT_sig.ch, capT_sig.ent });
        check(target_minted_relax(bT.p, capT.ch, Tg.pid, Tg.pidl) == 1 && g_relaxp == NULL,
              "r8_single_sig_target_minted_does_relax");                       /* (c) */
    }

    /* ================= R9 target_minted_relax — every clause, each with its antecedent === */
    {
        bv bPC = BUNDLE(capPC, { Tg.peer.ch, Tg.peer.ent }, { capPC_sig.ch, capPC_sig.ent });
        check(target_minted_relax(bPC.p, capPC.ch, Tg.pid, Tg.pidl) == 1 && g_relaxp != NULL &&
              texteq(get(g_relaxp, "include") + 1, C.pid), "r9_relaxation_value_is_the_credential_peers_scope");
        /* clause 1 (C4): a SELF-minted credential that verifies in the local frame (antecedent
         * r7_local_rooted_verifies_in_local_frame) relaxes nothing toward ourselves */
        bv bL = BUNDLE(capL, { capL_sig.ch, capL_sig.ent });
        check(target_minted_relax(bL.p, capL.ch, L.pid, L.pidl) == 0, "r9_self_minted_relaxes_nothing_toward_self");
        bv bT = BUNDLE(capT, { Tg.peer.ch, Tg.peer.ent }, { capT_sig.ch, capT_sig.ent });
        check(target_minted_relax(bT.p, capT.ch, L.pid, L.pidl) == 0, "r9_target_equal_local_relaxes_nothing");
        bv bNoSig = BUNDLE(capT, { Tg.peer.ch, Tg.peer.ent }, { unrelated_sig.ch, unrelated_sig.ent });
        check(target_minted_relax(bNoSig.p, capT.ch, Tg.pid, Tg.pidl) == 0, "r9_unverifiable_signature_relaxes_nothing");
        bv bX = BUNDLE(capX, { Tg.peer.ch, Tg.peer.ent }, { capX_sig.ch, capX_sig.ent }, { X.peer.ch, X.peer.ent });
        check(target_minted_relax(bX.p, capX.ch, Tg.pid, Tg.pidl) == 0, "r9_granted_to_someone_else_relaxes_nothing");
        bv bC = BUNDLE(capC, { C.peer.ch, C.peer.ent }, { capC_sig.ch, capC_sig.ent });
        check(target_minted_relax(bC.p, capC.ch, Tg.pid, Tg.pidl) == 0,
              "r9_third_party_minted_relaxes_nothing_toward_target");          /* wasm-wat case 65 */
        bv bE = BUNDLE(capE, { Tg.peer.ch, Tg.peer.ent }, { capE_sig.ch, capE_sig.ent });
        check(target_minted_relax(bE.p, capE.ch, Tg.pid, Tg.pidl) == 0, "r9_no_grant_entry_relaxes_nothing");
        bv bU = BUNDLE(capU, { Tg.peer.ch, Tg.peer.ent }, { capU_sig.ch, capU_sig.ent });
        cap_len = 0;
        check(target_minted_relax(bU.p, capU.ch, Tg.pid, Tg.pidl) == 0 && cap_len == 0,
              "r9_unresolvable_grantee_relaxes_nothing_and_answers_nothing");   /* C15 / F89 */
        /* clause 3 — revocation, discharged inside the walk (C27); antecedent r8_single_sig_* */
        static const char hx[] = "0123456789abcdef";
        char rk[160]; int k = snprintf(rk, sizeof rk, "system/capability/revocations/");
        for (int i = 0; i < 33; i++) { rk[k++] = hx[capT.ch[i] >> 4]; rk[k++] = hx[capT.ch[i] & 15]; }
        rk[k] = 0;
        bv marker = MAP(1, "reason", T("test"));
        reg_store(rk, k, marker.p, marker.n);
        check(target_minted_relax(bT.p, capT.ch, Tg.pid, Tg.pidl) == 0, "r9_revoked_relaxes_nothing");
        store_delete(rk, k);
        check(target_minted_relax(bT.p, capT.ch, Tg.pid, Tg.pidl) == 1, "r9_unrevoked_relaxes_again_antecedent");
    }

    /* ================= R6 merge_bundle — the merge, and our own identity (C20) =========== */
    {
        g_gr_tab[0] = Tg.peer.ent.p; g_gr_tab[1] = Tg.peer.ch;
        g_sig_tab[0] = capT_sig.ent.p; g_sig_tab[1] = capT_sig.ch;
        uint8_t *mb = merge_bundle(NULL, capT.ent.p, capT.ch, 1, 1);
        check(mb && included_find_by_key(mb, capT.ch) && included_find_by_key(mb, capT_sig.ch) &&
              included_find_by_key(mb, Tg.peer.ch), "r6_bundle_carries_the_in_band_credential");
        check(mb && included_find_by_key(mb, L.peer.ch) != NULL, "r6_bundle_carries_our_own_identity");
        check(mb && target_minted_relax(mb, capT.ch, Tg.pid, Tg.pidl) == 1,
              "r6_credential_resolves_out_of_the_merged_bundle");
        g_sig_tab[0] = unrelated_sig.ent.p; g_sig_tab[1] = unrelated_sig.ch;
        mb = merge_bundle(NULL, capT.ent.p, capT.ch, 1, 1);
        check(mb && target_minted_relax(mb, capT.ch, Tg.pid, Tg.pidl) == 0,
              "r6_bundle_without_the_cap_signature_relaxes_nothing");
        incl_e env1[1] = { { capT_sig.ch, capT_sig.ent } };            /* the sig only in the envelope half */
        bv envincl = INCL(1, env1);
        mb = merge_bundle(envincl.p, capT.ent.p, capT.ch, 1, 0);
        check(mb && target_minted_relax(mb, capT.ch, Tg.pid, Tg.pidl) == 1, "r6_envelope_half_is_merged");
    }

    /* ================= R14 — the scaffold grant, read back by VALUE (C11) ================ */
    const uint8_t *own_gtd = NULL;
    {
        const uint8_t *g = t_store_get(grant_key, grant_key_len);
        own_gtd = g ? get(g, "data") : NULL;
        const uint8_t *gr = own_gtd ? get(own_gtd, "grants") : NULL;
        int m; uint64_t cnt = 0; const uint8_t *e = gr ? rd(gr, &m, &cnt) : NULL;
        check(e && cnt == 1, "r14_dispatch_outbound_grant_has_one_entry");
        const uint8_t *ops = e ? get(get(e, "operations"), "include") : NULL;
        uint64_t on = 0; const uint8_t *o0 = ops ? rd(ops, &m, &on) : NULL;
        check(o0 && on == 1 && texteq(o0, "echo"), "r14_operations_include_is_exactly_echo");
        const uint8_t *hs = e ? get(get(e, "handlers"), "include") : NULL;
        uint64_t hn = 0; const uint8_t *h0 = hs ? rd(hs, &m, &hn) : NULL;
        check(h0 && hn == 1 && texteq(h0, "system/validate/echo"), "r14_handlers_include_is_exactly_validate_echo");
        const uint8_t *rs = e ? get(get(e, "resources"), "include") : NULL;
        uint64_t rn = 0; const uint8_t *r0 = rs ? rd(rs, &m, &rn) : NULL;
        check(r0 && rn == 1 && texteq(r0, "system/handler/system/validate/echo"), "r14_resources_include_is_exactly_the_echo_handler");
        check(e && get(e, "peers") == NULL, "r14_peers_is_absent");                     /* C28 */
        const uint8_t *gtr = own_gtd ? get(own_gtd, "granter") : NULL;
        check(gtr && gtr[0] == 0x58 && gtr[1] == 33 && memcmp(gtr + 2, L.peer.ch, 33) == 0, "r14_granted_by_our_identity");
        snprintf(buf, sizeof buf, "/%s/system/capability/grants/system/validate/echo", L.pid);
        const uint8_t *eg = t_store_get(buf, strlen(buf));
        const uint8_t *egr = eg ? get(get(eg, "data"), "grants") : NULL;
        check(egr && *egr == 0x80, "r14_echo_grant_is_empty");
        /* its signature at system/signature/{hex(hash)} */
        const uint8_t *gch = g ? get(g, "content_hash") : NULL;
        static const char hx[] = "0123456789abcdef";
        int k = snprintf(buf, sizeof buf, "/%s/system/signature/", L.pid);
        for (int i = 0; gch && i < 33; i++) { buf[k++] = hx[gch[2 + i] >> 4]; buf[k++] = hx[gch[2 + i] & 15]; }
        buf[k] = 0;
        check(gch && t_store_get(buf, k) != NULL, "r14_grant_signature_is_bound");
    }

    /* ================= R10 check_outbound_sub_dispatch — PER-DIMENSION rows (C2/C16/C26) == */
    {
        bv relax_C = MAP(1, "include", ARR(1, T(C.pid)));
        bv relax_T = MAP(1, "include", ARR(1, T(Tg.pid)));
        const char *HP = "system/validate/echo", *OP = "echo", *RS = "system/handler/system/validate/echo";
        set_args(HP, OP, RS, L.pid, 0, NULL);
        check(own_gtd && check_outbound_sub_dispatch(own_gtd, args) == 1, "r10_all_four_dimensions_covered_allows_antecedent");
        set_args(HP, OP, RS, Tg.pid, 1, NULL);
        check(own_gtd && check_outbound_sub_dispatch(own_gtd, args) == 1, "r10_compose_target_minted_relaxation_allows");
        set_args(HP, OP, RS, Tg.pid, 1, relax_T.p);
        check(own_gtd && check_outbound_sub_dispatch(own_gtd, args) == 1, "r10_relaxation_scope_naming_target_allows_antecedent");
        set_args("system/tree", OP, RS, Tg.pid, 1, NULL);
        check(own_gtd && check_outbound_sub_dispatch(own_gtd, args) == 0, "r10_bypass_dimension1_handlers_refuses");
        set_args(HP, "get", RS, Tg.pid, 1, NULL);
        check(own_gtd && check_outbound_sub_dispatch(own_gtd, args) == 0, "r10_bypass_dimension2_operations_refuses");
        set_args(HP, OP, "system/handler/system/tree", Tg.pid, 1, NULL);
        check(own_gtd && check_outbound_sub_dispatch(own_gtd, args) == 0, "r10_bypass_dimension3_resources_refuses");
        set_args(HP, OP, RS, Tg.pid, 1, relax_C.p);
        check(own_gtd && check_outbound_sub_dispatch(own_gtd, args) == 0, "r10_bypass_dimension4_relaxation_names_third_peer_refuses");
        set_args(HP, OP, RS, Tg.pid, 0, NULL);
        check(own_gtd && check_outbound_sub_dispatch(own_gtd, args) == 0, "r10_ambient_foreign_target_refuses");
        /* the relaxation never rescues Dimensions 1-3 even when it names the target exactly */
        set_args("system/tree", OP, RS, L.pid, 0, NULL);
        check(own_gtd && check_outbound_sub_dispatch(own_gtd, args) == 0, "r10_dimension1_refuses_in_the_local_frame_too");
        /* an explicit grant `peers` naming the target passes without any relaxation */
        bv g_peers = MAP(1, "grants", ARR(1, MAP(4, "handlers", MAP(1, "include", ARR(1, T(HP))),
                                                    "resources", MAP(1, "include", ARR(1, T(RS))),
                                                    "operations", MAP(1, "include", ARR(1, T(OP))),
                                                    "peers", MAP(1, "include", ARR(1, T(Tg.pid))))));
        set_args(HP, OP, RS, Tg.pid, 0, NULL);
        check(check_outbound_sub_dispatch(g_peers.p, args) == 1, "r10_explicit_grant_peers_naming_target_allows");
        set_args(HP, OP, RS, C.pid, 0, NULL);
        check(check_outbound_sub_dispatch(g_peers.p, args) == 0, "r10_explicit_grant_peers_other_target_refuses");
        /* §5.4 — an UNMATCHABLE exclude on a path dimension excludes everything (grant arm) */
        bv g_unm = MAP(1, "grants", ARR(1, MAP(3, "handlers", MAP(2, "include", ARR(1, T(HP)), "exclude", ARR(1, T("../nope"))),
                                                  "resources", MAP(1, "include", ARR(1, T(RS))),
                                                  "operations", MAP(1, "include", ARR(1, T(OP))))));
        set_args(HP, OP, RS, L.pid, 0, NULL);
        check(check_outbound_sub_dispatch(g_unm.p, args) == 0, "r10_unmatchable_handlers_exclude_refuses");
        bv g_none = MAP(1, "grants", ARR(0));
        check(check_outbound_sub_dispatch(g_none.p, args) == 0, "r10_empty_grant_refuses");
    }

    /* ================= END TO END through serve_dispatch_outbound ======================== */
    {
        outcome o;
        o = run_dispatch(pd_presented(&capT, &Tg, &capT_sig, 0, NULL, NULL), Tg.pid);
        check(allowed(o), "e2e_compose_singular_carriers_allows");
        const uint8_t *cf = o.is_exec ? get(o.root_data, "capability") : NULL;
        check(cf && memcmp(cf + 2, capT.ch, 33) == 0, "e2e_presented_arm_relays_the_credential_hash");
        check(o.is_exec && texteq(get(o.root_data, "operation"), "echo"), "e2e_default_operation_is_echo");
        o = run_dispatch(pd_presented(&capT, &Tg, &capT_sig, 1, NULL, NULL), Tg.pid);
        check(allowed(o), "e2e_compose_plural_carriers_allows");
        /* R2 — all or none */
        o = run_dispatch(MAP(3, "target", T(tgt_uri), "value", value_v(), "reentry_capability", capT.ent), Tg.pid);
        check(refused400(o), "e2e_r2_capability_alone_is_400");
        o = run_dispatch(MAP(4, "target", T(tgt_uri), "value", value_v(), "reentry_capability", capT.ent,
                             "reentry_granters", ARR(1, Tg.peer.ent)), Tg.pid);
        check(refused400(o), "e2e_r2_two_of_three_is_400");
        o = run_dispatch(MAP(5, "target", T(tgt_uri), "value", value_v(), "reentry_capability", capT.ent,
                             "reentry_granters", ARR(0), "reentry_cap_signatures", ARR(1, capT_sig.ent)), Tg.pid);
        check(refused400(o), "e2e_r2_empty_array_counts_as_absent");
        o = run_dispatch(MAP(1, "target", T(tgt_uri)), Tg.pid);
        check(refused400(o), "e2e_r2_value_missing_is_400");
        /* ambient arm (C14) and R12 */
        o = run_dispatch(MAP(2, "target", T(tgt_uri), "value", value_v()), Tg.pid);
        check(refused403(o), "e2e_ambient_foreign_target_is_403_capability_denied");
        snprintf(buf, sizeof buf, "entity://%s/system/validate/echo", L.pid);
        o = run_dispatch(MAP(2, "target", T(buf), "value", value_v()), NULL);
        check(allowed(o), "e2e_ambient_local_target_allows_antecedent");
        check(o.is_exec && get(o.root_data, "capability") == NULL, "e2e_r12_ambient_execute_has_no_capability_field");
        /* R11 — a PEER-RELATIVE target falls back to the connection's remote */
        o = run_dispatch(MAP(2, "target", T("system/validate/echo"), "value", value_v()), NULL);
        check(allowed(o), "e2e_r11_relative_target_no_remote_allows_antecedent");
        o = run_dispatch(MAP(2, "target", T("system/validate/echo"), "value", value_v()), Tg.pid);
        check(refused403(o), "e2e_r11_relative_target_falls_back_to_the_remote_and_refuses_ambient");
        o = run_dispatch(pd_presented(&capT, &Tg, &capT_sig, 0, "system/validate/echo", NULL), Tg.pid);
        check(allowed(o), "e2e_r11_relative_target_presented_target_minted_allows");
        /* Dimension 2 on the wire (C31): the relayed operation is caller-visible and gated */
        o = run_dispatch(pd_presented(&capT, &Tg, &capT_sig, 0, NULL, "echo"), Tg.pid);
        check(allowed(o), "e2e_explicit_operation_echo_allows_antecedent");
        o = run_dispatch(pd_presented(&capT, &Tg, &capT_sig, 0, NULL, "get"), Tg.pid);
        check(refused403(o), "e2e_bypass_operation_not_in_handler_grant_is_403");
        /* Dimension 1/3 on the wire: a target the handler grant does not name */
        snprintf(buf, sizeof buf, "entity://%s/system/tree", Tg.pid);
        o = run_dispatch(pd_presented(&capT, &Tg, &capT_sig, 0, buf, NULL), Tg.pid);
        check(refused403(o), "e2e_bypass_target_not_in_handler_grant_is_403");
        /* Dimension 4 (C16): relaxation scope names a third peer; antecedent names the target */
        o = run_dispatch(pd_presented(&capPT, &Tg, &capPT_sig, 0, NULL, NULL), Tg.pid);
        check(allowed(o), "e2e_relaxation_scope_naming_target_allows_antecedent");
        o = run_dispatch(pd_presented(&capPC, &Tg, &capPC_sig, 0, NULL, NULL), Tg.pid);
        check(refused403(o), "e2e_relaxation_scope_naming_third_peer_is_403");
        /* R7 on the wire: a chain minted by a THIRD peer relaxes nothing toward the target */
        o = run_dispatch(pd_presented(&capC, &C, &capC_sig, 0, NULL, NULL), Tg.pid);
        check(refused403(o), "e2e_third_party_minted_credential_is_403");
        /* R15's wrong credential: a SESSION-shaped capability (granter = us, grantee = them) */
        ent sessT = token(L.peer.ch, Tg.peer.ch, narrow_grants());
        ent sessT_sig = sig(&L, sessT.ch);
        o = run_dispatch(pd_presented(&sessT, &L, &sessT_sig, 0, NULL, NULL), Tg.pid);
        check(refused403(o), "e2e_r15_session_shaped_capability_relaxes_nothing");
        /* R8 on the wire: the co-signed quorum */
        bv pdq = MAP(5, "target", T(tgt_uri), "value", value_v(), "reentry_capability", capQ.ent,
                     "reentry_granters", ARR(1, Tg.peer.ent), "reentry_cap_signatures", ARR(2, capQ_sigL.ent, capQ_sigT.ent));
        o = run_dispatch(pdq, Tg.pid);
        check(refused403(o), "e2e_quorum_rooted_credential_is_403");
        /* R6 negative on the wire */
        o = run_dispatch(pd_presented(&capT, &Tg, &unrelated_sig, 1, NULL, NULL), Tg.pid);
        check(refused403(o), "e2e_credential_without_its_signature_is_403");
        /* R5 — the handler grant: NOT OURS (C32) and ABSENT, each followed by a re-seed */
        ent foreign = token(C.peer.ch, L.peer.ch, narrow_grants());
        reg_store(grant_key, grant_key_len, foreign.ent.p, foreign.ent.n);
        o = run_dispatch(pd_presented(&capT, &Tg, &capT_sig, 0, NULL, NULL), Tg.pid);
        check(refused403(o), "e2e_r5_grant_not_granted_by_us_is_403");
        store_delete(grant_key, grant_key_len);
        o = run_dispatch(pd_presented(&capT, &Tg, &capT_sig, 0, NULL, NULL), Tg.pid);
        check(refused403(o), "e2e_r5_grant_absent_is_403");
        seed_dispatch_entities();
        o = run_dispatch(pd_presented(&capT, &Tg, &capT_sig, 0, NULL, NULL), Tg.pid);
        check(allowed(o), "e2e_r5_reseeded_grant_allows_again_antecedent");
        /* a WIDE grant is the one that ships (R14's warning): with it the BYPASS cannot fire */
        ent wide = token(L.peer.ch, L.peer.ch, ARR(1, MAP(4, "handlers", MAP(1, "include", ARR(1, T("*"))),
                                                         "resources", MAP(1, "include", ARR(1, T("*"))),
                                                         "operations", MAP(1, "include", ARR(1, T("*"))),
                                                         "peers", MAP(1, "include", ARR(1, T("*"))))));
        reg_store(grant_key, grant_key_len, wide.ent.p, wide.ent.n);
        o = run_dispatch(pd_presented(&capT, &Tg, &capT_sig, 0, NULL, "get"), Tg.pid);
        check(allowed(o), "e2e_wide_grant_cannot_discriminate_control");
        seed_dispatch_entities();
        o = run_dispatch(pd_presented(&capT, &Tg, &capT_sig, 0, NULL, "get"), Tg.pid);
        check(refused403(o), "e2e_narrow_grant_restored_discriminates");
    }

    printf("CASES %d\n", n_pass + n_fail);
    printf("== pd2-test: %d PASS, %d FAIL ==\n", n_pass, n_fail);
    return n_fail ? 1 : 0;
}
