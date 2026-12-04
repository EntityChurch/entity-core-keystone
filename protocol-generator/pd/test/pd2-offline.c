/* pd2-offline.c — THE ONLY THING THAT MEASURES §1.4's PD-2 GATE ON THIS PEER.
 *
 * §6.8 states the defect this gate closes is WIRE-INVISIBLE: "both readings produce a
 * well-formed response and differ only in which authority was consulted." So the oracle's
 * `dispatch_outbound_reentry` and `t1_2_concurrent_reentry` checks going green is NOT evidence
 * for it, and `tools/arc-probe` files the PD-2 arm under notDriven ("needs a second peer").
 * Deleting a case below does not turn a conformance number red — it SILENTLY STOPS MEASURING A
 * SECURITY RULE. PD2_PASS_FLOOR is what makes a dropped case a failure rather than a smaller
 * number nobody reads, and run-s3.sh reads the exit code.
 *
 * IT EXERCISES THE REAL CODE, NOT A COPY. The sibling KAT next door
 * (test/authz-peers-offline.c) MIRRORS `cap_permits` into the test file, and a mirrored guard
 * cannot fail when the code it guards changes. This file `#include`s src/ecodec/ecodec.c
 * verbatim, against the real libentitycore_codec, with the Pd message/outlet/clock/socket
 * plumbing shimmed in test/pdstub/ (see that header for the scope of the shim). It drives the
 * real [outbound_begin( and [outbound_gate( methods and reads what they emitted.
 *
 * WHAT IT CANNOT ESTABLISH, stated because the absence of the claim is the point: that
 * src/main.pd WIRES those rungs together, and that a refusal reaches the wire as
 * 403 capability_denied. Those are the canvas's, and run-s4.sh's.
 *
 * THE FOUR-CASE MINIMUM IS §1.4'S OWN: "A check set MUST discriminate a COMPOSE from a BYPASS:
 * the two obvious vectors — both sources agree -> allow, no source -> refuse — are exactly the
 * two that pass a peer whose credential path bypasses the grant. THE DISCRIMINATING VECTOR IS A
 * VALID CREDENTIAL PRESENTED TO A HANDLER WHOSE OWN GRANT DOES NOT COVER THE REQUEST -> MUST
 * REFUSE." And per the sweep recipe's field correction C2 there is one BYPASS ROW PER DIMENSION
 * rather than one overall, with THE PATTERN AND THE RESOURCE DECOUPLED: on this peer (as on
 * `io`) the resource target is derived from the same peer-relative target as the handler
 * pattern, so a single bypass row driven end-to-end leaves Dimensions 1 and 3 answering for
 * each other and deleting either reddens nothing. The per-dimension rows therefore call the
 * pure gate predicate directly with mismatched (pattern, resource) pairs.
 *
 * THE PLANTS, EXECUTED 2026-10-25 (each applied to src/ecodec/ecodec.c alone, run through
 * `./run-s3.sh pd2`, then restored). A plant whose victims are not named here was not run.
 *   drop Dimension 2 (operations)          -> pd2_bypass_operation_refuses,
 *                                             pd2_bypass_dim2_operation_only_refuses
 *   drop Dimension 1 / Dimension 3          -> pd2_bypass_dim1_handler_only_refuses /
 *                                             pd2_bypass_dim3_resource_only_refuses
 *   Dimension 4 relaxes unconditionally     -> pd2_ambient_foreign_target_refuses,
 *     (`if (!d4) d4 = 1`)                     pd2_quorum_rooted_credential_refuses,
 *                                             pd2_bypass_dim4_peers_only_refuses,
 *                                             r9_revoked_credential_refuses
 *   the relaxation's scope ignored          -> pd2_dim4_relax_scope_naming_another_peer_refuses
 *     (`d4 = 1` under have_relax)             ONLY; its antecedent stays green. At 65 cases
 *                                             this plant reddened NOTHING — C16's row was
 *                                             missing (the old dim4 row passes have_relax=0,
 *                                             which is the ambient default) — so it was added.
 *   foreign-frame root-granter check        -> r7_third_party_chain_refused_in_the_target_frame,
 *     (`return 1`, R7)                        r7_third_party_credential_refuses / _relaxes_nothing.
 *                                             Also reddened NOTHING at 65 cases: no fixture was
 *                                             minted by anyone but the target or us; added.
 *   R8's frame guard dropped                -> pd2_quorum_rooted_credential_refuses /
 *                                             _relaxes_nothing, r8b_quorum_refused_in_the_target_frame;
 *                                             r8a_* (its antecedents) stay green
 *   hash_ok forced to 1                     -> r6_lying_content_hash_relaxes_nothing
 *   hash_ok forced to 0                     -> every relaxing row (pd2_compose_*, r5_*, dim4
 *                                             antecedents, r9_revocation_lifted_*): 9 fail
 *   R9 clause 1 dropped                     -> r9c1_self_targeted_credential_relaxes_nothing
 *   one case deleted from this file         -> the FLOOR (73 ran, 74 required), rc != 0
 *
 * Build + run via `make pd2kat`, or `./run-s3.sh`.
 */
#include <stdarg.h>
#include "../src/ecodec/ecodec.c"

/* ── harness ─────────────────────────────────────────────────────────────────────────── */
static int g_pass = 0, g_fail = 0;

static void ck(const char *name, long got, long want)
{
    if (got == want) { g_pass++; printf("  [PASS] %-56s = %ld\n", name, got); }
    else { g_fail++; printf("  [FAIL] %-56s = %ld  want %ld\n", name, got, want); }
}
static void cks(const char *name, const char *got, const char *want)
{
    if (got && want && !strcmp(got, want)) { g_pass++; printf("  [PASS] %-56s = '%s'\n", name, got); }
    else { g_fail++; printf("  [FAIL] %-56s = '%s'  want '%s'\n", name, got ? got : "(null)",
                            want ? want : "(null)"); }
}
static void die(const char *what) { fprintf(stderr, "pd2-offline: FIXTURE BUILD FAILED: %s\n", what); exit(2); }

/* ── identities ──────────────────────────────────────────────────────────────────────── */
typedef struct {
    unsigned char priv[32], pub[32];
    char          pid[128];
    unsigned char h[33];      /* content_hash(system/peer{key_type, public_key}) */
    wbuf          ent;        /* the system/peer entity, for the bundle */
} kid;

static int peer_data(const unsigned char *pub, wbuf *d)
{   /* canonical: key_type(8) < public_key(10) */
    return wb_head(d, 5, 2) || wb_text(d, "key_type") || wb_text(d, "ed25519")
        || wb_text(d, "public_key") || wb_bytes(d, pub, 32);
}
static void mk_kid(kid *k)
{
    wbuf d = {0};
    size_t olen = 0;
    if (ec_ed25519_keygen(k->priv, k->pub) != EC_OK) die("keygen");
    if (peer_data(k->pub, &d)) die("peer data");
    if (ec_entity_hash("system/peer", d.p, d.len, k->h)) die("peer hash");
    memset(&k->ent, 0, sizeof k->ent);
    if (wb_entity(&k->ent, "system/peer", d.p, d.len, k->h)) die("peer entity");
    free(d.p);
    if (ec_peerid_format(1, 0, k->pub, 32, (uint8_t *)k->pid, sizeof k->pid - 1, &olen) != EC_OK)
        die("peerid");
    k->pid[olen] = '\0';
}
/* the LOCAL peer, from ecodec's own identity — not a second copy of it */
static void local_kid(kid *k)
{
    wbuf d = {0};
    ec_init_identity();
    memcpy(k->priv, g_priv, 32);
    memcpy(k->pub, g_pub, 32);
    snprintf(k->pid, sizeof k->pid, "%s", g_peer_id);
    if (peer_data(k->pub, &d)) die("local peer data");
    if (ec_entity_hash("system/peer", d.p, d.len, k->h)) die("local peer hash");
    memset(&k->ent, 0, sizeof k->ent);
    if (wb_entity(&k->ent, "system/peer", d.p, d.len, k->h)) die("local peer entity");
    free(d.p);
}

/* ── capability + signature fixtures ─────────────────────────────────────────────────── */
/* one grant entry; a NULL dimension is OMITTED. canonical: peers(5) < handlers(8) <
 * resources(9) < operations(10). */
static int emit_scope(wbuf *g, const char *key, const char *val)
{
    return wb_text(g, key) || wb_head(g, 5, 1) || wb_text(g, "include")
        || wb_head(g, 4, 1) || wb_text(g, val);
}
static int emit_grant_entry(wbuf *g, const char *peers, const char *handlers,
                            const char *resources, const char *operations)
{
    int n = (peers ? 1 : 0) + (handlers ? 1 : 0) + (resources ? 1 : 0) + (operations ? 1 : 0);
    if (wb_head(g, 5, (uint64_t)n)) return -1;
    if (peers      && emit_scope(g, "peers", peers)) return -1;
    if (handlers   && emit_scope(g, "handlers", handlers)) return -1;
    if (resources  && emit_scope(g, "resources", resources)) return -1;
    if (operations && emit_scope(g, "operations", operations)) return -1;
    return 0;
}

typedef struct {
    const unsigned char *granter;              /* 33B, or NULL => the multi-granter branch */
    const kid          **signers; int nsigners; uint64_t threshold;    /* multi only */
    const unsigned char *grantee;              /* 33B */
    const unsigned char *parent;               /* 33B, or NULL => root */
    uint64_t created_at, expires_at;           /* expires_at 0 => the field is ABSENT */
    int  ngrants;                              /* 0 => grants: [] (R9 clause 5's input) */
    const char *peers, *handlers, *resources, *operations;
} tokspec;

static int emit_grant_entry_arr(wbuf *g, const tokspec *s)
{
    return wb_head(g, 4, 1)
        || emit_grant_entry(g, s->peers, s->handlers, s->resources, s->operations);
}

/* canonical token data key order: grants(6) < parent(6) < grantee(7) < granter(7)
 * < created_at(10) < expires_at(10) */
static void build_token(const tokspec *s, wbuf *ent_out, unsigned char h33[33])
{
    wbuf d = {0}, g = {0};
    int nf = 4 + (s->parent ? 1 : 0) + (s->expires_at ? 1 : 0);  /* grants grantee granter created_at */
    if (s->ngrants) { if (emit_grant_entry_arr(&g, s)) die("grants"); }
    else if (wb_head(&g, 4, 0)) die("grants[]");
    if (wb_head(&d, 5, (uint64_t)nf)) die("tok head");
    if (wb_text(&d, "grants") || wb_raw(&d, g.p, g.len)) die("tok grants");
    if (s->parent && (wb_text(&d, "parent") || wb_bytes(&d, s->parent, 33))) die("tok parent");
    if (wb_text(&d, "grantee") || wb_bytes(&d, s->grantee, 33)) die("tok grantee");
    if (s->granter) { if (wb_text(&d, "granter") || wb_bytes(&d, s->granter, 33)) die("tok granter"); }
    else {   /* inline multi-granter {signers, threshold}: signers(7) < threshold(9) */
        if (wb_text(&d, "granter") || wb_head(&d, 5, 2)
            || wb_text(&d, "signers") || wb_head(&d, 4, (uint64_t)s->nsigners)) die("tok multi");
        for (int i = 0; i < s->nsigners; i++)
            if (wb_bytes(&d, s->signers[i]->h, 33)) die("tok signer");
        if (wb_text(&d, "threshold") || wb_head(&d, 0, s->threshold)) die("tok threshold");
    }
    if (wb_text(&d, "created_at") || wb_head(&d, 0, s->created_at)) die("tok created");
    if (s->expires_at && (wb_text(&d, "expires_at") || wb_head(&d, 0, s->expires_at))) die("tok exp");
    if (ec_entity_hash("system/capability/token", d.p, d.len, h33)) die("tok hash");
    memset(ent_out, 0, sizeof *ent_out);
    if (wb_entity(ent_out, "system/capability/token", d.p, d.len, h33)) die("tok entity");
    free(d.p); free(g.p);
}

static void build_sig(wbuf *ent_out, unsigned char h33[33], const kid *signer,
                     const unsigned char target33[33])
{   /* canonical: signer(6) < target(6) < algorithm(9) < signature(9) */
    wbuf d = {0};
    unsigned char sig[64];
    if (ec_ed25519_sign(signer->priv, target33, 33, sig) != EC_OK) die("sign");
    if (wb_head(&d, 5, 4)
        || wb_text(&d, "signer")    || wb_bytes(&d, signer->h, 33)
        || wb_text(&d, "target")    || wb_bytes(&d, target33, 33)
        || wb_text(&d, "algorithm") || wb_text(&d, "ed25519")
        || wb_text(&d, "signature") || wb_bytes(&d, sig, 64)) die("sig data");
    if (ec_entity_hash("system/signature", d.p, d.len, h33)) die("sig hash");
    memset(ent_out, 0, sizeof *ent_out);
    if (wb_entity(ent_out, "system/signature", d.p, d.len, h33)) die("sig entity");
    free(d.p);
}

/* ── the request frame ───────────────────────────────────────────────────────────────── */
#define FMAX EC_OB_MAX
typedef struct {
    const char *target;
    const char *operation;
    int  no_value;                 /* omit `value` — R2's own separate 400 */
    const wbuf *cred;              /* NULL => the capability carrier is ABSENT */
    const wbuf *gran[FMAX]; int ngran;
    const wbuf *csig[FMAX]; int ncsig;
    int  plural;                   /* 1 => reentry_granters/_cap_signatures; 0 => singular */
    int  empty_arrays;             /* 1 => emit the plural keys as [] (counts as ABSENT) */
    int  bad_member;               /* 1 => ONE GOOD MEMBER PLUS ONE BAD ONE in the granters
                                    *      array — C6's discriminator for "reported as
                                    *      absent, never as a silently shorter list" */
    int  lie_about_cred_hash;      /* 1 => corrupt the credential's content_hash field */
} framespec;

static int emit_ent_array(wbuf *w, const wbuf *const *items, int n, int bad_member)
/* `items` is const-qualified two levels deep so `f->gran` off a `const framespec *`
 * matches exactly — in C, silently dropping the inner const is a diagnostic. */
{
    if (wb_head(w, 4, (uint64_t)(n + (bad_member ? 1 : 0)))) return -1;
    for (int i = 0; i < n; i++) if (wb_raw(w, items[i]->p, items[i]->len)) return -1;
    /* a text string is not a {type,data} entity, so bundle_add cannot hash it */
    if (bad_member && wb_text(w, "not-an-entity")) return -1;
    return 0;
}

static void install_frame(const framespec *f)
{
    wbuf pdat = {0}, pent = {0}, ed = {0}, root = {0}, env = {0}, credcopy = {0};
    unsigned char ph[33], eh[33];
    const wbuf *cred = f->cred;
    int nkeys = 1 /*target*/ + 1 /*operation*/ + (f->no_value ? 0 : 1);
    int emit_gr = (f->ngran > 0 || f->empty_arrays || f->bad_member);
    int emit_cs = (f->ncsig > 0 || f->empty_arrays);

    if (cred && f->lie_about_cred_hash) {
        /* wb_entity's shape is {data, type, content_hash} with content_hash LAST, so the
         * final 33 bytes of the encoding are the claimed hash. Flip one. */
        if (wb_raw(&credcopy, cred->p, cred->len)) die("cred copy");
        credcopy.p[credcopy.len - 1] ^= 0xff;
        cred = &credcopy;
    }
    nkeys += (cred ? 1 : 0) + (emit_gr ? 1 : 0) + (emit_cs ? 1 : 0);

    /* params.data, ordered by key length: value(5) target(6) operation(9)
     * reentry_granter(15) reentry_granters(16) reentry_capability(18)
     * reentry_cap_signature(21) reentry_cap_signatures(22) */
    if (wb_head(&pdat, 5, (uint64_t)nkeys)) die("pdat head");
    if (!f->no_value && (wb_text(&pdat, "value") || wb_head(&pdat, 5, 1)
                         || wb_text(&pdat, "v") || wb_text(&pdat, "ping"))) die("value");
    if (wb_text(&pdat, "target") || wb_text(&pdat, f->target)) die("target");
    if (wb_text(&pdat, "operation") || wb_text(&pdat, f->operation)) die("operation");
    if (emit_gr && !f->plural) {
        if (wb_text(&pdat, "reentry_granter")
            || wb_raw(&pdat, f->gran[0]->p, f->gran[0]->len)) die("granter");
    } else if (emit_gr) {
        if (wb_text(&pdat, "reentry_granters")
            || emit_ent_array(&pdat, f->gran, f->empty_arrays ? 0 : f->ngran, f->bad_member))
            die("granters");
    }
    if (cred && (wb_text(&pdat, "reentry_capability") || wb_raw(&pdat, cred->p, cred->len)))
        die("capability");
    if (emit_cs && !f->plural) {
        if (wb_text(&pdat, "reentry_cap_signature")
            || wb_raw(&pdat, f->csig[0]->p, f->csig[0]->len)) die("cap sig");
    } else if (emit_cs) {
        if (wb_text(&pdat, "reentry_cap_signatures")
            || emit_ent_array(&pdat, f->csig, f->empty_arrays ? 0 : f->ncsig, 0)) die("cap sigs");
    }

    if (ec_entity_hash("primitive/any", pdat.p, pdat.len, ph)) die("params hash");
    if (wb_entity(&pent, "primitive/any", pdat.p, pdat.len, ph)) die("params entity");
    /* EXECUTE data — only `params` is read on this path; uri/operation/request_id are
     * carried so the fixture is a well-formed request rather than a minimal stub. */
    if (wb_head(&ed, 5, 4)
        || wb_text(&ed, "uri")        || wb_text(&ed, "system/validate/dispatch-outbound")
        || wb_text(&ed, "params")     || wb_raw(&ed, pent.p, pent.len)
        || wb_text(&ed, "operation")  || wb_text(&ed, "dispatch")
        || wb_text(&ed, "request_id") || wb_text(&ed, "pd2-kat")) die("exec data");
    if (ec_entity_hash("system/protocol/execute", ed.p, ed.len, eh)) die("exec hash");
    if (wb_entity(&root, "system/protocol/execute", ed.p, ed.len, eh)) die("exec entity");
    /* envelope.included is EMPTY on purpose: everything the chain needs arrives NESTED IN
     * PARAMS, which is precisely the input R6's merged bundle exists for. A fixture that
     * also seeded `included` would be the parent-envelope copy that let the `python`
     * vanguard pass with a mis-keyed bundle. */
    if (wb_head(&env, 5, 2) || wb_text(&env, "root") || wb_raw(&env, root.p, root.len)
        || wb_text(&env, "included") || wb_head(&env, 5, 0)) die("envelope");

    if (env.len > g_rbuf_cap) {
        unsigned char *nb = (unsigned char *)realloc(g_rbuf, env.len);
        if (!nb) die("rbuf");
        g_rbuf = nb; g_rbuf_cap = env.len;
    }
    memcpy(g_rbuf, env.p, env.len);
    g_rbuf_len = env.len;
    /* pdat/pent/ed/root/credcopy are COPIED into the frame, so they can go now. */
    free(pdat.p); free(pent.p); free(ed.p); free(root.p); free(env.p); free(credcopy.p);
}

/* ── driving the rungs, in the order src/main.pd wires them ──────────────────────────── */
static t_ecodec g_kat_self;
static int rung_params(void)
{
    ec_stub_sel[0] = '\0'; ec_stub_val = -1;
    ecodec_outbound_begin(&g_kat_self);
    if (strcmp(ec_stub_sel, "ob_params_ok") != 0) { g_fail++; printf("  [FAIL] rung 1 emitted '%s'\n", ec_stub_sel); return -1; }
    return (int)ec_stub_val;
}
static int rung_gate(void)
{
    ec_stub_sel[0] = '\0'; ec_stub_val = -1;
    ecodec_outbound_gate(&g_kat_self);
    if (strcmp(ec_stub_sel, "ob_gate_ok") != 0) { g_fail++; printf("  [FAIL] rung 2 emitted '%s'\n", ec_stub_sel); return -1; }
    return (int)ec_stub_val;
}

/* ── THE FLOOR. Every check below is counted; a DROPPED case is a failure, not a smaller
 * number nobody reads. Raise this deliberately when you add a case. ─────────────────── */
#define PD2_PASS_FLOOR 74

int main(void)
{
    /* the §7a scaffolding run mode, as run-s4.sh sets it. validate_on() caches on first
     * read, so this must precede every other call into ecodec. */
    setenv("EC_VALIDATE", "1", 1);
    unsetenv("EC_NAME");                       /* an ephemeral identity is enough here */

    kid P, B, C, M;
    char echo_abs[400], echo_rel_uri[64];
    unsigned char cred_h[33], self_h[33], qcred_h[33], nog_h[33], sh[33];
    wbuf cred = {0}, cred_sig = {0}, self = {0}, self_sig = {0};
    wbuf qcred = {0}, qsig_p = {0}, qsig_b = {0};
    wbuf other = {0}, other_sig = {0}, expd = {0}, expd_sig = {0};
    wbuf nogrants = {0}, nogrants_sig = {0}, wrongsig = {0};
    wbuf pcred_b = {0}, pcred_b_sig = {0}, pcred_c = {0}, pcred_c_sig = {0};
    unsigned char pcred_b_h[33], pcred_c_h[33], ccred_h[33];
    wbuf ccred = {0}, ccred_sig = {0};
    uint64_t now = wall_ms();

    memset(&g_kat_self, 0, sizeof g_kat_self);
    g_self = &g_kat_self;
    local_kid(&P);
    mk_kid(&B); mk_kid(&C); mk_kid(&M);
    printf("== pd2-offline: §1.4 PD-2 gate, real ecodec.c over real libentitycore_codec ==\n");
    printf("   local=%s target=%s\n", P.pid, B.pid);

    snprintf(echo_abs, sizeof echo_abs, "entity://%s/system/validate/echo", B.pid);
    snprintf(echo_rel_uri, sizeof echo_rel_uri, "system/validate/echo");

    const char *REL_ECHO   = "system/validate/echo";
    const char *RES_ECHO   = "system/handler/system/validate/echo";
    const char *RES_TREE   = "system/handler/system/tree";
    const char *DISPATCHER = "system/validate/dispatch-outbound";

    /* ══ R3 — the peer-relative path, and the CONDITIONAL strip ═════════════════════════
     * ⛔ The recipe's own suggested test — f("system/protocol/connect") ==
     * "system/protocol/connect" — is INERT: it returns at the leading-'/' branch and never
     * reaches the conditional. Field correction C1. The DISCRIMINATING input is an ABSOLUTE
     * path whose first segment is NOT a peer-id; that row is marked. */
    {
        char got[400], in[400]; int ok = 1;
        struct { const char *in, *want; } rows[] = {
            { "system/tree",                     "system/tree" },            /* bare */
            { "system/protocol/connect",         "system/protocol/connect" }, /* INERT (C1) */
            { "/system/protocol/connect",        "system/protocol/connect" }, /* ⭐ DECIDES */
            { "/system/tree",                    "system/tree" },             /* ⭐ DECIDES */
        };
        for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
            peer_relative_of(rows[i].in, got, sizeof got);
            if (strcmp(got, rows[i].want)) { ok = 0; printf("       '%s' -> '%s' want '%s'\n", rows[i].in, got, rows[i].want); }
        }
        ck("r3_non_peer_id_first_segment_is_not_stripped", ok, 1);

        snprintf(in, sizeof in, "/%s/system/tree", B.pid);
        peer_relative_of(in, got, sizeof got);
        cks("r3_absolute_peer_id_is_stripped", got, "system/tree");
        snprintf(in, sizeof in, "entity://%s/system/tree", B.pid);
        peer_relative_of(in, got, sizeof got);
        cks("r3_scheme_and_authority_are_stripped", got, "system/tree");
    }

    /* ══ R4 — both pattern spellings map to ONE store key ══════════════════════════════ */
    {
        char g1[400], g2[400], g3[400], want[400], absol[400], sch[400];
        snprintf(absol, sizeof absol, "/%s/%s", P.pid, DISPATCHER);
        snprintf(sch, sizeof sch, "entity://%s/%s", P.pid, DISPATCHER);
        snprintf(want, sizeof want, "system/capability/grants/%s", DISPATCHER);
        grant_path_for(P.pid, DISPATCHER, g1, sizeof g1);
        grant_path_for(P.pid, absol, g2, sizeof g2);
        grant_path_for(P.pid, sch, g3, sizeof g3);
        ck("r4_both_spellings_give_one_key",
           (strcmp(g1, want) == 0 && strcmp(g2, want) == 0 && strcmp(g3, want) == 0), 1);
        /* and a FOREIGN prefix is NOT stripped: that grant is not ours to answer for */
        snprintf(absol, sizeof absol, "/%s/%s", B.pid, DISPATCHER);
        grant_path_for(P.pid, absol, g2, sizeof g2);
        ck("r4_foreign_prefix_is_not_stripped", strcmp(g2, want) != 0, 1);
    }

    /* ══ R14 — the scaffold grant is BOUND, and it is NARROW ═══════════════════════════
     * ⚠ An empty grant and a wide grant fail in OPPOSITE directions and both look fine:
     * empty refuses the legitimate probe (loud), wide accepts everything and the BYPASS
     * rows below cannot fire (silent). The second is the one that ships. */
    bootstrap_own_grants();
    {
        char gpath[400];
        grant_path_for(P.pid, DISPATCHER, gpath, sizeof gpath);
        const char *t = store_entity_type(gpath);
        cks("r14_grant_entity_bound_at_the_spec_path", t ? t : "(absent)",
            "system/capability/token");
        dent *d = dstore_find(gpath);
        ck("r14_grant_is_readable", d && d->type ? 1 : 0, 1);
        if (d && d->type) {
            cbor_rd grants, sc, inc, r;
            int mj; uint64_t n = 0;
            int have = cbor_map_find(d->data, d->dlen, 0, "grants", &grants);
            ck("r14_grant_has_grants", have, 1);
            r.p = d->data; r.len = d->dlen; r.pos = have ? grants.pos : 0;
            if (have) cbor_head(&r, &mj, &n);
            ck("r14_grant_has_exactly_one_entry", (long)n, 1);
            /* the narrowness itself: operations.include == ["echo"], not "*" and not [] */
            int narrow = 0;
            if (cbor_map_find(d->data, d->dlen, r.pos, "operations", &sc)
                && cbor_map_find(d->data, d->dlen, sc.pos, "include", &inc)) {
                cbor_rd a = { d->data, d->dlen, inc.pos }; int am; uint64_t an = 0;
                if (cbor_head(&a, &am, &an) == 0 && am == 4 && an == 1) {
                    char e[64]; cbor_rd ev = { d->data, d->dlen, a.pos };
                    if (cbor_get_text(&ev, e, sizeof e) == 0 && !strcmp(e, "echo")) narrow = 1;
                }
            }
            ck("r14_operations_include_is_exactly_echo", narrow, 1);
            /* NO `peers` dimension: §5.2's {include:[local]} default then applies AND IS
             * STILL CHECKED, which is what makes the ambient foreign-target row a refusal
             * and the relaxation an observable exemption. */
            ck("r14_no_peers_dimension_so_the_default_is_checked",
               cbor_map_find(d->data, d->dlen, r.pos, "peers", &sc) ? 0 : 1, 1);
        }
    }

    /* ══ the shared credential fixtures ═══════════════════════════════════════════════
     * ⭐ THE SESSION CAPABILITY IS THE WRONG CREDENTIAL (R15). The reentry credential is
     * minted BY THE TARGET (granter = B), names THIS peer as `grantee`, is narrow, and
     * carries NO `peers` scope — §1.4's ordinary reentry shape, where absent means the
     * granter: "you may dispatch back to me". A session capability's granter is the
     * RESPONDER, so under R9 it relaxes nothing and the gate refuses; two peers' smokes
     * elsewhere in the cohort had been sending exactly that, and nothing checked until
     * PD-2 landed. */
    {
        tokspec t = {0};
        unsigned char oh[33], xh[33];
        t.granter = B.h; t.grantee = P.h; t.created_at = now; t.ngrants = 1;
        t.handlers = REL_ECHO; t.operations = "echo";
        build_token(&t, &cred, cred_h);
        build_sig(&cred_sig, sh, &B, cred_h);

        /* SELF-minted, to us — R9 clause 1's ONLY discriminating fixture (C4): with a
         * B-minted credential and target == local the ROOT-TRUST rung already refuses, so
         * clause 1 never decides and planting it away reddens nothing. */
        t.granter = P.h; build_token(&t, &self, self_h);
        build_sig(&self_sig, sh, &P, self_h);

        /* granted to SOMEONE ELSE — §1.4's Presented arm names THIS peer as grantee */
        t.granter = B.h; t.grantee = M.h; build_token(&t, &other, oh);
        build_sig(&other_sig, sh, &B, oh);

        /* EXPIRED — "it is valid: not expired, not revoked, chain-verified" */
        t.grantee = P.h; t.expires_at = now > 60000 ? now - 60000 : 1;
        build_token(&t, &expd, xh);
        build_sig(&expd_sig, sh, &B, xh);
        t.expires_at = 0;

        /* ZERO grant entries — R9 clause 5 */
        t.ngrants = 0; build_token(&t, &nogrants, nog_h);
        build_sig(&nogrants_sig, sh, &B, nog_h);
        t.ngrants = 1;

        /* a signature over the WRONG target: the carrier is PRESENT (so the triple still
         * counts 3 and R2 is not what refuses) but the chain cannot verify. This is also
         * R6's named negative — drop the cap signature from the bundle and the chain MUST
         * become unverifiable. */
        build_sig(&wrongsig, sh, &B, P.h);

        /* the K-of-N quorum root: signers {P, B, C}, threshold 2, SIGNED BY P AND B.
         * ⭐ B IS A GENUINE CO-SIGNER — that is the discriminating input. A probe that only
         * presents a listed-but-unsigned constituent finds it correctly refused and wrongly
         * concludes the branch is sound. grantee = us and one grant entry, so clauses 4 and
         * 5 both pass and R8 is the clause that decides. */
        const kid *sg[3] = { &P, &B, &C };
        tokspec q = {0};
        q.granter = NULL; q.signers = sg; q.nsigners = 3; q.threshold = 2;
        q.grantee = P.h; q.created_at = now; q.ngrants = 1;
        q.handlers = REL_ECHO; q.operations = "echo";
        build_token(&q, &qcred, qcred_h);
        build_sig(&qsig_p, sh, &P, qcred_h);
        build_sig(&qsig_b, sh, &B, qcred_h);

        /* C16's Dimension-4 fixtures: target-minted credentials that DO carry a `peers`
         * scope. One names the target (B) — the antecedent — and one names a THIRD peer
         * (C), so the relaxation is real, verified, and does not cover the target. Without
         * the second, a gate that ignores the relaxation's scope and relaxes Dimension 4
         * for ANY valid credential stays green on every other row (measured 2026-10-25:
         * planting `d4 = 1` under `have_relax` reddened nothing at 65 cases). */
        t.granter = B.h; t.grantee = P.h; t.ngrants = 1; t.expires_at = 0;
        t.peers = B.pid; build_token(&t, &pcred_b, pcred_b_h);
        build_sig(&pcred_b_sig, sh, &B, pcred_b_h);
        t.peers = C.pid; build_token(&t, &pcred_c, pcred_c_h);
        build_sig(&pcred_c_sig, sh, &B, pcred_c_h);
        t.peers = NULL;

        /* minted by a THIRD peer (C), to us, valid in C's own frame — the fixture for the
         * FOREIGN-FRAME ROOT-GRANTER test (R7). Presented for a dispatch to B, it must
         * relax nothing: a root B did not grant is not B's word. Without it, planting
         * that comparison to `return 1` reddened nothing (measured 2026-10-25). */
        t.granter = C.h; build_token(&t, &ccred, ccred_h);
        build_sig(&ccred_sig, sh, &C, ccred_h);
        t.granter = B.h;
    }

    framespec base = {0};
    base.target = echo_abs; base.operation = "echo"; base.plural = 1;
    base.cred = &cred;
    base.gran[0] = &B.ent; base.ngran = 1;
    base.csig[0] = &cred_sig; base.ncsig = 1;

    /* ══ R1 / R2 — the carriers and the all-or-none count ══════════════════════════════ */
    {
        framespec f = base;
        install_frame(&f);
        ck("r1_plural_carriers_accepted", rung_params(), 1);
        ck("r1_plural_counts_three_present", g_ob.n_present, 3);

        f.plural = 0;                      /* TRANSITIONAL: what the PINNED oracle sends */
        install_frame(&f);
        ck("r1_singular_carriers_accepted_as_a_list_of_one", rung_params(), 1);
        ck("r1_singular_counts_three_present", g_ob.n_present, 3);

        /* ⭐ C6's discriminator: ONE GOOD MEMBER PLUS ONE BAD ONE. A one-member malformed
         * array cannot tell "reported as absent" from "a silently shorter list" — both
         * answer the empty list. With a good member present, the two readings differ:
         * absent makes the triple PARTIAL (400), a shorter list leaves it at 3. */
        f = base; f.bad_member = 1;
        install_frame(&f);
        ck("r1_malformed_array_is_absent_not_a_shorter_list", rung_params(), 0);
        ck("r1_malformed_array_leaves_the_triple_partial", g_ob.n_present, 2);

        f = base; f.empty_arrays = 1;      /* an empty array counts as ABSENT */
        install_frame(&f);
        ck("r2_empty_arrays_count_as_absent_so_partial", rung_params(), 0);

        f = base; f.ngran = 0; f.ncsig = 0;   /* capability only — 1 of 3 */
        install_frame(&f);
        ck("r2_capability_alone_is_invalid_params", rung_params(), 0);

        f = base; f.ncsig = 0;                /* capability + granters — 2 of 3 */
        install_frame(&f);
        ck("r2_two_of_three_is_invalid_params", rung_params(), 0);

        f = base; f.cred = NULL; f.ngran = 0; f.ncsig = 0;   /* 0 of 3 — the AMBIENT arm */
        install_frame(&f);
        ck("r2_none_present_is_the_ambient_arm", rung_params(), 1);
        ck("r2_ambient_counts_zero_present", g_ob.n_present, 0);

        f = base; f.no_value = 1;             /* `value` — its own separate refusal */
        install_frame(&f);
        ck("r2_missing_value_is_invalid_params", rung_params(), 0);
    }

    /* ══ R11 — target_peer, and why the connection fallback is REQUIRED ════════════════ */
    {
        framespec f = base;
        install_frame(&f);
        rung_params();
        cks("r11_absolute_uri_names_the_target", g_ob.target_peer, B.pid);

        /* a PEER-RELATIVE uri names no peer, so extract_peer answers the LOCAL peer and
         * Dimension 4 would PASS VACUOUSLY on the default {include:[local]} — "the
         * exemption would then never be exercised and a bypass would read as a compose". */
        ec_conn fake;
        memset(&fake, 0, sizeof fake);
        fake.fd = -1;
        snprintf(fake.hello_peer, sizeof fake.hello_peer, "%s", B.pid);
        g_cur_conn = &fake;
        f.target = echo_rel_uri;
        install_frame(&f);
        rung_params();
        cks("r11_peer_relative_uri_falls_back_to_the_connection_remote", g_ob.target_peer, B.pid);
        g_cur_conn = NULL;
        install_frame(&f);
        rung_params();
        cks("r11_without_the_fallback_it_would_be_the_local_peer", g_ob.target_peer, P.pid);
    }

    /* ══ R10 — THE GATE. The four cases §1.4 names, end to end through the rungs ═══════ */
    {
        framespec f = base;

        /* ANTECEDENT: the AMBIENT arm is not a blanket refusal. Target == us, so §3.6's
         * absent-`peers` default is SATISFIED and Dimensions 1-3 are shown reachable.
         * Without this row every refusal below is satisfied by a gate that denies all. */
        char self_abs[400];
        snprintf(self_abs, sizeof self_abs, "entity://%s/system/validate/echo", P.pid);
        f = base; f.cred = NULL; f.ngran = 0; f.ncsig = 0; f.target = self_abs;
        install_frame(&f);
        ck("pd2_ambient_self_target_params_ok", rung_params(), 1);
        ck("pd2_ambient_self_target_allows", rung_gate(), 1);

        /* CASE 3 — AMBIENT, FOREIGN target, the grant names no peers -> REFUSE. §1.4:
         * implementations "MUST NOT skip the check on an absent `peers` field; doing so
         * authorizes a foreign namespace under a grant nobody scoped for one." */
        f.target = echo_abs;
        install_frame(&f);
        rung_params();
        ck("pd2_ambient_foreign_target_refuses", rung_gate(), 0);

        /* CASE 1 — COMPOSE: a valid target-minted credential AND a handler grant that
         * covers the request -> ALLOW. This is also R7's ACCEPTANCE case and R8's case (c);
         * without it, "an arm that LOOKS IMPLEMENTED AND DENIES EVERYTHING" satisfies every
         * refusal row here. */
        f = base;
        install_frame(&f);
        rung_params();
        ck("pd2_compose_allows", rung_gate(), 1);
        ck("pd2_compose_allows_by_relaxing_dimension_4", g_ob.relaxed, 1);

        /* CASE 2, ⭐ THE ONLY DISCRIMINATING VECTOR: the SAME valid credential, an operation
         * the handler's OWN grant does not cover -> MUST REFUSE. A peer that treats the
         * credential as a standalone authorizer allows this and passes cases 1 and 3 anyway. */
        f.operation = "get";
        install_frame(&f);
        rung_params();
        ck("pd2_bypass_operation_refuses", rung_gate(), 0);
        /* and the credential is STILL VALID on that input — the refusal is the GRANT's, not
         * a credential fault. Asserting this is what makes the row above a BYPASS test
         * rather than an accidental re-test of credential verification. */
        ck("pd2_bypass_operation_credential_still_valid", g_ob.relaxed, 1);

        /* CASE 4 — the quorum-rooted credential: refuse, and relax NOTHING (R8). */
        f = base;
        f.cred = &qcred;
        f.gran[0] = &P.ent; f.gran[1] = &B.ent; f.gran[2] = &C.ent; f.ngran = 3;
        f.csig[0] = &qsig_p; f.csig[1] = &qsig_b; f.ncsig = 2;
        install_frame(&f);
        rung_params();
        ck("pd2_quorum_rooted_credential_refuses", rung_gate(), 0);
        ck("pd2_quorum_rooted_credential_relaxes_nothing", g_ob.relaxed, 0);

        /* CASE 5 — C16: DIMENSION 4's OWN BYPASS ROW. A VALID target-minted credential
         * whose relaxation scope does NOT name the target -> REFUSE. This is not the
         * ambient row (that tests the absent-`peers` DEFAULT); it tests that the
         * relaxation is evaluated against its scope rather than granted for being valid.
         * Antecedent first, through the same rungs: the same shape with the scope naming
         * the target allows, by the relaxation. */
        f = base; f.cred = &pcred_b; f.csig[0] = &pcred_b_sig;
        install_frame(&f);
        rung_params();
        ck("pd2_dim4_relax_scope_naming_target_allows", rung_gate(), 1);
        ck("pd2_dim4_relax_scope_naming_target_relaxed", g_ob.relaxed, 1);
        f = base; f.cred = &pcred_c; f.csig[0] = &pcred_c_sig;
        install_frame(&f);
        ck("pd2_dim4_relax_scope_naming_another_peer_params_ok", rung_params(), 1);
        ck("pd2_dim4_relax_scope_naming_another_peer_refuses", rung_gate(), 0);
        /* and the credential is VALID — the refusal is the scope's, not a chain fault */
        ck("pd2_dim4_relax_scope_naming_another_peer_still_relaxes", g_ob.relaxed, 1);
    }

    /* ══ R10, ONE BYPASS ROW PER DIMENSION (field correction C2) ═══════════════════════
     * ⛔ Found TWICE independently. On this peer the resource target is DERIVED from the
     * same peer-relative target as the handler pattern, so an end-to-end bypass row leaves
     * Dimensions 1 and 3 answering for each other and deleting either reddens nothing —
     * exactly what happened on `io`. These rows call the pure predicate with the pattern
     * and the resource DECOUPLED, so each dimension has a row that only it can satisfy. */
    {
        framespec f = base;
        install_frame(&f);
        rung_params();
        dent *og = ob_own_grant();
        wbuf b = {0};
        if (!og || ob_build_bundle(&b) != 0) die("bundle for the per-dimension rows");
        size_t rpos = 0; int rpres = 0;
        int relax = target_minted_peers_relaxation(b.p, b.len, P.pid, B.pid, g_ob.cap_h,
                                                   &rpos, &rpres);
        ck("pd2_dim_antecedent_credential_verifies", relax, 1);

        #define GATE(pat, op, res) check_outbound_sub_dispatch(P.pid, B.pid, (pat), (op), (res), \
                                        og->data, og->dlen, b.p, b.len, relax, rpos, rpres)
        ck("pd2_all_four_dimensions_covered_allows", GATE(REL_ECHO, "echo", RES_ECHO), 1);
        ck("pd2_bypass_dim1_handler_only_refuses",  GATE("system/tree", "echo", RES_ECHO), 0);
        ck("pd2_bypass_dim2_operation_only_refuses", GATE(REL_ECHO, "get", RES_ECHO), 0);
        ck("pd2_bypass_dim3_resource_only_refuses", GATE(REL_ECHO, "echo", RES_TREE), 0);
        /* Dimension 4's own row: the same covered request, NO relaxation, foreign target. */
        ck("pd2_bypass_dim4_peers_only_refuses",
           check_outbound_sub_dispatch(P.pid, B.pid, REL_ECHO, "echo", RES_ECHO,
                                       og->data, og->dlen, b.p, b.len, 0, 0, 0), 0);
        /* and the relaxation is consulted ONLY at step 4: a relaxation that covers the
         * target cannot rescue a request Dimensions 1-3 reject. */
        ck("pd2_relaxation_does_not_rescue_dims_1_to_3", GATE("system/tree", "get", RES_TREE), 0);

        /* ══ R8's THREE cases, through the REAL walk, on the REAL bundle ════════════════
         * (a) the same quorum DOES verify in the LOCAL frame; (b) rooted at the TARGET it
         * is refused; (c) a single-signature root minted by the target DOES relax
         * (pd2_compose_* above). Without (a) and (c) the test cannot tell "correctly
         * refuses a quorum" from "refuses everything". Field correction C3 adds that all
         * three can pass with the guard DEAD, so the rows are written against the frame
         * test itself: the SAME walk, the SAME fixture, only `root_pid` changes. */
        free(b.p); memset(&b, 0, sizeof b);
        {
            framespec q = base;
            q.cred = &qcred;
            q.gran[0] = &P.ent; q.gran[1] = &B.ent; q.gran[2] = &C.ent; q.ngran = 3;
            q.csig[0] = &qsig_p; q.csig[1] = &qsig_b; q.ncsig = 2;
            install_frame(&q);
            rung_params();
            if (ob_build_bundle(&b) != 0) die("quorum bundle");
            ck("r8a_quorum_verifies_in_the_local_frame_null_root",
               ec_verify_cap_chain_rooted_at(b.p, b.len, g_ob.cap_h, NULL), 1);
            ck("r8a_quorum_verifies_with_root_pid_equal_to_local",
               ec_verify_cap_chain_rooted_at(b.p, b.len, g_ob.cap_h, P.pid), 1);
            ck("r8b_quorum_refused_in_the_target_frame",
               ec_verify_cap_chain_rooted_at(b.p, b.len, g_ob.cap_h, B.pid), 0);
            free(b.p); memset(&b, 0, sizeof b);
        }
        #undef GATE
    }

    /* ══ R9 — every clause is required, and failing any relaxes NOTHING ════════════════
     * None of these is an error and none refuses the dispatch by itself: the handler's
     * grant then gates unrelaxed, which for a foreign target means refuse. Each clause has
     * its OWN row because every other row would pass with that clause deleted. */
    {
        framespec f;
        /* clause 2 — the signature does not verify (also R6's negative: drop the cap
         * signature from the bundle and the chain MUST become unverifiable) */
        f = base; f.csig[0] = &wrongsig;
        install_frame(&f); rung_params(); rung_gate();
        ck("r9_unsigned_credential_relaxes_nothing", g_ob.relaxed, 0);

        /* clause 4 — granted to SOMEONE ELSE */
        f = base; f.cred = &other; f.csig[0] = &other_sig;
        install_frame(&f); rung_params(); rung_gate();
        ck("r9_credential_for_another_grantee_relaxes_nothing", g_ob.relaxed, 0);

        /* clause 2, temporal — an EXPIRED credential */
        f = base; f.cred = &expd; f.csig[0] = &expd_sig;
        install_frame(&f); rung_params(); rung_gate();
        ck("r9_expired_credential_relaxes_nothing", g_ob.relaxed, 0);

        /* clause 5 — no grant entry to take a `peers` scope from */
        f = base; f.cred = &nogrants; f.csig[0] = &nogrants_sig;
        install_frame(&f); rung_params(); rung_gate();
        ck("r9_credential_with_no_grant_entry_relaxes_nothing", g_ob.relaxed, 0);

        /* clause 3 — REVOKED. Its own row, because every other row here would pass with
         * the revocation rung deleted. Discharged inside the walk (cap_revoked on every
         * link, the leaf included), so this row is what makes that call load-bearing. */
        f = base;
        install_frame(&f); rung_params();
        {
            char key[160] = "system/capability/revocations/";
            static const unsigned char marker = 0xa0;
            int v;
            hex33(g_ob.cap_h, key + strlen(key));
            dstore_bind(key, "system/capability/revocation", &marker, 1);
            v = rung_gate();
            ck("r9_revoked_credential_relaxes_nothing", g_ob.relaxed, 0);
            ck("r9_revoked_credential_refuses", v, 0);
            dstore_bind(key, NULL, NULL, 0);           /* a tombstone is not a revocation */
            rung_gate();
            ck("r9_revocation_lifted_restores_the_relaxation", g_ob.relaxed, 1);
        }

        /* R6's key discipline, as its own condition: a credential whose WIRE content_hash
         * disagrees with its bytes is a §5.2 F6 substitution attempt. It relaxes nothing
         * and is NOT a 400 — the triple is still fully present. */
        f = base; f.lie_about_cred_hash = 1;
        install_frame(&f);
        ck("r6_lying_content_hash_is_not_a_params_error", rung_params(), 1);
        rung_gate();
        ck("r6_lying_content_hash_relaxes_nothing", g_ob.relaxed, 0);

        /* clause 1 — a SELF-TARGETED credential relaxes NOTHING.
         * ⛔ THE FIXTURE MUST BE SELF-MINTED (field correction C4). Driving this with the
         * B-minted credential reddens nothing when clause 1 is planted away: with
         * target == local the root frame is also local, so ROOT TRUST already refuses a
         * B-minted chain and clause 1 never decides. The assertion is on `relaxed` and not
         * on the verdict, because §3.6's absent-`peers` default already covers a local
         * target, so no `allowed` row can see this. */
        {
            char self_uri[400];
            wbuf b = {0};
            snprintf(self_uri, sizeof self_uri, "entity://%s/system/validate/echo", P.pid);
            f = base; f.cred = &self; f.gran[0] = &P.ent; f.csig[0] = &self_sig;
            f.target = self_uri;
            install_frame(&f); rung_params();
            if (ob_build_bundle(&b) != 0) die("self bundle");
            /* the ANTECEDENT: this credential's chain DOES verify in its own frame, so the
             * relaxed == 0 below is clause 1's doing and not a verification failure. */
            ck("r9c1_self_minted_chain_verifies",
               ec_verify_cap_chain_rooted_at(b.p, b.len, g_ob.cap_h, P.pid), 1);
            free(b.p);
            rung_gate();
            ck("r9c1_self_targeted_credential_relaxes_nothing", g_ob.relaxed, 0);
        }

        /* clause 2 — R7's ROOT-GRANTER test in a FOREIGN frame. A credential minted by a
         * THIRD peer C, presented for a dispatch to B. Antecedent: the chain verifies when
         * rooted at C, so a refusal at B is the root test's doing and not a broken
         * fixture. */
        {
            wbuf b = {0};
            f = base; f.cred = &ccred; f.gran[0] = &C.ent; f.csig[0] = &ccred_sig;
            install_frame(&f); rung_params();
            if (ob_build_bundle(&b) != 0) die("third-party bundle");
            ck("r7_third_party_chain_verifies_in_its_own_frame",
               ec_verify_cap_chain_rooted_at(b.p, b.len, g_ob.cap_h, C.pid), 1);
            ck("r7_third_party_chain_refused_in_the_target_frame",
               ec_verify_cap_chain_rooted_at(b.p, b.len, g_ob.cap_h, B.pid), 0);
            free(b.p);
            ck("r7_third_party_credential_refuses", rung_gate(), 0);
            ck("r7_third_party_credential_relaxes_nothing", g_ob.relaxed, 0);
        }
    }

    /* ══ R5 / §6.8 — A HANDLER WITH NO VALID GRANT DOES NOT RUN ════════════════════════
     * And it MUST NOT fall back to the caller's credential: that substitution is the
     * confused deputy §6.8 forbids. Tombstone the grant and the credential that composes
     * above no longer authorizes anything. */
    {
        char gpath[400];
        framespec f = base;
        grant_path_for(P.pid, DISPATCHER, gpath, sizeof gpath);
        install_frame(&f); rung_params();
        ck("r5_antecedent_with_the_grant_present_it_allows", rung_gate(), 1);
        dstore_bind(gpath, NULL, NULL, 0);                       /* the grant is gone */
        ck("r5_absent_own_grant_refuses_a_valid_credential", rung_gate(), 0);
        g_own_grants_bound = 0; bootstrap_own_grants();           /* restore */
        ck("r5_grant_restored", rung_gate(), 1);
    }

    /* ══ R12 — the AMBIENT arm carries NO `capability` field at all ════════════════════
     * An EMPTY HASH WILL NOT DO: a present field resolving to nothing is an UNRESOLVABLE
     * capability, not an absent one, and the two take different verdicts. Asserted on the
     * built frame's bytes, which is why build_outbound_execute is a separate function —
     * the shape is not otherwise observable without a live second peer. */
    {
        framespec f = base;
        install_frame(&f); rung_params();
        wbuf fr = {0};
        ck("r12_presented_frame_builds", build_outbound_execute(&fr, "kat-1"), 0);
        {
            const unsigned char *body = fr.p + 4; size_t bl = fr.len - 4;
            cbor_rd root, rd, cf, inc;
            int has_cap = cbor_map_find(body, bl, 0, "root", &root)
                       && cbor_map_find(body, bl, root.pos, "data", &rd)
                       && cbor_map_find(body, bl, rd.pos, "capability", &cf);
            ck("r12_presented_arm_carries_capability", has_cap, 1);
            uint64_t n = 0; int mj;
            if (cbor_map_find(body, bl, 0, "included", &inc)) {
                cbor_rd r = { body, bl, inc.pos }; cbor_head(&r, &mj, &n);
            }
            /* our identity + our EXECUTE signature + the credential + 1 granter + 1 sig */
            ck("r12_presented_included_carries_the_whole_chain", (long)n, 5);
        }
        free(fr.p); memset(&fr, 0, sizeof fr);

        f = base; f.cred = NULL; f.ngran = 0; f.ncsig = 0;
        install_frame(&f); rung_params();
        ck("r12_ambient_frame_builds", build_outbound_execute(&fr, "kat-2"), 0);
        {
            const unsigned char *body = fr.p + 4; size_t bl = fr.len - 4;
            cbor_rd root, rd, cf, inc;
            int has_cap = cbor_map_find(body, bl, 0, "root", &root)
                       && cbor_map_find(body, bl, root.pos, "data", &rd)
                       && cbor_map_find(body, bl, rd.pos, "capability", &cf);
            ck("r12_ambient_arm_omits_capability_entirely", has_cap, 0);
            uint64_t n = 0; int mj;
            if (cbor_map_find(body, bl, 0, "included", &inc)) {
                cbor_rd r = { body, bl, inc.pos }; cbor_head(&r, &mj, &n);
            }
            ck("r12_ambient_included_is_just_us", (long)n, 2);
        }
        free(fr.p);
    }

    printf("== pd2-offline: %d pass, %d fail ==\n", g_pass, g_fail);
    /* THE FLOOR IS READ AND THE EXIT CODE CARRIES IT. A step whose result is printed and
     * not tested is a gate that cannot go red — the shape recorded on `smalltalk`, whose
     * sibling make targets each printed their own "FAILED" verdict while nothing read it
     * and the target exited 0. */
    if (g_fail) return 1;
    if (g_pass < PD2_PASS_FLOOR) {
        printf("!! FLOOR: %d checks ran, %d required — a case was DROPPED, not fixed\n",
               g_pass, PD2_PASS_FLOOR);
        return 1;
    }
    return 0;
}
