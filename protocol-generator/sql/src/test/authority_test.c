/*
 * authority_test.c — the AUTHORITY-AS-QUERY harness: an oracle-driven interpreter of the
 * ACTUAL authored SQL artifact (the src/sql query files), the TurboWarp-#32 pattern applied to the
 * relational substrate. It loads schema.sql, registers the S2 crypto seam as app-defined
 * SQL functions, projects REAL Ed25519-signed capability facts into the tables, and runs the
 * VERBATIM authored queries (verify_ladder.sql / resolve.sql / k_of_n.sql) — no reimplementation
 * of the authority logic in C. The verdicts are the SQL's, exercised end-to-end with real crypto
 * flowing through ed25519_verify() INSIDE the query. This is a real in-container run (make
 * authority-check), the faithful low-risk verification of the interior — the live-oracle run
 * (S4 validate-peer) is the final confirmation caveat.
 *
 * Mandatory coverage: the ALLOW path + every §5.2a DENY surface a core peer reaches, the §4.10
 * chain-depth 400 pre-check, the §6.6 longest-prefix walk, and — non-negotiable per A-SQL-004 —
 * a GENUINE 2-of-3 multisig ACCEPT the rejection-only oracle category cannot cover.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "ec_seam.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The §1.4 path spellings, textually shared with the peer host — the SAME definitions
 * h_dispatch_outbound runs, so the conditional peer-id strip and the grant-path tolerance are
 * tested rather than restated. */
#include "../host/pd2_paths.inc.c"

static int g_pass = 0, g_fail = 0;

/* ⛔ THE PASS FLOOR — the swift mechanism, because an exit code alone cannot see a DELETED
 * test. §1.4's PD-2 gate has NO wire-observable surface ("both readings produce a well-formed
 * response and differ only in which authority was consulted", §6.8), so the oracle cannot
 * substitute for the cases below: removing them would not turn a number red, it would SILENTLY
 * STOP MEASURING A SECURITY RULE. The floor turns that into a failure. Raise it when you add
 * cases; never lower it to make a run green. */
#define AUTHORITY_PASS_FLOOR 55

/* ── file loader (the queries are the artifact; we run them verbatim) ── */
static char *slurp(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) { fprintf(stderr, "cannot open %s\n", path); exit(2); }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    char *b = malloc((size_t)n + 1);
    if (fread(b, 1, (size_t)n, f) != (size_t)n) { fprintf(stderr, "read %s\n", path); exit(2); }
    b[n] = 0; fclose(f); return b;
}

static void must(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQL error: %s\n---\n%s\n", err ? err : "?", sql);
        exit(2);
    }
}

/* hex-encode a blob into a X'..' SQL literal body */
static void hex(const unsigned char *b, size_t n, char *out) {
    static const char *H = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2*i] = H[b[i] >> 4]; out[2*i+1] = H[b[i] & 15]; }
    out[2*n] = 0;
}

/* ── an identity: deterministic seed(label) → pubkey → hash(0x00||sha256(pub)) → peer_id ── */
typedef struct { unsigned char seed[32], pub[32], hash[33]; char peer_id[128]; char hhex[80]; } ident;
static void make_ident(const char *label, ident *id) {
    ec_seam_sha256((const unsigned char *)label, strlen(label), id->seed);
    if (ec_seam_ed25519_seed_to_pubkey(id->seed, id->pub) != 0) { fprintf(stderr, "seed2pub\n"); exit(2); }
    unsigned char dig[32]; ec_seam_sha256(id->pub, 32, dig);
    id->hash[0] = 0x00; memcpy(id->hash + 1, dig, 32);
    char *pid = NULL;
    if (ec_seam_peerid_format_alloc(1, 0, id->pub, 32, &pid) != 0) { fprintf(stderr, "peerid\n"); exit(2); }
    snprintf(id->peer_id, sizeof id->peer_id, "%s", pid); free(pid);
    hex(id->hash, 33, id->hhex);
}
/* a synthetic-but-stable 33-byte content id for a cap/exec (0x00||sha256(label)) */
static void make_hash(const char *label, unsigned char out33[33], char hhex[80]) {
    unsigned char dig[32]; ec_seam_sha256((const unsigned char *)label, strlen(label), dig);
    out33[0] = 0x00; memcpy(out33 + 1, dig, 32); hex(out33, 33, hhex);
}

/* ── fact binders (the host's §6.5 projection step, here driven by the harness) ── */
static void put_peer(sqlite3 *db, const ident *id) {
    char pk[80], sql[512];
    hex(id->pub, 32, pk);
    snprintf(sql, sizeof sql,
        "INSERT OR REPLACE INTO peer(hash,peer_id,public_key,key_type) "
        "VALUES(X'%s','%s',X'%s','ed25519');", id->hhex, id->peer_id, pk);
    must(db, sql);
}
static void put_cap(sqlite3 *db, const char *cap_hhex, const char *grantee_hhex,
                    const char *granter_hhex /*or NULL for multi*/, const char *parent_hhex /*or NULL*/,
                    long long created, const char *expires /*"NULL" or number*/, const char *not_before,
                    int is_multi, int threshold) {
    char sql[1024];
    snprintf(sql, sizeof sql,
        "INSERT INTO cap(hash,grantee,granter,parent,created_at,expires_at,not_before,is_multi,multi_threshold)"
        " VALUES(X'%s',X'%s',%s%s%s,%s%s%s,%lld,%s,%s,%d,%d);",
        cap_hhex, grantee_hhex,
        granter_hhex ? "X'" : "", granter_hhex ? granter_hhex : "NULL", granter_hhex ? "'" : "",
        parent_hhex ? "X'" : "", parent_hhex ? parent_hhex : "NULL", parent_hhex ? "'" : "",
        created, expires, not_before, is_multi, threshold);
    must(db, sql);
}
static void put_grant(sqlite3 *db, const char *cap_hhex, int gidx) {
    char sql[256];
    snprintf(sql, sizeof sql, "INSERT INTO cap_grant(cap_hash,grant_idx) VALUES(X'%s',%d);", cap_hhex, gidx);
    must(db, sql);
}
static void put_scope(sqlite3 *db, const char *cap_hhex, int gidx, const char *dim,
                      const char *kind, const char *pattern, const char *granter_peer_id) {
    char sql[512];
    snprintf(sql, sizeof sql,
        "INSERT INTO grant_scope(cap_hash,grant_idx,dim,kind,pattern,granter_peer_id)"
        " VALUES(X'%s',%d,'%s','%s','%s','%s');", cap_hhex, gidx, dim, kind, pattern, granter_peer_id);
    must(db, sql);
}
/* sign target33 with signer's seed and bind the signature row */
static void put_sig(sqlite3 *db, const ident *signer, const unsigned char target33[33], const char *target_hhex) {
    unsigned char sig[64]; char shex[160]; char sql[512];
    if (ec_seam_ed25519_sign(signer->seed, target33, 33, sig) != 0) { fprintf(stderr, "sign\n"); exit(2); }
    hex(sig, 64, shex);
    snprintf(sql, sizeof sql,
        "INSERT INTO signature(target,signer,algorithm,sig) VALUES(X'%s',X'%s','ed25519',X'%s');",
        target_hhex, signer->hhex, shex);
    must(db, sql);
}
static void put_handler(sqlite3 *db, const char *path) {
    char sql[256]; snprintf(sql, sizeof sql, "INSERT OR IGNORE INTO handler(path) VALUES('%s');", path);
    must(db, sql);
}
static void put_multi_signer(sqlite3 *db, const char *cap_hhex, const ident *s) {
    char sql[256];
    snprintf(sql, sizeof sql, "INSERT INTO multi_signer(cap_hash,signer) VALUES(X'%s',X'%s');", cap_hhex, s->hhex);
    must(db, sql);
}
static void set_request(sqlite3 *db, const char *ch_hhex, const char *wire_hhex, const char *author_hhex,
                        const char *cap_hhex, const char *uri, const char *op, long long now,
                        const char *local_peer_id) {
    char sql[1024];
    must(db, "DELETE FROM request; DELETE FROM request_resource;");
    snprintf(sql, sizeof sql,
        "INSERT INTO request(content_hash,wire_hash,author,capability,uri,operation,now_ms,local_peer_id,supports_revocation)"
        " VALUES(X'%s',X'%s',X'%s',X'%s','%s','%s',%lld,'%s',1);",
        ch_hhex, wire_hhex, author_hhex, cap_hhex, uri, op, now, local_peer_id);
    must(db, sql);
}
static void reset_data(sqlite3 *db) {
    must(db, "DELETE FROM peer;DELETE FROM cap;DELETE FROM multi_signer;DELETE FROM cap_grant;"
             "DELETE FROM grant_scope;DELETE FROM grant_kv;DELETE FROM signature;DELETE FROM handler;"
             "DELETE FROM revocation;DELETE FROM request;DELETE FROM request_resource;");
}

/* run verify_ladder.sql (self-contained: reads the request row + tables) → (status,code) */
static void run_verdict(sqlite3 *db, const char *ladder_sql, char *status, char *code) {
    sqlite3_stmt *st;
    if (sqlite3_prepare_v2(db, ladder_sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "prepare ladder: %s\n", sqlite3_errmsg(db)); exit(2);
    }
    status[0] = code[0] = 0;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *s = sqlite3_column_text(st, 0), *c = sqlite3_column_text(st, 1);
        if (s) snprintf(status, 8, "%s", s);
        if (c) snprintf(code, 64, "%s", c);
    }
    sqlite3_finalize(st);
}

/* run outbound_gate.sql (§1.4's PD-2 gate) → (allowed, cred_verified, relaxed). `cred33` NULL
 * is the AMBIENT arm. Every input the query needs is a bound parameter, so the harness drives
 * the VERBATIM authored artifact exactly as the host does. */
static void run_gate_rooted(sqlite3 *db, const char *gate_sql,
                     const char *local, const char *target, const char *root, const char *pattern,
                     const char *op, const char *resource,
                     const unsigned char own33[33], const unsigned char *cred33,
                     long long now, int *allowed, int *verified, int *relaxed, int *chain) {
    sqlite3_stmt *st;
    if (sqlite3_prepare_v2(db, gate_sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "prepare outbound_gate: %s\n", sqlite3_errmsg(db)); exit(2);
    }
    sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":local_peer_id"), local,-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":target_peer"), target,-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":root_peer"), root,-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":target_pattern"), pattern,-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":operation"), op,-1,SQLITE_TRANSIENT);
    sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":resource"), resource,-1,SQLITE_TRANSIENT);
    sqlite3_bind_blob(st, sqlite3_bind_parameter_index(st,":own_cap"), own33,33,SQLITE_TRANSIENT);
    if (cred33) sqlite3_bind_blob(st, sqlite3_bind_parameter_index(st,":cred_cap"), cred33,33,SQLITE_TRANSIENT);
    else        sqlite3_bind_null(st, sqlite3_bind_parameter_index(st,":cred_cap"));
    sqlite3_bind_int64(st, sqlite3_bind_parameter_index(st,":now_ms"), now);
    *allowed = *verified = *relaxed = *chain = -1;
    if (sqlite3_step(st) == SQLITE_ROW) {
        *allowed  = sqlite3_column_int(st,0);
        *verified = sqlite3_column_int(st,1);
        *relaxed  = sqlite3_column_int(st,2);
        *chain    = sqlite3_column_int(st,3);
    }
    sqlite3_finalize(st);
}
/* the PRODUCTION binding: the root frame IS the target (§1.4). Every row below uses this
 * except R8's local-frame antecedent, which is the one place :root_peer differs — and that
 * difference is what makes the guard measurable rather than decorative. */
static void run_gate(sqlite3 *db, const char *gate_sql,
                     const char *local, const char *target, const char *pattern,
                     const char *op, const char *resource,
                     const unsigned char own33[33], const unsigned char *cred33,
                     long long now, int *allowed, int *verified, int *relaxed) {
    int chain = 0;
    run_gate_rooted(db, gate_sql, local, target, target, pattern, op, resource,
                    own33, cred33, now, allowed, verified, relaxed, &chain);
}

static void check_int(const char *name, int got, int want) {
    int ok = (got == want);
    printf("  [%s] %-42s got=%d want=%d\n", ok ? "PASS" : "FAIL", name, got, want);
    if (ok) g_pass++; else g_fail++;
}

static void check(const char *name, const char *got_s, const char *got_c,
                  const char *want_s, const char *want_c) {
    int ok = !strcmp(got_s, want_s) && !strcmp(got_c, want_c);
    printf("  [%s] %-42s got=(%s,%s) want=(%s,%s)\n", ok ? "PASS" : "FAIL", name,
           got_s[0]?got_s:"-", got_c[0]?got_c:"-", want_s, want_c);
    if (ok) g_pass++; else g_fail++;
}

int main(void) {
    printf("== SQL authority-as-query harness (verbatim src/sql/*.sql over real Ed25519 facts) ==\n");
    printf("   seam: %s\n", ec_seam_impl_info());

    char *schema = slurp("src/sql/schema.sql");
    char *ladder = slurp("src/sql/verify_ladder.sql");
    char *resolve = slurp("src/sql/resolve.sql");
    char *konf = slurp("src/sql/k_of_n.sql");

    sqlite3 *db;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) { fprintf(stderr, "open\n"); return 2; }
    if (ec_seam_register_sql_functions(db) != SQLITE_OK) { fprintf(stderr, "register fns\n"); return 2; }
    must(db, schema);

    ident P, alice, mallory;        /* P = this (local) peer / root granter; alice = a client */
    make_ident("local-peer-P", &P);
    make_ident("alice", &alice);
    make_ident("mallory", &mallory);

    unsigned char root_h[33], exec_h[33]; char root_hhex[80], exec_hhex[80];
    make_hash("root-cap-1", root_h, root_hhex);
    make_hash("exec-1", exec_h, exec_hhex);

    char status[8], code[64];

    /* handler path uses the REAL local peer_id */
    char htree[256];
    snprintf(htree, sizeof htree, "/%s/system/tree", P.peer_id);
    char uri_tree_get[256], uri_unreg[256];
    snprintf(uri_tree_get, sizeof uri_tree_get, "/%s/system/tree/instances/x", P.peer_id);
    snprintf(uri_unreg,    sizeof uri_unreg,    "/%s/local/nope/x", P.peer_id);

    /* 1. ALLOW — valid auth, handler resolves, grant covers op+handler+peer → 200 ok */
    reset_data(db); put_peer(db,&P); put_peer(db,&alice);
    put_cap(db, root_hhex, alice.hhex, P.hhex, NULL, 1000, "NULL", "NULL", 0, 0);
    put_grant(db, root_hhex, 0);
    put_scope(db, root_hhex, 0, "handlers","include","system/tree",P.peer_id);
    put_scope(db, root_hhex, 0, "resources","include","system/type/*",P.peer_id);
    put_scope(db, root_hhex, 0, "operations","include","get",P.peer_id);
    put_sig(db, &P, root_h, root_hhex);
    put_handler(db, htree);
    put_sig(db, &alice, exec_h, exec_hhex);   /* alice signs the EXECUTE */
    set_request(db, exec_hhex, exec_hhex, alice.hhex, root_hhex, uri_tree_get, "get", 5000, P.peer_id);
    run_verdict(db, ladder, status, code);
    check("allow_tree_get", status, code, "200", "ok");

    /* 2. 401 authentication_failed — EXECUTE signature absent */
    must(db, "DELETE FROM signature;");
    put_sig(db, &P, root_h, root_hhex);       /* keep cap sig, drop exec sig */
    run_verdict(db, ladder, status, code);
    check("auth_fail_no_exec_sig", status, code, "401", "authentication_failed");

    /* 3. 401 authentication_failed — EXECUTE signed by mallory, not the author (signer != author) */
    must(db, "DELETE FROM signature;"); put_sig(db, &P, root_h, root_hhex);
    put_peer(db,&mallory); put_sig(db, &mallory, exec_h, exec_hhex);
    run_verdict(db, ladder, status, code);
    check("auth_fail_wrong_signer", status, code, "401", "authentication_failed");

    /* 4. 403 capability_denied — grantee != author (cap granted to mallory, alice authors) */
    reset_data(db); put_peer(db,&P); put_peer(db,&alice); put_peer(db,&mallory);
    put_cap(db, root_hhex, mallory.hhex, P.hhex, NULL, 1000, "NULL", "NULL", 0, 0);
    put_grant(db, root_hhex, 0);
    put_scope(db, root_hhex, 0, "handlers","include","system/tree",P.peer_id);
    put_scope(db, root_hhex, 0, "operations","include","get",P.peer_id);
    put_sig(db, &P, root_h, root_hhex); put_sig(db, &alice, exec_h, exec_hhex);
    put_handler(db, htree);
    set_request(db, exec_hhex, exec_hhex, alice.hhex, root_hhex, uri_tree_get, "get", 5000, P.peer_id);
    run_verdict(db, ladder, status, code);
    check("authz_grantee_mismatch", status, code, "403", "capability_denied");

    /* 5. 401 unresolvable_grantee — an INTERIOR chain link's grantee is a ghost (not a present
          peer). The leaf grantee == author == alice (resolvable, so step-3 passes), but the root's
          grantee is a ghost identity, so the §5.5 per-link grantee-resolve fails → 401 (the authz
          carve-out). This arm sits ABOVE the per-link signature arm in the ladder, matching the
          spec's grantee-resolution rung. */
    { unsigned char child_h[33]; char child_hhex[80]; make_hash("child-unres", child_h, child_hhex);
      unsigned char ghost[33]; char ghex[80]; make_hash("ghost-id", ghost, ghex);
      reset_data(db); put_peer(db,&P); put_peer(db,&alice);
      put_cap(db, root_hhex, ghex, P.hhex, NULL, 1000, "NULL","NULL",0,0);         /* root.grantee = ghost (unresolvable) */
      put_cap(db, child_hhex, alice.hhex, ghex, root_hhex, 1000,"NULL","NULL",0,0);/* child.granter = ghost (== parent.grantee) */
      put_grant(db, child_hhex, 0);
      put_scope(db, child_hhex,0,"handlers","include","system/tree",P.peer_id);
      put_scope(db, child_hhex,0,"operations","include","get",P.peer_id);
      put_sig(db,&P,root_h,root_hhex);
      put_sig(db,&alice,exec_h,exec_hhex);
      put_handler(db,htree);
      set_request(db, exec_hhex, exec_hhex, alice.hhex, child_hhex, uri_tree_get, "get", 5000, P.peer_id);
      run_verdict(db, ladder, status, code);
      check("unresolvable_grantee", status, code, "401", "unresolvable_grantee");
    }

    /* 6. 403 capability_denied — scope deny: request op 'put' not in grant {get} */
    reset_data(db); put_peer(db,&P); put_peer(db,&alice);
    put_cap(db, root_hhex, alice.hhex, P.hhex, NULL, 1000,"NULL","NULL",0,0);
    put_grant(db, root_hhex, 0);
    put_scope(db, root_hhex,0,"handlers","include","system/tree",P.peer_id);
    put_scope(db, root_hhex,0,"operations","include","get",P.peer_id);
    put_sig(db,&P,root_h,root_hhex); put_sig(db,&alice,exec_h,exec_hhex); put_handler(db,htree);
    set_request(db, exec_hhex, exec_hhex, alice.hhex, root_hhex, uri_tree_get, "put", 5000, P.peer_id);
    run_verdict(db, ladder, status, code);
    check("authz_scope_deny_operation", status, code, "403", "capability_denied");

    /* 7. 404 not_found — valid auth (open grant) but no handler at the path */
    reset_data(db); put_peer(db,&P); put_peer(db,&alice);
    put_cap(db, root_hhex, alice.hhex, P.hhex, NULL, 1000,"NULL","NULL",0,0);
    put_grant(db, root_hhex, 0);
    put_scope(db, root_hhex,0,"handlers","include","*",P.peer_id);       /* open handler scope */
    put_scope(db, root_hhex,0,"operations","include","*",P.peer_id);
    put_scope(db, root_hhex,0,"resources","include","/*/*",P.peer_id);
    put_scope(db, root_hhex,0,"peers","include","*",P.peer_id);
    put_sig(db,&P,root_h,root_hhex); put_sig(db,&alice,exec_h,exec_hhex);
    put_handler(db, htree);                                              /* only system/tree registered */
    set_request(db, exec_hhex, exec_hhex, alice.hhex, root_hhex, uri_unreg, "get", 5000, P.peer_id);
    run_verdict(db, ladder, status, code);
    /* §3.3's 404 row (0.8.2.7) spells the RESOLUTION miss `handler_not_found`. `not_found`
     * is the neighbouring row -- a bound-path miss INSIDE a resolved handler -- and this
     * assertion carried it until the ladder was corrected. */
    check("not_found_unregistered_path", status, code, "404", "handler_not_found");

    /* 8. 403 capability_denied — expired capability (expires_at < now) */
    reset_data(db); put_peer(db,&P); put_peer(db,&alice);
    put_cap(db, root_hhex, alice.hhex, P.hhex, NULL, 1000, "2000", "NULL", 0, 0);  /* expires at 2000ms */
    put_grant(db, root_hhex, 0);
    put_scope(db, root_hhex,0,"handlers","include","system/tree",P.peer_id);
    put_scope(db, root_hhex,0,"operations","include","get",P.peer_id);
    put_sig(db,&P,root_h,root_hhex); put_sig(db,&alice,exec_h,exec_hhex); put_handler(db,htree);
    set_request(db, exec_hhex, exec_hhex, alice.hhex, root_hhex, uri_tree_get, "get", 5000, P.peer_id); /* now=5000 > 2000 */
    run_verdict(db, ladder, status, code);
    check("authz_expired", status, code, "403", "capability_denied");

    /* 9. 400 chain_depth_exceeded — a 66-link chain (> 64) → structural 400, BEFORE authz */
    {
      reset_data(db); put_peer(db,&P); put_peer(db,&alice);
      char prev[80]; char cur[80]; unsigned char curh[33];
      /* root at depth 0 */
      make_hash("deep-0", curh, cur); put_cap(db, cur, P.hhex, P.hhex, NULL, 1000,"NULL","NULL",0,0);
      put_sig(db,&P,curh,cur);
      snprintf(prev, sizeof prev, "%s", cur);
      for (int i = 1; i <= 66; i++) {
        char lbl[32]; snprintf(lbl, sizeof lbl, "deep-%d", i);
        make_hash(lbl, curh, cur);
        put_cap(db, cur, P.hhex, P.hhex, prev, 1000,"NULL","NULL",0,0);
        put_sig(db,&P,curh,cur);
        snprintf(prev, sizeof prev, "%s", cur);
      }
      put_grant(db, cur, 0);
      put_scope(db, cur,0,"handlers","include","system/tree",P.peer_id);
      put_scope(db, cur,0,"operations","include","get",P.peer_id);
      put_handler(db, htree);
      set_request(db, exec_hhex, exec_hhex, P.hhex, cur, uri_tree_get, "get", 5000, P.peer_id);
      put_sig(db,&P,exec_h,exec_hhex);
      run_verdict(db, ladder, status, code);
      check("chain_depth_exceeded_400", status, code, "400", "chain_depth_exceeded");
    }

    /* 10. §6.6 resolve.sql longest-prefix — /P/system and /P/system/tree registered; resolve
          /P/system/tree/x → picks /P/system/tree (the LONGER prefix). */
    {
      reset_data(db);
      char hsys[256]; snprintf(hsys, sizeof hsys, "/%s/system", P.peer_id);
      put_handler(db, hsys); put_handler(db, htree);
      sqlite3_stmt *st; sqlite3_prepare_v2(db, resolve, -1, &st, NULL);
      sqlite3_bind_text(st, sqlite3_bind_parameter_index(st, ":uri"), uri_tree_get, -1, SQLITE_TRANSIENT);
      char got[256] = ""; if (sqlite3_step(st) == SQLITE_ROW) snprintf(got, sizeof got, "%s", sqlite3_column_text(st,0));
      sqlite3_finalize(st);
      int ok = !strcmp(got, htree);
      printf("  [%s] %-42s got=%s want=%s\n", ok?"PASS":"FAIL", "resolve_longest_prefix", got, htree);
      if (ok) g_pass++; else g_fail++;
    }

    /* 11. THE MANDATORY 2-of-3 MULTISIG ACCEPT (A-SQL-004) — the direction the rejection-only
          oracle category cannot cover. Three signers, threshold 2, TWO valid signatures. */
    {
      ident s1, s2, s3; make_ident("signer-1",&s1); make_ident("signer-2",&s2); make_ident("signer-3",&s3);
      unsigned char mroot_h[33]; char mroot_hhex[80]; make_hash("multi-root", mroot_h, mroot_hhex);
      reset_data(db);
      put_peer(db,&P); put_peer(db,&alice); put_peer(db,&s1); put_peer(db,&s2); put_peer(db,&s3);
      /* multi-sig root: granter NULL, is_multi=1, threshold=2, signers {s1,s2,s3}. Root-local
         requires the LOCAL peer to be in signers + signed (M6) — so make s1 the local peer. */
      char local_is_s1[128]; snprintf(local_is_s1, sizeof local_is_s1, "%s", s1.peer_id);
      put_cap(db, mroot_hhex, alice.hhex, NULL, NULL, 1000, "NULL","NULL", 1, 2);
      put_multi_signer(db, mroot_hhex, &s1); put_multi_signer(db, mroot_hhex, &s2); put_multi_signer(db, mroot_hhex, &s3);
      put_grant(db, mroot_hhex, 0);
      put_scope(db, mroot_hhex,0,"handlers","include","system/tree", s1.peer_id);
      put_scope(db, mroot_hhex,0,"operations","include","get", s1.peer_id);
      /* TWO of three sign the cap (s1, s2) — meets threshold 2 */
      put_sig(db,&s1,mroot_h,mroot_hhex); put_sig(db,&s2,mroot_h,mroot_hhex);
      put_sig(db,&alice,exec_h,exec_hhex);
      char uri_s1_tree[256]; snprintf(uri_s1_tree, sizeof uri_s1_tree, "/%s/system/tree/x", s1.peer_id);
      put_handler(db, /*handler under s1's namespace*/ (snprintf(htree,sizeof htree,"/%s/system/tree",s1.peer_id), htree));
      set_request(db, exec_hhex, exec_hhex, alice.hhex, mroot_hhex, uri_s1_tree, "get", 5000, local_is_s1);
      run_verdict(db, ladder, status, code);
      check("multisig_2of3_ACCEPT", status, code, "200", "ok");

      /* and k_of_n.sql standalone must report satisfied for this cap */
      { sqlite3_stmt *st; sqlite3_prepare_v2(db, konf, -1, &st, NULL);
        sqlite3_bind_blob(st, sqlite3_bind_parameter_index(st, ":cap_hash"), mroot_h, 33, SQLITE_TRANSIENT);
        int sat = 0; if (sqlite3_step(st)==SQLITE_ROW) sat = sqlite3_column_int(st, 3);
        sqlite3_finalize(st);
        printf("  [%s] %-42s satisfied=%d want=1\n", sat==1?"PASS":"FAIL", "k_of_n_having_accept", sat);
        if (sat==1) g_pass++; else g_fail++;
      }

      /* 12. multisig REJECT — only ONE valid signature (< threshold 2) → 403 capability_denied */
      must(db, "DELETE FROM signature;");
      put_sig(db,&s1,mroot_h,mroot_hhex);           /* only s1 signs */
      put_sig(db,&alice,exec_h,exec_hhex);
      run_verdict(db, ladder, status, code);
      check("multisig_1of3_REJECT", status, code, "403", "capability_denied");
    }

    /* ═══════════════════════════════════════════════════════════════════════════════
     * 0.8.2.25 — the §5.4 sentinel's SCOPE-TYPE scoping (RULE B), `check_path_permission`
     * (§6.3), the §5.2 EFFECTIVE TARGET LIST, and the id-scope matcher (F50).
     *
     * Driven through the AUTHORED queries verbatim, like every case above — the point of
     * this harness is that the authority logic under test is the .sql file and not a C
     * restatement of it.
     * ═══════════════════════════════════════════════════════════════════════════════ */
    {
        char *pathperm = slurp("src/sql/path_permission.sql");
        /* RE-DERIVE `htree`. The multisig block above REWRITES it in place to s1's
         * namespace, so inheriting it here pointed every request at a handler the local
         * peer does not own and the whole block answered 404 handler_not_found — five
         * assertions failing for a reason that had nothing to do with what they test.
         * A block that inherits a mutated fixture measures the mutation. */
        snprintf(htree, sizeof htree, "/%s/system/tree", P.peer_id);

        /* ── id_match: §3.6's id-scope matcher, the one definition every id site calls ──
         * THE `star-slash-apply` ROW IS THE WHOLE POINT (F50 / 0.8.2.16). Under GLOB it
         * matches any value ending in slash-apply; under the id grammar it is a LITERAL
         * that matches only itself. Every other row agrees between the two readings —
         * which is why a 16-pair control alphabet reports 0 disagreements and every
         * hand-tried example missed it. */
        {
            struct { const char *v, *p; int want; } idcases[] = {
                { "get",            "*",            1 },   /* bare star covers anything */
                { "compute/apply",  "compute/*",    1 },   /* segment prefix */
                { "computeX/apply", "compute/*",    0 },   /* prefix must end at the slash */
                { "get",            "get",          1 },   /* literal */
                { "put",            "get",          0 },
                { "compute/apply",  "*/apply",      0 },   /* THE DIVERGENCE: literal, not GLOB */
                { "*/apply",        "*/apply",      1 },   /* ... and it matches ITSELF */
            };
            int ok = 1;
            for (size_t i = 0; i < sizeof idcases/sizeof idcases[0]; i++) {
                sqlite3_stmt *st;
                sqlite3_prepare_v2(db, "SELECT id_match(?,?)", -1, &st, NULL);
                sqlite3_bind_text(st, 1, idcases[i].v, -1, SQLITE_TRANSIENT);
                sqlite3_bind_text(st, 2, idcases[i].p, -1, SQLITE_TRANSIENT);
                int got = (sqlite3_step(st)==SQLITE_ROW) ? sqlite3_column_int(st,0) : -1;
                sqlite3_finalize(st);
                if (got != idcases[i].want) {
                    printf("       id_match('%s','%s') = %d want %d\n",
                           idcases[i].v, idcases[i].p, got, idcases[i].want);
                    ok = 0;
                }
            }
            printf("  [%s] %-42s %zu cases\n", ok?"PASS":"FAIL", "id_match_is_the_id_scope_grammar",
                   sizeof idcases/sizeof idcases[0]);
            if (ok) g_pass++; else g_fail++;
        }

        /* ── RULE B: the §5.4 sentinel is scoped to PATH-SCOPE (0.8.2.24 N2/N3) ──
         * An `operations` exclude of star-slash-apply is an ordinary namespaced operation
         * name. Under the OLD unconditional sentinel arm it path-canonicalized to
         * '/never-match' and DENIED THE WHOLE GRANT — over-denial, invisible on any
         * well-formed grant. §5.4: "It does NOT reach `operations` or `peers` [MUST]". */
        reset_data(db); put_peer(db,&P); put_peer(db,&alice);
        put_cap(db, root_hhex, alice.hhex, P.hhex, NULL, 1000,"NULL","NULL",0,0);
        put_grant(db, root_hhex, 0);
        put_scope(db, root_hhex,0,"handlers","include","system/tree",P.peer_id);
        put_scope(db, root_hhex,0,"resources","include","system/type/*",P.peer_id);
        put_scope(db, root_hhex,0,"operations","include","*",P.peer_id);
        put_scope(db, root_hhex,0,"operations","exclude","*/apply",P.peer_id);
        put_sig(db,&P,root_h,root_hhex); put_sig(db,&alice,exec_h,exec_hhex); put_handler(db,htree);
        set_request(db, exec_hhex, exec_hhex, alice.hhex, root_hhex, uri_tree_get, "get", 5000, P.peer_id);
        run_verdict(db, ladder, status, code);
        check("sentinel_does_not_reach_id_scope", status, code, "200", "ok");

        /* CONTROL, the other half of the same rule: an unmatchable PATH-scope exclude
         * still DENIES (0.8.2.21, unchanged). Without this the row above is satisfied by a
         * peer that simply stopped reading excludes. */
        must(db, "DELETE FROM grant_scope WHERE dim='operations' AND kind='exclude';");
        put_scope(db, root_hhex,0,"resources","exclude","../nope",P.peer_id);
        run_verdict(db, ladder, status, code);
        check("unmatchable_path_exclude_still_denies", status, code, "403", "capability_denied");

        /* ── §5.2 EFFECTIVE TARGETS (0.8.2.20): the caller's own resource.exclude removes
         * entries BEFORE the dispatch resource check looks at them. Both arms use the SAME
         * grant, which covers system/type/* and NOT local/*, so the only variable is
         * whether the excluded target was still checked. ── */
        must(db, "DELETE FROM grant_scope WHERE dim='resources' AND kind='exclude';");
        {
            char in_grant[300], out_of_grant[300];
            snprintf(in_grant,     sizeof in_grant,     "/%s/system/type/x", P.peer_id);
            snprintf(out_of_grant, sizeof out_of_grant, "/%s/local/nope",    P.peer_id);
            char sql[900];

            /* (a) BOTH targets present, one outside the grant -> denied. The antecedent:
             * without it, (b) passing proves nothing about the exclude. */
            must(db, "DELETE FROM request_resource;");
            snprintf(sql,sizeof sql,"INSERT INTO request_resource(kind,path,raw,ord,rawlen) VALUES"
                     "('target','%s','%s',0,%zu),('target','%s','%s',1,%zu);",
                     in_grant,in_grant,strlen(in_grant), out_of_grant,out_of_grant,strlen(out_of_grant));
            must(db, sql);
            run_verdict(db, ladder, status, code);
            check("raw_targets_include_an_uncovered_path", status, code, "403", "capability_denied");

            /* (b) the SAME pair with the uncovered one EXCLUDED BY THE CALLER -> the
             * dispatch check no longer sees it and the request is admitted. THAT IS THE
             * VACATING §6.3's check_path_permission exists to catch, and making it real
             * here is what stops that layer being decorative. */
            snprintf(sql,sizeof sql,"INSERT INTO request_resource(kind,path,raw,ord,rawlen) VALUES"
                     "('exclude','%s','%s',0,%zu);", out_of_grant,out_of_grant,strlen(out_of_grant));
            must(db, sql);
            run_verdict(db, ladder, status, code);
            check("caller_exclude_vacates_the_dispatch_check", status, code, "200", "ok");

            /* (c) an UNMATCHABLE caller exclude carves out nothing — the fail-OPEN arm
             * §5.4 rules separately from the grant arm. The uncovered target survives and
             * the request is denied again. */
            must(db, "DELETE FROM request_resource WHERE kind='exclude';");
            snprintf(sql,sizeof sql,"INSERT INTO request_resource(kind,path,raw,ord,rawlen) VALUES"
                     "('exclude','/never-match','../nope',0,8);");
            must(db, sql);
            run_verdict(db, ladder, status, code);
            check("unmatchable_caller_exclude_carves_nothing", status, code, "403", "capability_denied");

            /* ── §6.3 check_path_permission over the SAME facts. Three dimensions, LOCAL
             * frame, one deny per dimension — a single deny cannot distinguish "the
             * predicate checks the dimension I care about" from "the predicate denies". ── */
            must(db, "DELETE FROM request_resource;");
            /* NARROW THE OPERATIONS INCLUDE FIRST. The block above left it at `*` for the
             * sentinel test, under which the operations DENY row below cannot fail — a
             * control that cannot observe the defect it names. Measured: with `*` in
             * place the `put` row reported allowed=1. */
            must(db, "DELETE FROM grant_scope WHERE dim='operations';");
            put_scope(db, root_hhex, 0, "operations", "include", "get", P.peer_id);
            struct { const char *name, *value, *op, *pat; int want; } pp[] = {
                /* ACCEPT FIRST, because it is what validates the FIXTURE: with a grant
                 * that parsed empty every deny below would pass for free. */
                { "path_permission_accepts_a_covering_grant", in_grant,     "get", htree, 1 },
                { "path_permission_denies_on_resources",      out_of_grant, "get", htree, 0 },
                { "path_permission_denies_on_operations",     in_grant,     "put", htree, 0 },
                { "path_permission_denies_on_handlers",       in_grant,     "get",
                  /* a handler the grant does not name */                   "/x/system/capability", 0 },
                /* A malformed subject canonicalizes to the sentinel and must fall through
                 * to DENY rather than being matched against anything. Under the grant in
                 * force here (`system/type/*`) that is true of any non-matching string —
                 * the DECISIVE fixture is the `/*` grant below, which GLOBs the sentinel. */
                { "path_permission_denies_a_sentinel_subject","/never-match","get", htree, 0 },
            };
            for (size_t i=0;i<sizeof pp/sizeof pp[0];i++) {
                sqlite3_stmt *st;
                if (sqlite3_prepare_v2(db, pathperm, -1, &st, NULL)!=SQLITE_OK) {
                    fprintf(stderr,"prepare path_permission: %s\n", sqlite3_errmsg(db)); exit(2); }
                sqlite3_bind_blob(st, sqlite3_bind_parameter_index(st,":cap_hash"), root_h,33,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":value"), pp[i].value,-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":operation"), pp[i].op,-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":handler_pattern"), pp[i].pat,-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":local_peer_id"), P.peer_id,-1,SQLITE_TRANSIENT);
                int got = (sqlite3_step(st)==SQLITE_ROW) ? sqlite3_column_int(st,0) : -1;
                sqlite3_finalize(st);
                printf("  [%s] %-42s allowed=%d want=%d\n", got==pp[i].want?"PASS":"FAIL",
                       pp[i].name, got, pp[i].want);
                if (got==pp[i].want) g_pass++; else g_fail++;
            }

            /* ── THE SENTINEL ARM, WITH A FIXTURE THAT CAN SEE IT (RULE F / 0.8.2.22) ──
             * `system/type/*` refuses `/never-match` under a bare GLOB anyway, so the row
             * above passes with the sentinel arm DELETED — measured: planting it away
             * reddened nothing. `/*` is already absolute, so it survives canonicalization
             * unchanged, and SQLite GLOB's star is NOT segment-anchored: `/never-match`
             * GLOBs `/*`. Only `path_match`'s first arm refuses it, in EITHER operand. */
            must(db, "DELETE FROM grant_scope WHERE dim='resources';");
            put_scope(db, root_hhex, 0, "resources", "include", "/*", P.peer_id);
            {
                struct { const char *name, *value; int want; } sent[] = {
                    /* CONTROL — an ordinary local path IS covered by `/*`, so the denial
                     * below is about the sentinel and not about the grant being empty. */
                    { "slashstar_grant_covers_an_ordinary_path", in_grant,      1 },
                    { "slashstar_grant_does_not_cover_sentinel", "/never-match", 0 },
                };
                for (size_t i=0;i<sizeof sent/sizeof sent[0];i++) {
                    sqlite3_stmt *st; sqlite3_prepare_v2(db, pathperm, -1, &st, NULL);
                    sqlite3_bind_blob(st, sqlite3_bind_parameter_index(st,":cap_hash"), root_h,33,SQLITE_TRANSIENT);
                    sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":value"), sent[i].value,-1,SQLITE_TRANSIENT);
                    sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":operation"), "get",-1,SQLITE_TRANSIENT);
                    sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":handler_pattern"), htree,-1,SQLITE_TRANSIENT);
                    sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":local_peer_id"), P.peer_id,-1,SQLITE_TRANSIENT);
                    int got = (sqlite3_step(st)==SQLITE_ROW) ? sqlite3_column_int(st,0) : -1;
                    sqlite3_finalize(st);
                    printf("  [%s] %-42s allowed=%d want=%d\n", got==sent[i].want?"PASS":"FAIL",
                           sent[i].name, got, sent[i].want);
                    if (got==sent[i].want) g_pass++; else g_fail++;
                }
                /* The PATTERN side, fail-CLOSED: an unmatchable INCLUDE covers nothing.
                 *
                 * NOT SEPARATELY OBSERVABLE FROM path_match's PATTERN OPERAND, and that is
                 * recorded rather than papered over: '/never-match' carries no GLOB
                 * metacharacter, so AS A PATTERN it already matches only itself, and the
                 * only value equal to it is the sentinel — which the VALUE operand's arm
                 * refuses first. Planting `path_match` to guard the value only reddens
                 * nothing. The both-operands form is kept because it is the matcher rule
                 * 0.8.2.20 states, not because a case here can tell the halves apart.
                 * What this row DOES measure is the reserved-form canonicalization in
                 * `sc`, one layer up. */
                must(db, "DELETE FROM grant_scope WHERE dim='resources';");
                put_scope(db, root_hhex, 0, "resources", "include", "../nope", P.peer_id);
                sqlite3_stmt *st; sqlite3_prepare_v2(db, pathperm, -1, &st, NULL);
                sqlite3_bind_blob(st, sqlite3_bind_parameter_index(st,":cap_hash"), root_h,33,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":value"), "/never-match",-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":operation"), "get",-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":handler_pattern"), htree,-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":local_peer_id"), P.peer_id,-1,SQLITE_TRANSIENT);
                int got = (sqlite3_step(st)==SQLITE_ROW) ? sqlite3_column_int(st,0) : -1;
                sqlite3_finalize(st);
                printf("  [%s] %-42s allowed=%d want=0\n", got==0?"PASS":"FAIL",
                       "unmatchable_include_covers_nothing", got);
                if (got==0) g_pass++; else g_fail++;

                /* AN UNMATCHABLE *EXCLUDE* EXCLUDES EVERYTHING (0.8.2.21), and THIS is the
                 * row the reserved-form arm in `sc` decides. A wide include (`/*`) plus an
                 * exclude of `../nope`: with the arm, the exclude canonicalizes to the
                 * sentinel and the whole grant is refused; without it, the exclude becomes
                 * the ordinary relative path `/{peer}/../nope`, GLOBs nothing, carves out
                 * nothing, and the grant is SILENTLY WIDER than its author wrote. The
                 * include-side row above passes either way — measured. */
                must(db, "DELETE FROM grant_scope WHERE dim='resources';");
                put_scope(db, root_hhex, 0, "resources", "include", "/*", P.peer_id);
                put_scope(db, root_hhex, 0, "resources", "exclude", "../nope", P.peer_id);
                sqlite3_prepare_v2(db, pathperm, -1, &st, NULL);
                sqlite3_bind_blob(st, sqlite3_bind_parameter_index(st,":cap_hash"), root_h,33,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":value"), in_grant,-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":operation"), "get",-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":handler_pattern"), htree,-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":local_peer_id"), P.peer_id,-1,SQLITE_TRANSIENT);
                got = (sqlite3_step(st)==SQLITE_ROW) ? sqlite3_column_int(st,0) : -1;
                sqlite3_finalize(st);
                printf("  [%s] %-42s allowed=%d want=0\n", got==0?"PASS":"FAIL",
                       "unmatchable_exclude_denies_everything", got);
                if (got==0) g_pass++; else g_fail++;
            }

            /* An EMPTY resources.include is a LEGAL grant shape (§5.2: handlers that touch
             * no tree paths) and DENIES every path here — EXISTS over an empty include set
             * is false, which is what that note says it should do. */
            must(db, "DELETE FROM grant_scope WHERE dim='resources';");
            {
                sqlite3_stmt *st; sqlite3_prepare_v2(db, pathperm, -1, &st, NULL);
                sqlite3_bind_blob(st, sqlite3_bind_parameter_index(st,":cap_hash"), root_h,33,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":value"), in_grant,-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":operation"), "get",-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":handler_pattern"), htree,-1,SQLITE_TRANSIENT);
                sqlite3_bind_text(st, sqlite3_bind_parameter_index(st,":local_peer_id"), P.peer_id,-1,SQLITE_TRANSIENT);
                int got = (sqlite3_step(st)==SQLITE_ROW) ? sqlite3_column_int(st,0) : -1;
                sqlite3_finalize(st);
                printf("  [%s] %-42s allowed=%d want=0\n", got==0?"PASS":"FAIL",
                       "empty_resources_include_denies_every_path", got);
                if (got==0) g_pass++; else g_fail++;
            }
        }
        free(pathperm);
    }

    /* ═══════════════════════════════════════════════════════════════════════════════════════
     * §1.4's PD-2 GATE ON THE OUTBOUND SUB-DISPATCH SEAM (0.8.2.17-.19) — src/sql/outbound_gate.sql
     *
     * ⛔ THIS BLOCK IS THE ONLY THING THAT MEASURES THAT FILE. §6.8 says the defect it closes is
     * WIRE-INVISIBLE: "both readings produce a well-formed response and differ only in which
     * authority was consulted." So the oracle's `dispatch_outbound_reentry` check going green is
     * NOT evidence, and `tools/arc-probe` files the PD-2 arm under notDriven ("needs a second
     * peer"). Deleting a case here does not turn a number red — it silently stops measuring a
     * security rule, which is what AUTHORITY_PASS_FLOOR exists to catch.
     *
     * THE FOUR-CASE MINIMUM IS §1.4'S OWN: "A check set MUST discriminate a COMPOSE from a
     * BYPASS: the two obvious vectors — both sources agree → allow, no source → refuse — are
     * exactly the two that pass a peer whose credential path bypasses the grant. THE
     * DISCRIMINATING VECTOR IS A VALID CREDENTIAL PRESENTED TO A HANDLER WHOSE OWN GRANT DOES
     * NOT COVER THE REQUEST → MUST REFUSE."
     * ═══════════════════════════════════════════════════════════════════════════════════════ */
    {
        char *gate = slurp("src/sql/outbound_gate.sql");

        /* the shared PD-2 identities: P is us, B is the TARGET, C a third quorum constituent */
        ident B, C; make_ident("pd2-target-B", &B); make_ident("pd2-signer-C", &C);

        /* ── R3 / R4 unit rows: the two pure string functions, whose load-bearing halves no
         * grep can see. Run FIRST because every gate row below depends on them shaping the
         * inputs the query is asked about. ── */
        {
            char got[700]; int ok = 1;
            char abs_tree[300], sch_tree[320];
            snprintf(abs_tree, sizeof abs_tree, "/%s/system/tree", P.peer_id);
            snprintf(sch_tree, sizeof sch_tree, "entity://%s/system/tree", P.peer_id);
            struct { const char *in, *want; } rows[] = {
                { sch_tree,                   "system/tree" },            /* scheme dropped */
                { abs_tree,                   "system/tree" },            /* peer-id dropped */
                { "system/tree",              "system/tree" },            /* already relative */
                /* ⭐ THE CONDITIONAL STRIP. An unconditional one turns this into
                 * `protocol/connect` and makes every self-minted grant unusable WHILE THE
                 * HANDSHAKE STAYS GREEN — the standing defect on smalltalk and forth. */
                { "system/protocol/connect",  "system/protocol/connect" },
                /* and a NON-peer-id first segment after a leading slash is NOT stripped */
                { "/system/protocol/connect", "system/protocol/connect" },
            };
            for (size_t i = 0; i < sizeof rows/sizeof rows[0]; i++) {
                pd2_peer_relative_of(rows[i].in, got, sizeof got);
                if (strcmp(got, rows[i].want) != 0) {
                    printf("       peer_relative_of('%s') = '%s' want '%s'\n",
                           rows[i].in, got, rows[i].want);
                    ok = 0;
                }
            }
            check_int("peer_relative_of_strips_only_a_peer_id", ok, 1);
        }
        {
            /* §6.6's tree walk answers an ABSOLUTE pattern (store keys are absolute) while the
             * grant path is built from the PEER-RELATIVE one. Both spellings MUST map to the
             * same key: concatenating the wrong one doubles the peer segment, the lookup
             * misses, and the miss fails closed as "no handler grant" — indistinguishable at
             * the wire from a genuine authority refusal. */
            char rel[300], abs[400], want[500];
            snprintf(rel, sizeof rel, "system/validate/dispatch-outbound");
            snprintf(abs, sizeof abs, "/%s/system/validate/dispatch-outbound", P.peer_id);
            snprintf(want, sizeof want,
                     "/%s/system/capability/grants/system/validate/dispatch-outbound", P.peer_id);
            char g1[600], g2[600];
            pd2_grant_path_for(P.peer_id, rel, g1, sizeof g1);
            pd2_grant_path_for(P.peer_id, abs, g2, sizeof g2);
            int ok = (strcmp(g1, want) == 0 && strcmp(g2, want) == 0);
            if (!ok) printf("       grant_path_for: rel='%s' abs='%s' want='%s'\n", g1, g2, want);
            check_int("grant_path_for_tolerates_both_spellings", ok, 1);
        }
        {
            /* §1.4's extract_peer, and the row that makes the §6.11 connection fallback
             * necessary: a PEER-RELATIVE uri names no peer, so this answers the LOCAL peer and
             * Dimension 4 would pass vacuously on the default {include:[local]}. */
            char schemed[320]; snprintf(schemed, sizeof schemed, "entity://%s/system/validate/echo", B.peer_id);
            char got1[200], got2[200];
            pd2_extract_peer(schemed, P.peer_id, got1, sizeof got1);
            pd2_extract_peer("system/validate/echo", P.peer_id, got2, sizeof got2);
            int ok = (strcmp(got1, B.peer_id) == 0 && strcmp(got2, P.peer_id) == 0);
            if (!ok) printf("       extract_peer: schemed='%s' relative='%s'\n", got1, got2);
            check_int("extract_peer_names_the_uris_peer", ok, 1);
        }

        /* ── the shared PD-2 fixture ── */
        unsigned char own_h[33], cred_h[33], qcred_h[33];
        char own_hhex[80], cred_hhex[80], qcred_hhex[80];
        make_hash("pd2-own-grant",  own_h,   own_hhex);
        make_hash("pd2-credential", cred_h,  cred_hhex);
        make_hash("pd2-quorum-cred", qcred_h, qcred_hhex);

        const char *REL_ECHO = "system/validate/echo";
        const char *RES_ECHO = "system/handler/system/validate/echo";
        const char *DISPATCHER = "system/validate/dispatch-outbound";
        (void)DISPATCHER;   /* named for the reader: the handler whose own grant `own_h` IS */

        /* The NARROW scaffold grant of R14, projected exactly as bind_own_grant() mints it:
         * handlers/operations/resources naming ONE downstream call, and NO `peers` dimension —
         * so §5.2's default {include:[local]} applies to Dimension 4 and IS STILL CHECKED.
         * A WIDE grant here would make every row below pass under a bypass reading. */
        reset_data(db);
        put_peer(db,&P); put_peer(db,&B); put_peer(db,&C); put_peer(db,&mallory);
        put_cap(db, own_hhex, P.hhex, P.hhex, NULL, 1000, "NULL", "NULL", 0, 0);
        put_grant(db, own_hhex, 0);
        put_scope(db, own_hhex, 0, "handlers",  "include", REL_ECHO, P.peer_id);
        put_scope(db, own_hhex, 0, "operations","include", "echo",   P.peer_id);
        put_scope(db, own_hhex, 0, "resources", "include", RES_ECHO, P.peer_id);
        put_sig(db, &P, own_h, own_hhex);

        /* the reentry credential: minted BY THE TARGET (granter = B), naming THIS peer as
         * `grantee`, narrow, and with NO `peers` scope — §1.4's ordinary reentry shape, where
         * absent means the granter, i.e. "you may dispatch back to me".
         *
         * ⭐ THE SESSION CAPABILITY IS THE WRONG CREDENTIAL and that is what this fixture
         * exists to state: its granter is the RESPONDER, so under R9 it relaxes nothing and the
         * gate refuses. Two peers' smokes elsewhere in the cohort had been sending exactly that
         * all along, and nothing checked until PD-2 landed. */
        put_cap(db, cred_hhex, P.hhex, B.hhex, NULL, 1000, "NULL", "NULL", 0, 0);
        put_grant(db, cred_hhex, 0);
        put_scope(db, cred_hhex, 0, "handlers",  "include", REL_ECHO, B.peer_id);
        put_scope(db, cred_hhex, 0, "operations","include", "echo",   B.peer_id);
        put_sig(db, &B, cred_h, cred_hhex);

        int a, v, r;

        /* ── ANTECEDENT: the AMBIENT arm is not a blanket refusal. Target == us, so §3.6's
         * absent-`peers` default {include:[local]} is SATISFIED and Dimensions 1-3 are shown
         * reachable. Without this row, every refusal below is satisfied by a gate that denies
         * everything. ── */
        run_gate(db, gate, P.peer_id, P.peer_id, REL_ECHO, "echo", RES_ECHO, own_h, NULL, 5000, &a,&v,&r);
        check_int("pd2_ambient_self_target_allows", a, 1);

        /* ── CASE 3 of the four: AMBIENT, foreign target, grant names no peers → REFUSE.
         * §1.4: implementations "MUST NOT skip the check on an absent `peers` field; doing so
         * authorizes a foreign namespace under a grant nobody scoped for one." ── */
        run_gate(db, gate, P.peer_id, B.peer_id, REL_ECHO, "echo", RES_ECHO, own_h, NULL, 5000, &a,&v,&r);
        check_int("pd2_ambient_foreign_target_refuses", a, 0);

        /* ── CASE 1: COMPOSE — a valid target-minted credential AND a handler grant that covers
         * the request → ALLOW. This is also R7's ACCEPTANCE case and R8's case (c): without it,
         * "an arm that LOOKS IMPLEMENTED AND DENIES EVERYTHING" satisfies every refusal row. ── */
        run_gate(db, gate, P.peer_id, B.peer_id, REL_ECHO, "echo", RES_ECHO, own_h, cred_h, 5000, &a,&v,&r);
        check_int("pd2_compose_allows", a, 1);
        /* and it allows BY RELAXING DIMENSION 4, not by some other route */
        check_int("pd2_compose_relaxes_dimension_4", r, 1);

        /* ── CASE 2, ⭐ THE ONLY DISCRIMINATING VECTOR: the SAME valid credential, an operation
         * the handler's own grant does NOT cover → MUST REFUSE. A peer that treats the
         * credential as a standalone authorizer allows this, and passes cases 1 and 3 anyway. ── */
        run_gate(db, gate, P.peer_id, B.peer_id, REL_ECHO, "get", RES_ECHO, own_h, cred_h, 5000, &a,&v,&r);
        check_int("pd2_bypass_operation_refuses", a, 0);
        /* the credential is still VALID on that input — the refusal is the grant's, not a
         * credential fault. Asserting this is what makes the row above a BYPASS test rather
         * than an accidental re-test of credential verification. */
        check_int("pd2_bypass_operation_credential_still_valid", v, 1);

        /* the same bypass on Dimension 1: a target pattern the grant does not name. */
        run_gate(db, gate, P.peer_id, B.peer_id, "system/tree", "echo", RES_ECHO, own_h, cred_h, 5000, &a,&v,&r);
        check_int("pd2_bypass_handler_refuses", a, 0);

        /* and on Dimension 3, whose own row is needed because D1 and D2 are satisfiable
         * independently of it: pattern and operation covered, RESOURCE not. Without this row,
         * deleting the resources dimension from the gate reddens nothing — measured. */
        run_gate(db, gate, P.peer_id, B.peer_id, REL_ECHO, "echo", "system/handler/system/tree",
                 own_h, cred_h, 5000, &a,&v,&r);
        check_int("pd2_bypass_resource_refuses", a, 0);

        /* ── §6.8: A HANDLER WITH NO VALID GRANT DOES NOT RUN, and MUST NOT fall back to the
         * caller's credential. Expressed at the query: an own-grant hash with no grant entries
         * refuses even the credential that composes above. (The host reaches the same refusal
         * one layer earlier, when the store read at system/capability/grants/{pattern} misses.) ── */
        {
            unsigned char empty_h[33]; char empty_hhex[80];
            make_hash("pd2-grantless-handler", empty_h, empty_hhex);
            put_cap(db, empty_hhex, P.hhex, P.hhex, NULL, 1000, "NULL", "NULL", 0, 0);
            run_gate(db, gate, P.peer_id, B.peer_id, REL_ECHO, "echo", RES_ECHO, empty_h, cred_h, 5000, &a,&v,&r);
            check_int("pd2_no_handler_grant_refuses_credential", a, 0);
        }

        /* ── R9's fail-closed clauses. Each RELAXES NOTHING; none is an error. ── */
        /* a credential whose signature does not verify */
        must(db, "DELETE FROM signature;");
        put_sig(db, &P, own_h, own_hhex);                    /* keep the own grant's own sig */
        run_gate(db, gate, P.peer_id, B.peer_id, REL_ECHO, "echo", RES_ECHO, own_h, cred_h, 5000, &a,&v,&r);
        check_int("pd2_unsigned_credential_relaxes_nothing", r, 0);
        check_int("pd2_unsigned_credential_refuses", a, 0);
        put_sig(db, &B, cred_h, cred_hhex);                  /* restore */

        /* a credential granted to SOMEONE ELSE — §1.4's Presented arm names THIS peer as grantee */
        {
            char sql[256];
            snprintf(sql, sizeof sql, "UPDATE cap SET grantee=X'%s' WHERE hash=X'%s';",
                     mallory.hhex, cred_hhex);
            must(db, sql);
            run_gate(db, gate, P.peer_id, B.peer_id, REL_ECHO, "echo", RES_ECHO, own_h, cred_h, 5000, &a,&v,&r);
            check_int("pd2_credential_for_another_grantee_relaxes_nothing", r, 0);
            snprintf(sql, sizeof sql, "UPDATE cap SET grantee=X'%s' WHERE hash=X'%s';",
                     P.hhex, cred_hhex);
            must(db, sql);
        }

        /* an EXPIRED credential relaxes nothing — §1.4's clause "it is valid — NOT EXPIRED, not
         * revoked, chain-verified". Its own row for the same reason as every other clause here:
         * with the temporal rung deleted, nothing else reddens. */
        {
            char sql[256];
            snprintf(sql, sizeof sql, "UPDATE cap SET expires_at=2000 WHERE hash=X'%s';", cred_hhex);
            must(db, sql);
            run_gate(db, gate, P.peer_id, B.peer_id, REL_ECHO, "echo", RES_ECHO, own_h, cred_h, 5000, &a,&v,&r);
            check_int("pd2_expired_credential_relaxes_nothing", r, 0);
            snprintf(sql, sizeof sql, "UPDATE cap SET expires_at=NULL WHERE hash=X'%s';", cred_hhex);
            must(db, sql);
        }

        /* an UNREACHABLE chain relaxes nothing (§5.5 ChainUnreachable, fail-closed): the
         * credential names a parent that is not present, so no root row is ever collected. */
        {
            char sql[256];
            unsigned char ghost[33]; char ghost_hhex[80];
            make_hash("pd2-absent-parent", ghost, ghost_hhex);
            snprintf(sql, sizeof sql, "UPDATE cap SET parent=X'%s' WHERE hash=X'%s';",
                     ghost_hhex, cred_hhex);
            must(db, sql);
            run_gate(db, gate, P.peer_id, B.peer_id, REL_ECHO, "echo", RES_ECHO, own_h, cred_h, 5000, &a,&v,&r);
            check_int("pd2_unreachable_chain_relaxes_nothing", r, 0);
            snprintf(sql, sizeof sql, "UPDATE cap SET parent=NULL WHERE hash=X'%s';", cred_hhex);
            must(db, sql);
        }

        /* a REVOKED credential relaxes nothing (R9 clause 3). Its own row, because every other
         * row here would pass with the revocation rung deleted — measured. */
        {
            char sql[256];
            snprintf(sql, sizeof sql, "INSERT INTO revocation(cap_hash) VALUES(X'%s');", cred_hhex);
            must(db, sql);
            run_gate(db, gate, P.peer_id, B.peer_id, REL_ECHO, "echo", RES_ECHO, own_h, cred_h, 5000, &a,&v,&r);
            check_int("pd2_revoked_credential_relaxes_nothing", r, 0);
            must(db, "DELETE FROM revocation;");
        }

        /* R9 clause 1: a SELF-TARGETED credential relaxes NOTHING — "treating a self-targeted
         * credential as a relaxation makes the exemption reachable with no foreign mint at all".
         *
         * ⛔ THE FIXTURE MUST BE SELF-MINTED, AND THAT TOOK A PLANT TO ESTABLISH. Driving this
         * with the B-minted credential above reddened nothing when clause 1 was planted away:
         * with target == local the root frame is also local, so the ROOT-TRUST rung already
         * refuses a B-minted chain and clause 1 never decides. A credential minted by US, to us,
         * is the only input on which clause 1 is the deciding clause. Measured 2026-09-27.
         *
         * The assertion is on `relaxed` rather than `allowed`: §3.6's absent-`peers` default
         * already covers a local target, so no `allowed` row can see this. */
        {
            unsigned char self_h[33]; char self_hhex[80];
            make_hash("pd2-self-minted-credential", self_h, self_hhex);
            put_cap(db, self_hhex, P.hhex, P.hhex, NULL, 1000, "NULL", "NULL", 0, 0);
            put_grant(db, self_hhex, 0);
            put_scope(db, self_hhex, 0, "handlers",  "include", REL_ECHO, P.peer_id);
            put_scope(db, self_hhex, 0, "operations","include", "echo",   P.peer_id);
            put_sig(db, &P, self_h, self_hhex);
            /* the ANTECEDENT: this credential's chain DOES verify in its own frame, so the
             * `relaxed = 0` below is clause 1's doing and not a verification failure. */
            int ch = 0;
            run_gate_rooted(db, gate, P.peer_id, P.peer_id, P.peer_id, REL_ECHO, "echo", RES_ECHO,
                            own_h, self_h, 5000, &a,&v,&r,&ch);
            check_int("pd2_self_minted_chain_verifies", ch, 1);
            check_int("pd2_self_targeted_credential_relaxes_nothing", r, 0);
        }

        /* ── R8 — A MULTI-SIGNATURE (K-of-N) ROOT NEVER RELAXES DIMENSION 4, in all THREE cases
         * the rule needs. ⭐ THE DISCRIMINATING INPUT IS A CO-SIGNED ROOT, NOT AN UNSIGNED ONE:
         * at K-of-N with N>K a root the target GENUINELY SIGNED alongside others still is not
         * the target's sole authority. A peer that probes only "listed but not signed" finds it
         * correctly refused and wrongly concludes the branch is sound.
         *
         *   (a) the same quorum DOES verify in the LOCAL frame  (verify_ladder.sql → 200 ok)
         *   (b) the same quorum rooted at the TARGET is refused (outbound_gate.sql → 0, relax 0)
         *   (c) a SINGLE-signature root minted by the target DOES relax (pd2_compose_* above)
         *
         * Without (a) and (c) the test cannot distinguish "correctly refuses a quorum" from
         * "refuses everything". ── */
        {
            /* signers {P, B, C}, threshold 2, SIGNED BY P AND B — so the target B is a genuine
             * co-signer and the local peer P satisfies §5.5's M6 in its own frame. */
            put_cap(db, qcred_hhex, P.hhex, NULL, NULL, 1000, "NULL", "NULL", 1, 2);
            put_multi_signer(db, qcred_hhex, &P);
            put_multi_signer(db, qcred_hhex, &B);
            put_multi_signer(db, qcred_hhex, &C);
            put_grant(db, qcred_hhex, 0);
            put_scope(db, qcred_hhex, 0, "handlers",  "include", "system/tree", P.peer_id);
            put_scope(db, qcred_hhex, 0, "operations","include", "get",         P.peer_id);
            put_sig(db, &P, qcred_h, qcred_hhex);
            put_sig(db, &B, qcred_h, qcred_hhex);

            int ch = 0;

            /* (a) THE ANTECEDENT, through THE SAME QUERY with the root frame bound LOCAL. The
             * quorum verifies: K-of-N met, §5.5's M6 satisfied (P is a signer and signed). This
             * is what stops (b) below being satisfied by a gate that refuses every quorum for
             * some unrelated reason — and it is asserted on `chain_verified`, the rung R8 guards,
             * rather than on the final verdict. */
            run_gate_rooted(db, gate, P.peer_id, B.peer_id, /*root=*/P.peer_id,
                            REL_ECHO, "echo", RES_ECHO, own_h, qcred_h, 5000, &a,&v,&r,&ch);
            check_int("pd2_quorum_chain_verifies_in_the_local_frame", ch, 1);

            /* (a2) and the same antecedent through the INBOUND ladder, so the two artifacts are
             * shown to agree about this quorum rather than each being trusted alone. */
            char hq[300]; snprintf(hq, sizeof hq, "/%s/system/tree", P.peer_id);
            put_handler(db, hq);
            char uq[300]; snprintf(uq, sizeof uq, "/%s/system/tree/x", P.peer_id);
            put_sig(db, &P, exec_h, exec_hhex);
            set_request(db, exec_hhex, exec_hhex, P.hhex, qcred_hhex, uq, "get", 5000, P.peer_id);
            run_verdict(db, ladder, status, code);
            check("pd2_quorum_verifies_in_the_inbound_ladder", status, code, "200", "ok");

            /* (b) THE SAME QUORUM, THE SAME QUERY, root frame bound to the TARGET → refused, and
             * the ONLY clause that changed its mind is R8's `:root_peer = :local_peer_id` guard
             * on the quorum arm. §5.5's multi-signature branch accepts a root when "the frame
             * peer is among the signers AND has signed" — correct for a peer verifying its OWN
             * group root. R7 repurposes that frame parameter, and without the guard a K-of-2
             * credential merely INCLUDING the target passes the root check and relaxes
             * Dimension 4. B here is a GENUINE CO-SIGNER, which is the discriminating input: a
             * probe that only presents a listed-but-unsigned constituent finds it correctly
             * refused and wrongly concludes the branch is sound. */
            run_gate_rooted(db, gate, P.peer_id, B.peer_id, /*root=*/B.peer_id,
                            REL_ECHO, "echo", RES_ECHO, own_h, qcred_h, 5000, &a,&v,&r,&ch);
            check_int("pd2_quorum_chain_refused_in_target_frame", ch, 0);
            check_int("pd2_quorum_root_refused_in_target_frame", a, 0);
            check_int("pd2_quorum_root_relaxes_nothing", r, 0);

            /* (d) the K-of-N THRESHOLD rung itself, in the local frame where it is the rung that
             * decides. Only P signs now, so §5.5's M6 still holds (P is a signer AND signed) and
             * the quorum arm is entered — the THRESHOLD is what refuses. Without this row the
             * rung is unmeasured: dropping it entirely reddened nothing, because the (a)
             * antecedent's 2-of-3 fixture is satisfied either way. Measured 2026-09-27. */
            must(db, "DELETE FROM signature WHERE target=(SELECT hash FROM cap WHERE is_multi=1);");
            put_sig(db, &P, qcred_h, qcred_hhex);
            run_gate_rooted(db, gate, P.peer_id, B.peer_id, /*root=*/P.peer_id,
                            REL_ECHO, "echo", RES_ECHO, own_h, qcred_h, 5000, &a,&v,&r,&ch);
            check_int("pd2_quorum_below_threshold_refused", ch, 0);
        }

        free(gate);
    }

    printf("== authority-as-query: %d pass, %d fail ==\n", g_pass, g_fail);
    /* THE FLOOR IS READ, and the exit code carries it. A step whose result is printed and not
     * tested is a gate that cannot go red. */
    if (g_fail == 0 && g_pass < AUTHORITY_PASS_FLOOR) {
        printf("!! FLOOR: %d checks ran, %d required — a case was dropped, not fixed\n",
               g_pass, AUTHORITY_PASS_FLOOR);
        sqlite3_close(db);
        free(schema); free(ladder); free(resolve); free(konf);
        return 1;
    }
    sqlite3_close(db);
    free(schema); free(ladder); free(resolve); free(konf);
    return g_fail ? 1 : 0;
}
