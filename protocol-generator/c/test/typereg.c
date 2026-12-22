/*
 * typereg.c — render-from-model byte-diff gate for the §9.5 54-type core floor.
 *
 * Builds each core type's `data` map (the GENERATED core_typedefs table), materializes a
 * `system/type` entity (content_hash computed by our own S2-green codec), and diffs its
 * 32-byte digest against the shared type-registry-vectors.diag — EXCEPT for the types the
 * corpus predates or carries stale, which are pinned below to the spec's block (the
 * generator's OVERRIDES; each digest is the ocaml peer's test/type_registry.ml pin, which
 * this codec reproduces). Exits nonzero on any mismatch. Until 0.8.4.11 this harness only
 * printed hashes and nothing diffed them.
 *
 *   typereg-bin [path/to/type-registry-vectors.diag]
 * SPDX-License-Identifier: Apache-2.0
 */
#include "peer_internal.h"
#include "core_typedefs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The types the spec's block has moved past the shared corpus (catch-up recipe note 18). */
static const struct { const char *name, *digest; } OVERRIDES[] = {
    { "system/protocol/execute", "002dedb60f351934055a460a9983f262ab6e53036bd45196b683d4a77775f7a3" },
    { "system/protocol/execute/response", "defe1d0dc4513a61c6d23e8a42bdcfb73cadda556a4613d10adac1f864fd7a3c" },
    { "system/capability/policy-entry", "37895a0df581ee2058eb3e5343376e1cb3894c1d397891c4f95a90290e97516c" },
    { "system/capability/token", "a2e9d1c469303a0e8feab99971dee3287e1ca3d2b87401702798aa873a4fd960" },
    { "system/peer", "fea300f94cf967a54bbabec15a7c3484c2de197f4df7944acb1494c729a4c553" },
    { "system/delivery-spec", "dd6866ff29054b5cb22e4f39e705f6a60d0a4002cc0c379373659b2a99714e1e" },
    { "system/protocol/error", "9d4fd215bfd959da470a072326125e9ce90211a39ecaf4c0adfdf63349c1d5a7" },
    { "system/protocol/connect/hello", "71cc75da358929728f72d1dd1b36e5e330e63075e23e853bf15034efcb7979f3" },
    { "system/protocol/connect/authenticate", "c3b51a031e0221a47f27c2152021b67f89a86f8a44cd8f030d413e9f35094371" },
    { "system/protocol/connect/session-proof", "2a6b5a26086c55074ee63727b1232a29305f4e728ae5afa816223a33ebf922cd" },
    { "system/signature", "7f2fdbed6e49e3fc43fa9081f8305fa9245028d769a5fba629b514d9d262001c" },
    /* core -J (0.8.4.13): `expression` (system/hash, optional); ff85b74c… -> 580b25a3…, the shared core corpus. */
    { "system/handler", "580b25a301788f341c39355fe73bc437b75f6969aca52271f622cbc4e12c7c25" },
    { "system/handler/manifest", "c4b837b77021974766bf7b96b554a553919816ecc431b71914927df577e971e9" },
    { "system/bounds", "af53b40263acc7eb6ec66237cc7bfc3a82da24ba18e11443e1a43fba836af05e" },
    /* F354 / -C Am. 5 row 57: "fields": {} as NTS §4.9 writes it; the corpus carries 2a887a7e… (omitted). */
    { "system/deletion-marker", "e165826008b460b1dc812e3a592621df068490aa8edf4a4cfb104e721c7e342f" },
};

static char *slurp(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { return NULL; }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *b = malloc((size_t)n + 1);
    if (b && fread(b, 1, (size_t)n, f) != (size_t)n) { free(b); b = NULL; }
    if (b) { b[n] = 0; }
    fclose(f);
    return b;
}

/* The corpus digest for `name`: the line `"name": "<name>"` ... `"ecf-sha256:<hex>"`. */
static bool corpus_digest(const char *doc, const char *name, char out[65])
{
    char pat[160];
    snprintf(pat, sizeof pat, "\"name\": \"%s\"", name);
    const char *at = strstr(doc, pat);
    if (!at) { return false; }
    const char *h = strstr(at, "ecf-sha256:");
    const char *eol = strchr(at, '\n');
    if (!h || (eol && h > eol)) { return false; }
    memcpy(out, h + 11, 64);
    out[64] = 0;
    return true;
}

int main(int argc, char **argv)
{
    const char *path = argc > 1 ? argv[1]
                                : "../shared/test-vectors/type-registry/type-registry-vectors.diag";
    char *doc = slurp(path);
    if (!doc) { fprintf(stderr, "cannot read %s\n", path); return 1; }
    int pass = 0, fail = 0;
    for (size_t i = 0; i < ec_core_typedefs_count; i++) {
        const char *name = ec_core_typedefs[i].name;
        ec_value *data = ec_core_typedefs[i].build();
        ec_entity *e = NULL;
        if (!data || ec_entity_make_owning("system/type", data, &e) != EC_OK) {
            printf("FAIL %s: build\n", name);
            fail++;
            continue;
        }
        char got[65];
        for (int b = 0; b < 32; b++) { snprintf(got + 2 * b, 3, "%02x", e->hash[b + 1]); }
        ec_entity_unref(e);
        char want[65] = "";
        const char *src = "corpus";
        for (size_t k = 0; k < sizeof OVERRIDES / sizeof OVERRIDES[0]; k++) {
            if (strcmp(OVERRIDES[k].name, name) == 0) {
                strcpy(want, OVERRIDES[k].digest);
                src = "override";
            }
        }
        if (!want[0] && !corpus_digest(doc, name, want)) {
            printf("FAIL %s: not in the corpus and not overridden\n", name);
            fail++;
            continue;
        }
        if (strcmp(want, got) == 0) {
            pass++;
        } else {
            printf("FAIL %s (%s)\n  expected %s\n  got      %s\n", name, src, want, got);
            fail++;
        }
    }
    free(doc);
    printf("TYPE-REGISTRY: %s (%d/%d byte-identical)\n", fail ? "FAIL" : "PASS", pass, pass + fail);
    return fail ? 1 : 0;
}
