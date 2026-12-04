/* entity-core-protocol-lean — session FFI shim (the `ecs` binding, ENTITY-CHANNEL-ECS.md; core 0.8.3.28 §4.0a).
 *
 * Bridges Lean to the codec C-ABI's session surface (ffi-generator/c-abi/spec/
 * entitycore_session_draft.h): Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256, the
 * handshake messages M1/M2, the binding h, and transport seal/open. The
 * `ec_session_t *` is held in a Lean external object whose finalizer calls
 * `ec_session_free`, so a session the peer drops is zeroized and freed.
 *
 * Every function here is total on the Lean side: a library failure is reported as
 * a negative status or an empty ByteArray, never as an exception, so the caller's
 * "end the session with no byte" rule (§4.0) is a plain branch.
 *
 * The seeded constructor and the split-key accessor are TEST-ONLY. They are
 * referenced WEAKLY: the release library does not export them (§4.7 of the C-ABI),
 * so in a peer linked against it the weak reference resolves to NULL and the
 * Lean binding answers failure. Only the selftest, run against a library built
 * with the `test-seeds` feature, reaches them; nothing in the peer imports the
 * Lean module that declares them. */

#include <lean/lean.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

typedef struct ec_session ec_session_t;

extern int32_t ec_session_new(int32_t role, const uint8_t *prologue, size_t prologue_len,
                              ec_session_t **out_session);
extern void    ec_session_free(ec_session_t *session);
extern int32_t ec_session_write_handshake(ec_session_t *session, uint8_t *out, size_t out_cap,
                                          size_t *out_len);
extern int32_t ec_session_read_handshake(ec_session_t *session, const uint8_t *in, size_t in_len);
extern int32_t ec_session_is_established(const ec_session_t *session);
extern int32_t ec_session_handshake_hash(const ec_session_t *session, uint8_t *out32);
extern int32_t ec_session_seal(ec_session_t *session, uint8_t type, const uint8_t *body,
                               size_t body_len, uint8_t *out, size_t out_cap, size_t *out_len);
extern int32_t ec_session_open(ec_session_t *session, const uint8_t *ct, size_t ct_len,
                               uint8_t *out_type, uint8_t *body, size_t body_cap, size_t *body_len);
extern uint64_t ec_session_counter(const ec_session_t *session, int32_t direction);

/* Test-only (EC_TEST_SEEDS): weak, so a release library leaves them NULL. */
extern int32_t ec_session_new_seeded(int32_t role, const uint8_t *prologue, size_t prologue_len,
                                     const uint8_t *x25519_ephemeral32, const uint8_t *mlkem_seed64,
                                     const uint8_t *encaps_coins32, ec_session_t **out_session)
    __attribute__((weak));
extern int32_t ec_session_test_split_keys(const ec_session_t *session, uint8_t *k1_32,
                                          uint8_t *k2_32) __attribute__((weak));

#define EC_M1_LEN 1216
#define EC_M2_LEN 1152
#define EC_MAX_CT 65535

/* ── the external class ─────────────────────────────────────────────────── */

typedef struct { ec_session_t *s; } ec_lean_session;

static lean_external_class *g_session_class = NULL;

static void ec_lean_session_finalize(void *p) {
    ec_lean_session *h = (ec_lean_session *)p;
    if (h) { ec_session_free(h->s); free(h); }
}
static void ec_lean_session_foreach(void *p, b_lean_obj_arg f) { (void)p; (void)f; }

static lean_external_class *session_class(void) {
    if (g_session_class == NULL)
        g_session_class = lean_register_external_class(ec_lean_session_finalize,
                                                       ec_lean_session_foreach);
    return g_session_class;
}

static ec_session_t *unwrap(b_lean_obj_arg o) {
    return ((ec_lean_session *)lean_get_external_data(o))->s;
}

static lean_obj_res wrap(ec_session_t *s) {
    ec_lean_session *h = (ec_lean_session *)malloc(sizeof(ec_lean_session));
    h->s = s;
    return lean_alloc_external(session_class(), h);
}

static lean_obj_res empty_bytes(void) { return lean_alloc_sarray(1, 0, 0); }

/* A Lean `Except String Session`-shaped result is awkward across the ABI, so the
 * constructors answer `Option Session` (none = refused). */
static lean_obj_res some_of(lean_obj_arg v) {
    lean_object *o = lean_alloc_ctor(1, 1, 0);
    lean_ctor_set(o, 0, v);
    return o;
}

/* sessionNew : UInt32 (role) -> @& ByteArray (prologue) -> IO (Option Session) */
LEAN_EXPORT lean_obj_res ec_lean_session_new(uint32_t role, b_lean_obj_arg prologue,
                                             lean_obj_arg w) {
    (void)w;
    ec_session_t *s = NULL;
    int32_t rc = ec_session_new((int32_t)role, lean_sarray_cptr(prologue),
                                lean_sarray_size(prologue), &s);
    if (rc != 0 || s == NULL) return lean_io_result_mk_ok(lean_box(0));
    return lean_io_result_mk_ok(some_of(wrap(s)));
}

/* sessionNewSeeded : role -> prologue -> x25519(32) -> mlkem d‖z (64) -> encaps m (32)
 *                    -> IO (Option Session)   — TEST-ONLY; none on a release library. */
LEAN_EXPORT lean_obj_res ec_lean_session_new_seeded(uint32_t role, b_lean_obj_arg prologue,
                                                    b_lean_obj_arg x, b_lean_obj_arg dz,
                                                    b_lean_obj_arg m, lean_obj_arg w) {
    (void)w;
    if (ec_session_new_seeded == NULL) return lean_io_result_mk_ok(lean_box(0));
    if (lean_sarray_size(x) != 32 || lean_sarray_size(dz) != 64 || lean_sarray_size(m) != 32)
        return lean_io_result_mk_ok(lean_box(0));
    ec_session_t *s = NULL;
    int32_t rc = ec_session_new_seeded((int32_t)role, lean_sarray_cptr(prologue),
                                       lean_sarray_size(prologue), lean_sarray_cptr(x),
                                       lean_sarray_cptr(dz), lean_sarray_cptr(m), &s);
    if (rc != 0 || s == NULL) return lean_io_result_mk_ok(lean_box(0));
    return lean_io_result_mk_ok(some_of(wrap(s)));
}

/* sessionSeedsAvailable : Unit -> Bool — whether the linked library exports the
 * test-only constructor (a release library does not). */
LEAN_EXPORT uint8_t ec_lean_session_seeds_available(lean_obj_arg u) {
    lean_dec(u);
    return ec_session_new_seeded != NULL && ec_session_test_split_keys != NULL;
}

/* sessionWriteHandshake : @& Session -> IO ByteArray   (empty on failure) */
LEAN_EXPORT lean_obj_res ec_lean_session_write_handshake(b_lean_obj_arg sess, lean_obj_arg w) {
    (void)w;
    uint8_t buf[EC_M1_LEN];
    size_t n = 0;
    int32_t rc = ec_session_write_handshake(unwrap(sess), buf, sizeof buf, &n);
    if (rc != 0) return lean_io_result_mk_ok(empty_bytes());
    lean_object *out = lean_alloc_sarray(1, n, n);
    memcpy(lean_sarray_cptr(out), buf, n);
    return lean_io_result_mk_ok(out);
}

/* sessionReadHandshake : @& Session -> @& ByteArray -> IO Int32 (0 = ok) */
LEAN_EXPORT lean_obj_res ec_lean_session_read_handshake(b_lean_obj_arg sess, b_lean_obj_arg in,
                                                        lean_obj_arg w) {
    (void)w;
    int32_t rc = ec_session_read_handshake(unwrap(sess), lean_sarray_cptr(in),
                                           lean_sarray_size(in));
    return lean_io_result_mk_ok(lean_box_uint32((uint32_t)rc));
}

/* sessionHash : @& Session -> IO ByteArray (32; empty on failure) */
LEAN_EXPORT lean_obj_res ec_lean_session_hash(b_lean_obj_arg sess, lean_obj_arg w) {
    (void)w;
    lean_object *out = lean_alloc_sarray(1, 32, 32);
    if (ec_session_handshake_hash(unwrap(sess), lean_sarray_cptr(out)) != 0) {
        lean_dec(out);
        return lean_io_result_mk_ok(empty_bytes());
    }
    return lean_io_result_mk_ok(out);
}

/* sessionEstablished : @& Session -> IO Bool */
LEAN_EXPORT lean_obj_res ec_lean_session_established(b_lean_obj_arg sess, lean_obj_arg w) {
    (void)w;
    return lean_io_result_mk_ok(lean_box(ec_session_is_established(unwrap(sess)) == 1));
}

/* sessionSeal : @& Session -> UInt8 -> @& ByteArray -> IO ByteArray
 * len16be ‖ ciphertext; empty on failure (a caller error or a dead session). */
LEAN_EXPORT lean_obj_res ec_lean_session_seal(b_lean_obj_arg sess, uint8_t type,
                                              b_lean_obj_arg body, lean_obj_arg w) {
    (void)w;
    size_t blen = lean_sarray_size(body);
    size_t cap = blen + 1 + 16 + 2;
    lean_object *out = lean_alloc_sarray(1, cap, cap);
    size_t n = 0;
    int32_t rc = ec_session_seal(unwrap(sess), type, lean_sarray_cptr(body), blen,
                                 lean_sarray_cptr(out), cap, &n);
    if (rc != 0) { lean_dec(out); return lean_io_result_mk_ok(empty_bytes()); }
    lean_sarray_set_size(out, n);
    return lean_io_result_mk_ok(out);
}

/* sessionOpen : @& Session -> @& ByteArray (ct, no len16) -> IO ByteArray
 * type ‖ body on success; EMPTY on any failure — a valid plaintext is never empty
 * (it carries its type byte), so empty is an unambiguous refusal. */
LEAN_EXPORT lean_obj_res ec_lean_session_open(b_lean_obj_arg sess, b_lean_obj_arg ct,
                                              lean_obj_arg w) {
    (void)w;
    size_t clen = lean_sarray_size(ct);
    if (clen < 17 || clen > EC_MAX_CT) return lean_io_result_mk_ok(empty_bytes());
    size_t cap = clen;  /* body ≤ ct − 17; one extra slot holds the type */
    lean_object *out = lean_alloc_sarray(1, cap, cap);
    uint8_t *o = lean_sarray_cptr(out);
    uint8_t ty = 0;
    size_t n = 0;
    int32_t rc = ec_session_open(unwrap(sess), lean_sarray_cptr(ct), clen, &ty, o + 1,
                                 cap - 1, &n);
    if (rc != 0) { lean_dec(out); return lean_io_result_mk_ok(empty_bytes()); }
    o[0] = ty;
    lean_sarray_set_size(out, n + 1);
    return lean_io_result_mk_ok(out);
}

/* sessionCounter : @& Session -> UInt32 (1 send, 2 recv) -> IO UInt64 */
LEAN_EXPORT lean_obj_res ec_lean_session_counter(b_lean_obj_arg sess, uint32_t dir,
                                                 lean_obj_arg w) {
    (void)w;
    return lean_io_result_mk_ok(lean_box_uint64(ec_session_counter(unwrap(sess), (int32_t)dir)));
}

/* sessionSplitKeys : @& Session -> IO ByteArray (k1 ‖ k2, 64; empty when the library
 * is a release build or the handshake is not finished) — TEST-ONLY. */
LEAN_EXPORT lean_obj_res ec_lean_session_split_keys(b_lean_obj_arg sess, lean_obj_arg w) {
    (void)w;
    if (ec_session_test_split_keys == NULL) return lean_io_result_mk_ok(empty_bytes());
    lean_object *out = lean_alloc_sarray(1, 64, 64);
    uint8_t *o = lean_sarray_cptr(out);
    if (ec_session_test_split_keys(unwrap(sess), o, o + 32) != 0) {
        lean_dec(out);
        return lean_io_result_mk_ok(empty_bytes());
    }
    return lean_io_result_mk_ok(out);
}
