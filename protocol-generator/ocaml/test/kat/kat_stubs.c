/* TEST-ONLY bindings to the seeded session build (libeckat_session.so, built by
 * build-kat-lib.sh from the same C-ABI source with EC_TEST_SEEDS and a kat_ prefix).
 * Linked only into session_kat.exe; the peer never sees these symbols. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <caml/mlvalues.h>
#include <caml/alloc.h>
#include <caml/memory.h>
#include <caml/custom.h>
#include <caml/fail.h>

typedef struct ec_session ec_session_t;
extern void kat_session_free(ec_session_t *session);
extern int32_t kat_session_write_handshake(ec_session_t *session, uint8_t *out, size_t out_cap,
                                           size_t *out_len);
extern int32_t kat_session_read_handshake(ec_session_t *session, const uint8_t *in, size_t in_len);
extern int32_t kat_session_handshake_hash(const ec_session_t *session, uint8_t *out32);
extern int32_t kat_session_seal(ec_session_t *session, uint8_t type, const uint8_t *body,
                                size_t body_len, uint8_t *out, size_t out_cap, size_t *out_len);
extern int32_t kat_session_open(ec_session_t *session, const uint8_t *ct, size_t ct_len,
                                uint8_t *out_type, uint8_t *body, size_t body_cap, size_t *body_len);
extern uint64_t kat_session_counter(const ec_session_t *session, int32_t direction);
extern int32_t kat_session_new_seeded(int32_t role, const uint8_t *prologue, size_t prologue_len,
                                      const uint8_t *x25519_ephemeral32, const uint8_t *mlkem_seed64,
                                      const uint8_t *encaps_coins32, ec_session_t **out_session);
extern int32_t kat_session_test_split_keys(const ec_session_t *session, uint8_t *k1_32, uint8_t *k2_32);

#define S_PREFIX ockat
#define S_FREE kat_session_free
#define S_WRITE kat_session_write_handshake
#define S_READ kat_session_read_handshake
#define S_HASH kat_session_handshake_hash
#define S_SEAL kat_session_seal
#define S_OPEN kat_session_open
#define S_COUNTER kat_session_counter
#define S_OPS_NAME "entitycore.session.kat"

#include "session_stubs.inc"

value ockat_session_new_seeded(value role, value prologue, value x, value seed, value coins) {
  CAMLparam5(role, prologue, x, seed, coins);
  ec_session_t *s = NULL;
  if (caml_string_length(x) != 32 || caml_string_length(seed) != 64 || caml_string_length(coins) != 32)
    caml_invalid_argument("seeded: lengths");
  int32_t rc = kat_session_new_seeded(Int_val(role), (const uint8_t *)String_val(prologue),
                                      caml_string_length(prologue), (const uint8_t *)String_val(x),
                                      (const uint8_t *)String_val(seed), (const uint8_t *)String_val(coins), &s);
  if (rc != 0 || !s) caml_failwith("kat_session_new_seeded");
  CAMLreturn(wrap_session(s));
}

value ockat_session_split_keys(value h) {
  CAMLparam1(h);
  CAMLlocal1(r);
  uint8_t k1[32], k2[32];
  ec_session_t *s = *(ec_session_t **)Data_custom_val(h);
  if (!s || kat_session_test_split_keys(s, k1, k2) != 0) caml_failwith("split keys");
  r = caml_alloc_tuple(2);
  Store_field(r, 0, caml_alloc_initialized_string(32, (const char *)k1));
  Store_field(r, 1, caml_alloc_initialized_string(32, (const char *)k2));
  CAMLreturn(r);
}
