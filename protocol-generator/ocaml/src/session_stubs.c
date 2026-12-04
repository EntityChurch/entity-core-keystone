/* OCaml bindings to the codec C-ABI's session surface (ENTITY-CODEC-C-ABI-V1.md §4.7;
 * prototypes: ffi-generator/c-abi/spec/entitycore_session_draft.h), linked from
 * libentitycore_codec. The ecs binding (ENTITY-CHANNEL-ECS.md §2-§3: offer, flights,
 * transport framing, refusals; core 0.8.3.26 §4.0 until the fold) is in session.ml;
 * this file only carries the Noise
 * NNhfs_25519+MLKEM768 state machine across.
 *
 * The release library exports no seeded constructor, so nothing here can take a
 * caller's ephemerals: every handshake draws fresh X25519 and ML-KEM key pairs from
 * the library's CSPRNG (§4.0 "Ephemerals are single-use").
 *
 * None of these calls releases the OCaml runtime lock, so two threads never run the
 * C state machine of one session at the same time. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <caml/mlvalues.h>
#include <caml/alloc.h>
#include <caml/memory.h>
#include <caml/custom.h>
#include <caml/fail.h>

/* The C-ABI prototypes this file uses (entitycore_session_draft.h). */
typedef struct ec_session ec_session_t;
extern int32_t ec_session_new(int32_t role, const uint8_t *prologue, size_t prologue_len,
                              ec_session_t **out_session);
extern void ec_session_free(ec_session_t *session);
extern int32_t ec_session_write_handshake(ec_session_t *session, uint8_t *out, size_t out_cap,
                                          size_t *out_len);
extern int32_t ec_session_read_handshake(ec_session_t *session, const uint8_t *in, size_t in_len);
extern int32_t ec_session_handshake_hash(const ec_session_t *session, uint8_t *out32);
extern int32_t ec_session_seal(ec_session_t *session, uint8_t type, const uint8_t *body,
                               size_t body_len, uint8_t *out, size_t out_cap, size_t *out_len);
extern int32_t ec_session_open(ec_session_t *session, const uint8_t *ct, size_t ct_len,
                               uint8_t *out_type, uint8_t *body, size_t body_cap, size_t *body_len);
extern uint64_t ec_session_counter(const ec_session_t *session, int32_t direction);

#define S_PREFIX ocec
#define S_NEW ec_session_new
#define S_FREE ec_session_free
#define S_WRITE ec_session_write_handshake
#define S_READ ec_session_read_handshake
#define S_HASH ec_session_handshake_hash
#define S_SEAL ec_session_seal
#define S_OPEN ec_session_open
#define S_COUNTER ec_session_counter
#define S_OPS_NAME "entitycore.session"

#include "session_stubs.inc"

/* role: 1 initiator, 2 responder (EC_SESSION_*). Raises Failure on a refused call. */
value ocec_session_new(value role, value prologue) {
  CAMLparam2(role, prologue);
  ec_session_t *s = NULL;
  int32_t rc = ec_session_new(Int_val(role), (const uint8_t *)String_val(prologue),
                              caml_string_length(prologue), &s);
  if (rc != 0 || !s) caml_failwith("ec_session_new");
  CAMLreturn(wrap_session(s));
}
