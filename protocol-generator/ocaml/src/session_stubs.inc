/* The shared body of the session bindings, parameterized by S_* macros so the
 * test-only seeded build (test/kat/) binds the same calls to its own copy of the
 * library without a second hand-written body. Included by session_stubs.c. */

#define S_CAT(a, b) a##b
#define S_XCAT(a, b) S_CAT(a, b)
#define S_FN(n) S_XCAT(S_PREFIX, n)

#define S_M1_LEN 1216
#define S_M2_LEN 1152
#define S_MAX_CT 65535

static void S_FN(_finalize)(value v) {
  ec_session_t **p = (ec_session_t **)Data_custom_val(v);
  if (*p) { S_FREE(*p); *p = NULL; }
}

static struct custom_operations S_FN(_ops) = {
  S_OPS_NAME, S_FN(_finalize), custom_compare_default, custom_hash_default,
  custom_serialize_default, custom_deserialize_default, custom_compare_ext_default,
  custom_fixed_length_default
};

static value wrap_session(ec_session_t *s) {
  value v = caml_alloc_custom(&S_FN(_ops), sizeof(ec_session_t *), 0, 1);
  *(ec_session_t **)Data_custom_val(v) = s;
  return v;
}

static ec_session_t *S_FN(_get)(value v) { return *(ec_session_t **)Data_custom_val(v); }

static value some_of(value v) {
  CAMLparam1(v);
  CAMLlocal1(r);
  r = caml_alloc(1, 0);
  Store_field(r, 0, v);
  CAMLreturn(r);
}

value S_FN(_session_free)(value h) {
  ec_session_t **p = (ec_session_t **)Data_custom_val(h);
  if (*p) { S_FREE(*p); *p = NULL; }
  return Val_unit;
}

/* M1 (initiator) or M2 (responder); None when the handshake failed. */
value S_FN(_session_write_handshake)(value h) {
  CAMLparam1(h);
  CAMLlocal1(s);
  ec_session_t *ss = S_FN(_get)(h);
  uint8_t buf[S_M1_LEN > S_M2_LEN ? S_M1_LEN : S_M2_LEN];
  size_t n = 0;
  if (!ss || S_WRITE(ss, buf, sizeof buf, &n) != 0) CAMLreturn(Val_int(0));
  s = caml_alloc_initialized_string(n, (const char *)buf);
  CAMLreturn(some_of(s));
}

value S_FN(_session_read_handshake)(value h, value msg) {
  ec_session_t *ss = S_FN(_get)(h);
  if (!ss) return Val_false;
  return Val_bool(S_READ(ss, (const uint8_t *)String_val(msg), caml_string_length(msg)) == 0);
}

value S_FN(_session_handshake_hash)(value h) {
  CAMLparam1(h);
  CAMLlocal1(s);
  uint8_t out[32];
  ec_session_t *ss = S_FN(_get)(h);
  if (!ss || S_HASH(ss, out) != 0) CAMLreturn(Val_int(0));
  s = caml_alloc_initialized_string(32, (const char *)out);
  CAMLreturn(some_of(s));
}

/* len16 || ciphertext, or None when the seal was refused. */
value S_FN(_session_seal)(value h, value typ, value body) {
  CAMLparam3(h, typ, body);
  CAMLlocal1(s);
  uint8_t out[2 + S_MAX_CT];
  size_t n = 0;
  ec_session_t *ss = S_FN(_get)(h);
  if (!ss || S_SEAL(ss, (uint8_t)Int_val(typ), (const uint8_t *)String_val(body),
                    caml_string_length(body), out, sizeof out, &n) != 0)
    CAMLreturn(Val_int(0));
  s = caml_alloc_initialized_string(n, (const char *)out);
  CAMLreturn(some_of(s));
}

/* (type, body) from a ciphertext without its length prefix, or None: the message
 * failed to open or was malformed, and the library has ended the session. */
value S_FN(_session_open)(value h, value ct) {
  CAMLparam2(h, ct);
  CAMLlocal2(s, pair);
  uint8_t body[S_MAX_CT];
  uint8_t t = 0;
  size_t n = 0;
  ec_session_t *ss = S_FN(_get)(h);
  if (!ss || S_OPEN(ss, (const uint8_t *)String_val(ct), caml_string_length(ct), &t, body,
                    sizeof body, &n) != 0)
    CAMLreturn(Val_int(0));
  s = caml_alloc_initialized_string(n, (const char *)body);
  pair = caml_alloc_tuple(2);
  Store_field(pair, 0, Val_int(t));
  Store_field(pair, 1, s);
  CAMLreturn(some_of(pair));
}

/* direction: 1 send, 2 recv. */
value S_FN(_session_counter)(value h, value dir) {
  CAMLparam2(h, dir);
  ec_session_t *ss = S_FN(_get)(h);
  uint64_t c = ss ? S_COUNTER(ss, Int_val(dir)) : UINT64_MAX;
  CAMLreturn(caml_copy_int64((int64_t)c));
}
