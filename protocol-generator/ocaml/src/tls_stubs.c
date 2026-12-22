/* The `tls13` channel binding's TLS 1.3 (ENTITY-CHANNEL-TLS13.md 1.0), as C stubs over
 * the system OpenSSL (3.5, pinned in containers/ocaml-toolchain). The pure-OCaml `tls`
 * offers no ML-KEM hybrid group, so it cannot meet §2.
 *
 * What this file enforces, by section of the binding document:
 *   §2  TLS 1.3 only; the one group X25519MLKEM768 offered, and the NEGOTIATED group read
 *       back after the handshake (a configured preference is not a verified outcome);
 *       early data refused (the server accepts none, the client sends none); no
 *       resumption (no ticket issued or kept, no session cache, and a handshake that
 *       reports reuse is ended); ALPN `entity-core/1` required at both ends; the
 *       certificate is never read (a fresh self-signed Ed25519 one; the client does
 *       not verify and requests none).
 *   §4  the binding value: the RFC 9266 exporter, label EXPORTER-Channel-Binding, no
 *       context, 32 bytes (OpenSSL's TLS 1.3 exporter hashes the empty context, which
 *       is RFC 8446 §7.5's Hash("")).
 *
 * Threading: a session has one reader thread and serialized writers. The data phase runs
 * on a NON-BLOCKING socket, every SSL_* call is made under the connection's own mutex,
 * and waiting (poll) happens outside it and outside the OCaml runtime lock, so a blocked
 * read never stalls a write or the rest of the process.
 *
 * The "adv" functions near the end are a TEST KIT (test/m1_fold.ml drives the §6
 * refusals with them): a deliberately looser OpenSSL end. The peer never calls them. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <caml/mlvalues.h>
#include <caml/alloc.h>
#include <caml/memory.h>
#include <caml/custom.h>
#include <caml/fail.h>
#include <caml/threads.h>

#define HYBRID "X25519MLKEM768"
static const unsigned char ALPN_WIRE[] = "\x0d" "entity-core/1";
#define ALPN_LEN 14

typedef struct {
  SSL *ssl;
  int fd;
  pthread_mutex_t mu;
  int shut;                 /* close_notify sent */
  long budget;              /* core §4.10(g): socket bytes still accepted before establishment */
  int counting;             /* the budget is live (lifted at establishment; never set by the test kit) */
  int over;                 /* the budget ran out: the transport is over */
  int deferred;             /* past the responder's handshake: a record is counted whole (P4) */
  unsigned char rec_hdr[5]; /* the TLS record being read, tracked on the bytes the BIO reads */
  int rec_have;             /* ... header bytes of it read */
  long rec_left;            /* ... body bytes of it still to read */
  int detached;             /* the descriptor is being closed: no SSL_* call touches it again */
  char exporter_secret[256];/* the key log's EXPORTER_SECRET (hex), for the from-scratch test */
} tconn;

static int ex_idx = -1;

static void keylog_cb(const SSL *ssl, const char *line) {
  tconn *c = SSL_get_ex_data(ssl, ex_idx);
  if (!c) return;
  const char *p = "EXPORTER_SECRET ";
  if (strncmp(line, p, strlen(p)) == 0) {
    const char *sp = strrchr(line, ' ');
    if (sp) { strncpy(c->exporter_secret, sp + 1, sizeof c->exporter_secret - 1); }
  }
}

static int alpn_select(SSL *s, const unsigned char **out, unsigned char *outlen,
                       const unsigned char *in, unsigned int inlen, void *arg) {
  (void)s; (void)arg;
  unsigned char *o = NULL;
  if (SSL_select_next_proto(&o, outlen, ALPN_WIRE, ALPN_LEN, in, inlen) != OPENSSL_NPN_NEGOTIATED)
    return SSL_TLSEXT_ERR_ALERT_FATAL;   /* a different protocol ends the connection */
  *out = o;
  return SSL_TLSEXT_ERR_OK;
}

/* A self-signed Ed25519 certificate, fresh per process. Nothing reads it (§2). */
static int self_signed(SSL_CTX *ctx) {
  EVP_PKEY *pk = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
  if (!pk) return 0;
  X509 *x = X509_new();
  int ok = x != NULL;
  ok = ok && X509_set_version(x, 2);
  ok = ok && ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
  ok = ok && X509_gmtime_adj(X509_getm_notBefore(x), 0) && X509_gmtime_adj(X509_getm_notAfter(x), 86400L * 365);
  X509_NAME *n = ok ? X509_get_subject_name(x) : NULL;
  ok = ok && X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"entity-core", -1, -1, 0);
  ok = ok && X509_set_issuer_name(x, n) && X509_set_pubkey(x, pk) && X509_sign(x, pk, NULL) > 0;
  ok = ok && SSL_CTX_use_certificate(ctx, x) == 1 && SSL_CTX_use_PrivateKey(ctx, pk) == 1;
  X509_free(x);
  EVP_PKEY_free(pk);
  return ok;
}

/* [groups] is the offer; the peer always passes HYBRID. [tickets]/[early] exist only for
 * the test kit's looser server. */
static SSL_CTX *make_ctx(int server, const char *groups, int tickets, int early) {
  SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
  if (!ctx) return NULL;
  int ok = SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) && SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
  ok = ok && SSL_CTX_set1_groups_list(ctx, groups) == 1;
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
  SSL_CTX_set_keylog_callback(ctx, keylog_cb);
  /* The transport ending without close_notify is the session's to judge, not TLS's:
     truncation is decided by the core's CLOSE alone (core §4.0 C-5; ENTITY-CHANNEL-TLS13 §3:
     close_notify is TLS's housekeeping). Without this option OpenSSL 3 makes an unexpected
     EOF fatal: it sends a decode_error alert and every later SSL_write fails, so §4.11's
     400 invalid_request for a frame the transport cut was never written. With it the EOF
     reads as 0 (SSL_ERROR_ZERO_RETURN) and the write direction stays open, as TLS 1.3's
     half-close allows. Found by go's session_frame_cut_by_transport_end_invalid_request
     under -channel tls13 (2026-12-09): ecs and plain passed, tls13 failed 3 of 3. */
  SSL_CTX_set_options(ctx, SSL_OP_IGNORE_UNEXPECTED_EOF);
  if (tickets) {
    SSL_CTX_set_session_cache_mode(ctx, server ? SSL_SESS_CACHE_SERVER : SSL_SESS_CACHE_CLIENT);
  } else {
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
    if (server) SSL_CTX_set_num_tickets(ctx, 0);
  }
  if (server) {
    /* No early data is ever ACCEPTED (no ticket offers it, max_early_data 0, and the
       post-handshake check refuses an accepted status). recv_max_early_data is left at
       its default on purpose: it is also the budget for SKIPPING the 0-RTT records of a
       rejected PSK, and at 0 a client offering a PSK with early data kills the handshake
       ("record layer failure") instead of getting the full handshake §2 requires. */
    SSL_CTX_set_max_early_data(ctx, early ? 16384 : 0);
    if (early) SSL_CTX_set_recv_max_early_data(ctx, 16384);
    SSL_CTX_set_alpn_select_cb(ctx, alpn_select, NULL);
    ok = ok && self_signed(ctx);
  }
  if (!ok) { SSL_CTX_free(ctx); return NULL; }
  return ctx;
}

static void tconn_finalize(value v) {
  tconn *c = *((tconn **)Data_custom_val(v));
  if (!c) return;
  if (c->ssl) SSL_free(c->ssl);
  pthread_mutex_destroy(&c->mu);
  free(c);
}

static struct custom_operations tconn_ops = {
  "entitycore.tls13", tconn_finalize, custom_compare_default, custom_hash_default,
  custom_serialize_default, custom_deserialize_default, custom_compare_ext_default, custom_fixed_length_default
};

static value wrap(tconn *c) {
  value v = caml_alloc_custom(&tconn_ops, sizeof(tconn *), 0, 1);
  *((tconn **)Data_custom_val(v)) = c;
  return v;
}

static tconn *conn_of(value v) { return *((tconn **)Data_custom_val(v)); }

static pthread_once_t once = PTHREAD_ONCE_INIT;
static void init_once(void) { ex_idx = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL); }

/* core §4.10(g) (0.8.3.27): "bytes received before establishment, counting every byte
 * of the session's input from its first, the channel binding's own exchange included";
 * ENTITY-CHANNEL-TLS13.md §1: "one full TLS 1.3 handshake, counted from its first byte".
 * So the count is taken HERE, at the socket BIO, on every byte OpenSSL reads -- the
 * handshake's records and then the records carrying the first frames, as ciphertext --
 * and the stream inside TLS is not counted again (Session.tls_session). A read the
 * budget cannot cover is refused before it is made, and a read that overshoots it fails
 * after: either way the handshake (or SSL_read) fails and the transport ends with no
 * byte, as every (g) refusal does. Until the reconciliation round the handshake was
 * bounded only by (f)'s deadline and (g) counted the transport messages inside TLS.
 * PLANT P-G13: return [ret] unconditionally here -> "G1 ... a 512-byte budget ends the
 * tls13 handshake" red. */
/* Follow the record boundaries over [n] bytes read from the socket. */
static void track_records(tconn *c, const unsigned char *p, size_t n) {
  while (n > 0) {
    if (c->rec_left > 0) {
      size_t k = (size_t)c->rec_left < n ? (size_t)c->rec_left : n;
      c->rec_left -= (long)k; p += k; n -= k;
    } else {
      c->rec_hdr[c->rec_have++] = *p++; n--;
      if (c->rec_have == 5) { c->rec_left = ((long)c->rec_hdr[3] << 8) | c->rec_hdr[4]; c->rec_have = 0; }
    }
  }
}

/* PROPOSAL-POST-0.8.3.42-A DRAFT 3 P4 (§4.2, §4.10(g)): what is pipelined behind the first
 * `authenticate` is not counted until it is decided. Past the responder's handshake
 * ([deferred]) a record is read WHOLE even when it overshoots the budget -- the record
 * carrying the authenticate's tail also carries what rides behind it; a read is refused only
 * at a record boundary. The session refuses to BEGIN a read once the count is spent and
 * decides whether the overshoot lies past the authenticate's end
 * (Session.first_frame_within_bound: the budget left plus the plaintext not yet taken). The
 * debt is bounded by one record. BEFORE (until 2026-12-02): every read past the budget
 * failed, so the record carrying the tail ended the session unanswered.
 * PROPOSAL-POST-0.8.3.42-A DRAFT 5 K-02b-2/K-02b-3 (§4.2, §4.10(g)): the TLS record is the
 * transport message, and nothing past the one carrying the authenticate's last byte is
 * read before it is decided -- the session reads a record at a time (Session's
 * [recv_by_record]) and read-ahead stays off (OpenSSL's default). PLANT P-D5H:
 * [~by_record:false] in Session.tls_session turns "D5 H tls13" red.
 * BEFORE (until 2026-12-02): [grace] let the session finish §3's len16 ‖ message across
 * records past the budget, reading records past the authenticate's before deciding it. */
static long count_cb(BIO *b, int oper, const char *argp, size_t len, int argi, long argl, int ret,
                     size_t *processed) {
  (void)len; (void)argi; (void)argl;
  tconn *c = (tconn *)BIO_get_callback_arg(b);
  if (!c || !c->counting) return ret;
  int mid_record = c->rec_have > 0 || c->rec_left > 0;
  if (oper == BIO_CB_READ) {
    if (c->budget <= 0 && !(c->deferred && mid_record)) { c->over = 1; BIO_clear_retry_flags(b); return -1; }
    return ret;
  }
  if (oper == (BIO_CB_READ | BIO_CB_RETURN) && ret > 0 && processed) {
    c->budget -= (long)*processed;
    track_records(c, (const unsigned char *)argp, *processed);
    if (c->budget < 0 && !c->deferred) { c->over = 1; BIO_clear_retry_flags(b); return -1; }
  }
  return ret;
}

/* "handshake failed: <OpenSSL's reason>", per thread (the caller copies it at once). */
static __thread char hs_err[200];
static const char *handshake_error(void) {
  unsigned long e = ERR_peek_last_error();
  const char *r = e ? ERR_reason_error_string(e) : NULL;
  snprintf(hs_err, sizeof hs_err, "handshake failed: %s", r ? r : "the transport ended");
  return hs_err;
}

/* Run a handshake on a BLOCKING [fd] with the runtime lock released. Returns the conn or
 * NULL with [why] set. [verify] enforces §2's post-handshake checks; the peer always
 * passes 1. [alpn] NULL offers none (test kit only). */
static tconn *handshake(SSL_CTX *ctx, int server, int fd, const unsigned char *alpn, unsigned alpn_len,
                        int verify, SSL_SESSION *resume, const char *early, size_t early_len, long budget,
                        const char **why) {
  tconn *c = calloc(1, sizeof *c);
  if (!c) { *why = "out of memory"; return NULL; }
  pthread_mutex_init(&c->mu, NULL);
  c->fd = fd;
  c->ssl = SSL_new(ctx);
  if (!c->ssl) { *why = "SSL_new"; goto fail; }
  SSL_set_ex_data(c->ssl, ex_idx, c);
  SSL_set_fd(c->ssl, fd);
  if (budget >= 0) {
    /* the socket BIO SSL_set_fd made: every byte read from the peer passes it */
    BIO *rb = SSL_get_rbio(c->ssl);
    if (!rb) { *why = "no read BIO"; goto fail; }
    c->budget = budget;
    c->counting = 1;
    BIO_set_callback_arg(rb, (char *)c);
    BIO_set_callback_ex(rb, count_cb);
  }
  if (!server) {
    if (alpn && SSL_set_alpn_protos(c->ssl, alpn, alpn_len) != 0) { *why = "alpn"; goto fail; }
    if (resume) SSL_set_session(c->ssl, resume);
    SSL_set_connect_state(c->ssl);
    if (early && early_len) {
      size_t w = 0;
      if (SSL_write_early_data(c->ssl, early, early_len, &w) != 1) { *why = handshake_error(); goto fail; }
    }
    if (SSL_connect(c->ssl) != 1) { *why = c->over ? "handshake ended: the pre-establishment byte bound (4.10(g))" : handshake_error(); goto fail; }
  } else {
    if (SSL_accept(c->ssl) != 1) { *why = c->over ? "handshake ended: the pre-establishment byte bound (4.10(g))" : handshake_error(); goto fail; }
    c->deferred = c->counting;
  }
  if (verify) {
    const char *g = SSL_get0_group_name(c->ssl);
    const unsigned char *a = NULL; unsigned al = 0;
    SSL_get0_alpn_selected(c->ssl, &a, &al);
    if (SSL_version(c->ssl) != TLS1_3_VERSION) { *why = "not TLS 1.3"; goto fail; }
    if (!g || strcasecmp(g, HYBRID) != 0) { *why = "the negotiated group is not X25519MLKEM768"; goto fail; }
    if (SSL_session_reused(c->ssl)) { *why = "a resumed handshake"; goto fail; }
    if (al != ALPN_LEN - 1 || memcmp(a, ALPN_WIRE + 1, al) != 0) { *why = "ALPN is not entity-core/1"; goto fail; }
    if (SSL_get_early_data_status(c->ssl) == SSL_EARLY_DATA_ACCEPTED) { *why = "early data accepted"; goto fail; }
  }
  return c;
fail:
  if (c->ssl) SSL_free(c->ssl);
  pthread_mutex_destroy(&c->mu);
  free(c);
  return NULL;
}

static void set_nonblocking(int fd) {
  int fl = fcntl(fd, F_GETFL, 0);
  if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static SSL_CTX *peer_server_ctx, *peer_client_ctx;
static pthread_mutex_t ctx_mu = PTHREAD_MUTEX_INITIALIZER;

/* ocec_tls_open(server, fd, groups, budget): the PEER's end. [groups] is the offer; the
 * peer passes "X25519MLKEM768" (a test passes a looser list to show the post-handshake
 * check ends a classical outcome). [budget] is §4.10(g)'s byte bound, counted at the
 * socket from the first byte (negative: none). Raises Failure(reason) on any §2
 * refusal, and when the budget ends the handshake. */
value ocec_tls_open(value vserver, value vfd, value vgroups, value vbudget) {
  CAMLparam4(vserver, vfd, vgroups, vbudget);
  pthread_once(&once, init_once);
  int server = Bool_val(vserver), fd = Int_val(vfd);
  long budget = Long_val(vbudget);
  int hybrid_only = strcmp(String_val(vgroups), HYBRID) == 0;
  char *groups = strdup(String_val(vgroups));
  const char *why = "context";
  tconn *c = NULL;
  caml_release_runtime_system();
  SSL_CTX *ctx = NULL;
  if (hybrid_only) {
    pthread_mutex_lock(&ctx_mu);
    SSL_CTX **slot = server ? &peer_server_ctx : &peer_client_ctx;
    if (!*slot) *slot = make_ctx(server, HYBRID, 0, 0);
    ctx = *slot;
    if (ctx) SSL_CTX_up_ref(ctx);
    pthread_mutex_unlock(&ctx_mu);
  } else {
    ctx = make_ctx(server, groups, 0, 0);
  }
  if (ctx) {
    c = handshake(ctx, server, fd, ALPN_WIRE, ALPN_LEN, 1, NULL, NULL, 0, budget, &why);
    SSL_CTX_free(ctx);
  } else {
    why = "context: X25519MLKEM768 unavailable in this OpenSSL";
  }
  if (c) set_nonblocking(fd);
  caml_acquire_runtime_system();
  free(groups);
  if (!c) caml_failwith(why);
  CAMLreturn(wrap(c));
}

/* Read up to [len] bytes into [buf] at [off]. 0 = the stream ended (EOF, close_notify,
 * or any TLS failure: the session reads it as truncation or a malformed message); -1 =
 * §4.10(g)'s budget ran out at the socket (the session ends with no byte). */
value ocec_tls_read(value vc, value buf, value voff, value vlen) {
  CAMLparam4(vc, buf, voff, vlen);
  tconn *c = conn_of(vc);
  int len = Int_val(vlen);
  if (len <= 0) CAMLreturn(Val_int(0));
  char *tmp = malloc(len);
  if (!tmp) caml_failwith("out of memory");
  int n = 0;
  caml_release_runtime_system();
  for (;;) {
    pthread_mutex_lock(&c->mu);
    if (c->detached) { pthread_mutex_unlock(&c->mu); n = 0; break; }
    ERR_clear_error();
    n = SSL_read(c->ssl, tmp, len);
    int e = n > 0 ? SSL_ERROR_NONE : SSL_get_error(c->ssl, n);
    pthread_mutex_unlock(&c->mu);
    if (n > 0) break;
    if (c->over) { n = -1; break; }   /* (g): -1, so the session ends with no byte (not EOF) */
    struct pollfd p = { c->fd, 0, 0 };
    if (e == SSL_ERROR_WANT_READ) p.events = POLLIN;
    else if (e == SSL_ERROR_WANT_WRITE) p.events = POLLOUT;
    else { n = 0; break; }
    if (poll(&p, 1, -1) < 0 && errno != EINTR) { n = 0; break; }
  }
  caml_acquire_runtime_system();
  if (n > 0) memcpy(Bytes_val(buf) + Int_val(voff), tmp, n);
  free(tmp);
  CAMLreturn(Val_int(n));
}

/* Write all of [s][off, off+len). Returns len, or -1 when the connection is gone. */
value ocec_tls_write(value vc, value s, value voff, value vlen) {
  CAMLparam4(vc, s, voff, vlen);
  tconn *c = conn_of(vc);
  int len = Int_val(vlen), done = 0;
  char *tmp = malloc(len > 0 ? len : 1);
  if (!tmp) caml_failwith("out of memory");
  memcpy(tmp, String_val(s) + Int_val(voff), len);
  caml_release_runtime_system();
  while (done < len) {
    pthread_mutex_lock(&c->mu);
    ERR_clear_error();
    int gone = c->shut || c->detached;
    int n = gone ? -1 : SSL_write(c->ssl, tmp + done, len - done);
    int e = n > 0 ? SSL_ERROR_NONE : (gone ? SSL_ERROR_SSL : SSL_get_error(c->ssl, n));
    pthread_mutex_unlock(&c->mu);
    if (n > 0) { done += n; continue; }
    struct pollfd p = { c->fd, 0, 0 };
    if (e == SSL_ERROR_WANT_WRITE) p.events = POLLOUT;
    else if (e == SSL_ERROR_WANT_READ) p.events = POLLIN;
    else { done = -1; break; }
    if (poll(&p, 1, -1) < 0 && errno != EINTR) { done = -1; break; }
  }
  caml_acquire_runtime_system();
  free(tmp);
  CAMLreturn(Val_int(done));
}

/* The session is closing its descriptor. Set under the conn's mutex BEFORE the close,
 * so no SSL_* call reaches the descriptor number afterwards: a reader thread woken by the
 * shutdown (or still between poll and SSL_read) would otherwise read from whatever socket
 * reuses that number next. Found by the channel-interop rows 22-24 (a session of their
 * own each): the old session's reader took the bytes of the next dial's ServerHello, and
 * that handshake failed "wrong version number".
 * PLANT P-DT: make this a no-op -> the "D1 ... a closed tls13 session's reader never reads
 * the descriptor's next owner" row red. */
value ocec_tls_detach(value vc) {
  CAMLparam1(vc);
  tconn *c = conn_of(vc);
  pthread_mutex_lock(&c->mu);
  c->detached = 1;
  pthread_mutex_unlock(&c->mu);
  CAMLreturn(Val_unit);
}

/* §4.6: the session is established -- the (g) bound is lifted at the socket. */
value ocec_tls_established(value vc) {
  CAMLparam1(vc);
  tconn *c = conn_of(vc);
  pthread_mutex_lock(&c->mu);
  c->counting = 0;
  pthread_mutex_unlock(&c->mu);
  CAMLreturn(Val_unit);
}

/* The (g) budget left (bytes; negative by at most one record past the responder's
 * handshake, see [count_cb]), or Min_long when it is not counting. */
value ocec_tls_budget_left(value vc) {
  CAMLparam1(vc);
  tconn *c = conn_of(vc);
  pthread_mutex_lock(&c->mu);
  long r = c->counting ? c->budget : Min_long;
  pthread_mutex_unlock(&c->mu);
  CAMLreturn(Val_long(r));
}

/* Plaintext TLS has read and decrypted and the session has not yet taken (SSL_pending). */
value ocec_tls_pending(value vc) {
  CAMLparam1(vc);
  tconn *c = conn_of(vc);
  pthread_mutex_lock(&c->mu);
  int r = c->detached ? 0 : SSL_pending(c->ssl);
  pthread_mutex_unlock(&c->mu);
  CAMLreturn(Val_int(r));
}

/* close_notify, once, best-effort (§3: TLS's housekeeping; nothing reads it). */
value ocec_tls_close_notify(value vc) {
  CAMLparam1(vc);
  tconn *c = conn_of(vc);
  pthread_mutex_lock(&c->mu);
  if (!c->shut && !c->detached) { SSL_shutdown(c->ssl); c->shut = 1; }
  pthread_mutex_unlock(&c->mu);
  CAMLreturn(Val_unit);
}

/* §4: the binding value. */
value ocec_tls_exporter(value vc) {
  CAMLparam1(vc);
  CAMLlocal1(r);
  tconn *c = conn_of(vc);
  unsigned char out[32];
  static const char label[] = "EXPORTER-Channel-Binding";
  pthread_mutex_lock(&c->mu);
  int ok = SSL_export_keying_material(c->ssl, out, 32, label, sizeof label - 1, NULL, 0, 0);
  pthread_mutex_unlock(&c->mu);
  if (ok != 1) caml_failwith("exporter");
  r = caml_alloc_initialized_string(32, (const char *)out);
  CAMLreturn(r);
}

/* (group, cipher suite, ALPN, key log EXPORTER_SECRET hex) — evidence and the
 * system/connection record's `suite`. */
value ocec_tls_info(value vc) {
  CAMLparam1(vc);
  CAMLlocal1(r);
  tconn *c = conn_of(vc);
  pthread_mutex_lock(&c->mu);
  const char *g = SSL_get0_group_name(c->ssl);
  const char *cs = SSL_CIPHER_get_name(SSL_get_current_cipher(c->ssl));
  const unsigned char *a = NULL; unsigned al = 0;
  SSL_get0_alpn_selected(c->ssl, &a, &al);
  char alpn[256] = {0};
  if (a && al < sizeof alpn) memcpy(alpn, a, al);
  r = caml_alloc_tuple(5);
  Store_field(r, 0, caml_copy_string(g ? g : ""));
  Store_field(r, 1, caml_copy_string(cs ? cs : ""));
  Store_field(r, 2, caml_copy_string(alpn));
  Store_field(r, 3, caml_copy_string(c->exporter_secret));
  Store_field(r, 4, Val_bool(SSL_session_reused(c->ssl)));
  pthread_mutex_unlock(&c->mu);
  CAMLreturn(r);
}

/* ── the test kit: a looser OpenSSL end (never used by the peer) ───────────────────

   ocec_tls_adv(server, fd, groups, alpn, tickets, early_data, resume) runs a handshake
   with NO §2 verification. [alpn] "" offers/serves none ("-" serves any by echoing
   nothing: the server installs no ALPN callback). [tickets] lets the server issue and
   the client keep a ticket; [early_data] (client) is written as 0-RTT data when
   [resume] carries a session. Returns the conn; Failure when the handshake fails. */
typedef struct { SSL_SESSION *s; } tsess;
static void tsess_fin(value v) { tsess *t = Data_custom_val(v); if (t->s) SSL_SESSION_free(t->s); }
static struct custom_operations tsess_ops = {
  "entitycore.tls13.session", tsess_fin, custom_compare_default, custom_hash_default,
  custom_serialize_default, custom_deserialize_default, custom_compare_ext_default, custom_fixed_length_default
};

value ocec_tls_adv(value vserver, value vfd, value vgroups, value valpn, value vtickets, value vearly, value vresume) {
  CAMLparam5(vserver, vfd, vgroups, valpn, vtickets);
  CAMLxparam2(vearly, vresume);
  pthread_once(&once, init_once);
  int server = Bool_val(vserver), fd = Int_val(vfd), tickets = Bool_val(vtickets);
  char *groups = strdup(String_val(vgroups));
  size_t alen = caml_string_length(valpn);
  unsigned char *alpn = malloc(alen + 1);
  if (alen) { alpn[0] = (unsigned char)alen; memcpy(alpn + 1, String_val(valpn), alen); }
  size_t elen = caml_string_length(vearly);
  char *early = malloc(elen + 1);
  memcpy(early, String_val(vearly), elen);
  SSL_SESSION *resume = Is_block(vresume) ? ((tsess *)Data_custom_val(Field(vresume, 0)))->s : NULL;
  const char *why = "context";
  tconn *c = NULL;
  caml_release_runtime_system();
  /* A ticket-issuing server keeps ONE context (one ticket key) across calls, so a
     session it issued is resumable by it: the test's control that the probe can resume. */
  static SSL_CTX *ticket_ctx = NULL;
  SSL_CTX *ctx;
  if (server && tickets && alen) {
    pthread_mutex_lock(&ctx_mu);
    if (!ticket_ctx) ticket_ctx = make_ctx(1, groups, 1, 1);
    ctx = ticket_ctx;
    if (ctx) SSL_CTX_up_ref(ctx);
    pthread_mutex_unlock(&ctx_mu);
  } else {
    ctx = make_ctx(server, groups, tickets, tickets);
  }
  if (ctx && server && alen == 0) SSL_CTX_set_alpn_select_cb(ctx, NULL, NULL);
  if (ctx) {
    c = handshake(ctx, server, fd, alen ? alpn : NULL, alen ? (unsigned)alen + 1 : 0, 0, resume, early, elen, -1, &why);
    SSL_CTX_free(ctx);
  }
  caml_acquire_runtime_system();
  free(groups); free(alpn); free(early);
  if (!c) caml_failwith(why);
  CAMLreturn(wrap(c));
}
value ocec_tls_adv_bc(value *a, int n) { (void)n; return ocec_tls_adv(a[0], a[1], a[2], a[3], a[4], a[5], a[6]); }

/* The client's session after a handshake (reads once so a TLS 1.3 ticket is processed). */
value ocec_tls_adv_session(value vc) {
  CAMLparam1(vc);
  CAMLlocal2(r, s);
  tconn *c = conn_of(vc);
  SSL_SESSION *ss = SSL_get1_session(c->ssl);
  if (!ss) CAMLreturn(Val_int(0));
  s = caml_alloc_custom(&tsess_ops, sizeof(tsess), 0, 1);
  ((tsess *)Data_custom_val(s))->s = ss;
  r = caml_alloc_some(s);
  CAMLreturn(r);
}

/* SSL_get_early_data_status: 0 not sent, 1 rejected, 2 accepted. */
value ocec_tls_adv_early_status(value vc) {
  CAMLparam1(vc);
  int st = SSL_get_early_data_status(conn_of(vc)->ssl);
  CAMLreturn(Val_int(st == SSL_EARLY_DATA_ACCEPTED ? 2 : st == SSL_EARLY_DATA_REJECTED ? 1 : 0));
}
