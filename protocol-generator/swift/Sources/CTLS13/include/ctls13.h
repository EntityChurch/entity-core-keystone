/*
 * ctls13.h — the `tls13` channel binding's TLS stack (ENTITY-CHANNEL-TLS13.md 1.0): the
 * system OpenSSL (3.5.x, pinned in containers/swift-toolchain from Koji), driven through two
 * MEMORY BIOs so the Swift side owns every socket read and write.
 *
 * Why memory BIOs: an OpenSSL `SSL` may not be used by two threads at once, and this peer
 * reads on one thread while any task may write. The Swift side holds one lock around every
 * call into this file and does socket I/O OUTSIDE that lock, feeding and draining the BIOs —
 * so a writer blocked on a full socket never holds the lock the reader needs.
 *
 * Why OpenSSL and not BoringSSL: swift-crypto 3.14.0 vendors BoringSSL's libcrypto only (no
 * libssl), and swift-nio-ssl (which vendors a full BoringSSL) is not in this peer's offline
 * dependency set. The go peer runs Go crypto/tls and the haskell peer Haskell `tls`, so
 * OpenSSL is a third, independent stack for F104's exporter question.
 *
 * Everything the binding requires is configured here AND verified after the handshake by
 * `ec_tls_check` — a configured preference is not a verified outcome (TLS13 §2).
 */
#ifndef CTLS13_H
#define CTLS13_H

#include <stddef.h>
#include <stdint.h>

typedef struct ec_tls_ctx ec_tls_ctx;
typedef struct ec_tls ec_tls;

/* The binding's own configuration (TLS13 §2): TLS 1.3 only; the hybrid group only; ALPN
 * `entity-core/1` required; no tickets, no session cache, no early data; certificates never
 * verified (identity is the session proof's). A server context carries a fresh self-signed
 * ECDSA P-256 certificate. NULL on failure. */
ec_tls_ctx *ec_tls_ctx_new(int server);

/* TEST HOOK — a context that departs from the binding, to drive TLS13 §6's refusals from the
 * other end: `groups` (an OpenSSL groups list), `alpn` (a wire-form ALPN list; NULL = offer
 * none, and a server with NULL selects none), `tickets` (issue and keep tickets), `early_data`
 * (accept up to 16 KiB). `keylog` keeps the EXPORTER_SECRET a handshake logs, so a test can
 * recompute the exporter independently. The peer's own dial and listener never use it. */
ec_tls_ctx *ec_tls_ctx_new_custom(int server, const char *groups, const uint8_t *alpn, size_t alpn_len,
                                  int tickets, int early_data, int keylog);
void ec_tls_ctx_free(ec_tls_ctx *c);

ec_tls *ec_tls_new(ec_tls_ctx *c);
void ec_tls_free(ec_tls *t);

/* Drive the handshake: 1 complete, 0 needs more input (feed, then call again), -1 failed. */
int ec_tls_handshake(ec_tls *t);
/* Feed received TLS bytes. 1 ok, 0 failed. */
int ec_tls_feed(ec_tls *t, const uint8_t *buf, size_t len);
/* Bytes waiting to be sent, and take up to `cap` of them. */
size_t ec_tls_out_pending(ec_tls *t);
size_t ec_tls_take_out(ec_tls *t, uint8_t *buf, size_t cap);
/* Write application data (it lands in the out BIO). 1 ok, 0 failed. */
int ec_tls_write(ec_tls *t, const uint8_t *buf, size_t len);
/* Read application data: > 0 bytes, 0 needs input, -1 the peer sent close_notify, -2 error. */
long ec_tls_read(ec_tls *t, uint8_t *buf, size_t cap);
/* Send close_notify (into the out BIO). */
void ec_tls_shutdown(ec_tls *t);

/* TLS13 §2's post-handshake checks, in order: 0 ok; 1 not TLS 1.3; 2 the negotiated group is
 * not X25519MLKEM768; 3 ALPN absent or not entity-core/1; 4 a resumed handshake; 5 early data
 * accepted. */
int ec_tls_check(ec_tls *t);
/* The binding value (TLS13 §4): RFC 9266's exporter, label EXPORTER-Channel-Binding, empty
 * context, 32 bytes. 1 ok, 0 failed. */
int ec_tls_exporter(ec_tls *t, uint8_t out[32]);

/* Diagnostics: the negotiated group's name, the cipher suite's name, its handshake hash's
 * name ("SHA256"/"SHA384"); the last error recorded on this connection. */
const char *ec_tls_group_name(ec_tls *t);
const char *ec_tls_cipher_name(ec_tls *t);
const char *ec_tls_hash_name(ec_tls *t);
const char *ec_tls_last_error(ec_tls *t);

/* TEST HOOKS. The EXPORTER_SECRET a keylog context recorded (hex, NUL-terminated; "" if
 * none). Sessions: keep this connection's session, offer one on a new connection, ask
 * whether a kept session could resume. */
const char *ec_tls_exporter_secret_hex(ec_tls *t);
void *ec_tls_get1_session(ec_tls *t);
int ec_tls_set_session(ec_tls *t, void *session);
int ec_tls_session_resumable(void *session);
void ec_tls_session_free(void *session);

/* TEST HOOK — the TLS 1.3 HKDF-Expand-Label that OpenSSL's own TLS stack uses (EVP_KDF
 * "TLS13-KDF", mode EXPAND_ONLY, prefix "tls13 "), so a test can run RFC 8446 §7.5's exporter
 * over a vector's exporter_master_secret with this stack's KDF. `digest` is "SHA256" or
 * "SHA384". 1 ok. */
int ec_tls13_expand_label(const char *digest, const uint8_t *secret, size_t secret_len,
                          const char *label, const uint8_t *ctx, size_t ctx_len,
                          uint8_t *out, size_t out_len);

#endif
