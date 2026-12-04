/* entity-core-protocol-lean — the `tls13` channel binding's TLS stack (ENTITY-CHANNEL-TLS13.md).
 *
 * TLS 1.3 is the system OpenSSL (>= 3.5, which carries the hybrid group X25519MLKEM768),
 * driven through MEMORY BIOs: this shim reads and writes the socket itself and hands
 * OpenSSL only bytes. That is what lets one SSL object serve a reader thread and many
 * writer threads: every SSL call is made under one mutex (`mu`), and no blocking socket
 * call is ever made while holding it. Writers are serialized by a second mutex (`wmu`),
 * held across "SSL_write into the BIO, drain the BIO, send", so records leave in the order
 * they were sealed (§6.11 (a′): each write of a transport message is atomic and in stream
 * order). The reader never blocks on `wmu` (it only try-locks it to flush a record OpenSSL
 * produced while reading), so two peers writing to each other cannot deadlock.
 *
 * WHAT THIS FILE DOES NOT DECIDE. The binding's rules — the negotiated group is the hybrid
 * one, ALPN is `entity-core/1`, nothing was resumed, no early data was accepted, the binding
 * value is the RFC 9266 exporter — are judged in Lean (EntityCore.Session.tlsVerdict) from
 * the facts this file reports, so each rule is one pure function a test drives and a plant
 * breaks. The handshake's knobs (groups, ALPN, tickets, early data, an offered session) are
 * parameters so the selftest can play a NON-conformant other end; the peer passes one fixed
 * profile (EntityCore.Session.tlsProfile).
 *
 * Every function is total on the Lean side: a failure is an empty ByteArray, `false`, or
 * `none`, never an exception. */

#include <lean/lean.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/x509.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define EC_TLS_CLIENT 1
#define EC_TLS_SERVER 2
/* The largest record length OpenSSL accepts on its 5-byte header (SSL3_RT_MAX_ENCRYPTED_LENGTH,
 * 2^14 + 2048); a longer one is handed over header-only, and OpenSSL refuses it itself. */
#define MAX_RECORD (16384 + 2048)

typedef struct {
    SSL_CTX *ctx;
    SSL *ssl;
    BIO *rbio;          /* owned by ssl */
    BIO *wbio;          /* owned by ssl */
    int fd;
    pthread_mutex_t mu;  /* every SSL / BIO call */
    pthread_mutex_t wmu; /* writers: seal, drain, send — one step */
    uint64_t raw_in;     /* raw bytes received, for ENTITY-CORE-PROTOCOL.md §4.10 (g) */
    int eof;             /* the stream ended (close_notify, FIN, or a failure) */
    uint8_t *pbuf;       /* decrypted application bytes not yet consumed (reader only) */
    size_t plen, pcap;
    char *alpn_wire;     /* the server's selectable ALPN list (wire form), or NULL */
    size_t alpn_wire_len;
    char *keylog;        /* TEST-ONLY: NSS key-log lines, when enabled */
    size_t keylog_len;
    int keylog_on;
} ec_tls;

static lean_external_class *g_tls_class = NULL;
static int g_ex_index = -1;
static pthread_once_t g_once = PTHREAD_ONCE_INIT;

static void tls_global_init(void) {
    g_ex_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
}

static void ec_tls_free(ec_tls *h) {
    if (!h) return;
    if (h->ssl) SSL_free(h->ssl);
    if (h->ctx) SSL_CTX_free(h->ctx);
    pthread_mutex_destroy(&h->mu);
    pthread_mutex_destroy(&h->wmu);
    free(h->pbuf);
    free(h->alpn_wire);
    if (h->keylog) { OPENSSL_cleanse(h->keylog, h->keylog_len); free(h->keylog); }
    free(h);
}

static void ec_tls_finalize(void *p) { ec_tls_free((ec_tls *)p); }
static void ec_tls_foreach(void *p, b_lean_obj_arg f) { (void)p; (void)f; }

static lean_external_class *tls_class(void) {
    if (g_tls_class == NULL)
        g_tls_class = lean_register_external_class(ec_tls_finalize, ec_tls_foreach);
    return g_tls_class;
}

static ec_tls *unwrap(b_lean_obj_arg o) { return (ec_tls *)lean_get_external_data(o); }

static lean_obj_res empty_bytes(void) { return lean_alloc_sarray(1, 0, 0); }

static lean_obj_res bytes_of(const uint8_t *p, size_t n) {
    lean_object *o = lean_alloc_sarray(1, n, n);
    if (n) memcpy(lean_sarray_cptr(o), p, n);
    return o;
}

static lean_obj_res some_of(lean_obj_arg v) {
    lean_object *o = lean_alloc_ctor(1, 1, 0);
    lean_ctor_set(o, 0, v);
    return o;
}

static int send_all(int fd, const uint8_t *p, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t r = send(fd, p + off, n - off, MSG_NOSIGNAL);
        if (r <= 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

/* Exactly n bytes from the socket; -1 when the stream ended or failed first. */
static int recv_full(int fd, uint8_t *p, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t r = recv(fd, p + off, n - off, 0);
        if (r <= 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

/* ONE TLS record from the socket into rbio, and not a byte past it: its 5-byte header, then
 * exactly the length the header declares. PROPOSAL-POST-0.8.3.42-A DRAFT 5, §4.2 (K-02b-3):
 * until the first `authenticate` is decided the responder "holds no input past the transport
 * message that carries the `authenticate`'s last byte", and on tls13 that message is the TLS
 * record; a socket read that runs past the record is holding, whatever the count subtracts
 * afterwards. OpenSSL itself reads one record at a time from rbio (no read-ahead), so a record
 * pulled here is all it can consume. BEFORE (until 2026-12-02): recv of up to 32 KiB at a time,
 * the tail of the chunk sitting in rbio past the record. `first_tls`: the server's first byte
 * must open a handshake record (anything else is not TLS: the session ends with no byte).
 * 1 = pulled, 0 = the stream ended or failed, -1 = not TLS. */
static int pull_record(ec_tls *h, int first_tls) {
    uint8_t rec[5 + MAX_RECORD];
    if (recv_full(h->fd, rec, 1) != 0) return 0;
    if (first_tls && rec[0] != 0x16) return -1;
    if (recv_full(h->fd, rec + 1, 4) != 0) return 0;
    size_t len = ((size_t)rec[3] << 8) | (size_t)rec[4];
    if (len > MAX_RECORD) len = 0;                        /* header only: OpenSSL refuses it */
    else if (len > 0 && recv_full(h->fd, rec + 5, len) != 0) return 0;
    pthread_mutex_lock(&h->mu);
    h->raw_in += (uint64_t)(5 + len);
    int bw = BIO_write(h->rbio, rec, (int)(5 + len));
    pthread_mutex_unlock(&h->mu);
    return bw == (int)(5 + len) ? 1 : 0;
}

/* Take everything OpenSSL queued for the wire (call under `mu`). Returns a malloc'd buffer
 * (or NULL with *n = 0). */
static uint8_t *drain_wbio(ec_tls *h, size_t *n) {
    char *data = NULL;
    long len = BIO_get_mem_data(h->wbio, &data);
    *n = 0;
    if (len <= 0) return NULL;
    uint8_t *out = (uint8_t *)malloc((size_t)len);
    if (!out) return NULL;
    memcpy(out, data, (size_t)len);
    *n = (size_t)len;
    (void)BIO_reset(h->wbio);
    return out;
}

/* Under `mu`, drain; then send outside it. Used only where no other thread can write yet
 * (the handshake), or under `wmu`. */
static int flush_locked_then_send(ec_tls *h) {
    size_t n = 0;
    pthread_mutex_lock(&h->mu);
    uint8_t *out = drain_wbio(h, &n);
    pthread_mutex_unlock(&h->mu);
    int rc = 0;
    if (n) rc = send_all(h->fd, out, n);
    free(out);
    return rc;
}

static void keylog_cb(const SSL *ssl, const char *line) {
    ec_tls *h = (ec_tls *)SSL_get_ex_data(ssl, g_ex_index);
    if (!h || !h->keylog_on) return;
    size_t l = strlen(line);
    char *nb = (char *)realloc(h->keylog, h->keylog_len + l + 1);
    if (!nb) return;
    memcpy(nb + h->keylog_len, line, l);
    nb[h->keylog_len + l] = '\n';
    h->keylog = nb;
    h->keylog_len += l + 1;
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg) {
    (void)arg;
    ec_tls *h = (ec_tls *)SSL_get_ex_data(ssl, g_ex_index);
    if (!h || !h->alpn_wire) return SSL_TLSEXT_ERR_NOACK;
    unsigned char *sel = NULL;
    unsigned char sel_len = 0;
    if (SSL_select_next_proto(&sel, &sel_len, (const unsigned char *)h->alpn_wire,
                              (unsigned int)h->alpn_wire_len, in, inlen) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;   /* a different protocol ends the connection */
    *out = sel;
    *outlen = sel_len;
    return SSL_TLSEXT_ERR_OK;
}

/* A fresh self-signed Ed25519 certificate naming `cn`. Nobody reads it for identity
 * (ENTITY-CHANNEL-TLS13.md §2): it exists because a TLS 1.3 server must present one. */
static int self_signed(SSL_CTX *ctx, const char *cn) {
    EVP_PKEY *pk = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    if (!pk) return -1;
    X509 *x = X509_new();
    int ok = x != NULL;
    uint64_t serial = 0;
    if (ok) ok = RAND_bytes((unsigned char *)&serial, sizeof serial) == 1;
    serial &= 0x7fffffffffffffffULL;
    if (ok) ok = X509_set_version(x, 2) == 1;
    if (ok) ok = ASN1_INTEGER_set_uint64(X509_get_serialNumber(x), serial) == 1;
    if (ok) ok = X509_gmtime_adj(X509_getm_notBefore(x), -3600) != NULL;
    if (ok) ok = X509_gmtime_adj(X509_getm_notAfter(x), 365L * 24 * 3600) != NULL;
    if (ok) ok = X509_set_pubkey(x, pk) == 1;
    X509_NAME *nm = ok ? X509_get_subject_name(x) : NULL;
    if (ok) ok = X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0) == 1;
    if (ok) ok = X509_set_issuer_name(x, nm) == 1;
    if (ok) ok = X509_sign(x, pk, NULL) > 0;
    if (ok) ok = SSL_CTX_use_certificate(ctx, x) == 1;
    if (ok) ok = SSL_CTX_use_PrivateKey(ctx, pk) == 1;
    X509_free(x);
    EVP_PKEY_free(pk);
    return ok ? 0 : -1;
}

/* tlsHandshake : fd -> role -> groups -> alpn -> tickets -> earlyMax -> session -> early
 *                -> limit -> certName -> keylog -> IO (Option Tls)
 *
 * groups   the key-exchange groups offered (client) or accepted (server), OpenSSL list form
 * alpn     the one protocol offered (client) / selectable (server); "" = no ALPN at all
 * tickets  server: issue session tickets (TEST-ONLY knob; the peer passes 0)
 * earlyMax server: max_early_data (TEST-ONLY; the peer passes 0)
 * session  client: a DER SSL_SESSION to offer as a PSK (TEST-ONLY; the peer passes empty)
 * early    client: early data to send with that session (TEST-ONLY)
 * limit    raw bytes the handshake may receive before it is abandoned (§4.10 (g)); 0 = none
 * certName server: the certificate's CN
 * keylog   capture NSS key-log lines (TEST-ONLY; the peer passes 0)
 *
 * A server whose first received byte is not a TLS handshake record (0x16) closes with no
 * byte, without handing anything to OpenSSL (ENTITY-CORE-PROTOCOL.md §4.0a). */
LEAN_EXPORT lean_obj_res ec_lean_tls_handshake(uint32_t fd, uint32_t role, b_lean_obj_arg groups,
                                               b_lean_obj_arg alpn, uint8_t tickets,
                                               uint32_t early_max, b_lean_obj_arg session,
                                               b_lean_obj_arg early, uint64_t limit,
                                               b_lean_obj_arg cert_name, uint8_t keylog,
                                               lean_obj_arg w) {
    (void)w;
    pthread_once(&g_once, tls_global_init);
    ec_tls *h = (ec_tls *)calloc(1, sizeof(ec_tls));
    if (!h) return lean_io_result_mk_ok(lean_box(0));
    pthread_mutex_init(&h->mu, NULL);
    pthread_mutex_init(&h->wmu, NULL);
    h->fd = (int)fd;
    h->keylog_on = keylog != 0;
    int server = role == EC_TLS_SERVER;
    const char *grp = lean_string_cstr(groups);
    const char *ap = lean_string_cstr(alpn);
    size_t aplen = strlen(ap);
    SSL_SESSION *sess = NULL;
    int ok = 1;

    if (ok) ok = (h->ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method())) != NULL;
    if (ok) ok = SSL_CTX_set_min_proto_version(h->ctx, TLS1_3_VERSION) == 1;
    if (ok) ok = SSL_CTX_set_max_proto_version(h->ctx, TLS1_3_VERSION) == 1;
    if (ok) ok = SSL_CTX_set1_groups_list(h->ctx, grp) == 1;
    if (ok) {
        SSL_CTX_set_keylog_callback(h->ctx, keylog_cb);
        if (server) {
            if (tickets) {
                SSL_CTX_set_session_cache_mode(h->ctx, SSL_SESS_CACHE_SERVER);
                SSL_CTX_set_num_tickets(h->ctx, 2);
            } else {
                /* no resumption: no ticket, no cache, so a PSK offered is a full handshake */
                SSL_CTX_set_session_cache_mode(h->ctx, SSL_SESS_CACHE_OFF);
                SSL_CTX_set_options(h->ctx, SSL_OP_NO_TICKET);
                SSL_CTX_set_num_tickets(h->ctx, 0);
            }
            /* max_early_data 0: no ticket this server issues permits early data, and
             * early data offered under any PSK is REJECTED (RFC 8446 §4.2.10). The receive
             * limit stays at OpenSSL's default (16,384): it is how many rejected early-data
             * bytes the server SKIPS to reach the full handshake — at 0 it would abort the
             * connection instead of refusing the early data and continuing. */
            SSL_CTX_set_max_early_data(h->ctx, early_max);
            if (early_max > 0) SSL_CTX_set_recv_max_early_data(h->ctx, early_max);
            SSL_CTX_set_verify(h->ctx, SSL_VERIFY_NONE, NULL);   /* no client certificate */
            ok = self_signed(h->ctx, lean_string_cstr(cert_name)) == 0;
            if (ok && aplen > 0) {
                h->alpn_wire = (char *)malloc(aplen + 1);
                ok = h->alpn_wire != NULL && aplen < 256;
                if (ok) {
                    h->alpn_wire[0] = (char)aplen;
                    memcpy(h->alpn_wire + 1, ap, aplen);
                    h->alpn_wire_len = aplen + 1;
                    SSL_CTX_set_alpn_select_cb(h->ctx, alpn_select_cb, NULL);
                }
            }
        } else {
            /* the certificate is never read for identity: nothing is verified */
            SSL_CTX_set_verify(h->ctx, SSL_VERIFY_NONE, NULL);
            SSL_CTX_set_session_cache_mode(h->ctx, SSL_SESS_CACHE_OFF);
        }
    }
    if (ok) ok = (h->ssl = SSL_new(h->ctx)) != NULL;
    if (ok) ok = SSL_set_ex_data(h->ssl, g_ex_index, h) == 1;
    if (ok) {
        h->rbio = BIO_new(BIO_s_mem());
        h->wbio = BIO_new(BIO_s_mem());
        ok = h->rbio && h->wbio;
        if (ok) {
            BIO_set_mem_eof_return(h->rbio, -1);
            SSL_set_bio(h->ssl, h->rbio, h->wbio);
        } else {
            BIO_free(h->rbio); BIO_free(h->wbio); h->rbio = h->wbio = NULL;
        }
    }
    if (ok && !server) {
        if (aplen > 0) {
            unsigned char wire[256];
            ok = aplen < 256;
            if (ok) {
                wire[0] = (unsigned char)aplen;
                memcpy(wire + 1, ap, aplen);
                ok = SSL_set_alpn_protos(h->ssl, wire, (unsigned int)aplen + 1) == 0;
            }
        }
        if (ok && lean_sarray_size(session) > 0) {
            const unsigned char *p = lean_sarray_cptr(session);
            sess = d2i_SSL_SESSION(NULL, &p, (long)lean_sarray_size(session));
            ok = sess != NULL && SSL_set_session(h->ssl, sess) == 1;
        }
        SSL_set_connect_state(h->ssl);
        if (ok && sess && lean_sarray_size(early) > 0) {
            size_t wrote = 0;
            /* writes the ClientHello and the early data into the BIO; no read is needed */
            if (SSL_write_early_data(h->ssl, lean_sarray_cptr(early), lean_sarray_size(early), &wrote) != 1)
                ok = 0;
            if (ok && flush_locked_then_send(h) != 0) ok = 0;
        }
    } else if (ok) {
        SSL_set_accept_state(h->ssl);
    }

    int first = 1;
    while (ok) {
        int r = SSL_do_handshake(h->ssl);
        /* §4.10 (g) counts what the handshake consumed, not a recv chunk's tail: application
         * data pipelined behind the client's Finished waits in rbio, counted when it is read */
        if (limit && h->raw_in - (uint64_t)BIO_ctrl_pending(h->rbio) > limit) { ok = 0; break; }
        if (flush_locked_then_send(h) != 0) { ok = 0; break; }
        if (r == 1) break;
        int e = SSL_get_error(h->ssl, r);
        if (e != SSL_ERROR_WANT_READ) { ok = 0; break; }
        /* one record, never past it (K-02b-3): data the initiator pipelined behind its
         * Finished stays in the socket until the session reads it */
        if (pull_record(h, server && first) != 1) { ok = 0; break; }   /* not TLS: no byte */
        first = 0;
    }
    if (sess) SSL_SESSION_free(sess);
    ERR_clear_error();
    if (!ok) { ec_tls_free(h); return lean_io_result_mk_ok(lean_box(0)); }
    return lean_io_result_mk_ok(some_of(lean_alloc_external(tls_class(), h)));
}

/* ── the facts the Lean verdict judges ─────────────────────────────────────── */

LEAN_EXPORT lean_obj_res ec_lean_tls_version(b_lean_obj_arg o, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    pthread_mutex_lock(&h->mu);
    lean_object *s = lean_mk_string(SSL_get_version(h->ssl));
    pthread_mutex_unlock(&h->mu);
    return lean_io_result_mk_ok(s);
}

LEAN_EXPORT lean_obj_res ec_lean_tls_group(b_lean_obj_arg o, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    pthread_mutex_lock(&h->mu);
    const char *g = SSL_get0_group_name(h->ssl);
    lean_object *s = lean_mk_string(g ? g : "");
    pthread_mutex_unlock(&h->mu);
    return lean_io_result_mk_ok(s);
}

LEAN_EXPORT lean_obj_res ec_lean_tls_alpn(b_lean_obj_arg o, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    const unsigned char *p = NULL;
    unsigned int n = 0;
    char buf[256];
    pthread_mutex_lock(&h->mu);
    SSL_get0_alpn_selected(h->ssl, &p, &n);
    if (n > 255) n = 255;
    if (n) memcpy(buf, p, n);
    buf[n] = 0;
    pthread_mutex_unlock(&h->mu);
    return lean_io_result_mk_ok(lean_mk_string(buf));
}

LEAN_EXPORT lean_obj_res ec_lean_tls_cipher(b_lean_obj_arg o, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    pthread_mutex_lock(&h->mu);
    const SSL_CIPHER *c = SSL_get_current_cipher(h->ssl);
    const char *nm = c ? SSL_CIPHER_standard_name(c) : NULL;
    lean_object *s = lean_mk_string(nm ? nm : "");
    pthread_mutex_unlock(&h->mu);
    return lean_io_result_mk_ok(s);
}

LEAN_EXPORT lean_obj_res ec_lean_tls_resumed(b_lean_obj_arg o, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    pthread_mutex_lock(&h->mu);
    int r = SSL_session_reused(h->ssl);
    pthread_mutex_unlock(&h->mu);
    return lean_io_result_mk_ok(lean_box(r == 1));
}

/* `true` when early data was ACCEPTED on this connection (either end). */
LEAN_EXPORT lean_obj_res ec_lean_tls_early_accepted(b_lean_obj_arg o, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    pthread_mutex_lock(&h->mu);
    int r = SSL_get_early_data_status(h->ssl);
    pthread_mutex_unlock(&h->mu);
    return lean_io_result_mk_ok(lean_box(r == SSL_EARLY_DATA_ACCEPTED));
}

/* tlsExporter : Tls -> label -> context -> useContext -> len -> IO ByteArray (RFC 8446 §7.5) */
LEAN_EXPORT lean_obj_res ec_lean_tls_exporter(b_lean_obj_arg o, b_lean_obj_arg label,
                                              b_lean_obj_arg context, uint8_t use_context,
                                              uint32_t len, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    if (len == 0 || len > 1024) return lean_io_result_mk_ok(empty_bytes());
    lean_object *out = lean_alloc_sarray(1, len, len);
    const char *lb = lean_string_cstr(label);
    pthread_mutex_lock(&h->mu);
    int r = SSL_export_keying_material(h->ssl, lean_sarray_cptr(out), len, lb, strlen(lb),
                                       lean_sarray_cptr(context), lean_sarray_size(context),
                                       use_context ? 1 : 0);
    pthread_mutex_unlock(&h->mu);
    if (r != 1) { lean_dec(out); return lean_io_result_mk_ok(empty_bytes()); }
    return lean_io_result_mk_ok(out);
}

LEAN_EXPORT lean_obj_res ec_lean_tls_raw_in(b_lean_obj_arg o, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    pthread_mutex_lock(&h->mu);
    uint64_t n = h->raw_in;
    pthread_mutex_unlock(&h->mu);
    return lean_io_result_mk_ok(lean_box_uint64(n));
}

/* tlsUnconsumed : Tls -> IO UInt64 — of raw_in, what has not reached the reader yet: raw
 * bytes OpenSSL has not pulled (none since DRAFT 5: the socket is read one record at a time and
 * OpenSSL takes a whole record), decrypted
 * bytes it holds, and decrypted bytes in pbuf. Reader thread only (pbuf). ENTITY-CORE-
 * PROTOCOL.md §4.10 (g) counts to the end of the first authenticate, never past it. */
LEAN_EXPORT lean_obj_res ec_lean_tls_unconsumed(b_lean_obj_arg o, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    pthread_mutex_lock(&h->mu);
    uint64_t n = (uint64_t)BIO_ctrl_pending(h->rbio) + (uint64_t)SSL_pending(h->ssl) + (uint64_t)h->plen;
    pthread_mutex_unlock(&h->mu);
    return lean_io_result_mk_ok(lean_box_uint64(n));
}

/* tlsHeldRaw : Tls -> IO UInt64 — TEST-ONLY: raw bytes received from the socket that the
 * stack has not yet opened (what sits in rbio). PROPOSAL-POST-0.8.3.42-A DRAFT 5 (K-02b-3):
 * before the first authenticate is decided this is 0, because nothing is read past the
 * record carrying its last byte. */
LEAN_EXPORT lean_obj_res ec_lean_tls_held_raw(b_lean_obj_arg o, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    pthread_mutex_lock(&h->mu);
    uint64_t n = (uint64_t)BIO_ctrl_pending(h->rbio);
    pthread_mutex_unlock(&h->mu);
    return lean_io_result_mk_ok(lean_box_uint64(n));
}

/* ── the application data stream ───────────────────────────────────────────── */

/* tlsWrite : Tls -> bytes -> IO Bool. Sealed, drained and sent as ONE step under `wmu`. */
LEAN_EXPORT lean_obj_res ec_lean_tls_write(b_lean_obj_arg o, b_lean_obj_arg data, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    size_t len = lean_sarray_size(data);
    int ok = 1;
    pthread_mutex_lock(&h->wmu);
    pthread_mutex_lock(&h->mu);
    size_t wrote = 0;
    if (len > 0 && SSL_write_ex(h->ssl, lean_sarray_cptr(data), len, &wrote) != 1) ok = 0;
    if (ok && wrote != len) ok = 0;
    size_t n = 0;
    uint8_t *out = drain_wbio(h, &n);
    ERR_clear_error();
    pthread_mutex_unlock(&h->mu);
    if (n && send_all(h->fd, out, n) != 0) ok = 0;
    free(out);
    pthread_mutex_unlock(&h->wmu);
    return lean_io_result_mk_ok(lean_box(ok));
}

/* One read of decrypted bytes into pbuf (reader only). 1 = some, 0 = the stream ended. */
static int read_some(ec_tls *h) {
    uint8_t tmp[16384];
    for (;;) {
        pthread_mutex_lock(&h->mu);
        size_t got = 0;
        int r = SSL_read_ex(h->ssl, tmp, sizeof tmp, &got);
        int e = r == 1 ? SSL_ERROR_NONE : SSL_get_error(h->ssl, 0);
        int pending_out = BIO_ctrl_pending(h->wbio) > 0;
        ERR_clear_error();
        pthread_mutex_unlock(&h->mu);
        if (pending_out && pthread_mutex_trylock(&h->wmu) == 0) {
            /* a record OpenSSL produced while reading (a KeyUpdate answer): flush it now if no
             * writer holds the stream; otherwise the next writer's drain carries it */
            (void)flush_locked_then_send(h);
            pthread_mutex_unlock(&h->wmu);
        }
        if (r == 1) {
            if (h->plen + got > h->pcap) {
                size_t nc = h->pcap ? h->pcap : 65536;
                while (nc < h->plen + got) nc *= 2;
                uint8_t *nb = (uint8_t *)realloc(h->pbuf, nc);
                if (!nb) return 0;
                h->pbuf = nb;
                h->pcap = nc;
            }
            memcpy(h->pbuf + h->plen, tmp, got);
            h->plen += got;
            return 1;
        }
        if (e != SSL_ERROR_WANT_READ) return 0;   /* close_notify, an alert, a failure */
        if (pull_record(h, 0) != 1) return 0;     /* one record, never past it (K-02b-3) */
    }
}

/* tlsRecvExact : Tls -> n -> IO ByteArray. Exactly n decrypted bytes, or what remained when
 * the stream ended (size < n). Reader thread only. */
LEAN_EXPORT lean_obj_res ec_lean_tls_recv_exact(b_lean_obj_arg o, uint32_t n, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    while (!h->eof && h->plen < n) {
        if (!read_some(h)) h->eof = 1;
    }
    size_t take = h->plen < n ? h->plen : n;
    lean_object *out = bytes_of(h->pbuf, take);
    memmove(h->pbuf, h->pbuf + take, h->plen - take);
    h->plen -= take;
    return lean_io_result_mk_ok(out);
}

/* tlsShutdown : Tls -> IO Unit — close_notify (after CLOSE has been sent and received). */
LEAN_EXPORT lean_obj_res ec_lean_tls_shutdown(b_lean_obj_arg o, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    pthread_mutex_lock(&h->wmu);
    pthread_mutex_lock(&h->mu);
    (void)SSL_shutdown(h->ssl);
    size_t n = 0;
    uint8_t *out = drain_wbio(h, &n);
    ERR_clear_error();
    pthread_mutex_unlock(&h->mu);
    if (n) (void)send_all(h->fd, out, n);
    free(out);
    pthread_mutex_unlock(&h->wmu);
    return lean_io_result_mk_ok(lean_box(0));
}

/* ── TEST-ONLY surfaces (the selftest; nothing in the peer calls them) ─────── */

/* tlsSessionDer : Tls -> IO ByteArray — the session this end holds, DER, if it is
 * resumable (a ticket arrived); empty otherwise. */
LEAN_EXPORT lean_obj_res ec_lean_tls_session_der(b_lean_obj_arg o, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    pthread_mutex_lock(&h->mu);
    SSL_SESSION *s = SSL_get1_session(h->ssl);
    lean_object *out = NULL;
    if (s && SSL_SESSION_is_resumable(s)) {
        int n = i2d_SSL_SESSION(s, NULL);
        if (n > 0) {
            out = lean_alloc_sarray(1, (size_t)n, (size_t)n);
            unsigned char *p = lean_sarray_cptr(out);
            if (i2d_SSL_SESSION(s, &p) != n) { lean_dec(out); out = NULL; }
        }
    }
    if (s) SSL_SESSION_free(s);
    pthread_mutex_unlock(&h->mu);
    return lean_io_result_mk_ok(out ? out : empty_bytes());
}

LEAN_EXPORT lean_obj_res ec_lean_tls_keylog(b_lean_obj_arg o, lean_obj_arg w) {
    (void)w;
    ec_tls *h = unwrap(o);
    pthread_mutex_lock(&h->mu);
    char *s = (char *)malloc(h->keylog_len + 1);
    if (s) {
        if (h->keylog_len) memcpy(s, h->keylog, h->keylog_len);
        s[h->keylog_len] = 0;
    }
    lean_object *r = lean_mk_string(s ? s : "");
    free(s);
    pthread_mutex_unlock(&h->mu);
    return lean_io_result_mk_ok(r);
}

static int hkdf_expand_label(const EVP_MD *md, const uint8_t *secret, size_t slen,
                             const char *label, const uint8_t *ctx, size_t clen,
                             uint8_t *out, size_t olen) {
    uint8_t info[2 + 1 + 255 + 1 + 255];
    size_t ll = 6 + strlen(label);
    if (ll > 255 || clen > 255) return -1;
    size_t i = 0;
    info[i++] = (uint8_t)(olen >> 8);
    info[i++] = (uint8_t)olen;
    info[i++] = (uint8_t)ll;
    memcpy(info + i, "tls13 ", 6); i += 6;
    memcpy(info + i, label, strlen(label)); i += strlen(label);
    info[i++] = (uint8_t)clen;
    if (clen) memcpy(info + i, ctx, clen);
    i += clen;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kc = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    EVP_KDF_free(kdf);
    if (!kc) return -1;
    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    OSSL_PARAM ps[5];
    ps[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)EVP_MD_get0_name(md), 0);
    ps[1] = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    ps[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)secret, slen);
    ps[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, i);
    ps[4] = OSSL_PARAM_construct_end();
    int rc = EVP_KDF_derive(kc, out, olen, ps) == 1 ? 0 : -1;
    EVP_KDF_CTX_free(kc);
    return rc;
}

/* tlsExporterFromSecret : secret -> digest -> label -> context -> hashEmpty -> len -> ByteArray
 * RFC 8446 §7.5 from scratch, independent of OpenSSL's TLS code path:
 *   HKDF-Expand-Label(Derive-Secret(exporter_secret, label, ""), "exporter", Hash(context), len)
 * where Derive-Secret(S, label, "") = HKDF-Expand-Label(S, label, Hash(""), Hash.length).
 * hashEmpty = 0 reproduces the F104 defect (the empty string where Hash("") belongs). */
LEAN_EXPORT lean_obj_res ec_lean_tls_exporter_from_secret(b_lean_obj_arg secret, b_lean_obj_arg digest,
                                                          b_lean_obj_arg label, b_lean_obj_arg context,
                                                          uint8_t hash_empty, uint32_t len) {
    const EVP_MD *md = EVP_get_digestbyname(lean_string_cstr(digest));
    if (!md || len == 0 || len > 255) return empty_bytes();
    size_t hl = (size_t)EVP_MD_get_size(md);
    uint8_t hempty[EVP_MAX_MD_SIZE], hctx[EVP_MAX_MD_SIZE], derived[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    if (EVP_Digest("", 0, hempty, &n, md, NULL) != 1) return empty_bytes();
    if (EVP_Digest(lean_sarray_cptr(context), lean_sarray_size(context), hctx, &n, md, NULL) != 1)
        return empty_bytes();
    if (hkdf_expand_label(md, lean_sarray_cptr(secret), lean_sarray_size(secret),
                          lean_string_cstr(label), hempty, hash_empty ? hl : 0, derived, hl) != 0)
        return empty_bytes();
    lean_object *out = lean_alloc_sarray(1, len, len);
    if (hkdf_expand_label(md, derived, hl, "exporter", hctx, hl, lean_sarray_cptr(out), len) != 0) {
        lean_dec(out);
        return empty_bytes();
    }
    return out;
}
