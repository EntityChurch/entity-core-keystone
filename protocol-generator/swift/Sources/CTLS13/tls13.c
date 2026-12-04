/* tls13.c — see include/ctls13.h. */
#include "ctls13.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const unsigned char ALPN_WIRE[] = { 13, 'e', 'n', 't', 'i', 't', 'y', '-', 'c', 'o', 'r', 'e', '/', '1' };
static const char GROUP[] = "X25519MLKEM768";
static const char LABEL[] = "EXPORTER-Channel-Binding";

struct ec_tls_ctx {
    SSL_CTX *ctx;
    int server;
    unsigned char alpn[256];
    size_t alpn_len; /* 0 = none */
    int keylog;
};

struct ec_tls {
    SSL *ssl;
    BIO *rbio;
    BIO *wbio;
    char err[256];
    char exporter_secret[2 * 64 + 1];
};

static int ex_index = -1;

static void record_error(ec_tls *t, const char *what) {
    unsigned long e = ERR_get_error();
    char buf[200] = "";
    if (e) ERR_error_string_n(e, buf, sizeof buf);
    snprintf(t->err, sizeof t->err, "%s%s%s", what, buf[0] ? ": " : "", buf);
    ERR_clear_error();
}

/* The responder selects `entity-core/1` or fails the handshake (no_application_protocol). A
 * client that sends no ALPN at all never reaches this callback; ec_tls_check refuses it. */
static int alpn_select(SSL *s, const unsigned char **out, unsigned char *outlen,
                       const unsigned char *in, unsigned int inlen, void *arg) {
    (void)s;
    ec_tls_ctx *c = arg;
    if (c->alpn_len == 0) return SSL_TLSEXT_ERR_NOACK;
    unsigned char *sel = NULL;
    unsigned char sellen = 0;
    if (SSL_select_next_proto(&sel, &sellen, c->alpn, (unsigned int)c->alpn_len, in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        *out = sel;
        *outlen = sellen;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

/* Keylog capture (test contexts only): keep EXPORTER_SECRET's hex. */
static void keylog_cb(const SSL *ssl, const char *line) {
    if (ex_index < 0) return;
    ec_tls *t = SSL_get_ex_data(ssl, ex_index);
    if (!t) return;
    const char *p = "EXPORTER_SECRET ";
    if (strncmp(line, p, strlen(p)) != 0) return;
    /* EXPORTER_SECRET <client_random hex> <secret hex> */
    const char *sp = strrchr(line, ' ');
    if (!sp) return;
    snprintf(t->exporter_secret, sizeof t->exporter_secret, "%s", sp + 1);
}

/* A fresh self-signed ECDSA P-256 certificate. Nobody verifies it: identity is the session
 * proof's (TLS13 §2). */
static int add_self_signed(SSL_CTX *ctx) {
    int ok = 0;
    EVP_PKEY *pk = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *x = X509_new();
    if (!pk || !x) goto done;
    unsigned char serial[8];
    if (RAND_bytes(serial, sizeof serial) != 1) goto done;
    serial[0] &= 0x7F;
    BIGNUM *bn = BN_bin2bn(serial, sizeof serial, NULL);
    if (!bn) goto done;
    ASN1_INTEGER *ai = BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x));
    BN_free(bn);
    if (!ai) goto done;
    if (!X509_set_version(x, 2)) goto done;
    if (!X509_gmtime_adj(X509_getm_notBefore(x), -3600)) goto done;
    if (!X509_gmtime_adj(X509_getm_notAfter(x), 365L * 24 * 3600)) goto done;
    if (!X509_set_pubkey(x, pk)) goto done;
    X509_NAME *n = X509_get_subject_name(x);
    if (!X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)"entity-core", -1, -1, 0)) goto done;
    if (!X509_set_issuer_name(x, n)) goto done;
    if (!X509_sign(x, pk, EVP_sha256())) goto done;
    if (SSL_CTX_use_certificate(ctx, x) != 1) goto done;
    if (SSL_CTX_use_PrivateKey(ctx, pk) != 1) goto done;
    ok = 1;
done:
    X509_free(x);
    EVP_PKEY_free(pk);
    return ok;
}

ec_tls_ctx *ec_tls_ctx_new_custom(int server, const char *groups, const uint8_t *alpn, size_t alpn_len,
                                  int tickets, int early_data, int keylog) {
    if (ex_index < 0) ex_index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    ec_tls_ctx *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->server = server;
    c->keylog = keylog;
    if (alpn && alpn_len > 0 && alpn_len <= sizeof c->alpn) {
        memcpy(c->alpn, alpn, alpn_len);
        c->alpn_len = alpn_len;
    }
    c->ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (!c->ctx) goto fail;
    /* TLS 1.3 only. */
    if (!SSL_CTX_set_min_proto_version(c->ctx, TLS1_3_VERSION)) goto fail;
    if (!SSL_CTX_set_max_proto_version(c->ctx, TLS1_3_VERSION)) goto fail;
    /* The key-exchange group: the hybrid, and no classical-only group offered (TLS13 §2). */
    if (SSL_CTX_set1_groups_list(c->ctx, groups) != 1) goto fail;
    if (!tickets) {
        /* No resumption (TLS13 §2): no ticket issued, no session cached, so a PSK a client
         * offers finds nothing and the handshake is a full one. */
        SSL_CTX_set_options(c->ctx, SSL_OP_NO_TICKET);
        SSL_CTX_set_session_cache_mode(c->ctx, SSL_SESS_CACHE_OFF);
        if (server) SSL_CTX_set_num_tickets(c->ctx, 0);
    } else {
        SSL_CTX_set_session_cache_mode(c->ctx, server ? SSL_SESS_CACHE_SERVER : SSL_SESS_CACHE_CLIENT);
    }
    /* No early data (TLS13 §2): 0-RTT is replayable by design. */
    if (!SSL_CTX_set_max_early_data(c->ctx, early_data ? 16384 : 0)) goto fail;
    if (!SSL_CTX_set_recv_max_early_data(c->ctx, early_data ? 16384 : 0)) goto fail;
    /* The certificate is never read for identity, and no client certificate is requested. */
    SSL_CTX_set_verify(c->ctx, SSL_VERIFY_NONE, NULL);
    if (keylog) SSL_CTX_set_keylog_callback(c->ctx, keylog_cb);
    if (server) {
        if (!add_self_signed(c->ctx)) goto fail;
        SSL_CTX_set_alpn_select_cb(c->ctx, alpn_select, c);
    } else if (c->alpn_len > 0) {
        /* NB: SSL_CTX_set_alpn_protos returns 0 on success. */
        if (SSL_CTX_set_alpn_protos(c->ctx, c->alpn, (unsigned int)c->alpn_len) != 0) goto fail;
    }
    return c;
fail:
    ERR_clear_error();
    ec_tls_ctx_free(c);
    return NULL;
}

ec_tls_ctx *ec_tls_ctx_new(int server) {
    return ec_tls_ctx_new_custom(server, GROUP, ALPN_WIRE, sizeof ALPN_WIRE, 0, 0, 0);
}

void ec_tls_ctx_free(ec_tls_ctx *c) {
    if (!c) return;
    SSL_CTX_free(c->ctx);
    free(c);
}

ec_tls *ec_tls_new(ec_tls_ctx *c) {
    ec_tls *t = calloc(1, sizeof *t);
    if (!t) return NULL;
    t->ssl = SSL_new(c->ctx);
    t->rbio = BIO_new(BIO_s_mem());
    t->wbio = BIO_new(BIO_s_mem());
    if (!t->ssl || !t->rbio || !t->wbio) {
        SSL_free(t->ssl);
        BIO_free(t->rbio);
        BIO_free(t->wbio);
        free(t);
        ERR_clear_error();
        return NULL;
    }
    /* An empty read BIO means "more input needed", never end of file. */
    BIO_set_mem_eof_return(t->rbio, -1);
    SSL_set_bio(t->ssl, t->rbio, t->wbio);
    SSL_set_ex_data(t->ssl, ex_index, t);
    if (c->server) SSL_set_accept_state(t->ssl);
    else SSL_set_connect_state(t->ssl);
    return t;
}

void ec_tls_free(ec_tls *t) {
    if (!t) return;
    SSL_free(t->ssl); /* frees both BIOs */
    free(t);
}

int ec_tls_handshake(ec_tls *t) {
    int r = SSL_do_handshake(t->ssl);
    if (r == 1) return 1;
    int e = SSL_get_error(t->ssl, r);
    if (e == SSL_ERROR_WANT_READ) return 0;
    record_error(t, "handshake");
    return -1;
}

int ec_tls_feed(ec_tls *t, const uint8_t *buf, size_t len) {
    if (len == 0) return 1;
    size_t w = 0;
    return BIO_write_ex(t->rbio, buf, len, &w) == 1 && w == len;
}

size_t ec_tls_out_pending(ec_tls *t) { return BIO_ctrl_pending(t->wbio); }

size_t ec_tls_take_out(ec_tls *t, uint8_t *buf, size_t cap) {
    size_t got = 0;
    if (BIO_read_ex(t->wbio, buf, cap, &got) != 1) return 0;
    return got;
}

int ec_tls_write(ec_tls *t, const uint8_t *buf, size_t len) {
    size_t w = 0;
    if (SSL_write_ex(t->ssl, buf, len, &w) != 1 || w != len) {
        record_error(t, "write");
        return 0;
    }
    return 1;
}

long ec_tls_read(ec_tls *t, uint8_t *buf, size_t cap) {
    size_t got = 0;
    if (SSL_read_ex(t->ssl, buf, cap, &got) == 1) return (long)got;
    int e = SSL_get_error(t->ssl, 0);
    if (e == SSL_ERROR_WANT_READ) return 0;
    if (e == SSL_ERROR_ZERO_RETURN) return -1;
    record_error(t, "read");
    return -2;
}

void ec_tls_shutdown(ec_tls *t) {
    (void)SSL_shutdown(t->ssl);
    ERR_clear_error();
}

int ec_tls_check(ec_tls *t) {
    if (SSL_version(t->ssl) != TLS1_3_VERSION) return 1;
    const char *g = SSL_get0_group_name(t->ssl);
    if (!g || strcmp(g, GROUP) != 0) return 2;
    const unsigned char *a = NULL;
    unsigned int al = 0;
    SSL_get0_alpn_selected(t->ssl, &a, &al);
    if (al != sizeof ALPN_WIRE - 1 || memcmp(a, ALPN_WIRE + 1, al) != 0) return 3;
    if (SSL_session_reused(t->ssl)) return 4;
    if (SSL_get_early_data_status(t->ssl) == SSL_EARLY_DATA_ACCEPTED) return 5;
    return 0;
}

int ec_tls_exporter(ec_tls *t, uint8_t out[32]) {
    /* use_context = 0: in TLS 1.3 "no context" and "empty context" are one value; OpenSSL
     * hashes the empty context (RFC 8446 §7.5) either way. */
    if (SSL_export_keying_material(t->ssl, out, 32, LABEL, sizeof LABEL - 1, NULL, 0, 0) != 1) {
        record_error(t, "exporter");
        return 0;
    }
    return 1;
}

const char *ec_tls_group_name(ec_tls *t) {
    const char *g = SSL_get0_group_name(t->ssl);
    return g ? g : "";
}

const char *ec_tls_cipher_name(ec_tls *t) {
    const SSL_CIPHER *c = SSL_get_current_cipher(t->ssl);
    return c ? SSL_CIPHER_get_name(c) : "";
}

const char *ec_tls_hash_name(ec_tls *t) {
    const SSL_CIPHER *c = SSL_get_current_cipher(t->ssl);
    const EVP_MD *md = c ? SSL_CIPHER_get_handshake_digest(c) : NULL;
    return md ? EVP_MD_get0_name(md) : "";
}

const char *ec_tls_last_error(ec_tls *t) { return t->err; }

const char *ec_tls_exporter_secret_hex(ec_tls *t) { return t->exporter_secret; }

void *ec_tls_get1_session(ec_tls *t) { return SSL_get1_session(t->ssl); }

int ec_tls_set_session(ec_tls *t, void *session) { return SSL_set_session(t->ssl, session); }

int ec_tls_session_resumable(void *session) { return session ? SSL_SESSION_is_resumable(session) : 0; }

void ec_tls_session_free(void *session) { SSL_SESSION_free(session); }

int ec_tls13_expand_label(const char *digest, const uint8_t *secret, size_t secret_len,
                          const char *label, const uint8_t *ctx, size_t ctx_len,
                          uint8_t *out, size_t out_len) {
    int ok = 0;
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "TLS13-KDF", NULL);
    EVP_KDF_CTX *kctx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    if (!kctx) goto done;
    int mode = EVP_KDF_HKDF_MODE_EXPAND_ONLY;
    static const char prefix[] = "tls13 ";
    OSSL_PARAM params[7], *p = params;
    *p++ = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)digest, 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)secret, secret_len);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PREFIX, (void *)prefix, sizeof prefix - 1);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_LABEL, (void *)label, strlen(label));
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_DATA, (void *)ctx, ctx_len);
    *p = OSSL_PARAM_construct_end();
    ok = EVP_KDF_derive(kctx, out, out_len, params) == 1;
done:
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    ERR_clear_error();
    return ok;
}
