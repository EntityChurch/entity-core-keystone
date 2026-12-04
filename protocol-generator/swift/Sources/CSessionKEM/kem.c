/* kem.c — see include/csession_kem.h. */
#include "csession_kem.h"
#include <string.h>

/* BoringSSL's public ML-KEM-768 types and entry points (include/openssl/mlkem.h), declared by
 * their swift-crypto-prefixed symbol names. The structs are opaque storage of BoringSSL's
 * declared size and alignment. */
struct ec_mlkem768_public_key { union { uint8_t bytes[512 * (3 + 9) + 32 + 32]; uint16_t alignment; } opaque; };
struct ec_mlkem768_private_key { union { uint8_t bytes[512 * (3 + 3 + 9) + 32 + 32 + 32]; uint16_t alignment; } opaque; };
/* BoringSSL's CBS: { const uint8_t *data; size_t len; } in C. */
struct ec_cbs { const uint8_t *data; size_t len; };

extern void CCryptoBoringSSL_MLKEM768_generate_key(uint8_t out_encoded_public_key[1184],
    uint8_t optional_out_seed[64], struct ec_mlkem768_private_key *out_private_key);
extern int CCryptoBoringSSL_MLKEM768_private_key_from_seed(struct ec_mlkem768_private_key *out_private_key,
    const uint8_t *seed, size_t seed_len);
extern void CCryptoBoringSSL_MLKEM768_encap(uint8_t out_ciphertext[1088], uint8_t out_shared_secret[32],
    const struct ec_mlkem768_public_key *public_key);
extern int CCryptoBoringSSL_MLKEM768_decap(uint8_t out_shared_secret[32], const uint8_t *ciphertext,
    size_t ciphertext_len, const struct ec_mlkem768_private_key *private_key);
extern int CCryptoBoringSSL_MLKEM768_parse_public_key(struct ec_mlkem768_public_key *out_public_key,
    struct ec_cbs *in);

void ec_mlkem768_generate(uint8_t ek_out[EC_MLKEM768_EK_LEN], uint8_t seed_out[EC_MLKEM768_SEED_LEN]) {
    struct ec_mlkem768_private_key priv;
    CCryptoBoringSSL_MLKEM768_generate_key(ek_out, seed_out, &priv);
    memset(&priv, 0, sizeof priv);
}

static int parse_ek(const uint8_t *ek, size_t ek_len, struct ec_mlkem768_public_key *pub) {
    if (ek == NULL || ek_len != EC_MLKEM768_EK_LEN) return 0;
    struct ec_cbs cbs = { ek, ek_len };
    return CCryptoBoringSSL_MLKEM768_parse_public_key(pub, &cbs) == 1;
}

int ec_mlkem768_check_ek(const uint8_t *ek, size_t ek_len) {
    struct ec_mlkem768_public_key pub;
    return parse_ek(ek, ek_len, &pub);
}

int ec_mlkem768_encap(const uint8_t *ek, size_t ek_len, uint8_t ct_out[EC_MLKEM768_CT_LEN],
                      uint8_t ss_out[EC_MLKEM_SS_LEN]) {
    struct ec_mlkem768_public_key pub;
    if (!parse_ek(ek, ek_len, &pub)) return 0;
    CCryptoBoringSSL_MLKEM768_encap(ct_out, ss_out, &pub);
    return 1;
}

int ec_mlkem768_decap(const uint8_t seed[EC_MLKEM768_SEED_LEN], const uint8_t *ct, size_t ct_len,
                      uint8_t ss_out[EC_MLKEM_SS_LEN]) {
    if (ct == NULL || ct_len != EC_MLKEM768_CT_LEN) return 0;
    struct ec_mlkem768_private_key priv;
    if (CCryptoBoringSSL_MLKEM768_private_key_from_seed(&priv, seed, EC_MLKEM768_SEED_LEN) != 1) return 0;
    int ok = CCryptoBoringSSL_MLKEM768_decap(ss_out, ct, ct_len, &priv) == 1;
    memset(&priv, 0, sizeof priv);
    return ok;
}
