/* seeds.c — see include/csession_kem_seeds.h. TEST-ONLY. */
#include "csession_kem_seeds.h"

struct ec_t_pub { union { uint8_t bytes[512 * (3 + 9) + 32 + 32]; uint16_t alignment; } opaque; };
struct ec_t_priv { union { uint8_t bytes[512 * (3 + 3 + 9) + 32 + 32 + 32]; uint16_t alignment; } opaque; };
struct ec_t_cbs { const uint8_t *data; size_t len; };

extern int CCryptoBoringSSL_BCM_mlkem768_generate_key_external_seed(uint8_t out_encoded_public_key[1184],
    struct ec_t_priv *out_private_key, const uint8_t seed[64]);
extern int CCryptoBoringSSL_BCM_mlkem768_encap_external_entropy(uint8_t out_ciphertext[1088],
    uint8_t out_shared_secret[32], const struct ec_t_pub *public_key, const uint8_t entropy[32]);
extern int CCryptoBoringSSL_MLKEM768_parse_public_key(struct ec_t_pub *out_public_key, struct ec_t_cbs *in);

void ec_test_mlkem768_keygen_seeded(const uint8_t seed[64], uint8_t ek_out[1184]) {
    struct ec_t_priv priv;
    (void)CCryptoBoringSSL_BCM_mlkem768_generate_key_external_seed(ek_out, &priv, seed);
}

int ec_test_mlkem768_encap_seeded(const uint8_t *ek, size_t ek_len, const uint8_t m[32],
                                  uint8_t ct_out[1088], uint8_t ss_out[32]) {
    if (ek == NULL || ek_len != 1184) return 0;
    struct ec_t_pub pub;
    struct ec_t_cbs cbs = { ek, ek_len };
    if (CCryptoBoringSSL_MLKEM768_parse_public_key(&pub, &cbs) != 1) return 0;
    (void)CCryptoBoringSSL_BCM_mlkem768_encap_external_entropy(ct_out, ss_out, &pub, m);
    return 1;
}
