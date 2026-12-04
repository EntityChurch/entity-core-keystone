/*
 * csession_kem.h — ML-KEM-768 (FIPS 203) for the `ecs` binding (ENTITY-CHANNEL-ECS.md §2), bound to the
 * BoringSSL that swift-crypto 3.14.0 already links into this peer (`CCryptoBoringSSL`, every
 * symbol carrying the `CCryptoBoringSSL_` prefix). swift-crypto 3.14.0 exposes no Swift API
 * for ML-KEM, and its `CCryptoBoringSSL` module is not a product, so the three public BoringSSL
 * entry points this file needs are declared here, by their prefixed names, and called from
 * kem.c. No new dependency: the code is the pinned swift-crypto's own.
 *
 * Only the RANDOMIZED operations live here. The seeded KeyGen_internal / Encaps_internal that
 * the known-answer test replays are declared in a test-only target and are not linked by the
 * library or the host.
 */
#ifndef CSESSION_KEM_H
#define CSESSION_KEM_H

#include <stdint.h>
#include <stddef.h>

#define EC_MLKEM768_EK_LEN    1184
#define EC_MLKEM768_CT_LEN    1088
#define EC_MLKEM768_SEED_LEN  64
#define EC_MLKEM_SS_LEN       32

/* KeyGen: a fresh key pair from BoringSSL's CSPRNG. Writes the 1,184-byte encapsulation key
 * and the 64-byte seed d || z (FIPS 203 KeyGen_internal's input) that decapsulation re-derives
 * the private key from. */
void ec_mlkem768_generate(uint8_t ek_out[EC_MLKEM768_EK_LEN], uint8_t seed_out[EC_MLKEM768_SEED_LEN]);

/* The FIPS 203 §7.2 encapsulation-key check: `ek` is exactly 1,184 bytes and every
 * coefficient ByteDecode12 reads from ek[0:1152] is below q (BoringSSL's parse refuses a
 * coefficient >= q and any length other than 1,184). 1 = passes. */
int ec_mlkem768_check_ek(const uint8_t *ek, size_t ek_len);

/* Encaps with fresh randomness. Runs the §7.2 check first; 0 (nothing written) when it fails. */
int ec_mlkem768_encap(const uint8_t *ek, size_t ek_len, uint8_t ct_out[EC_MLKEM768_CT_LEN],
                      uint8_t ss_out[EC_MLKEM_SS_LEN]);

/* Decaps under the private key derived from `seed` (d || z). 0 on a ciphertext of the wrong
 * length or a seed BoringSSL refuses. */
int ec_mlkem768_decap(const uint8_t seed[EC_MLKEM768_SEED_LEN], const uint8_t *ct, size_t ct_len,
                      uint8_t ss_out[EC_MLKEM_SS_LEN]);

#endif
