/*
 * csession_kem_seeds.h — TEST-ONLY seeded ML-KEM-768 for the session known-answer test
 * (session-vectors.json): FIPS 203 KeyGen_internal(d, z) and Encaps_internal(ek, m), via
 * BoringSSL's deterministic BCM entry points in the swift-crypto 3.14.0 that this peer links.
 * Only the test target depends on this module; the library and the host never link it.
 */
#ifndef CSESSION_KEM_SEEDS_H
#define CSESSION_KEM_SEEDS_H
#include <stdint.h>
#include <stddef.h>

/* KeyGen_internal(d, z) with seed = d || z: writes the 1,184-byte encapsulation key. */
void ec_test_mlkem768_keygen_seeded(const uint8_t seed[64], uint8_t ek_out[1184]);
/* Encaps_internal(ek, m). 0 when ek fails the §7.2 check. */
int ec_test_mlkem768_encap_seeded(const uint8_t *ek, size_t ek_len, const uint8_t m[32],
                                  uint8_t ct_out[1088], uint8_t ss_out[32]);
#endif
