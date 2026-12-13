#ifndef ESPIDF_NATS_ED25519_H
#define ESPIDF_NATS_ED25519_H

/**
 * @file ed25519.h
 * @brief Ed25519 (RFC 8032) for NKeys, from a vendored Monocypher
 *
 * The 32-byte seed is the private key, as libsodium's crypto_sign_seed_keypair
 * and Go's ed25519.NewKeyFromSeed take it. Signatures are the same bytes
 * libsodium makes. Defined in src/nats_ed25519.cpp.
 */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void nats_ed25519_public_key(uint8_t public_key[32], const uint8_t seed[32]);
void nats_ed25519_sign(uint8_t signature[64], const uint8_t seed[32], const uint8_t* message, size_t len);

#ifdef __cplusplus
}
#endif

#endif  // ESPIDF_NATS_ED25519_H
