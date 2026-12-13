// Ed25519 for nkeys.h, from Monocypher (src/monocypher/README.md).
//
// MONOCYPHER_CPP_NAMESPACE is Monocypher's own switch to compile it as C++
// in a namespace. Every Monocypher function is then nats_ed25519::crypto_*,
// which cannot clash with libsodium's crypto_* (ESPHome's encrypted API
// brings a libsodium) or with another copy of Monocypher. The core is in
// monocypher.cpp, which sets the same namespace.

#include <string.h>

#define MONOCYPHER_CPP_NAMESPACE nats_ed25519
#include "monocypher/monocypher-ed25519.c"

#include "espidf_nats/ed25519.h"

using namespace nats_ed25519;

extern "C" void nats_ed25519_public_key(uint8_t public_key[32], const uint8_t seed[32]) {
    uint8_t s[32], sk[64];
    memcpy(s, seed, 32);  // crypto_ed25519_key_pair wipes the seed it is given
    crypto_ed25519_key_pair(sk, public_key, s);
    crypto_wipe(sk, sizeof(sk));
}

extern "C" void nats_ed25519_sign(uint8_t signature[64], const uint8_t seed[32],
                                  const uint8_t* message, size_t len) {
    uint8_t s[32], sk[64], pk[32];
    memcpy(s, seed, 32);
    crypto_ed25519_key_pair(sk, pk, s);
    crypto_ed25519_sign(signature, sk, message, len);
    crypto_wipe(sk, sizeof(sk));
}
