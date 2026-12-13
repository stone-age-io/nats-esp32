#ifndef ESPIDF_NATS_SHA256_H
#define ESPIDF_NATS_SHA256_H

/**
 * @file sha256.h
 * @brief SHA-256 with mbedTLS, which ESP-IDF runs on the chip's SHA engine
 *
 * mbedTLS 4 (ESP-IDF 6.0) offers SHA-256 only through PSA, so there are two
 * versions here. A failure gives a digest of zeros, which matches nothing.
 * obj_get() checks an object's digest with it.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <mbedtls/build_info.h>
#if MBEDTLS_VERSION_NUMBER < 0x04000000
#include <mbedtls/sha256.h>
#else
#include <psa/crypto.h>
#endif

class NATSSha256 {
#if MBEDTLS_VERSION_NUMBER < 0x04000000
    mbedtls_sha256_context ctx;
public:
    NATSSha256() { mbedtls_sha256_init(&ctx); }
    ~NATSSha256() { mbedtls_sha256_free(&ctx); }
    void start() { mbedtls_sha256_starts(&ctx, 0); }
    void update(const uint8_t* p, size_t n) { mbedtls_sha256_update(&ctx, p, n); }
    void finish(uint8_t out[32]) {
        if (mbedtls_sha256_finish(&ctx, out) != 0) memset(out, 0, 32);
    }
#else
    psa_hash_operation_t op = psa_hash_operation_init();
public:
    NATSSha256() {}
    ~NATSSha256() { psa_hash_abort(&op); }
    void start() {
        psa_hash_abort(&op);
        psa_crypto_init();
        psa_hash_setup(&op, PSA_ALG_SHA_256);
    }
    void update(const uint8_t* p, size_t n) { psa_hash_update(&op, p, n); }
    void finish(uint8_t out[32]) {
        size_t n = 0;
        if (psa_hash_finish(&op, out, 32, &n) != PSA_SUCCESS || n != 32) memset(out, 0, 32);
    }
#endif
    NATSSha256(const NATSSha256&) = delete;
    NATSSha256& operator=(const NATSSha256&) = delete;
};

#endif  // ESPIDF_NATS_SHA256_H
