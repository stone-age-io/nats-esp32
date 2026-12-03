/**
 * Host-side unit tests for NATSNKeys (nkeys.h), against vectors made with
 * Go's github.com/nats-io/nkeys: seed bytes 0..31, user key.
 *
 * Compile: cd tests/host && make test_nkeys   (needs libsodium-dev)
 */

#include "espidf_nats/nkeys.h"

#include <cstdio>
#include <cstring>

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) printf("  TEST: %-50s ", name)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)
#define FAIL(msg) do { tests_failed++; printf("FAIL: %s\n", msg); } while(0)
#define ASSERT(cond, msg) do { if (!(cond)) { FAIL(msg); return; } } while(0)

static const char* SEED = "SUAAAAICAMCAKBQHBAEQUCYMBUHA6EARCIJRIFIWC4MBSGQ3DQOR4H776Y";
static const char* PUB = "UAB2CB576PHBBPQ5ODORRZ2LYCMWPZGWGCN2KDK7DXOIMZASKUY3RLKK";
// base64url, no padding, of the signature of "nonce-123"
static const char* SIG = "Kb2XR8zISj7OG5ul-xW0TPU9fjFJaoMQsCg462Sudxr_xIW_-1dpIOEb8GuRqiyhEew9LzQAjbRa8Aq15jZDAA";

static int b64url_decode(const char* in, uint8_t* out, size_t cap) {
    size_t len = 0;
    if (sodium_base642bin(out, cap, in, strlen(in), NULL, &len, NULL, sodium_base64_VARIANT_URLSAFE_NO_PADDING) != 0) return -1;
    return (int)len;
}

void test_decode_seed() {
    TEST("decode_seed: raw bytes and user prefix");
    uint8_t raw[32], prefix = 0;
    ASSERT(NATSNKeys::decode_seed(SEED, raw, &prefix), "decodes");
    for (int i = 0; i < 32; i++) ASSERT(raw[i] == i, "raw seed bytes");
    ASSERT(prefix == (20 << 3), "user prefix");
    PASS();
}

void test_bad_seeds() {
    TEST("decode_seed: refuses bad input");
    uint8_t raw[32];
    char bad[64];
    strcpy(bad, SEED);
    bad[10] = (bad[10] == 'A') ? 'B' : 'A';
    ASSERT(!NATSNKeys::decode_seed(bad, raw, NULL), "CRC mismatch");
    ASSERT(!NATSNKeys::decode_seed(PUB, raw, NULL), "a public key is not a seed");
    ASSERT(!NATSNKeys::decode_seed("SUAA", raw, NULL), "too short");
    ASSERT(!NATSNKeys::decode_seed("su-lowercase", raw, NULL), "not base32");
    ASSERT(!NATSNKeys::decode_seed(NULL, raw, NULL), "NULL");
    PASS();
}

void test_public_key() {
    TEST("public_key: matches Go nkeys");
    char pub[64];
    ASSERT(NATSNKeys::public_key(SEED, pub, sizeof(pub)), "derives");
    ASSERT(strcmp(pub, PUB) == 0, "public key");
    PASS();
}

void test_sign() {
    TEST("sign: matches Go nkeys");
    uint8_t sig[64], want[64];
    const char* nonce = "nonce-123";
    ASSERT(NATSNKeys::sign(SEED, (const uint8_t*)nonce, strlen(nonce), sig), "signs");
    ASSERT(b64url_decode(SIG, want, sizeof(want)) == 64, "vector decodes");
    ASSERT(memcmp(sig, want, 64) == 0, "signature");
    PASS();
}

int main() {
    printf("=== NATSNKeys Host Tests ===\n\n");
    test_decode_seed();
    test_bad_seeds();
    test_public_key();
    test_sign();

    printf("\n========================================\n");
    printf("Results: %d passed, %d failed\n", tests_passed, tests_failed);
    printf("========================================\n");
    return tests_failed > 0 ? 1 : 0;
}
