/**
 * Host-side unit tests for NATSNKeys (nkeys.h), against vectors made with
 * Go's github.com/nats-io/nkeys (v0.5.1): nkeys.EncodeSeed(PrefixByteUser, raw)
 * and the public key of each, and one seed from nkeys.CreateUser().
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

// Raw Ed25519 seeds and what Go's nkeys encodes them to.
struct SeedVector {
    const char* name;
    uint8_t raw[32];
    const char* seed;
    const char* pub;
};

static SeedVector vectors[3] = {
    {"bytes 0..31", {}, SEED, PUB},
    {"32 x 0xFF", {}, "SUAP777777777777777777777777777777777777777777777777775UUA",
     "UB3KCWJAISTOJ5IREZN4U45GATMQWBJJ2HPWAK7DBIM2SJLWMDI7LRYD"},
    {"(i*37+11) & 0xFF", {}, "SUAAWMCVPKP4J2IOGNMH3IWH5QITMW4AUXFO6FBZL2B2RTPSC46GDBQN2I",
     "UASMHJEU7IRJSYTGIS4WLKITFWTZZ7THCUP5YQW6MAGPBEEX3OBEPN24"},
};

static void fill_vectors() {
    for (int i = 0; i < 32; i++) {
        vectors[0].raw[i] = (uint8_t)i;
        vectors[1].raw[i] = 0xFF;
        vectors[2].raw[i] = (uint8_t)(i * 37 + 11);
    }
}

// From nkeys.CreateUser(): a seed nobody chose the bytes of.
static const char* GO_RANDOM_SEED = "SUAIPQNYL6KKPY3GEAEEAFCWSASWWFNCFH6MVLCFPTHXFINAYZSAJVUA6Q";
static const char* GO_RANDOM_PUB = "UDRKL6OZRDQLXIMP2W36YUV6OGQZLGJ2TGQOBFKHNDARX4O2ROK4BO75";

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

void test_encode_user_seed() {
    TEST("encode_user_seed: matches Go nkeys");
    for (auto& v : vectors) {
        char seed[NATSNKeys::KEY_BUF_SIZE], pub[NATSNKeys::KEY_BUF_SIZE];
        ASSERT(NATSNKeys::encode_user_seed(v.raw, seed, sizeof(seed)), v.name);
        ASSERT(strcmp(seed, v.seed) == 0, v.name);
        ASSERT(NATSNKeys::public_key(seed, pub, sizeof(pub)), v.name);
        ASSERT(strcmp(pub, v.pub) == 0, v.name);
    }
    PASS();
}

void test_encode_round_trip() {
    TEST("encode_user_seed: decode_seed gives the bytes back");
    for (auto& v : vectors) {
        uint8_t raw[32], prefix = 0;
        char seed[NATSNKeys::KEY_BUF_SIZE];
        ASSERT(NATSNKeys::decode_seed(v.seed, raw, &prefix), v.name);
        ASSERT(prefix == (20 << 3), "user prefix");
        ASSERT(memcmp(raw, v.raw, 32) == 0, v.name);
        ASSERT(NATSNKeys::encode_user_seed(raw, seed, sizeof(seed)), v.name);
        ASSERT(strcmp(seed, v.seed) == 0, v.name);
    }
    PASS();
}

void test_encode_refuses() {
    TEST("encode_user_seed: refuses a short buffer or NULL");
    char seed[NATSNKeys::KEY_BUF_SIZE];
    memset(seed, 'x', sizeof(seed));
    ASSERT(!NATSNKeys::encode_user_seed(vectors[0].raw, seed, NATSNKeys::KEY_BUF_SIZE - 1), "58 bytes");
    ASSERT(!NATSNKeys::encode_user_seed(vectors[0].raw, NULL, sizeof(seed)), "NULL out");
    ASSERT(!NATSNKeys::encode_user_seed(NULL, seed, sizeof(seed)), "NULL raw");
    PASS();
}

void test_go_random_seed() {
    TEST("public_key: a seed from nkeys.CreateUser()");
    char pub[NATSNKeys::KEY_BUF_SIZE];
    ASSERT(NATSNKeys::public_key(GO_RANDOM_SEED, pub, sizeof(pub)), "derives");
    ASSERT(strcmp(pub, GO_RANDOM_PUB) == 0, "public key");
    PASS();
}

void test_create_user_seed() {
    TEST("create_user_seed: a user seed that signs and verifies");
    char a[NATSNKeys::KEY_BUF_SIZE], b[NATSNKeys::KEY_BUF_SIZE], pub[NATSNKeys::KEY_BUF_SIZE];
    ASSERT(NATSNKeys::create_user_seed(a, sizeof(a)), "creates");
    ASSERT(NATSNKeys::create_user_seed(b, sizeof(b)), "creates a second");
    ASSERT(strlen(a) == 58 && strncmp(a, "SU", 2) == 0, "58 chars, SU...");
    ASSERT(strcmp(a, b) != 0, "two seeds differ");

    uint8_t raw[32], prefix = 0;
    ASSERT(NATSNKeys::decode_seed(a, raw, &prefix), "decodes, CRC holds");
    ASSERT(prefix == (20 << 3), "user prefix");
    ASSERT(NATSNKeys::public_key(a, pub, sizeof(pub)), "public key");
    ASSERT(strlen(pub) == 56 && pub[0] == 'U', "56 chars, U...");

    // The signature checks against the key derived from the raw seed.
    uint8_t pk[crypto_sign_PUBLICKEYBYTES], sk[crypto_sign_SECRETKEYBYTES], sig[64];
    crypto_sign_seed_keypair(pk, sk, raw);
    const char* nonce = "nonce-123";
    ASSERT(NATSNKeys::sign(a, (const uint8_t*)nonce, strlen(nonce), sig), "signs");
    ASSERT(crypto_sign_verify_detached(sig, (const uint8_t*)nonce, strlen(nonce), pk) == 0, "verifies");

    ASSERT(!NATSNKeys::create_user_seed(a, NATSNKeys::KEY_BUF_SIZE - 1), "short buffer");
    PASS();
}

int main() {
    printf("=== NATSNKeys Host Tests ===\n\n");
    fill_vectors();
    test_decode_seed();
    test_bad_seeds();
    test_public_key();
    test_sign();
    test_encode_user_seed();
    test_encode_round_trip();
    test_encode_refuses();
    test_go_random_seed();
    test_create_user_seed();

    printf("\n========================================\n");
    printf("Results: %d passed, %d failed\n", tests_passed, tests_failed);
    printf("========================================\n");
    return tests_failed > 0 ? 1 : 0;
}
