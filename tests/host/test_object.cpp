/**
 * Host tests for object.h: name encoding, digest decoding, object info
 *
 * Compile: cd tests/host && make test_object
 */

#include "espidf_nats/object.h"

#include <cstdio>
#include <cstring>

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) printf("  %-55s ", name)
#define PASS() do { printf("PASS\n"); tests_passed++; } while (0)
#define ASSERT(cond, msg) do { if (!(cond)) { printf("FAIL: %s\n", msg); tests_failed++; return; } } while (0)

void test_encode_name() {
    TEST("encode_name: as Go's base64.URLEncoding");
    ASSERT(NATSObject::encode_name("fw.bin") == "ZncuYmlu", "fw.bin");
    ASSERT(NATSObject::encode_name("ab") == "YWI=", "padded");
    ASSERT(NATSObject::encode_name("\xfb\xff") == "-_8=", "URL alphabet");
    ASSERT(NATSObject::encode_name("") == "", "empty");
    PASS();
}

void test_decode_digest() {
    TEST("decode_digest: SHA-256 of nothing, padded or not");
    static const uint8_t empty_sha[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
        0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55};
    uint8_t out[32];
    ASSERT(NATSObject::decode_digest("SHA-256=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU=", out), "padded");
    ASSERT(memcmp(out, empty_sha, 32) == 0, "padded bytes");
    ASSERT(NATSObject::decode_digest("SHA-256=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU", out), "unpadded");
    ASSERT(memcmp(out, empty_sha, 32) == 0, "unpadded bytes");
    ASSERT(!NATSObject::decode_digest("MD5=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU=", out), "other digest");
    ASSERT(!NATSObject::decode_digest("SHA-256=YWI=", out), "too short");
    ASSERT(!NATSObject::decode_digest("SHA-256=", out), "empty");
    PASS();
}

void test_parse_info() {
    TEST("parse_info: an object");
    const char* json = R"({"name":"app.bin","bucket":"firmware","nuid":"Y8i7Wbk0nTNqyGcBmT0RS5","size":100000,)"
                       R"("chunks":7,"digest":"SHA-256=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU=",)"
                       R"("metadata":{"version":"1.4.2"},"options":{"max_chunk_size":16384}})";
    nats_obj_info_t i;
    ASSERT(NATSObject::parse_info(json, strlen(json), &i), "parses");
    ASSERT(i.name == "app.bin" && i.bucket == "firmware" && i.nuid == "Y8i7Wbk0nTNqyGcBmT0RS5", "names");
    ASSERT(i.size == 100000 && i.chunks == 7 && !i.deleted && !i.is_link(), "numbers");
    ASSERT(i.metadata["version"] == "1.4.2", "metadata");
    PASS();
}

void test_parse_info_link_and_deleted() {
    TEST("parse_info: a link, a deleted object, junk");
    const char* link = R"({"name":"latest","bucket":"firmware","nuid":"x","options":{"link":{"bucket":"firmware","name":"app.bin"}}})";
    nats_obj_info_t i;
    ASSERT(NATSObject::parse_info(link, strlen(link), &i), "link parses");
    ASSERT(i.is_link() && i.link_bucket == "firmware" && i.link_name == "app.bin", "link target");
    const char* del = R"({"name":"old.bin","bucket":"firmware","deleted":true})";
    ASSERT(NATSObject::parse_info(del, strlen(del), &i) && i.deleted, "deleted");
    const char* no_nuid = R"({"name":"x.bin","bucket":"firmware","size":3,"chunks":1})";
    ASSERT(!NATSObject::parse_info(no_nuid, strlen(no_nuid), &i), "no nuid");
    ASSERT(!NATSObject::parse_info("junk", 4, &i), "junk");
    PASS();
}

int main() {
    printf("=== NATSObject Host Tests ===\n\n");
    test_encode_name();
    test_decode_digest();
    test_parse_info();
    test_parse_info_link_and_deleted();
    printf("\nResults: %d passed, %d failed\n", tests_passed, tests_failed);
    return tests_failed > 0 ? 1 : 0;
}
