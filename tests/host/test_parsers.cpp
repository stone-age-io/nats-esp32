/**
 * Host-side unit tests for NATSParsers (typed response parsers)
 *
 * Tests parse_pub_ack, is_error_response, api_err_code and parse_ack_subject
 *
 * Compile: cd tests/host && make test_parsers
 */

// Include the actual library headers (fake ESP-IDF headers in fake_esp_idf/)
#include "espidf_nats/types.h"
#include "espidf_nats/parsers.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <cstdlib>

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) printf("  TEST: %-50s ", name)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)
#define FAIL(msg) do { tests_failed++; printf("FAIL: %s\n", msg); } while(0)
#define ASSERT(cond, msg) do { if (!(cond)) { FAIL(msg); return; } } while(0)

// ===== parse_pub_ack Tests =====

void test_pub_ack_success() {
    TEST("parse_pub_ack: valid ACK");
    const char* json = R"({"stream":"test-stream","seq":42,"duplicate":false})";
    const char* stream = NULL;
    uint64_t seq = 0;
    bool dup = true;
    const char* error = NULL;

    bool ok = NATSParsers::parse_pub_ack(json, strlen(json), &stream, &seq, &dup, &error);
    ASSERT(ok, "should succeed");
    ASSERT(stream != NULL, "stream not null");
    ASSERT(strcmp(stream, "test-stream") == 0, "stream name matches");
    ASSERT(seq == 42, "sequence number");
    ASSERT(dup == false, "not duplicate");

    free((void*)stream);
    PASS();
}

void test_pub_ack_duplicate() {
    TEST("parse_pub_ack: duplicate message");
    const char* json = R"({"stream":"mystream","seq":100,"duplicate":true})";
    const char* stream = NULL;
    uint64_t seq = 0;
    bool dup = false;
    const char* error = NULL;

    bool ok = NATSParsers::parse_pub_ack(json, strlen(json), &stream, &seq, &dup, &error);
    ASSERT(ok, "should succeed");
    ASSERT(seq == 100, "seq");
    ASSERT(dup == true, "should be duplicate");

    free((void*)stream);
    PASS();
}

void test_pub_ack_large_seq() {
    TEST("parse_pub_ack: large sequence number");
    const char* json = R"({"stream":"s","seq":9007199254740992})";
    const char* stream = NULL;
    uint64_t seq = 0;
    bool dup = false;
    const char* error = NULL;

    bool ok = NATSParsers::parse_pub_ack(json, strlen(json), &stream, &seq, &dup, &error);
    ASSERT(ok, "should succeed");
    // 2^53 = 9007199254740992 is at the edge of double precision
    ASSERT(seq > 0, "seq should be non-zero");

    free((void*)stream);
    PASS();
}

void test_pub_ack_error_response() {
    TEST("parse_pub_ack: error response");
    const char* json = R"({"error":{"code":400,"description":"bad request"}})";
    const char* stream = NULL;
    uint64_t seq = 0;
    bool dup = false;
    const char* error = NULL;

    bool ok = NATSParsers::parse_pub_ack(json, strlen(json), &stream, &seq, &dup, &error);
    ASSERT(!ok, "should fail for error response");
    ASSERT(error != NULL, "error desc not null");
    ASSERT(strcmp(error, "bad request") == 0, "error message matches");

    free((void*)error);
    PASS();
}

void test_pub_ack_error_no_description() {
    TEST("parse_pub_ack: error without description");
    const char* json = R"({"error":{"code":503}})";
    const char* error = NULL;

    bool ok = NATSParsers::parse_pub_ack(json, strlen(json), NULL, NULL, NULL, &error);
    ASSERT(!ok, "should fail");
    ASSERT(error != NULL, "should have fallback error");
    ASSERT(strcmp(error, "Unknown error") == 0, "fallback message");

    free((void*)error);
    PASS();
}

void test_pub_ack_invalid_json() {
    TEST("parse_pub_ack: invalid JSON");
    const char* json = "not json at all {{{";
    bool ok = NATSParsers::parse_pub_ack(json, strlen(json), NULL, NULL, NULL, NULL);
    ASSERT(!ok, "should fail on invalid JSON");
    PASS();
}

void test_pub_ack_null_input() {
    TEST("parse_pub_ack: NULL and empty input");
    ASSERT(!NATSParsers::parse_pub_ack(NULL, 0, NULL, NULL, NULL, NULL), "NULL data");
    ASSERT(!NATSParsers::parse_pub_ack("", 0, NULL, NULL, NULL, NULL), "zero size");
    ASSERT(!NATSParsers::parse_pub_ack("x", -1, NULL, NULL, NULL, NULL), "negative size");
    PASS();
}

void test_pub_ack_null_outputs() {
    TEST("parse_pub_ack: NULL output params (no crash)");
    const char* json = R"({"stream":"s","seq":1})";
    bool ok = NATSParsers::parse_pub_ack(json, strlen(json), NULL, NULL, NULL, NULL);
    ASSERT(ok, "should succeed even with all NULL outputs");
    PASS();
}

void test_pub_ack_minimal_json() {
    TEST("parse_pub_ack: minimal JSON (empty object)");
    const char* json = "{}";
    const char* stream = NULL;
    uint64_t seq = 0;
    bool ok = NATSParsers::parse_pub_ack(json, strlen(json), &stream, &seq, NULL, NULL);
    // No error field, but also no stream/seq — implementation may return true or false
    // The key thing is it doesn't crash
    (void)ok;
    if (stream) free((void*)stream);
    PASS();
}

// ===== is_error_response Tests =====

void test_is_error_yes() {
    TEST("is_error_response: error present");
    const char* json = R"({"error":{"code":404,"description":"stream not found"}})";
    int code = 0;
    const char* desc = NULL;

    bool is_err = NATSParsers::is_error_response(json, strlen(json), &code, &desc);
    ASSERT(is_err, "should be error");
    ASSERT(code == 404, "error code");
    ASSERT(desc != NULL && strcmp(desc, "stream not found") == 0, "error desc");

    free((void*)desc);
    PASS();
}

void test_is_error_no() {
    TEST("is_error_response: success response");
    const char* json = R"({"stream":"test","seq":1})";
    int code = 999;
    const char* desc = (const char*)0xDEAD;

    bool is_err = NATSParsers::is_error_response(json, strlen(json), &code, &desc);
    ASSERT(!is_err, "should not be error");
    ASSERT(code == 0, "code zeroed on non-error");
    ASSERT(desc == NULL, "desc NULL on non-error");
    PASS();
}

void test_is_error_null_outputs() {
    TEST("is_error_response: NULL output params");
    const char* json = R"({"error":{"code":500}})";
    bool is_err = NATSParsers::is_error_response(json, strlen(json), NULL, NULL);
    ASSERT(is_err, "should detect error even with NULL outputs");
    PASS();
}

void test_is_error_null_input() {
    TEST("is_error_response: NULL input");
    ASSERT(!NATSParsers::is_error_response(NULL, 0, NULL, NULL), "NULL");
    ASSERT(!NATSParsers::is_error_response("", 0, NULL, NULL), "empty");
    PASS();
}

void test_is_error_invalid_json() {
    TEST("is_error_response: invalid JSON");
    ASSERT(!NATSParsers::is_error_response("{bad", 4, NULL, NULL), "invalid JSON");
    PASS();
}

void test_is_error_nested_error_key() {
    TEST("is_error_response: error key in nested object");
    // Only top-level "error" should count
    const char* json = R"({"data":{"error":"not a real error"},"stream":"s"})";
    bool is_err = NATSParsers::is_error_response(json, strlen(json), NULL, NULL);
    ASSERT(!is_err, "nested error key should not trigger");
    PASS();
}

// ===== Main =====

// ===== parse_ack_subject Tests =====

void test_ack_subject_v1() {
    TEST("parse_ack_subject: $JS.ACK.<stream>... (9 tokens)");
    uint64_t sseq = 0, cseq = 0, pending = 9;
    bool ok = NATSParsers::parse_ack_subject("$JS.ACK.KV_cfg.c1.1.42.7.1765500000000000000.0",
                                             &sseq, &cseq, &pending);
    ASSERT(ok, "should parse");
    ASSERT(sseq == 42, "stream sequence");
    ASSERT(cseq == 7, "consumer sequence");
    ASSERT(pending == 0, "pending");
    PASS();
}

void test_ack_subject_v2() {
    TEST("parse_ack_subject: with domain and account (12 tokens)");
    uint64_t sseq = 0, cseq = 0, pending = 0;
    bool ok = NATSParsers::parse_ack_subject(
        "$JS.ACK.hub.ACCHASH.KV_cfg.c1.1.5000000000.3.1765500000000000000.12.tok",
        &sseq, &cseq, &pending);
    ASSERT(ok, "should parse");
    ASSERT(sseq == 5000000000ULL, "stream sequence above 32 bits");
    ASSERT(cseq == 3, "consumer sequence");
    ASSERT(pending == 12, "pending");
    PASS();
}

void test_ack_subject_bad() {
    TEST("parse_ack_subject: refuses what is not one");
    uint64_t v = 0;
    ASSERT(!NATSParsers::parse_ack_subject(NULL, &v, &v, &v), "NULL");
    ASSERT(!NATSParsers::parse_ack_subject("", &v, &v, &v), "empty");
    ASSERT(!NATSParsers::parse_ack_subject("_INBOX.abc", &v, &v, &v), "an inbox");
    ASSERT(!NATSParsers::parse_ack_subject("$JS.ACK.S.C.1.2.3.4", &v, &v, &v), "8 tokens");
    ASSERT(!NATSParsers::parse_ack_subject("$JS.ACK.S.C.1.x.3.4.0", &v, &v, &v), "not a number");
    ASSERT(!NATSParsers::parse_ack_subject("$JS.ACK.S.C.1..3.4.0", &v, &v, &v), "empty token");
    ASSERT(!NATSParsers::parse_ack_subject("$JS.ACK.S.C.1.2.3.4.0.5", &v, &v, &v), "10 tokens");
    PASS();
}

// ===== api_err_code Tests =====

void test_api_err_code() {
    TEST("api_err_code: wrong last sequence, success, junk");
    const char* refused = R"({"error":{"code":400,"err_code":10071,"description":"wrong last sequence: 5"}})";
    ASSERT(NATSParsers::api_err_code(refused, strlen(refused)) == NATS_JS_ERR_WRONG_LAST_SEQUENCE, "err_code");
    const char* ok = R"({"stream":"KV_cfg","seq":6})";
    ASSERT(NATSParsers::api_err_code(ok, strlen(ok)) == 0, "success is 0");
    const char* no_err_code = R"({"error":{"code":503}})";
    ASSERT(NATSParsers::api_err_code(no_err_code, strlen(no_err_code)) == 0, "no err_code is 0");
    ASSERT(NATSParsers::api_err_code("not json", 8) == 0, "junk is 0");
    ASSERT(NATSParsers::api_err_code(NULL, 0) == 0, "NULL is 0");
    PASS();
}

int main() {
    printf("=== NATSParsers Host Tests ===\n\n");

    printf("--- parse_pub_ack ---\n");
    test_pub_ack_success();
    test_pub_ack_duplicate();
    test_pub_ack_large_seq();
    test_pub_ack_error_response();
    test_pub_ack_error_no_description();
    test_pub_ack_invalid_json();
    test_pub_ack_null_input();
    test_pub_ack_null_outputs();
    test_pub_ack_minimal_json();

    printf("\n--- is_error_response ---\n");
    test_is_error_yes();
    test_is_error_no();
    test_is_error_null_outputs();
    test_is_error_null_input();
    test_is_error_invalid_json();
    test_is_error_nested_error_key();

    printf("\n--- api_err_code ---\n");
    test_api_err_code();

    printf("\n--- parse_ack_subject ---\n");
    test_ack_subject_v1();
    test_ack_subject_v2();
    test_ack_subject_bad();

    printf("\n========================================\n");
    printf("Results: %d passed, %d failed\n", tests_passed, tests_failed);
    printf("========================================\n");
    return tests_failed > 0 ? 1 : 0;
}
