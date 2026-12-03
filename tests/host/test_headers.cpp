/**
 * Host-side unit tests for NATSHeaders (headers.h)
 *
 * Compile: cd tests/host && make test_headers
 */

#include "espidf_nats/headers.h"

#include <cstdio>
#include <cstring>

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) printf("  TEST: %-50s ", name)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)
#define FAIL(msg) do { tests_failed++; printf("FAIL: %s\n", msg); } while(0)
#define ASSERT(cond, msg) do { if (!(cond)) { FAIL(msg); return; } } while(0)

void test_build_plain() {
    TEST("build: no headers");
    NATSHeaders h;
    ASSERT(strcmp(h.c_str(), "NATS/1.0\r\n\r\n") == 0, "empty block");
    ASSERT(h.ok(), "ok");
    PASS();
}

void test_build_lines() {
    TEST("build: two headers");
    NATSHeaders h;
    ASSERT(h.add("Nats-Msg-Id", "abc"), "add 1");
    ASSERT(h.add("X-Thing", "a value"), "add 2");
    ASSERT(strcmp(h.c_str(), "NATS/1.0\r\nNats-Msg-Id: abc\r\nX-Thing: a value\r\n\r\n") == 0, "block");
    PASS();
}

void test_build_status() {
    TEST("build: status and description");
    NATSHeaders a(503, "No Responders");
    ASSERT(strcmp(a.c_str(), "NATS/1.0 503 No Responders\r\n\r\n") == 0, "with description");
    NATSHeaders b(408);
    ASSERT(strcmp(b.c_str(), "NATS/1.0 408\r\n\r\n") == 0, "status only");
    PASS();
}

void test_build_rejects() {
    TEST("build: rejects bad names and values");
    NATSHeaders h;
    ASSERT(!h.add("", "v"), "empty name");
    ASSERT(!h.add("A:B", "v"), "colon in name");
    ASSERT(!h.add("A B", "v"), "space in name");
    ASSERT(!h.add("A", "x\r\nInjected: yes"), "CRLF in value");
    ASSERT(!h.add(NULL, "v"), "NULL name");
    ASSERT(strcmp(h.c_str(), "NATS/1.0\r\n\r\n") == 0, "unchanged");
    ASSERT(h.ok(), "rejection is not overflow");
    PASS();
}

void test_build_overflow() {
    TEST("build: overflow keeps a valid block");
    NATSHeaders h;
    char big[NATS_HEADERS_MAX];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    ASSERT(h.add("Small", "1"), "small fits");
    ASSERT(!h.add("Big", big), "big refused");
    ASSERT(!h.ok(), "not ok after overflow");
    ASSERT(strcmp(h.c_str(), "NATS/1.0\r\nSmall: 1\r\n\r\n") == 0, "still well formed");
    PASS();
}

void test_round_trip() {
    TEST("build then get");
    NATSHeaders h;
    h.add("Nats-Msg-Id", "order-123");
    char out[32];
    ASSERT(NATSHeaders::get(h.c_str(), strlen(h.c_str()), "nats-msg-id", out, sizeof(out)), "found");
    ASSERT(strcmp(out, "order-123") == 0, "value");
    PASS();
}

void test_get() {
    TEST("get: first match, trimmed, case-insensitive");
    const char* b = "NATS/1.0\r\nA: one\r\nKey:   spaced  \r\nkey: second\r\n\r\n";
    char out[32];
    ASSERT(NATSHeaders::get(b, strlen(b), "KEY", out, sizeof(out)), "found");
    ASSERT(strcmp(out, "spaced") == 0, "first match, trimmed");
    ASSERT(!NATSHeaders::get(b, strlen(b), "Ke", out, sizeof(out)), "prefix of a name is not a match");
    ASSERT(!NATSHeaders::get(b, strlen(b), "Missing", out, sizeof(out)), "absent");
    ASSERT(out[0] == '\0', "out empty when absent");
    PASS();
}

void test_get_small_buffer() {
    TEST("get: value too long for out");
    const char* b = "NATS/1.0\r\nA: 123456\r\n\r\n";
    char out[4];
    ASSERT(!NATSHeaders::get(b, strlen(b), "A", out, sizeof(out)), "refused");
    ASSERT(out[0] == '\0', "out empty");
    PASS();
}

void test_get_not_null_terminated() {
    TEST("get: respects block_len");
    const char b[] = "NATS/1.0\r\nA: 1\r\n\r\nB: 2";  // B is past the length given
    char out[8];
    ASSERT(!NATSHeaders::get(b, 18, "B", out, sizeof(out)), "B is outside the block");
    ASSERT(NATSHeaders::get(b, 18, "A", out, sizeof(out)) && strcmp(out, "1") == 0, "A inside");
    PASS();
}

void test_status_and_description() {
    TEST("status and description");
    const char* b = "NATS/1.0 503 No Responders\r\n\r\n";
    char d[32];
    ASSERT(NATSHeaders::status(b, strlen(b)) == 503, "503");
    ASSERT(NATSHeaders::description(b, strlen(b), d, sizeof(d)), "has description");
    ASSERT(strcmp(d, "No Responders") == 0, "description");
    const char* c = "NATS/1.0 100\r\n\r\n";
    ASSERT(NATSHeaders::status(c, strlen(c)) == 100, "100");
    ASSERT(!NATSHeaders::description(c, strlen(c), d, sizeof(d)) && d[0] == '\0', "no description");
    const char* p = "NATS/1.0\r\nA: 1\r\n\r\n";
    ASSERT(NATSHeaders::status(p, strlen(p)) == 0, "no status");
    ASSERT(NATSHeaders::status(NULL, 0) == 0, "NULL");
    ASSERT(NATSHeaders::status("NATS/1.0 5x3", 12) == 0, "not digits");
    PASS();
}

int main() {
    printf("=== NATSHeaders Host Tests ===\n\n");
    test_build_plain();
    test_build_lines();
    test_build_status();
    test_build_rejects();
    test_build_overflow();
    test_round_trip();
    test_get();
    test_get_small_buffer();
    test_get_not_null_terminated();
    test_status_and_description();

    printf("\n========================================\n");
    printf("Results: %d passed, %d failed\n", tests_passed, tests_failed);
    printf("========================================\n");
    return tests_failed > 0 ? 1 : 0;
}
