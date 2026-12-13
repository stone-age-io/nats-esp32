CXX = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -I../../include -I. -Ifake_esp_idf -DHOST_TEST -g
LDFLAGS = -lcjson

.PHONY: all clean test

all: test_utils test_parsers test_headers test_nkeys test_object

FAKE_HEADERS = $(wildcard fake_esp_idf/*.h fake_esp_idf/**/*.h)

test_utils: test_utils.cpp $(FAKE_HEADERS)
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDFLAGS)

test_parsers: test_parsers.cpp $(FAKE_HEADERS)
	$(CXX) $(CXXFLAGS) $< -o $@ $(LDFLAGS)

test_headers: test_headers.cpp ../../include/espidf_nats/headers.h
	$(CXX) $(CXXFLAGS) $< -o $@

MONOCYPHER = $(wildcard ../../src/monocypher/*)

nats_ed25519.o: ../../src/nats_ed25519.cpp $(MONOCYPHER)
	$(CXX) $(CXXFLAGS) -c $< -o $@

monocypher.o: ../../src/monocypher.cpp $(MONOCYPHER)
	$(CXX) $(CXXFLAGS) -c $< -o $@

# libsodium only to check our Ed25519 against; the library does not use it.
test_nkeys: test_nkeys.cpp rfc8032_vectors.h nats_ed25519.o monocypher.o ../../include/espidf_nats/nkeys.h ../../include/espidf_nats/ed25519.h $(FAKE_HEADERS)
	$(CXX) $(CXXFLAGS) $< nats_ed25519.o monocypher.o -o $@ -lsodium

test_object: test_object.cpp ../../include/espidf_nats/object.h $(FAKE_HEADERS)
	$(CXX) $(CXXFLAGS) $< -o $@ -lcjson

test: test_utils test_parsers test_headers test_nkeys test_object
	@echo ""
	@echo "=== Running test_utils ==="
	./test_utils
	@echo ""
	@echo "=== Running test_parsers ==="
	./test_parsers
	@echo ""
	@echo "=== Running test_headers ==="
	./test_headers
	@echo ""
	@echo "=== Running test_nkeys ==="
	./test_nkeys
	@echo ""
	@echo "=== Running test_object ==="
	./test_object
	@echo ""
	@echo "All tests complete."

clean:
	rm -f test_utils test_parsers test_headers test_nkeys test_object nats_ed25519.o monocypher.o
