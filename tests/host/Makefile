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

test_nkeys: test_nkeys.cpp ../../include/espidf_nats/nkeys.h
	$(CXX) $(CXXFLAGS) $< -o $@ -lsodium

test_object: test_object.cpp ../../include/espidf_nats/object.h $(FAKE_HEADERS)
	$(CXX) $(CXXFLAGS) $< -o $@ -lcjson -lsodium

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
	rm -f test_utils test_parsers test_headers test_nkeys test_object
