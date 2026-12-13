cmake_minimum_required(VERSION 3.10)

# Headers, plus the Ed25519 that nkeys.h signs with: a vendored Monocypher
# (src/monocypher/README.md), compiled by two small .cpp files. The
# manifest (idf_component.yml) declares esp_websocket_client and, on ESP-IDF
# 6.0+, espressif/cjson as public dependencies, so anything that includes
# these headers gets their include paths too. app_update is for ota.h
# (esp_ota_ops.h); esp_hw_support for esp_random.h (nkeys.h).
#
# Do not choose requirements with `IN_LIST BUILD_COMPONENTS`: requirements are
# resolved before that list is complete, so the check never matches.

# cJSON: built in as `json` up to ESP-IDF 5.x; from 6.0 the manifest adds it.
if(IDF_VERSION_MAJOR LESS 6)
    set(CJSON_REQUIRES json)
else()
    set(CJSON_REQUIRES "")
endif()

idf_component_register(
    SRCS src/nats_ed25519.cpp src/monocypher.cpp
    INCLUDE_DIRS include
    REQUIRES mbedtls lwip app_update esp_hw_support ${CJSON_REQUIRES}
)
