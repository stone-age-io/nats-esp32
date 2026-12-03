cmake_minimum_required(VERSION 3.10)

# Check if esp_websocket_client component is available
# Note: Managed components use namespace prefix (espressif__esp_websocket_client)
# while built-in components use plain name (esp_websocket_client)
idf_build_get_property(build_components BUILD_COMPONENTS)
if("esp_websocket_client" IN_LIST build_components)
    set(WEBSOCKET_AVAILABLE TRUE)
    set(OPTIONAL_REQUIRES esp_websocket_client)
elseif("espressif__esp_websocket_client" IN_LIST build_components)
    set(WEBSOCKET_AVAILABLE TRUE)
    set(OPTIONAL_REQUIRES espressif__esp_websocket_client)
else()
    set(WEBSOCKET_AVAILABLE FALSE)
    set(OPTIONAL_REQUIRES "")
endif()

# cJSON: ESP-IDF <6.0 ships it as a built-in component named `json`; v6.0+
# moved it to the component registry as `espressif/cjson`.
# Choose by version, not by BUILD_COMPONENTS: requirements are resolved
# before that list is complete, so an IN_LIST check never adds `json`.
# On v6.0+ the manifest public espressif/cjson dependency adds it.
if(IDF_VERSION_MAJOR LESS 6)
    set(CJSON_REQUIRES json)
else()
    set(CJSON_REQUIRES "")
endif()

idf_component_register(
    INCLUDE_DIRS include
    REQUIRES mbedtls lwip ${CJSON_REQUIRES} ${OPTIONAL_REQUIRES}
)

# Define CONFIG_ESP_WEBSOCKET_CLIENT_ENABLE if WebSocket component is available
if(WEBSOCKET_AVAILABLE)
    target_compile_definitions(${COMPONENT_LIB} INTERFACE CONFIG_ESP_WEBSOCKET_CLIENT_ENABLE=1)
    message(STATUS "nats-esp32: WebSocket support ENABLED (esp_websocket_client found)")
else()
    message(STATUS "nats-esp32: WebSocket support DISABLED (esp_websocket_client not found)")
endif()
