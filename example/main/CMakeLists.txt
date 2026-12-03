idf_component_register(
    SRCS "main.cpp"
    INCLUDE_DIRS "."
    REQUIRES nats-esp32 nvs_flash esp_wifi
)
# Note: esp_websocket_client is auto-detected by the nats-esp32 component
# If available, CONFIG_ESP_WEBSOCKET_CLIENT_ENABLE is automatically defined
