idf_component_register(
    SRCS "main.cpp"
    INCLUDE_DIRS "."
    REQUIRES nats-esp32 nvs_flash esp_wifi app_update esp_app_format
)
