idf_component_register(
    SRCS "main.cpp"
    REQUIRES nats-esp32 protocol_examples_common nvs_flash esp_netif esp_event
             esp_driver_uart vfs mbedtls lwip
)
