// QEMU spike: get an address over emulated Ethernet, connect to the
// nats-server on the host (10.0.2.2 from inside QEMU's user network),
// subscribe, publish to the same subject, and wait for the echo.
// Prints exactly one of SPIKE PASS or SPIKE FAIL <reason>.

#include <stdio.h>
#include <string.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "espidf_nats.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"

static volatile bool echoed = false;

static void on_echo(nats_msg_t msg) {
    if (msg.size == 5 && memcmp(msg.data, "hello", 5) == 0) {
        echoed = true;
    }
}

static void finish(const char* result) {
    printf("%s\n", result);
    fflush(stdout);
    vTaskDelay(pdMS_TO_TICKS(100));
    esp_restart();  // QEMU runs with -no-reboot, so this ends the run
}

extern "C" void app_main(void) {
    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    if (example_connect() != ESP_OK) finish("SPIKE FAIL network");

    NATS nats("10.0.2.2", 4222);
    if (!nats.connect()) finish("SPIKE FAIL connect");

    nats.subscribe("spike.echo", on_echo);
    nats.publish("spike.echo", "hello");

    for (int i = 0; i < 500 && !echoed; i++) {
        nats.process();
        vTaskDelay(pdMS_TO_TICKS(20));
    }
    finish(echoed ? "SPIKE PASS" : "SPIKE FAIL no echo");
}
