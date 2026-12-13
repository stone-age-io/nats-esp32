/**
 * Firmware updates over NATS
 *
 * The device watches one key in a KV bucket. The key holds the version the
 * device should run. When it differs from the running version, the device
 * downloads that version's image from an Object Store bucket into its other
 * OTA slot, and restarts into it. The new firmware marks itself valid once it
 * is connected to NATS again. If it never gets that far, the bootloader rolls
 * back at the next reset, and the device does not download that version
 * again.
 *
 * Set up once (see README.md):
 *
 *   nats kv add ota
 *   nats object add firmware
 *
 * Release version 1.1.0 (after setting PROJECT_VER in CMakeLists.txt and
 * building):
 *
 *   nats object put firmware build/nats-ota-example.bin \
 *       --name nats-ota-example-1.1.0.bin --chunk-size 16384
 *   nats kv put ota nats-ota-example 1.1.0
 */

#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/event_groups.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_app_desc.h"
#include "esp_ota_ops.h"
#include "nvs_flash.h"
#include "espidf_nats.h"
#include "espidf_nats/ota.h"

static const char* TAG = "ota_example";

#define WIFI_SSID     "YOUR_WIFI_SSID"
#define WIFI_PASS     "YOUR_WIFI_PASSWORD"
#define NATS_SERVER   "YOUR_NATS_SERVER_IP"
#define NATS_PORT     4222

#define KV_BUCKET     "ota"                 // the key: which version to run
#define OBJ_BUCKET    "firmware"            // the images
#define FW_NAME       "nats-ota-example"    // the key, and the images' name prefix

struct Version {
    char v[32];
};

static NATS* nats = NULL;
static QueueHandle_t wanted_q;              // the latest version the key holds
static EventGroupHandle_t wifi_events;
static const int WIFI_UP = BIT0;

// ============================================================================
// WiFi
// ============================================================================

static void wifi_event_handler(void*, esp_event_base_t base, int32_t id, void* data) {
    if (base == WIFI_EVENT && (id == WIFI_EVENT_STA_START || id == WIFI_EVENT_STA_DISCONNECTED)) {
        xEventGroupClearBits(wifi_events, WIFI_UP);
        esp_wifi_connect();
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t* e = (ip_event_got_ip_t*)data;
        ESP_LOGI(TAG, "WiFi up, IP " IPSTR, IP2STR(&e->ip_info.ip));
        xEventGroupSetBits(wifi_events, WIFI_UP);
    }
}

static void wifi_start(void) {
    wifi_events = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL));
    wifi_config_t wc = {};
    strcpy((char*)wc.sta.ssid, WIFI_SSID);
    strcpy((char*)wc.sta.password, WIFI_PASS);
    wc.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());
}

// ============================================================================
// Firmware updates
// ============================================================================

// A new image runs "pending verify" until it says it works. Here, working
// means connected to NATS: from there it can always be updated again.
static void mark_valid_if_new(void) {
    esp_ota_img_states_t state;
    if (esp_ota_get_state_partition(esp_ota_get_running_partition(), &state) == ESP_OK &&
        state == ESP_OTA_IMG_PENDING_VERIFY) {
        ESP_LOGI(TAG, "New firmware is connected: marking it valid");
        esp_ota_mark_app_valid_cancel_rollback();
    }
}

// The version the bootloader last rolled back from, or "". Not downloaded
// again, or a broken release would be installed over and over.
static void rolled_back_version(char* out, size_t len) {
    out[0] = '\0';
    const esp_partition_t* bad = esp_ota_get_last_invalid_partition();
    esp_app_desc_t desc;
    if (bad != NULL && esp_ota_get_partition_description(bad, &desc) == ESP_OK) {
        strlcpy(out, desc.version, len);
    }
}

// Downloads and installs one version; true once it will boot next. Waits
// while nats_ota_update works on the client task.
static bool install(const char* version) {
    char name[64];
    snprintf(name, sizeof(name), "%s-%s.bin", FW_NAME, version);
    ESP_LOGI(TAG, "Updating to %s (%s)", version, name);

    static bool ok;
    TaskHandle_t me = xTaskGetCurrentTaskHandle();
    for (;;) {
        bool started = nats_ota_update(*nats, OBJ_BUCKET, name,
            [me](nats_obj_result_t result, esp_err_t err, const char* why) {
                ok = result == NATS_OBJ_OK && err == ESP_OK;
                if (!ok) ESP_LOGE(TAG, "Update failed: %s, %s %s", NATSObject::result_string(result),
                                  esp_err_to_name(err), why);
                xTaskNotifyGive(me);
            },
            [](const nats_obj_info_t& info) {
                ESP_LOGI(TAG, "Downloading %llu bytes in %u chunks", (unsigned long long)info.size,
                         (unsigned)info.chunks);
                return true;
            });
        if (started) break;
        // Not connected, most likely: try again in a while.
        ESP_LOGW(TAG, "Cannot start the update yet: %s", nats->last_error_string());
        vTaskDelay(pdMS_TO_TICKS(5000));
    }
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
    return ok;
}

static void ota_task(void*) {
    const char* running = esp_app_get_description()->version;
    char rolled_back[32];
    rolled_back_version(rolled_back, sizeof(rolled_back));
    ESP_LOGI(TAG, "Running %s %s%s%s", FW_NAME, running,
             rolled_back[0] ? ", rolled back from " : "", rolled_back);

    xEventGroupWaitBits(wifi_events, WIFI_UP, false, true, portMAX_DELAY);

    nats = new NATS(NATS_SERVER, NATS_PORT);
    nats->on_connect = []() {
        ESP_LOGI(TAG, "Connected to NATS");
        mark_valid_if_new();
    };
    nats->on_disconnect = [](nats_disconnect_reason_t reason, const char* text) {
        ESP_LOGW(TAG, "Disconnected (%s) %s", NATS::disconnect_reason_string(reason), text);
    };

    // The mirror's callback runs on the client task: it only passes the
    // version on. This task does the update.
    nats->kv_mirror(KV_BUCKET, FW_NAME, [](const nats_kv_entry_t& e) {
        Version w = {};
        if (e.op == NATS_KV_PUT) {
            size_t n = e.size < sizeof(w.v) - 1 ? e.size : sizeof(w.v) - 1;
            memcpy(w.v, e.value, n);
        }
        xQueueOverwrite(wanted_q, &w);
    });

    // Returns at once; the client keeps trying until the server is there.
    nats->connect(0);

    char failed[32] = "";               // the last version that would not install
    Version w;
    while (true) {
        xQueueReceive(wanted_q, &w, portMAX_DELAY);
        if (w.v[0] == '\0' || strcmp(w.v, running) == 0 || strcmp(w.v, failed) == 0) continue;
        if (strcmp(w.v, rolled_back) == 0) {
            ESP_LOGW(TAG, "Version %s was rolled back: not installing it again", w.v);
            continue;
        }
        if (install(w.v)) {
            ESP_LOGI(TAG, "Installed %s: restarting", w.v);
            esp_restart();
        }
        strlcpy(failed, w.v, sizeof(failed));
    }
}

extern "C" void app_main(void) {
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);
    wanted_q = xQueueCreate(1, sizeof(Version));
    wifi_start();
    xTaskCreate(ota_task, "ota", 8192, NULL, 5, NULL);
}
