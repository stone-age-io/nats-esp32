#ifndef ESPIDF_NATS_OTA_H
#define ESPIDF_NATS_OTA_H

/**
 * @file ota.h
 * @brief Firmware update from a NATS Object Store
 *
 * nats_ota_update() reads an app image with obj_get() and writes it, chunk by
 * chunk, into the next OTA partition, then makes that the boot partition. It
 * does not reboot: the application chooses when. Upload the image with small
 * chunks (see obj_get()):
 *
 *   nats object put firmware build/app.bin --name app-1.4.2.bin --chunk-size 16384
 *
 * The partition table needs two OTA slots (CONFIG_PARTITION_TABLE_TWO_OTA or
 * your own). With CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE, the new image must
 * call esp_ota_mark_app_valid_cancel_rollback() once it knows it works (once
 * it is connected to NATS again, say), or the next reset rolls it back.
 */

#include <memory>
#include <string>
#include <esp_ota_ops.h>
#include "nats_client.h"

/**
 * Downloads object `name` from `bucket` into the next OTA partition and makes
 * that the boot partition. on_info (optional) sees the object's info first,
 * its metadata say; false skips it. on_done runs once: installed when result
 * is NATS_OBJ_OK and err is ESP_OK. Otherwise nothing changed: the partition
 * written to is not bootable. err is the failing esp_ota call's error, or
 * ESP_FAIL when the download failed (result says how).
 *
 * The flash is erased as the data comes (OTA_WITH_SEQUENTIAL_WRITES), on the
 * client task, so a long erase does not hold up the connection. False, with
 * on_done never called, if it could not start.
 */
inline bool nats_ota_update(NATS& nats, const char* bucket, const char* name,
                            std::function<void(nats_obj_result_t result, esp_err_t err, const char* why)> on_done,
                            std::function<bool(const nats_obj_info_t&)> on_info = nullptr) {
    if (!on_done) return false;
    struct State {
        const esp_partition_t* part = NULL;
        esp_ota_handle_t handle = 0;
        bool begun = false;
        esp_err_t err = ESP_OK;
        std::string why;
    };
    std::shared_ptr<State> st = std::make_shared<State>();

    return nats.obj_get(bucket, name,
        [st, on_info](const nats_obj_info_t& info) {
            if (on_info && !on_info(info)) return false;
            st->part = esp_ota_get_next_update_partition(NULL);
            if (st->part == NULL) {
                st->err = ESP_ERR_NOT_FOUND;
                st->why = "no OTA partition to write to";
                return false;
            }
            if (info.size > st->part->size) {
                st->err = ESP_ERR_INVALID_SIZE;
                st->why = "the image is bigger than the OTA partition";
                return false;
            }
            esp_err_t e = esp_ota_begin(st->part, OTA_WITH_SEQUENTIAL_WRITES, &st->handle);
            if (e != ESP_OK) {
                st->err = e;
                st->why = "esp_ota_begin failed";
                return false;
            }
            st->begun = true;
            return true;
        },
        [st](const uint8_t* data, size_t len) {
            esp_err_t e = esp_ota_write(st->handle, data, len);
            if (e != ESP_OK) {
                st->err = e;
                st->why = "esp_ota_write failed";
                return false;
            }
            return true;
        },
        [st, on_done](nats_obj_result_t result, const char* why) {
            if (result == NATS_OBJ_OK && st->begun) {
                st->begun = false;
                // esp_ota_end checks the image (and its signature, with
                // signed apps), and frees the handle either way.
                esp_err_t e = esp_ota_end(st->handle);
                if (e != ESP_OK) {
                    on_done(result, e, e == ESP_ERR_OTA_VALIDATE_FAILED ? "not a valid app image" : "esp_ota_end failed");
                    return;
                }
                e = esp_ota_set_boot_partition(st->part);
                on_done(result, e, e == ESP_OK ? "" : "esp_ota_set_boot_partition failed");
                return;
            }
            if (st->begun) {
                st->begun = false;
                esp_ota_abort(st->handle);
            }
            if (st->err != ESP_OK) on_done(result, st->err, st->why.c_str());
            else on_done(result, result == NATS_OBJ_OK ? ESP_ERR_INVALID_SIZE : ESP_FAIL,
                         result == NATS_OBJ_OK ? "empty object" : why);
        });
}

#endif  // ESPIDF_NATS_OTA_H
