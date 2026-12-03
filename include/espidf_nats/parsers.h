/**
 * @file parsers.h
 * @brief Typed response parsers for JetStream
 *
 * Helper functions to parse raw NATS message payloads into typed structs.
 * Uses cJSON (included with ESP-IDF) for robust JSON parsing.
 *
 * @note Numeric fields are parsed via cJSON's double representation.
 *       Values above 2^53 (e.g., very large sequence numbers or nanosecond
 *       timestamps) may lose integer precision. This is acceptable for
 *       ESP32 use cases where such values are rare.
 */

#ifndef ESPIDF_NATS_PARSERS_H
#define ESPIDF_NATS_PARSERS_H

#include <cJSON.h>
#include <string.h>
#include <stdlib.h>
#include <esp_log.h>
#include "types.h"

namespace NATSParsers {

    static const char* TAG = "nats_parsers";

    /**
     * Parse a JetStream publish ACK response
     *
     * Expected JSON: {"stream":"name","seq":123,"duplicate":false}
     * Error JSON: {"error":{"code":400,"description":"..."}}
     *
     * @param data Raw message data (JSON string)
     * @param size Size of data
     * @param stream Output: stream name (caller must free)
     * @param seq Output: sequence number
     * @param duplicate Output: whether this was a duplicate (deduplication)
     * @param error_desc Output: error description if failed (caller must free)
     * @return true if ACK parsed successfully, false if error response or parse failure
     */
    inline bool parse_pub_ack(const char* data, int size,
                              const char** stream, uint64_t* seq,
                              bool* duplicate, const char** error_desc) {
        if (data == NULL || size <= 0) return false;

        // Ensure null-terminated for cJSON
        char* json_str = (char*)malloc(size + 1);
        if (json_str == NULL) return false;
        memcpy(json_str, data, size);
        json_str[size] = '\0';

        cJSON* root = cJSON_Parse(json_str);
        free(json_str);
        if (root == NULL) {
            ESP_LOGW(TAG, "Failed to parse pub ACK JSON");
            return false;
        }

        // Check for error response
        cJSON* error_obj = cJSON_GetObjectItemCaseSensitive(root, "error");
        if (error_obj != NULL) {
            if (error_desc != NULL) {
                cJSON* desc = cJSON_GetObjectItemCaseSensitive(error_obj, "description");
                *error_desc = cJSON_IsString(desc) ? strdup(desc->valuestring) : strdup("Unknown error");
            }
            cJSON_Delete(root);
            return false;
        }

        // Parse ACK fields
        if (stream != NULL) {
            cJSON* s = cJSON_GetObjectItemCaseSensitive(root, "stream");
            *stream = cJSON_IsString(s) ? strdup(s->valuestring) : NULL;
        }
        if (seq != NULL) {
            cJSON* s = cJSON_GetObjectItemCaseSensitive(root, "seq");
            *seq = cJSON_IsNumber(s) ? (uint64_t)s->valuedouble : 0;
        }
        if (duplicate != NULL) {
            cJSON* d = cJSON_GetObjectItemCaseSensitive(root, "duplicate");
            *duplicate = cJSON_IsTrue(d);
        }

        cJSON_Delete(root);
        return true;
    }

    /**
     * Check if a JetStream API response is an error
     *
     * @param data Raw message data
     * @param size Size of data
     * @param error_code Output: error code (0 if not an error)
     * @param error_desc Output: error description string (caller must free)
     * @return true if the response IS an error
     */
    inline bool is_error_response(const char* data, int size,
                                  int* error_code, const char** error_desc) {
        if (error_code != NULL) *error_code = 0;
        if (error_desc != NULL) *error_desc = NULL;
        if (data == NULL || size <= 0) return false;

        char* json_str = (char*)malloc(size + 1);
        if (json_str == NULL) return false;
        memcpy(json_str, data, size);
        json_str[size] = '\0';

        cJSON* root = cJSON_Parse(json_str);
        free(json_str);
        if (root == NULL) return false;

        cJSON* error_obj = cJSON_GetObjectItemCaseSensitive(root, "error");
        if (error_obj == NULL) {
            cJSON_Delete(root);
            return false;
        }

        if (error_code != NULL) {
            cJSON* code = cJSON_GetObjectItemCaseSensitive(error_obj, "code");
            *error_code = cJSON_IsNumber(code) ? (int)code->valuedouble : 0;
        }
        if (error_desc != NULL) {
            cJSON* desc = cJSON_GetObjectItemCaseSensitive(error_obj, "description");
            *error_desc = cJSON_IsString(desc) ? strdup(desc->valuestring) : strdup("Unknown error");
        }

        cJSON_Delete(root);
        return true;
    }

} // namespace NATSParsers

#endif // ESPIDF_NATS_PARSERS_H
