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

// api_err_code() of a publish refused by a Nats-Expected-Last-*-Sequence
// header: kv_create() of a key that has a value, kv_update() of a key someone
// else wrote since.
#define NATS_JS_ERR_WRONG_LAST_SEQUENCE 10071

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

    /**
     * The JetStream error code of an API response or publish ack: the
     * "err_code" in {"error":{"code":400,"err_code":10071,...}}, which names
     * the error more exactly than "code" does. 0 if it is not an error.
     */
    inline int api_err_code(const char* data, int size) {
        if (data == NULL || size <= 0) return 0;
        char* json_str = (char*)malloc(size + 1);
        if (json_str == NULL) return 0;
        memcpy(json_str, data, size);
        json_str[size] = '\0';
        cJSON* root = cJSON_Parse(json_str);
        free(json_str);
        cJSON* code = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "error"), "err_code");
        int v = cJSON_IsNumber(code) ? (int)code->valuedouble : 0;
        cJSON_Delete(root);
        return v;
    }

    /**
     * Parse the reply subject of a message a JetStream consumer delivered
     *
     * $JS.ACK.<stream>.<consumer>.<delivered>.<stream seq>.<consumer seq>.<time>.<pending>
     * or, from servers that add the domain and account,
     * $JS.ACK.<domain>.<account>.<stream>.<consumer>.<delivered>.<stream seq>.<consumer seq>.<time>.<pending>.<token>
     *
     * @param reply The reply subject
     * @param stream_seq Output: the message's sequence in the stream
     * @param consumer_seq Output: its sequence in the consumer's deliveries
     * @param pending Output: how many messages the consumer has still to deliver
     * @return true if reply is such a subject
     */
    inline bool parse_ack_subject(const char* reply, uint64_t* stream_seq,
                                  uint64_t* consumer_seq, uint64_t* pending) {
        if (reply == NULL || strncmp(reply, "$JS.ACK.", 8) != 0) return false;
        const char* tokens[16];
        size_t lens[16];
        int n = 0;
        const char* p = reply;
        while (n < 16) {
            const char* dot = strchr(p, '.');
            tokens[n] = p;
            lens[n] = dot != NULL ? (size_t)(dot - p) : strlen(p);
            n++;
            if (dot == NULL) break;
            p = dot + 1;
        }
        int first;  // the token of the stream sequence
        if (n == 9) first = 5;
        else if (n >= 12 && n < 16) first = 7;
        else return false;

        uint64_t v[4];  // stream seq, consumer seq, time (unused), pending
        for (int i = 0; i < 4; i++) {
            const char* t = tokens[first + i];
            size_t len = lens[first + i];
            if (len == 0 || len > 20) return false;
            uint64_t x = 0;
            for (size_t j = 0; j < len; j++) {
                if (t[j] < '0' || t[j] > '9') return false;
                x = x * 10 + (uint64_t)(t[j] - '0');
            }
            v[i] = x;
        }
        if (stream_seq != NULL) *stream_seq = v[0];
        if (consumer_seq != NULL) *consumer_seq = v[1];
        if (pending != NULL) *pending = v[3];
        return true;
    }

} // namespace NATSParsers

#endif // ESPIDF_NATS_PARSERS_H
