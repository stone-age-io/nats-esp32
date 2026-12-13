#ifndef ESPIDF_NATS_OBJECT_H
#define ESPIDF_NATS_OBJECT_H

/**
 * @file object.h
 * @brief NATS Object Store: the parts that do not touch the network
 *
 * An object store bucket B is the stream OBJ_B. An object's info is the last
 * message on $O.B.M.<name in URL-safe base64, padded>, as JSON; its data is
 * the messages on $O.B.C.<nuid>, in order. NATS::obj_get() reads both.
 * See ADR-20 in nats-io/nats-architecture-and-design.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <map>
#include <string>
#include <cJSON.h>
#include <sodium.h>

/**
 * An object's info, as its meta message has it
 */
struct nats_obj_info_t {
    std::string name;
    std::string description;
    std::string bucket;
    std::string nuid;          // the object's chunks are on $O.<bucket>.C.<nuid>
    uint64_t size = 0;         // bytes
    uint32_t chunks = 0;
    std::string digest;        // "SHA-256=<URL-safe base64>"
    bool deleted = false;
    std::map<std::string, std::string> metadata;  // what the uploader set, a version say
    std::string link_bucket;   // a link: the object it points at
    std::string link_name;     // empty in a link to a whole bucket
    bool is_link() const { return !link_bucket.empty(); }
};

/**
 * How an obj_get() ended
 */
typedef enum {
    NATS_OBJ_OK = 0,           // every chunk came, and the size and digest match
    NATS_OBJ_NOT_FOUND,        // no such object or bucket, or it was deleted
    NATS_OBJ_CANCELLED,        // on_info or on_chunk said stop
    NATS_OBJ_CHUNK_TOO_BIG,    // a chunk is over NATS_OBJ_MAX_CHUNK: upload with smaller chunks
    NATS_OBJ_CHANGED,          // replaced or deleted while it was read: its chunks are gone
    NATS_OBJ_CORRUPT,          // the chunks do not add up to the size or digest in its info
    NATS_OBJ_ERROR             // anything else: why says what
} nats_obj_result_t;

namespace NATSObject {

    inline const char* result_string(nats_obj_result_t r) {
        switch (r) {
            case NATS_OBJ_OK: return "OK";
            case NATS_OBJ_NOT_FOUND: return "NOT_FOUND";
            case NATS_OBJ_CANCELLED: return "CANCELLED";
            case NATS_OBJ_CHUNK_TOO_BIG: return "CHUNK_TOO_BIG";
            case NATS_OBJ_CHANGED: return "CHANGED";
            case NATS_OBJ_CORRUPT: return "CORRUPT";
            default: return "ERROR";
        }
    }

    // The name as its meta subject holds it: URL-safe base64, padded, as
    // nats.go's base64.URLEncoding.
    inline std::string encode_name(const char* name) {
        if (name == NULL) return "";
        size_t len = strlen(name);
        size_t out_len = sodium_base64_ENCODED_LEN(len, sodium_base64_VARIANT_URLSAFE);
        std::string out(out_len, '\0');
        sodium_bin2base64(&out[0], out_len, (const unsigned char*)name, len, sodium_base64_VARIANT_URLSAFE);
        out.resize(strlen(out.c_str()));
        return out;
    }

    // The 32 bytes of a "SHA-256=<URL-safe base64>" digest, padded or not.
    // False for any other form.
    inline bool decode_digest(const std::string& digest, uint8_t out[32]) {
        static const char prefix[] = "SHA-256=";
        const size_t plen = sizeof(prefix) - 1;
        if (digest.size() <= plen || strncasecmp(digest.c_str(), prefix, plen) != 0) return false;
        const char* b64 = digest.c_str() + plen;
        size_t b64_len = digest.size() - plen;
        size_t bin_len = 0;
        if (sodium_base642bin(out, 32, b64, b64_len, NULL, &bin_len, NULL, sodium_base64_VARIANT_URLSAFE) == 0 &&
            bin_len == 32) return true;
        return sodium_base642bin(out, 32, b64, b64_len, NULL, &bin_len, NULL,
                                 sodium_base64_VARIANT_URLSAFE_NO_PADDING) == 0 && bin_len == 32;
    }

    // Reads a meta message. False if it is not an object's info.
    inline bool parse_info(const char* data, size_t size, nats_obj_info_t* out) {
        if (data == NULL || size == 0 || out == NULL) return false;
        std::string json(data, size);
        cJSON* root = cJSON_Parse(json.c_str());
        if (root == NULL) return false;
        *out = nats_obj_info_t();
        auto str = [](cJSON* o, const char* k) -> std::string {
            cJSON* v = cJSON_GetObjectItemCaseSensitive(o, k);
            return cJSON_IsString(v) && v->valuestring != NULL ? v->valuestring : "";
        };
        auto num = [](cJSON* o, const char* k) -> double {
            cJSON* v = cJSON_GetObjectItemCaseSensitive(o, k);
            return cJSON_IsNumber(v) ? v->valuedouble : 0;
        };
        out->name = str(root, "name");
        out->description = str(root, "description");
        out->bucket = str(root, "bucket");
        out->nuid = str(root, "nuid");
        out->size = (uint64_t)num(root, "size");
        out->chunks = (uint32_t)num(root, "chunks");
        out->digest = str(root, "digest");
        out->deleted = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(root, "deleted"));
        cJSON* md = cJSON_GetObjectItemCaseSensitive(root, "metadata");
        if (cJSON_IsObject(md)) {
            for (cJSON* e = md->child; e != NULL; e = e->next) {
                if (e->string != NULL && cJSON_IsString(e) && e->valuestring != NULL) out->metadata[e->string] = e->valuestring;
            }
        }
        cJSON* link = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "options"), "link");
        if (cJSON_IsObject(link)) {
            out->link_bucket = str(link, "bucket");
            out->link_name = str(link, "name");
        }
        cJSON_Delete(root);
        // A link has no data of its own; anything else needs an id.
        return !out->name.empty() && (out->is_link() || out->deleted || !out->nuid.empty());
    }

}  // namespace NATSObject

#endif  // ESPIDF_NATS_OBJECT_H
