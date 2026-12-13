#ifndef ESPIDF_NATS_NKEYS_H
#define ESPIDF_NATS_NKEYS_H

/**
 * @file nkeys.h
 * @brief NATS NKeys: make or decode a seed, derive its public key, sign a nonce
 *
 * An NKey is base32 (RFC 4648, no padding) of a prefix, a 32-byte Ed25519
 * key and a CRC16 (XMODEM, little-endian). A seed ("SU...") holds two prefix
 * bytes: the seed marker and the key type (U for a user). Signing is
 * Ed25519 (ed25519.h, a vendored Monocypher).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <esp_random.h>

#include "ed25519.h"

class NATSNKeys {
    static const uint8_t PREFIX_SEED = 18 << 3;  // 'S'
    static const uint8_t PREFIX_USER = 20 << 3;  // 'U'

    static uint16_t crc16(const uint8_t* p, size_t n) {
        uint16_t crc = 0;
        for (size_t i = 0; i < n; i++) {
            crc ^= (uint16_t)p[i] << 8;
            for (int b = 0; b < 8; b++) crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
        }
        return crc;
    }

    static bool base32_decode(const char* in, uint8_t* out, size_t cap, size_t* out_len) {
        uint32_t buf = 0;
        int bits = 0;
        size_t n = 0;
        for (const char* p = in; *p != '\0'; p++) {
            int v;
            if (*p >= 'A' && *p <= 'Z') v = *p - 'A';
            else if (*p >= '2' && *p <= '7') v = *p - '2' + 26;
            else return false;
            buf = (buf << 5) | (uint32_t)v;
            bits += 5;
            if (bits >= 8) {
                if (n >= cap) return false;
                out[n++] = (uint8_t)(buf >> (bits - 8));
                bits -= 8;
            }
        }
        *out_len = n;
        return true;
    }

    static bool base32_encode(const uint8_t* in, size_t n, char* out, size_t cap) {
        static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        uint32_t buf = 0;
        int bits = 0;
        size_t o = 0;
        for (size_t i = 0; i < n; i++) {
            buf = (buf << 8) | in[i];
            bits += 8;
            while (bits >= 5) {
                if (o + 1 >= cap) return false;
                out[o++] = alphabet[(buf >> (bits - 5)) & 31];
                bits -= 5;
            }
        }
        if (bits > 0) {
            if (o + 1 >= cap) return false;
            out[o++] = alphabet[(buf << (5 - bits)) & 31];
        }
        out[o] = '\0';
        return true;
    }

    // Zeroes key material. volatile, so the compiler cannot drop it.
    static void wipe(void* p, size_t n) {
        volatile uint8_t* v = (volatile uint8_t*)p;
        while (n--) *v++ = 0;
    }

public:
    /** Room for an encoded seed or public key: 58 or 56 chars, and the NUL. */
    static const size_t KEY_BUF_SIZE = 59;

    // A user seed ("SU...", 58 chars) for the 32-byte Ed25519 seed raw, as
    // Go's nkeys.EncodeSeed(PrefixByteUser, raw) writes it. False if cap is
    // under KEY_BUF_SIZE.
    static bool encode_user_seed(const uint8_t raw[32], char* out, size_t cap) {
        if (raw == NULL || out == NULL || cap < KEY_BUF_SIZE) return false;
        uint8_t b[36];
        b[0] = (uint8_t)(PREFIX_SEED | (PREFIX_USER >> 5));
        b[1] = (uint8_t)((PREFIX_USER & 31) << 3);
        memcpy(b + 2, raw, 32);
        uint16_t crc = crc16(b, 34);
        b[34] = (uint8_t)(crc & 0xFF);
        b[35] = (uint8_t)(crc >> 8);
        bool ok = base32_encode(b, sizeof(b), out, cap);
        wipe(b, sizeof(b));
        return ok;
    }

    // A new user seed, as `nk -gen user` makes: 32 random bytes from
    // esp_fill_random(), encoded. Its public key is public_key(out). The
    // bytes are a true RNG only while Wi-Fi or Bluetooth is on, or after
    // bootloader_random_enable(): make a key after the radio is up. False if
    // cap is under KEY_BUF_SIZE.
    static bool create_user_seed(char* out, size_t cap) {
        uint8_t raw[32];
        esp_fill_random(raw, sizeof(raw));
        bool ok = encode_user_seed(raw, out, cap);
        wipe(raw, sizeof(raw));
        return ok;
    }

    // The 32-byte Ed25519 seed in an encoded NKey seed, and the prefix byte
    // of its public key (e.g. 'U' << 3 encoded, for a user). Checks the CRC.
    static bool decode_seed(const char* seed, uint8_t raw[32], uint8_t* public_prefix) {
        if (seed == NULL) return false;
        uint8_t b[64];
        size_t n = 0;
        if (!base32_decode(seed, b, sizeof(b), &n) || n != 36) {
            wipe(b, sizeof(b));
            return false;
        }
        uint16_t want = (uint16_t)(b[34] | (b[35] << 8));
        bool ok = crc16(b, 34) == want && (b[0] & 0xF8) == PREFIX_SEED;
        if (ok) {
            if (public_prefix != NULL) *public_prefix = (uint8_t)(((b[0] & 7) << 5) | ((b[1] & 0xF8) >> 3));
            memcpy(raw, b + 2, 32);
        }
        wipe(b, sizeof(b));
        return ok;
    }

    // The public key of a seed, as the server knows it ("U..."): 56 chars.
    static bool public_key(const char* seed, char* out, size_t cap) {
        uint8_t raw[32], prefix;
        if (!decode_seed(seed, raw, &prefix)) return false;
        uint8_t pk[32];
        nats_ed25519_public_key(pk, raw);
        wipe(raw, sizeof(raw));

        uint8_t b[35];
        b[0] = prefix;
        memcpy(b + 1, pk, 32);
        uint16_t crc = crc16(b, 33);
        b[33] = (uint8_t)(crc & 0xFF);
        b[34] = (uint8_t)(crc >> 8);
        return base32_encode(b, sizeof(b), out, cap);
    }

    // Ed25519 signature of data with the seed's key.
    static bool sign(const char* seed, const uint8_t* data, size_t len, uint8_t sig[64]) {
        uint8_t raw[32], prefix;
        if (!decode_seed(seed, raw, &prefix)) return false;
        nats_ed25519_sign(sig, raw, data, len);
        wipe(raw, sizeof(raw));
        return true;
    }
};

#endif // ESPIDF_NATS_NKEYS_H
