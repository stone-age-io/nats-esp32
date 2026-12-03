#ifndef ESPIDF_NATS_HEADERS_H
#define ESPIDF_NATS_HEADERS_H

/**
 * @file headers.h
 * @brief NATS message headers: build them to publish, read them on receipt
 *
 * A header block is "NATS/1.0[ <status>[ <description>]]\r\n", then
 * "Name: value\r\n" lines, then "\r\n".
 *
 * Building:
 *   NATSHeaders h;
 *   h.add("Nats-Msg-Id", "order-123");
 *   nats.publish_with_headers("orders.new", h.c_str(), payload);
 *
 * Reading, in a message callback:
 *   char id[64];
 *   if (NATSHeaders::get(m.headers, m.header_size, "Nats-Msg-Id", id, sizeof(id))) ...
 *   int status = NATSHeaders::status(m.headers, m.header_size);  // also m.status
 */

#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

#ifndef NATS_HEADERS_MAX
#define NATS_HEADERS_MAX 512
#endif

class NATSHeaders {
    char buf[NATS_HEADERS_MAX];
    size_t len;  // the block without its final "\r\n"
    bool full;   // an add() did not fit: the block is incomplete

    static bool has_crlf(const char* s) { return strpbrk(s, "\r\n") != NULL; }

    // Rewrites the final "\r\n" after the lines.
    void terminate() {
        buf[len] = '\r';
        buf[len + 1] = '\n';
        buf[len + 2] = '\0';
    }

public:
    // status and description go on the first line, as a service error or a
    // no-responders reply has them. Most messages use neither.
    explicit NATSHeaders(int status = 0, const char* description = NULL) : full(false) {
        int n;
        if (status > 0 && description != NULL && description[0] != '\0' && !has_crlf(description))
            n = snprintf(buf, sizeof(buf) - 2, "NATS/1.0 %03d %s\r\n", status, description);
        else if (status > 0)
            n = snprintf(buf, sizeof(buf) - 2, "NATS/1.0 %03d\r\n", status);
        else
            n = snprintf(buf, sizeof(buf) - 2, "NATS/1.0\r\n");
        if (n < 0 || (size_t)n >= sizeof(buf) - 2) {
            n = snprintf(buf, sizeof(buf) - 2, "NATS/1.0\r\n");
            full = true;
        }
        len = (size_t)n;
        terminate();
    }

    // Adds "name: value". Returns false, and adds nothing, if the name is empty
    // or holds a colon, space or line break, if the value holds a line break,
    // or if the block would not fit in NATS_HEADERS_MAX.
    bool add(const char* name, const char* value) {
        if (name == NULL || value == NULL || name[0] == '\0') return false;
        if (strpbrk(name, ": \t\r\n") != NULL || has_crlf(value)) return false;
        size_t need = strlen(name) + 2 + strlen(value) + 2;
        if (len + need + 2 >= sizeof(buf)) {  // +2 for the final "\r\n"
            full = true;
            return false;
        }
        len += (size_t)snprintf(buf + len, sizeof(buf) - len, "%s: %s\r\n", name, value);
        terminate();
        return true;
    }

    // The block, ready for publish_with_headers().
    const char* c_str() const { return buf; }

    // False if an add() or the status line did not fit.
    bool ok() const { return !full; }

    // ---------- reading a received block ----------

    // The status on the first line ("NATS/1.0 503"), or 0 if there is none.
    static int status(const char* block, size_t block_len) {
        static const char prefix[] = "NATS/1.0 ";
        const size_t plen = sizeof(prefix) - 1;
        if (block == NULL || block_len < plen + 3 || strncmp(block, prefix, plen) != 0) return 0;
        int s = 0;
        for (size_t i = plen; i < plen + 3; i++) {
            if (block[i] < '0' || block[i] > '9') return 0;
            s = s * 10 + (block[i] - '0');
        }
        return s;
    }

    // The description after the status ("No Responders"), copied into out.
    // False, with out empty, if there is none.
    static bool description(const char* block, size_t block_len, char* out, size_t out_len) {
        if (out == NULL || out_len == 0) return false;
        out[0] = '\0';
        if (status(block, block_len) == 0) return false;
        size_t i = 12;  // after "NATS/1.0 503"
        while (i < block_len && block[i] == ' ') i++;
        size_t start = i;
        while (i < block_len && block[i] != '\r' && block[i] != '\n') i++;
        if (i == start) return false;
        return copy(block + start, i - start, out, out_len);
    }

    // The value of the first header called name (case-insensitive), copied
    // into out with surrounding spaces trimmed. False, with out empty, if the
    // header is absent or the value does not fit.
    static bool get(const char* block, size_t block_len, const char* name, char* out, size_t out_len) {
        if (out == NULL || out_len == 0) return false;
        out[0] = '\0';
        if (block == NULL || name == NULL) return false;
        size_t nlen = strlen(name);

        // Skip the first line.
        size_t i = 0;
        while (i < block_len && block[i] != '\n') i++;
        i++;

        while (i < block_len) {
            size_t line = i;
            while (i < block_len && block[i] != '\r' && block[i] != '\n') i++;
            size_t line_end = i;
            while (i < block_len && (block[i] == '\r' || block[i] == '\n')) i++;

            if (line_end - line > nlen && block[line + nlen] == ':' &&
                strncasecmp(block + line, name, nlen) == 0) {
                size_t v = line + nlen + 1;
                while (v < line_end && (block[v] == ' ' || block[v] == '\t')) v++;
                size_t e = line_end;
                while (e > v && (block[e - 1] == ' ' || block[e - 1] == '\t')) e--;
                return copy(block + v, e - v, out, out_len);
            }
        }
        return false;
    }

private:
    static bool copy(const char* src, size_t n, char* out, size_t out_len) {
        if (n >= out_len) return false;
        memcpy(out, src, n);
        out[n] = '\0';
        return true;
    }
};

#endif // ESPIDF_NATS_HEADERS_H
