#ifndef ESPIDF_NATS_CONFIG_H
#define ESPIDF_NATS_CONFIG_H

// NATS client identification
#define NATS_CLIENT_LANG "espidf"
#define NATS_CLIENT_VERSION "2.0.1"

// TLS retry-able mbedtls return codes. Hardcoded to stable mbedtls error values
// because this macro is sometimes expanded before <mbedtls/ssl.h> has populated
// the symbolic names (config.h is pulled in via the umbrella header first).
//   -0x6900 = MBEDTLS_ERR_SSL_WANT_READ                       (3.x and 4.x)
//   -0x6880 = MBEDTLS_ERR_SSL_WANT_WRITE                      (3.x and 4.x)
//   -0x7B00 = MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET     (4.x only — TLS 1.3
//             post-handshake NewSessionTicket; callers must retry the read.)
// On mbedtls 3.x the third value is unused and never returned, so the check is
// harmless. Keeping the canonical names in comments for grep-ability.
#define NATS_TLS_IS_RETRYABLE(r) \
    ((r) == -0x6900 || (r) == -0x6880 || (r) == -0x7B00)

// Configuration options (can be overridden before including)
#ifndef NATS_CONF_VERBOSE
#define NATS_CONF_VERBOSE false
#endif

#ifndef NATS_CONF_PEDANTIC
#define NATS_CONF_PEDANTIC false
#endif

#ifndef NATS_PING_INTERVAL
#define NATS_PING_INTERVAL 120000UL
#endif

#ifndef NATS_RECONNECT_INTERVAL
#define NATS_RECONNECT_INTERVAL 1000UL
#endif

#ifndef NATS_MAX_RECONNECT_DELAY
#define NATS_MAX_RECONNECT_DELAY 30000UL
#endif

// How long one read or write on a TCP or TLS connection may wait before the
// connection is taken as dead; on WebSocket, how long received data may wait
// for room in the receive buffer.
#ifndef NATS_IO_TIMEOUT_MS
#define NATS_IO_TIMEOUT_MS 10000
#endif

#ifndef NATS_MAX_PENDING_MESSAGES
#define NATS_MAX_PENDING_MESSAGES 100
#endif

// Default connection settings
#define NATS_DEFAULT_PORT 4222

// Inbox settings for request/reply. The prefix is the default; each client
// can set its own with set_inbox_prefix().
#define NATS_INBOX_PREFIX "_INBOX."
#define NATS_INBOX_ID_LENGTH 22

// Protocol parsing and limits
#define NATS_MAX_ARGV 6  // HMSG <subject> <sid> <reply> <header bytes> <total bytes>
#define NATS_MAX_LINE_SIZE 65536        // Max control line size (64KB)
#define NATS_MAX_PAYLOAD_SIZE 10485760  // Max message payload (10MB)
#define NATS_MAX_SUBJECT_LEN 1024       // Max subject length
#define NATS_MAX_HEADER_LEN 8192        // Max header size (8KB)
#define NATS_MAX_SUBJECTS 256           // Max subjects in stream config
#define NATS_MAX_CREDENTIAL_LEN 1024    // Max username/password length
#define NATS_MAX_SUBSCRIPTIONS 1024     // Max active subscriptions
#define NATS_SID_REUSE_DELAY 32         // Freed sids waiting before one is reused

// consume(), ordered_consume() and kv_mirror() pull, as nats.go's Consume()
// does. Each pull asks for BATCH messages (consume() can ask for fewer) and
// lasts EXPIRES; the next one goes out when half the messages asked for have
// come. The server sends an idle heartbeat every HEARTBEAT while a pull
// waits; two missed start a fresh pull. RETRY: how long after an error before
// pulling, or making an ordered consumer, again.
#ifndef NATS_PULL_BATCH
#define NATS_PULL_BATCH 64
#endif
#ifndef NATS_PULL_EXPIRES_MS
#define NATS_PULL_EXPIRES_MS 30000UL
#endif
#ifndef NATS_PULL_HEARTBEAT_MS
#define NATS_PULL_HEARTBEAT_MS 5000UL
#endif
#ifndef NATS_PULL_RETRY_MS
#define NATS_PULL_RETRY_MS 2000UL
#endif
// ordered_consume(): how long to wait for its consumer to be made, and how
// long the server keeps one nobody pulls from.
#ifndef NATS_ORDERED_CREATE_TIMEOUT_MS
#define NATS_ORDERED_CREATE_TIMEOUT_MS 5000UL
#endif
#ifndef NATS_ORDERED_INACTIVE_MS
#define NATS_ORDERED_INACTIVE_MS 120000UL
#endif

// obj_get(): the biggest chunk it takes. Each is read into one buffer, so
// upload with chunks no bigger (nats object put --chunk-size 16384); a bigger
// one ends the read with NATS_OBJ_CHUNK_TOO_BIG. A board with PSRAM can raise
// it. META_TIMEOUT: how long to wait for an object's info.
#ifndef NATS_OBJ_MAX_CHUNK
#define NATS_OBJ_MAX_CHUNK 32768
#endif
#ifndef NATS_OBJ_META_TIMEOUT_MS
#define NATS_OBJ_META_TIMEOUT_MS 5000UL
#endif

// Protocol constants
#define NATS_CR_LF "\r\n"
#define NATS_CTRL_MSG "MSG"
#define NATS_CTRL_HMSG "HMSG"
#define NATS_CTRL_OK "+OK"
#define NATS_CTRL_ERR "-ERR"
#define NATS_CTRL_PING "PING"
#define NATS_CTRL_PONG "PONG"
#define NATS_CTRL_INFO "INFO"

// WebSocket configuration
#ifndef NATS_WEBSOCKET_BUFFER_SIZE
#define NATS_WEBSOCKET_BUFFER_SIZE 8192
#endif

#ifndef NATS_WEBSOCKET_PATH
#define NATS_WEBSOCKET_PATH "/nats"
#endif

#ifndef NATS_WEBSOCKET_SUBPROTOCOL
#define NATS_WEBSOCKET_SUBPROTOCOL "nats"
#endif

#ifndef NATS_WEBSOCKET_RECONNECT_TIMEOUT
#define NATS_WEBSOCKET_RECONNECT_TIMEOUT 10000
#endif

#ifndef NATS_WEBSOCKET_SEND_TIMEOUT_MS
#define NATS_WEBSOCKET_SEND_TIMEOUT_MS 10000
#endif

// Logging tags - namespaced to avoid global symbol collisions
// Transport classes use their own static constexpr TAG members
namespace NATSUtil {
    inline constexpr const char* log_tag = "espidf-nats";
}

#endif // ESPIDF_NATS_CONFIG_H
