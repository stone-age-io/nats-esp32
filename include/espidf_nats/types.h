#ifndef ESPIDF_NATS_TYPES_H
#define ESPIDF_NATS_TYPES_H

#include <stdint.h>
#include <stddef.h>

/**
 * TLS/SSL configuration structure
 */
typedef struct {
    bool enabled;                      // Enable TLS/SSL
    const char* ca_cert;               // CA certificate (PEM format)
    size_t ca_cert_len;                // CA certificate length
    const char* client_cert;           // Client certificate for mTLS (optional)
    size_t client_cert_len;            // Client certificate length
    const char* client_key;            // Client private key for mTLS (optional)
    size_t client_key_len;             // Client private key length
    bool skip_cert_verification;       // Skip certificate validation (dev only)
    const char* server_name;           // SNI server name
    void* crt_bundle_attach;           // Certificate bundle attach function (esp_crt_bundle_attach)
                                       // When set, uses ESP-IDF's built-in CA bundle instead of ca_cert
} nats_tls_config_t;

/**
 * Transport type for multi-transport support
 */
typedef enum {
    NATS_TRANSPORT_TCP = 0,            // TCP/TLS transport (default)
    NATS_TRANSPORT_WEBSOCKET           // WebSocket transport
} nats_transport_type_t;

/**
 * Transport state
 */
typedef enum {
    TRANSPORT_DISCONNECTED = 0,
    TRANSPORT_CONNECTING,
    TRANSPORT_CONNECTED,
    TRANSPORT_ERROR
} nats_transport_state_t;

/**
 * Server definition for multi-server support
 */
typedef struct {
    const char* hostname;              // Server hostname or IP
    int port;                          // Server port
    nats_transport_type_t transport_type;  // Transport type (TCP or WebSocket)
    const char* ws_path;               // WebSocket path (e.g., "/nats")
} nats_server_t;

/**
 * Transport configuration for connection setup
 */
typedef struct {
    const char* hostname;              // Server hostname
    int port;                          // Server port
    const char* user;                  // Username (optional)
    const char* pass;                  // Password (optional)
    const nats_tls_config_t* tls_config;  // TLS configuration (optional)
    const char* ws_path;               // WebSocket path (e.g., "/nats")
    const char* ws_subprotocol;        // WebSocket subprotocol ("nats")
} nats_transport_config_t;

/**
 * Connection metrics and statistics
 */
typedef struct {
    uint64_t msgs_sent;                // Total messages published
    uint64_t msgs_received;            // Total messages received
    uint64_t bytes_sent;               // Total bytes sent (including protocol)
    uint64_t bytes_received;           // Total bytes received
    uint32_t reconnections;            // Number of reconnections
    unsigned long last_connect_time;   // Milliseconds since boot at the last connection
    unsigned long uptime;              // Milliseconds since connection
} nats_connection_metrics_t;

/**
 * Error codes for diagnostics
 */
typedef enum {
    NATS_ERR_NONE = 0,                 // No error
    NATS_ERR_CONNECTION_FAILED,        // TCP connection failed
    NATS_ERR_DNS_RESOLUTION_FAILED,    // DNS lookup failed
    NATS_ERR_TLS_INIT_FAILED,          // TLS initialization failed
    NATS_ERR_TLS_CONNECTION_FAILED,    // TLS handshake failed
    NATS_ERR_SOCKET_FAILED,            // Socket operation failed
    NATS_ERR_PROTOCOL_ERROR,           // NATS protocol error
    NATS_ERR_MAX_PINGS_EXCEEDED,       // Too many outstanding pings
    NATS_ERR_DISCONNECTED,             // Disconnected from server
    NATS_ERR_INVALID_SUBJECT,          // Invalid subject name
    NATS_ERR_NOT_CONNECTED,            // Operation requires connection
    NATS_ERR_INVALID_CONFIG,           // Invalid configuration
    NATS_ERR_INVALID_ARG,              // Invalid argument
    NATS_ERR_OUT_OF_MEMORY,            // Out of memory
    NATS_ERR_TOO_MANY_SUBS,            // Subscription limit exceeded
    NATS_ERR_WEBSOCKET_INIT_FAILED,    // WebSocket initialization failed
    NATS_ERR_WEBSOCKET_SEND_FAILED,    // WebSocket send failed
    NATS_ERR_WEBSOCKET_HANDSHAKE_FAILED, // WebSocket handshake failed
    NATS_ERR_PERMISSION_VIOLATION,     // Server refused a publish or subscribe; still connected
    NATS_ERR_AUTH_FAILED,              // Server refused or ended the connection over authentication
    NATS_ERR_TIMEOUT,                  // No reply in time
    NATS_ERR_NO_RESPONDERS,            // Nobody is subscribed to the request's subject
    NATS_ERR_ON_CLIENT_TASK            // A blocking call from a callback, which would deadlock
} nats_error_code_t;

/**
 * Why a connection ended, as on_disconnect reports it
 */
typedef enum {
    NATS_DISCONNECT_NETWORK = 0,       // The link failed or closed: Wi-Fi, server down, TLS error
    NATS_DISCONNECT_SERVER_ERROR,      // The server sent a fatal -ERR (text given)
    NATS_DISCONNECT_AUTH,              // The server ended it over authentication: expired, revoked, refused (text given)
    NATS_DISCONNECT_STALE,             // The server stopped answering PINGs
    NATS_DISCONNECT_CLOSED             // The application called disconnect(); no reconnect follows
} nats_disconnect_reason_t;

/**
 * Pending message for offline buffering
 */
typedef struct {
    char* subject;                     // Message subject
    char* message;                     // Message payload
    char* reply_to;                    // Reply-to subject
    char* headers;                     // NATS headers (HPUB)
} pending_msg_t;

/**
 * JetStream fetch request configuration
 */
typedef struct {
    int batch;                         // Number of messages to fetch
    size_t max_bytes;                  // Maximum bytes to fetch (0 = unlimited)
    int64_t expires;                   // Request expiration in nanoseconds
    int64_t heartbeat;                 // Idle heartbeat interval in nanoseconds
    bool no_wait;                      // Don't wait if no messages available
} jetstream_fetch_request_t;

/**
 * Where ordered_consume() starts, when it is not given a sequence to start after
 */
typedef enum {
    NATS_DELIVER_ALL = 0,              // The first message in the stream
    NATS_DELIVER_LAST,                 // The last message in the stream
    NATS_DELIVER_NEW,                  // Only messages stored from now on
    NATS_DELIVER_LAST_PER_SUBJECT      // The last message on each subject
} nats_deliver_policy_t;

/**
 * What a Key-Value entry is: a value, or the marker a delete or purge left
 */
typedef enum {
    NATS_KV_PUT = 0,                   // The key holds a value
    NATS_KV_DEL,                       // The key was deleted (kv_delete)
    NATS_KV_PURGE                      // The key was purged, its history with it
} nats_kv_op_t;

/**
 * One Key-Value entry, as kv_mirror() delivers it. Every pointer in it points
 * into the client's receive buffer, which is freed as soon as the callback
 * returns: copy what you need to keep.
 */
typedef struct {
    const char* key;                   // The key, without the bucket's prefix
    nats_kv_op_t op;
    const char* value;                 // Not NUL-terminated; empty for DEL and PURGE
    int size;
    uint64_t revision;                 // The entry's stream sequence: pass it to resume
} nats_kv_entry_t;

/**
 * NATS authentication method
 */
typedef enum {
    NATS_AUTH_NONE = 0,            // No authentication
    NATS_AUTH_USER_PASS,           // Username/password
    NATS_AUTH_TOKEN,               // Authentication token
    NATS_AUTH_NKEY,                // NKey (ed25519 seed + optional JWT)
    NATS_AUTH_CREDENTIALS          // .creds file (JWT + NKey seed)
} nats_auth_method_t;

/**
 * NATS authentication configuration
 */
typedef struct {
    nats_auth_method_t method;     // Authentication method
    const char* token;             // Auth token (NATS_AUTH_TOKEN)
    const char* jwt;               // User JWT (NATS_AUTH_NKEY or NATS_AUTH_CREDENTIALS)
    const char* nkey_seed;         // NKey seed ("SU..."): the client signs the server's nonce with it
} nats_auth_config_t;

#endif // ESPIDF_NATS_TYPES_H
