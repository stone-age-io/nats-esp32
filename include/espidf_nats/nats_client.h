#ifndef ESPIDF_NATS_CLIENT_H
#define ESPIDF_NATS_CLIENT_H

#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <limits.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <cJSON.h>
#include <esp_log.h>
#include <mbedtls/build_info.h>
#include <mbedtls/ssl.h>
#if MBEDTLS_VERSION_NUMBER < 0x04000000
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#endif
#include <mbedtls/x509_crt.h>
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#if MBEDTLS_VERSION_NUMBER < 0x04000000
#include <mbedtls/sha256.h>
#else
#include <psa/crypto.h>
#endif
#include <freertos/FreeRTOS.h>
#include <freertos/semphr.h>
#include <freertos/task.h>
#include <freertos/event_groups.h>
#include <memory>
#include <string>
#include <vector>
#include "config.h"
#include "util.h"
#include "types.h"
#include "subscription.h"
#include "headers.h"
#include "parsers.h"
#include "nkeys.h"
#include "object.h"
#include "transport.h"

// Auto-detect esp_websocket_client availability using __has_include (C++17)
// This is more reliable than CMake-defined macros for managed components
#if defined(__has_include)
    #if __has_include(<esp_websocket_client.h>)
        #ifndef CONFIG_ESP_WEBSOCKET_CLIENT_ENABLE
            #define CONFIG_ESP_WEBSOCKET_CLIENT_ENABLE 1
        #endif
    #endif
#endif

#ifdef CONFIG_ESP_WEBSOCKET_CLIENT_ENABLE
#include "ws_transport.h"
#endif

// Logging tag scoped to this translation unit (avoids global 'tag' collision)
namespace {
    constexpr const char* tag = NATSUtil::log_tag;
}

typedef std::function<void()> event_cb;
// code is the error; text is the server's -ERR text.
typedef std::function<void(nats_error_code_t code, const char* text)> error_cb;
// text is the server's -ERR text for NATS_DISCONNECT_AUTH and
// NATS_DISCONNECT_SERVER_ERROR, and empty otherwise.
typedef std::function<void(nats_disconnect_reason_t reason, const char* text)> disconnect_cb;

class NATS {

    public:
        typedef nats_msg_t msg;

    private:
        // Use types from types.h and subscription.h instead of duplicating
        enum ConnectState {
            DISCONNECTED,
            CONNECTING,
            CONNECTED
        };

        // Transport abstraction layer
        NatsTransport* transport;
        bool owns_transport;  // true if NATS owns the transport (delete in destructor)

        // TCP and TLS (when transport is NULL). TLS is the NATS STARTTLS
        // upgrade, done with mbedTLS directly. WebSocket uses a transport.
        int sockfd;
        // mbedtls contexts for STARTTLS upgrade
        mbedtls_ssl_context* mbedtls_ssl;
        mbedtls_ssl_config* mbedtls_conf;
        mbedtls_x509_crt* mbedtls_cacert;
        mbedtls_x509_crt* mbedtls_clientcert;
        mbedtls_pk_context* mbedtls_clientkey;
#if MBEDTLS_VERSION_NUMBER < 0x04000000
        mbedtls_entropy_context* mbedtls_entropy;
        mbedtls_ctr_drbg_context* mbedtls_ctr_drbg;
#endif
        bool using_mbedtls_directly;  // true when using mbedtls directly (STARTTLS)
        nats_tls_config_t tls_config;
        NATSUtil::Array<nats_server_t> servers;
        size_t current_server_idx;
        const char* user;
        const char* pass;
        nats_auth_config_t auth_config;
        char server_nonce[256];        // Server nonce from INFO for NKey signing

        NATSUtil::Array<Sub*> subs;
        NATSUtil::Queue<size_t> free_sids;
        NATSUtil::Queue<pending_msg_t> pending_messages;

        NATSUtil::MillisTimer ping_timer;
        NATSUtil::MillisTimer reconnect_timer;

        int outstanding_pings;
        int reconnect_attempts;
        unsigned long last_reconnect_attempt;
        unsigned long reconnect_delay_ms = 0;  // drawn once per attempt, see schedule_reconnect()

        ConnectState connect_state;
        int log_tick_count;

        nats_connection_metrics_t metrics;
        nats_error_code_t last_error_code;
        char server_error[256] = {};      // text of the last -ERR
        nats_disconnect_reason_t disconnect_reason = NATS_DISCONNECT_NETWORK;  // for the next close_connection()
        bool closed_by_app = false;       // disconnect() was called: process() does not reconnect

        // The client task. Everything that reads the socket, and every
        // callback, runs on it; other tasks publish and subscribe under the
        // mutexes, and ask it to open or close the connection.
        TaskHandle_t task = NULL;
        EventGroupHandle_t task_events = NULL;
        static const EventBits_t EV_OPEN_DONE = 1 << 0;
        static const EventBits_t EV_CLOSE_DONE = 1 << 1;
        static const EventBits_t EV_STOPPED = 1 << 2;
        volatile bool open_requested = false;
        volatile bool open_ok = false;
        volatile bool close_requested = false;
        volatile bool stop_requested = false;
        // A write failed. The client task closes the connection on its next
        // turn; until then, publishes are buffered. Set and cleared only
        // under io_mutex: see close_connection().
        volatile bool broken = false;
        uint32_t task_stack = 8192;
        UBaseType_t task_priority = 5;
        BaseType_t task_core = tskNO_AFFINITY;

        bool on_client_task() const {
            return task != NULL && xTaskGetCurrentTaskHandle() == task;
        }

        bool start_task() {
            if (task != NULL) return true;
            if (task_events == NULL) task_events = xEventGroupCreate();
            if (task_events == NULL) {
                last_error_code = NATS_ERR_OUT_OF_MEMORY;
                return false;
            }
            stop_requested = false;
            if (xTaskCreatePinnedToCore(task_main, "nats", task_stack, this, task_priority, &task, task_core) != pdPASS) {
                task = NULL;
                last_error_code = NATS_ERR_OUT_OF_MEMORY;
                return false;
            }
            return true;
        }

        static void task_main(void* arg) { static_cast<NATS*>(arg)->run(); }

        void run() {
            while (!stop_requested) {
                if (close_requested) {
                    close_requested = false;
                    closed_by_app = true;
                    disconnect_reason = NATS_DISCONNECT_CLOSED;
                    close_connection();
                    xEventGroupSetBits(task_events, EV_CLOSE_DONE);
                    continue;
                }
                if (open_requested) {
                    open_requested = false;
                    closed_by_app = false;
                    open_ok = connected || open_connection();
                    if (!open_ok) last_reconnect_attempt = NATSUtil::millis();
                    xEventGroupSetBits(task_events, EV_OPEN_DONE);
                    continue;
                }
                if (broken) close_connection();
                process();
                // Wait for data, or a moment, before the next turn.
                if (transport != NULL && transport->is_connected()) {
                    transport->has_data_available(20);
                } else if (sockfd >= 0) {
                    socket_readable(20000);
                } else {
                    vTaskDelay(pdMS_TO_TICKS(20));
                }
            }
            closed_by_app = true;
            disconnect_reason = NATS_DISCONNECT_CLOSED;
            close_connection();
            task = NULL;
            xEventGroupSetBits(task_events, EV_STOPPED);
            vTaskDelete(NULL);
        }

        // Stops the client task and waits for it; the connection is closed.
        void stop_task() {
            if (task == NULL) return;
            if (on_client_task()) {
                ESP_LOGE(tag, "the client was deleted from its own callback");
                return;
            }
            xEventGroupClearBits(task_events, EV_STOPPED);
            stop_requested = true;
            xEventGroupWaitBits(task_events, EV_STOPPED, pdTRUE, pdFALSE, portMAX_DELAY);
        }
        // Copies of the strings the client keeps (hostnames, credentials, PEMs),
        // so a caller may free its own as soon as a call returns. Zeroed when
        // freed. Auth copies are separate because set_auth() replaces them.
        struct kept_t { char* p; size_t n; };
        NATSUtil::Array<kept_t> kept;
        NATSUtil::Array<kept_t> kept_auth;

        static const char* keep_in(NATSUtil::Array<kept_t>& into, const char* s, size_t n) {
            if (s == NULL) return NULL;
            char* p = (char*)malloc(n + 1);
            if (p == NULL) return NULL;
            memcpy(p, s, n);
            p[n] = '\0';
            kept_t k = {p, n + 1};
            into.push_back(k);
            return p;
        }
        const char* keep(const char* s) { return s ? keep_in(kept, s, strlen(s)) : NULL; }

        static void free_kept(NATSUtil::Array<kept_t>& from) {
            for (size_t i = 0; i < from.size(); i++) {
                NATSUtil::secure_zero(from[i].p, from[i].n);
                free(from[i].p);
            }
            from.clear();
        }

        // tls_config was copied by value; now copy what its pointers point to.
        void keep_tls() {
            tls_config.ca_cert = keep_in(kept, tls_config.ca_cert, tls_config.ca_cert_len);
            tls_config.client_cert = keep_in(kept, tls_config.client_cert, tls_config.client_cert_len);
            tls_config.client_key = keep_in(kept, tls_config.client_key, tls_config.client_key_len);
            tls_config.server_name = keep(tls_config.server_name);
        }

        char js_api[64] = "$JS.API";     // see set_jetstream_domain()
        char inbox_prefix[64] = NATS_INBOX_PREFIX;  // ends with a dot; see set_inbox_prefix()
        // A consume() of a durable consumer, or an ordered_consume(): an
        // ephemeral one, made again from the last sequence it delivered
        // whenever it may have missed one. Guarded by mutex; callbacks run
        // without it.
        struct PullConsumer {
            bool ordered;              // an ordered_consume()
            int batch;                 // messages a pull asks for
            size_t max_bytes = 0;      // bytes a pull asks for; 0: no limit
            std::string stream;
            std::string filter;        // "" for the whole stream
            nats_deliver_policy_t deliver;
            std::function<void(const nats_msg_t&, uint64_t)> on_msg;
            event_cb on_synced;
            // Set for a read that can fail for good (obj_get): a message
            // bigger than max_bytes, or the consumer refused. Without it,
            // those are retried.
            std::function<void(const char*)> on_fail;
            uint64_t seq;              // the last stream sequence delivered, or the caller's start
            bool resume;               // start after seq, not by deliver
            std::string name;          // the consumer's, on the server
            std::string inbox;         // where its pulls deliver
            int sid = -1;              // the inbox's subscription
            uint32_t generation = 0;   // bumped at each restart: older deliveries are dropped
            uint64_t consumer_seq = 0; // the last delivery's sequence in this consumer
            int pending = 0;           // messages pulled for and not yet delivered or released
            bool synced = false;       // this consumer has caught up
            bool stopped = false;
            unsigned long restart_at = 0;  // millis when to make a consumer; 0: none due
            unsigned long last_seen = 0;   // millis of the last message, status or pull

            // A stopped one's callbacks and strings, freed on the client
            // task between callbacks (process_pulls). The slot, and its
            // generation, is given to a later consumer.
            void clear() {
                on_msg = nullptr;
                on_synced = nullptr;
                on_fail = nullptr;
                stream.clear();
                filter.clear();
                name.clear();
                inbox.clear();
            }
        };
        std::vector<PullConsumer*> pulls;

        bool awaiting_connect_pong = false;  // CONNECT and PING sent, no PONG yet
        bool has_connected = false;  // once true, each connect is a reconnection
        size_t server_max_payload;        // Max payload size from server INFO (Issue #58, #77)
        SemaphoreHandle_t mutex;          // Protects data structures (subs, pending_messages)
        SemaphoreHandle_t io_mutex;       // Protects TLS/socket I/O operations
        SemaphoreHandle_t state_mutex;    // Protects outstanding_pings and reconnect_attempts
        SemaphoreHandle_t recv_mutex;     // Protects recv() from concurrent access

    public:
        bool connected;
        int max_outstanding_pings;
        int max_reconnect_attempts;
        bool exponential_backoff_enabled;
        bool message_buffering_enabled;
        size_t max_pending_messages;

        event_cb on_connect;
        disconnect_cb on_disconnect;   // the connection ended, and why
        error_cb on_error;             // the server sent -ERR, fatal or not

        // How often the client PINGs the server. A connection that has not
        // answered max_outstanding_pings + 1 PINGs is closed and reconnected,
        // so this sets how soon a dead link is noticed. Default
        // NATS_PING_INTERVAL (2 minutes).
        void set_ping_interval(unsigned long ms) { ping_timer.set_interval(ms); }

        // The prefix of the reply subjects this client's requests use, without
        // the trailing dot: replies go to <prefix>.<random>. The default,
        // _INBOX, is shared by every client, so a role that lets devices make
        // requests lets each read the others' replies. Give each device its own
        // (e.g. _INBOX_<device>) and allow it to subscribe to <prefix>.> only.
        // Set it before connecting. Returns false, and changes nothing, for an
        // empty prefix, an empty token (a leading, trailing or double dot), a space
        // or wildcard, or one over 40 chars.
        // The JetStream domain the JetStream and KV API requests go to:
        // $JS.<domain>.API instead of $JS.API. A device on a leaf node
        // otherwise reaches the leaf's JetStream, and the same device on the
        // hub reaches the hub's: after a failover its KV reads would silently
        // go to a different store. NULL or "" goes back to no domain.
        // Publishes and KV puts go to the stream's subject either way.
        // Returns false, and changes nothing, unless the domain is letters,
        // digits, - and _, up to 40 chars.
        bool set_jetstream_domain(const char* domain) {
            if (domain == NULL || domain[0] == '\0') {
                snprintf(js_api, sizeof(js_api), "$JS.API");
                return true;
            }
            size_t n = strlen(domain);
            if (n > 40 || strspn(domain, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") != n) {
                last_error_code = NATS_ERR_INVALID_ARG;
                return false;
            }
            snprintf(js_api, sizeof(js_api), "$JS.%s.API", domain);
            return true;
        }

        bool set_inbox_prefix(const char* prefix) {
            if (prefix == NULL) return false;
            size_t n = strlen(prefix);
            if (n == 0 || n > 40 || strpbrk(prefix, " \t\r\n*>") != NULL ||
                prefix[0] == '.' || prefix[n - 1] == '.' || strstr(prefix, "..") != NULL) {
                last_error_code = NATS_ERR_INVALID_ARG;
                return false;
            }
            snprintf(inbox_prefix, sizeof(inbox_prefix), "%s.", prefix);
            return true;
        }

    public:
        /**
         * Single server constructor
         *
         * @param hostname Server hostname or IP address
         * @param port Server port (default: 4222)
         * @param user Optional username for authentication
         * @param pass Optional password for authentication
         * @param tls_cfg Optional TLS configuration
         *
         * @note Every string and certificate passed in is copied: the caller may
         *       free its own as soon as the constructor returns.
         */
        NATS(const char* hostname,
                int port = NATS_DEFAULT_PORT,
                const char* user = NULL,
                const char* pass = NULL,
                const nats_tls_config_t* tls_cfg = NULL) :
            transport(NULL),
            owns_transport(false),
            sockfd(-1),
            mbedtls_ssl(NULL),
            mbedtls_conf(NULL),
            mbedtls_cacert(NULL),
            mbedtls_clientcert(NULL),
            mbedtls_clientkey(NULL),
#if MBEDTLS_VERSION_NUMBER < 0x04000000
            mbedtls_entropy(NULL),
            mbedtls_ctr_drbg(NULL),
#endif
            using_mbedtls_directly(false),
            current_server_idx(0),
            user(user),
            pass(pass),
            ping_timer(NATS_PING_INTERVAL),
            reconnect_timer(NATS_RECONNECT_INTERVAL),
            outstanding_pings(0),
            reconnect_attempts(0),
            last_reconnect_attempt(0),
            connect_state(DISCONNECTED),
            log_tick_count(0),
            last_error_code(NATS_ERR_NONE),
            connected(false),
            max_outstanding_pings(3),
            max_reconnect_attempts(-1),
            exponential_backoff_enabled(true),
            message_buffering_enabled(true),
            max_pending_messages(NATS_MAX_PENDING_MESSAGES),
            on_connect(nullptr),
            on_disconnect(nullptr),
            on_error(nullptr) {
                // Validate port range (Issue #18)
                if (port < 1 || port > 65535) {
                    ESP_LOGE(tag, "Invalid port number: %d (must be 1-65535)", port);
                    last_error_code = NATS_ERR_INVALID_ARG;
                    port = NATS_DEFAULT_PORT;  // Use default as fallback
                }
                // Validate credential lengths (Issue #31)
                if (user != NULL && strlen(user) > NATS_MAX_CREDENTIAL_LEN) {
                    ESP_LOGE(tag, "Username too long: %zu bytes (max %d)", strlen(user), NATS_MAX_CREDENTIAL_LEN);
                    last_error_code = NATS_ERR_INVALID_ARG;
                    this->user = NULL;  // Reject invalid username
                }
                if (pass != NULL && strlen(pass) > NATS_MAX_CREDENTIAL_LEN) {
                    ESP_LOGE(tag, "Password too long: %zu bytes (max %d)", strlen(pass), NATS_MAX_CREDENTIAL_LEN);
                    last_error_code = NATS_ERR_INVALID_ARG;
                    this->pass = NULL;  // Reject invalid password
                }
                this->user = keep(this->user);
                this->pass = keep(this->pass);
                nats_server_t server = {keep(hostname), port, NATS_TRANSPORT_TCP, NULL};
                servers.push_back(server);
                if (tls_cfg != NULL) {
                    tls_config = *tls_cfg;
                    keep_tls();
                } else {
                    memset(&tls_config, 0, sizeof(nats_tls_config_t));
                }
                memset(&auth_config, 0, sizeof(nats_auth_config_t));
                memset(server_nonce, 0, sizeof(server_nonce));
                memset(&metrics, 0, sizeof(nats_connection_metrics_t));
                last_error_code = (last_error_code == NATS_ERR_INVALID_ARG) ? NATS_ERR_INVALID_ARG : NATS_ERR_NONE;
                server_max_payload = NATS_MAX_PAYLOAD_SIZE;  // Default, updated by INFO
                mutex = xSemaphoreCreateRecursiveMutex();
                io_mutex = xSemaphoreCreateRecursiveMutex();
                state_mutex = xSemaphoreCreateRecursiveMutex();
                recv_mutex = xSemaphoreCreateRecursiveMutex();
                if (mutex == NULL || io_mutex == NULL || state_mutex == NULL || recv_mutex == NULL) {
                    ESP_LOGE(tag, "Failed to create mutex - out of memory");
                    last_error_code = NATS_ERR_OUT_OF_MEMORY;
                    if (mutex != NULL) vSemaphoreDelete(mutex);
                    if (io_mutex != NULL) vSemaphoreDelete(io_mutex);
                    if (state_mutex != NULL) vSemaphoreDelete(state_mutex);
                    if (recv_mutex != NULL) vSemaphoreDelete(recv_mutex);
                    mutex = io_mutex = state_mutex = recv_mutex = NULL;
                } else {
                    // Validate TLS configuration if provided
                    if (!validate_tls_config()) {
                        ESP_LOGE(tag, "Invalid TLS configuration in constructor");
                    }
                }
            }

        /**
         * Multiple servers constructor with failover support
         *
         * @param server_list Array of server definitions (hostname + port)
         * @param server_count Number of servers in the array
         * @param user Optional username for authentication
         * @param pass Optional password for authentication
         * @param tls_cfg Optional TLS configuration
         *
         * @note Every string and certificate passed in is copied: the caller may
         *       free its own as soon as the constructor returns.
         */
        NATS(const nats_server_t* server_list,
                size_t server_count,
                const char* user = NULL,
                const char* pass = NULL,
                const nats_tls_config_t* tls_cfg = NULL) :
            transport(NULL),
            owns_transport(false),
            sockfd(-1),
            mbedtls_ssl(NULL),
            mbedtls_conf(NULL),
            mbedtls_cacert(NULL),
            mbedtls_clientcert(NULL),
            mbedtls_clientkey(NULL),
#if MBEDTLS_VERSION_NUMBER < 0x04000000
            mbedtls_entropy(NULL),
            mbedtls_ctr_drbg(NULL),
#endif
            using_mbedtls_directly(false),
            current_server_idx(0),
            user(user),
            pass(pass),
            ping_timer(NATS_PING_INTERVAL),
            reconnect_timer(NATS_RECONNECT_INTERVAL),
            outstanding_pings(0),
            reconnect_attempts(0),
            last_reconnect_attempt(0),
            connect_state(DISCONNECTED),
            log_tick_count(0),
            last_error_code(NATS_ERR_NONE),
            connected(false),
            max_outstanding_pings(3),
            max_reconnect_attempts(-1),
            exponential_backoff_enabled(true),
            message_buffering_enabled(true),
            max_pending_messages(NATS_MAX_PENDING_MESSAGES),
            on_connect(nullptr),
            on_disconnect(nullptr),
            on_error(nullptr) {
                // Validate server configuration
                if (server_list != NULL && server_count > 0) {
                    for (size_t i = 0; i < server_count; i++) {
                        // Validate port range for each server
                        if (server_list[i].port < 1 || server_list[i].port > 65535) {
                            ESP_LOGE(tag, "Invalid port number for server %zu: %d (must be 1-65535)",
                                     i, server_list[i].port);
                            last_error_code = NATS_ERR_INVALID_ARG;
                            // Skip this server
                            continue;
                        }
                        nats_server_t server = server_list[i];
                        server.hostname = keep(server.hostname);
                        server.ws_path = keep(server.ws_path);
                        servers.push_back(server);
                    }
                    // Check if we added any valid servers
                    if (servers.size() == 0) {
                        ESP_LOGE(tag, "No valid servers in server list");
                        last_error_code = NATS_ERR_INVALID_ARG;
                    }
                } else {
                    ESP_LOGE(tag, "Invalid server configuration: server_list=%p, count=%zu",
                             server_list, server_count);
                    last_error_code = NATS_ERR_INVALID_ARG;
                }
                // Validate credential lengths (Issue #31)
                if (user != NULL && strlen(user) > NATS_MAX_CREDENTIAL_LEN) {
                    ESP_LOGE(tag, "Username too long: %zu bytes (max %d)", strlen(user), NATS_MAX_CREDENTIAL_LEN);
                    last_error_code = NATS_ERR_INVALID_ARG;
                    this->user = NULL;  // Reject invalid username
                }
                if (pass != NULL && strlen(pass) > NATS_MAX_CREDENTIAL_LEN) {
                    ESP_LOGE(tag, "Password too long: %zu bytes (max %d)", strlen(pass), NATS_MAX_CREDENTIAL_LEN);
                    last_error_code = NATS_ERR_INVALID_ARG;
                    this->pass = NULL;  // Reject invalid password
                }
                // Randomize initial server selection for load distribution.
                // From the servers kept, not server_count: one refused above
                // would leave the index past the end of the list.
                if (servers.size() > 1) {
                    current_server_idx = NATSUtil::random((int)servers.size());
                }
                this->user = keep(this->user);
                this->pass = keep(this->pass);
                if (tls_cfg != NULL) {
                    tls_config = *tls_cfg;
                    keep_tls();
                } else {
                    memset(&tls_config, 0, sizeof(nats_tls_config_t));
                }
                memset(&auth_config, 0, sizeof(nats_auth_config_t));
                memset(server_nonce, 0, sizeof(server_nonce));
                memset(&metrics, 0, sizeof(nats_connection_metrics_t));
                // last_error_code is left as validation set it: a refused
                // server or credential stays visible to get_last_error().
                server_max_payload = NATS_MAX_PAYLOAD_SIZE;  // Default, updated by INFO
                mutex = xSemaphoreCreateRecursiveMutex();
                io_mutex = xSemaphoreCreateRecursiveMutex();
                state_mutex = xSemaphoreCreateRecursiveMutex();
                recv_mutex = xSemaphoreCreateRecursiveMutex();
                if (mutex == NULL || io_mutex == NULL || state_mutex == NULL || recv_mutex == NULL) {
                    ESP_LOGE(tag, "Failed to create mutex - out of memory");
                    last_error_code = NATS_ERR_OUT_OF_MEMORY;
                    if (mutex != NULL) vSemaphoreDelete(mutex);
                    if (io_mutex != NULL) vSemaphoreDelete(io_mutex);
                    if (state_mutex != NULL) vSemaphoreDelete(state_mutex);
                    if (recv_mutex != NULL) vSemaphoreDelete(recv_mutex);
                    mutex = io_mutex = state_mutex = recv_mutex = NULL;
                } else {
                    // Validate TLS configuration if provided
                    if (!validate_tls_config()) {
                        ESP_LOGE(tag, "Invalid TLS configuration in constructor");
                    }
                }
            }

        // Destructor to cleanup resources
        ~NATS() {
            stop_task();
            if (task_events != NULL) {
                vEventGroupDelete(task_events);
                task_events = NULL;
            }
            // Close the socket if one is open, connected or not
            if (connected || sockfd >= 0) {
                disconnect();
            }

            // Clean up transport if owned
            if (transport != NULL && owns_transport) {
                delete transport;
                transport = NULL;
            }

            // Clean up mbedtls resources if still allocated
            cleanup_mbedtls();

            // Clean up all subscriptions
            if (mutex != NULL) {
                xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
                for (size_t i = 0; i < subs.size(); i++) {
                    if (subs[i] != NULL) {
                        delete subs[i];
                        subs[i] = NULL;
                    }
                }
                for (PullConsumer* o : pulls) delete o;
                pulls.clear();

                // Clean up pending messages
                while (!pending_messages.empty()) {
                    pending_msg_t pmsg = pending_messages.pop();
                    if (pmsg.subject != NULL) free(pmsg.subject);
                    if (pmsg.message != NULL) free(pmsg.message);
                    if (pmsg.reply_to != NULL) free(pmsg.reply_to);
                    if (pmsg.headers != NULL) free(pmsg.headers);
                }
                xSemaphoreGiveRecursive(mutex);

                // Delete the mutexes
                vSemaphoreDelete(mutex);
                mutex = NULL;
                if (io_mutex != NULL) {
                    vSemaphoreDelete(io_mutex);
                    io_mutex = NULL;
                }
                if (state_mutex != NULL) {
                    vSemaphoreDelete(state_mutex);
                    state_mutex = NULL;
                }
                if (recv_mutex != NULL) {
                    vSemaphoreDelete(recv_mutex);
                    recv_mutex = NULL;
                }
            }

            free_kept(kept);
            free_kept(kept_auth);
        }

        // ====================================================================
        // Factory Methods for Creating NATS with Different Transports
        // ====================================================================

        /**
         * Create a NATS client with TCP transport
         *
         * @param hostname Server hostname
         * @param port Server port (default: 4222)
         * @param user Optional username
         * @param pass Optional password
         * @param tls_cfg Optional TLS configuration
         * @return Pointer to new NATS instance (caller owns, delete when done)
         */
        static NATS* create_tcp(const char* hostname,
                                int port = NATS_DEFAULT_PORT,
                                const char* user = NULL,
                                const char* pass = NULL,
                                const nats_tls_config_t* tls_cfg = NULL) {
            return new NATS(hostname, port, user, pass, tls_cfg);
        }

        /**
         * Create a NATS client with TCP transport and multiple servers
         *
         * @param server_list Array of server definitions
         * @param server_count Number of servers
         * @param user Optional username
         * @param pass Optional password
         * @param tls_cfg Optional TLS configuration
         * @return Pointer to new NATS instance (caller owns, delete when done)
         */
        static NATS* create_tcp(const nats_server_t* server_list,
                                size_t server_count,
                                const char* user = NULL,
                                const char* pass = NULL,
                                const nats_tls_config_t* tls_cfg = NULL) {
            return new NATS(server_list, server_count, user, pass, tls_cfg);
        }

#ifdef CONFIG_ESP_WEBSOCKET_CLIENT_ENABLE
        /**
         * Create a NATS client with WebSocket transport
         *
         * @param hostname Server hostname
         * @param port Server port (default: 9222 for ws, 443 for wss)
         * @param user Optional username
         * @param pass Optional password
         * @param tls_cfg Optional TLS configuration (set enabled=true for wss://)
         * @param ws_path WebSocket path (default: "/nats")
         * @return Pointer to new NATS instance, or NULL on failure (caller owns)
         */
        static NATS* create_websocket(const char* hostname,
                                       int port,
                                       const char* user = NULL,
                                       const char* pass = NULL,
                                       const nats_tls_config_t* tls_cfg = NULL,
                                       const char* ws_path = NATS_WEBSOCKET_PATH) {
            // Create WebSocket transport
            WebSocketTransport* ws_transport = new WebSocketTransport();
            if (ws_transport == NULL) {
                ESP_LOGE(tag, "Failed to allocate WebSocket transport");
                return NULL;
            }

            // Create NATS client with single server
            nats_server_t server = {hostname, port, NATS_TRANSPORT_WEBSOCKET, ws_path};
            NATS* nats = new NATS(&server, 1, user, pass, tls_cfg);
            if (nats == NULL) {
                delete ws_transport;
                return NULL;
            }

            // Assign transport
            nats->transport = ws_transport;
            nats->owns_transport = true;

            return nats;
        }

        /**
         * Create a NATS client with WebSocket transport from URI
         *
         * @param uri WebSocket URI (e.g., "ws://host:port/path" or "wss://host:port/path")
         * @param user Optional username
         * @param pass Optional password
         * @param tls_cfg Optional TLS configuration (auto-enabled for wss://)
         * @return Pointer to new NATS instance, or NULL on failure
         */
        static NATS* create_websocket_uri(const char* uri,
                                           const char* user = NULL,
                                           const char* pass = NULL,
                                           const nats_tls_config_t* tls_cfg = NULL) {
            // Parse URI to extract hostname, port, path
            // Format: ws[s]://hostname[:port][/path]
            if (uri == NULL) return NULL;

            bool is_tls = (strncmp(uri, "wss://", 6) == 0);
            const char* host_start = uri + (is_tls ? 6 : 5);  // Skip ws:// or wss://

            // Find port and path
            char hostname[256] = {0};
            int port = is_tls ? 443 : 9222;  // Default ports
            char path[256] = "/nats";

            const char* colon = strchr(host_start, ':');
            const char* slash = strchr(host_start, '/');

            if (colon != NULL && (slash == NULL || colon < slash)) {
                // Have port
                size_t host_len = colon - host_start;
                if (host_len >= sizeof(hostname)) host_len = sizeof(hostname) - 1;
                strncpy(hostname, host_start, host_len);
                hostname[host_len] = '\0';
                port = atoi(colon + 1);
            } else if (slash != NULL) {
                // No port, have path
                size_t host_len = slash - host_start;
                if (host_len >= sizeof(hostname)) host_len = sizeof(hostname) - 1;
                strncpy(hostname, host_start, host_len);
                hostname[host_len] = '\0';
            } else {
                // Just hostname
                strncpy(hostname, host_start, sizeof(hostname) - 1);
            }

            if (slash != NULL) {
                strncpy(path, slash, sizeof(path) - 1);
            }

            // Create TLS config if needed
            nats_tls_config_t tls_config_local;
            memset(&tls_config_local, 0, sizeof(nats_tls_config_t));
            const nats_tls_config_t* tls_to_use = tls_cfg;
            if (is_tls && tls_cfg == NULL) {
                // Nothing to check the server with: connect() refuses it.
                // Pass a CA or the certificate bundle in tls_cfg.
                tls_config_local.enabled = true;
                tls_to_use = &tls_config_local;
            } else if (is_tls && tls_cfg != NULL) {
                tls_config_local = *tls_cfg;
                tls_config_local.enabled = true;
                tls_to_use = &tls_config_local;
            }

            return create_websocket(hostname, port, user, pass, tls_to_use, path);
        }

        /**
         * Create a NATS client with WebSocket transport and multiple servers
         *
         * @param server_list Array of server definitions (with transport_type=NATS_TRANSPORT_WEBSOCKET)
         * @param server_count Number of servers in the array
         * @param user Optional username
         * @param pass Optional password
         * @param tls_cfg Optional TLS configuration (set enabled=true for wss://)
         * @return Pointer to new NATS instance, or NULL on failure
         */
        static NATS* create_websocket(const nats_server_t* server_list,
                                       size_t server_count,
                                       const char* user = NULL,
                                       const char* pass = NULL,
                                       const nats_tls_config_t* tls_cfg = NULL) {
            if (server_list == NULL || server_count == 0) {
                ESP_LOGE(tag, "Invalid server list for WebSocket transport");
                return NULL;
            }

            // Create WebSocket transport
            WebSocketTransport* ws_transport = new WebSocketTransport();
            if (ws_transport == NULL) {
                ESP_LOGE(tag, "Failed to allocate WebSocket transport");
                return NULL;
            }

            // Create server list with WebSocket transport type
            nats_server_t* ws_servers = new nats_server_t[server_count];
            if (ws_servers == NULL) {
                delete ws_transport;
                ESP_LOGE(tag, "Failed to allocate server list");
                return NULL;
            }

            for (size_t i = 0; i < server_count; i++) {
                ws_servers[i].hostname = server_list[i].hostname;
                ws_servers[i].port = server_list[i].port;
                ws_servers[i].transport_type = NATS_TRANSPORT_WEBSOCKET;
                ws_servers[i].ws_path = server_list[i].ws_path ? server_list[i].ws_path : NATS_WEBSOCKET_PATH;
            }

            // Create NATS client
            NATS* nats = new NATS(ws_servers, server_count, user, pass, tls_cfg);
            delete[] ws_servers;  // NATS constructor copies the server list

            if (nats == NULL) {
                delete ws_transport;
                return NULL;
            }

            // Assign transport
            nats->transport = ws_transport;
            nats->owns_transport = true;

            return nats;
        }
#endif // CONFIG_ESP_WEBSOCKET_CLIENT_ENABLE

        /**
         * Set authentication configuration. Strings are copied.
         *
         * For NKey auth give the seed: the client derives the public key and
         * signs the server's nonce itself (Ed25519, nkeys.h). For a .creds
         * file, set_creds() is simpler.
         *
         * Safe to call at any time, from any task, including while the client
         * reconnects: the next CONNECT uses it. That is how a device replaces
         * a credential the server expired or revoked (on_disconnect says
         * NATS_DISCONNECT_AUTH) without restarting.
         */
        void set_auth(const nats_auth_config_t* config) {
            if (config != NULL) {
                AuthLock lock(state_mutex);
                free_kept(kept_auth);
                auth_config = *config;
                auth_config.token = auth_config.token ? keep_in(kept_auth, auth_config.token, strlen(auth_config.token)) : NULL;
                auth_config.jwt = auth_config.jwt ? keep_in(kept_auth, auth_config.jwt, strlen(auth_config.jwt)) : NULL;
                auth_config.nkey_seed = auth_config.nkey_seed ? keep_in(kept_auth, auth_config.nkey_seed, strlen(auth_config.nkey_seed)) : NULL;
            }
        }

        // Authenticates with the contents of a .creds file (user JWT and
        // NKey seed). Same rules as set_auth(). False if the file does not
        // hold both, or the seed does not decode.
        bool set_creds(const char* creds) {
            char* jwt = NULL;
            char* seed = NULL;
            if (!NATSUtil::parse_creds_file(creds, &jwt, &seed)) {
                last_error_code = NATS_ERR_INVALID_CONFIG;
                return false;
            }
            uint8_t raw[32];
            bool ok = NATSNKeys::decode_seed(seed, raw, NULL);
            NATSUtil::secure_zero(raw, sizeof(raw));
            if (ok) {
                nats_auth_config_t a = {};
                a.method = NATS_AUTH_CREDENTIALS;
                a.jwt = jwt;
                a.nkey_seed = seed;
                set_auth(&a);
            } else {
                last_error_code = NATS_ERR_INVALID_CONFIG;
            }
            NATSUtil::secure_free(jwt);
            NATSUtil::secure_free(seed);
            return ok;
        }

        /**
         * Set a custom transport (advanced usage)
         *
         * @param t Transport instance
         * @param take_ownership If true, NATS will delete transport in destructor
         */
        void set_transport(NatsTransport* t, bool take_ownership = false) {
            if (transport != NULL && owns_transport) {
                delete transport;
            }
            transport = t;
            owns_transport = take_ownership;
        }

        /**
         * Get current transport (for advanced usage)
         * @return Current transport, or NULL if using legacy socket mode
         */
        NatsTransport* get_transport() const {
            return transport;
        }

    private:
        bool validate_tls_config() {
            if (!tls_config.enabled) {
                return true;  // No validation needed if TLS is disabled
            }

            // If TLS is enabled and certificate verification is not skipped, a CA source must be provided
            if (!tls_config.skip_cert_verification) {
                bool has_ca_cert = (tls_config.ca_cert != NULL && tls_config.ca_cert_len > 0);
                bool has_crt_bundle = (tls_config.crt_bundle_attach != NULL);
                if (!has_ca_cert && !has_crt_bundle) {
                    ESP_LOGE(tag, "TLS enabled with cert verification but no CA certificate or bundle provided");
                    last_error_code = NATS_ERR_INVALID_CONFIG;
                    return false;
                }
            }

            // If client cert is provided, client key must also be provided (and vice versa)
            if ((tls_config.client_cert != NULL) != (tls_config.client_key != NULL)) {
                ESP_LOGE(tag, "TLS client cert and key must both be provided or both be NULL");
                last_error_code = NATS_ERR_INVALID_CONFIG;
                return false;
            }

            // If client cert is provided, validate lengths
            if (tls_config.client_cert != NULL) {
                if (tls_config.client_cert_len == 0 || tls_config.client_key_len == 0) {
                    ESP_LOGE(tag, "TLS client cert/key provided but length is zero");
                    last_error_code = NATS_ERR_INVALID_CONFIG;
                    return false;
                }
            }

            // Warn if server_name is not set (SNI won't work properly)
            if (tls_config.server_name == NULL && !tls_config.skip_cert_verification) {
                ESP_LOGW(tag, "TLS enabled without server_name - SNI will use hostname from connection");
            }

            return true;
        }

        // One write through the transport, under io_mutex as the socket path
        // is: close_connection() destroys the WebSocket client under it, and
        // must not while another task is in the middle of a send on it. The
        // connected check is inside the lock for the same reason. Returns
        // false, sending nothing, when the transport is not connected.
        bool transport_send(const char* data, size_t len, bool line, int* ret) {
            if (io_mutex != NULL) xSemaphoreTakeRecursive(io_mutex, portMAX_DELAY);
            bool up = transport->is_connected();
            if (up) *ret = line ? transport->send_line(data) : transport->send_data(data, len);
            if (up && (*ret < 0 || (!line && (size_t)*ret != len))) broken = true;  // see close_connection()
            if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
            return up;
        }

        // Send raw data without appending CRLF (for binary payloads)
        bool send_raw(const char* data, size_t len) {
            if (data == NULL || len == 0) return true;

            // Use transport if available
            if (transport != NULL) {
                int ret = 0;
                if (!transport_send(data, len, false, &ret)) {
                    // Not connected: fall through, as before
                } else if (ret < 0 || (size_t)ret != len) {
                    ESP_LOGE(tag, "Transport send_data failed");
                    last_error_code = transport->get_last_error();
                    close_connection();
                    return false;
                } else {
                    return true;
                }
            }

            // Legacy socket mode
            ssize_t ret;
            bool success = true;

            // Protect TLS/socket I/O operations with io_mutex
            if (io_mutex != NULL) xSemaphoreTakeRecursive(io_mutex, portMAX_DELAY);

            if (using_mbedtls_directly && mbedtls_ssl != NULL) {
                // Use mbedtls directly (STARTTLS mode).
                // Per mbedtls docs, ssl_write may return short or WANT_READ/WANT_WRITE
                // (esp. under TLS 1.3 when post-handshake messages must be processed).
                // Loop until all bytes are sent or a fatal error occurs.
                size_t total_sent = 0;
                ret = 0;
                while (total_sent < len) {
                    ret = mbedtls_ssl_write(mbedtls_ssl,
                                            (const unsigned char*)data + total_sent,
                                            len - total_sent);
                    if (NATS_TLS_IS_RETRYABLE(ret)) {
                        vTaskDelay(pdMS_TO_TICKS(10));
                        continue;
                    }
                    if (ret < 0) {
                        ESP_LOGE(tag, "mbedtls write failed: %d", (int)ret);
                        last_error_code = NATS_ERR_SOCKET_FAILED;
                        success = false;
                        break;
                    }
                    total_sent += (size_t)ret;
                }
            } else {
                if (sockfd < 0) {
                    if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
                    return false;
                }
                size_t total_sent = 0;
                while (total_sent < len) {
                    ret = ::send(sockfd, data + total_sent, len - total_sent, 0);
                    if (ret <= 0) {
                        ESP_LOGE(tag, "Socket send failed: %d", errno);
                        last_error_code = NATS_ERR_SOCKET_FAILED;
                        success = false;
                        break;
                    }
                    total_sent += (size_t)ret;
                }
            }

            if (!success) broken = true;  // under io_mutex: see close_connection()
            if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);

            if (!success) {
                close_connection();
            }
            return success;
        }

        void send(const char* msg) {
            if (msg == NULL) return;
            size_t len = strlen(msg);

            // Use transport if available
            if (transport != NULL) {
                int ret = 0;
                if (!transport_send(msg, len, true, &ret)) {
                    // Not connected: fall through, as before
                } else if (ret < 0) {
                    ESP_LOGE(tag, "Transport send_line failed");
                    last_error_code = transport->get_last_error();
                    close_connection();
                    return;
                } else {
                    metrics.bytes_sent += len + strlen(NATS_CR_LF);
                    return;
                }
            }

            // Legacy socket mode
            ssize_t ret;
            bool need_disconnect = false;  // Flag to track if we need to disconnect

            // Protect TLS/socket I/O operations with io_mutex
            if (io_mutex != NULL) xSemaphoreTakeRecursive(io_mutex, portMAX_DELAY);

            // mbedtls writes may return short or WANT_READ/WANT_WRITE
            // (esp. under TLS 1.3). Loop until all bytes flushed.
            auto write_all_mbedtls = [this](const unsigned char* p, size_t n) -> int {
                size_t sent = 0;
                while (sent < n) {
                    int r = mbedtls_ssl_write(mbedtls_ssl, p + sent, n - sent);
                    if (NATS_TLS_IS_RETRYABLE(r)) {
                        vTaskDelay(pdMS_TO_TICKS(10));
                        continue;
                    }
                    if (r < 0) return r;
                    sent += (size_t)r;
                }
                return (int)sent;
            };

            if (using_mbedtls_directly && mbedtls_ssl != NULL) {
                ret = write_all_mbedtls((const unsigned char*)msg, len);
                if (ret < 0) {
                    ESP_LOGE(tag, "mbedtls write failed: %d", (int)ret);
                    last_error_code = NATS_ERR_SOCKET_FAILED;
                    need_disconnect = true;
                } else {
                    ret = write_all_mbedtls((const unsigned char*)NATS_CR_LF, strlen(NATS_CR_LF));
                    if (ret < 0) {
                        ESP_LOGE(tag, "mbedtls write CRLF failed: %d", (int)ret);
                        last_error_code = NATS_ERR_SOCKET_FAILED;
                        need_disconnect = true;
                    }
                }
            } else {
                if (sockfd < 0) {
                    if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
                    return;
                }
                ret = ::send(sockfd, msg, len, 0);
                if (ret < 0) {
                    ESP_LOGE(tag, "Socket send failed: %d", errno);
                    last_error_code = NATS_ERR_SOCKET_FAILED;
                    need_disconnect = true;  // Set flag instead of calling disconnect()
                } else {
                    ret = ::send(sockfd, NATS_CR_LF, strlen(NATS_CR_LF), 0);
                    if (ret < 0) {
                        ESP_LOGE(tag, "Socket send CRLF failed: %d", errno);
                        last_error_code = NATS_ERR_SOCKET_FAILED;
                        need_disconnect = true;  // Set flag instead of calling disconnect()
                    }
                }
            }

            if (need_disconnect) broken = true;  // under io_mutex: see close_connection()
            // Release mutex BEFORE calling disconnect() to avoid holding mutex across blocking operations
            if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);

            // Check flag AFTER releasing mutex (fixes TOCTOU race condition)
            if (need_disconnect) {
                close_connection();
                return;
            }

            metrics.bytes_sent += len + strlen(NATS_CR_LF);
        }

        // PUB <subject> [reply-to] <#bytes>\r\n<payload>\r\n, in one buffer and
        // one write. As two writes, another task's PUB, a service reply or a
        // PONG could land between the line and its payload, and the server
        // would read the wrong bytes as the payload. HPUB does the same.
        bool send_pub(const char* subject, const char* replyto, const uint8_t* data, size_t len) {
            bool has_reply = replyto != NULL && replyto[0] != '\0';
            size_t buf_size = 32 + strlen(subject) + (has_reply ? strlen(replyto) : 0) + len;
            char* buf = (char*)malloc(buf_size);
            if (buf == NULL) {
                ESP_LOGE(tag, "Failed to allocate PUB buffer");
                last_error_code = NATS_ERR_OUT_OF_MEMORY;
                return false;
            }
            int offset = has_reply
                ? snprintf(buf, buf_size, "PUB %s %s %lu\r\n", subject, replyto, (unsigned long)len)
                : snprintf(buf, buf_size, "PUB %s %lu\r\n", subject, (unsigned long)len);
            if (len > 0) memcpy(buf + offset, data, len);
            offset += len;
            memcpy(buf + offset, NATS_CR_LF, 2);
            offset += 2;
            bool ok = send_raw(buf, offset);
            free(buf);
            if (!ok) return false;
            metrics.msgs_sent++;
            metrics.bytes_sent += offset;
            return true;
        }

        // HPUB <subject> [reply-to] <header_size> <total_size>\r\n<headers><payload>\r\n,
        // in one buffer and one send, as send_pub does.
        bool send_hpub(const char* subject, const char* replyto, const char* headers,
                       const uint8_t* data, size_t len) {
            size_t header_len = strlen(headers);
            size_t total_len = header_len + len;
            bool has_reply = replyto != NULL && replyto[0] != '\0';
            size_t buf_size = 64 + strlen(subject) + (has_reply ? strlen(replyto) : 0) + total_len;
            char* buf = (char*)malloc(buf_size);
            if (buf == NULL) {
                ESP_LOGE(tag, "Failed to allocate HPUB buffer");
                last_error_code = NATS_ERR_OUT_OF_MEMORY;
                return false;
            }
            int offset = has_reply
                ? snprintf(buf, buf_size, "HPUB %s %s %lu %lu\r\n", subject, replyto,
                           (unsigned long)header_len, (unsigned long)total_len)
                : snprintf(buf, buf_size, "HPUB %s %lu %lu\r\n", subject,
                           (unsigned long)header_len, (unsigned long)total_len);
            memcpy(buf + offset, headers, header_len);
            offset += header_len;
            if (len > 0) memcpy(buf + offset, data, len);
            offset += len;
            memcpy(buf + offset, NATS_CR_LF, 2);
            offset += 2;
            bool ok = send_raw(buf, offset);
            free(buf);
            if (!ok) return false;
            metrics.msgs_sent++;
            metrics.bytes_sent += offset;
            return true;
        }

        // Sets *strp on every path: a malloc'd string, "" for empty output
        // included, or NULL with -1 on error.
        int vasprintf(char** strp, const char* fmt, va_list ap) {
            *strp = NULL;
            va_list ap2;
            va_copy(ap2, ap);
            char tmp[1];
            int size = vsnprintf(tmp, 1, fmt, ap2);
            va_end(ap2);
            if (size < 0) return -1;
            size += 1;
            *strp = (char*)malloc(size * sizeof(char));
            if (*strp == NULL) {
                ESP_LOGE(tag, "Failed to allocate memory in vasprintf");
                last_error_code = NATS_ERR_OUT_OF_MEMORY;
                return -1;
            }
            return vsnprintf(*strp, size, fmt, ap);
        }

        void send_fmt(const char* fmt, ...) {
            va_list args;
            va_start(args, fmt);
            char* buf;
            int ret = vasprintf(&buf, fmt, args);
            va_end(args);
            if (ret >= 0) {
                send(buf);
                // Securely zero buffer before freeing (may contain credentials)
                NATSUtil::secure_free(buf);
            }
        }

        // Holds a recursive mutex for a scope.
        struct AuthLock {
            SemaphoreHandle_t m;
            explicit AuthLock(SemaphoreHandle_t m) : m(m) { if (m != NULL) xSemaphoreTakeRecursive(m, portMAX_DELAY); }
            ~AuthLock() { if (m != NULL) xSemaphoreGiveRecursive(m); }
        };

        bool send_connect() {
            // set_auth() may run on another task: hold its lock while reading auth_config.
            AuthLock lock(state_mutex);
            // Build CONNECT JSON with appropriate auth fields
            // Include headers:true to enable HPUB/HMSG support
            // Include no_responders:true to get fast failure on request/reply with no subscribers
            // Room for the fixed fields, a signature and public key, and each
            // credential at its longest escaped (6 bytes a character). A
            // fixed 2 KB refused a user JWT with many permissions.
            size_t buf_size = 512;
            if (user != NULL) buf_size += strlen(user) * 6;
            if (pass != NULL) buf_size += strlen(pass) * 6;
            if (auth_config.token != NULL) buf_size += strlen(auth_config.token) * 6;
            if (auth_config.jwt != NULL) buf_size += strlen(auth_config.jwt);
            char* buf = (char*)malloc(buf_size);
            if (buf == NULL) {
                ESP_LOGE(tag, "Failed to allocate CONNECT buffer");
                last_error_code = NATS_ERR_OUT_OF_MEMORY;
                return false;
            }

            int offset = snprintf(buf, buf_size,
                "CONNECT {"
                    "\"verbose\":%s,"
                    "\"pedantic\":%s,"
                    "\"lang\":\"%s\","
                    "\"version\":\"%s\","
                    "\"protocol\":1,"
                    "\"headers\":true,"
                    "\"no_responders\":true",
                NATS_CONF_VERBOSE ? "true" : "false",
                NATS_CONF_PEDANTIC ? "true" : "false",
                NATS_CLIENT_LANG,
                NATS_CLIENT_VERSION);
            if (offset < 0 || (size_t)offset >= buf_size) {
                ESP_LOGE(tag, "CONNECT buffer overflow");
                NATSUtil::secure_free(buf);
                return false;
            }

            // Add authentication fields based on method
            switch (auth_config.method) {
                case NATS_AUTH_USER_PASS:
                    if (user != NULL && pass != NULL) {
                        // Escape credentials to prevent JSON injection
                        char escaped_user[NATS_MAX_CREDENTIAL_LEN * 2 + 1];
                        char escaped_pass[NATS_MAX_CREDENTIAL_LEN * 2 + 1];
                        if (json_escape(user, escaped_user, sizeof(escaped_user)) < 0 ||
                            json_escape(pass, escaped_pass, sizeof(escaped_pass)) < 0) {
                            ESP_LOGE(tag, "Failed to escape credentials");
                            NATSUtil::secure_free(buf);
                            return false;
                        }
                        int n = snprintf(buf + offset, buf_size - offset,
                            ",\"user\":\"%s\",\"pass\":\"%s\"", escaped_user, escaped_pass);
                        if (n < 0 || (size_t)n >= (buf_size - (size_t)offset)) {
                            ESP_LOGE(tag, "CONNECT buffer overflow");
                            NATSUtil::secure_free(buf);
                            return false;
                        }
                        offset += n;
                    }
                    break;

                case NATS_AUTH_TOKEN:
                    if (auth_config.token != NULL) {
                        // Escaped like user and pass: a " or \ in the token
                        // would otherwise break the JSON.
                        size_t esc_size = strlen(auth_config.token) * 6 + 1;
                        char* escaped_token = (char*)malloc(esc_size);
                        if (escaped_token == NULL ||
                            json_escape(auth_config.token, escaped_token, esc_size) < 0) {
                            ESP_LOGE(tag, "Failed to escape token");
                            last_error_code = NATS_ERR_OUT_OF_MEMORY;
                            NATSUtil::secure_free(escaped_token);
                            NATSUtil::secure_free(buf);
                            return false;
                        }
                        int n = snprintf(buf + offset, buf_size - offset,
                            ",\"auth_token\":\"%s\"", escaped_token);
                        NATSUtil::secure_free(escaped_token);
                        if (n < 0 || (size_t)n >= (buf_size - (size_t)offset)) {
                            ESP_LOGE(tag, "CONNECT buffer overflow");
                            NATSUtil::secure_free(buf);
                            return false;
                        }
                        offset += n;
                    }
                    break;

                case NATS_AUTH_NKEY:
                case NATS_AUTH_CREDENTIALS:
                    if (auth_config.nkey_seed != NULL && server_nonce[0] == '\0') {
                        ESP_LOGW(tag, "NKey auth: no server nonce received, signature will be skipped");
                    }
                    // JWT token
                    if (auth_config.jwt != NULL) {
                        int n = snprintf(buf + offset, buf_size - offset,
                            ",\"jwt\":\"%s\"", auth_config.jwt);
                        if (n < 0 || (size_t)n >= (buf_size - (size_t)offset)) {
                            ESP_LOGE(tag, "CONNECT buffer overflow");
                            NATSUtil::secure_free(buf);
                            return false;
                        }
                        offset += n;
                    }
                    // NKey signature (sign server nonce with seed)
                    if (auth_config.nkey_seed != NULL && server_nonce[0] != '\0') {
                        // With a JWT the server takes the public key from it;
                        // without one it needs "nkey".
                        char nkey_public[64] = "";
                        if (auth_config.jwt == NULL &&
                            !NATSNKeys::public_key(auth_config.nkey_seed, nkey_public, sizeof(nkey_public))) {
                            ESP_LOGE(tag, "NKey seed does not decode");
                            last_error_code = NATS_ERR_INVALID_CONFIG;
                            NATSUtil::secure_free(buf);
                            return false;
                        }
                        uint8_t signature[64];
                        size_t sig_len = 64;
                        if (NATSNKeys::sign(auth_config.nkey_seed,
                                (const uint8_t*)server_nonce, strlen(server_nonce), signature)) {
                            if (sig_len != 64) {
                                ESP_LOGE(tag, "NKey signature has unexpected length: %zu (expected 64)", sig_len);
                            } else {
                                // Base64-encode signature for CONNECT
                                char sig_b64[128];
                                int b64_ret = NATSUtil::base64_encode(signature, sig_len, sig_b64, sizeof(sig_b64));
                                if (b64_ret < 0) {
                                    ESP_LOGE(tag, "Failed to base64-encode NKey signature");
                                } else {
                                    int n = snprintf(buf + offset, buf_size - offset,
                                        ",\"sig\":\"%s\"", sig_b64);
                                    if (n < 0 || (size_t)n >= (buf_size - (size_t)offset)) {
                                        ESP_LOGE(tag, "CONNECT buffer overflow");
                                        NATSUtil::secure_free(buf);
                                        return false;
                                    }
                                    offset += n;
                                    // Include nkey public key
                                    if (nkey_public[0] != '\0') {
                                        int n2 = snprintf(buf + offset, buf_size - offset,
                                            ",\"nkey\":\"%s\"", nkey_public);
                                        if (n2 < 0 || (size_t)n2 >= (buf_size - (size_t)offset)) {
                                            ESP_LOGE(tag, "CONNECT buffer overflow");
                                            NATSUtil::secure_free(buf);
                                            return false;
                                        }
                                        offset += n2;
                                    }
                                }
                            }
                        } else {
                            ESP_LOGE(tag, "NKey signature failed");
                        }
                    }
                    break;

                case NATS_AUTH_NONE:
                default:
                    // Legacy fallback: use user/pass if set via constructor
                    if (user != NULL && pass != NULL) {
                        char escaped_user[NATS_MAX_CREDENTIAL_LEN * 2 + 1];
                        char escaped_pass[NATS_MAX_CREDENTIAL_LEN * 2 + 1];
                        if (json_escape(user, escaped_user, sizeof(escaped_user)) < 0 ||
                            json_escape(pass, escaped_pass, sizeof(escaped_pass)) < 0) {
                            ESP_LOGE(tag, "Failed to escape credentials");
                            NATSUtil::secure_free(buf);
                            return false;
                        }
                        int n = snprintf(buf + offset, buf_size - offset,
                            ",\"user\":\"%s\",\"pass\":\"%s\"", escaped_user, escaped_pass);
                        if (n < 0 || (size_t)n >= (buf_size - (size_t)offset)) {
                            ESP_LOGE(tag, "CONNECT buffer overflow");
                            NATSUtil::secure_free(buf);
                            return false;
                        }
                        offset += n;
                    }
                    break;
            }

            // Close JSON
            int close_n = snprintf(buf + offset, buf_size - offset, "}");
            if (close_n < 0 || (size_t)close_n >= (buf_size - (size_t)offset)) {
                ESP_LOGE(tag, "CONNECT buffer overflow at close");
                NATSUtil::secure_free(buf);
                return false;
            }

            send(buf);
            NATSUtil::secure_free(buf);
            return true;
        }

        /**
         * Read exactly n bytes from socket (for binary payloads like MSG/HMSG)
         * Does NOT interpret \r or \n specially - reads raw bytes
         * Returns malloc'd buffer of size n+1 (null-terminated), or NULL on error
         */
        char* client_read_bytes(size_t n) {
            if (n == 0) {
                char* buf = (char*)calloc(1, sizeof(char));
                return buf;
            }

            // Use transport if available
            if (transport != NULL && transport->is_connected()) {
                char* buf = transport->read_bytes(n);
                if (buf == NULL) {
                    ESP_LOGE(tag, "Transport read_bytes failed");
                    last_error_code = transport->get_last_error();
                    close_connection();
                }
                return buf;
            }

            // Legacy socket mode - Allocate n+1 for null terminator
            char* buf = (char*)malloc(n + 1);
            if (buf == NULL) {
                ESP_LOGE(tag, "Failed to allocate read buffer for %zu bytes", n);
                close_connection();
                return NULL;
            }

            size_t total_read = 0;

            // Protect TLS/socket I/O operations with io_mutex
            if (io_mutex != NULL) xSemaphoreTakeRecursive(io_mutex, portMAX_DELAY);

            while (total_read < n) {
                int ret;
                size_t to_read = n - total_read;

                if (using_mbedtls_directly && mbedtls_ssl != NULL) {
                    ret = mbedtls_ssl_read(mbedtls_ssl, (unsigned char*)(buf + total_read), to_read);
                } else {
                    ret = ::recv(sockfd, buf + total_read, to_read, 0);
                }

                // mbedtls 1.3 may emit WANT_READ/WANT_WRITE mid-stream (post-handshake
                // NewSessionTicket etc.); retry instead of tearing down the connection.
                if (NATS_TLS_IS_RETRYABLE(ret)) {
                    vTaskDelay(pdMS_TO_TICKS(10));
                    continue;
                }

                if (ret <= 0) {
                    if (ret < 0) {
                        ESP_LOGE(tag, "Read error: %d", ret);
                        last_error_code = NATS_ERR_SOCKET_FAILED;
                    }
                    if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
                    free(buf);
                    close_connection();
                    return NULL;
                }
                total_read += ret;
            }

            if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
            buf[n] = '\0';
            return buf;
        }

        /**
         * Skip exactly n bytes from socket (consume trailing \r\n after payloads)
         */
        void client_skip_bytes(size_t n) {
            if (n == 0) return;

            // Use transport if available
            if (transport != NULL && transport->is_connected()) {
                transport->skip_bytes(n);
                return;
            }

            // Legacy socket mode
            char discard[256];
            size_t remaining = n;

            if (io_mutex != NULL) xSemaphoreTakeRecursive(io_mutex, portMAX_DELAY);

            while (remaining > 0) {
                size_t to_read = (remaining < sizeof(discard)) ? remaining : sizeof(discard);
                int ret;

                if (using_mbedtls_directly && mbedtls_ssl != NULL) {
                    ret = mbedtls_ssl_read(mbedtls_ssl, (unsigned char*)discard, to_read);
                } else {
                    ret = ::recv(sockfd, discard, to_read, 0);
                }

                if (NATS_TLS_IS_RETRYABLE(ret)) {
                    vTaskDelay(pdMS_TO_TICKS(10));
                    continue;
                }

                if (ret <= 0) {
                    if (ret < 0) {
                        ESP_LOGE(tag, "Skip bytes error: %d", ret);
                    }
                    if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
                    close_connection();
                    return;
                }
                remaining -= ret;
            }

            if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
        }

        // A MSG or HMSG line that does not parse. How many bytes of payload
        // follow is unknown, so the stream cannot be followed: close.
        void bad_msg_line(char* buf) {
            ESP_LOGE(tag, "Unreadable message line from the server: closing");
            last_error_code = NATS_ERR_PROTOCOL_ERROR;
            free(buf);
            close_connection();
        }

        // A message over this client's size limits: read past its payload
        // and trailing CRLF, so the next line is a protocol line again, and
        // drop it. Returning without reading it left the payload to be read
        // as protocol lines.
        void skip_msg(char* buf, size_t bytes) {
            ESP_LOGE(tag, "Message of %zu bytes is over the size limits: dropped", bytes);
            free(buf);
            client_skip_bytes(bytes + 2);
        }

        char* client_readline(size_t cap = 128) {
            // Use transport if available
            if (transport != NULL && transport->is_connected()) {
                char* line = transport->read_line(cap);
                if (line == NULL || (line[0] == '\0' && !transport->is_connected())) {
                    // Empty string with disconnected transport means error
                    if (line != NULL && line[0] == '\0' && !transport->is_connected()) {
                        ESP_LOGE(tag, "Transport read_line failed");
                        last_error_code = transport->get_last_error();
                        free(line);
                        close_connection();
                        return (char*)calloc(1, sizeof(char));
                    }
                }
                return line;
            }

            // Legacy socket mode
            char* buf = (char*)malloc(cap * sizeof(char));
            if (buf == NULL) {
                ESP_LOGE(tag, "Failed to allocate readline buffer");
                close_connection();
                return (char*)calloc(1, sizeof(char)); // Return empty string
            }
            int i = 0;
            char c;
            int ret;

            // Protect TLS/socket I/O operations with io_mutex
            if (io_mutex != NULL) xSemaphoreTakeRecursive(io_mutex, portMAX_DELAY);

            while (true) {
                if (using_mbedtls_directly && mbedtls_ssl != NULL) {
                    ret = mbedtls_ssl_read(mbedtls_ssl, (unsigned char*)&c, 1);
                } else {
                    ret = ::recv(sockfd, &c, 1, 0);
                }
                if (NATS_TLS_IS_RETRYABLE(ret)) {
                    vTaskDelay(pdMS_TO_TICKS(10));
                    continue;
                }
                if (ret <= 0) {
                    // Connection closed (0) or error (-1)
                    if (ret < 0) {
                        ESP_LOGE(tag, "Read error: %d", ret);
                        last_error_code = NATS_ERR_SOCKET_FAILED;
                    }
                    if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
                    free(buf);
                    close_connection();
                    return (char*)calloc(1, sizeof(char)); // Return empty string
                }
                if (c == '\r') continue;
                if (c == '\n') break;
                if (i >= cap - 1) {  // Leave room for null terminator
                    // Enforce maximum line size limit
                    if (cap >= NATS_MAX_LINE_SIZE) {
                        ESP_LOGE(tag, "Line too long (exceeds %d bytes)", NATS_MAX_LINE_SIZE);
                        if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
                        free(buf);
                        close_connection();
                        return (char*)calloc(1, sizeof(char));
                    }
                    // Check for overflow before doubling capacity
                    if (cap > SIZE_MAX / 2) {
                        ESP_LOGE(tag, "Readline buffer too large");
                        if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
                        free(buf);
                        close_connection();
                        return (char*)calloc(1, sizeof(char));
                    }
                    cap *= 2;
                    char* newbuf = (char*)realloc(buf, cap + 1);  // +1 for null terminator
                    if (newbuf == NULL) {
                        ESP_LOGE(tag, "Failed to realloc readline buffer");
                        if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
                        free(buf);
                        close_connection();
                        return (char*)calloc(1, sizeof(char));
                    }
                    buf = newbuf;
                }
                buf[i++] = c;
            }

            if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
            buf[i] = '\0';
            return buf;
        }

        void recv() {
            char* buf = client_readline();

            // Handle INFO before strtok to preserve JSON integrity
            // (strtok splits on spaces and would destroy the JSON payload)
            if (strncmp(buf, "INFO ", 5) == 0) {
                const char* json_str = buf + 5;
                while (*json_str == ' ') json_str++;  // Skip extra whitespace

                bool server_tls_required = false;
                if (*json_str == '{') {
                    cJSON* info_json = cJSON_Parse(json_str);
                    if (info_json != NULL) {
                        // Extract max_payload
                        cJSON* max_payload_item = cJSON_GetObjectItemCaseSensitive(info_json, "max_payload");
                        if (cJSON_IsNumber(max_payload_item) && max_payload_item->valuedouble > 0) {
                            server_max_payload = (size_t)max_payload_item->valuedouble;
                            ESP_LOGI(tag, "Server max_payload: %zu bytes", server_max_payload);
                        }
                        // Check if server requires TLS
                        cJSON* tls_required_item = cJSON_GetObjectItemCaseSensitive(info_json, "tls_required");
                        if (cJSON_IsTrue(tls_required_item)) {
                            server_tls_required = true;
                            ESP_LOGI(tag, "Server requires TLS");
                        }
                        // Extract server nonce for NKey authentication
                        server_nonce[0] = '\0';  // Clear stale nonce before parsing new INFO
                        cJSON* nonce_item = cJSON_GetObjectItemCaseSensitive(info_json, "nonce");
                        if (cJSON_IsString(nonce_item) && nonce_item->valuestring != NULL) {
                            size_t nonce_len = strlen(nonce_item->valuestring);
                            if (nonce_len < sizeof(server_nonce)) {
                                memcpy(server_nonce, nonce_item->valuestring, nonce_len);
                                server_nonce[nonce_len] = '\0';
                                ESP_LOGD(tag, "Server nonce: %s", server_nonce);
                            }
                        }
                        cJSON_Delete(info_json);
                    } else {
                        ESP_LOGW(tag, "Failed to parse INFO JSON");
                    }
                }

                // NATS STARTTLS: Upgrade to TLS if server requires it and TLS is configured.
                // Guard against upgrading a connection that's already TLS: an async
                // INFO arrives after the upgrade, and upgrading twice wedges reconnect.
                if (server_tls_required && transport == NULL) {
                    bool already_tls = using_mbedtls_directly;
                    if (already_tls) {
                        ESP_LOGI(tag, "Server requires TLS - already secured (native TLS)");
                    } else {
                        if (!tls_config.enabled) {
                            ESP_LOGE(tag, "Server requires TLS but TLS not configured");
                            last_error_code = NATS_ERR_TLS_CONNECTION_FAILED;
                            close_connection();
                            free(buf);
                            return;
                        }
                        if (!upgrade_to_tls()) {
                            ESP_LOGE(tag, "TLS upgrade failed");
                            close_connection();
                            free(buf);
                            return;
                        }
                    }
                } else if (server_tls_required && transport != NULL) {
                    ESP_LOGI(tag, "Server requires TLS - already secured via transport (wss://)");
                }

                // Only perform handshake on first INFO (avoid duplicate CONNECT on async INFO updates)
                if (!connected) {
                    if (!awaiting_connect_pong) {
                        // CONNECT, then PING. The server answers PONG only once
                        // it has accepted CONNECT, and -ERR (or closes) if it has
                        // not: a bad credential, a revoked user, a refused client
                        // certificate. The connection counts from the PONG.
                        // If no CONNECT could be built (a credential too long
                        // to escape, no memory), close rather than send PING
                        // and have the server's refusal read as a bad credential.
                        if (!send_connect()) {
                            if (last_error_code != NATS_ERR_OUT_OF_MEMORY) last_error_code = NATS_ERR_INVALID_CONFIG;
                            close_connection();
                            free(buf);
                            return;
                        }
                        send(NATS_CTRL_PING);
                        awaiting_connect_pong = true;
                    }
                } else {
                    // Already connected - just update server capabilities
                    ESP_LOGD(tag, "Received async INFO update (already connected)");
                }
                free(buf);
                return;
            }

            // -ERR before strtok too: its text has spaces in it.
            if (strncmp(buf, NATS_CTRL_ERR, strlen(NATS_CTRL_ERR)) == 0) {
                handle_server_error(buf + strlen(NATS_CTRL_ERR));
                free(buf);
                return;
            }

            size_t argc = 0;
            const char* argv[NATS_MAX_ARGV] = {};
            for (int i = 0; i < NATS_MAX_ARGV; i++) {
                argv[i] = strtok((i == 0) ? buf : NULL, " ");
                if (argv[i] == NULL) break;
                argc++;
                if (argc >= NATS_MAX_ARGV) break;  // Safety: prevent overflow
            }
            if (argc == 0) { free(buf); return; }
            if (strcmp(argv[0], NATS_CTRL_MSG) == 0) {
                if (argc != 4 && argc != 5) { bad_msg_line(buf); return; }
                char* endptr;
                long sid_long = strtol(argv[2], &endptr, 10);
                if (*endptr != '\0' || sid_long < 0 || sid_long > INT_MAX) { bad_msg_line(buf); return; }
                int sid = (int)sid_long;

                long payload_size_long = strtol((argc == 5)? argv[4] : argv[3], &endptr, 10);
                if (*endptr != '\0' || payload_size_long < 0 || payload_size_long > INT_MAX) { bad_msg_line(buf); return; }
                int payload_size = (int)payload_size_long;
                if (payload_size > NATS_MAX_PAYLOAD_SIZE) { skip_msg(buf, payload_size); return; }

                // Read exactly payload_size bytes (binary safe)
                char* payload_buf = client_read_bytes(payload_size);
                if (payload_buf == NULL) { free(buf); return; }
                // Skip trailing \r\n after payload
                client_skip_bytes(2);

                msg e = {
                    argv[1],
                    sid,
                    (argc == 5)? argv[3] : "",
                    NULL,
                    0,
                    payload_buf,
                    payload_size,
                    0
                };
                metrics.msgs_received++;
                metrics.bytes_received += payload_size;

                // Get callback and cache maxed check using reference counting (Issues #1, #7)
                xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
                // A sid we no longer have (a reply after its UNSUB) is read and dropped.
                Sub* sub = (size_t)sid < subs.size() ? subs[sid] : NULL;
                bool will_max_out = false;
                if (sub != NULL && !sub->is_marked_for_deletion()) {
                    // Add reference to prevent deletion during callback
                    sub->add_ref();
                    // Cache whether this will max out BEFORE calling callback.
                    // A request also ends at a 4xx status: a fetch that
                    // expired (408) or found nothing (404).
                    will_max_out = (sub->max_wanted > 0 && sub->received + 1 >= sub->max_wanted) ||
                                   (sub->inbox && e.status >= 400);
                } else {
                    sub = NULL;  // Don't call callback if marked for deletion
                }
                xSemaphoreGiveRecursive(mutex);

                if (sub != NULL) {
                    // Call user callback WITHOUT holding mutex to prevent deadlock
                    sub->call(e);

                    // Release reference and cleanup if needed
                    xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
                    bool should_delete = sub->release();
                    if (should_delete || sub->can_delete()) {
                        subs[sid] = NULL;
                        free_sids.push(sid);
                        delete sub;
                    } else if (will_max_out) {
                        // Its last message (a request's reply): UNSUB and
                        // free the slot. Only marking it kept both, on the
                        // server and here, until NATS_MAX_SUBSCRIPTIONS.
                        unsubscribe(sid);
                    }
                    xSemaphoreGiveRecursive(mutex);
                }
                free(payload_buf);
            }
            else if (strcmp(argv[0], NATS_CTRL_HMSG) == 0) {
                // HMSG <subject> <sid> [reply-to] <header bytes> <total bytes>
                if (argc != 5 && argc != 6) { bad_msg_line(buf); return; }
                char* endptr;
                long sid_long = strtol(argv[2], &endptr, 10);
                if (*endptr != '\0' || sid_long < 0 || sid_long > INT_MAX) { bad_msg_line(buf); return; }
                int sid = (int)sid_long;

                long header_size_long = strtol((argc == 6)? argv[4] : argv[3], &endptr, 10);
                if (*endptr != '\0' || header_size_long < 0 || header_size_long > INT_MAX) { bad_msg_line(buf); return; }
                int header_size = (int)header_size_long;

                long total_size_long = strtol((argc == 6)? argv[5] : argv[4], &endptr, 10);
                if (*endptr != '\0' || total_size_long < 0 || total_size_long > INT_MAX) { bad_msg_line(buf); return; }
                int total_size = (int)total_size_long;
                if (header_size > total_size) { bad_msg_line(buf); return; }
                if (header_size > NATS_MAX_HEADER_LEN || total_size > NATS_MAX_PAYLOAD_SIZE + NATS_MAX_HEADER_LEN) {
                    skip_msg(buf, total_size);
                    return;
                }
                // Calculate data size from header and total sizes
                int data_size = total_size - header_size;

                // Read exactly total_size bytes (binary safe - headers + payload)
                char* full_buf = client_read_bytes(total_size);
                if (full_buf == NULL) { free(buf); return; }
                // Skip trailing \r\n after payload
                client_skip_bytes(2);

                char* header_buf = full_buf;
                char* data_buf = full_buf + header_size;

                msg e = {
                    argv[1],
                    sid,
                    (argc == 6)? argv[3] : "",
                    header_buf,
                    header_size,
                    data_buf,
                    data_size,
                    NATSHeaders::status(header_buf, header_size)
                };
                metrics.msgs_received++;
                metrics.bytes_received += total_size;

                // JetStream status 100: flow control, which has a reply subject
                // and wants an empty answer, or an idle heartbeat, which has
                // none. Neither is a message for the callback, except a
                // heartbeat to a subscription that asked for them.
                if (e.status == 100 && data_size == 0) {
                    bool pass = false;
                    if (e.reply[0] != '\0') {
                        ESP_LOGD(tag, "Answering flow control -> %s", e.reply);
                        publish(e.reply, "");
                    } else {
                        xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
                        Sub* s = (size_t)sid < subs.size() ? subs[sid] : NULL;
                        pass = s != NULL && s->heartbeats;
                        xSemaphoreGiveRecursive(mutex);
                    }
                    if (!pass) {
                        free(full_buf);
                        free(buf);
                        return;
                    }
                }

                // Get callback and cache maxed check using reference counting (Issues #1, #7)
                xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
                // A sid we no longer have (a reply after its UNSUB) is read and dropped.
                Sub* sub = (size_t)sid < subs.size() ? subs[sid] : NULL;
                bool will_max_out = false;
                if (sub != NULL && !sub->is_marked_for_deletion()) {
                    // Add reference to prevent deletion during callback
                    sub->add_ref();
                    // Cache whether this will max out BEFORE calling callback.
                    // A request also ends at a 4xx status: a fetch that
                    // expired (408) or found nothing (404).
                    will_max_out = (sub->max_wanted > 0 && sub->received + 1 >= sub->max_wanted) ||
                                   (sub->inbox && e.status >= 400);
                } else {
                    sub = NULL;  // Don't call callback if marked for deletion
                }
                xSemaphoreGiveRecursive(mutex);

                if (sub != NULL) {
                    // Call user callback WITHOUT holding mutex to prevent deadlock
                    sub->call(e);

                    // Release reference and cleanup if needed
                    xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
                    bool should_delete = sub->release();
                    if (should_delete || sub->can_delete()) {
                        subs[sid] = NULL;
                        free_sids.push(sid);
                        delete sub;
                    } else if (will_max_out) {
                        // Its last message (a request's reply): UNSUB and
                        // free the slot. Only marking it kept both, on the
                        // server and here, until NATS_MAX_SUBSCRIPTIONS.
                        unsubscribe(sid);
                    }
                    xSemaphoreGiveRecursive(mutex);
                }
                free(full_buf);
            }
            else if (strcmp(argv[0], NATS_CTRL_OK) == 0) {
            }
            else if (strcmp(argv[0], NATS_CTRL_PING) == 0) {
                send(NATS_CTRL_PONG);
            }
            else if (strcmp(argv[0], NATS_CTRL_PONG) == 0) {
                if (awaiting_connect_pong) {
                    // The server has accepted CONNECT.
                    awaiting_connect_pong = false;
                    connected = true;
                    restore_subscriptions();
                    restart_pulls();
                    if (on_connect) on_connect();
                    send_pending_messages();
                } else {
                    if (state_mutex != NULL) xSemaphoreTakeRecursive(state_mutex, portMAX_DELAY);
                    outstanding_pings--;
                    if (state_mutex != NULL) xSemaphoreGiveRecursive(state_mutex);
                }
            }
            // INFO is handled before strtok (see above) to preserve JSON integrity
            free(buf);
        }

        void ping() {
            if (state_mutex != NULL) xSemaphoreTakeRecursive(state_mutex, portMAX_DELAY);
            int pings = outstanding_pings;
            if (state_mutex != NULL) xSemaphoreGiveRecursive(state_mutex);

            if (pings > max_outstanding_pings) {
                last_error_code = NATS_ERR_MAX_PINGS_EXCEEDED;
                disconnect_reason = NATS_DISCONNECT_STALE;
                close_connection();
                return;
            }

            if (state_mutex != NULL) xSemaphoreTakeRecursive(state_mutex, portMAX_DELAY);
            outstanding_pings++;
            if (state_mutex != NULL) xSemaphoreGiveRecursive(state_mutex);

            send(NATS_CTRL_PING);
        }

        // Validate subject/reply-to for CR/LF injection attacks
        bool contains_crlf(const char* str) {
            if (str == NULL) return false;
            for (const char* p = str; *p != '\0'; p++) {
                if (*p == '\r' || *p == '\n') return true;
            }
            return false;
        }

        /**
         * Escape JSON special characters (Issue #48)
         *
         * @param src Source string to escape
         * @param dest Destination buffer
         * @param dest_size Size of destination buffer
         * @return Number of characters written (excluding null terminator), or -1 if truncated
         */
        int json_escape(const char* src, char* dest, size_t dest_size) {
            if (src == NULL || dest == NULL || dest_size == 0) return -1;

            size_t i = 0, j = 0;
            for (; src[i] != '\0' && j + 1 < dest_size; i++) {
                char c = src[i];

                // Check if we need to escape this character
                if (c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t') {
                    if (j + 2 >= dest_size) {  // Need room for backslash + char + null
                        dest[j] = '\0';
                        return -1;  // Truncated
                    }
                    dest[j++] = '\\';

                    // Add the escaped character
                    switch (c) {
                        case '"':  dest[j++] = '"'; break;
                        case '\\': dest[j++] = '\\'; break;
                        case '\b': dest[j++] = 'b'; break;
                        case '\f': dest[j++] = 'f'; break;
                        case '\n': dest[j++] = 'n'; break;
                        case '\r': dest[j++] = 'r'; break;
                        case '\t': dest[j++] = 't'; break;
                    }
                } else if ((unsigned char)c < 32) {
                    // Control characters: use \uXXXX notation
                    if (j + 6 >= dest_size) {  // Need room for \uXXXX + null
                        dest[j] = '\0';
                        return -1;  // Truncated
                    }
                    j += snprintf(dest + j, dest_size - j, "\\u%04x", (unsigned char)c);
                } else {
                    dest[j++] = c;
                }
            }

            dest[j] = '\0';
            // Truncated unless the whole source was read. (Not src[j]: j counts
            // the output, which escaping makes longer than the input.)
            return (src[i] == '\0') ? (int)j : -1;
        }

        /**
         * Validate NATS header format (Issue #47)
         *
         * @param headers The headers string to validate
         * @return true if valid, false otherwise
         */
        bool validate_headers_format(const char* headers) {
            if (headers == NULL) return true;  // NULL headers are allowed

            size_t len = strlen(headers);

            // Check header length
            if (len > NATS_MAX_HEADER_LEN) {
                ESP_LOGE(tag, "Headers too long: %zu bytes (max %d)", len, NATS_MAX_HEADER_LEN);
                return false;
            }

            // NATS headers should start with "NATS/1.0\r\n" or at minimum have proper line endings
            // We'll do a basic check: headers should end with \r\n and not contain embedded nulls
            if (len < 2 || headers[len-2] != '\r' || headers[len-1] != '\n') {
                ESP_LOGW(tag, "Headers should end with \\r\\n");
                // This is a warning, not an error - allow it but log
            }

            // Check for embedded null characters (protocol corruption)
            for (size_t i = 0; i < len - 1; i++) {
                if (headers[i] == '\0') {
                    ESP_LOGE(tag, "Headers contain embedded null character at position %zu", i);
                    return false;
                }
            }

            return true;
        }

        /**
         * Validate subject format according to NATS protocol rules
         *
         * @param subject The subject string to validate
         * @param allow_wildcards Whether to allow wildcards (* and >)
         * @return true if valid, false otherwise
         */
        bool validate_subject_format(const char* subject, bool allow_wildcards = true) {
            // Check for NULL or empty subject (Issue #41)
            if (subject == NULL || subject[0] == '\0') {
                ESP_LOGE(tag, "Subject is NULL or empty");
                return false;
            }

            // Check for whitespace-only subject (Issue #41)
            bool has_non_whitespace = false;
            for (const char* p = subject; *p != '\0'; p++) {
                if (*p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
                    has_non_whitespace = true;
                    break;
                }
            }
            if (!has_non_whitespace) {
                ESP_LOGE(tag, "Subject contains only whitespace");
                return false;
            }

            // Check subject length (Issue #26)
            size_t len = strlen(subject);
            if (len > NATS_MAX_SUBJECT_LEN) {
                ESP_LOGE(tag, "Subject too long: %zu bytes (max %d)", len, NATS_MAX_SUBJECT_LEN);
                return false;
            }

            // Check for invalid characters and empty tokens (Issue #26)
            bool prev_was_dot = true;  // Start as true to catch leading dots
            for (const char* p = subject; *p != '\0'; p++) {
                char c = *p;

                // Check for wildcards (Issue #40)
                if ((c == '*' || c == '>') && !allow_wildcards) {
                    ESP_LOGE(tag, "Wildcards not allowed in publish subject: '%c'", c);
                    return false;
                }

                // Any character but whitespace and control characters, as
                // the server allows: KV keys use '/' and '=', for one.
                if ((unsigned char)c <= ' ' || c == 0x7f) {
                    ESP_LOGE(tag, "Invalid character in subject: '%c' (0x%02x)", c, (unsigned char)c);
                    return false;
                }

                // Check for empty tokens (consecutive dots like "..")
                if (c == '.') {
                    if (prev_was_dot) {
                        ESP_LOGE(tag, "Subject has empty token (consecutive dots)");
                        return false;
                    }
                    prev_was_dot = true;
                } else {
                    prev_was_dot = false;
                }
            }

            // Check for trailing dot (empty token at end)
            if (subject[len - 1] == '.') {
                ESP_LOGE(tag, "Subject ends with dot (empty trailing token)");
                return false;
            }

            return true;
        }

        char* generate_inbox_subject() {
            size_t size = strlen(inbox_prefix) + NATS_INBOX_ID_LENGTH + 1;
            char* buf = (char*)malloc(size);
            if (buf == NULL) {
                ESP_LOGE(tag, "Failed to allocate memory for inbox subject");
                return NULL;
            }
            strcpy(buf, inbox_prefix);
            int i;
            size_t alphanum_len = sizeof(NATSUtil::alphanums) - 1;
            for (i = strlen(inbox_prefix); i < size - 1; i++) {
                // Avoid modulo bias by using rejection sampling
                uint32_t random_val;
                uint32_t max_valid = (UINT32_MAX / alphanum_len) * alphanum_len;
                do {
                    random_val = esp_random();
                } while (random_val >= max_valid);
                int random_idx = random_val % alphanum_len;
                buf[i] = NATSUtil::alphanums[random_idx];
            }
            buf[i] = '\0';
            return buf;
        }

        void generate_nuid(char* buf, size_t size) {
            if (buf == NULL || size == 0) return;
            size_t alphanum_len = sizeof(NATSUtil::alphanums) - 1;
            for (size_t i = 0; i < size - 1; i++) {
                // Avoid modulo bias by using rejection sampling
                uint32_t random_val;
                uint32_t max_valid = (UINT32_MAX / alphanum_len) * alphanum_len;
                do {
                    random_val = esp_random();
                } while (random_val >= max_valid);
                buf[i] = NATSUtil::alphanums[random_val % alphanum_len];
            }
            buf[size - 1] = '\0';
        }

        // Start the wait before the next reconnect attempt. The delay is drawn
        // here, once: process() checks it on every tick, and a fresh random
        // value each time would make the real wait the shortest of many draws.
        void schedule_reconnect() {
            last_reconnect_attempt = NATSUtil::millis();
            if (exponential_backoff_enabled) {
                // Up to 1s, 2s, 4s, 8s, 16s, then 30s, each with full jitter
                reconnect_delay_ms = NATSUtil::backoff_with_jitter(
                    reconnect_attempts, NATS_RECONNECT_INTERVAL, NATS_MAX_RECONNECT_DELAY, esp_random());
            } else {
                reconnect_delay_ms = NATSUtil::backoff_with_jitter(
                    0, NATS_RECONNECT_INTERVAL, NATS_RECONNECT_INTERVAL, esp_random());
            }
        }

        void buffer_message(const char* subject, const char* msg, const char* replyto, const char* headers) {
            if (!message_buffering_enabled) return;
            if (pending_messages.size() >= max_pending_messages) return;

            pending_msg_t pmsg;
            pmsg.subject = (subject != NULL) ? strdup(subject) : NULL;
            pmsg.message = (msg != NULL) ? strdup(msg) : NULL;
            pmsg.reply_to = (replyto != NULL) ? strdup(replyto) : NULL;
            pmsg.headers = (headers != NULL) ? strdup(headers) : NULL;

            // Check for allocation failures
            if (subject != NULL && pmsg.subject == NULL) return;
            if (msg != NULL && pmsg.message == NULL) {
                if (pmsg.subject != NULL) free(pmsg.subject);
                return;
            }
            if (replyto != NULL && pmsg.reply_to == NULL) {
                if (pmsg.subject != NULL) free(pmsg.subject);
                if (pmsg.message != NULL) free(pmsg.message);
                return;
            }
            if (headers != NULL && pmsg.headers == NULL) {
                if (pmsg.subject != NULL) free(pmsg.subject);
                if (pmsg.message != NULL) free(pmsg.message);
                if (pmsg.reply_to != NULL) free(pmsg.reply_to);
                return;
            }

            // Under mutex: app tasks push here while the client task pops in
            // send_pending_messages(), and Queue is a plain linked list.
            xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
            bool full = pending_messages.size() >= max_pending_messages;
            if (!full) pending_messages.push(pmsg);
            xSemaphoreGiveRecursive(mutex);
            if (full) {
                free(pmsg.subject);
                free(pmsg.message);
                free(pmsg.reply_to);
                free(pmsg.headers);
            }
        }

        /**
         * Restore all active subscriptions on reconnect (Issues #39, #55)
         * Re-sends SUB commands to server for each non-deleted subscription
         */
        void restore_subscriptions() {
            xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
            size_t restored = 0;
            for (size_t i = 0; i < subs.size(); i++) {
                Sub* sub = subs[i];
                if (sub != NULL && !sub->is_marked_for_deletion() && !sub->inbox && sub->subject != NULL) {
                    // Re-send SUB command with original SID
                    // SUB protocol: SUB <subject> [queue group] <sid>
                    if (sub->queue != NULL && sub->queue[0] != '\0') {
                        send_fmt("SUB %s %s %zu", sub->subject, sub->queue, i);
                    } else {
                        send_fmt("SUB %s %zu", sub->subject, i);
                    }
                    restored++;
                }
            }
            xSemaphoreGiveRecursive(mutex);
            if (restored > 0) {
                ESP_LOGI(tag, "Restored %zu subscriptions after reconnect", restored);
            }
            if (restored > NATS_MAX_SUBSCRIPTIONS) {
                ESP_LOGW(tag, "Restored %zu subscriptions (exceeds limit %d) - server may reject some",
                         restored, NATS_MAX_SUBSCRIPTIONS);
            }
        }

        /**
         * Internal subscription creation - all subscription creation goes through here
         * Handles SID allocation, limit checking, and optional SUB command sending
         *
         * @param subject Subject to subscribe to
         * @param cb Callback for messages
         * @param queue Queue group (optional, NULL for none)
         * @param max_wanted Maximum messages to receive (0 for unlimited)
         * @param timeout_ms Timeout in milliseconds (0 for no timeout)
         * @param on_timeout Timeout callback
         * @param send_sub Whether to send SUB command to server (false for temporary inbox subs that don't need restore)
         * @return SID on success, -1 on failure
         */
        int sub_internal(const char* subject, sub_cb cb, const char* queue = NULL,
                         int max_wanted = 0, unsigned long timeout_ms = 0,
                         timeout_cb on_timeout = nullptr, bool send_sub = true) {
            if (subject == NULL || !cb) {
                last_error_code = NATS_ERR_INVALID_ARG;
                return -1;
            }

            // Validate subject (CR/LF injection check)
            if (contains_crlf(subject) || contains_crlf(queue)) {
                ESP_LOGE(tag, "Subject or queue contains CR/LF (protocol injection attempt)");
                last_error_code = NATS_ERR_INVALID_ARG;
                return -1;
            }

            xSemaphoreTakeRecursive(mutex, portMAX_DELAY);

            // Enforce subscription limit
            size_t active_subs = subs.size() - free_sids.size();
            if (active_subs >= NATS_MAX_SUBSCRIPTIONS) {
                ESP_LOGE(tag, "Subscription limit reached: %zu (max %d)", active_subs, NATS_MAX_SUBSCRIPTIONS);
                xSemaphoreGiveRecursive(mutex);
                last_error_code = NATS_ERR_TOO_MANY_SUBS;
                return -1;
            }

            // send_sub false is a request's inbox, which is not restored on
            // reconnect: it keeps no subject.
            Sub* sub = new Sub(cb, max_wanted, timeout_ms, on_timeout,
                               send_sub ? subject : NULL,
                               send_sub ? queue : NULL, !send_sub);
            if (sub == NULL) {
                xSemaphoreGiveRecursive(mutex);
                last_error_code = NATS_ERR_OUT_OF_MEMORY;
                return -1;
            }

            // A freed sid is given out again only once NATS_SID_REUSE_DELAY
            // others are free behind it. A message already on its way when
            // its subscription ended (a reply just after its request timed
            // out) still arrives under the old sid; handed straight to the
            // next request, it would answer that one. The cost is at most
            // that many unused slots.
            int sid;
            if (free_sids.size() <= NATS_SID_REUSE_DELAY) {
                sid = subs.push_back(sub);
            } else {
                sid = free_sids.pop();
                subs[sid] = sub;
            }

            // Send SUB command to server if connected
            if (connected && send_sub) {
                if (queue != NULL && queue[0] != '\0') {
                    send_fmt("SUB %s %s %d", subject, queue, sid);
                } else {
                    send_fmt("SUB %s %d", subject, sid);
                }
            } else if (connected) {
                // For temporary subs (inboxes), still send SUB but don't store for restore
                send_fmt("SUB %s %d", subject, sid);
            }

            xSemaphoreGiveRecursive(mutex);
            return sid;
        }

        void send_pending_messages() {
            // Process messages one at a time to avoid holding mutex during publish
            while (true) {
                // Broken: publish() would buffer the message again, and this
                // loop, on the client task, would never end. The client task
                // closes the connection first; the next connect replays.
                if (!connected || broken) break;
                pending_msg_t pmsg = {};
                bool has_message = false;

                // Pop message with mutex protection
                xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
                if (!pending_messages.empty()) {
                    pmsg = pending_messages.pop();
                    has_message = true;
                }
                xSemaphoreGiveRecursive(mutex);

                if (!has_message) break;

                // Publish without holding mutex (to avoid deadlock if publish fails and calls disconnect)
                if (pmsg.headers != NULL) {
                    publish_with_headers(pmsg.subject, pmsg.headers, pmsg.message, pmsg.reply_to);
                } else {
                    publish(pmsg.subject, pmsg.message, pmsg.reply_to);
                }

                // Free allocated memory
                if (pmsg.subject != NULL) free(pmsg.subject);
                if (pmsg.message != NULL) free(pmsg.message);
                if (pmsg.reply_to != NULL) free(pmsg.reply_to);
                if (pmsg.headers != NULL) free(pmsg.headers);

                // Check if still connected after each publish
                if (!connected) break;
            }
        }

    private:
        // The socket blocks, with SO_RCVTIMEO and SO_SNDTIMEO set, so EAGAIN
        // means the timeout ran out: an error, not WANT_READ or WANT_WRITE,
        // which every caller retries forever.
        static int mbedtls_net_send_cb(void* ctx, const unsigned char* buf, size_t len) {
            int fd = *((int*)ctx);
            int ret = ::send(fd, buf, len, 0);
            if (ret < 0) return MBEDTLS_ERR_NET_SEND_FAILED;
            return ret;
        }

        static int mbedtls_net_recv_cb(void* ctx, unsigned char* buf, size_t len) {
            int fd = *((int*)ctx);
            int ret = ::recv(fd, buf, len, 0);
            if (ret < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return MBEDTLS_ERR_SSL_TIMEOUT;
                return MBEDTLS_ERR_NET_RECV_FAILED;
            }
            return ret;
        }
        void cleanup_mbedtls() {
            if (mbedtls_ssl) {
                mbedtls_ssl_free(mbedtls_ssl);
                free(mbedtls_ssl);
                mbedtls_ssl = NULL;
            }
            if (mbedtls_conf) {
                mbedtls_ssl_config_free(mbedtls_conf);
                free(mbedtls_conf);
                mbedtls_conf = NULL;
            }
            if (mbedtls_cacert) {
                mbedtls_x509_crt_free(mbedtls_cacert);
                free(mbedtls_cacert);
                mbedtls_cacert = NULL;
            }
            // Free after mbedtls_conf, which holds pointers to these
            if (mbedtls_clientcert) {
                mbedtls_x509_crt_free(mbedtls_clientcert);
                free(mbedtls_clientcert);
                mbedtls_clientcert = NULL;
            }
            if (mbedtls_clientkey) {
                mbedtls_pk_free(mbedtls_clientkey);
                free(mbedtls_clientkey);
                mbedtls_clientkey = NULL;
            }
#if MBEDTLS_VERSION_NUMBER < 0x04000000
            if (mbedtls_ctr_drbg) {
                mbedtls_ctr_drbg_free(mbedtls_ctr_drbg);
                free(mbedtls_ctr_drbg);
                mbedtls_ctr_drbg = NULL;
            }
            if (mbedtls_entropy) {
                mbedtls_entropy_free(mbedtls_entropy);
                free(mbedtls_entropy);
                mbedtls_entropy = NULL;
            }
#endif
            using_mbedtls_directly = false;
        }

        // -ERR from the server. Permission and subject errors are reported and
        // the connection stays up: the server keeps it open, and disconnecting
        // would resend the same SUB on reconnect, forever. Anything else ends
        // the connection, as the server is about to close it.
        void handle_server_error(const char* text) {
            while (*text == ' ') text++;
            size_t n = strlen(text);
            if (n >= 2 && text[0] == '\'' && text[n - 1] == '\'') {
                text++;
                n -= 2;
            }
            if (n >= sizeof(server_error)) n = sizeof(server_error) - 1;
            memcpy(server_error, text, n);
            server_error[n] = '\0';
            ESP_LOGE(tag, "Server error: %s", server_error);

            bool fatal = true;
            if (strncasecmp(server_error, "Permissions Violation", 21) == 0) {
                last_error_code = NATS_ERR_PERMISSION_VIOLATION;
                fatal = false;
            } else if (strncasecmp(server_error, "Invalid Subject", 15) == 0 ||
                       strncasecmp(server_error, "Invalid Publish Subject", 23) == 0) {
                last_error_code = NATS_ERR_INVALID_SUBJECT;
                fatal = false;
            } else if (strcasestr(server_error, "authorization") != NULL ||
                       strcasestr(server_error, "authentication") != NULL) {
                // Authorization Violation, User Authentication Expired,
                // User Authentication Revoked, Account Authentication Expired
                last_error_code = NATS_ERR_AUTH_FAILED;
                disconnect_reason = NATS_DISCONNECT_AUTH;
            } else {
                last_error_code = NATS_ERR_PROTOCOL_ERROR;
                disconnect_reason = NATS_DISCONNECT_SERVER_ERROR;
            }
            if (on_error) on_error(last_error_code, server_error);
            if (fatal) close_connection();
            else disconnect_reason = NATS_DISCONNECT_NETWORK;
        }

        // True when there is something to read: bytes mbedTLS has already
        // decrypted (a TLS record can hold several messages, and select() cannot
        // see what mbedTLS buffers), or data waiting on the socket.
        bool socket_readable(long timeout_us) {
            if (using_mbedtls_directly && mbedtls_ssl != NULL &&
                mbedtls_ssl_get_bytes_avail(mbedtls_ssl) > 0) {
                return true;
            }
            fd_set rfds;
            struct timeval tv = {0, timeout_us};
            FD_ZERO(&rfds);
            FD_SET(sockfd, &rfds);
            return select(sockfd + 1, &rfds, NULL, NULL, &tv) > 0 && FD_ISSET(sockfd, &rfds);
        }

        bool upgrade_to_tls() {
            if (!tls_config.enabled || sockfd < 0) {
                return false;
            }

            ESP_LOGI(tag, "Upgrading connection to TLS on socket %d (using mbedtls)...", sockfd);

            int ret;
            char err_buf[100];

            // Allocate mbedtls contexts
            mbedtls_ssl = (mbedtls_ssl_context*)malloc(sizeof(mbedtls_ssl_context));
            mbedtls_conf = (mbedtls_ssl_config*)malloc(sizeof(mbedtls_ssl_config));
            mbedtls_cacert = (mbedtls_x509_crt*)malloc(sizeof(mbedtls_x509_crt));
#if MBEDTLS_VERSION_NUMBER < 0x04000000
            mbedtls_entropy = (mbedtls_entropy_context*)malloc(sizeof(mbedtls_entropy_context));
            mbedtls_ctr_drbg = (mbedtls_ctr_drbg_context*)malloc(sizeof(mbedtls_ctr_drbg_context));
#endif

#if MBEDTLS_VERSION_NUMBER < 0x04000000
            if (!mbedtls_ssl || !mbedtls_conf || !mbedtls_cacert || !mbedtls_entropy || !mbedtls_ctr_drbg) {
#else
            if (!mbedtls_ssl || !mbedtls_conf || !mbedtls_cacert) {
#endif
                ESP_LOGE(tag, "Failed to allocate mbedtls contexts");
                cleanup_mbedtls();
                last_error_code = NATS_ERR_OUT_OF_MEMORY;
                return false;
            }

            // Initialize contexts
            mbedtls_ssl_init(mbedtls_ssl);
            mbedtls_ssl_config_init(mbedtls_conf);
            mbedtls_x509_crt_init(mbedtls_cacert);
#if MBEDTLS_VERSION_NUMBER < 0x04000000
            mbedtls_entropy_init(mbedtls_entropy);
            mbedtls_ctr_drbg_init(mbedtls_ctr_drbg);

            // Seed the random number generator (mbedtls 3.x only; 4.x uses PSA Crypto RNG)
            ret = mbedtls_ctr_drbg_seed(mbedtls_ctr_drbg, mbedtls_entropy_func, mbedtls_entropy,
                                        (const unsigned char*)"nats_tls", 8);
            if (ret != 0) {
                mbedtls_strerror(ret, err_buf, sizeof(err_buf));
                ESP_LOGE(tag, "mbedtls_ctr_drbg_seed failed: %s (0x%x)", err_buf, -ret);
                cleanup_mbedtls();
                last_error_code = NATS_ERR_TLS_INIT_FAILED;
                return false;
            }
#endif

            // Parse CA certificate
            if (tls_config.ca_cert != NULL && tls_config.ca_cert_len > 0) {
                ret = mbedtls_x509_crt_parse(mbedtls_cacert,
                                             (const unsigned char*)tls_config.ca_cert,
                                             tls_config.ca_cert_len);
                if (ret != 0) {
                    mbedtls_strerror(ret, err_buf, sizeof(err_buf));
                    ESP_LOGE(tag, "mbedtls_x509_crt_parse failed: %s (0x%x)", err_buf, -ret);
                    cleanup_mbedtls();
                    last_error_code = NATS_ERR_TLS_INIT_FAILED;
                    return false;
                }
            }

            // Initialize client mTLS context if configuration values are present
            if (
                tls_config.client_cert != NULL && tls_config.client_cert_len > 0 &&
                tls_config.client_key != NULL && tls_config.client_key_len > 0
            ) {
                // Initialize the required context for mTLS
                mbedtls_clientcert = (mbedtls_x509_crt*)malloc(sizeof(mbedtls_x509_crt));
                mbedtls_clientkey = (mbedtls_pk_context*)malloc(sizeof(mbedtls_pk_context));
                if (!mbedtls_clientcert || !mbedtls_clientkey) {
                    ESP_LOGE(tag, "Failed to allocate client mTLS context");
                    cleanup_mbedtls();
                    last_error_code = NATS_ERR_OUT_OF_MEMORY;
                    return false;
                }
                mbedtls_x509_crt_init(mbedtls_clientcert);
                mbedtls_pk_init(mbedtls_clientkey);

                // Parse the client certificate
                ret = mbedtls_x509_crt_parse(mbedtls_clientcert,
                                            (const unsigned char*)tls_config.client_cert,
                                            tls_config.client_cert_len);
                if (ret != 0) {
                    mbedtls_strerror(ret, err_buf, sizeof(err_buf));
                    ESP_LOGE(tag, "Client mTLS certificate parse failed: %s (0x%x)", err_buf, -ret);
                    cleanup_mbedtls();
                    last_error_code = NATS_ERR_TLS_INIT_FAILED;
                    return false;
                }

                // Parse the client key
                // mbedTLS 3.x takes an RNG (for blinding); 4.x uses PSA internally.
#if MBEDTLS_VERSION_NUMBER < 0x04000000
                ret = mbedtls_pk_parse_key(mbedtls_clientkey,
                                            (const unsigned char*)tls_config.client_key,
                                            tls_config.client_key_len, NULL, 0,
                                            mbedtls_ctr_drbg_random, mbedtls_ctr_drbg);
#else
                ret = mbedtls_pk_parse_key(mbedtls_clientkey,
                                            (const unsigned char*)tls_config.client_key,
                                            tls_config.client_key_len, NULL, 0);
#endif
                if (ret != 0) {
                    mbedtls_strerror(ret, err_buf, sizeof(err_buf));
                    ESP_LOGE(tag, "Client mTLS key parse failed: %s (0x%x)", err_buf, -ret);
                    cleanup_mbedtls();
                    last_error_code = NATS_ERR_TLS_INIT_FAILED;
                    return false;
                }

                // Attach the client cert and key to the mbedtls config
                ret = mbedtls_ssl_conf_own_cert(mbedtls_conf, mbedtls_clientcert, mbedtls_clientkey);
                if (ret != 0) {
                    mbedtls_strerror(ret, err_buf, sizeof(err_buf));
                    ESP_LOGE(tag, "Client mTLS certificate attachment failed: %s (0x%x)", err_buf, -ret);
                    cleanup_mbedtls();
                    last_error_code = NATS_ERR_TLS_INIT_FAILED;
                    return false;
                }
                ESP_LOGI(tag, "Attached mTLS certificate to client session");
            }

            // Set up SSL config
            ret = mbedtls_ssl_config_defaults(mbedtls_conf,
                                              MBEDTLS_SSL_IS_CLIENT,
                                              MBEDTLS_SSL_TRANSPORT_STREAM,
                                              MBEDTLS_SSL_PRESET_DEFAULT);
            if (ret != 0) {
                mbedtls_strerror(ret, err_buf, sizeof(err_buf));
                ESP_LOGE(tag, "mbedtls_ssl_config_defaults failed: %s (0x%x)", err_buf, -ret);
                cleanup_mbedtls();
                last_error_code = NATS_ERR_TLS_INIT_FAILED;
                return false;
            }

            // Configure certificate verification. Never drop to no verification
            // silently: without a CA or the bundle, the application must have
            // asked for skip_cert_verification.
            bool has_ca_cert = (tls_config.ca_cert != NULL && tls_config.ca_cert_len > 0);
            if (tls_config.skip_cert_verification) {
                ESP_LOGW(tag, "TLS: the server certificate is NOT verified (skip_cert_verification)");
                mbedtls_ssl_conf_authmode(mbedtls_conf, MBEDTLS_SSL_VERIFY_NONE);
            } else if (has_ca_cert) {
                mbedtls_ssl_conf_ca_chain(mbedtls_conf, mbedtls_cacert, NULL);
                mbedtls_ssl_conf_authmode(mbedtls_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
            } else if (tls_config.crt_bundle_attach != NULL) {
                // esp_crt_bundle_attach(void* conf), passed in as a void* so this
                // header does not depend on the bundle being enabled.
                typedef esp_err_t (*crt_bundle_attach_fn)(void*);
                crt_bundle_attach_fn attach = (crt_bundle_attach_fn)tls_config.crt_bundle_attach;
                if (attach(mbedtls_conf) != ESP_OK) {
                    ESP_LOGE(tag, "Failed to attach the certificate bundle");
                    cleanup_mbedtls();
                    last_error_code = NATS_ERR_TLS_INIT_FAILED;
                    return false;
                }
                mbedtls_ssl_conf_authmode(mbedtls_conf, MBEDTLS_SSL_VERIFY_REQUIRED);
            } else {
                ESP_LOGE(tag, "TLS: no CA certificate or bundle to verify the server with");
                cleanup_mbedtls();
                last_error_code = NATS_ERR_INVALID_CONFIG;
                return false;
            }

#if MBEDTLS_VERSION_NUMBER < 0x04000000
            // mbedtls 3.x requires explicit RNG wiring; 4.x uses PSA Crypto internally
            mbedtls_ssl_conf_rng(mbedtls_conf, mbedtls_ctr_drbg_random, mbedtls_ctr_drbg);
#endif

            // Set up SSL context
            ret = mbedtls_ssl_setup(mbedtls_ssl, mbedtls_conf);
            if (ret != 0) {
                mbedtls_strerror(ret, err_buf, sizeof(err_buf));
                ESP_LOGE(tag, "mbedtls_ssl_setup failed: %s (0x%x)", err_buf, -ret);
                cleanup_mbedtls();
                last_error_code = NATS_ERR_TLS_INIT_FAILED;
                return false;
            }

            // Set hostname for SNI and certificate verification
            const char* hostname = tls_config.server_name;
            if (hostname == NULL && current_server_idx < servers.size()) {
                hostname = servers[current_server_idx].hostname;
            }
            if (hostname != NULL) {
                ret = mbedtls_ssl_set_hostname(mbedtls_ssl, hostname);
                if (ret != 0) {
                    mbedtls_strerror(ret, err_buf, sizeof(err_buf));
                    ESP_LOGE(tag, "mbedtls_ssl_set_hostname failed: %s (0x%x)", err_buf, -ret);
                    cleanup_mbedtls();
                    last_error_code = NATS_ERR_TLS_INIT_FAILED;
                    return false;
                }
            }

            // Set up bio callbacks to use our existing socket
            mbedtls_ssl_set_bio(mbedtls_ssl, &sockfd, mbedtls_net_send_cb, mbedtls_net_recv_cb, NULL);

            // Perform TLS handshake
            ESP_LOGI(tag, "Starting TLS handshake...");
            while ((ret = mbedtls_ssl_handshake(mbedtls_ssl)) != 0) {
                if (ret != MBEDTLS_ERR_SSL_WANT_READ && ret != MBEDTLS_ERR_SSL_WANT_WRITE) {
                    mbedtls_strerror(ret, err_buf, sizeof(err_buf));
                    ESP_LOGE(tag, "mbedtls_ssl_handshake failed: %s (0x%x)", err_buf, -ret);
                    cleanup_mbedtls();
                    last_error_code = NATS_ERR_TLS_CONNECTION_FAILED;
                    return false;
                }
                vTaskDelay(pdMS_TO_TICKS(10));
            }

            // Verify certificate (optional logging)
            uint32_t flags = mbedtls_ssl_get_verify_result(mbedtls_ssl);
            if (flags != 0) {
                char vrfy_buf[512];
                mbedtls_x509_crt_verify_info(vrfy_buf, sizeof(vrfy_buf), "  ! ", flags);
                ESP_LOGW(tag, "Certificate verification warning: %s", vrfy_buf);
            }

            using_mbedtls_directly = true;
            ESP_LOGI(tag, "TLS upgrade successful (cipher: %s)", mbedtls_ssl_get_ciphersuite(mbedtls_ssl));
            return true;
        }

        /**
         * Connect using the transport abstraction layer
         * Used when a transport is set via factory methods or set_transport()
         */
        bool connect_with_transport(unsigned long timeout_ms) {
            if (transport == NULL) {
                ESP_LOGE(tag, "No transport configured");
                last_error_code = NATS_ERR_NOT_CONNECTED;
                return false;
            }

            // Try connecting to all servers in the list
            size_t start_idx = current_server_idx;
            do {
                const nats_server_t& server = servers[current_server_idx];
                ESP_LOGI(tag, "Attempting transport connect to %s:%d",
                    server.hostname, server.port);

                // Build transport configuration
                nats_transport_config_t config = {NULL, 0, NULL, NULL, NULL, NULL, NULL};
                config.hostname = server.hostname;
                config.port = server.port;
                config.user = user;
                config.pass = pass;
                config.tls_config = tls_config.enabled ? &tls_config : NULL;
                config.ws_path = server.ws_path ? server.ws_path : NATS_WEBSOCKET_PATH;
                config.ws_subprotocol = NATS_WEBSOCKET_SUBPROTOCOL;

                // Attempt connection via transport
                if (transport->connect(&config)) {
                    if (state_mutex != NULL) xSemaphoreTakeRecursive(state_mutex, portMAX_DELAY);
                    outstanding_pings = 0;
                    reconnect_attempts = 0;
                    if (state_mutex != NULL) xSemaphoreGiveRecursive(state_mutex);
                    connect_state = CONNECTING;
                    metrics.last_connect_time = NATSUtil::millis();
                    ESP_LOGI(tag, "Transport connected to %s:%d",
                        server.hostname, server.port);

                    // Wait for NATS protocol handshake
                    unsigned long start_time = NATSUtil::millis();
                    while (!connected && (NATSUtil::millis() - start_time) < timeout_ms) {
                        // Check for incoming data
                        if (transport->has_data_available(100)) {  // 100ms timeout
                            if (recv_mutex != NULL) xSemaphoreTakeRecursive(recv_mutex, portMAX_DELAY);
                            recv();  // Process INFO message, send CONNECT
                            if (recv_mutex != NULL) xSemaphoreGiveRecursive(recv_mutex);
                        }
                        vTaskDelay(pdMS_TO_TICKS(10));
                    }

                    if (connected) {
                        if (has_connected) metrics.reconnections++;
                        has_connected = true;
                        return true;
                    } else {
                        ESP_LOGE(tag, "NATS handshake timeout via transport");
                        if (io_mutex != NULL) xSemaphoreTakeRecursive(io_mutex, portMAX_DELAY);
                        transport->disconnect();
                        if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
                    }
                } else {
                    ESP_LOGE(tag, "Transport connection failed: %s", transport->get_error_string());
                    last_error_code = transport->get_last_error();
                }

                // Move to next server
                current_server_idx = (current_server_idx + 1) % servers.size();
            } while (current_server_idx != start_idx);

            // All servers failed
            if (state_mutex != NULL) xSemaphoreTakeRecursive(state_mutex, portMAX_DELAY);
            reconnect_attempts++;
            if (state_mutex != NULL) xSemaphoreGiveRecursive(state_mutex);
            connect_state = DISCONNECTED;
            return false;
        }
        bool try_connect_to_server(const nats_server_t& server) {
            // NATS uses STARTTLS style: always connect plain TCP first,
            // then upgrade to TLS after receiving INFO with tls_required
            struct addrinfo hints = {};
            struct addrinfo *result, *rp;
            char port_str[6];
            snprintf(port_str, sizeof(port_str), "%d", server.port);

            hints.ai_family = AF_UNSPEC;    // Allow IPv4 or IPv6
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_protocol = IPPROTO_TCP;

            int ret = getaddrinfo(server.hostname, port_str, &hints, &result);
            if (ret != 0) {
                ESP_LOGE(tag, "DNS resolution failed for %s: %d", server.hostname, ret);
                last_error_code = NATS_ERR_DNS_RESOLUTION_FAILED;
                return false;
            }

            // Try each address until we successfully connect
            for (rp = result; rp != NULL; rp = rp->ai_next) {
                sockfd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
                if (sockfd < 0) continue;

                // Set socket to non-blocking mode for timeout support
                int flags = fcntl(sockfd, F_GETFL, 0);
                if (flags < 0 || fcntl(sockfd, F_SETFL, flags | O_NONBLOCK) < 0) {
                    ESP_LOGW(tag, "Failed to set non-blocking mode, using blocking connect");
                    // Fall back to blocking connect
                    if (::connect(sockfd, rp->ai_addr, rp->ai_addrlen) == 0) {
                        freeaddrinfo(result);
                        last_error_code = NATS_ERR_NONE;
                        return true;
                    }
                    close(sockfd);
                    sockfd = -1;
                    continue;
                }

                // Initiate non-blocking connect
                int conn_ret = ::connect(sockfd, rp->ai_addr, rp->ai_addrlen);
                if (conn_ret == 0) {
                    // Connected immediately (unlikely but possible)
                    fcntl(sockfd, F_SETFL, flags);  // Restore original flags
                    freeaddrinfo(result);
                    last_error_code = NATS_ERR_NONE;
                    return true;
                }

                // Check if connection is in progress
                if (errno != EINPROGRESS) {
                    close(sockfd);
                    sockfd = -1;
                    continue;
                }

                // Wait for connection with timeout (30 seconds, matching TLS timeout)
                fd_set write_fds;
                FD_ZERO(&write_fds);
                FD_SET(sockfd, &write_fds);
                struct timeval timeout;
                timeout.tv_sec = 30;
                timeout.tv_usec = 0;

                int select_ret = select(sockfd + 1, NULL, &write_fds, NULL, &timeout);
                if (select_ret <= 0) {
                    // Timeout or error
                    ESP_LOGE(tag, "Connection timeout or select error for %s:%d", server.hostname, server.port);
                    close(sockfd);
                    sockfd = -1;
                    continue;
                }

                // Check if connection succeeded or failed
                int sock_err = 0;
                socklen_t len = sizeof(sock_err);
                if (getsockopt(sockfd, SOL_SOCKET, SO_ERROR, &sock_err, &len) < 0 || sock_err != 0) {
                    // Connection failed
                    ESP_LOGE(tag, "Connection failed for %s:%d: %d", server.hostname, server.port, sock_err);
                    close(sockfd);
                    sockfd = -1;
                    continue;
                }

                // Connection successful - restore blocking mode
                fcntl(sockfd, F_SETFL, flags);
                freeaddrinfo(result);
                last_error_code = NATS_ERR_NONE;
                return true;
            }

            // All addresses failed
            freeaddrinfo(result);
            last_error_code = NATS_ERR_CONNECTION_FAILED;
            return false;
        }

        // One attempt to connect, on the client task, blocking until the
        // server accepts or refuses. Each server in the list is tried once.
        bool open_connection(unsigned long timeout_ms = 5000) {
            // Check if already connected
            if (connected) {
                ESP_LOGW(tag, "Already connected to NATS server");
                return true;
            }

            // Use transport if available
            if (transport != NULL) {
                return connect_with_transport(timeout_ms);
            }

            // Try connecting to all servers in the list (legacy socket mode)
            size_t start_idx = current_server_idx;
            do {
                ESP_LOGI(tag, "Attempting to connect to %s:%d",
                    servers[current_server_idx].hostname,
                    servers[current_server_idx].port);

                if (try_connect_to_server(servers[current_server_idx])) {
                    // A read or write that waits this long means the link is
                    // dead. Without a limit, a link that dropped mid-message
                    // left the client task blocked in recv for good.
                    struct timeval io_timeout = {NATS_IO_TIMEOUT_MS / 1000, (NATS_IO_TIMEOUT_MS % 1000) * 1000};
                    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &io_timeout, sizeof(io_timeout));
                    setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &io_timeout, sizeof(io_timeout));
                    if (state_mutex != NULL) xSemaphoreTakeRecursive(state_mutex, portMAX_DELAY);
                    outstanding_pings = 0;
                    reconnect_attempts = 0;
                    if (state_mutex != NULL) xSemaphoreGiveRecursive(state_mutex);
                    connect_state = CONNECTING;
                    metrics.last_connect_time = NATSUtil::millis();
                    ESP_LOGI(tag, "Connected to %s:%d",
                        servers[current_server_idx].hostname,
                        servers[current_server_idx].port);

                    // Wait for NATS protocol handshake (INFO/CONNECT) to complete
                    unsigned long start_time = NATSUtil::millis();
                    while (!connected && (NATSUtil::millis() - start_time) < timeout_ms) {
                        // Check for incoming data (INFO message from server)
                        if (sockfd < 0) break;  // refused or closed while connecting
                        if (socket_readable(100000)) {  // 100ms timeout
                            if (recv_mutex != NULL) xSemaphoreTakeRecursive(recv_mutex, portMAX_DELAY);
                            recv();  // INFO, then PONG or -ERR
                            if (recv_mutex != NULL) xSemaphoreGiveRecursive(recv_mutex);
                        }
                        vTaskDelay(pdMS_TO_TICKS(10));  // Small delay to prevent busy loop
                    }

                    if (connected) {
                        if (has_connected) metrics.reconnections++;
                        has_connected = true;
                        return true;
                    } else {
                        ESP_LOGE(tag, "NATS handshake timeout");
                        close_connection();
                        // Fall through to try next server
                    }
                }

                // Move to next server
                current_server_idx = (current_server_idx + 1) % servers.size();
            } while (current_server_idx != start_idx);

            // All servers failed
            if (state_mutex != NULL) xSemaphoreTakeRecursive(state_mutex, portMAX_DELAY);
            reconnect_attempts++;
            if (state_mutex != NULL) xSemaphoreGiveRecursive(state_mutex);
            connect_state = DISCONNECTED;
            return false;
        }

    private:
        // Ends the connection. The reason is disconnect_reason, set by whoever
        // knew the cause; anything else is the network. Subscriptions are kept,
        // and process() reconnects unless the application closed it.
        void close_connection() {
            // Only the client task tears the connection down: it may be in
            // the middle of reading the socket, TLS context or WebSocket
            // buffer that this frees. A write that fails on another task
            // leaves it the job, and on_disconnect runs where callbacks do.
            //
            // The failed write set broken while it held io_mutex, and this
            // clears it under io_mutex. Set after it released the lock, the
            // flag could land once the client task had already closed and
            // reconnected, and break the next, healthy connection.
            if (task != NULL && !on_client_task()) return;
            nats_disconnect_reason_t reason = disconnect_reason;
            disconnect_reason = NATS_DISCONNECT_NETWORK;
            bool was_connected = connected;
            awaiting_connect_pong = false;

            schedule_reconnect();
            connected = false;
            connect_state = DISCONNECTED;

            // Set a generic error code if nothing else is flagged
            if (last_error_code == NATS_ERR_NONE) {
                last_error_code = NATS_ERR_DISCONNECTED;
            }

            // Disconnect transport if using transport abstraction
            if (transport != NULL) {
                // Waits for a send in progress on another task: see transport_send().
                if (io_mutex != NULL) xSemaphoreTakeRecursive(io_mutex, portMAX_DELAY);
                broken = false;
                transport->disconnect();
                if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);
                // Don't clean up legacy resources when using transport
                if (was_connected && on_disconnect) on_disconnect(reason, (reason == NATS_DISCONNECT_AUTH || reason == NATS_DISCONNECT_SERVER_ERROR) ? server_error : "");
                return;
            }

            // Legacy cleanup (when not using transport)
            // Clean up mbedtls resources (STARTTLS mode)
            // Under io_mutex, so a publish on another task never writes to a
            // socket or TLS context that is being freed.
            if (io_mutex != NULL) xSemaphoreTakeRecursive(io_mutex, portMAX_DELAY);
            broken = false;
            if (using_mbedtls_directly) {
                cleanup_mbedtls();
            }

            if (sockfd >= 0) {
                ::close(sockfd);  // Always close socket in STARTTLS mode
                sockfd = -1;
            }
            if (io_mutex != NULL) xSemaphoreGiveRecursive(io_mutex);

            // NOTE: We intentionally do NOT delete subscriptions here!
            // Subscriptions are preserved so they can be restored on reconnect.
            // Use shutdown() or the destructor to fully clean up subscriptions.

            if (was_connected && on_disconnect) on_disconnect(reason, (reason == NATS_DISCONNECT_AUTH || reason == NATS_DISCONNECT_SERVER_ERROR) ? server_error : "");
        }

    public:
        // ---------- the client task ----------

        // Stack, priority and core of the client task. Set before connect().
        // TLS needs a large stack: mbedTLS does the handshake on it.
        void set_task_config(uint32_t stack_size, UBaseType_t priority, BaseType_t core = tskNO_AFFINITY) {
            task_stack = stack_size;
            task_priority = priority;
            task_core = core;
        }

        // Starts the client task, if it is not running, and has it connect.
        // With a timeout, waits that long for the attempt to finish and
        // returns whether it connected; on failure, last_error() says why and
        // the task keeps trying, with backoff. With 0, returns at once:
        // on_connect says when it is up. The client reconnects by itself
        // from then on, until disconnect().
        bool connect(unsigned long timeout_ms = 15000) {
            if (on_client_task()) {
                ESP_LOGE(tag, "connect() called from a callback");
                last_error_code = NATS_ERR_INVALID_ARG;
                return false;
            }
            // The constructor only logs a bad TLS config: refuse it here, at
            // once, rather than retry a connection that cannot be checked.
            if (!validate_tls_config()) return false;
            // Every server the constructor was given may have been refused.
            if (servers.size() == 0) {
                ESP_LOGE(tag, "connect(): no server to connect to");
                last_error_code = NATS_ERR_INVALID_CONFIG;
                return false;
            }
            if (!start_task()) return false;
            xEventGroupClearBits(task_events, EV_OPEN_DONE);
            open_ok = false;
            open_requested = true;
            if (timeout_ms == 0) return true;
            EventBits_t bits = xEventGroupWaitBits(task_events, EV_OPEN_DONE, pdTRUE, pdFALSE, pdMS_TO_TICKS(timeout_ms));
            if (!(bits & EV_OPEN_DONE)) {
                last_error_code = NATS_ERR_CONNECTION_FAILED;
                return false;
            }
            return open_ok;
        }

        // Closes the connection and keeps it closed: the client does not
        // reconnect until connect() is called again. Subscriptions are kept
        // for that reconnect; shutdown() drops them. Returns once it is closed.
        void disconnect() {
            if (task == NULL || on_client_task()) {
                closed_by_app = true;
                disconnect_reason = NATS_DISCONNECT_CLOSED;
                close_connection();
                return;
            }
            xEventGroupClearBits(task_events, EV_CLOSE_DONE);
            close_requested = true;
            xEventGroupWaitBits(task_events, EV_CLOSE_DONE, pdTRUE, pdFALSE, portMAX_DELAY);
        }

        // Fully close the connection and clean up all subscriptions
        // Use this when you want to completely shut down the client
        void shutdown() {
            disconnect();

            // Clean up subscriptions with mutex protection
            if (mutex != NULL) {
                xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
                for (size_t i = 0; i < subs.size(); i++) {
                    if (subs[i] != NULL) {
                        delete subs[i];
                        subs[i] = NULL;
                    }
                }
                // Reset free_sids stack
                while (!free_sids.empty()) {
                    free_sids.pop();
                }
                xSemaphoreGiveRecursive(mutex);
            } else {
                for (size_t i = 0; i < subs.size(); i++) {
                    if (subs[i] != NULL) {
                        delete subs[i];
                        subs[i] = NULL;
                    }
                }
            }
        }

        void publish(const char* subject, const char* msg = NULL, const char* replyto = NULL) {
            // Validate subject format (Issues #26, #40, #41)
            if (!validate_subject_format(subject, false)) {  // false = no wildcards in publish
                last_error_code = NATS_ERR_INVALID_SUBJECT;
                return;
            }
            // Prevent protocol injection via CR/LF in subject or reply-to
            if (contains_crlf(subject) || contains_crlf(replyto)) {
                ESP_LOGE(tag, "Subject or reply-to contains CR/LF (protocol injection attempt)");
                last_error_code = NATS_ERR_INVALID_ARG;
                return;
            }
            // Enforce server max_payload limit (Issue #77)
            size_t msg_len = (msg == NULL) ? 0 : strlen(msg);
            if (msg_len > server_max_payload) {
                ESP_LOGE(tag, "Message too large: %zu bytes (server max: %zu)", msg_len, server_max_payload);
                last_error_code = NATS_ERR_INVALID_ARG;
                return;
            }
            if (!connected || broken) {
                buffer_message(subject, msg, replyto, NULL);
                return;
            }
            send_pub(subject, replyto, (const uint8_t*)msg, msg_len);
        }
        void publish(const char* subject, const bool msg) {
            publish(subject, (msg)? "true" : "false");
        }

        // Binary-safe publish - sends binary data with explicit length (no strlen)
        void publish_binary(const char* subject, const uint8_t* data, size_t data_len, const char* replyto = NULL) {
            // Validate subject format
            if (!validate_subject_format(subject, false)) {
                last_error_code = NATS_ERR_INVALID_SUBJECT;
                return;
            }
            if (contains_crlf(subject) || contains_crlf(replyto)) {
                ESP_LOGE(tag, "Subject or reply-to contains CR/LF (protocol injection attempt)");
                last_error_code = NATS_ERR_INVALID_ARG;
                return;
            }
            // Validate data pointer
            if (data == NULL && data_len > 0) {
                ESP_LOGE(tag, "publish_binary: data is NULL but data_len is %zu", data_len);
                last_error_code = NATS_ERR_INVALID_ARG;
                return;
            }
            // Enforce server max_payload limit
            if (data_len > server_max_payload) {
                ESP_LOGE(tag, "Binary message too large: %zu bytes (server max: %zu)", data_len, server_max_payload);
                last_error_code = NATS_ERR_INVALID_ARG;
                return;
            }
            if (!connected || broken) {
                // Binary messages cannot be buffered (pending_msg_t is string-based)
                // Set error code so caller knows the message was dropped
                ESP_LOGW(tag, "Binary publish dropped: not connected (binary messages are not buffered)");
                last_error_code = NATS_ERR_NOT_CONNECTED;
                return;
            }
            send_pub(subject, replyto, data, data_len);
        }

        void publish_with_headers(const char* subject, const char* headers, const char* msg = NULL, const char* replyto = NULL) {
            // Validate subject format (Issues #26, #40, #41)
            if (!validate_subject_format(subject, false)) {  // false = no wildcards in publish
                last_error_code = NATS_ERR_INVALID_SUBJECT;
                return;
            }
            // Validate header format (Issue #47)
            if (!validate_headers_format(headers)) {
                last_error_code = NATS_ERR_INVALID_ARG;
                return;
            }
            // Prevent protocol injection via CR/LF in subject or reply-to
            if (contains_crlf(subject) || contains_crlf(replyto)) {
                ESP_LOGE(tag, "Subject or reply-to contains CR/LF (protocol injection attempt)");
                last_error_code = NATS_ERR_INVALID_ARG;
                return;
            }
            // Enforce server max_payload limit (Issue #77) - for HPUB, check total size
            size_t header_len = (headers == NULL) ? 0 : strlen(headers);
            size_t msg_len = (msg == NULL) ? 0 : strlen(msg);
            size_t total_len = header_len + msg_len;
            if (total_len > server_max_payload) {
                ESP_LOGE(tag, "Message+headers too large: %zu bytes (server max: %zu)", total_len, server_max_payload);
                last_error_code = NATS_ERR_INVALID_ARG;
                return;
            }
            if (!connected || broken) {
                buffer_message(subject, msg, replyto, headers);
                return;
            }
            if (headers == NULL || headers[0] == '\0') send_pub(subject, replyto, (const uint8_t*)msg, msg_len);
            else send_hpub(subject, replyto, headers, (const uint8_t*)msg, msg_len);
        }

        // publish_with_headers() for binary data, with headers NULL for none.
        // Like publish_binary(), it is not buffered while disconnected. False
        // if it was not sent: last_error_code says why.
        bool publish_binary_with_headers(const char* subject, const char* headers,
                                         const void* data, size_t data_len,
                                         const char* replyto = NULL) {
            if (!validate_subject_format(subject, false)) {
                last_error_code = NATS_ERR_INVALID_SUBJECT;
                return false;
            }
            if (!validate_headers_format(headers) || contains_crlf(subject) || contains_crlf(replyto) ||
                (data == NULL && data_len > 0)) {
                last_error_code = NATS_ERR_INVALID_ARG;
                return false;
            }
            size_t total_len = (headers == NULL ? 0 : strlen(headers)) + data_len;
            if (total_len > server_max_payload) {
                ESP_LOGE(tag, "Message+headers too large: %zu bytes (server max: %zu)", total_len, server_max_payload);
                last_error_code = NATS_ERR_INVALID_ARG;
                return false;
            }
            if (!connected || broken) {
                last_error_code = NATS_ERR_NOT_CONNECTED;
                return false;
            }
            if (headers == NULL || headers[0] == '\0') return send_pub(subject, replyto, (const uint8_t*)data, data_len);
            return send_hpub(subject, replyto, headers, (const uint8_t*)data, data_len);
        }

        void publish_fmt(const char* subject, const char* fmt, ...) {
            va_list args;
            va_start(args, fmt);
            char* buf;
            int ret = vasprintf(&buf, fmt, args);
            va_end(args);
            if (ret < 0) return;
            publish(subject, buf);
            // Securely zero buffer before freeing (may contain sensitive data)
            NATSUtil::secure_free(buf);
        }
        void publishf(const char* subject, const char* fmt, ...) {
            va_list args;
            va_start(args, fmt);
            char* buf;
            int ret = vasprintf(&buf, fmt, args);
            va_end(args);
            if (ret < 0) return;
            publish(subject, buf);
            // Securely zero buffer before freeing (may contain sensitive data)
            NATSUtil::secure_free(buf);
        }

        // Works connected or not: while disconnected, or before connect(),
        // the subscription is kept and sent to the server on connecting, as
        // every subscription is after a reconnect.
        int subscribe(const char* subject, sub_cb cb, const char* queue = NULL, const int max_wanted = 0) {
            // Validate subject format (Issues #26, #41) - wildcards allowed in subscribe
            if (!validate_subject_format(subject, true)) {
                last_error_code = NATS_ERR_INVALID_SUBJECT;
                return -1;
            }
            return sub_internal(subject, cb, queue, max_wanted, 0, NULL, true);
        }

        void unsubscribe(const int sid) {
            xSemaphoreTakeRecursive(mutex, portMAX_DELAY);

            // Validate SID bounds
            if (sid < 0 || sid >= subs.size() || subs[sid] == NULL) {
                xSemaphoreGiveRecursive(mutex);
                return;
            }

            Sub* sub = subs[sid];

            // Send UNSUB to server if connected (Issue #45: don't fail if disconnected)
            if (connected) {
                send_fmt("UNSUB %d", sid);
            }

            // Use reference counting to safely delete (Issues #1, #7)
            if (sub->get_ref_count() <= 1) {
                // No callbacks running - safe to delete immediately
                delete sub;
                subs[sid] = NULL;
                free_sids.push(sid);
            } else {
                // Callbacks are running - mark for lazy deletion
                sub->mark_for_deletion();
            }
            xSemaphoreGiveRecursive(mutex);
        }

        // Sends a request and blocks the calling task until the reply, a
        // timeout or no responders. Returns NATS_ERR_NONE with the reply in
        // *reply (which may be NULL), NATS_ERR_TIMEOUT, NATS_ERR_NO_RESPONDERS,
        // or another error if it could not be sent. From a callback, which
        // runs on the client task that would deliver the reply, it returns
        // NATS_ERR_ON_CLIENT_TASK instead of deadlocking: use
        // request_with_timeout() there.
        nats_error_code_t request(const char* subject, const char* msg, NATSReply* reply,
                                  unsigned long timeout_ms = 5000) {
            if (on_client_task()) return NATS_ERR_ON_CLIENT_TASK;

            // Shared with the callbacks, which may still run after this returns.
            struct State {
                SemaphoreHandle_t done = xSemaphoreCreateBinary();
                NATSReply reply;
                bool timed_out = false;
                ~State() { if (done != NULL) vSemaphoreDelete(done); }
            };
            std::shared_ptr<State> st = std::make_shared<State>();
            if (st->done == NULL) return NATS_ERR_OUT_OF_MEMORY;

            int sid = request_with_timeout(subject, msg,
                [st](nats_msg_t m) {
                    st->reply.status = m.status;
                    st->reply.data.assign(m.data != NULL ? m.data : "", m.data != NULL ? m.size : 0);
                    st->reply.headers.assign(m.headers != NULL ? m.headers : "", m.headers != NULL ? m.header_size : 0);
                    xSemaphoreGive(st->done);
                },
                timeout_ms,
                [st]() {
                    st->timed_out = true;
                    xSemaphoreGive(st->done);
                });
            if (sid < 0) return last_error_code != NATS_ERR_NONE ? last_error_code : NATS_ERR_NOT_CONNECTED;

            // The client task times the request out; the extra second is for
            // a client task that has stopped.
            if (xSemaphoreTake(st->done, pdMS_TO_TICKS(timeout_ms + 1000)) != pdTRUE || st->timed_out) {
                return NATS_ERR_TIMEOUT;
            }
            if (st->reply.status == 503) return NATS_ERR_NO_RESPONDERS;
            if (reply != NULL) *reply = std::move(st->reply);
            return NATS_ERR_NONE;
        }

        int request_with_timeout(const char* subject, const char* msg, sub_cb cb, unsigned long timeout_ms, timeout_cb on_timeout = nullptr, const int max_wanted = 1) {
            if (subject == NULL || subject[0] == 0) return -1;
            if (!connected) return -1;
            char* inbox = generate_inbox_subject();
            if (inbox == NULL) {
                ESP_LOGE(tag, "Failed to generate inbox subject");
                return -1;
            }

            // Use sub_internal with send_sub=false (inbox doesn't need restore on reconnect)
            int sid = sub_internal(inbox, cb, NULL, max_wanted, timeout_ms, on_timeout, false);
            if (sid < 0) {
                free(inbox);
                return -1;
            }

            publish(subject, msg, inbox);
            free(inbox);
            return sid;
        }

        // JetStream publish with ACK and optional deduplication
        // NOTE: JetStream publish works by publishing directly to the subject (NOT an API endpoint)
        // with a reply-to inbox. JetStream sends an ACK when the message is stored.
        int jetstream_publish(const char* subject, const char* msg, sub_cb ack_cb,
                             timeout_cb on_timeout = nullptr, unsigned long timeout_ms = 5000,
                             const char* msg_id = NULL) {
            NATSHeaders headers;
            if (msg_id != NULL && !headers.add("Nats-Msg-Id", msg_id)) {
                last_error_code = NATS_ERR_INVALID_ARG;
                return -1;
            }
            return jetstream_publish_with_headers(subject, msg_id != NULL ? headers.c_str() : NULL,
                                                  msg, msg == NULL ? 0 : strlen(msg),
                                                  ack_cb, on_timeout, timeout_ms);
        }

        // jetstream_publish() for binary data and any headers (NULL for none),
        // built with NATSHeaders. The server checks these before it stores
        // the message, and answers with an error ack if one fails:
        //   Nats-Msg-Id                          deduplication
        //   Nats-Expected-Stream                 the stream that must take it
        //   Nats-Expected-Last-Sequence          the stream's last sequence
        //   Nats-Expected-Last-Subject-Sequence  the last sequence on this subject
        //   Nats-Expected-Last-Msg-Id            the last message's Nats-Msg-Id
        // Not buffered while disconnected. Returns the ack's subscription id,
        // or -1 if it was not sent.
        int jetstream_publish_with_headers(const char* subject, const char* headers,
                                           const void* data, size_t data_len, sub_cb ack_cb,
                                           timeout_cb on_timeout = nullptr, unsigned long timeout_ms = 5000) {
            if (subject == NULL || subject[0] == 0) return -1;
            if (!connected) return -1;

            char* inbox = generate_inbox_subject();
            if (inbox == NULL) return -1;

            int sid = sub_internal(inbox, ack_cb, NULL, 1, timeout_ms, on_timeout, false);
            if (sid >= 0 && !publish_binary_with_headers(subject, headers, data, data_len, inbox)) {
                unsubscribe(sid);
                sid = -1;
            }
            free(inbox);
            return sid;
        }

        // Acknowledge a JetStream message
        void jetstream_ack(const char* reply_subject) {
            if (reply_subject == NULL || reply_subject[0] == 0) return;
            if (!connected) return;
            publish(reply_subject, "+ACK");
        }

        // Negative acknowledge (redeliver message)
        void jetstream_nak(const char* reply_subject) {
            if (reply_subject == NULL || reply_subject[0] == 0) return;
            if (!connected) return;
            publish(reply_subject, "-NAK");
        }

        // Never redeliver this message: for one the device can never handle.
        // reason, if given, shows in the server's advisory.
        void jetstream_term(const char* reply_subject, const char* reason = NULL) {
            if (reply_subject == NULL || reply_subject[0] == 0) return;
            if (!connected) return;
            if (reason == NULL || reason[0] == '\0') {
                publish(reply_subject, "+TERM");
                return;
            }
            std::string msg = std::string("+TERM ") + reason;
            publish(reply_subject, msg.c_str());
        }

        // Still working on it: restarts the consumer's AckWait, so a slow
        // handler can keep a message without it being redelivered. Send it
        // more often than AckWait, then ack as usual.
        void jetstream_in_progress(const char* reply_subject) {
            if (reply_subject == NULL || reply_subject[0] == 0) return;
            if (!connected) return;
            publish(reply_subject, "+WPI");
        }

        // Negative acknowledge, redelivered no sooner than delay_ms from now
        void jetstream_ack_delay(const char* reply_subject, unsigned long delay_ms) {
            if (reply_subject == NULL || reply_subject[0] == 0) return;
            if (!connected) return;

            // Convert milliseconds to nanoseconds
            int64_t delay_ns = delay_ms * 1000000LL;
            char msg[64];
            // -NAK with a delay, as nats.go NakWithDelay sends it. The server
            // does not know "+NAK": it ignored it, and the message came back
            // only after the consumer's AckWait.
            snprintf(msg, sizeof(msg), "-NAK {\"delay\":%lld}", delay_ns);
            publish(reply_subject, msg);
        }

        // ==================== JetStream Fetch Operations ====================

        // Fetch up to fetch_config->batch messages. The fetch ends, and frees
        // its subscription, at the last of them; at a status message, which
        // message_cb gets with e.status set (404: nothing to fetch with
        // no_wait, 408: expires ran out); or after timeout_ms, when on_timeout
        // runs, whether or not some messages came. Idle heartbeats are not
        // passed on.
        int jetstream_fetch(const char* stream_name, const char* consumer_name,
                           const jetstream_fetch_request_t* fetch_config,
                           sub_cb message_cb, timeout_cb on_timeout = nullptr,
                           unsigned long timeout_ms = 5000) {
            if (stream_name == NULL || consumer_name == NULL || fetch_config == NULL) return -1;
            if (fetch_config->batch <= 0) return -1;
            if (!connected) return -1;

            // Build fetch request JSON
            char json[256];
            int offset = snprintf(json, sizeof(json), "{\"batch\":%d", fetch_config->batch);

            if (fetch_config->max_bytes > 0) {
                offset += snprintf(json + offset, sizeof(json) - offset, ",\"max_bytes\":%zu", fetch_config->max_bytes);
            }
            if (fetch_config->expires > 0) {
                offset += snprintf(json + offset, sizeof(json) - offset, ",\"expires\":%lld", fetch_config->expires);
            }
            if (fetch_config->heartbeat > 0) {
                offset += snprintf(json + offset, sizeof(json) - offset, ",\"idle_heartbeat\":%lld", fetch_config->heartbeat);
            }
            if (fetch_config->no_wait) {
                offset += snprintf(json + offset, sizeof(json) - offset, ",\"no_wait\":true");
            }

            snprintf(json + offset, sizeof(json) - offset, "}");

            char api_subject[1024];
            snprintf(api_subject, sizeof(api_subject), "%s.CONSUMER.MSG.NEXT.%s.%s", js_api,
                    stream_name, consumer_name);

            return request_with_timeout(api_subject, json, message_cb, timeout_ms, on_timeout, fetch_config->batch);
        }

        // ==================== Key-Value Store ====================

        // The current value of a key: a direct get of the last message on
        // $KV.<bucket>.<key>. The key is in the request subject
        // ($JS.API.DIRECT.GET.KV_<bucket>.$KV.<bucket>.<key>), so a NATS role
        // can allow a device its own keys and no others. The bucket must allow
        // direct gets, which nats.go and nats.js turn on when they create one.
        //
        // response_cb gets the value itself as the message data. A key that
        // was never set is status 404; a deleted or purged one is an empty
        // message with a KV-Operation header of DEL or PURGE.
        int kv_get(const char* bucket, const char* key, sub_cb response_cb,
                  timeout_cb on_timeout = nullptr, unsigned long timeout_ms = 5000) {
            if (bucket == NULL || key == NULL) return -1;
            if (!connected) return -1;

            char api_subject[512];
            int ret = snprintf(api_subject, sizeof(api_subject), "%s.DIRECT.GET.KV_%s.$KV.%s.%s",
                               js_api, bucket, bucket, key);
            if (ret < 0 || ret >= (int)sizeof(api_subject)) {
                last_error_code = NATS_ERR_INVALID_ARG;
                return -1;
            }
            return request_with_timeout(api_subject, "", response_cb, timeout_ms, on_timeout, 1);
        }

        // Put a key-value pair into KV bucket
        int kv_put(const char* bucket, const char* key, const char* value,
                  sub_cb ack_cb, timeout_cb on_timeout = nullptr, unsigned long timeout_ms = 5000) {
            return kv_write(bucket, key, NULL, value, value == NULL ? 0 : strlen(value),
                            ack_cb, on_timeout, timeout_ms);
        }

        // kv_put() for a value that may hold any bytes, NUL included.
        int kv_put_binary(const char* bucket, const char* key, const void* value, size_t len,
                          sub_cb ack_cb, timeout_cb on_timeout = nullptr, unsigned long timeout_ms = 5000) {
            return kv_write(bucket, key, NULL, value, len, ack_cb, on_timeout, timeout_ms);
        }

        // Puts the value only if the key has no value now: it was never set,
        // or was deleted or purged. Otherwise ack_cb gets an error ack whose
        // NATSParsers::api_err_code() is NATS_JS_ERR_WRONG_LAST_SEQUENCE.
        // For a deleted key it takes a second round trip, as nats.go does:
        // a kv_get to see the delete marker, then a kv_update over it. If
        // that second step cannot be sent, on_timeout runs.
        int kv_create(const char* bucket, const char* key, const void* value, size_t len,
                      sub_cb ack_cb, timeout_cb on_timeout = nullptr, unsigned long timeout_ms = 5000) {
            if (bucket == NULL || key == NULL || (value == NULL && len > 0)) return -1;
            NATSHeaders h;
            h.add("Nats-Expected-Last-Subject-Sequence", "0");
            std::string b(bucket), k(key), v(value != NULL ? std::string((const char*)value, len) : std::string());
            return kv_write(bucket, key, h.c_str(), value, len,
                [this, b, k, v, ack_cb, on_timeout, timeout_ms](nats_msg_t m) {
                    if (m.status != 0 || NATSParsers::api_err_code(m.data, m.size) != NATS_JS_ERR_WRONG_LAST_SEQUENCE) {
                        if (ack_cb) ack_cb(m);
                        return;
                    }
                    // The key has an entry. If it is a delete or purge
                    // marker, the key is free: write over that revision.
                    std::string subject(m.subject), refusal(m.data, m.size);
                    int sid = m.sid;
                    int got = kv_get(b.c_str(), k.c_str(),
                        [this, b, k, v, ack_cb, on_timeout, timeout_ms, subject, refusal, sid](nats_msg_t g) {
                            char op[16], seq[24];
                            if (g.status == 0 &&
                                NATSHeaders::get(g.headers, g.header_size, "KV-Operation", op, sizeof(op)) &&
                                (strcmp(op, "DEL") == 0 || strcmp(op, "PURGE") == 0) &&
                                NATSHeaders::get(g.headers, g.header_size, "Nats-Sequence", seq, sizeof(seq))) {
                                if (kv_update(b.c_str(), k.c_str(), v.data(), v.size(), strtoull(seq, NULL, 10),
                                              ack_cb, on_timeout, timeout_ms) < 0 && on_timeout) {
                                    on_timeout();
                                }
                                return;
                            }
                            // It holds a value: the create's own refusal.
                            nats_msg_t e = {subject.c_str(), sid, "", NULL, 0, refusal.data(), (int)refusal.size(), 0};
                            if (ack_cb) ack_cb(e);
                        },
                        on_timeout, timeout_ms);
                    if (got < 0 && on_timeout) on_timeout();
                },
                on_timeout, timeout_ms);
        }

        // Puts the value only if the key's last revision is still `revision`
        // (an entry's revision from kv_mirror, or the Nats-Sequence header of
        // a kv_get reply): no one else wrote it in between. Otherwise ack_cb
        // gets an error ack whose NATSParsers::api_err_code() is
        // NATS_JS_ERR_WRONG_LAST_SEQUENCE.
        int kv_update(const char* bucket, const char* key, const void* value, size_t len, uint64_t revision,
                      sub_cb ack_cb, timeout_cb on_timeout = nullptr, unsigned long timeout_ms = 5000) {
            char rev[24];
            snprintf(rev, sizeof(rev), "%llu", (unsigned long long)revision);
            NATSHeaders h;
            h.add("Nats-Expected-Last-Subject-Sequence", rev);
            return kv_write(bucket, key, h.c_str(), value, len, ack_cb, on_timeout, timeout_ms);
        }

        // Delete a key from KV bucket (soft delete with tombstone)
        int kv_delete(const char* bucket, const char* key, sub_cb ack_cb,
                     timeout_cb on_timeout = nullptr, unsigned long timeout_ms = 5000) {
            NATSHeaders h;
            h.add("KV-Operation", "DEL");
            return kv_write(bucket, key, h.c_str(), NULL, 0, ack_cb, on_timeout, timeout_ms);
        }

        // Deletes a key and its history: the stream keeps only the purge
        // marker. kv_delete keeps every earlier value, so a key that is
        // written often and then deleted should be purged instead.
        int kv_purge(const char* bucket, const char* key, sub_cb ack_cb,
                     timeout_cb on_timeout = nullptr, unsigned long timeout_ms = 5000) {
            NATSHeaders h;
            h.add("KV-Operation", "PURGE");
            h.add("Nats-Rollup", "sub");
            return kv_write(bucket, key, h.c_str(), NULL, 0, ack_cb, on_timeout, timeout_ms);
        }

        // A plain subscription to $KV.<bucket>.<key_pattern>: it sees new writes
        // only, not the current value. To start from the current value, kv_get
        // it first, then watch.
        int kv_watch(const char* bucket, const char* key_pattern, sub_cb message_cb) {
            if (bucket == NULL || key_pattern == NULL) return -1;
            if (!connected) return -1;

            // Subscribe to $KV.<bucket>.<key_pattern>
            char subject[256];
            snprintf(subject, sizeof(subject), "$KV.%s.%s", bucket, key_pattern);

            return subscribe(subject, message_cb, NULL, 0);
        }

        // ==================== Ordered consumers ====================

        // Reads a stream in order, as nats.go's ordered consumer does: on_msg
        // gets each message with its stream sequence, and on_synced runs each
        // time it has caught up, after the first pass and after every
        // restart. After a reconnect, a gap in the deliveries, or a consumer
        // gone silent, it makes a new consumer from the last sequence it
        // delivered, so nothing is missed or repeated.
        //
        // filter_subject: only messages on it (a pattern; NULL or "" for the
        // whole stream). deliver: where to start the first time. start_after,
        // if not 0, overrides it: the first message is the one after that
        // stream sequence, one a previous run kept.
        //
        // It is an ephemeral pull consumer with no acks, in memory, that the
        // server removes NATS_ORDERED_INACTIVE_MS after the device stops
        // pulling. The device's role must allow publishing to
        // $JS.API.CONSUMER.CREATE.<stream>.> and
        // $JS.API.CONSUMER.MSG.NEXT.<stream>.>, and receiving on its inbox
        // prefix. Works connected or not: it starts on connecting. Callbacks
        // run on the client task. Returns an id for ordered_consume_stop(),
        // or -1.
        int ordered_consume(const char* stream, const char* filter_subject, nats_deliver_policy_t deliver,
                            std::function<void(const nats_msg_t&, uint64_t seq)> on_msg,
                            event_cb on_synced = nullptr, uint64_t start_after = 0) {
            if (stream == NULL || stream[0] == '\0' || strpbrk(stream, ".*> \t\r\n") != NULL || !on_msg ||
                deliver < NATS_DELIVER_ALL || deliver > NATS_DELIVER_LAST_PER_SUBJECT) {
                last_error_code = NATS_ERR_INVALID_ARG;
                return -1;
            }
            if (filter_subject != NULL && filter_subject[0] != '\0' && !validate_subject_format(filter_subject, true)) {
                last_error_code = NATS_ERR_INVALID_SUBJECT;
                return -1;
            }
            return add_pull(true, stream, NULL, filter_subject, deliver, start_after, NATS_PULL_BATCH, 0,
                            on_msg, on_synced, nullptr);
        }

        // Ends an ordered_consume(). Its callbacks are not called again.
        void ordered_consume_stop(int id) { consume_stop(id); }

        // Pulls from a consumer an admin made on the server, without end, as
        // nats.go's Consume() does: on_msg gets each message, to settle with
        // jetstream_ack(e.reply), or nak, term or in_progress. It keeps up to
        // batch messages asked for (0: NATS_PULL_BATCH) and asks for more
        // when half have come. A pull that expires is renewed. A reconnect, a
        // pull gone silent, or an error (the consumer deleted, say) starts a
        // fresh pull, after NATS_PULL_RETRY_MS for an error, so a consumer
        // made again is picked up.
        //
        // Messages waiting on the device count against the consumer's
        // AckWait: give a slow handler a small batch.
        //
        // The device's role must allow publishing to
        // $JS.API.CONSUMER.MSG.NEXT.<stream>.<consumer>, and receiving on
        // its inbox prefix. Works connected or not: it starts on connecting.
        // Callbacks run on the client task. Returns an id for
        // consume_stop(), or -1.
        int consume(const char* stream, const char* consumer, sub_cb on_msg, int batch = 0) {
            if (stream == NULL || stream[0] == '\0' || strpbrk(stream, ".*> \t\r\n") != NULL ||
                consumer == NULL || consumer[0] == '\0' || strpbrk(consumer, ".*> \t\r\n") != NULL ||
                !on_msg || batch < 0) {
                last_error_code = NATS_ERR_INVALID_ARG;
                return -1;
            }
            return add_pull(false, stream, consumer, NULL, NATS_DELIVER_ALL, 0, batch > 0 ? batch : NATS_PULL_BATCH, 0,
                            [on_msg](const nats_msg_t& m, uint64_t) { on_msg(m); }, nullptr, nullptr);
        }

        // Ends a consume() or ordered_consume(). Its callbacks are not called
        // again, and its id may be given to a later one: do not use it
        // after this. Messages a consume() pulled and did not get are not
        // acked: the server sends them again after the consumer's AckWait.
        void consume_stop(int id) {
            xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
            if (id >= 0 && (size_t)id < pulls.size()) stop_pull(pulls[id]);
            xSemaphoreGiveRecursive(mutex);
        }

        // Keeps a copy of a bucket's keys in step: on_entry gets every key's
        // current entry, then each change, deletes and purges included, as
        // nats.go's WatchAll does. It is an ordered_consume() of the bucket's
        // stream, so it carries on from the last revision it delivered after
        // a reconnect, and a key deleted while the device was offline still
        // arrives as NATS_KV_DEL. on_synced runs each time it has caught up.
        //
        // after_revision 0 starts from every key's last entry. Otherwise it
        // starts after that revision, an entry's revision a previous run
        // kept, and delivers every change since, including the deletes.
        //
        // key_pattern is a subject pattern for the keys: ">" for all. The
        // device's role must allow what ordered_consume() needs, on the
        // stream KV_<bucket>. Needs nats-server 2.9. Returns an id for
        // kv_mirror_stop(), or -1.
        int kv_mirror(const char* bucket, const char* key_pattern,
                      std::function<void(const nats_kv_entry_t&)> on_entry,
                      event_cb on_synced = nullptr, uint64_t after_revision = 0) {
            if (bucket == NULL || bucket[0] == '\0' || key_pattern == NULL || key_pattern[0] == '\0' ||
                !on_entry || strpbrk(bucket, ".*> \t\r\n") != NULL) {
                last_error_code = NATS_ERR_INVALID_ARG;
                return -1;
            }
            std::string stream = std::string("KV_") + bucket;
            std::string filter = std::string("$KV.") + bucket + "." + key_pattern;
            size_t prefix_len = strlen("$KV.") + strlen(bucket) + 1;
            return ordered_consume(stream.c_str(), filter.c_str(), NATS_DELIVER_LAST_PER_SUBJECT,
                [on_entry, prefix_len](const nats_msg_t& e, uint64_t seq) {
                    if (strlen(e.subject) <= prefix_len) return;
                    nats_kv_entry_t entry = {e.subject + prefix_len, NATS_KV_PUT, e.data, e.size, seq};
                    char op[16];
                    if (NATSHeaders::get(e.headers, e.header_size, "KV-Operation", op, sizeof(op))) {
                        if (strcmp(op, "DEL") == 0) entry.op = NATS_KV_DEL;
                        else if (strcmp(op, "PURGE") == 0) entry.op = NATS_KV_PURGE;
                    }
                    if (entry.op != NATS_KV_PUT) {
                        entry.value = "";
                        entry.size = 0;
                    }
                    on_entry(entry);
                },
                on_synced, after_revision);
        }

        // Ends a kv_mirror(). Its callbacks are not called again.
        void kv_mirror_stop(int id) { ordered_consume_stop(id); }

        // ==================== Object Store ====================

        // Reads an object from an Object Store bucket, as nats.go's Get()
        // does: its info, following a link, then its chunks in order, each
        // to on_chunk as it comes, then a check of the chunk count, size and
        // SHA-256 digest. on_done runs once, with how it ended.
        //
        // on_info (optional) sees the info first; false skips the download
        // (NATS_OBJ_CANCELLED), say when its metadata names the version
        // already running. on_chunk false stops it (NATS_OBJ_CANCELLED).
        // Nothing is kept: on_chunk writes the data where it goes, and the
        // data is only known good when on_done says NATS_OBJ_OK.
        //
        // Each chunk is read into one buffer, so chunks must be no bigger than
        // NATS_OBJ_MAX_CHUNK (32 KB): upload with
        // nats object put --chunk-size 16384. A bigger one ends the read with
        // NATS_OBJ_CHUNK_TOO_BIG. A reconnect mid-way carries on from the
        // last chunk read; an object replaced or deleted mid-way ends it with
        // NATS_OBJ_CHANGED.
        //
        // The device's role must allow publishing to
        // $JS.API.DIRECT.GET.OBJ_<bucket>.$O.<bucket>.M.>,
        // $JS.API.CONSUMER.CREATE.OBJ_<bucket>.> and
        // $JS.API.CONSUMER.MSG.NEXT.OBJ_<bucket>.>, and receiving on its
        // inbox prefix. Callbacks run on the client task. False, with
        // on_done never called, if it could not start.
        bool obj_get(const char* bucket, const char* name,
                     std::function<bool(const nats_obj_info_t&)> on_info,
                     std::function<bool(const uint8_t* data, size_t len)> on_chunk,
                     std::function<void(nats_obj_result_t result, const char* why)> on_done) {
            if (!valid_bucket(bucket) || name == NULL || name[0] == '\0' || !on_chunk || !on_done) {
                last_error_code = NATS_ERR_INVALID_ARG;
                return false;
            }
            if (!connected) {
                last_error_code = NATS_ERR_NOT_CONNECTED;
                return false;
            }
            std::shared_ptr<ObjRead> st = std::make_shared<ObjRead>();
            st->on_info = on_info;
            st->on_chunk = on_chunk;
            st->on_done = on_done;
            return obj_request_info(st, bucket, name, false);
        }

        nats_connection_metrics_t get_metrics() {
            nats_connection_metrics_t current_metrics = metrics;
            if (connected && metrics.last_connect_time > 0) {
                current_metrics.uptime = NATSUtil::millis() - metrics.last_connect_time;
            }
            return current_metrics;
        }

        nats_error_code_t last_error() const {
            return last_error_code;
        }

        const char* error_string(nats_error_code_t err) const {
            switch (err) {
                case NATS_ERR_NONE: return "No error";
                case NATS_ERR_CONNECTION_FAILED: return "Connection failed";
                case NATS_ERR_DNS_RESOLUTION_FAILED: return "DNS resolution failed";
                case NATS_ERR_TLS_INIT_FAILED: return "TLS initialization failed";
                case NATS_ERR_TLS_CONNECTION_FAILED: return "TLS connection failed";
                case NATS_ERR_SOCKET_FAILED: return "Socket operation failed";
                case NATS_ERR_PROTOCOL_ERROR: return "Protocol error";
                case NATS_ERR_MAX_PINGS_EXCEEDED: return "Maximum outstanding pings exceeded";
                case NATS_ERR_DISCONNECTED: return "Disconnected";
                case NATS_ERR_INVALID_SUBJECT: return "Invalid subject";
                case NATS_ERR_NOT_CONNECTED: return "Not connected";
                case NATS_ERR_INVALID_CONFIG: return "Invalid configuration";
                case NATS_ERR_OUT_OF_MEMORY: return "Out of memory";
                case NATS_ERR_PERMISSION_VIOLATION: return "Permission violation";
                case NATS_ERR_AUTH_FAILED: return "Authentication failed";
                case NATS_ERR_TIMEOUT: return "Timeout";
                case NATS_ERR_NO_RESPONDERS: return "No responders";
                case NATS_ERR_ON_CLIENT_TASK: return "Called from a callback";
                default: return "Unknown error";
            }
        }

        static const char* disconnect_reason_string(nats_disconnect_reason_t r) {
            switch (r) {
                case NATS_DISCONNECT_NETWORK: return "network";
                case NATS_DISCONNECT_SERVER_ERROR: return "server_error";
                case NATS_DISCONNECT_AUTH: return "auth";
                case NATS_DISCONNECT_STALE: return "stale";
                case NATS_DISCONNECT_CLOSED: return "closed";
            }
            return "unknown";
        }

        const char* last_error_string() const {
            return error_string(last_error_code);
        }

        bool flush(unsigned long timeout_ms = 5000) {
            if (!connected) {
                last_error_code = NATS_ERR_NOT_CONNECTED;
                return false;
            }

            // Send PING and wait for PONG
            xSemaphoreTakeRecursive(state_mutex, portMAX_DELAY);
            int initial_pongs = outstanding_pings;
            outstanding_pings++;
            xSemaphoreGiveRecursive(state_mutex);
            send(NATS_CTRL_PING);

            unsigned long start_time = NATSUtil::millis();
            while ((NATSUtil::millis() - start_time) < timeout_ms) {
                if (!on_client_task()) {
                    // The client task reads the PONG.
                    vTaskDelay(pdMS_TO_TICKS(10));
                }
                // Handle transport-based connections (WebSocket)
                else if (transport != NULL) {
                    if (transport->has_data_available(10)) {
                        if (recv_mutex != NULL) xSemaphoreTakeRecursive(recv_mutex, portMAX_DELAY);
                        recv();
                        if (recv_mutex != NULL) xSemaphoreGiveRecursive(recv_mutex);
                    }
                    // Yield to prevent watchdog
                    vTaskDelay(pdMS_TO_TICKS(10));
                }
                // Handle legacy sockfd-based connections (TCP/TLS)
                else if (sockfd >= 0) {
                    if (socket_readable(10000)) {  // 10ms timeout
                        if (recv_mutex != NULL) xSemaphoreTakeRecursive(recv_mutex, portMAX_DELAY);
                        recv();
                        if (recv_mutex != NULL) xSemaphoreGiveRecursive(recv_mutex);
                    }
                }
                else {
                    // No valid connection method, yield and continue
                    vTaskDelay(pdMS_TO_TICKS(10));
                }

                // Check if we got the PONG
                xSemaphoreTakeRecursive(state_mutex, portMAX_DELAY);
                bool pong_received = (outstanding_pings <= initial_pongs);
                xSemaphoreGiveRecursive(state_mutex);
                if (pong_received) {
                    return true;
                }

                if (!connected) {
                    return false;
                }
            }

            // Timeout
            return false;
        }

        // Calls the timeout callback of each request that has waited too long,
        // then drops its subscription. The callback is copied out under the
        // mutex and called without it, because it may itself use the client.
        // A JetStream publish to $KV.<bucket>.<key>, which every KV write is.
        int kv_write(const char* bucket, const char* key, const char* headers,
                     const void* value, size_t len,
                     sub_cb ack_cb, timeout_cb on_timeout, unsigned long timeout_ms) {
            if (bucket == NULL || key == NULL) return -1;
            if (!connected) return -1;
            char subject[256];
            int n = snprintf(subject, sizeof(subject), "$KV.%s.%s", bucket, key);
            if (n < 0 || n >= (int)sizeof(subject)) {
                last_error_code = NATS_ERR_INVALID_ARG;
                return -1;
            }
            return jetstream_publish_with_headers(subject, headers, value, len, ack_cb, on_timeout, timeout_ms);
        }

        void process_request_timeouts() {
            for (size_t i = 0; i < subs.size(); i++) {
                timeout_cb cb;
                xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
                Sub* sub = (i < subs.size()) ? subs[i] : NULL;
                bool timed_out = (sub != NULL && !sub->is_marked_for_deletion() && sub->timed_out());
                if (timed_out) cb = sub->on_timeout;
                xSemaphoreGiveRecursive(mutex);

                if (!timed_out) continue;
                if (cb) cb();
                unsubscribe(i);
            }
        }

    private:
        // ==================== Ordered consumers ====================

        // After a (re)connect, each consume() pulls again on a fresh inbox,
        // and each ordered consumer makes a fresh consumer from the last
        // sequence it delivered: the one it had may have sent what was never
        // read, or be gone with a restarted server.
        void restart_pulls() {
            xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
            unsigned long now = NATSUtil::millis() | 1;
            for (PullConsumer* o : pulls) {
                if (!o->stopped) o->restart_at = now;
            }
            xSemaphoreGiveRecursive(mutex);
        }

        // Starts the restarts that are due, and restarts a consumer whose
        // pull has gone silent: no message, status or heartbeat for two
        // heartbeat intervals.
        void process_pulls() {
            unsigned long now = NATSUtil::millis();
            xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
            for (size_t i = 0; i < pulls.size(); i++) {
                PullConsumer* o = pulls[i];
                if (o->stopped) {
                    if (o->on_msg) o->clear();  // no callback of it is running now
                    continue;
                }
                if (!connected) continue;
                if (o->restart_at != 0) {
                    if ((long)(now - o->restart_at) >= 0) start_pull(i);
                } else if (o->sid >= 0 && o->pending > 0 && now - o->last_seen > 2UL * NATS_PULL_HEARTBEAT_MS) {
                    ESP_LOGW(tag, "Consumer %s on %s: pull silent; starting again",
                             o->name.c_str(), o->stream.c_str());
                    start_pull(i);
                }
            }
            xSemaphoreGiveRecursive(mutex);
        }

        // ==================== Object Store reads ====================

        // SHA-256 of an object as it comes, with mbedTLS, which ESP-IDF runs
        // on the chip's SHA engine. mbedTLS 4 (ESP-IDF 6.0) offers it only
        // through PSA. A failure gives a digest of zeros: the object then
        // fails its check.
        class Sha256 {
#if MBEDTLS_VERSION_NUMBER < 0x04000000
            mbedtls_sha256_context ctx;
        public:
            Sha256() { mbedtls_sha256_init(&ctx); }
            ~Sha256() { mbedtls_sha256_free(&ctx); }
            void start() { mbedtls_sha256_starts(&ctx, 0); }
            void update(const uint8_t* p, size_t n) { mbedtls_sha256_update(&ctx, p, n); }
            void finish(uint8_t out[32]) {
                if (mbedtls_sha256_finish(&ctx, out) != 0) memset(out, 0, 32);
            }
#else
            psa_hash_operation_t op = psa_hash_operation_init();
        public:
            Sha256() {}
            ~Sha256() { psa_hash_abort(&op); }
            void start() {
                psa_hash_abort(&op);
                psa_crypto_init();
                psa_hash_setup(&op, PSA_ALG_SHA_256);
            }
            void update(const uint8_t* p, size_t n) { psa_hash_update(&op, p, n); }
            void finish(uint8_t out[32]) {
                size_t n = 0;
                if (psa_hash_finish(&op, out, 32, &n) != PSA_SUCCESS || n != 32) memset(out, 0, 32);
            }
#endif
            Sha256(const Sha256&) = delete;
            Sha256& operator=(const Sha256&) = delete;
        };

        // One obj_get(), shared by its callbacks.
        struct ObjRead {
            std::function<bool(const nats_obj_info_t&)> on_info;
            std::function<bool(const uint8_t*, size_t)> on_chunk;
            std::function<void(nats_obj_result_t, const char*)> on_done;
            nats_obj_info_t info;
            Sha256 sha;
            uint64_t bytes = 0;
            uint32_t chunks = 0;
            int id = -1;               // the chunks' consumer
            bool done = false;
        };

        // A bucket name: letters, digits, dash and underscore.
        static bool valid_bucket(const char* b) {
            if (b == NULL || b[0] == '\0') return false;
            for (const char* p = b; *p; p++) {
                if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
                      *p == '-' || *p == '_')) return false;
            }
            return true;
        }

        void obj_finish(std::shared_ptr<ObjRead> st, nats_obj_result_t result, const char* why) {
            if (st->done) return;
            st->done = true;
            if (st->id >= 0) consume_stop(st->id);
            if (result != NATS_OBJ_OK && result != NATS_OBJ_CANCELLED) ESP_LOGW(tag, "Object %s: %s (%s)", st->info.name.c_str(),
                                                NATSObject::result_string(result), why);
            st->on_done(result, why);
        }

        // Asks for an object's info: the last message on its meta subject.
        bool obj_request_info(std::shared_ptr<ObjRead> st, const char* bucket, const char* name, bool via_link) {
            std::string api = std::string(js_api) + ".DIRECT.GET.OBJ_" + bucket + ".$O." + bucket + ".M." +
                              NATSObject::encode_name(name);
            std::string b(bucket);
            int rid = request_with_timeout(api.c_str(), "",
                [this, st, b, via_link](nats_msg_t m) { obj_info_reply(st, b, via_link, m); },
                NATS_OBJ_META_TIMEOUT_MS,
                [this, st]() { obj_finish(st, NATS_OBJ_ERROR, "no reply to the info request"); });
            return rid >= 0;
        }

        void obj_info_reply(std::shared_ptr<ObjRead> st, const std::string& bucket, bool via_link, const nats_msg_t& m) {
            if (m.status == 404) { obj_finish(st, NATS_OBJ_NOT_FOUND, "no such object"); return; }
            if (m.status == 503) { obj_finish(st, NATS_OBJ_NOT_FOUND, "no such bucket, or no JetStream"); return; }
            if (m.status != 0) { obj_finish(st, NATS_OBJ_ERROR, "info request refused"); return; }
            nats_obj_info_t info;
            if (!NATSObject::parse_info(m.data, (size_t)m.size, &info)) {
                obj_finish(st, NATS_OBJ_ERROR, "unreadable object info");
                return;
            }
            st->info = info;
            if (info.deleted) { obj_finish(st, NATS_OBJ_NOT_FOUND, "deleted"); return; }
            if (info.is_link()) {
                // Only to an object, and only once, as nats.go allows.
                if (via_link) { obj_finish(st, NATS_OBJ_ERROR, "a link to a link"); return; }
                if (info.link_name.empty()) { obj_finish(st, NATS_OBJ_ERROR, "a link to a whole bucket"); return; }
                if (!valid_bucket(info.link_bucket.c_str()) ||
                    !obj_request_info(st, info.link_bucket.c_str(), info.link_name.c_str(), true)) {
                    obj_finish(st, NATS_OBJ_ERROR, "could not ask for the linked object");
                }
                return;
            }
            if (st->on_info && !st->on_info(info)) { obj_finish(st, NATS_OBJ_CANCELLED, "on_info declined it"); return; }
            if (info.chunks == 0 || info.size == 0) {
                obj_finish(st, info.size == 0 && info.chunks == 0 ? NATS_OBJ_OK : NATS_OBJ_CORRUPT, "empty");
                return;
            }
            st->sha.start();
            std::string stream = "OBJ_" + bucket;
            std::string chunks = "$O." + bucket + ".C." + info.nuid;
            // One chunk a pull, at most max_bytes: a bigger chunk is refused
            // by the server, not read into a buffer the device cannot spare.
            st->id = add_pull(true, stream.c_str(), NULL, chunks.c_str(), NATS_DELIVER_ALL, 0, 1,
                              NATS_OBJ_MAX_CHUNK + 1024,
                              [this, st](const nats_msg_t& e, uint64_t) { obj_chunk(st, e); },
                              [this, st]() {
                                  // Caught up with chunks still missing: purged.
                                  if (st->chunks < st->info.chunks)
                                      obj_finish(st, NATS_OBJ_CHANGED, "its chunks are gone: replaced or deleted");
                              },
                              [this, st](const char* why) {
                                  obj_finish(st, strstr(why, "max_bytes") != NULL ? NATS_OBJ_CHUNK_TOO_BIG : NATS_OBJ_ERROR, why);
                              });
            if (st->id < 0) obj_finish(st, NATS_OBJ_ERROR, "no consumer for its chunks");
        }

        void obj_chunk(std::shared_ptr<ObjRead> st, const nats_msg_t& e) {
            if (st->done) return;
            size_t len = (size_t)e.size;
            if (st->chunks + 1 > st->info.chunks || st->bytes + len > st->info.size) {
                obj_finish(st, NATS_OBJ_CORRUPT, "more data than its info says");
                return;
            }
            st->sha.update((const uint8_t*)e.data, len);
            st->bytes += len;
            st->chunks++;
            if (!st->on_chunk((const uint8_t*)e.data, len)) {
                obj_finish(st, NATS_OBJ_CANCELLED, "on_chunk stopped it");
                return;
            }
            if (st->chunks < st->info.chunks) return;
            if (st->bytes != st->info.size) {
                obj_finish(st, NATS_OBJ_CORRUPT, "less data than its info says");
                return;
            }
            uint8_t got[32], want[32];
            st->sha.finish(got);
            if (!st->info.digest.empty()) {
                if (!NATSObject::decode_digest(st->info.digest, want)) {
                    obj_finish(st, NATS_OBJ_CORRUPT, "unreadable digest");
                    return;
                }
                uint8_t diff = 0;
                for (int i = 0; i < 32; i++) diff |= (uint8_t)(got[i] ^ want[i]);
                if (diff != 0) {
                    obj_finish(st, NATS_OBJ_CORRUPT, "digest mismatch");
                    return;
                }
            }
            obj_finish(st, NATS_OBJ_OK, "");
        }

        // A consumer in a free slot, or a new one; the next turn starts it if
        // connected. Arguments are checked by the caller.
        int add_pull(bool ordered_read, const char* stream, const char* name, const char* filter,
                     nats_deliver_policy_t deliver, uint64_t start_after, int batch, size_t max_bytes,
                     std::function<void(const nats_msg_t&, uint64_t)> on_msg, event_cb on_synced,
                     std::function<void(const char*)> on_fail) {
            xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
            int id = -1;
            for (size_t i = 0; i < pulls.size(); i++) {
                if (pulls[i]->stopped && !pulls[i]->on_msg) {
                    id = (int)i;
                    break;
                }
            }
            PullConsumer* o;
            if (id >= 0) {
                o = pulls[id];
                uint32_t gen = o->generation;  // kept: the old one's late deliveries stay dropped
                *o = PullConsumer();
                o->generation = gen;
            } else {
                o = new PullConsumer();
                if (o == NULL) {
                    xSemaphoreGiveRecursive(mutex);
                    last_error_code = NATS_ERR_OUT_OF_MEMORY;
                    return -1;
                }
                pulls.push_back(o);
                id = (int)pulls.size() - 1;
            }
            o->ordered = ordered_read;
            o->batch = batch;
            o->max_bytes = max_bytes;
            o->stream = stream;
            o->name = name != NULL ? name : "";
            o->filter = filter != NULL ? filter : "";
            o->deliver = deliver;
            o->on_msg = on_msg;
            o->on_synced = on_synced;
            o->on_fail = on_fail;
            o->seq = start_after;
            o->resume = start_after != 0;
            if (connected) o->restart_at = NATSUtil::millis() | 1;
            xSemaphoreGiveRecursive(mutex);
            return id;
        }

        // Called with mutex held.
        void stop_pull(PullConsumer* o) {
            if (o->stopped) return;
            o->stopped = true;
            o->generation++;
            o->restart_at = 0;
            if (o->sid >= 0) unsubscribe(o->sid);
            o->sid = -1;
        }

        // Called with mutex held. Restarting from a callback: the next turn
        // makes the consumer, and the old one's deliveries are dropped now.
        void restart_pull_soon(PullConsumer* o, unsigned long delay_ms) {
            o->generation++;
            o->restart_at = (NATSUtil::millis() + delay_ms) | 1;
        }

        // Makes the consumer: a fresh inbox, then a create request. Called
        // with mutex held.
        void start_pull(size_t id) {
            PullConsumer* o = pulls[id];
            o->restart_at = 0;
            o->generation++;
            o->consumer_seq = 0;
            o->pending = 0;
            o->synced = false;
            o->last_seen = NATSUtil::millis();
            if (o->sid >= 0) unsubscribe(o->sid);
            o->sid = -1;
            uint32_t gen = o->generation;

            char* inbox = generate_inbox_subject();
            if (inbox == NULL) {
                restart_pull_soon(o, NATS_PULL_RETRY_MS);
                return;
            }
            o->inbox = inbox;
            free(inbox);
            int sid = sub_internal(o->inbox.c_str(), [this, id, gen](nats_msg_t e) { pull_delivery(id, gen, e); },
                                   NULL, 0, 0, nullptr, false);
            if (sid < 0) {
                restart_pull_soon(o, NATS_PULL_RETRY_MS);
                return;
            }
            // Not a request's inbox: a pull that ends with a 408 does not end it.
            subs[sid]->inbox = false;
            subs[sid]->heartbeats = true;
            o->sid = sid;
            if (!o->ordered) {  // the consumer exists: pull from it
                pull_more(o);
                return;
            }

            // The consumer nats.go's ordered consumer makes.
            char name[23];
            generate_nuid(name, sizeof(name));
            o->name = name;
            cJSON* root = cJSON_CreateObject();
            cJSON_AddStringToObject(root, "stream_name", o->stream.c_str());
            cJSON* c = cJSON_AddObjectToObject(root, "config");
            cJSON_AddStringToObject(c, "name", name);
            if (o->resume) {
                cJSON_AddStringToObject(c, "deliver_policy", "by_start_sequence");
                cJSON_AddNumberToObject(c, "opt_start_seq", (double)(o->seq + 1));
            } else {
                static const char* policies[] = {"all", "last", "new", "last_per_subject"};
                cJSON_AddStringToObject(c, "deliver_policy", policies[o->deliver]);
            }
            cJSON_AddStringToObject(c, "ack_policy", "none");
            if (!o->filter.empty()) cJSON_AddStringToObject(c, "filter_subject", o->filter.c_str());
            cJSON_AddNumberToObject(c, "inactive_threshold", NATS_ORDERED_INACTIVE_MS * 1e6);
            cJSON_AddTrueToObject(c, "mem_storage");
            cJSON_AddNumberToObject(c, "num_replicas", 1);
            char* body = cJSON_PrintUnformatted(root);
            cJSON_Delete(root);
            if (body == NULL) {
                restart_pull_soon(o, NATS_PULL_RETRY_MS);
                return;
            }

            char api[256];
            int n = snprintf(api, sizeof(api), "%s.CONSUMER.CREATE.%s.%s", js_api, o->stream.c_str(), name);
            int rid = -1;
            if (n > 0 && n < (int)sizeof(api)) {
                rid = request_with_timeout(api, body,
                    [this, id, gen](nats_msg_t e) { ordered_created(id, gen, e); },
                    NATS_ORDERED_CREATE_TIMEOUT_MS,
                    [this, id, gen]() { pull_failed(id, gen, "no reply to the consumer create", false); });
            }
            cJSON_free(body);
            if (rid < 0) restart_pull_soon(o, NATS_PULL_RETRY_MS);
        }

        // Asks for more once half of what was asked for has come. Called
        // with mutex held.
        void pull_more(PullConsumer* o) {
            if (o->pending > o->batch / 2) return;
            char api[256];
            int n = snprintf(api, sizeof(api), "%s.CONSUMER.MSG.NEXT.%s.%s", js_api,
                             o->stream.c_str(), o->name.c_str());
            if (n <= 0 || n >= (int)sizeof(api)) return;
            char body[160];
            int b = snprintf(body, sizeof(body), "{\"batch\":%d,\"expires\":%llu,\"idle_heartbeat\":%llu",
                             o->batch, (unsigned long long)NATS_PULL_EXPIRES_MS * 1000000ULL,
                             (unsigned long long)NATS_PULL_HEARTBEAT_MS * 1000000ULL);
            if (o->max_bytes > 0) b += snprintf(body + b, sizeof(body) - b, ",\"max_bytes\":%zu", o->max_bytes);
            snprintf(body + b, sizeof(body) - b, "}");
            publish(api, body, o->inbox.c_str());
            o->pending += o->batch;
            o->last_seen = NATSUtil::millis();
        }

        // The reply to a consumer create: then the first pull.
        void ordered_created(size_t id, uint32_t gen, const nats_msg_t& e) {
            if (e.status == 503) {
                pull_failed(id, gen, "no JetStream (503)", true);
                return;
            }
            int code = 0;
            const char* desc = NULL;
            if (NATSParsers::is_error_response(e.data, e.size, &code, &desc)) {
                char why[160];
                snprintf(why, sizeof(why), "consumer refused: %d %s", code, desc != NULL ? desc : "");
                free((void*)desc);
                pull_failed(id, gen, why, true);
                return;
            }
            // Nothing to deliver: caught up already. A consumer of new
            // messages starts after the stream's last one, and a restart
            // must too, or it would skip what came in between.
            bool empty = false;
            uint64_t start = 0;
            char* json = (char*)malloc(e.size + 1);
            if (json != NULL) {
                memcpy(json, e.data, e.size);
                json[e.size] = '\0';
                cJSON* root = cJSON_Parse(json);
                cJSON* p = cJSON_GetObjectItemCaseSensitive(root, "num_pending");
                empty = cJSON_IsNumber(p) && p->valuedouble == 0;
                cJSON* d = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(root, "delivered"), "stream_seq");
                if (cJSON_IsNumber(d)) start = (uint64_t)d->valuedouble;
                cJSON_Delete(root);
                free(json);
            }
            xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
            PullConsumer* o = pulls[id];
            if (o->stopped || o->generation != gen) {
                xSemaphoreGiveRecursive(mutex);
                return;
            }
            if (!o->resume && o->deliver == NATS_DELIVER_NEW) {
                o->seq = start;
                o->resume = true;
            }
            bool fire = empty && !o->synced;
            if (fire) o->synced = true;
            pull_more(o);
            xSemaphoreGiveRecursive(mutex);
            if (fire && o->on_synced) o->on_synced();
        }

        // final: the server refused, so retrying will not help a read that
        // can fail (on_fail set); the others retry.
        void pull_failed(size_t id, uint32_t gen, const char* why, bool final) {
            xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
            PullConsumer* o = pulls[id];
            bool give_up = false;
            if (!o->stopped && o->generation == gen) {
                if (final && o->on_fail) {
                    stop_pull(o);
                    give_up = true;
                } else {
                    ESP_LOGW(tag, "Consumer on %s: %s; retrying", o->stream.c_str(), why);
                    restart_pull_soon(o, NATS_PULL_RETRY_MS);
                }
            }
            xSemaphoreGiveRecursive(mutex);
            if (give_up) o->on_fail(why);  // cleared only by process_pulls, on this task
        }

        // A message on the consumer's inbox: a delivery, a heartbeat, or a
        // status. A gap in the deliveries restarts the consumer after the
        // last sequence delivered.
        void pull_delivery(size_t id, uint32_t gen, const nats_msg_t& e) {
            xSemaphoreTakeRecursive(mutex, portMAX_DELAY);
            PullConsumer* o = pulls[id];
            if (o->stopped || o->generation != gen) {
                xSemaphoreGiveRecursive(mutex);
                return;
            }
            o->last_seen = NATSUtil::millis();

            if (e.status == 100) {  // an idle heartbeat: the pull is alive
                xSemaphoreGiveRecursive(mutex);
                return;
            }
            if (e.status != 0) {
                // A pull that ended (408 expired, 409 leadership change or
                // message too big) says what it did not deliver: ask again.
                // Anything else (409 consumer deleted, 400) is the end of
                // this consumer.
                char v[24], desc[64];
                NATSHeaders::description(e.headers, e.header_size, desc, sizeof(desc));
                if (e.status == 409 && strstr(desc, "MaxBytes") != NULL && o->on_fail) {
                    // The next message will never fit: retrying asks for it again.
                    stop_pull(o);
                    xSemaphoreGiveRecursive(mutex);
                    o->on_fail("a message is bigger than max_bytes");
                    return;
                }
                if (NATSHeaders::get(e.headers, e.header_size, "Nats-Pending-Messages", v, sizeof(v))) {
                    if (o->ordered && !o->synced && e.status == 408) {
                        // A whole pull went by without the messages the
                        // consumer said it had: they were purged. A new
                        // consumer says what is left, and syncs.
                        restart_pull_soon(o, 0);
                    } else {
                        o->pending -= atoi(v);
                        if (o->pending < 0) o->pending = 0;
                        pull_more(o);
                    }
                } else {
                    ESP_LOGW(tag, "Consumer %s on %s: status %d; starting again", o->name.c_str(), o->stream.c_str(), e.status);
                    restart_pull_soon(o, NATS_PULL_RETRY_MS);
                }
                xSemaphoreGiveRecursive(mutex);
                return;
            }

            uint64_t stream_seq, consumer_seq, remaining;
            if (!NATSParsers::parse_ack_subject(e.reply, &stream_seq, &consumer_seq, &remaining)) {
                xSemaphoreGiveRecursive(mutex);
                return;
            }
            // A durable consumer redelivers: only an ordered one has gaps.
            if (o->ordered && consumer_seq != o->consumer_seq + 1) {
                ESP_LOGW(tag, "Consumer %s on %s: delivery %llu after %llu; restarting after %llu",
                         o->name.c_str(), o->stream.c_str(), (unsigned long long)consumer_seq,
                         (unsigned long long)o->consumer_seq, (unsigned long long)o->seq);
                restart_pull_soon(o, 0);
                xSemaphoreGiveRecursive(mutex);
                return;
            }
            o->consumer_seq = consumer_seq;
            o->seq = stream_seq;
            o->resume = true;
            if (o->pending > 0) o->pending--;
            bool sync = remaining == 0 && !o->synced;
            if (sync) o->synced = true;
            pull_more(o);
            xSemaphoreGiveRecursive(mutex);

            // Callbacks are cleared only by process_pulls, on this task, so
            // they are safe to call without the mutex. on_msg may stop it.
            o->on_msg(e, stream_seq);
            if (sync && !o->stopped && o->on_synced) o->on_synced();
        }

        // One turn of the client task: read, request timeouts, PINGs, reconnect.
        void process() {
            if (log_tick_count++ % 1000 == 0) {
                //ESP_LOGI(tag, "(tick %d) Outstanding pings: %d, Reconnect attempts: %d", log_tick_count, outstanding_pings, reconnect_attempts);
            }

            // Transport-based processing
            if (transport != NULL && transport->is_connected()) {
                // Check for data using transport
                if (transport->has_data_available(0)) {
                    if (recv_mutex != NULL) xSemaphoreTakeRecursive(recv_mutex, portMAX_DELAY);
                    recv();
                    if (recv_mutex != NULL) xSemaphoreGiveRecursive(recv_mutex);
                }

                process_request_timeouts();
                process_pulls();
                if (ping_timer.process())
                    ping();
                return;
            }

            // Legacy socket-based processing
            if (sockfd >= 0) {
                if (socket_readable(0)) {
                    if (recv_mutex != NULL) xSemaphoreTakeRecursive(recv_mutex, portMAX_DELAY);
                    recv();
                    if (recv_mutex != NULL) xSemaphoreGiveRecursive(recv_mutex);
                }

                process_request_timeouts();
                process_pulls();
                if (ping_timer.process())
                    ping();
            } else if (!connected || (transport != NULL && !transport->is_connected())) {
                // Handle reconnection for both legacy and transport mode
                if (connected) {
                    // Transport dropped unexpectedly - force disconnect
                    close_connection();
                }
                if (closed_by_app) return;
                // Protect reconnect_attempts read with mutex
                if (state_mutex != NULL) xSemaphoreTakeRecursive(state_mutex, portMAX_DELAY);
                int attempts = reconnect_attempts;
                if (state_mutex != NULL) xSemaphoreGiveRecursive(state_mutex);

                if (max_reconnect_attempts == -1 || attempts < max_reconnect_attempts) {
                    unsigned long current_time = NATSUtil::millis();
                    if (current_time - last_reconnect_attempt >= reconnect_delay_ms) {
                        open_connection();
                        schedule_reconnect();  // counts from the end of this attempt
                    }
                }
            }
        }

};

#endif // ESPIDF_NATS_CLIENT_H
