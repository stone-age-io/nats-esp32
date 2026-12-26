# nats-esp32

An ESP-IDF and FreeRTOS C++ client for [NATS](https://nats.io).

> **Fork notice.** This is a hard fork of [debsahu/espidf-nats](https://github.com/debsahu/espidf-nats)
> v1.4.0, which forked [daed/espidf-nats](https://github.com/daed/espidf-nats), which was
> ported from [isobit/arduino-nats](https://github.com/isobit/arduino-nats). Thanks to all
> three: the history is kept in full. It is maintained by [Stone Age](https://github.com/stone-age-io)
> and stays a general-purpose NATS client.
>
> **Upgrading from 1.4?** 2.0.0 changed the API and removed the admin APIs.
> [CHANGELOG.md](CHANGELOG.md) lists every change since, and how to upgrade.
> The feature table below says which features are tested and which are not.

## Features

A C++ ESP-IDF component, for any ESP32 with Wi-Fi or Ethernet: headers, and
two small source files for Ed25519. It brings no libsodium, so it links into any
project, an ESPHome build with an encrypted `api:` included.

Each feature is one of:

- **Tested**: an integration test runs the client on an emulated ESP32 (QEMU)
  against a real `nats-server`, on every push. See `tests/qemu/`.
- **Unit tested**: host tests cover the logic, not the network. See `tests/host/`.
- **Unverified**: in the code and documented below, but nothing here checks it
  works. Treat it as untested until someone does.

The QEMU tests run on ESP-IDF 5.5 (mbedTLS 3.x) and 6.0 (mbedTLS 4.x), target
ESP32, dialling an IP address. Wi-Fi, real boards and a long run are checked by hand before each
release ([RELEASING.md](RELEASING.md)). 2.0.0 was checked on an ESP32-S3 and an
ESP32-C6, ESP-IDF 6.0. The checklist was not run for 2.1.0 or any 3.0.x; 3.0.0 has
run on an ESP32-S3 only as the client inside stone-esp32 v0.3.1, whose own
checklist passed.

| Feature | Status | Checked by |
|---|---|---|
| Strings and certificates copied, caller may free its own | Tested | the puppet frees them right after construction, every scenario |
| Connect over TCP, user and password | Tested | `TestPubSubRequest`, `TestBadPasswordRefused` |
| Connected only once the server accepts CONNECT | Tested | `TestMTLS`, `TestBadPasswordRefused` |
| Publish and subscribe; subscribe before connect and while disconnected | Tested | `TestPubSubRequest`, `TestSubscribeBeforeConnect`, `TestServerRestart` |
| Flush (PING/PONG round trip) | Tested | every test that subscribes |
| Request/reply | Tested | `TestPubSubRequest` |
| No responders (status 503) | Tested | `TestNoResponders` |
| Services (`NATSService`): `$SRV` PING, INFO, STATS; endpoints, groups, metadata, error replies; endpoints added from another task while serving | Tested, read with nats.go `micro` | `TestService`, `TestServiceGrowsWhileServing` |
| Blocking request: reply, timeout, no responders; refused from a callback | Tested | `TestBlockingRequest` |
| Request timeout (async, `request_with_timeout`) | Tested | `TestBlockingRequest` (the blocking request is built on it), `TestJetStreamFetch` |
| A late reply, after its request timed out, not taken by the next request | Tested | `TestLateReply` |
| Own inbox prefix (`set_inbox_prefix`), so a device can be allowed only its own replies | Tested | `TestInboxPrefix` |
| Receiving headers (HMSG) | Tested, status line only; `NATSHeaders::get` unit tested | `TestNoResponders`, `tests/host/test_headers.cpp` |
| A message over the size limits dropped, the connection kept | Tested | `TestOversizedMessageSkipped` |
| Publishing headers (HPUB) with `NATSHeaders` | Tested | `TestPublishHeaders` |
| Permissions violation reported, connection kept | Tested | `TestDeniedSubscription` |
| TLS (STARTTLS) verified against a CA | Tested, TLS 1.3 | `TestTLS`, `TestTLSMessagesSentTogether` |
| Mutual TLS | Tested | `TestMTLS` |
| TLS that cannot be stripped from the connection | Tested | `TestTLSNotDowngraded` |
| Refusing an untrusted server, by CA or certificate bundle; TLS with neither refused at once, `wss://` included | Tested | `TestUntrustedServerRefused`, `TestWebSocketTLS` |
| Certificate bundle accepting a public CA | Checked by hand: the handshake completes | ESP32-S3 and ESP32-C6 against `demo.nats.io`; the connection then dies on the server's budget, see "The server's TLS timeout" |
| TLS 1.2; TLS 1.3 on mbedTLS 3.x (ESP-IDF 5.5) and 4.x (ESP-IDF 6.0) | Tested | `TestTLS12`; every TLS scenario runs on both ESP-IDF lines |
| No socket left open after a refused or cut connect | Tested | `TestUntrustedServerRefused`, `TestBadPasswordRefused`, `TestTLSHandshakeCut` |
| Disconnect reason: closed, authentication, network, stale | Tested | `TestDisconnectReasons`, `TestStaleConnection` |
| A dead link noticed by PING (`set_ping_interval`), then reconnect with subscriptions restored | Tested | `TestStaleConnection` |
| A link that dies mid-message noticed by the I/O timeout (`NATS_IO_TIMEOUT_MS`), TCP and TLS | Tested | `TestLinkDiesMidMessage` |
| Reconnect after the server restarts, subscriptions restored | Tested | `TestServerRestart` |
| Reconnect backoff with full jitter | Unit tested | `test_backoff_*` |
| Multiple servers with failover | Tested | `TestFailover` |
| DNS hostnames; TLS checks the certificate against the name | Tested | `TestDNSHostname` |
| The client runs its own task: reads, PINGs, reconnects and callbacks, while the application publishes from another; only the client task closes a connection | Tested | every scenario: the puppet never drives the client; `TestPublishWhileLinkResets` |
| `.creds` file (JWT and NKey seed), signed on the device; a JWT over 2.5 KB | Tested | `TestCredsFile`, `TestLargeJWT`, `tests/host/test_nkeys.cpp` |
| A user NKey seed made on the device (`NATSNKeys::create_user_seed`), encoded as Go's `nkeys` encodes it | Unit tested | `tests/host/test_nkeys.cpp` |
| NKey seed alone; an unknown seed refused | Tested | `TestNKeySeed` |
| Revoked user: auth disconnect, credential replaced with `set_creds`, reconnect | Tested | `TestCredentialReplaced` |
| Token authentication | Tested | `TestToken` |
| WebSocket (`ws://`, `wss://`), reconnect after a server restart; a burst bigger than the receive buffer | Tested | `TestWebSocket`, `TestWebSocketTLS`, `TestWebSocketBurst` |
| JetStream domain (`set_jetstream_domain`) for KV and JetStream API requests | Tested | `TestJetStreamDomain` |
| JetStream publish with ack, deduplication | Tested | `TestJetStreamPublish`, `test_pub_ack_*` |
| JetStream publish of binary data with headers the server checks (`Nats-Expected-*`) | Tested | `TestJetStreamPublishHeaders`, `test_api_err_code` |
| JetStream fetch, ack, nak, nak with a delay; a short fetch ends and frees its subscription, heartbeats not passed on | Tested | `TestJetStreamFetch`, `TestJetStreamFetchEnds` |
| Term and in-progress acks: nothing redelivered past the AckWait | Tested | `TestJetStreamTermAndInProgress` |
| `consume()`: pulling from a durable consumer without end, across pulls, expiry, a nak, the consumer made again, a reconnect | Tested | `TestConsume` |
| `ordered_consume()`: a stream in order across pulls and expiry; new messages only, kept across a reconnect; resume after a sequence | Tested | `TestOrderedConsume` |
| Key-Value get (a direct get, scopeable per key), put, delete, watch; keys with `/` and `=` | Tested | `TestJetStreamDomain`, `TestKeyValue` |
| Key-Value create and update with a revision check (a deleted key created again), purge, binary values | Tested | `TestKeyValueCreateUpdatePurge` |
| Key-Value mirror: every key's current entry, deletes included, then each change; a delete missed while the link was down arrives after the reconnect; resume after a revision | Tested | `TestKeyValueMirror`, `test_ack_subject_*` |
| Object Store read (`obj_get`): chunks, size and SHA-256 checked; empty objects, links, missing and deleted ones; a chunk too big refused with the connection kept; carrying on after a reconnect; an object replaced mid-way | Tested | `TestObjectGet`, `tests/host/test_object.cpp` |
| Firmware update from an Object Store (`nats_ota_update`, `ota.h`): installed into the next OTA slot; a corrupt image refused | Tested | `TestOTA` |
| Offline message buffering, replayed on reconnect | Tested | `TestServerRestart` |
| Connection metrics: the reconnection count (`get_metrics`) | Tested | `TestServerRestart`, `TestWebSocket` |
| Callbacks as `std::function` (lambdas that capture, member functions) | Tested, free functions; member function builds | every scenario; `example/` |
| Builds on ESP-IDF 5.5 and 6.0 for ESP32, ESP32-C3, ESP32-S3, ESP32-C6 | Tested | the `build` CI job |

JetStream and Key-Value work on streams, consumers and buckets that already
exist: an admin creates them (for example with the `nats` CLI), not the device.
The client has no API for creating, changing or deleting them. The one
exception is the ephemeral consumer `ordered_consume()` makes for itself (and
`kv_mirror()` and `obj_get()` through it), which the server removes once
nobody reads it.

A device that can connect to either a leaf node or the hub should set the
JetStream domain the buckets live in, `set_jetstream_domain("hub")`: without
one, it reaches whichever JetStream its current server belongs to.

## Compatibility

| Platform | Versions supported |
|----------|--------------------|
| ESP-IDF  | 5.5 and 6.0 (built in CI; older versions are not checked) |
| mbedtls  | 3.x and 4.x (PSA Crypto) |
| TLS      | 1.2 and 1.3 (including post-handshake `NewSessionTicket` under mbedtls 4.x) |
| Targets  | ESP32, ESP32-C3, ESP32-S3, ESP32-C6 built in CI; other ESP-IDF chips are expected to work but not checked |

Notes:
- ESP-IDF v6.0 ships mbedtls 4.0 with PSA Crypto. The library detects this via `MBEDTLS_VERSION_NUMBER` and compiles out the legacy entropy/ctr_drbg/`mbedtls_ssl_conf_rng` plumbing automatically — no consumer action needed.
- TLS 1.3 requires `CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=y` in your `sdkconfig` (off by default in ESP-IDF v6.0).

### Installation

**Via ESP-IDF Component Registry (recommended):**

```bash
idf.py add-dependency "stone-age-io/nats-esp32"   # not published yet: use the git options below
```

**Or clone the repository as an ESP-IDF component:**

```bash
cd your-esp-idf-project/components
git clone https://github.com/stone-age-io/nats-esp32.git
```

**Or add as a git submodule:**

```bash
cd your-esp-idf-project
git submodule add https://github.com/stone-age-io/nats-esp32.git components/nats-esp32
```

Then include in your code:

```cpp
#include "espidf_nats.h"
```

### Example Project

A complete working example is available in the `example/` directory. It includes:

- Full ESP-IDF project structure ready to build
- Docker Compose setup for running a local NATS server
- Test configurations for basic NATS, JetStream, TLS, and more
- Makefile with convenient build and flash commands

To try the example:

```bash
cd example
idf.py set-target esp32  # or esp32s3, esp32c3, etc.
idf.py build
idf.py flash monitor
```

See `example/README.md` for detailed instructions.

### Library Structure

The library is modularized into separate headers for better maintainability and readability:

- **`include/espidf_nats.h`** - Main header that includes all modules (use this in your code)
- **`include/espidf_nats/config.h`** - Configuration defines, constants, and WebSocket settings
- **`include/espidf_nats/util.h`** - Utility classes (Array, Queue, MillisTimer, RingBuffer)
- **`include/espidf_nats/types.h`** - Type definitions (transport types, structs, enums)
- **`include/espidf_nats/headers.h`** - `NATSHeaders`: build and read message headers
- **`include/espidf_nats/subscription.h`** - Subscription management
- **`include/espidf_nats/transport.h`** - Abstract transport interface
- **`include/espidf_nats/ws_transport.h`** - WebSocket transport implementation (optional)
- **`include/espidf_nats/parsers.h`** - Parsers for JetStream publish acks and error responses
- **`include/espidf_nats/nats_client.h`** - Main NATS client class

Simply `#include "espidf_nats.h"` in your code - all modules are included automatically.

## API

The core of the client. The sections below cover TLS, WebSockets, headers,
services, JetStream, KV and the Object Store.

```cpp
// A received message. Every pointer points into the receive buffer, which is
// freed when the callback returns: copy what you keep.
struct nats_msg_t {
    const char* subject;
    const int sid;
    const char* reply;
    const char* headers;      // the raw header block, or NULL
    const int header_size;
    const char* data;
    const int size;
    const int status;         // from the header line; 503 = no responders
};

// Callbacks are std::function: a lambda can capture state or `this`.
typedef std::function<void(nats_msg_t)> sub_cb;
typedef std::function<void()> event_cb;
typedef std::function<void()> timeout_cb;
typedef std::function<void(nats_disconnect_reason_t reason, const char* text)> disconnect_cb;
typedef std::function<void(nats_error_code_t code, const char* text)> error_cb;

class NATS {
public:
    NATS(const char* hostname,
         int port = NATS_DEFAULT_PORT,
         const char* user = NULL,
         const char* pass = NULL,
         const nats_tls_config_t* tls_cfg = NULL);
    NATS(const nats_server_t* server_list, size_t server_count,   // failover
         const char* user = NULL,
         const char* pass = NULL,
         const nats_tls_config_t* tls_cfg = NULL);

    bool set_creds(const char* creds);          // a .creds file's contents
    bool connect(unsigned long timeout_ms = 15000);
    void disconnect();                          // stays closed until connect()
    void set_ping_interval(unsigned long ms);   // how soon a dead link is noticed
    bool set_inbox_prefix(const char* prefix);  // replies to <prefix>.<id>; default _INBOX

    bool connected;
    int max_outstanding_pings;                  // default 3
    int max_reconnect_attempts;                 // -1 (default): no limit

    event_cb on_connect;                        // the server accepted the connection
    disconnect_cb on_disconnect;                // the connection ended, and why
    error_cb on_error;                          // the server sent -ERR

    void publish(const char* subject, const char* msg = NULL, const char* replyto = NULL);
    void publish(const char* subject, const bool msg);
    void publishf(const char* subject, const char* fmt, ...);
    void publish_with_headers(const char* subject, const char* headers,
                              const char* msg = NULL, const char* replyto = NULL);

    int subscribe(const char* subject, sub_cb cb, const char* queue = NULL, const int max_wanted = 0);
    void unsubscribe(const int sid);

    nats_error_code_t request(const char* subject, const char* msg, NATSReply* reply,
                              unsigned long timeout_ms = 5000);   // blocks; NATSReply is a copy
    int request_with_timeout(const char* subject, const char* msg, sub_cb cb,
                             unsigned long timeout_ms, timeout_cb on_timeout = nullptr,
                             const int max_wanted = 1);            // async
};
```

## TLS/SSL Usage

To use TLS/SSL encrypted connections, create a `nats_tls_config_t` structure and pass it to the NATS constructor:

```c
extern const uint8_t ca_cert_pem_start[] asm("_binary_ca_cert_pem_start");
extern const uint8_t ca_cert_pem_end[] asm("_binary_ca_cert_pem_end");

nats_tls_config_t tls_config = {
    .enabled = true,
    .ca_cert = (const char*)ca_cert_pem_start,
    .ca_cert_len = ca_cert_pem_end - ca_cert_pem_start,
    .client_cert = NULL,                  // Optional: for mutual TLS
    .client_cert_len = 0,
    .client_key = NULL,                   // Optional: for mutual TLS
    .client_key_len = 0,
    .skip_cert_verification = false,      // Set true for development only
    .server_name = "nats.example.com"     // SNI hostname
};

NATS nats("nats.example.com", 4222, "user", "pass", &tls_config);
```

### TLS Configuration Options

- **enabled**: Set to `true` to enable TLS/SSL encryption. The client then never talks in plain text, whatever the server says
- **ca_cert**: PEM-encoded CA certificate for server verification
- **ca_cert_len**: Length of the CA certificate buffer
- **client_cert**: PEM-encoded client certificate for mutual TLS (optional)
- **client_cert_len**: Length of client certificate buffer
- **client_key**: PEM-encoded private key for mutual TLS (optional)
- **client_key_len**: Length of private key buffer
- **skip_cert_verification**: Skip certificate validation (insecure, for development only)
- **server_name**: Server name for SNI and certificate validation
- **crt_bundle_attach**: ESP-IDF certificate bundle attach function (see below)

### Using ESP-IDF Certificate Bundle (Recommended for Public CAs)

Instead of embedding individual CA certificates, you can use ESP-IDF's built-in certificate bundle which includes Mozilla's trusted CA list. This is ideal when connecting to servers with certificates from public CAs (e.g., Let's Encrypt, DigiCert, Cloudflare).

```cpp
#include <esp_crt_bundle.h>

nats_tls_config_t tls_config = {
    .enabled = true,
    .ca_cert = NULL,
    .ca_cert_len = 0,
    .skip_cert_verification = false,
    .server_name = "nats.example.com",
    .crt_bundle_attach = esp_crt_bundle_attach  // Use system CA bundle
};
```

Make sure your `sdkconfig` has `CONFIG_MBEDTLS_CERTIFICATE_BUNDLE=y` (enabled by default).

#### The server's TLS timeout

A NATS server closes any connection whose TLS handshake outlasts `tls.timeout`,
which defaults to **2 seconds** (500 ms for a leaf node). An ESP32 verifying a
public chain takes longer than that, so a server left at the default refuses a
device that is working correctly:

```
TLS upgrade successful (cipher: TLS1-3-AES-128-GCM-SHA256)
Read error: -76
```

The client finishes its side of the handshake and only finds the socket gone
when it reads, so the error names the read rather than the cause. Measured
against `demo.nats.io` on ESP-IDF 6.0, through the certificate bundle:

| Board | Clock | Public chain | A local server, one RSA-2048 certificate |
|---|---|---|---|
| ESP32-S3 | 160 MHz | 3255 ms | ~400 ms |
| ESP32-S3 | 240 MHz | 2278 ms | 353 ms |
| ESP32-C6 | 160 MHz | 2883 ms | 349 ms |

Raise the server's budget, as NATS's own documentation advises for slow clients:

```
tls {
    cert_file: "server-cert.pem"
    key_file:  "server-key.pem"
    timeout: 10
}
```

Faster silicon does not substitute for it. The C6's hardware ECC gains about a
tenth over the S3 at the same clock, and the S3 at 240 MHz is still over
budget. Only a private CA with a short chain finishes inside the default, which
is what the local column measures.

### Embedding Certificates

To embed certificates in your ESP-IDF project, add them to your `CMakeLists.txt`:

```cmake
target_add_binary_data(your_target.elf "certs/ca_cert.pem" TEXT)
target_add_binary_data(your_target.elf "certs/client_cert.pem" TEXT)
target_add_binary_data(your_target.elf "certs/client_key.pem" TEXT)
```

### Mutual TLS (mTLS) Example

```c
nats_tls_config_t tls_config = {
    .enabled = true,
    .ca_cert = (const char*)ca_cert_pem_start,
    .ca_cert_len = ca_cert_pem_end - ca_cert_pem_start,
    .client_cert = (const char*)client_cert_pem_start,
    .client_cert_len = client_cert_pem_end - client_cert_pem_start,
    .client_key = (const char*)client_key_pem_start,
    .client_key_len = client_key_pem_end - client_key_pem_start,
    .skip_cert_verification = false,
    .server_name = "nats.example.com"
};

// When using mTLS for authentication, user/pass can be NULL
NATS nats("nats.example.com", 4222, NULL, NULL, &tls_config);
```

## WebSocket Support

Connect to NATS servers using WebSocket transport (ws:// and wss://), allowing connections through firewalls and load balancers that only allow HTTP/HTTPS traffic.

### Requirements

1. Enable WebSocket client in ESP-IDF menuconfig:
   ```
   Component config → ESP-TLS → [*] Enable WebSocket Client
   ```

2. Or add to your project's `sdkconfig.defaults`:
   ```
   CONFIG_ESP_WEBSOCKET_CLIENT_ENABLE=y
   ```

### Basic WebSocket Connection

```c
// Simple WebSocket connection (ws://)
NATS* nats = NATS::create_websocket("nats.example.com", 9222);
nats->on_connect = []() { ESP_LOGI(TAG, "WebSocket connected!"); };

if (nats->connect()) {
    nats->subscribe("events.*", [](NATS::msg e) {
        ESP_LOGI(TAG, "Received: %s", e.data);
    });

    // The client runs on its own task: nothing to call in a loop.
}
```

### Secure WebSocket (wss://)

```c
nats_tls_config_t tls_config = {
    .enabled = true,
    .ca_cert = (const char*)ca_cert_pem_start,
    .ca_cert_len = ca_cert_pem_end - ca_cert_pem_start,
    .skip_cert_verification = false,
    .server_name = "nats.example.com"
};

NATS* nats = NATS::create_websocket("nats.example.com", 443, "user", "pass", &tls_config, "/nats");
```

### WebSocket from URI

```c
// TLS from the wss:// scheme. It still needs a CA or the certificate bundle
// to check the server with: without one, connect() refuses.
nats_tls_config_t tls_config = {};
tls_config.crt_bundle_attach = (void*)esp_crt_bundle_attach;
NATS* nats = NATS::create_websocket_uri("wss://nats.example.com:443/nats", "user", "pass", &tls_config);
```

### Multiple WebSocket Servers with Failover

```c
nats_server_t ws_servers[] = {
    {"ws1.example.com", 9222, NATS_TRANSPORT_WEBSOCKET, "/nats"},
    {"ws2.example.com", 9222, NATS_TRANSPORT_WEBSOCKET, "/nats"},
    {"ws3.example.com", 9222, NATS_TRANSPORT_WEBSOCKET, "/nats"}
};

NATS* nats = NATS::create_websocket(ws_servers, 3, "user", "pass", &tls_config);
// Automatically connects to first available server
// Falls over to next server on disconnect
```

### WebSocket Configuration

WebSocket settings can be customized in `config.h`:

```c
#define NATS_WEBSOCKET_BUFFER_SIZE 8192        // Ring buffer size
#define NATS_WEBSOCKET_PATH "/nats"            // Default path
#define NATS_WEBSOCKET_SUBPROTOCOL "nats"      // WebSocket subprotocol
#define NATS_WEBSOCKET_RECONNECT_TIMEOUT 10000 // Reconnect timeout (ms)
```

## Advanced Features

### Multiple Servers with Automatic Failover

Connect to a NATS cluster with automatic failover between nodes:

```c
nats_server_t servers[] = {
    {"nats1.example.com", 4222},
    {"nats2.example.com", 4222},
    {"nats3.example.com", 4222}
};

NATS nats(servers, 3, "user", "pass", &tls_config);
```

The library will automatically try all servers in the list and fail over to the next server if the current connection is lost.

### NATS Headers (NATS 2.0+)

Publish and subscribe to messages with headers:

`NATSHeaders` builds a header block and reads one, so nothing has to search
the raw text:

```c
// Publish with headers
NATSHeaders h;
h.add("Content-Type", "application/json");   // false if it would inject a line or not fit
h.add("Priority", "high");
nats.publish_with_headers("orders", h.c_str(), "{\"id\":123}");

// Read them on receipt
nats.subscribe("orders", [](NATS::msg e) {
    char priority[16];
    if (NATSHeaders::get(e.headers, e.header_size, "Priority", priority, sizeof(priority))) {
        ESP_LOGI(TAG, "Priority: %s", priority);
    }
    // e.status is the status on the first line (503 = no responders), and
    // NATSHeaders::description() reads the text after it.
});
```

A block holds at most `NATS_HEADERS_MAX` bytes (512); define it before the
include to change that.

### Request/Reply

`request()` blocks the calling task until the reply, a timeout or no
responders:

```c
NATSReply reply;
switch (nats.request("service.ping", "PING", &reply, 5000)) {
    case NATS_ERR_NONE:          ESP_LOGI(TAG, "reply: %s", reply.data.c_str()); break;
    case NATS_ERR_TIMEOUT:       ESP_LOGW(TAG, "no reply in time"); break;
    case NATS_ERR_NO_RESPONDERS: ESP_LOGW(TAG, "nobody is listening"); break;
    default:                     ESP_LOGE(TAG, "not sent: %s", nats.last_error_string()); break;
}
```

It must not be called from a callback: callbacks run on the client task,
which is the one that would deliver the reply, so there it returns
`NATS_ERR_ON_CLIENT_TASK` at once. In a callback, use the asynchronous form:

```c
nats.request_with_timeout(
    "service.ping",                    // subject
    "PING",                            // request data
    [](NATS::msg e) {                  // response callback
        ESP_LOGI(TAG, "Got response: %s", e.data);
    },
    5000,                              // 5 second timeout
    []() {                             // timeout callback
        ESP_LOGW(TAG, "Request timed out!");
    }
);
```

### Services

`NATSService` (in `espidf_nats/service.h`, which `espidf_nats.h` does not
include) speaks the NATS services protocol that `nats micro` and the Go, Rust
and JS clients use: the device shows up in `nats micro ls`, answers
`$SRV.PING`, `$SRV.INFO` and `$SRV.STATS`, and counts requests, errors and
processing time per endpoint.

```c
#include "espidf_nats/service.h"

NATSService svc(&nats, "thermostat", "1.0.0", "Room thermostat");
svc.add_metadata("room", "kitchen");

svc.add_endpoint("setpoint", [](NATSServiceRequest& r) {
    std::string value(r.data(), r.size());
    if (!apply_setpoint(value)) {
        r.respond_error("400", "setpoint out of range");  // Nats-Service-Error headers
        return;
    }
    r.respond("ok");
});

NATSServiceGroup cfg = svc.group("config");        // subjects config.*
cfg.add_endpoint("get", handle_config_get);

svc.start();                                      // after connect(); survives reconnects
```

Endpoints use queue group `q` unless given another, so several devices can
serve one subject. Handlers run on the client task and must respond before
they return.

STATS reports when the service started, which needs the wall clock. An ESP32
has none until something sets it: until then `started` is
`0001-01-01T00:00:00Z`, which the Go, Rust and JS clients read as unknown.
Set the clock with SNTP, before or after `start()`: `started` is worked out
from the time the service has been up, so a later sync still gives the right
value.

```c
#include "esp_netif_sntp.h"

esp_sntp_config_t sntp = ESP_NETIF_SNTP_DEFAULT_CONFIG("pool.ntp.org");
esp_netif_sntp_init(&sntp);                       // syncs in the background
```

### Authentication with a .creds file or an NKey

```c
nats.set_creds(creds_text);        // the contents of a .creds file: JWT and seed

nats_auth_config_t a = {};         // or a bare NKey seed
a.method = NATS_AUTH_NKEY;
a.nkey_seed = "SUA...";
nats.set_auth(&a);
```

The client derives the public key and signs the server's nonce itself
(Ed25519, with a vendored Monocypher: `src/monocypher/README.md`). Strings
are copied.

A device can also make its own seed, so that the private key never leaves
it. It sends the public key to whatever signs its JWT, then builds the
`.creds` from the JWT that comes back and its seed:

```c
char seed[NATSNKeys::KEY_BUF_SIZE], pub[NATSNKeys::KEY_BUF_SIZE];
NATSNKeys::create_user_seed(seed, sizeof(seed));  // "SU...": keep it, e.g. in NVS
NATSNKeys::public_key(seed, pub, sizeof(pub));    // "U...": send this one
```

The bytes come from `esp_random()`, which is a true RNG only while Wi-Fi or
Bluetooth is on, or after `bootloader_random_enable()`. Make the key after the
radio is up.

Both `set_creds()` and `set_auth()` can be called while the client runs. When
the server expires or revokes the credential, `on_disconnect` gets `NATS_DISCONNECT_AUTH` with the
server's text, the client keeps retrying, and the next attempt after
`set_creds()` uses the new one: a device recovers without a restart.

### The client task

The client runs on its own FreeRTOS task, started by the first `connect()`.
That task reads the socket, sends PINGs, times out requests and reconnects;
there is nothing to call in a loop. Every callback runs on it, so a callback
must not block for long, and work that belongs on another task (an ESPHome
main loop, say) should be handed over to it.

```c
nats.set_task_config(8192, 5);     // stack, priority, optional core; before connect()

if (!nats.connect()) {             // waits for the first attempt (15 s by default)
    ESP_LOGW(TAG, "not yet: %s", nats.last_error_string());  // it keeps trying
}

nats.connect(0);                   // or: do not wait; on_connect says when it is up
```

Publish, subscribe and request from any task. `connect()` and `disconnect()`
must not be called from a callback. `subscribe()` works before `connect()` and
while disconnected: the subscription is sent once the client connects, as all
of them are after a reconnect.

### JetStream Support

Publish to a stream and consume from a pull consumer. The stream and the consumer must already exist.

#### Publishing with Acknowledgment

```c
// Basic publish with ACK
nats.jetstream_publish(
    "orders.new",
    "{\"id\":123,\"item\":\"widget\"}",
    [](NATS::msg e) {
        ESP_LOGI(TAG, "Message acknowledged: %s", e.data);
    },
    []() { ESP_LOGW(TAG, "JetStream ACK timeout!"); },
    5000
);

// Publish with message deduplication
nats.jetstream_publish(
    "orders.new",
    "{\"id\":123,\"item\":\"widget\"}",
    [](NATS::msg e) {
        ESP_LOGI(TAG, "Deduplicated ACK: %s", e.data);
    },
    []() { ESP_LOGW(TAG, "Timeout"); },
    5000,
    "order-123"  // Message ID for deduplication
);
```

#### Publishing Binary Data with Headers

`jetstream_publish_with_headers` takes any bytes and any headers. The server
checks the `Nats-Expected-*` headers before it stores the message, and sends
an error ack if one fails:

```c
NATSHeaders h;
h.add("Nats-Msg-Id", "reading-42");
h.add("Nats-Expected-Stream", "TELEMETRY");   // refused if another stream would take it
nats.jetstream_publish_with_headers("telemetry.temp", h.c_str(), cbor_buf, cbor_len,
    [](NATS::msg e) {
        if (NATSParsers::api_err_code(e.data, e.size) != 0) { /* refused */ }
    });
```

The other checks are `Nats-Expected-Last-Sequence`,
`Nats-Expected-Last-Subject-Sequence` and `Nats-Expected-Last-Msg-Id`.
`publish_binary_with_headers` does the same for core NATS.

#### Message Acknowledgment

```c
// Process message from JetStream consumer
nats.subscribe("orders.new", [](NATS::msg e) {
    // Acknowledge successful processing
    nats.jetstream_ack(e.reply);

    // Or negative acknowledge (request redelivery)
    // nats.jetstream_nak(e.reply);

    // Or acknowledge with delayed redelivery (5 seconds)
    // nats.jetstream_ack_delay(e.reply, 5000);

    // Or never redeliver it: a message this device can never handle
    // nats.jetstream_term(e.reply, "unknown format");
});

// A slow handler: tell the server it is still being worked on, more often
// than the consumer's AckWait, so it is not redelivered meanwhile.
nats.jetstream_in_progress(e.reply);
```

#### Fetching Messages

Fetch a batch from a pull consumer:

```c
// Configure fetch request
jetstream_fetch_request_t fetch_config = {
    .batch = 10,                        // Fetch 10 messages
    .max_bytes = 1048576,               // Max 1 MB
    .expires = 5000000000LL,            // Server ends the pull after 5 s (nanoseconds)
    .heartbeat = 1000000000LL,          // 1 second heartbeat
    .no_wait = false                    // true: end at once if there is nothing
};

// Fetch messages
nats.jetstream_fetch(
    "ORDERS",                           // stream name
    "order-processor",                  // consumer name
    &fetch_config,
    [](NATS::msg e) {
        if (e.status != 0) return;      // 404 or 408: the fetch is over
        ESP_LOGI(TAG, "Message: %.*s", e.size, e.data);
        nats.jetstream_ack(e.reply);
    },
    []() { ESP_LOGW(TAG, "Fetch timeout"); },
    6000
);
```

A fetch ends at its last message, at a status message (404 when `no_wait` finds nothing, 408 when `expires` runs out), or at the timeout, whichever comes first. Then its subscription is freed, so polling with a fetch in a loop is fine. Idle heartbeats are not passed to the callback.

#### Consuming Without End

`consume` pulls from a consumer without end, as nats.go's `Consume()` does,
so there is no fetch loop to write. It keeps up to `batch` messages asked for
and asks for more when half have come; expired pulls are renewed, and a
reconnect, a silent pull or an error (the consumer deleted, say) starts a
fresh one, so a consumer an admin makes again is picked up.

```c
int id = nats.consume("ORDERS", "order-processor",
    [](NATS::msg e) {
        handle_order(e.data, e.size);
        nats.jetstream_ack(e.reply);   // or nak, term, in_progress
    },
    8);                                // batch; 0 for NATS_PULL_BATCH (64)

nats.consume_stop(id);
```

Messages waiting on the device count against the consumer's AckWait, so give
a slow handler a small batch. The device's role must allow publishing to
`$JS.API.CONSUMER.MSG.NEXT.<stream>.<consumer>`, and receiving on its inbox
prefix. After `consume_stop`, messages already pulled and not delivered come
again after AckWait.

### Ordered Consumers

`ordered_consume` reads a stream in order, as nats.go's ordered consumer does:
every message once, with its stream sequence, and `on_synced` each time it has
caught up. Nothing is missed or repeated across reconnects: after one, or a
gap in the deliveries, or a pull gone silent, it makes a new consumer starting
after the last sequence it delivered.

```c
int id = nats.ordered_consume("COMMANDS", "commands.dev-42.>", NATS_DELIVER_NEW,
    [](const nats_msg_t& m, uint64_t seq) {
        run_command(m.subject, m.data, m.size);   // m.data is not NUL-terminated
        saved_seq = seq;                          // optional: to resume after a reboot
    },
    []() { ESP_LOGI(TAG, "caught up"); });

// After a reboot, everything after a saved sequence:
nats.ordered_consume("COMMANDS", "commands.dev-42.>", NATS_DELIVER_ALL, on_msg, on_synced, saved_seq);

nats.ordered_consume_stop(id);
```

Where it starts: `NATS_DELIVER_ALL`, `NATS_DELIVER_LAST`, `NATS_DELIVER_NEW`
or `NATS_DELIVER_LAST_PER_SUBJECT`, unless a sequence to start after is given.
The filter is a subject pattern, or `NULL` for the whole stream.

It is an ephemeral pull consumer with no acks, kept in memory, which the
server removes two minutes after the device stops pulling. It pulls as
`consume` does, `NATS_PULL_BATCH` messages at a time, so the device never has
more than that on its way. The device's role must allow publishing to
`$JS.API.CONSUMER.CREATE.<stream>.>` and
`$JS.API.CONSUMER.MSG.NEXT.<stream>.>`, and receiving on its inbox prefix. The
timings are in `config.h` (`NATS_PULL_*` and `NATS_ORDERED_*`).

## Key-Value Store

Key-value storage built on JetStream for device configuration and state. The bucket must already exist.

### Putting and Getting Values

```c
// Put a value
nats.kv_put(
    "device-config",                    // bucket name
    "wifi_ssid",                        // key
    "MyNetwork",                        // value
    [](NATS::msg e) {
        ESP_LOGI(TAG, "Value stored: %s", e.data);
    },
    []() { ESP_LOGW(TAG, "Timeout"); },
    5000
);

// Get a value: a direct get, so a NATS role can allow a device only its own
// keys ($JS.API.DIRECT.GET.KV_<bucket>.$KV.<bucket>.<key>)
nats.kv_get(
    "device-config",                    // bucket name
    "wifi_ssid",                        // key
    [](NATS::msg e) {
        // The value itself. A key never set is status 404 (e.status); a
        // deleted one is empty, with a KV-Operation: DEL header.
        ESP_LOGI(TAG, "Got value: %.*s", e.size, e.data);
    },
    []() { ESP_LOGW(TAG, "Key not found or timeout"); },
    5000
);
```

Values that may hold any byte, NUL included, go in with `kv_put_binary`:

```c
nats.kv_put_binary("device-state", "calibration", cal_table, sizeof(cal_table), on_ack);
```

### Writing Only If No One Else Did

`kv_create` puts a value only if the key has none now: it was never set, or
was deleted or purged. `kv_update` puts one only if the key's last revision is
still the one given. Either way, a write that lost the race gets an error ack
whose `NATSParsers::api_err_code()` is `NATS_JS_ERR_WRONG_LAST_SEQUENCE`, and
the bucket is unchanged.

```c
// Claim a key: only one device gets it.
nats.kv_create("leases", "pump-1", my_id, strlen(my_id),
    [](NATS::msg e) {
        if (NATSParsers::api_err_code(e.data, e.size) == NATS_JS_ERR_WRONG_LAST_SEQUENCE) {
            ESP_LOGI(TAG, "another device holds pump-1");
        }
    });

// Change a value read at a revision (from kv_mirror, or the Nats-Sequence
// header of a kv_get reply), unless someone changed it since.
nats.kv_update("device-config", "mode", "eco", 3, revision, on_ack);
```

`kv_create` of a deleted key takes a second round trip, as nats.go's does: a
`kv_get` to see the delete marker, then a `kv_update` over it.

### Watching for Changes

Watch a key or key pattern for updates. A watch sees new writes only, not the current value: to start from the current value, `kv_get` it first, then watch.

```c
// Watch specific key
nats.kv_watch(
    "device-config",
    "wifi_ssid",
    [](NATS::msg e) {
        ESP_LOGI(TAG, "Config changed: %.*s", e.size, e.data);
        // Automatically reload configuration
    }
);

// Watch all keys in bucket (wildcard)
nats.kv_watch(
    "device-config",
    "*",                                // All keys
    [](NATS::msg e) {
        ESP_LOGI(TAG, "Any config changed: %s", e.subject);
    }
);
```

### Mirroring a Bucket

`kv_mirror` keeps a copy of a bucket's keys in step, as nats.go's `WatchAll`
does: every key's current entry first, a deleted key's delete marker
included, then each change. It survives reconnects: after one, it carries on
from the last revision it delivered, so a key deleted while the device was
offline still arrives as `NATS_KV_DEL`. `on_synced` runs each time it has
caught up, after the first pass and after every restart.

```c
int id = nats.kv_mirror("device-config", ">",
    [](const nats_kv_entry_t& e) {
        if (e.op == NATS_KV_PUT) {
            store_put(e.key, e.value, e.size);   // e.value is not NUL-terminated
        } else {
            store_delete(e.key);                 // NATS_KV_DEL or NATS_KV_PURGE
        }
        saved_revision = e.revision;             // optional: to resume after a reboot
    },
    []() { ESP_LOGI(TAG, "config in step with the bucket"); });

// After a reboot, only the changes since a saved revision, deletes included:
nats.kv_mirror("device-config", ">", on_entry, on_synced, saved_revision);

nats.kv_mirror_stop(id);
```

It is an [ordered consumer](#ordered-consumers) of the stream `KV_<bucket>`,
so the device's role must allow publishing to
`$JS.API.CONSUMER.CREATE.KV_<bucket>.>` and
`$JS.API.CONSUMER.MSG.NEXT.KV_<bucket>.>`, and receiving on its inbox prefix.
It needs nats-server 2.9 or later. A delete is
seen only while the bucket keeps its delete marker: do not give a mirrored
bucket a marker TTL or max age, or purge its deletes, if a device may be
offline across it.

### Deleting Keys

```c
// Soft delete (preserves history with tombstone)
nats.kv_delete(
    "device-config",
    "old_key",
    [](NATS::msg e) {
        ESP_LOGI(TAG, "Key deleted (soft): %s", e.data);
    },
    []() { ESP_LOGW(TAG, "Timeout"); },
    5000
);
```

`kv_delete` keeps the key's earlier values in the stream, up to the bucket's
history. `kv_purge` removes them too, leaving only its own marker: use it for
a key that is written often and then deleted.

```c
nats.kv_purge("device-state", "session", on_ack);
```

### KV Store Use Cases for IoT

**Device Configuration:**
```c
// Store settings an operator changes
nats.kv_put("device-config", "report_interval_s", "60", ...);
nats.kv_put("device-config", "display_brightness", "80", ...);
// Not secrets: anything whose role can read the bucket reads every value.

// Store sensor calibration
nats.kv_put("sensors", "temp_offset", "2.5", ...);
nats.kv_put("sensors", "humidity_cal", "1.02", ...);
```

**Device Twin/Shadow State:**
```c
// Update device state
nats.kv_put("device-state", "temperature", "25.5", ...);
nats.kv_put("device-state", "status", "online", ...);

// Watch for desired state changes from cloud
nats.kv_watch("device-state", "desired_temp", [](NATS::msg e) {
    // Update thermostat setpoint
});
```

**Remote Configuration Updates:**
```c
// Watch for config updates from server
nats.kv_watch("device-config", "*", [](NATS::msg e) {
    ESP_LOGI(TAG, "Config updated remotely: %s", e.subject);
    // Reload configuration without reboot
    reload_config();
});
```

## Object Store and Firmware Updates

`obj_get` reads an object from an Object Store bucket, as nats.go's `Get()`
does: its info (following a link), then its chunks in order, each to a
callback as it comes, then a check of the chunk count, size and SHA-256
digest. Nothing is kept in memory: the callback writes each chunk where it
goes, and the data is only known good when `on_done` says `NATS_OBJ_OK`.

```c
nats.obj_get("files", "calibration.bin",
    [](const nats_obj_info_t& info) {
        return info.size <= sizeof(cal_buf);      // false: skip it
    },
    [](const uint8_t* data, size_t len) {
        memcpy(cal_buf + cal_len, data, len);
        cal_len += len;
        return true;                              // false: stop
    },
    [](nats_obj_result_t result, const char* why) {
        if (result == NATS_OBJ_OK) apply_calibration(cal_buf, cal_len);
        else ESP_LOGW(TAG, "%s: %s", NATSObject::result_string(result), why);
    });
```

**Upload with small chunks.** Each chunk is read into one buffer, and
nats.go's default chunk is 128 KB, more than an ESP32 without PSRAM can spare.
`obj_get` takes chunks up to `NATS_OBJ_MAX_CHUNK` (32 KB); upload with

```bash
nats object put files calibration.bin --chunk-size 16384
```

A bigger chunk is refused by the server before it is sent, and the read ends
with `NATS_OBJ_CHUNK_TOO_BIG`; the connection is kept. A board with PSRAM can
raise `NATS_OBJ_MAX_CHUNK`.

A reconnect mid-way carries on from the last chunk read. An object replaced
or deleted mid-way ends the read with `NATS_OBJ_CHANGED`. Results:
`NATS_OBJ_OK`, `NOT_FOUND` (or deleted, or no bucket), `CANCELLED`,
`CHUNK_TOO_BIG`, `CHANGED`, `CORRUPT` (size or digest wrong), `ERROR`. The
device's role must allow publishing to
`$JS.API.DIRECT.GET.OBJ_<bucket>.$O.<bucket>.M.>`,
`$JS.API.CONSUMER.CREATE.OBJ_<bucket>.>` and
`$JS.API.CONSUMER.MSG.NEXT.OBJ_<bucket>.>`: reading, nothing more.

### Firmware Updates

`ota.h` adds `nats_ota_update`, which writes an object into the next OTA
partition as it downloads, checks the image (`esp_ota_end`: its hash, and its
signature with signed apps), and makes it the boot partition. It does not
reboot: the application chooses when.

```c
#include "espidf_nats/ota.h"

nats_ota_update(nats, "firmware", "app-1.4.2.bin",
    [](nats_obj_result_t result, esp_err_t err, const char* why) {
        if (result == NATS_OBJ_OK && err == ESP_OK) esp_restart();
        ESP_LOGW(TAG, "update failed: %s %s %s", NATSObject::result_string(result), esp_err_to_name(err), why);
    });
```

```bash
nats object put firmware build/app.bin --name app-1.4.2.bin --chunk-size 16384
```

The partition table needs two OTA slots (`CONFIG_PARTITION_TABLE_TWO_OTA`, or
your own). The flash is erased as the data comes, so the connection is not
held up by one long erase. With `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE`, the
new firmware must call `esp_ota_mark_app_valid_cancel_rollback()` once it knows
it works, connected to NATS again say, or the next reset goes back to the old
one.

What to install, and when, is the application's choice. The optional
`on_info` argument sees the object's info, its `metadata` included, before
anything is written. [`example/ota`](example/ota) is a whole device: it
mirrors a KV key that holds the version to run, installs it when it differs
from its own, marks the new firmware valid once it reconnects, and does not
install a version again after it was rolled back.

## Reliability Features

### Connection Metrics

Track connection health and message statistics:

```c
nats_connection_metrics_t metrics = nats.get_metrics();

ESP_LOGI(TAG, "Messages sent: %llu", metrics.msgs_sent);
ESP_LOGI(TAG, "Messages received: %llu", metrics.msgs_received);
ESP_LOGI(TAG, "Bytes sent: %llu", metrics.bytes_sent);
ESP_LOGI(TAG, "Bytes received: %llu", metrics.bytes_received);
ESP_LOGI(TAG, "Reconnections: %u", metrics.reconnections);
ESP_LOGI(TAG, "Uptime: %lu ms", metrics.uptime);
```

### Error Handling

A disconnect says why, so an application can tell a credential the server
no longer accepts from a dropped link:

```c
nats.on_disconnect = [](nats_disconnect_reason_t reason, const char* text) {
    switch (reason) {
        case NATS_DISCONNECT_AUTH:         // expired or revoked: text has the server's words
            break;                         // set a new credential before the next attempt
        case NATS_DISCONNECT_STALE:        // the server stopped answering PINGs
        case NATS_DISCONNECT_NETWORK:      // the link failed or closed
        case NATS_DISCONNECT_SERVER_ERROR: // the server sent another fatal -ERR
            break;                         // the client reconnects by itself
        case NATS_DISCONNECT_CLOSED:       // disconnect() was called: no reconnect
            break;
    }
};

// Every -ERR, fatal or not. A refused subscribe is NATS_ERR_PERMISSION_VIOLATION
// and the connection stays up. A refused reconnect is NATS_ERR_AUTH_FAILED: a
// server that drops a removed user on a config reload closes the connection with
// no -ERR (a network disconnect), and only the reconnect says why.
nats.on_error = [](nats_error_code_t code, const char* text) {
    ESP_LOGE(TAG, "%s: %s", nats.error_string(code), text);
};
```

Get detailed error information when operations fail:

```c
if (!nats.connect()) {
    nats_error_code_t err = nats.last_error();
    ESP_LOGE(TAG, "Connection failed: %s", nats.last_error_string());

    // Handle specific error codes
    if (err == NATS_ERR_DNS_RESOLUTION_FAILED) {
        ESP_LOGE(TAG, "Check your DNS settings");
    } else if (err == NATS_ERR_TLS_CONNECTION_FAILED) {
        ESP_LOGE(TAG, "Check your TLS certificates");
    }
}
```

Available error codes:
- `NATS_ERR_NONE` - No error
- `NATS_ERR_CONNECTION_FAILED` - TCP connection failed
- `NATS_ERR_DNS_RESOLUTION_FAILED` - Hostname lookup failed
- `NATS_ERR_TLS_INIT_FAILED` - TLS initialization failed
- `NATS_ERR_TLS_CONNECTION_FAILED` - TLS handshake failed
- `NATS_ERR_SOCKET_FAILED` - Socket operation failed
- `NATS_ERR_PROTOCOL_ERROR` - NATS protocol error from server
- `NATS_ERR_MAX_PINGS_EXCEEDED` - Too many outstanding pings
- `NATS_ERR_DISCONNECTED` - Disconnected from server
- `NATS_ERR_INVALID_SUBJECT` - Invalid subject name
- `NATS_ERR_NOT_CONNECTED` - Operation requires connection
- `NATS_ERR_INVALID_CONFIG` - Invalid configuration
- `NATS_ERR_INVALID_ARG` - Invalid argument
- `NATS_ERR_OUT_OF_MEMORY` - Memory allocation failed
- `NATS_ERR_TOO_MANY_SUBS` - Subscription limit exceeded
- `NATS_ERR_PERMISSION_VIOLATION` - The server refused a publish or subscribe; still connected
- `NATS_ERR_AUTH_FAILED` - The server refused or ended the connection over authentication

### Message Buffering

Automatically buffer messages when offline and replay them on reconnect:

```c
// Enable message buffering (enabled by default)
nats.message_buffering_enabled = true;
nats.max_pending_messages = 100;  // Buffer up to 100 messages

// Messages published while offline are automatically buffered
nats.publish("sensor.data", "{\"temp\":25.5}");
nats.publish("sensor.data", "{\"temp\":26.0}");

// When connection is restored, buffered messages are sent automatically
```

This is particularly useful for IoT devices with intermittent connectivity.

### Flush Pending Writes

Ensure all published messages have been sent to the server:

```c
nats.publish("critical.alert", "System overload");

// Wait for the message to be sent (max 5 seconds)
if (nats.flush(5000)) {
    ESP_LOGI(TAG, "Message delivered");
} else {
    ESP_LOGW(TAG, "Flush timeout");
}
```

### Closing the connection

To close without losing what was just published (before deep sleep, say),
flush, then disconnect:

```c
nats.flush(5000);   // the server has everything sent so far
nats.disconnect();  // stays closed: no reconnect
```

### Exponential Backoff Reconnect

Smart reconnection with increasing delays to avoid overwhelming the server:

```c
// Exponential backoff is enabled by default
nats.exponential_backoff_enabled = true;

// Each delay is random, between 0 and a cap that doubles per attempt:
// 1s, 2s, 4s, 8s, 16s, then 30s. The randomness keeps a fleet that lost
// its server together from reconnecting all at once.
// Configure in espidf_nats.h:
// #define NATS_RECONNECT_INTERVAL 1000UL        // Initial delay
// #define NATS_MAX_RECONNECT_DELAY 30000UL      // Maximum delay
```


## Configuration

Common configuration options can be customized by defining them before including the header:

```c
#define NATS_PING_INTERVAL 120000UL              // Ping interval (ms)
#define NATS_RECONNECT_INTERVAL 1000UL           // Initial reconnect delay (ms)
#define NATS_MAX_RECONNECT_DELAY 30000UL         // Max reconnect delay (ms)
#define NATS_MAX_PENDING_MESSAGES 100            // Max buffered messages
#define NATS_IO_TIMEOUT_MS 10000                 // A TCP/TLS read or write stuck this long ends the connection
#include "espidf_nats.h"
```

## Version History

### 3.0.2 (2026-12-25)
- **Security:** with `tls_config.enabled` the client always starts TLS. Before, someone on the network could take the request for TLS out of the server's INFO, and the client sent its credentials and messages in the clear.
- A client set to use TLS no longer connects to a server without it. The board checklist was not run for this release.

### 3.0.1 (2026-12-25)
- **Faster receiving:** the client reads the socket in blocks, not a byte at a time. A `kv_mirror` of 2,022 keys on an ESP32-S3 over Wi-Fi takes 3.6 s instead of 14.4 s. Each `NATS` object is 1 KB larger.
- The API is unchanged. The board checklist was not run for this release.

### 3.0.0 (2026-12-13)
- **No libsodium.** Ed25519 is a vendored Monocypher, so the component links into any ESP-IDF project, an ESPHome build with an encrypted `api:` included. The example image on an ESP32-C3 is 108 KB smaller.
- **Breaking:** `sodium.h` no longer comes with the component. Code that calls libsodium itself must add `espressif/libsodium` to its own manifest; `NATSSha256` (`sha256.h`) replaces `crypto_hash_sha256_*`.
- Signatures, seeds and the API are unchanged. The board checklist was not run for this release.

### 2.1.0 (2026-12-12)
- **Object Store and OTA:** `obj_get()` reads an object with its digest checked; `nats_ota_update()` writes one into the next OTA partition. `example/ota` updates itself when a KV key names a new version.
- **Consumers:** `consume()` pulls from a durable consumer without end; `ordered_consume()` reads a stream in order; `kv_mirror()` keeps a copy of a bucket in step.
- **KV and JetStream:** `kv_create()`, `kv_update()`, `kv_purge()`, `kv_put_binary()`, `jetstream_publish_with_headers()`, `jetstream_term()`, `jetstream_in_progress()`.
- **`NATSNKeys::create_user_seed()`** makes a user NKey seed on the device, for a JWT signed for a key that never leaves it.
- Fixes: concurrent publishes, the offline buffer's lock, late replies, links that die mid-message, large JWTs, and more; see `CHANGELOG.md`.
- The board checklist was not run for this release.

### 2.0.1 (2026-12-09)
- Documentation and packaging only; no behaviour change from 2.0.0.
- The manifest now asks for ESP-IDF >= 5.5, the oldest line CI builds, instead of >= 4.4.

### 2.0.0 (2026-12-08)
- **NKey signing is built in.** A `.creds` file (`set_creds()`) or a seed is enough; `sign_fn` and `nkey_public` are gone. `set_auth()` and `set_creds()` are safe while the client reconnects.
- **Services:** `NATSService` implements the micro protocol (ADR-32).
- **`set_jetstream_domain()`** sends KV and JetStream API requests to `$JS.<domain>.API`.
- **`request()` blocks** and returns the reply, `NATS_ERR_TIMEOUT` or `NATS_ERR_NO_RESPONDERS`. The old asynchronous `request()`, which had no timeout, is gone: use `request_with_timeout()`.
- **The client runs its own task.** `process()` and `connect_async()` are gone: `connect()` starts the task, and `connect(0)` returns without waiting. Callbacks run on that task.
- **The client copies every string it keeps** (hostnames, credentials, certificates), so the caller can free its own after the call.
- **`NATSHeaders`** builds and reads header blocks; nothing searches raw header text.
- **`set_inbox_prefix()`** replaces the compile-time `NATS_INBOX_PREFIX` per client, so each device can be allowed to subscribe to its own replies only.
- **`on_disconnect` and `on_error` carry a reason.** `on_disconnect(reason, text)` and `on_error(code, text)`; `last_server_error()` is gone. `disconnect()` now keeps the client closed: it no longer reconnects by itself.
- **Callbacks are `std::function`.** A handler can capture state or `this`. A message's pointers are valid only until the callback returns.
- **Removed the admin APIs.** Creating, changing and deleting streams, consumers and KV buckets, the Object Store, Direct Get, consumer pause, ordered consumers, account info and `jetstream_pull` (use `jetstream_fetch`) are gone. Devices publish, fetch and use existing buckets; an admin sets the rest up.
- `kv_watch` takes no options: the old options parameter was ignored.
- Reconnect delays have full jitter.

### 1.4.0
- **ESP-IDF v6.0 / mbedtls 4.0 compatibility.** Legacy entropy/ctr_drbg setup and `mbedtls_ssl_conf_rng()` are now version-gated via `MBEDTLS_VERSION_NUMBER`. Under mbedtls 4.x the PSA Crypto RNG is used transparently; 3.x builds are unchanged.
- **TLS 1.3 post-handshake handling.** All TLS read/write sites now retry on `MBEDTLS_ERR_SSL_WANT_READ`, `MBEDTLS_ERR_SSL_WANT_WRITE`, and `MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET` instead of disconnecting. Fixes silent drops after TLS 1.3 handshake completes when the server emits a `NewSessionTicket`.
- Verified end-to-end on ESP-IDF v6.0 + mbedtls 4.0 on real hardware (ESP32-C6) against `nats-server` with both TLS 1.2 and TLS 1.3.

### 1.3.0
- **JetStream**: streams, consumers, pull-based delivery, ACK/NAK/delayed-ACK, message deduplication via `Nats-Msg-Id` header.
- **Key-Value Store**: bucket management, put/get/delete/purge, watchers, history, key listing.
- **Object Store**: automatic 128 KB chunking, put/get/list/delete/watch.
- **Ordered Consumers**, **Fetch Operations**, **Direct Get**, **Consumer Pause**, **Account Info**.
- **WebSocket transport** (`ws://` and `wss://`) via `esp_websocket_client`, with multi-server failover.
- **NKey and JWT authentication**.
- **ESP-IDF v6.0 cjson migration** (cjson moved from built-in to registry component).
- **STARTTLS reconnect fix**: guard against upgrading an already-TLS connection.
- Format-truncation build fixes.
