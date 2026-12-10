#ifndef ESPIDF_NATS_H
#define ESPIDF_NATS_H

/**
 * ESP-IDF NATS Client Library
 *
 * A header-only C++ library for ESP32 to communicate with NATS messaging servers.
 *
 * Features:
 * - TLS/SSL support with server certificate validation and mutual TLS (mTLS)
 * - WebSocket transport support (ws:// and wss://) via esp_websocket_client
 * - Transport abstraction layer for TCP and WebSocket
 * - DNS resolution - Connect using hostnames, not just IP addresses
 * - Multiple server URLs with automatic failover (TCP and WebSocket)
 * - NATS 2.0 Headers support (HPUB/HMSG)
 * - Request timeouts - Prevent hanging requests
 * - Async/non-blocking API
 * - JetStream: publish with ack; fetch, ack and nak on a pull consumer
 * - Key-Value: get, put, delete and watch on an existing bucket
 *   (streams, consumers and buckets are set up by an admin, not by devices)
 * - Connection metrics tracking
 * - Detailed error codes
 * - Message buffering for offline support
 * - Exponential backoff reconnection
 * - Flush: a PING/PONG round trip with the server
 *
 * This library is modularized into separate headers for better maintainability:
 * - config.h: Configuration defines and constants
 * - util.h: Utility classes (Array, Queue, MillisTimer, RingBuffer)
 * - types.h: Type definitions (structs, enums, transport types)
 * - headers.h: NATSHeaders, to build and read message headers
 * - service.h: NATSService, the micro protocol (not included here: include it to use it)
 * - subscription.h: Subscription management
 * - transport.h: Abstract transport interface
 * - ws_transport.h: WebSocket transport implementation (optional)
 * - nats_client.h: Main NATS client class
 */

// Include all modular headers
#include "espidf_nats/config.h"
#include "espidf_nats/util.h"
#include "espidf_nats/types.h"
#include "espidf_nats/subscription.h"
#include "espidf_nats/nats_client.h"
#include "espidf_nats/parsers.h"

#endif // ESPIDF_NATS_H
