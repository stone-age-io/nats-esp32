# NATS Client Test Application

The test program for the nats-esp32 component. It connects an ESP32 to a NATS
server, runs each feature once and prints a pass or fail for each.

## Tests

The switches are at the top of [main/main.cpp](main/main.cpp).

| Group | Tests |
|---|---|
| `RUN_BASIC_TESTS` | Pub/sub, member function callback, request/reply, headers, service |
| `RUN_JETSTREAM_TESTS` | Publish with ACK, fetch from a pull consumer |
| `RUN_KV_TESTS` | Put, get |
| `RUN_ADVANCED_TESTS` | Connection metrics, reconnection |
| `RUN_PUBLIC_CA_TEST` | TLS to `demo.nats.io` with the certificate bundle (needs internet) |
| `RUN_WEBSOCKET_TESTS`, `RUN_WEBSOCKET_TLS_TESTS` | Off by default: the same basics over `ws://` and `wss://` |

## Prerequisites

1. **ESP-IDF**: Version 5.5 or later (5.5 and 6.0 are built in CI)
   ```bash
   . $HOME/esp/esp-idf/export.sh
   ```

2. **WiFi Access**: Working WiFi network with internet access

3. **NATS Server**: Either:
   - **Local Docker NATS** (recommended): See [DOCKER.md](DOCKER.md) for setup
     ```bash
     make nats-jetstream   # The one the tests use by default (port 4223)
     make nats-up          # Or all of them
     ```
   - Your own NATS server

4. **Docker** (optional, for local NATS server):
   - Docker Desktop (macOS/Windows)
   - Docker Engine (Linux)

## Configuration

Edit [main/main.cpp](main/main.cpp):

```cpp
#define WIFI_SSID      "YOUR_WIFI_SSID"
#define WIFI_PASS      "YOUR_WIFI_PASSWORD"
#define NATS_SERVER    "192.168.1.100"  // your computer's LAN IP address
#define NATS_PORT      4223             // the JetStream server
```

Use the address of the computer that runs Docker. `localhost` and
`host.docker.internal` do not work: on the ESP32 they do not mean your computer.

📖 **See [DOCKER.md](DOCKER.md) for complete Docker setup instructions.**

## Quick Start with Docker (Recommended)

```bash
cd example

# 1. Start the JetStream server
make nats-jetstream

# 2. Create what the tests use. The device does not create streams, consumers or buckets.
nats -s nats://localhost:4223 stream add TEST_STREAM --subjects "test.js.>" --storage memory --defaults
nats -s nats://localhost:4223 consumer add TEST_STREAM test_consumer --pull --ack explicit --defaults
nats -s nats://localhost:4223 kv add test_config --storage memory

# 3. Set your WiFi and your computer's IP address in main/main.cpp

# 4. Build and flash
make flash-monitor
```

## Building

```bash
cd example

# Configure the project (first time only)
idf.py menuconfig

# Build the project
idf.py build
# Or use: make build
```

## Flashing and Running

```bash
# Flash to ESP32 (replace /dev/ttyUSB0 with your port)
idf.py -p /dev/ttyUSB0 flash

# Monitor output
idf.py -p /dev/ttyUSB0 monitor

# Or combine flash and monitor
idf.py -p /dev/ttyUSB0 flash monitor
```

## Expected Output

```
I (xxx) nats_test: ========== TEST: Basic Pub/Sub ==========
I (xxx) nats_test: ✅ PASS: Basic Pub/Sub
...
I (xxx) nats_test:   ✅ Passed: 11
I (xxx) nats_test:   ❌ Failed: 1
I (xxx) nats_test: ⚠️  Some tests failed. Check logs above.
```

The one failure is expected: the public CA test times out against `demo.nats.io`
on every board tried so far, and [RELEASING.md](../RELEASING.md) says why. Set
`RUN_PUBLIC_CA_TEST` to 0 to leave it out.

### Failure Indicators
- ❌ Task watchdog timeouts (deadlock)
- ❌ Crashes in FreeRTOS (memory corruption)
- ❌ Missing messages (race conditions)
- ❌ Assertion failures (mutex errors)

## Troubleshooting

### WiFi Connection Issues
- Check SSID and password are correct
- Ensure WiFi network is 2.4GHz (ESP32 doesn't support 5GHz)
- Check WiFi signal strength

### NATS Connection Issues
- Verify NATS server is running and accessible
- Check firewall rules (port 4223)
- Check DNS resolution if using hostname

### Build Issues
- Ensure ESP-IDF is properly installed and sourced
- Check ESP-IDF version is 5.5 or later
- Verify component symlink is correct: `ls -la components/`

### Runtime Issues
- Check ESP-IDF monitor for stack traces
- Increase task stack sizes if seeing stack overflow
- Enable verbose logging (`NATS_CONF_VERBOSE`)

## Component Structure

```
example/
├── CMakeLists.txt              # Main project CMakeLists
├── Makefile                    # Convenient make commands
├── sdkconfig.defaults          # Default configuration
├── docker-compose.yml          # Docker NATS servers
├── README.md                   # This file
├── DOCKER.md                   # Docker setup guide
├── components/
│   └── nats-esp32             # Symlink to the component, the repository root
├── docker/
│   ├── config/                # NATS server configurations
│   ├── certs/                 # TLS certificates (auto-generated)
│   └── scripts/               # Helper scripts
└── main/
    ├── CMakeLists.txt          # Main component CMakeLists
    └── main.cpp                # Test application code
```

## Testing Instructions

The default tests are in [Quick Start](#quick-start-with-docker-recommended).

### Test WebSocket (ws://)
1. Update `WEBSOCKET_SERVER_IP` in `main/main.cpp` to your server IP
2. Set `RUN_WEBSOCKET_TESTS 1` in `main/main.cpp`
3. Run:
```bash
make test-websocket
```

### Test Secure WebSocket (wss://)
1. Add your computer's IP address under `[alt_names]` in `docker/scripts/generate-certs.sh`. Without it the certificate check fails. Then generate the certificates, deleting any old ones first:
```bash
rm -f docker/certs/*.pem
make certs-gen
```
2. Copy CA certificate content from `docker/certs/ca-cert.pem` to `ws_ca_cert` in `main/main.cpp`
3. Update `WEBSOCKET_SERVER_IP` in `main/main.cpp` to your server IP
4. Set `RUN_WEBSOCKET_TLS_TESTS 1` in `main/main.cpp`
5. Run:
```bash
make test-websocket-tls
```

## Component Source

- **GitHub**: https://github.com/stone-age-io/nats-esp32
- **Documentation**: [../README.md](../README.md)

## License

This test application is MIT licensed, same as the nats-esp32 component.
