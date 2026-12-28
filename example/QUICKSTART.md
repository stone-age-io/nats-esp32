# NATS Test App - Quick Start Guide

## 📋 Step-by-Step Setup

### 1. Start the NATS server
```bash
make nats-jetstream   # the server the tests use (port 4223)
nats -s nats://localhost:4223 stream add TEST_STREAM --subjects "test.js.>" --storage memory --defaults
nats -s nats://localhost:4223 consumer add TEST_STREAM test_consumer --pull --ack explicit --defaults
nats -s nats://localhost:4223 kv add test_config --storage memory
```

### 2. Configure WiFi & NATS
Edit `main/main.cpp`:
```cpp
#define WIFI_SSID      "YOUR_WIFI_SSID"
#define WIFI_PASS      "YOUR_WIFI_PASSWORD"
#define NATS_SERVER    "192.168.1.100"  // your computer's LAN IP address
#define NATS_PORT      4223             // the JetStream server
```

### 3. Build & Flash
```bash
make build            # Build project
make flash            # Flash to ESP32
make monitor          # Open serial monitor
# or
make flash-monitor    # Flash and monitor in one command
```

## 🎯 Common Commands

### Docker NATS Servers
```bash
make nats-up            # Start all NATS servers
make nats-down          # Stop all NATS servers
make nats-status        # Check status
make nats-logs          # View logs
make nats-basic         # Start basic NATS only (4222)
make nats-jetstream     # Start JetStream NATS (4223)
make nats-tls           # Start TLS NATS (4224)
make nats-websocket     # Start WebSocket NATS (ws:// 9222)
make nats-websocket-tls # Start Secure WebSocket NATS (wss:// 9223)
```

### Build & Flash
```bash
make build            # Build the project
make flash            # Flash to ESP32
make monitor          # Open serial monitor
make flash-monitor    # Flash and monitor
make clean            # Clean build artifacts
```

### Complete Testing Workflow
```bash
make test-websocket     # Start WebSocket NATS + flash + monitor
make test-websocket-tls # Start Secure WebSocket + flash + monitor
```

## 🌐 NATS Server Ports

| Server         | Client Port | Monitor URL              |
|----------------|-------------|--------------------------|
| Basic          | 4222        | http://localhost:8222    |
| JetStream      | 4223        | http://localhost:8223    |
| TLS            | 4224        | http://localhost:8224    |
| WebSocket      | 9222        | http://localhost:8225    |
| WebSocket TLS  | 9223        | http://localhost:8226    |

## 🔧 Troubleshooting

### Can't connect to NATS?
```bash
# Check NATS is running
make nats-status

# View NATS logs
make nats-logs

# Find your machine's IP
ifconfig | grep "inet "

# Update NATS_SERVER in main.cpp to your IP
```

### Port conflicts?
```bash
# Stop existing NATS servers
make nats-down

# Check what's using port 4223
lsof -i :4223

# Restart
make nats-up
```

### Build issues?
```bash
# Source ESP-IDF environment
. $HOME/esp/esp-idf/export.sh

# Clean and rebuild
make clean
make build
```

## 📊 What Tests Run?

| Group | Tests |
|---|---|
| `RUN_BASIC_TESTS` | Pub/sub, member function callback, request/reply, headers, service |
| `RUN_JETSTREAM_TESTS` | Publish with ACK, fetch from a pull consumer |
| `RUN_KV_TESTS` | Put, get |
| `RUN_ADVANCED_TESTS` | Connection metrics, reconnection |
| `RUN_PUBLIC_CA_TEST` | TLS to `demo.nats.io` with the certificate bundle (needs internet) |
| `RUN_WEBSOCKET_TESTS`, `RUN_WEBSOCKET_TLS_TESTS` | Off by default: the same basics over `ws://` and `wss://` |

## ✅ Success Indicators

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

## ❌ Failure Indicators

- Task watchdog timeout → Deadlock issue
- Guru Meditation Error → Memory corruption
- Missing messages → Race condition
- Connection refused → NATS server not running or wrong IP

## 📚 More Information

- **Full Documentation**: [README.md](README.md)
- **Docker Setup**: [DOCKER.md](DOCKER.md)
- **Component Docs**: [../README.md](../README.md)

## 🆘 Quick Help

```bash
make help             # Show all make commands
make nats-status      # Check NATS status
curl http://localhost:8223/varz  # NATS server info
```

## 💡 Pro Tips

1. **Use Local NATS**: Much faster than public demo server
2. **Check Logs First**: `make nats-logs` when connection fails
3. **Monitor NATS**: Open http://localhost:8223 in browser
4. **Test with CLI**: `nats sub ">" --server=localhost:4223`
5. **Use your computer's IP address**: `localhost` and `host.docker.internal` do not work from the ESP32

---

**Need more help?** See [README.md](README.md) or [DOCKER.md](DOCKER.md)
