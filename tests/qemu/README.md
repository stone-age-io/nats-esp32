# QEMU tests

The client runs on an emulated ESP32 in Espressif's QEMU, with real lwIP,
mbedTLS and FreeRTOS, against a real `nats-server`. Networking is QEMU's
OpenCores Ethernet MAC, so these images do not run on a real chip.

## Spike

`spike/` checks that the setup works at all: get an address over emulated
Ethernet, connect to `nats-server` on the host (`10.0.2.2` from inside QEMU),
and echo one message. CI runs it on every push. To run it locally:

```bash
docker run --rm -v "$PWD":/project -w /project espressif/idf:v5.5.6 tests/qemu/run-spike.sh
```

When it passes, the Go-driven harness replaces it (see the plan in the
Stone Age platform repo, `plans/esp32-nats-client-integration-tests.md`).
