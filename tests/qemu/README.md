# QEMU tests

The client runs on an emulated ESP32 in Espressif's QEMU, with real lwIP,
mbedTLS and FreeRTOS, against a real `nats-server`. Networking is QEMU's
OpenCores Ethernet MAC, so these images do not run on a real chip.

- `puppet/` is the test firmware. It does what it is told over the serial
  console and prints what happened. The protocol is at the top of
  `puppet/main/main.cpp`.
- The Go tests (`*_test.go`) hold every scenario and every assertion. Each test
  starts its own `nats-server` in-process, makes certificates for the run, and
  boots the puppet in QEMU. From inside QEMU the host is `10.0.2.2`.
- A failed test prints the device's serial output. Set `NATS_LOG=1` for the
  server's log too.

Run them inside the ESP-IDF container:

```bash
docker run --rm -v "$PWD":/project -w /project espressif/idf:v5.5.6 tests/qemu/run.sh
docker run --rm -v "$PWD":/project -w /project espressif/idf:v5.5.6 tests/qemu/run.sh -run TestTLS
```

The plan these follow is `plans/esp32-nats-client-integration-tests.md` in the
Stone Age platform repo.
