# Firmware updates over NATS

A device that updates itself from a NATS Object Store. It watches one key in a
KV bucket, which says the version it should run. When that differs from the
running version, it downloads the image into its other OTA slot with
`nats_ota_update()` and restarts into it.

The new firmware marks itself valid once it is connected to NATS again: from
there it can always be updated again. If it never gets that far, the
bootloader goes back to the old firmware at the next reset, and the device
does not download that version again.

## Set up once

Edit `main/main.cpp`: WiFi, `NATS_SERVER`, `NATS_PORT`. Then, against your
server:

```bash
nats kv add ota
nats object add firmware
```

Build and flash version 1.0.0 (`PROJECT_VER` in `CMakeLists.txt`):

```bash
idf.py set-target esp32
idf.py build flash monitor
```

It logs `Running nats-ota-example 1.0.0` and waits.

## Release a version

Set `PROJECT_VER` to `1.1.0`, build, and upload the image with small chunks
(the device reads each chunk into one buffer: 16 KB is safe). Upload it before
setting the key:

```bash
idf.py build
nats object put firmware build/nats-ota-example.bin \
    --name nats-ota-example-1.1.0.bin --chunk-size 16384
nats kv put ota nats-ota-example 1.1.0
```

The device downloads it, restarts, logs `Running nats-ota-example 1.1.0` and
`marking it valid`. Every device watching the key does the same; a device that
was offline updates when it reconnects. To roll the fleet back, put the old
version in the key: its image is still in the bucket.

A version that fails to install (no such image, a corrupt one, not enough
room) is not tried again until the key changes or the device restarts.

## What the device needs

- 4 MB of flash and two OTA slots: `partitions.csv` has two of 1.875 MB.
- `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y` (in `sdkconfig.defaults`).
- A role that may publish to `$JS.API.CONSUMER.CREATE.KV_ota.>`,
  `$JS.API.CONSUMER.MSG.NEXT.KV_ota.>`,
  `$JS.API.DIRECT.GET.OBJ_firmware.$O.firmware.M.>`,
  `$JS.API.CONSUMER.CREATE.OBJ_firmware.>` and
  `$JS.API.CONSUMER.MSG.NEXT.OBJ_firmware.>`, and receive on its inbox.
  Reading only: it cannot change either bucket.

Images are checked by `esp_ota_end` (their SHA-256, and their signature with
secure boot or signed apps) and by the Object Store digest. Anyone who may
write to the buckets can choose what your devices run: keep that permission
for your release process.
