# Releasing

CI checks the protocol on an emulated ESP32 on every push (`tests/qemu/`). It
cannot check Wi-Fi, a real radio dropping out, or a device running for an hour.
This checklist covers those, by hand, on real boards, before each release tag.

Automate any of it only after it has been done by hand twice and has found
something worth catching.

## Boards

Every board we have, on the newest ESP-IDF in CI (6.0). At least one board on
the oldest (5.5). Today that means ESP32, ESP32-S3 and ESP32-C6, whichever are
on the bench.

## Setup

1. Start the servers and create the stream and bucket the example uses:
   `cd example && make nats-up`, then the `nats` commands in `example/README.md`.
2. In `example/main/main.cpp`, set the Wi-Fi credentials, `NATS_SERVER` to the
   host's LAN address, `NATS_USE_TLS 1`, and paste the CA certificate.
3. Build, flash and monitor: `make flash-monitor`.

## Checklist

1. **Everything in the example passes.** The summary at the end says
   `ALL TESTS PASSED`: pub/sub over TLS on Wi-Fi, request/reply, headers, a
   service, JetStream, Key-Value, reconnection.
2. **The device answers from outside.** From the host:
   - `nats request test.echo hi` gets `hi` back;
   - `nats micro ls` lists the `example` service;
   - `nats request example.echo hi` gets `hi` back.
3. **It survives the access point going away.** Turn the access point off for a
   minute, then on again. The log shows `Disconnected from NATS (network)`, then
   `Connected to NATS`, and the next `Status:` line has one more reconnection.
   Repeat step 2. It passes only if the subscriptions came back.
4. **Memory holds after an hour.** Leave it running for an hour after step 3.
   Write down the `free heap` from the `Status:` lines at 5 minutes and at 60
   minutes. If the heap keeps falling, that is a failure, not a note.

Anything that fails blocks the release, or goes into the release notes as a
known problem.

## Results

One row per board, per release. When a feature has passed here, put the board
and ESP-IDF version in its README row under "Checked by".

| Release | Date | Board | ESP-IDF | By | 1 | 2 | 3 | 4: heap at 5 / 60 min | Notes |
|---|---|---|---|---|---|---|---|---|---|
