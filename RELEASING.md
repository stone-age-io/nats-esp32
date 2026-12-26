# Releasing

CI checks the protocol on an emulated ESP32 on every push (`tests/qemu/`). It
cannot check Wi-Fi, a real radio dropping out, or a device running for an hour.
This checklist covers those, by hand, on real boards, before each release tag.

Automate any of it only after it has been done by hand twice and has found
something worth catching.

## Boards

Every board we have, on the newest ESP-IDF in CI (6.0). At least one board on
the oldest (5.5). Today that means a XIAO ESP32-S3, ESP32-C3 and ESP32-C6. The
plain ESP32 runs only in QEMU (CI).

## Setup

1. Start the servers: `cd example && make nats-up`. The TLS server (port 4224)
   has its own JetStream store, so create the stream, consumer and bucket the
   example uses there. Every `nats` command below runs from `example/` with
   these set:
   ```bash
   export NATS_URL=tls://localhost:4224 NATS_CA=docker/certs/ca-cert.pem
   nats stream add TEST_STREAM --subjects "test.js.>" --storage memory --defaults
   nats consumer add TEST_STREAM test_consumer --pull --ack explicit --defaults
   nats kv add test_config --storage memory
   ```
   The server certificate must name the host's LAN address
   (`docker/scripts/generate-certs.sh`, `[alt_names]`).
2. In `example/main/main.cpp`, set the Wi-Fi credentials, `NATS_SERVER` to the
   host's LAN address, `NATS_USE_TLS 1`, and paste the CA certificate.
3. Build, flash and monitor: `make flash-monitor`.

## Checklist

1. **Everything in the example passes.** The summary at the end says
   `ALL TESTS PASSED`: pub/sub over TLS on Wi-Fi, request/reply, headers, a
   service, JetStream, Key-Value, reconnection, and TLS to `demo.nats.io`
   with the certificate bundle. The last needs the board to reach the
   internet; it is the only check of the bundle accepting a public CA.
   It fails as it stands, on every board we have: the handshake outlasts the
   server's `tls.timeout`, which demo.nats.io leaves at the 2-second default.
   A `TLS upgrade successful` line is the bundle check passing; the failure
   after it is the timeout, and the README's "The server's TLS timeout" says
   why. Count step 1 as passed when that line is there and the other eleven
   tests pass.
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

## Tagging

Once the checklist has passed:

1. Set the version in both places: `version:` in `idf_component.yml` and
   `NATS_CLIENT_VERSION` in `include/espidf_nats/config.h`.
2. In `CHANGELOG.md`, replace "(unreleased)" with the date.
3. Add the results rows below, and the boards to the README's "Checked by".
4. Commit, wait for CI to pass, then tag `vX.Y.Z` and push the tag.
5. Make a GitHub release from the tag, with that version's `CHANGELOG.md`
   section as its notes.

## Results

One row per board, per release. When a feature has passed here, put the board
and ESP-IDF version in its README row under "Checked by".

| Release | Date | Board | ESP-IDF | By | 1 | 2 | 3 | 4: heap at 5 / 60 min | Notes |
|---|---|---|---|---|---|---|---|---|---|
| 2.0.0 | 2026-12-08 | XIAO ESP32-S3 | 6.0.3 | Brian | 11/12 | pass | — | — | The public-CA check fails on the server's handshake budget, not the bundle. `nats micro ls` missed this board; `nats micro stats` showed it serving. |
| 2.0.0 | 2026-12-08 | ESP32-C6-DevKitC-1 | 6.0.3 | Brian | 11/12 | pass | pass | 279464 → 279584 over 24 min, 49 samples | Step 3 by blocking the board at the access point. Step 4 as three outage cycles rather than an idle hour: heap flat across three TLS re-handshakes and the 24 minutes around them, minimum 222252 unmoved throughout. |

2.0.1 changed only documentation, the manifest and the version string the
client reports in CONNECT, so the hardware checklist was not run again: the
2.0.0 rows stand for it.

3.0.2 was tagged without the checklist, for the same reason as 3.0.1. It changes
only when TLS starts. On the KinCony F8, inside the same application, the board
refused a server with another CA, another name, an expired certificate, no TLS,
or an INFO with `tls_required` taken out, and it synced from a good one.

3.0.1 was tagged without the checklist: still no Docker on the machine it was
released from. It changes how the client reads its socket. That was checked on
a KinCony F8 (ESP32-S3, ESP-IDF 6.0.3) over Wi-Fi, inside another application:
a `kv_mirror` of 2,022 keys gave the same checksum whole and cut at random
bytes, over TCP and TLS (certificate not verified), and survived three dropped
links. Steps 2 to 4 were not run, so the 2.1.0 gap still stands.

3.0.0 was tagged without the checklist too, for the same reason. It changes
only where Ed25519, SHA-256 and base64 come from; CI checks each against
known answers (host tests) and the QEMU suite signs in with NKeys and
`.creds` on both ESP-IDF lines. The 2.1.0 gap stands: run the checklist
before the next release.

2.1.0 was tagged without the checklist: the machine it was released from had
no Docker for the test servers. CI's QEMU suite passed on both ESP-IDF lines.
Everything new in 2.1.0 (Object Store, OTA, the consumers, the KV writes, NKey
seed creation) has therefore not run on a board with this checklist; run it
before the next release and add the rows here.

2.0.0 ran on ESP-IDF 6.0 only: 5.5 is not installed on the bench, so the
"at least one board on the oldest" rule went unmet. CI builds and runs the
protocol suite on both lines, so what is untested is 5.5 on real silicon with
real Wi-Fi. No C3 was on the bench either.
