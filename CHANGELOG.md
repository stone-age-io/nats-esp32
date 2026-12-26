# Changelog

## 3.0.2 (2026-12-25)

A security fix for TLS. Update if you use
`tls_config`. The API is unchanged. The board checklist was not run for this
release; [RELEASING.md](RELEASING.md) says what was.

### Security

- **TLS cannot be stripped from a connection.** The client started TLS only if
  the server's INFO asked for it. INFO is plain text, so someone between the two
  could take that out, and the client went on without TLS: it sent its
  credentials and its messages in the clear. With `tls_config.enabled` it now
  always starts TLS. A client set to use TLS against a server without it used to
  connect in plain text, and no longer connects. WebSocket (`wss://`) was not
  affected.

## 3.0.1 (2026-12-25)

Faster receiving. The API is unchanged. The board checklist was not run for
this release; [RELEASING.md](RELEASING.md) says what was.

### Changed

- **Messages are read in blocks, not a byte at a time.** Every character of a
  protocol line took a system call. On an ESP32-S3 over WiFi, a `kv_mirror`
  of 2,022 keys now takes 3.6 s instead of 14.4 s, of which 3.2 s is the
  application's. The buffer adds 1 KB to each `NATS` object: keep one off a
  task's stack. WebSocket connections had a buffer already.
- **A server that sends anything between its INFO and the TLS handshake is
  refused.** Those bytes are not protected by TLS.

### Documentation

The README's API section shows the 3.0.0 API:
`std::function` callbacks, `nats_msg_t` with its headers and status, the TLS
argument and the server-list constructor, `set_creds()`, and the blocking
`request()`. The fork notice no longer headlines 2.0.0, the README says the
board checklist was not run for 2.1.0, 3.0.0 or 3.0.1, and the KV example keeps
secrets out of a bucket.

## 3.0.0 (2026-12-13)

No libsodium. nats-esp32 now links into any ESP-IDF project, whatever
crypto library that project brings: an ESPHome build with an encrypted
`api:` (which brings `esphome/libsodium`) failed with "esphome__libsodium and
espressif__libsodium are both added as project_managed_components".

### Upgrading from 2.1

- **`espressif/libsodium` is no longer a dependency, so `sodium.h` no longer
  comes with this component.** It was public: whoever included
  `nats_client.h` got `sodium.h` too. Code that calls libsodium itself must
  now add it to its own manifest (`idf.py add-dependency espressif/libsodium`).
  Nothing else changes: the API, the signatures and the seeds are the same
  bytes as before.

### Changed

- **Ed25519 is a vendored Monocypher 4.0.2** (BSD-2-Clause or CC0), in
  `src/monocypher/`, compiled as C++ in the namespace `nats_ed25519`, so it
  links next to libsodium or another Monocypher. nkeys.h calls
  `nats_ed25519_public_key()` and `nats_ed25519_sign()` (`ed25519.h`). The
  component is no longer header-only: it has two small source files. Signatures are checked in
  `tests/host/test_nkeys.cpp` against the RFC 8032 vectors, against Go's
  nkeys, and against libsodium for 1000 random seeds and messages.
- **`create_user_seed()` takes its bytes from `esp_fill_random()`**, which is
  what libsodium did on ESP-IDF. The component now requires `esp_hw_support`.
- **The Object Store's SHA-256 is mbedTLS** (PSA on mbedTLS 4), which ESP-IDF
  runs on the chip's SHA engine, and its URL-safe base64 is in `object.h`.

### Added

- **`NATSSha256` (`sha256.h`)**: SHA-256 on mbedTLS 3 or 4, for code that
  used libsodium's `crypto_hash_sha256_*` through this component, such as
  checking an `obj_get()` download as it comes.

## 2.1.0 (2026-12-12)

New since 2.0.1: Object Store reads and firmware updates over NATS, ordered
and endless pull consumers, a mirrored KV bucket, conditional KV writes, NKey
seeds made on the device, and a round of fixes. The board checklist in
`RELEASING.md` was not run for this release; CI's QEMU suite was.

### Added

- **`NATSNKeys::create_user_seed()` makes a user NKey seed on the device**, as
  `nk -gen user` does: 32 random bytes from libsodium, encoded. Its public key
  is `NATSNKeys::public_key()`. A device that holds its own key sends only the
  public key to whoever signs its JWT, and the seed never leaves it.
  **`encode_user_seed()`** encodes 32 bytes the caller already has, and
  `NATSNKeys::KEY_BUF_SIZE` (59) holds either result. Tested against Go's
  `nkeys` in `tests/host/test_nkeys.cpp`. On ESP-IDF the bytes come from
  `esp_random()`: make a key after Wi-Fi or Bluetooth is up.

- **`kv_create()` and `kv_update()` write only if no one else did.**
  `kv_create` puts a value only if the key has none (never set, deleted or
  purged); `kv_update` only if the key's last revision is the one given. A
  write that lost the race gets an error ack whose
  `NATSParsers::api_err_code()` is `NATS_JS_ERR_WRONG_LAST_SEQUENCE`.
- **`kv_purge()`** deletes a key and its history, which `kv_delete` keeps.
- **`kv_put_binary()`**, for values that may hold NUL bytes. `kv_put` stops at
  the first one.
- **`jetstream_publish_with_headers()`**: binary data and any headers, such as
  the `Nats-Expected-*` checks the server makes before it stores a message.
  **`publish_binary_with_headers()`** is the same for core NATS.
- **`jetstream_term()`** (never redeliver) and **`jetstream_in_progress()`**
  (restart the AckWait of a message still being worked on).
- **`NATSParsers::api_err_code()`**: the `err_code` of a JetStream error, which
  names it more exactly than `code`.

- **`obj_get()` reads an Object Store object**, as nats.go's `Get()` does:
  its info, following a link, then its chunks in order to a callback, then a
  check of the chunk count, size and SHA-256 digest. Chunks must be no bigger
  than `NATS_OBJ_MAX_CHUNK` (32 KB; upload with `--chunk-size 16384`): a
  bigger one is refused by the server and ends the read with
  `NATS_OBJ_CHUNK_TOO_BIG`, the connection kept. A reconnect mid-way carries
  on; an object replaced mid-way ends it with `NATS_OBJ_CHANGED`.
- **`example/ota`**: a device that updates itself when a KV key names a new
  version, with rollback, built by CI for every target.
- **`ota.h`: `nats_ota_update()`** writes an object into the next OTA
  partition as it downloads, checks the image with `esp_ota_end`, and makes it
  the boot partition. The component now requires `app_update`.
- **An ordered consumer whose pending messages are purged** while it catches
  up (a whole pull goes by without them) makes a new consumer, which says it
  has caught up, instead of waiting for messages that will not come.
- **`consume()` pulls from a durable consumer without end**, as nats.go's
  `Consume()` does: up to `batch` messages asked for, more when half have
  come, expired pulls renewed, and a fresh pull after a reconnect, a silent
  pull or an error, so a consumer made again is picked up. The handler acks
  each message. `consume_stop()` ends it.
- **`ordered_consume()` reads a stream in order**, as nats.go's ordered
  consumer does: each message once, with its stream sequence, across
  reconnects, gaps and silent pulls, by making a new consumer after the last
  sequence delivered. It is a pull consumer, as nats.go's is, so the device
  says how many messages it takes at a time. It starts at all, the last, new
  messages, the last per subject, or after a saved sequence.
  `ordered_consume_stop()` ends it.
- **`kv_mirror()` keeps a copy of a bucket in step**, as nats.go's `WatchAll`
  does: every key's current entry, delete markers included, then each change,
  as a `nats_kv_entry_t` (key, `NATS_KV_PUT`/`DEL`/`PURGE`, value, revision).
  `kv_watch` is a plain subscription and never sees a delete made while the
  device was offline; a mirror is an ordered consumer of the bucket's stream,
  so it does. `on_synced` says when it has caught up. It can start after a
  saved revision, to get only the changes since. `kv_mirror_stop()` ends it.

### Fixed

- **A service's `started` said 1970** on a device whose clock was not set, and
  stayed wrong when SNTP set the clock after `start()`. STATS now works it out
  from the wall clock less the time the service has been up, so a later sync
  corrects it. With the clock never set, `started` is `0001-01-01T00:00:00Z`,
  which the micro clients read as unknown.
- **Setting the wall clock upset the client's timers.** Timeouts, connect
  waits, the reconnect delay and endpoint processing times read the wall
  clock, so SNTP's first sync, which jumps it decades, ended waiting requests
  at once. They now count time since boot (`CLOCK_MONOTONIC`).
  `nats_connection_metrics_t.last_connect_time` is now milliseconds since boot.
- **Two tasks publishing at once could corrupt the stream.** `publish()` and
  `publish_binary()` wrote the PUB line and its payload as two writes, so
  another task's PUB, a service reply or a PONG could land between them and
  the server dropped the connection. They now send one buffer in one write,
  as HPUB already did.
- **A password with `"`, `\` or a control character could not log in.** The
  escaping checked the wrong index and called a correct credential
  truncated, so no CONNECT was sent. The auth token is now escaped too. When
  no CONNECT can be built, the client closes the connection with
  `NATS_ERR_INVALID_CONFIG` instead of sending PING and reading the server's
  refusal as a bad credential.
- **The offline buffer was not locked.** Publishing from two tasks while
  disconnected, or during the replay after a reconnect, could corrupt it.
- **`publishf()` and `publish_fmt()` crashed on empty output**, publishing and
  freeing an unset pointer. They now publish an empty message.
- **A server list with a refused entry could start past its end.** The
  constructor picked the first server from the count it was given, not the
  servers it kept, and cleared the error validation had set. `connect()` with
  no server left returns false with `NATS_ERR_INVALID_CONFIG`.
- **Subjects with `/`, `=` and other legal characters were refused**, so a KV
  key like `wifi/ssid` could not be put or got: the publish was dropped and
  the caller saw only a timeout. Any character but whitespace and control
  characters is now allowed, as the server allows.
- **A fetch that got fewer messages than its batch never ended.** Its first
  message stopped the timeout, so the subscription stayed until
  `NATS_MAX_SUBSCRIPTIONS`; polling with a fetch used them all up. A fetch
  now ends at its last message, at a 404 or 408 status, or at the timeout,
  when `on_timeout` runs even if some messages came. Idle heartbeats (status
  100) are no longer passed to the callback. The same holds for any
  `request_with_timeout` that wants several replies.
- **A late reply could answer the next request.** A request that timed out
  freed its sid, the next request took it at once, and a reply already on its
  way to the first was delivered to the second. A freed sid is now given out
  again only once 32 others are free behind it (`NATS_SID_REUSE_DELAY`).
- **A link that died mid-message blocked the client for good.** TCP and TLS
  reads and writes had no time limit, so the client task waited in `recv`
  forever and PINGs never ran. They now give up after `NATS_IO_TIMEOUT_MS`
  (10 s), and the client reconnects.
- **A JWT over about 1.9 KB could not log in**: CONNECT was built in a fixed
  2 KB buffer. The buffer is now sized to the credentials. (The server's own
  limit on a control line, 4 KB by default, still applies.)
- **The WebSocket receive buffer overwrote unread data when full**, which
  corrupted the stream. Received data now waits for room, holding the server
  back as TCP would; after `NATS_IO_TIMEOUT_MS` with no room, the connection
  is closed.
- **A message over the client's size limits threw the stream out of step.**
  Its payload was left to be read as protocol lines. It is now read past and
  dropped, and the connection stays up. A MSG line that does not parse closes
  the connection with `NATS_ERR_PROTOCOL_ERROR`.
- **Adding a service endpoint after `start()` from another task could crash**:
  the client task reads the endpoint list while it grew. `NATSService` now
  locks it.
- **A failed write on an application task closed the connection there**,
  while the client task could be reading the socket, TLS context or
  WebSocket buffer being freed, and `on_disconnect` ran on that task. Now
  only the client task closes the connection: the other task marks it
  broken, and publishes are buffered until the client task has closed it
  and reconnected.
- **Over WebSocket, closing the connection could free the WebSocket client
  while another task was sending on it.** Sends through the transport took
  no lock, and a failed read destroyed the client from inside the read. Now
  sends hold the same lock as the close, as they do over TCP and TLS, and a
  failed read only marks the transport down: the client task then closes
  it under that lock. A close that finds a send in progress waits for it,
  up to its write timeout (`NATS_WEBSOCKET_SEND_TIMEOUT_MS`).
- **A reconnect could hang the client task.** A send that failed on another
  task marked the connection broken after it released the lock, so the mark
  could land once the client task had already closed and reconnected. On
  the new connection, replaying the offline buffer then put each message
  straight back into the buffer, forever. The mark is now set and cleared
  under the lock, and the replay stops when the connection is broken.
- The header comment in `espidf_nats.h` listed a drain, which the client does
  not have.

### Changed

- **`subscribe()` works before `connect()` and while disconnected.** It used
  to fail with `NATS_ERR_NOT_CONNECTED`; the subscription is now kept and
  sent on connecting, as every subscription is after a reconnect.

## 2.0.1 (2026-12-09)

Documentation and packaging only. Apart from the version string it reports in
CONNECT, the client behaves exactly as 2.0.0 does. 2.0.0 was never published
to the ESP-IDF Component Registry, so this is the first version the registry
carries.

### Fixed

- **The manifest asked for ESP-IDF >= 4.4**, which the component has never been
  built or tested on. It now asks for >= 5.5, the oldest line CI covers, so
  the registry refuses an install that could not work.
- **The README still announced 2.0 as unreleased**, and its version history
  still said "in progress", after the tag was out.

## 2.0.0 (2026-12-08)

The first release of this fork, from debsahu/espidf-nats v1.4.0. It changes
the API and removes the admin APIs: read "Upgrading from 1.4" first. The
README's feature table says which test checks each feature.

### Upgrading from 1.4

- **The client runs its own task.** `process()` is no longer public: call
  `connect()` once, and the task reads, sends PINGs and reconnects by itself.
  `connect(timeout_ms)` waits up to 15 s by default; `connect(0)` returns at once
  and `on_connect` says when the client is up. `set_task_config()` sets the
  stack, priority and core. `connect_async()` is gone.
- **Callbacks run on the client's task.** Keep them short, and hand longer work
  to another task. A message's pointers are valid only until the callback
  returns.
- **Callbacks are `std::function`**, so a lambda can capture state and a member
  function can be bound. `connect_cb` is gone.
- **`on_disconnect` and `on_error` take arguments.** `on_disconnect(reason,
  text)` gets `NATS_DISCONNECT_NETWORK`, `_SERVER_ERROR`, `_AUTH`, `_STALE` or
  `_CLOSED`. `on_error(code, text)` gets the server's text.
- **`request()` blocks.** It returns the reply, `NATS_ERR_TIMEOUT` or
  `NATS_ERR_NO_RESPONDERS`, and from a callback it returns
  `NATS_ERR_ON_CLIENT_TASK`. For the old callback form, use
  `request_with_timeout()`.
- **The admin APIs are gone.** An admin creates streams, consumers and
  buckets, for example with the `nats` CLI, not the device. Removed:
  - stream create, delete and info;
  - consumer create, delete, pause and resume, and ordered consumers;
  - `jetstream_pull` and `jetstream_account_info`;
  - `jetstream_direct_get` and `jetstream_direct_get_last`;
  - `kv_create_bucket`, `kv_keys`, `kv_history` and `kv_purge`;
  - the Object Store, all of it;
  - `drain()`: call `flush()` then `disconnect()`.
- **`kv_get` is a direct get.** It requests
  `$JS.API.DIRECT.GET.KV_<bucket>.$KV.<bucket>.<key>`, so a role can allow one
  device only its own keys. The bucket must allow direct gets, as `nats` and
  nats.go create buckets by default. The reply is the value; a missing key is
  status 404.
- **TLS with no CA and no certificate bundle is refused**, unless
  `skip_cert_verification` is set: `connect()` returns false with
  `NATS_ERR_INVALID_CONFIG`. In 1.4 it connected without checking the server,
  and `create_websocket_uri("wss://...")` with no TLS config turned the check
  off itself. Give it a CA or the bundle.
- **The client copies the strings it keeps** (host names, user, password, TLS
  PEMs), so the caller may free its own right after the constructor.

### Added

- **`.creds` files.** `set_creds()` takes the file the server issues (JWT and
  NKey seed) and signs on the device, with no signing code of your own.
  `set_auth()` takes a bare NKey seed the same way. Either one replaces the
  credential after the server revokes or expires it.
- **Services.** `NATSService` implements the NATS micro protocol: `$SRV` PING,
  INFO and STATS; endpoints, groups and metadata; error replies.
- **`set_inbox_prefix()`**, so each device can be allowed only its own replies.
- **`set_jetstream_domain()`** for KV and JetStream on a leaf node or the hub.
- **`NATSHeaders`** to build headers for publishing and read received ones.
- **`set_ping_interval()`**: a dead link is noticed and reconnected.
- **Full jitter on the reconnect backoff**, so a fleet does not reconnect in
  lockstep.

### Fixed

- **mTLS.** The client certificate was never attached (upstream PR #26).
- **A socket leaked on each failed TLS upgrade**, until every socket in the
  firmware failed (upstream PR #28).
- **A permissions violation no longer disconnects.** It went into a reconnect
  loop; now it is reported and the connection stays up.
- **No responders (503) is its own outcome.** It used to look like an empty
  reply.
- **The certificate bundle is used.** It was accepted, never attached, and the
  server went unchecked.
- **Data mbedTLS had already decrypted is read at once.** It used to wait for
  the next packet.
- **`connect()` succeeds only after the server accepts CONNECT.** A wrong
  password used to look connected.
- **`get_metrics().reconnections` counts.** It stayed at zero.
- **`jetstream_ack_delay()` sends `-NAK`.** The server ignored `+NAK`.
- **`wss://` checks the certificate against `server_name`.**
- **A message with headers and a reply is received.** A KV delete marker
  arrives this way, and was dropped.
- **A request frees its subscription.** One request every 30 s used to use up
  `NATS_MAX_SUBSCRIPTIONS` in about 8.5 hours.
- **A message for a freed subscription is read and discarded.** Its payload
  used to be parsed as protocol lines.
- **ESP-IDF 5.x builds.** They failed on `cJSON.h`.

### Compatibility

ESP-IDF 5.5 and 6.0 (mbedTLS 3.x and 4.x), built for ESP32, ESP32-C3, ESP32-S3
and ESP32-C6. The QEMU tests run every feature against a real `nats-server` on
both ESP-IDF lines. Real boards are checked by `RELEASING.md`.
