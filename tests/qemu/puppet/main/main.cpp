// The puppet: does what the Go tests in tests/qemu tell it to over the serial
// console, and prints what happened. It never retries or fixes anything up:
// if the client misbehaves, the puppet reports exactly that and Go decides.
//
// Commands, one per line, fields separated by spaces. Anything that can hold
// spaces or binary is base64.
//
//   connect <host> <port> [user=<b64>] [pass=<b64>] [ca=<b64 pem>]
//           [cert=<b64 pem>] [key=<b64 pem>] [name=<tls server name>]
//           [bundle=1] [insecure=1] [ping=<ms>] [inbox=<prefix>] [domain=<js domain>]
//           [creds=<b64 .creds file>] [seed=<b64 nkey seed>]
//           [ws=1]   (WebSocket, path /nats; with ca= or insecure=1, wss)
//           [token=<b64>] [alt=<port>] (a second server, same host: failover)
//           [more=<port>,<port>...]   (more servers, same host; 0 is refused)
//           [dns=<ip>]   (the resolver for a hostname in <host>)
//           [presub=<subject>]   (subscribed before connect(): a msg event each)
//   disconnect                          (stays closed: no reconnect)
//   setcreds <b64 .creds file>          replace the credential while running
//   kvget <bucket> <key> <timeout ms>   -> @ok, then a reply, noresponders or timeout event
//   service <name> <version>            -> @ok <id>: endpoints echo, fail, and grp.ping
//   svcgrow <n>                         another task adds endpoints e0..e<n-1> (echo) to it
//   settime <unix seconds>              set the wall clock, as SNTP would
//   sub <subject>                       -> @ok <sid>
//   pub <subject> <b64 data>
//   hpub <subject> <header name> <b64 header value> <b64 data>
//   pubburst <subject> <n>              two tasks publish n messages each, at once
//   pubempty <subject>                  publishf(subject, "%s", "")
//   request <subject> <b64 data> <timeout ms>   (async: @ok, then an event)
//   brequest <subject> <b64 data> <timeout ms>  (blocking, from this task)
//                                       -> @ok <b64 data>  or  @err <error name>
//   subreq <subject> <request subject>  on each message, a blocking request from
//                                       the callback -> @event subreq <error name>
//   flush                               (PING/PONG with the server)
//   metrics                             -> @ok sent=<n> received=<n> reconnections=<n>
//   jspub <subject> <b64 data> <msg id or ->  -> @ok, then a reply (the ack) or timeout event
//   fetch <stream> <consumer> <batch> <timeout ms> [hb=<ms>]
//                                       -> @ok, then a msg event each (idle heartbeats every hb ms)
//   ack|nak <ack subject>               (a fetched message's reply subject)
//   nakdelay <ack subject> <ms>
//   term|wpi <ack subject>
//   kvput <bucket> <key> <b64 value>    -> @ok, then a reply (the ack) or timeout event
//   jshpub <subject> <header name> <b64 header value> <b64 data>
//                                       binary, with one header -> @ok, then a reply or timeout event
//   kvdel <bucket> <key>                -> @ok, then a reply (the ack) or timeout event
//   kvputbin <bucket> <key> <b64 value> kv_put_binary -> @ok, then a reply or timeout event
//   kvcreate <bucket> <key> <b64 value> -> @ok, then a reply or timeout event
//   kvupdate <bucket> <key> <b64 value> <revision>
//                                       -> @ok, then a reply or timeout event
//   kvpurge <bucket> <key>              -> @ok, then a reply or timeout event
//   kvwatch <bucket> <key pattern>      -> @ok <sid>, then a msg event per change
//   kvmirror <bucket> <key pattern> [after revision]
//                                       -> @ok <id>, then a kv event per entry, synced when caught up
//   kvmirrorstop <id>
//   oconsume <stream> <filter or -> all|last|new|lastper [start after]
//                                       -> @ok <id>, then an omsg event per message, synced when caught up
//   oconsumestop <id>
//   consume <stream> <consumer> [batch] -> @ok <id>, then a msg event each
//   consumestop <id>
//   objget <bucket> <b64 name> [cancelat=<n>] [skip=1]
//                                       -> @ok, then objinfo, an objchunk per chunk, and objdone
//   ota <bucket> <b64 name>             -> @ok, then an ota event
//   stat                                -> @ok heap_free=<n> sockets=<n>
//
// Replies (lines starting with @, everything else is log output):
//   @ready                              boot finished, network up
//   @ok [...]  /  @err <reason>         one per command
//   @event connected
//   @event disconnected <reason> <b64 server text or ->
//   @event error <code name> <b64 server text or ->
//   @event noresponders
//   @event msg <sid> <subject> <reply or -> <b64 data>
//   @event reply <b64 data> <b64 headers or ->
//   @event timeout
//   @event kv <key> PUT|DEL|PURGE <b64 value> <revision>
//   @event omsg <subject> <stream seq> <b64 data>
//   @event objinfo <size> <chunks>
//   @event objchunk <n>                 (the nth chunk came)
//   @event objdone <result> <bytes> <hex SHA-256 of the bytes on_chunk got>
//   @event ota <result> <esp_err name> <b64 why or -> <boot partition label>
//   @event synced

// Short pulls, so the tests see them expire and the next one go out.
#define NATS_PULL_EXPIRES_MS 5000UL
#define NATS_PULL_HEARTBEAT_MS 2000UL

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#include "driver/uart.h"
#include "driver/uart_vfs.h"
#include "esp_crt_bundle.h"
#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "espidf_nats.h"
#include "espidf_nats/service.h"
#include "espidf_nats/ota.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/sockets.h"
#include "mbedtls/base64.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"

static const size_t LINE_MAX_LEN = 12288;

static QueueHandle_t lines;  // char* lines from the serial reader task
static NATS* nats = NULL;
static NATSService* svc = NULL;

// Decoded connect options. They are overwritten and freed as soon as the
// client is constructed: the client must have copied what it keeps (2.5).
static char* opt_host = NULL;
static char* opt_user = NULL;
static char* opt_pass = NULL;
static char* opt_ca = NULL;
static char* opt_cert = NULL;
static char* opt_key = NULL;
static char* opt_name = NULL;
static char* opt_creds = NULL;
static char* opt_seed = NULL;
static char* opt_token = NULL;

// ---------- output ----------

// One protocol line, written whole. The command task and the client task
// both print: two separate writes, text then newline, let another task's
// line in between, and the harness then read "@ok@event reply ..." as one.
static SemaphoreHandle_t out_lock = NULL;  // made first thing in app_main
static void out(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    char* line = (char*)malloc(n + 2);
    if (line == NULL) return;
    va_start(ap, fmt);
    vsnprintf(line, n + 1, fmt, ap);
    va_end(ap);
    line[n] = '\n';
    line[n + 1] = '\0';
    xSemaphoreTake(out_lock, portMAX_DELAY);
    fputs(line, stdout);
    fflush(stdout);
    xSemaphoreGive(out_lock);
    free(line);
}

// base64 of n bytes, or "-" for none. Caller frees.
static char* b64(const char* data, size_t n) {
    if (data == NULL || n == 0) return strdup("-");
    size_t olen = 0;
    mbedtls_base64_encode(NULL, 0, &olen, (const unsigned char*)data, n);
    char* buf = (char*)malloc(olen + 1);
    mbedtls_base64_encode((unsigned char*)buf, olen + 1, &olen, (const unsigned char*)data, n);
    buf[olen] = '\0';
    return buf;
}

// Decoded base64 as a NUL-terminated string (PEM parsers need the NUL), or
// NULL if it does not decode. *len, if given, gets the decoded length, which
// may hold NULs. Caller frees.
static char* unb64(const char* in, size_t* len = NULL) {
    size_t olen = 0;
    size_t inlen = strlen(in);
    mbedtls_base64_decode(NULL, 0, &olen, (const unsigned char*)in, inlen);
    char* buf = (char*)malloc(olen + 1);
    if (mbedtls_base64_decode((unsigned char*)buf, olen + 1, &olen, (const unsigned char*)in, inlen) != 0) {
        free(buf);
        return NULL;
    }
    buf[olen] = '\0';
    if (len != NULL) *len = olen;
    return buf;
}

// ---------- client callbacks ----------

static void on_connect() { out("@event connected"); }
static void on_disconnect(nats_disconnect_reason_t reason, const char* text) {
    char* text64 = b64(text, strlen(text));
    out("@event disconnected %s %s", NATS::disconnect_reason_string(reason), text64);
    free(text64);
}
static void on_error(nats_error_code_t code, const char* text) {
    char* text64 = b64(text, strlen(text));
    out("@event error %s %s", nats->error_string(code), text64);
    free(text64);
}

static void on_msg(nats_msg_t m) {
    char* data = b64(m.data, m.size);
    out("@event msg %d %s %s %s", m.sid, m.subject,
        (m.reply && m.reply[0]) ? m.reply : "-", data);
    free(data);
}

static void on_reply(nats_msg_t m) {
    if (m.status == 503) {
        out("@event noresponders");
        return;
    }
    char* data = b64(m.data, m.size);
    char* hdr = b64(m.headers, m.header_size);
    out("@event reply %s %s", data, hdr);
    free(data);
    free(hdr);
}

static void on_timeout() { out("@event timeout"); }

// ---------- commands ----------

static int open_sockets() {
    int n = 0;
    for (int fd = LWIP_SOCKET_OFFSET; fd < LWIP_SOCKET_OFFSET + CONFIG_LWIP_MAX_SOCKETS; fd++) {
        if (fcntl(fd, F_GETFL, 0) >= 0) n++;
    }
    return n;
}

static void replace(char** slot, char* value) {
    if (*slot != NULL) {
        memset(*slot, 0xA5, strlen(*slot));  // so a kept pointer reads garbage
        free(*slot);
    }
    *slot = value;
}

static void cmd_connect(char* args) {
    char* host = strtok(args, " ");
    char* port = strtok(NULL, " ");
    if (host == NULL || port == NULL) {
        out("@err usage");
        return;
    }
    replace(&opt_host, strdup(host));
    nats_tls_config_t tls = {};
    bool use_tls = false;
    bool use_ws = false;
    const char* uri_scheme = NULL;  // uri=ws or uri=wss: create_websocket_uri
    int alt_port = 0;
    const char* more = NULL;  // more=<port>,<port>...: points into args
    unsigned long ping_ms = 0;
    const char* inbox = NULL;  // points into args, used before this returns
    const char* domain = NULL;
    const char* presub = NULL;  // subscribed before connect()
    replace(&opt_user, NULL);
    replace(&opt_pass, NULL);
    replace(&opt_ca, NULL);
    replace(&opt_cert, NULL);
    replace(&opt_key, NULL);
    replace(&opt_name, NULL);

    for (char* tok; (tok = strtok(NULL, " ")) != NULL;) {
        char* eq = strchr(tok, '=');
        if (eq == NULL) {
            out("@err bad option %s", tok);
            return;
        }
        *eq = '\0';
        const char* k = tok;
        const char* v = eq + 1;
        if (strcmp(k, "user") == 0) replace(&opt_user, unb64(v));
        else if (strcmp(k, "pass") == 0) replace(&opt_pass, unb64(v));
        else if (strcmp(k, "ca") == 0) { replace(&opt_ca, unb64(v)); use_tls = true; }
        else if (strcmp(k, "cert") == 0) replace(&opt_cert, unb64(v));
        else if (strcmp(k, "key") == 0) replace(&opt_key, unb64(v));
        else if (strcmp(k, "name") == 0) replace(&opt_name, strdup(v));
        else if (strcmp(k, "bundle") == 0) { tls.crt_bundle_attach = (void*)esp_crt_bundle_attach; use_tls = true; }
        else if (strcmp(k, "insecure") == 0) { tls.skip_cert_verification = true; use_tls = true; }
        else if (strcmp(k, "ping") == 0) ping_ms = strtoul(v, NULL, 10);
        else if (strcmp(k, "inbox") == 0) inbox = v;
        else if (strcmp(k, "domain") == 0) domain = v;
        else if (strcmp(k, "creds") == 0) replace(&opt_creds, unb64(v));
        else if (strcmp(k, "seed") == 0) replace(&opt_seed, unb64(v));
        else if (strcmp(k, "ws") == 0) use_ws = true;
        else if (strcmp(k, "uri") == 0) uri_scheme = v;
        else if (strcmp(k, "token") == 0) replace(&opt_token, unb64(v));
        else if (strcmp(k, "alt") == 0) alt_port = atoi(v);
        else if (strcmp(k, "more") == 0) more = v;
        else if (strcmp(k, "presub") == 0) presub = v;
        else if (strcmp(k, "dns") == 0) {
            esp_netif_dns_info_t dns = {};
            dns.ip.type = ESP_IPADDR_TYPE_V4;
            dns.ip.u_addr.ip4.addr = esp_ip4addr_aton(v);
            esp_netif_set_dns_info(get_example_netif(), ESP_NETIF_DNS_MAIN, &dns);
        }
        else {
            out("@err unknown option %s", k);
            return;
        }
    }

    if (use_tls) {
        tls.enabled = true;
        if (opt_ca) { tls.ca_cert = opt_ca; tls.ca_cert_len = strlen(opt_ca) + 1; }
        if (opt_cert) { tls.client_cert = opt_cert; tls.client_cert_len = strlen(opt_cert) + 1; }
        if (opt_key) { tls.client_key = opt_key; tls.client_key_len = strlen(opt_key) + 1; }
        tls.server_name = opt_name;
    }

    if (svc != NULL) {  // it holds the old client
        delete svc;
        svc = NULL;
    }
    if (nats != NULL) {
        delete nats;
        nats = NULL;
    }
    if (uri_scheme != NULL) {
        char uri[128];
        snprintf(uri, sizeof(uri), "%s://%s:%s/nats", uri_scheme, opt_host, port);
        nats = NATS::create_websocket_uri(uri, opt_user, opt_pass, use_tls ? &tls : NULL);
    } else if (use_ws) {
        nats = NATS::create_websocket(opt_host, atoi(port), opt_user, opt_pass, use_tls ? &tls : NULL, "/nats");
    } else if (alt_port != 0 || more != NULL) {
        nats_server_t list[8];
        size_t n = 0;
        list[n++] = {opt_host, atoi(port), NATS_TRANSPORT_TCP, NULL};
        if (alt_port != 0) list[n++] = {opt_host, alt_port, NATS_TRANSPORT_TCP, NULL};
        if (more != NULL) {
            char* ports = strdup(more);
            char* save = NULL;
            for (char* p = strtok_r(ports, ",", &save); p != NULL && n < 8; p = strtok_r(NULL, ",", &save)) {
                list[n++] = {opt_host, atoi(p), NATS_TRANSPORT_TCP, NULL};
            }
            free(ports);
        }
        nats = new NATS(list, n, opt_user, opt_pass, use_tls ? &tls : NULL);
    } else {
        nats = new NATS(opt_host, atoi(port), opt_user, opt_pass, use_tls ? &tls : NULL);
    }
    replace(&opt_host, NULL);
    replace(&opt_user, NULL);
    replace(&opt_pass, NULL);
    replace(&opt_ca, NULL);
    replace(&opt_cert, NULL);
    replace(&opt_key, NULL);
    replace(&opt_name, NULL);
    tls = {};
    if (opt_creds != NULL && !nats->set_creds(opt_creds)) {
        out("@err creds");
        return;
    }
    if (opt_seed != NULL) {
        nats_auth_config_t a = {};
        a.method = NATS_AUTH_NKEY;
        a.nkey_seed = opt_seed;
        nats->set_auth(&a);
    }
    if (opt_token != NULL) {
        nats_auth_config_t a = {};
        a.method = NATS_AUTH_TOKEN;
        a.token = opt_token;
        nats->set_auth(&a);
    }
    replace(&opt_token, NULL);
    replace(&opt_creds, NULL);
    replace(&opt_seed, NULL);
    nats->on_connect = on_connect;
    nats->on_disconnect = on_disconnect;
    nats->on_error = on_error;
    if (ping_ms > 0) nats->set_ping_interval(ping_ms);
    if (domain != NULL && !nats->set_jetstream_domain(domain)) {
        out("@err domain");
        return;
    }
    if (inbox != NULL && !nats->set_inbox_prefix(inbox)) {
        out("@err inbox prefix");
        return;
    }
    if (presub != NULL && nats->subscribe(presub, on_msg) < 0) {
        out("@err presub %s", nats->last_error_string());
        return;
    }
    if (nats->connect()) {
        out("@ok");
    } else {
        out("@err connect %s", nats->last_error_string());
    }
}

static void cmd_sub(char* args) {
    char* subject = strtok(args, " ");
    if (nats == NULL || subject == NULL) { out("@err usage"); return; }
    int sid = nats->subscribe(subject, on_msg);
    if (sid < 0) out("@err subscribe %s", nats->last_error_string());
    else out("@ok %d", sid);
}

static void cmd_pub(char* args) {
    char* subject = strtok(args, " ");
    char* data64 = strtok(NULL, " ");
    if (nats == NULL || subject == NULL || data64 == NULL) { out("@err usage"); return; }
    char* data = unb64(data64);
    if (data == NULL) { out("@err base64"); return; }
    nats->publish(subject, data);
    free(data);
    out("@ok");
}

// pubburst: two tasks publish n messages each at once, "a<i>:" and "b<i>:"
// then i%64 x's, so the server sees two writers on one connection.
struct burst_t {
    const char* subject;
    int n;
    char tag;
    SemaphoreHandle_t done;
};

static void burst_task(void* arg) {
    burst_t* b = (burst_t*)arg;
    char buf[96];
    for (int i = 0; i < b->n; i++) {
        int len = snprintf(buf, sizeof(buf), "%c%d:", b->tag, i);
        int pad = i % 64;
        memset(buf + len, 'x', pad);
        buf[len + pad] = '\0';
        nats->publish(b->subject, buf);
    }
    xSemaphoreGive(b->done);
    vTaskDelete(NULL);
}

static void cmd_pubburst(char* args) {
    char* subject = strtok(args, " ");
    char* count = strtok(NULL, " ");
    if (nats == NULL || subject == NULL || count == NULL) { out("@err usage"); return; }
    SemaphoreHandle_t done = xSemaphoreCreateCounting(2, 0);
    burst_t a = {subject, atoi(count), 'a', done};
    burst_t b = {subject, atoi(count), 'b', done};
    xTaskCreate(burst_task, "burst_a", 4096, &a, 5, NULL);
    xTaskCreate(burst_task, "burst_b", 4096, &b, 5, NULL);
    xSemaphoreTake(done, portMAX_DELAY);
    xSemaphoreTake(done, portMAX_DELAY);
    vSemaphoreDelete(done);
    out("@ok");
}

static void cmd_hpub(char* args) {
    char* subject = strtok(args, " ");
    char* name = strtok(NULL, " ");
    char* value64 = strtok(NULL, " ");
    char* data64 = strtok(NULL, " ");
    if (nats == NULL || subject == NULL || name == NULL || value64 == NULL || data64 == NULL) { out("@err usage"); return; }
    char* value = unb64(value64);
    char* data = unb64(data64);
    NATSHeaders h;
    bool ok = value != NULL && data != NULL && h.add(name, value);
    if (ok) nats->publish_with_headers(subject, h.c_str(), data);
    free(value);
    free(data);
    if (ok) out("@ok");
    else out("@err header");
}

static void cmd_request(char* args) {
    char* subject = strtok(args, " ");
    char* data64 = strtok(NULL, " ");
    char* timeout = strtok(NULL, " ");
    if (nats == NULL || subject == NULL || data64 == NULL || timeout == NULL) { out("@err usage"); return; }
    char* data = unb64(data64);
    if (data == NULL) { out("@err base64"); return; }
    int sid = nats->request_with_timeout(subject, data, on_reply, strtoul(timeout, NULL, 10), on_timeout);
    free(data);
    if (sid < 0) out("@err request %s", nats->last_error_string());
    else out("@ok");
}

static void cmd_brequest(char* args) {
    char* subject = strtok(args, " ");
    char* data64 = strtok(NULL, " ");
    char* timeout = strtok(NULL, " ");
    if (nats == NULL || subject == NULL || data64 == NULL || timeout == NULL) { out("@err usage"); return; }
    char* data = unb64(data64);
    if (data == NULL) { out("@err base64"); return; }
    NATSReply reply;
    nats_error_code_t err = nats->request(subject, data, &reply, strtoul(timeout, NULL, 10));
    free(data);
    if (err != NATS_ERR_NONE) {
        out("@err %s", nats->error_string(err));
        return;
    }
    char* r64 = b64(reply.data.data(), reply.data.size());
    out("@ok %s", r64);
    free(r64);
}

static char subreq_subject[128];
static void cmd_subreq(char* args) {
    char* subject = strtok(args, " ");
    char* target = strtok(NULL, " ");
    if (nats == NULL || subject == NULL || target == NULL) { out("@err usage"); return; }
    snprintf(subreq_subject, sizeof(subreq_subject), "%s", target);
    int sid = nats->subscribe(subject, [](nats_msg_t) {
        nats_error_code_t err = nats->request(subreq_subject, "x", NULL, 1000);
        out("@event subreq %s", nats->error_string(err));
    });
    if (sid < 0) out("@err subscribe");
    else out("@ok %d", sid);
}

static void cmd_kvget(char* args) {
    char* bucket = strtok(args, " ");
    char* key = strtok(NULL, " ");
    char* timeout = strtok(NULL, " ");
    if (nats == NULL || bucket == NULL || key == NULL || timeout == NULL) { out("@err usage"); return; }
    if (nats->kv_get(bucket, key, on_reply, on_timeout, strtoul(timeout, NULL, 10)) < 0) out("@err kv_get %s", nats->last_error_string());
    else out("@ok");
}

static void cmd_jspub(char* args) {
    char* subject = strtok(args, " ");
    char* data64 = strtok(NULL, " ");
    char* id = strtok(NULL, " ");
    if (nats == NULL || subject == NULL || data64 == NULL || id == NULL) { out("@err usage"); return; }
    char* data = unb64(data64);
    if (data == NULL) { out("@err base64"); return; }
    int sid = nats->jetstream_publish(subject, data, on_reply, on_timeout, 5000, strcmp(id, "-") == 0 ? NULL : id);
    free(data);
    if (sid < 0) out("@err jspub %s", nats->last_error_string());
    else out("@ok");
}

static void cmd_fetch(char* args) {
    char* stream = strtok(args, " ");
    char* consumer = strtok(NULL, " ");
    char* batch = strtok(NULL, " ");
    char* timeout = strtok(NULL, " ");
    char* hb = strtok(NULL, " ");
    if (nats == NULL || stream == NULL || consumer == NULL || batch == NULL || timeout == NULL) { out("@err usage"); return; }
    unsigned long ms = strtoul(timeout, NULL, 10);
    jetstream_fetch_request_t req = {};
    req.batch = atoi(batch);
    req.expires = (int64_t)ms * 1000000LL;  // the server ends the pull when the client gives up
    if (hb != NULL && strncmp(hb, "hb=", 3) == 0) req.heartbeat = (int64_t)strtoul(hb + 3, NULL, 10) * 1000000LL;
    if (nats->jetstream_fetch(stream, consumer, &req, on_msg, on_timeout, ms) < 0) out("@err fetch %s", nats->last_error_string());
    else out("@ok");
}

static void cmd_kvput(char* args) {
    char* bucket = strtok(args, " ");
    char* key = strtok(NULL, " ");
    char* value64 = strtok(NULL, " ");
    if (nats == NULL || bucket == NULL || key == NULL || value64 == NULL) { out("@err usage"); return; }
    char* value = unb64(value64);
    if (value == NULL) { out("@err base64"); return; }
    int sid = nats->kv_put(bucket, key, value, on_reply, on_timeout, 5000);
    free(value);
    if (sid < 0) out("@err kvput %s", nats->last_error_string());
    else out("@ok");
}

static void cmd_kvdel(char* args) {
    char* bucket = strtok(args, " ");
    char* key = strtok(NULL, " ");
    if (nats == NULL || bucket == NULL || key == NULL) { out("@err usage"); return; }
    if (nats->kv_delete(bucket, key, on_reply, on_timeout, 5000) < 0) out("@err kvdel %s", nats->last_error_string());
    else out("@ok");
}

static void cmd_jshpub(char* args) {
    char* subject = strtok(args, " ");
    char* name = strtok(NULL, " ");
    char* value64 = strtok(NULL, " ");
    char* data64 = strtok(NULL, " ");
    if (nats == NULL || subject == NULL || name == NULL || value64 == NULL || data64 == NULL) { out("@err usage"); return; }
    size_t len = 0;
    char* value = unb64(value64);
    char* data = unb64(data64, &len);
    NATSHeaders h;
    bool ok = value != NULL && data != NULL && h.add(name, value);
    int sid = ok ? nats->jetstream_publish_with_headers(subject, h.c_str(), data, len, on_reply, on_timeout, 5000) : -1;
    free(value);
    free(data);
    if (!ok) out("@err header");
    else if (sid < 0) out("@err jshpub %s", nats->last_error_string());
    else out("@ok");
}

// kvputbin, kvcreate and kvupdate: a binary value, and for kvupdate a revision.
static void cmd_kvwrite(const char* kind, char* args) {
    char* bucket = strtok(args, " ");
    char* key = strtok(NULL, " ");
    char* value64 = strtok(NULL, " ");
    char* rev = strtok(NULL, " ");
    if (nats == NULL || bucket == NULL || key == NULL || value64 == NULL ||
        (strcmp(kind, "kvupdate") == 0 && rev == NULL)) { out("@err usage"); return; }
    size_t len = 0;
    char* value = unb64(value64, &len);
    if (value == NULL) { out("@err base64"); return; }
    int sid;
    if (strcmp(kind, "kvputbin") == 0) sid = nats->kv_put_binary(bucket, key, value, len, on_reply, on_timeout, 5000);
    else if (strcmp(kind, "kvcreate") == 0) sid = nats->kv_create(bucket, key, value, len, on_reply, on_timeout, 5000);
    else sid = nats->kv_update(bucket, key, value, len, strtoull(rev, NULL, 10), on_reply, on_timeout, 5000);
    free(value);
    if (sid < 0) out("@err %s %s", kind, nats->last_error_string());
    else out("@ok");
}

static void cmd_kvpurge(char* args) {
    char* bucket = strtok(args, " ");
    char* key = strtok(NULL, " ");
    if (nats == NULL || bucket == NULL || key == NULL) { out("@err usage"); return; }
    if (nats->kv_purge(bucket, key, on_reply, on_timeout, 5000) < 0) out("@err kvpurge %s", nats->last_error_string());
    else out("@ok");
}

static void cmd_kvwatch(char* args) {
    char* bucket = strtok(args, " ");
    char* pattern = strtok(NULL, " ");
    if (nats == NULL || bucket == NULL || pattern == NULL) { out("@err usage"); return; }
    int sid = nats->kv_watch(bucket, pattern, on_msg);
    if (sid < 0) out("@err kvwatch %s", nats->last_error_string());
    else out("@ok %d", sid);
}

static void cmd_kvmirror(char* args) {
    char* bucket = strtok(args, " ");
    char* pattern = strtok(NULL, " ");
    char* after = strtok(NULL, " ");
    if (nats == NULL || bucket == NULL || pattern == NULL) { out("@err usage"); return; }
    int id = nats->kv_mirror(bucket, pattern,
        [](const nats_kv_entry_t& e) {
            static const char* ops[] = {"PUT", "DEL", "PURGE"};
            char* v = b64(e.value, e.size);
            out("@event kv %s %s %s %llu", e.key, ops[e.op], v, (unsigned long long)e.revision);
            free(v);
        },
        []() { out("@event synced"); },
        after != NULL ? strtoull(after, NULL, 10) : 0);
    if (id < 0) out("@err kvmirror %s", nats->last_error_string());
    else out("@ok %d", id);
}

static void cmd_oconsume(char* args) {
    char* stream = strtok(args, " ");
    char* filter = strtok(NULL, " ");
    char* policy = strtok(NULL, " ");
    char* after = strtok(NULL, " ");
    if (nats == NULL || stream == NULL || filter == NULL || policy == NULL) { out("@err usage"); return; }
    nats_deliver_policy_t p;
    if (strcmp(policy, "all") == 0) p = NATS_DELIVER_ALL;
    else if (strcmp(policy, "last") == 0) p = NATS_DELIVER_LAST;
    else if (strcmp(policy, "new") == 0) p = NATS_DELIVER_NEW;
    else if (strcmp(policy, "lastper") == 0) p = NATS_DELIVER_LAST_PER_SUBJECT;
    else { out("@err usage"); return; }
    int id = nats->ordered_consume(stream, strcmp(filter, "-") == 0 ? NULL : filter, p,
        [](const nats_msg_t& m, uint64_t seq) {
            char* d = b64(m.data, m.size);
            out("@event omsg %s %llu %s", m.subject, (unsigned long long)seq, d);
            free(d);
        },
        []() { out("@event synced"); },
        after != NULL ? strtoull(after, NULL, 10) : 0);
    if (id < 0) out("@err oconsume %s", nats->last_error_string());
    else out("@ok %d", id);
}

static void cmd_consume(char* args) {
    char* stream = strtok(args, " ");
    char* consumer = strtok(NULL, " ");
    char* batch = strtok(NULL, " ");
    if (nats == NULL || stream == NULL || consumer == NULL) { out("@err usage"); return; }
    int id = nats->consume(stream, consumer, on_msg, batch != NULL ? atoi(batch) : 0);
    if (id < 0) out("@err consume %s", nats->last_error_string());
    else out("@ok %d", id);
}

static void cmd_objget(char* args) {
    char* bucket = strtok(args, " ");
    char* name64 = strtok(NULL, " ");
    if (nats == NULL || bucket == NULL || name64 == NULL) { out("@err usage"); return; }
    struct Read {
        crypto_hash_sha256_state sha;
        size_t bytes = 0;
        int chunks = 0;
        int cancel_at = 0;
        bool skip = false;
    };
    std::shared_ptr<Read> r = std::make_shared<Read>();
    crypto_hash_sha256_init(&r->sha);
    for (char* opt = strtok(NULL, " "); opt != NULL; opt = strtok(NULL, " ")) {
        if (strncmp(opt, "cancelat=", 9) == 0) r->cancel_at = atoi(opt + 9);
        else if (strcmp(opt, "skip=1") == 0) r->skip = true;
    }
    char* name = unb64(name64);
    if (name == NULL) { out("@err base64"); return; }
    bool ok = nats->obj_get(bucket, name,
        [r](const nats_obj_info_t& i) {
            out("@event objinfo %llu %u", (unsigned long long)i.size, (unsigned)i.chunks);
            return !r->skip;
        },
        [r](const uint8_t* data, size_t len) {
            crypto_hash_sha256_update(&r->sha, data, len);
            r->bytes += len;
            r->chunks++;
            out("@event objchunk %d", r->chunks);
            return r->cancel_at == 0 || r->chunks < r->cancel_at;
        },
        [r](nats_obj_result_t result, const char*) {
            uint8_t h[32];
            crypto_hash_sha256_final(&r->sha, h);
            char hex[65];
            for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", h[i]);
            out("@event objdone %s %u %s", NATSObject::result_string(result), (unsigned)r->bytes, hex);
        });
    free(name);
    if (ok) out("@ok");
    else out("@err objget %s", nats->last_error_string());
}

static void cmd_ota(char* args) {
    char* bucket = strtok(args, " ");
    char* name64 = strtok(NULL, " ");
    if (nats == NULL || bucket == NULL || name64 == NULL) { out("@err usage"); return; }
    char* name = unb64(name64);
    if (name == NULL) { out("@err base64"); return; }
    bool ok = nats_ota_update(*nats, bucket, name, [](nats_obj_result_t result, esp_err_t err, const char* why) {
        const esp_partition_t* boot = esp_ota_get_boot_partition();
        char* w = b64(why, strlen(why));
        out("@event ota %s %s %s %s", NATSObject::result_string(result), esp_err_to_name(err), w,
            boot != NULL ? boot->label : "-");
        free(w);
    });
    free(name);
    if (ok) out("@ok");
    else out("@err ota %s", nats->last_error_string());
}

static void cmd_ack(const char* kind, char* args) {
    char* subject = strtok(args, " ");
    if (nats == NULL || subject == NULL) { out("@err usage"); return; }
    if (strcmp(kind, "ack") == 0) nats->jetstream_ack(subject);
    else if (strcmp(kind, "nak") == 0) nats->jetstream_nak(subject);
    else if (strcmp(kind, "term") == 0) nats->jetstream_term(subject, "puppet");
    else if (strcmp(kind, "wpi") == 0) nats->jetstream_in_progress(subject);
    else {
        char* ms = strtok(NULL, " ");
        if (ms == NULL) { out("@err usage"); return; }
        nats->jetstream_ack_delay(subject, strtoul(ms, NULL, 10));
    }
    out("@ok");
}

static void cmd_service(char* args) {
    char* name = strtok(args, " ");
    char* version = strtok(NULL, " ");
    if (nats == NULL || name == NULL || version == NULL) { out("@err usage"); return; }
    delete svc;
    svc = new NATSService(nats, name, version, "puppet test service");
    svc->add_metadata("board", "qemu");
    svc->add_endpoint("echo", [](NATSServiceRequest& r) {
        std::string data(r.data(), r.size());
        r.respond(data.c_str());
    });
    svc->add_endpoint("fail", [](NATSServiceRequest& r) {
        r.respond_error("500", "boom", "details");
    });
    NATSServiceGroup grp = svc->group("grp");
    grp.add_endpoint("ping", [](NATSServiceRequest& r) { r.respond("pong"); }, NULL, {{"unit", "none"}});
    if (!svc->start()) {
        out("@err service");
        return;
    }
    out("@ok %s", svc->id());
}

// svcgrow: another task adds n echo endpoints, e0 to e<n-1>, to the running
// service, while the client task may be answering it.
struct grow_t {
    int n;
    SemaphoreHandle_t done;
    bool ok;
};

static void grow_task(void* arg) {
    grow_t* g = (grow_t*)arg;
    g->ok = true;
    for (int i = 0; i < g->n; i++) {
        char name[16];
        snprintf(name, sizeof(name), "e%d", i);
        if (!svc->add_endpoint(name, [](NATSServiceRequest& r) {
                std::string data(r.data(), r.size());
                r.respond(data.c_str());
            })) {
            g->ok = false;
        }
    }
    xSemaphoreGive(g->done);
    vTaskDelete(NULL);
}

static void cmd_svcgrow(char* args) {
    char* count = strtok(args, " ");
    if (svc == NULL || count == NULL) { out("@err usage"); return; }
    grow_t g = {atoi(count), xSemaphoreCreateBinary(), false};
    xTaskCreate(grow_task, "grow", 6144, &g, 5, NULL);
    xSemaphoreTake(g.done, portMAX_DELAY);
    vSemaphoreDelete(g.done);
    if (g.ok) out("@ok");
    else out("@err add_endpoint");
}

static void cmd_setcreds(char* args) {
    char* creds64 = strtok(args, " ");
    if (nats == NULL || creds64 == NULL) { out("@err usage"); return; }
    char* creds = unb64(creds64);
    bool ok = creds != NULL && nats->set_creds(creds);
    replace(&creds, NULL);
    if (ok) out("@ok");
    else out("@err creds");
}

static void handle(char* line) {
    char* sp = strchr(line, ' ');
    char* args = sp ? sp + 1 : line + strlen(line);
    if (sp) *sp = '\0';

    if (strcmp(line, "connect") == 0) cmd_connect(args);
    else if (strcmp(line, "disconnect") == 0) {
        if (nats) nats->disconnect();
        out("@ok");
    }
    else if (strcmp(line, "flush") == 0) {
        // PING/PONG round trip: the server has processed everything before it.
        if (nats && nats->flush(5000)) out("@ok");
        else out("@err flush");
    }
    else if (strcmp(line, "sub") == 0) cmd_sub(args);
    else if (strcmp(line, "pub") == 0) cmd_pub(args);
    else if (strcmp(line, "hpub") == 0) cmd_hpub(args);
    else if (strcmp(line, "pubburst") == 0) cmd_pubburst(args);
    else if (strcmp(line, "pubempty") == 0) {
        if (nats == NULL || args[0] == '\0') { out("@err usage"); return; }
        nats->publishf(args, "%s", "");
        out("@ok");
    }
    else if (strcmp(line, "request") == 0) cmd_request(args);
    else if (strcmp(line, "brequest") == 0) cmd_brequest(args);
    else if (strcmp(line, "kvget") == 0) cmd_kvget(args);
    else if (strcmp(line, "service") == 0) cmd_service(args);
    else if (strcmp(line, "svcgrow") == 0) cmd_svcgrow(args);
    else if (strcmp(line, "setcreds") == 0) cmd_setcreds(args);
    else if (strcmp(line, "settime") == 0) {
        struct timeval tv = {};
        tv.tv_sec = (time_t)strtoll(args, NULL, 10);
        if (tv.tv_sec <= 0 || settimeofday(&tv, NULL) != 0) out("@err usage");
        else out("@ok");
    }
    else if (strcmp(line, "subreq") == 0) cmd_subreq(args);
    else if (strcmp(line, "jspub") == 0) cmd_jspub(args);
    else if (strcmp(line, "fetch") == 0) cmd_fetch(args);
    else if (strcmp(line, "jshpub") == 0) cmd_jshpub(args);
    else if (strcmp(line, "ack") == 0 || strcmp(line, "nak") == 0 || strcmp(line, "nakdelay") == 0 ||
             strcmp(line, "term") == 0 || strcmp(line, "wpi") == 0) cmd_ack(line, args);
    else if (strcmp(line, "kvput") == 0) cmd_kvput(args);
    else if (strcmp(line, "kvputbin") == 0 || strcmp(line, "kvcreate") == 0 || strcmp(line, "kvupdate") == 0) cmd_kvwrite(line, args);
    else if (strcmp(line, "kvpurge") == 0) cmd_kvpurge(args);
    else if (strcmp(line, "kvdel") == 0) cmd_kvdel(args);
    else if (strcmp(line, "kvwatch") == 0) cmd_kvwatch(args);
    else if (strcmp(line, "kvmirror") == 0) cmd_kvmirror(args);
    else if (strcmp(line, "oconsume") == 0) cmd_oconsume(args);
    else if (strcmp(line, "consume") == 0) cmd_consume(args);
    else if (strcmp(line, "objget") == 0) cmd_objget(args);
    else if (strcmp(line, "ota") == 0) cmd_ota(args);
    else if (strcmp(line, "consumestop") == 0) {
        if (nats == NULL) { out("@err usage"); return; }
        nats->consume_stop(atoi(args));
        out("@ok");
    }
    else if (strcmp(line, "oconsumestop") == 0) {
        if (nats == NULL) { out("@err usage"); return; }
        nats->ordered_consume_stop(atoi(args));
        out("@ok");
    }
    else if (strcmp(line, "kvmirrorstop") == 0) {
        if (nats == NULL || args[0] == '\0') { out("@err usage"); return; }
        nats->kv_mirror_stop(atoi(args));
        out("@ok");
    }
    else if (strcmp(line, "metrics") == 0) {
        if (nats == NULL) { out("@err usage"); return; }
        nats_connection_metrics_t m = nats->get_metrics();
        out("@ok sent=%llu received=%llu reconnections=%u",
            (unsigned long long)m.msgs_sent, (unsigned long long)m.msgs_received, (unsigned)m.reconnections);
    }
    else if (strcmp(line, "stat") == 0) {
        out("@ok heap_free=%u sockets=%d", (unsigned)esp_get_free_heap_size(), open_sockets());
    }
    else out("@err unknown command %s", line);
}

// ---------- tasks ----------

static void serial_reader(void*) {
    static char buf[LINE_MAX_LEN];
    for (;;) {
        if (fgets(buf, sizeof(buf), stdin) == NULL) {
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }
        buf[strcspn(buf, "\r\n")] = '\0';
        if (buf[0] == '\0') continue;
        char* line = strdup(buf);
        xQueueSend(lines, &line, portMAX_DELAY);
    }
}

extern "C" void app_main(void) {
    out_lock = xSemaphoreCreateMutex();
    // Blocking line input on the console UART.
    ESP_ERROR_CHECK(uart_driver_install((uart_port_t)CONFIG_ESP_CONSOLE_UART_NUM, 4096, 0, 0, NULL, 0));
    uart_vfs_dev_use_driver(CONFIG_ESP_CONSOLE_UART_NUM);
    uart_vfs_dev_port_set_rx_line_endings(CONFIG_ESP_CONSOLE_UART_NUM, ESP_LINE_ENDINGS_LF);
    setvbuf(stdin, NULL, _IONBF, 0);

    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(example_connect());

    lines = xQueueCreate(8, sizeof(char*));
    xTaskCreate(serial_reader, "serial", 4096, NULL, 5, NULL);
    out("@ready");

    // Commands run on this task; the client runs on its own, and its
    // callbacks print from there.
    for (;;) {
        char* line;
        if (xQueueReceive(lines, &line, portMAX_DELAY) == pdTRUE) {
            handle(line);
            free(line);
        }
    }
}
