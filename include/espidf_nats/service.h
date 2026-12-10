#ifndef ESPIDF_NATS_SERVICE_H
#define ESPIDF_NATS_SERVICE_H

/**
 * @file service.h
 * @brief NATS services (the micro protocol, ADR-32), as nats.go's micro,
 *        the Rust and JS clients and `nats micro` speak it
 *
 * Not included by espidf_nats.h: a firmware that does not use services does
 * not compile this. Include it yourself:
 *
 *   #include "espidf_nats.h"
 *   #include "espidf_nats/service.h"
 *
 *   NATSService svc(&nats, "thermostat", "1.0.0", "Room thermostat");
 *   svc.add_endpoint("setpoint", [](NATSServiceRequest& r) {
 *       if (!apply(r.data())) { r.respond_error("400", "bad setpoint"); return; }
 *       r.respond("ok");
 *   });
 *   NATSServiceGroup cfg = svc.group("config");
 *   cfg.add_endpoint("get", handle_get);          // subject config.get
 *   svc.start();                                  // once connected
 *
 * The service answers $SRV.PING, $SRV.INFO and $SRV.STATS (bare, .<name>
 * and .<name>.<id>), and each endpoint in queue group "q" unless told
 * otherwise. Handlers run on the client task, like every callback, and
 * respond before they return: a request's data is gone afterwards.
 *
 * STATS reports when start() ran from the wall clock, which an ESP32 only has
 * once SNTP or the application sets it; it may be set after start(). Until
 * then "started" is 0001-01-01T00:00:00Z, which the clients read as unknown.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#include <functional>
#include <string>
#include <utility>
#include <vector>

#include <cJSON.h>
#include <esp_random.h>

#include "headers.h"
#include "nats_client.h"

typedef std::vector<std::pair<std::string, std::string>> nats_metadata_t;

class NATSServiceRequest {
    friend class NATSService;

    NATS* nats;
    const nats_msg_t& m;
    bool responded = false;
    bool failed = false;
    std::string error_code;
    std::string error_description;

    NATSServiceRequest(NATS* nats, const nats_msg_t& m) : nats(nats), m(m) {}

public:
    const char* subject() const { return m.subject; }
    // The payload, which is not NUL-terminated: use size().
    const char* data() const { return m.data; }
    int size() const { return m.size; }
    const char* headers() const { return m.headers; }
    int header_size() const { return m.header_size; }

    // A request header, as NATSHeaders::get.
    bool header(const char* name, char* out, size_t out_len) const {
        return NATSHeaders::get(m.headers, m.header_size, name, out, out_len);
    }

    // Replies once; later calls do nothing. False if the request has no
    // reply subject or was already answered.
    bool respond(const char* data) {
        if (responded || m.reply == NULL || m.reply[0] == '\0') return false;
        responded = true;
        nats->publish(m.reply, data != NULL ? data : "");
        return true;
    }

    // Replies with an error, as micro clients read it: the
    // Nats-Service-Error and Nats-Service-Error-Code headers, and data as
    // the body. Counts as an error in the endpoint's stats.
    bool respond_error(const char* code, const char* description, const char* data = "") {
        if (responded || m.reply == NULL || m.reply[0] == '\0') return false;
        if (code == NULL || code[0] == '\0' || description == NULL || description[0] == '\0') return false;
        NATSHeaders h;
        if (!h.add("Nats-Service-Error", description) || !h.add("Nats-Service-Error-Code", code)) return false;
        responded = true;
        failed = true;
        error_code = code;
        error_description = description;
        nats->publish_with_headers(m.reply, h.c_str(), data != NULL ? data : "");
        return true;
    }
};

typedef std::function<void(NATSServiceRequest&)> nats_service_handler_t;

class NATSServiceGroup;

class NATSService {
    struct Endpoint {
        std::string name;
        std::string subject;
        std::string queue_group;
        nats_metadata_t metadata;
        nats_service_handler_t handler;
        int sid = -1;
        uint64_t num_requests = 0;
        uint64_t num_errors = 0;
        uint64_t processing_ns = 0;
        std::string last_error;
    };

    NATS* nats;
    std::string name_;
    std::string version_;
    std::string description_;
    char id_[23];
    nats_metadata_t metadata_;
    std::vector<Endpoint> endpoints_;
    std::vector<int> control_sids_;
    int64_t started_us_ = 0;  // monotonic: time since boot, at start()
    bool running_ = false;

    // Guards endpoints_, control_sids_ and running_. The client task reads
    // them (requests, INFO, STATS) while add_endpoint() may run on another
    // task, and a vector that grows moves its elements. Recursive: a handler
    // may add an endpoint. Handlers themselves run without it.
    SemaphoreHandle_t lock_ = xSemaphoreCreateRecursiveMutex();
    struct Lock {
        SemaphoreHandle_t m;
        explicit Lock(SemaphoreHandle_t m) : m(m) { if (m != NULL) xSemaphoreTakeRecursive(m, portMAX_DELAY); }
        ~Lock() { if (m != NULL) xSemaphoreGiveRecursive(m); }
    };

    // A wall clock before this (2024-01-01) has not been set: an ESP32 counts
    // from 1970 at boot until SNTP or the application sets it.
    static constexpr time_t CLOCK_SET_AFTER = 1704067200;

    // Time since boot. Setting the wall clock does not move it.
    static int64_t monotonic_us() {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (int64_t)ts.tv_sec * 1000000LL + ts.tv_nsec / 1000;
    }

    // When start() ran, as RFC 3339 UTC. Worked out now, from the wall clock
    // less the time since start(), so it is right even if the clock was set
    // after start(). With the clock never set, Go's zero time, which the micro
    // clients read as unknown, instead of a 1970 date that looks real.
    void format_started(char* out, size_t n) const {
        time_t now = time(NULL);
        if (now < CLOCK_SET_AFTER) {
            snprintf(out, n, "0001-01-01T00:00:00Z");
            return;
        }
        time_t started = now - (time_t)((monotonic_us() - started_us_) / 1000000LL);
        struct tm tm;
        gmtime_r(&started, &tm);
        strftime(out, n, "%Y-%m-%dT%H:%M:%SZ", &tm);
    }

    static bool valid_name(const char* s) {
        if (s == NULL || s[0] == '\0') return false;
        size_t n = strlen(s);
        return strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == n;
    }

    static cJSON* metadata_json(const nats_metadata_t& md) {
        cJSON* o = cJSON_CreateObject();
        for (const auto& kv : md) cJSON_AddStringToObject(o, kv.first.c_str(), kv.second.c_str());
        return o;
    }

    cJSON* identity(const char* type) const {
        cJSON* o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "type", type);
        cJSON_AddStringToObject(o, "name", name_.c_str());
        cJSON_AddStringToObject(o, "id", id_);
        cJSON_AddStringToObject(o, "version", version_.c_str());
        cJSON_AddItemToObject(o, "metadata", metadata_json(metadata_));
        return o;
    }

    void reply_json(const nats_msg_t& m, cJSON* o) {
        char* s = cJSON_PrintUnformatted(o);
        cJSON_Delete(o);
        if (s == NULL) return;
        if (m.reply != NULL && m.reply[0] != '\0') nats->publish(m.reply, s);
        cJSON_free(s);
    }

    void on_ping(const nats_msg_t& m) {
        reply_json(m, identity("io.nats.micro.v1.ping_response"));
    }

    void on_info(const nats_msg_t& m) {
        Lock l(lock_);
        cJSON* o = identity("io.nats.micro.v1.info_response");
        cJSON_AddStringToObject(o, "description", description_.c_str());
        cJSON* eps = cJSON_AddArrayToObject(o, "endpoints");
        for (const Endpoint& e : endpoints_) {
            cJSON* ep = cJSON_CreateObject();
            cJSON_AddStringToObject(ep, "name", e.name.c_str());
            cJSON_AddStringToObject(ep, "subject", e.subject.c_str());
            cJSON_AddStringToObject(ep, "queue_group", e.queue_group.c_str());
            cJSON_AddItemToObject(ep, "metadata", metadata_json(e.metadata));
            cJSON_AddItemToArray(eps, ep);
        }
        reply_json(m, o);
    }

    void on_stats(const nats_msg_t& m) {
        Lock l(lock_);
        cJSON* o = identity("io.nats.micro.v1.stats_response");
        char started[32];
        format_started(started, sizeof(started));
        cJSON_AddStringToObject(o, "started", started);
        cJSON* eps = cJSON_AddArrayToObject(o, "endpoints");
        for (const Endpoint& e : endpoints_) {
            cJSON* ep = cJSON_CreateObject();
            cJSON_AddStringToObject(ep, "name", e.name.c_str());
            cJSON_AddStringToObject(ep, "subject", e.subject.c_str());
            cJSON_AddStringToObject(ep, "queue_group", e.queue_group.c_str());
            cJSON_AddNumberToObject(ep, "num_requests", (double)e.num_requests);
            cJSON_AddNumberToObject(ep, "num_errors", (double)e.num_errors);
            cJSON_AddStringToObject(ep, "last_error", e.last_error.c_str());
            cJSON_AddNumberToObject(ep, "processing_time", (double)e.processing_ns);
            cJSON_AddNumberToObject(ep, "average_processing_time",
                                    e.num_requests > 0 ? (double)(e.processing_ns / e.num_requests) : 0.0);
            cJSON_AddItemToArray(eps, ep);
        }
        reply_json(m, o);
    }

    void on_request(size_t i, const nats_msg_t& m) {
        nats_service_handler_t handler;
        {
            Lock l(lock_);
            if (i >= endpoints_.size()) return;
            // A copy: a handler that adds an endpoint may move endpoints_.
            handler = endpoints_[i].handler;
        }
        int64_t t0 = monotonic_us();
        NATSServiceRequest r(nats, m);
        handler(r);
        Lock l(lock_);
        Endpoint& e = endpoints_[i];  // the handler may have added endpoints
        e.processing_ns += (uint64_t)(monotonic_us() - t0) * 1000ULL;
        e.num_requests++;
        if (r.failed) {
            e.num_errors++;
            e.last_error = r.error_code + ":" + r.error_description;
        }
    }

    bool subscribe_endpoint(size_t i) {
        Endpoint& e = endpoints_[i];
        const char* queue = e.queue_group.empty() ? NULL : e.queue_group.c_str();
        e.sid = nats->subscribe(e.subject.c_str(), [this, i](nats_msg_t m) { on_request(i, m); }, queue);
        return e.sid >= 0;
    }

public:
    // name: letters, digits, - and _. version: semantic version, e.g. 1.0.0.
    NATSService(NATS* nats, const char* name, const char* version, const char* description = "")
        : nats(nats),
          name_(name != NULL ? name : ""),
          version_(version != NULL ? version : ""),
          description_(description != NULL ? description : "") {
        for (int i = 0; i < 22; i++) {
            id_[i] = NATSUtil::alphanums[esp_random() % (sizeof(NATSUtil::alphanums) - 1)];
        }
        id_[22] = '\0';
    }

    ~NATSService() {
        stop();
        if (lock_ != NULL) vSemaphoreDelete(lock_);
    }

    NATSService(const NATSService&) = delete;
    NATSService& operator=(const NATSService&) = delete;

    const char* id() const { return id_; }

    void add_metadata(const char* key, const char* value) {
        if (key != NULL && value != NULL) metadata_.push_back({key, value});
    }

    // Adds an endpoint. Its subject is name unless given; its queue group is
    // "q" unless given, and "" for none. Before start() it is subscribed by
    // start(); after, at once. False for an invalid name, or if subscribing
    // failed. Safe from any task, and from a handler.
    bool add_endpoint(const char* name, nats_service_handler_t handler,
                      const char* subject = NULL, const char* queue_group = "q",
                      const nats_metadata_t& metadata = {}) {
        if (!valid_name(name) || !handler) return false;
        Lock l(lock_);
        Endpoint e;
        e.name = name;
        e.subject = (subject != NULL && subject[0] != '\0') ? subject : name;
        e.queue_group = queue_group != NULL ? queue_group : "";
        e.metadata = metadata;
        e.handler = handler;
        endpoints_.push_back(e);
        if (running_) return subscribe_endpoint(endpoints_.size() - 1);
        return true;
    }

    NATSServiceGroup group(const char* prefix, const char* queue_group = "q");

    // Subscribes the control subjects and every endpoint. Call once
    // connected; the subscriptions come back by themselves after a
    // reconnect. False for an invalid name or version, or if a
    // subscription failed (stop() undoes the rest).
    bool start() {
        Lock l(lock_);
        if (running_) return true;
        if (!valid_name(name_.c_str()) || version_.empty()) return false;
        started_us_ = monotonic_us();
        running_ = true;

        const char* verbs[] = {"PING", "INFO", "STATS"};
        for (int v = 0; v < 3; v++) {
            std::string subjects[3] = {
                std::string("$SRV.") + verbs[v],
                std::string("$SRV.") + verbs[v] + "." + name_,
                std::string("$SRV.") + verbs[v] + "." + name_ + "." + id_,
            };
            for (const std::string& subj : subjects) {
                int sid;
                if (v == 0) sid = nats->subscribe(subj.c_str(), [this](nats_msg_t m) { on_ping(m); });
                else if (v == 1) sid = nats->subscribe(subj.c_str(), [this](nats_msg_t m) { on_info(m); });
                else sid = nats->subscribe(subj.c_str(), [this](nats_msg_t m) { on_stats(m); });
                if (sid < 0) {
                    stop();
                    return false;
                }
                control_sids_.push_back(sid);
            }
        }
        for (size_t i = 0; i < endpoints_.size(); i++) {
            if (!subscribe_endpoint(i)) {
                stop();
                return false;
            }
        }
        return true;
    }

    // Unsubscribes everything. The destructor calls it.
    void stop() {
        Lock l(lock_);
        for (int sid : control_sids_) nats->unsubscribe(sid);
        control_sids_.clear();
        for (Endpoint& e : endpoints_) {
            if (e.sid >= 0) nats->unsubscribe(e.sid);
            e.sid = -1;
        }
        running_ = false;
    }
};

// Endpoints under a common subject prefix, as micro groups are.
class NATSServiceGroup {
    NATSService* svc;
    std::string prefix;
    std::string queue_group;

public:
    NATSServiceGroup(NATSService* svc, const char* prefix, const char* queue_group)
        : svc(svc), prefix(prefix != NULL ? prefix : ""), queue_group(queue_group != NULL ? queue_group : "") {}

    // The endpoint's subject is <prefix>.<subject or name>.
    bool add_endpoint(const char* name, nats_service_handler_t handler, const char* subject = NULL,
                      const nats_metadata_t& metadata = {}) {
        std::string s = prefix + "." + ((subject != NULL && subject[0] != '\0') ? subject : (name != NULL ? name : ""));
        return svc->add_endpoint(name, handler, s.c_str(), queue_group.c_str(), metadata);
    }

    NATSServiceGroup group(const char* sub_prefix, const char* qg = NULL) {
        std::string p = prefix + "." + (sub_prefix != NULL ? sub_prefix : "");
        return NATSServiceGroup(svc, p.c_str(), qg != NULL ? qg : queue_group.c_str());
    }
};

inline NATSServiceGroup NATSService::group(const char* prefix, const char* queue_group) {
    return NATSServiceGroup(this, prefix, queue_group);
}

#endif // ESPIDF_NATS_SERVICE_H
