/* Independent C11 host-control consumer through the public yone.h only.
 * Exercises snapshot pagination, selection revision, connection observation
 * and cancellation over loopback, explicit error codes and reply freeing.
 * The extended R2 suite adds synthetic authenticated HTTP/proxy roundtrips,
 * two simultaneously active instances sharing connection numbers, close and
 * destroy races, failed/successful reload with pinned old connections, and
 * string lifetime/ABI hygiene. Synthetic loopback configuration only; never
 * contacts an external host. */
#define _POSIX_C_SOURCE 200809L
#include "yone.h"
#include "contract_json.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static int checks = 0;
static int failures = 0;
static atomic_ulong replies_returned = 0;
static atomic_ulong replies_freed = 0;
static void check(int condition, const char *label) {
    checks++;
    if (!condition) {
        failures++;
        fprintf(stderr, "FAIL: %s\n", label);
    }
}
static char last_reply[16384];
static Json *invoke_request(const char *request) {
    char *reply = yone_invoke_json(request);
    if (reply == NULL) return NULL;
    atomic_fetch_add_explicit(&replies_returned, 1UL, memory_order_relaxed);
    snprintf(last_reply, sizeof(last_reply), "%s", reply);
    Json *parsed = json_parse(reply);
    yone_string_free(reply);
    atomic_fetch_add_explicit(&replies_freed, 1UL, memory_order_relaxed);
    return parsed;
}
static Json *invoke(const char *method, const char *params) {
    char request[200000];
    if (params[0] == '\0') {
        snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":null}", method);
    } else {
        snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":%s}", method, params);
    }
    return invoke_request(request);
}
static const Json *data_of(const Json *reply) {
    return json_get(reply, "data");
}
static int is_error(const Json *reply, const char *code) {
    const Json *ok = json_get(reply, "ok");
    const Json *got = json_get(reply, "error.code");
    return ok != NULL && ok->type == JSON_BOOL && !ok->boolean
        && got != NULL && got->type == JSON_STRING && strcmp(got->string, code) == 0;
}
static int is_string(const Json *value, const char *expected) {
    return value != NULL && value->type == JSON_STRING && strcmp(value->string, expected) == 0;
}
static int reply_ok(const Json *reply) {
    const Json *ok = json_get(reply, "ok");
    return ok != NULL && ok->type == JSON_BOOL && ok->boolean;
}
static long long int_at(const Json *reply, const char *path) {
    const Json *value = json_get(reply, path);
    return (value != NULL && value->type == JSON_INTEGER) ? value->integer : -1;
}
static int bool_at(const Json *reply, const char *path) {
    const Json *value = json_get(reply, path);
    if (value == NULL || value->type != JSON_BOOL) return -1;
    return value->boolean ? 1 : 0;
}
static void sleep_ms(int ms) {
    struct timespec delay = { ms / 1000, (long)(ms % 1000) * 1000000L };
    nanosleep(&delay, NULL);
}
static int connect_loopback(const char *address) {
    char host[64];
    int port = 0;
    if (sscanf(address, "%63[^:]:%d", host, &port) != 2 || port <= 0 || port > 65535) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    peer.sin_family = AF_INET;
    peer.sin_port = htons((unsigned short)port);
    if (inet_pton(AF_INET, host, &peer.sin_addr) != 1 || connect(fd, (struct sockaddr *)&peer, sizeof(peer)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* ------------------------- Extended R2 helpers ------------------------- */

#define EXT_FIXTURE_BODY "SYNTH_ORIGIN_BODY_0123456789"
#define EXT_ORIGIN_AUTH "Basic YWxpY2U6c3ludGhldGljLXBhc3M="
#define EXT_BAD_AUTH "Basic YWxpY2U6d3JvbmctcGFzcw=="
#define EXT_UPSTREAM_AUTH "Basic dXAtdXNlcjp1cC1zZWNyZXQtbWFya2Vy"
#define EXT_BASE "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nlog-level: info\n"
#define EXT_AUTH "authentication:\n  - 'alice:synthetic-pass'\n"
#define EXT_DIRECT_RULES "rules:\n  - MATCH,DIRECT\n"
#define EXT_REJECT_RULES "rules:\n  - MATCH,REJECT\n"
#define EXT_DIRECT_CFG EXT_BASE EXT_AUTH EXT_DIRECT_RULES
#define EXT_REJECT_CFG EXT_BASE EXT_AUTH EXT_REJECT_RULES
#define EXT_OPEN_CFG EXT_BASE "rules:\n  - MATCH,DIRECT\n"

static void configure_timeout(int fd, int seconds) {
    struct timeval tv;
    tv.tv_sec = seconds;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static int send_all(int fd, const char *data, size_t length) {
    size_t offset = 0;
    while (offset < length) {
        ssize_t written = send(fd, data + offset, length - offset, MSG_NOSIGNAL);
        if (written <= 0) return -1;
        offset += (size_t)written;
    }
    return 0;
}

static int read_headers(int fd, char *buffer, size_t capacity, size_t *out_length) {
    size_t used = 0;
    buffer[0] = '\0';
    while (used + 1 < capacity) {
        ssize_t got = recv(fd, buffer + used, capacity - 1 - used, 0);
        if (got <= 0) return -1;
        used += (size_t)got;
        buffer[used] = '\0';
        if (strstr(buffer, "\r\n\r\n") != NULL) {
            *out_length = used;
            return 0;
        }
    }
    return -1;
}

static void first_http_line(const char *headers, char *out, size_t capacity) {
    const char *eol = strstr(headers, "\r\n");
    size_t length = eol ? (size_t)(eol - headers) : strlen(headers);
    if (length >= capacity) length = capacity - 1;
    memcpy(out, headers, length);
    out[length] = '\0';
}

static void header_value(const char *headers, const char *name, char *out, size_t capacity) {
    out[0] = '\0';
    size_t name_length = strlen(name);
    const char *line = headers;
    while (*line != '\0') {
        const char *end = strstr(line, "\r\n");
        if (end == NULL || end == line) break;
        if ((size_t)(end - line) > name_length && line[name_length] == ':'
            && strncasecmp(line, name, name_length) == 0) {
            const char *value = line + name_length + 1;
            while (value < end && (*value == ' ' || *value == '\t')) value++;
            size_t length = (size_t)(end - value);
            if (length >= capacity) length = capacity - 1;
            memcpy(out, value, length);
            out[length] = '\0';
            return;
        }
        line = end + 2;
    }
}

static void json_escape_string(const char *source, char *out, size_t capacity) {
    size_t used = 0;
    for (size_t i = 0; source[i] != '\0' && used + 8 < capacity; i++) {
        unsigned char ch = (unsigned char)source[i];
        if (ch == '\n') { out[used++] = '\\'; out[used++] = 'n'; }
        else if (ch == '\r') { out[used++] = '\\'; out[used++] = 'r'; }
        else if (ch == '\t') { out[used++] = '\\'; out[used++] = 't'; }
        else if (ch == '"') { out[used++] = '\\'; out[used++] = '"'; }
        else if (ch == '\\') { out[used++] = '\\'; out[used++] = '\\'; }
        else out[used++] = (char)ch;
    }
    out[used] = '\0';
}

static Json *invoke_config(const char *method, long long runtime_id, const char *config) {
    size_t capacity = strlen(config) * 2 + 512;
    char *escaped = malloc(capacity);
    char *request = malloc(capacity + 256);
    if (escaped == NULL || request == NULL) {
        free(escaped);
        free(request);
        return NULL;
    }
    json_escape_string(config, escaped, capacity);
    int length;
    if (runtime_id < 0) {
        length = snprintf(request, capacity + 256,
            "{\"method\":\"%s\",\"params\":{\"config\":\"%s\"}}", method, escaped);
    } else {
        length = snprintf(request, capacity + 256,
            "{\"method\":\"%s\",\"params\":{\"runtime\":%lld,\"config\":\"%s\"}}",
            method, runtime_id, escaped);
    }
    Json *result = NULL;
    if (length >= 0 && (size_t)length < capacity + 256) result = invoke_request(request);
    free(escaped);
    free(request);
    return result;
}

typedef enum { FIXTURE_ORIGIN = 1, FIXTURE_NAMED = 2 } FixtureMode;

typedef struct {
    FixtureMode mode;
    int expected_target_port;
    int listen_fd;
    int port;
    int started;
    atomic_int stop;
    pthread_t thread;
    /* Written only by the fixture thread and read by main after fixture_stop. */
    int accepted;
    int requests;
    int setup_errors;
    int host_mismatches;
    int auth_leaks;
    int named_target_mismatches;
    int named_auth_mismatches;
    size_t last_request_bytes;
    char last_line[256];
    char last_host[256];
    char last_proxy_auth[256];
    char connect_line[256];
    char connect_auth[256];
} Fixture;

static int fixture_send_response(int fd) {
    char response[512];
    int length = snprintf(response, sizeof(response),
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        strlen(EXT_FIXTURE_BODY), EXT_FIXTURE_BODY);
    if (length < 0 || (size_t)length >= sizeof(response)) return -1;
    return send_all(fd, response, (size_t)length);
}

static void fixture_handle_origin(Fixture *fixture, int fd) {
    char headers[4096];
    size_t length = 0;
    if (read_headers(fd, headers, sizeof(headers), &length) != 0) {
        fixture->setup_errors++;
        return;
    }
    fixture->last_request_bytes = length;
    first_http_line(headers, fixture->last_line, sizeof(fixture->last_line));
    header_value(headers, "Host", fixture->last_host, sizeof(fixture->last_host));
    header_value(headers, "Proxy-Authorization", fixture->last_proxy_auth, sizeof(fixture->last_proxy_auth));
    char expected_host[64];
    snprintf(expected_host, sizeof(expected_host), "127.0.0.1:%d", fixture->port);
    if (strcmp(fixture->last_host, expected_host) != 0) fixture->host_mismatches++;
    if (fixture->last_proxy_auth[0] != '\0') fixture->auth_leaks++;
    if (strncmp(fixture->last_line, "GET ", 4) != 0) fixture->setup_errors++;
    fixture->requests++;
    if (fixture_send_response(fd) != 0) fixture->setup_errors++;
}

static void fixture_handle_named(Fixture *fixture, int fd) {
    char headers[4096];
    size_t length = 0;
    if (read_headers(fd, headers, sizeof(headers), &length) != 0) {
        fixture->setup_errors++;
        return;
    }
    first_http_line(headers, fixture->connect_line, sizeof(fixture->connect_line));
    header_value(headers, "Proxy-Authorization", fixture->connect_auth, sizeof(fixture->connect_auth));
    char expected_line[128];
    snprintf(expected_line, sizeof(expected_line), "CONNECT 127.0.0.1:%d HTTP/1.1",
        fixture->expected_target_port);
    if (strcmp(fixture->connect_line, expected_line) != 0) fixture->named_target_mismatches++;
    if (strcmp(fixture->connect_auth, EXT_UPSTREAM_AUTH) != 0) fixture->named_auth_mismatches++;
    if (send_all(fd, "HTTP/1.1 200 Connection Established\r\n\r\n", 39) != 0) {
        fixture->setup_errors++;
        return;
    }
    if (read_headers(fd, headers, sizeof(headers), &length) != 0) {
        fixture->setup_errors++;
        return;
    }
    fixture->last_request_bytes = length;
    first_http_line(headers, fixture->last_line, sizeof(fixture->last_line));
    header_value(headers, "Host", fixture->last_host, sizeof(fixture->last_host));
    header_value(headers, "Proxy-Authorization", fixture->last_proxy_auth, sizeof(fixture->last_proxy_auth));
    char expected_host[64];
    snprintf(expected_host, sizeof(expected_host), "127.0.0.1:%d", fixture->expected_target_port);
    if (strcmp(fixture->last_host, expected_host) != 0) fixture->host_mismatches++;
    if (fixture->last_proxy_auth[0] != '\0') fixture->auth_leaks++;
    if (strncmp(fixture->last_line, "GET ", 4) != 0) fixture->setup_errors++;
    fixture->requests++;
    if (fixture_send_response(fd) != 0) fixture->setup_errors++;
}

static void *fixture_thread(void *argument) {
    Fixture *fixture = argument;
    while (!atomic_load_explicit(&fixture->stop, memory_order_acquire)) {
        struct pollfd pfd;
        pfd.fd = fixture->listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int ready = poll(&pfd, 1, 100);
        if (ready <= 0) continue;
        int client = accept(fixture->listen_fd, NULL, NULL);
        if (client < 0) continue;
        configure_timeout(client, 4);
        fixture->accepted++;
        if (fixture->mode == FIXTURE_ORIGIN) fixture_handle_origin(fixture, client);
        else fixture_handle_named(fixture, client);
        close(client);
    }
    return NULL;
}

static int fixture_start(Fixture *fixture, FixtureMode mode, int expected_target_port) {
    memset(fixture, 0, sizeof(*fixture));
    fixture->mode = mode;
    fixture->expected_target_port = expected_target_port;
    fixture->listen_fd = -1;
    atomic_init(&fixture->stop, 0);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int reuse = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = 0;
    address.sin_addr.s_addr = htonl(0x7f000001UL);
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) != 0 || listen(fd, 8) != 0) {
        close(fd);
        return -1;
    }
    socklen_t length = sizeof(address);
    if (getsockname(fd, (struct sockaddr *)&address, &length) != 0) {
        close(fd);
        return -1;
    }
    fixture->port = (int)ntohs(address.sin_port);
    fixture->listen_fd = fd;
    if (pthread_create(&fixture->thread, NULL, fixture_thread, fixture) != 0) {
        close(fd);
        fixture->listen_fd = -1;
        return -1;
    }
    fixture->started = 1;
    return 0;
}

static void fixture_stop(Fixture *fixture) {
    atomic_store_explicit(&fixture->stop, 1, memory_order_release);
    if (fixture->started) pthread_join(fixture->thread, NULL);
    fixture->started = 0;
    if (fixture->listen_fd >= 0) close(fixture->listen_fd);
    fixture->listen_fd = -1;
}

static int send_proxy_get(int fd, int target_port, const char *path, const char *authorization) {
    char request[1024];
    int length;
    if (authorization != NULL) {
        length = snprintf(request, sizeof(request),
            "GET http://127.0.0.1:%d%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nProxy-Authorization: %s\r\n\r\n",
            target_port, path, target_port, authorization);
    } else {
        length = snprintf(request, sizeof(request),
            "GET http://127.0.0.1:%d%s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n",
            target_port, path, target_port);
    }
    if (length < 0 || (size_t)length >= sizeof(request)) return -1;
    return send_all(fd, request, (size_t)length);
}

static ssize_t read_proxy_response(int fd, char *buffer, size_t capacity) {
    size_t used = 0;
    while (used + 1 < capacity) {
        ssize_t got = recv(fd, buffer + used, capacity - 1 - used, 0);
        if (got > 0) { used += (size_t)got; continue; }
        if (got == 0) break;
        return -1;
    }
    buffer[used] = '\0';
    return (ssize_t)used;
}

static int response_is_origin_ok(const char *response) {
    const char *body = strstr(response, "\r\n\r\n");
    return strncmp(response, "HTTP/1.1 200 OK\r\n", 17) == 0
        && body != NULL && strcmp(body + 4, EXT_FIXTURE_BODY) == 0;
}

static int response_is_407(const char *response) {
    return strncmp(response, "HTTP/1.1 407 ", 13) == 0
        && strstr(response, "Proxy-Authenticate: Basic realm=\"Yone\"\r\n") != NULL
        && strstr(response, "Yone: proxy authentication required") != NULL;
}

static int response_is_403(const char *response) {
    return strncmp(response, "HTTP/1.1 403 ", 13) == 0
        && strstr(response, "Yone: blocked by REJECT rule") != NULL;
}

typedef struct {
    int present;
    long long connection_id;
    long long generation;
    long long bytes_up;
    long long bytes_down;
    int cancel_requested;
    char stage[32];
    char state[32];
} ConnView;

static int parse_connection(const Json *item, ConnView *out) {
    memset(out, 0, sizeof(*out));
    if (item == NULL || item->type != JSON_OBJECT) return 0;
    const Json *id = json_get(item, "connection_id");
    const Json *generation = json_get(item, "generation");
    const Json *state = json_get(item, "state");
    const Json *stage = json_get(item, "stage");
    const Json *up = json_get(item, "bytes_up");
    const Json *down = json_get(item, "bytes_down");
    const Json *cancel = json_get(item, "cancel_requested");
    if (id == NULL || id->type != JSON_INTEGER || state == NULL || state->type != JSON_STRING) return 0;
    out->present = 1;
    out->connection_id = id->integer;
    out->generation = (generation && generation->type == JSON_INTEGER) ? generation->integer : -1;
    out->bytes_up = (up && up->type == JSON_INTEGER) ? up->integer : -1;
    out->bytes_down = (down && down->type == JSON_INTEGER) ? down->integer : -1;
    out->cancel_requested = (cancel && cancel->type == JSON_BOOL && cancel->boolean) ? 1 : 0;
    snprintf(out->stage, sizeof(out->stage), "%s", stage && stage->type == JSON_STRING ? stage->string : "");
    snprintf(out->state, sizeof(out->state), "%s", state->string);
    return 1;
}

static int fetch_connections(long long runtime_id, ConnView *items, int capacity, int *out_count) {
    char params[96];
    snprintf(params, sizeof(params), "{\"runtime\":%lld,\"limit\":64}", runtime_id);
    Json *reply = invoke("runtime.connections", params);
    int ok = reply_ok(reply);
    int count = 0;
    if (ok) {
        const Json *list = json_get(reply, "data.items");
        if (list == NULL || list->type != JSON_ARRAY) ok = 0;
        else {
            for (size_t i = 0; i < list->count; i++) {
                ConnView view;
                if (!parse_connection(list->items[i], &view)) { ok = 0; break; }
                if (items != NULL && count < capacity) items[count] = view;
                count++;
            }
        }
    }
    if (out_count != NULL) *out_count = count;
    json_free(reply);
    return ok;
}

static int get_connection(long long runtime_id, long long connection_id, ConnView *out) {
    ConnView items[64];
    int count = 0;
    memset(out, 0, sizeof(*out));
    if (!fetch_connections(runtime_id, items, 64, &count)) return 0;
    for (int i = 0; i < count && i < 64; i++) {
        if (items[i].connection_id == connection_id) { *out = items[i]; return 1; }
    }
    return 0;
}

static long long max_connection_id(long long runtime_id) {
    ConnView items[64];
    int count = 0;
    long long maximum = 0;
    if (!fetch_connections(runtime_id, items, 64, &count)) return -1;
    for (int i = 0; i < count && i < 64; i++) {
        if (items[i].connection_id > maximum) maximum = items[i].connection_id;
    }
    return maximum;
}

static int find_active_connection(long long runtime_id, ConnView *out) {
    memset(out, 0, sizeof(*out));
    ConnView items[64];
    int count = 0;
    if (!fetch_connections(runtime_id, items, 64, &count)) return 0;
    for (int i = 0; i < count && i < 64; i++) {
        if (strcmp(items[i].state, "active") == 0) { *out = items[i]; return 1; }
    }
    return 0;
}

static int wait_active_connection(long long runtime_id, ConnView *out) {
    for (int attempt = 0; attempt < 500; attempt++) {
        if (find_active_connection(runtime_id, out)) return 1;
        sleep_ms(10);
    }
    return 0;
}

static int wait_connection_state(long long runtime_id, long long connection_id,
    const char *state, ConnView *out) {
    for (int attempt = 0; attempt < 500; attempt++) {
        ConnView view;
        if (get_connection(runtime_id, connection_id, &view) && strcmp(view.state, state) == 0) {
            *out = view;
            return 1;
        }
        sleep_ms(10);
    }
    return 0;
}

static long long create_runtime(const char *config) {
    Json *reply = invoke_config("runtime.create", -1, config);
    long long id = reply_ok(reply) ? int_at(reply, "data.runtime") : -1;
    json_free(reply);
    return id;
}

static int start_runtime(long long runtime_id, char *address, size_t capacity) {
    char params[96];
    snprintf(params, sizeof(params), "{\"runtime\":%lld}", runtime_id);
    Json *reply = invoke("runtime.start", params);
    int ok = 0;
    if (reply_ok(reply)) {
        const Json *mixed = json_get(reply, "data.mixed_address");
        if (mixed != NULL && mixed->type == JSON_STRING && mixed->string[0] != '\0'
            && strlen(mixed->string) < capacity) {
            snprintf(address, capacity, "%s", mixed->string);
            ok = 1;
        }
    }
    json_free(reply);
    return ok;
}

static Json *destroy_runtime_reply(long long runtime_id) {
    char params[96];
    snprintf(params, sizeof(params), "{\"runtime\":%lld}", runtime_id);
    return invoke("runtime.destroy", params);
}

static int status_probe(long long runtime_id, char *address, size_t capacity,
    long long *generation, long long *accepted, long long *active, long long *direct,
    long long *proxied, long long *rejected, long long *failed, long long *cancelled) {
    char params[96];
    snprintf(params, sizeof(params), "{\"runtime\":%lld}", runtime_id);
    Json *reply = invoke("runtime.status", params);
    int ok = reply_ok(reply) && is_string(json_get(reply, "data.state"), "running");
    if (ok) {
        const Json *mixed = json_get(reply, "data.mixed_address");
        if (mixed != NULL && mixed->type == JSON_STRING && strlen(mixed->string) < capacity)
            snprintf(address, capacity, "%s", mixed->string);
        else ok = 0;
        if (generation) *generation = int_at(reply, "data.generation");
        if (accepted) *accepted = int_at(reply, "data.stats.accepted");
        if (active) *active = int_at(reply, "data.stats.active");
        if (direct) *direct = int_at(reply, "data.stats.direct");
        const Json *proxied_value = json_get(reply, "data.stats.proxied");
        if (proxied) *proxied = (proxied_value != NULL && proxied_value->type == JSON_INTEGER)
            ? proxied_value->integer : 0;
        if (rejected) *rejected = int_at(reply, "data.stats.rejected");
        if (failed) *failed = int_at(reply, "data.stats.failed");
        if (cancelled) *cancelled = int_at(reply, "data.stats.cancelled");
    }
    json_free(reply);
    return ok;
}

/* Worker used by the close/destroy and double-destroy race scenarios.
 * It calls only yone_invoke_json/yone_string_free from the worker thread; the
 * returned pointer is parsed and freed by main after pthread_join. */
typedef struct {
    const char *method;
    char params[128];
    atomic_int *go;
    int delay_microseconds;
    char *raw_reply;
} RaceCall;

static void *race_worker(void *argument) {
    RaceCall *call = argument;
    while (atomic_load_explicit(call->go, memory_order_acquire) == 0) {
        struct timespec pause = { 0, 100000L };
        nanosleep(&pause, NULL);
    }
    if (call->delay_microseconds > 0) {
        struct timespec pause = { 0, (long)call->delay_microseconds * 1000L };
        nanosleep(&pause, NULL);
    }
    char request[512];
    int length = snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":%s}",
        call->method, call->params);
    if (length < 0 || (size_t)length >= sizeof(request)) return NULL;
    call->raw_reply = yone_invoke_json(request);
    if (call->raw_reply != NULL)
        atomic_fetch_add_explicit(&replies_returned, 1UL, memory_order_relaxed);
    return NULL;
}

static Json *consume_race_reply(char *raw) {
    if (raw == NULL) return NULL;
    Json *parsed = json_parse(raw);
    yone_string_free(raw);
    atomic_fetch_add_explicit(&replies_freed, 1UL, memory_order_relaxed);
    return parsed;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    char config[65536];
    size_t used = 0;
    used += (size_t)snprintf(config + used, sizeof(config) - used,
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nproxies:\n");
    for (int i = 0; i < 96; i++) {
        if (i == 0) {
            used += (size_t)snprintf(config + used, sizeof(config) - used,
                "  - {name: n0, type: http, server: 127.0.0.1, port: 21000, username: c-host-user, password: C_HOST_SECRET_741}\n");
        } else if (i == 1) {
            used += (size_t)snprintf(config + used, sizeof(config) - used,
                "  - {name: 'https://demo:SYNTH_C_HOST_PW@edge', type: http, server: 127.0.0.1, port: 21001}\n");
        } else {
            used += (size_t)snprintf(config + used, sizeof(config) - used,
                "  - {name: n%d, type: http, server: 127.0.0.1, port: %d}\n", i, 21000 + i);
        }
    }
    used += (size_t)snprintf(config + used, sizeof(config) - used,
        "proxy-groups:\n  - {name: g, type: select, proxies: [");
    for (int i = 0; i < 96; i++) {
        if (i == 1) {
            used += (size_t)snprintf(config + used, sizeof(config) - used, "%s'https://demo:SYNTH_C_HOST_PW@edge'", i == 0 ? "" : ", ");
        } else {
            used += (size_t)snprintf(config + used, sizeof(config) - used, "%sn%d", i == 0 ? "" : ", ", i);
        }
    }
    snprintf(config + used, sizeof(config) - used, "]}\nrules:\n  - MATCH,DIRECT\n");

    char escaped[140000];
    size_t e = 0;
    e += (size_t)snprintf(escaped + e, sizeof(escaped) - e, "{\"config\":\"");
    for (size_t i = 0; config[i] != '\0' && e + 8 < sizeof(escaped); i++) {
        if (config[i] == '\n') { escaped[e++] = '\\'; escaped[e++] = 'n'; }
        else if (config[i] == '\"') { escaped[e++] = '\\'; escaped[e++] = '"'; }
        else if (config[i] == '\\') { escaped[e++] = '\\'; escaped[e++] = '\\'; }
        else escaped[e++] = config[i];
    }
    snprintf(escaped + e, sizeof(escaped) - e, "\"}");
    char params[70000];
    Json *created = invoke("runtime.create", escaped);
    check(created != NULL && json_get(created, "ok") != NULL, "runtime.create ok");
    const Json *id_value = data_of(created) ? json_get(data_of(created), "runtime") : NULL;
    long long runtime_id = (id_value && id_value->type == JSON_INTEGER) ? id_value->integer : -1;
    check(runtime_id > 0, "runtime id is integer");
    json_free(created);
    if (runtime_id <= 0) return 1;

    char id_params[64];
    snprintf(id_params, sizeof(id_params), "{\"runtime\":%lld}", runtime_id);
    Json *snapshot_reply = invoke("runtime.snapshot", id_params);
    const Json *snapshot = data_of(snapshot_reply);
    check(snapshot != NULL && is_string(json_get(snapshot, "schema"), "yone.host-snapshot.v1"), "snapshot schema");
    check(is_string(json_get(snapshot, "state"), "stopped"), "stopped before start");
    check(is_string(json_get(snapshot, "business_probe"), "not_performed"), "readiness is not a business probe");
    check(is_string(json_get(snapshot, "groups.items.0.decision"), "default_first_member"), "default first member decision");
    const Json *members = json_get(snapshot, "groups.items.0.members");
    check(members != NULL && members->type == JSON_ARRAY && members->count == 32, "first member page bounded to 32");
    check(json_get(snapshot, "groups.items.0.members_next_offset") != NULL
          && json_get(snapshot, "groups.items.0.members_next_offset")->integer == 32, "members next cursor");
    check(snapshot != NULL && json_get(snapshot, "groups.items.0.members.0") != NULL, "member name present");
    char member_cursor[200] = {0};
    const Json *cursor_value = snapshot ? json_get(snapshot, "groups.items.0.members_next_cursor") : NULL;
    check(cursor_value != NULL && cursor_value->type == JSON_STRING && strlen(cursor_value->string) < sizeof(member_cursor), "member next cursor present");
    if (cursor_value && cursor_value->type == JSON_STRING) snprintf(member_cursor, sizeof(member_cursor), "%s", cursor_value->string);
    check(strstr(last_reply, "SYNTH_C_HOST_PW") == NULL, "raw snapshot hides risky member credentials");
    check(strstr(last_reply, "[redacted node g1-1]") != NULL, "risky node uses bounded safe label");
    json_free(snapshot_reply);

    /* Privacy: re-serialize via a fresh invoke response text check is done by
     * checking parsed snapshot never contains a server/credential field. */
    Json *privacy_reply = invoke("runtime.snapshot", id_params);
    check(privacy_reply != NULL && json_get(privacy_reply, "data.username") == NULL, "no username field");
    check(privacy_reply != NULL && json_get(privacy_reply, "data.password") == NULL, "no password field");
    check(strstr(last_reply, "C_HOST_SECRET_741") == NULL, "raw snapshot does not echo synthetic password");
    check(strstr(last_reply, "c-host-user") == NULL, "raw snapshot does not echo synthetic username");
    check(strstr(last_reply, "SYNTH_C_HOST_PW") == NULL, "raw snapshot does not echo synthetic risky name password");
    check(strstr(last_reply, "https://demo") == NULL, "raw snapshot does not echo risky URI");
    check(strstr(last_reply, "21000") == NULL, "raw snapshot does not expose configured server ports");
    json_free(privacy_reply);

    snprintf(params, sizeof(params), "{\"runtime\":%lld,\"member_cursor\":\"%s\"}", runtime_id, member_cursor);
    Json *page2 = invoke("runtime.snapshot", params);
    const Json *page2_members = page2 ? json_get(data_of(page2), "groups.items.0.members") : NULL;
    check(page2_members != NULL && page2_members->type == JSON_ARRAY && page2_members->count == 32, "cursor continuation page bounded to 32");
    check(page2 != NULL && json_get(data_of(page2), "groups.items.0.members.0") != NULL
          && is_string(json_get(data_of(page2), "groups.items.0.members.0"), "n32"), "cursor page starts n32");
    json_free(page2);
    snprintf(params, sizeof(params), "{\"runtime\":%lld,\"member_offset\":32}", runtime_id);
    Json *bare_offset = invoke("runtime.snapshot", params);
    check(is_error(bare_offset, "INVALID_CURSOR"), "bare old offset is rejected as continuation");
    json_free(bare_offset);
    snprintf(params, sizeof(params), "{\"runtime\":%lld,\"group_limit\":65}", runtime_id);
    Json *bad_limit = invoke("runtime.snapshot", params);
    check(is_error(bad_limit, "INVALID_PAGINATION"), "snapshot page ceiling rejects 65");
    json_free(bad_limit);

    Json *started = invoke("runtime.start", id_params);
    char address[128] = {0};
    const Json *addr = started ? json_get(data_of(started), "mixed_address") : NULL;
    if (addr && addr->type == JSON_STRING) snprintf(address, sizeof(address), "%s", addr->string);
    check(address[0] != '\0', "running mixed address");
    json_free(started);

    snprintf(params, sizeof(params), "{\"runtime\":%lld,\"group\":\"g\",\"member\":\"n40\"}", runtime_id);
    Json *selected = invoke("runtime.select_group", params);
    check(selected != NULL && json_get(data_of(selected), "generation") != NULL
          && json_get(data_of(selected), "generation")->integer == 1, "selection keeps generation");
    json_free(selected);
    Json *after_selection = invoke("runtime.snapshot", id_params);
    check(after_selection != NULL && json_get(data_of(after_selection), "selection_revision") != NULL
          && json_get(data_of(after_selection), "selection_revision")->integer == 1, "selection revision increments");
    json_free(after_selection);

    int fd = connect_loopback(address);
    check(fd >= 0, "loopback client connected");
    long long connection_id = -1;
    for (int attempt = 0; attempt < 200 && connection_id < 0; attempt++) {
        Json *connections = invoke("runtime.connections", id_params);
        const Json *data = data_of(connections);
        const Json *id = data ? json_get(data, "items.0.connection_id") : NULL;
        if (id && id->type == JSON_INTEGER) connection_id = id->integer;
        json_free(connections);
        if (connection_id < 0) sleep_ms(10);
    }
    check(connection_id > 0, "idle connection observed with stable id");
    snprintf(params, sizeof(params), "{\"runtime\":%lld,\"connection_id\":%lld}", runtime_id, connection_id);
    Json *close_reply = invoke("runtime.close_connection", params);
    check(close_reply != NULL && json_get(data_of(close_reply), "cancel_requested") != NULL
          && json_get(data_of(close_reply), "cancel_requested")->boolean, "close requests cancellation");
    json_free(close_reply);
    int terminal = 0;
    for (int attempt = 0; attempt < 200 && !terminal; attempt++) {
        Json *connections = invoke("runtime.connections", id_params);
        const Json *state = connections ? json_get(data_of(connections), "items.0.state") : NULL;
        if (state && state->type == JSON_STRING && strcmp(state->string, "cancelled") == 0) terminal = 1;
        json_free(connections);
        if (!terminal) sleep_ms(10);
    }
    check(terminal, "cancelled terminal record retained");
    Json *close_again = invoke("runtime.close_connection", params);
    check(is_error(close_again, "CONNECTION_NOT_ACTIVE"), "closing finished connection fails closed");
    json_free(close_again);
    if (fd >= 0) close(fd);

    Json *destroyed = invoke("runtime.destroy", id_params);
    check(destroyed != NULL && json_get(data_of(destroyed), "destroyed") != NULL
          && json_get(data_of(destroyed), "destroyed")->boolean, "destroy succeeds");
    json_free(destroyed);
    Json *gone = invoke("runtime.snapshot", id_params);
    check(is_error(gone, "RUNTIME_NOT_FOUND"), "destroyed handle rejects snapshot");
    json_free(gone);

    /* ===================== Extended R2 C ABI regression ===================== */

    /* Public ABI, NULL handling, malformed request and string lifetime. */
    check(yone_abi_version() == 1, "public ABI version is 1");
    yone_string_free(NULL);
    yone_string_free(NULL);
    check(1, "yone_string_free(NULL) is a no-op");
    char *null_reply = yone_invoke_json(NULL);
    if (null_reply != NULL) atomic_fetch_add_explicit(&replies_returned, 1UL, memory_order_relaxed);
    Json *null_parsed = null_reply != NULL ? json_parse(null_reply) : NULL;
    check(is_error(null_parsed, "INVALID_REQUEST"), "NULL request returns INVALID_REQUEST");
    json_free(null_parsed);
    if (null_reply != NULL) {
        yone_string_free(null_reply);
        atomic_fetch_add_explicit(&replies_freed, 1UL, memory_order_relaxed);
    }
    char *malformed_reply = yone_invoke_json("{\"method\":");
    if (malformed_reply != NULL) atomic_fetch_add_explicit(&replies_returned, 1UL, memory_order_relaxed);
    Json *malformed_parsed = malformed_reply != NULL ? json_parse(malformed_reply) : NULL;
    check(is_error(malformed_parsed, "INVALID_REQUEST"), "malformed request returns INVALID_REQUEST");
    json_free(malformed_parsed);
    if (malformed_reply != NULL) {
        yone_string_free(malformed_reply);
        atomic_fetch_add_explicit(&replies_freed, 1UL, memory_order_relaxed);
    }
    int stress_ok = 1;
    for (int i = 0; i < 128; i++) {
        Json *stress = invoke("runtime.status", "{\"runtime\":999999999}");
        if (!is_error(stress, "RUNTIME_NOT_FOUND")) stress_ok = 0;
        json_free(stress);
    }
    check(stress_ok, "128 repeated error replies stay valid across free/reuse");

    /* -------- R2.1 Authenticated DIRECT HTTP roundtrip and auth failures -------- */
    Fixture origin;
    int fixture_ok = fixture_start(&origin, FIXTURE_ORIGIN, 0);
    check(fixture_ok == 0, "origin fixture listens on loopback");
    if (fixture_ok != 0) return 1;
    long long rt_direct = create_runtime(EXT_DIRECT_CFG);
    check(rt_direct > 0, "authenticated direct runtime created");
    if (rt_direct <= 0) return 1;
    char direct_address[128] = {0};
    check(start_runtime(rt_direct, direct_address, sizeof(direct_address)),
        "authenticated direct runtime started");
    char response[4096];
    int client = connect_loopback(direct_address);
    check(client >= 0, "authenticated direct client connected to loopback listener");
    if (client >= 0) configure_timeout(client, 5);
    int sent = client >= 0 ? send_proxy_get(client, origin.port, "/synthetic?x=1", EXT_ORIGIN_AUTH) : -1;
    ssize_t resp_len = (client >= 0 && sent == 0)
        ? read_proxy_response(client, response, sizeof(response)) : -1;
    if (client >= 0) close(client);
    check(sent == 0, "authenticated absolute-form GET sent to real mixed listener");
    check(resp_len > 0 && response_is_origin_ok(response),
        "authenticated GET relays synthetic origin response");
    long long direct_id = max_connection_id(rt_direct);
    check(direct_id == 1, "first connection id starts at 1 for a fresh runtime");
    ConnView direct_conn;
    int direct_completed = wait_connection_state(rt_direct, direct_id, "completed", &direct_conn);
    check(direct_completed, "authenticated direct connection reaches completed terminal");
    check(direct_conn.generation == 1 && strcmp(direct_conn.stage, "completed") == 0
        && strcmp(direct_conn.state, "completed") == 0 && direct_conn.cancel_requested == 0,
        "completed direct record has generation 1 and terminal fields");
    check(direct_conn.bytes_down == (long long)resp_len && direct_conn.bytes_up > 0,
        "direct session counts relayed business bytes");
    check(strstr(last_reply, "synthetic-pass") == NULL && strstr(last_reply, "alice") == NULL
        && strstr(last_reply, "/synthetic") == NULL,
        "connections reply hides credentials and request path");

    long long s_gen = -1, s_acc = -1, s_act = -1, s_dir = -1, s_prox = -1;
    long long s_rej = -1, s_fail = -1, s_can = -1;
    char status_address[128] = {0};
    int status_ok = status_probe(rt_direct, status_address, sizeof(status_address),
        &s_gen, &s_acc, &s_act, &s_dir, &s_prox, &s_rej, &s_fail, &s_can);
    check(status_ok && strcmp(status_address, direct_address) == 0,
        "direct status reports running at the same mixed address");
    check(s_gen == 1 && s_acc == 1 && s_act == 0 && s_dir == 1 && s_prox == 0 && s_fail == 0,
        "direct stats count one completed direct session");
    check(strstr(last_reply, "synthetic-pass") == NULL && strstr(last_reply, "alice") == NULL,
        "status reply hides authentication material");

    client = connect_loopback(direct_address);
    if (client >= 0) configure_timeout(client, 5);
    sent = client >= 0 ? send_proxy_get(client, origin.port, "/missing-auth", NULL) : -1;
    resp_len = (client >= 0 && sent == 0)
        ? read_proxy_response(client, response, sizeof(response)) : -1;
    if (client >= 0) close(client);
    check(sent == 0 && resp_len > 0 && response_is_407(response),
        "missing proxy auth receives 407 challenge");
    ConnView missing_conn;
    long long missing_id = max_connection_id(rt_direct);
    check(wait_connection_state(rt_direct, missing_id, "failed", &missing_conn),
        "missing auth session ends failed");
    check(missing_conn.generation == 1 && missing_conn.cancel_requested == 0,
        "missing auth failure keeps generation and is not cancelled");

    client = connect_loopback(direct_address);
    if (client >= 0) configure_timeout(client, 5);
    sent = client >= 0 ? send_proxy_get(client, origin.port, "/wrong-auth", EXT_BAD_AUTH) : -1;
    resp_len = (client >= 0 && sent == 0)
        ? read_proxy_response(client, response, sizeof(response)) : -1;
    if (client >= 0) close(client);
    check(sent == 0 && resp_len > 0 && response_is_407(response),
        "wrong proxy auth receives 407 challenge");
    ConnView wrong_conn;
    long long wrong_id = max_connection_id(rt_direct);
    check(wrong_id > missing_id && wait_connection_state(rt_direct, wrong_id, "failed", &wrong_conn),
        "wrong auth session ends failed with a fresh connection id");
    status_ok = status_probe(rt_direct, status_address, sizeof(status_address),
        &s_gen, &s_acc, &s_act, &s_dir, &s_prox, &s_rej, &s_fail, &s_can);
    check(status_ok && s_gen == 1 && s_acc == 3 && s_dir == 1 && s_fail == 2 && s_act == 0,
        "rejected auth attempts never increment direct success stats");
    fixture_stop(&origin);
    check(origin.accepted == 1 && origin.requests == 1 && origin.setup_errors == 0,
        "origin fixture saw exactly one authenticated request");
    check(origin.host_mismatches == 0 && origin.auth_leaks == 0
        && origin.last_proxy_auth[0] == '\0' && origin.last_host[0] != '\0',
        "origin sees rewritten Host and no Proxy-Authorization leak");
    check(strcmp(origin.last_line, "GET /synthetic?x=1 HTTP/1.1") == 0,
        "origin receives origin-form request line");
    check((long long)origin.last_request_bytes == direct_conn.bytes_up,
        "business bytes_up matches forwarded request bytes");
    Json *destroyed_direct = destroy_runtime_reply(rt_direct);
    check(reply_ok(destroyed_direct) && bool_at(destroyed_direct, "data.destroyed") == 1,
        "direct runtime destroyed");
    json_free(destroyed_direct);

    /* -------- R2.2 Authenticated named HTTP upstream CONNECT roundtrip -------- */
    Fixture named;
    fixture_ok = fixture_start(&named, FIXTURE_NAMED, 34567);
    check(fixture_ok == 0, "named upstream fixture listens on loopback");
    if (fixture_ok != 0) return 1;
    char named_config[4096];
    int named_length = snprintf(named_config, sizeof(named_config),
        EXT_BASE EXT_AUTH
        "proxies:\n  - {name: up, type: http, server: 127.0.0.1, port: %d, username: 'up-user', password: 'up-secret-marker'}\n"
        "proxy-groups:\n  - {name: g, type: select, proxies: [up]}\n"
        "rules:\n  - MATCH,g\n", named.port);
    check(named_length > 0 && (size_t)named_length < sizeof(named_config),
        "named upstream synthetic config built");
    long long rt_named = create_runtime(named_config);
    check(rt_named > 0, "authenticated named-upstream runtime created");
    if (rt_named <= 0) return 1;
    char named_address[128] = {0};
    check(start_runtime(rt_named, named_address, sizeof(named_address)),
        "authenticated named-upstream runtime started");
    client = connect_loopback(named_address);
    if (client >= 0) configure_timeout(client, 5);
    sent = client >= 0 ? send_proxy_get(client, 34567, "/synthetic-named?y=2", EXT_ORIGIN_AUTH) : -1;
    resp_len = (client >= 0 && sent == 0)
        ? read_proxy_response(client, response, sizeof(response)) : -1;
    if (client >= 0) close(client);
    check(sent == 0 && resp_len > 0 && response_is_origin_ok(response),
        "named upstream authenticated CONNECT relays synthetic response");
    long long named_id = max_connection_id(rt_named);
    ConnView named_conn;
    int named_completed = wait_connection_state(rt_named, named_id, "completed", &named_conn);
    check(named_id == 1 && named_completed, "named session reaches completed terminal");
    check(named_conn.generation == 1 && strcmp(named_conn.stage, "completed") == 0
        && strcmp(named_conn.state, "completed") == 0 && named_conn.cancel_requested == 0,
        "named completed record has generation 1 and terminal fields");
    check(named_conn.bytes_down == (long long)resp_len && named_conn.bytes_up > 0,
        "named session counts tunneled business bytes");
    check(strstr(last_reply, "up-secret-marker") == NULL && strstr(last_reply, "synthetic-pass") == NULL
        && strstr(last_reply, "alice") == NULL && strstr(last_reply, EXT_UPSTREAM_AUTH) == NULL,
        "named connections reply hides inbound and upstream credentials");
    status_ok = status_probe(rt_named, status_address, sizeof(status_address),
        &s_gen, &s_acc, &s_act, &s_dir, &s_prox, &s_rej, &s_fail, &s_can);
    check(status_ok && s_gen == 1 && s_acc == 1 && s_prox == 1 && s_dir == 0
        && s_act == 0 && s_rej == 0 && s_fail == 0,
        "named route stats count one completed proxied session");
    check(strstr(last_reply, "up-secret-marker") == NULL && strstr(last_reply, "synthetic-pass") == NULL,
        "named status reply hides credentials");
    fixture_stop(&named);
    check(named.accepted == 1 && named.requests == 1 && named.setup_errors == 0,
        "named fixture accepted one CONNECT tunnel and request");
    check(named.named_target_mismatches == 0 && named.named_auth_mismatches == 0,
        "named upstream receives CONNECT target and Basic node credentials");
    check(strcmp(named.connect_line, "CONNECT 127.0.0.1:34567 HTTP/1.1") == 0
        && strcmp(named.connect_auth, EXT_UPSTREAM_AUTH) == 0,
        "named fixture observed exact CONNECT line and upstream auth header");
    check(named.host_mismatches == 0 && named.auth_leaks == 0
        && named.last_proxy_auth[0] == '\0' && named.last_host[0] != '\0',
        "tunneled GET rewrites Host and leaks no proxy credentials");
    check(strcmp(named.last_line, "GET /synthetic-named?y=2 HTTP/1.1") == 0,
        "named fixture saw origin-form tunneled GET");
    Json *destroyed_named = destroy_runtime_reply(rt_named);
    check(reply_ok(destroyed_named) && bool_at(destroyed_named, "data.destroyed") == 1,
        "named runtime destroyed");
    json_free(destroyed_named);

    /* -------- R2.3 Two active instances: same connection id, independent cancel -------- */
    fixture_ok = fixture_start(&origin, FIXTURE_ORIGIN, 0);
    check(fixture_ok == 0, "dual-instance origin fixture listens on loopback");
    if (fixture_ok != 0) return 1;
    long long rt_a = create_runtime(EXT_DIRECT_CFG);
    long long rt_b = create_runtime(EXT_DIRECT_CFG);
    check(rt_a > 0 && rt_b > 0 && rt_a != rt_b,
        "two independent runtimes created with distinct runtime ids");
    if (rt_a <= 0 || rt_b <= 0) return 1;
    char addr_a[128] = {0}, addr_b[128] = {0};
    check(start_runtime(rt_a, addr_a, sizeof(addr_a))
        && start_runtime(rt_b, addr_b, sizeof(addr_b)),
        "two instances start and run simultaneously");
    check(addr_a[0] != '\0' && addr_b[0] != '\0' && strcmp(addr_a, addr_b) != 0,
        "two simultaneous instances listen on distinct loopback addresses");
    long long gen_a = -1, acc_a = -1, act_a = -1, dir_a = -1, prox_a = -1;
    long long rej_a = -1, fail_a = -1, can_a = -1;
    long long gen_b = -1, acc_b = -1, act_b = -1, dir_b = -1, prox_b = -1;
    long long rej_b = -1, fail_b = -1, can_b = -1;
    char status_a[128] = {0}, status_b[128] = {0};
    int st_a = status_probe(rt_a, status_a, sizeof(status_a),
        &gen_a, &acc_a, &act_a, &dir_a, &prox_a, &rej_a, &fail_a, &can_a);
    int st_b = status_probe(rt_b, status_b, sizeof(status_b),
        &gen_b, &acc_b, &act_b, &dir_b, &prox_b, &rej_b, &fail_b, &can_b);
    check(st_a && st_b && strcmp(status_a, addr_a) == 0 && strcmp(status_b, addr_b) == 0
        && gen_a == 1 && gen_b == 1,
        "both instances report running at their own addresses");
    int idle_a = connect_loopback(addr_a);
    int idle_b = connect_loopback(addr_b);
    if (idle_a >= 0) configure_timeout(idle_a, 5);
    if (idle_b >= 0) configure_timeout(idle_b, 5);
    check(idle_a >= 0 && idle_b >= 0, "idle clients connect to both instances");
    ConnView conn_a, conn_b;
    int active_a = wait_active_connection(rt_a, &conn_a);
    int active_b = wait_active_connection(rt_b, &conn_b);
    check(active_a && active_b, "each instance observes its active loopback connection");
    check(conn_a.connection_id > 0 && conn_a.connection_id == conn_b.connection_id,
        "both instances assign the same per-instance connection id");
    check(conn_a.generation == 1 && conn_b.generation == 1,
        "both idle connections belong to generation 1");
    check(conn_a.cancel_requested == 0 && conn_b.cancel_requested == 0,
        "idle connections start uncancelled");
    snprintf(params, sizeof(params), "{\"runtime\":%lld,\"connection_id\":%lld}",
        rt_a, conn_a.connection_id);
    Json *close_a = invoke("runtime.close_connection", params);
    check(reply_ok(close_a) && bool_at(close_a, "data.cancel_requested") == 1
        && is_string(json_get(close_a, "data.state"), "active"),
        "cancelling instance A reports active cancellation");
    json_free(close_a);
    ConnView cancelled_a;
    check(wait_connection_state(rt_a, conn_a.connection_id, "cancelled", &cancelled_a),
        "instance A connection reaches cancelled terminal");
    check(cancelled_a.generation == 1 && cancelled_a.cancel_requested == 1,
        "instance A cancelled terminal keeps generation and cancel flag");
    ConnView still_b;
    int b_still_active = get_connection(rt_b, conn_b.connection_id, &still_b);
    check(b_still_active && strcmp(still_b.state, "active") == 0 && still_b.cancel_requested == 0,
        "instance B same-numbered connection stays active and uncancelled after A cancel");
    st_a = status_probe(rt_a, status_a, sizeof(status_a),
        &gen_a, &acc_a, &act_a, &dir_a, &prox_a, &rej_a, &fail_a, &can_a);
    check(st_a && gen_a == 1 && acc_a == 1 && act_a == 0 && can_a == 1 && dir_a == 0,
        "instance A stats record one cancelled session");
    st_b = status_probe(rt_b, status_b, sizeof(status_b),
        &gen_b, &acc_b, &act_b, &dir_b, &prox_b, &rej_b, &fail_b, &can_b);
    check(st_b && gen_b == 1 && acc_b == 1 && act_b == 1 && can_b == 0 && dir_b == 0,
        "instance B stats unaffected while its connection is active");
    sent = idle_b >= 0 ? send_proxy_get(idle_b, origin.port, "/from-instance-b", EXT_ORIGIN_AUTH) : -1;
    resp_len = (idle_b >= 0 && sent == 0)
        ? read_proxy_response(idle_b, response, sizeof(response)) : -1;
    check(sent == 0 && resp_len > 0 && response_is_origin_ok(response),
        "instance B idle connection completes authenticated real relay");
    if (idle_b >= 0) close(idle_b);
    if (idle_a >= 0) close(idle_a);
    ConnView completed_b;
    check(wait_connection_state(rt_b, conn_b.connection_id, "completed", &completed_b),
        "instance B same-numbered connection reaches completed terminal");
    check(completed_b.generation == 1 && completed_b.connection_id == conn_a.connection_id
        && completed_b.bytes_down == (long long)resp_len && completed_b.bytes_up > 0,
        "instance B completion keeps shared number, generation and byte counters");
    ConnView a_after;
    int a_still_cancelled = get_connection(rt_a, conn_a.connection_id, &a_after);
    check(a_still_cancelled && strcmp(a_after.state, "cancelled") == 0,
        "cancelled instance A stays cancelled after B completes");
    snprintf(params, sizeof(params), "{\"runtime\":%lld,\"connection_id\":%lld}",
        rt_b, conn_b.connection_id);
    Json *close_b_done = invoke("runtime.close_connection", params);
    check(is_error(close_b_done, "CONNECTION_NOT_ACTIVE"),
        "closing instance B finished connection fails closed");
    json_free(close_b_done);
    snprintf(params, sizeof(params), "{\"runtime\":%lld,\"connection_id\":%lld}",
        rt_a, conn_a.connection_id);
    Json *close_a_again = invoke("runtime.close_connection", params);
    check(is_error(close_a_again, "CONNECTION_NOT_ACTIVE"),
        "closing instance A cancelled connection fails closed");
    json_free(close_a_again);
    st_a = status_probe(rt_a, status_a, sizeof(status_a),
        &gen_a, &acc_a, &act_a, &dir_a, &prox_a, &rej_a, &fail_a, &can_a);
    check(st_a && gen_a == 1 && acc_a == 1 && act_a == 0 && can_a == 1 && dir_a == 0,
        "instance A final stats remain cancelled");
    st_b = status_probe(rt_b, status_b, sizeof(status_b),
        &gen_b, &acc_b, &act_b, &dir_b, &prox_b, &rej_b, &fail_b, &can_b);
    check(st_b && gen_b == 1 && acc_b == 1 && act_b == 0 && dir_b == 1 && can_b == 0,
        "instance B final stats record one completed direct session");
    fixture_stop(&origin);
    check(origin.accepted == 1 && origin.requests == 1 && origin.setup_errors == 0
        && origin.auth_leaks == 0 && origin.host_mismatches == 0,
        "instance B relay reached origin exactly once with cleaned auth");
    Json *destroy_a = destroy_runtime_reply(rt_a);
    Json *destroy_b = destroy_runtime_reply(rt_b);
    check(reply_ok(destroy_a) && bool_at(destroy_a, "data.destroyed") == 1
        && reply_ok(destroy_b) && bool_at(destroy_b, "data.destroyed") == 1,
        "both instances destroy independently");
    json_free(destroy_a);
    json_free(destroy_b);

    /* -------- R2.4 Close versus destroy race on concurrent C threads -------- */
    int race_iterations = 8;
    int race_setup_ok = 1;
    int race_destroy_ok = 0;
    int race_close_admitted = 0;
    int race_close_retired = 0;
    int race_close_invalid = 0;
    int race_post_retired = 0;
    for (int iter = 0; iter < race_iterations; iter++) {
        long long race_rt = create_runtime(EXT_OPEN_CFG);
        char race_addr[128] = {0};
        int setup_ok = race_rt > 0 && start_runtime(race_rt, race_addr, sizeof(race_addr));
        int idle = -1;
        ConnView active;
        memset(&active, 0, sizeof(active));
        if (setup_ok) {
            idle = connect_loopback(race_addr);
            if (idle >= 0) configure_timeout(idle, 5);
            if (idle < 0 || !wait_active_connection(race_rt, &active)) setup_ok = 0;
        }
        int race_ran = 0;
        if (setup_ok) {
            atomic_int go;
            atomic_init(&go, 0);
            RaceCall closer;
            memset(&closer, 0, sizeof(closer));
            closer.method = "runtime.close_connection";
            closer.go = &go;
            closer.delay_microseconds = (iter % 2 == 0) ? 0 : 350;
            snprintf(closer.params, sizeof(closer.params),
                "{\"runtime\":%lld,\"connection_id\":%lld}", race_rt, active.connection_id);
            RaceCall destroyer;
            memset(&destroyer, 0, sizeof(destroyer));
            destroyer.method = "runtime.destroy";
            destroyer.go = &go;
            destroyer.delay_microseconds = (iter % 2 == 0) ? 350 : 0;
            snprintf(destroyer.params, sizeof(destroyer.params), "{\"runtime\":%lld}", race_rt);
            pthread_t closer_thread, destroyer_thread;
            int closer_started = pthread_create(&closer_thread, NULL, race_worker, &closer);
            int destroyer_started = closer_started == 0
                ? pthread_create(&destroyer_thread, NULL, race_worker, &destroyer) : -1;
            if (closer_started == 0 && destroyer_started == 0) {
                race_ran = 1;
                atomic_store_explicit(&go, 1, memory_order_release);
                pthread_join(closer_thread, NULL);
                pthread_join(destroyer_thread, NULL);
                Json *close_parsed = consume_race_reply(closer.raw_reply);
                Json *destroy_parsed = consume_race_reply(destroyer.raw_reply);
                if (destroy_parsed != NULL && reply_ok(destroy_parsed)
                    && bool_at(destroy_parsed, "data.destroyed") == 1) race_destroy_ok++;
                if (close_parsed != NULL && reply_ok(close_parsed)
                    && bool_at(close_parsed, "data.cancel_requested") == 1) race_close_admitted++;
                else if (is_error(close_parsed, "RUNTIME_NOT_FOUND")) race_close_retired++;
                else race_close_invalid++;
                json_free(close_parsed);
                json_free(destroy_parsed);
                char race_params[128];
                snprintf(race_params, sizeof(race_params), "{\"runtime\":%lld}", race_rt);
                int post_ok = 1;
                Json *post = invoke("runtime.connections", race_params);
                if (!is_error(post, "RUNTIME_NOT_FOUND")) post_ok = 0;
                json_free(post);
                post = invoke("runtime.destroy", race_params);
                if (!is_error(post, "RUNTIME_NOT_FOUND")) post_ok = 0;
                json_free(post);
                post = invoke("runtime.close_connection", closer.params);
                if (!is_error(post, "RUNTIME_NOT_FOUND")) post_ok = 0;
                json_free(post);
                if (post_ok) race_post_retired++;
            } else {
                atomic_store(&go, 1);
                if (closer_started == 0) pthread_join(closer_thread, NULL);
                if (destroyer_started == 0) pthread_join(destroyer_thread, NULL);
                Json *partial_one = consume_race_reply(closer.raw_reply);
                Json *partial_two = consume_race_reply(destroyer.raw_reply);
                json_free(partial_one);
                json_free(partial_two);
                race_setup_ok = 0;
            }
        } else {
            race_setup_ok = 0;
        }
        if (idle >= 0) close(idle);
        if (!race_ran && race_rt > 0) {
            Json *cleanup = destroy_runtime_reply(race_rt);
            json_free(cleanup);
        }
    }
    check(race_setup_ok, "close/destroy race fixtures set up and ran");
    check(race_destroy_ok == race_iterations, "destroy succeeds in every close/destroy race");
    check(race_close_invalid == 0 && race_close_admitted + race_close_retired == race_iterations,
        "close result linearizes to admitted cancel or retired runtime");
    check(race_post_retired == race_iterations, "post-race calls observe retired runtime");
    printf("race_diagnostics: close_destroy iterations=%d close_admitted=%d close_retired=%d destroy_ok=%d\n",
        race_iterations, race_close_admitted, race_close_retired, race_destroy_ok);

    int double_iterations = 4;
    int double_setup_ok = 1;
    int double_winners = 0;
    int double_not_found = 0;
    int double_invalid = 0;
    int double_post_ok = 0;
    for (int iter = 0; iter < double_iterations; iter++) {
        long long double_rt = create_runtime(EXT_OPEN_CFG);
        char double_addr[128] = {0};
        int setup_ok = double_rt > 0 && start_runtime(double_rt, double_addr, sizeof(double_addr));
        int race_ran = 0;
        if (setup_ok) {
            atomic_int go;
            atomic_init(&go, 0);
            RaceCall first, second;
            memset(&first, 0, sizeof(first));
            memset(&second, 0, sizeof(second));
            first.method = "runtime.destroy";
            second.method = "runtime.destroy";
            first.go = &go;
            second.go = &go;
            snprintf(first.params, sizeof(first.params), "{\"runtime\":%lld}", double_rt);
            snprintf(second.params, sizeof(second.params), "{\"runtime\":%lld}", double_rt);
            pthread_t first_thread, second_thread;
            int first_started = pthread_create(&first_thread, NULL, race_worker, &first);
            int second_started = first_started == 0
                ? pthread_create(&second_thread, NULL, race_worker, &second) : -1;
            if (first_started == 0 && second_started == 0) {
                race_ran = 1;
                atomic_store_explicit(&go, 1, memory_order_release);
                pthread_join(first_thread, NULL);
                pthread_join(second_thread, NULL);
                Json *first_reply = consume_race_reply(first.raw_reply);
                Json *second_reply = consume_race_reply(second.raw_reply);
                int first_won = reply_ok(first_reply) && bool_at(first_reply, "data.destroyed") == 1;
                int second_won = reply_ok(second_reply) && bool_at(second_reply, "data.destroyed") == 1;
                int first_missing = is_error(first_reply, "RUNTIME_NOT_FOUND");
                int second_missing = is_error(second_reply, "RUNTIME_NOT_FOUND");
                if ((first_won && second_missing) || (second_won && first_missing)) double_winners++;
                else double_invalid++;
                if (first_missing) double_not_found++;
                if (second_missing) double_not_found++;
                json_free(first_reply);
                json_free(second_reply);
                char double_params[128];
                snprintf(double_params, sizeof(double_params), "{\"runtime\":%lld}", double_rt);
                Json *post = invoke("runtime.connections", double_params);
                if (is_error(post, "RUNTIME_NOT_FOUND")) double_post_ok++;
                json_free(post);
            } else {
                atomic_store(&go, 1);
                if (first_started == 0) pthread_join(first_thread, NULL);
                if (second_started == 0) pthread_join(second_thread, NULL);
                Json *partial_one = consume_race_reply(first.raw_reply);
                Json *partial_two = consume_race_reply(second.raw_reply);
                json_free(partial_one);
                json_free(partial_two);
                double_setup_ok = 0;
            }
        } else {
            double_setup_ok = 0;
        }
        if (!race_ran && double_rt > 0) {
            Json *cleanup = destroy_runtime_reply(double_rt);
            json_free(cleanup);
        }
    }
    check(double_setup_ok, "double-destroy race fixtures set up and ran");
    check(double_winners == double_iterations && double_not_found == double_iterations
        && double_invalid == 0,
        "double destroy has one winner and one RUNTIME_NOT_FOUND per iteration");
    check(double_post_ok == double_iterations, "double destroy leaves no runtime handle");
    printf("race_diagnostics: double_destroy iterations=%d one_winner=%d not_found_replies=%d\n",
        double_iterations, double_winners, double_not_found);

    /* -------- R2.5 Failed and successful reload with old/new connections -------- */
    Fixture reload_origin;
    fixture_ok = fixture_start(&reload_origin, FIXTURE_ORIGIN, 0);
    check(fixture_ok == 0, "reload origin fixture listens on loopback");
    if (fixture_ok != 0) return 1;
    long long rt_reload = create_runtime(EXT_DIRECT_CFG);
    check(rt_reload > 0, "reload runtime created in generation 1");
    if (rt_reload <= 0) return 1;
    char reload_addr[128] = {0};
    check(start_runtime(rt_reload, reload_addr, sizeof(reload_addr)),
        "generation 1 reload runtime started");
    int old_fd = connect_loopback(reload_addr);
    if (old_fd >= 0) configure_timeout(old_fd, 5);
    check(old_fd >= 0, "old-generation idle connection established");
    ConnView old_conn;
    int old_active = wait_active_connection(rt_reload, &old_conn);
    check(old_active && old_conn.generation == 1
        && strcmp(old_conn.state, "active") == 0 && old_conn.cancel_requested == 0,
        "old connection pinned to generation 1 before reload");
    long long old_id = old_conn.connection_id;
    const char malformed_cfg[] = EXT_BASE EXT_AUTH EXT_DIRECT_RULES
        "broken: [RELOAD_SECRET_MARKER_UNTERMINATED\n";
    Json *bad_reload = invoke_config("runtime.reload", rt_reload, malformed_cfg);
    const Json *error_message = bad_reload ? json_get(bad_reload, "error.message") : NULL;
    check(is_error(bad_reload, "RELOAD_INVALID_CONFIG"),
        "malformed reload returns RELOAD_INVALID_CONFIG");
    check(error_message != NULL && error_message->type == JSON_STRING
        && strncmp(error_message->string, "candidate configuration rejected: ",
            strlen("candidate configuration rejected: ")) == 0,
        "failed reload error identifies candidate rejection");
    check(strstr(last_reply, "RELOAD_SECRET_MARKER_UNTERMINATED") == NULL,
        "failed reload reply does not echo candidate secret");
    json_free(bad_reload);
    const char immutable_cfg[] =
        "yone-profile: full-v2\nmode: rule\nmixed-port: 12345\nbind-address: 127.0.0.1\n"
        "log-level: info\nauthentication:\n  - 'alice:synthetic-pass'\nrules:\n  - MATCH,DIRECT\n";
    Json *immutable_reload = invoke_config("runtime.reload", rt_reload, immutable_cfg);
    const Json *immutable_message = immutable_reload ? json_get(immutable_reload, "error.message") : NULL;
    check(is_error(immutable_reload, "RELOAD_IMMUTABLE_FIELD"),
        "immutable candidate reload returns RELOAD_IMMUTABLE_FIELD");
    check(immutable_message != NULL && immutable_message->type == JSON_STRING
        && strcmp(immutable_message->string,
            "bind-address, mixed-port and log-level cannot change while running") == 0,
        "immutable reload reports immutable fields");
    json_free(immutable_reload);
    long long r_gen = -1, r_acc = -1, r_act = -1, r_dir = -1, r_prox = -1;
    long long r_rej = -1, r_fail = -1, r_can = -1;
    char reload_status_addr[128] = {0};
    int reload_status_ok = status_probe(rt_reload, reload_status_addr, sizeof(reload_status_addr),
        &r_gen, &r_acc, &r_act, &r_dir, &r_prox, &r_rej, &r_fail, &r_can);
    check(reload_status_ok && r_gen == 1 && strcmp(reload_status_addr, reload_addr) == 0
        && r_acc == 1 && r_act == 1,
        "failed reload leaves generation 1 running and old connection active");
    ConnView after_failed_old;
    int failed_old_ok = get_connection(rt_reload, old_id, &after_failed_old);
    check(failed_old_ok && strcmp(after_failed_old.state, "active") == 0
        && after_failed_old.generation == 1 && after_failed_old.cancel_requested == 0,
        "old connection survives failed reloads uncancelled");
    int post_fail_fd = connect_loopback(reload_addr);
    if (post_fail_fd >= 0) configure_timeout(post_fail_fd, 5);
    check(post_fail_fd >= 0, "new connection after failed reload accepted");
    sent = post_fail_fd >= 0
        ? send_proxy_get(post_fail_fd, reload_origin.port, "/after-failed-reload", EXT_ORIGIN_AUTH) : -1;
    resp_len = (post_fail_fd >= 0 && sent == 0)
        ? read_proxy_response(post_fail_fd, response, sizeof(response)) : -1;
    if (post_fail_fd >= 0) close(post_fail_fd);
    check(sent == 0 && resp_len > 0 && response_is_origin_ok(response),
        "new session after failed reload serves generation 1 config");
    long long post_fail_id = max_connection_id(rt_reload);
    ConnView post_fail_conn;
    int post_fail_done = wait_connection_state(rt_reload, post_fail_id, "completed", &post_fail_conn);
    check(post_fail_id == old_id + 1 && post_fail_done && post_fail_conn.generation == 1
        && post_fail_conn.bytes_down == (long long)resp_len,
        "failed-reload new session completes under generation 1");
    ConnView old_still;
    int old_still_ok = get_connection(rt_reload, old_id, &old_still);
    check(old_still_ok && strcmp(old_still.state, "active") == 0 && old_still.generation == 1,
        "old connection remains active after failed reload and new generation-1 session");
    Json *good_reload = invoke_config("runtime.reload", rt_reload, EXT_REJECT_CFG);
    check(reply_ok(good_reload) && int_at(good_reload, "data.previous_generation") == 1
        && int_at(good_reload, "data.generation") == 2,
        "successful reload advances generation 1 to 2");
    check(strstr(last_reply, "synthetic-pass") == NULL && strstr(last_reply, "alice") == NULL,
        "successful reload reply hides credentials");
    json_free(good_reload);
    reload_status_ok = status_probe(rt_reload, reload_status_addr, sizeof(reload_status_addr),
        &r_gen, &r_acc, &r_act, &r_dir, &r_prox, &r_rej, &r_fail, &r_can);
    check(reload_status_ok && r_gen == 2 && strcmp(reload_status_addr, reload_addr) == 0,
        "successful reload keeps listener address and reports generation 2");
    ConnView old_after_reload;
    int old_after_reload_ok = get_connection(rt_reload, old_id, &old_after_reload);
    check(old_after_reload_ok && strcmp(old_after_reload.state, "active") == 0
        && old_after_reload.generation == 1,
        "old connection remains pinned to generation 1 after reload");
    sent = old_fd >= 0
        ? send_proxy_get(old_fd, reload_origin.port, "/old-generation-still-serves", EXT_ORIGIN_AUTH) : -1;
    resp_len = (old_fd >= 0 && sent == 0)
        ? read_proxy_response(old_fd, response, sizeof(response)) : -1;
    if (old_fd >= 0) close(old_fd);
    check(sent == 0 && resp_len > 0 && response_is_origin_ok(response),
        "old connection still relays real I/O through generation 1 snapshot after reload");
    ConnView old_done;
    int old_done_ok = wait_connection_state(rt_reload, old_id, "completed", &old_done);
    check(old_done_ok && old_done.generation == 1 && old_done.bytes_down == (long long)resp_len,
        "old connection terminal record stays generation 1 after reload");
    long long before_new_id = max_connection_id(rt_reload);
    int new_fd = connect_loopback(reload_addr);
    if (new_fd >= 0) configure_timeout(new_fd, 5);
    check(new_fd >= 0, "new connection after reload accepted by same listener");
    sent = new_fd >= 0
        ? send_proxy_get(new_fd, reload_origin.port, "/new-session-rejected-gen2", EXT_ORIGIN_AUTH) : -1;
    resp_len = (new_fd >= 0 && sent == 0)
        ? read_proxy_response(new_fd, response, sizeof(response)) : -1;
    if (new_fd >= 0) close(new_fd);
    check(sent == 0 && resp_len > 0 && response_is_403(response),
        "new session after reload receives generation 2 REJECT decision");
    long long new_id = max_connection_id(rt_reload);
    check(new_id == before_new_id + 1 && new_id > post_fail_id,
        "new generation session gets a fresh connection id");
    ConnView new_conn;
    int new_done = wait_connection_state(rt_reload, new_id, "rejected", &new_conn);
    check(new_done && new_conn.generation == 2, "new session terminal record is pinned to generation 2 and rejected");
    check(strstr(last_reply, "synthetic-pass") == NULL && strstr(last_reply, "alice") == NULL
        && strstr(last_reply, "/new-session-rejected") == NULL,
        "rejected connection reply hides credentials and request path");
    reload_status_ok = status_probe(rt_reload, reload_status_addr, sizeof(reload_status_addr),
        &r_gen, &r_acc, &r_act, &r_dir, &r_prox, &r_rej, &r_fail, &r_can);
    check(reload_status_ok && r_gen == 2 && r_acc == 3 && r_dir == 2 && r_rej == 1
        && r_act == 0 && r_fail == 0,
        "reload scenario stats show two old direct sessions and one new rejected session");
    fixture_stop(&reload_origin);
    check(reload_origin.accepted == 2 && reload_origin.requests == 2
        && reload_origin.setup_errors == 0 && reload_origin.host_mismatches == 0
        && reload_origin.auth_leaks == 0,
        "origin fixture saw both generation-1 relays with clean auth");
    check(strcmp(reload_origin.last_line, "GET /old-generation-still-serves HTTP/1.1") == 0,
        "old generation relay carried its original request after reload");
    Json *destroyed_reload = destroy_runtime_reply(rt_reload);
    check(reply_ok(destroyed_reload) && bool_at(destroyed_reload, "data.destroyed") == 1,
        "reload runtime destroyed");
    json_free(destroyed_reload);

    unsigned long returned = atomic_load(&replies_returned);
    unsigned long freed = atomic_load(&replies_freed);
    check(returned > 0 && returned == freed,
        "every yone_invoke_json reply was released exactly once");

    if (failures) {
        fprintf(stderr, "host_control_consumer: %d/%d checks failed\n", failures, checks);
        return 1;
    }
    printf("host_control_consumer: %d/%d checks passed\n", checks, checks);
    return 0;
}
