/*
 * Generic C11 driver for real Yone C ABI flows.
 *
 * The executable links the public header and real static library, reads one
 * command per line from stdin and writes length-free protocol lines to stdout.
 * Python supplies synthetic YAML paths and ephemeral ports; this host never
 * opens a network socket. Every non-NULL reply pointer is retained until QUIT
 * so the audit can prove global pointer uniqueness, then freed exactly once.
 */
#define _POSIX_C_SOURCE 200809L

#include "yone.h"

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#define HOST_PROTOCOL "yone-c-real-flow"
#define HOST_PROTOCOL_VERSION "1"

_Noreturn static void fail(const char *reason)
{
    fprintf(stderr, "real_flow_host: %s\n", reason);
    fflush(stderr);
    _exit(1);
}

/* ---------- owned reply audit ---------- */

typedef struct {
    char *pointer;
    int freed;
} OwnedReply;

static pthread_mutex_t g_owned_mutex = PTHREAD_MUTEX_INITIALIZER;
static OwnedReply *g_owned;
static size_t g_owned_len;
static size_t g_owned_cap;
static size_t g_returned;
static size_t g_unique;
static size_t g_freed;
static size_t g_live;

static void track_reply(char *reply)
{
    size_t i;

    pthread_mutex_lock(&g_owned_mutex);
    for (i = 0; i < g_owned_len; i++) {
        if (g_owned[i].pointer == reply) {
            pthread_mutex_unlock(&g_owned_mutex);
            fail("duplicate non-NULL reply pointer");
        }
    }
    if (g_owned_len == g_owned_cap) {
        size_t next = g_owned_cap == 0 ? 256 : g_owned_cap * 2;
        OwnedReply *grown = realloc(g_owned, next * sizeof(*grown));
        if (grown == NULL) {
            pthread_mutex_unlock(&g_owned_mutex);
            fail("out of memory tracking replies");
        }
        g_owned = grown;
        g_owned_cap = next;
    }
    g_owned[g_owned_len].pointer = reply;
    g_owned[g_owned_len].freed = 0;
    g_owned_len++;
    g_returned++;
    g_unique++;
    g_live++;
    pthread_mutex_unlock(&g_owned_mutex);
}

/* The exported call happens without the tracking mutex so race workers are
 * genuinely concurrent inside yone_invoke_json. */
static char *host_invoke(const char *request)
{
    char *reply = yone_invoke_json(request);
    if (reply == NULL) {
        fail("yone_invoke_json returned NULL");
    }
    track_reply(reply);
    return reply;
}

static void host_free_once(char *reply)
{
    size_t i;
    size_t found = SIZE_MAX;

    if (reply == NULL) {
        fail("free of NULL is not a tracked reply");
    }
    pthread_mutex_lock(&g_owned_mutex);
    for (i = 0; i < g_owned_len; i++) {
        if (g_owned[i].pointer == reply) {
            found = i;
            break;
        }
    }
    if (found == SIZE_MAX || g_owned[found].freed) {
        pthread_mutex_unlock(&g_owned_mutex);
        fail("free of unknown or already-freed reply");
    }
    yone_string_free(reply);
    g_owned[found].freed = 1;
    g_freed++;
    g_live--;
    pthread_mutex_unlock(&g_owned_mutex);
}

static void audit_ownership(void)
{
    size_t returned;
    size_t unique;
    size_t freed;
    size_t live;

    for (;;) {
        char *next = NULL;
        size_t i;
        pthread_mutex_lock(&g_owned_mutex);
        for (i = 0; i < g_owned_len; i++) {
            if (!g_owned[i].freed) {
                next = g_owned[i].pointer;
                break;
            }
        }
        pthread_mutex_unlock(&g_owned_mutex);
        if (next == NULL) {
            break;
        }
        host_free_once(next);
    }
    pthread_mutex_lock(&g_owned_mutex);
    returned = g_returned;
    unique = g_unique;
    freed = g_freed;
    live = g_live;
    pthread_mutex_unlock(&g_owned_mutex);
    if (returned != freed || unique != returned || live != 0) {
        fail("ownership audit mismatch");
    }
    printf("OWNERSHIP returned=%zu freed=%zu unique=%zu live=%zu\n",
           returned, freed, unique, live);
    fflush(stdout);
    assert(returned == freed);
    assert(unique == returned);
    assert(live == 0);
    free(g_owned);
    g_owned = NULL;
    g_owned_len = 0;
    g_owned_cap = 0;
}

/* ---------- JSON request construction ---------- */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} Buffer;

static void buffer_init(Buffer *buffer)
{
    buffer->data = NULL;
    buffer->len = 0;
    buffer->cap = 0;
}

static void buffer_reserve(Buffer *buffer, size_t extra)
{
    size_t need = buffer->len + extra + 1;
    size_t cap;
    char *grown;

    if (need <= buffer->cap) {
        return;
    }
    cap = buffer->cap == 0 ? 128 : buffer->cap;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            fail("buffer size overflow");
        }
        cap *= 2;
    }
    grown = realloc(buffer->data, cap);
    if (grown == NULL) {
        fail("out of memory building request");
    }
    buffer->data = grown;
    buffer->cap = cap;
}

static void buffer_append(Buffer *buffer, const char *data, size_t length)
{
    buffer_reserve(buffer, length);
    memcpy(buffer->data + buffer->len, data, length);
    buffer->len += length;
    buffer->data[buffer->len] = '\0';
}

static void buffer_puts(Buffer *buffer, const char *text)
{
    buffer_append(buffer, text, strlen(text));
}

static void buffer_putc(Buffer *buffer, char byte)
{
    buffer_append(buffer, &byte, 1);
}

static void buffer_put_u64(Buffer *buffer, unsigned long long value)
{
    char digits[32];
    int written = snprintf(digits, sizeof(digits), "%llu", value);
    if (written < 0 || (size_t)written >= sizeof(digits)) {
        fail("integer formatting failed");
    }
    buffer_append(buffer, digits, (size_t)written);
}

static void buffer_escape_json(Buffer *buffer, const char *data, size_t length)
{
    size_t i;
    for (i = 0; i < length; i++) {
        unsigned char byte = (unsigned char)data[i];
        switch (byte) {
        case '"': buffer_puts(buffer, "\\\""); break;
        case '\\': buffer_puts(buffer, "\\\\"); break;
        case '\b': buffer_puts(buffer, "\\b"); break;
        case '\f': buffer_puts(buffer, "\\f"); break;
        case '\n': buffer_puts(buffer, "\\n"); break;
        case '\r': buffer_puts(buffer, "\\r"); break;
        case '\t': buffer_puts(buffer, "\\t"); break;
        default:
            if (byte < 0x20) {
                char escaped[8];
                int written = snprintf(escaped, sizeof(escaped), "\\u%04x", (unsigned)byte);
                if (written < 0 || (size_t)written >= sizeof(escaped)) {
                    fail("control escape formatting failed");
                }
                buffer_append(buffer, escaped, (size_t)written);
            } else {
                buffer_putc(buffer, (char)byte);
            }
            break;
        }
    }
}

static char *read_config_file(const char *path, size_t *out_len)
{
    FILE *file = fopen(path, "rb");
    Buffer buffer;
    char chunk[4096];

    if (file == NULL) {
        fail("cannot open synthetic config path");
    }
    buffer_init(&buffer);
    buffer_reserve(&buffer, 0);
    buffer.data[0] = '\0';
    for (;;) {
        size_t got = fread(chunk, 1, sizeof(chunk), file);
        if (got > 0) {
            if (buffer.len + got > 4u * 1024u * 1024u) {
                fclose(file);
                fail("synthetic config is too large for this host");
            }
            buffer_append(&buffer, chunk, got);
        }
        if (got < sizeof(chunk)) {
            if (ferror(file)) {
                fclose(file);
                fail("synthetic config read failed");
            }
            break;
        }
    }
    if (fclose(file) != 0) {
        fail("synthetic config close failed");
    }
    if (memchr(buffer.data, '\0', buffer.len) != NULL) {
        fail("synthetic config contains NUL");
    }
    *out_len = buffer.len;
    return buffer.data;
}

static char *build_create_request(const char *path)
{
    size_t config_len = 0;
    char *config = read_config_file(path, &config_len);
    Buffer request;

    buffer_init(&request);
    buffer_puts(&request, "{\"method\":\"runtime.create\",\"params\":{\"config\":\"");
    buffer_escape_json(&request, config, config_len);
    buffer_puts(&request, "\"}}");
    free(config);
    return request.data;
}

static char *build_runtime_request(const char *method, unsigned long long runtime)
{
    Buffer request;
    buffer_init(&request);
    buffer_puts(&request, "{\"method\":\"");
    buffer_puts(&request, method);
    buffer_puts(&request, "\",\"params\":{\"runtime\":");
    buffer_put_u64(&request, runtime);
    buffer_puts(&request, "}}");
    return request.data;
}

static char *build_explain_request(unsigned long long runtime, const char *host, unsigned port)
{
    Buffer request;
    buffer_init(&request);
    buffer_puts(&request, "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":");
    buffer_put_u64(&request, runtime);
    buffer_puts(&request, ",\"host\":\"");
    buffer_escape_json(&request, host, strlen(host));
    buffer_puts(&request, "\",\"port\":");
    buffer_put_u64(&request, (unsigned long long)port);
    buffer_puts(&request, "}}");
    return request.data;
}

static char *build_op_request(const char *op, unsigned long long runtime,
                              const char *host, unsigned port)
{
    if (strcmp(op, "stop") == 0) {
        return build_runtime_request("runtime.stop", runtime);
    }
    if (strcmp(op, "destroy") == 0) {
        return build_runtime_request("runtime.destroy", runtime);
    }
    if (strcmp(op, "status") == 0) {
        return build_runtime_request("runtime.status", runtime);
    }
    if (strcmp(op, "explain") == 0) {
        if (host == NULL || port == 0) {
            fail("explain race operand lacks target");
        }
        return build_explain_request(runtime, host, port);
    }
    fail("unsupported race operand");
}

/* ---------- parsing and READY ---------- */

static bool parse_u64_dec(const char *text, unsigned long long *out)
{
    const char *cursor;
    char *end = NULL;
    unsigned long long value;

    if (text == NULL || *text == '\0') {
        return false;
    }
    for (cursor = text; *cursor != '\0'; cursor++) {
        if (*cursor < '0' || *cursor > '9') {
            return false;
        }
    }
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0') {
        return false;
    }
    *out = value;
    return true;
}

static bool parse_port_dec(const char *text, unsigned *out)
{
    unsigned long long value;
    if (!parse_u64_dec(text, &value) || value == 0 || value > 65535) {
        return false;
    }
    *out = (unsigned)value;
    return true;
}

/* START is the only call that prints READY, and only for ok=true with a
 * non-null running address. The public ABI serializes these fields compactly. */
static bool running_address_from_reply(const char *reply, char *out, size_t capacity)
{
    static const char ok_marker[] = "\"ok\":true}";
    static const char state_marker[] = "\"state\":\"running\"";
    static const char address_marker[] = "\"mixed_address\":\"";
    const char *address;
    const char *end;
    size_t length;

    if (strstr(reply, ok_marker) == NULL || strstr(reply, state_marker) == NULL) {
        return false;
    }
    address = strstr(reply, address_marker);
    if (address == NULL) {
        return false;
    }
    address += strlen(address_marker);
    end = strchr(address, '"');
    if (end == NULL) {
        return false;
    }
    length = (size_t)(end - address);
    if (length == 0 || length >= capacity) {
        return false;
    }
    memcpy(out, address, length);
    out[length] = '\0';
    return true;
}

/* ---------- portable two-phase barrier and race workers ---------- */

typedef struct {
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    unsigned arrived;
    unsigned participants;
    unsigned generation;
} Barrier;

static void barrier_init(Barrier *barrier, unsigned participants)
{
    if (pthread_mutex_init(&barrier->mutex, NULL) != 0 ||
        pthread_cond_init(&barrier->condition, NULL) != 0) {
        fail("cannot initialize race barrier");
    }
    barrier->arrived = 0;
    barrier->participants = participants;
    barrier->generation = 0;
}

static void barrier_wait(Barrier *barrier)
{
    unsigned generation;
    if (pthread_mutex_lock(&barrier->mutex) != 0) {
        fail("cannot lock race barrier");
    }
    generation = barrier->generation;
    barrier->arrived++;
    if (barrier->arrived == barrier->participants) {
        barrier->arrived = 0;
        barrier->generation++;
        pthread_cond_broadcast(&barrier->condition);
    } else {
        while (generation == barrier->generation) {
            if (pthread_cond_wait(&barrier->condition, &barrier->mutex) != 0) {
                fail("cannot wait on race barrier");
            }
        }
    }
    pthread_mutex_unlock(&barrier->mutex);
}

static void barrier_destroy(Barrier *barrier)
{
    pthread_cond_destroy(&barrier->condition);
    pthread_mutex_destroy(&barrier->mutex);
}

typedef struct {
    Barrier *barrier;
    char *request;
    char *reply;
} RaceWorker;

static void *race_worker_main(void *raw)
{
    RaceWorker *worker = raw;
    barrier_wait(worker->barrier);
    worker->reply = host_invoke(worker->request);
    return NULL;
}

static bool is_race_op(const char *op)
{
    return strcmp(op, "stop") == 0 || strcmp(op, "destroy") == 0 ||
           strcmp(op, "status") == 0 || strcmp(op, "explain") == 0;
}

static void print_reply(unsigned long long seq, const char *slot, const char *reply)
{
    printf("REPLY %llu %s %s\n", seq, slot, reply);
}

static void finish_command(unsigned long long seq, const char *op)
{
    printf("DONE %llu %s\n", seq, op);
    fflush(stdout);
}

static void command_error(unsigned long long seq, const char *op, const char *reason)
{
    printf("ERROR %llu %s %s\n", seq, op, reason);
    finish_command(seq, op);
}

static void run_race(unsigned long long seq, unsigned long long runtime,
                     const char *op_a, const char *op_b,
                     const char *host, unsigned port)
{
    Barrier barrier;
    RaceWorker first;
    RaceWorker second;
    pthread_t thread_a;
    pthread_t thread_b;

    barrier_init(&barrier, 3);
    first.barrier = &barrier;
    first.request = build_op_request(op_a, runtime, host, port);
    first.reply = NULL;
    second.barrier = &barrier;
    second.request = build_op_request(op_b, runtime, host, port);
    second.reply = NULL;

    /* Both workers are released by the same barrier generation. Creation
     * order is intentionally B then A (no semantic priority); on common
     * mutex/condition wake orders this lets the opA probe (stop/status/
     * explain) get admitted while the opB destroy overlaps it. Either
     * linearization remains valid and every reply is checked by Python. */
    if (pthread_create(&thread_b, NULL, race_worker_main, &second) != 0) {
        fail("cannot create first race worker");
    }
    if (pthread_create(&thread_a, NULL, race_worker_main, &first) != 0) {
        fail("cannot create second race worker");
    }
    barrier_wait(&barrier);
    if (pthread_join(thread_a, NULL) != 0 || pthread_join(thread_b, NULL) != 0) {
        fail("cannot join race worker");
    }
    barrier_destroy(&barrier);

    printf("REPLY %llu a.%s %s\n", seq, op_a, first.reply);
    printf("REPLY %llu b.%s %s\n", seq, op_b, second.reply);
    finish_command(seq, "RACE");
    free(first.request);
    free(second.request);
}

static void handle_simple_runtime(unsigned long long seq, const char *op,
                                  const char *args)
{
    char *save = NULL;
    char *runtime_token = strtok_r((char *)args, " \t", &save);
    char *extra = strtok_r(NULL, " \t", &save);
    unsigned long long runtime;
    const char *method;
    const char *slot;
    char *request;
    char *reply;

    if (runtime_token == NULL || extra != NULL || !parse_u64_dec(runtime_token, &runtime)) {
        command_error(seq, op, "invalid-runtime-arguments");
        return;
    }
    if (strcmp(op, "START") == 0) {
        method = "runtime.start";
        slot = "start";
    } else if (strcmp(op, "STATUS") == 0) {
        method = "runtime.status";
        slot = "status";
    } else if (strcmp(op, "STOP") == 0) {
        method = "runtime.stop";
        slot = "stop";
    } else {
        method = "runtime.destroy";
        slot = "destroy";
    }
    request = build_runtime_request(method, runtime);
    reply = host_invoke(request);
    free(request);
    if (strcmp(op, "START") == 0) {
        char address[80];
        if (running_address_from_reply(reply, address, sizeof(address))) {
            printf("READY %llu %s\n", seq, address);
            fflush(stdout);
        }
    }
    print_reply(seq, slot, reply);
    finish_command(seq, op);
}

static void handle_explain(unsigned long long seq, char *args)
{
    char *save = NULL;
    char *runtime_token = strtok_r(args, " \t", &save);
    char *host_token = strtok_r(NULL, " \t", &save);
    char *port_token = strtok_r(NULL, " \t", &save);
    char *extra = strtok_r(NULL, " \t", &save);
    unsigned long long runtime;
    unsigned port;
    char *request;
    char *reply;

    if (runtime_token == NULL || host_token == NULL || port_token == NULL ||
        extra != NULL || !parse_u64_dec(runtime_token, &runtime) ||
        !parse_port_dec(port_token, &port)) {
        command_error(seq, "EXPLAIN", "invalid-explain-arguments");
        return;
    }
    request = build_explain_request(runtime, host_token, port);
    reply = host_invoke(request);
    free(request);
    print_reply(seq, "explain", reply);
    finish_command(seq, "EXPLAIN");
}

static void handle_race(unsigned long long seq, char *args)
{
    char *save = NULL;
    char *runtime_token = strtok_r(args, " \t", &save);
    char *op_a = strtok_r(NULL, " \t", &save);
    char *op_b = strtok_r(NULL, " \t", &save);
    char *host_token = NULL;
    char *port_token = NULL;
    char *extra = NULL;
    unsigned long long runtime;
    unsigned port = 0;
    bool needs_target;

    if (runtime_token == NULL || op_a == NULL || op_b == NULL ||
        !parse_u64_dec(runtime_token, &runtime) || !is_race_op(op_a) || !is_race_op(op_b)) {
        command_error(seq, "RACE", "invalid-race-arguments");
        return;
    }
    needs_target = strcmp(op_a, "explain") == 0 || strcmp(op_b, "explain") == 0;
    host_token = strtok_r(NULL, " \t", &save);
    port_token = strtok_r(NULL, " \t", &save);
    extra = strtok_r(NULL, " \t", &save);
    if (needs_target) {
        if (host_token == NULL || port_token == NULL || extra != NULL ||
            !parse_port_dec(port_token, &port)) {
            command_error(seq, "RACE", "invalid-race-target");
            return;
        }
    } else if (host_token != NULL || port_token != NULL || extra != NULL) {
        command_error(seq, "RACE", "unexpected-race-target");
        return;
    }
    run_race(seq, runtime, op_a, op_b, needs_target ? host_token : NULL, port);
}

static void handle_command(unsigned long long seq, const char *op, char *args)
{
    if (strcmp(op, "CREATE") == 0) {
        char *request;
        char *reply;
        size_t length = strlen(args);
        while (length > 0 && (args[length - 1] == ' ' || args[length - 1] == '\t')) {
            args[--length] = '\0';
        }
        if (length == 0) {
            command_error(seq, "CREATE", "missing-config-path");
            return;
        }
        request = build_create_request(args);
        reply = host_invoke(request);
        free(request);
        print_reply(seq, "create", reply);
        finish_command(seq, "CREATE");
        return;
    }
    if (strcmp(op, "START") == 0 || strcmp(op, "STATUS") == 0 ||
        strcmp(op, "STOP") == 0 || strcmp(op, "DESTROY") == 0) {
        handle_simple_runtime(seq, op, args);
        return;
    }
    if (strcmp(op, "EXPLAIN") == 0) {
        handle_explain(seq, args);
        return;
    }
    if (strcmp(op, "RACE") == 0) {
        handle_race(seq, args);
        return;
    }
    command_error(seq, "UNKNOWN", "unknown-command");
}

int main(void)
{
    char *line = NULL;
    size_t capacity = 0;
    ssize_t length;
    unsigned long long seq = 0;
    unsigned long long quit_seq = 0;
    bool quitting = false;

    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("HELLO %s %s abi=%u\n", HOST_PROTOCOL, HOST_PROTOCOL_VERSION, yone_abi_version());
    fflush(stdout);

    while ((length = getline(&line, &capacity, stdin)) != -1) {
        char *cursor = line;
        char *op;
        char *args;
        unsigned long long current;

        while (length > 0 && (line[length - 1] == '\n' || line[length - 1] == '\r' ||
                              line[length - 1] == ' ' || line[length - 1] == '\t')) {
            line[--length] = '\0';
        }
        while (*cursor == ' ' || *cursor == '\t') {
            cursor++;
        }
        if (*cursor == '\0' || *cursor == '#') {
            continue;
        }
        op = cursor;
        while (*cursor != '\0' && *cursor != ' ' && *cursor != '\t') {
            cursor++;
        }
        if (*cursor != '\0') {
            *cursor++ = '\0';
            while (*cursor == ' ' || *cursor == '\t') {
                cursor++;
            }
        }
        args = cursor;
        current = ++seq;
        if (strcmp(op, "QUIT") == 0) {
            if (*args != '\0') {
                command_error(current, "QUIT", "unexpected-quit-arguments");
                continue;
            }
            quit_seq = current;
            quitting = true;
            break;
        }
        handle_command(current, op, args);
    }
    free(line);

    audit_ownership();
    if (quitting) {
        printf("DONE %llu QUIT\n", quit_seq);
    }
    printf("BYE\n");
    fflush(stdout);
    return 0;
}
