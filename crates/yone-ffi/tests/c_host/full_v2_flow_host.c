/* Real-flow C11 driver for explicit full-v2 runtimes through public yone.h.
 *
 * The host links the real static libyone_ffi.a, reads one command per line
 * from stdin, and prints REPLY lines with the raw JSON envelope from
 * yone_invoke_json. Python supplies synthetic YAML paths and ephemeral
 * loopback ports. Every reply pointer is freed exactly once before exit;
 * configuration text and credentials are never printed. */
#define _POSIX_C_SOURCE 200809L

#include "yone.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HOST_PROTOCOL "yone-c-full-v2-flow"
#define HOST_PROTOCOL_VERSION "1"
#define MAX_CONFIG_BYTES (1024u * 1024u)

static unsigned long replies_returned;
static unsigned long replies_freed;

static void fail(const char *reason)
{
    fprintf(stderr, "full_v2_flow_host: %s\n", reason);
    fflush(stderr);
    exit(1);
}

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
                buffer_append(buffer, (const char *)&byte, 1);
            }
            break;
        }
    }
}

static char *read_config_file(const char *path, size_t *out_len)
{
    FILE *file = fopen(path, "rb");
    char *data;
    size_t cap = 4096;
    size_t len = 0;

    if (file == NULL) {
        return NULL;
    }
    data = malloc(cap);
    if (data == NULL) {
        fclose(file);
        fail("out of memory reading synthetic config");
    }
    for (;;) {
        size_t count;
        if (len + 1 >= cap) {
            char *grown;
            if (cap >= MAX_CONFIG_BYTES + 1) {
                fclose(file);
                free(data);
                return NULL;
            }
            cap *= 2;
            grown = realloc(data, cap);
            if (grown == NULL) {
                fclose(file);
                free(data);
                fail("out of memory growing synthetic config");
            }
            data = grown;
        }
        count = fread(data + len, 1, cap - len - 1, file);
        len += count;
        if (count == 0) {
            if (ferror(file)) {
                fclose(file);
                free(data);
                return NULL;
            }
            break;
        }
    }
    fclose(file);
    if (len > MAX_CONFIG_BYTES) {
        free(data);
        return NULL;
    }
    data[len] = '\0';
    *out_len = len;
    return data;
}

static int parse_u64_dec(const char *text, unsigned long long *out)
{
    const char *cursor;
    char *end = NULL;
    unsigned long long value;

    if (text == NULL || *text == '\0') {
        return 0;
    }
    for (cursor = text; *cursor != '\0'; cursor++) {
        if (*cursor < '0' || *cursor > '9') {
            return 0;
        }
    }
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0') {
        return 0;
    }
    *out = value;
    return 1;
}

static char *invoke(const char *request)
{
    char *reply = yone_invoke_json(request);
    if (reply == NULL) {
        fail("yone_invoke_json returned NULL");
    }
    replies_returned++;
    return reply;
}

static void emit_reply(unsigned long long seq, const char *slot, char *reply)
{
    printf("REPLY %llu %s %s\n", seq, slot, reply);
    fflush(stdout);
    yone_string_free(reply);
    replies_freed++;
}

static void handle_caps(unsigned long long seq)
{
    char *reply = invoke("{\"method\":\"core.capabilities\"}");
    emit_reply(seq, "caps", reply);
}

static char *build_runtime_request(const char *method, unsigned long long runtime)
{
    Buffer buffer;
    char number[32];

    buffer_init(&buffer);
    snprintf(number, sizeof(number), "%llu", runtime);
    buffer_puts(&buffer, "{\"method\":\"");
    buffer_puts(&buffer, method);
    buffer_puts(&buffer, "\",\"params\":{\"runtime\":");
    buffer_puts(&buffer, number);
    buffer_puts(&buffer, "}}");
    return buffer.data;
}

static char *build_config_request(const char *method, bool with_runtime,
                                  unsigned long long runtime, const char *path)
{
    char *config;
    size_t length = 0;
    Buffer buffer;
    char number[32];

    config = read_config_file(path, &length);
    if (config == NULL) {
        return NULL;
    }
    buffer_init(&buffer);
    snprintf(number, sizeof(number), "%llu", runtime);
    buffer_puts(&buffer, "{\"method\":\"");
    buffer_puts(&buffer, method);
    buffer_puts(&buffer, "\",\"params\":{");
    if (with_runtime) {
        buffer_puts(&buffer, "\"runtime\":");
        buffer_puts(&buffer, number);
        buffer_puts(&buffer, ",");
    }
    buffer_puts(&buffer, "\"config\":\"");
    buffer_escape_json(&buffer, config, length);
    buffer_puts(&buffer, "\"}}");
    free(config);
    return buffer.data;
}

static char *build_select_request(unsigned long long runtime,
                                  const char *group, const char *member)
{
    Buffer buffer;
    char number[32];

    buffer_init(&buffer);
    snprintf(number, sizeof(number), "%llu", runtime);
    buffer_puts(&buffer, "{\"method\":\"runtime.select_group\",\"params\":{\"runtime\":");
    buffer_puts(&buffer, number);
    buffer_puts(&buffer, ",\"group\":\"");
    buffer_escape_json(&buffer, group, strlen(group));
    buffer_puts(&buffer, "\",\"member\":\"");
    buffer_escape_json(&buffer, member, strlen(member));
    buffer_puts(&buffer, "\"}}");
    return buffer.data;
}

static void command_error(unsigned long long seq, const char *op, const char *reason)
{
    printf("ERROR %llu %s %s\n", seq, op, reason);
    fflush(stdout);
}

static void handle_create(unsigned long long seq, const char *path)
{
    char *request;

    if (path == NULL || *path == '\0') {
        command_error(seq, "CREATE", "missing-config-path");
        return;
    }
    request = build_config_request("runtime.create", false, 0, path);
    if (request == NULL) {
        command_error(seq, "CREATE", "cannot-read-config");
        return;
    }
    {
        char *reply = invoke(request);
        emit_reply(seq, "create", reply);
    }
    free(request);
}

static void handle_runtime(unsigned long long seq, const char *op, const char *method, const char *slot, const char *args)
{
    char *save = NULL;
    char *token = strtok_r((char *)args, " \t", &save);
    char *extra = strtok_r(NULL, " \t", &save);
    unsigned long long runtime = 0;
    char *request;
    char *reply;

    if (token == NULL || extra != NULL || !parse_u64_dec(token, &runtime)) {
        command_error(seq, op, "invalid-runtime-arguments");
        return;
    }
    request = build_runtime_request(method, runtime);
    reply = invoke(request);
    free(request);
    emit_reply(seq, slot, reply);
}

static void handle_reload(unsigned long long seq, char *args)
{
    char *save = NULL;
    char *token = strtok_r(args, " \t", &save);
    char *path;
    unsigned long long runtime = 0;
    char *request;
    char *reply;

    if (token == NULL || !parse_u64_dec(token, &runtime)) {
        command_error(seq, "RELOAD", "invalid-reload-arguments");
        return;
    }
    path = save;
    while (path != NULL && (*path == ' ' || *path == '\t')) {
        path++;
    }
    if (path == NULL || *path == '\0') {
        command_error(seq, "RELOAD", "missing-config-path");
        return;
    }
    request = build_config_request("runtime.reload", true, runtime, path);
    if (request == NULL) {
        command_error(seq, "RELOAD", "cannot-read-config");
        return;
    }
    reply = invoke(request);
    free(request);
    emit_reply(seq, "reload", reply);
}

static void handle_select(unsigned long long seq, char *args)
{
    char *save = NULL;
    char *token = strtok_r(args, " \t", &save);
    char *group = strtok_r(NULL, " \t", &save);
    char *member = strtok_r(NULL, " \t", &save);
    char *extra = strtok_r(NULL, " \t", &save);
    unsigned long long runtime = 0;
    char *request;
    char *reply;

    if (token == NULL || group == NULL || member == NULL || extra != NULL ||
        !parse_u64_dec(token, &runtime)) {
        command_error(seq, "SELECT", "invalid-select-arguments");
        return;
    }
    request = build_select_request(runtime, group, member);
    reply = invoke(request);
    free(request);
    emit_reply(seq, "select", reply);
}

static void handle_command(unsigned long long seq, const char *op, char *args)
{
    if (strcmp(op, "CAPS") == 0) {
        if (*args != '\0') {
            command_error(seq, "CAPS", "unexpected-arguments");
            return;
        }
        handle_caps(seq);
        return;
    }
    if (strcmp(op, "CREATE") == 0) {
        handle_create(seq, args);
        return;
    }
    if (strcmp(op, "START") == 0) {
        handle_runtime(seq, "START", "runtime.start", "start", args);
        return;
    }
    if (strcmp(op, "STATUS") == 0) {
        handle_runtime(seq, "STATUS", "runtime.status", "status", args);
        return;
    }
    if (strcmp(op, "STOP") == 0) {
        handle_runtime(seq, "STOP", "runtime.stop", "stop", args);
        return;
    }
    if (strcmp(op, "DESTROY") == 0) {
        handle_runtime(seq, "DESTROY", "runtime.destroy", "destroy", args);
        return;
    }
    if (strcmp(op, "GROUPS") == 0) {
        handle_runtime(seq, "GROUPS", "runtime.groups", "groups", args);
        return;
    }
    if (strcmp(op, "RELOAD") == 0) {
        handle_reload(seq, args);
        return;
    }
    if (strcmp(op, "SELECT") == 0) {
        handle_select(seq, args);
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

    if (yone_abi_version() != 1) {
        fprintf(stderr, "full_v2_flow_host: unexpected ABI version\n");
        return 2;
    }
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
        printf("DONE %llu %s\n", current, op);
        fflush(stdout);
    }
    free(line);

    if (replies_returned != replies_freed) {
        fprintf(stderr, "full_v2_flow_host: reply ownership mismatch\n");
        return 1;
    }
    printf("OWNERSHIP returned=%lu freed=%lu live=0\n", replies_returned, replies_freed);
    if (quitting) {
        printf("DONE %llu QUIT\n", quit_seq);
    }
    printf("BYE\n");
    fflush(stdout);
    return 0;
}
