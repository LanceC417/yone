/* Independent C11 full-v2 FFI host contract through public yone.h and the
 * real static libyone_ffi.a. All upstream endpoints are unused loopback or
 * .invalid addresses: this host never dials upstreams or external hosts.
 * Only fixed check labels and the final count are printed; sanitized replies
 * containing test markers are never printed. */
#define _POSIX_C_SOURCE 200809L

#include "yone.h"
#include "contract_json.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define CANDIDATE_VERSION "0.2.0"
#define YONE_CONTRACT_PACKAGE_VERSION CANDIDATE_VERSION
#include "capability_contract.h"

#define FROZEN_CORE_INFO "{\"data\":{\"abi_version\":1,\"built_in_outbounds\":[\"DIRECT\",\"REJECT\"],\"capabilities\":{\"config_formats\":[\"yaml\"],\"dns_resolution_by_core\":false,\"inbounds\":[\"mixed\"],\"named_outbound_execution\":false,\"rule_matchers\":[\"DOMAIN\",\"DOMAIN-SUFFIX\",\"DOMAIN-KEYWORD\",\"IP-CIDR\",\"IP-CIDR6\",\"MATCH\"],\"transports\":[\"http_connect\",\"http_forward_get_head\",\"socks5_connect\"],\"udp\":false},\"name\":\"yone\",\"version\":\"0.1.0\"},\"ok\":true}"
#define INVALID_PARAMS_SCHEMA "params do not match the method schema"

/* core.capabilities is validated field-by-field as structured JSON:
 * required fields, types, meanings, defaults and conditional dependencies
 * are frozen; additional additive members are tolerated. */

#define LEGACY_CONFIG "mixed-port: 0\nrules:\n  - DOMAIN-SUFFIX,blocked.invalid,REJECT\n  - MATCH,DIRECT\n"
#define LEGACY_STATS "{\"accepted\":0,\"active\":0,\"bytes_down\":0,\"bytes_up\":0,\"cancelled\":0,\"direct\":0,\"failed\":0,\"rejected\":0,\"unsupported\":0}"
#define LEGACY_STOPPED_STATUS "{\"mixed_address\":null,\"state\":\"stopped\",\"stats\":" LEGACY_STATS "}"
#define LEGACY_STOPPED_RAW "{\"data\":" LEGACY_STOPPED_STATUS ",\"ok\":true}"

/* Full-v2 uses unlisted/unwired members to check sanitized preflight only. */
#define FULL_CONFIG_HEAD \
    "yone-profile: full-v2\n" \
    "mode: rule\n" \
    "mixed-port: 0\n" \
    "bind-address: 127.0.0.1\n" \
    "log-level: info\n"
#define FULL_CONFIG_PROXIES \
    "proxies:\n" \
    "  - {name: node-http, type: http, server: 127.0.0.2, port: 18080}\n" \
    "  - {name: node-socks, type: socks5, server: 127.0.0.2, port: 18081}\n" \
    "  - {name: node-colon, type: http, server: 127.0.0.2, port: 18082, username: 'c:synthetic-user', password: 'c-synthetic-secret-marker'}\n" \
    "  - {name: node-vmess, type: vmess, server: vmess.invalid, port: 443, uuid: 12345678-1234-4abc-8abc-1234567890ab}\n" \
    "  - {name: node-wg, type: wireguard, server: wg.invalid, port: 51820, private-key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}\n"
#define FULL_GROUPS_ALL \
    "proxy-groups:\n" \
    "  - {name: Manual, type: select, proxies: [node-http, node-socks, node-colon, node-vmess, node-wg]}\n" \
    "  - {name: Outer, type: select, proxies: [Manual, node-http]}\n" \
    "  - {name: Auto, type: url-test, url: http://probe.invalid/, interval: 300, timeout: 5, tolerance: 0, lazy: false, proxies: [node-http, node-socks]}\n"
#define FULL_CONFIG_RULES \
    "rules:\n" \
    "  - MATCH,DIRECT\n"
#define FULL_CONFIG FULL_CONFIG_HEAD FULL_CONFIG_PROXIES FULL_GROUPS_ALL FULL_CONFIG_RULES
#define FULL_GROUPS_WITHOUT_SOCKS \
    "proxy-groups:\n" \
    "  - {name: Manual, type: select, proxies: [node-http, node-colon, node-vmess, node-wg]}\n" \
    "  - {name: Outer, type: select, proxies: [Manual, node-http]}\n" \
    "  - {name: Auto, type: url-test, url: http://probe.invalid/, interval: 300, timeout: 5, tolerance: 0, lazy: false, proxies: [node-http, node-socks]}\n"
#define FULL_CONFIG_WITHOUT_SOCKS FULL_CONFIG_HEAD FULL_CONFIG_PROXIES FULL_GROUPS_WITHOUT_SOCKS FULL_CONFIG_RULES
#define ZERO_FULL_STATS "\"stats\":{\"accepted\":0,\"active\":0,\"by_group\":{},\"by_node\":{},\"by_protocol\":{},\"bytes_down\":0,\"bytes_up\":0,\"cancelled\":0,\"direct\":0,\"failed\":0,\"reject_drop\":0,\"rejected\":0,\"unsupported\":0}"
#define AUTH_PREFIX_USER "alice"
#define AUTH_PREFIX_PASS "synthetic-pass"
#define AUTH_CONFIG_LINE "authentication:\n  - '" AUTH_PREFIX_USER ":" AUTH_PREFIX_PASS "'\n"
#define AUTH_CONFIG FULL_CONFIG_HEAD AUTH_CONFIG_LINE FULL_CONFIG_PROXIES FULL_GROUPS_ALL FULL_CONFIG_RULES
#define FULL_CONFIG_EXTERNAL_CONTROLLER FULL_CONFIG_HEAD "external-controller: 127.0.0.1:9090\n" FULL_CONFIG_RULES
#define FULL_CONFIG_REDIR_PORT FULL_CONFIG_HEAD "redir-port: 7892\n" FULL_CONFIG_RULES
#define NAMED_CONFIG_EXTERNAL_CONTROLLER "s5-outbound: named-tcp-v1\nmixed-port: 0\nexternal-controller: 127.0.0.1:9090\nrules:\n  - MATCH,DIRECT\n"
#define NAMED_CONFIG_REDIR_PORT "s5-outbound: named-tcp-v1\nmixed-port: 0\nredir-port: 7892\nrules:\n  - MATCH,DIRECT\n"
#define LEGACY_IGNORED_SECTIONS "mixed-port: 0\nexternal-controller: 127.0.0.1:9090\nredir-port: 7892\nrules:\n  - MATCH,DIRECT\n"
#define REQUEST_LIMIT_BYTES 2097152UL
#define CONFIG_LIMIT_BYTES 1048576UL
#define IMPORT_LIMIT_BYTES 4194304UL

static int checks;
static int failures;
static unsigned long replies_returned;
static unsigned long replies_freed;

static void check(int condition, const char *label)
{
    checks++;
    if (!condition) {
        failures++;
        fprintf(stderr, "FAIL: %s\n", label);
    }
}

static int contains(const char *text, const char *needle)
{
    return text != NULL && strstr(text, needle) != NULL;
}

static int ends_with(const char *text, const char *suffix)
{
    size_t text_len;
    size_t suffix_len;
    if (text == NULL) return 0;
    text_len = strlen(text);
    suffix_len = strlen(suffix);
    return text_len >= suffix_len && memcmp(text + text_len - suffix_len, suffix, suffix_len) == 0;
}

static int ok_envelope(const char *reply)
{
    return reply != NULL && strncmp(reply, "{\"data\":", 8) == 0 && ends_with(reply, "\"ok\":true}") && !contains(reply, "\"error\":");
}

static int error_is(const char *reply, const char *code, const char *message)
{
    char expected[1024];
    int written = snprintf(expected, sizeof(expected), "{\"error\":{\"code\":\"%s\",\"message\":\"%s\"},\"ok\":false}", code, message);
    return written > 0 && (size_t)written < sizeof(expected) && reply != NULL && strcmp(reply, expected) == 0;
}

static char *request_reply(const char *label, const char *request)
{
    char *reply = yone_invoke_json(request);
    checks++;
    if (reply == NULL) {
        failures++;
        fprintf(stderr, "FAIL: %s returned NULL\n", label);
        return NULL;
    }
    replies_returned++;
    return reply;
}

static void release_reply(char **reply)
{
    if (*reply != NULL) {
        yone_string_free(*reply);
        *reply = NULL;
        replies_freed++;
    }
}
/* Every call to expect_error consumes and releases its own reply. */

static void expect_error(const char *label, const char *request, const char *code, const char *message)
{
    char *reply = request_reply(label, request);
    check(error_is(reply, code, message), label);
    release_reply(&reply);
}

static void format_required(int formatted)
{
    if (!formatted) {
        fprintf(stderr, "FAIL: request formatting\n");
        exit(1);
    }
}

static int json_encode_string(const char *text, char *out, size_t cap)
{
    size_t used = 0;
    size_t i;
    if (cap < 3) return 0;
    out[used++] = '"';
    for (i = 0; text[i] != '\0'; i++) {
        unsigned char c = (unsigned char)text[i];
        const char *escape = NULL;
        size_t len;
        if (c == '"') escape = "\\\"";
        else if (c == '\\') escape = "\\\\";
        else if (c == '\n') escape = "\\n";
        else if (c == '\r') escape = "\\r";
        else if (c == '\t') escape = "\\t";
        if (escape != NULL) {
            len = strlen(escape);
            if (used + len + 1 > cap) { out[0] = '\0'; return 0; }
            memcpy(out + used, escape, len);
            used += len;
        } else {
            if (c < 0x20 || used + 2 > cap) { out[0] = '\0'; return 0; }
            out[used++] = (char)c;
        }
    }
    if (used + 2 > cap) { out[0] = '\0'; return 0; }
    out[used++] = '"';
    out[used] = '\0';
    return 1;
}

static int format_create(char *request, size_t cap, const char *config)
{
    char encoded[4096];
    int written;
    if (!json_encode_string(config, encoded, sizeof(encoded))) return 0;
    written = snprintf(request, cap, "{\"method\":\"runtime.create\",\"params\":{\"config\":%s}}", encoded);
    return written > 0 && (size_t)written < cap;
}

static int format_reload(char *request, size_t cap, unsigned long long runtime, const char *config)
{
    char encoded[4096];
    int written;
    if (!json_encode_string(config, encoded, sizeof(encoded))) return 0;
    written = snprintf(request, cap, "{\"method\":\"runtime.reload\",\"params\":{\"runtime\":%llu,\"config\":%s}}", runtime, encoded);
    return written > 0 && (size_t)written < cap;
}

static int format_runtime_method(char *request, size_t cap, const char *method, unsigned long long runtime)
{
    int written = snprintf(request, cap, "{\"method\":\"%s\",\"params\":{\"runtime\":%llu}}", method, runtime);
    return written > 0 && (size_t)written < cap;
}

static int format_select(char *request, size_t cap, unsigned long long runtime, const char *group, const char *member)
{
    int written = snprintf(request, cap, "{\"method\":\"runtime.select_group\",\"params\":{\"runtime\":%llu,\"group\":\"%s\",\"member\":\"%s\"}}", runtime, group, member);
    return written > 0 && (size_t)written < cap;
}

static int parse_created_id(const char *reply, unsigned long long *id)
{
    const char *prefix = "{\"data\":{\"runtime\":";
    const char *digits;
    char *end = NULL;
    unsigned long long value;
    if (reply == NULL || strncmp(reply, prefix, strlen(prefix)) != 0) return 0;
    digits = reply + strlen(prefix);
    if (*digits < '0' || *digits > '9') return 0;
    errno = 0;
    value = strtoull(digits, &end, 10);
    if (errno != 0 || end == digits || strncmp(end, ",\"summary\":", 11) != 0) return 0;
    *id = value;
    return 1;
}

static int parse_mixed_port(const char *reply, unsigned short *port)
{
    const char *key = "\"mixed_address\":\"127.0.0.1:";
    const char *digits = contains(reply, key) ? strstr(reply, key) + strlen(key) : NULL;
    char *end = NULL;
    unsigned long value;
    if (digits == NULL || *digits < '0' || *digits > '9') return 0;
    errno = 0;
    value = strtoul(digits, &end, 10);
    if (errno != 0 || end == digits || *end != '"' || value == 0 || value > 65535UL) return 0;
    *port = (unsigned short)value;
    return 1;
}

static int replace_once(char *text, size_t cap, const char *needle, const char *replacement)
{
    char *at = strstr(text, needle);
    size_t prefix;
    size_t needle_len = strlen(needle);
    size_t replacement_len = strlen(replacement);
    size_t tail_len;
    if (at == NULL) return 0;
    prefix = (size_t)(at - text);
    tail_len = strlen(at + needle_len);
    if (prefix + replacement_len + tail_len + 1 > cap) return 0;
    memmove(at + replacement_len, at + needle_len, tail_len + 1);
    memcpy(at, replacement, replacement_len);
    return 1;
}

static int listener_released(unsigned short port)
{
    unsigned attempt;
    for (attempt = 0; attempt < 200; attempt++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in address;
        int reuse = 1;
        if (fd < 0) return 0;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
        memset(&address, 0, sizeof(address));
        address.sin_family = AF_INET;
        address.sin_port = htons(port);
        address.sin_addr.s_addr = htonl(0x7f000001UL);
        if (bind(fd, (const struct sockaddr *)&address, (socklen_t)sizeof(address)) == 0) {
            close(fd);
            return 1;
        }
        close(fd);
        {
            struct timespec pause;
            pause.tv_sec = 0;
            pause.tv_nsec = 10000000L;
            (void)nanosleep(&pause, NULL);
        }
    }
    return 0;
}

static void sleep_millis(long milliseconds)
{
    struct timespec pause;
    pause.tv_sec = milliseconds / 1000;
    pause.tv_nsec = (milliseconds % 1000) * 1000000L;
    (void)nanosleep(&pause, NULL);
}

static int wait_readable(int fd, int timeout_ms)
{
    fd_set read_set;
    struct timeval timeout;
    int selected;
    if (fd < 0) return 0;
    timeout.tv_sec = timeout_ms / 1000;
    timeout.tv_usec = (timeout_ms % 1000) * 1000;
    FD_ZERO(&read_set);
    FD_SET(fd, &read_set);
    selected = select(fd + 1, &read_set, NULL, NULL, &timeout);
    return selected > 0 && FD_ISSET(fd, &read_set);
}

static int read_exact_timeout(int fd, unsigned char *buffer, size_t length)
{
    size_t received = 0;
    while (received < length) {
        ssize_t count;
        if (!wait_readable(fd, 2000)) return 0;
        count = read(fd, buffer + received, length - received);
        if (count <= 0) return 0;
        received += (size_t)count;
    }
    return 1;
}

static int write_all(int fd, const unsigned char *buffer, size_t length)
{
    size_t sent = 0;
    while (sent < length) {
        ssize_t count = write(fd, buffer + sent, length - sent);
        if (count <= 0) return 0;
        sent += (size_t)count;
    }
    return 1;
}

static int connect_loopback(unsigned short port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address;
    struct timeval timeout;
    if (fd < 0) return -1;
    timeout.tv_sec = 2;
    timeout.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(0x7f000001UL);
    if (connect(fd, (const struct sockaddr *)&address, (socklen_t)sizeof(address)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static unsigned short sockaddr_port(const struct sockaddr_in *address)
{
    const unsigned char *bytes = (const unsigned char *)&address->sin_port;
    return (unsigned short)(((unsigned)bytes[0] << 8) | (unsigned)bytes[1]);
}

static int socks_exchange_close(unsigned short port, const unsigned char *request, size_t request_len,
                                unsigned char *reply, size_t reply_len)
{
    int fd = connect_loopback(port);
    int ok;
    if (fd < 0) return 0;
    ok = write_all(fd, request, request_len) && read_exact_timeout(fd, reply, reply_len);
    close(fd);
    return ok;
}

struct StatExpect {
    const char *path;
    long long value;
};

static int wait_full_stats(unsigned long long runtime, const struct StatExpect *expectations, size_t count)
{
    char request[256];
    int written;
    int attempt;
    written = snprintf(request, sizeof(request),
        "{\"method\":\"runtime.status\",\"params\":{\"runtime\":%llu}}", runtime);
    if (written <= 0 || (size_t)written >= sizeof(request)) return 0;
    for (attempt = 0; attempt < 400; attempt++) {
        char *reply = yone_invoke_json(request);
        Json *root;
        int ok = 1;
        size_t i;
        if (reply == NULL) return 0;
        replies_returned++;
        root = json_parse(reply);
        if (root == NULL || root->type != JSON_OBJECT) ok = 0;
        for (i = 0; ok && i < count; i++) {
            const Json *value = json_get(root, expectations[i].path);
            if (value == NULL || value->type != JSON_INTEGER || value->integer != expectations[i].value) ok = 0;
        }
        json_free(root);
        yone_string_free(reply);
        replies_freed++;
        if (ok) return 1;
        sleep_millis(10);
    }
    return 0;
}

static int reply_matches_int(const char *reply, const char *path, long long expected)
{
    Json *root = json_parse(reply);
    const Json *value = root != NULL ? json_get(root, path) : NULL;
    int ok = value != NULL && value->type == JSON_INTEGER && value->integer == expected;
    json_free(root);
    return ok;
}

static int reply_matches_string(const char *reply, const char *path, const char *expected)
{
    Json *root = json_parse(reply);
    const Json *value = root != NULL ? json_get(root, path) : NULL;
    int ok = value != NULL && value->type == JSON_STRING && strcmp(value->string, expected) == 0;
    json_free(root);
    return ok;
}

static char *build_import_request_input(size_t input_len)
{
    static const char prefix[] = "{\"method\":\"core.import_preview\",\"params\":{\"input\":\"";
    static const char suffix[] = "\"}}";
    size_t prefix_len = strlen(prefix);
    size_t suffix_len = strlen(suffix);
    size_t total_len;
    char *request;
    if (input_len > 64UL * 1024UL * 1024UL) return NULL;
    total_len = prefix_len + input_len + suffix_len;
    request = malloc(total_len + 1);
    if (request == NULL) return NULL;
    memcpy(request, prefix, prefix_len);
    memset(request + prefix_len, 'a', input_len);
    memcpy(request + prefix_len + input_len, suffix, suffix_len + 1);
    return request;
}

static char *build_import_request_total(size_t total_len)
{
    static const char prefix[] = "{\"method\":\"core.import_preview\",\"params\":{\"input\":\"";
    static const char suffix[] = "\"}}";
    size_t overhead = strlen(prefix) + strlen(suffix);
    if (total_len <= overhead) return NULL;
    return build_import_request_input(total_len - overhead);
}

static char *build_config_request(const char *method, size_t config_len)
{
    static const char valid_prefix[] = "mixed-port: 0\nrules:\n  - MATCH,DIRECT\n#";
    static const char suffix[] = "}}";
    size_t prefix_len = strlen(valid_prefix);
    char request_prefix[128];
    char *config;
    char *encoded;
    char *request;
    size_t encoded_len = 0;
    size_t request_prefix_len;
    size_t i;
    int written;
    if (config_len < prefix_len || config_len > 64UL * 1024UL * 1024UL) return NULL;
    config = malloc(config_len + 1);
    if (config == NULL) return NULL;
    memcpy(config, valid_prefix, prefix_len);
    memset(config + prefix_len, 'a', config_len - prefix_len);
    config[config_len] = '\0';
    encoded = malloc(config_len * 2 + 3);
    if (encoded == NULL) { free(config); return NULL; }
    encoded[encoded_len++] = '"';
    for (i = 0; i < config_len; i++) {
        unsigned char c = (unsigned char)config[i];
        if (c == '\n') { encoded[encoded_len++] = '\\'; encoded[encoded_len++] = 'n'; }
        else if (c == '\r') { encoded[encoded_len++] = '\\'; encoded[encoded_len++] = 'r'; }
        else if (c == '\t') { encoded[encoded_len++] = '\\'; encoded[encoded_len++] = 't'; }
        else if (c == '"' || c == '\\') { encoded[encoded_len++] = '\\'; encoded[encoded_len++] = (char)c; }
        else encoded[encoded_len++] = (char)c;
    }
    encoded[encoded_len++] = '"';
    encoded[encoded_len] = '\0';
    free(config);
    written = snprintf(request_prefix, sizeof(request_prefix),
        "{\"method\":\"%s\",\"params\":{\"config\":", method);
    if (written <= 0 || (size_t)written >= sizeof(request_prefix)) { free(encoded); return NULL; }
    request_prefix_len = (size_t)written;
    request = malloc(request_prefix_len + encoded_len + strlen(suffix) + 1);
    if (request == NULL) { free(encoded); return NULL; }
    memcpy(request, request_prefix, request_prefix_len);
    memcpy(request + request_prefix_len, encoded, encoded_len);
    memcpy(request + request_prefix_len + encoded_len, suffix, strlen(suffix) + 1);
    free(encoded);
    return request;
}

static void extra_contract_checks(void)
{
    char request[8192];
    char *reply = NULL;
    char *big = NULL;
    unsigned long long runtime = 0;
    unsigned short port = 0;
    int index;

    /* Rejected top-level sections keep stable full-v2 and named-tcp-v1 errors. */
    format_required(format_create(request, sizeof(request), FULL_CONFIG_EXTERNAL_CONTROLLER));
    expect_error("runtime.create full-v2 rejects external-controller", request,
        "UNKNOWN_TOP_LEVEL_SECTION", "unsupported top-level section in the full-v2 profile");
    format_required(format_create(request, sizeof(request), FULL_CONFIG_REDIR_PORT));
    expect_error("runtime.create full-v2 rejects redir-port", request,
        "UNKNOWN_TOP_LEVEL_SECTION", "unsupported top-level section in the full-v2 profile");
    format_required(format_create(request, sizeof(request), NAMED_CONFIG_EXTERNAL_CONTROLLER));
    expect_error("runtime.create named-tcp-v1 rejects external-controller", request,
        "UNKNOWN_TOP_LEVEL_SECTION", "top-level section is not supported with s5-outbound: named-tcp-v1");
    format_required(format_create(request, sizeof(request), NAMED_CONFIG_REDIR_PORT));
    expect_error("runtime.create named-tcp-v1 rejects redir-port", request,
        "UNKNOWN_TOP_LEVEL_SECTION", "top-level section is not supported with s5-outbound: named-tcp-v1");
    format_required(format_create(request, sizeof(request), LEGACY_IGNORED_SECTIONS));
    reply = request_reply("runtime.create legacy keeps declaration-only unknown sections", request);
    check(ok_envelope(reply) && parse_created_id(reply, &runtime),
        "runtime.create legacy unknown sections returns a runtime id");
    check(contains(reply, "\"ignored_sections\":[\"external-controller\",\"redir-port\"]"),
        "legacy declarations still report external-controller and redir-port as ignored sections");
    release_reply(&reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.destroy", runtime));
    reply = request_reply("runtime.destroy legacy ignored-sections runtime succeeds", request);
    check(ok_envelope(reply), "legacy ignored-sections runtime destroy succeeds");
    release_reply(&reply);

    /* Encoded boundary checks: outer JSON 2 MiB, inner import 4 MiB, config 1 MiB. */
    {
        static const size_t outer_sizes[3] = {
            REQUEST_LIMIT_BYTES - 1, REQUEST_LIMIT_BYTES, REQUEST_LIMIT_BYTES + 1
        };
        static const char *const outer_labels[3] = {
            "core.import_preview encoded request one byte under 2 MiB is accepted by envelope guard",
            "core.import_preview encoded request at exactly 2 MiB is accepted by envelope guard",
            "core.import_preview encoded request one byte over 2 MiB rejects REQUEST_TOO_LARGE"
        };
        static const size_t inner_sizes[3] = {
            IMPORT_LIMIT_BYTES - 1, IMPORT_LIMIT_BYTES, IMPORT_LIMIT_BYTES + 1
        };
        static const char *const inner_labels[3] = {
            "core.import_preview inner 4 MiB minus one is shadowed by 2 MiB request guard",
            "core.import_preview inner 4 MiB boundary is shadowed by 2 MiB request guard",
            "core.import_preview inner 4 MiB plus one is shadowed by 2 MiB request guard"
        };
        static const size_t config_sizes[3] = {
            CONFIG_LIMIT_BYTES - 1, CONFIG_LIMIT_BYTES, CONFIG_LIMIT_BYTES + 1
        };
        static const char *const config_labels[3] = {
            "core.preview_config accepts configuration one byte under 1 MiB",
            "core.preview_config accepts configuration at exactly 1 MiB",
            "core.preview_config rejects configuration one byte over 1 MiB"
        };
        for (index = 0; index < 3; index++) {
            big = build_import_request_total(outer_sizes[index]);
            format_required(big != NULL);
            reply = request_reply(outer_labels[index], big);
            check(error_is(reply,
                    index < 2 ? "BASE64_INVALID" : "REQUEST_TOO_LARGE",
                    index < 2 ? "base64 payload is malformed or non-canonical"
                              : "request exceeds 2097152 bytes"),
                outer_labels[index]);
            release_reply(&reply);
            free(big);
            big = NULL;
        }
        for (index = 0; index < 3; index++) {
            big = build_import_request_input(inner_sizes[index]);
            format_required(big != NULL);
            reply = request_reply(inner_labels[index], big);
            check(error_is(reply, "REQUEST_TOO_LARGE", "request exceeds 2097152 bytes"),
                inner_labels[index]);
            release_reply(&reply);
            free(big);
            big = NULL;
        }
        for (index = 0; index < 3; index++) {
            big = build_config_request("core.preview_config", config_sizes[index]);
            format_required(big != NULL);
            reply = request_reply(config_labels[index], big);
            if (index < 2) {
                check(ok_envelope(reply)
                        && reply_matches_string(reply, "data.candidate.status", "valid")
                        && reply_matches_int(reply, "data.candidate.raw_bytes", (long long)config_sizes[index]),
                    config_labels[index]);
            } else {
                check(error_is(reply, "CONFIG_TOO_LARGE", "configuration exceeds 1048576 bytes"),
                    config_labels[index]);
            }
            release_reply(&reply);
            free(big);
            big = NULL;
        }
        big = build_config_request("runtime.create", CONFIG_LIMIT_BYTES + 1);
        format_required(big != NULL);
        reply = request_reply("runtime.create rejects configuration one byte over 1 MiB", big);
        check(error_is(reply, "CONFIG_TOO_LARGE", "configuration exceeds 1048576 bytes"),
            "runtime.create rejects configuration one byte over 1 MiB");
        release_reply(&reply);
        free(big);
        big = NULL;
    }

    /* Default full-v2 truth: 05 01 00 -> 05 00; negotiate-close counts failed. */
    {
        static const struct StatExpect default_expect[] = {
            {"data.stats.accepted", 1}, {"data.stats.active", 0}, {"data.stats.failed", 1},
            {"data.stats.direct", 0}, {"data.stats.unsupported", 0}, {"data.stats.rejected", 0},
            {"data.stats.cancelled", 0}, {"data.stats.handshake_bytes_up", 3},
            {"data.stats.handshake_bytes_down", 2}
        };
        unsigned char reply_bytes[2] = {0, 0};
        unsigned char greeting[3] = {5, 1, 0};
        format_required(format_create(request, sizeof(request), FULL_CONFIG));
        reply = request_reply("runtime.create default full-v2 probe runtime", request);
        check(ok_envelope(reply) && parse_created_id(reply, &runtime),
            "default probe runtime create returns an id");
        release_reply(&reply);
        format_required(format_runtime_method(request, sizeof(request), "runtime.start", runtime));
        reply = request_reply("runtime.start default full-v2 probe runtime", request);
        check(ok_envelope(reply) && parse_mixed_port(reply, &port),
            "default probe runtime exposes a loopback mixed port");
        release_reply(&reply);
        format_required(format_runtime_method(request, sizeof(request), "runtime.groups", runtime));
        reply = request_reply("runtime.groups running default full-v2", request);
        check(reply != NULL
                && strcmp(reply, "{\"data\":{\"generation\":1,\"selections\":{}},\"ok\":true}") == 0
                && !contains(reply, "node-http"),
            "runtime.groups is explicit selection map; default first member is not listed");
        release_reply(&reply);
        check(port != 0 && socks_exchange_close(port, greeting, 3, reply_bytes, 2)
                && reply_bytes[0] == 0x05 && reply_bytes[1] == 0x00,
            "default full-v2 SOCKS5 05 01 00 replies 05 00");
        check(wait_full_stats(runtime, default_expect,
                sizeof(default_expect) / sizeof(default_expect[0])),
            "default full-v2 negotiate-then-close records accepted 1 failed 1 handshake 3/2");
        format_required(format_runtime_method(request, sizeof(request), "runtime.destroy", runtime));
        reply = request_reply("runtime.destroy default probe runtime succeeds", request);
        check(ok_envelope(reply), "default probe runtime destroy succeeds");
        release_reply(&reply);
        check(port != 0 && listener_released(port), "default probe runtime destroy releases listener port");
    }

    /* Authentication-enabled truth: 05 01 00 -> 05 FF, negotiate-close, legal path. */
    {
        static const struct StatExpect no_auth_expect[] = {
            {"data.stats.accepted", 1}, {"data.stats.active", 0}, {"data.stats.failed", 0},
            {"data.stats.unsupported", 1}, {"data.stats.direct", 0}, {"data.stats.rejected", 0},
            {"data.stats.cancelled", 0}, {"data.stats.handshake_bytes_up", 3},
            {"data.stats.handshake_bytes_down", 2}
        };
        static const struct StatExpect negotiate_expect[] = {
            {"data.stats.accepted", 2}, {"data.stats.active", 0}, {"data.stats.failed", 1},
            {"data.stats.unsupported", 1}, {"data.stats.direct", 0}, {"data.stats.rejected", 0},
            {"data.stats.cancelled", 0}, {"data.stats.handshake_bytes_up", 7},
            {"data.stats.handshake_bytes_down", 4}
        };
        static const struct StatExpect legal_expect[] = {
            {"data.stats.accepted", 3}, {"data.stats.active", 0}, {"data.stats.direct", 1},
            {"data.stats.failed", 1}, {"data.stats.unsupported", 1}, {"data.stats.rejected", 0},
            {"data.stats.cancelled", 0}, {"data.stats.bytes_up", 11}, {"data.stats.bytes_down", 11},
            {"data.stats.handshake_bytes_up", 43}, {"data.stats.handshake_bytes_down", 18}
        };
        unsigned char reply_bytes[2] = {0, 0};
        unsigned char tentative[10] = {0};
        unsigned char no_auth_greeting[3] = {5, 1, 0};
        unsigned char offer_greeting[4] = {5, 2, 0, 2};
        unsigned char auth_message[64];
        unsigned char connect_request[10] = {5, 1, 0, 1, 127, 0, 0, 1, 0, 0};
        unsigned char echoed[16];
        static const char payload_text[] = "ffi-auth-ok";
        size_t payload_len = strlen(payload_text);
        size_t auth_len = 0;
        int echo_fd = socket(AF_INET, SOCK_STREAM, 0);
        int proxy_fd = -1;
        int peer_fd = -1;
        struct sockaddr_in echo_address;
        socklen_t echo_length = sizeof(echo_address);
        unsigned short echo_port = 0;

        format_required(format_create(request, sizeof(request), AUTH_CONFIG));
        reply = request_reply("runtime.create auth-enabled full-v2 probe runtime", request);
        check(ok_envelope(reply) && parse_created_id(reply, &runtime),
            "auth probe runtime create returns an id");
        release_reply(&reply);
        format_required(format_runtime_method(request, sizeof(request), "runtime.start", runtime));
        reply = request_reply("runtime.start auth-enabled full-v2 probe runtime", request);
        check(ok_envelope(reply) && parse_mixed_port(reply, &port),
            "auth probe runtime exposes a loopback mixed port");
        release_reply(&reply);
        check(port != 0 && socks_exchange_close(port, no_auth_greeting, 3, reply_bytes, 2)
                && reply_bytes[0] == 0x05 && reply_bytes[1] == 0xff,
            "auth-enabled full-v2 SOCKS5 05 01 00 replies 05 FF");
        check(wait_full_stats(runtime, no_auth_expect,
                sizeof(no_auth_expect) / sizeof(no_auth_expect[0])),
            "auth-enabled no-auth-only greeting records accepted 1 unsupported 1 failed 0 handshake 3/2");
        check(socks_exchange_close(port, offer_greeting, 4, reply_bytes, 2)
                && reply_bytes[0] == 0x05 && reply_bytes[1] == 0x02,
            "auth-enabled SOCKS5 greeting offering no-auth and RFC1929 selects 05 02");
        check(wait_full_stats(runtime, negotiate_expect,
                sizeof(negotiate_expect) / sizeof(negotiate_expect[0])),
            "auth-enabled negotiate-then-close records accepted 2 failed 1 unsupported 1 handshake 7/4");

        memset(&echo_address, 0, sizeof(echo_address));
        echo_address.sin_family = AF_INET;
        echo_address.sin_port = 0;
        echo_address.sin_addr.s_addr = htonl(0x7f000001UL);
        check(echo_fd >= 0 && bind(echo_fd, (const struct sockaddr *)&echo_address,
                (socklen_t)sizeof(echo_address)) == 0
                && listen(echo_fd, 1) == 0
                && getsockname(echo_fd, (struct sockaddr *)&echo_address, &echo_length) == 0,
            "auth legal path creates a loopback echo listener");
        if (echo_fd >= 0) echo_port = sockaddr_port(&echo_address);
        proxy_fd = port != 0 ? connect_loopback(port) : -1;
        check(proxy_fd >= 0, "auth legal path connects to the mixed listener");
        if (proxy_fd >= 0) {
            check(write_all(proxy_fd, offer_greeting, 4)
                    && read_exact_timeout(proxy_fd, reply_bytes, 2)
                    && reply_bytes[0] == 0x05 && reply_bytes[1] == 0x02,
                "auth legal path greeting selects 05 02");
            auth_message[auth_len++] = 1;
            auth_message[auth_len++] = (unsigned char)strlen(AUTH_PREFIX_USER);
            memcpy(auth_message + auth_len, AUTH_PREFIX_USER, strlen(AUTH_PREFIX_USER));
            auth_len += strlen(AUTH_PREFIX_USER);
            auth_message[auth_len++] = (unsigned char)strlen(AUTH_PREFIX_PASS);
            memcpy(auth_message + auth_len, AUTH_PREFIX_PASS, strlen(AUTH_PREFIX_PASS));
            auth_len += strlen(AUTH_PREFIX_PASS);
            check(write_all(proxy_fd, auth_message, auth_len)
                    && read_exact_timeout(proxy_fd, reply_bytes, 2)
                    && reply_bytes[0] == 0x01 && reply_bytes[1] == 0x00,
                "auth legal RFC1929 credentials succeed with 01 00");
            connect_request[8] = (unsigned char)((echo_port >> 8) & 0xff);
            connect_request[9] = (unsigned char)(echo_port & 0xff);
            check(write_all(proxy_fd, connect_request, sizeof(connect_request))
                    && read_exact_timeout(proxy_fd, tentative, sizeof(tentative))
                    && tentative[0] == 0x05 && tentative[1] == 0x00,
                "auth legal SOCKS5 CONNECT to loopback echo succeeds");
            if (wait_readable(echo_fd, 2000)) peer_fd = accept(echo_fd, NULL, NULL);
            check(peer_fd >= 0, "auth legal path reaches the loopback echo listener");
            if (peer_fd >= 0) {
                check(write_all(proxy_fd, (const unsigned char *)payload_text, payload_len)
                        && read_exact_timeout(peer_fd, echoed, payload_len)
                        && memcmp(echoed, payload_text, payload_len) == 0
                        && write_all(peer_fd, echoed, payload_len)
                        && read_exact_timeout(proxy_fd, echoed, payload_len)
                        && memcmp(echoed, payload_text, payload_len) == 0,
                    "auth legal path relays payload through DIRECT");
            }
        }
        if (proxy_fd >= 0) close(proxy_fd);
        if (peer_fd >= 0) close(peer_fd);
        if (echo_fd >= 0) close(echo_fd);
        check(wait_full_stats(runtime, legal_expect,
                sizeof(legal_expect) / sizeof(legal_expect[0])),
            "auth legal path records accepted 3 direct 1 failed 1 unsupported 1 bytes 11/11 handshake 43/18");
        format_required(format_runtime_method(request, sizeof(request), "runtime.destroy", runtime));
        reply = request_reply("runtime.destroy auth probe runtime succeeds", request);
        check(ok_envelope(reply), "auth probe runtime destroy succeeds");
        release_reply(&reply);
        check(port != 0 && listener_released(port), "auth probe runtime destroy releases listener port");
    }
}

int main(void)
{
    char request[8192];
    char candidate[4096];
    char message[128];
    char expected[1024];
    char *reply = NULL;
    char *caps_omitted = NULL;
    char *caps_null = NULL;
    char *running_reply = NULL;
    char *groups_reply = NULL;
    char *stopped_reply = NULL;
    char *legacy_running_reply = NULL;
    unsigned long long full_id = 0;
    unsigned long long legacy_id = 0;
    unsigned short bound_port = 0;
    int formatted;
    size_t i;

    check(yone_abi_version() == 1, "yone_abi_version remains ABI v1");

    /* Frozen v1 core.info and additive full-v2 capability discovery. */
    reply = request_reply("core.info returns frozen v1 baseline", "{\"method\":\"core.info\"}");
    check(reply != NULL && strcmp(reply, FROZEN_CORE_INFO) == 0, "core.info output is byte-for-byte frozen");
    release_reply(&reply);
    expect_error("core.info rejects explicit params", "{\"method\":\"core.info\",\"params\":{}}", "INVALID_PARAMS", "core.info takes no params");
    caps_omitted = request_reply("core.capabilities omitted params succeeds", "{\"method\":\"core.capabilities\"}");
    {
        Json *caps_envelope = caps_omitted != NULL ? json_parse(caps_omitted) : NULL;
        const Json *caps_data = caps_envelope != NULL ? json_get(caps_envelope, "data") : NULL;
        const Json *caps_ok = caps_envelope != NULL ? json_get(caps_envelope, "ok") : NULL;
        CapStats caps_stats;
        check(caps_envelope != NULL && caps_envelope->type == JSON_OBJECT
                && caps_ok != NULL && caps_ok->type == JSON_BOOL && caps_ok->boolean == 1
                && caps_data != NULL && caps_data->type == JSON_OBJECT,
            "core.capabilities response is a valid ok envelope with data object");
        if (caps_data != NULL && caps_data->type == JSON_OBJECT) {
            capability_reset(&caps_stats, 1);
            capability_validate(caps_data, &caps_stats);
            checks += caps_stats.checks;
            failures += caps_stats.failures;
        }
        json_free(caps_envelope);
    }
    caps_null = request_reply("core.capabilities null params succeeds", "{\"method\":\"core.capabilities\",\"params\":null}");
    check(caps_null != NULL && caps_omitted != NULL && strcmp(caps_null, caps_omitted) == 0, "core.capabilities null equals omitted raw response");
    expect_error("core.capabilities rejects explicit object params", "{\"method\":\"core.capabilities\",\"params\":{}}", "INVALID_PARAMS", "core.capabilities takes no params");
    expect_error("core.capabilities rejects extra params", "{\"method\":\"core.capabilities\",\"params\":{\"full_v2\":true}}", "INVALID_PARAMS", "core.capabilities takes no params");
    expect_error("core.capabilities rejects array params", "{\"method\":\"core.capabilities\",\"params\":[]}", "INVALID_PARAMS", "core.capabilities takes no params");
    check(!contains(caps_omitted, "c-synthetic-secret-marker"), "capability discovery contains no credentials");
    release_reply(&caps_null);
    release_reply(&caps_omitted);

    /* Full-v2 lifecycle through the RuntimeEngine facade. */
    format_required(format_create(request, sizeof(request), FULL_CONFIG));
    reply = request_reply("runtime.create parses explicit full-v2 profile", request);
    check(ok_envelope(reply) && parse_created_id(reply, &full_id), "runtime.create returns an integer full-v2 runtime id");
    check(contains(reply, "\"rule_count\":1"), "runtime.create returns parsed summary before engine insertion");
    check(!contains(reply, "c:synthetic-user") && !contains(reply, "c-synthetic-secret-marker") && !contains(reply, "password"), "runtime.create summary does not echo credentials");
    release_reply(&reply);

    format_required(format_runtime_method(request, sizeof(request), "runtime.status", full_id));
    reply = request_reply("runtime.status stopped full-v2 succeeds", request);
    check(ok_envelope(reply) && contains(reply, "\"state\":\"stopped\"") && contains(reply, "\"mixed_address\":null") && contains(reply, "\"generation\":1") && contains(reply, ZERO_FULL_STATS), "full-v2 stopped status has generation and extended zero stats");
    check(!contains(reply, "\"proxied\"") && !contains(reply, "\"named_failed\"") && !contains(reply, "\"handshake_bytes_up\"") && !contains(reply, "\"handshake_bytes_down\""), "full-v2 zero optional extended stats stay omitted");
    release_reply(&reply);

    format_required(format_runtime_method(request, sizeof(request), "runtime.groups", full_id));
    groups_reply = request_reply("runtime.groups before start succeeds", request);
    check(groups_reply != NULL && strcmp(groups_reply, "{\"data\":{\"generation\":1,\"selections\":{}},\"ok\":true}") == 0, "full-v2 groups initial empty selections and generation 1");
    release_reply(&groups_reply);

    format_required(format_runtime_method(request, sizeof(request), "runtime.start", full_id));
    running_reply = request_reply("runtime.start full-v2 succeeds", request);
    check(ok_envelope(running_reply) && contains(running_reply, "\"state\":\"running\"") && contains(running_reply, "\"generation\":1") && contains(running_reply, ZERO_FULL_STATS), "full-v2 started status has running generation 1 and extended zero stats");
    check(parse_mixed_port(running_reply, &bound_port), "full-v2 started status exposes a loopback mixed_address port");
    check(!contains(running_reply, "\"error\":"), "full-v2 start reply carries no error");

    format_required(format_runtime_method(request, sizeof(request), "runtime.start", full_id));
    reply = request_reply("runtime.start while running full-v2 succeeds", request);
    check(reply != NULL && running_reply != NULL && strcmp(reply, running_reply) == 0, "full-v2 start is idempotent for listener generation and status");
    release_reply(&reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.status", full_id));
    reply = request_reply("runtime.status running full-v2 succeeds", request);
    check(reply != NULL && running_reply != NULL && strcmp(reply, running_reply) == 0, "full-v2 status after start equals started projection");
    release_reply(&reply);

    /* Manual selection is serialized and leaves listener/generation/stats unchanged. */
    format_required(format_select(request, sizeof(request), full_id, "Manual", "node-socks"));
    reply = request_reply("runtime.select_group first full-v2 selection succeeds", request);
    check(ok_envelope(reply) && contains(reply, "\"generation\":1") && contains(reply, "\"group\":\"Manual\"") && contains(reply, "\"previous\":null") && contains(reply, "\"selected\":\"node-socks\""), "full-v2 first selection receipt has null previous and generation 1");
    release_reply(&reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.groups", full_id));
    groups_reply = request_reply("runtime.groups after first selection succeeds", request);
    check(groups_reply != NULL && strcmp(groups_reply, "{\"data\":{\"generation\":1,\"selections\":{\"Manual\":\"node-socks\"}},\"ok\":true}") == 0, "full-v2 groups exposes manual selection with unchanged generation");
    release_reply(&groups_reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.status", full_id));
    reply = request_reply("runtime.status after selection succeeds", request);
    check(reply != NULL && running_reply != NULL && strcmp(reply, running_reply) == 0, "full-v2 manual selection does not alter running status stats or address");
    release_reply(&reply);

    format_required(format_select(request, sizeof(request), full_id, "Manual", "node-http"));
    reply = request_reply("runtime.select_group switch full-v2 member succeeds", request);
    check(ok_envelope(reply) && contains(reply, "\"generation\":1") && contains(reply, "\"previous\":\"node-socks\"") && contains(reply, "\"selected\":\"node-http\""), "full-v2 selection switch returns prior member without advancing generation");
    release_reply(&reply);
    format_required(format_select(request, sizeof(request), full_id, "Manual", "node-socks"));
    reply = request_reply("runtime.select_group switch back full-v2 member succeeds", request);
    check(ok_envelope(reply) && contains(reply, "\"generation\":1") && contains(reply, "\"previous\":\"node-http\"") && contains(reply, "\"selected\":\"node-socks\""), "full-v2 second switch records previous node-http at generation 1");
    release_reply(&reply);

    /* Validation failures are stable sanitized errors and never mutate state. */
    format_required(format_select(request, sizeof(request), full_id, "Missing", "node-http"));
    expect_error("select_group rejects undeclared group", request, "GROUP_NOT_FOUND", "proxy group is not configured");
    format_required(format_select(request, sizeof(request), full_id, "Auto", "node-http"));
    expect_error("select_group rejects automatic url-test group", request, "GROUP_KIND_UNSUPPORTED", "only select groups support manual runtime selection");
    format_required(format_select(request, sizeof(request), full_id, "Manual", "node-absent"));
    expect_error("select_group rejects undeclared member", request, "UNKNOWN_GROUP_MEMBER", "selected member is not declared by this select group");
    format_required(format_select(request, sizeof(request), full_id, "Outer", "Manual"));
    expect_error("select_group rejects nested group member", request, "GROUP_NESTING_UNSUPPORTED", "nested groups are not executable by this runtime; select a direct node");
    format_required(format_select(request, sizeof(request), full_id, "Manual", "node-wg"));
    expect_error("select_group rejects unlisted outbound type", request, "UNSUPPORTED_OUTBOUND_TYPE", "selected node protocol is not executable by this runtime");
    format_required(format_select(request, sizeof(request), full_id, "Manual", "node-vmess"));
    expect_error("select_group rejects configuration-only VMess", request, "UNSUPPORTED_OUTBOUND_TYPE", "selected node protocol is not executable by this runtime");
    format_required(format_select(request, sizeof(request), full_id, "Manual", "node-colon"));
    reply = request_reply("runtime.select_group credential preflight fails sanitized", request);
    check(error_is(reply, "UPSTREAM_INVALID_CREDENTIAL", "selected node transport or credentials are not executable by this runtime"), "select_group credential failure returns stable sanitized error");
    check(!contains(reply, "c:synthetic-user") && !contains(reply, "c-synthetic-secret-marker") && !contains(reply, "password") && !contains(reply, "username"), "credential selection failure never echoes configured credentials");
    release_reply(&reply);

    /* Strict parameter shapes and missing runtimes. */
    formatted = snprintf(request, sizeof(request), "{\"method\":\"runtime.groups\",\"params\":{\"runtime\":%llu,\"extra\":true}}", full_id);
    format_required(formatted > 0 && (size_t)formatted < sizeof(request));
    expect_error("runtime.groups rejects unknown runtime field", request, "INVALID_PARAMS", INVALID_PARAMS_SCHEMA);
    formatted = snprintf(request, sizeof(request), "{\"method\":\"runtime.select_group\",\"params\":{\"runtime\":%llu,\"group\":\"Manual\",\"member\":\"node-http\",\"extra\":true}}", full_id);
    format_required(formatted > 0 && (size_t)formatted < sizeof(request));
    expect_error("runtime.select_group rejects unknown field", request, "INVALID_PARAMS", INVALID_PARAMS_SCHEMA);
    /* Missing member shape, even with a valid runtime id. */
    formatted = snprintf(request, sizeof(request), "{\"method\":\"runtime.select_group\",\"params\":{\"runtime\":%llu,\"group\":\"Manual\"}}", full_id);
    format_required(formatted > 0 && (size_t)formatted < sizeof(request));
    expect_error("runtime.select_group rejects missing member shape", request, "INVALID_PARAMS", INVALID_PARAMS_SCHEMA);
    formatted = snprintf(request, sizeof(request), "{\"method\":\"runtime.select_group\",\"params\":{\"runtime\":%llu,\"group\":\"Manual\",\"group\":\"Manual\",\"member\":\"node-http\"}}", full_id);
    format_required(formatted > 0 && (size_t)formatted < sizeof(request));
    expect_error("runtime.select_group rejects duplicate group field", request, "INVALID_PARAMS", INVALID_PARAMS_SCHEMA);
    format_required(format_runtime_method(request, sizeof(request), "runtime.groups", ULLONG_MAX));
    formatted = snprintf(message, sizeof(message), "no runtime with id %llu", (unsigned long long)ULLONG_MAX);
    format_required(formatted > 0 && (size_t)formatted < sizeof(message));
    expect_error("runtime.groups reports well-formed unknown runtime", request, "RUNTIME_NOT_FOUND", message);
    format_required(format_select(request, sizeof(request), ULLONG_MAX, "Manual", "node-http"));
    expect_error("runtime.select_group reports well-formed unknown runtime", request, "RUNTIME_NOT_FOUND", message);

    format_required(format_runtime_method(request, sizeof(request), "runtime.groups", full_id));
    groups_reply = request_reply("runtime.groups after failures remains unchanged", request);
    check(groups_reply != NULL && strcmp(groups_reply, "{\"data\":{\"generation\":1,\"selections\":{\"Manual\":\"node-socks\"}},\"ok\":true}") == 0, "failed selections and malformed requests leave selections untouched");
    release_reply(&groups_reply);

    /* Reload failures are ordered, atomic, and sanitized. */
    format_required(format_reload(request, sizeof(request), full_id, "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules: [c-secret-reload-marker\n"));
    reply = request_reply("runtime.reload malformed candidate fails", request);
    check(reply != NULL && strncmp(reply, "{\"error\":{\"code\":\"RELOAD_INVALID_CONFIG\",\"message\":\"candidate configuration rejected: ", strlen("{\"error\":{\"code\":\"RELOAD_INVALID_CONFIG\",\"message\":\"candidate configuration rejected: ")) == 0 && ends_with(reply, "\"},\"ok\":false}"), "malformed full-v2 reload returns sanitized RELOAD_INVALID_CONFIG envelope");
    check(!contains(reply, "c-secret-reload-marker") && !contains(reply, "\"rule_index\":") && !contains(reply, "\"data\":"), "malformed full-v2 reload never echoes config or adds data/rule index");
    release_reply(&reply);
    format_required(format_reload(request, sizeof(request), full_id, LEGACY_CONFIG));
    expect_error("runtime.reload full runtime rejects legacy candidate", request, "RELOAD_INVALID_CONFIG", "candidate configuration rejected: FULL_PROFILE_REQUIRED");
    formatted = snprintf(candidate, sizeof(candidate), "%s", FULL_CONFIG);
    format_required(formatted > 0 && (size_t)formatted < sizeof(candidate));
    if (replace_once(candidate, sizeof(candidate), "mixed-port: 0", "mixed-port: 12345")) {
        format_required(format_reload(request, sizeof(request), full_id, candidate));
        expect_error("runtime.reload rejects immutable mixed-port change", request, "RELOAD_IMMUTABLE_FIELD", "bind-address, mixed-port and log-level cannot change while running");
    } else {
        check(0, "format mixed-port immutable candidate");
    }
    formatted = snprintf(candidate, sizeof(candidate), "%s", FULL_CONFIG);
    format_required(formatted > 0 && (size_t)formatted < sizeof(candidate));
    if (replace_once(candidate, sizeof(candidate), "log-level: info", "log-level: debug")) {
        format_required(format_reload(request, sizeof(request), full_id, candidate));
        expect_error("runtime.reload rejects immutable log-level change", request, "RELOAD_IMMUTABLE_FIELD", "bind-address, mixed-port and log-level cannot change while running");
    } else {
        check(0, "format log-level immutable candidate");
    }
    formatted = snprintf(candidate, sizeof(candidate), "%s", FULL_CONFIG);
    format_required(formatted > 0 && (size_t)formatted < sizeof(candidate));
    if (replace_once(candidate, sizeof(candidate), "proxies:\n", "dns:\n  enable: true\nproxies:\n")) {
        format_required(format_reload(request, sizeof(request), full_id, candidate));
        expect_error("runtime.reload rejects DNS-enabled full-v2 candidate", request, "RELOAD_INVALID_CONFIG", "candidate configuration rejected: UNSUPPORTED_PROFILE_FEATURE");
    } else {
        check(0, "format DNS candidate");
    }
    format_required(format_runtime_method(request, sizeof(request), "runtime.status", full_id));
    reply = request_reply("runtime.status after failed reloads succeeds", request);
    check(reply != NULL && running_reply != NULL && strcmp(reply, running_reply) == 0, "failed reloads leave running full status and stats unchanged");
    release_reply(&reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.groups", full_id));
    groups_reply = request_reply("runtime.groups after failed reloads succeeds", request);
    check(groups_reply != NULL && strcmp(groups_reply, "{\"data\":{\"generation\":1,\"selections\":{\"Manual\":\"node-socks\"}},\"ok\":true}") == 0, "failed reloads keep generation and manual selection");
    release_reply(&groups_reply);

    /* Successful atomic reload advances generation and prunes stale selection. */
    format_required(format_reload(request, sizeof(request), full_id, FULL_CONFIG));
    reply = request_reply("runtime.reload valid full-v2 candidate succeeds", request);
    check(ok_envelope(reply) && contains(reply, "\"generation\":2") && contains(reply, "\"previous_generation\":1"), "full-v2 reload returns previous generation 1 and generation 2");
    release_reply(&reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.status", full_id));
    reply = request_reply("runtime.status generation 2 succeeds", request);
    check(ok_envelope(reply) && contains(reply, "\"state\":\"running\"") && contains(reply, "\"generation\":2") && contains(reply, ZERO_FULL_STATS), "full-v2 status running at generation 2 with preserved zero stats");
    if (bound_port != 0) {
        char address[64];
        int written = snprintf(address, sizeof(address), "\"mixed_address\":\"127.0.0.1:%u\"", (unsigned)bound_port);
        format_required(written > 0 && (size_t)written < sizeof(address));
        check(contains(reply, address), "full-v2 reload keeps the same bound listener address");
    }
    release_reply(&reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.groups", full_id));
    groups_reply = request_reply("runtime.groups generation 2 succeeds", request);
    check(groups_reply != NULL && strcmp(groups_reply, "{\"data\":{\"generation\":2,\"selections\":{\"Manual\":\"node-socks\"}},\"ok\":true}") == 0, "valid reload retains still-valid manual selection at generation 2");
    release_reply(&groups_reply);

    format_required(format_reload(request, sizeof(request), full_id, FULL_CONFIG_WITHOUT_SOCKS));
    reply = request_reply("runtime.reload without selected member succeeds", request);
    check(ok_envelope(reply) && contains(reply, "\"generation\":3") && contains(reply, "\"previous_generation\":2"), "second valid reload advances generation 2 to 3");
    release_reply(&reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.status", full_id));
    reply = request_reply("runtime.status generation 3 succeeds", request);
    check(ok_envelope(reply) && contains(reply, "\"state\":\"running\"") && contains(reply, "\"generation\":3") && contains(reply, ZERO_FULL_STATS), "full-v2 status running at generation 3 with zero stats");
    release_reply(&reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.groups", full_id));
    groups_reply = request_reply("runtime.groups generation 3 succeeds", request);
    check(groups_reply != NULL && strcmp(groups_reply, "{\"data\":{\"generation\":3,\"selections\":{}},\"ok\":true}") == 0, "reload prunes stale manual selection at generation 3");
    release_reply(&groups_reply);

    /* Stop idempotence, stopped reload rejection, and destroy retirement. */
    format_required(format_runtime_method(request, sizeof(request), "runtime.stop", full_id));
    stopped_reply = request_reply("runtime.stop full-v2 succeeds", request);
    check(ok_envelope(stopped_reply) && contains(stopped_reply, "\"state\":\"stopped\"") && contains(stopped_reply, "\"mixed_address\":null") && contains(stopped_reply, "\"generation\":3") && contains(stopped_reply, ZERO_FULL_STATS), "full-v2 stop returns stopped null-address generation 3 status");
    format_required(format_runtime_method(request, sizeof(request), "runtime.stop", full_id));
    reply = request_reply("runtime.stop full-v2 idempotent", request);
    check(reply != NULL && stopped_reply != NULL && strcmp(reply, stopped_reply) == 0, "full-v2 stop is idempotent and retains generation");
    release_reply(&reply);
    format_required(format_reload(request, sizeof(request), full_id, FULL_CONFIG));
    expect_error("runtime.reload full-v2 stopped rejects", request, "RELOAD_NOT_RUNNING", "configuration reload requires a running engine");
    format_required(format_runtime_method(request, sizeof(request), "runtime.groups", full_id));
    groups_reply = request_reply("runtime.groups while stopped full-v2 succeeds", request);
    check(groups_reply != NULL && strcmp(groups_reply, "{\"data\":{\"generation\":3,\"selections\":{}},\"ok\":true}") == 0, "full-v2 stopped handle still exposes generation 3 groups");
    release_reply(&groups_reply);

    format_required(format_runtime_method(request, sizeof(request), "runtime.destroy", full_id));
    reply = request_reply("runtime.destroy full-v2 succeeds", request);
    check(ok_envelope(reply) && contains(reply, "\"destroyed\":true") && contains(reply, "\"final_status\":") && contains(reply, "\"generation\":3"), "full-v2 destroy returns destroyed flag and final stopped status");
    release_reply(&reply);
    formatted = snprintf(message, sizeof(message), "no runtime with id %llu", full_id);
    format_required(formatted > 0 && (size_t)formatted < sizeof(message));
    for (i = 0; i < 7; i++) {
        static const char *const retired_methods[7] = {
            "runtime.status", "runtime.start", "runtime.stop", "runtime.groups",
            "runtime.destroy", "runtime.groups", "runtime.groups"
        };
        if (i == 5) {
            format_required(format_select(request, sizeof(request), full_id, "Manual", "node-http"));
            expect_error("runtime.select_group retired handle rejects", request, "RUNTIME_NOT_FOUND", message);
        } else if (i == 6) {
            format_required(format_reload(request, sizeof(request), full_id, FULL_CONFIG));
            expect_error("runtime.reload retired handle rejects", request, "RUNTIME_NOT_FOUND", message);
        } else {
            format_required(format_runtime_method(request, sizeof(request), retired_methods[i], full_id));
            expect_error("runtime lifecycle or groups on retired handle rejects", request, "RUNTIME_NOT_FOUND", message);
        }
    }
    check(bound_port != 0 && listener_released(bound_port), "full-v2 destroy releases the loopback listener port");
    release_reply(&running_reply);
    release_reply(&stopped_reply);

    /* Legacy profile keeps v1 shapes and rejects additive group methods. */
    format_required(format_create(request, sizeof(request), LEGACY_CONFIG));
    reply = request_reply("runtime.create legacy profile still succeeds", request);
    check(ok_envelope(reply) && parse_created_id(reply, &legacy_id), "runtime.create returns an integer legacy runtime id");
    check(contains(reply, "\"rule_count\":2"), "legacy create summary remains parsed rule count 2");
    release_reply(&reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.status", legacy_id));
    reply = request_reply("runtime.status legacy stopped shape unchanged", request);
    check(reply != NULL && strcmp(reply, LEGACY_STOPPED_RAW) == 0, "legacy stopped status stays byte-exact v1 shape without full fields");
    release_reply(&reply);
    formatted = snprintf(request, sizeof(request), "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":%llu,\"host\":\"blocked.invalid\",\"port\":443}}", legacy_id);
    format_required(formatted > 0 && (size_t)formatted < sizeof(request));
    reply = request_reply("runtime.explain legacy profile still succeeds", request);
    check(ok_envelope(reply) && contains(reply, "\"action\":\"REJECT\"") && contains(reply, "\"target\":\"REJECT\"") && contains(reply, "\"rule\":\"DOMAIN-SUFFIX,blocked.invalid,REJECT\"") && !contains(reply, "\"generation\":"), "legacy explain uses the unchanged legacy arm and projection");
    release_reply(&reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.groups", legacy_id));
    expect_error("runtime.groups legacy rejects unsupported", request, "UNSUPPORTED_PROFILE_FEATURE", "runtime.groups requires yone-profile: full-v2");
    format_required(format_select(request, sizeof(request), legacy_id, "Manual", "node-http"));
    expect_error("runtime.select_group legacy rejects unsupported", request, "UNSUPPORTED_PROFILE_FEATURE", "manual group selection requires yone-profile: full-v2");

    format_required(format_runtime_method(request, sizeof(request), "runtime.start", legacy_id));
    legacy_running_reply = request_reply("runtime.start legacy succeeds", request);
    check(ok_envelope(legacy_running_reply) && contains(legacy_running_reply, "\"state\":\"running\"") && contains(legacy_running_reply, "\"stats\":" LEGACY_STATS), "legacy start returns running status with unchanged v1 stats fields");
    check(parse_mixed_port(legacy_running_reply, &bound_port), "legacy running status exposes loopback mixed_address");
    check(!contains(legacy_running_reply, "\"generation\":") && !contains(legacy_running_reply, "\"reject_drop\":") && !contains(legacy_running_reply, "\"by_node\":") && !contains(legacy_running_reply, "\"by_protocol\":") && !contains(legacy_running_reply, "\"by_group\":") && !contains(legacy_running_reply, "\"proxied\":"), "legacy status never gains full-v2 fields");

    format_required(format_runtime_method(request, sizeof(request), "runtime.status", legacy_id));
    reply = request_reply("runtime.status legacy running equals started projection", request);
    check(reply != NULL && legacy_running_reply != NULL && strcmp(reply, legacy_running_reply) == 0, "legacy running status equals started reply raw");
    release_reply(&reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.start", legacy_id));
    reply = request_reply("runtime.start legacy while running succeeds", request);
    check(reply != NULL && legacy_running_reply != NULL && strcmp(reply, legacy_running_reply) == 0, "legacy start remains idempotent");
    release_reply(&reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.groups", legacy_id));
    expect_error("legacy running groups still rejects unsupported", request, "UNSUPPORTED_PROFILE_FEATURE", "runtime.groups requires yone-profile: full-v2");
    format_required(format_select(request, sizeof(request), legacy_id, "Manual", "node-http"));
    expect_error("legacy running select_group still rejects unsupported", request, "UNSUPPORTED_PROFILE_FEATURE", "manual group selection requires yone-profile: full-v2");
    format_required(format_runtime_method(request, sizeof(request), "runtime.status", legacy_id));
    reply = request_reply("runtime.status legacy unchanged after rejected groups", request);
    check(reply != NULL && legacy_running_reply != NULL && strcmp(reply, legacy_running_reply) == 0, "rejected legacy group calls do not alter running status");
    release_reply(&reply);

    format_required(format_runtime_method(request, sizeof(request), "runtime.stop", legacy_id));
    reply = request_reply("runtime.stop legacy succeeds", request);
    check(reply != NULL && strcmp(reply, LEGACY_STOPPED_RAW) == 0, "legacy stop returns byte-exact unchanged stopped status");
    release_reply(&reply);
    format_required(format_runtime_method(request, sizeof(request), "runtime.destroy", legacy_id));
    reply = request_reply("runtime.destroy legacy succeeds", request);
    formatted = snprintf(expected, sizeof(expected), "{\"data\":{\"destroyed\":true,\"final_status\":%s,\"runtime\":%llu},\"ok\":true}", LEGACY_STOPPED_STATUS, legacy_id);
    format_required(formatted > 0 && (size_t)formatted < sizeof(expected));
    check(reply != NULL && strcmp(reply, expected) == 0, "legacy destroy returns byte-exact final v1 status without full fields");
    release_reply(&reply);
    check(bound_port != 0 && listener_released(bound_port), "legacy destroy releases loopback listener port");
    formatted = snprintf(message, sizeof(message), "no runtime with id %llu", legacy_id);
    format_required(formatted > 0 && (size_t)formatted < sizeof(message));
    format_required(format_runtime_method(request, sizeof(request), "runtime.status", legacy_id));
    expect_error("legacy retired status rejects", request, "RUNTIME_NOT_FOUND", message);
    format_required(format_runtime_method(request, sizeof(request), "runtime.groups", legacy_id));
    expect_error("legacy retired groups rejects not found", request, "RUNTIME_NOT_FOUND", message);
    format_required(format_select(request, sizeof(request), legacy_id, "Manual", "node-http"));
    expect_error("legacy retired select rejects not found", request, "RUNTIME_NOT_FOUND", message);
    release_reply(&legacy_running_reply);

    extra_contract_checks();

    check(replies_returned > 0 && replies_returned == replies_freed, "every returned FFI reply was freed exactly once");
    if (failures != 0) {
        fprintf(stderr, "full_v2_contract: %d failures in %d checks\n", failures, checks);
        return 1;
    }
    printf("C host full-v2 contract: %d checks passed, %d failures through the public header and real static library\n", checks, failures);
    printf("full_v2_contract: replies_returned=%lu replies_freed=%lu\n", replies_returned, replies_freed);
    return 0;
}
