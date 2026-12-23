/* Independent C11 full-v2 FFI host contract through public yone.h and the
 * real static libyone_ffi.a. All upstream endpoints are unused loopback or
 * .invalid addresses: this host never dials upstreams or external hosts.
 * Only fixed check labels and the final count are printed; sanitized replies
 * containing test markers are never printed. */
#define _POSIX_C_SOURCE 200809L

#include "yone.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CANDIDATE_VERSION "0.2.0"

#define FROZEN_CORE_INFO "{\"data\":{\"abi_version\":1,\"built_in_outbounds\":[\"DIRECT\",\"REJECT\"],\"capabilities\":{\"config_formats\":[\"yaml\"],\"dns_resolution_by_core\":false,\"inbounds\":[\"mixed\"],\"named_outbound_execution\":false,\"rule_matchers\":[\"DOMAIN\",\"DOMAIN-SUFFIX\",\"DOMAIN-KEYWORD\",\"IP-CIDR\",\"IP-CIDR6\",\"MATCH\"],\"transports\":[\"http_connect\",\"http_forward_get_head\",\"socks5_connect\"],\"udp\":false},\"name\":\"yone\",\"version\":\"0.1.0\"},\"ok\":true}"
#define INVALID_PARAMS_SCHEMA "params do not match the method schema"

static const char CAPABILITIES_RAW[] =
    "{\"data\":{"
    "\"abi_version\":1,"
    "\"accepted\":false,"
    "\"activation\":{\"config_key\":\"s5-outbound\",\"default_enabled\":false,\"requires_explicit_opt_in\":true,\"value\":\"named-tcp-v1\"},"
    "\"candidate\":true,"
    "\"full_v2\":{"
    "\"atomic_reload\":true,"
    "\"automatic_group_selection\":true,"
    "\"automatic_groups\":{\"conditional\":true,\"kinds\":[\"url-test\",\"fallback\",\"load-balance\"],\"requires\":{\"flat_direct_executable_members\":true,\"health_url\":true,\"lazy\":false,\"tolerance\":0}},"
    "\"dns\":{\"activation\":{\"config_key\":\"dns.enable\",\"default_enabled\":false,\"requires_explicit_nameserver\":true},\"conditional\":true,\"executable_transports\":[\"udp\",\"tcp\",\"tls\",\"https\"],\"restrictions\":[\"normal enhanced-mode only\",\"numeric nameserver endpoints only\",\"exact ASCII nameserver-policy hosts only\",\"no fallback, bootstrap or respect-rules routing\"]},"
    "\"dns_enabled\":true,"
    "\"group_selection_methods\":[\"runtime.groups\",\"runtime.select_group\"],"
    "\"inbounds\":[\"mixed\"],"
    "\"manual_group_selection\":true,"
    "\"named_outbound_execution\":true,"
    "\"opt_in\":true,"
    "\"outbound_protocols\":[\"http\",\"socks5\",\"shadowsocks\",\"trojan\",\"vless\"],"
    "\"profile\":\"full-v2\","
    "\"profile_key\":\"yone-profile\","
    "\"tun\":false,"
    "\"udp\":false},"
    "\"name\":\"yone\","
    "\"named_outbound_execution\":true,"
    "\"outbound_protocols\":[\"http\",\"socks5\"],"
    "\"profile\":\"named-tcp-v1\","
    "\"stats\":{\"extended_fields\":[\"proxied\",\"named_failed\",\"handshake_bytes_up\",\"handshake_bytes_down\"],\"zero_values_omitted\":true},"
    "\"version\":\"" CANDIDATE_VERSION "\""
    "},\"ok\":true}";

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
        if (fd < 0) return 0;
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
    check(caps_omitted != NULL && strcmp(caps_omitted, CAPABILITIES_RAW) == 0, "core.capabilities advertises additive full_v2 and preserves base fields");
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

    check(replies_returned > 0 && replies_returned == replies_freed, "every returned FFI reply was freed exactly once");
    if (failures != 0) {
        fprintf(stderr, "full_v2_contract: %d failures in %d checks\n", failures, checks);
        return 1;
    }
    printf("C host full-v2 contract: %d checks passed through the public header and real static library\n", checks);
    printf("full_v2_contract: replies_returned=%lu replies_freed=%lu\n", replies_returned, replies_freed);
    return 0;
}
