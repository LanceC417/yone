/* B3/T05 independent C11 strict-object host for the S5 candidate FFI.
 *
 * Compile and link the real include/yone.h with the static archive produced
 * from crates/yone-ffi. Only the three exported ABI symbols are used. There
 * are no runtime/core includes, no copied production logic, no network or
 * credentials here, and every non-null reply is released exactly once through
 * yone_string_free. Failure diagnostics print only the authored case label.
 */
#define _POSIX_C_SOURCE 200809L

#include "yone.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_REQUEST_BYTES ((size_t)2 * 1024 * 1024)
#define MAX_CONFIG_BYTES ((size_t)1024 * 1024)
#define SEED UINT64_C(0x5335B3F020261223)
#define ROUNDS 32
#define VALUE_CAP 65536
#define REQUEST_CAP 131072

#define INVALID_REQUEST "INVALID_REQUEST"
#define INVALID_PARAMS "INVALID_PARAMS"
#define UNKNOWN_METHOD "UNKNOWN_METHOD"
#define RUNTIME_NOT_FOUND "RUNTIME_NOT_FOUND"
#define REQUEST_TOO_LARGE "REQUEST_TOO_LARGE"
#define CONFIG_TOO_LARGE "CONFIG_TOO_LARGE"
#define CONFIG_YAML_INVALID "CONFIG_YAML_INVALID"

#define MSG_OBJECT "request must be a JSON object with a string method and optional params"
#define MSG_JSON "request is not valid JSON"
#define MSG_UTF8 "request is not valid UTF-8"
#define MSG_SCHEMA "params do not match the method schema"
#define MSG_INFO "core.info takes no params"
#define MSG_CAPABILITIES "core.capabilities takes no params"
#define MSG_UNKNOWN "method is not a recognized Yone operation"
#define MSG_REQUEST_TOO_LARGE "request exceeds 2097152 bytes"
#define MSG_CONFIG_TOO_LARGE "configuration exceeds 1048576 bytes"

#define VALID_CONFIG "mixed-port: 0\nrules:\n  - DOMAIN-SUFFIX,blocked.invalid,REJECT\n  - MATCH,DIRECT\n"
#define VALID_CONFIG_JSON "\"mixed-port: 0\\nrules:\\n  - DOMAIN-SUFFIX,blocked.invalid,REJECT\\n  - MATCH,DIRECT\\n\""

#define LEGACY_INFO_RESPONSE "{\"data\":{\"abi_version\":1,\"built_in_outbounds\":[\"DIRECT\",\"REJECT\"],\"capabilities\":{\"config_formats\":[\"yaml\"],\"dns_resolution_by_core\":false,\"inbounds\":[\"mixed\"],\"named_outbound_execution\":false,\"rule_matchers\":[\"DOMAIN\",\"DOMAIN-SUFFIX\",\"DOMAIN-KEYWORD\",\"IP-CIDR\",\"IP-CIDR6\",\"MATCH\"],\"transports\":[\"http_connect\",\"http_forward_get_head\",\"socks5_connect\"],\"udp\":false},\"name\":\"yone\",\"version\":\"0.1.0\"},\"ok\":true}"
#define LEGACY_STOPPED_RESPONSE "{\"data\":{\"mixed_address\":null,\"state\":\"stopped\",\"stats\":{\"accepted\":0,\"active\":0,\"bytes_down\":0,\"bytes_up\":0,\"cancelled\":0,\"direct\":0,\"failed\":0,\"rejected\":0,\"unsupported\":0}},\"ok\":true}"

static int checks;
static int failures;
static int acquired;
static int released;
static int active;

static void check(int condition, const char *label)
{
    checks++;
    if (!condition) {
        failures++;
        fprintf(stderr, "FAIL: %s\n", label);
    }
}

typedef struct {
    char *raw;
} reply_t;

static void reply_release(reply_t *reply)
{
    if (reply->raw != NULL) {
        yone_string_free(reply->raw);
        reply->raw = NULL;
        released++;
        active--;
    }
}

static reply_t reply_call_bytes(const unsigned char *bytes, size_t len)
{
    reply_t reply;
    char *input = malloc(len + 1);
    reply.raw = NULL;
    if (input == NULL) {
        check(0, "test allocation for C input");
        return reply;
    }
    if (len != 0) {
        memcpy(input, bytes, len);
    }
    input[len] = '\0';
    reply.raw = yone_invoke_json(input);
    free(input);
    check(reply.raw != NULL, "yone_invoke_json returns a non-null owned reply");
    if (reply.raw != NULL) {
        acquired++;
        active++;
    }
    return reply;
}

static reply_t reply_call(const char *request)
{
    return reply_call_bytes((const unsigned char *)request, strlen(request));
}

static reply_t reply_call_null(void)
{
    reply_t reply;
    reply.raw = yone_invoke_json(NULL);
    check(reply.raw != NULL, "null request still returns an owned error reply");
    if (reply.raw != NULL) {
        acquired++;
        active++;
    }
    return reply;
}

/* Compare the complete raw error envelope: exact code, exact message, and no
 * extra members such as data or rule_index. Always releases once. */
static void expect_error(reply_t *reply, const char *code, const char *message, const char *label)
{
    char expected[768];
    int n = snprintf(expected, sizeof(expected),
        "{\"error\":{\"code\":\"%s\",\"message\":\"%s\"},\"ok\":false}", code, message);
    check(reply->raw != NULL && n > 0 && (size_t)n < sizeof(expected) &&
          strcmp(reply->raw, expected) == 0, label);
    reply_release(reply);
}

static void expect_contains(reply_t *reply, const char *needle, const char *label)
{
    check(reply->raw != NULL && strstr(reply->raw, needle) != NULL, label);
}

static void expect_absent(reply_t *reply, const char *needle, const char *label)
{
    check(reply->raw != NULL && strstr(reply->raw, needle) == NULL, label);
}

/* ---- deterministic generator (same PRNG family/seed as the Rust test) ---- */

typedef struct {
    uint64_t state;
} rng_t;

static uint64_t rng_next(rng_t *rng)
{
    uint64_t x = rng->state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng->state = x;
    return x * UINT64_C(0x2545F4914F6CDD1D);
}

static int rng_below(rng_t *rng, int upper)
{
    return (int)(rng_next(rng) % (uint64_t)upper);
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int overflow;
} buf_t;

static void buf_init(buf_t *buf, char *storage, size_t cap)
{
    buf->data = storage;
    buf->len = 0;
    buf->cap = cap;
    buf->overflow = 0;
    storage[0] = '\0';
}

static void buf_bytes(buf_t *buf, const char *bytes, size_t len)
{
    if (buf->overflow || len >= buf->cap - buf->len) {
        buf->overflow = 1;
        return;
    }
    memcpy(buf->data + buf->len, bytes, len);
    buf->len += len;
    buf->data[buf->len] = '\0';
}

static void buf_text(buf_t *buf, const char *text)
{
    buf_bytes(buf, text, strlen(text));
}

static void buf_char(buf_t *buf, char ch)
{
    buf_bytes(buf, &ch, 1);
}

static void buf_json_string(buf_t *buf, const char *text)
{
    static const char hex[] = "0123456789abcdef";
    const unsigned char *cursor = (const unsigned char *)text;
    buf_char(buf, '"');
    for (; *cursor != 0; cursor++) {
        unsigned char c = *cursor;
        if (c == '"') {
            buf_text(buf, "\\\"");
        } else if (c == '\\') {
            buf_text(buf, "\\\\");
        } else if (c == '\n') {
            buf_text(buf, "\\n");
        } else if (c == '\r') {
            buf_text(buf, "\\r");
        } else if (c == '\t') {
            buf_text(buf, "\\t");
        } else if (c == '\b') {
            buf_text(buf, "\\b");
        } else if (c == '\f') {
            buf_text(buf, "\\f");
        } else if (c < 0x20) {
            char escape[7] = { '\\', 'u', '0', '0', hex[c >> 4], hex[c & 15], '\0' };
            buf_text(buf, escape);
        } else {
            buf_char(buf, (char)c);
        }
    }
    buf_char(buf, '"');
}

static const char *const nested_keys[] = {
    "runtime", "config", "host", "port", "probe_extra", "probe_nested", "password", "user"
};
static const char *const business_names[] = {
    "\xE5\x8D\x8E\xE4\xB8\x9C-\xE8\x8A\x82\xE7\x82\xB9_07",
    "na\xC3\xAFve-proxy",
    "\xE6\x9D\xB1\xE4\xBA\xAC edge",
    "\xCE\xB5\xCE\xBB\xCE\xBB\xCE\xB7\xCE\xBD\xCE\xB9\xCE\xBA\xCE\xAC-\xCE\xBA\xCF\x8C\xCE\xBC\xCE\xB2\xCE\xBF\xCF\x82",
    "ordinary-node-42"
};

static void emit_generated(buf_t *buf, rng_t *rng, int depth);
static void emit_primitive(buf_t *buf, rng_t *rng);
static void emit_duplicate_object(buf_t *buf, rng_t *rng, int depth);

static void emit_keyed_value(buf_t *buf, rng_t *rng, const char *key, int parent_depth)
{
    buf_json_string(buf, key);
    buf_char(buf, ':');
    if (parent_depth > 1) {
        emit_generated(buf, rng, parent_depth - 1);
    } else {
        emit_primitive(buf, rng);
    }
}

static void emit_primitive(buf_t *buf, rng_t *rng)
{
    char number[64];
    switch (rng_below(rng, 8)) {
    case 0:
        buf_text(buf, "null");
        break;
    case 1:
        buf_text(buf, rng_below(rng, 2) == 1 ? "true" : "false");
        break;
    case 2:
        (void)snprintf(number, sizeof(number), "%" PRId64, (int64_t)rng_next(rng));
        buf_text(buf, number);
        break;
    case 3:
        buf_json_string(buf, business_names[rng_below(rng, 5)]);
        break;
    case 4:
        buf_json_string(buf, "quote-\"-slash-\\-tab-\t-\xE4\xB8\x9C\xE4\xBA\xAC");
        break;
    case 5:
        buf_text(buf, "1.25");
        break;
    case 6:
        buf_text(buf, "-0.0");
        break;
    default:
        buf_text(buf, "\"\"");
        break;
    }
}

/* At every depth: a repeated key with two observably different values, and
 * optional other keyed values before/after so the repeat may be nonadjacent.
 * Deep values may themselves be generated objects/arrays of repeated objects. */
static void emit_duplicate_object(buf_t *buf, rng_t *rng, int depth)
{
    const char *repeated = nested_keys[rng_below(rng, 8)];
    int have = 0;
    buf_char(buf, '{');
    if (rng_below(rng, 2) == 1) {
        emit_keyed_value(buf, rng, nested_keys[rng_below(rng, 8)], depth);
        have = 1;
    }
    if (have) {
        buf_char(buf, ',');
    }
    buf_json_string(buf, repeated);
    buf_char(buf, ':');
    if (depth > 1) {
        emit_generated(buf, rng, depth - 1);
    } else {
        buf_text(buf, "true");
    }
    if (rng_below(rng, 2) == 1) {
        buf_char(buf, ',');
        emit_keyed_value(buf, rng, nested_keys[rng_below(rng, 8)], depth);
    }
    buf_char(buf, ',');
    buf_json_string(buf, repeated);
    buf_char(buf, ':');
    if (depth > 1) {
        emit_primitive(buf, rng);
    } else {
        buf_text(buf, "false");
    }
    buf_char(buf, '}');
}

static void emit_generated(buf_t *buf, rng_t *rng, int depth)
{
    if (rng_below(rng, 2) == 0) {
        buf_char(buf, '[');
        emit_duplicate_object(buf, rng, depth);
        if (rng_below(rng, 2) == 1) {
            buf_char(buf, ',');
            if (depth > 1) {
                emit_generated(buf, rng, depth - 1);
            } else {
                emit_primitive(buf, rng);
            }
        }
        buf_char(buf, ']');
    } else {
        emit_duplicate_object(buf, rng, depth);
    }
}

/* ---- fixed authored cases, limits, encoding ---- */

static const char *const runtime_methods[] = {
    "runtime.create", "runtime.start", "runtime.status",
    "runtime.stop", "runtime.destroy", "runtime.explain"
};
static const char *const lifecycle_methods[] = {
    "runtime.start", "runtime.status", "runtime.stop", "runtime.destroy"
};

static void expect_generated_error(const char *method, const char *params_json,
    const char *code, const char *message, int round, const char *label)
{
    char request[REQUEST_CAP];
    char full_label[256];
    int n = snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":%s}", method, params_json);
    reply_t reply;
    if (n <= 0 || (size_t)n >= sizeof(request)) {
        check(0, "generated request fits fixed test buffer");
        return;
    }
    (void)snprintf(full_label, sizeof(full_label), "C seed round=%d %s", round, label);
    reply = reply_call(request);
    expect_error(&reply, code, message, full_label);
}

static void check_encoding_and_limits(void)
{
    reply_t canonical;
    reply_t reply;
    char *buffer;
    size_t base_len;
    const char base[] = "{\"method\":\"core.info\"}";

    check(yone_abi_version() == 1, "C header yone_abi_version() == 1");
    reply = reply_call_null();
    expect_error(&reply, INVALID_REQUEST, "request pointer is null", "C null input pointer");

    {
        static const unsigned char invalid0[] = { 0xff };
        static const unsigned char invalid1[] = { '{', 0xc0, 0xaf, '}' };
        static const unsigned char invalid2[] = {
            '{', '"', 'm', 'e', 't', 'h', 'o', 'd', '"', ':', '"', 0xf0, 0x9f, 0x92, '"', '}'
        };
        reply = reply_call_bytes(invalid0, sizeof(invalid0));
        expect_error(&reply, INVALID_REQUEST, MSG_UTF8, "C invalid UTF-8 lone ff");
        reply = reply_call_bytes(invalid1, sizeof(invalid1));
        expect_error(&reply, INVALID_REQUEST, MSG_UTF8, "C invalid UTF-8 overlong sequence");
        reply = reply_call_bytes(invalid2, sizeof(invalid2));
        expect_error(&reply, INVALID_REQUEST, MSG_UTF8, "C invalid UTF-8 truncated multibyte");
    }

    canonical = reply_call(base);
    check(canonical.raw != NULL && strcmp(canonical.raw, LEGACY_INFO_RESPONSE) == 0,
          "C core.info matches frozen ABI-v1 baseline bytes");

    buffer = malloc(MAX_REQUEST_BYTES + 2);
    if (buffer == NULL) {
        check(0, "allocate request-cap fixture");
        reply_release(&canonical);
        return;
    }
    base_len = strlen(base);
    memcpy(buffer, base, base_len);
    memset(buffer + base_len, ' ', MAX_REQUEST_BYTES - base_len);
    buffer[MAX_REQUEST_BYTES] = '\0';
    reply = reply_call_bytes((const unsigned char *)buffer, MAX_REQUEST_BYTES);
    check(reply.raw != NULL && canonical.raw != NULL && strcmp(reply.raw, canonical.raw) == 0,
          "C request exactly 2 MiB accepted with unchanged core.info data");
    reply_release(&reply);

    buffer[MAX_REQUEST_BYTES] = ' ';
    buffer[MAX_REQUEST_BYTES + 1] = '\0';
    reply = reply_call_bytes((const unsigned char *)buffer, MAX_REQUEST_BYTES + 1);
    expect_error(&reply, REQUEST_TOO_LARGE, MSG_REQUEST_TOO_LARGE, "C valid JSON padded to request cap + 1");

    memset(buffer, ' ', MAX_REQUEST_BYTES + 1);
    buffer[MAX_REQUEST_BYTES + 1] = '\0';
    reply = reply_call_bytes((const unsigned char *)buffer, MAX_REQUEST_BYTES + 1);
    expect_error(&reply, REQUEST_TOO_LARGE, MSG_REQUEST_TOO_LARGE, "C non-JSON whitespace over request cap");

    memset(buffer, ' ', MAX_REQUEST_BYTES);
    buffer[MAX_REQUEST_BYTES] = '\0';
    reply = reply_call_bytes((const unsigned char *)buffer, MAX_REQUEST_BYTES);
    expect_error(&reply, INVALID_REQUEST, MSG_JSON, "C whitespace at exact request cap is invalid JSON");

    memcpy(buffer, base, base_len);
    memset(buffer + base_len, ' ', MAX_REQUEST_BYTES - base_len);
    buffer[MAX_REQUEST_BYTES] = (char)0xff;
    buffer[MAX_REQUEST_BYTES + 1] = '\0';
    reply = reply_call_bytes((const unsigned char *)buffer, MAX_REQUEST_BYTES + 1);
    expect_error(&reply, INVALID_REQUEST, MSG_UTF8, "C UTF-8 checked before request length");
    free(buffer);
    reply_release(&canonical);

    {
        const char *prefix = "{\"method\":\"runtime.create\",\"params\":{\"config\":\"";
        const char *suffix = "\"}}";
        size_t config_len = MAX_CONFIG_BYTES + 1;
        size_t prefix_len = strlen(prefix);
        size_t suffix_len = strlen(suffix);
        size_t request_len = prefix_len + config_len + suffix_len;
        char *request = malloc(request_len + 1);
        if (request == NULL) {
            check(0, "allocate config-cap fixture");
            return;
        }
        memcpy(request, prefix, prefix_len);
        memset(request + prefix_len, 'x', config_len);
        memcpy(request + prefix_len + config_len, suffix, suffix_len);
        request[request_len] = '\0';
        check(request_len < MAX_REQUEST_BYTES, "C oversized-config request remains below request cap");
        reply = reply_call_bytes((const unsigned char *)request, request_len);
        expect_error(&reply, CONFIG_TOO_LARGE, MSG_CONFIG_TOO_LARGE, "C config cap + 1 rejected by runtime.create");
        free(request);
    }
}

static void check_explicit_shapes(void)
{
    static const char *const generic_cases[] = {
        "null", "true", "false", "0", "-1", "1.25", "\"core.info\"", "\"\"",
        "[]", "[\"core.info\",null]", "[\"runtime.status\",{\"runtime\":1}]",
        "[{\"method\":\"core.info\",\"method\":\"runtime.status\"}]",
        "[[{\"method\":\"core.info\"}]]", "{}", "{\"params\":null}",
        "{\"method\":null}", "{\"method\":1}", "{\"method\":[\"core.info\"]}",
        "{\"method\":\"core.info\",\"extra\":1}",
        "{\"extra\":1,\"method\":\"core.info\"}",
        "{\"method\":\"core.info\",\"extra\":{\"probe\":1,\"probe\":2}}",
        "{\"method\":\"core.info\",\"method\":\"core.info\"}",
        "{\"method\":\"runtime.status\",\"method\":\"core.info\"}",
        "{\"method\":\"core.info\",\"m\\u0065thod\":\"runtime.status\"}",
        "{\"params\":null,\"params\":null,\"method\":\"core.info\"}",
        "{\"params\":{},\"par\\u0061ms\":{},\"method\":\"core.info\"}",
        "{\"method\":\"core.info\",\"extra\":1,\"extra\":2}",
        "{\"method\":\"core.info\",\"method\":\"core.info\",\"extra\":1,\"extra\":2}"
    };
    static const char *const syntax_cases[] = {
        "", " ", "{", "{\"method\":\"core.info\"", "{\"method\":\"core.info\",}", "{\"method\":\"core.info\"} {}"
    };
    static const char *const duplicate_params[] = {
        "{\"probe\":1,\"probe\":2}",
        "{\"probe\":1,\"pr\\u006fbe\":2}",
        "{\"probe\":1,\"extra\":2,\"probe\":3,\"extra\":4}",
        "{\"runtime\":\"1\",\"runtime\":\"2\"}"
    };
    static const char *const positional_params[] = {
        "[]", "[{\"runtime\":1,\"runtime\":2}]", "[{\"config\":\"x\",\"config\":\"y\"}]",
        "[null,[{\"probe\":1,\"pr\\u006fbe\":2}]]"
    };
    static const char *const core_info_params[] = {
        "{}", "{\"x\":1}", "{\"x\":\"allowed.invalid\",\"x\":\"blocked.invalid\"}",
        "{\"x\":\"allowed.invalid\",\"\\u0078\":\"blocked.invalid\"}",
        "{\"x\":{\"probe\":1,\"probe\":2}}", "{\"x\":{\"probe\":1,\"pr\\u006fbe\":2}}",
        "{\"x\":{\"y\":{\"z\":{\"k\":1,\"k\":2}}}}",
        "{\"x\":[{\"k\":1,\"k\":2},{\"y\":[{\"a\":\"first\",\"a\":\"last\"}]}]}",
        "[{\"probe\":1,\"probe\":2}]", "[null,[]]", "\"\"", "0", "true", "[]"
    };
    static const char *const lifecycle_duplicates[] = {
        "{\"runtime\":1,\"runtime\":2}", "{\"runtime\":1,\"runt\\u0069me\":2}", "{\"runtime\":1,\"runtime\":1}"
    };
    static const char *const explain_duplicates[] = {
        "{\"runtime\":1,\"runtime\":2,\"host\":\"allowed.invalid\",\"port\":80}",
        "{\"runtime\":1,\"host\":\"blocked.invalid\",\"host\":\"allowed.invalid\",\"port\":80}",
        "{\"runtime\":1,\"host\":\"allowed.invalid\",\"h\\u006fst\":\"blocked.invalid\",\"port\":80}",
        "{\"runtime\":1,\"host\":\"allowed.invalid\",\"port\":80,\"port\":443}",
        "{\"runtime\":1,\"host\":\"allowed.invalid\",\"port\":80,\"extra\":{\"k\":1,\"k\":2}}"
    };
    static const char *const equal_arity[][2] = {
        { "runtime.create", "[" VALID_CONFIG_JSON "]" },
        { "runtime.start", "[1]" }, { "runtime.status", "[1]" },
        { "runtime.stop", "[1]" }, { "runtime.destroy", "[1]" },
        { "runtime.explain", "[1,\"allowed.invalid\",80]" },
        { "runtime.explain", "[1,\"blocked.invalid\",443]" },
        { "runtime.explain", "[null,\"allowed.invalid\",80]" },
        { "runtime.explain", "[1,\"allowed.invalid\",null]" }
    };
    char request[4096];
    char label[160];
    reply_t reply;
    size_t i;
    size_t j;

    for (i = 0; i < sizeof(generic_cases) / sizeof(generic_cases[0]); i++) {
        (void)snprintf(label, sizeof(label), "C generic malformed envelope case %zu", i);
        reply = reply_call(generic_cases[i]);
        expect_error(&reply, INVALID_REQUEST, MSG_OBJECT, label);
    }
    for (i = 0; i < sizeof(syntax_cases) / sizeof(syntax_cases[0]); i++) {
        (void)snprintf(label, sizeof(label), "C malformed JSON syntax case %zu", i);
        reply = reply_call(syntax_cases[i]);
        expect_error(&reply, INVALID_REQUEST, MSG_JSON, label);
    }
    for (i = 0; i < sizeof(runtime_methods) / sizeof(runtime_methods[0]); i++) {
        for (j = 0; j < sizeof(duplicate_params) / sizeof(duplicate_params[0]); j++) {
            (void)snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":%s}",
                           runtime_methods[i], duplicate_params[j]);
            (void)snprintf(label, sizeof(label), "C direct duplicate params %s case %zu", runtime_methods[i], j);
            reply = reply_call(request);
            expect_error(&reply, INVALID_PARAMS, MSG_SCHEMA, label);
        }
        for (j = 0; j < sizeof(positional_params) / sizeof(positional_params[0]); j++) {
            (void)snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":%s}",
                           runtime_methods[i], positional_params[j]);
            (void)snprintf(label, sizeof(label), "C positional params %s case %zu", runtime_methods[i], j);
            reply = reply_call(request);
            expect_error(&reply, INVALID_PARAMS, MSG_SCHEMA, label);
        }
    }
    for (i = 0; i < sizeof(equal_arity) / sizeof(equal_arity[0]); i++) {
        (void)snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":%s}",
                       equal_arity[i][0], equal_arity[i][1]);
        (void)snprintf(label, sizeof(label), "C equal-arity positional params %s case %zu", equal_arity[i][0], i);
        reply = reply_call(request);
        expect_error(&reply, INVALID_PARAMS, MSG_SCHEMA, label);
    }
    {
        static const char *const duplicate_configs[] = {
            "{\"config\":" VALID_CONFIG_JSON ",\"config\":" VALID_CONFIG_JSON "}",
            "{\"config\":" VALID_CONFIG_JSON ",\"config\":\"[unterminated\"}",
            "{\"config\":\"[unterminated\",\"config\":" VALID_CONFIG_JSON "}",
            "{\"config\":" VALID_CONFIG_JSON ",\"c\\u006fnfig\":" VALID_CONFIG_JSON "}",
            "{\"extra\":1,\"extra\":2,\"config\":" VALID_CONFIG_JSON "}",
            "{\"config\":" VALID_CONFIG_JSON ",\"config\":" VALID_CONFIG_JSON ",\"extra\":true}"
        };
        for (i = 0; i < sizeof(duplicate_configs) / sizeof(duplicate_configs[0]); i++) {
            (void)snprintf(request, sizeof(request), "{\"method\":\"runtime.create\",\"params\":%s}", duplicate_configs[i]);
            (void)snprintf(label, sizeof(label), "C runtime.create duplicate config case %zu", i);
            reply = reply_call(request);
            expect_error(&reply, INVALID_PARAMS, MSG_SCHEMA, label);
        }
    }
    for (i = 0; i < sizeof(lifecycle_methods) / sizeof(lifecycle_methods[0]); i++) {
        for (j = 0; j < sizeof(lifecycle_duplicates) / sizeof(lifecycle_duplicates[0]); j++) {
            (void)snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":%s}",
                           lifecycle_methods[i], lifecycle_duplicates[j]);
            (void)snprintf(label, sizeof(label), "C lifecycle direct duplicates %s case %zu", lifecycle_methods[i], j);
            reply = reply_call(request);
            expect_error(&reply, INVALID_PARAMS, MSG_SCHEMA, label);
        }
    }
    for (i = 0; i < sizeof(explain_duplicates) / sizeof(explain_duplicates[0]); i++) {
        (void)snprintf(request, sizeof(request), "{\"method\":\"runtime.explain\",\"params\":%s}", explain_duplicates[i]);
        (void)snprintf(label, sizeof(label), "C runtime.explain direct duplicate case %zu", i);
        reply = reply_call(request);
        expect_error(&reply, INVALID_PARAMS, MSG_SCHEMA, label);
    }
    for (i = 0; i < sizeof(core_info_params) / sizeof(core_info_params[0]); i++) {
        (void)snprintf(request, sizeof(request), "{\"method\":\"core.info\",\"params\":%s}", core_info_params[i]);
        (void)snprintf(label, sizeof(label), "C core.info refuses explicit params case %zu", i);
        reply = reply_call(request);
        expect_error(&reply, INVALID_PARAMS, MSG_INFO, label);
    }
    {
        static const char *const capability_params[] = {
            "{\"method\":\"core.capabilities\",\"params\":{}}",
            "{\"method\":\"core.capabilities\",\"params\":{\"probe\":1,\"probe\":2}}",
            "{\"method\":\"core.capabilities\",\"params\":[{\"probe\":1,\"probe\":2}]}",
            "{\"method\":\"core.capabilities\",\"params\":[]}",
            "{\"method\":\"core.capabilities\",\"params\":false}"
        };
        static const char *const unknown_cases[] = {
            "{\"method\":\"no.such.method\"}",
            "{\"method\":\"no.such.method\",\"params\":{\"probe\":1,\"probe\":2}}",
            "{\"method\":\"no.such.method\",\"params\":[{\"probe\":1,\"probe\":2}]}",
            "{\"params\":null,\"method\":\"no.such.method\"}",
            "{\"params\":42,\"method\":\"no.such.method\"}",
            "{\"method\":\"core.INFO\"}"
        };
        for (i = 0; i < sizeof(capability_params) / sizeof(capability_params[0]); i++) {
            (void)snprintf(label, sizeof(label), "C core.capabilities refuses explicit params case %zu", i);
            reply = reply_call(capability_params[i]);
            expect_error(&reply, INVALID_PARAMS, MSG_CAPABILITIES, label);
        }
        for (i = 0; i < sizeof(unknown_cases) / sizeof(unknown_cases[0]); i++) {
            (void)snprintf(label, sizeof(label), "C unknown method dispatch case %zu", i);
            reply = reply_call(unknown_cases[i]);
            expect_error(&reply, UNKNOWN_METHOD, MSG_UNKNOWN, label);
        }
    }
}

static void check_generated_shapes(void)
{
    rng_t rng;
    char *value = malloc(VALUE_CAP);
    const int generated_calls_per_round = 19;
    int generated_calls = 0;
    int round;
    rng.state = SEED;
    if (value == NULL) {
        check(0, "allocate generated JSON value buffer");
        return;
    }
    for (round = 0; round < ROUNDS; round++) {
        buf_t buf;
        int depth = 1 + rng_below(&rng, 3);
        size_t i;
        buf_init(&buf, value, VALUE_CAP);
        emit_generated(&buf, &rng, depth);
        check(!buf.overflow && buf.len > 0, "C generated nested value fits test buffer");
        if (buf.overflow) {
            break;
        }
        {
            reply_t reply = reply_call(value);
            char label[160];
            (void)snprintf(label, sizeof(label), "C generated round=%d raw top-level", round);
            expect_error(&reply, INVALID_REQUEST, MSG_OBJECT, label);
            generated_calls++;
        }
        for (i = 0; i < sizeof(runtime_methods) / sizeof(runtime_methods[0]); i++) {
            char label[160];
            (void)snprintf(label, sizeof(label), "generated direct params %s", runtime_methods[i]);
            expect_generated_error(runtime_methods[i], value, INVALID_PARAMS, MSG_SCHEMA, round, label);
            generated_calls++;
        }
        expect_generated_error("core.info", value, INVALID_PARAMS, MSG_INFO, round, "generated direct core.info value");
        generated_calls++;
        expect_generated_error("core.capabilities", value, INVALID_PARAMS, MSG_CAPABILITIES, round, "generated direct capabilities value");
        generated_calls++;
        {
            char nested[VALUE_CAP + 64];
            int n = snprintf(nested, sizeof(nested), "{\"probe_nested\":%s}", value);
            if (n <= 0 || (size_t)n >= sizeof(nested)) {
                check(0, "generated nested wrapper fits buffer");
            } else {
                expect_generated_error("core.info", nested, INVALID_PARAMS, MSG_INFO, round, "generated nested core.info value");
                generated_calls++;
                expect_generated_error("core.capabilities", nested, INVALID_PARAMS, MSG_CAPABILITIES, round, "generated nested capabilities value");
                generated_calls++;
            }
        }
        {
            char params[VALUE_CAP + 128];
            int n;
            n = snprintf(params, sizeof(params), "{\"config\":%s}", value);
            if (n > 0 && (size_t)n < sizeof(params)) {
                expect_generated_error("runtime.create", params, INVALID_PARAMS, MSG_SCHEMA, round, "generated typed-invalid runtime.create config");
                generated_calls++;
            } else {
                check(0, "generated runtime.create wrapper fits buffer");
            }
            n = snprintf(params, sizeof(params), "{\"runtime\":%s,\"host\":\"allowed.invalid\",\"port\":80}", value);
            if (n > 0 && (size_t)n < sizeof(params)) {
                expect_generated_error("runtime.explain", params, INVALID_PARAMS, MSG_SCHEMA, round, "generated typed-invalid explain runtime");
                generated_calls++;
            } else {
                check(0, "generated runtime.explain wrapper fits buffer");
            }
            n = snprintf(params, sizeof(params), "{\"runtime\":1,\"host\":%s,\"port\":80}", value);
            if (n > 0 && (size_t)n < sizeof(params)) {
                expect_generated_error("runtime.explain", params, INVALID_PARAMS, MSG_SCHEMA, round, "generated typed-invalid explain host");
                generated_calls++;
            } else {
                check(0, "generated explain host wrapper fits buffer");
            }
            n = snprintf(params, sizeof(params), "{\"runtime\":1,\"host\":\"allowed.invalid\",\"port\":%s}", value);
            if (n > 0 && (size_t)n < sizeof(params)) {
                expect_generated_error("runtime.explain", params, INVALID_PARAMS, MSG_SCHEMA, round, "generated typed-invalid explain port");
                generated_calls++;
            } else {
                check(0, "generated explain port wrapper fits buffer");
            }
        }
        for (i = 0; i < sizeof(lifecycle_methods) / sizeof(lifecycle_methods[0]); i++) {
            char params[VALUE_CAP + 64];
            char label[160];
            int n = snprintf(params, sizeof(params), "{\"runtime\":%s}", value);
            (void)snprintf(label, sizeof(label), "generated typed-invalid runtime field %s", lifecycle_methods[i]);
            if (n <= 0 || (size_t)n >= sizeof(params)) {
                check(0, "generated lifecycle wrapper fits buffer");
            } else {
                expect_generated_error(lifecycle_methods[i], params, INVALID_PARAMS, MSG_SCHEMA, round, label);
                generated_calls++;
            }
        }
    }
    free(value);
    check(generated_calls == ROUNDS * generated_calls_per_round, "C generated coverage executed all 19 shape calls per round");
    printf("s5_named_properties: seed=0x%016" PRIx64 " rounds=%d generated_shape_calls=%d\n", SEED, ROUNDS, generated_calls);
}

/* ---- valid reorder, fail-closed lifecycle, business names ---- */

static void expect_not_found(const char *method, const char *params, int id, const char *label)
{
    char request[4096];
    char message[96];
    reply_t reply;
    (void)snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":%s}", method, params);
    (void)snprintf(message, sizeof(message), "no runtime with id %d", id);
    reply = reply_call(request);
    expect_error(&reply, RUNTIME_NOT_FOUND, message, label);
}

static void check_valid_flow(void)
{
    reply_t reply;
    reply_t canonical_info;
    reply_t canonical_explain;
    char label[160];
    static const char *const info_orders[] = {
        "{\"method\":\"core.info\"}",
        "{\"method\":\"core.info\",\"params\":null}",
        "{\"params\":null,\"method\":\"core.info\"}",
        "{\"par\\u0061ms\":null,\"m\\u0065thod\":\"core.info\"}"
    };
    static const char *const explain_orders[] = {
        "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":1,\"host\":\"allowed.invalid\",\"port\":443}}",
        "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":1,\"port\":443,\"host\":\"allowed.invalid\"}}",
        "{\"method\":\"runtime.explain\",\"params\":{\"host\":\"allowed.invalid\",\"runtime\":1,\"port\":443}}",
        "{\"method\":\"runtime.explain\",\"params\":{\"host\":\"allowed.invalid\",\"port\":443,\"runtime\":1}}",
        "{\"method\":\"runtime.explain\",\"params\":{\"port\":443,\"runtime\":1,\"host\":\"allowed.invalid\"}}",
        "{\"method\":\"runtime.explain\",\"params\":{\"port\":443,\"host\":\"allowed.invalid\",\"runtime\":1}}",
        "{\"method\":\"runtime.explain\",\"params\":{\"p\\u006frt\":443,\"host\":\"allowed.invalid\",\"run\\u0074ime\":1}}"
    };
    static const char *const invalid_live[] = {
        "{\"method\":\"runtime.start\",\"params\":{\"runtime\":1,\"extra\":true}}",
        "{\"method\":\"runtime.start\",\"params\":[{\"runtime\":1,\"runtime\":2}]}",
        "{\"method\":\"runtime.stop\",\"params\":{\"runtime\":1,\"extra\":\"ignored\"}}",
        "{\"method\":\"runtime.stop\",\"params\":[]}",
        "{\"method\":\"runtime.destroy\",\"params\":{\"runtime\":1,\"runtime\":1}}",
        "{\"method\":\"runtime.destroy\",\"params\":[{\"runtime\":1}]}",
        "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":1,\"host\":\"blocked.invalid\",\"port\":\"not-a-port\"}}",
        "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":1,\"host\":[\"blocked.invalid\"],\"port\":80}}"
    };
    static const char *const retired_calls[][2] = {
        { "runtime.status", "{\"runtime\":%d}" },
        { "runtime.start", "{\"runtime\":%d}" },
        { "runtime.stop", "{\"runtime\":%d}" },
        { "runtime.explain", "{\"runtime\":%d,\"host\":\"allowed.invalid\",\"port\":80}" },
        { "runtime.destroy", "{\"runtime\":%d}" }
    };
    static const char *const names[] = {
        "\xE5\x8D\x8E\xE4\xB8\x9C-\xE8\x8A\x82\xE7\x82\xB9_07",
        "na\xC3\xAFve-proxy",
        "\xE6\x9D\xB1\xE4\xBA\xAC edge",
        "\xCE\xB5\xCE\xBB\xCE\xBB\xCE\xB7\xCE\xBD\xCE\xB9\xCE\xBA\xCE\xAC-\xCE\xBA\xCF\x8C\xCE\xBC\xCE\xB2\xCE\xBF\xCF\x82",
        "ordinary-node-42"
    };
    static const char *const names_config =
        "mode: rule\nmixed-port: 0\nproxies:\n"
        "  - name: \"\xE5\x8D\x8E\xE4\xB8\x9C-\xE8\x8A\x82\xE7\x82\xB9_07\"\n    type: socks5\n    server: example.invalid\n    port: 1080\n"
        "  - name: \"na\xC3\xAFve-proxy\"\n    type: socks5\n    server: example.invalid\n    port: 1080\n"
        "  - name: \"\xE6\x9D\xB1\xE4\xBA\xAC edge\"\n    type: socks5\n    server: example.invalid\n    port: 1080\n"
        "  - name: \"\xCE\xB5\xCE\xBB\xCE\xBB\xCE\xB7\xCE\xBD\xCE\xB9\xCE\xBA\xCE\xAC-\xCE\xBA\xCF\x8C\xCE\xBC\xCE\xB2\xCE\xBF\xCF\x82\"\n    type: socks5\n    server: example.invalid\n    port: 1080\n"
        "  - name: \"ordinary-node-42\"\n    type: socks5\n    server: example.invalid\n    port: 1080\n"
        "rules:\n  - MATCH,DIRECT\n";
    size_t i;

    /* No accepted create has happened yet: all previous calls were pure. */
    expect_not_found("runtime.status", "{\"runtime\":1}", 1, "C rejected requests did not allocate id 1");
    reply = reply_call("{\"method\":\"runtime.create\",\"params\":{\"config\":\"[]\"}}");
    expect_error(&reply, CONFIG_YAML_INVALID, "top-level YAML value must be a mapping",
                 "C schema-valid invalid config returns exact config error");
    expect_not_found("runtime.status", "{\"runtime\":1}", 1, "C invalid config did not allocate id 1");

    canonical_info = reply_call(info_orders[0]);
    check(canonical_info.raw != NULL && strcmp(canonical_info.raw, LEGACY_INFO_RESPONSE) == 0,
          "C valid core.info unchanged baseline before create");
    for (i = 1; i < sizeof(info_orders) / sizeof(info_orders[0]); i++) {
        reply = reply_call(info_orders[i]);
        check(reply.raw != NULL && canonical_info.raw != NULL && strcmp(reply.raw, canonical_info.raw) == 0,
              "C core.info accepts reordered/escaped legal keys with identical response");
        reply_release(&reply);
    }
    reply_release(&canonical_info);

    reply = reply_call("{\"params\":{\"config\":" VALID_CONFIG_JSON "},\"method\":\"runtime.create\"}");
    expect_contains(&reply, "\"runtime\":1", "C first accepted create with reordered members returns id 1");
    expect_contains(&reply, "\"rule_count\":2", "C first create summary has two rules");
    expect_absent(&reply, "named_outbounds", "C legacy create summary omits candidate-only named_outbounds");
    reply_release(&reply);

    reply = reply_call("{\"method\":\"runtime.status\",\"params\":{\"runtime\":1}}");
    check(reply.raw != NULL && strcmp(reply.raw, LEGACY_STOPPED_RESPONSE) == 0,
          "C first runtime idle status is exact legacy JSON bytes");
    reply_release(&reply);

    canonical_explain = reply_call(explain_orders[0]);
    expect_contains(&canonical_explain, "\"action\":\"DIRECT\"", "C explain accepts canonical field order DIRECT");
    expect_contains(&canonical_explain, "\"rule\":\"MATCH,DIRECT\"", "C explain returns MATCH rule");
    expect_contains(&canonical_explain, "\"rule_index\":2", "C explain returns rule_index 2");
    expect_contains(&canonical_explain, "\"host\":\"allowed.invalid\"", "C explain preserves requested host");
    expect_contains(&canonical_explain, "\"port\":443", "C explain preserves requested port");
    for (i = 1; i < sizeof(explain_orders) / sizeof(explain_orders[0]); i++) {
        reply = reply_call(explain_orders[i]);
        check(reply.raw != NULL && canonical_explain.raw != NULL && strcmp(reply.raw, canonical_explain.raw) == 0,
              "C explain accepts reordered/escaped legal fields with identical decision");
        reply_release(&reply);
    }
    reply_release(&canonical_explain);

    for (i = 0; i < sizeof(invalid_live) / sizeof(invalid_live[0]); i++) {
        (void)snprintf(label, sizeof(label), "C live stopped runtime rejects invalid lifecycle/explain case %zu", i);
        reply = reply_call(invalid_live[i]);
        expect_error(&reply, INVALID_PARAMS, MSG_SCHEMA, label);
    }
    reply = reply_call("{\"method\":\"runtime.status\",\"params\":{\"runtime\":1}}");
    check(reply.raw != NULL && strcmp(reply.raw, LEGACY_STOPPED_RESPONSE) == 0,
          "C rejected lifecycle calls leave id 1 stopped with exact same stats/address");
    reply_release(&reply);

    reply = reply_call("{\"method\":\"runtime.create\",\"params\":{\"config\":" VALID_CONFIG_JSON "}}");
    expect_contains(&reply, "\"runtime\":2", "C second accepted create returns id 2");
    reply_release(&reply);
    reply = reply_call("{\"method\":\"runtime.destroy\",\"params\":{\"runtime\":2}}");
    expect_contains(&reply, "\"runtime\":2", "C destroy id 2 reports runtime 2");
    expect_contains(&reply, "\"destroyed\":true", "C destroy id 2 reports destroyed true");
    expect_contains(&reply, "\"final_status\":{\"mixed_address\":null,\"state\":\"stopped\"",
                    "C destroy id 2 final status is stopped");
    reply_release(&reply);
    for (i = 0; i < sizeof(retired_calls) / sizeof(retired_calls[0]); i++) {
        char params[256];
        (void)snprintf(params, sizeof(params), retired_calls[i][1], 2);
        (void)snprintf(label, sizeof(label), "C retired id 2 rejects %s", retired_calls[i][0]);
        expect_not_found(retired_calls[i][0], params, 2, label);
    }
    reply = reply_call("{\"method\":\"runtime.status\",\"params\":{\"runtime\":1}}");
    check(reply.raw != NULL && strcmp(reply.raw, LEGACY_STOPPED_RESPONSE) == 0,
          "C destroy of id 2 leaves older id 1 addressable and unchanged");
    reply_release(&reply);

    {
        buf_t request;
        char storage[4096];
        size_t cursor;
        const char *prefix = "{\"method\":\"runtime.create\",\"params\":{\"config\":\"";
        buf_init(&request, storage, sizeof(storage));
        buf_text(&request, prefix);
        for (cursor = 0; names_config[cursor] != '\0'; cursor++) {
            unsigned char c = (unsigned char)names_config[cursor];
            if (c == '\n') {
                buf_text(&request, "\\n");
            } else if (c == '"') {
                buf_text(&request, "\\\"");
            } else {
                buf_char(&request, (char)c);
            }
        }
        buf_text(&request, "\"}}");
        check(!request.overflow, "C business-name config request encoded without overflow");
        reply = reply_call(storage);
        expect_contains(&reply, "\"runtime\":3", "C Unicode business-name config accepted as id 3");
        expect_contains(&reply, "\"declared_outbounds\":[", "C business-name summary has declared outbounds");
        for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
            (void)snprintf(label, sizeof(label), "C summary preserves legitimate business name %zu", i);
            expect_contains(&reply, names[i], label);
        }
        expect_absent(&reply, "named_outbounds", "C legacy business-name config stays declaration-only projection");
        reply_release(&reply);
    }
    reply = reply_call("{\"method\":\"runtime.explain\",\"params\":{\"host\":\"allowed.invalid\",\"port\":80,\"runtime\":3}}");
    expect_contains(&reply, "\"action\":\"DIRECT\"", "C explain works on Unicode-named legacy runtime");
    reply_release(&reply);
    reply = reply_call("{\"method\":\"runtime.destroy\",\"params\":{\"runtime\":3}}");
    expect_contains(&reply, "\"destroyed\":true", "C destroy id 3 succeeds");
    reply_release(&reply);
    expect_not_found("runtime.status", "{\"runtime\":3}", 3, "C retired id 3 status rejected");

    reply = reply_call("{\"method\":\"runtime.destroy\",\"params\":{\"runtime\":1}}");
    expect_contains(&reply, "\"runtime\":1", "C final destroy reports runtime 1");
    expect_contains(&reply, "\"destroyed\":true", "C final destroy reports destroyed true");
    expect_contains(&reply, "\"final_status\":{\"mixed_address\":null,\"state\":\"stopped\"",
                    "C final destroy final_status is stopped");
    expect_absent(&reply, "proxied", "C destroy legacy final status omits zero candidate extended stats");
    expect_absent(&reply, "named_failed", "C destroy legacy final status omits zero named_failed");
    expect_absent(&reply, "handshake_bytes", "C destroy legacy final status omits zero handshake byte stats");
    reply_release(&reply);
    for (i = 0; i < sizeof(retired_calls) / sizeof(retired_calls[0]); i++) {
        char params[256];
        (void)snprintf(params, sizeof(params), retired_calls[i][1], 1);
        (void)snprintf(label, sizeof(label), "C retired id 1 rejects %s", retired_calls[i][0]);
        expect_not_found(retired_calls[i][0], params, 1, label);
    }
}

int main(void)
{
    check_encoding_and_limits();
    check_explicit_shapes();
    check_generated_shapes();
    check_valid_flow();
    check(acquired == released && active == 0,
          "C every non-null returned string was passed to yone_string_free exactly once");
    check(acquired > 700, "C suite exercised real FFI replies at representative scale");
    printf("s5_named_properties: %d checks, %d failures, replies_acquired=%d replies_released=%d active=%d\n",
           checks, failures, acquired, released, active);
    return failures == 0 ? 0 : 1;
}
