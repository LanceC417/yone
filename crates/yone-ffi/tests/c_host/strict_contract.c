/* Independent C11 host for the real static library and public header.
 * No Rust test harness, serde_json, or network access is involved.
 * The loopback listener uses an ephemeral port and receives no traffic. */
#include "yone.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* JSON string escapes: the C compiler produces backslash-n for JSON. */
#define VALID_JSON "mixed-port: 0\\nrules:\\n  - DOMAIN-SUFFIX,blocked.invalid,REJECT\\n  - MATCH,DIRECT\\n"
#define REQUEST_OBJECT_MSG "request must be a JSON object with a string method and optional params"
#define INVALID_JSON_MSG "request is not valid JSON"
#define SCHEMA_MSG "params do not match the method schema"
#define INFO_PARAMS_MSG "core.info takes no params"
#define INFO_DATA "{\"data\":{\"abi_version\":1,\"built_in_outbounds\":[\"DIRECT\",\"REJECT\"],\"capabilities\":{\"config_formats\":[\"yaml\"],\"dns_resolution_by_core\":false,\"inbounds\":[\"mixed\"],\"named_outbound_execution\":false,\"rule_matchers\":[\"DOMAIN\",\"DOMAIN-SUFFIX\",\"DOMAIN-KEYWORD\",\"IP-CIDR\",\"IP-CIDR6\",\"MATCH\"],\"transports\":[\"http_connect\",\"http_forward_get_head\",\"socks5_connect\"],\"udp\":false},\"name\":\"yone\",\"version\":\"0.1.0\"},\"ok\":true}"
#define STOPPED_DATA "{\"data\":{\"mixed_address\":null,\"state\":\"stopped\",\"stats\":{\"accepted\":0,\"active\":0,\"bytes_down\":0,\"bytes_up\":0,\"cancelled\":0,\"direct\":0,\"failed\":0,\"rejected\":0,\"unsupported\":0}},\"ok\":true}"

static int checks;
static int failures;

/* Every successful invoke owns exactly one non-NULL reply, freed once here. */
static void expect_exact(const char *label, const char *request, const char *expected)
{
    char *reply = yone_invoke_json(request);
    checks++;
    if (reply == NULL) {
        fprintf(stderr, "FAIL %s: NULL reply\n", label);
        failures++;
        return;
    }
    if (strcmp(reply, expected) != 0) {
        fprintf(stderr, "FAIL %s\n  expected: %s\n  actual:   %s\n", label, expected, reply);
        failures++;
    }
    yone_string_free(reply);
}

static void expect_error(const char *label, const char *request, const char *code, const char *message)
{
    char expected[1024];
    int written = snprintf(expected, sizeof(expected),
        "{\"error\":{\"code\":\"%s\",\"message\":\"%s\"},\"ok\":false}", code, message);
    if (written < 0 || (size_t)written >= sizeof(expected)) {
        fprintf(stderr, "fixture error: expected reply buffer too small for %s\n", label);
        failures++;
        return;
    }
    expect_exact(label, request, expected);
}

static void expect_request_shape(const char *label, const char *request)
{
    expect_error(label, request, "INVALID_REQUEST", REQUEST_OBJECT_MSG);
}

static void expect_invalid_params(const char *label, const char *request)
{
    expect_error(label, request, "INVALID_PARAMS", SCHEMA_MSG);
}

static char *expect_dynamic_ok(const char *label, const char *request)
{
    char *reply = yone_invoke_json(request);
    checks++;
    if (reply == NULL) {
        fprintf(stderr, "FAIL %s: NULL reply\n", label);
        failures++;
        return NULL;
    }
    if (strstr(reply, "\"ok\":true}") == NULL || strstr(reply, "\"error\":") != NULL) {
        fprintf(stderr, "FAIL %s: expected success envelope, got %s\n", label, reply);
        failures++;
        yone_string_free(reply);
        return NULL;
    }
    return reply;
}

static void expect_fragment(const char *label, const char *reply, const char *fragment)
{
    checks++;
    if (reply != NULL && strstr(reply, fragment) == NULL) {
        fprintf(stderr, "FAIL %s: missing %s in %s\n", label, fragment, reply);
        failures++;
    }
}

static void exercise_contract(void)
{
    static const char *const methods[] = { "runtime.start", "runtime.status", "runtime.stop", "runtime.destroy" };
    size_t i;

    /* These four top-level arrays previously deserialized as positional requests. */
    expect_request_shape("array core.info", "[\"core.info\"]");
    expect_request_shape("array core.info null", "[\"core.info\",null]");
    expect_request_shape("array runtime.create object",
        "[\"runtime.create\",{\"config\":\"" VALID_JSON "\"}]");
    expect_request_shape("array runtime.create config",
        "[\"runtime.create\",\"" VALID_JSON "\"]");
    expect_request_shape("array unknown", "[\"nope\"]");
    expect_request_shape("array bool", "[false]");
    expect_request_shape("empty array", "[]");
    expect_request_shape("array null", "[null]");

    expect_request_shape("null envelope", "null");
    expect_request_shape("bool envelope", "true");
    expect_request_shape("number envelope", "42");
    expect_request_shape("string envelope", "\"core.info\"");
    expect_request_shape("empty object", "{}");
    expect_request_shape("missing method", "{\"params\":null}");
    expect_request_shape("null method", "{\"method\":null}");
    expect_request_shape("number method", "{\"method\":7}");
    expect_request_shape("array method", "{\"method\":[\"core.info\"]}");
    expect_request_shape("unknown envelope field", "{\"method\":\"core.info\",\"extra\":1}");
    expect_request_shape("duplicate method", "{\"method\":\"core.info\",\"method\":\"runtime.status\"}");
    expect_request_shape("escaped duplicate method", "{\"method\":\"core.info\",\"m\\u0065thod\":\"runtime.status\"}");
    expect_request_shape("duplicate params", "{\"method\":\"core.info\",\"params\":null,\"params\":null}");
    expect_error("unterminated object", "{", "INVALID_REQUEST", INVALID_JSON_MSG);
    expect_error("trailing document", "{\"method\":\"core.info\"} {}", "INVALID_REQUEST", INVALID_JSON_MSG);
    expect_error("trailing comma", "{\"method\":\"core.info\",}", "INVALID_REQUEST", INVALID_JSON_MSG);

    expect_exact("core.info omitted params", "{\"method\":\"core.info\"}", INFO_DATA);
    expect_exact("core.info null params", "{\"method\":\"core.info\",\"params\":null}", INFO_DATA);
    expect_error("core.info object params", "{\"method\":\"core.info\",\"params\":{}}", "INVALID_PARAMS", INFO_PARAMS_MSG);
    expect_error("core.info array params", "{\"method\":\"core.info\",\"params\":[]}", "INVALID_PARAMS", INFO_PARAMS_MSG);
    expect_error("core.info string params", "{\"method\":\"core.info\",\"params\":\"x\"}", "INVALID_PARAMS", INFO_PARAMS_MSG);
    expect_error("core.info duplicate params", "{\"method\":\"core.info\",\"params\":{\"x\":1,\"x\":2}}", "INVALID_PARAMS", INFO_PARAMS_MSG);

    /* Named runtime parameters must be one object; no earlier call allocates id 1. */
    expect_invalid_params("create positional object",
        "{\"method\":\"runtime.create\",\"params\":[{\"config\":\"" VALID_JSON "\"}]}");
    expect_invalid_params("create positional string",
        "{\"method\":\"runtime.create\",\"params\":[\"" VALID_JSON "\"]}");
    expect_invalid_params("create duplicate equal",
        "{\"method\":\"runtime.create\",\"params\":{\"config\":\"" VALID_JSON "\",\"config\":\"" VALID_JSON "\"}}");
    expect_invalid_params("create duplicate bad then good",
        "{\"method\":\"runtime.create\",\"params\":{\"config\":\"bad\",\"config\":\"" VALID_JSON "\"}}");
    expect_invalid_params("create duplicate good then bad",
        "{\"method\":\"runtime.create\",\"params\":{\"config\":\"" VALID_JSON "\",\"config\":\"bad\"}}");
    expect_invalid_params("create escaped duplicate",
        "{\"method\":\"runtime.create\",\"params\":{\"config\":\"" VALID_JSON "\",\"con\\u0066ig\":\"bad\"}}");
    expect_invalid_params("create unknown field",
        "{\"method\":\"runtime.create\",\"params\":{\"config\":\"" VALID_JSON "\",\"runtime\":1}}");
    expect_invalid_params("create wrong type", "{\"method\":\"runtime.create\",\"params\":{\"config\":42}}");
    expect_invalid_params("create null", "{\"method\":\"runtime.create\",\"params\":null}");
    expect_invalid_params("create empty object", "{\"method\":\"runtime.create\",\"params\":{}}");
    expect_invalid_params("create empty array", "{\"method\":\"runtime.create\",\"params\":[]}");
    expect_invalid_params("create bool", "{\"method\":\"runtime.create\",\"params\":true}");
    expect_invalid_params("create number", "{\"method\":\"runtime.create\",\"params\":7}");
    expect_invalid_params("create string", "{\"method\":\"runtime.create\",\"params\":\"x\"}");
    expect_error("valid object reaches YAML parser", "{\"method\":\"runtime.create\",\"params\":{\"config\":\"bad\"}}",
        "CONFIG_YAML_INVALID", "top-level YAML value must be a mapping");

    {
        char *created = expect_dynamic_ok("create valid object",
            "{\"method\":\"runtime.create\",\"params\":{\"config\":\"" VALID_JSON "\"}}");
        if (created != NULL) {
            expect_fragment("created runtime id 1", created, "{\"data\":{\"runtime\":1,\"summary\":{");
            expect_fragment("created rule count", created, "\"rule_count\":2,");
            expect_fragment("created mode", created, "\"mode\":\"rule\",");
            yone_string_free(created);
        }
    }

    for (i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        const char *method = methods[i];
        char label[128];
        char request[512];

        snprintf(label, sizeof(label), "%s positional one", method);
        snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":[1]}", method);
        expect_invalid_params(label, request);
        snprintf(label, sizeof(label), "%s positional two", method);
        snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":[1,true]}", method);
        expect_invalid_params(label, request);
        snprintf(label, sizeof(label), "%s array of object", method);
        snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":[{\"runtime\":1}]}", method);
        expect_invalid_params(label, request);
        snprintf(label, sizeof(label), "%s duplicate runtime", method);
        snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":{\"runtime\":1,\"runtime\":1}}", method);
        expect_invalid_params(label, request);
        snprintf(label, sizeof(label), "%s escaped duplicate runtime", method);
        snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":{\"runtime\":1,\"run\\u0074ime\":1}}", method);
        expect_invalid_params(label, request);
        snprintf(label, sizeof(label), "%s unknown extra", method);
        snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":{\"runtime\":1,\"extra\":true}}", method);
        expect_invalid_params(label, request);
        snprintf(label, sizeof(label), "%s conflicting duplicate", method);
        snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":{\"runtime\":1,\"runtime\":7}}", method);
        expect_invalid_params(label, request);
        snprintf(label, sizeof(label), "%s null params", method);
        snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":null}", method);
        expect_invalid_params(label, request);
        snprintf(label, sizeof(label), "%s empty object", method);
        snprintf(request, sizeof(request), "{\"method\":\"%s\",\"params\":{}}", method);
        expect_invalid_params(label, request);
        snprintf(label, sizeof(label), "%s omitted params", method);
        snprintf(request, sizeof(request), "{\"method\":\"%s\"}", method);
        expect_invalid_params(label, request);
    }

    expect_invalid_params("explain positional", "{\"method\":\"runtime.explain\",\"params\":[1,\"a.invalid\",443]}");
    expect_invalid_params("explain duplicate host", "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":1,\"host\":\"a.invalid\",\"port\":443,\"host\":\"b.invalid\"}}");
    expect_invalid_params("explain escaped duplicate host", "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":1,\"host\":\"a.invalid\",\"h\\u006fst\":\"b.invalid\",\"port\":443}}");
    expect_invalid_params("explain duplicate port", "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":1,\"host\":\"a.invalid\",\"port\":443,\"port\":443}}");
    expect_invalid_params("explain duplicate runtime", "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":1,\"host\":\"a.invalid\",\"port\":443,\"runtime\":1}}");
    expect_invalid_params("explain missing port", "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":1,\"host\":\"a.invalid\"}}");
    expect_invalid_params("explain float port", "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":1,\"host\":\"a.invalid\",\"port\":443.0}}");
    expect_invalid_params("explain bool port", "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":1,\"host\":\"a.invalid\",\"port\":true}}");
    expect_invalid_params("explain null", "{\"method\":\"runtime.explain\",\"params\":null}");
    expect_invalid_params("explain array", "{\"method\":\"runtime.explain\",\"params\":[]}");

    /* Rejected start/destroy/stop/explain calls above must have had no effect. */
    expect_exact("still stopped", "{\"method\":\"runtime.status\",\"params\":{\"runtime\":1}}", STOPPED_DATA);
    expect_exact("valid explain", "{\"method\":\"runtime.explain\",\"params\":{\"runtime\":1,\"host\":\"a.blocked.invalid\",\"port\":443}}",
        "{\"data\":{\"action\":\"REJECT\",\"host\":\"a.blocked.invalid\",\"port\":443,\"rule\":\"DOMAIN-SUFFIX,blocked.invalid,REJECT\",\"rule_index\":1,\"target\":\"REJECT\"},\"ok\":true}");

    {
        char *started = expect_dynamic_ok("valid start", "{\"method\":\"runtime.start\",\"params\":{\"runtime\":1}}");
        if (started != NULL) {
            expect_fragment("start running", started, "\"state\":\"running\"");
            expect_fragment("ephemeral loopback listener", started, "{\"data\":{\"mixed_address\":\"127.0.0.1:");
            yone_string_free(started);
        }
    }
    {
        char *running = expect_dynamic_ok("valid running status", "{\"method\":\"runtime.status\",\"params\":{\"runtime\":1}}");
        if (running != NULL) {
            expect_fragment("status running", running, "\"state\":\"running\"");
            expect_fragment("status loopback address", running, "{\"data\":{\"mixed_address\":\"127.0.0.1:");
            yone_string_free(running);
        }
    }
    expect_exact("valid stop", "{\"method\":\"runtime.stop\",\"params\":{\"runtime\":1}}", STOPPED_DATA);
    expect_exact("valid destroy", "{\"method\":\"runtime.destroy\",\"params\":{\"runtime\":1}}",
        "{\"data\":{\"destroyed\":true,\"final_status\":{\"mixed_address\":null,\"state\":\"stopped\",\"stats\":{\"accepted\":0,\"active\":0,\"bytes_down\":0,\"bytes_up\":0,\"cancelled\":0,\"direct\":0,\"failed\":0,\"rejected\":0,\"unsupported\":0}},\"runtime\":1},\"ok\":true}");
    expect_error("status after destroy", "{\"method\":\"runtime.status\",\"params\":{\"runtime\":1}}",
        "RUNTIME_NOT_FOUND", "no runtime with id 1");
    expect_request_shape("array unknown method", "[\"unknown\"]");
    expect_error("unknown object method", "{\"method\":\"unknown\"}",
        "UNKNOWN_METHOD", "method is not a recognized Yone operation");
}

static void exercise_invalid_utf8(void)
{
    char request[] = {
        '{', '"', 'm', 'e', 't', 'h', 'o', 'd', '"', ':', '"', (char)0xff, '"', '}', '\0'
    };
    expect_error("invalid UTF-8 request", request, "INVALID_REQUEST", "request is not valid UTF-8");
}

int main(void)
{
    checks++;
    if (yone_abi_version() != 1) {
        fprintf(stderr, "FAIL yone_abi_version: expected 1\n");
        failures++;
    }
    expect_error("NULL request", NULL, "INVALID_REQUEST", "request pointer is null");
    exercise_invalid_utf8();
    exercise_contract();

    if (failures != 0) {
        fprintf(stderr, "C host contract: %d of %d checks failed\n", failures, checks);
        return EXIT_FAILURE;
    }
    printf("C host contract: %d checks passed through the public header and real static library\n", checks);
    return EXIT_SUCCESS;
}
