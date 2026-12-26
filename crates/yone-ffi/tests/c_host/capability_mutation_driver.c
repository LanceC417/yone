/* Negative mutation driver for the structured core.capabilities contract.
 * It reads the real response through the public C ABI, mutates one required
 * capability fact at a time, and proves the structured validator turns red.
 * A positive additive-member case proves explicitly additive fields stay green. */
#include "yone.h"
#include "capability_contract.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *klass;
    const char *name;
    const char *from;
    const char *to;
} Mutation;

static size_t count_occurrences(const char *text, const char *needle) {
    size_t count = 0;
    size_t needle_len = strlen(needle);
    const char *cursor = text;
    while ((cursor = strstr(cursor, needle)) != NULL) {
        count++;
        cursor += needle_len;
    }
    return count;
}

static char *replace_once(const char *text, const char *from, const char *to) {
    const char *at = strstr(text, from);
    size_t head;
    size_t tail;
    size_t out_len;
    char *out;
    if (at == NULL) return NULL;
    head = (size_t)(at - text);
    tail = strlen(at + strlen(from));
    out_len = head + strlen(to) + tail;
    out = malloc(out_len + 1);
    if (out == NULL) return NULL;
    memcpy(out, text, head);
    memcpy(out + head, to, strlen(to));
    memcpy(out + head + strlen(to), at + strlen(from), tail + 1);
    return out;
}

static int validate_text(const char *text, CapStats *stats) {
    Json *root = json_parse(text);
    const Json *data = root != NULL ? json_get(root, "data") : NULL;
    if (root == NULL || root->type != JSON_OBJECT || data == NULL || data->type != JSON_OBJECT) {
        json_free(root);
        return 0;
    }
    capability_reset(stats, 0);
    capability_validate(data, stats);
    json_free(root);
    return 1;
}

int main(void) {
    static const Mutation mutations[] = {
        {"missing_capability", "remove_full_v2_atomic_reload", "\"atomic_reload\":true,", ""},
        {"missing_capability", "remove_dns_requires_explicit_nameserver", ",\"requires_explicit_nameserver\":true", ""},
        {"wrong_type", "dns_enabled_as_integer", "\"dns_enabled\":true", "\"dns_enabled\":1"},
        {"wrong_type", "base_outbound_protocols_as_string", "\"outbound_protocols\":[\"http\",\"socks5\"]", "\"outbound_protocols\":\"http\""},
        {"wrong_default", "lazy_default_false", "\"config_key\":\"lazy\",\"default\":true", "\"config_key\":\"lazy\",\"default\":false"},
        {"wrong_default", "expected_status_default_max_300", "\"default_range\":{\"max\":299,\"min\":200}", "\"default_range\":{\"max\":300,\"min\":200}"}
    };
    char *raw = yone_invoke_json("{\"method\":\"core.capabilities\"}");
    CapStats stats;
    int failures = 0;
    size_t i;
    if (raw == NULL) {
        fprintf(stderr, "capability_mutation_driver: NULL response\n");
        return 2;
    }
    if (!validate_text(raw, &stats) || stats.failures != 0) {
        fprintf(stderr, "capability_mutation_driver: baseline response did not validate\n");
        yone_string_free(raw);
        return 2;
    }
    printf("baseline: result=GREEN checks=%d failures=%d\n", stats.checks, stats.failures);
    for (i = 0; i < sizeof(mutations) / sizeof(mutations[0]); i++) {
        const Mutation *mutation = &mutations[i];
        size_t occurrences = count_occurrences(raw, mutation->from);
        char *mutated;
        int parsed;
        if (occurrences != 1) {
            fprintf(stderr, "capability_mutation_driver: mutation target %s matched %zu times\n",
                    mutation->name, occurrences);
            failures++;
            continue;
        }
        mutated = replace_once(raw, mutation->from, mutation->to);
        if (mutated == NULL) {
            fprintf(stderr, "capability_mutation_driver: allocation failed for %s\n", mutation->name);
            failures++;
            continue;
        }
        parsed = validate_text(mutated, &stats);
        if (!parsed) {
            printf("mutation class=%s case=%s result=REJECTED (malformed JSON) failures=1\n",
                   mutation->klass, mutation->name);
        } else if (stats.failures > 0) {
            printf("mutation class=%s case=%s result=REJECTED failures=%d first=\"%s\"\n",
                   mutation->klass, mutation->name, stats.failures, stats.first_failure);
        } else {
            printf("mutation class=%s case=%s result=UNEXPECTED_GREEN failures=0\n",
                   mutation->klass, mutation->name);
            failures++;
        }
        free(mutated);
    }
    {
        const char *needle = "\"full_v2\":{";
        size_t occurrences = count_occurrences(raw, needle);
        char *extended;
        if (occurrences != 1) {
            fprintf(stderr, "capability_mutation_driver: additive target matched %zu times\n", occurrences);
            failures++;
        } else {
            extended = replace_once(raw, needle, "\"full_v2\":{\"future_additive_marker\":{\"note\":\"additive\"},");
            if (extended == NULL) {
                fprintf(stderr, "capability_mutation_driver: additive allocation failed\n");
                failures++;
            } else if (!validate_text(extended, &stats) || stats.failures != 0) {
                printf("additive class=additive_member case=full_v2_future_marker result=UNEXPECTED_RED failures=%d first=\"%s\"\n",
                       stats.failures, stats.first_failure);
                failures++;
            } else {
                printf("additive class=additive_member case=full_v2_future_marker result=ACCEPTED checks=%d failures=0\n",
                       stats.checks);
            }
            free(extended);
        }
    }
    yone_string_free(raw);
    if (failures != 0) {
        fprintf(stderr, "capability_mutation_driver: %d mutation-driver failures\n", failures);
        return 1;
    }
    printf("capability_mutation_driver: all negative mutations rejected and additive extension accepted\n");
    return 0;
}
