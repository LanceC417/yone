#include "capability_contract.h"

#include <stdio.h>
#include <string.h>

static int is_object(const Json *value) {
    return value != NULL && value->type == JSON_OBJECT;
}

static int is_bool_value(const Json *value, int expected) {
    return value != NULL && value->type == JSON_BOOL && value->boolean == expected;
}

static int is_int_value(const Json *value, long long expected) {
    return value != NULL && value->type == JSON_INTEGER && value->integer == expected;
}

static int is_string_value(const Json *value, const char *expected) {
    return value != NULL && value->type == JSON_STRING
        && strcmp(value->string, expected) == 0;
}

static void cap_check(CapStats *stats, int condition, const char *label) {
    stats->checks++;
    if (!condition) {
        stats->failures++;
        if (stats->first_failure[0] == '\0') {
            snprintf(stats->first_failure, sizeof(stats->first_failure), "%s", label);
        }
        if (stats->verbose) fprintf(stderr, "FAIL: %s\n", label);
    }
}

void capability_reset(CapStats *stats, int verbose) {
    memset(stats, 0, sizeof(*stats));
    stats->verbose = verbose;
}

static const Json *lookup(const Json *root, const char *path) {
    if (strcmp(path, "<root>") == 0) return root;
    return json_get(root, path);
}

static void expect_object(CapStats *stats, const Json *root, const char *path) {
    char label[320];
    snprintf(label, sizeof(label), "core.capabilities: %s must be an object", path);
    cap_check(stats, is_object(lookup(root, path)), label);
}

static void expect_empty_object(CapStats *stats, const Json *root, const char *path) {
    const Json *value = json_get(root, path);
    char label[320];
    snprintf(label, sizeof(label), "core.capabilities: %s must be an empty object", path);
    cap_check(stats, is_object(value) && value->count == 0, label);
}

static void expect_bool(CapStats *stats, const Json *root, const char *path, int expected) {
    char label[320];
    snprintf(label, sizeof(label), "core.capabilities: %s must be boolean %s", path, expected ? "true" : "false");
    cap_check(stats, is_bool_value(json_get(root, path), expected), label);
}

static void expect_int(CapStats *stats, const Json *root, const char *path, long long expected) {
    char label[320];
    snprintf(label, sizeof(label), "core.capabilities: %s must be integer %lld", path, expected);
    cap_check(stats, is_int_value(json_get(root, path), expected), label);
}

static void expect_string(CapStats *stats, const Json *root, const char *path, const char *expected) {
    char label[320];
    snprintf(label, sizeof(label), "core.capabilities: %s must be string \"%s\"", path, expected);
    cap_check(stats, is_string_value(json_get(root, path), expected), label);
}

static void expect_string_array(CapStats *stats, const Json *root, const char *path,
                                const char *const *expected, size_t expected_len) {
    const Json *value = json_get(root, path);
    char label[320];
    int ok = value != NULL && value->type == JSON_ARRAY && value->count == expected_len;
    size_t i;
    for (i = 0; ok && i < expected_len; i++) {
        const Json *item = value->items[i];
        if (item == NULL || item->type != JSON_STRING || strcmp(item->string, expected[i]) != 0) ok = 0;
    }
    snprintf(label, sizeof(label), "core.capabilities: %s must equal the frozen string array", path);
    cap_check(stats, ok, label);
}

static void expect_range(CapStats *stats, const Json *root, const char *prefix,
                         long long min_value, long long max_value) {
    char path[256];
    snprintf(path, sizeof(path), "%s.min", prefix);
    expect_int(stats, root, path, min_value);
    snprintf(path, sizeof(path), "%s.max", prefix);
    expect_int(stats, root, path, max_value);
}

void capability_validate(const Json *root, CapStats *stats) {
    static const char *const base_protocols[] = {"http", "socks5"};
    static const char *const extended_stats[] = {
        "proxied", "named_failed", "handshake_bytes_up", "handshake_bytes_down"
    };
    static const char *const full_protocols[] = {"http", "socks5", "shadowsocks", "trojan", "vless"};
    static const char *const group_methods[] = {"runtime.groups", "runtime.select_group"};
    static const char *const health_observation[] = {"runtime.health"};
    static const char *const health_probe[] = {"runtime.probe_group_now"};
    static const char *const dns_cache_observation[] = {"runtime.dns_cache_stats"};
    static const char *const dns_cache_control[] = {"runtime.clear_dns_cache"};
    static const char *const dns_cache_expiry[] = {"runtime.purge_expired_dns_cache"};
    static const char *const dns_cache_selective[] = {"runtime.invalidate_dns_host"};
    static const char *const dns_cache_subtree[] = {"runtime.invalidate_dns_subtree"};
    static const char *const dns_cache_type[] = {"runtime.invalidate_dns_host_type"};
    static const char *const inbounds[] = {"mixed"};
    static const char *const auto_kinds[] = {"url-test", "fallback", "load-balance"};
    static const char *const separators[] = {"/", "-"};
    static const char *const probe_methods[] = {"GET", "HEAD", "OPTIONS", "POST"};
    static const char *const reserved_headers[] = {
        "host", "user-agent", "accept", "connection", "content-length",
        "transfer-encoding", "proxy-authorization", "proxy-connection",
        "keep-alive", "te", "trailer", "upgrade"
    };
    static const char *const dns_transports[] = {"udp", "tcp", "tls", "https"};
    static const char *const cache_constraints[] = {"min-ttl <= max-ttl"};
    static const char *const dot_query_allowed[] = {"server_name"};
    static const char *const fallback_defaults[] = {"transport-error", "server-failure"};
    static const char *const fallback_explicit[] = {
        "transport-error", "server-failure", "nxdomain", "empty"
    };
    static const char *const dns_restrictions[] = {
        "normal enhanced-mode only",
        "numeric nameserver endpoints, except DoH hostnames and named tls:// DoT hostnames explicitly mapped by dns.bootstrap-hosts (DoT requires exactly one mapped IP)",
        "plain ASCII nameserver-policy exact names, '+.' suffixes or trailing '*' literal prefixes only",
        "dns.hosts exact names or leading '*.' suffix wildcards only",
        "explicit fallback nameservers only; dns.fallback-on selects a non-empty distinct list of transport-error/server-failure/nxdomain/empty triggers, requires those fallback nameservers and replaces the defaults; no legacy fallback-filter or implicit negative-answer fallback; no implicit bootstrap, default-nameserver bootstrap or respect-rules routing"
    };
    static const char *const auth_mechanisms[] = {"http_basic", "socks5_rfc1929"};
    static const char *const auth_protocols[] = {
        "http_connect", "http_forward_get_head", "http_forward_options",
        "http_forward_bounded_post", "http_forward_bounded_put",
        "http_forward_bounded_patch", "http_forward_bounded_delete",
        "socks5_connect"
    };
    static const char *const plain_methods[] = {
        "GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"
    };
    static const char *const bodyless_methods[] = {"GET", "HEAD", "OPTIONS"};
    static const char *const bounded_methods[] = {"POST", "PUT", "PATCH", "DELETE"};
    static const char *const http_rule_methods[] = {
        "CONNECT", "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"
    };

    expect_object(stats, root, "<root>");

    /* Frozen base named-tcp-v1 projection. */
    expect_int(stats, root, "abi_version", 1);
    expect_string(stats, root, "name", "yone");
    expect_string(stats, root, "version", YONE_CONTRACT_PACKAGE_VERSION);
    expect_bool(stats, root, "named_outbound_execution", 1);
    expect_string(stats, root, "profile", "named-tcp-v1");
    expect_string_array(stats, root, "outbound_protocols", base_protocols, 2);
    expect_object(stats, root, "stats");
    expect_string_array(stats, root, "stats.extended_fields", extended_stats, 4);
    expect_bool(stats, root, "stats.zero_values_omitted", 1);
    expect_object(stats, root, "activation");
    expect_string(stats, root, "activation.config_key", "s5-outbound");
    expect_string(stats, root, "activation.value", "named-tcp-v1");
    expect_bool(stats, root, "activation.requires_explicit_opt_in", 1);
    expect_bool(stats, root, "activation.default_enabled", 0);
    expect_bool(stats, root, "candidate", 1);
    expect_bool(stats, root, "accepted", 0);

    /* Frozen additive full_v2 capability scope. */
    expect_object(stats, root, "full_v2");
    expect_bool(stats, root, "full_v2.opt_in", 1);
    expect_string(stats, root, "full_v2.profile_key", "yone-profile");
    expect_string(stats, root, "full_v2.profile", "full-v2");
    expect_bool(stats, root, "full_v2.named_outbound_execution", 1);
    expect_string_array(stats, root, "full_v2.outbound_protocols", full_protocols, 5);
    expect_bool(stats, root, "full_v2.manual_group_selection", 1);
    expect_string_array(stats, root, "full_v2.group_selection_methods", group_methods, 2);
    expect_string_array(stats, root, "full_v2.health_observation_methods", health_observation, 1);
    expect_string_array(stats, root, "full_v2.health_probe_methods", health_probe, 1);
    expect_string_array(stats, root, "full_v2.dns_cache_observation_methods", dns_cache_observation, 1);
    expect_string_array(stats, root, "full_v2.dns_cache_control_methods", dns_cache_control, 1);
    expect_string_array(stats, root, "full_v2.dns_cache_expiry_methods", dns_cache_expiry, 1);
    expect_string_array(stats, root, "full_v2.dns_cache_selective_invalidation_methods", dns_cache_selective, 1);
    expect_string_array(stats, root, "full_v2.dns_cache_subtree_invalidation_methods", dns_cache_subtree, 1);
    expect_string_array(stats, root, "full_v2.dns_cache_type_invalidation_methods", dns_cache_type, 1);
    expect_bool(stats, root, "full_v2.atomic_reload", 1);
    expect_string_array(stats, root, "full_v2.inbounds", inbounds, 1);
    expect_bool(stats, root, "full_v2.udp", 0);
    expect_bool(stats, root, "full_v2.tun", 0);

    /* Conditional implementation capability: wired but off by default. */
    expect_bool(stats, root, "full_v2.dns_enabled", 1);
    expect_object(stats, root, "full_v2.dns");
    expect_bool(stats, root, "full_v2.dns.conditional", 1);
    expect_object(stats, root, "full_v2.dns.activation");
    expect_string(stats, root, "full_v2.dns.activation.config_key", "dns.enable");
    expect_bool(stats, root, "full_v2.dns.activation.default_enabled", 0);
    expect_bool(stats, root, "full_v2.dns.activation.requires_explicit_nameserver", 1);
    expect_string_array(stats, root, "full_v2.dns.executable_transports", dns_transports, 4);
    expect_string_array(stats, root, "full_v2.dns.restrictions", dns_restrictions, 5);
    cap_check(stats,
        is_bool_value(json_get(root, "full_v2.dns_enabled"), 1)
            && is_bool_value(json_get(root, "full_v2.dns.conditional"), 1)
            && is_bool_value(json_get(root, "full_v2.dns.activation.default_enabled"), 0)
            && is_bool_value(json_get(root, "full_v2.dns.activation.requires_explicit_nameserver"), 1),
        "core.capabilities: dns_enabled implies conditional dns metadata with default disabled and explicit nameserver");

    /* DNS descriptive policy metadata (cached bounded resolvers). */
    expect_object(stats, root, "full_v2.dns.cache_policy");
    expect_bool(stats, root, "full_v2.dns.cache_policy.optional", 1);
    expect_bool(stats, root, "full_v2.dns.cache_policy.default_enabled", 1);
    expect_bool(stats, root, "full_v2.dns.cache_policy.boolean_or_mapping", 1);
    expect_bool(stats, root, "full_v2.dns.cache_policy.null_uses_defaults", 1);
    expect_bool(stats, root, "full_v2.dns.cache_policy.disabled_retains_bounds", 1);
    expect_string(stats, root, "full_v2.dns.cache_policy.fields.enabled.type", "boolean");
    expect_bool(stats, root, "full_v2.dns.cache_policy.fields.enabled.default", 1);
    expect_string(stats, root, "full_v2.dns.cache_policy.fields.max-entries.type", "integer");
    expect_int(stats, root, "full_v2.dns.cache_policy.fields.max-entries.min", 1);
    expect_int(stats, root, "full_v2.dns.cache_policy.fields.max-entries.max", 4096);
    expect_int(stats, root, "full_v2.dns.cache_policy.fields.max-entries.default", 1024);
    expect_string(stats, root, "full_v2.dns.cache_policy.fields.min-ttl.type", "integer");
    expect_string(stats, root, "full_v2.dns.cache_policy.fields.min-ttl.unit", "seconds");
    expect_int(stats, root, "full_v2.dns.cache_policy.fields.min-ttl.min", 0);
    expect_int(stats, root, "full_v2.dns.cache_policy.fields.min-ttl.max", 86400);
    expect_int(stats, root, "full_v2.dns.cache_policy.fields.min-ttl.default", 0);
    expect_string(stats, root, "full_v2.dns.cache_policy.fields.max-ttl.type", "integer");
    expect_string(stats, root, "full_v2.dns.cache_policy.fields.max-ttl.unit", "seconds");
    expect_int(stats, root, "full_v2.dns.cache_policy.fields.max-ttl.min", 1);
    expect_int(stats, root, "full_v2.dns.cache_policy.fields.max-ttl.max", 86400);
    expect_int(stats, root, "full_v2.dns.cache_policy.fields.max-ttl.default", 86400);
    expect_string(stats, root, "full_v2.dns.cache_policy.fields.negative-ttl.type", "integer");
    expect_string(stats, root, "full_v2.dns.cache_policy.fields.negative-ttl.unit", "seconds");
    expect_int(stats, root, "full_v2.dns.cache_policy.fields.negative-ttl.min", 1);
    expect_int(stats, root, "full_v2.dns.cache_policy.fields.negative-ttl.max", 86400);
    expect_int(stats, root, "full_v2.dns.cache_policy.fields.negative-ttl.default", 60);
    expect_string_array(stats, root, "full_v2.dns.cache_policy.constraints", cache_constraints, 1);

    expect_object(stats, root, "full_v2.dns.dot_server_name");
    expect_string(stats, root, "full_v2.dns.dot_server_name.config_form",
        "tls://IP[:port]?server_name=<ASCII DNS hostname>");
    expect_bool(stats, root, "full_v2.dns.dot_server_name.optional_query", 1);
    expect_int(stats, root, "full_v2.dns.dot_server_name.default_port", 853);
    expect_string(stats, root, "full_v2.dns.dot_server_name.endpoint_requirement",
        "numeric IP literal; no bootstrap or system lookup");
    expect_string(stats, root, "full_v2.dns.dot_server_name.explicit_identity.allowed_label_bytes",
        "ASCII alphanumeric or hyphen; no leading or trailing hyphen");
    expect_bool(stats, root, "full_v2.dns.dot_server_name.explicit_identity.ascii_ldh_hostname", 1);
    expect_bool(stats, root, "full_v2.dns.dot_server_name.explicit_identity.final_label_requires_ascii_letter", 1);
    expect_bool(stats, root, "full_v2.dns.dot_server_name.explicit_identity.ip_literal_allowed", 0);
    expect_int(stats, root, "full_v2.dns.dot_server_name.explicit_identity.label_max_bytes", 63);
    expect_int(stats, root, "full_v2.dns.dot_server_name.explicit_identity.label_min_bytes", 1);
    expect_bool(stats, root, "full_v2.dns.dot_server_name.explicit_identity.lowercased", 1);
    expect_int(stats, root, "full_v2.dns.dot_server_name.explicit_identity.max_bytes", 253);
    expect_bool(stats, root, "full_v2.dns.dot_server_name.explicit_identity.trailing_dot_allowed", 0);
    expect_string_array(stats, root, "full_v2.dns.dot_server_name.query_parameters_allowed", dot_query_allowed, 1);
    expect_bool(stats, root, "full_v2.dns.dot_server_name.duplicate_or_additional_query_parameters", 0);
    expect_bool(stats, root, "full_v2.dns.dot_server_name.omitted_query_uses_ip_identity", 1);
    expect_string(stats, root, "full_v2.dns.dot_server_name.verification",
        "existing strict rustls certificate and DNS server-name verification against the unchanged numeric peer");

    expect_object(stats, root, "full_v2.dns.resolver_limits");
    expect_bool(stats, root, "full_v2.dns.resolver_limits.optional", 1);
    expect_bool(stats, root, "full_v2.dns.resolver_limits.null_uses_defaults", 1);
    expect_string(stats, root, "full_v2.dns.resolver_limits.fields.request-timeout-ms.type", "integer");
    expect_string(stats, root, "full_v2.dns.resolver_limits.fields.request-timeout-ms.unit", "milliseconds");
    expect_int(stats, root, "full_v2.dns.resolver_limits.fields.request-timeout-ms.min", 100);
    expect_int(stats, root, "full_v2.dns.resolver_limits.fields.request-timeout-ms.max", 30000);
    expect_int(stats, root, "full_v2.dns.resolver_limits.fields.request-timeout-ms.default", 5000);
    expect_string(stats, root, "full_v2.dns.resolver_limits.fields.request-timeout-ms.scope",
        "per_transport_exchange_not_end_to_end_lookup");
    expect_string(stats, root, "full_v2.dns.resolver_limits.fields.max-cname-depth.type", "integer");
    expect_int(stats, root, "full_v2.dns.resolver_limits.fields.max-cname-depth.min", 1);
    expect_int(stats, root, "full_v2.dns.resolver_limits.fields.max-cname-depth.max", 32);
    expect_int(stats, root, "full_v2.dns.resolver_limits.fields.max-cname-depth.default", 8);
    expect_string(stats, root, "full_v2.dns.resolver_limits.fields.max-cname-depth.scope",
        "cname_links_followed_inside_one_upstream_answer_not_across_queries");

    expect_object(stats, root, "full_v2.dns.doh_bootstrap_hosts");
    expect_string(stats, root, "full_v2.dns.doh_bootstrap_hosts.config_key", "dns.bootstrap-hosts");
    expect_bool(stats, root, "full_v2.dns.doh_bootstrap_hosts.optional", 1);
    expect_bool(stats, root, "full_v2.dns.doh_bootstrap_hosts.null_uses_empty", 1);
    expect_empty_object(stats, root, "full_v2.dns.doh_bootstrap_hosts.default");
    expect_int(stats, root, "full_v2.dns.doh_bootstrap_hosts.max_hosts", 32);
    expect_range(stats, root, "full_v2.dns.doh_bootstrap_hosts.addresses_per_host", 1, 8);
    expect_string(stats, root, "full_v2.dns.doh_bootstrap_hosts.hostname.syntax", "bounded ASCII DNS hostname");
    expect_string(stats, root, "full_v2.dns.doh_bootstrap_hosts.hostname.canonicalization", "ASCII lowercase");
    expect_bool(stats, root, "full_v2.dns.doh_bootstrap_hosts.hostname.trailing_dot", 0);
    expect_bool(stats, root, "full_v2.dns.doh_bootstrap_hosts.hostname.wildcards", 0);
    expect_bool(stats, root, "full_v2.dns.doh_bootstrap_hosts.hostname.ip_literals", 0);
    expect_bool(stats, root, "full_v2.dns.doh_bootstrap_hosts.hostname.ports", 0);
    expect_bool(stats, root, "full_v2.dns.doh_bootstrap_hosts.hostname.unique_ignoring_ascii_case", 1);
    expect_bool(stats, root, "full_v2.dns.doh_bootstrap_hosts.addresses.ip_literals_only", 1);
    expect_bool(stats, root, "full_v2.dns.doh_bootstrap_hosts.addresses.ports_allowed", 0);
    expect_bool(stats, root, "full_v2.dns.doh_bootstrap_hosts.addresses.unique_per_host_after_canonicalization", 1);
    expect_string(stats, root, "full_v2.dns.doh_bootstrap_hosts.scope",
        "DoH nameserver URLs and named tls:// DoT endpoints in dns.nameserver, dns.fallback and dns.nameserver-policy");
    expect_string(stats, root, "full_v2.dns.doh_bootstrap_hosts.effective_port",
        "DoH: one per hostname across all DoH lists, default 443; named DoT: each endpoint URI port, default 853");
    expect_string(stats, root, "full_v2.dns.doh_bootstrap_hosts.identity",
        "DoH: URL hostname remains TLS certificate identity and HTTP Host; named DoT: URI hostname or explicit server_name is TLS identity and SNI; mappings supply socket peers only");
    expect_bool(stats, root, "full_v2.dns.doh_bootstrap_hosts.implicit_or_system_dns_bootstrap", 0);
    expect_bool(stats, root, "full_v2.dns.doh_bootstrap_hosts.unused_mappings_passed_to_resolver", 0);
    expect_string(stats, root, "full_v2.dns.doh_bootstrap_hosts.scope_note",
        "DoH hostnames use all mapped addresses; named DoT URI hostnames require exactly one mapped IP address; numeric DoT peers are unchanged and ignore mappings keyed by server_name");

    expect_object(stats, root, "full_v2.dns.fallback_policy");
    expect_string(stats, root, "full_v2.dns.fallback_policy.config_key", "dns.fallback-on");
    expect_string_array(stats, root, "full_v2.dns.fallback_policy.default_triggers", fallback_defaults, 2);
    expect_string_array(stats, root, "full_v2.dns.fallback_policy.explicit_triggers", fallback_explicit, 4);
    expect_bool(stats, root, "full_v2.dns.fallback_policy.requires_explicit_fallback", 1);
    expect_bool(stats, root, "full_v2.dns.fallback_policy.replaces_defaults", 1);

    /* Automatic groups: default lazy true and per-kind tolerance bounds. */
    expect_bool(stats, root, "full_v2.automatic_group_selection", 1);
    expect_object(stats, root, "full_v2.automatic_groups");
    expect_bool(stats, root, "full_v2.automatic_groups.conditional", 1);
    expect_string_array(stats, root, "full_v2.automatic_groups.kinds", auto_kinds, 3);
    expect_object(stats, root, "full_v2.automatic_groups.requires");
    expect_bool(stats, root, "full_v2.automatic_groups.requires.health_url", 1);
    expect_bool(stats, root, "full_v2.automatic_groups.requires.flat_direct_executable_members", 1);
    expect_object(stats, root, "full_v2.automatic_groups.requires.lazy");
    expect_string(stats, root, "full_v2.automatic_groups.requires.lazy.config_key", "lazy");
    expect_bool(stats, root, "full_v2.automatic_groups.requires.lazy.optional", 1);
    expect_bool(stats, root, "full_v2.automatic_groups.requires.lazy.null_uses_default", 1);
    expect_bool(stats, root, "full_v2.automatic_groups.requires.lazy.default", 1);
    expect_string(stats, root, "full_v2.automatic_groups.requires.lazy.modes.false",
        "eager_startup_and_interval_rounds");
    expect_string(stats, root, "full_v2.automatic_groups.requires.lazy.modes.true",
        "explicit_on_demand_only_no_automatic_rounds_or_timers");
    expect_bool(stats, root, "full_v2.automatic_groups.requires.lazy.retains_committed_observations_until_explicit_refresh", 1);
    expect_int(stats, root, "full_v2.automatic_groups.requires.tolerance", 0);
    expect_range(stats, root, "full_v2.automatic_groups.requires.tolerance_ranges.url-test", 0, 255);
    expect_range(stats, root, "full_v2.automatic_groups.requires.tolerance_ranges.fallback", 0, 0);
    expect_range(stats, root, "full_v2.automatic_groups.requires.tolerance_ranges.load-balance", 0, 0);

    expect_object(stats, root, "full_v2.automatic_groups.requires.expected_status");
    expect_bool(stats, root, "full_v2.automatic_groups.requires.expected_status.optional", 1);
    expect_range(stats, root, "full_v2.automatic_groups.requires.expected_status.default_range", 200, 299);
    expect_range(stats, root, "full_v2.automatic_groups.requires.expected_status.explicit_integer_range", 200, 599);
    expect_string(stats, root, "full_v2.automatic_groups.requires.expected_status.explicit_wildcard", "*");
    expect_object(stats, root, "full_v2.automatic_groups.requires.expected_status.explicit_expression");
    expect_int(stats, root, "full_v2.automatic_groups.requires.expected_status.explicit_expression.max_chars", 127);
    expect_range(stats, root, "full_v2.automatic_groups.requires.expected_status.explicit_expression.code_range", 200, 599);
    expect_string_array(stats, root, "full_v2.automatic_groups.requires.expected_status.explicit_expression.separators", separators, 2);
    expect_string(stats, root, "full_v2.automatic_groups.requires.expected_status.explicit_expression.ranges", "ascending inclusive");

    expect_object(stats, root, "full_v2.automatic_groups.requires.max_failed_times");
    expect_string(stats, root, "full_v2.automatic_groups.requires.max_failed_times.config_key", "max-failed-times");
    expect_bool(stats, root, "full_v2.automatic_groups.requires.max_failed_times.optional", 1);
    expect_int(stats, root, "full_v2.automatic_groups.requires.max_failed_times.default", 1);
    expect_range(stats, root, "full_v2.automatic_groups.requires.max_failed_times.integer_range", 1, 255);
    expect_string(stats, root, "full_v2.automatic_groups.requires.max_failed_times.scope",
        "consecutive_failed_probe_rounds_per_member_within_generation");

    expect_object(stats, root, "full_v2.automatic_groups.requires.method");
    expect_string(stats, root, "full_v2.automatic_groups.requires.method.config_key", "method");
    expect_bool(stats, root, "full_v2.automatic_groups.requires.method.optional", 1);
    expect_string(stats, root, "full_v2.automatic_groups.requires.method.default", "GET");
    expect_string_array(stats, root, "full_v2.automatic_groups.requires.method.allowed_values", probe_methods, 4);
    expect_string(stats, root, "full_v2.automatic_groups.requires.method.scope",
        "http_request_method_for_each_health_probe_within_generation");

    expect_object(stats, root, "full_v2.automatic_groups.requires.headers");
    expect_string(stats, root, "full_v2.automatic_groups.requires.headers.config_key", "headers");
    expect_bool(stats, root, "full_v2.automatic_groups.requires.headers.optional", 1);
    expect_bool(stats, root, "full_v2.automatic_groups.requires.headers.null_uses_empty", 1);
    expect_empty_object(stats, root, "full_v2.automatic_groups.requires.headers.default");
    expect_int(stats, root, "full_v2.automatic_groups.requires.headers.max_entries", 16);
    expect_string(stats, root, "full_v2.automatic_groups.requires.headers.name.encoding", "ASCII");
    expect_string(stats, root, "full_v2.automatic_groups.requires.headers.name.syntax", "HTTP token");
    expect_int(stats, root, "full_v2.automatic_groups.requires.headers.name.min_bytes", 1);
    expect_int(stats, root, "full_v2.automatic_groups.requires.headers.name.max_bytes", 64);
    expect_bool(stats, root, "full_v2.automatic_groups.requires.headers.name.unique_ignoring_ascii_case", 1);
    expect_string(stats, root, "full_v2.automatic_groups.requires.headers.value.type", "string");
    expect_bool(stats, root, "full_v2.automatic_groups.requires.headers.value.ascii_only", 1);
    expect_int(stats, root, "full_v2.automatic_groups.requires.headers.value.min_bytes", 1);
    expect_int(stats, root, "full_v2.automatic_groups.requires.headers.value.max_bytes", 1024);
    expect_string(stats, root, "full_v2.automatic_groups.requires.headers.value.allowed_bytes",
        "0x20-0x7E or internal HTAB 0x09; first and last bytes 0x21-0x7E");
    expect_int(stats, root, "full_v2.automatic_groups.requires.headers.combined_name_value_max_bytes", 8192);
    expect_string_array(stats, root, "full_v2.automatic_groups.requires.headers.reserved_names_case_insensitive", reserved_headers, 12);
    expect_string(stats, root, "full_v2.automatic_groups.requires.headers.wire",
        "appended_after_fixed_probe_headers_on_each_probe");
    expect_bool(stats, root, "full_v2.automatic_groups.requires.headers.health_snapshots_exclude_headers", 1);
    cap_check(stats,
        is_bool_value(json_get(root, "full_v2.automatic_group_selection"), 1)
            && is_bool_value(json_get(root, "full_v2.automatic_groups.conditional"), 1)
            && is_bool_value(json_get(root, "full_v2.automatic_groups.requires.health_url"), 1)
            && is_bool_value(json_get(root, "full_v2.automatic_groups.requires.flat_direct_executable_members"), 1)
            && is_int_value(json_get(root, "full_v2.automatic_groups.requires.tolerance"), 0),
        "core.capabilities: automatic_group_selection implies conditional automatic_groups with health URL and flat direct members");

    /* Inbound authentication capability metadata. */
    expect_object(stats, root, "full_v2.inbound_authentication");
    expect_bool(stats, root, "full_v2.inbound_authentication.conditional", 1);
    expect_object(stats, root, "full_v2.inbound_authentication.activation");
    expect_string(stats, root, "full_v2.inbound_authentication.activation.config_key", "authentication");
    expect_bool(stats, root, "full_v2.inbound_authentication.activation.default_enabled", 0);
    expect_string(stats, root, "full_v2.inbound_authentication.activation.omitted_or_null", "open_unauthenticated");
    expect_string_array(stats, root, "full_v2.inbound_authentication.mechanisms", auth_mechanisms, 2);
    expect_string_array(stats, root, "full_v2.inbound_authentication.protocols", auth_protocols, 8);
    expect_bool(stats, root, "full_v2.inbound_authentication.tls_inbound", 0);
    expect_range(stats, root, "full_v2.inbound_authentication.credential_count", 1, 64);
    expect_range(stats, root, "full_v2.inbound_authentication.component_bytes", 1, 255);
    expect_range(stats, root, "full_v2.inbound_authentication.printable_ascii", 33, 126);
    expect_bool(stats, root, "full_v2.inbound_authentication.identity.unique", 1);
    expect_bool(stats, root, "full_v2.inbound_authentication.identity.forbids_colon", 1);
    expect_string(stats, root, "full_v2.inbound_authentication.route_identity.source", "verified_inbound_credential");
    expect_string(stats, root, "full_v2.inbound_authentication.route_identity.rule_condition", "IN-USER");
    expect_string(stats, root, "full_v2.inbound_authentication.route_identity.scope", "own_authenticated_session_only");
    expect_string(stats, root, "full_v2.inbound_authentication.route_identity.unauthenticated", "unavailable_fail_closed");
    expect_bool(stats, root, "full_v2.inbound_authentication.http_basic.scheme_case_insensitive", 1);
    expect_bool(stats, root, "full_v2.inbound_authentication.http_basic.canonical_base64", 1);
    expect_int(stats, root, "full_v2.inbound_authentication.http_basic.token_max_bytes", 684);
    expect_int(stats, root, "full_v2.inbound_authentication.socks5.subnegotiation_version", 1);
    expect_int(stats, root, "full_v2.inbound_authentication.socks5.method", 2);

    /* Plain HTTP forwarding and method-rule facts. */
    expect_object(stats, root, "full_v2.plain_http_forwarding");
    expect_string_array(stats, root, "full_v2.plain_http_forwarding.methods", plain_methods, 7);
    expect_string_array(stats, root, "full_v2.plain_http_forwarding.bodyless_forward_methods", bodyless_methods, 3);
    expect_string_array(stats, root, "full_v2.plain_http_forwarding.bounded_write_methods", bounded_methods, 4);
    expect_object(stats, root, "full_v2.plain_http_forwarding.bounded_write_body");
    expect_string(stats, root, "full_v2.plain_http_forwarding.bounded_write_body.framing", "exactly_one_content_length");
    expect_int(stats, root, "full_v2.plain_http_forwarding.bounded_write_body.max_body_bytes", 65536);
    expect_bool(stats, root, "full_v2.plain_http_forwarding.bounded_write_body.opaque_body", 1);
    expect_bool(stats, root, "full_v2.plain_http_forwarding.bounded_write_body.fully_buffered_before_routing_or_upstream_dial", 1);
    expect_bool(stats, root, "full_v2.plain_http_forwarding.bounded_write_body.transfer_encoding", 0);
    expect_bool(stats, root, "full_v2.plain_http_forwarding.bounded_write_body.expect_continue", 0);
    expect_bool(stats, root, "full_v2.plain_http_forwarding.bounded_write_body.streaming", 0);
    expect_object(stats, root, "full_v2.plain_http_forwarding.post");
    expect_string(stats, root, "full_v2.plain_http_forwarding.post.framing", "exactly_one_content_length");
    expect_int(stats, root, "full_v2.plain_http_forwarding.post.max_body_bytes", 65536);
    expect_bool(stats, root, "full_v2.plain_http_forwarding.post.opaque_body", 1);
    expect_bool(stats, root, "full_v2.plain_http_forwarding.post.fully_buffered_before_routing_or_upstream_dial", 1);
    expect_bool(stats, root, "full_v2.plain_http_forwarding.post.transfer_encoding", 0);
    expect_bool(stats, root, "full_v2.plain_http_forwarding.post.expect_continue", 0);
    expect_bool(stats, root, "full_v2.plain_http_forwarding.post.streaming", 0);

    expect_object(stats, root, "full_v2.http_method_rules");
    expect_string(stats, root, "full_v2.http_method_rules.rule_condition", "HTTP-METHOD");
    expect_string_array(stats, root, "full_v2.http_method_rules.allowed_values", http_rule_methods, 8);
    expect_bool(stats, root, "full_v2.http_method_rules.exact_uppercase_only", 1);
    expect_string(stats, root, "full_v2.http_method_rules.fact_source", "parsed_outer_inbound_http_request_method");
    expect_bool(stats, root, "full_v2.http_method_rules.http_inbound", 1);
    expect_string(stats, root, "full_v2.http_method_rules.socks5_fact", "unavailable_fail_closed");
    expect_string(stats, root, "full_v2.http_method_rules.http_explain_fact", "unavailable_fail_closed");
    expect_bool(stats, root, "full_v2.http_method_rules.short_circuit_three_valued", 1);
    expect_bool(stats, root, "full_v2.http_method_rules.override_headers", 0);
    expect_bool(stats, root, "full_v2.http_method_rules.tunnel_payload_inspection", 0);
}
