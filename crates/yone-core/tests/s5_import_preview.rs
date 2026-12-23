//! Candidate-only ADR-0031 offline preview regression. Pure synthetic data.
use serde_json::Value;
use yone_core::{
    preview_config_bytes, ImportPreviewReport, PreviewBaseline, PreviewCandidate,
    PreviewDiffStatus, IMPORT_PREVIEW_SCHEMA, MAX_CONFIG_BYTES,
};

const USER_OLD: &str = "preview-user-canary-old";
const PASS_OLD: &str = "preview-pass-canary-old";
const USER_NEW: &str = "preview-user-canary-new";
const PASS_NEW: &str = "preview-pass-canary-new";
const BASIC_OLD: &str = "cHJldmlldy11c2VyLWNhbmFyeS1vbGQ6cHJldmlldy1wYXNzLWNhbmFyeS1vbGQ=";
const BASIC_NEW: &str = "cHJldmlldy11c2VyLWNhbmFyeS1uZXc6cHJldmlldy1wYXNzLWNhbmFyeS1uZXc=";

fn named_candidate(port: u16, user: &str, pass: &str, kind: &str) -> String {
    format!(
        "mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ns5-outbound: named-tcp-v1\nproxies:\n  - name: alpha-http\n    type: {kind}\n    server: upstream.node.invalid\n    port: {port}\n    username: {user}\n    password: {pass}\nrules:\n  - DOMAIN,route.preview.invalid,alpha-http\n  - MATCH,DIRECT\n"
    )
}

fn plain_rules(rules: &[&str]) -> String {
    let mut text = String::from("mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n");
    for rule in rules {
        text.push_str(&format!("  - {rule}\n"));
    }
    text
}

fn json(report: &ImportPreviewReport) -> Value {
    serde_json::to_value(report).expect("preview report serializes")
}

fn assert_sanitized(report: &ImportPreviewReport, canaries: &[&str]) {
    let encoded = serde_json::to_string(report).unwrap();
    let debugged = format!("{report:?}");
    for canary in canaries {
        assert!(
            !encoded.contains(canary),
            "secret leaked in serialized report"
        );
        assert!(!debugged.contains(canary), "secret leaked in Debug report");
    }
}

#[test]
fn valid_candidate_projects_only_sanitized_routing_and_named_identity() {
    let source = named_candidate(43123, USER_OLD, PASS_OLD, "http");
    let report = preview_config_bytes(source.as_bytes(), None);
    assert_eq!(report.schema, IMPORT_PREVIEW_SCHEMA);
    assert!(report.offline_only);
    assert!(!report.live_applicability_checked);
    assert_eq!(report.diff_status, PreviewDiffStatus::NotRequested);
    assert!(report.baseline.is_none() && report.diff.is_none());
    let PreviewCandidate::Valid {
        raw_bytes,
        routing,
        named_outbounds,
        select_groups,
    } = &report.candidate
    else {
        panic!("candidate should be valid");
    };
    assert_eq!(*raw_bytes, source.len());
    assert_eq!(routing.mode, "rule");
    assert_eq!(routing.rule_count, 2);
    assert_eq!(routing.action_counts.named_proxy, 1);
    assert_eq!(routing.action_counts.direct, 1);
    assert_eq!(routing.rules[0].kind, "DOMAIN");
    assert_eq!(
        routing.rules[0].value.as_deref(),
        Some("route.preview.invalid")
    );
    assert_eq!(routing.rules[0].target, "alpha-http");
    assert_eq!(named_outbounds.len(), 1);
    assert_eq!(named_outbounds[0].name, "alpha-http");
    assert_eq!(named_outbounds[0].protocol, "http");
    assert!(select_groups.is_empty());
    let value = json(&report);
    assert_eq!(value["schema"], IMPORT_PREVIEW_SCHEMA);
    assert_eq!(value["offline_only"], true);
    assert_eq!(value["live_applicability_checked"], false);
    assert_eq!(value["diff_status"], "not_requested");
    assert_eq!(value["candidate"]["status"], "valid");
    assert!(value.get("baseline").is_none() && value.get("diff").is_none());
    assert_sanitized(
        &report,
        &[
            USER_OLD,
            PASS_OLD,
            BASIC_OLD,
            "upstream.node.invalid",
            "43123",
        ],
    );
}

#[test]
fn invalid_candidates_fail_whole_with_stable_category_and_no_raw_reflection() {
    let valid = named_candidate(43123, USER_OLD, PASS_OLD, "http");
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (vec![0xff, 0xfe, 0x00, 0x80], "CONFIG_UTF8_INVALID"),
        (
            format!("mode: direct\nproxies: [{USER_NEW}\n# {PASS_NEW}\n").into_bytes(),
            "CONFIG_YAML_INVALID",
        ),
        (
            format!("{valid}unknown-top-level: {PASS_NEW}\n").into_bytes(),
            "UNKNOWN_TOP_LEVEL_SECTION",
        ),
        (
            valid
                .replace("rules:\n", &format!("    unexpected-node-field: {PASS_NEW}\nrules:\n"))
                .into_bytes(),
            "UNSUPPORTED_OUTBOUND_FIELD",
        ),
        (
            named_candidate(43123, USER_OLD, "", "http").into_bytes(),
            "INVALID_NAMED_CREDENTIALS",
        ),
        (
            format!(
                "mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ns5-outbound: named-tcp-v1\nproxies:\n  - name: alpha-http\n    type: http\n    server: upstream.node.invalid\n    port: 43123\nrules:\n  - DOMAIN,{USER_NEW}.invalid,missing-node-{PASS_NEW}\n  - MATCH,DIRECT\n"
            )
            .into_bytes(),
            "UNKNOWN_TARGET",
        ),
    ];
    for (bytes, expected_code) in cases {
        let report = preview_config_bytes(
            &bytes,
            Some(named_candidate(43123, USER_OLD, PASS_OLD, "http").as_bytes()),
        );
        assert_eq!(report.diff_status, PreviewDiffStatus::CandidateInvalid);
        assert!(report.baseline.is_none() && report.diff.is_none());
        let PreviewCandidate::Invalid {
            raw_bytes,
            error_code,
            ..
        } = &report.candidate
        else {
            panic!("all-or-nothing candidate must be invalid, expected {expected_code}");
        };
        assert_eq!(error_code, expected_code);
        assert_eq!(*raw_bytes, bytes.len());
        assert_sanitized(
            &report,
            &[
                USER_OLD,
                PASS_OLD,
                USER_NEW,
                PASS_NEW,
                BASIC_NEW,
                "upstream.node.invalid",
                "43123",
            ],
        );
        let value = json(&report);
        assert_eq!(value["candidate"]["status"], "invalid");
        assert!(value["candidate"].get("routing").is_none());
        assert!(value["candidate"].get("named_outbounds").is_none());
        assert!(value.get("diff").is_none());
    }
}

#[test]
fn invalid_baseline_is_isolated_and_never_replaced_by_empty_or_echoed() {
    let candidate = named_candidate(43123, USER_NEW, PASS_NEW, "http");
    let bad_baseline = format!("mode: rule\nrules: [{USER_OLD}: {PASS_OLD}\n# {BASIC_OLD}\n");
    let report = preview_config_bytes(candidate.as_bytes(), Some(bad_baseline.as_bytes()));
    assert_eq!(report.diff_status, PreviewDiffStatus::BaselineInvalid);
    assert!(matches!(report.candidate, PreviewCandidate::Valid { .. }));
    let Some(PreviewBaseline::Invalid {
        raw_bytes,
        error_code,
        ..
    }) = &report.baseline
    else {
        panic!("baseline should be reported as its own invalid status");
    };
    assert_eq!(error_code, "CONFIG_YAML_INVALID");
    assert_eq!(*raw_bytes, bad_baseline.len());
    assert!(report.diff.is_none());
    assert_sanitized(
        &report,
        &[USER_OLD, PASS_OLD, USER_NEW, PASS_NEW, BASIC_OLD, BASIC_NEW],
    );
    let value = json(&report);
    assert_eq!(value["baseline"]["status"], "invalid");
    assert_eq!(value["diff_status"], "baseline_invalid");
    assert!(value.get("diff").is_none());
}

#[test]
fn raw_byte_limit_is_inclusive_and_one_byte_over_is_rejected_before_parse() {
    let base = b"mode: direct\nmixed-port: 0\nbind-address: 127.0.0.1\n";
    let mut exact = vec![b' '; MAX_CONFIG_BYTES];
    exact[..base.len()].copy_from_slice(base);
    let report = preview_config_bytes(&exact, None);
    assert!(
        matches!(report.candidate, PreviewCandidate::Valid { raw_bytes, .. } if raw_bytes == MAX_CONFIG_BYTES)
    );
    let mut over = exact.clone();
    over.push(b' ');
    let report = preview_config_bytes(&over, Some(&[0xff]));
    assert_eq!(report.diff_status, PreviewDiffStatus::CandidateInvalid);
    let PreviewCandidate::Invalid {
        raw_bytes,
        error_code,
        ..
    } = &report.candidate
    else {
        panic!("oversize must be rejected");
    };
    assert_eq!(*raw_bytes, MAX_CONFIG_BYTES + 1);
    assert_eq!(error_code, "CONFIG_TOO_LARGE");
    assert!(report.baseline.is_none() && report.diff.is_none());
}

#[test]
fn formatting_only_changes_have_no_semantic_diff() {
    let baseline = named_candidate(43123, USER_OLD, PASS_OLD, "http");
    let candidate = format!("# formatting-only comment\n{baseline}\n");
    let report = preview_config_bytes(candidate.as_bytes(), Some(baseline.as_bytes()));
    assert_eq!(report.diff_status, PreviewDiffStatus::Available);
    assert!(
        matches!(report.baseline, Some(PreviewBaseline::Valid { raw_bytes }) if raw_bytes == baseline.len())
    );
    let diff = report.diff.as_ref().expect("valid baseline yields diff");
    assert!(!diff.changed);
    assert!(diff.mode_changed.is_none());
    assert!(!diff.rules.changed && !diff.rules.reordered);
    assert!(
        diff.named_outbounds.added.is_empty()
            && diff.named_outbounds.removed.is_empty()
            && diff.named_outbounds.modified.is_empty()
    );
    assert_sanitized(&report, &[USER_OLD, PASS_OLD, BASIC_OLD]);
}

#[test]
fn mode_change_and_rule_reorder_or_replacement_are_visible() {
    let direct = "mode: direct\nmixed-port: 0\nbind-address: 127.0.0.1\n";
    let ruled = plain_rules(&["DOMAIN,a.preview.invalid,DIRECT", "MATCH,REJECT"]);
    let report = preview_config_bytes(ruled.as_bytes(), Some(direct.as_bytes()));
    let diff = report.diff.expect("diff");
    assert!(diff.changed);
    let mode = diff.mode_changed.expect("mode diff");
    assert_eq!(
        (mode.before.as_str(), mode.after.as_str()),
        ("direct", "rule")
    );
    assert!(diff.rules.changed && !diff.rules.reordered);

    let original = plain_rules(&[
        "DOMAIN,a.preview.invalid,DIRECT",
        "DOMAIN,b.preview.invalid,REJECT",
        "MATCH,DIRECT",
    ]);
    let reordered = plain_rules(&[
        "DOMAIN,b.preview.invalid,REJECT",
        "DOMAIN,a.preview.invalid,DIRECT",
        "MATCH,DIRECT",
    ]);
    let report = preview_config_bytes(reordered.as_bytes(), Some(original.as_bytes()));
    let rules = report.diff.expect("diff").rules;
    assert!(rules.changed && rules.reordered);
    assert!(rules.added.is_empty() && rules.removed.is_empty() && rules.modified.is_empty());

    let replaced = plain_rules(&[
        "DOMAIN,a.preview.invalid,DIRECT",
        "DOMAIN,b.preview.invalid,REJECT",
        "MATCH,REJECT",
    ]);
    let report = preview_config_bytes(replaced.as_bytes(), Some(original.as_bytes()));
    let rules = report.diff.expect("diff").rules;
    assert!(rules.changed && !rules.reordered);
    assert_eq!(rules.modified.len(), 1);
    assert_eq!(rules.modified[0].before.target, "DIRECT");
    assert_eq!(rules.modified[0].after.target, "REJECT");
    assert_eq!(rules.modified[0].before.index, 3);
    assert_eq!(rules.modified[0].after.index, 3);
}

#[test]
fn reorder_plus_addition_reports_both_order_and_added_rule() {
    let original = plain_rules(&[
        "DOMAIN,a.preview.invalid,DIRECT",
        "DOMAIN,b.preview.invalid,REJECT",
        "MATCH,DIRECT",
    ]);
    let candidate = plain_rules(&[
        "DOMAIN,b.preview.invalid,REJECT",
        "DOMAIN,a.preview.invalid,DIRECT",
        "DOMAIN,c.preview.invalid,DIRECT",
        "MATCH,DIRECT",
    ]);
    let report = preview_config_bytes(candidate.as_bytes(), Some(original.as_bytes()));
    let rules = report.diff.expect("diff").rules;
    assert!(rules.reordered && rules.changed);
    assert_eq!(rules.added.len(), 1);
    assert_eq!(rules.added[0].value.as_deref(), Some("c.preview.invalid"));
    assert!(rules.removed.is_empty() && rules.modified.is_empty());
}

#[test]
fn credential_rotation_is_visible_but_secret_values_never_appear() {
    let baseline = named_candidate(43123, USER_OLD, PASS_OLD, "http");
    let candidate = named_candidate(43123, USER_NEW, PASS_NEW, "http");
    let report = preview_config_bytes(candidate.as_bytes(), Some(baseline.as_bytes()));
    let diff = report.diff.as_ref().expect("diff");
    assert!(diff.changed);
    assert_eq!(diff.named_outbounds.modified.len(), 1);
    let changed = &diff.named_outbounds.modified[0];
    assert_eq!(changed.name, "alpha-http");
    assert_eq!(changed.before_protocol, "http");
    assert_eq!(changed.after_protocol, "http");
    assert!(changed.credentials_changed);
    assert!(!changed.endpoint_changed);
    assert!(diff.named_outbounds.added.is_empty() && diff.named_outbounds.removed.is_empty());
    assert_sanitized(
        &report,
        &[
            USER_OLD,
            PASS_OLD,
            USER_NEW,
            PASS_NEW,
            BASIC_OLD,
            BASIC_NEW,
            "upstream.node.invalid",
            "43123",
        ],
    );
    let value = json(&report);
    assert_eq!(
        value["diff"]["named_outbounds"]["modified"][0]["credentials_changed"],
        true
    );
    assert!(value["diff"]["named_outbounds"]["modified"][0]
        .get("username")
        .is_none());
}

#[test]
fn endpoint_and_protocol_changes_are_coarse_without_topology_disclosure() {
    let baseline = named_candidate(43123, USER_OLD, PASS_OLD, "http");
    let moved = named_candidate(43124, USER_OLD, PASS_OLD, "http");
    let report = preview_config_bytes(moved.as_bytes(), Some(baseline.as_bytes()));
    let diff = report.diff.as_ref().expect("diff");
    let changed = &diff.named_outbounds.modified[0];
    assert!(changed.endpoint_changed && !changed.credentials_changed);
    assert_eq!(
        (
            changed.before_protocol.as_str(),
            changed.after_protocol.as_str()
        ),
        ("http", "http")
    );
    assert_sanitized(
        &report,
        &[
            USER_OLD,
            PASS_OLD,
            BASIC_OLD,
            "upstream.node.invalid",
            "43123",
            "43124",
        ],
    );

    let retyped = named_candidate(43123, USER_OLD, PASS_OLD, "socks5");
    let report = preview_config_bytes(retyped.as_bytes(), Some(baseline.as_bytes()));
    let diff = report.diff.as_ref().expect("diff");
    let changed = &diff.named_outbounds.modified[0];
    assert_eq!(
        (
            changed.before_protocol.as_str(),
            changed.after_protocol.as_str()
        ),
        ("http", "socks5")
    );
    assert!(!changed.endpoint_changed && !changed.credentials_changed);
}

#[test]
fn added_and_removed_named_nodes_and_select_group_changes_are_structured() {
    let baseline = "mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ns5-outbound: named-tcp-v1\nproxies:\n  - name: alpha-http\n    type: http\n    server: a.node.invalid\n    port: 43123\n  - name: beta-socks\n    type: socks5\n    server: b.node.invalid\n    port: 43124\nrules:\n  - MATCH,alpha-http\n";
    let candidate = baseline
        .replace("beta-socks", "gamma-http")
        .replace("type: socks5", "type: http");
    let report = preview_config_bytes(candidate.as_bytes(), Some(baseline.as_bytes()));
    let diff = report.diff.as_ref().expect("diff");
    let named = &diff.named_outbounds;
    assert_eq!(named.added.len(), 1);
    assert_eq!(
        (
            named.added[0].name.as_str(),
            named.added[0].protocol.as_str()
        ),
        ("gamma-http", "http")
    );
    assert_eq!(named.removed.len(), 1);
    assert_eq!(
        (
            named.removed[0].name.as_str(),
            named.removed[0].protocol.as_str()
        ),
        ("beta-socks", "socks5")
    );
    assert!(named.modified.is_empty());

    let manual = |selected: &str| {
        format!("mode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\ns5-outbound: named-tcp-v1\ns5-select: manual-select-v1\nproxies:\n  - name: alpha-http\n    type: http\n    server: a.node.invalid\n    port: 43123\n  - name: beta-socks\n    type: socks5\n    server: b.node.invalid\n    port: 43124\nproxy-groups:\n  - name: primary-select\n    type: select\n    proxies:\n      - alpha-http\n      - beta-socks\n    select: {selected}\nrules:\n  - MATCH,primary-select\n")
    };
    let before = manual("alpha-http");
    let after = manual("beta-socks");
    let report = preview_config_bytes(after.as_bytes(), Some(before.as_bytes()));
    let diff = report.diff.as_ref().expect("diff");
    assert!(diff.changed);
    assert_eq!(diff.select_groups.modified.len(), 1);
    assert_eq!(diff.select_groups.modified[0].before.selected, "alpha-http");
    assert_eq!(diff.select_groups.modified[0].after.selected, "beta-socks");
    assert_eq!(
        diff.select_groups.modified[0].after.candidates,
        vec!["alpha-http", "beta-socks"]
    );
    assert!(!json(&report).to_string().contains("a.node.invalid"));
}
