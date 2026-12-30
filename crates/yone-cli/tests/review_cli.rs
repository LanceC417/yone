use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::Value;
use yone_runtime::{compatibility_matrix, COMPATIBILITY_MATRIX_SCHEMA, IMPORT_REVIEW_SCHEMA};

const BIN: &str = env!("CARGO_BIN_EXE_yone");

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../yone-runtime/tests/fixtures/import_review")
}

fn fixture(name: &str) -> PathBuf {
    fixtures_dir().join(name)
}

fn run(args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut command = Command::new(BIN);
    command.args(args).env_clear();
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    let mut child = command.spawn().expect("cli binary spawns");
    if let Some(bytes) = stdin {
        child.stdin.take().unwrap().write_all(bytes).unwrap();
    }
    child.wait_with_output().expect("cli output")
}

fn assert_no_secret_leak(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    assert!(!text.contains("SYNTH_"), "synthetic secret marker leaked");
    for literal in [
        "aes-128-gcm:SYNTH_SS_PASSWORD",
        "YWVzLTEyOC1nY206U1lOVEhfU1NfUEFTU1dPUkQ=",
        "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        "alice",
        "bob",
        "synthetic-user",
        "SYNTH_REPLACEMENT_PASSWORD",
    ] {
        assert!(
            !text.contains(literal),
            "synthetic credential leaked: {literal}"
        );
    }
}

fn parse_stdout(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "stdout is not JSON: {error}; stdout={}; stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn compat_command_emits_the_machine_readable_matrix() {
    let output = run(&["compat"], None);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let value = parse_stdout(&output);
    assert_eq!(value["ok"], true);
    assert_eq!(
        value["data"],
        serde_json::to_value(compatibility_matrix()).unwrap()
    );
    assert_eq!(value["data"]["schema"], COMPATIBILITY_MATRIX_SCHEMA);
    assert_eq!(value["data"]["protocols"].as_array().unwrap().len(), 10);
    assert_eq!(
        value["data"]["config_features"].as_array().unwrap().len(),
        10
    );
    assert_eq!(value["data"]["limits"].as_array().unwrap().len(), 4);
    assert_no_secret_leak(&output.stdout);
    let bad = run(&["compat", "extra"], None);
    assert_eq!(bad.status.code(), Some(2));
    let error: Value = serde_json::from_slice(&bad.stderr).unwrap();
    assert_eq!(error["error"]["code"], "COMPAT_TAKES_NO_ARGUMENTS");
    let help = run(&["help"], None);
    assert_eq!(help.status.code(), Some(0));
    let usage = String::from_utf8(help.stdout).unwrap();
    assert!(usage.contains("review --input <file|-> [--baseline <file|->] [--collect] [--replace]"));
    assert!(usage.contains("compat"));
}

#[test]
fn review_command_is_offline_redacted_and_does_not_change_legacy_preview_shape() {
    let path = fixture("auth-enabled.yaml");
    let output = run(&["review", "--input", path.to_str().unwrap()], None);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let value = parse_stdout(&output);
    assert_eq!(value["ok"], true);
    let report = &value["data"];
    assert_eq!(report["schema"], IMPORT_REVIEW_SCHEMA);
    assert_eq!(report["offline_only"], true);
    assert_eq!(report["applied"], false);
    assert_eq!(report["live_applicability_checked"], false);
    assert_eq!(report["executable"], true);
    // A whole-configuration review is diagnostic: it never authorizes an apply.
    assert_eq!(report["applicable_for_apply"], false);
    assert_eq!(report["would_apply"], false);
    assert_eq!(report["disposition"], "executable");
    assert_eq!(report["counts"]["nodes"], 1);
    assert_eq!(report["nodes"][0]["name"], "node-a");
    assert_no_secret_leak(&output.stdout);

    let space = fixture("reject-name-space.yaml");
    let output = run(&["review", "--input", space.to_str().unwrap()], None);
    assert_eq!(output.status.code(), Some(0));
    let value = parse_stdout(&output);
    let report = &value["data"];
    assert_eq!(report["rejected"], true);
    assert_eq!(report["parseable"], false);
    assert_eq!(report["applicable_for_apply"], false);
    assert_eq!(report["would_apply"], false);
    assert_eq!(report["disposition"], "rejected");
    let findings = report["findings"].as_array().unwrap();
    assert!(findings
        .iter()
        .any(|f| f["code"] == "INVALID_OUTBOUND_NAME" && f["field"] == "proxies"));
    assert_no_secret_leak(&output.stdout);

    let legacy = fixture("legacy-direct.yaml");
    let output = run(&["review", "--input", legacy.to_str().unwrap()], None);
    assert_eq!(output.status.code(), Some(0));
    let value = parse_stdout(&output);
    assert_eq!(value["data"]["profile"], "legacy");
    assert_eq!(value["data"]["applicable_for_apply"], false);

    let legacy_preview = run(&["preview", "--config", legacy.to_str().unwrap()], None);
    assert_eq!(legacy_preview.status.code(), Some(0));
    let preview = parse_stdout(&legacy_preview);
    assert_eq!(preview["ok"], true);
    assert_eq!(preview["data"]["schema"], "yone.import-preview.draft-v1");
    assert_eq!(preview["data"]["offline_only"], true);
    assert_eq!(preview["data"]["diff_status"], "not_requested");
    assert_eq!(preview["data"]["candidate"]["routing"]["mode"], "direct");
    assert_no_secret_leak(&legacy_preview.stdout);

    let explain = run(
        &[
            "explain",
            "--config",
            legacy.to_str().unwrap(),
            "example.test",
            "443",
        ],
        None,
    );
    assert_eq!(explain.status.code(), Some(0));
    let decision = parse_stdout(&explain);
    assert_eq!(decision["data"]["action"], "DIRECT");
    assert_eq!(decision["data"]["rule_index"], Value::Null);
    assert_eq!(decision["data"]["rule"], "mode:direct");
    assert_eq!(decision["data"]["target"], "DIRECT");
}

#[test]
fn review_command_reports_partial_collect_without_leaking_raw_invalid_lines() {
    let invalid = fixture("uris-invalid-line.txt");
    let output = run(&["review", "--input", invalid.to_str().unwrap()], None);
    assert_eq!(output.status.code(), Some(0));
    let value = parse_stdout(&output);
    assert_eq!(value["data"]["rejected"], true);
    assert_eq!(value["data"]["parseable"], false);
    assert_eq!(value["data"]["applicable_for_apply"], false);
    assert_no_secret_leak(&output.stdout);

    let output = run(
        &["review", "--input", invalid.to_str().unwrap(), "--collect"],
        None,
    );
    assert_eq!(output.status.code(), Some(0));
    let value = parse_stdout(&output);
    let report = &value["data"];
    assert_eq!(report["partial"], true);
    assert_eq!(report["rejected"], true);
    assert_eq!(report["parseable"], true);
    assert_eq!(report["applicable_for_apply"], false);
    assert_eq!(report["would_apply"], false);
    assert_eq!(report["counts"]["nodes"], 5);
    assert_eq!(report["counts"]["executable_nodes"], 5);
    assert_eq!(report["counts"]["rejected_items"], 1);
    assert!(report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["code"] == "COLLECT_PARTIAL_REJECTED"));
    assert_no_secret_leak(&output.stdout);

    let base64 = fixture("uris-base64.txt");
    let output = run(&["review", "--input", base64.to_str().unwrap()], None);
    assert_eq!(output.status.code(), Some(0));
    let value = parse_stdout(&output);
    assert_eq!(value["data"]["base64_layers"], 1);
    assert_eq!(value["data"]["counts"]["nodes"], 5);
    assert_eq!(value["data"]["applicable_for_apply"], false);
    assert_no_secret_leak(&output.stdout);
}

#[test]
fn review_baseline_diff_reject_replace_and_stdin_are_consistent() {
    let base = fixture("shared-rule-order.yaml");
    let update = "http://bob:SYNTH_REPLACEMENT_PASSWORD@127.0.0.1:19999#node-http\nhttp://new-user:SYNTH_NEW_PASSWORD@127.0.0.1:20000#node-new\n".to_string();
    let output = run(
        &[
            "review",
            "--input",
            "-",
            "--baseline",
            base.to_str().unwrap(),
        ],
        Some(update.as_bytes()),
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let value = parse_stdout(&output);
    let report = &value["data"];
    assert_eq!(report["rejected"], true);
    assert_eq!(report["applicable_for_apply"], false);
    assert_eq!(report["would_apply"], false);
    assert_eq!(report["diff"], Value::Null);
    assert_no_secret_leak(&output.stdout);
    assert!(!String::from_utf8_lossy(&output.stdout).contains("SYNTH_NEW_PASSWORD"));

    let output = run(
        &[
            "review",
            "--input",
            "-",
            "--baseline",
            base.to_str().unwrap(),
            "--replace",
        ],
        Some(update.as_bytes()),
    );
    assert_eq!(output.status.code(), Some(0));
    let value = parse_stdout(&output);
    let report = &value["data"];
    assert_eq!(report["executable"], true);
    assert_eq!(report["applicable_for_apply"], true);
    assert_eq!(report["would_apply"], true);
    assert_eq!(report["applied"], false);
    assert_eq!(
        report["diff"]["nodes_replaced"],
        serde_json::json!(["node-http"])
    );
    assert_eq!(
        report["diff"]["nodes_added"],
        serde_json::json!(["node-new"])
    );
    assert_eq!(report["diff"]["nodes_unchanged"], 0);
    assert_eq!(report["diff"]["rules_changed"], false);
    assert_eq!(report["diff"]["generation_effect"], "increments_generation");
    assert_no_secret_leak(&output.stdout);

    let output = run(
        &[
            "review",
            "--input",
            base.to_str().unwrap(),
            "--baseline",
            base.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(0));
    let value = parse_stdout(&output);
    assert_eq!(value["data"]["diff"]["changed"], false);
    assert_eq!(value["data"]["diff"]["generation_effect"], "unchanged");
    assert_no_secret_leak(&output.stdout);
}

#[test]
fn review_command_reports_bounded_input_and_baseline_failures_without_paths() {
    let legacy = fixture("legacy-direct.yaml");
    let http = fixture("full-http.yaml");
    let output = run(
        &[
            "review",
            "--input",
            http.to_str().unwrap(),
            "--baseline",
            legacy.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["ok"], false);
    assert_eq!(error["error"]["code"], "REVIEW_BASELINE_REQUIRES_FULL_V2");
    assert!(!String::from_utf8_lossy(&output.stderr).contains(legacy.to_str().unwrap()));
    assert_no_secret_leak(&output.stderr);

    let huge_input = vec![b'x'; yone_import::MAX_INPUT_BYTES + 1];
    let output = run(&["review", "--input", "-"], Some(&huge_input));
    assert_eq!(output.status.code(), Some(3));
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"]["code"], "INPUT_TOO_LARGE");

    let unique = format!("yone-private-missing-{}-fixture", std::process::id());
    let missing = fixtures_dir().join(&unique);
    let output = run(&["review", "--input", missing.to_str().unwrap()], None);
    assert_eq!(output.status.code(), Some(3));
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let error: Value = serde_json::from_slice(&output.stderr).unwrap();
    assert_eq!(error["error"]["code"], "INPUT_READ_FAILED");
    assert!(!stderr.contains(&unique));
    assert!(!stderr.contains("yone-private-missing"));

    let review_usage = run(&["review"], None);
    assert_eq!(review_usage.status.code(), Some(2));
    let error: Value = serde_json::from_slice(&review_usage.stderr).unwrap();
    assert_eq!(
        error["error"]["code"],
        "REVIEW_USAGE: yone review --input <file|-> [--baseline <file|->] [--collect] [--replace]"
    );
}

fn temp_input(tag: &str, contents: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "yone-review-cli-{}-{}-{tag}.tmp",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));
    fs::write(&path, contents).expect("temp input written");
    path
}

#[test]
fn review_command_redacts_embedded_credential_labels_and_reports_inbound_gaps() {
    let marker = "CLIR2MARK743";
    let encoded = format!("http%3A%2F%2Fu%3A{marker}%40h");
    let label = format!("long-prefix-{encoded}");
    let group_label = format!("group-{encoded}");
    let dangerous = format!(
        "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nallow-lan: false\nlog-level: info\nproxies:\n  - name: {label}\n    type: http\n    server: 127.0.0.1\n    port: 18081\n    username: demo\n    password: {marker}\nproxy-groups:\n  - name: {group_label}\n    type: select\n    proxies: [{label}]\nrules:\n  - MATCH,{group_label}\n"
    );
    let path = temp_input("danger", &dangerous);
    let output = run(&["review", "--input", path.to_str().unwrap()], None);
    let _ = fs::remove_file(&path);
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stdout.contains(marker) && !stderr.contains(marker));
    assert!(!stdout.contains(&encoded) && !stderr.contains(&encoded));
    assert!(!stdout.contains(&label) && !stdout.contains(&group_label));
    let value = parse_stdout(&output);
    assert!(value["data"]["nodes"][0]["name"]
        .as_str()
        .unwrap()
        .starts_with("[redacted node "));
    assert_eq!(value["data"]["nodes"][0]["name_redacted"], true);

    // Rejected configuration errors must not echo the dangerous standing name.
    let rejected_path = temp_input("rejected", &dangerous.replace("port: 18081", "port: 0"));
    let rejected = run(
        &["review", "--input", rejected_path.to_str().unwrap()],
        None,
    );
    let _ = fs::remove_file(&rejected_path);
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&rejected.stdout),
        String::from_utf8_lossy(&rejected.stderr)
    );
    assert!(!combined.contains(marker));
    assert!(!combined.contains(&encoded));

    let base = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nallow-lan: false\nlog-level: info\nproxies:\n  - name: old-http\n    type: http\n    server: 127.0.0.1\n    port: 18081\nproxy-groups:\n  - name: manual\n    type: select\n    proxies: [old-http]\nrules:\n  - MATCH,manual\n";
    let gap = base.replace("MATCH,manual", "IN-TYPE,SOCKS5,DIRECT\n  - MATCH,REJECT");
    let base_path = temp_input("base", base);
    let gap_path = temp_input("gap", &gap);
    let output = run(
        &[
            "review",
            "--input",
            gap_path.to_str().unwrap(),
            "--baseline",
            base_path.to_str().unwrap(),
        ],
        None,
    );
    let _ = fs::remove_file(&base_path);
    let _ = fs::remove_file(&gap_path);
    assert_eq!(output.status.code(), Some(0));
    let value = parse_stdout(&output);
    let report = &value["data"];
    assert_eq!(report["requires_host"], true);
    assert_eq!(report["applicable_for_apply"], false);
    assert!(report["findings"].as_array().unwrap().iter().any(|f| {
        f["code"] == "ROUTE_CONTEXT_UNAVAILABLE"
            && f["field"] == "rules[1].inbound"
            && f["index"] == 1
    }));
}

fn encode_r3_fragment(input: &str) -> String {
    let mut out = String::new();
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[test]
fn review_command_redacts_r3_mixed_escapes_and_nested_inbound_contexts() {
    let marker = "CLIR3MARK829";
    let base = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nallow-lan: false\nlog-level: info\nproxies:\n  - name: old-http\n    type: http\n    server: 127.0.0.1\n    port: 18081\nproxy-groups:\n  - name: manual\n    type: select\n    proxies: [old-http]\nrules:\n  - MATCH,manual\n";
    let base_path = temp_input("r3-mixed-base", base);
    let mixed = format!("https%3A//team%20user:{marker}%40edge");
    let over_budget = format!("https://demo:{marker}%{}40edge", "25".repeat(8));
    for (tag, inner) in [("mixed", mixed.clone()), ("budget", over_budget)] {
        let encoded = encode_r3_fragment(&inner);
        let input = format!("http://127.0.0.1:18082#{encoded}\n");
        let output = run(
            &[
                "review",
                "--input",
                "-",
                "--baseline",
                base_path.to_str().unwrap(),
            ],
            Some(input.as_bytes()),
        );
        assert_eq!(output.status.code(), Some(0), "{tag}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stdout.contains(marker) && !stderr.contains(marker),
            "{tag}"
        );
        assert!(
            !stdout.contains(&inner) && !stderr.contains(&inner),
            "{tag}"
        );
        assert!(
            !stdout.contains(&encoded) && !stderr.contains(&encoded),
            "{tag}"
        );
        let value = parse_stdout(&output);
        let report = &value["data"];
        assert_eq!(report["would_apply"], true, "{tag}");
        assert_eq!(report["nodes"][0]["name_redacted"], true, "{tag}");
        assert!(report["nodes"][0]["name"]
            .as_str()
            .unwrap()
            .starts_with("[redacted node "));
        assert!(report["diff"]["nodes_added"][0]
            .as_str()
            .unwrap()
            .starts_with("[redacted node "));
    }

    for (tag, condition, expected_gap) in [
        (
            "conditional",
            "OR,((AND,((IN-TYPE,HTTP),(DOMAIN,example.test))),(DOMAIN,other.test))",
            true,
        ),
        (
            "symmetric",
            "OR,((AND,((IN-TYPE,HTTP),(DOMAIN,example.test))),(AND,((IN-TYPE,SOCKS5),(DOMAIN,example.test))))",
            false,
        ),
        ("tcp", "OR,((IN-TYPE,HTTP),(NETWORK,TCP))", false),
    ] {
        let config = base.replace(
            "MATCH,manual",
            &format!("{condition},DIRECT\n  - MATCH,REJECT"),
        );
        let config_path = temp_input(&format!("r3-{tag}"), &config);
        let config_path_str = config_path.to_str().unwrap().to_owned();
        let output = run(
            &[
                "review",
                "--input",
                &config_path_str,
                "--baseline",
                base_path.to_str().unwrap(),
            ],
            None,
        );
        assert_eq!(output.status.code(), Some(0), "{tag}");
        let value = parse_stdout(&output);
        let report = &value["data"];
        assert_eq!(report["requires_host"], expected_gap, "{tag}");
        assert_eq!(report["executable_in_current_mode"], !expected_gap, "{tag}");
        let finding = report["findings"].as_array().unwrap().iter().find(|finding| {
            finding["code"] == "ROUTE_CONTEXT_UNAVAILABLE" && finding["field"] == "rules[1].inbound"
        });
        assert_eq!(finding.is_some(), expected_gap, "{tag}");
        if let Some(finding) = finding {
            assert_eq!(finding["index"], 1, "{tag}");
        }
        let patch = run(
            &[
                "review",
                "--input",
                "-",
                "--baseline",
                &config_path_str,
            ],
            Some(b"http://127.0.0.1:18082#new-node\n"),
        );
        let _ = fs::remove_file(&config_path);
        assert_eq!(patch.status.code(), Some(0), "{tag}");
        let value = parse_stdout(&patch);
        let report = &value["data"];
        assert_eq!(report["would_apply"], !expected_gap, "{tag}");
        assert_eq!(report["applicable_for_apply"], !expected_gap, "{tag}");
        assert_eq!(report["requires_host"], expected_gap, "{tag}");
        let finding = report["findings"].as_array().unwrap().iter().any(|finding| {
            finding["code"] == "ROUTE_CONTEXT_UNAVAILABLE" && finding["field"] == "rules[1].inbound"
        });
        assert_eq!(finding, expected_gap, "{tag}");
    }
    let _ = fs::remove_file(&base_path);
}
