use yone_core::{migrate_named_tcp_v1, parse_config};

fn expanded_alias_bomb() -> String {
    let mut source = String::from("seed: &seed [one, two, three, four, five, six, seven, eight]\n");
    source.push_str("level2: &level2 [*seed, *seed, *seed, *seed, *seed, *seed, *seed, *seed]\n");
    source.push_str("level3: &level3 [*level2, *level2, *level2, *level2, *level2, *level2, *level2, *level2]\n");
    source.push_str("mode: rule\nlevel4: [*level3, *level3, *level3, *level3, *level3, *level3, *level3, *level3]\n");
    source.push_str(
        &std::iter::repeat_n("*level4", 16)
            .collect::<Vec<_>>()
            .join(","),
    );
    source
}

#[test]
fn alias_expansion_is_rejected_before_configuration_semantics() {
    let bomb = expanded_alias_bomb();
    assert!(bomb.len() < 2048, "the regression input stays tiny");
    let first = parse_config(&bomb).expect_err("the aliases expand beyond the node budget");
    let second = parse_config(&bomb).expect_err("the rejection is deterministic");
    assert_eq!(first.code, second.code);
    assert_eq!(first.code, "CONFIG_YAML_INVALID");
    assert!(
        !first.message.contains("level"),
        "no configuration values are reflected"
    );
    let migration =
        migrate_named_tcp_v1(&bomb).expect_err("migration must not reach a second unbounded parse");
    assert_eq!(migration.code, "CONFIG_YAML_INVALID");
}

#[test]
fn repeated_large_scalars_are_rejected_by_the_byte_budget() {
    let mut source = String::from("seed: &seed ");
    source.push_str("x".repeat(32 * 1024).as_str());
    source.push_str("\nvalues: [");
    source.push_str(
        &std::iter::repeat_n("*seed", 300)
            .collect::<Vec<_>>()
            .join(","),
    );
    source.push_str("]\nrules: []\n");
    let error = parse_config(&source).expect_err("expanded scalar bytes exceed the budget");
    assert_eq!(error.code, "CONFIG_YAML_INVALID");
}

#[test]
fn deeply_nested_yaml_is_rejected_without_overflowing_the_stack() {
    let source = format!("mode: {}rule{}", "[".repeat(101), "]".repeat(101));
    let error = parse_config(&source).expect_err("nesting exceeds the hard depth budget");
    assert_eq!(error.code, "CONFIG_YAML_INVALID");
}

#[test]
fn empty_and_duplicate_documents_keep_stable_diagnostics() {
    let empty = parse_config("# only a comment\n").expect_err("empty document is not a mapping");
    assert_eq!(empty.code, "CONFIG_YAML_INVALID");
    assert!(empty
        .message
        .contains("top-level YAML value must be a mapping"));
    let duplicate =
        parse_config("mode: direct\nmode: rule\n").expect_err("duplicate key is ambiguous");
    assert_eq!(duplicate.code, "CONFIG_YAML_INVALID");
    assert!(
        !duplicate.message.contains("rule"),
        "diagnostic must not reflect values"
    );
}

#[test]
fn ordinary_aliases_within_budget_remain_accepted() {
    let source = "mode: rule\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\nignored-shared: &shared [alpha, beta]\nignored-copy: *shared\n";
    let config = parse_config(source).expect("small bounded alias is valid YAML");
    assert_eq!(config.rules().len(), 1);
}
