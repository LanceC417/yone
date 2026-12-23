use yone_core::*;

/// Small deterministic xorshift generator: the adversarial corpus is reproducible.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

const BASE: &str = r#"yone-profile: full-v2
mode: rule
mixed-port: 7890
bind-address: 127.0.0.1
allow-lan: false
log-level: info
proxies:
  - name: alpha-http
    type: http
    server: a.example
    port: 8080
    username: LEAKMUT-USER-01
    password: LEAKMUT-PASS-02
    tls: {enable: true, sni: edge.example, alpn: [h2]}
  - name: alpha-ss
    type: ss
    server: b.example
    port: 8388
    cipher: aes-256-gcm
    password: LEAKMUT-SS-03
  - name: alpha-vmess
    type: vmess
    server: v.example
    port: 443
    uuid: 12345678-1234-4abc-8abc-1234567890ab
    alterId: 0
    tls: true
    network: ws
    ws-opts:
      path: /ws-endpoint
      headers: {Host: cdn.example}
proxy-groups:
  - name: Auto
    type: url-test
    proxies: [alpha-http, alpha-ss, alpha-vmess]
    url: https://probe.example/204
    interval: 300
    timeout: 5
    tolerance: 50
    lazy: true
  - name: Manual
    type: select
    proxies: [Auto, alpha-vmess]
    filter: '^alpha-'
    exclude-filter: 'ss$'
rule-providers:
  rp: {type: inline, behavior: domain, format: yaml, payload: ['.example']}
proxy-providers:
  pp:
    type: inline
    filter: '^emb'
    payload:
      - {name: embedded, type: socks5, server: p.example, port: 1080, username: LEAKMUT-SOCKSUSER-04, password: LEAKMUT-SOCKSPASS-05}
dns:
  enable: true
  listen: 127.0.0.1:1053
  enhanced-mode: fake-ip
  nameserver: ['https://dns.example/q']
  hosts: {'h.example': '192.0.2.1'}
  fallback-filter: {geoip: false, ipcidr: ['198.51.100.0/24']}
tun: {enable: false}
listeners: []
rules:
  - DOMAIN-WILDCARD,*.wild.example,DIRECT
  - DOMAIN-REGEX,^re-[0-9]+\.example$,alpha-http
  - DST-PORT,443/8443,alpha-ss
  - AND,((NETWORK,tcp),(NOT,((DST-PORT,443)))),Auto
  - IP-CIDR,192.0.2.0/24,Manual,no-resolve
  - DOMAIN,pass.example,PASS
  - MATCH,Manual
"#;

const SECRETS: [&str; 5] = [
    "LEAKMUT-USER-01",
    "LEAKMUT-PASS-02",
    "LEAKMUT-SS-03",
    "LEAKMUT-SOCKSUSER-04",
    "LEAKMUT-SOCKSPASS-05",
];

fn assert_safe_error(err: &ConfigError, context: &str) {
    assert!(!err.code.is_empty(), "{context}: empty error code");
    assert!(
        err.code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'),
        "{context}: unstable error code {:?}",
        err.code
    );
    let dump = format!("{} {} {:?}", err.code, err.message, err);
    for secret in SECRETS {
        assert!(
            !dump.contains(secret),
            "{context}: error leaked {secret}: {dump}"
        );
    }
}

fn check_invariants(c: &Config, context: &str) {
    if c.profile().is_some() {
        assert!(c.is_full_v2() && c.profile_name() == FULL_V2_PROFILE);
        let rules = c.profile_rules();
        assert_eq!(rules.len(), c.profile().unwrap().profile_rules().len());
        assert!(rules.len() <= 4096);
        let last = rules.last().expect("accepted profile must have rules");
        assert_eq!(last.kind(), "MATCH", "{context}");
        assert_ne!(last.action(), ProfileAction::Pass);
        assert!(c.proxy_nodes().len() <= MAX_PROXIES);
        assert!(c.proxy_groups().len() <= 256);
        assert!(c.rule_providers().len() <= 64);
        assert!(c.proxy_providers().len() <= 64);
        for node in c.proxy_nodes() {
            assert!(!node.name().is_empty());
            assert_ne!(node.port(), 0);
            if let Some(tls) = node.protocol().tls() {
                assert!(!tls.skip_cert_verify());
            }
            let plan =
                c.route_context_plan(&RouteContext::new("x.example", 443), &GroupInput::new());
            if let Ok(ProfileRoutePlan::NamedProxy(chosen)) = plan {
                assert!(chosen.is_executable());
            }
        }
        assert!(c.summary().rules.len() <= c.profile_rules().len());
    } else {
        assert!(!c.is_full_v2());
        assert_eq!(c.profile_name(), "legacy");
        assert_eq!(
            c.decide_context(&RouteContext::new("x.example", 443))
                .unwrap_err()
                .code,
            "FULL_PROFILE_REQUIRED"
        );
    }
    let rendered = format!("{:?}", c);
    for secret in SECRETS {
        assert!(
            !rendered.contains(secret),
            "{context}: Debug leaked {secret}"
        );
    }
}

#[test]
fn deterministic_mutations_never_panic_or_leak_secrets() {
    let base: Vec<char> = BASE.chars().collect();
    let mut rng = Rng::new(0x59_4f_4e_45_4655_4c4c);
    let tokens = [
        " ",
        "\n",
        "\r",
        "\t",
        "\0",
        "\u{7f}",
        "#",
        "---",
        "...",
        ":",
        ",",
        "[",
        "]",
        "{",
        "}",
        "(",
        ")",
        "'",
        "\"",
        "\\",
        "*",
        "?",
        "+",
        "$",
        "^",
        "|",
        "~",
        "null",
        "true",
        "false",
        "0",
        "-1",
        "65536",
        "999999999999999999999999999999",
        "unknown-field",
        "skip-cert-verify: true",
        "payload: [",
        "LEAKMUT-INJECTED",
        "é",
        "中",
        "🙂",
        "&anchor",
        "*alias",
        "!!binary",
    ];
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut full_accepted = 0usize;
    for round in 0..800usize {
        let mut chars = base.clone();
        let token = tokens[rng.below(tokens.len())];
        let pos = rng.below(chars.len() + 1);
        match rng.below(6) {
            0 => {
                chars.truncate(pos);
            }
            1 => {
                let start = rng.below(chars.len());
                let end = (start + 1 + rng.below(16)).min(chars.len());
                chars.drain(start..end);
            }
            2 => {
                for (offset, ch) in token.chars().enumerate() {
                    chars.insert((pos + offset).min(chars.len()), ch);
                }
            }
            3 => {
                let start = rng.below(chars.len());
                let end = (start + 1 + rng.below(24)).min(chars.len());
                chars.splice(start..end, token.chars());
            }
            4 => {
                let start = rng.below(chars.len());
                let end = (start + 1 + rng.below(40)).min(chars.len());
                let copy: Vec<char> = chars[start..end].to_vec();
                let at = rng.below(chars.len() + 1);
                chars.splice(at..at, copy);
            }
            _ => {
                let at = rng.below(chars.len());
                chars[at] = token.chars().next().unwrap_or('x');
            }
        }
        let input: String = chars.into_iter().collect();
        let context = format!("mutation round {round}");
        match parse_config(&input) {
            Ok(c) => {
                accepted += 1;
                check_invariants(&c, &context);
                if c.is_full_v2() {
                    full_accepted += 1;
                    let ctx = RouteContext::new("re-42.example", 80)
                        .with_network(Network::Tcp)
                        .with_source_ip("192.0.2.9".parse().unwrap())
                        .with_resolved_ips(vec!["192.0.2.7".parse().unwrap()]);
                    if let Ok(decision) = c.decide_context(&ctx) {
                        assert_ne!(decision.action, ProfileAction::Pass, "{context}");
                        let first = c.resolve_context_plan(&ctx, &decision, &GroupInput::new());
                        let second = c.route_context_plan(&ctx, &GroupInput::new());
                        assert_eq!(
                            first, second,
                            "{context}: fresh context evaluation disagreed with its own decision"
                        );
                    }
                    let input = GroupInput::new()
                        .with_health("alpha-http", true, 30)
                        .with_health("alpha-ss", true, 10)
                        .with_health("alpha-vmess", false, 0);
                    for group in c.proxy_groups() {
                        let _ = c.plan_group(group.name(), &input);
                        if let Ok(candidates) = c.group_candidates(group.name()) {
                            assert!(candidates.nodes.len() <= 256);
                        }
                    }
                }
            }
            Err(err) => {
                rejected += 1;
                assert_safe_error(&err, &context);
            }
        }
    }
    assert!(
        accepted > 0,
        "mutation corpus should preserve some valid configurations"
    );
    assert!(
        rejected > 100,
        "mutation corpus should exercise rejection paths"
    );
    assert!(
        full_accepted > 0,
        "mutation corpus should keep some full-v2 configurations valid"
    );
    let base = parse_config(BASE).unwrap();
    assert!(base.is_full_v2());
    check_invariants(&base, "base fixture");
}

#[test]
fn random_domain_regex_patterns_are_bounded_or_rejected_cleanly() {
    let alphabet: Vec<char> = "ab.c*+?()[]{}^$|\\-0129_:!".chars().collect();
    let mut rng = Rng::new(0x5245_4745_585f_5632);
    let mut accepted = 0usize;
    for round in 0..400usize {
        let len = rng.below(28);
        let pattern: String = (0..len)
            .map(|_| alphabet[rng.below(alphabet.len())])
            .collect();
        let yaml = format!(
            "yone-profile: full-v2\nrules:\n  - DOMAIN-REGEX,{pattern},DIRECT\n  - MATCH,REJECT\n"
        );
        let context = format!("regex round {round}: {:?}", pattern);
        match parse_config(&yaml) {
            Ok(c) => {
                accepted += 1;
                let long = format!("{}a", "a".repeat(240));
                let d = c.decide_context(&RouteContext::new(&long, 80)).unwrap();
                assert_ne!(d.action, ProfileAction::Pass);
                let d = c
                    .decide_context(&RouteContext::new("ab.example", 80))
                    .unwrap();
                assert!(matches!(
                    d.action,
                    ProfileAction::Direct | ProfileAction::Reject
                ));
            }
            Err(err) => {
                assert_safe_error(&err, &context);
                assert!(
                    matches!(err.code.as_str(), "INVALID_RULE" | "INVALID_REGEX"),
                    "{context}: {}",
                    err.code
                );
                if !pattern.is_empty() && pattern.len() >= 4 {
                    assert!(!err.message.contains(&pattern), "{context}: regex echoed");
                }
            }
        }
    }
    assert!(accepted > 20, "some generated expressions should be valid");
}

#[test]
fn oversized_and_control_character_inputs_fail_closed() {
    let err = parse_config(&" ".repeat(MAX_CONFIG_BYTES + 1)).unwrap_err();
    assert_eq!(err.code, "CONFIG_TOO_LARGE");
    // Even a syntactically complete full-v2 profile cannot bypass the byte budget.
    let mut huge = String::from(BASE);
    huge.push_str("\n#");
    huge.push_str(&"x".repeat(MAX_CONFIG_BYTES));
    assert_eq!(parse_config(&huge).unwrap_err().code, "CONFIG_TOO_LARGE");

    for byte in [0u8, 1, 7, 8, 11, 12, 27, 0x7f] {
        let ch = char::from(byte);
        let configs = [
            format!("yone-profile: full-v2\nproxies:\n  - {{name: A{ch}B, type: http, server: a.example, port: 80}}\nrules: [MATCH,DIRECT]\n"),
            format!("yone-profile: full-v2\nproxies:\n  - {{name: A, type: http, server: 'a{ch}b.example', port: 80}}\nrules: [MATCH,DIRECT]\n"),
            format!("yone-profile: full-v2\nproxies:\n  - {{name: A, type: http, server: a.example, port: 80, password: 'p{ch}q', username: u}}\nrules: [MATCH,DIRECT]\n"),
            format!("yone-profile: full-v2\nrules:\n  - 'DOMAIN,a{ch}b.example,DIRECT'\n  - MATCH,REJECT\n"),
        ];
        for cfg in configs {
            let err = parse_config(&cfg).unwrap_err();
            assert_safe_error(&err, "control-character fixture");
        }
    }

    // A valid executable plan remains available throughout the adversarial fixture.
    let c = parse_config(BASE).unwrap();
    let ctx = RouteContext::new("re-42.example", 80).with_network(Network::Tcp);
    let d = c.decide_context(&ctx).unwrap();
    assert_eq!(
        (d.rule_index, d.action, d.target.as_str()),
        (2, ProfileAction::NamedProxy, "alpha-http")
    );
    let plan = c
        .resolve_context_plan(&ctx, &d, &GroupInput::new())
        .unwrap();
    assert!(matches!(plan, ProfileRoutePlan::NamedProxy(ref node) if node.name() == "alpha-http"));
}
