//! Engine wrapper Debug must expose only bounded runtime metadata, never
//! configuration-derived credentials, URLs, headers or ordinary node names.

use std::fs::File;
use std::io::Read;

use tokio::runtime::Runtime;
use yone_core::{parse_config, Config};
use yone_runtime::Engine;
use yone_testkit::TestEnv;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

fn fresh_secret() -> String {
    // Draw unbiased base62 characters from the operating system CSPRNG. Do
    // not print, log, or fall back to a predictable value on failure.
    let mut source = File::open("/dev/urandom").expect("OS random source");
    let mut secret = String::with_capacity(48);
    while secret.len() < 48 {
        let mut batch = [0u8; 64];
        source.read_exact(&mut batch).expect("OS random bytes");
        for byte in batch {
            if byte < 248 {
                secret.push(ALPHABET[(byte % 62) as usize] as char);
                if secret.len() == 48 {
                    break;
                }
            }
        }
    }
    secret
}

fn config_with_secret(secret: &str) -> Config {
    let source = [
        "mode: rule".to_owned(),
        "mixed-port: 0".to_owned(),
        "bind-address: 127.0.0.1".to_owned(),
        "proxies:".to_owned(),
        "  - name: business-node-alpha".to_owned(),
        "    type: ss".to_owned(),
        format!("    server: {secret}.secret.invalid"),
        "    port: 443".to_owned(),
        "    cipher: aes-128-gcm".to_owned(),
        format!("    password: {secret}"),
        "proxy-groups:".to_owned(),
        "  - name: business-group-alpha".to_owned(),
        "    type: select".to_owned(),
        "    proxies: [business-node-alpha]".to_owned(),
        format!("    url: https://origin.invalid/sub?token={secret}"),
        "    headers:".to_owned(),
        format!("      X-Provider-Token: Bearer {secret}"),
        "rules:".to_owned(),
        "  - DOMAIN-SUFFIX,business-ads.invalid,REJECT".to_owned(),
        "  - MATCH,DIRECT".to_owned(),
        "subscription-metadata:".to_owned(),
        format!("  token: {secret}"),
        format!("  location: https://feed.invalid/path/{secret}?key={secret}"),
    ]
    .join("\n");
    assert!(source.contains(secret), "fresh sentinel must be a carrier");
    parse_config(&source).expect("valid development configuration")
}

fn assert_metadata_only(output: &str, secret: &str) {
    for forbidden in [
        secret,
        &secret.to_ascii_lowercase(),
        &secret.to_ascii_uppercase(),
        "business-node-alpha",
        "business-group-alpha",
        "business-ads.invalid",
        "secret.invalid",
        "origin.invalid",
        "feed.invalid",
        "Bearer",
        "X-Provider-Token",
        "subscription-metadata",
        "aes-128-gcm",
        "config",
    ] {
        assert!(
            !output.contains(forbidden),
            "Engine Debug leaked a configuration-derived value"
        );
    }
}

#[tokio::test]
async fn engine_debug_uses_only_control_metadata_on_development_environment() {
    let secret = fresh_secret();
    let engine = Engine::with_env(config_with_secret(&secret), TestEnv::new());

    let stopped = format!("{engine:?}");
    assert_metadata_only(&stopped, &secret);
    assert!(stopped.starts_with("Engine { state: \"stopped\""));
    assert!(stopped.contains("limit: 1024, active: 0, peak: 0, waiting: 0"));
    assert!(stopped.contains("observations: ObservationSnapshot { capacity: 0"));

    let status = engine.start().await.expect("bind memory network");
    assert_eq!(status.state, "running");
    let running = format!("{engine:?}");
    assert_metadata_only(&running, &secret);
    assert!(running.starts_with("Engine { state: \"running\""));
    assert!(running.contains("limit: 1024, active: 0, peak: 0, waiting: 0"));
    assert!(!running.contains(&status.mixed_address.expect("running address")));

    let final_status = engine.stop().await;
    assert_eq!(final_status.state, "stopped");
    let stopped_again = format!("{:?}", engine.clone());
    assert_metadata_only(&stopped_again, &secret);
    assert!(stopped_again.starts_with("Engine { state: \"stopped\""));
}

#[test]
fn default_tokio_engine_debug_is_redacted_before_and_after_real_start() {
    let runtime = Runtime::new().expect("Tokio runtime");
    runtime.block_on(async {
        let secret = fresh_secret();
        let engine = Engine::new(config_with_secret(&secret));
        let before = format!("{engine:?}");
        assert_metadata_only(&before, &secret);
        assert!(before.starts_with("Engine { state: \"stopped\""));

        let status = engine.start().await.expect("bind real loopback listener");
        assert_eq!(status.state, "running");
        let running = format!("{engine:?}");
        assert_metadata_only(&running, &secret);
        assert!(running.starts_with("Engine { state: \"running\""));
        assert!(running.contains("resources: ResourceSnapshot { limit: 1024"));
        assert!(!running.contains("mixed_address"));
        assert!(!running.contains(&status.mixed_address.expect("running address")));

        let stopped = engine.stop().await;
        assert_eq!(stopped.state, "stopped");
        let after = format!("{engine:?}");
        assert_metadata_only(&after, &secret);
        assert!(after.starts_with("Engine { state: \"stopped\""));
    });
}
