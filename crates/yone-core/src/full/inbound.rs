//! Opt-in, bounded credentials for the explicit full-v2 mixed inbound.
//! Values are opaque redacted secrets: parse and comparison never expose raw
//! configuration text in errors. This is an application-level username and
//! password check, not a TLS endpoint or a general authentication framework.

use super::proxy::SecretString;
use crate::{get, ConfigError, Mapping};
use std::collections::BTreeSet;

/// Maximum number of distinct usernames configured for the mixed listener.
pub const MAX_INBOUND_CREDENTIALS: usize = 64;
/// Maximum byte length of either credential component.
pub const MAX_INBOUND_CREDENTIAL_BYTES: usize = 255;

/// One username/password pair accepted by the mixed inbound.
/// Neither component implements Display/Serialize; Debug is redacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundCredential {
    username: SecretString,
    password: SecretString,
}

impl InboundCredential {
    /// Explicit access for protocol authentication adapters; callers must
    /// not log, persist, or reflect the returned value into replies.
    pub fn username(&self) -> &SecretString {
        &self.username
    }

    /// Explicit access for protocol authentication adapters; callers must
    /// not log, persist, or reflect the returned value into replies.
    pub fn password(&self) -> &SecretString {
        &self.password
    }
}

fn invalid(detail: &str) -> ConfigError {
    ConfigError::new("INVALID_AUTHENTICATION", detail)
}

// The wire subset is deliberately narrow: visible ASCII without spaces or
// controls. Both RFC 7617 Basic and RFC 1929 accept this subset, and no
// Unicode normalization or whitespace trimming is ever applied.
fn valid_component(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_INBOUND_CREDENTIAL_BYTES
        && raw.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

/// Parse authentication for full-v2. Omitted or null disables the
/// additional check. An explicit empty list is rejected instead of being
/// interpreted as an open listener. Usernames are unique and each item is
/// one username:password string; passwords may contain further colons.
pub(super) fn parse_authentication(map: &Mapping) -> Result<Vec<InboundCredential>, ConfigError> {
    let Some(value) = get(map, "authentication") else {
        return Ok(Vec::new());
    };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let Some(items) = value.as_sequence() else {
        return Err(invalid(
            "authentication must be a sequence of username:password strings or null",
        ));
    };
    if items.is_empty() || items.len() > MAX_INBOUND_CREDENTIALS {
        return Err(invalid("authentication must contain between 1 and the supported maximum of distinct credentials"));
    }
    let mut usernames = BTreeSet::new();
    let mut parsed = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let Some(pair) = item.as_str() else {
            return Err(invalid(&format!(
                "authentication[{index}] must be a username:password string"
            )));
        };
        let Some((username, password)) = pair.split_once(':') else {
            return Err(invalid(&format!(
                "authentication[{index}] must contain a username:password separator"
            )));
        };
        if !valid_component(username) {
            return Err(invalid(&format!("authentication[{index}] username must be 1 to {MAX_INBOUND_CREDENTIAL_BYTES} visible ASCII characters without spaces or colons")));
        }
        if !valid_component(password) {
            return Err(invalid(&format!("authentication[{index}] password must be 1 to {MAX_INBOUND_CREDENTIAL_BYTES} visible ASCII characters without spaces")));
        }
        if !usernames.insert(username) {
            return Err(invalid(&format!(
                "authentication[{index}] duplicates an earlier username"
            )));
        }
        parsed.push(InboundCredential {
            username: SecretString::from_parser(username.to_owned()),
            password: SecretString::from_parser(password.to_owned()),
        });
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_null_authentication_preserves_open_mode_and_explicit_pairs_are_redacted() {
        for yaml in [
            "yone-profile: full-v2\nmode: rule\nproxies: []\nrules:\n  - MATCH,DIRECT\n",
            "yone-profile: full-v2\nmode: rule\nauthentication: null\nproxies: []\nrules:\n  - MATCH,DIRECT\n",
        ] {
            let parsed = crate::parse_config(yaml).expect("default open mode");
            assert!(parsed.profile().expect("full profile").authentication().is_empty());
        }
        let yaml = "yone-profile: full-v2\nmode: rule\nauthentication:\n  - alice:synth:tic-Word\n  - bob:bobpass\nproxies: []\nrules:\n  - MATCH,DIRECT\n";
        let parsed = crate::parse_config(yaml).expect("explicit credentials");
        let credentials = parsed.profile().expect("full profile").authentication();
        assert_eq!(credentials.len(), 2);
        assert_eq!(credentials[0].username().expose_secret(), "alice");
        assert_eq!(credentials[0].password().expose_secret(), "synth:tic-Word");
        assert_eq!(credentials[1].username().expose_secret(), "bob");
        assert_eq!(credentials[1].password().expose_secret(), "bobpass");
        let shown = format!("{credentials:?}");
        for secret in ["alice", "bob", "synth", "tic-Word", "bobpass"] {
            assert!(
                !shown.contains(secret),
                "Debug leaked credential material: {shown}"
            );
        }
        assert!(shown.contains("<redacted>"));
        assert_eq!(parsed, crate::parse_config(yaml).unwrap());
    }

    #[test]
    fn malformed_excess_ambiguous_and_duplicate_credentials_are_rejected_without_reflection() {
        let base = "yone-profile: full-v2\nmode: rule\n%s\nproxies: []\nrules:\n  - MATCH,DIRECT\n";
        let long_user = format!("{}:secret", "u".repeat(256));
        let long_pass = format!("user:{}", "p".repeat(256));
        let max_valid = format!("{}:{}", "u".repeat(255), "p".repeat(255));
        let too_many = (0..=MAX_INBOUND_CREDENTIALS)
            .map(|i| format!("  - user{i}:secret{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let rejected: Vec<(String, &str)> = vec![
            ("authentication: []".to_owned(), "empty"),
            ("authentication: open".to_owned(), "scalar"),
            ("authentication: {alice: secret}".to_owned(), "mapping"),
            ("authentication: [true]".to_owned(), "non-string"),
            ("authentication: [aliceonly]".to_owned(), "no separator"),
            ("authentication: ['alice:']".to_owned(), "empty password"),
            ("authentication: [':password']".to_owned(), "empty username"),
            (
                "authentication: [' alice:secret']".to_owned(),
                "username space",
            ),
            (
                "authentication: ['alice:secret ']".to_owned(),
                "password space",
            ),
            ("authentication: ['alice:sec\tret']".to_owned(), "tab"),
            (
                "authentication: ['álice:secret']".to_owned(),
                "username non-ASCII",
            ),
            (
                "authentication: ['alice:sécret']".to_owned(),
                "password non-ASCII",
            ),
            (format!("authentication: ['{long_user}']"), "long username"),
            (format!("authentication: ['{long_pass}']"), "long password"),
            (
                "authentication: ['alice:one', 'alice:two']".to_owned(),
                "duplicate username",
            ),
            (
                "authentication: ['alice:same', 'alice:same']".to_owned(),
                "duplicate pair",
            ),
            (format!("authentication:\n{too_many}"), "too many"),
        ];
        let repeated_u = "u".repeat(256);
        let repeated_p = "p".repeat(256);
        for (section, label) in rejected {
            let yaml = base.replace("%s", &section);
            let error = crate::parse_config(&yaml).expect_err(label);
            assert_eq!(error.code, "INVALID_AUTHENTICATION", "{label}");
            for sentinel in [
                "alice",
                "secret",
                "long",
                repeated_u.as_str(),
                repeated_p.as_str(),
            ] {
                assert!(
                    !error.message.contains(sentinel),
                    "{label}: diag leaked {sentinel}"
                );
            }
        }
        let accepted =
            crate::parse_config(&base.replace("%s", &format!("authentication: ['{max_valid}']")))
                .expect("255-byte components");
        assert_eq!(accepted.profile().unwrap().authentication().len(), 1);
    }

    #[test]
    fn authentication_is_refused_outside_exact_full_v2_even_when_null() {
        for section in [
            "authentication: ['alice:secret']",
            "authentication: null",
            "s5-outbound: named-tcp-v1\nauthentication: []",
        ] {
            let yaml = format!("mode: rule\n{section}\nproxies:\n  - {{name: probe, type: http, server: 127.0.0.1, port: 1080}}\nrules:\n  - MATCH,DIRECT\n");
            let error = crate::parse_config(&yaml).expect_err(section);
            assert_eq!(error.code, "UNSUPPORTED_AUTHENTICATION_PROFILE");
            assert!(!error.message.contains("alice") && !error.message.contains("secret"));
        }
        let wrong_profile =
            "yone-profile: legacy\nauthentication: null\nrules:\n  - MATCH,DIRECT\n";
        assert_eq!(
            crate::parse_config(wrong_profile).unwrap_err().code,
            "UNSUPPORTED_YONE_PROFILE"
        );
    }
}
