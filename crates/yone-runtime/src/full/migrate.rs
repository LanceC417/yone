//! Explicit legacy migration into the executable full-v2 runtime.
//!
//! This opt-in entry point accepts only the conservative `s5-outbound`
//! profile: named plaintext HTTP/SOCKS5 direct outbounds, flat select groups,
//! rule mode and loopback binding. The core migration constructs a strict
//! full-v2 configuration and verifies its typed semantics; this wrapper
//! validates the executable runtime subset and pins the legacy fixed
//! selections before returning a stopped [`FullEngine`]. Nothing is written
//! to disk, logged, or sent over the network. Errors contain only stable
//! codes/messages and never credentials or legacy source text.

use super::{preflight_named, validate_runtime_config, validate_selection, FullEngine};
use crate::RuntimeError;
use yone_transport::TrustAnchors;

/// Build a strict full-v2 [`FullEngine`] from a legacy `s5-outbound` config.
///
/// TLS validation uses the bundled Mozilla trust roots. The returned engine
/// is stopped and has generation 1 with the legacy groups' fixed selections
/// already pinned; callers start it explicitly. Unsupported legacy features
/// (declaration-only configs, direct mode, IPv6, nested groups, unknown
/// sections and rules not representable in full-v2) reject the whole config.
pub fn migrate_legacy_config(source: &str) -> Result<FullEngine, RuntimeError> {
    migrate_legacy_config_with_trust_anchors(source, TrustAnchors::Webpki)
}

/// Same as [`migrate_legacy_config`], with explicit embedding-only trust
/// anchors. Certificate verification is never disabled.
pub fn migrate_legacy_config_with_trust_anchors(
    source: &str,
    trust: TrustAnchors,
) -> Result<FullEngine, RuntimeError> {
    let migration = yone_core::migrate_named_tcp_v1(source).map_err(|error| {
        RuntimeError::new(
            &error.code,
            "legacy s5-outbound configuration was rejected; no engine was created",
        )
    })?;
    let (config, selections) = migration.into_parts();
    validate_runtime_config(&config).map_err(|error| {
        RuntimeError::new(
            "LEGACY_RUNTIME_UNSUPPORTED",
            format!("migrated configuration is not executable: {}", error.code),
        )
    })?;
    // Core credentials admit opaque byte strings; the wire encoders are
    // stricter (notably an HTTP Basic username cannot contain a colon).
    // Refuse the whole migration rather than returning a partially usable engine.
    for node in config.proxy_nodes() {
        preflight_named(node, &trust).map_err(|error| {
            RuntimeError::new(
                "LEGACY_NODE_NOT_EXECUTABLE",
                format!(
                    "a migrated named outbound is not executable by this runtime: {}",
                    error.code()
                ),
            )
        })?;
    }
    for (group, member) in &selections {
        validate_selection(&config, group, member, &trust).map_err(|error| {
            RuntimeError::new(
                "LEGACY_SELECTION_NOT_EXECUTABLE",
                format!("migrated fixed selection is not executable: {}", error.code),
            )
        })?;
    }
    Ok(FullEngine::with_trust_anchors_and_selections(
        config, trust, selections,
    ))
}
