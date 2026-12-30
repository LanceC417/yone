//! Host-facing selector over the frozen v0.1 loopback engine and the opt-in
//! full-v2 runtime. Legacy configurations keep their exact behavior; only a
//! configuration that explicitly declares `yone-profile: full-v2` is routed
//! to the full engine. No configuration is rewritten or upgraded implicitly.

use crate::{
    ConnectionPage, ConnectionSnapshot, Engine, FullDnsCacheSnapshot, FullEngine,
    FullGroupHealthSnapshot, FullHealthSnapshot, FullStatus, GroupSelectionReceipt, HostSnapshot,
    ReloadReceipt, RuntimeError, Status, TokioEnv,
};
use serde::Serialize;
use std::collections::BTreeMap;
use yone_core::Config;

/// Status projection of the selected runtime. The untagged serde shape keeps
/// the legacy output byte-for-byte compatible while full-v2 status adds its
/// published generation and flattened node/protocol/group counters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum RuntimeStatus {
    Legacy(Status),
    Full(FullStatus),
}

/// Clonable host facade. Choosing the backend happens exactly once from the
/// explicit profile declaration; every method delegates without fallback
/// between backends.
#[derive(Clone)]
pub enum RuntimeEngine {
    Legacy(Engine<TokioEnv>),
    Full(FullEngine),
}

impl RuntimeEngine {
    pub fn from_config(config: Config) -> Self {
        if config.is_full_v2() {
            Self::Full(FullEngine::new(config))
        } else {
            Self::Legacy(Engine::new(config))
        }
    }

    pub fn is_full(&self) -> bool {
        matches!(self, Self::Full(_))
    }

    pub fn config_generation(&self) -> u64 {
        match self {
            Self::Legacy(engine) => engine.config_generation(),
            Self::Full(engine) => engine.config_generation(),
        }
    }

    pub fn status(&self) -> RuntimeStatus {
        match self {
            Self::Legacy(engine) => RuntimeStatus::Legacy(engine.status()),
            Self::Full(engine) => RuntimeStatus::Full(engine.status()),
        }
    }

    pub async fn start(&self) -> Result<RuntimeStatus, RuntimeError> {
        match self {
            Self::Legacy(engine) => engine.start().await.map(RuntimeStatus::Legacy),
            Self::Full(engine) => engine.start().await.map(RuntimeStatus::Full),
        }
    }

    pub async fn stop(&self) -> RuntimeStatus {
        match self {
            Self::Legacy(engine) => RuntimeStatus::Legacy(engine.stop().await),
            Self::Full(engine) => RuntimeStatus::Full(engine.stop().await),
        }
    }

    pub fn reload_config(&self, source: &str) -> Result<ReloadReceipt, RuntimeError> {
        match self {
            Self::Legacy(engine) => engine.reload_config(source),
            Self::Full(engine) => engine.reload_config(source),
        }
    }

    /// Offline decision explanation from the currently published snapshot.
    /// Legacy results retain the frozen Decision JSON shape. Full-v2 uses its
    /// plan-aware explainer so unsupported runtime features are reported
    /// explicitly instead of being flattened into a misleading legacy action.
    pub fn explain(&self, host: &str, port: u16) -> Result<serde_json::Value, RuntimeError> {
        match self {
            Self::Legacy(engine) => engine
                .explain(host, port)
                .map(|decision| {
                    serde_json::to_value(decision)
                        .expect("legacy Decision serialization is infallible")
                })
                .map_err(|error| RuntimeError::new(&error.code, error.message)),
            Self::Full(engine) => engine
                .explain(host, port)
                .map_err(|error| RuntimeError::new(&error.code, error.message)),
        }
    }

    /// Bounded, read-only host snapshot for the explicit full-v2 backend.
    /// Legacy runtimes keep their frozen methods and reject this additive
    /// host-control snapshot with UNSUPPORTED_PROFILE_FEATURE.
    pub fn host_snapshot(
        &self,
        group_offset: usize,
        group_limit: usize,
        member_offset: usize,
        member_limit: usize,
    ) -> Result<HostSnapshot, RuntimeError> {
        match self {
            Self::Legacy(_) => Err(RuntimeError::new(
                "UNSUPPORTED_PROFILE_FEATURE",
                "runtime.snapshot requires yone-profile: full-v2",
            )),
            Self::Full(engine) => {
                engine.host_snapshot(group_offset, group_limit, member_offset, member_limit)
            }
        }
    }

    /// Cursor-aware bounded host snapshot for the explicit full-v2 backend.
    #[allow(clippy::too_many_arguments)]
    pub fn host_snapshot_page(
        &self,
        group_offset: usize,
        group_limit: usize,
        member_offset: usize,
        member_limit: usize,
        group_cursor: Option<&str>,
        member_cursor: Option<&str>,
    ) -> Result<HostSnapshot, RuntimeError> {
        match self {
            Self::Legacy(_) => Err(RuntimeError::new(
                "UNSUPPORTED_PROFILE_FEATURE",
                "runtime.snapshot requires yone-profile: full-v2",
            )),
            Self::Full(engine) => engine.host_snapshot_page(
                group_offset,
                group_limit,
                member_offset,
                member_limit,
                group_cursor,
                member_cursor,
            ),
        }
    }

    /// Bounded connection observation for the explicit full-v2 backend.
    pub fn connection_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<ConnectionPage, RuntimeError> {
        self.connection_page_cursor(offset, limit, None)
    }

    pub fn connection_page_cursor(
        &self,
        offset: usize,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ConnectionPage, RuntimeError> {
        match self {
            Self::Legacy(_) => Err(RuntimeError::new(
                "UNSUPPORTED_PROFILE_FEATURE",
                "runtime.connections requires yone-profile: full-v2",
            )),
            Self::Full(engine) => engine.connection_page_cursor(offset, limit, cursor),
        }
    }

    /// Per-instance cancellation of one active full-v2 connection.
    pub fn close_connection(&self, connection_id: u64) -> Result<ConnectionSnapshot, RuntimeError> {
        match self {
            Self::Legacy(_) => Err(RuntimeError::new(
                "UNSUPPORTED_PROFILE_FEATURE",
                "runtime.close_connection requires yone-profile: full-v2",
            )),
            Self::Full(engine) => engine.close_connection(connection_id),
        }
    }

    pub fn group_selections(&self) -> Option<BTreeMap<String, String>> {
        match self {
            Self::Legacy(_) => None,
            Self::Full(engine) => Some(engine.group_selections()),
        }
    }

    /// Read-only, desensitized observations of the published automatic-group
    /// generation. Explicit full-v2 returns its snapshot without triggering a
    /// probe; legacy configurations have no automatic groups and return None.
    pub fn health(&self) -> Option<FullHealthSnapshot> {
        match self {
            Self::Legacy(_) => None,
            Self::Full(engine) => Some(engine.health()),
        }
    }

    /// Explicitly request one committed on-demand health round for an
    /// automatic group of the running explicit full-v2 generation. Legacy
    /// configurations do not have this runtime surface and return
    /// `UNSUPPORTED_PROFILE_FEATURE`. The future is cancel-safe: dropping it
    /// discards only that request and never cancels scheduled probing.
    pub async fn probe_group_now(
        &self,
        group: &str,
    ) -> Result<FullGroupHealthSnapshot, RuntimeError> {
        match self {
            Self::Legacy(_) => Err(RuntimeError::new(
                "UNSUPPORTED_PROFILE_FEATURE",
                "on-demand health probing requires yone-profile: full-v2",
            )),
            Self::Full(engine) => engine.probe_group_now(group).await,
        }
    }

    pub fn set_group_selection(
        &self,
        group: &str,
        member: &str,
    ) -> Result<GroupSelectionReceipt, RuntimeError> {
        match self {
            Self::Legacy(_) => Err(RuntimeError::new(
                "UNSUPPORTED_PROFILE_FEATURE",
                "manual group selection requires yone-profile: full-v2",
            )),
            Self::Full(engine) => engine.set_group_selection(group, member),
        }
    }

    /// Aggregate counters for the published resolver cache owned by explicit
    /// full-v2. Legacy configurations have no such resolver and return None.
    pub fn dns_cache_stats(&self) -> Option<FullDnsCacheSnapshot> {
        match self {
            Self::Legacy(_) => None,
            Self::Full(engine) => engine.dns_cache_stats(),
        }
    }

    /// Clear the published full-v2 resolver cache. Returns false for legacy
    /// configurations and when no resolver is published.
    pub fn clear_dns_cache(&self) -> bool {
        match self {
            Self::Legacy(_) => false,
            Self::Full(engine) => engine.clear_dns_cache(),
        }
    }

    /// Explicitly reclaim only expired entries from the resolver published
    /// by explicit full-v2. Legacy configurations have no runtime resolver
    /// surface and return None. Full-v2 returns None before start, after
    /// stop, or when runtime DNS is disabled; otherwise it returns the number
    /// of entries removed from the selected resolver, including zero for a
    /// configured but disabled cache. This does not clear live entries,
    /// invalidate in-flight fills or advance the cache epoch.
    pub fn purge_expired_dns_cache(&self) -> Option<usize> {
        match self {
            Self::Legacy(_) => None,
            Self::Full(engine) => engine.purge_expired_dns_cache(),
        }
    }

    /// Selectively invalidate one exact canonical lookup host in the
    /// published explicit full-v2 resolver without clearing other cached
    /// hosts. Every backend first validates the host with the same fixed
    /// `INVALID_DNS_HOST` error for an invalid name. Legacy configurations
    /// have no selective invalidation surface and return
    /// `UNSUPPORTED_PROFILE_FEATURE` for valid names. Full-v2 returns `Ok(false)`
    /// when no resolver is published.
    pub fn invalidate_dns_host(&self, host: &str) -> Result<bool, RuntimeError> {
        match self {
            Self::Legacy(_) => {
                crate::full::validated_cache_invalidation_name(host)?;
                Err(RuntimeError::new(
                    "UNSUPPORTED_PROFILE_FEATURE",
                    "selective DNS cache invalidation requires yone-profile: full-v2",
                ))
            }
            Self::Full(engine) => engine.invalidate_dns_host(host),
        }
    }

    /// Selectively invalidate one canonical lookup-host apex and all cached
    /// names below it at label boundaries in the resolver published by
    /// explicit full-v2. Every backend first validates the apex with the same
    /// fixed `INVALID_DNS_HOST` error used for an invalid exact host. Legacy
    /// configurations have no subtree invalidation surface and return
    /// `UNSUPPORTED_PROFILE_FEATURE` for valid names. Full-v2 returns
    /// `Ok(false)` when no resolver is published and otherwise `Ok(true)`
    /// after removing only that subtree from the published resolver.
    pub fn invalidate_dns_subtree(&self, apex: &str) -> Result<bool, RuntimeError> {
        match self {
            Self::Legacy(_) => {
                crate::full::validated_cache_invalidation_name(apex)?;
                Err(RuntimeError::new(
                    "UNSUPPORTED_PROFILE_FEATURE",
                    "DNS cache subtree invalidation requires yone-profile: full-v2",
                ))
            }
            Self::Full(engine) => engine.invalidate_dns_subtree(apex),
        }
    }

    /// Selectively invalidate only one address family (`A` or `AAAA`) for one
    /// exact canonical lookup host in the published explicit full-v2 resolver.
    /// Every backend first validates the selector and then the host, using
    /// fixed non-reflective errors. Legacy configurations have no typed
    /// invalidation surface and return `UNSUPPORTED_PROFILE_FEATURE` for valid
    /// arguments. Full-v2 returns `Ok(false)` when no resolver is published.
    pub fn invalidate_dns_host_type(
        &self,
        host: &str,
        record_type: &str,
    ) -> Result<bool, RuntimeError> {
        match self {
            Self::Legacy(_) => {
                crate::full::validated_typed_cache_invalidation(host, record_type)?;
                Err(RuntimeError::new(
                    "UNSUPPORTED_PROFILE_FEATURE",
                    "typed DNS cache invalidation requires yone-profile: full-v2",
                ))
            }
            Self::Full(engine) => engine.invalidate_dns_host_type(host, record_type),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use yone_core::parse_config;

    const LEGACY: &str =
        "mixed-port: 0\nrules:\n  - DOMAIN-SUFFIX,blocked.invalid,REJECT\n  - MATCH,DIRECT\n";
    const FULL: &str = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,DIRECT\n";

    #[test]
    fn selects_backend_only_from_explicit_profile() {
        let legacy = RuntimeEngine::from_config(parse_config(LEGACY).unwrap());
        assert!(!legacy.is_full());
        assert_eq!(legacy.group_selections(), None);
        assert_eq!(legacy.health(), None);
        assert_eq!(legacy.dns_cache_stats(), None);
        assert!(!legacy.clear_dns_cache());
        assert_eq!(legacy.purge_expired_dns_cache(), None);
        let legacy_invalidation = legacy
            .invalidate_dns_host("cache.dns.test")
            .expect_err("legacy has no selective cache invalidation");
        assert_eq!(legacy_invalidation.code, "UNSUPPORTED_PROFILE_FEATURE");
        assert_eq!(
            legacy_invalidation.message,
            "selective DNS cache invalidation requires yone-profile: full-v2"
        );
        let legacy_subtree = legacy
            .invalidate_dns_subtree("cache.dns.test")
            .expect_err("legacy has no subtree cache invalidation");
        assert_eq!(legacy_subtree.code, "UNSUPPORTED_PROFILE_FEATURE");
        assert_eq!(
            legacy_subtree.message,
            "DNS cache subtree invalidation requires yone-profile: full-v2"
        );
        assert_eq!(
            legacy
                .invalidate_dns_subtree("*.dns.test")
                .unwrap_err()
                .code,
            "INVALID_DNS_HOST"
        );
        assert!(
            legacy.set_group_selection("g", "n").unwrap_err().code == "UNSUPPORTED_PROFILE_FEATURE"
        );
        let value = legacy.explain("blocked.invalid", 443).unwrap();
        assert!(value.get("action").is_some() && value.get("rule").is_some());
        match legacy.status() {
            RuntimeStatus::Legacy(status) => assert_eq!(status.state, "stopped"),
            RuntimeStatus::Full(_) => panic!("legacy config selected full backend"),
        }
        let full = RuntimeEngine::from_config(parse_config(FULL).unwrap());
        assert!(full.is_full());
        // No resolver is published before start or with DNS disabled.
        assert_eq!(full.dns_cache_stats(), None);
        assert!(!full.clear_dns_cache());
        assert_eq!(full.purge_expired_dns_cache(), None);
        // Selective invalidation validates even before a resolver is published.
        assert_eq!(full.invalidate_dns_host("Cache.DNS.Test."), Ok(false));
        assert_eq!(full.invalidate_dns_subtree("Cache.DNS.Test."), Ok(false));
        for record_type in ["A", "AAAA"] {
            assert_eq!(
                full.invalidate_dns_host_type("Cache.DNS.Test.", record_type),
                Ok(false),
                "no published resolver is a successful typed no-op"
            );
        }
        let invalid = full.invalidate_dns_host("*.dns.test").unwrap_err();
        assert_eq!(invalid.code, "INVALID_DNS_HOST");
        assert_eq!(
            invalid.message,
            "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels"
        );
        for rejected in [".", "*.dns.test", "bad host", ""] {
            let subtree = full.invalidate_dns_subtree(rejected).unwrap_err();
            assert_eq!(subtree.code, "INVALID_DNS_HOST", "{rejected}");
            assert_eq!(subtree.message, invalid.message);
        }
        // The selector is validated before the host on both backends, using
        // fixed diagnostics that never echo untrusted input.
        const TYPE_INVALID: &str = "DNS cache invalidation record_type must be exactly A or AAAA";
        for record_type in [
            "", "a", "aaaa", " A", "AAAA ", "A/AAAA", "CNAME", "0", "*", "A,A",
        ] {
            for host in ["Cache.DNS.Test.", "not a host"] {
                for backend in [&legacy, &full] {
                    let invalid = backend
                        .invalidate_dns_host_type(host, record_type)
                        .unwrap_err();
                    assert_eq!(
                        invalid.code, "INVALID_DNS_RECORD_TYPE",
                        "{record_type:?} {host:?}"
                    );
                    assert_eq!(invalid.message, TYPE_INVALID);
                    assert!(!invalid.message.contains(host));
                }
            }
        }
        for record_type in ["A", "AAAA"] {
            let invalid = legacy
                .invalidate_dns_host_type("*.dns.test", record_type)
                .unwrap_err();
            assert_eq!(invalid.code, "INVALID_DNS_HOST");
            assert_eq!(
                invalid.message,
                full.invalidate_dns_host("*.dns.test").unwrap_err().message
            );
            let unsupported = legacy
                .invalidate_dns_host_type("Cache.DNS.Test.", record_type)
                .unwrap_err();
            assert_eq!(unsupported.code, "UNSUPPORTED_PROFILE_FEATURE");
            assert_eq!(
                unsupported.message,
                "typed DNS cache invalidation requires yone-profile: full-v2"
            );
        }
        assert_eq!(full.group_selections(), Some(BTreeMap::new()));
        assert_eq!(
            full.health(),
            Some(FullHealthSnapshot {
                generation: 1,
                groups: BTreeMap::new(),
            })
        );
        assert!(matches!(full.status(), RuntimeStatus::Full(_)));
    }

    #[tokio::test]
    async fn legacy_and_full_start_stop_through_same_facade() {
        for (source, full) in [(LEGACY, false), (FULL, true)] {
            let engine = RuntimeEngine::from_config(parse_config(source).unwrap());
            assert_eq!(engine.purge_expired_dns_cache(), None);
            let before_start = engine
                .probe_group_now("missing")
                .await
                .expect_err("no on-demand probe is available before start");
            if full {
                assert_eq!(before_start.code, "GROUP_HEALTH_UNAVAILABLE");
            } else {
                assert_eq!(before_start.code, "UNSUPPORTED_PROFILE_FEATURE");
                assert_eq!(
                    before_start.message,
                    "on-demand health probing requires yone-profile: full-v2"
                );
            }
            let invalidation = engine.invalidate_dns_host("Cache.DNS.Test.");
            if full {
                assert_eq!(invalidation, Ok(false), "FULL has no runtime DNS resolver");
            } else {
                assert_eq!(
                    invalidation.unwrap_err().code,
                    "UNSUPPORTED_PROFILE_FEATURE"
                );
            }
            let subtree_before = engine.invalidate_dns_subtree("Cache.DNS.Test.");
            if full {
                assert_eq!(subtree_before, Ok(false));
            } else {
                assert_eq!(
                    subtree_before.unwrap_err().code,
                    "UNSUPPORTED_PROFILE_FEATURE"
                );
            }
            let typed_before = engine.invalidate_dns_host_type("Cache.DNS.Test.", "AAAA");
            if full {
                assert_eq!(typed_before, Ok(false));
            } else {
                let error = typed_before.unwrap_err();
                assert_eq!(error.code, "UNSUPPORTED_PROFILE_FEATURE");
                assert_eq!(
                    error.message,
                    "typed DNS cache invalidation requires yone-profile: full-v2"
                );
            }
            assert_eq!(
                engine
                    .invalidate_dns_host_type("*.dns.test", "BOGUS")
                    .unwrap_err()
                    .code,
                "INVALID_DNS_RECORD_TYPE"
            );
            let started = engine.start().await.unwrap();
            assert!(serde_json::to_value(&started).unwrap()["mixed_address"].is_string());
            assert_eq!(engine.config_generation(), 1);
            // Neither fixture enables runtime DNS, so no resolver exists even
            // for the running full-v2 backend; this is distinct from a
            // configured-but-disabled cache, which runtime integration covers.
            assert_eq!(engine.purge_expired_dns_cache(), None);
            let invalidation = engine.invalidate_dns_host("Cache.DNS.Test.");
            if full {
                assert_eq!(invalidation, Ok(false), "DNS is disabled in FULL");
                assert_eq!(
                    engine.invalidate_dns_host("not a host").unwrap_err().code,
                    "INVALID_DNS_HOST"
                );
            } else {
                assert_eq!(
                    invalidation.unwrap_err().code,
                    "UNSUPPORTED_PROFILE_FEATURE"
                );
            }
            let subtree_running = engine.invalidate_dns_subtree("Cache.DNS.Test.");
            if full {
                assert_eq!(subtree_running, Ok(false), "DNS is disabled in FULL");
                assert_eq!(
                    engine
                        .invalidate_dns_subtree("not a host")
                        .unwrap_err()
                        .code,
                    "INVALID_DNS_HOST"
                );
            } else {
                assert_eq!(
                    subtree_running.unwrap_err().code,
                    "UNSUPPORTED_PROFILE_FEATURE"
                );
            }
            let typed_running = engine.invalidate_dns_host_type("Cache.DNS.Test.", "A");
            if full {
                assert_eq!(typed_running, Ok(false), "DNS is disabled in FULL");
            } else {
                assert_eq!(
                    typed_running.unwrap_err().code,
                    "UNSUPPORTED_PROFILE_FEATURE"
                );
            }
            let unconfigured = engine
                .probe_group_now("missing")
                .await
                .expect_err("neither fixture declares an automatic group");
            if full {
                assert_eq!(unconfigured.code, "GROUP_NOT_FOUND");
            } else {
                assert_eq!(unconfigured.code, "UNSUPPORTED_PROFILE_FEATURE");
            }
            let stopped = engine.stop().await;
            assert_eq!(engine.purge_expired_dns_cache(), None);
            if full {
                assert_eq!(engine.invalidate_dns_host("Cache.DNS.Test."), Ok(false));
                assert_eq!(engine.invalidate_dns_subtree("Cache.DNS.Test."), Ok(false));
                assert_eq!(
                    engine.invalidate_dns_host_type("Cache.DNS.Test.", "A"),
                    Ok(false)
                );
            } else {
                assert_eq!(
                    engine
                        .invalidate_dns_host("Cache.DNS.Test.")
                        .unwrap_err()
                        .code,
                    "UNSUPPORTED_PROFILE_FEATURE"
                );
                assert_eq!(
                    engine
                        .invalidate_dns_subtree("Cache.DNS.Test.")
                        .unwrap_err()
                        .code,
                    "UNSUPPORTED_PROFILE_FEATURE"
                );
                let typed = engine
                    .invalidate_dns_host_type("Cache.DNS.Test.", "A")
                    .unwrap_err();
                assert_eq!(typed.code, "UNSUPPORTED_PROFILE_FEATURE");
                assert_eq!(
                    typed.message,
                    "typed DNS cache invalidation requires yone-profile: full-v2"
                );
            }
            let value = serde_json::to_value(&stopped).unwrap();
            assert_eq!(value["state"], "stopped");
            assert!(value["mixed_address"].is_null());
            if full {
                assert!(value["generation"].is_number());
                assert!(value.get("stats").is_some());
            } else {
                assert!(value.get("generation").is_none());
            }
        }
    }
}
