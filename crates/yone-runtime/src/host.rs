//! Host-facing selector over the frozen v0.1 loopback engine and the opt-in
//! full-v2 runtime. Legacy configurations keep their exact behavior; only a
//! configuration that explicitly declares `yone-profile: full-v2` is routed
//! to the full engine. No configuration is rewritten or upgraded implicitly.

use crate::{
    Engine, FullEngine, FullStatus, GroupSelectionReceipt, ReloadReceipt, RuntimeError, Status,
    TokioEnv,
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
            Self::Full(_) => Err(RuntimeError::new(
                "UNSUPPORTED_PROFILE_FEATURE",
                "full-v2 explain is awaiting the plan-aware implementation",
            )),
        }
    }

    pub fn group_selections(&self) -> Option<BTreeMap<String, String>> {
        match self {
            Self::Legacy(_) => None,
            Self::Full(engine) => Some(engine.group_selections()),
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
        assert_eq!(full.group_selections(), Some(BTreeMap::new()));
        assert!(matches!(full.status(), RuntimeStatus::Full(_)));
    }

    #[tokio::test]
    async fn legacy_and_full_start_stop_through_same_facade() {
        for (source, full) in [(LEGACY, false), (FULL, true)] {
            let engine = RuntimeEngine::from_config(parse_config(source).unwrap());
            let started = engine.start().await.unwrap();
            assert!(serde_json::to_value(&started).unwrap()["mixed_address"].is_string());
            assert_eq!(engine.config_generation(), 1);
            let stopped = engine.stop().await;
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
