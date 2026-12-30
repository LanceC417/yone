//! Explicit, offline application of a subscription to a running full-v2 engine.
//!
//! This module is deliberately pure with respect to the outside world: it
//! accepts already-fetched bytes, never performs network or filesystem I/O,
//! never logs configuration text, and publishes at most one new immutable
//! routing snapshot. Every failure leaves the published snapshot, generation,
//! and manual selections untouched.

use std::collections::BTreeSet;
use std::sync::Arc;

use serde::Serialize;
use yone_core::{Config, ProtocolProfile};
use yone_import::{import_subscription_with_options, ImportOptions, ImportedNode, ProxyProtocol};

use super::health::HealthRuntime;
use super::{
    preflight_named, validate_runtime_config, validate_selection, FullEngine, LoadBalanceState,
    Published,
};
use crate::RuntimeError;

/// What to do when an imported node name already exists in the baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImportCollisionPolicy {
    /// Default: any collision with an existing proxy or group rejects the whole
    /// import without changing the engine.
    #[default]
    Reject,
    /// Explicitly replace an existing proxy of the same name. Group names can
    /// never be replaced. Other imported options and validation still apply.
    Replace,
}

/// Redacted receipt for one successful import application.
///
/// Only format markers, counters, and generations are reported. Node names,
/// credentials, proxy endpoints, and configuration text are never included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportApplyReceipt {
    /// Published snapshot generation immediately before this application.
    pub previous_generation: u64,
    /// Newly published generation. Exactly one greater than previous_generation.
    pub generation: u64,
    /// Detected outer importer format marker (for example "single-uri").
    pub format: &'static str,
    /// Number of whole-payload base64 layers removed by the importer.
    pub base64_layers: u8,
    /// Inner format marker when the payload was base64-wrapped.
    pub inner_format: Option<&'static str>,
    /// Number of validated imported nodes (added plus replaced).
    pub imported_nodes: usize,
    /// Number of new proxy nodes appended to the baseline proxies list.
    pub added_nodes: usize,
    /// Number of existing baseline proxies replaced by name.
    pub replaced_nodes: usize,
    /// Number of item errors skipped because ImportOptions requested Collect.
    pub rejected_items: usize,
    /// Number of existing manual group selections kept and revalidated.
    pub preserved_selections: usize,
}

fn invalid_baseline() -> RuntimeError {
    RuntimeError::new(
        "IMPORT_BASELINE_INVALID",
        "baseline configuration is not a valid full-v2 document",
    )
}

fn candidate_rejected(code: &str) -> RuntimeError {
    match code {
        "UNSUPPORTED_PROXY_FIELD" => RuntimeError::new(
            "IMPORT_OPTION_UNSUPPORTED",
            format!("candidate configuration rejected: {code}"),
        ),
        "UNSAFE_TLS_CONFIG" => RuntimeError::new(
            "IMPORT_UNSAFE_TLS_REJECTED",
            format!("candidate configuration rejected: {code}"),
        ),
        "INVALID_OUTBOUND_NAME" | "RESERVED_OUTBOUND_NAME" => RuntimeError::new(
            "IMPORT_INVALID_NAME",
            format!("candidate configuration rejected: {code}"),
        ),
        "DUPLICATE_OUTBOUND" => RuntimeError::new(
            "IMPORT_NAME_COLLISION",
            format!("candidate configuration rejected: {code}"),
        ),
        _ => RuntimeError::new(
            "IMPORT_CANDIDATE_REJECTED",
            format!("candidate configuration rejected: {code}"),
        ),
    }
}

pub(super) fn run_protocol_supported(protocol: &ProxyProtocol) -> bool {
    matches!(
        protocol,
        ProxyProtocol::Http(_)
            | ProxyProtocol::Socks5(_)
            | ProxyProtocol::Shadowsocks(_)
            | ProxyProtocol::Vless(_)
            | ProxyProtocol::Trojan(_)
    )
}

pub(super) fn protocol_matches(imported: &ProxyProtocol, parsed: &ProtocolProfile) -> bool {
    matches!(
        (imported, parsed),
        (ProxyProtocol::Http(_), ProtocolProfile::Http(_))
            | (ProxyProtocol::Socks5(_), ProtocolProfile::Socks5(_))
            | (ProxyProtocol::Shadowsocks(_), ProtocolProfile::Ss(_))
            | (ProxyProtocol::Vless(_), ProtocolProfile::Vless(_))
            | (ProxyProtocol::Trojan(_), ProtocolProfile::Trojan(_))
    )
}

fn same_non_proxy_fields(before: &Config, after: &Config) -> bool {
    let (Some(a), Some(b)) = (before.profile(), after.profile()) else {
        return false;
    };
    before.is_full_v2()
        && after.is_full_v2()
        && before.mode() == after.mode()
        && before.mixed_port() == after.mixed_port()
        && before.bind_address() == after.bind_address()
        && before.log_level() == after.log_level()
        && before.rules() == after.rules()
        && a.mixed_port() == b.mixed_port()
        && a.bind_address() == b.bind_address()
        && a.log_level() == b.log_level()
        && a.ipv6() == b.ipv6()
        && a.allow_lan() == b.allow_lan()
        && a.proxy_groups() == b.proxy_groups()
        && a.profile_rules() == b.profile_rules()
        && a.dns() == b.dns()
        && a.rule_providers() == b.rule_providers()
        && a.proxy_providers() == b.proxy_providers()
        && a.tun() == b.tun()
        && a.listeners() == b.listeners()
        && a.authentication() == b.authentication()
}

fn yaml_proxy_index(proxies: &[serde_yaml::Value], name: &str) -> Option<usize> {
    let key = serde_yaml::Value::String("name".to_owned());
    proxies.iter().position(|entry| {
        entry
            .as_mapping()
            .and_then(|mapping| mapping.get(&key))
            .and_then(serde_yaml::Value::as_str)
            == Some(name)
    })
}

fn serialized_proxy_yaml(node: &ImportedNode) -> Result<serde_yaml::Value, RuntimeError> {
    // Explicit secret-bearing export exists only in memory while constructing
    // the candidate document. Errors never include the value or serializer
    // diagnostics.
    serde_yaml::to_value(node.to_clash_proxy_value()).map_err(|_| {
        RuntimeError::new(
            "IMPORT_SERIALIZATION_FAILED",
            "an imported node could not be serialized",
        )
    })
}

pub(super) fn build_candidate_yaml(
    baseline_yaml: &str,
    baseline: &Config,
    nodes: &[ImportedNode],
    policy: ImportCollisionPolicy,
) -> Result<(String, usize, usize), RuntimeError> {
    let mut document: serde_yaml::Value =
        serde_yaml::from_str(baseline_yaml).map_err(|_| invalid_baseline())?;
    let (added, replaced) = {
        let root = document.as_mapping_mut().ok_or_else(invalid_baseline)?;
        let key = serde_yaml::Value::String("proxies".to_owned());
        match root.get_mut(&key) {
            None | Some(serde_yaml::Value::Null) => {
                root.insert(key.clone(), serde_yaml::Value::Sequence(Vec::new()));
            }
            Some(serde_yaml::Value::Sequence(_)) => {}
            Some(_) => return Err(invalid_baseline()),
        }
        let proxies = root
            .get_mut(&key)
            .and_then(serde_yaml::Value::as_sequence_mut)
            .ok_or_else(invalid_baseline)?;
        let mut seen_imported = BTreeSet::new();
        let mut added = 0usize;
        let mut replaced = 0usize;
        for node in nodes {
            if !seen_imported.insert(node.name.as_str()) {
                return Err(RuntimeError::new(
                    "IMPORT_NAME_COLLISION",
                    "the import contains duplicate node names",
                ));
            }
            if baseline.proxy_node(&node.name).is_some() {
                match policy {
                    ImportCollisionPolicy::Reject => {
                        return Err(RuntimeError::new(
                            "IMPORT_NAME_COLLISION",
                            "an imported node name collides with an existing proxy; choose Replace to replace it",
                        ));
                    }
                    ImportCollisionPolicy::Replace => {
                        let index = yaml_proxy_index(proxies, &node.name).ok_or_else(|| {
                            RuntimeError::new(
                                "IMPORT_BASELINE_INVALID",
                                "baseline proxy list does not match the parsed baseline",
                            )
                        })?;
                        proxies[index] = serialized_proxy_yaml(node)?;
                        replaced += 1;
                    }
                }
            } else {
                if baseline.proxy_group(&node.name).is_some() {
                    return Err(RuntimeError::new(
                        "IMPORT_NAME_COLLISION",
                        "an imported node name collides with an existing proxy group",
                    ));
                }
                proxies.push(serialized_proxy_yaml(node)?);
                added += 1;
            }
        }
        (added, replaced)
    };
    let candidate_yaml = serde_yaml::to_string(&document).map_err(|_| {
        RuntimeError::new(
            "IMPORT_SERIALIZATION_FAILED",
            "the candidate configuration could not be serialized",
        )
    })?;
    Ok((candidate_yaml, added, replaced))
}

fn upstream_preflight_rejected(error: super::upstream::UpstreamError) -> RuntimeError {
    let code = error.code();
    if error.unsupported() {
        RuntimeError::new(
            "IMPORT_OPTION_UNSUPPORTED",
            format!("imported node uses an option unsupported by this runtime: {code}"),
        )
    } else {
        RuntimeError::new(
            "IMPORT_NODE_INVALID",
            format!("imported node failed runtime preflight: {code}"),
        )
    }
}

impl FullEngine {
    /// Explicitly import already-fetched subscription bytes into this running
    /// full-v2 engine. No network, filesystem, listener, or logging side effect
    /// occurs beyond publishing one new in-memory routing snapshot on success.
    ///
    /// The caller must pass the exact baseline YAML currently represented by
    /// this engine; a parse failure, non-full-v2 baseline, or any semantic
    /// mismatch with the published snapshot is rejected before importing.
    /// Input bytes are decoded with the same bounded, offline rules as
    /// yone_import::import_subscription_with_options.
    ///
    /// Imported nodes must be executable and pass runtime preflight. Unknown
    /// options, model-only protocols, certificate-verification bypass, and
    /// invalid names reject the entire batch. Name collisions default to
    /// rejection; ImportCollisionPolicy::Replace explicitly replaces the
    /// existing same-named proxy. Existing manual group selections are kept
    /// only if they remain valid. On success only Proxies changes in the
    /// candidate; listener, bind, allow-lan, DNS, routing, providers, TLS
    /// policy, and group settings stay as parsed from the baseline.
    ///
    /// Success publishes exactly one new generation while existing accepted
    /// sessions retain their pinned snapshot. Every failure is atomic and
    /// leaves the snapshot, selections, and generation unchanged. Errors and
    /// the returned receipt contain stable codes and counters only, never
    /// credentials, node names, baseline text, or candidate text.
    ///
    /// A successful call advances the published configuration, so the
    /// baseline supplied to it is stale for the next call (which then returns
    /// `IMPORT_BASELINE_DRIFT`). Callers making successive imports must supply
    /// the updated baseline that represents the newly published snapshot.
    pub async fn apply_import(
        &self,
        baseline_yaml: &str,
        input: &[u8],
        options: ImportOptions,
        collision_policy: ImportCollisionPolicy,
    ) -> Result<ImportApplyReceipt, RuntimeError> {
        // start/stop and apply serialize on gate; reload_config and manual
        // selection take only the control mutex. No path acquires gate while
        // holding control, so gate -> control is a safe lock order.
        let _gate = self.inner.gate.lock().await;
        let mut control = self.inner.lock();
        match control.running.as_ref() {
            None => {
                return Err(RuntimeError::new(
                    "IMPORT_NOT_RUNNING",
                    "import application requires a running engine",
                ))
            }
            Some(running) if running.stopping => {
                return Err(RuntimeError::new(
                    "IMPORT_STOPPING",
                    "engine stop has begun; import was not applied",
                ))
            }
            Some(_) => {}
        }

        let baseline = yone_core::parse_config(baseline_yaml).map_err(|error| {
            RuntimeError::new(
                "IMPORT_BASELINE_INVALID",
                format!("baseline configuration rejected: {}", error.code),
            )
        })?;
        if !baseline.is_full_v2() {
            return Err(RuntimeError::new(
                "IMPORT_BASELINE_REQUIRES_FULL_V2",
                "baseline configuration must opt in with yone-profile: full-v2; legacy configs are never upgraded implicitly",
            ));
        }
        if baseline != *control.published.config {
            return Err(RuntimeError::new(
                "IMPORT_BASELINE_DRIFT",
                "baseline configuration does not match the currently published engine snapshot",
            ));
        }

        let report = import_subscription_with_options(input, options).map_err(|error| {
            RuntimeError::new(
                error.code(),
                format!("subscription import rejected: {}", error.description()),
            )
        })?;
        for node in &report.nodes {
            if !run_protocol_supported(&node.protocol) {
                return Err(RuntimeError::new(
                    "IMPORT_PROTOCOL_UNSUPPORTED",
                    "the subscription contains a model-only protocol this runtime cannot execute",
                ));
            }
        }

        let (candidate_yaml, added_nodes, replaced_nodes) =
            build_candidate_yaml(baseline_yaml, &baseline, &report.nodes, collision_policy)?;
        let candidate = yone_core::parse_config(&candidate_yaml)
            .map_err(|error| candidate_rejected(&error.code))?;
        if !candidate.is_full_v2() {
            return Err(RuntimeError::new(
                "IMPORT_CANDIDATE_REJECTED",
                "candidate configuration rejected: FULL_PROFILE_REQUIRED",
            ));
        }
        if !same_non_proxy_fields(&baseline, &candidate) {
            return Err(RuntimeError::new(
                "IMPORT_NON_PROXY_CHANGED",
                "candidate configuration changed a non-proxy setting; import was not applied",
            ));
        }

        // Prove the append/replace operation changed only intended proxy rows.
        let replaced_names: BTreeSet<&str> = report
            .nodes
            .iter()
            .filter(|node| baseline.proxy_node(&node.name).is_some())
            .map(|node| node.name.as_str())
            .collect();
        let before_nodes = baseline.proxy_nodes();
        let after_nodes = candidate.proxy_nodes();
        if after_nodes.len() != before_nodes.len() + added_nodes {
            return Err(RuntimeError::new(
                "IMPORT_CANDIDATE_REJECTED",
                "candidate configuration proxy count is inconsistent",
            ));
        }
        for (index, before) in before_nodes.iter().enumerate() {
            let Some(after) = after_nodes.get(index) else {
                return Err(RuntimeError::new(
                    "IMPORT_CANDIDATE_REJECTED",
                    "candidate configuration lost an existing proxy",
                ));
            };
            if after.name() != before.name()
                || (!replaced_names.contains(before.name()) && after != before)
            {
                return Err(RuntimeError::new(
                    "IMPORT_NON_PROXY_CHANGED",
                    "candidate configuration changed an existing proxy unexpectedly",
                ));
            }
        }

        validate_runtime_config(&candidate).map_err(|error| {
            RuntimeError::new(
                "IMPORT_CANDIDATE_UNSUPPORTED",
                format!("candidate runtime configuration rejected: {}", error.code),
            )
        })?;
        let previous_generation = control.published.generation;
        let generation = previous_generation.checked_add(1).ok_or_else(|| {
            RuntimeError::new(
                "IMPORT_GENERATION_EXHAUSTED",
                "configuration generation cannot advance; previous snapshot retained",
            )
        })?;
        let egress = self.allocate_egress_policy(generation)?;
        let resolver = super::dns::build_dns_runtime_with_policy(
            &candidate,
            self.inner.dns_transport.clone(),
            egress.clone(),
        )
        .map_err(|error| {
            RuntimeError::new(
                "IMPORT_CANDIDATE_UNSUPPORTED",
                format!("candidate DNS configuration rejected: {}", error.code),
            )
        })?;
        for node in &report.nodes {
            let proxy = candidate.proxy_node(&node.name).ok_or_else(|| {
                RuntimeError::new(
                    "IMPORT_CANDIDATE_REJECTED",
                    "an imported node is absent from the parsed candidate",
                )
            })?;
            if !proxy.is_executable() || !protocol_matches(&node.protocol, proxy.protocol()) {
                return Err(RuntimeError::new(
                    "IMPORT_PROTOCOL_UNSUPPORTED",
                    "imported node is not executable in the parsed candidate",
                ));
            }
            if proxy
                .protocol()
                .tls()
                .is_some_and(|tls| tls.skip_cert_verify())
            {
                return Err(RuntimeError::new(
                    "IMPORT_UNSAFE_TLS_REJECTED",
                    "imported node attempted to disable certificate verification",
                ));
            }
            preflight_named(proxy, &self.inner.trust).map_err(upstream_preflight_rejected)?;
        }

        let selections = control.published.selections.clone();
        for (group, member) in &selections {
            validate_selection(&candidate, group, member, &self.inner.trust).map_err(|error| {
                RuntimeError::new(
                    "IMPORT_EXISTING_SELECTION_INVALID",
                    format!(
                        "an existing manual selection would become invalid ({}); import was not applied",
                        error.code
                    ),
                )
            })?;
        }

        let receipt = ImportApplyReceipt {
            previous_generation,
            generation,
            format: report.format.as_str(),
            base64_layers: report.base64_layers,
            inner_format: report.inner_format.as_ref().map(|format| format.as_str()),
            imported_nodes: report.nodes.len(),
            added_nodes,
            replaced_nodes,
            rejected_items: report.rejected.len(),
            preserved_selections: selections.len(),
        };
        // A publication is a new generation: validate all automatic groups
        // before touching the active snapshot, then replace (never merge)
        // health and load-balance state. Old probes are cancelled and cannot
        // commit into the new generation.
        let next_health = HealthRuntime::prepare(&candidate, &self.inner.trust, generation)
            .map_err(|error| {
                RuntimeError::new(
                    "IMPORT_CANDIDATE_UNSUPPORTED",
                    format!("candidate automatic group rejected: {}", error.code),
                )
            })?;
        let next_load_balance = Arc::new(LoadBalanceState::default());
        let health_tx = control
            .running
            .as_ref()
            .and_then(|running| running.health_tx.clone())
            .ok_or_else(|| {
                RuntimeError::new(
                    "IMPORT_NOT_RUNNING",
                    "automatic group scheduler is no longer active",
                )
            })?;
        if health_tx.is_closed() {
            return Err(RuntimeError::new(
                "IMPORT_NOT_RUNNING",
                "automatic group scheduler is no longer active",
            ));
        }
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
        health_tx
            .send((next_health.clone(), egress.clone(), Some(ready_rx)))
            .map_err(|_| {
                RuntimeError::new(
                    "IMPORT_NOT_RUNNING",
                    "automatic group scheduler is no longer active",
                )
            })?;
        self.activate_egress_policy(&egress, false)?;
        let _ = ready_tx.send(());
        if let Some(old_health) = control.published.health.take() {
            old_health.cancel();
        }
        let selection_revision = control.published.selection_revision;
        control.published = Published {
            config: Arc::new(candidate),
            selections,
            generation,
            selection_revision,
            resolver,
            health: Some(next_health),
            load_balance: Some(next_load_balance),
            egress,
        };
        Ok(receipt)
    }
}
