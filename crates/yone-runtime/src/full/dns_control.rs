//! Embedded control surface over the resolver cache already owned by the
//! published full-v2 snapshot. No second cache or DNS query path is added.

use std::sync::Arc;

use serde::Serialize;
use yone_dns::{CacheStats, Name, RecordType};

use super::FullEngine;

fn invalid_cache_host() -> crate::RuntimeError {
    crate::RuntimeError::new(
        "INVALID_DNS_HOST",
        "DNS cache invalidation requires a valid non-root ASCII lookup host without wildcard labels",
    )
}

pub(crate) fn validated_cache_invalidation_name(host: &str) -> Result<Name, crate::RuntimeError> {
    Name::parse_host(host).map_err(|_| invalid_cache_host())
}

fn invalid_cache_record_type() -> crate::RuntimeError {
    crate::RuntimeError::new(
        "INVALID_DNS_RECORD_TYPE",
        "DNS cache invalidation record_type must be exactly A or AAAA",
    )
}

fn validated_cache_record_type(raw: &str) -> Result<RecordType, crate::RuntimeError> {
    match raw {
        "A" => Ok(RecordType::A),
        "AAAA" => Ok(RecordType::AAAA),
        _ => Err(invalid_cache_record_type()),
    }
}

/// Validate the bounded type selector before the host, so malformed selectors
/// never reach the resolver or the profile check. Only the two address types
/// cached by the runtime are exposed; the wire module's wider type surface is
/// not a runtime contract.
pub(crate) fn validated_typed_cache_invalidation(
    host: &str,
    record_type: &str,
) -> Result<(Name, RecordType), crate::RuntimeError> {
    let record_type = validated_cache_record_type(record_type)?;
    let name = validated_cache_invalidation_name(host)?;
    Ok((name, record_type))
}

/// Desensitized telemetry for one live resolver/cache instance.
///
/// Counters are cumulative since that resolver was built, not across reloads
/// or restarts. The routing generation identifies the published snapshot, but
/// a new run after stop reuses that generation with a fresh resolver and fresh
/// counters. Only aggregate counts and the configured entry limit are exposed:
/// cached names, addresses, TTLs and policy rules are never included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FullDnsCacheSnapshot {
    /// Routing configuration generation that published the observed resolver.
    pub generation: u64,
    /// Live entries after removing expired records during this observation.
    pub entries: usize,
    /// Configured capacity of this resolver's cache, including when disabled.
    pub max_entries: usize,
    /// Positive and negative answers served from the cache.
    pub hits: u64,
    /// Enabled-cache lookups that found no live entry, including expired ones.
    pub misses: u64,
    /// Cache hits that returned a cached negative answer.
    pub negative_hits: u64,
    /// Positive and negative records accepted into the cache.
    pub insertions: u64,
    /// Live entries evicted to make room at the configured capacity.
    pub evictions: u64,
    /// Entries removed after expiry, lazily, during insertion, by a stats
    /// observation, or by an explicit expired-entry purge.
    pub expired: u64,
    /// Cache invalidation events, including explicit clears and exact-host,
    /// typed-host or subtree invalidations when no cached entry matched or
    /// the cache was disabled.
    pub invalidations: u64,
    /// Completions started before an invalidation that were refused on insertion.
    pub stale_fills_dropped: u64,
}

impl FullDnsCacheSnapshot {
    fn from_stats(generation: u64, stats: CacheStats) -> Self {
        Self {
            generation,
            entries: stats.entries,
            max_entries: stats.max_entries,
            hits: stats.hits,
            misses: stats.misses,
            negative_hits: stats.negative_hits,
            insertions: stats.insertions,
            evictions: stats.evictions,
            expired: stats.expired,
            invalidations: stats.invalidations,
            stale_fills_dropped: stats.stale_fills_dropped,
        }
    }
}

impl FullEngine {
    /// Read aggregate cache telemetry for the currently published resolver.
    ///
    /// Returns `None` before start, while stopped, when runtime DNS is
    /// disabled, and after a reload that disables it. A configured but disabled
    /// cache (`cache: false`) still has a resolver and reports zero activity.
    /// This never sends a DNS query or exposes cached names or addresses. Like
    /// the underlying resolver observation it opportunistically removes expired
    /// entries and accounts them in `expired`; it does not clear live entries,
    /// reset cumulative counters or advance the routing generation. The
    /// snapshot is coherent for the resolver selected here; a concurrent
    /// reload or stop may have replaced that published resolver before this
    /// call returns.
    pub fn dns_cache_stats(&self) -> Option<FullDnsCacheSnapshot> {
        let (generation, resolver) = {
            let control = self.inner.lock();
            let resolver = control.published.resolver.as_ref()?;
            (control.published.generation, Arc::clone(resolver))
        };
        // The cloned resolver stays valid even if reload or stop publishes a
        // replacement concurrently; this snapshot still describes that
        // resolver's generation and its own cache counters.
        Some(FullDnsCacheSnapshot::from_stats(
            generation,
            resolver.cache_stats(),
        ))
    }

    /// Explicitly remove every cached positive and negative answer from the
    /// resolver published at the time of this call.
    ///
    /// Returns `true` when a published resolver existed and its clear was
    /// invoked (including when its cache was disabled or already empty),
    /// otherwise `false` without affecting anything. A clear increments that
    /// resolver's `invalidations` counter and its internal cache epoch, so
    /// lookups already in flight cannot insert stale completions. It does not
    /// wait for in-flight lookups, send DNS traffic, advance the routing
    /// generation or change the published configuration, selections or health,
    /// reset client statistics, or rewrite answers already returned to a session. It is
    /// not a selective per-host or subtree invalidation, TTL override or
    /// cache-size change.
    pub fn clear_dns_cache(&self) -> bool {
        let resolver = {
            let control = self.inner.lock();
            control.published.resolver.clone()
        };
        let Some(resolver) = resolver else {
            return false;
        };
        resolver.clear_cache();
        true
    }

    /// Explicitly reclaim only already expired entries from the resolver
    /// published at the time of this call.
    ///
    /// Returns `None` when no resolver is published, matching
    /// [`Self::dns_cache_stats`]: before start, after stop, when runtime DNS is
    /// disabled, or after a reload that disables it. Returns `Some(removed)`
    /// when a resolver was selected, including `Some(0)` for an enabled cache
    /// with no expired entries and for a configured but disabled cache
    /// (`cache: false`). `removed` counts entries whose expiry instant was at
    /// or before this call's cache-lock observation and that were present at
    /// that point; it is a count of deletions, not proof that a hostname was
    /// ever queried.
    ///
    /// Only expired positive and negative entries are removed, and each
    /// removal is added to the resolver's cumulative `expired` counter. Live
    /// entries, including unexpired negative answers, stay cached. Unlike
    /// [`Self::clear_dns_cache`] and the invalidation methods, this does not
    /// increment `invalidations`, advance the resolver's internal cache epoch
    /// or cause completions already in flight to be refused as stale fills.
    /// It neither cancels nor awaits those completions; an expired entry can
    /// be repopulated by a subsequent lookup or an in-flight completion under
    /// the unchanged epoch. TTL clamping, capacity, configuration, routing
    /// generation, selections, health, trust and client statistics are not
    /// changed. No DNS query is sent and answers already returned to sessions
    /// are not rewritten. A concurrent reload or stop may replace the
    /// selected resolver before this call returns; this operation applies only
    /// to the cloned resolver selected here.
    pub fn purge_expired_dns_cache(&self) -> Option<usize> {
        let resolver = {
            let control = self.inner.lock();
            control.published.resolver.clone()
        };
        resolver.map(|resolver| resolver.purge_expired())
    }

    /// Selectively remove cached answers stored under one exact lookup host
    /// from the resolver published at the time of this call.
    ///
    /// `host` is validated and canonicalized with `yone_dns::Name::parse_host`:
    /// ASCII case and one optional trailing dot do not distinguish entries.
    /// Invalid, root or wildcard names return a fixed-code `INVALID_DNS_HOST`
    /// error without echoing the input or touching a resolver. Positive and
    /// negative answers for that exact host are removed; cached subdomains,
    /// other hosts, hosts tables and nameserver policy remain in place.
    ///
    /// Returns `Ok(true)` when a published resolver existed and invalidation
    /// was invoked, including when its cache was disabled, the host was absent
    /// or its answer had already expired. `Ok(false)` means no resolver was
    /// published. Like a clear, invalidation increments `invalidations` and
    /// advances that resolver's internal cache epoch even if no entry existed.
    /// Completions already in flight for any host therefore cannot be inserted
    /// when they finish and are accounted as `stale_fills_dropped`; they are
    /// not cancelled or awaited. Existing cached answers for other hosts stay
    /// untouched. This sends no DNS traffic, does not advance the routing
    /// generation or change configuration, selections or health, reset client
    /// statistics, or rewrite answers already returned to a session. It does
    /// not prove that the host was cached, purge an upstream cache, alter TTLs
    /// or capacity, or remove its descendants. Use [`Self::invalidate_dns_subtree`]
    /// when the apex and its subdomains should be removed together.
    pub fn invalidate_dns_host(&self, host: &str) -> Result<bool, crate::RuntimeError> {
        let name = validated_cache_invalidation_name(host)?;
        let resolver = {
            let control = self.inner.lock();
            control.published.resolver.clone()
        };
        let Some(resolver) = resolver else {
            return Ok(false);
        };
        resolver
            .invalidate(name.as_str())
            .map(|()| true)
            .map_err(|_| invalid_cache_host())
    }

    /// Selectively remove cached answers for one lookup-host subtree from
    /// the resolver published at the time of this call.
    ///
    /// `apex` uses the same bounded syntax as [`Self::invalidate_dns_host`]:
    /// it is validated and canonicalized with `yone_dns::Name::parse_host`,
    /// so ASCII case and one optional trailing dot do not distinguish names.
    /// Invalid, root or wildcard names return the fixed-code
    /// `INVALID_DNS_HOST` error without echoing the input or touching a
    /// resolver. The apex itself and all descendant names with a dot at the
    /// label boundary are removed, including cached positive and negative
    /// entries. Parent, sibling, unrelated, and lookalike names without that
    /// dotted suffix remain cached. A host written with a leading `*.` is
    /// rejected rather than interpreted as a pattern.
    ///
    /// Returns `Ok(true)` when a published resolver existed and subtree
    /// invalidation was invoked, including when the apex or any descendant
    /// was absent or expired, or when the cache was disabled. `Ok(false)`
    /// means no resolver was published. The whole subtree removal increments
    /// `invalidations` once and advances the resolver's internal cache epoch
    /// once, even if nothing matched. Completions already in flight for any
    /// host cannot be inserted when they finish and are accounted as
    /// `stale_fills_dropped`; they are not cancelled or awaited and the
    /// requester may still receive that answer. Existing cached entries
    /// outside the subtree stay untouched. This does not prove a name was
    /// cached, send DNS traffic, advance the routing generation, change
    /// published configuration, hosts tables or nameserver policy, change
    /// selections, health, TTLs or capacity, reset client statistics, purge
    /// an upstream cache, or rewrite answers already returned to a session.
    /// It does not affect other resolver generations or expose wildcard
    /// expansion as a routing or lookup feature.
    pub fn invalidate_dns_subtree(&self, apex: &str) -> Result<bool, crate::RuntimeError> {
        let name = validated_cache_invalidation_name(apex)?;
        let resolver = {
            let control = self.inner.lock();
            control.published.resolver.clone()
        };
        let Some(resolver) = resolver else {
            return Ok(false);
        };
        resolver
            .invalidate_subtree(name.as_str())
            .map(|()| true)
            .map_err(|_| invalid_cache_host())
    }

    /// Selectively remove cached answers of one address type for one exact
    /// lookup host in the resolver published at the time of this call.
    ///
    /// `record_type` must be exactly `A` or `AAAA`; the selector is validated
    /// before `host`. An unsupported selector returns the fixed-code
    /// `INVALID_DNS_RECORD_TYPE` error. `host` follows
    /// [`Self::invalidate_dns_host`]: ASCII case and one optional trailing dot
    /// are canonicalized; root, wildcard and malformed names return the fixed
    /// `INVALID_DNS_HOST` error. Neither error echoes the input or changes a
    /// resolver. Only positive and negative cache entries for that exact host
    /// and that one type are removed. The other address type for the same
    /// host, every other name and all descendants remain cached. Lowercase or
    /// padded selectors, other record types and aliases are rejected rather
    /// than normalized.
    ///
    /// Returns `Ok(true)` when a published resolver existed and the typed
    /// invalidation was invoked, including when the entry was absent or had
    /// expired, the cache was disabled, or only the other type was cached.
    /// `Ok(false)` means no resolver was published. Each invocation increments
    /// `invalidations` once and advances the shared cache epoch even when no
    /// entry matched. Completions already in flight for any host or type
    /// cannot be inserted afterward and count as `stale_fills_dropped`; they
    /// are not cancelled or awaited and their requester may still receive
    /// that answer. This does not prove an entry existed, send DNS traffic,
    /// wait for or cancel lookups, advance the routing generation, alter
    /// configuration, trust, selections, health, TTLs or capacity, reset
    /// client statistics, purge an upstream cache, or rewrite answers already
    /// returned to a session. It is narrower than exact-host invalidation;
    /// the aggregate clear and subtree operations are separate contracts.
    pub fn invalidate_dns_host_type(
        &self,
        host: &str,
        record_type: &str,
    ) -> Result<bool, crate::RuntimeError> {
        let (name, record_type) = validated_typed_cache_invalidation(host, record_type)?;
        let resolver = {
            let control = self.inner.lock();
            control.published.resolver.clone()
        };
        let Some(resolver) = resolver else {
            return Ok(false);
        };
        resolver
            .invalidate_type(name.as_str(), record_type)
            .map(|()| true)
            .map_err(|_| invalid_cache_host())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn snapshot_copies_every_counter_and_serializes_only_aggregate_fields() {
        let stats = CacheStats {
            entries: 2,
            max_entries: 7,
            hits: 11,
            misses: 13,
            negative_hits: 17,
            insertions: 19,
            evictions: 23,
            expired: 29,
            invalidations: 31,
            stale_fills_dropped: 37,
        };
        let snapshot = FullDnsCacheSnapshot::from_stats(41, stats);
        assert_eq!(
            serde_json::to_value(snapshot).unwrap(),
            json!({
                "generation": 41,
                "entries": 2,
                "max_entries": 7,
                "hits": 11,
                "misses": 13,
                "negative_hits": 17,
                "insertions": 19,
                "evictions": 23,
                "expired": 29,
                "invalidations": 31,
                "stale_fills_dropped": 37
            })
        );
    }
}
