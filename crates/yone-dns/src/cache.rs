//! Bounded TTL-aware cache for positive and negative DNS answers.

use std::collections::HashMap;
use std::sync::Mutex;

use tokio::time::Instant;

use crate::error::DnsError;
use crate::wire::{Name, RData, RecordClass, RecordType, ResourceRecord, ResponseCode};

/// Cache key: canonical owner name and query type.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CacheKey {
    pub name: Name,
    pub record_type: RecordType,
}

impl CacheKey {
    pub fn new(name: Name, record_type: RecordType) -> Self {
        Self { name, record_type }
    }
}

/// Cache policy bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheConfig {
    pub max_entries: usize,
    pub min_ttl: u32,
    pub max_ttl: u32,
    pub negative_ttl: u32,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: 1024,
            min_ttl: 0,
            max_ttl: 86_400,
            negative_ttl: 60,
        }
    }
}

impl CacheConfig {
    pub fn validate(&self) -> Result<(), DnsError> {
        if self.max_entries == 0 {
            return Err(DnsError::Config("cache max_entries must be positive"));
        }
        if self.max_ttl == 0 {
            return Err(DnsError::Config("cache max_ttl must be positive"));
        }
        if self.min_ttl > self.max_ttl {
            return Err(DnsError::Config("cache min_ttl must not exceed max_ttl"));
        }
        if self.negative_ttl == 0 {
            return Err(DnsError::Config("cache negative_ttl must be positive"));
        }
        Ok(())
    }
}

/// Cache telemetry. All counters are cumulative except entries/limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub entries: usize,
    pub max_entries: usize,
    pub hits: u64,
    pub misses: u64,
    pub negative_hits: u64,
    pub insertions: u64,
    pub evictions: u64,
    pub expired: u64,
    pub invalidations: u64,
    pub stale_fills_dropped: u64,
}

#[derive(Clone)]
struct Entry {
    answers: Vec<ResourceRecord>,
    rcode: ResponseCode,
    negative: bool,
    expires_at: Instant,
    last_access: u64,
}

struct State {
    entries: HashMap<CacheKey, Entry>,
    tick: u64,
    generation: u64,
    hits: u64,
    misses: u64,
    negative_hits: u64,
    insertions: u64,
    evictions: u64,
    expired: u64,
    invalidations: u64,
    stale_fills_dropped: u64,
}

/// Result of attempting to store a response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InsertOutcome {
    Stored,
    SkippedZeroTtl,
    SkippedStale,
}

pub(crate) struct CacheHit {
    pub answers: Vec<ResourceRecord>,
    pub rcode: ResponseCode,
    pub negative: bool,
}

/// Interior-mutable cache shared by resolver clones (resolver itself is not Clone).
pub(crate) struct Cache {
    config: CacheConfig,
    state: Mutex<State>,
}

impl Cache {
    pub(crate) fn new(config: CacheConfig) -> Result<Self, DnsError> {
        config.validate()?;
        Ok(Self {
            config,
            state: Mutex::new(State {
                entries: HashMap::new(),
                tick: 0,
                generation: 0,
                hits: 0,
                misses: 0,
                negative_hits: 0,
                insertions: 0,
                evictions: 0,
                expired: 0,
                invalidations: 0,
                stale_fills_dropped: 0,
            }),
        })
    }

    pub(crate) fn config(&self) -> CacheConfig {
        self.config
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.lock().generation
    }

    /// Starts a new cache generation before an explicit injection so upstream
    /// fills that began earlier cannot overwrite the injected entry.
    pub(crate) fn begin_injection(&self) -> u64 {
        let mut state = self.lock();
        state.generation = state.generation.wrapping_add(1);
        state.generation
    }

    pub(crate) fn clamp_ttl(&self, ttl: u32) -> u32 {
        ttl.clamp(self.config.min_ttl, self.config.max_ttl)
    }

    pub(crate) fn get(&self, key: &CacheKey) -> Option<CacheHit> {
        let now = Instant::now();
        let mut state = self.lock();
        let expired = state
            .entries
            .get(key)
            .is_some_and(|entry| entry.expires_at <= now);
        if expired {
            state.entries.remove(key);
            state.expired += 1;
        }
        if !state.entries.contains_key(key) {
            state.misses += 1;
            return None;
        }
        state.tick += 1;
        let tick = state.tick;
        let entry = state.entries.get_mut(key).expect("cache key checked above");
        let remaining_duration = entry.expires_at.saturating_duration_since(now);
        // A live entry reports at least one second: floor would expose TTL 0
        // for a still-valid min_ttl=1 entry and make callers treat it as stale.
        let remaining = remaining_duration
            .as_secs()
            .saturating_add(u64::from(remaining_duration.subsec_nanos() != 0))
            .min(u64::from(u32::MAX)) as u32;
        entry.last_access = tick;
        let negative = entry.negative;
        let rcode = entry.rcode;
        let mut answers = entry.answers.clone();
        state.hits += 1;
        if negative {
            state.negative_hits += 1;
        }
        for record in &mut answers {
            record.ttl = remaining;
        }
        Some(CacheHit {
            answers,
            rcode,
            negative,
        })
    }

    pub(crate) fn insert(
        &self,
        key: CacheKey,
        answers: Vec<ResourceRecord>,
        rcode: ResponseCode,
        negative: bool,
        ttl: u32,
        observed_generation: u64,
    ) -> InsertOutcome {
        let now = Instant::now();
        let mut state = self.lock();
        if state.generation != observed_generation {
            state.stale_fills_dropped += 1;
            return InsertOutcome::SkippedStale;
        }
        let effective = self.clamp_ttl(ttl);
        if effective == 0 {
            return InsertOutcome::SkippedZeroTtl;
        }
        // Opportunistic expiry keeps capacity available for fresh records.
        let before = state.entries.len();
        state.entries.retain(|_, entry| entry.expires_at > now);
        state.expired += (before - state.entries.len()) as u64;

        if !state.entries.contains_key(&key) && state.entries.len() >= self.config.max_entries {
            if let Some(victim) = state
                .entries
                .iter()
                .min_by_key(|(candidate, entry)| (entry.last_access, *candidate))
                .map(|(candidate, _)| candidate.clone())
            {
                state.entries.remove(&victim);
                state.evictions += 1;
            }
        }
        state.tick += 1;
        let tick = state.tick;
        // Answers are returned live at their original TTLs; cache hits expose
        // remaining lifetime computed from the clamped insertion deadline.
        state.entries.insert(
            key,
            Entry {
                answers,
                rcode,
                negative,
                expires_at: now + std::time::Duration::from_secs(u64::from(effective)),
                last_access: tick,
            },
        );
        state.insertions += 1;
        InsertOutcome::Stored
    }

    fn purge_locked(state: &mut State, now: Instant) -> usize {
        let before = state.entries.len();
        state.entries.retain(|_, entry| entry.expires_at > now);
        let removed = before - state.entries.len();
        state.expired += removed as u64;
        removed
    }

    pub(crate) fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let mut state = self.lock();
        Self::purge_locked(&mut state, now)
    }

    pub(crate) fn invalidate_name(&self, name: &Name) {
        let mut state = self.lock();
        state.entries.retain(|key, _| &key.name != name);
        state.generation = state.generation.wrapping_add(1);
        state.invalidations += 1;
    }

    pub(crate) fn invalidate_type(&self, name: &Name, record_type: RecordType) {
        let mut state = self.lock();
        state
            .entries
            .retain(|key, _| !(&key.name == name && key.record_type == record_type));
        state.generation = state.generation.wrapping_add(1);
        state.invalidations += 1;
    }

    /// Removes every positive and negative entry whose name is `apex` itself or
    /// a proper subdomain of it at label boundaries. Sibling, parent, and
    /// lookalike names are retained. The cache advances one epoch and counts
    /// one invalidation for the whole subtree, even if no entry matched.
    pub(crate) fn invalidate_subtree(&self, apex: &Name) {
        let mut state = self.lock();
        state
            .entries
            .retain(|key, _| !key.name.is_subdomain_of(apex));
        state.generation = state.generation.wrapping_add(1);
        state.invalidations += 1;
    }

    pub(crate) fn clear(&self) {
        let mut state = self.lock();
        state.entries.clear();
        state.generation = state.generation.wrapping_add(1);
        state.invalidations += 1;
    }

    pub(crate) fn stats(&self) -> CacheStats {
        let now = Instant::now();
        let mut state = self.lock();
        Self::purge_locked(&mut state, now);
        CacheStats {
            entries: state.entries.len(),
            max_entries: self.config.max_entries,
            hits: state.hits,
            misses: state.misses,
            negative_hits: state.negative_hits,
            insertions: state.insertions,
            evictions: state.evictions,
            expired: state.expired,
            invalidations: state.invalidations,
            stale_fills_dropped: state.stale_fills_dropped,
        }
    }
}

/// Builds a class-IN resource record for cache injection.
pub(crate) fn address_record(name: &Name, address: std::net::IpAddr, ttl: u32) -> ResourceRecord {
    match address {
        std::net::IpAddr::V4(v4) => ResourceRecord {
            name: name.clone(),
            record_type: RecordType::A,
            class: RecordClass::IN,
            ttl,
            rdata: RData::A(v4),
        },
        std::net::IpAddr::V6(v6) => ResourceRecord {
            name: name.clone(),
            record_type: RecordType::AAAA,
            class: RecordClass::IN,
            ttl,
            rdata: RData::AAAA(v6),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    fn key(name: &str, rtype: RecordType) -> CacheKey {
        CacheKey::new(Name::parse(name).unwrap(), rtype)
    }

    fn answers(ip: &str) -> Vec<ResourceRecord> {
        let address: IpAddr = ip.parse().unwrap();
        vec![address_record(
            &Name::parse("example.test").unwrap(),
            address,
            30,
        )]
    }

    fn cache(max_entries: usize) -> Cache {
        Cache::new(CacheConfig {
            max_entries,
            min_ttl: 0,
            max_ttl: 100,
            negative_ttl: 30,
        })
        .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn positive_ttl_counts_down_and_expires() {
        let cache = cache(8);
        let generation = cache.generation();
        let k = key("example.test", RecordType::A);
        assert_eq!(
            cache.insert(
                k.clone(),
                answers("192.0.2.1"),
                ResponseCode::NoError,
                false,
                10,
                generation
            ),
            InsertOutcome::Stored
        );
        let hit = cache.get(&k).unwrap();
        assert!(!hit.negative);
        assert_eq!(hit.answers[0].ttl, 10);
        assert_eq!(hit.answers[0].rdata, RData::A(Ipv4Addr::new(192, 0, 2, 1)));
        tokio::time::advance(Duration::from_secs(4)).await;
        let hit = cache.get(&k).unwrap();
        assert_eq!(hit.answers[0].ttl, 6);
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(cache.get(&k).is_none());
        let stats = cache.stats();
        assert_eq!(stats.hits, 2);
        assert_eq!(stats.misses, 1);
        assert_eq!(stats.expired, 1);
        assert_eq!(stats.entries, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn ttl_bounds_and_negative_cache() {
        let cache = Cache::new(CacheConfig {
            max_entries: 8,
            min_ttl: 5,
            max_ttl: 20,
            negative_ttl: 13,
        })
        .unwrap();
        let generation = cache.generation();
        let k = key("low.test", RecordType::A);
        cache.insert(
            k.clone(),
            answers("192.0.2.2"),
            ResponseCode::NoError,
            false,
            1,
            generation,
        );
        assert_eq!(cache.get(&k).unwrap().answers[0].ttl, 5);
        let high = key("high.test", RecordType::A);
        cache.insert(
            high.clone(),
            answers("192.0.2.3"),
            ResponseCode::NoError,
            false,
            999,
            generation,
        );
        assert_eq!(cache.get(&high).unwrap().answers[0].ttl, 20);
        let negative = key("missing.test", RecordType::AAAA);
        assert_eq!(
            cache.insert(
                negative.clone(),
                Vec::new(),
                ResponseCode::NxDomain,
                true,
                7,
                generation
            ),
            InsertOutcome::Stored
        );
        let hit = cache.get(&negative).unwrap();
        assert!(hit.negative);
        assert_eq!(hit.rcode, ResponseCode::NxDomain);
        assert_eq!(hit.answers.len(), 0);
        assert_eq!(cache.stats().negative_hits, 1);
        tokio::time::advance(Duration::from_secs(7)).await;
        assert!(cache.get(&negative).is_none());
        assert_eq!(
            cache.insert(
                key("zero.test", RecordType::A),
                answers("192.0.2.4"),
                ResponseCode::NoError,
                false,
                0,
                generation
            ),
            InsertOutcome::Stored
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        let stats = cache.stats();
        assert_eq!(stats.entries, 2);
        assert_eq!(stats.negative_hits, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn lru_eviction_uses_recent_hits() {
        let cache = cache(2);
        let generation = cache.generation();
        let a = key("a.test", RecordType::A);
        let b = key("b.test", RecordType::A);
        let c = key("c.test", RecordType::A);
        cache.insert(
            a.clone(),
            answers("192.0.2.1"),
            ResponseCode::NoError,
            false,
            30,
            generation,
        );
        cache.insert(
            b.clone(),
            answers("192.0.2.2"),
            ResponseCode::NoError,
            false,
            30,
            generation,
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(cache.get(&a).is_some());
        tokio::time::advance(Duration::from_secs(1)).await;
        cache.insert(
            c.clone(),
            answers("192.0.2.3"),
            ResponseCode::NoError,
            false,
            30,
            generation,
        );
        let stats = cache.stats();
        assert_eq!(stats.entries, 2);
        assert_eq!(stats.evictions, 1);
        assert!(cache.get(&a).is_some());
        assert!(cache.get(&b).is_none());
        assert!(cache.get(&c).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn invalidation_generation_drops_inflight_fills() {
        let cache = cache(4);
        let generation = cache.generation();
        let k = key("race.test", RecordType::A);
        cache.insert(
            k.clone(),
            answers("192.0.2.9"),
            ResponseCode::NoError,
            false,
            30,
            generation,
        );
        cache.invalidate_type(&Name::parse("race.test").unwrap(), RecordType::A);
        assert!(cache.get(&k).is_none());
        assert_eq!(
            cache.insert(
                k.clone(),
                answers("192.0.2.10"),
                ResponseCode::NoError,
                false,
                30,
                generation
            ),
            InsertOutcome::SkippedStale
        );
        assert!(cache.get(&k).is_none());
        let stats = cache.stats();
        assert_eq!(stats.stale_fills_dropped, 1);
        assert_eq!(stats.invalidations, 1);

        let generation = cache.generation();
        let name = Name::parse("race.test").unwrap();
        let a = key("race.test", RecordType::A);
        let aaaa = key("race.test", RecordType::AAAA);
        cache.insert(
            a.clone(),
            answers("192.0.2.11"),
            ResponseCode::NoError,
            false,
            30,
            generation,
        );
        cache.insert(
            aaaa.clone(),
            Vec::new(),
            ResponseCode::NoError,
            false,
            30,
            generation,
        );
        cache.invalidate_type(&name, RecordType::AAAA);
        assert!(cache.get(&a).is_some());
        assert!(cache.get(&aaaa).is_none());
        cache.invalidate_name(&name);
        assert!(cache.get(&a).is_none());
        cache.insert(
            a.clone(),
            answers("192.0.2.12"),
            ResponseCode::NoError,
            false,
            30,
            cache.generation(),
        );
        cache.clear();
        assert_eq!(cache.stats().entries, 0);
        assert!(cache.get(&a).is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn purge_expired_and_validation() {
        let cache = cache(4);
        let generation = cache.generation();
        cache.insert(
            key("x.test", RecordType::A),
            answers("192.0.2.1"),
            ResponseCode::NoError,
            false,
            3,
            generation,
        );
        cache.insert(
            key("y.test", RecordType::A),
            answers("192.0.2.2"),
            ResponseCode::NoError,
            false,
            9,
            generation,
        );
        // Both positive and negative entries follow the same expiry rule; a
        // due negative entry is reclaimed while a live one remains usable.
        let due_negative = key("due-negative.test", RecordType::AAAA);
        let live_negative = key("live-negative.test", RecordType::AAAA);
        assert_eq!(
            cache.insert(
                due_negative.clone(),
                Vec::new(),
                ResponseCode::NxDomain,
                true,
                2,
                generation,
            ),
            InsertOutcome::Stored
        );
        assert_eq!(
            cache.insert(
                live_negative.clone(),
                Vec::new(),
                ResponseCode::NoError,
                true,
                20,
                generation,
            ),
            InsertOutcome::Stored
        );
        tokio::time::advance(Duration::from_secs(4)).await;
        assert_eq!(cache.purge_expired(), 2);
        assert_eq!(cache.purge_expired(), 0);
        // Reclaiming expired entries does not advance the epoch: a fill
        // admitted before the purge can still commit with its old epoch, and
        // the expired entry itself is simply gone.
        assert_eq!(cache.generation(), generation);
        assert!(cache.get(&key("x.test", RecordType::A)).is_none());
        assert!(cache.get(&key("y.test", RecordType::A)).is_some());
        assert!(cache.get(&due_negative).is_none());
        let live_negative_hit = cache.get(&live_negative).unwrap();
        assert!(live_negative_hit.negative);
        assert_eq!(live_negative_hit.rcode, ResponseCode::NoError);
        assert_eq!(
            cache.insert(
                key("late.test", RecordType::A),
                answers("192.0.2.3"),
                ResponseCode::NoError,
                false,
                9,
                generation
            ),
            InsertOutcome::Stored
        );
        let stats = cache.stats();
        assert_eq!(stats.entries, 3);
        assert_eq!(stats.expired, 2);
        assert_eq!(stats.negative_hits, 1);
        assert_eq!(stats.invalidations, 0);
        assert_eq!(stats.stale_fills_dropped, 0);
        assert_eq!(cache.clamp_ttl(0), 0);
        assert_eq!(cache.clamp_ttl(500), 100);
        assert!(CacheConfig {
            max_entries: 0,
            ..CacheConfig::default()
        }
        .validate()
        .is_err());
        assert!(CacheConfig {
            min_ttl: 10,
            max_ttl: 5,
            ..CacheConfig::default()
        }
        .validate()
        .is_err());
        assert!(CacheConfig {
            max_ttl: 0,
            ..CacheConfig::default()
        }
        .validate()
        .is_err());
        assert!(CacheConfig {
            negative_ttl: 0,
            ..CacheConfig::default()
        }
        .validate()
        .is_err());
    }
}
