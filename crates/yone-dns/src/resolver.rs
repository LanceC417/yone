//! Asynchronous caching stub resolver with policies, fallback, and singleflight.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use tokio::sync::watch;

use crate::cache::{address_record, Cache, CacheConfig, CacheKey, CacheStats, InsertOutcome};
use crate::config::{DnsConfig, NameServer};
use crate::error::{DnsError, TransportError};
use crate::fake_ip::FakeIpPool;
use crate::transport::{DnsTransport, NetworkTransport, TransportContext};
use crate::wire::{
    decode_message, encode_message, DnsMessage, Edns, Name, RData, RecordClass, RecordType,
    ResourceRecord, ResponseCode,
};

/// Successful lookup result. Negative answers are reported as
/// DnsError::Negative and are never silently returned as empty success.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    /// Records of the requested type at the queried name or its CNAME target.
    pub records: Vec<ResourceRecord>,
    /// NoError for a positive lookup.
    pub rcode: ResponseCode,
    /// True when the answer came from the local cache.
    pub from_cache: bool,
}

enum WireAnswer {
    Positive {
        records: Vec<ResourceRecord>,
        ttl: u32,
    },
    Negative {
        rcode: ResponseCode,
        ttl: u32,
    },
}

type FlightResult = Result<Lookup, DnsError>;
type FlightSender = Arc<watch::Sender<Option<FlightResult>>>;

/// Production DNS resolver. Construct with DnsResolver::new for the built-in
/// strict network transport or DnsResolver::with_transport for testing,
/// routing, or an embedding-specific transport.
pub struct DnsResolver {
    config: DnsConfig,
    transport: Arc<dyn DnsTransport>,
    cache: Cache,
    fake_ip: Option<FakeIpPool>,
    flights: Mutex<HashMap<CacheKey, FlightSender>>,
}

struct FlightGuard<'a> {
    resolver: &'a DnsResolver,
    key: CacheKey,
    armed: bool,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut flights = match self.resolver.flights.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            flights.remove(&self.key);
        }
    }
}

impl std::fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsResolver")
            .field("config", &self.config)
            .field("cache", &self.cache_stats())
            .finish_non_exhaustive()
    }
}

impl DnsResolver {
    /// Builds a resolver with the built-in UDP/TCP/DoT/DoH transport.
    pub fn new(config: DnsConfig) -> Result<Self, DnsError> {
        let transport = NetworkTransport::new(&config)?;
        Self::with_transport(config, Arc::new(transport))
    }

    /// Builds a resolver using a caller-supplied transport. If respect_rules is
    /// enabled, the transport receives that flag and must implement routing or
    /// return TransportError::RoutingUnavailable.
    pub fn with_transport(
        config: DnsConfig,
        transport: Arc<dyn DnsTransport>,
    ) -> Result<Self, DnsError> {
        config.validate()?;
        let cache = Cache::new(config.cache)?;
        let fake_ip = match config.fake_ip {
            Some(fake_config) => Some(FakeIpPool::with_capacity(
                fake_config,
                config.fake_ip_capacity,
            )?),
            None => None,
        };
        Ok(Self {
            config,
            transport,
            cache,
            fake_ip,
            flights: Mutex::new(HashMap::new()),
        })
    }

    pub fn config(&self) -> &DnsConfig {
        &self.config
    }

    /// Resolves A and AAAA records concurrently and merges IPv4 then IPv6
    /// addresses. IP literals are returned directly. Hosts entries take
    /// priority over policy, cache, and upstream DNS. If at least one address
    /// family succeeds, its addresses are returned even if the other failed.
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, DnsError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !self.config.ipv6 && ip.is_ipv6() {
                return Err(DnsError::NoRecords);
            }
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let name = Name::parse_host(host).map_err(DnsError::InvalidName)?;
        if let Some(addresses) = self.config.hosts_for(&name) {
            let sockets: Vec<SocketAddr> = addresses
                .iter()
                .filter(|ip| self.config.ipv6 || ip.is_ipv4())
                .map(|ip| SocketAddr::new(*ip, port))
                .collect();
            if sockets.is_empty() {
                return Err(DnsError::NoRecords);
            }
            return Ok(sockets);
        }
        if !self.config.ipv6 {
            let lookup = self.lookup_canonical(&name, RecordType::A).await?;
            let sockets: Vec<SocketAddr> = lookup
                .records
                .into_iter()
                .filter_map(|record| match record.rdata {
                    RData::A(ip) if record.class == RecordClass::IN => {
                        Some(SocketAddr::new(IpAddr::V4(ip), port))
                    }
                    _ => None,
                })
                .collect();
            return if sockets.is_empty() {
                Err(DnsError::NoRecords)
            } else {
                Ok(sockets)
            };
        }
        let (v4, v6) = tokio::join!(
            self.lookup_canonical(&name, RecordType::A),
            self.lookup_canonical(&name, RecordType::AAAA)
        );
        let mut sockets = Vec::new();
        let mut errors = Vec::new();
        for result in [v4, v6] {
            match result {
                Ok(lookup) => {
                    for record in lookup.records {
                        match record.rdata {
                            RData::A(ip) => sockets.push(SocketAddr::new(IpAddr::V4(ip), port)),
                            RData::AAAA(ip) => sockets.push(SocketAddr::new(IpAddr::V6(ip), port)),
                            _ => {}
                        }
                    }
                }
                Err(error) => errors.push(error),
            }
        }
        if !sockets.is_empty() {
            return Ok(sockets);
        }
        // Preserve hard failures (transport, protocol, server failure) over
        // soft negative answers, and give NXDOMAIN priority over NODATA.
        if let Some(hard) = errors
            .iter()
            .find(|error| !matches!(error, DnsError::Negative(_) | DnsError::NoRecords))
        {
            return Err(hard.clone());
        }
        if errors
            .iter()
            .any(|error| matches!(error, DnsError::Negative(ResponseCode::NxDomain)))
        {
            return Err(DnsError::Negative(ResponseCode::NxDomain));
        }
        Err(DnsError::NoRecords)
    }

    /// Looks up one record type for a host name. Hosts entries are honored for
    /// A and AAAA and bypass cache/upstream. CNAME chains inside one upstream
    /// response are followed up to config.max_cname_depth; cross-response
    /// chasing is not performed.
    pub async fn lookup(&self, host: &str, record_type: RecordType) -> Result<Lookup, DnsError> {
        let name = Name::parse_host(host).map_err(DnsError::InvalidName)?;
        if !self.config.ipv6 && record_type == RecordType::AAAA {
            return Err(DnsError::NoRecords);
        }
        let mut lookup = self.lookup_canonical(&name, record_type).await?;
        if !self.config.ipv6 {
            lookup
                .records
                .retain(|record| !matches!(record.rdata, RData::AAAA(_)));
            if lookup.records.is_empty() {
                return Err(DnsError::NoRecords);
            }
        }
        Ok(lookup)
    }

    async fn lookup_canonical(
        &self,
        name: &Name,
        record_type: RecordType,
    ) -> Result<Lookup, DnsError> {
        if matches!(record_type, RecordType::OPT | RecordType::ANY) {
            return Err(DnsError::InvalidInput(
                "lookup requires a concrete DNS record type",
            ));
        }
        if !self.config.ipv6 && record_type == RecordType::AAAA {
            return Err(DnsError::NoRecords);
        }
        if let Some(addresses) = self.config.hosts_for(name) {
            if matches!(record_type, RecordType::A | RecordType::AAAA) {
                let records: Vec<ResourceRecord> = addresses
                    .iter()
                    .filter(|ip| self.config.ipv6 || ip.is_ipv4())
                    .map(|ip| address_record(name, *ip, 0))
                    .filter(|record| record.record_type == record_type)
                    .collect();
                if records.is_empty() {
                    return Err(DnsError::NoRecords);
                }
                return Ok(Lookup {
                    records,
                    rcode: ResponseCode::NoError,
                    from_cache: false,
                });
            }
        }
        let key = CacheKey::new(name.clone(), record_type);
        if self.config.cache_enabled {
            if let Some(hit) = self.cache.get(&key) {
                if hit.negative {
                    return Err(DnsError::Negative(hit.rcode));
                }
                let mut records = hit.answers;
                if !self.config.ipv6 {
                    records.retain(|record| !matches!(record.rdata, RData::AAAA(_)));
                    if records.is_empty() {
                        return Err(DnsError::NoRecords);
                    }
                }
                return Ok(Lookup {
                    records,
                    rcode: hit.rcode,
                    from_cache: true,
                });
            }
        }

        enum Role {
            Leader,
            Follower(watch::Receiver<Option<FlightResult>>),
        }
        let role = {
            let mut flights = match self.flights.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(sender) = flights.get(&key) {
                Role::Follower(sender.subscribe())
            } else {
                let (sender, _) = watch::channel(None);
                flights.insert(key.clone(), Arc::new(sender));
                Role::Leader
            }
        };
        match role {
            Role::Leader => {
                let mut guard = FlightGuard {
                    resolver: self,
                    key: key.clone(),
                    armed: true,
                };
                let result = self.query_uncached(&key).await;
                let sender = {
                    let mut flights = match self.flights.lock() {
                        Ok(guard) => guard,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    flights.remove(&key)
                };
                guard.armed = false;
                if let Some(sender) = sender {
                    sender.send_replace(Some(result.clone()));
                }
                result
            }
            Role::Follower(mut receiver) => loop {
                if let Some(result) = receiver.borrow().clone() {
                    return result;
                }
                if receiver.changed().await.is_err() {
                    return Err(DnsError::Protocol("in-flight DNS lookup was cancelled"));
                }
            },
        }
    }

    async fn query_uncached(&self, key: &CacheKey) -> Result<Lookup, DnsError> {
        let observed_generation = self.cache.generation();
        let primary_servers = self.config.nameservers_for(&key.name);
        let mut last_error: Option<DnsError> = None;
        for server in &primary_servers {
            match self.attempt(server, key).await {
                Ok(WireAnswer::Positive { records, ttl }) => {
                    return Ok(self.store_positive(key, records, ttl, observed_generation));
                }
                Ok(WireAnswer::Negative { rcode, ttl }) => {
                    let trigger = match rcode {
                        ResponseCode::NxDomain => self.config.fallback_filter.on_nxdomain,
                        ResponseCode::NoError => self.config.fallback_filter.on_empty,
                        _ => false,
                    };
                    if trigger && !self.config.fallback.is_empty() {
                        return self.query_fallback(key, observed_generation).await;
                    }
                    self.store_negative(key, rcode, ttl, observed_generation);
                    return Err(DnsError::Negative(rcode));
                }
                Err(error) => last_error = Some(error),
            }
        }
        let primary_error = last_error.unwrap_or(DnsError::NoRecords);
        let allow_fallback = !self.config.fallback.is_empty()
            && match &primary_error {
                DnsError::Transport(_) | DnsError::MalformedResponse(_) | DnsError::Protocol(_) => {
                    self.config.fallback_filter.on_transport_error
                }
                DnsError::ResponseCode(_) => self.config.fallback_filter.on_server_failure,
                _ => false,
            };
        if allow_fallback {
            self.query_fallback(key, observed_generation).await
        } else {
            Err(primary_error)
        }
    }

    async fn query_fallback(
        &self,
        key: &CacheKey,
        observed_generation: u64,
    ) -> Result<Lookup, DnsError> {
        let mut last_error: Option<DnsError> = None;
        for server in &self.config.fallback {
            match self.attempt(server, key).await {
                Ok(WireAnswer::Positive { records, ttl }) => {
                    return Ok(self.store_positive(key, records, ttl, observed_generation));
                }
                Ok(WireAnswer::Negative { rcode, ttl }) => {
                    self.store_negative(key, rcode, ttl, observed_generation);
                    return Err(DnsError::Negative(rcode));
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error.unwrap_or(DnsError::Transport(TransportError::Network)))
    }

    fn store_positive(
        &self,
        key: &CacheKey,
        records: Vec<ResourceRecord>,
        ttl: u32,
        observed_generation: u64,
    ) -> Lookup {
        if !self.config.cache_enabled {
            return Lookup {
                records,
                rcode: ResponseCode::NoError,
                from_cache: false,
            };
        }
        let _ = self.cache.insert(
            key.clone(),
            records.clone(),
            ResponseCode::NoError,
            false,
            ttl,
            observed_generation,
        );
        Lookup {
            records,
            rcode: ResponseCode::NoError,
            from_cache: false,
        }
    }

    fn store_negative(
        &self,
        key: &CacheKey,
        rcode: ResponseCode,
        ttl: u32,
        observed_generation: u64,
    ) {
        if !self.config.cache_enabled {
            return;
        }
        let _ = self.cache.insert(
            key.clone(),
            Vec::new(),
            rcode,
            true,
            ttl,
            observed_generation,
        );
    }

    async fn attempt(&self, server: &NameServer, key: &CacheKey) -> Result<WireAnswer, DnsError> {
        let mut id_bytes = [0u8; 2];
        getrandom::fill(&mut id_bytes)
            .map_err(|_| DnsError::Protocol("failed to generate DNS query ID"))?;
        let id = u16::from_be_bytes(id_bytes);
        let mut query = DnsMessage::query(id, key.name.clone(), key.record_type);
        query.edns = Some(Edns::new(1232));
        let bytes =
            encode_message(&query).map_err(|_| DnsError::Protocol("failed to encode DNS query"))?;
        let context = TransportContext::new(self.config.respect_rules, self.config.request_timeout);
        let exchange = self.transport.exchange(server, &bytes, &context);
        let response_bytes = match tokio::time::timeout(self.config.request_timeout, exchange).await
        {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(error)) => return Err(DnsError::Transport(error)),
            Err(_) => return Err(DnsError::Transport(TransportError::Timeout)),
        };
        self.interpret_response(id, key, &response_bytes)
    }

    fn interpret_response(
        &self,
        expected_id: u16,
        key: &CacheKey,
        bytes: &[u8],
    ) -> Result<WireAnswer, DnsError> {
        let response = decode_message(bytes).map_err(DnsError::MalformedResponse)?;
        if !response.flags.qr() {
            return Err(DnsError::Protocol("upstream message is not a response"));
        }
        if response.flags.truncated() {
            return Err(DnsError::Protocol("upstream response is truncated"));
        }
        if response.flags.opcode() != 0 {
            return Err(DnsError::Protocol("upstream response has non-query opcode"));
        }
        if response.id != expected_id {
            return Err(DnsError::Protocol("upstream response ID mismatch"));
        }
        if response.questions.len() != 1 {
            return Err(DnsError::Protocol(
                "upstream response must echo exactly one question",
            ));
        }
        let question = &response.questions[0];
        if question.name != key.name
            || question.qtype != key.record_type
            || question.qclass != RecordClass::IN
        {
            return Err(DnsError::Protocol("upstream response question mismatch"));
        }
        let rcode = response.rcode();
        match rcode {
            ResponseCode::NxDomain => Ok(WireAnswer::Negative {
                rcode,
                ttl: negative_ttl(&self.config, &response),
            }),
            ResponseCode::NoError => {
                let records = extract_records(
                    &response.answers,
                    &key.name,
                    key.record_type,
                    self.config.max_cname_depth,
                )?;
                if records.is_empty() {
                    Ok(WireAnswer::Negative {
                        rcode: ResponseCode::NoError,
                        ttl: negative_ttl(&self.config, &response),
                    })
                } else {
                    let ttl = response
                        .answers
                        .iter()
                        .map(|record| record.ttl)
                        .min()
                        .unwrap_or(0);
                    Ok(WireAnswer::Positive { records, ttl })
                }
            }
            other => Err(DnsError::ResponseCode(other)),
        }
    }

    /// Inserts local A/AAAA answers for a host with the configured TTL bounds.
    /// Each family is stored under its own (name, type) cache key. In-flight
    /// fills started before this call are prevented from overwriting the cache.
    pub fn cache_insert_addresses(
        &self,
        host: &str,
        addresses: &[IpAddr],
        ttl: u32,
    ) -> Result<(), DnsError> {
        let name = Name::parse_host(host).map_err(DnsError::InvalidName)?;
        if addresses.is_empty() {
            return Err(DnsError::InvalidInput(
                "address injection requires at least one address",
            ));
        }
        if !self.config.cache_enabled {
            return Ok(());
        }
        let effective_ttl = self.cache.clamp_ttl(ttl);
        if effective_ttl == 0 {
            return Ok(());
        }
        let generation = self.cache.begin_injection();
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for address in addresses {
            if !self.config.ipv6 && address.is_ipv6() {
                continue;
            }
            match address {
                IpAddr::V4(_) => v4.push(address_record(&name, *address, effective_ttl)),
                IpAddr::V6(_) => v6.push(address_record(&name, *address, effective_ttl)),
            }
        }
        for (record_type, records) in [(RecordType::A, v4), (RecordType::AAAA, v6)] {
            if records.is_empty() {
                continue;
            }
            let key = CacheKey::new(name.clone(), record_type);
            let outcome =
                self.cache
                    .insert(key, records, ResponseCode::NoError, false, ttl, generation);
            if outcome == InsertOutcome::SkippedStale {
                return Err(DnsError::CacheLoop);
            }
        }
        Ok(())
    }

    /// Injects a negative cache entry. Only NXDOMAIN and NoError (NODATA) are
    /// valid negative rcodes; TTL uses the configured TTL bounds.
    pub fn cache_insert_negative(
        &self,
        host: &str,
        record_type: RecordType,
        rcode: ResponseCode,
        ttl: u32,
    ) -> Result<(), DnsError> {
        let name = Name::parse_host(host).map_err(DnsError::InvalidName)?;
        if !matches!(rcode, ResponseCode::NxDomain | ResponseCode::NoError) {
            return Err(DnsError::InvalidInput(
                "negative cache accepts only NXDOMAIN or NODATA",
            ));
        }
        if matches!(record_type, RecordType::OPT | RecordType::ANY) {
            return Err(DnsError::InvalidInput(
                "negative cache requires a concrete record type",
            ));
        }
        if !self.config.cache_enabled || (!self.config.ipv6 && record_type == RecordType::AAAA) {
            return Ok(());
        }
        let key = CacheKey::new(name, record_type);
        let generation = self.cache.begin_injection();
        match self
            .cache
            .insert(key, Vec::new(), rcode, true, ttl, generation)
        {
            InsertOutcome::SkippedStale => Err(DnsError::CacheLoop),
            InsertOutcome::Stored | InsertOutcome::SkippedZeroTtl => Ok(()),
        }
    }

    pub fn invalidate(&self, host: &str) -> Result<(), DnsError> {
        let name = Name::parse(host).map_err(DnsError::InvalidName)?;
        self.cache.invalidate_name(&name);
        Ok(())
    }

    pub fn invalidate_type(&self, host: &str, record_type: RecordType) -> Result<(), DnsError> {
        let name = Name::parse(host).map_err(DnsError::InvalidName)?;
        self.cache.invalidate_type(&name, record_type);
        Ok(())
    }

    /// Invalidates cached positive and negative entries for a DNS subtree.
    ///
    /// `host` is canonicalized with [`Name::parse`]: ASCII case and one optional
    /// trailing dot do not distinguish names. The apex itself and proper
    /// subdomains at label boundaries are removed, across all record types.
    /// Parent, sibling and lookalike names that do not have `host` as a dotted
    /// suffix are retained. The root name `.` matches every cached name.
    ///
    /// The entire subtree removal advances the cache epoch once and increments
    /// `invalidations` once, including when no entry matched or the cache is
    /// disabled. It does not send a query, await in-flight lookups, alter TTLs
    /// or capacity, or invalidate upstream caches. Completions begun before
    /// this call cannot be inserted afterward and count as stale fills. This
    /// method accepts general parsed DNS names; callers enforcing lookup-host
    /// syntax should validate with [`Name::parse_host`] first.
    pub fn invalidate_subtree(&self, host: &str) -> Result<(), DnsError> {
        let apex = Name::parse(host).map_err(DnsError::InvalidName)?;
        self.cache.invalidate_subtree(&apex);
        Ok(())
    }

    pub fn clear_cache(&self) {
        self.cache.clear();
    }

    pub fn purge_expired(&self) -> usize {
        self.cache.purge_expired()
    }

    pub fn cache_stats(&self) -> CacheStats {
        self.cache.stats()
    }

    pub fn cache_config(&self) -> CacheConfig {
        self.cache.config()
    }

    pub fn fake_ip(&self) -> Option<&FakeIpPool> {
        self.fake_ip.as_ref()
    }

    /// Allocates a fake IP when a pool was configured; otherwise NoFakeIp.
    pub fn allocate_fake_ip(&self, host: &str) -> Result<IpAddr, DnsError> {
        self.fake_ip
            .as_ref()
            .ok_or(DnsError::NoFakeIp)?
            .allocate(host)
    }
}

fn negative_ttl(config: &DnsConfig, response: &DnsMessage) -> u32 {
    let mut ttl: Option<u32> = None;
    for record in &response.authorities {
        if record.record_type == RecordType::SOA && record.class == RecordClass::IN {
            if let RData::SOA { minimum, .. } = record.rdata {
                let candidate = record.ttl.min(minimum);
                ttl = Some(ttl.map_or(candidate, |current| current.min(candidate)));
            }
        }
    }
    ttl.unwrap_or(config.cache.negative_ttl)
}

fn extract_records(
    answers: &[ResourceRecord],
    name: &Name,
    record_type: RecordType,
    max_cname_depth: usize,
) -> Result<Vec<ResourceRecord>, DnsError> {
    let direct: Vec<ResourceRecord> = answers
        .iter()
        .filter(|record| {
            record.class == RecordClass::IN
                && record.name == *name
                && (record.record_type == record_type || record_type == RecordType::ANY)
        })
        .cloned()
        .collect();
    if record_type == RecordType::CNAME || !direct.is_empty() {
        return Ok(direct);
    }
    let mut current = name.clone();
    let mut visited = HashSet::new();
    visited.insert(current.clone());
    for _ in 0..max_cname_depth {
        let cname_target = find_cname(answers, &current)?;
        let Some(target) = cname_target else {
            return Ok(records_at(answers, &current, record_type));
        };
        if !visited.insert(target.clone()) {
            return Err(DnsError::Protocol("CNAME loop in upstream response"));
        }
        current = target;
    }
    if find_cname(answers, &current)?.is_some() {
        return Err(DnsError::Protocol("CNAME chain exceeds configured depth"));
    }
    Ok(records_at(answers, &current, record_type))
}

fn records_at(
    answers: &[ResourceRecord],
    owner: &Name,
    record_type: RecordType,
) -> Vec<ResourceRecord> {
    answers
        .iter()
        .filter(|record| {
            record.class == RecordClass::IN
                && record.name == *owner
                && record.record_type == record_type
        })
        .cloned()
        .collect()
}

fn find_cname(answers: &[ResourceRecord], owner: &Name) -> Result<Option<Name>, DnsError> {
    let mut found: Option<Name> = None;
    for record in answers {
        if record.class == RecordClass::IN
            && record.name == *owner
            && record.record_type == RecordType::CNAME
        {
            let RData::CNAME(target) = &record.rdata else {
                return Err(DnsError::Protocol("CNAME record has non-CNAME data"));
            };
            if let Some(existing) = &found {
                if existing != target {
                    return Err(DnsError::Protocol(
                        "conflicting CNAME targets in upstream response",
                    ));
                }
            } else {
                found = Some(target.clone());
            }
        }
    }
    Ok(found)
}
