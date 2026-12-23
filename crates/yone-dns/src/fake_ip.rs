//! Deterministic, bounded fake-IP allocator with forward and reverse maps.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Mutex;

use crate::error::DnsError;
use crate::wire::Name;

/// IPv4 CIDR restricted to non-loopback pool ranges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FakeIpv4Range {
    network: u32,
    prefix: u8,
}

impl FakeIpv4Range {
    pub fn parse(input: &str) -> Result<Self, DnsError> {
        let (address, prefix) = input
            .split_once('/')
            .ok_or(DnsError::Config("fake-IP IPv4 range requires /prefix"))?;
        let address: Ipv4Addr = address
            .parse()
            .map_err(|_| DnsError::Config("invalid fake-IP IPv4 address"))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| DnsError::Config("invalid fake-IP IPv4 prefix length"))?;
        if !(8..=30).contains(&prefix) {
            return Err(DnsError::Config(
                "fake-IP IPv4 prefix must be between /8 and /30",
            ));
        }
        let mask = u32::MAX << (32 - prefix);
        let network = u32::from(address);
        if network & !mask != 0 {
            return Err(DnsError::Config(
                "fake-IP IPv4 range must have zero host bits",
            ));
        }
        if address.is_loopback()
            || address.is_unspecified()
            || address.is_multicast()
            || address.is_link_local()
        {
            return Err(DnsError::Config(
                "fake-IP range must not be loopback, unspecified, or multicast",
            ));
        }
        if (network >> 24) >= 240 {
            return Err(DnsError::Config(
                "fake-IP range must not be reserved-class E",
            ));
        }
        Ok(Self { network, prefix })
    }

    pub const fn prefix_len(self) -> u8 {
        self.prefix
    }

    pub fn network(self) -> Ipv4Addr {
        Ipv4Addr::from(self.network)
    }

    const fn capacity(self) -> u64 {
        (1u64 << (32 - self.prefix)) - 2
    }

    fn at(self, index: u64) -> Ipv4Addr {
        Ipv4Addr::from(self.network + 1 + index as u32)
    }

    fn upper_bound(self) -> u32 {
        self.network + (1u32 << (32 - self.prefix)) - 1
    }
}

/// IPv6 CIDR restricted to non-loopback pool ranges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FakeIpv6Range {
    network: u128,
    prefix: u8,
}

impl FakeIpv6Range {
    pub fn parse(input: &str) -> Result<Self, DnsError> {
        let (address, prefix) = input
            .split_once('/')
            .ok_or(DnsError::Config("fake-IP IPv6 range requires /prefix"))?;
        let address: Ipv6Addr = address
            .parse()
            .map_err(|_| DnsError::Config("invalid fake-IP IPv6 address"))?;
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| DnsError::Config("invalid fake-IP IPv6 prefix length"))?;
        if !(8..=120).contains(&prefix) {
            return Err(DnsError::Config(
                "fake-IP IPv6 prefix must be between /8 and /120",
            ));
        }
        let mask = u128::MAX << (128 - prefix);
        let network = u128::from(address);
        if network & !mask != 0 {
            return Err(DnsError::Config(
                "fake-IP IPv6 range must have zero host bits",
            ));
        }
        if address.is_loopback()
            || address.is_unspecified()
            || address.is_multicast()
            || address.is_unicast_link_local()
        {
            return Err(DnsError::Config(
                "fake-IP range must not be loopback, unspecified, or multicast",
            ));
        }
        Ok(Self { network, prefix })
    }

    pub const fn prefix_len(self) -> u8 {
        self.prefix
    }

    pub fn network(self) -> Ipv6Addr {
        Ipv6Addr::from(self.network)
    }

    fn upper_bound(self) -> u128 {
        self.network + (1u128 << (128 - self.prefix)) - 1
    }
}

/// Fake-IP configuration: exactly one address family per resolver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FakeIpConfig {
    V4(FakeIpv4Range),
    V6(FakeIpv6Range),
}

impl FakeIpConfig {
    pub fn parse(input: &str) -> Result<Self, DnsError> {
        if input.contains(':') {
            FakeIpv6Range::parse(input).map(Self::V6)
        } else {
            FakeIpv4Range::parse(input).map(Self::V4)
        }
    }
}

impl FromStr for FakeIpConfig {
    type Err = DnsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for FakeIpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(range) => write!(f, "{}/{}", range.network(), range.prefix),
            Self::V6(range) => write!(f, "{}/{}", range.network(), range.prefix),
        }
    }
}

struct Entry {
    name: String,
    last_used: u64,
}

struct State {
    entries: HashMap<IpAddr, Entry>,
    names: HashMap<String, IpAddr>,
    cursor: u128,
    capacity: u128,
    tick: u64,
}

/// Deterministic fake-IP pool with LRU eviction and bidirectional lookup.
///
/// Allocation starts at the first non-network address of the configured range
/// and advances monotonically, skipping bound addresses. Capacity is bounded by
/// both the configured range size and the requested map capacity. Conflict
/// checks always run before eviction; an address or name is never silently
/// rebound to a different owner.
pub struct FakeIpPool {
    config: FakeIpConfig,
    state: Mutex<State>,
}

impl fmt::Debug for FakeIpPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        };
        f.debug_struct("FakeIpPool")
            .field("config", &self.config)
            .field("len", &state.entries.len())
            .field("capacity", &state.capacity)
            .finish()
    }
}

impl FakeIpPool {
    /// Uses the default map capacity (4096), bounded by the range size.
    pub fn new(config: FakeIpConfig) -> Self {
        Self::with_capacity(config, 4096).expect("default fake-IP capacity is valid")
    }

    pub fn with_capacity(config: FakeIpConfig, map_capacity: usize) -> Result<Self, DnsError> {
        if map_capacity == 0 {
            return Err(DnsError::Config("fake-IP map capacity must be positive"));
        }
        let range_capacity = match config {
            FakeIpConfig::V4(range) => range.capacity() as u128,
            FakeIpConfig::V6(range) => (1u128 << (128 - range.prefix)) - 2,
        };
        let capacity = (map_capacity as u128).min(range_capacity);
        if capacity == 0 {
            return Err(DnsError::Config("fake-IP range has no usable addresses"));
        }
        Ok(Self {
            config,
            state: Mutex::new(State {
                entries: HashMap::new(),
                names: HashMap::new(),
                cursor: 0,
                capacity,
                tick: 0,
            }),
        })
    }

    pub fn config(&self) -> FakeIpConfig {
        self.config
    }

    pub fn capacity(&self) -> usize {
        self.lock().capacity as usize
    }

    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn canonical(host: &str) -> Result<String, DnsError> {
        if host.parse::<IpAddr>().is_ok() {
            return Err(DnsError::InvalidInput(
                "fake-IP host must be a domain name, not an IP literal",
            ));
        }
        Name::parse_host(host)
            .map(|name| name.as_str().to_owned())
            .map_err(|_| {
                DnsError::InvalidInput("fake-IP host must be a canonicalizable ASCII domain name")
            })
    }

    fn ip_for_index(&self, index: u128) -> IpAddr {
        match self.config {
            FakeIpConfig::V4(range) => IpAddr::V4(range.at(index as u64)),
            FakeIpConfig::V6(range) => IpAddr::V6(Ipv6Addr::from(range.network + 1 + index)),
        }
    }

    fn in_range(&self, ip: IpAddr) -> bool {
        match (self.config, ip) {
            (FakeIpConfig::V4(range), IpAddr::V4(ip)) => {
                let raw = u32::from(ip);
                raw > range.network && raw < range.upper_bound()
            }
            (FakeIpConfig::V6(range), IpAddr::V6(ip)) => {
                let raw = u128::from(ip);
                raw > range.network && raw < range.upper_bound()
            }
            _ => false,
        }
    }

    fn evict_lru(state: &mut State) -> bool {
        let Some(victim) = state
            .entries
            .iter()
            .min_by_key(|(ip, entry)| (entry.last_used, **ip))
            .map(|(ip, _)| *ip)
        else {
            return false;
        };
        if let Some(entry) = state.entries.remove(&victim) {
            state.names.remove(&entry.name);
        }
        true
    }

    fn bind_locked(state: &mut State, name: String, ip: IpAddr) -> Result<(), DnsError> {
        if let Some(existing) = state.names.get(&name) {
            return if *existing == ip {
                Ok(())
            } else {
                Err(DnsError::FakeIpConflict)
            };
        }
        if state.entries.contains_key(&ip) {
            return Err(DnsError::FakeIpConflict);
        }
        if state.entries.len() as u128 >= state.capacity && !Self::evict_lru(state) {
            return Err(DnsError::FakeIpExhausted);
        }
        state.tick += 1;
        let tick = state.tick;
        state.names.insert(name.clone(), ip);
        state.entries.insert(
            ip,
            Entry {
                name,
                last_used: tick,
            },
        );
        Ok(())
    }

    /// Allocates or returns the existing fake IP for a host name. When the map
    /// is at capacity the least-recently-used mapping is evicted.
    pub fn allocate(&self, host: &str) -> Result<IpAddr, DnsError> {
        let name = Self::canonical(host)?;
        let mut state = self.lock();
        if let Some(existing) = state.names.get(&name) {
            let ip = *existing;
            state.tick += 1;
            let tick = state.tick;
            if let Some(entry) = state.entries.get_mut(&ip) {
                entry.last_used = tick;
            }
            return Ok(ip);
        }
        let capacity = state.capacity;
        if state.entries.len() as u128 >= capacity {
            // New-name allocation evicts the least recently used mapping to
            // make room. Explicit bind conflicts are checked before any
            // eviction; allocate has already ruled out an existing name.
            Self::evict_lru(&mut state);
        }
        let cursor = state.cursor;
        let mut chosen: Option<u128> = None;
        // At most capacity slots exist and fewer than capacity are occupied.
        // Search the range circle from the monotonic cursor, wrapping once.
        for step in 0..capacity {
            let index = (cursor + step) % capacity;
            let ip = self.ip_for_index(index);
            if !state.entries.contains_key(&ip) {
                chosen = Some(index);
                break;
            }
        }
        let index = chosen.ok_or(DnsError::FakeIpExhausted)?;
        let ip = self.ip_for_index(index);
        state.cursor = (index + 1) % capacity;
        Self::bind_locked(&mut state, name, ip)?;
        Ok(ip)
    }

    /// Explicitly binds a host to an address in the configured range. Rebinding
    /// either side to a different owner is rejected with FakeIpConflict.
    pub fn bind(&self, host: &str, ip: IpAddr) -> Result<(), DnsError> {
        let name = Self::canonical(host)?;
        if !self.in_range(ip) {
            return Err(DnsError::InvalidInput(
                "address is outside the configured fake-IP range",
            ));
        }
        let mut state = self.lock();
        Self::bind_locked(&mut state, name, ip)
    }

    pub fn name_for_ip(&self, ip: IpAddr) -> Option<String> {
        let mut state = self.lock();
        state.tick += 1;
        let tick = state.tick;
        let entry = state.entries.get_mut(&ip)?;
        entry.last_used = tick;
        Some(entry.name.clone())
    }

    pub fn ip_for_name(&self, host: &str) -> Option<IpAddr> {
        let name = Name::parse_host(host).ok()?.as_str().to_owned();
        let mut state = self.lock();
        let ip = *state.names.get(&name)?;
        state.tick += 1;
        let tick = state.tick;
        if let Some(entry) = state.entries.get_mut(&ip) {
            entry.last_used = tick;
        }
        Some(ip)
    }

    /// Releases an address mapping and returns the host that owned it.
    pub fn release_ip(&self, ip: IpAddr) -> Option<String> {
        let mut state = self.lock();
        let entry = state.entries.remove(&ip)?;
        state.names.remove(&entry.name);
        Some(entry.name)
    }

    /// Releases a host mapping and returns its address.
    pub fn release_name(&self, host: &str) -> Option<IpAddr> {
        let name = Name::parse_host(host).ok()?.as_str().to_owned();
        let mut state = self.lock();
        let ip = state.names.remove(&name)?;
        state.entries.remove(&ip);
        Some(ip)
    }

    pub fn clear(&self) {
        let mut state = self.lock();
        state.entries.clear();
        state.names.clear();
        state.cursor = 0;
        state.tick = 0;
    }
}
