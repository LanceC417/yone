//! A deterministic, observable DNS stub for tests.
//!
//! The stub never calls a host resolver. Each lookup is answered from explicit
//! rules and logged with its logical host name and port.

use std::collections::BTreeMap;
use std::future::pending;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Maximum number of CNAME hops before reporting malformed DNS data.
pub const MAX_CNAME_DEPTH: usize = 8;

/// One logical resolution request observed by [`DnsStub`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuery {
    /// Normalized (lowercase, trailing dot removed) queried host.
    pub host: String,
    pub port: u16,
}

/// Explicit DNS failures that can be configured for a host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsFailure {
    NxDomain,
    ServFail,
}

#[derive(Clone, Debug)]
enum Rule {
    Addresses {
        addresses: Vec<IpAddr>,
        ttl: Duration,
    },
    Alias(String),
    Failure(DnsFailure),
    Pending,
}

#[derive(Debug, Default)]
struct DnsState {
    rules: BTreeMap<String, Rule>,
    queries: Vec<DnsQuery>,
}

/// An in-memory DNS rule table with call observation.
///
/// CNAME aliases are followed up to [`MAX_CNAME_DEPTH`] hops; loops or longer
/// chains fail with `InvalidData`. Unknown hosts answer `NXDOMAIN`. Pending
/// rules never complete on their own and are intended to exercise caller
/// cancellation through an environment deadline.
#[derive(Clone, Debug, Default)]
pub struct DnsStub {
    inner: Arc<Mutex<DnsState>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn normalize(host: &str) -> io::Result<String> {
    let normalized = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if normalized.is_empty() {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DNS name is empty",
        ))
    } else {
        Ok(normalized)
    }
}

impl DnsStub {
    /// Creates an empty stub that answers `NXDOMAIN` for every host.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the complete address answer for `host` and its record TTL.
    pub fn set_addresses(&self, host: &str, addresses: &[IpAddr], ttl: Duration) {
        let host = normalize(host).expect("DnsStub hosts must be non-empty");
        lock(&self.inner).rules.insert(
            host,
            Rule::Addresses {
                addresses: addresses.to_vec(),
                ttl,
            },
        );
    }

    /// Sets IPv4 (`A`) answers for `host`.
    pub fn set_a(&self, host: &str, addresses: &[Ipv4Addr], ttl: Duration) {
        let mapped: Vec<IpAddr> = addresses.iter().copied().map(IpAddr::V4).collect();
        self.set_addresses(host, &mapped, ttl);
    }

    /// Sets IPv6 (`AAAA`) answers for `host`.
    pub fn set_aaaa(&self, host: &str, addresses: &[Ipv6Addr], ttl: Duration) {
        let mapped: Vec<IpAddr> = addresses.iter().copied().map(IpAddr::V6).collect();
        self.set_addresses(host, &mapped, ttl);
    }

    /// Sets a CNAME alias to another host in this stub.
    pub fn set_cname(&self, host: &str, target: &str) {
        let host = normalize(host).expect("DnsStub hosts must be non-empty");
        let target = normalize(target).expect("DnsStub targets must be non-empty");
        lock(&self.inner).rules.insert(host, Rule::Alias(target));
    }

    /// Makes `host` answer `NXDOMAIN`.
    pub fn set_nxdomain(&self, host: &str) {
        let host = normalize(host).expect("DnsStub hosts must be non-empty");
        lock(&self.inner)
            .rules
            .insert(host, Rule::Failure(DnsFailure::NxDomain));
    }

    /// Makes `host` answer `SERVFAIL`.
    pub fn set_servfail(&self, host: &str) {
        let host = normalize(host).expect("DnsStub hosts must be non-empty");
        lock(&self.inner)
            .rules
            .insert(host, Rule::Failure(DnsFailure::ServFail));
    }

    /// Makes resolution of `host` wait forever until the caller cancels it.
    pub fn set_pending(&self, host: &str) {
        let host = normalize(host).expect("DnsStub hosts must be non-empty");
        lock(&self.inner).rules.insert(host, Rule::Pending);
    }

    /// Removes any rule for `host`, restoring `NXDOMAIN` for it.
    pub fn remove(&self, host: &str) {
        if let Ok(host) = normalize(host) {
            lock(&self.inner).rules.remove(&host);
        }
    }

    /// Returns the configured TTL for the final address record of `host`,
    /// following CNAME aliases without recording a query.
    pub fn ttl(&self, host: &str) -> Option<Duration> {
        let mut current = normalize(host).ok()?;
        let state = lock(&self.inner);
        for _ in 0..=MAX_CNAME_DEPTH {
            match state.rules.get(&current)? {
                Rule::Addresses { ttl, .. } => return Some(*ttl),
                Rule::Alias(target) => current = target.clone(),
                Rule::Failure(_) | Rule::Pending => return None,
            }
        }
        None
    }

    /// Every lookup call in order, including failed and cancelled ones.
    pub fn queries(&self) -> Vec<DnsQuery> {
        lock(&self.inner).queries.clone()
    }

    /// Forgets every recorded lookup without changing configured rules.
    pub fn clear_queries(&self) {
        lock(&self.inner).queries.clear();
    }

    /// Resolves `host` using only configured rules and records the request.
    pub async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        match self.lookup(host, port) {
            Lookup::Addresses(addresses) => Ok(addresses),
            Lookup::Pending => pending().await,
            Lookup::Failed(error) => Err(error),
        }
    }

    fn lookup(&self, host: &str, port: u16) -> Lookup {
        let normalized = match normalize(host) {
            Ok(host) => host,
            Err(error) => return Lookup::Failed(error),
        };
        let mut state = lock(&self.inner);
        state.queries.push(DnsQuery {
            host: normalized.clone(),
            port,
        });
        let mut current = normalized.clone();
        for _ in 0..=MAX_CNAME_DEPTH {
            let Some(rule) = state.rules.get(&current).cloned() else {
                return Lookup::Failed(nxdomain(&normalized));
            };
            match rule {
                Rule::Alias(target) => current = target,
                Rule::Addresses { addresses, .. } => {
                    return Lookup::Addresses(
                        addresses
                            .into_iter()
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect(),
                    );
                }
                Rule::Failure(failure) => {
                    return Lookup::Failed(failure_error(failure, &normalized));
                }
                Rule::Pending => return Lookup::Pending,
            }
        }
        Lookup::Failed(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("DNS CNAME chain exceeded {MAX_CNAME_DEPTH} hops for {normalized}"),
        ))
    }
}

enum Lookup {
    Addresses(Vec<SocketAddr>),
    Pending,
    Failed(io::Error),
}

fn nxdomain(host: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NotFound, format!("DNS NXDOMAIN for {host}"))
}

fn failure_error(failure: DnsFailure, host: &str) -> io::Error {
    match failure {
        DnsFailure::NxDomain => nxdomain(host),
        DnsFailure::ServFail => io::Error::other(format!("DNS SERVFAIL for {host}")),
    }
}
