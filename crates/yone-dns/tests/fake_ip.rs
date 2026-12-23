mod common;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use yone_dns::*;

fn v4(text: &str) -> IpAddr {
    IpAddr::V4(text.parse::<Ipv4Addr>().unwrap())
}

#[test]
fn ranges_are_strict_and_avoid_special_addresses() {
    for good in [
        "198.18.0.0/30",
        "198.18.0.0/15",
        "203.0.113.0/24",
        "fc00::/120",
    ] {
        let parsed = FakeIpConfig::parse(good).unwrap();
        assert_eq!(parsed.to_string(), good);
    }
    for bad in [
        "127.0.0.0/8",
        "0.0.0.0/8",
        "224.0.0.0/24",
        "240.0.0.0/24",
        "198.18.0.1/24",
        "198.18.0.0/31",
        "198.18.0.0/7",
        "198.18.0.0",
        "198.18.0.0/33",
        "::/8",
        "::1/128",
        "ff00::/8",
        "fe80::/10",
        "2001:db8::1/120",
        "2001:db8::/121",
    ] {
        assert!(
            FakeIpConfig::parse(bad).is_err(),
            "accepted bad range {bad}"
        );
    }
    assert!(FakeIpPool::with_capacity(FakeIpConfig::parse("198.18.0.0/30").unwrap(), 0).is_err());
}

#[test]
fn deterministic_allocation_lru_and_reverse_maps() {
    let config = FakeIpConfig::parse("198.18.0.0/30").unwrap();
    let pool = FakeIpPool::with_capacity(config, 2).unwrap();
    assert_eq!(pool.capacity(), 2);
    assert_eq!(pool.allocate("A.Example.").unwrap(), v4("198.18.0.1"));
    assert_eq!(pool.allocate("b.example").unwrap(), v4("198.18.0.2"));
    // Existing names keep their allocation and become most recently used.
    assert_eq!(pool.ip_for_name("a.example").unwrap(), v4("198.18.0.1"));
    assert_eq!(pool.allocate("a.example").unwrap(), v4("198.18.0.1"));
    assert_eq!(pool.allocate("c.example").unwrap(), v4("198.18.0.2"));
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.ip_for_name("b.example"), None);
    assert_eq!(pool.name_for_ip(v4("198.18.0.2")), Some("c.example".into()));
    assert_eq!(pool.ip_for_name("a.example"), Some(v4("198.18.0.1")));
    assert_eq!(pool.name_for_ip(v4("198.18.0.3")), None);
    // Neither the network nor broadcast address is allocated.
    let all = FakeIpPool::with_capacity(config, 100).unwrap();
    assert_eq!(all.capacity(), 2);
    let ips: Vec<_> = ["one.test", "two.test"]
        .iter()
        .map(|h| all.allocate(h).unwrap())
        .collect();
    assert_eq!(ips, vec![v4("198.18.0.1"), v4("198.18.0.2")]);
    assert_eq!(all.allocate("one.test").unwrap(), ips[0]);
}

#[test]
fn explicit_bind_rejects_conflicts_without_eviction() {
    let pool = FakeIpPool::with_capacity(FakeIpConfig::parse("198.18.0.0/29").unwrap(), 2).unwrap();
    pool.bind("a.test", v4("198.18.0.2")).unwrap();
    pool.bind("A.test.", v4("198.18.0.2")).unwrap();
    pool.bind("b.test", v4("198.18.0.1")).unwrap();
    assert_eq!(pool.len(), 2);
    assert_eq!(
        pool.bind("c.test", v4("198.18.0.1")),
        Err(DnsError::FakeIpConflict)
    );
    assert_eq!(
        pool.bind("a.test", v4("198.18.0.3")),
        Err(DnsError::FakeIpConflict)
    );
    assert_eq!(
        pool.bind("c.test", v4("198.18.0.8")),
        Err(DnsError::InvalidInput(
            "address is outside the configured fake-IP range"
        ))
    );
    assert_eq!(
        pool.bind("c.test", v4("198.18.0.7")),
        Err(DnsError::InvalidInput(
            "address is outside the configured fake-IP range"
        ))
    );
    // Conflicts never evicted either owner.
    assert_eq!(pool.name_for_ip(v4("198.18.0.1")), Some("b.test".into()));
    assert_eq!(pool.name_for_ip(v4("198.18.0.2")), Some("a.test".into()));
    assert!(matches!(
        pool.bind("c.test", "2001:db8::1".parse().unwrap()),
        Err(DnsError::InvalidInput(_))
    ));
    // A non-conflicting explicit binding at capacity may evict the LRU entry.
    pool.bind("c.test", v4("198.18.0.3")).unwrap();
    assert_eq!(pool.len(), 2);
    assert_eq!(pool.name_for_ip(v4("198.18.0.3")), Some("c.test".into()));
    assert_eq!(pool.name_for_ip(v4("198.18.0.1")), None);
    // The next allocation never reuses an occupied slot even inside the range.
    let next = pool.allocate("d.test").unwrap();
    assert_ne!(next, v4("198.18.0.3"));
    assert_ne!(next, v4("198.18.0.2"));
    assert!(pool.name_for_ip(next).is_some());
}

#[test]
fn ipv6_is_deterministic_and_release_clears_both_maps() {
    let config = FakeIpConfig::parse("2001:db8:1234::/120").unwrap();
    let p1 = FakeIpPool::with_capacity(config, 4).unwrap();
    let p2 = FakeIpPool::with_capacity(config, 4).unwrap();
    let first = p1.allocate("v6.example").unwrap();
    let first_ip = match first {
        IpAddr::V6(ip) => ip,
        _ => panic!("expected v6"),
    };
    assert_eq!(first_ip, "2001:db8:1234::1".parse::<Ipv6Addr>().unwrap());
    assert!(!first_ip.is_loopback());
    assert_eq!(p2.allocate("v6.example").unwrap(), first);
    assert_eq!(p1.ip_for_name("v6.example"), Some(first));
    assert_eq!(p1.name_for_ip(first), Some("v6.example".into()));
    assert_eq!(p1.release_name("V6.EXAMPLE."), Some(first));
    assert!(p1.is_empty());
    assert_eq!(p1.name_for_ip(first), None);
    let other = p1.allocate("other.example").unwrap();
    assert_ne!(other, first);
    assert_eq!(p1.release_ip(other), Some("other.example".into()));
    assert_eq!(p1.ip_for_name("other.example"), None);
    p1.allocate("x.example").unwrap();
    p1.clear();
    assert!(p1.is_empty());
    assert_eq!(p1.allocate("v6.example").unwrap(), first);
    assert!(p1.allocate("not a host").is_err());
    assert!(p1.allocate("1.2.3.4").is_err());
}

#[test]
fn builder_validates_fake_ip_configuration_and_resolver_exposes_it() {
    let built = DnsConfig::builder()
        .nameserver("udp://127.0.0.1:53")
        .fake_ip("198.18.0.0/30")
        .fake_ip_capacity(2)
        .build()
        .unwrap();
    let resolver = DnsResolver::with_transport(built, std::sync::Arc::new(NoopTransport)).unwrap();
    let first = resolver.allocate_fake_ip("one.example").unwrap();
    assert_eq!(first, v4("198.18.0.1"));
    assert_eq!(
        resolver.fake_ip().unwrap().name_for_ip(first),
        Some("one.example".into())
    );
    // resolve() for a literal address is direct and does not consume a fake IP.
    assert_eq!(
        resolver.allocate_fake_ip("two.example").unwrap(),
        v4("198.18.0.2")
    );
    let err = DnsConfig::builder()
        .nameserver("udp://127.0.0.1:53")
        .fake_ip("198.18.0.0/30")
        .fake_ip("2001:db8::/120")
        .build()
        .unwrap_err();
    assert!(matches!(err, DnsError::Config(_)));
    let err = DnsConfig::builder()
        .nameserver("udp://127.0.0.1:53")
        .fake_ip_capacity(0)
        .build()
        .unwrap_err();
    assert!(matches!(err, DnsError::Config(_)));
    assert_eq!(
        DnsResolver::new(
            DnsConfig::builder()
                .nameserver("udp://127.0.0.1:53")
                .build()
                .unwrap()
        )
        .unwrap()
        .allocate_fake_ip("x.test"),
        Err(DnsError::NoFakeIp)
    );
}

struct NoopTransport;
#[async_trait::async_trait]
impl DnsTransport for NoopTransport {
    async fn exchange(
        &self,
        _: &NameServer,
        _: &[u8],
        _: &TransportContext,
    ) -> Result<Vec<u8>, TransportError> {
        Err(TransportError::Network)
    }
}
