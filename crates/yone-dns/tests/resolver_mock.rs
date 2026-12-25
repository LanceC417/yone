mod common;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::*;
use tokio::sync::Notify;
use yone_dns::*;

#[allow(dead_code)]
#[derive(Clone, Debug)]
struct Call {
    server: NameServer,
    name: Name,
    qtype: RecordType,
    respect_rules: bool,
    timeout: Duration,
}

struct Gate {
    armed: AtomicBool,
    started: Notify,
    release: Notify,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            armed: AtomicBool::new(true),
            started: Notify::new(),
            release: Notify::new(),
        })
    }
}

type Reply = Box<dyn Fn(&NameServer, &DnsMessage) -> Result<Vec<u8>, TransportError> + Send + Sync>;

struct MockTransport {
    reply: Reply,
    calls: Mutex<Vec<Call>>,
    gate: Option<Arc<Gate>>,
}

impl MockTransport {
    fn new(
        reply: impl Fn(&NameServer, &DnsMessage) -> Result<Vec<u8>, TransportError>
            + Send
            + Sync
            + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            reply: Box::new(reply),
            calls: Mutex::new(Vec::new()),
            gate: None,
        })
    }
    fn gated(
        gate: Arc<Gate>,
        reply: impl Fn(&NameServer, &DnsMessage) -> Result<Vec<u8>, TransportError>
            + Send
            + Sync
            + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            reply: Box::new(reply),
            calls: Mutex::new(Vec::new()),
            gate: Some(gate),
        })
    }
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl DnsTransport for MockTransport {
    async fn exchange(
        &self,
        server: &NameServer,
        query: &[u8],
        context: &TransportContext,
    ) -> Result<Vec<u8>, TransportError> {
        let question = decode_message(query).expect("resolver emits valid query");
        self.calls.lock().unwrap().push(Call {
            server: server.clone(),
            name: question.questions[0].name.clone(),
            qtype: question.questions[0].qtype,
            respect_rules: context.respect_rules,
            timeout: context.timeout,
        });
        if let Some(gate) = &self.gate {
            if gate.armed.swap(false, Ordering::SeqCst) {
                let released = gate.release.notified();
                gate.started.notify_one();
                released.await;
            }
        }
        (self.reply)(server, &question)
    }
}

fn server_last_octet(server: &NameServer) -> u8 {
    let addr = match server {
        NameServer::Udp(a) | NameServer::Tcp(a) => *a,
        other => panic!("unexpected {other:?}"),
    };
    match addr.ip() {
        IpAddr::V4(ip) => ip.octets()[3],
        _ => panic!("fixture is IPv4"),
    }
}

fn positive_ip(message: &DnsMessage, last: u8, ttl: u32) -> Vec<u8> {
    let question = &message.questions[0];
    if question.qtype != RecordType::A {
        return response(message, ResponseCode::NoError, vec![], vec![]);
    }
    response(
        message,
        ResponseCode::NoError,
        vec![a(question.name.as_str(), ttl, [203, 0, 113, last])],
        vec![],
    )
}

fn answer_ips(lookup: &Lookup) -> Vec<Ipv4Addr> {
    lookup
        .records
        .iter()
        .filter_map(|record| match record.rdata {
            RData::A(ip) => Some(ip),
            _ => None,
        })
        .collect()
}

fn udp(o: u8) -> String {
    format!("udp://10.0.0.{o}:53")
}

#[tokio::test]
async fn hosts_policies_priority_and_respect_rules_context() {
    let config = DnsConfig::builder()
        .nameservers([udp(1), "tcp://10.0.0.2:53".to_owned()])
        .nameserver_policy("=api.example.test", [udp(3)])
        .nameserver_policy(".example.test", [udp(4)])
        .nameserver_policy("*.svc.example.test", [udp(5)])
        .nameserver_policy("www.*", ["tcp://10.0.0.6:53"])
        .hosts_entry("Forced.Example.", "192.0.2.44".parse().unwrap())
        .respect_rules(true)
        .request_timeout(Duration::from_millis(1234))
        .build()
        .unwrap();
    let mock = MockTransport::new(|server, q| {
        let n = server_last_octet(server);
        match q.questions[0].qtype {
            RecordType::A => Ok(positive_ip(q, n, 0)),
            _ => Ok(response(q, ResponseCode::NoError, vec![], vec![])),
        }
    });
    let resolver = DnsResolver::with_transport(config, mock.clone()).unwrap();
    for (host, expected) in [
        ("api.example.test", 3u8),
        ("x.svc.example.test", 5),
        ("deep.api.example.test", 4),
        ("x.example.test", 4),
        ("www.other.test", 6),
        ("www.example.test", 4), // suffix policies outrank prefix policies
        ("unmatched.test", 1),
    ] {
        let found = resolver.lookup(host, RecordType::A).await.unwrap();
        assert_eq!(
            answer_ips(&found),
            vec![Ipv4Addr::new(203, 0, 113, expected)],
            "policy for {host}"
        );
        assert!(!found.from_cache);
    }
    let calls = mock.calls();
    assert_eq!(calls.len(), 7);
    for call in &calls {
        assert!(call.respect_rules);
        assert_eq!(call.timeout, Duration::from_millis(1234));
    }
    assert!(matches!(calls[0].server, NameServer::Udp(addr) if addr.to_string() == "10.0.0.3:53"));
    assert!(matches!(calls[1].server, NameServer::Udp(addr) if addr.to_string() == "10.0.0.5:53"));
    assert!(matches!(calls[2].server, NameServer::Udp(addr) if addr.to_string() == "10.0.0.4:53"));
    assert!(matches!(calls[5].server, NameServer::Udp(addr) if addr.to_string() == "10.0.0.4:53"));
    assert!(matches!(calls[6].server, NameServer::Udp(addr) if addr.to_string() == "10.0.0.1:53"));

    // Hosts and IP literals never reach policy, cache, or transport.
    let before = mock.calls().len();
    assert_eq!(
        resolver.resolve("forced.example", 443).await.unwrap(),
        vec!["192.0.2.44:443".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(
        resolver.resolve("2001:db8::1", 853).await.unwrap(),
        vec!["[2001:db8::1]:853".parse::<SocketAddr>().unwrap()]
    );
    let hosted = resolver
        .lookup("forced.example.", RecordType::A)
        .await
        .unwrap();
    assert_eq!(answer_ips(&hosted), vec![Ipv4Addr::new(192, 0, 2, 44)]);
    assert!(!hosted.from_cache);
    assert_eq!(
        resolver.lookup("forced.example", RecordType::AAAA).await,
        Err(DnsError::NoRecords)
    );
    assert!(matches!(
        resolver.resolve("bad host", 80).await,
        Err(DnsError::InvalidName(_))
    ));
    assert!(matches!(
        resolver.lookup("*", RecordType::A).await,
        Err(DnsError::InvalidName(_))
    ));
    assert!(matches!(
        resolver.lookup("api.example.test", RecordType::ANY).await,
        Err(DnsError::InvalidInput(_))
    ));
    assert!(matches!(
        resolver.lookup("api.example.test", RecordType::OPT).await,
        Err(DnsError::InvalidInput(_))
    ));
    assert_eq!(mock.calls().len(), before);
}

#[tokio::test]
async fn wildcard_hosts_match_only_strict_subdomains_with_specificity() {
    let v4_default: IpAddr = "192.0.2.20".parse().unwrap();
    let v6_default: IpAddr = "2001:db8::20".parse().unwrap();
    let exact_v4: IpAddr = "192.0.2.10".parse().unwrap();
    let deep_v4: IpAddr = "192.0.2.30".parse().unwrap();
    let config = DnsConfig::builder()
        .nameservers([udp(1)])
        .hosts_entry("exact.wild.example.test", exact_v4)
        .wildcard_hosts_entry("Wild.Example.Test.", v4_default)
        .wildcard_hosts_entry("wild.example.test", v6_default)
        .wildcard_hosts_entry("deep.wild.example.test", deep_v4)
        .build()
        .unwrap();
    let mock = MockTransport::new(|server, q| {
        let n = server_last_octet(server);
        Ok(match q.questions[0].qtype {
            RecordType::A => positive_ip(q, n, 0),
            _ => response(q, ResponseCode::NoError, vec![], vec![]),
        })
    });
    let resolver = DnsResolver::with_transport(config, mock.clone()).unwrap();

    // Exact entries win over every wildcard, including for case and trailing
    // dot variants parsed to the same canonical name.
    assert_eq!(
        resolver
            .resolve("EXACT.wild.example.test.", 443)
            .await
            .unwrap(),
        vec![SocketAddr::new(exact_v4, 443)]
    );
    assert_eq!(
        resolver
            .lookup("exact.wild.example.test", RecordType::AAAA)
            .await,
        Err(DnsError::NoRecords)
    );

    // A wildcard returns its addresses in configured order and never merges
    // in addresses from a broader or more specific suffix.
    assert_eq!(
        resolver
            .resolve("child.wild.example.test", 853)
            .await
            .unwrap(),
        vec![
            SocketAddr::new(v4_default, 853),
            SocketAddr::new(v6_default, 853)
        ]
    );
    let a = resolver
        .lookup("child.wild.example.test", RecordType::A)
        .await
        .unwrap();
    assert_eq!(answer_ips(&a), vec![Ipv4Addr::new(192, 0, 2, 20)]);
    assert!(!a.from_cache);

    // The wildcard suffix itself is not matched. It is answered by upstream,
    // while the same suffix under our other wildcard is matched by that
    // broader entry and has no upstream query.
    assert!(mock.calls().is_empty());
    assert_eq!(
        resolver
            .resolve("deep.wild.example.test", 443)
            .await
            .unwrap(),
        vec![
            SocketAddr::new(v4_default, 443),
            SocketAddr::new(v6_default, 443)
        ]
    );
    assert!(mock.calls().is_empty());

    // A strict descendant of the more specific wildcard selects only that
    // entry's addresses (no IPv6 address from the broader suffix).
    assert_eq!(
        resolver
            .resolve("x.deep.wild.example.test", 443)
            .await
            .unwrap(),
        vec![SocketAddr::new(deep_v4, 443)]
    );
    assert_eq!(
        resolver
            .lookup("x.deep.wild.example.test", RecordType::AAAA)
            .await,
        Err(DnsError::NoRecords)
    );
    assert!(mock.calls().is_empty());

    // The suffix and names that merely share trailing characters fall through
    // to ordinary resolution.
    assert_eq!(
        resolver
            .lookup("wild.example.test", RecordType::A)
            .await
            .unwrap()
            .records[0]
            .rdata,
        RData::A(Ipv4Addr::new(203, 0, 113, 1))
    );
    assert_eq!(
        resolver.resolve("notwild.example.test", 80).await.unwrap(),
        vec!["203.0.113.1:80".parse::<SocketAddr>().unwrap()]
    );
    assert_eq!(mock.calls().len(), 3);
    assert!(mock.calls().iter().all(
        |call| matches!(call.server, NameServer::Udp(addr) if addr.to_string() == "10.0.0.1:53")
    ));

    // IPv6 filtering still applies after the winning wildcard is chosen and
    // does not fall back to DNS when the selected hosts address family is off.
    let v4_only = DnsConfig::builder()
        .nameservers([udp(1)])
        .wildcard_hosts_entry("v6only.example.test", v6_default)
        .wildcard_hosts_entry("mixed.example.test", v6_default)
        .wildcard_hosts_entry("mixed.example.test", v4_default)
        .ipv6(false)
        .build()
        .unwrap();
    let resolver = DnsResolver::with_transport(v4_only, mock.clone()).unwrap();
    assert_eq!(
        resolver.resolve("sub.v6only.example.test", 443).await,
        Err(DnsError::NoRecords)
    );
    assert_eq!(
        resolver
            .resolve("sub.mixed.example.test", 443)
            .await
            .unwrap(),
        vec![SocketAddr::new(v4_default, 443)]
    );
    assert_eq!(mock.calls().len(), 3);

    let invalid = DnsConfig::builder()
        .nameserver(&udp(1))
        .wildcard_hosts_entry("bad host", v4_default)
        .build()
        .unwrap_err();
    assert!(matches!(
        invalid,
        DnsError::Config("invalid wildcard hosts suffix")
    ));
}

#[tokio::test]
async fn fallback_policy_filters_and_primary_failover() {
    let reply = |server: &NameServer, q: &DnsMessage| -> Result<Vec<u8>, TransportError> {
        let n = server_last_octet(server);
        let host = q.questions[0].name.as_str();
        if n == 1 {
            match host {
                "timeout.test" => return Err(TransportError::Timeout),
                "servfail.test" => return Ok(response(q, ResponseCode::ServFail, vec![], vec![])),
                "nx.test" => return Ok(response(q, ResponseCode::NxDomain, vec![], vec![])),
                "empty.test" => return Ok(response(q, ResponseCode::NoError, vec![], vec![])),
                _ => {}
            }
        }
        Ok(positive_ip(q, n, 60))
    };
    let default_config = DnsConfig::builder()
        .nameserver(&udp(1))
        .fallback_uri(&udp(9))
        .build()
        .unwrap();
    let mock = MockTransport::new(reply);
    let resolver = DnsResolver::with_transport(default_config, mock.clone()).unwrap();
    assert_eq!(
        answer_ips(
            &resolver
                .lookup("timeout.test", RecordType::A)
                .await
                .unwrap()
        ),
        vec![Ipv4Addr::new(203, 0, 113, 9)]
    );
    assert_eq!(
        mock.calls()
            .iter()
            .map(|c| server_last_octet(&c.server))
            .collect::<Vec<_>>(),
        vec![1, 9]
    );
    assert_eq!(
        answer_ips(
            &resolver
                .lookup("servfail.test", RecordType::A)
                .await
                .unwrap()
        ),
        vec![Ipv4Addr::new(203, 0, 113, 9)]
    );
    assert_eq!(
        resolver.lookup("nx.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(
        resolver.lookup("empty.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NoError))
    );
    let calls = mock.calls();
    assert_eq!(calls.len(), 6);
    assert!(calls.iter().all(|c| !c.respect_rules));

    let filter = FallbackFilter {
        on_transport_error: false,
        on_server_failure: false,
        on_nxdomain: true,
        on_empty: true,
    };
    let selective = DnsConfig::builder()
        .nameserver(&udp(1))
        .fallback_uri(&udp(9))
        .fallback_filter(filter)
        .build()
        .unwrap();
    let mock = MockTransport::new(reply);
    let resolver = DnsResolver::with_transport(selective, mock.clone()).unwrap();
    assert_eq!(
        resolver.lookup("timeout.test", RecordType::A).await,
        Err(DnsError::Transport(TransportError::Timeout))
    );
    assert_eq!(
        resolver.lookup("servfail.test", RecordType::A).await,
        Err(DnsError::ResponseCode(ResponseCode::ServFail))
    );
    assert_eq!(mock.calls().len(), 2);
    assert_eq!(
        answer_ips(&resolver.lookup("nx.test", RecordType::A).await.unwrap()),
        vec![Ipv4Addr::new(203, 0, 113, 9)]
    );
    assert_eq!(
        answer_ips(&resolver.lookup("empty.test", RecordType::A).await.unwrap()),
        vec![Ipv4Addr::new(203, 0, 113, 9)]
    );
    assert_eq!(mock.calls().len(), 6);

    let two_primaries = DnsConfig::builder()
        .nameservers([udp(1), udp(2)])
        .fallback_uri(&udp(9))
        .build()
        .unwrap();
    let mock = MockTransport::new(reply);
    let resolver = DnsResolver::with_transport(two_primaries, mock.clone()).unwrap();
    assert_eq!(
        answer_ips(
            &resolver
                .lookup("timeout.test", RecordType::A)
                .await
                .unwrap()
        ),
        vec![Ipv4Addr::new(203, 0, 113, 2)]
    );
    assert_eq!(
        mock.calls()
            .iter()
            .map(|c| server_last_octet(&c.server))
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
}

#[tokio::test(start_paused = true)]
async fn resolver_cache_ttls_bounds_negative_hits_and_expiry() {
    let config = DnsConfig::builder()
        .nameserver(&udp(1))
        .cache_ttl(1, 3)
        .build()
        .unwrap();
    let mock = MockTransport::new(|_, q| {
        let host = q.questions[0].name.as_str();
        match host {
            "ttl.test" => Ok(positive_ip(q, 1, 2)),
            "zero.test" => Ok(positive_ip(q, 2, 0)),
            "high.test" => Ok(positive_ip(q, 3, 100)),
            "neg.test" => Ok(response(
                q,
                ResponseCode::NxDomain,
                vec![],
                vec![soa("example.test", 2, 100)],
            )),
            "nodata.test" => Ok(response(q, ResponseCode::NoError, vec![], vec![])),
            _ => Err(TransportError::Network),
        }
    });
    let resolver = DnsResolver::with_transport(config, mock.clone()).unwrap();

    let first = resolver.lookup("ttl.test", RecordType::A).await.unwrap();
    assert!(!first.from_cache);
    assert_eq!(mock.calls().len(), 1);
    let hit = resolver.lookup("ttl.test", RecordType::A).await.unwrap();
    assert!(hit.from_cache);
    assert_eq!(answer_ips(&hit), vec![Ipv4Addr::new(203, 0, 113, 1)]);
    assert!(
        (1..=2).contains(&hit.records[0].ttl),
        "remaining ttl {}",
        hit.records[0].ttl
    );
    assert_eq!(mock.calls().len(), 1);
    assert_eq!(resolver.cache_stats().hits, 1);
    tokio::time::advance(Duration::from_secs(2)).await;
    let after = resolver.lookup("ttl.test", RecordType::A).await.unwrap();
    assert!(!after.from_cache);
    assert_eq!(mock.calls().len(), 2);
    assert!(resolver.cache_stats().expired >= 1);

    assert_eq!(
        resolver.lookup("neg.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(mock.calls().len(), 3);
    assert_eq!(
        resolver.lookup("neg.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(mock.calls().len(), 3);
    let stats = resolver.cache_stats();
    assert_eq!(stats.negative_hits, 1);
    assert_eq!(stats.entries, 2); // refreshed ttl.test plus neg.test
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(
        resolver.lookup("neg.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(mock.calls().len(), 4);

    // Zero-TTL answers are raised to min_ttl; very large TTLs are capped at max_ttl.
    let zero = resolver.lookup("zero.test", RecordType::A).await.unwrap();
    assert!(!zero.from_cache);
    let zero_hit = resolver.lookup("zero.test", RecordType::A).await.unwrap();
    assert!(zero_hit.from_cache);
    assert_eq!(zero_hit.records[0].ttl, 1);
    let high = resolver.lookup("high.test", RecordType::A).await.unwrap();
    assert!(!high.from_cache);
    let calls = mock.calls().len();
    assert!(
        resolver
            .lookup("high.test", RecordType::A)
            .await
            .unwrap()
            .from_cache
    );
    tokio::time::advance(Duration::from_secs(3)).await;
    let high2 = resolver.lookup("high.test", RecordType::A).await.unwrap();
    assert!(!high2.from_cache);
    assert_eq!(mock.calls().len(), calls + 1);

    // NODATA is a cacheable negative answer even with NoError status.
    assert_eq!(
        resolver.lookup("nodata.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NoError))
    );
    let calls = mock.calls().len();
    assert_eq!(
        resolver.lookup("nodata.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NoError))
    );
    assert_eq!(mock.calls().len(), calls);
    assert!(resolver.cache_stats().negative_hits >= 2);

    // Expired entries do not consume capacity after bounded time passes.
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(resolver.purge_expired() >= 2);
    assert_eq!(resolver.cache_stats().entries, 0);
}

#[tokio::test]
async fn resolver_cache_capacity_lru_and_invalidation() {
    let config = DnsConfig::builder()
        .nameserver(&udp(1))
        .cache_capacity(2)
        .build()
        .unwrap();
    let mock = MockTransport::new(|_, q| {
        let n = q.questions[0].name.as_str().as_bytes()[0];
        Ok(positive_ip(q, n, 60))
    });
    let resolver = DnsResolver::with_transport(config, mock.clone()).unwrap();
    for host in ["one.test", "two.test"] {
        assert!(
            !resolver
                .lookup(host, RecordType::A)
                .await
                .unwrap()
                .from_cache
        );
    }
    assert_eq!(mock.calls().len(), 2);
    assert!(
        resolver
            .lookup("one.test", RecordType::A)
            .await
            .unwrap()
            .from_cache
    );
    let three = resolver.lookup("three.test", RecordType::A).await.unwrap();
    assert!(!three.from_cache);
    let stats = resolver.cache_stats();
    assert_eq!(stats.entries, 2);
    assert_eq!(stats.evictions, 1);
    assert_eq!(stats.max_entries, 2);
    // Recency: one was touched before three was inserted, so two was evicted.
    assert!(
        resolver
            .lookup("one.test", RecordType::A)
            .await
            .unwrap()
            .from_cache
    );
    let two = resolver.lookup("two.test", RecordType::A).await.unwrap();
    assert!(!two.from_cache);
    assert_eq!(mock.calls().len(), 4);
    assert_eq!(resolver.cache_stats().entries, 2);
    assert_eq!(resolver.cache_config().max_entries, 2);

    resolver.invalidate("two.test").unwrap();
    assert!(
        !resolver
            .lookup("two.test", RecordType::A)
            .await
            .unwrap()
            .from_cache
    );
    assert_eq!(mock.calls().len(), 5);
    resolver
        .invalidate_type("two.test", RecordType::AAAA)
        .unwrap();
    assert!(
        resolver
            .lookup("two.test", RecordType::A)
            .await
            .unwrap()
            .from_cache
    );
    resolver.clear_cache();
    assert_eq!(resolver.cache_stats().entries, 0);
    resolver.clear_cache();
    assert!(resolver.cache_stats().invalidations >= 3);
}

#[tokio::test]
async fn cache_injection_validation_anti_loop_and_stale_fill_rejection() {
    let config = DnsConfig::builder().nameserver(&udp(1)).build().unwrap();
    let reply = |_: &NameServer, q: &DnsMessage| -> Result<Vec<u8>, TransportError> {
        let last = if q.questions[0].name.as_str() == "inject.test" {
            7
        } else {
            8
        };
        Ok(positive_ip(q, last, 60))
    };
    // Plain positive/negative injection, v4+v6 insertion, and invalidation.
    let mock = MockTransport::new(reply);
    let resolver = DnsResolver::with_transport(config.clone(), mock.clone()).unwrap();
    resolver
        .cache_insert_addresses(
            "inject.test",
            &["192.0.2.6".parse().unwrap(), "2001:db8::6".parse().unwrap()],
            300,
        )
        .unwrap();
    let v4_hit = resolver
        .lookup("INJECT.TEST.", RecordType::A)
        .await
        .unwrap();
    assert!(v4_hit.from_cache);
    assert_eq!(answer_ips(&v4_hit), vec![Ipv4Addr::new(192, 0, 2, 6)]);
    let v6_hit = resolver
        .lookup("inject.test", RecordType::AAAA)
        .await
        .unwrap();
    assert!(v6_hit.from_cache);
    assert!(matches!(v6_hit.records[0].rdata, RData::AAAA(_)));
    let both = resolver.resolve("inject.test", 8443).await.unwrap();
    assert_eq!(both.len(), 2);
    assert_eq!(mock.calls().len(), 0);
    resolver.invalidate("inject.test").unwrap();
    let fresh = resolver.lookup("inject.test", RecordType::A).await.unwrap();
    assert!(!fresh.from_cache);
    assert_eq!(answer_ips(&fresh), vec![Ipv4Addr::new(203, 0, 113, 7)]);
    assert_eq!(mock.calls().len(), 1);
    assert!(
        resolver
            .lookup("inject.test", RecordType::A)
            .await
            .unwrap()
            .from_cache
    );
    assert_eq!(mock.calls().len(), 1);

    resolver
        .cache_insert_negative("missing.test", RecordType::A, ResponseCode::NxDomain, 120)
        .unwrap();
    assert_eq!(
        resolver.lookup("missing.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(mock.calls().len(), 1);
    assert!(resolver.cache_stats().negative_hits >= 1);
    assert!(matches!(
        resolver.cache_insert_addresses("inject.test", &[], 30),
        Err(DnsError::InvalidInput(_))
    ));
    assert!(matches!(
        resolver.cache_insert_addresses("bad host", &["192.0.2.1".parse().unwrap()], 30),
        Err(DnsError::InvalidName(_))
    ));
    assert!(matches!(
        resolver.cache_insert_negative("x.test", RecordType::A, ResponseCode::ServFail, 30),
        Err(DnsError::InvalidInput(_))
    ));
    assert!(matches!(
        resolver.cache_insert_negative("x.test", RecordType::ANY, ResponseCode::NxDomain, 30),
        Err(DnsError::InvalidInput(_))
    ));
    assert!(matches!(
        resolver.cache_insert_negative("x.test", RecordType::OPT, ResponseCode::NxDomain, 30),
        Err(DnsError::InvalidInput(_))
    ));
    // TTL zero clamps to min_ttl zero: insertion is skipped and does not overwrite.
    let before = resolver.cache_stats().invalidations;
    resolver
        .cache_insert_addresses("zero-inject.test", &["192.0.2.9".parse().unwrap()], 0)
        .unwrap();
    assert_eq!(resolver.cache_stats().invalidations, before);
    assert!(
        resolver
            .lookup("zero-inject.test", RecordType::A)
            .await
            .unwrap()
            .records
            .len()
            == 1
    );

    // An upstream fill that was already in flight when an explicit entry was
    // injected must not overwrite the injection on completion.
    let gate = Gate::new();
    let mock = MockTransport::gated(gate.clone(), reply);
    let resolver = Arc::new(DnsResolver::with_transport(config, mock.clone()).unwrap());
    let task = {
        let resolver = resolver.clone();
        tokio::spawn(async move { resolver.lookup("loop.test", RecordType::A).await })
    };
    tokio::time::timeout(Duration::from_secs(2), gate.started.notified())
        .await
        .expect("leader started");
    assert_eq!(mock.calls().len(), 1);
    resolver
        .cache_insert_addresses("loop.test", &["192.0.2.66".parse().unwrap()], 300)
        .unwrap();
    gate.release.notify_one();
    let leader = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("leader finished")
        .unwrap()
        .unwrap();
    assert_eq!(answer_ips(&leader), vec![Ipv4Addr::new(203, 0, 113, 8)]);
    assert!(!leader.from_cache);
    assert_eq!(mock.calls().len(), 1);
    let after = resolver.lookup("loop.test", RecordType::A).await.unwrap();
    assert!(after.from_cache);
    assert_eq!(answer_ips(&after), vec![Ipv4Addr::new(192, 0, 2, 66)]);
    assert_eq!(mock.calls().len(), 1);
    let stats = resolver.cache_stats();
    assert_eq!(stats.stale_fills_dropped, 1);
}

#[tokio::test]
async fn concurrent_lookups_for_same_key_are_coalesced() {
    let config = DnsConfig::builder().nameserver(&udp(1)).build().unwrap();
    let gate = Gate::new();
    let mock = MockTransport::gated(gate.clone(), |_, q| Ok(positive_ip(q, 23, 60)));
    let resolver = Arc::new(DnsResolver::with_transport(config, mock.clone()).unwrap());
    let first = {
        let resolver = resolver.clone();
        tokio::spawn(async move { resolver.lookup("single.test", RecordType::A).await })
    };
    tokio::time::timeout(Duration::from_secs(2), gate.started.notified())
        .await
        .expect("leader started");
    let follower = {
        let resolver = resolver.clone();
        tokio::spawn(async move { resolver.lookup("single.test", RecordType::A).await })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(mock.calls().len(), 1);
    gate.release.notify_one();
    let one = tokio::time::timeout(Duration::from_secs(2), first)
        .await
        .expect("first")
        .unwrap()
        .unwrap();
    let two = tokio::time::timeout(Duration::from_secs(2), follower)
        .await
        .expect("follower")
        .unwrap()
        .unwrap();
    assert_eq!(one, two);
    assert_eq!(answer_ips(&two), vec![Ipv4Addr::new(203, 0, 113, 23)]);
    assert_eq!(mock.calls().len(), 1);
    let cached = resolver.lookup("single.test", RecordType::A).await.unwrap();
    assert!(cached.from_cache);
    assert_eq!(mock.calls().len(), 1);
    assert_eq!(resolver.cache_stats().entries, 1);
}

#[tokio::test]
async fn subtree_invalidation_evicts_apex_descendants_and_negatives_at_label_boundaries() {
    let config = DnsConfig::builder().nameserver(&udp(1)).build().unwrap();
    let mock = MockTransport::new(|_, q| Ok(positive_ip(q, 77, 60)));
    let resolver = DnsResolver::with_transport(config, mock.clone()).unwrap();
    let address = |raw: &str| raw.parse::<IpAddr>().unwrap();
    resolver
        .cache_insert_addresses(
            "cache.tree.test",
            &[address("192.0.2.1"), address("2001:db8::1")],
            300,
        )
        .unwrap();
    for (host, last) in [
        ("a.cache.tree.test", "192.0.2.11"),
        ("x.y.cache.tree.test", "192.0.2.12"),
        ("tree.test", "192.0.2.20"),
        ("notcache.tree.test", "192.0.2.21"),
        ("othercache.tree.test", "192.0.2.22"),
        ("other.test", "192.0.2.23"),
        ("cache.tree.test.example", "192.0.2.24"),
    ] {
        resolver
            .cache_insert_addresses(host, &[address(last)], 300)
            .unwrap();
    }
    resolver
        .cache_insert_negative(
            "missing.a.cache.tree.test",
            RecordType::A,
            ResponseCode::NxDomain,
            300,
        )
        .unwrap();
    assert!(
        resolver
            .lookup("cache.tree.test", RecordType::AAAA)
            .await
            .unwrap()
            .from_cache
    );
    assert_eq!(
        resolver
            .lookup("missing.a.cache.tree.test", RecordType::A)
            .await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(mock.calls().len(), 0);
    let before = resolver.cache_stats();
    assert_eq!(before.entries, 10);
    assert_eq!(before.invalidations, 0);
    for malformed in ["", "bad host", "double..dot.test"] {
        assert!(matches!(
            resolver.invalidate_subtree(malformed),
            Err(DnsError::InvalidName(_))
        ));
    }
    let unchanged = resolver.cache_stats();
    assert_eq!(unchanged.entries, 10);
    assert_eq!(unchanged.invalidations, 0);

    resolver.invalidate_subtree("CACHE.TREE.TEST.").unwrap();
    let after = resolver.cache_stats();
    assert_eq!(after.entries, 5);
    assert_eq!(after.invalidations, 1);
    assert_eq!(after.stale_fills_dropped, 0);
    for (host, last) in [
        ("tree.test", [192, 0, 2, 20]),
        ("NOTCACHE.TREE.TEST.", [192, 0, 2, 21]),
        ("othercache.tree.test", [192, 0, 2, 22]),
        ("other.test", [192, 0, 2, 23]),
        ("cache.tree.test.example", [192, 0, 2, 24]),
    ] {
        let hit = resolver.lookup(host, RecordType::A).await.unwrap();
        assert!(hit.from_cache, "{host}");
        assert_eq!(answer_ips(&hit), vec![Ipv4Addr::from(last)]);
    }
    assert_eq!(mock.calls().len(), 0);
    for host in [
        "cache.tree.test",
        "a.cache.tree.test",
        "x.y.cache.tree.test",
        "missing.a.cache.tree.test",
    ] {
        let fresh = resolver.lookup(host, RecordType::A).await.unwrap();
        assert!(!fresh.from_cache, "{host}");
        assert_eq!(answer_ips(&fresh), vec![Ipv4Addr::new(203, 0, 113, 77)]);
    }
    assert_eq!(mock.calls().len(), 4);
    let refilled = resolver.cache_stats();
    assert_eq!(refilled.entries, 9);
    assert_eq!(refilled.invalidations, 1);
    for host in ["tree.test", "notcache.tree.test", "other.test"] {
        assert!(
            resolver
                .lookup(host, RecordType::A)
                .await
                .unwrap()
                .from_cache
        );
    }
    assert_eq!(mock.calls().len(), 4);

    for expected in [2, 3] {
        resolver.invalidate_subtree("unmatched.tree.test").unwrap();
        let empty_match = resolver.cache_stats();
        assert_eq!(empty_match.entries, 9);
        assert_eq!(empty_match.invalidations, expected);
        assert_eq!(empty_match.stale_fills_dropped, 0);
    }
    let disabled = DnsResolver::with_transport(
        DnsConfig::builder()
            .nameserver(&udp(2))
            .cache_enabled(false)
            .build()
            .unwrap(),
        mock.clone(),
    )
    .unwrap();
    disabled.invalidate_subtree("empty.tree.test").unwrap();
    let disabled_stats = disabled.cache_stats();
    assert_eq!(disabled_stats.entries, 0);
    assert_eq!(disabled_stats.invalidations, 1);

    resolver.invalidate_subtree(".").unwrap();
    let rooted = resolver.cache_stats();
    assert_eq!(rooted.entries, 0);
    assert_eq!(rooted.invalidations, 4);
    assert_eq!(mock.calls().len(), 4);
}
