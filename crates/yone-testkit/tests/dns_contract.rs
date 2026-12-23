mod common;

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::task::{Context, Poll};
use std::time::Duration;

use common::{counting_waker, wait_until};
use yone_runtime::RuntimeEnv;
use yone_testkit::{DnsQuery, DnsStub, TestEnv, MAX_CNAME_DEPTH};

#[tokio::test]
async fn configured_records_aliases_ttl_and_query_log_are_observable() {
    let env = TestEnv::new();
    let dns = env.dns().clone();
    assert!(dns.queries().is_empty());

    let v4 = Ipv4Addr::new(192, 0, 2, 7);
    dns.set_a("Example.Test.", &[v4], Duration::from_secs(60));
    assert_eq!(dns.ttl("example.test"), Some(Duration::from_secs(60)));
    assert!(
        dns.queries().is_empty(),
        "TTL inspection must not count as a lookup"
    );
    assert_eq!(
        dns.resolve("EXAMPLE.test.", 443).await.unwrap(),
        vec![SocketAddr::new(IpAddr::V4(v4), 443)]
    );
    assert_eq!(
        dns.queries(),
        vec![DnsQuery {
            host: "example.test".to_owned(),
            port: 443,
        }]
    );

    let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
    dns.set_aaaa("v6.test", &[v6], Duration::from_secs(30));
    dns.set_cname("Alias.Test.", "v6.test");
    assert_eq!(dns.ttl("alias.test."), Some(Duration::from_secs(30)));
    assert_eq!(dns.queries().len(), 1);
    assert_eq!(
        dns.resolve("alias.test", 8443).await.unwrap(),
        vec![SocketAddr::new(IpAddr::V6(v6), 8443)]
    );
    assert_eq!(dns.queries().len(), 2);
    assert_eq!(dns.queries()[1].host, "alias.test");
    assert_eq!(dns.queries()[1].port, 8443);

    dns.set_addresses(
        "multi.test",
        &[IpAddr::V4(v4), IpAddr::V6(v6)],
        Duration::from_secs(10),
    );
    assert_eq!(
        dns.resolve("multi.test", 80).await.unwrap(),
        vec![
            SocketAddr::new(IpAddr::V4(v4), 80),
            SocketAddr::new(IpAddr::V6(v6), 80),
        ]
    );
    assert_eq!(dns.queries().len(), 3);
    dns.clear_queries();
    assert!(dns.queries().is_empty());
    assert_eq!(dns.ttl("multi.test"), Some(Duration::from_secs(10)));
}

#[tokio::test]
async fn unknown_hosts_and_configured_dns_failures_are_explicit() {
    let dns = DnsStub::new();
    let error = dns.resolve("missing.test", 80).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(error.to_string().contains("NXDOMAIN"));

    dns.set_nxdomain("nx.test");
    let error = dns.resolve("nx.test", 81).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(error.to_string().contains("NXDOMAIN"));

    dns.set_servfail("sf.test");
    let error = dns.resolve("sf.test", 853).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert!(error.to_string().contains("SERVFAIL"));
    assert_eq!(
        dns.queries(),
        vec![
            DnsQuery {
                host: "missing.test".to_owned(),
                port: 80
            },
            DnsQuery {
                host: "nx.test".to_owned(),
                port: 81
            },
            DnsQuery {
                host: "sf.test".to_owned(),
                port: 853
            },
        ]
    );
    dns.remove("nx.test");
    assert_eq!(
        dns.resolve("nx.test", 81).await.unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    dns.remove("sf.test");
    assert_eq!(dns.ttl("sf.test"), None);
}

#[tokio::test]
async fn cname_boundary_and_cycles_are_bounded_by_invalid_data_errors() {
    let dns = DnsStub::new();
    let target = Ipv4Addr::new(192, 0, 2, 55);
    for index in 0..MAX_CNAME_DEPTH {
        dns.set_cname(&format!("h{index}.test"), &format!("h{}.test", index + 1));
    }
    let leaf = format!("h{MAX_CNAME_DEPTH}.test");
    dns.set_a(&leaf, &[target], Duration::from_secs(1));
    assert_eq!(
        dns.resolve("h0.test", 443).await.unwrap(),
        vec![SocketAddr::new(IpAddr::V4(target), 443)]
    );
    assert_eq!(dns.ttl("h0.test"), Some(Duration::from_secs(1)));

    dns.set_cname(
        &format!("h{MAX_CNAME_DEPTH}.test"),
        &format!("h{}.test", MAX_CNAME_DEPTH + 1),
    );
    dns.set_a(
        &format!("h{}.test", MAX_CNAME_DEPTH + 1),
        &[target],
        Duration::from_secs(1),
    );
    let error = dns.resolve("h0.test", 443).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("CNAME"));
    assert_eq!(dns.ttl("h0.test"), None);

    dns.set_cname("loop-a.test", "loop-b.test");
    dns.set_cname("loop-b.test", "loop-a.test");
    let error = dns.resolve("loop-a.test", 443).await.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("CNAME"));
}

#[tokio::test]
async fn pending_resolution_is_observable_and_cancelled_by_a_manual_timeout() {
    let env = TestEnv::new();
    let dns = env.dns().clone();
    dns.set_pending("slow.test");
    let (waker, hits) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    let mut direct = Box::pin(dns.resolve("slow.test", 80));
    assert!(matches!(direct.as_mut().poll(&mut cx), Poll::Pending));
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
    drop(direct);
    assert_eq!(
        dns.queries(),
        vec![DnsQuery {
            host: "slow.test".to_owned(),
            port: 80
        }]
    );

    dns.clear_queries();
    let probe = env.clone();
    let task = tokio::spawn(async move {
        probe
            .timeout(Duration::from_secs(10), probe.resolve("slow.test", 80))
            .await
    });
    wait_until(|| !dns.queries().is_empty(), "pending lookup logged").await;
    tokio::task::yield_now().await;
    assert_eq!(env.clock().pending_timers(), 1);
    env.clock().advance(Duration::from_secs(9));
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    env.clock().advance(Duration::from_secs(1));
    wait_until(|| task.is_finished(), "manual DNS timeout").await;
    assert!(task.await.unwrap().is_err());
    assert_eq!(
        dns.queries(),
        vec![DnsQuery {
            host: "slow.test".to_owned(),
            port: 80
        }]
    );
    assert_eq!(env.clock().pending_timers(), 0);
}
