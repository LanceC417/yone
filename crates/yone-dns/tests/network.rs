mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use tokio::net::{TcpListener, UdpSocket};
use yone_dns::*;

fn addresses(result: Result<Lookup, DnsError>) -> Vec<IpAddr> {
    result
        .unwrap()
        .records
        .into_iter()
        .filter_map(|record| match record.rdata {
            RData::A(ip) => Some(IpAddr::V4(ip)),
            RData::AAAA(ip) => Some(IpAddr::V6(ip)),
            _ => None,
        })
        .collect()
}

fn fixture_handler(counter: Arc<AtomicUsize>) -> Handler {
    Arc::new(move |query| {
        counter.fetch_add(1, Ordering::SeqCst);
        let question = &query.questions[0];
        let owner = question.name.as_str();
        let answer = match (owner, question.qtype) {
            ("dual.test", RecordType::A) => response(
                query,
                ResponseCode::NoError,
                vec![a("dual.test", 300, [203, 0, 113, 10])],
                vec![],
            ),
            ("dual.test", RecordType::AAAA) => response(
                query,
                ResponseCode::NoError,
                vec![aaaa("dual.test", 300, 10)],
                vec![],
            ),
            ("alias.test", RecordType::A) => response(
                query,
                ResponseCode::NoError,
                vec![
                    cname("alias.test", 120, "target.test"),
                    a("target.test", 120, [203, 0, 113, 42]),
                ],
                vec![],
            ),
            // A CNAME with no AAAA at its target is a valid NODATA response.
            ("alias.test", RecordType::AAAA) => response(
                query,
                ResponseCode::NoError,
                vec![cname("alias.test", 120, "target.test")],
                vec![],
            ),
            ("missing.test", _) => response(
                query,
                ResponseCode::NxDomain,
                vec![],
                vec![soa("test", 30, 30)],
            ),
            ("nodata.test", _) => response(
                query,
                ResponseCode::NoError,
                vec![],
                vec![soa("test", 45, 60)],
            ),
            ("txt.test", RecordType::TXT) => response(
                query,
                ResponseCode::NoError,
                vec![rr(
                    "txt.test",
                    RecordType::TXT,
                    90,
                    RData::TXT(vec![b"hello=yone".to_vec()]),
                )],
                vec![],
            ),
            _ => response(query, ResponseCode::Refused, vec![], vec![]),
        };
        Some(answer)
    })
}

#[tokio::test]
async fn real_udp_server_resolves_records_negative_answers_and_cache_hits() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (addr, server) = udp_server(fixture_handler(counter.clone())).await;
    let resolver = DnsResolver::new(config(&format!("udp://{addr}"))).unwrap();

    // resolve merges A and AAAA; IPv4 first.
    assert_eq!(
        resolver.resolve("dual.test", 8080).await.unwrap(),
        vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 8080),
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10)),
                8080
            ),
        ]
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2); // one A and one AAAA exchange
    assert_eq!(resolver.cache_stats().hits, 0);

    let v4 = resolver.lookup("dual.test", RecordType::A).await.unwrap();
    assert!(v4.from_cache);
    assert_eq!(
        addresses(Ok(v4)),
        vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))]
    );
    let v6 = resolver
        .lookup("dual.test", RecordType::AAAA)
        .await
        .unwrap();
    assert!(v6.from_cache);
    assert_eq!(
        addresses(Ok(v6)),
        vec![IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10))]
    );

    // CNAME is followed only inside the upstream response; the answer is the
    // target record, while absent AAAA at the target is cached NODATA.
    assert_eq!(
        resolver.resolve("alias.test", 443).await.unwrap(),
        vec![SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
            443
        )]
    );
    let alias = resolver.lookup("alias.test", RecordType::A).await.unwrap();
    assert!(alias.from_cache);
    assert_eq!(alias.records.len(), 1);
    assert_eq!(alias.records[0].name, name("target.test"));
    assert_eq!(alias.records[0].record_type, RecordType::A);
    assert_eq!(
        resolver.lookup("alias.test", RecordType::AAAA).await,
        Err(DnsError::Negative(ResponseCode::NoError))
    );

    let calls = counter.load(Ordering::SeqCst);
    assert_eq!(calls, 4);
    assert_eq!(
        resolver.resolve("missing.test", 80).await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(counter.load(Ordering::SeqCst), 6);
    let before = resolver.cache_stats();
    assert_eq!(
        resolver.resolve("missing.test", 80).await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(
        counter.load(Ordering::SeqCst),
        6,
        "NXDOMAIN must be served from negative cache"
    );
    assert_eq!(
        resolver.cache_stats().negative_hits,
        before.negative_hits + 2
    );

    assert_eq!(
        resolver.lookup("nodata.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NoError))
    );
    assert_eq!(
        resolver.lookup("nodata.test", RecordType::AAAA).await,
        Err(DnsError::Negative(ResponseCode::NoError))
    );
    let after_nodata = counter.load(Ordering::SeqCst);
    let stats = resolver.cache_stats();
    assert_eq!(
        resolver.resolve("nodata.test", 80).await,
        Err(DnsError::NoRecords)
    );
    assert_eq!(
        counter.load(Ordering::SeqCst),
        after_nodata,
        "both negative answers must hit cache"
    );
    assert_eq!(
        resolver.cache_stats().negative_hits,
        stats.negative_hits + 2
    );

    let txt = resolver.lookup("txt.test", RecordType::TXT).await.unwrap();
    assert!(!txt.from_cache);
    assert_eq!(
        txt.records[0].rdata,
        RData::TXT(vec![b"hello=yone".to_vec()])
    );
    assert!((1..=90).contains(&txt.records[0].ttl));
    let calls = counter.load(Ordering::SeqCst);
    let txt_hit = resolver.lookup("txt.test", RecordType::TXT).await.unwrap();
    assert!(txt_hit.from_cache);
    assert_eq!(counter.load(Ordering::SeqCst), calls);
    let stats = resolver.cache_stats();
    assert_eq!(stats.entries, 9); // dual A/AAAA, alias A/AAAA, missing A/AAAA, nodata A/AAAA, txt TXT
    assert_eq!(stats.hits, 9, "positive and negative cache hits: {stats:?}");
    assert_eq!(stats.negative_hits, 5);
    server.abort();
}

#[tokio::test]
async fn real_tcp_server_handles_framed_queries_and_reuse() {
    let counter = Arc::new(AtomicUsize::new(0));
    let seen = counter.clone();
    let handler: Handler = Arc::new(move |query| {
        seen.fetch_add(1, Ordering::SeqCst);
        let question = &query.questions[0];
        let answer = match (question.name.as_str(), question.qtype) {
            ("tcp.test", RecordType::A) => response(
                query,
                ResponseCode::NoError,
                vec![a("tcp.test", 60, [198, 51, 100, 7])],
                vec![],
            ),
            ("tcp.test", RecordType::AAAA) => response(
                query,
                ResponseCode::NoError,
                vec![aaaa("tcp.test", 60, 7)],
                vec![],
            ),
            _ => response(
                query,
                ResponseCode::NxDomain,
                vec![],
                vec![soa("test", 20, 20)],
            ),
        };
        Some(answer)
    });
    let (addr, server) = tcp_server(handler).await;
    let resolver = DnsResolver::new(config(&format!("tcp://{addr}"))).unwrap();
    assert_eq!(
        resolver.resolve("tcp.test", 443).await.unwrap(),
        vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)), 443),
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7)),
                443
            ),
        ]
    );
    // Two separate TCP connections (one per query type), each closed after
    // one framed response by the test server.
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    assert_eq!(resolver.resolve("tcp.test", 8443).await.unwrap().len(), 2);
    assert_eq!(counter.load(Ordering::SeqCst), 2); // cache hit, no more connections
    assert_eq!(
        resolver.lookup("absent.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(
        resolver.lookup("absent.test", RecordType::A).await,
        Err(DnsError::Negative(ResponseCode::NxDomain))
    );
    assert_eq!(counter.load(Ordering::SeqCst), 3);
    assert_eq!(resolver.cache_stats().negative_hits, 1);
    server.abort();
}

#[tokio::test]
async fn truncated_udp_response_is_retried_over_tcp_at_same_address() {
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp_listener.local_addr().unwrap();
    let udp_socket = Arc::new(UdpSocket::bind(addr).await.unwrap());
    let udp_count = Arc::new(AtomicUsize::new(0));
    let tcp_count = Arc::new(AtomicUsize::new(0));

    let uc = udp_count.clone();
    let udp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, peer)) = udp_socket.recv_from(&mut buf).await else {
                break;
            };
            let Ok(query) = decode_message(&buf[..len]) else {
                continue;
            };
            uc.fetch_add(1, Ordering::SeqCst);
            let mut truncated = DnsMessage::query(
                query.id,
                query.questions[0].name.clone(),
                query.questions[0].qtype,
            );
            truncated.flags.set_qr(true);
            truncated.flags.set_truncated(true);
            let bytes = encode_message(&truncated).unwrap();
            let _ = udp_socket.send_to(&bytes, peer).await;
        }
    });
    let tc = tcp_count.clone();
    let tcp_handler: Handler = Arc::new(move |query| {
        tc.fetch_add(1, Ordering::SeqCst);
        let question = &query.questions[0];
        let records = match question.qtype {
            RecordType::A => vec![a("tc.test", 60, [192, 0, 2, 15])],
            RecordType::AAAA => vec![aaaa("tc.test", 60, 15)],
            _ => vec![],
        };
        Some(response(query, ResponseCode::NoError, records, vec![]))
    });
    let tcp_task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = tcp_listener.accept().await else {
                break;
            };
            let handler = tcp_handler.clone();
            tokio::spawn(async move {
                let _ = serve_tcp_connection(&mut stream, handler).await;
            });
        }
    });
    let resolver = DnsResolver::new(config(&format!("udp://{addr}"))).unwrap();
    let addresses = tokio::time::timeout(Duration::from_secs(3), resolver.resolve("tc.test", 53))
        .await
        .expect("TC retry timed out")
        .unwrap();
    assert_eq!(addresses.len(), 2);
    assert_eq!(addresses[0].ip(), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 15)));
    assert_eq!(
        addresses[1].ip(),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 15))
    );
    assert_eq!(udp_count.load(Ordering::SeqCst), 2);
    assert_eq!(tcp_count.load(Ordering::SeqCst), 2);
    udp_task.abort();
    tcp_task.abort();
}

#[tokio::test]
async fn built_in_respect_rules_fails_closed_and_never_queries_server() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (addr, server) = udp_server(fixture_handler(counter.clone())).await;
    let cfg = DnsConfig::builder()
        .nameserver(&format!("udp://{addr}"))
        .respect_rules(true)
        .request_timeout(Duration::from_millis(200))
        .build()
        .unwrap();
    let resolver = DnsResolver::new(cfg).unwrap();
    assert_eq!(
        resolver.lookup("dual.test", RecordType::A).await,
        Err(DnsError::Transport(TransportError::RoutingUnavailable))
    );
    assert_eq!(
        resolver.resolve("dual.test", 80).await,
        Err(DnsError::Transport(TransportError::RoutingUnavailable))
    );
    assert_eq!(
        counter.load(Ordering::SeqCst),
        0,
        "routing failure must happen before any exchange"
    );
    assert_eq!(resolver.cache_stats().entries, 0);
    server.abort();
}

#[tokio::test]
async fn unresponsive_udp_server_times_out_without_poisoning_cache() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    let cfg = DnsConfig::builder()
        .nameserver(&format!("udp://{addr}"))
        .request_timeout(Duration::from_millis(80))
        .build()
        .unwrap();
    let resolver = DnsResolver::new(cfg).unwrap();
    let started = tokio::time::Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        resolver.lookup("slow.test", RecordType::A),
    )
    .await
    .expect("resolver ignored request timeout");
    assert_eq!(result, Err(DnsError::Transport(TransportError::Timeout)));
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(resolver.cache_stats().entries, 0);
    drop(silent);
}
