use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use yone_runtime::{
    migrate_legacy_config, migrate_legacy_config_with_trust_anchors, RuntimeError, TrustAnchors,
};

const IO: Duration = Duration::from_secs(5);
const SAFETY: Duration = Duration::from_secs(15);
const HTTP_USER: &str = "alpha-user";
const HTTP_SECRET: &str = "alpha-http-secret-synthetic";
const WRONG_USER: &str = "wrong-user";
const WRONG_SECRET: &str = "wrong-secret-synthetic";
const HTTP_TOKEN: &str = "YWxwaGEtdXNlcjphbHBoYS1odHRwLXNlY3JldC1zeW50aGV0aWM=";
const SOCKS_USER: &str = "beta-user";
const SOCKS_SECRET: &str = "beta-socks-secret-synthetic";
const INBOUND_SENTINEL: &str = "inbound-synthetic-auth-sentinel";

fn legacy_yaml(http_port: u16, socks_port: u16, failed_port: u16) -> String {
    format!(
        "mode: rule\n\
         mixed-port: 0\n\
         bind-address: 127.0.0.1\n\
         log-level: info\n\
         s5-outbound: named-tcp-v1\n\
         s5-select: manual-select-v1\n\
         proxies:\n\
         \x20 - name: alpha-http\n\
         \x20   type: http\n\
         \x20   server: 127.0.0.1\n\
         \x20   port: {http_port}\n\
         \x20   username: {HTTP_USER}\n\
         \x20   password: {HTTP_SECRET}\n\
         \x20 - name: beta-socks\n\
         \x20   type: socks5\n\
         \x20   server: 127.0.0.1\n\
         \x20   port: {socks_port}\n\
         \x20   username: {SOCKS_USER}\n\
         \x20   password: {SOCKS_SECRET}\n\
         \x20 - name: failed-http\n\
         \x20   type: http\n\
         \x20   server: 127.0.0.1\n\
         \x20   port: {failed_port}\n\
         \x20   username: {WRONG_USER}\n\
         \x20   password: {WRONG_SECRET}\n\
         proxy-groups:\n\
         \x20 - name: manual-runtime\n\
         \x20   type: select\n\
         \x20   proxies: [alpha-http, beta-socks, failed-http]\n\
         \x20   select: beta-socks\n\
         rules:\n\
         \x20 - DOMAIN,http-target.invalid,manual-runtime\n\
         \x20 - DOMAIN,socks-target.invalid,manual-runtime\n\
         \x20 - DOMAIN,reject-target.invalid,REJECT\n\
         \x20 - IP-CIDR,127.0.0.1/32,DIRECT,no-resolve\n\
         \x20 - MATCH,REJECT\n"
    )
}

fn all_secrets() -> Vec<&'static str> {
    vec![
        HTTP_USER,
        HTTP_SECRET,
        WRONG_USER,
        WRONG_SECRET,
        HTTP_TOKEN,
        SOCKS_USER,
        SOCKS_SECRET,
        INBOUND_SENTINEL,
    ]
}

fn assert_secret_free(surface: &str, text: &str) {
    for secret in all_secrets() {
        assert!(
            !text.contains(secret),
            "{surface} leaked synthetic credential material"
        );
    }
}

async fn read_exact_timed(stream: &mut TcpStream, bytes: &mut [u8]) {
    timeout(IO, stream.read_exact(bytes))
        .await
        .expect("read timeout")
        .expect("unexpected EOF");
}

async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        assert!(head.len() < 32 * 1024, "oversized HTTP head");
        let mut one = [0u8; 1];
        read_exact_timed(stream, &mut one).await;
        head.push(one[0]);
    }
    head
}

async fn echo_loop(mut stream: TcpStream) {
    let mut buf = [0u8; 4096];
    loop {
        let Ok(Ok(n)) = timeout(SAFETY, stream.read(&mut buf)).await else {
            break;
        };
        if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = stream.shutdown().await;
}

struct HttpEchoProxy {
    addr: SocketAddr,
    heads: Arc<Mutex<Vec<Vec<u8>>>>,
    handle: JoinHandle<()>,
}

impl HttpEchoProxy {
    async fn spawn(expected_token: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let heads = Arc::new(Mutex::new(Vec::new()));
        let task_heads = heads.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let heads = task_heads.clone();
                tokio::spawn(async move {
                    let head = read_head(&mut stream).await;
                    let accepted = {
                        let text = String::from_utf8_lossy(&head);
                        text.starts_with("CONNECT ")
                            && text.contains(&format!(
                                "Proxy-Authorization: Basic {expected_token}\r\n"
                            ))
                    };
                    heads.lock().unwrap().push(head);
                    if !accepted {
                        let _ = stream.write_all(
                            b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        ).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    if stream.write_all(
                        b"HTTP/1.1 200 Connection Established\r\nX-Fake-Upstream: migrated-http\r\n\r\n",
                    ).await.is_err() {
                        return;
                    }
                    echo_loop(stream).await;
                });
            }
        });
        Self {
            addr,
            heads,
            handle,
        }
    }

    fn count(&self) -> usize {
        self.heads.lock().unwrap().len()
    }

    fn observed(&self) -> String {
        self.heads
            .lock()
            .unwrap()
            .iter()
            .map(|head| String::from_utf8_lossy(head).into_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn close(self) {
        self.handle.abort();
    }
}

struct SocksEchoProxy {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<(String, u16)>>>,
    handle: JoinHandle<()>,
}

impl SocksEchoProxy {
    async fn spawn(expected_user: &'static str, expected_pass: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let task_seen = seen.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let seen = task_seen.clone();
                tokio::spawn(async move {
                    let mut greeting = [0u8; 2];
                    read_exact_timed(&mut stream, &mut greeting).await;
                    assert_eq!(greeting[0], 5, "SOCKS5 greeting version");
                    let mut methods = vec![0u8; greeting[1] as usize];
                    read_exact_timed(&mut stream, &mut methods).await;
                    if !methods.contains(&2) || methods.contains(&0) {
                        let _ = stream.write_all(&[5, 0xff]).await;
                        return;
                    }
                    stream.write_all(&[5, 2]).await.unwrap();
                    let mut version_len = [0u8; 2];
                    read_exact_timed(&mut stream, &mut version_len).await;
                    assert_eq!(version_len[0], 1, "RFC 1929 version");
                    let mut got_user = vec![0u8; version_len[1] as usize];
                    read_exact_timed(&mut stream, &mut got_user).await;
                    let mut pass_len = [0u8; 1];
                    read_exact_timed(&mut stream, &mut pass_len).await;
                    let mut got_pass = vec![0u8; pass_len[0] as usize];
                    read_exact_timed(&mut stream, &mut got_pass).await;
                    if got_user != expected_user.as_bytes() || got_pass != expected_pass.as_bytes()
                    {
                        let _ = stream.write_all(&[1, 1]).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    stream.write_all(&[1, 0]).await.unwrap();
                    let mut header = [0u8; 4];
                    read_exact_timed(&mut stream, &mut header).await;
                    assert_eq!(&header, &[5, 1, 0, 3], "SOCKS CONNECT domain request");
                    let mut len = [0u8; 1];
                    read_exact_timed(&mut stream, &mut len).await;
                    let mut host = vec![0u8; len[0] as usize];
                    read_exact_timed(&mut stream, &mut host).await;
                    let mut port = [0u8; 2];
                    read_exact_timed(&mut stream, &mut port).await;
                    seen.lock()
                        .unwrap()
                        .push((String::from_utf8(host).unwrap(), u16::from_be_bytes(port)));
                    stream
                        .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    echo_loop(stream).await;
                });
            }
        });
        Self { addr, seen, handle }
    }

    fn records(&self) -> Vec<(String, u16)> {
        self.seen.lock().unwrap().clone()
    }

    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn close(self) {
        self.handle.abort();
    }
}

struct EchoTarget {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    handle: JoinHandle<()>,
}

impl EchoTarget {
    async fn spawn() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let task_accepted = accepted.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                task_accepted.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(echo_loop(stream));
            }
        });
        Self {
            addr,
            accepted,
            handle,
        }
    }
    fn count(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
    fn close(self) {
        self.handle.abort();
    }
}

async fn http_connect(mixed: SocketAddr, authority: &str) -> (TcpStream, Vec<u8>) {
    let mut stream = timeout(IO, TcpStream::connect(mixed))
        .await
        .unwrap()
        .unwrap();
    let request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Basic {INBOUND_SENTINEL}\r\n\r\n"
    );
    timeout(IO, stream.write_all(request.as_bytes()))
        .await
        .unwrap()
        .unwrap();
    let head = read_head(&mut stream).await;
    (stream, head)
}

async fn open_tunnel(mixed: SocketAddr, authority: &str) -> TcpStream {
    let (stream, head) = http_connect(mixed, authority).await;
    assert!(
        head.starts_with(b"HTTP/1.1 200 "),
        "CONNECT {authority} failed: {}",
        String::from_utf8_lossy(&head)
    );
    stream
}

async fn roundtrip(stream: &mut TcpStream, payload: &[u8]) {
    timeout(IO, stream.write_all(payload))
        .await
        .unwrap()
        .unwrap();
    let mut echoed = vec![0u8; payload.len()];
    read_exact_timed(stream, &mut echoed).await;
    assert_eq!(echoed, payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn migrated_auth_http_and_socks_route_on_loopback_with_fixed_selection_and_switch() {
    let http = HttpEchoProxy::spawn(HTTP_TOKEN).await;
    let socks = SocksEchoProxy::spawn(SOCKS_USER, SOCKS_SECRET).await;
    let failed = HttpEchoProxy::spawn(HTTP_TOKEN).await;
    let direct = EchoTarget::spawn().await;
    let source = legacy_yaml(http.addr.port(), socks.addr.port(), failed.addr.port());

    // The default and explicit-trust entry points both produce a stopped
    // generation-1 engine with the non-first legacy fixed selection pinned.
    let explicit = migrate_legacy_config_with_trust_anchors(&source, TrustAnchors::Webpki)
        .unwrap_or_else(|error| panic!("{}", error.code));
    assert_eq!(explicit.status().state, "stopped");
    assert_eq!(explicit.config_generation(), 1);
    assert_eq!(
        explicit.group_selection("manual-runtime").as_deref(),
        Some("beta-socks")
    );
    drop(explicit);

    let engine = migrate_legacy_config(&source)
        .unwrap_or_else(|error| panic!("migration rejected: {} {}", error.code, error.message));
    assert_eq!(engine.status().state, "stopped");
    assert_eq!(engine.config_generation(), 1);
    assert_eq!(
        engine.group_selection("manual-runtime").as_deref(),
        Some("beta-socks")
    );
    let state_surface = format!(
        "{engine:?} {:?} {:?}",
        engine.status(),
        engine.group_selections()
    );
    assert_secret_free("stopped migrated engine", &state_surface);
    let status = timeout(IO, engine.start())
        .await
        .expect("start safety")
        .expect("start");
    assert_eq!(status.state, "running");
    let mixed: SocketAddr = status
        .mixed_address
        .expect("mixed address")
        .parse()
        .unwrap();
    assert!(mixed.ip().is_loopback());

    // First mapped target uses the initial non-first fixed choice: authenticated SOCKS5.
    let mut pinned = open_tunnel(mixed, "socks-target.invalid:443").await;
    roundtrip(&mut pinned, b"pinned-socks-before-switch-synthetic").await;
    let records = socks.records();
    assert_eq!(records, vec![("socks-target.invalid".to_owned(), 443)]);
    assert_eq!(
        (socks.count(), http.count(), failed.count(), direct.count()),
        (1, 0, 0, 0)
    );

    // Manual runtime switch to the first HTTP candidate, with real RFC 7617 auth.
    let receipt = engine
        .set_group_selection("manual-runtime", "alpha-http")
        .expect("selection");
    assert_eq!(receipt.generation, 1);
    assert_eq!(
        engine.group_selection("manual-runtime").as_deref(),
        Some("alpha-http")
    );
    let mut http_tunnel = open_tunnel(mixed, "http-target.invalid:443").await;
    roundtrip(&mut http_tunnel, b"switched-http-tunnel-synthetic").await;
    assert_eq!(http.count(), 1);
    assert!(http
        .observed()
        .starts_with("CONNECT http-target.invalid:443 HTTP/1.1\r\n"));
    assert!(http
        .observed()
        .contains(&format!("Proxy-Authorization: Basic {HTTP_TOKEN}\r\n")));
    assert!(
        !http.observed().contains(INBOUND_SENTINEL),
        "inbound credential forwarded"
    );
    assert_eq!((socks.count(), failed.count()), (1, 0));

    // The established socket remains pinned to the SOCKS5 snapshot it opened with.
    roundtrip(&mut pinned, b"pinned-socks-after-switch-synthetic").await;
    assert_eq!(
        socks.count(),
        1,
        "pinned session must not redial or switch protocols"
    );
    assert_eq!(http.count(), 1);

    // Rule differential against real loopback: an IP-CIDR/DIRECT target is echoed
    // by a separate local destination without touching any named upstream.
    let direct_tunnel = open_tunnel(mixed, &direct.addr.to_string()).await;
    drop(direct_tunnel);
    let mut direct_stream = open_tunnel(mixed, &direct.addr.to_string()).await;
    roundtrip(&mut direct_stream, b"direct-ip-cidr-rule-synthetic").await;
    assert_eq!(direct.count(), 2);
    assert_eq!((socks.count(), http.count(), failed.count()), (1, 1, 0));

    // Explicit REJECT returns an HTTP error and dials no upstream or target.
    let (mut rejected, head) = http_connect(mixed, "reject-target.invalid:443").await;
    assert!(
        head.starts_with(b"HTTP/1.1 403 "),
        "unexpected reject head: {}",
        String::from_utf8_lossy(&head)
    );
    let mut rejected_tail = Vec::new();
    timeout(IO, rejected.read_to_end(&mut rejected_tail))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (socks.count(), http.count(), failed.count(), direct.count()),
        (1, 1, 0, 2)
    );

    // A selected upstream credential rejection is terminal for that session:
    // the engine returns an error and never falls back to the other HTTP or
    // SOCKS node, nor to DIRECT.
    engine
        .set_group_selection("manual-runtime", "failed-http")
        .expect("failed selection");
    let (mut failed_stream, failed_head) = http_connect(mixed, "http-target.invalid:443").await;
    assert!(
        failed_head.starts_with(b"HTTP/1.1 502 ") || failed_head.starts_with(b"HTTP/1.1 407 "),
        "unexpected selected-upstream failure head: {}",
        String::from_utf8_lossy(&failed_head)
    );
    let mut failed_tail = Vec::new();
    timeout(IO, failed_stream.read_to_end(&mut failed_tail))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(failed.count(), 1, "failed node was dialed");
    assert_eq!(
        (socks.count(), http.count(), direct.count()),
        (1, 1, 2),
        "no fallback candidate/target dialed"
    );
    let failed_text = format!(
        "{}{}",
        String::from_utf8_lossy(&failed_head),
        String::from_utf8_lossy(&failed_tail)
    );
    assert_secret_free("client failure response", &failed_text);

    // Existing established tunnels keep working; fresh routing uses the selected failed node.
    roundtrip(&mut pinned, b"pinned-socks-after-failure-synthetic").await;
    roundtrip(&mut http_tunnel, b"pinned-http-after-failure-synthetic").await;
    assert_eq!((socks.count(), http.count(), failed.count()), (1, 1, 1));

    drop(pinned);
    drop(http_tunnel);
    drop(direct_stream);
    let surfaces = format!(
        "{engine:?}\n{:?}\n{:?}\n{:?}\n{:?}",
        engine.status(),
        engine.stats(),
        engine.group_selections(),
        engine.config_generation()
    );
    assert_secret_free("engine status/stats/debug", &surfaces);
    let stopped = timeout(SAFETY, engine.stop()).await.expect("stop safety");
    assert_eq!(stopped.state, "stopped");
    http.close();
    socks.close();
    failed.close();
    direct.close();
}

fn rejected(source: &str) -> RuntimeError {
    match migrate_legacy_config(source) {
        Ok(_) => panic!("expected legacy migration to be rejected"),
        Err(error) => error,
    }
}

#[test]
fn runtime_migration_rejections_are_stable_and_redacted() {
    let declaration_only = "mode: rule\nproxies: []\nrules:\n  - MATCH,DIRECT\n";
    let error = rejected(declaration_only);
    assert_eq!(error.code, "LEGACY_PROFILE_REQUIRED");
    assert_secret_free("declaration-only error", &format!("{error} {error:?}"));

    let fixture = legacy_yaml(43123, 43124, 43125);
    let with_ipv6 = format!("{fixture}ipv6: true\n");
    let error = rejected(&with_ipv6);
    assert_eq!(error.code, "LEGACY_IPV6_UNSUPPORTED");
    assert_secret_free("ipv6 error", &format!("{error} {error:?}"));

    // The legacy parser accepts an opaque HTTP username containing a colon,
    // but an executable RFC 7617 upstream cannot. Fail atomically at preflight.
    let colon = fixture.replace("username: alpha-user", "username: alpha:user");
    let error = rejected(&colon);
    assert_eq!(error.code, "LEGACY_NODE_NOT_EXECUTABLE");
    assert!(error.message.contains("UPSTREAM_INVALID_CREDENTIAL"));
    let rendered = format!("{error} {error:?}");
    assert_secret_free("preflight error", &rendered);
    assert!(!rendered.contains("alpha:user"));
    assert!(!rendered.contains("43123"));
}
