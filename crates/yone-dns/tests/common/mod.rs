#![allow(dead_code)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use yone_dns::*;

pub const CA_PEM: &[u8] = include_bytes!("../fixtures/ca.pem");
pub const SERVER_CERT_PEM: &[u8] = include_bytes!("../fixtures/server.pem");
pub const SERVER_KEY_PEM: &[u8] = include_bytes!("../fixtures/server.key");

pub fn name(text: &str) -> Name {
    Name::parse(text).unwrap()
}

pub fn a(owner: &str, ttl: u32, ip: [u8; 4]) -> ResourceRecord {
    rr(owner, RecordType::A, ttl, RData::A(Ipv4Addr::from(ip)))
}
pub fn aaaa(owner: &str, ttl: u32, last: u16) -> ResourceRecord {
    rr(
        owner,
        RecordType::AAAA,
        ttl,
        RData::AAAA(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last)),
    )
}
pub fn cname(owner: &str, ttl: u32, target: &str) -> ResourceRecord {
    rr(owner, RecordType::CNAME, ttl, RData::CNAME(name(target)))
}
pub fn rr(owner: &str, record_type: RecordType, ttl: u32, rdata: RData) -> ResourceRecord {
    ResourceRecord {
        name: name(owner),
        record_type,
        class: RecordClass::IN,
        ttl,
        rdata,
    }
}
pub fn soa(owner: &str, minimum: u32, ttl: u32) -> ResourceRecord {
    rr(
        owner,
        RecordType::SOA,
        ttl,
        RData::SOA {
            mname: name("ns.example.test"),
            rname: name("hostmaster.example.test"),
            serial: 1,
            refresh: 60,
            retry: 60,
            expire: 600,
            minimum,
        },
    )
}

pub fn response(
    query: &DnsMessage,
    rcode: ResponseCode,
    answers: Vec<ResourceRecord>,
    authorities: Vec<ResourceRecord>,
) -> Vec<u8> {
    let mut response = DnsMessage::query(
        query.id,
        query.questions[0].name.clone(),
        query.questions[0].qtype,
    );
    response.flags.set_qr(true);
    response.flags.set_authoritative(true);
    response.flags.set_recursion_available(true);
    response.set_rcode(rcode);
    response.answers = answers;
    response.authorities = authorities;
    encode_message(&response).unwrap()
}

pub type Handler = Arc<dyn Fn(&DnsMessage) -> Option<Vec<u8>> + Send + Sync>;

pub async fn udp_server(handler: Handler) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_WIRE_MESSAGE_BYTES];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let Ok(query) = decode_message(&buf[..len]) else {
                continue;
            };
            if let Some(answer) = handler(&query) {
                let _ = socket.send_to(&answer, peer).await;
            }
        }
    });
    (addr, task)
}

pub async fn tcp_server(handler: Handler) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let handler = handler.clone();
            tokio::spawn(async move {
                let _ = serve_tcp_connection(&mut stream, handler).await;
            });
        }
    });
    (addr, task)
}

pub async fn serve_tcp_connection(stream: &mut TcpStream, handler: Handler) -> std::io::Result<()> {
    serve_framed(stream, handler).await
}

/// Two-byte length-prefixed DNS exchange over any byte stream (plain TCP or TLS).
pub async fn serve_framed<S>(stream: &mut S, handler: Handler) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let mut len = [0u8; 2];
        match stream.read_exact(&mut len).await {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error),
        }
        let mut buf = vec![0u8; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut buf).await?;
        let Ok(query) = decode_message(&buf) else {
            return Ok(());
        };
        let Some(answer) = handler(&query) else {
            return Ok(());
        };
        stream
            .write_all(&(answer.len() as u16).to_be_bytes())
            .await?;
        stream.write_all(&answer).await?;
        stream.flush().await?;
    }
}

pub fn config(uri: &str) -> DnsConfig {
    DnsConfig::builder()
        .nameserver(uri)
        .request_timeout(Duration::from_secs(2))
        .build()
        .unwrap()
}

pub fn start_paused_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap()
}
