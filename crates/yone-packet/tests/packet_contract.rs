use std::collections::VecDeque;
use std::fmt;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use yone_packet::{
    consume_one_packet, AddressFamily, CloseOutcome, Coverage, DeviceGrant, DeviceInfo, Generation,
    GenerationGate, MemoryControl, MemoryEndpoint, MemoryLink, Mtu, PacketControl, PacketDevice,
    PacketError, PacketSession, ReceivedPacket, MAX_MTU, MIN_MTU, PACKET_CONTRACT_VERSION,
};

const MTU_1400: usize = 1400;
const MTU_1280: usize = 1280;

fn ipv4_packet(total_len: usize, id: u16, fill: u8) -> Vec<u8> {
    assert!(total_len >= 20 && total_len <= usize::from(u16::MAX));
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[4..6].copy_from_slice(&id.to_be_bytes());
    packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
    packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
    for (offset, byte) in packet[20..].iter_mut().enumerate() {
        *byte = fill.wrapping_add(offset as u8);
    }
    packet
}

fn mtu(bytes: usize) -> Mtu {
    Mtu::new(bytes).expect("valid host MTU")
}

fn generation(value: u64) -> Generation {
    Generation::new(value).expect("non-zero generation")
}

fn link(value: u64, mtu_bytes: usize, capacity: usize) -> (MemoryEndpoint, MemoryEndpoint) {
    MemoryLink::pair(generation(value), mtu(mtu_bytes), capacity).expect("valid memory link")
}

const WATCHDOG_TIMEOUT: Duration = Duration::from_secs(15);

fn with_watchdog(name: &'static str, body: impl FnOnce() + Send + 'static) {
    let (sender, receiver) = mpsc::sync_channel::<Result<(), String>>(1);
    let worker = thread::Builder::new()
        .name(format!("watchdog-{name}"))
        .spawn(move || {
            let outcome = panic::catch_unwind(AssertUnwindSafe(body)).map_err(|payload| {
                if let Some(message) = payload.downcast_ref::<&str>() {
                    (*message).to_owned()
                } else if let Some(message) = payload.downcast_ref::<String>() {
                    message.clone()
                } else {
                    "non-string panic payload".to_owned()
                }
            });
            let _ = sender.send(outcome);
        })
        .expect("watchdog worker spawns");
    match receiver.recv_timeout(WATCHDOG_TIMEOUT) {
        Ok(Ok(())) => worker.join().expect("watchdog worker joins"),
        Ok(Err(message)) => {
            worker
                .join()
                .expect("watchdog worker joins after reporting panic");
            panic!("{name} failed: {message}");
        }
        Err(RecvTimeoutError::Timeout) => {
            panic!("watchdog timed out after {WATCHDOG_TIMEOUT:?}: {name}")
        }
        Err(RecvTimeoutError::Disconnected) => {
            let _ = worker.join();
            panic!("watchdog disconnected before reporting: {name}")
        }
    }
}

#[test]
fn contract_metadata_and_invalid_configuration_are_explicit() {
    assert_eq!(PACKET_CONTRACT_VERSION, 1);
    assert_eq!(MIN_MTU, 68);
    assert_eq!(MAX_MTU, 65_535);
    assert_eq!(Generation::new(0), Err(PacketError::InvalidGeneration));
    assert_eq!(Mtu::new(67), Err(PacketError::InvalidMtu));
    assert_eq!(Mtu::new(65_536), Err(PacketError::InvalidMtu));
    assert_eq!(Mtu::new(MIN_MTU).map(Mtu::bytes), Ok(MIN_MTU));
    assert_eq!(Mtu::new(MAX_MTU).map(Mtu::bytes), Ok(MAX_MTU));
    assert_eq!(
        MemoryLink::pair(generation(1), mtu(MTU_1400), 0).map(|_| ()),
        Err(PacketError::InvalidCapacity)
    );
    let (host, kernel) = link(7, MTU_1400, 4);
    assert_eq!(host.info().generation.get(), 7);
    assert_eq!(host.info().mtu.bytes(), MTU_1400);
    assert_eq!(host.info().coverage, Coverage::IPV4_ONLY);
    assert_eq!(host.info().coverage, kernel.info().coverage);
    assert!(host.info().coverage.has_ipv4());
    assert!(!host.info().coverage.has_ipv6());
    assert!(host.info().coverage.supports(AddressFamily::Ipv4));
    assert!(!host.info().coverage.supports(AddressFamily::Ipv6));
}

#[test]
fn simulated_bidirectional_transfer_preserves_packet_boundaries_for_host_mtus() {
    for mtu_bytes in [MTU_1400, MTU_1280] {
        let (mut host, mut kernel) = link(1, mtu_bytes, 4);
        let outgoing = [
            ipv4_packet(20, 1, 0x10),
            ipv4_packet(mtu_bytes, 2, 0x20),
            ipv4_packet(77, 3, 0x30),
        ];
        for packet in &outgoing {
            host.write_packet(packet).expect("host write");
        }
        let snapshot = host.control().snapshot();
        assert_eq!(snapshot.generation, generation(1));
        assert_eq!(snapshot.kernel_inbound, outgoing.len());
        assert_eq!(snapshot.host_inbound, 0);
        assert!(!snapshot.closed);
        assert!(!snapshot.cancelled);

        let mut receive_buffer = vec![0u8; kernel.info().mtu.bytes()];
        for expected in &outgoing {
            let received = kernel
                .read_packet(&mut receive_buffer)
                .expect("kernel read");
            assert_eq!(received.generation, generation(1));
            assert_eq!(received.bytes, expected.as_slice());
            assert_eq!(received.len(), expected.len());
            assert!(!received.is_empty());
        }
        let replies = [ipv4_packet(41, 10, 0xa0), ipv4_packet(mtu_bytes, 11, 0xb0)];
        for reply in &replies {
            kernel.write_packet(reply).expect("kernel write");
        }
        assert_eq!(host.control().snapshot().host_inbound, replies.len());
        let mut host_buffer = vec![0u8; host.info().mtu.bytes()];
        for expected in &replies {
            let received = host.read_packet(&mut host_buffer).expect("host read");
            assert_eq!(received.bytes, expected.as_slice());
        }
        let empty = host.control().snapshot();
        assert_eq!(empty.host_inbound, 0);
        assert_eq!(empty.kernel_inbound, 0);
    }
}

#[test]
fn missing_host_grant_fails_closed_and_authorized_session_transfers() {
    let (mut host, kernel) = link(3, MTU_1400, 2);
    let before = host.control().snapshot();
    let refused = PacketSession::attach(None::<DeviceGrant<MemoryEndpoint>>);
    assert!(matches!(refused, Err(PacketError::NoAuthorizedDevice)));
    assert_eq!(host.control().snapshot(), before);

    let mut session = PacketSession::attach(Some(DeviceGrant::from_host(kernel)))
        .expect("explicit host grant attaches");
    assert_eq!(session.generation(), generation(3));
    assert_eq!(session.info().coverage, Coverage::IPV4_ONLY);
    let outgoing = ipv4_packet(64, 21, 0x5a);
    host.write_packet(&outgoing).expect("host write");
    let mut buffer = vec![0u8; MTU_1400];
    let packet = session.read_packet(&mut buffer).expect("session read");
    assert_eq!(packet, outgoing.as_slice());

    let reply = ipv4_packet(32, 22, 0x6b);
    session.write_packet(&reply).expect("session write");
    let host_reply = host.read_packet(&mut buffer).expect("host reply read");
    assert_eq!(host_reply.bytes, reply.as_slice());
    assert_eq!(session.close(), CloseOutcome::Closed);
    assert_eq!(session.close(), CloseOutcome::AlreadyClosed);
}

#[test]
fn ipv6_and_malformed_packets_are_rejected_without_enqueueing() {
    let (mut host, mut kernel) = link(4, MTU_1400, 2);
    let mut ipv6 = vec![0u8; 40];
    ipv6[0] = 0x60;
    assert_eq!(
        host.write_packet(&ipv6),
        Err(PacketError::UnsupportedAddressFamily)
    );
    assert_eq!(host.write_packet(&[]), Err(PacketError::InvalidPacket));
    assert_eq!(
        host.write_packet(&[0x55; 20]),
        Err(PacketError::InvalidPacket)
    );
    let mut short_ipv4 = ipv4_packet(20, 1, 0);
    short_ipv4.truncate(19);
    assert_eq!(
        host.write_packet(&short_ipv4),
        Err(PacketError::InvalidPacket)
    );
    let mut bad_ihl = ipv4_packet(20, 2, 0);
    bad_ihl[0] = 0x44;
    assert_eq!(host.write_packet(&bad_ihl), Err(PacketError::InvalidPacket));
    let mut bad_total = ipv4_packet(20, 3, 0);
    bad_total[2..4].copy_from_slice(&21u16.to_be_bytes());
    assert_eq!(
        host.write_packet(&bad_total),
        Err(PacketError::InvalidPacket)
    );
    assert_eq!(host.control().snapshot().kernel_inbound, 0);
    assert!(!host.info().coverage.supports(AddressFamily::Ipv6));

    let mut buffer = vec![0u8; MTU_1400];
    let valid = ipv4_packet(60, 4, 0x44);
    host.write_packet(&valid).expect("valid IPv4");
    let mut too_small = vec![0u8; MTU_1400 - 1];
    assert_eq!(
        kernel.read_packet(&mut too_small),
        Err(PacketError::BufferTooSmall)
    );
    assert_eq!(kernel.control().snapshot().kernel_inbound, 1);
    let received = kernel.read_packet(&mut buffer).expect("retained packet");
    assert_eq!(received.bytes, valid.as_slice());
}

#[test]
fn oversized_packet_is_rejected_and_maximum_mtu_packet_is_accepted() {
    let (mut host, mut kernel) = link(5, MTU_1400, 2);
    let oversized = ipv4_packet(MTU_1400 + 1, 1, 0x33);
    let over_wide = ipv4_packet(2048, 2, 0x44);
    assert_eq!(
        host.write_packet(&oversized),
        Err(PacketError::PacketTooLarge)
    );
    assert_eq!(
        host.write_packet(&over_wide),
        Err(PacketError::PacketTooLarge)
    );
    assert_eq!(host.control().snapshot().kernel_inbound, 0);
    let (mut smaller_host, _smaller_kernel) = link(6, MTU_1280, 1);
    assert_eq!(
        smaller_host.write_packet(&ipv4_packet(MTU_1280 + 1, 2, 0x44)),
        Err(PacketError::PacketTooLarge)
    );
    assert_eq!(smaller_host.control().snapshot().kernel_inbound, 0);
    let exact = ipv4_packet(MTU_1400, 3, 0x55);
    host.write_packet(&exact).expect("packet equal to MTU");
    let mut buffer = vec![0u8; MTU_1400];
    assert_eq!(
        kernel.read_packet(&mut buffer).expect("read").bytes,
        exact.as_slice()
    );
}

fn full_queue_blocks_writer_until_consumer_frees_space_without_loss_scenario() {
    let (mut host, mut kernel) = link(6, MTU_1280, 2);
    let packets = [
        ipv4_packet(30, 1, 0x11),
        ipv4_packet(31, 2, 0x22),
        ipv4_packet(32, 3, 0x33),
    ];
    host.write_packet(&packets[0]).expect("first fits");
    host.write_packet(&packets[1]).expect("second fits");
    let control = host.control();
    let blocked_packet = packets[2].clone();
    let writer = thread::spawn(move || {
        let result = host.write_packet(&blocked_packet);
        (host, result)
    });
    control.wait_for_blocked_writers(1);
    let blocked = control.snapshot();
    assert_eq!(blocked.kernel_inbound, 2);
    assert_eq!(blocked.blocked_writers, 1);

    let mut buffer = vec![0u8; MTU_1280];
    let first = kernel.read_packet(&mut buffer).expect("free a slot");
    assert_eq!(first.bytes, packets[0].as_slice());
    let (mut host, writer_result) = writer.join().expect("writer joined");
    writer_result.expect("blocked write completes after space frees");
    let after = control.snapshot();
    assert_eq!(after.kernel_inbound, 2);
    assert_eq!(after.blocked_writers, 0);
    assert_eq!(
        kernel.read_packet(&mut buffer).expect("second").bytes,
        packets[1].as_slice()
    );
    assert_eq!(
        kernel.read_packet(&mut buffer).expect("third").bytes,
        packets[2].as_slice()
    );
    assert_eq!(after.host_inbound, 0);
    host.close();
}

#[test]
fn full_queue_blocks_writer_until_consumer_frees_space_without_loss() {
    with_watchdog(
        "full_queue_blocks_writer_until_consumer_frees_space_without_loss",
        full_queue_blocks_writer_until_consumer_frees_space_without_loss_scenario,
    );
}

fn cancel_wakes_blocked_reader_and_generation_becomes_unusable_until_close_scenario() {
    let (mut host, mut kernel) = link(8, MTU_1400, 2);
    host.write_packet(&ipv4_packet(20, 8, 0))
        .expect("kernel inbound queued before cancel");
    kernel
        .write_packet(&ipv4_packet(20, 8, 1))
        .expect("host inbound queued before cancel");
    let mut first_buffer = vec![0u8; MTU_1400];
    assert_eq!(
        kernel
            .read_packet(&mut first_buffer)
            .expect("kernel drains queued packet")
            .bytes,
        ipv4_packet(20, 8, 0)
    );
    assert_eq!(host.control().snapshot().host_inbound, 1);
    let control: MemoryControl = kernel.control();
    let reader_control = control.clone();
    let reader = thread::spawn(move || {
        let mut buffer = vec![0u8; MTU_1400];
        let result = kernel
            .read_packet(&mut buffer)
            .map(|packet| packet.bytes.to_vec());
        (kernel, result)
    });
    reader_control.wait_for_blocked_readers(1);
    assert_eq!(control.snapshot().blocked_readers, 1);
    assert_eq!(control.snapshot().kernel_inbound, 0);
    assert_eq!(control.snapshot().host_inbound, 1);
    control.cancel_generation();
    let (mut kernel, reader_result) = reader.join().expect("reader joined");
    assert_eq!(reader_result, Err(PacketError::Cancelled));
    assert_eq!(control.snapshot().blocked_readers, 0);
    assert_eq!(control.snapshot().kernel_inbound, 0);
    assert_eq!(control.snapshot().host_inbound, 0);
    assert!(control.snapshot().cancelled);
    control.cancel_generation();
    let packet = ipv4_packet(20, 9, 0);
    assert_eq!(host.write_packet(&packet), Err(PacketError::Cancelled));
    let mut buffer = vec![0u8; MTU_1400];
    assert_eq!(kernel.read_packet(&mut buffer), Err(PacketError::Cancelled));
    assert_eq!(host.close(), CloseOutcome::Closed);
    assert_eq!(host.close(), CloseOutcome::AlreadyClosed);
    assert_eq!(kernel.close(), CloseOutcome::AlreadyClosed);
    assert_eq!(
        kernel.read_packet(&mut buffer),
        Err(PacketError::QueueClosed)
    );
    assert_eq!(host.control().snapshot().kernel_inbound, 0);
}

#[test]
fn cancel_wakes_blocked_reader_and_generation_becomes_unusable_until_close() {
    with_watchdog(
        "cancel_wakes_blocked_reader_and_generation_becomes_unusable_until_close",
        cancel_wakes_blocked_reader_and_generation_becomes_unusable_until_close_scenario,
    );
}

fn close_is_idempotent_wakes_blocked_reader_and_discards_queued_packets_scenario() {
    let (mut host, mut kernel) = link(9, MTU_1400, 2);
    host.write_packet(&ipv4_packet(40, 1, 0x12))
        .expect("queued packet");
    assert_eq!(host.control().snapshot().kernel_inbound, 1);
    assert_eq!(kernel.close(), CloseOutcome::Closed);
    assert_eq!(kernel.close(), CloseOutcome::AlreadyClosed);
    assert_eq!(host.close(), CloseOutcome::AlreadyClosed);
    let closed = host.control().snapshot();
    assert!(closed.closed);
    assert_eq!(closed.kernel_inbound, 0);
    assert_eq!(closed.host_inbound, 0);
    let mut buffer = vec![0u8; MTU_1400];
    assert_eq!(
        host.write_packet(&ipv4_packet(20, 2, 0)),
        Err(PacketError::QueueClosed)
    );
    assert_eq!(
        kernel.read_packet(&mut buffer),
        Err(PacketError::QueueClosed)
    );

    let (mut host, kernel) = link(10, MTU_1400, 1);
    let control = host.control();
    let reader = thread::spawn(move || {
        let mut kernel = kernel;
        let mut buffer = vec![0u8; MTU_1400];
        let result = kernel.read_packet(&mut buffer).map(|packet| packet.len());
        (kernel, result)
    });
    control.wait_for_blocked_readers(1);
    assert_eq!(host.close(), CloseOutcome::Closed);
    let (kernel, result) = reader.join().expect("reader joined");
    assert_eq!(result, Err(PacketError::QueueClosed));
    assert_eq!(control.snapshot().blocked_readers, 0);
    assert!(control.snapshot().closed);
    drop(kernel);
}

#[test]
fn close_is_idempotent_wakes_blocked_reader_and_discards_queued_packets() {
    with_watchdog(
        "close_is_idempotent_wakes_blocked_reader_and_discards_queued_packets",
        close_is_idempotent_wakes_blocked_reader_and_discards_queued_packets_scenario,
    );
}

#[test]
fn late_old_generation_packet_is_rejected_and_cannot_cancel_new_generation() {
    let gen1 = generation(1);
    let gen2 = generation(2);
    let (mut host1, mut kernel1) = link(1, MTU_1400, 2);
    let old_packet = ipv4_packet(48, 1, 0x91);
    host1
        .write_packet(&old_packet)
        .expect("old generation write");
    let mut old_buffer = vec![0u8; MTU_1400];
    let old_result = kernel1.read_packet(&mut old_buffer).expect("old result");
    assert_eq!(old_result.generation, gen1);

    let old_control = host1.control();
    old_control.cancel_generation();
    assert_eq!(host1.close(), CloseOutcome::Closed);
    assert_eq!(kernel1.close(), CloseOutcome::AlreadyClosed);

    let (mut host2, mut kernel2) = link(2, MTU_1280, 2);
    let new_packet = ipv4_packet(52, 2, 0xa2);
    host2
        .write_packet(&new_packet)
        .expect("new generation write");
    let mut new_buffer = vec![0u8; MTU_1280];
    let new_result = kernel2.read_packet(&mut new_buffer).expect("new result");
    assert_eq!(new_result.generation, gen2);

    old_control.cancel_generation();
    let new_snapshot = host2.control().snapshot();
    assert_eq!(new_snapshot.generation, gen2);
    assert!(!new_snapshot.cancelled);

    let mut gate = GenerationGate::new();
    assert_eq!(gate.admit(old_result), Err(PacketError::StaleGeneration));
    assert_eq!(gate.stale_rejected(), 1);
    assert_eq!(gate.accepted(), 0);
    gate.activate(gen2).expect("new generation activates");
    assert_eq!(gate.activate(gen1), Err(PacketError::GenerationNotNewer));
    assert_eq!(gate.activate(gen2), Err(PacketError::GenerationNotNewer));
    assert_eq!(gate.admit(old_result), Err(PacketError::StaleGeneration));
    assert_eq!(gate.stale_rejected(), 2);
    assert_eq!(gate.admit(new_result), Ok(new_packet.as_slice()));
    assert_eq!(gate.accepted(), 1);
    assert_eq!(gate.stale_rejected(), 2);
    assert_eq!(gate.current(), Some(gen2));
    assert!(gate.retire(gen2));
    assert_eq!(gate.current(), None);
    assert!(!gate.retire(gen2));
    host2.close();
    kernel2.close();
}

#[derive(Clone, Default)]
struct CustomControl(Arc<AtomicBool>);

impl PacketControl for CustomControl {
    fn cancel_generation(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

struct CustomConsumerDevice {
    info: DeviceInfo,
    control: CustomControl,
    inbound: VecDeque<Vec<u8>>,
    outbound: Vec<Vec<u8>>,
    closed: bool,
}

impl PacketDevice for CustomConsumerDevice {
    type Control = CustomControl;

    fn info(&self) -> DeviceInfo {
        self.info
    }

    fn control(&self) -> Self::Control {
        self.control.clone()
    }

    fn read_packet<'a>(&mut self, out: &'a mut [u8]) -> Result<ReceivedPacket<'a>, PacketError> {
        if self.closed {
            return Err(PacketError::QueueClosed);
        }
        if out.len() < self.info.mtu.bytes() {
            return Err(PacketError::BufferTooSmall);
        }
        let packet = self.inbound.pop_front().ok_or(PacketError::QueueClosed)?;
        let len = packet.len();
        out[..len].copy_from_slice(&packet);
        Ok(ReceivedPacket {
            bytes: &out[..len],
            generation: self.info.generation,
        })
    }

    fn write_packet(&mut self, packet: &[u8]) -> Result<(), PacketError> {
        if self.closed {
            return Err(PacketError::QueueClosed);
        }
        self.outbound.push(packet.to_vec());
        Ok(())
    }

    fn close(&mut self) -> CloseOutcome {
        if self.closed {
            CloseOutcome::AlreadyClosed
        } else {
            self.closed = true;
            self.inbound.clear();
            CloseOutcome::Closed
        }
    }
}

#[test]
fn generic_consumer_compiles_against_public_trait_and_custom_implementor() {
    let info = DeviceInfo {
        generation: generation(42),
        mtu: mtu(MTU_1400),
        coverage: Coverage::IPV4_ONLY,
    };
    let packet = ipv4_packet(60, 7, 0x7c);
    let mut device = CustomConsumerDevice {
        info,
        control: CustomControl::default(),
        inbound: VecDeque::from([packet.clone()]),
        outbound: Vec::new(),
        closed: false,
    };
    let mut gate = GenerationGate::new();
    gate.activate(info.generation).expect("current generation");
    let consumed = consume_one_packet(&mut device, &mut gate).expect("generic consumer");
    assert_eq!(consumed, packet);
    assert_eq!(gate.accepted(), 1);
    device.write_packet(&consumed).expect("outbound write");
    assert_eq!(device.outbound, vec![packet]);
    let control = device.control();
    control.cancel_generation();
    assert!(device.control().0.load(Ordering::SeqCst));
    assert_eq!(device.close(), CloseOutcome::Closed);
    assert_eq!(device.close(), CloseOutcome::AlreadyClosed);
}

struct SensitiveDevice {
    info: DeviceInfo,
    marker: &'static str,
}

impl fmt::Debug for SensitiveDevice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.marker)
    }
}

impl PacketDevice for SensitiveDevice {
    type Control = CustomControl;

    fn info(&self) -> DeviceInfo {
        self.info
    }

    fn control(&self) -> Self::Control {
        CustomControl::default()
    }

    fn read_packet<'a>(&mut self, _out: &'a mut [u8]) -> Result<ReceivedPacket<'a>, PacketError> {
        Err(PacketError::QueueClosed)
    }

    fn write_packet(&mut self, _packet: &[u8]) -> Result<(), PacketError> {
        Err(PacketError::QueueClosed)
    }

    fn close(&mut self) -> CloseOutcome {
        CloseOutcome::AlreadyClosed
    }
}

#[test]
fn debug_formatting_reports_metadata_without_payload_or_device_internals() {
    let (mut host, mut kernel) = link(17, MTU_1400, 2);
    let sentinel = b"PRIVATE-PAYLOAD-739104";
    let mut outgoing = ipv4_packet(64, 1, 0x11);
    for (offset, slot) in outgoing[20..].iter_mut().enumerate() {
        *slot = sentinel[offset % sentinel.len()];
    }
    let decimal_sentinel = outgoing[20..32]
        .iter()
        .map(|byte| byte.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let mut incoming = ipv4_packet(48, 2, 0x22);
    incoming[20..].fill(0xAB);

    let control = host.control();
    let cloned_control = control.clone();
    let mut buffer = vec![0u8; MTU_1400];
    host.write_packet(&outgoing)
        .expect("host packet for received view");
    let received = kernel.read_packet(&mut buffer).expect("packet view");
    host.write_packet(&outgoing)
        .expect("queued host packet remains");
    kernel
        .write_packet(&incoming)
        .expect("queued kernel packet remains");
    assert_eq!(control.snapshot().kernel_inbound, 1);
    assert_eq!(control.snapshot().host_inbound, 1);

    for rendered in [format!("{received:?}"), format!("{received:#?}")] {
        assert!(rendered.contains("ReceivedPacket"));
        assert!(rendered.contains("generation"));
        assert!(rendered.contains("len"));
        assert!(!rendered.contains("PRIVATE-PAYLOAD"));
        assert!(!rendered.contains(&decimal_sentinel));
        assert!(!rendered.contains("171"));
    }
    assert_eq!(received.len(), 64);
    assert_eq!(received.generation, generation(17));

    for rendered in [
        format!("{control:?}"),
        format!("{cloned_control:#?}"),
        format!("{:?}", host.control()),
    ] {
        assert!(rendered.contains("MemoryControl"));
        assert!(!rendered.contains("PRIVATE-PAYLOAD"));
        assert!(!rendered.contains(&decimal_sentinel));
        assert!(!rendered.contains("171"));
        assert!(!rendered.contains("inbound"));
    }
    for rendered in [
        format!("{host:?}"),
        format!("{host:#?}"),
        format!("{kernel:?}"),
    ] {
        assert!(rendered.contains("MemoryEndpoint"));
        assert!(!rendered.contains("PRIVATE-PAYLOAD"));
        assert!(!rendered.contains(&decimal_sentinel));
        assert!(!rendered.contains("171"));
    }

    {
        let sensitive_device = SensitiveDevice {
            info: DeviceInfo {
                generation: generation(42),
                mtu: mtu(MTU_1400),
                coverage: Coverage::IPV4_ONLY,
            },
            marker: "SENSITIVE-DEVICE-DEBUG-MARKER-8675309",
        };
        let session = PacketSession::attach(Some(DeviceGrant::from_host(sensitive_device)))
            .expect("sensitive device attaches");
        for rendered in [format!("{session:?}"), format!("{session:#?}")] {
            assert!(rendered.contains("PacketSession"));
            assert!(rendered.contains("generation"));
            assert!(!rendered.contains("SENSITIVE-DEVICE-DEBUG"));
            assert!(!rendered.contains("8675309"));
            assert!(!rendered.contains("DeviceInfo"));
        }
    }
    assert_eq!(host.close(), CloseOutcome::Closed);
}

#[test]
fn dropping_endpoint_wakes_blocked_reader_and_clears_link() {
    with_watchdog(
        "dropping_endpoint_wakes_blocked_reader_and_clears_link",
        || {
            let (host, kernel) = link(21, MTU_1400, 1);
            let control = kernel.control();
            let reader_control = control.clone();
            let reader = thread::spawn(move || {
                let mut kernel = kernel;
                let mut buffer = vec![0u8; MTU_1400];
                let result = kernel
                    .read_packet(&mut buffer)
                    .map(|packet| packet.bytes.to_vec());
                (kernel, result)
            });
            reader_control.wait_for_blocked_readers(1);
            assert_eq!(control.snapshot().blocked_readers, 1);
            drop(host);
            let (mut kernel, result) = reader.join().expect("blocked reader joins after peer drop");
            assert_eq!(result, Err(PacketError::QueueClosed));
            let snapshot = control.snapshot();
            assert!(snapshot.closed);
            assert!(!snapshot.cancelled);
            assert_eq!(snapshot.host_inbound, 0);
            assert_eq!(snapshot.kernel_inbound, 0);
            assert_eq!(snapshot.blocked_readers, 0);
            assert_eq!(snapshot.blocked_writers, 0);
            assert_eq!(kernel.close(), CloseOutcome::AlreadyClosed);
            let mut buffer = vec![0u8; MTU_1400];
            assert_eq!(
                kernel.read_packet(&mut buffer),
                Err(PacketError::QueueClosed)
            );
            drop(kernel);
            assert_eq!(control.snapshot(), snapshot);
        },
    );
}

#[test]
fn control_clone_and_drop_do_not_close_or_discard_link() {
    let (mut host, mut kernel) = link(23, MTU_1400, 1);
    let control = host.control();
    let cloned = control.clone();
    drop(cloned);
    let packet = ipv4_packet(28, 4, 0x44);
    host.write_packet(&packet).expect("host write stays open");
    assert!(!control.snapshot().closed);
    let mut buffer = vec![0u8; MTU_1400];
    assert_eq!(
        kernel.read_packet(&mut buffer).expect("kernel read").bytes,
        packet.as_slice()
    );
    let control2 = kernel.control();
    drop(control);
    assert!(!control2.snapshot().closed);
    kernel
        .write_packet(&packet)
        .expect("kernel write stays open");
    assert_eq!(
        host.read_packet(&mut buffer).expect("host read").bytes,
        packet.as_slice()
    );
    drop(control2);
    assert!(!host.control().snapshot().closed);
    assert_eq!(host.close(), CloseOutcome::Closed);
    drop(host);
    assert_eq!(kernel.close(), CloseOutcome::AlreadyClosed);
}

#[test]
fn close_drop_and_cancel_share_one_idempotent_teardown_path() {
    let (mut host, mut kernel) = link(24, MTU_1400, 1);
    let control = host.control();
    host.write_packet(&ipv4_packet(28, 1, 0x11))
        .expect("host packet queued");
    kernel
        .write_packet(&ipv4_packet(28, 2, 0x22))
        .expect("kernel packet queued");
    assert_eq!(control.snapshot().host_inbound, 1);
    assert_eq!(control.snapshot().kernel_inbound, 1);
    assert_eq!(host.close(), CloseOutcome::Closed);
    assert_eq!(host.close(), CloseOutcome::AlreadyClosed);
    assert_eq!(kernel.close(), CloseOutcome::AlreadyClosed);
    let closed = control.snapshot();
    assert!(closed.closed);
    assert!(!closed.cancelled);
    assert_eq!(closed.host_inbound, 0);
    assert_eq!(closed.kernel_inbound, 0);
    assert_eq!(closed.blocked_readers, 0);
    assert_eq!(closed.blocked_writers, 0);
    drop(host);
    control.cancel_generation();
    assert_eq!(control.snapshot(), closed);
    assert_eq!(kernel.close(), CloseOutcome::AlreadyClosed);
    drop(kernel);
    assert_eq!(control.snapshot(), closed);

    let (mut host2, mut kernel2) = link(25, MTU_1400, 1);
    let control2 = host2.control();
    host2
        .write_packet(&ipv4_packet(28, 3, 0x33))
        .expect("host packet queued before cancel");
    kernel2
        .write_packet(&ipv4_packet(28, 4, 0x44))
        .expect("kernel packet queued before cancel");
    control2.cancel_generation();
    let cancelled = control2.snapshot();
    assert!(cancelled.cancelled);
    assert!(!cancelled.closed);
    assert_eq!(cancelled.host_inbound, 0);
    assert_eq!(cancelled.kernel_inbound, 0);
    control2.cancel_generation();
    assert_eq!(control2.snapshot(), cancelled);
    assert_eq!(host2.close(), CloseOutcome::Closed);
    let closed_after_cancel = control2.snapshot();
    assert!(closed_after_cancel.closed);
    assert!(closed_after_cancel.cancelled);
    assert_eq!(closed_after_cancel.host_inbound, 0);
    assert_eq!(closed_after_cancel.kernel_inbound, 0);
    assert_eq!(kernel2.close(), CloseOutcome::AlreadyClosed);
    drop(host2);
    assert_eq!(control2.snapshot(), closed_after_cancel);
    drop(kernel2);
    assert_eq!(control2.snapshot(), closed_after_cancel);
    control2.cancel_generation();
    assert_eq!(control2.snapshot(), closed_after_cancel);
}

#[test]
fn dropping_unattached_grant_and_attached_session_releases_device() {
    with_watchdog(
        "dropping_unattached_grant_and_attached_session_releases_device",
        || {
            let (host, kernel) = link(26, MTU_1400, 1);
            let grant = DeviceGrant::from_host(kernel);
            let control = host.control();
            let reader_control = control.clone();
            let reader = thread::spawn(move || {
                let mut host = host;
                let mut buffer = vec![0u8; MTU_1400];
                let result = host.read_packet(&mut buffer).map(|packet| packet.len());
                (host, result)
            });
            reader_control.wait_for_blocked_readers(1);
            assert_eq!(control.snapshot().blocked_readers, 1);
            drop(grant);
            let (mut host, result) = reader
                .join()
                .expect("reader joins after unattached grant is dropped");
            assert_eq!(result, Err(PacketError::QueueClosed));
            let closed_grant = control.snapshot();
            assert!(closed_grant.closed);
            assert!(!closed_grant.cancelled);
            assert_eq!(closed_grant.host_inbound, 0);
            assert_eq!(closed_grant.kernel_inbound, 0);
            assert_eq!(closed_grant.blocked_readers, 0);
            assert_eq!(closed_grant.blocked_writers, 0);
            assert_eq!(host.close(), CloseOutcome::AlreadyClosed);

            let (host2, kernel2) = link(27, MTU_1400, 1);
            let control2 = kernel2.control();
            let session2 = PacketSession::attach(Some(DeviceGrant::from_host(kernel2)))
                .expect("authorized session attaches");
            let peer_control = control2.clone();
            let peer = thread::spawn(move || {
                let mut host2 = host2;
                let mut buffer = vec![0u8; MTU_1400];
                let result = host2.read_packet(&mut buffer).map(|packet| packet.len());
                (host2, result)
            });
            peer_control.wait_for_blocked_readers(1);
            let (panic_sender, panic_receiver) = mpsc::channel::<()>();
            let owner = thread::spawn(move || {
                let _attached = session2;
                panic_receiver.recv().expect("unwind signal");
                panic!("intentional session owner panic for teardown test");
            });
            assert_eq!(control2.snapshot().blocked_readers, 1);
            panic_sender.send(()).expect("owner signal delivered");
            assert!(owner.join().is_err());
            let (mut host2, result) = peer.join().expect("peer joins after attached session drop");
            assert_eq!(result, Err(PacketError::QueueClosed));
            let closed_session = control2.snapshot();
            assert!(closed_session.closed);
            assert!(!closed_session.cancelled);
            assert_eq!(closed_session.host_inbound, 0);
            assert_eq!(closed_session.kernel_inbound, 0);
            assert_eq!(closed_session.blocked_readers, 0);
            assert_eq!(closed_session.blocked_writers, 0);
            assert_eq!(host2.close(), CloseOutcome::AlreadyClosed);
            drop(host2);
            assert_eq!(control2.snapshot(), closed_session);

            let (mut host3, kernel3) = link(28, MTU_1400, 1);
            let control3 = host3.control();
            let mut session3 = PacketSession::attach(Some(DeviceGrant::from_host(kernel3)))
                .expect("session closes explicitly");
            assert_eq!(session3.close(), CloseOutcome::Closed);
            assert_eq!(session3.close(), CloseOutcome::AlreadyClosed);
            assert_eq!(
                session3.write_packet(&ipv4_packet(28, 5, 0x55)),
                Err(PacketError::QueueClosed)
            );
            drop(session3);
            let closed_explicit = control3.snapshot();
            assert!(closed_explicit.closed);
            assert!(!closed_explicit.cancelled);
            assert_eq!(closed_explicit.host_inbound, 0);
            assert_eq!(closed_explicit.kernel_inbound, 0);
            assert_eq!(closed_explicit.blocked_readers, 0);
            assert_eq!(closed_explicit.blocked_writers, 0);
            assert_eq!(host3.close(), CloseOutcome::AlreadyClosed);
        },
    );
}

#[test]
fn owner_thread_unwind_drops_session_and_wakes_peer() {
    with_watchdog("owner_thread_unwind_drops_session_and_wakes_peer", || {
        let (host, kernel) = link(29, MTU_1400, 1);
        let control = host.control();
        let session = PacketSession::attach(Some(DeviceGrant::from_host(kernel)))
            .expect("authorized session attaches");
        let reader_control = control.clone();
        let reader = thread::spawn(move || {
            let mut host = host;
            let mut buffer = vec![0u8; MTU_1400];
            let result = host.read_packet(&mut buffer).map(|packet| packet.len());
            (host, result)
        });
        reader_control.wait_for_blocked_readers(1);
        let (panic_sender, panic_receiver) = mpsc::channel::<()>();
        let owner = thread::spawn(move || {
            let _attached = session;
            panic_receiver.recv().expect("unwind signal");
            panic!("intentional owner panic for teardown test");
        });
        panic_sender.send(()).expect("owner signal delivered");
        assert!(owner.join().is_err());
        let (mut host, result) = reader.join().expect("reader joins after owner unwind");
        assert_eq!(result, Err(PacketError::QueueClosed));
        let snapshot = control.snapshot();
        assert!(snapshot.closed);
        assert!(!snapshot.cancelled);
        assert_eq!(snapshot.host_inbound, 0);
        assert_eq!(snapshot.kernel_inbound, 0);
        assert_eq!(snapshot.blocked_readers, 0);
        assert_eq!(snapshot.blocked_writers, 0);
        assert_eq!(host.close(), CloseOutcome::AlreadyClosed);
    });
}

#[test]
fn blocked_io_barrier_panics_on_terminated_or_unreachable_state() {
    with_watchdog(
        "blocked_io_barrier_panics_on_terminated_or_unreachable_state",
        || {
            let (mut host, kernel) = link(30, MTU_1400, 1);
            let control = host.control();
            let unreachable_read =
                panic::catch_unwind(AssertUnwindSafe(|| control.wait_for_blocked_readers(3)));
            assert!(unreachable_read.is_err());
            let unreachable_write =
                panic::catch_unwind(AssertUnwindSafe(|| control.wait_for_blocked_writers(3)));
            assert!(unreachable_write.is_err());
            assert_eq!(host.close(), CloseOutcome::Closed);
            let closed_read =
                panic::catch_unwind(AssertUnwindSafe(|| control.wait_for_blocked_readers(1)));
            assert!(closed_read.is_err());
            let closed_write =
                panic::catch_unwind(AssertUnwindSafe(|| control.wait_for_blocked_writers(1)));
            assert!(closed_write.is_err());
            assert_eq!(control.snapshot().blocked_readers, 0);
            assert_eq!(control.snapshot().blocked_writers, 0);
            drop(kernel);
            drop(host);

            let (mut host2, kernel2) = link(31, MTU_1400, 1);
            let control2 = host2.control();
            control2.cancel_generation();
            let cancelled_read =
                panic::catch_unwind(AssertUnwindSafe(|| control2.wait_for_blocked_readers(1)));
            assert!(cancelled_read.is_err());
            let cancelled_write =
                panic::catch_unwind(AssertUnwindSafe(|| control2.wait_for_blocked_writers(1)));
            assert!(cancelled_write.is_err());
            assert_eq!(host2.close(), CloseOutcome::Closed);
            drop(kernel2);
            drop(host2);
        },
    );
}

#[test]
fn old_control_handle_cannot_affect_new_generation_instance() {
    let (mut host1, kernel1) = link(32, MTU_1400, 1);
    let observer = host1.control();
    let old_control = observer.clone();
    host1
        .write_packet(&ipv4_packet(28, 1, 0x61))
        .expect("old generation packet queued");
    drop(kernel1);
    assert_eq!(host1.close(), CloseOutcome::AlreadyClosed);
    drop(host1);
    let old_snapshot = observer.snapshot();
    assert_eq!(old_snapshot.generation, generation(32));
    assert!(old_snapshot.closed);
    assert!(!old_snapshot.cancelled);
    assert_eq!(old_snapshot.host_inbound, 0);
    assert_eq!(old_snapshot.kernel_inbound, 0);
    drop(observer);

    let (mut host2, mut kernel2) = link(33, MTU_1280, 1);
    let new_control = kernel2.control();
    let first = ipv4_packet(40, 1, 0x51);
    let second = ipv4_packet(40, 2, 0x52);
    old_control.cancel_generation();
    let old_clone = old_control.clone();
    drop(old_control);
    old_clone.cancel_generation();
    drop(old_clone);
    let open = new_control.snapshot();
    assert_eq!(open.generation, generation(33));
    assert!(!open.closed);
    assert!(!open.cancelled);
    assert_eq!(open.host_inbound, 0);
    assert_eq!(open.kernel_inbound, 0);
    assert_eq!(open.blocked_readers, 0);
    assert_eq!(open.blocked_writers, 0);
    host2
        .write_packet(&first)
        .expect("new generation host write unaffected");
    kernel2
        .write_packet(&second)
        .expect("new generation kernel write unaffected");
    let queued = new_control.snapshot();
    assert_eq!(queued.generation, generation(33));
    assert!(!queued.closed);
    assert!(!queued.cancelled);
    assert_eq!(queued.host_inbound, 1);
    assert_eq!(queued.kernel_inbound, 1);
    let mut host_buffer = vec![0u8; MTU_1280];
    let mut kernel_buffer = vec![0u8; MTU_1280];
    let host_view = host2
        .read_packet(&mut host_buffer)
        .expect("new generation host read");
    assert_eq!(host_view.bytes, second.as_slice());
    assert_eq!(host_view.generation, generation(33));
    let kernel_view = kernel2
        .read_packet(&mut kernel_buffer)
        .expect("new generation kernel read");
    assert_eq!(kernel_view.bytes, first.as_slice());
    assert_eq!(kernel_view.generation, generation(33));
    assert_eq!(host2.close(), CloseOutcome::Closed);
    assert_eq!(kernel2.close(), CloseOutcome::AlreadyClosed);
    drop(host2);
    assert!(new_control.snapshot().closed);
    drop(kernel2);
    assert!(new_control.snapshot().closed);
}

#[test]
fn dropping_endpoint_wakes_blocked_writer_and_discards_bidirectional_queues() {
    with_watchdog(
        "dropping_endpoint_wakes_blocked_writer_and_discards_bidirectional_queues",
        || {
            let (mut host, mut kernel) = link(22, MTU_1400, 1);
            let control = host.control();
            let first = ipv4_packet(24, 1, 0x31);
            let second = ipv4_packet(24, 2, 0x32);
            let third = ipv4_packet(24, 3, 0x33);
            host.write_packet(&first)
                .expect("host packet fills kernel queue");
            let writer = thread::spawn(move || {
                kernel
                    .write_packet(&second)
                    .expect("first reverse packet fits");
                let result = kernel.write_packet(&third);
                (kernel, result)
            });
            control.wait_for_blocked_writers(1);
            let blocked = control.snapshot();
            assert_eq!(blocked.kernel_inbound, 1);
            assert_eq!(blocked.host_inbound, 1);
            assert_eq!(blocked.blocked_writers, 1);
            assert_eq!(blocked.blocked_readers, 0);
            drop(host);
            let (mut kernel, result) = writer.join().expect("blocked writer joins after peer drop");
            assert_eq!(result, Err(PacketError::QueueClosed));
            let snapshot = control.snapshot();
            assert!(snapshot.closed);
            assert!(!snapshot.cancelled);
            assert_eq!(snapshot.host_inbound, 0);
            assert_eq!(snapshot.kernel_inbound, 0);
            assert_eq!(snapshot.blocked_readers, 0);
            assert_eq!(snapshot.blocked_writers, 0);
            control.cancel_generation();
            assert_eq!(control.snapshot(), snapshot);
            assert_eq!(kernel.close(), CloseOutcome::AlreadyClosed);
            drop(kernel);
            assert_eq!(control.snapshot(), snapshot);
        },
    );
}
