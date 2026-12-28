use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;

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

#[test]
fn full_queue_blocks_writer_until_consumer_frees_space_without_loss() {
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
fn cancel_wakes_blocked_reader_and_generation_becomes_unusable_until_close() {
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
fn close_is_idempotent_wakes_blocked_reader_and_discards_queued_packets() {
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
