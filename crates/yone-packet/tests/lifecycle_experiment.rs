//! Card 06 bounded in-memory lifecycle evaluation on existing yone-packet v1.
//! This is not an OS adapter and does not add a new async packet contract.

use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use yone_packet::{
    CloseOutcome, DeviceGrant, Generation, GenerationGate, MemoryEndpoint, MemoryLink, Mtu,
    PacketControl, PacketDevice, PacketError, PacketSession, ReceivedPacket,
};

fn packet(id: u16) -> Vec<u8> {
    let mut bytes = vec![0u8; 40];
    bytes[0] = 0x45;
    bytes[2..4].copy_from_slice(&40u16.to_be_bytes());
    bytes[4..6].copy_from_slice(&id.to_be_bytes());
    bytes[8] = 64;
    bytes[9] = 17;
    bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
    bytes[16..20].copy_from_slice(&[10, 0, 0, 2]);
    bytes
}

fn pair(generation: u64, capacity: usize) -> (MemoryEndpoint, MemoryEndpoint) {
    MemoryLink::pair(
        Generation::new(generation).unwrap(),
        Mtu::new(1400).unwrap(),
        capacity,
    )
    .unwrap()
}

#[test]
fn queued_downlink_is_delivered_without_any_inbound_traffic() {
    let (mut host, mut kernel) = pair(1, 4);
    let downlink = packet(17);
    host.write_packet(&downlink).unwrap();
    let mut buffer = vec![0u8; 1400];
    let started = Instant::now();
    let received = kernel.read_packet(&mut buffer).unwrap();
    assert_eq!(received.generation.get(), 1);
    assert_eq!(received.bytes, downlink.as_slice());
    assert!(started.elapsed() < Duration::from_secs(1));
    let snapshot = kernel.control().snapshot();
    assert_eq!(snapshot.host_inbound, 0);
    assert_eq!(snapshot.kernel_inbound, 0);
    assert_eq!(snapshot.blocked_readers, 0);
}

#[test]
fn bounded_stop_wakes_blocked_read_and_write_without_timer_dependence() {
    // No inbound traffic exists: a single blocking endpoint would hold its
    // caller forever without the explicit control wakeup. A separate control
    // handle makes stop bounded and deterministic.
    let (mut host, mut kernel) = pair(2, 1);
    let control = kernel.control();
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut buffer = vec![0u8; 1400];
        let result = kernel
            .read_packet(&mut buffer)
            .map(|packet| packet.bytes.len());
        tx.send(result).unwrap();
    });
    let blocker = host.control();
    blocker.wait_for_blocked_readers(1);
    let started = Instant::now();
    control.cancel_generation();
    let outcome = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(outcome, Err(PacketError::Cancelled));
    assert!(started.elapsed() < Duration::from_secs(2));
    reader.join().unwrap();
    let snapshot = host.control().snapshot();
    assert!(snapshot.cancelled);
    assert_eq!(snapshot.blocked_readers, 0);
    assert_eq!(host.close(), CloseOutcome::AlreadyClosed);
    assert_eq!(host.close(), CloseOutcome::AlreadyClosed);

    // Backpressured writer is also released by the same idempotent control.
    let (mut host2, _kernel2) = pair(3, 1);
    let first = packet(1);
    host2.write_packet(&first).unwrap();
    let control2 = host2.control();
    let (tx2, rx2) = mpsc::channel();
    let writer = thread::spawn(move || {
        let result = host2.write_packet(&packet(2));
        tx2.send(result).unwrap();
    });
    control2.wait_for_blocked_writers(1);
    control2.cancel_generation();
    assert_eq!(
        rx2.recv_timeout(Duration::from_secs(2)).unwrap(),
        Err(PacketError::Cancelled)
    );
    writer.join().unwrap();
    assert_eq!(control2.snapshot().blocked_writers, 0);
}

#[test]
fn one_hundred_attach_stop_cycles_and_two_interleaved_instances_keep_generation_isolation() {
    let mut gate = GenerationGate::default();
    let mut late: Option<(Vec<u8>, u64)> = None;
    for round in 1..=100u64 {
        let (mut host, kernel) = pair(round * 2 - 1, 2);
        let (mut host_b, kernel_b) = pair(round * 2, 2);
        let mut session = PacketSession::attach(Some(DeviceGrant::from_host(kernel))).unwrap();
        let mut session_b = PacketSession::attach(Some(DeviceGrant::from_host(kernel_b))).unwrap();
        assert_eq!(session.info().generation.get(), round * 2 - 1);
        assert_eq!(session_b.info().generation.get(), round * 2);
        host.write_packet(&packet(round as u16)).unwrap();
        host_b.write_packet(&packet(round as u16 + 1)).unwrap();
        let mut buffer = vec![0u8; 1400];
        let packet_a = session.read_packet(&mut buffer).unwrap().to_vec();
        let packet_b = session_b.read_packet(&mut buffer).unwrap().to_vec();
        assert_ne!(packet_a, packet_b);
        gate.activate(Generation::new(round * 2).unwrap()).unwrap();
        assert_eq!(
            gate.admit(ReceivedPacket {
                bytes: &packet_a,
                generation: Generation::new(round * 2 - 1).unwrap()
            })
            .unwrap_err(),
            PacketError::StaleGeneration
        );
        assert_eq!(
            gate.admit(ReceivedPacket {
                bytes: &packet_b,
                generation: Generation::new(round * 2).unwrap()
            })
            .unwrap(),
            packet_b.as_slice()
        );
        late = Some((packet_a, round * 2 - 1));
        assert_eq!(session.close(), CloseOutcome::Closed);
        assert_eq!(session.close(), CloseOutcome::AlreadyClosed);
        assert_eq!(session_b.close(), CloseOutcome::Closed);
        assert_eq!(session_b.close(), CloseOutcome::AlreadyClosed);
        assert_eq!(host.close(), CloseOutcome::AlreadyClosed);
        assert_eq!(host.close(), CloseOutcome::AlreadyClosed);
        assert_eq!(host_b.close(), CloseOutcome::AlreadyClosed);
    }
    let (bytes, old_generation) = late.unwrap();
    assert_eq!(
        gate.admit(ReceivedPacket {
            bytes: &bytes,
            generation: Generation::new(old_generation).unwrap()
        })
        .unwrap_err(),
        PacketError::StaleGeneration
    );
}
