#[cfg(feature = "controlled-nonblocking")]
mod enabled {
    use std::time::{Duration, Instant};
    #[cfg(unix)]
    use yone_packet::controlled::unix_datagram_pair;
    use yone_packet::controlled::{
        memory_pair, NonBlockingPacketDevice, TryError, MAX_BYTES_PER_GENERATION,
        MAX_FRAMES_PER_DIRECTION,
    };
    use yone_packet::{CloseOutcome, Generation, Mtu, PacketError};

    fn mtu() -> Mtu {
        Mtu::new(1400).unwrap()
    }
    fn gen(n: u64) -> Generation {
        Generation::new(n).unwrap()
    }
    fn packet(id: u16, fill: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; 40];
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&40u16.to_be_bytes());
        bytes[4..6].copy_from_slice(&id.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 17;
        bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
        bytes[16..20].copy_from_slice(&[10, 0, 0, 2]);
        bytes[20] = fill;
        bytes
    }

    fn downlink_without_uplink_and_timer<H: NonBlockingPacketDevice, K: NonBlockingPacketDevice>(
        host: &mut H,
        kernel: &mut K,
    ) {
        let mut buf = vec![0u8; mtu().bytes() + 1];
        assert_eq!(kernel.try_read(&mut buf), Err(TryError::WouldBlock));
        let mut ticks = 0;
        while ticks < 3 {
            let _ = kernel.wait_ready(Duration::from_millis(2));
            ticks += 1;
        }
        assert!(!host.wait_ready(Duration::from_millis(5)));
        // No host.write ever occurs. A controlled outbound task produces replies.
        for id in 0..5u16 {
            let reply = packet(id, 0xA0 + id as u8);
            kernel.try_write(&reply).unwrap();
            assert!(host.wait_ready(Duration::from_secs(1)));
            let n = host.try_read(&mut buf).unwrap();
            assert_eq!(&buf[..n], reply.as_slice());
        }
        assert_eq!(host.stats().read_frames, 5);
        assert!(kernel.stats().would_block_reads >= 1);
        assert!(ticks >= 3);
    }

    fn bidirectional_backpressure_and_wakeup<
        H: NonBlockingPacketDevice,
        K: NonBlockingPacketDevice,
    >(
        host: &mut H,
        kernel: &mut K,
    ) {
        let total = 16u16;
        let mut host_sent = 0u16;
        let mut kernel_sent = 0u16;
        let mut host_got = Vec::new();
        let mut kernel_got = Vec::new();
        let mut buf = vec![0u8; mtu().bytes() + 1];
        let mut rounds = 0;
        while (host_got.len() as u16) < total || (kernel_got.len() as u16) < total {
            rounds += 1;
            assert!(rounds < 1000, "event loop made no progress");
            while kernel_sent < total {
                match kernel.try_write(&packet(kernel_sent, 1)) {
                    Ok(()) => kernel_sent += 1,
                    Err(TryError::WouldBlock) => break,
                    Err(e) => panic!("kernel write: {e:?}"),
                }
            }
            while host_sent < total {
                match host.try_write(&packet(host_sent, 2)) {
                    Ok(()) => host_sent += 1,
                    Err(TryError::WouldBlock) => break,
                    Err(e) => panic!("host write: {e:?}"),
                }
            }
            match host.try_read(&mut buf) {
                Ok(n) => host_got.push(buf[..n].to_vec()),
                Err(TryError::WouldBlock) => {
                    let _ = host.wait_ready(Duration::from_millis(1));
                }
                Err(e) => panic!("host read: {e:?}"),
            }
            match kernel.try_read(&mut buf) {
                Ok(n) => kernel_got.push(buf[..n].to_vec()),
                Err(TryError::WouldBlock) => {
                    let _ = kernel.wait_ready(Duration::from_millis(1));
                }
                Err(e) => panic!("kernel read: {e:?}"),
            }
        }
        assert_eq!(kernel_got.len() as u16, total);
        assert_eq!(host_got.len() as u16, total);
        for (i, item) in kernel_got.iter().enumerate() {
            assert_eq!(item.as_slice(), packet(i as u16, 2).as_slice());
        }
        for (i, item) in host_got.iter().enumerate() {
            assert_eq!(item.as_slice(), packet(i as u16, 1).as_slice());
        }
        if let Some(queue) = host.stats().queue {
            assert_eq!(queue.queued_frames_b, 0);
        }
        if let Some(queue) = kernel.stats().queue {
            assert_eq!(queue.queued_frames_a, 0);
        }
    }

    #[test]
    fn memory_nonblocking_downlink_bidirectional_budget_and_cancel() {
        let (mut host, mut kernel) = memory_pair(
            gen(1),
            mtu(),
            MAX_FRAMES_PER_DIRECTION,
            MAX_BYTES_PER_GENERATION,
        );
        downlink_without_uplink_and_timer(&mut host, &mut kernel);
        let (mut h2, mut k2) = memory_pair(
            gen(2),
            mtu(),
            MAX_FRAMES_PER_DIRECTION,
            MAX_BYTES_PER_GENERATION,
        );
        bidirectional_backpressure_and_wakeup(&mut h2, &mut k2);

        // Frame and byte budgets trigger WouldBlock; reading releases capacity.
        let (mut h, mut k) = memory_pair(gen(3), mtu(), 4, 200);
        for id in 0..4u16 {
            k.try_write(&packet(id, 7)).unwrap();
        }
        assert_eq!(k.try_write(&packet(5, 7)), Err(TryError::WouldBlock));
        let stats = k.stats();
        assert!(stats.native.is_none());
        let queue = stats.queue.unwrap();
        assert_eq!(queue.queued_frames_a, 4);
        assert_eq!(queue.peak_frames_a, 4);
        assert!(queue.peak_bytes <= 160);
        let mut buf = vec![0u8; mtu().bytes() + 1];
        assert_eq!(h.try_read(&mut buf).unwrap(), 40);
        k.try_write(&packet(5, 7)).unwrap();
        // Oversized and malformed frames are rejected and counted separately.
        let oversized = vec![0u8; 1401];
        assert_eq!(
            k.try_write(&oversized),
            Err(TryError::Packet(PacketError::PacketTooLarge))
        );
        let malformed = vec![0u8; 40];
        assert_eq!(
            k.try_write(&malformed),
            Err(TryError::Packet(PacketError::InvalidPacket))
        );
        let stats = k.stats();
        assert!(stats.rejected_oversized >= 1 && stats.rejected_invalid >= 1);
        assert!(stats.would_block_writes >= 1);
        assert!(stats.queue.unwrap().peak_bytes <= 200);

        // Cancel wakes a pending readiness wait and returns Cancelled with dropped count.
        h.cancel();
        assert_eq!(
            k.try_read(&mut buf),
            Err(TryError::Packet(PacketError::Cancelled))
        );
        assert_eq!(
            k.try_write(&packet(9, 3)),
            Err(TryError::Packet(PacketError::Cancelled))
        );
        assert!(h.stats().cancelled && h.stats().dropped_frames.unwrap() > 0);
        assert_eq!(h.close(), CloseOutcome::Closed);
        assert_eq!(h.close(), CloseOutcome::AlreadyClosed);
    }

    #[cfg(unix)]
    #[test]
    fn unix_datagram_nonblocking_equivalent_channel_runs_real_frames() {
        let (mut host, mut kernel) = unix_datagram_pair(gen(1), mtu()).unwrap();
        downlink_without_uplink_and_timer(&mut host, &mut kernel);
        let (mut h2, mut k2) = unix_datagram_pair(gen(2), mtu()).unwrap();
        bidirectional_backpressure_and_wakeup(&mut h2, &mut k2);
        let (mut h, mut k) = unix_datagram_pair(gen(3), mtu()).unwrap();
        let huge = vec![0u8; 1401];
        assert_eq!(
            k.try_write(&huge),
            Err(TryError::Packet(PacketError::PacketTooLarge))
        );
        let invalid = vec![0u8; 40];
        assert_eq!(
            k.try_write(&invalid),
            Err(TryError::Packet(PacketError::InvalidPacket))
        );
        k.cancel();
        let mut buf = vec![0u8; mtu().bytes() + 1];
        assert_eq!(
            h.try_read(&mut buf),
            Err(TryError::Packet(PacketError::Cancelled))
        );
        assert_eq!(h.close(), CloseOutcome::Closed);
        assert_eq!(h.close(), CloseOutcome::AlreadyClosed);
    }

    #[test]
    fn one_hundred_attach_stop_cycles_two_generations_and_watchdog() {
        let started = Instant::now();
        for round in 1..=100u64 {
            let (mut h, mut k) = memory_pair(gen(round), mtu(), 8, 4096);
            if round % 2 == 1 {
                let p = packet(round as u16, 1);
                k.try_write(&p).unwrap();
                let mut buf = vec![0u8; mtu().bytes() + 1];
                assert_eq!(h.try_read(&mut buf).unwrap(), p.len());
            } else {
                let p = packet(round as u16, 2);
                h.try_write(&p).unwrap();
                let mut buf = vec![0u8; mtu().bytes() + 1];
                assert_eq!(k.try_read(&mut buf).unwrap(), p.len());
            }
            k.cancel();
            let mut buf = vec![0u8; mtu().bytes() + 1];
            // Late old-generation packet stays stale/cancelled across the switch.
            assert_eq!(
                k.try_read(&mut buf),
                Err(TryError::Packet(PacketError::Cancelled))
            );
            assert_eq!(k.close(), CloseOutcome::Closed);
            assert_eq!(h.close(), CloseOutcome::AlreadyClosed);
        }
        #[cfg(unix)]
        for round in 1..=100u64 {
            let (mut h, mut k) = unix_datagram_pair(gen(round), mtu()).unwrap();
            let p = packet(round as u16, 4);
            k.try_write(&p).unwrap();
            assert!(h.wait_ready(Duration::from_secs(1)));
            let mut buf = vec![0u8; mtu().bytes() + 1];
            assert_eq!(h.try_read(&mut buf).unwrap(), p.len());
            k.cancel();
            assert_eq!(h.close(), CloseOutcome::Closed);
            assert_eq!(k.close(), CloseOutcome::Closed);
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "stay bounded under watchdog"
        );
    }
}

#[cfg(not(feature = "controlled-nonblocking"))]
#[test]
fn controlled_nonblocking_feature_disabled_in_default_build() {}
