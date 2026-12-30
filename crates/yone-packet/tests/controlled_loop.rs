#[cfg(feature = "controlled-nonblocking")]
mod enabled {

    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};
    use yone_packet::controlled::*;
    use yone_packet::{CloseOutcome, DeviceInfo, Generation, Mtu, PacketError};

    fn mtu(bytes: usize) -> Mtu {
        Mtu::new(bytes).unwrap()
    }

    fn gen(n: u64) -> Generation {
        Generation::new(n).unwrap()
    }

    fn packet(len: usize, id: u16, fill: u8) -> Vec<u8> {
        assert!(len >= 20);
        let mut bytes = vec![fill; len];
        bytes[0] = 0x45;
        bytes[1] = 0;
        bytes[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        bytes[4..6].copy_from_slice(&id.to_be_bytes());
        bytes[6..8].copy_from_slice(&0u16.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 17;
        bytes[12..16].copy_from_slice(&[10, 0, 0, 1]);
        bytes[16..20].copy_from_slice(&[10, 0, 0, 2]);
        bytes
    }

    fn ipv4_id(bytes: &[u8]) -> u16 {
        u16::from_be_bytes([bytes[4], bytes[5]])
    }

    fn wait_until(mut predicate: impl FnMut() -> bool, timeout: Duration, what: &str) {
        let start = Instant::now();
        loop {
            if predicate() {
                return;
            }
            assert!(start.elapsed() < timeout, "timeout waiting for {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn memory_fabric_two_generations_share_instance_budget_and_wake() {
        let fabric = MemoryFabric::with_instance_limits(128, 10_000, 1000, 15_000).unwrap();
        let (mut h1, mut k1) = fabric.attach(gen(1), mtu(1400)).unwrap();
        let (mut h2, _k2) = fabric.attach(gen(2), mtu(1400)).unwrap();
        assert_eq!(
            fabric.attach(gen(3), mtu(1400)).err(),
            Some(AttachError::GenerationLimit)
        );

        for id in 0..6u16 {
            h1.try_write(&packet(1400, id, 1)).unwrap();
        }
        for id in 0..4u16 {
            h2.try_write(&packet(1400, 100 + id, 2)).unwrap();
        }
        let stats = fabric.stats();
        assert_eq!(stats.queued_frames, 10);
        assert_eq!(stats.queued_bytes, 14_000);
        assert_eq!(stats.peak_bytes, 14_000);
        assert_eq!(stats.peak_frames, 10);
        assert_eq!(stats.max_instance_bytes, 15_000);
        assert_eq!(stats.peak_bytes, 14_000);
        // Endpoint counters are per handle/role, not summed across both peers.
        let h1_stats = h1.stats();
        let h2_stats = h2.stats();
        assert_eq!(h1_stats.accepted_frames, 6);
        assert_eq!(h1_stats.read_frames, 0);
        assert_eq!(h2_stats.accepted_frames, 4);
        assert_eq!(h2_stats.read_frames, 0);
        assert_eq!(h2_stats.would_block_writes, 0);

        // Gen-2 per-generation bytes are 5600 <= 10000, yet the shared instance
        // byte cap (14000 + 1400 > 15000) blocks its next write.
        assert_eq!(
            h2.try_write(&packet(1400, 200, 2)),
            Err(TryError::WouldBlock)
        );
        let stats = fabric.stats();
        assert!(stats.instance_byte_limit_blocks >= 1);
        assert!(h2.stats().would_block_writes >= 1);
        assert_eq!(h2.stats().accepted_frames, 4);
        assert_eq!(h2.stats().read_frames, 0);
        assert_eq!(h1.stats().would_block_writes, 0);
        let mut buf = vec![0u8; 1401];
        assert_eq!(k1.try_read(&mut buf).unwrap(), 1400);
        assert_eq!(k1.stats().read_frames, 1);
        assert_eq!(k1.stats().accepted_frames, 0);
        assert_eq!(h1.stats().read_frames, 0);
        assert!(h2.wait_ready(Duration::from_millis(150)));
        h2.try_write(&packet(1400, 201, 2)).unwrap();
        assert_eq!(h2.stats().accepted_frames, 5);
        let stats = fabric.stats();
        assert_eq!(stats.queued_bytes, 14_000);
        assert_eq!(stats.peak_bytes, 14_000);
        assert_eq!(stats.queued_frames, 10);

        // A second fabric tests the shared instance frame cap.
        let frames = MemoryFabric::with_instance_limits(2, 10_000, 3, 100_000).unwrap();
        let (mut a1, mut b1) = frames.attach(gen(1), mtu(1400)).unwrap();
        let (mut a2, mut b2) = frames.attach(gen(2), mtu(1400)).unwrap();
        a1.try_write(&packet(40, 1, 1)).unwrap();
        a1.try_write(&packet(40, 2, 1)).unwrap();
        // Gen-1 hits its own per-generation 2-frame limit first.
        assert_eq!(a1.try_write(&packet(40, 3, 1)), Err(TryError::WouldBlock));
        a2.try_write(&packet(40, 3, 2)).unwrap();
        // Gen-2 is only at 1 frame (limit 2) but instance total is 3.
        assert_eq!(a2.try_write(&packet(40, 4, 2)), Err(TryError::WouldBlock));
        let fs = frames.stats();
        assert_eq!(fs.queued_frames, 3);
        assert!(fs.instance_frame_limit_blocks >= 1);
        let _ = b1.try_read(&mut buf).unwrap();
        assert!(a2.wait_ready(Duration::from_millis(150)));
        a2.try_write(&packet(40, 4, 2)).unwrap();
        assert_eq!(frames.stats().queued_frames, 3);
        let _ = b2.try_read(&mut buf).unwrap();

        // Stale, duplicate and generation-limit attach rejection plus retirement.
        let one = MemoryFabric::with_instance_limits(8, 4096, 32, 16384).unwrap();
        let (live_a, live_b) = one.attach(gen(5), mtu(1400)).unwrap();
        assert_eq!(
            one.attach(gen(5), mtu(1400)).err(),
            Some(AttachError::DuplicateGeneration)
        );
        assert_eq!(
            one.attach(gen(4), mtu(1400)).err(),
            Some(AttachError::StaleGeneration)
        );
        let (extra_a, extra_b) = one.attach(gen(6), mtu(1400)).unwrap();
        assert_eq!(one.stats().live_generations, 2);
        assert_eq!(
            one.attach(gen(7), mtu(1400)).err(),
            Some(AttachError::GenerationLimit)
        );
        drop(live_a);
        drop(live_b);
        drop(extra_a);
        drop(extra_b);
        assert_eq!(one.stats().live_generations, 0);
        assert_eq!(one.stats().retired_generations, 2);
        let (a3, b3) = one.attach(gen(7), mtu(1400)).unwrap();
        assert_eq!(one.stats().live_generations, 1);
        drop(a3);
        drop(b3);
        assert_eq!(one.stats().retired_generations, 3);
    }

    #[test]
    fn memory_blocked_large_writer_waits_until_its_packet_fits() {
        let fabric = MemoryFabric::with_instance_limits(64, 2000, 256, 8000).unwrap();
        let (mut writer, mut reader) = fabric.attach(gen(1), mtu(1400)).unwrap();
        let mut buf = vec![0u8; 1401];
        for id in 0..30u16 {
            writer.try_write(&packet(40, id, 1)).unwrap();
        }
        assert_eq!(writer.stats().queue.unwrap().queued_frames_b, 30);
        // Per-generation bytes are 1200 of 2000; a full-MTU packet would exceed
        // the generation cap, so the writer blocks on its own 1400-byte frame.
        assert_eq!(
            writer.try_write(&packet(1400, 500, 2)),
            Err(TryError::WouldBlock)
        );
        assert_eq!(reader.try_read(&mut buf).unwrap(), 40);
        assert_eq!(writer.stats().queue.unwrap().queued_frames_b, 29);
        // 1160 bytes remain free; more than MIN_IPV4_PACKET but less than the
        // blocked 1400-byte frame, so readiness must stay false (no spin/wakeup).
        assert!(!writer.wait_ready(Duration::from_millis(30)));
        for _ in 0..15 {
            assert_eq!(reader.try_read(&mut buf).unwrap(), 40);
        }
        // 560 bytes remain; 560 + 1400 fits in 2000.
        assert!(writer.wait_ready(Duration::ZERO));
        writer.try_write(&packet(1400, 501, 2)).unwrap();
        assert_eq!(writer.stats().queue.unwrap().queued_frames_b, 15);
        for _ in 0..14 {
            assert_eq!(reader.try_read(&mut buf).unwrap(), 40);
        }
        assert_eq!(reader.try_read(&mut buf).unwrap(), 1400);
    }

    #[cfg(unix)]
    #[test]
    fn native_endpoint_pressure_wakeup_and_measured_fields() {
        let (mut writer, mut reader) = unix_datagram_pair(gen(1), mtu(1400)).unwrap();
        let mut sent = 0u32;
        loop {
            match writer.try_write(&packet(1400, sent as u16, 0x5A)) {
                Ok(()) => {
                    sent += 1;
                    assert!(sent < 100, "native pair never reported full pressure");
                }
                Err(TryError::WouldBlock) => break,
                Err(other) => panic!("full native pair mapped unexpected error: {other:?}"),
            }
        }
        assert!(sent >= 1);
        let stats = writer.stats();
        assert!(stats.native.is_some());
        assert!(stats.queue.is_none());
        assert!(stats.dropped_frames.is_none());
        let native = stats.native.unwrap();
        assert!(native.pressure_writes >= 1);
        assert!(stats.accepted_frames >= 1);
        assert_eq!(stats.read_frames, 0);
        assert_eq!(
            native.last_error.unwrap().class,
            NativeErrorClass::TemporaryPressure
        );

        let mut buf = vec![0u8; 1401];
        assert_eq!(reader.try_read(&mut buf).unwrap(), 1400);
        assert_eq!(reader.stats().read_frames, 1);
        assert_eq!(reader.stats().accepted_frames, 0);
        assert!(writer.wait_ready(Duration::from_millis(150)));
        writer.try_write(&packet(1400, 0x7777, 0x33)).unwrap();
        assert_eq!(writer.stats().accepted_frames, sent as u64 + 1);
        assert_eq!(writer.stats().read_frames, 0);
        let reader_stats = reader.stats();
        assert!(reader_stats.native.is_some() && reader_stats.queue.is_none());
        assert!(reader_stats.dropped_frames.is_none());

        let unknown = classify_native_error(
            NativeOperation::Receive,
            &std::io::Error::from_raw_os_error(4242),
        );
        assert_eq!(unknown.class, NativeErrorClass::Unknown);
        assert_eq!(unknown.to_try_error(), TryError::Native(unknown));
        assert_eq!(
            classify_native_error(
                NativeOperation::Send,
                &std::io::Error::from(std::io::ErrorKind::WouldBlock)
            )
            .to_try_error(),
            TryError::WouldBlock
        );
        assert_eq!(
            classify_native_error(
                NativeOperation::Receive,
                &std::io::Error::new(std::io::ErrorKind::ConnectionReset, "closed")
            )
            .to_try_error(),
            TryError::Packet(PacketError::QueueClosed)
        );

        let (mut w2, mut r2) = unix_datagram_pair(gen(2), mtu(1400)).unwrap();
        assert_eq!(r2.close(), CloseOutcome::Closed);
        assert_eq!(
            w2.try_write(&packet(40, 1, 1)),
            Err(TryError::Packet(PacketError::QueueClosed))
        );
        assert!(w2.stats().closed);
        assert_eq!(w2.close(), CloseOutcome::Closed);
    }

    #[test]
    fn loop_memory_frame_budget_and_producer_wake() {
        let (control, join) = spawn_controlled_loop(LoopConfig::default()).unwrap();
        // Peer budget of one frame keeps the loop device backpressured once full.
        let (host, mut peer) = memory_pair(gen(1), mtu(1400), 1, 4096);
        let attached = control.attach(Box::new(host)).unwrap();
        assert_eq!(attached.generation, 1);
        let downlink = attached.downlink.clone();
        let uplink = attached.uplink.clone();

        downlink.try_push(&packet(40, 0, 0x10)).unwrap();
        wait_until(
            || peer.stats().queue.unwrap().queued_frames_b == 1,
            Duration::from_secs(1),
            "trigger frame to reach peer",
        );
        for id in 1..=128u16 {
            downlink.try_push(&packet(40, id, 0x11)).unwrap();
        }
        assert_eq!(
            downlink.try_push(&packet(40, 129, 0x11)),
            Err(QueuePushError::Backpressure(QueueLimit::Frames))
        );
        assert_eq!(
            downlink.push_timeout(&packet(40, 129, 0x11), Duration::from_millis(25)),
            Err(QueuePushError::Backpressure(QueueLimit::Frames))
        );
        let qs = downlink.stats();
        assert_eq!(qs.frames, 128);
        assert_eq!(qs.peak_frames, 128);
        assert_eq!(qs.max_frames, MAX_FRAMES_PER_DIRECTION);
        assert_eq!(qs.max_bytes, MAX_BYTES_PER_GENERATION);
        assert_eq!(qs.combined_bytes, 128 * 40);

        let mut buf = vec![0u8; 1401];
        let n = peer.try_read(&mut buf).unwrap();
        assert_eq!(n, 40);
        assert_eq!(ipv4_id(&buf[..n]), 0);
        // The blocked push_timeout above returned at deadline; now that capacity
        // was reclaimed, push_timeout completes when the loop drains one frame.
        downlink
            .push_timeout(&packet(40, 129, 0x11), Duration::from_secs(2))
            .unwrap();
        for expected in 1..=129u16 {
            assert!(
                peer.wait_ready(Duration::from_secs(2)),
                "peer ready for {expected}"
            );
            let n = peer.try_read(&mut buf).unwrap();
            assert_eq!(n, 40);
            assert_eq!(ipv4_id(&buf[..n]), expected);
        }
        wait_until(
            || downlink.stats().frames == 0 && downlink.stats().popped == 130,
            Duration::from_secs(1),
            "all frames delivered",
        );
        assert_eq!(uplink.stats().frames, 0);
        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.generations_attached, 1);
        assert_eq!(stats.generations_retired, 1);
        assert_eq!(stats.peak_generations, 1);
        assert_eq!(stats.peak_endpoint_handles, 1);
        assert_eq!(stats.peak_queue_handles, 2);
        assert_eq!(stats.peak_tasks, 0);
        assert_eq!(stats.endpoint_handles_created, 1);
        assert_eq!(stats.endpoint_handles_released, 1);
        assert_eq!(stats.queue_handles_created, 2);
        assert_eq!(stats.queue_handles_released, 2);
        assert_eq!(stats.active_generations, 0);
        assert_eq!(stats.endpoint_handles, 0);
        assert_eq!(stats.queue_handles, 0);
        assert_eq!(stats.tasks, 0);
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert_eq!(stats.downlink_pushed, 130);
        assert_eq!(stats.downlink_written, 130);
        assert_eq!(stats.uplink_received, 0);
        assert_eq!(stats.frames_dropped, 0);
        assert_eq!(stats.peak_frames_per_generation_direction, 128);
        assert_eq!(stats.peak_queued_frames, 128);
        assert!(
            stats.writes_per_round_max >= 1 && stats.writes_per_round_max <= MAX_FRAMES_PER_ROUND
        );
        assert!(stats.reads_per_round_max <= MAX_FRAMES_PER_ROUND);
        assert!(stats.rounds > 0);
        assert!(stats.stop_requested);
        assert!(stats.max_stop_latency > Duration::ZERO);
        assert_eq!(
            stats.max_instance_frames,
            MAX_COEXISTING_GENERATIONS * 2 * MAX_FRAMES_PER_DIRECTION
        );
        assert_eq!(
            stats.max_instance_bytes,
            MAX_COEXISTING_GENERATIONS * MAX_BYTES_PER_GENERATION
        );
    }

    #[test]
    fn loop_memory_byte_budget_and_producer_wake() {
        let (control, join) = spawn_controlled_loop(LoopConfig::default()).unwrap();
        let (host, mut peer) = memory_pair(gen(1), mtu(9000), 1, 512 * 1024);
        let attached = control.attach(Box::new(host)).unwrap();
        let downlink = attached.downlink.clone();

        downlink.try_push(&packet(9000, 0, 0x20)).unwrap();
        wait_until(
            || peer.stats().queue.unwrap().queued_frames_b == 1,
            Duration::from_secs(1),
            "9000-byte trigger reaches peer",
        );
        // 58 * 9000 = 522000 <= 524288 bytes; frames 58 < 128.
        for id in 1..=58u16 {
            downlink.try_push(&packet(9000, id, 0x21)).unwrap();
        }
        assert_eq!(
            downlink.try_push(&packet(9000, 59, 0x21)),
            Err(QueuePushError::Backpressure(QueueLimit::Bytes))
        );
        assert_eq!(
            downlink.push_timeout(&packet(9000, 59, 0x25), Duration::from_millis(25)),
            Err(QueuePushError::Backpressure(QueueLimit::Bytes))
        );
        let qs = downlink.stats();
        assert_eq!(qs.frames, 58);
        assert_eq!(qs.combined_bytes, 522_000);
        assert_eq!(qs.peak_combined_bytes, 522_000);
        assert_eq!(qs.max_bytes, MAX_BYTES_PER_GENERATION);

        let mut buf = vec![0u8; 9001];
        let n = peer.try_read(&mut buf).unwrap();
        assert_eq!(n, 9000);
        assert_eq!(ipv4_id(&buf[..n]), 0);
        downlink
            .push_timeout(&packet(9000, 59, 0x21), Duration::from_secs(2))
            .unwrap();
        for expected in 1..=59u16 {
            assert!(peer.wait_ready(Duration::from_secs(2)));
            let n = peer.try_read(&mut buf).unwrap();
            assert_eq!(n, 9000);
            assert_eq!(ipv4_id(&buf[..n]), expected);
        }
        wait_until(
            || downlink.stats().frames == 0 && downlink.stats().popped == 60,
            Duration::from_secs(1),
            "all 9000-byte frames delivered",
        );
        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.downlink_pushed, 60);
        assert_eq!(stats.downlink_written, 60);
        assert_eq!(stats.peak_queued_bytes, 522_000);
        assert!(stats.peak_queued_bytes <= MAX_BYTES_PER_GENERATION);
        assert_eq!(stats.peak_bytes_per_generation, 522_000);
        assert!(stats.peak_queued_frames <= MAX_FRAMES_PER_DIRECTION);
        assert_eq!(stats.frames_dropped, 0);
        assert!(
            stats.writes_per_round_max >= 1 && stats.writes_per_round_max <= MAX_FRAMES_PER_ROUND
        );
    }

    #[test]
    fn loop_memory_combined_directions_share_generation_byte_budget() {
        let (control, join) = spawn_controlled_loop(LoopConfig::default()).unwrap();
        let (host, mut peer) = memory_pair(gen(1), mtu(9000), 128, 512 * 1024);
        let attached = control.attach(Box::new(host)).unwrap();
        let downlink = attached.downlink.clone();
        let uplink = attached.uplink.clone();

        // Fill peer receive with 128 tiny frames; loop device writes then block on
        // the peer's frame limit.
        for id in 0..128u16 {
            downlink
                .push_timeout(&packet(40, id, 0x30), Duration::from_secs(2))
                .unwrap();
        }
        wait_until(
            || peer.stats().queue.unwrap().queued_frames_b == 128 && downlink.stats().frames == 0,
            Duration::from_secs(2),
            "peer frame queue full",
        );
        assert!(downlink.try_push(&packet(40, 1000, 0x31)).is_ok());
        assert_eq!(downlink.stats().frames, 1);

        // Feed large uplink frames; loop reads them into its uplink queue until the
        // per-generation combined cap stops further reservations.
        let uplink_packet = packet(9000, 2000, 0x32);
        let mut written_up = 0u32;
        let start = Instant::now();
        while uplink.stats().frames < 58 {
            assert!(
                start.elapsed() < Duration::from_secs(3),
                "uplink did not reach 58 frames: {:?}",
                uplink.stats()
            );
            match peer.try_write(&uplink_packet) {
                Ok(()) => {
                    written_up += 1;
                    assert!(written_up < 500, "unbounded peer uplink writes");
                }
                Err(TryError::WouldBlock) => std::thread::sleep(Duration::from_micros(200)),
                Err(other) => panic!("peer write: {other:?}"),
            }
        }
        wait_until(
            || uplink.stats().frames == 58,
            Duration::from_secs(1),
            "uplink queue holds 58 frames",
        );
        let up = uplink.stats();
        assert_eq!(up.frames, 58);
        assert_eq!(up.bytes, 522_000);
        assert_eq!(up.combined_bytes, 522_040);
        assert_eq!(up.max_bytes, MAX_BYTES_PER_GENERATION);
        assert_eq!(up.peak_combined_bytes, 522_040);

        // Downlink shares the combined budget: 1400 fits, the next 1400 is Bytes.
        assert_eq!(downlink.stats().frames, 1);
        downlink.try_push(&packet(1400, 1001, 0x33)).unwrap();
        assert_eq!(
            downlink.try_push(&packet(1400, 1002, 0x33)),
            Err(QueuePushError::Backpressure(QueueLimit::Bytes))
        );
        let ds = downlink.stats();
        assert_eq!(ds.frames, 2);
        assert_eq!(ds.bytes, 40 + 1400);
        assert_eq!(ds.combined_bytes, 523_440);
        assert!(ds.peak_combined_bytes <= MAX_BYTES_PER_GENERATION);
        assert!(ds.peak_combined_bytes >= 523_000);

        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert_eq!(stats.peak_queued_bytes, ds.peak_combined_bytes);
        assert!(stats.peak_queued_bytes <= MAX_BYTES_PER_GENERATION);
        assert!(stats.peak_bytes_per_generation <= MAX_BYTES_PER_GENERATION);
        assert!(stats.peak_bytes_per_generation >= up.bytes);
        assert!(stats.frames_dropped >= 60);
        assert_eq!(stats.instance_byte_limit_blocks, 0);
    }

    #[test]
    fn loop_round_cap_32_timers_and_stop_while_blocked() {
        let (control, join) = spawn_controlled_loop(LoopConfig::default()).unwrap();
        let (host, peer) = memory_pair(
            gen(1),
            mtu(1400),
            MAX_FRAMES_PER_DIRECTION,
            MAX_BYTES_PER_GENERATION,
        );
        let attached = control.attach(Box::new(host)).unwrap();
        let downlink = attached.downlink.clone();
        let _uplink = attached.uplink.clone();

        let ticks = Arc::new(AtomicU64::new(0));
        let marker_pushed = Arc::new(AtomicU64::new(0));
        let ticks_cb = Arc::clone(&ticks);
        control
            .add_timer(TimerSpec::periodic(Duration::from_millis(1), move |_ctx| {
                ticks_cb.fetch_add(1, Ordering::SeqCst);
            }))
            .unwrap();
        let marker_pushed_cb = Arc::clone(&marker_pushed);
        let timer_once = control
            .add_timer(TimerSpec::once(Duration::ZERO, move |ctx| {
                assert_eq!(ctx.generations(), vec![1]);
                if let Some(queue) = ctx.downlink(1) {
                    if queue.try_push(&packet(40, 0xBEEF, 0xEE)).is_ok() {
                        marker_pushed_cb.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }))
            .unwrap();

        let mut peer = peer;
        let mut buf = vec![0u8; 1401];
        let marker_start = Instant::now();
        loop {
            assert!(
                marker_start.elapsed() < Duration::from_secs(2),
                "timer marker did not reach peer"
            );
            match peer.try_read(&mut buf) {
                Ok(n) => {
                    assert_eq!(n, 40);
                    assert_eq!(ipv4_id(&buf[..n]), 0xBEEF);
                    assert_eq!(buf[20], 0xEE);
                    break;
                }
                Err(TryError::WouldBlock) => std::thread::sleep(Duration::from_millis(1)),
                Err(other) => panic!("marker read: {other:?}"),
            }
        }
        assert_eq!(marker_pushed.load(Ordering::SeqCst), 1);
        // A one-shot timer is removed when it fires.
        assert!(matches!(
            control.remove_timer(timer_once),
            Err(LoopError::UnknownTimer(_))
        ));
        let removable = control
            .add_timer(TimerSpec::once(Duration::from_secs(60), |_| {}))
            .unwrap();
        assert_eq!(control.remove_timer(removable), Ok(()));
        assert!(matches!(
            control.remove_timer(removable),
            Err(LoopError::UnknownTimer(_))
        ));
        assert!(matches!(
            control.add_timer(TimerSpec::periodic(Duration::ZERO, |_| {})),
            Err(LoopError::InvalidTimer)
        ));

        let sent_counter = Arc::new(AtomicU64::new(0));
        let sent_for_producer = Arc::clone(&sent_counter);
        let downlink_for_producer = downlink.clone();
        let producer = std::thread::spawn(move || {
            let mut sent = 0u64;
            loop {
                let id = (sent % 40_000) as u16 + 1;
                match downlink_for_producer
                    .push_timeout(&packet(40, id, 0x44), Duration::from_secs(5))
                {
                    Ok(()) => {
                        sent += 1;
                        sent_for_producer.store(sent, Ordering::SeqCst);
                    }
                    Err(error) => return (sent, Some(error)),
                }
            }
        });
        let consumer = std::thread::spawn(move || {
            let mut buf = vec![0u8; 1401];
            let mut received = 0u64;
            loop {
                match peer.try_read(&mut buf) {
                    Ok(n) => {
                        assert_eq!(n, 40);
                        let id = ipv4_id(&buf[..n]);
                        assert!((1..=40_000).contains(&id) && id != 0xBEEF);
                        received += 1;
                    }
                    Err(TryError::WouldBlock) => {
                        let _ = peer.wait_ready(Duration::from_millis(5));
                    }
                    Err(TryError::Packet(PacketError::QueueClosed | PacketError::Cancelled)) => {
                        break;
                    }
                    Err(other) => panic!("consumer read: {other:?}"),
                }
            }
            received
        });

        let load_start = Instant::now();
        while ticks.load(Ordering::SeqCst) < 3 || sent_counter.load(Ordering::SeqCst) < 200 {
            assert!(
                load_start.elapsed() < Duration::from_secs(5),
                "saturated load did not run: ticks={} sent={}",
                ticks.load(Ordering::SeqCst),
                sent_counter.load(Ordering::SeqCst)
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        // Stop while the producer is blocked in push_timeout and the consumer is
        // waiting on the peer socket.
        control.stop();
        let (sent_total, producer_error) = producer.join().unwrap();
        let received = consumer.join().unwrap();
        assert!(control.wait_stopped(Duration::from_secs(2)));
        let ticks_at_stop = ticks.load(Ordering::SeqCst);
        let stats = join.join().unwrap();
        assert_eq!(producer_error, Some(QueuePushError::Closed));
        assert_eq!(sent_total, sent_counter.load(Ordering::SeqCst));
        assert!(ticks_at_stop >= 3);
        assert!(received >= 100, "consumer received only {received}");
        assert!(received <= sent_total);
        // Under concurrent peer pressure a round can end before the cap when
        // the device reports Backpressure. The cap is an upper bound here; the
        // deterministic saturated-round test below proves it reaches exactly 32.
        assert!(stats.writes_per_round_max >= 1);
        assert!(stats.writes_per_round_max <= MAX_FRAMES_PER_ROUND);
        assert!(stats.reads_per_round_max <= MAX_FRAMES_PER_ROUND);
        assert_eq!(stats.generations_attached, 1);
        assert_eq!(stats.generations_retired, 1);
        assert_eq!(stats.peak_generations, 1);
        assert_eq!(stats.peak_endpoint_handles, 1);
        assert_eq!(stats.peak_queue_handles, 2);
        assert_eq!(stats.peak_tasks, 2);
        assert_eq!(stats.endpoint_handles_created, 1);
        assert_eq!(stats.endpoint_handles_released, 1);
        assert_eq!(stats.queue_handles_created, 2);
        assert_eq!(stats.queue_handles_released, 2);
        assert_eq!(stats.active_generations, 0);
        assert_eq!(stats.endpoint_handles, 0);
        assert_eq!(stats.queue_handles, 0);
        assert_eq!(stats.tasks, 0);
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert_eq!(stats.timers_registered, 3);
        assert_eq!(stats.timers_removed, 3);
        assert_eq!(stats.timers_fired, ticks_at_stop + 1);
        assert!(stats.max_timer_latency <= Duration::from_secs(1));
        assert!(stats.commands_processed >= 5);
        assert_eq!(stats.downlink_pushed, sent_total + 1);
        assert_eq!(
            stats.frames_dropped,
            stats.downlink_pushed - stats.downlink_written
        );
        assert!(stats.downlink_written > received);
        assert!(stats.rounds > 0);
        assert!(stats.stop_requested);
        assert!(stats.max_stop_latency > Duration::ZERO);
    }

    #[test]
    fn loop_bidirectional_slow_reader_cancel_blocked_handles_and_rebind() {
        let (control, join) = spawn_controlled_loop(LoopConfig::default()).unwrap();
        let (host, mut peer) = memory_pair(
            gen(1),
            mtu(1400),
            MAX_FRAMES_PER_DIRECTION,
            MAX_BYTES_PER_GENERATION,
        );
        let attached = control.attach(Box::new(host)).unwrap();
        let link = attached.clone();
        let total = 120u16;
        let mut sent_down = 0u16;
        let mut sent_up = 0u16;
        let mut got_down = 0u16;
        let mut got_up = 0u16;
        let mut buf = vec![0u8; 1401];
        let start = Instant::now();
        while got_down < total || got_up < total {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "bidirectional loop stalled: down {sent_down}/{got_down} up {sent_up}/{got_up}"
            );
            while sent_down < total {
                match link.downlink.try_push(&packet(40, sent_down, 0xD0)) {
                    Ok(()) => sent_down += 1,
                    Err(QueuePushError::Backpressure(_)) => break,
                    Err(error) => panic!("down push: {error:?}"),
                }
            }
            while sent_up < total {
                match peer.try_write(&packet(40, 1000 + sent_up, 0xB0)) {
                    Ok(()) => sent_up += 1,
                    Err(TryError::WouldBlock) => break,
                    Err(error) => panic!("up write: {error:?}"),
                }
            }
            for _ in 0..3 {
                match peer.try_read(&mut buf) {
                    Ok(n) => {
                        assert_eq!(n, 40);
                        assert_eq!(ipv4_id(&buf[..n]), got_down);
                        assert_eq!(buf[20], 0xD0);
                        got_down += 1;
                    }
                    Err(TryError::WouldBlock) => break,
                    Err(error) => panic!("peer read: {error:?}"),
                }
            }
            for _ in 0..3 {
                match link.uplink.try_pop(&mut buf) {
                    Ok(n) => {
                        assert_eq!(n, 40);
                        assert_eq!(ipv4_id(&buf[..n]), 1000 + got_up);
                        assert_eq!(buf[20], 0xB0);
                        got_up += 1;
                    }
                    Err(QueuePopError::Empty) => break,
                    Err(error) => panic!("uplink pop: {error:?}"),
                }
            }
            std::thread::sleep(Duration::from_micros(100));
        }
        assert_eq!(got_down, total);
        assert_eq!(got_up, total);

        // Fill the peer's frame budget, wait until loop downlink is empty, then
        // fill loop downlink to its 128-frame cap while the device blocks.
        for id in 0..128u16 {
            link.downlink
                .push_timeout(&packet(40, 2000 + id, 0x77), Duration::from_secs(2))
                .unwrap();
        }
        wait_until(
            || {
                peer.stats().queue.unwrap().queued_frames_b == 128
                    && link.downlink.stats().frames == 0
            },
            Duration::from_secs(2),
            "peer full and loop downlink drained",
        );
        for id in 0..128u16 {
            link.downlink
                .try_push(&packet(40, 3000 + id, 0x78))
                .unwrap();
        }
        assert_eq!(
            link.downlink.try_push(&packet(40, 3999, 0x78)),
            Err(QueuePushError::Backpressure(QueueLimit::Frames))
        );
        assert_eq!(link.downlink.stats().frames, 128);

        let blocked_down = link.downlink.clone();
        let blocked_producer = std::thread::spawn(move || {
            blocked_down.push_timeout(&packet(40, 4000, 0x79), Duration::from_secs(3))
        });
        let blocked_up = link.uplink.clone();
        let blocked_consumer = std::thread::spawn(move || {
            let mut out = vec![0u8; 1401];
            blocked_up.pop_timeout(&mut out, Duration::from_secs(3))
        });
        wait_until(
            || {
                link.downlink.stats().blocked_waiters == 1
                    && link.uplink.stats().blocked_waiters == 1
            },
            Duration::from_secs(1),
            "both queue waiters blocked",
        );
        let cancel_start = Instant::now();
        let outcome = control.cancel_generation(1).unwrap();
        let cancel_elapsed = cancel_start.elapsed();
        assert!(outcome.retired);
        assert_eq!(outcome.dropped_frames, 128);
        assert_eq!(outcome.dropped_bytes, 128 * 40);
        assert!(outcome.latency > Duration::ZERO);
        assert!(cancel_elapsed < Duration::from_secs(1));
        assert_eq!(
            blocked_producer.join().unwrap(),
            Err(QueuePushError::Cancelled)
        );
        assert_eq!(
            blocked_consumer.join().unwrap(),
            Err(QueuePopError::Cancelled)
        );
        assert_eq!(
            link.downlink.try_push(&packet(40, 1, 1)),
            Err(QueuePushError::Cancelled)
        );
        assert_eq!(link.uplink.try_pop(&mut buf), Err(QueuePopError::Cancelled));
        assert!(link.downlink.stats().cancelled && link.downlink.stats().closed);
        assert!(link.uplink.stats().cancelled && link.uplink.stats().closed);

        // Idempotent late cancel and unknown newer cancel.
        let late = control.cancel_generation(1).unwrap();
        assert!(!late.retired);
        assert_eq!(late.dropped_frames, 0);
        assert!(matches!(
            control.cancel_generation(99),
            Err(LoopError::UnknownGeneration(99))
        ));
        assert_eq!(
            peer.try_read(&mut buf),
            Err(TryError::Packet(PacketError::Cancelled))
        );

        // Stale gen-1, duplicate gen-2, then gen-3 coexists and gen-4 exceeds cap.
        let old_gen1 = memory_pair(gen(1), mtu(1400), 8, 4096).0;
        assert_eq!(
            control.attach(Box::new(old_gen1)).err(),
            Some(LoopError::StaleGeneration(1))
        );
        let (new_host, mut new_peer) = memory_pair(
            gen(2),
            mtu(1400),
            MAX_FRAMES_PER_DIRECTION,
            MAX_BYTES_PER_GENERATION,
        );
        let g2 = control.attach(Box::new(new_host)).unwrap();
        assert_eq!(g2.generation, 2);
        let duplicate_gen2 = memory_pair(gen(2), mtu(1400), 8, 4096).0;
        assert_eq!(
            control.attach(Box::new(duplicate_gen2)).err(),
            Some(LoopError::DuplicateGeneration(2))
        );
        g2.downlink.try_push(&packet(40, 55, 0x55)).unwrap();
        assert!(new_peer.wait_ready(Duration::from_secs(1)));
        let n = new_peer.try_read(&mut buf).unwrap();
        assert_eq!(n, 40);
        assert_eq!(ipv4_id(&buf[..n]), 55);
        let (h3, _k3) = memory_pair(gen(3), mtu(1400), 8, 4096);
        let g3 = control.attach(Box::new(h3)).unwrap();
        let (h4, _k4) = memory_pair(gen(4), mtu(1400), 8, 4096);
        assert_eq!(
            control.attach(Box::new(h4)).err(),
            Some(LoopError::GenerationLimit { limit: 2 })
        );
        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.generations_attached, 3);
        assert_eq!(stats.generations_cancelled, 1);
        assert_eq!(stats.generations_retired, 3);
        assert_eq!(stats.rejected_attaches, 3);
        assert_eq!(stats.cancel_commands, 2);
        assert_eq!(stats.peak_generations, 2);
        assert_eq!(stats.peak_endpoint_handles, 2);
        assert_eq!(stats.peak_queue_handles, 4);
        assert_eq!(stats.endpoint_handles_created, 3);
        assert_eq!(stats.endpoint_handles_released, 3);
        assert_eq!(stats.queue_handles_created, 6);
        assert_eq!(stats.queue_handles_released, 6);
        assert_eq!(stats.active_generations, 0);
        assert_eq!(stats.endpoint_handles, 0);
        assert_eq!(stats.queue_handles, 0);
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert_eq!(stats.frames_dropped, 128);
        assert!(stats.max_cancel_latency >= outcome.latency);
        assert!(stats.max_stop_latency > Duration::ZERO);
        assert!(stats.rounds > 0);
        let _ = g3;
    }

    #[cfg(unix)]
    #[test]
    fn loop_native_unix_socket_equivalent_channel_and_slow_bidirectional() {
        let (control, join) = spawn_controlled_loop(LoopConfig::default()).unwrap();
        let (host, mut peer) = unix_datagram_pair(gen(1), mtu(1400)).unwrap();
        let attached = control.attach(Box::new(host)).unwrap();
        let downlink = attached.downlink.clone();
        let uplink = attached.uplink.clone();
        let mut buf = vec![0u8; 1401];

        for id in 0..100u16 {
            downlink
                .push_timeout(&packet(40, id, 0xAA), Duration::from_secs(2))
                .unwrap();
            let start = Instant::now();
            loop {
                match peer.try_read(&mut buf) {
                    Ok(n) => {
                        assert_eq!(n, 40);
                        assert_eq!(ipv4_id(&buf[..n]), id);
                        break;
                    }
                    Err(TryError::WouldBlock) => {
                        assert!(
                            start.elapsed() < Duration::from_secs(2),
                            "native downlink stalled at {id}"
                        );
                        let _ = peer.wait_ready(Duration::from_millis(5));
                    }
                    Err(error) => panic!("native peer read: {error:?}"),
                }
            }
        }
        for id in 0..100u16 {
            let p = packet(40, 2000 + id, 0xBB);
            let start = Instant::now();
            loop {
                match peer.try_write(&p) {
                    Ok(()) => break,
                    Err(TryError::WouldBlock) => {
                        assert!(
                            start.elapsed() < Duration::from_secs(2),
                            "native uplink write stalled at {id}"
                        );
                        std::thread::sleep(Duration::from_micros(100));
                    }
                    Err(error) => panic!("native peer write: {error:?}"),
                }
            }
            let n = uplink
                .pop_timeout(&mut buf, Duration::from_secs(2))
                .unwrap();
            assert_eq!(n, 40);
            assert_eq!(ipv4_id(&buf[..n]), 2000 + id);
            assert_eq!(buf[20], 0xBB);
        }

        let total = 40u16;
        let mut sent_down = 0u16;
        let mut sent_up = 0u16;
        let mut got_down = 0u16;
        let mut got_up = 0u16;
        let start = Instant::now();
        while got_down < total || got_up < total {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "native bidirectional stalled: down {sent_down}/{got_down} up {sent_up}/{got_up}"
            );
            while sent_down < total {
                match downlink.try_push(&packet(40, sent_down, 0xCC)) {
                    Ok(()) => sent_down += 1,
                    Err(QueuePushError::Backpressure(_)) => break,
                    Err(error) => panic!("native down push: {error:?}"),
                }
            }
            while sent_up < total {
                match peer.try_write(&packet(40, 3000 + sent_up, 0xDD)) {
                    Ok(()) => sent_up += 1,
                    Err(TryError::WouldBlock) => break,
                    Err(error) => panic!("native up write: {error:?}"),
                }
            }
            match peer.try_read(&mut buf) {
                Ok(n) => {
                    assert_eq!(n, 40);
                    assert_eq!(ipv4_id(&buf[..n]), got_down);
                    got_down += 1;
                }
                Err(TryError::WouldBlock) => {}
                Err(error) => panic!("native bidir peer read: {error:?}"),
            }
            match uplink.try_pop(&mut buf) {
                Ok(n) => {
                    assert_eq!(n, 40);
                    assert_eq!(ipv4_id(&buf[..n]), 3000 + got_up);
                    assert_eq!(buf[20], 0xDD);
                    got_up += 1;
                }
                Err(QueuePopError::Empty) => {}
                Err(error) => panic!("native bidir pop: {error:?}"),
            }
            std::thread::sleep(Duration::from_micros(50));
        }
        let peer_stats = peer.stats();
        assert!(peer_stats.native.is_some());
        assert!(peer_stats.queue.is_none());
        assert!(peer_stats.dropped_frames.is_none());
        assert_eq!(peer_stats.read_frames, 140);
        assert_eq!(peer.close(), CloseOutcome::Closed);
        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.generations_attached, 1);
        assert_eq!(stats.generations_retired, 1);
        assert_eq!(stats.peak_generations, 1);
        assert_eq!(stats.peak_endpoint_handles, 1);
        assert_eq!(stats.peak_queue_handles, 2);
        assert_eq!(stats.downlink_pushed, 140);
        assert_eq!(stats.downlink_written, 140);
        assert_eq!(stats.uplink_received, 140);
        assert_eq!(stats.uplink_popped, 140);
        assert_eq!(stats.frames_dropped, 0);
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert_eq!(stats.active_generations, 0);
        assert_eq!(stats.endpoint_handles, 0);
        assert_eq!(stats.queue_handles, 0);
        assert_eq!(stats.endpoint_handles_created, 1);
        assert_eq!(stats.endpoint_handles_released, 1);
        assert_eq!(stats.queue_handles_created, 2);
        assert_eq!(stats.queue_handles_released, 2);
        assert!(
            stats.writes_per_round_max >= 1 && stats.writes_per_round_max <= MAX_FRAMES_PER_ROUND
        );
        assert!(
            stats.reads_per_round_max >= 1 && stats.reads_per_round_max <= MAX_FRAMES_PER_ROUND
        );
        assert!(stats.rounds > 0);
    }

    #[test]
    fn loop_config_and_timer_validation_edges() {
        assert!(matches!(
            ControlledLoop::new(LoopConfig {
                max_frames_per_round_per_direction: MAX_FRAMES_PER_ROUND + 1,
                ..Default::default()
            }),
            Err(LoopError::InvalidConfig)
        ));
        assert!(matches!(
            ControlledLoop::new(LoopConfig {
                max_instance_frames: 0,
                ..Default::default()
            }),
            Err(LoopError::InvalidConfig)
        ));
        assert!(matches!(
            ControlledLoop::new(LoopConfig {
                max_instance_bytes: 0,
                ..Default::default()
            }),
            Err(LoopError::InvalidConfig)
        ));
        assert!(matches!(
            ControlledLoop::new(LoopConfig {
                max_generations: MAX_COEXISTING_GENERATIONS + 1,
                ..Default::default()
            }),
            Err(LoopError::InvalidConfig)
        ));
        assert!(matches!(
            ControlledLoop::new(LoopConfig {
                idle_wait: Duration::ZERO,
                ..Default::default()
            }),
            Err(LoopError::InvalidConfig)
        ));

        let (control, join) = spawn_controlled_loop(LoopConfig::default()).unwrap();
        let seen = Arc::new(AtomicU64::new(0));
        let seen_cb = Arc::clone(&seen);
        let timer = control
            .add_timer(TimerSpec::once(Duration::from_millis(1), move |ctx| {
                assert!(ctx.generations().is_empty());
                assert!(ctx.downlink(1).is_none());
                seen_cb.fetch_add(1, Ordering::SeqCst);
            }))
            .unwrap();
        wait_until(
            || seen.load(Ordering::SeqCst) == 1,
            Duration::from_secs(2),
            "timer before attach",
        );
        assert!(matches!(
            control.remove_timer(timer),
            Err(LoopError::UnknownTimer(_))
        ));
        let periodic = control
            .add_timer(TimerSpec::periodic(Duration::from_millis(50), |_| {}))
            .unwrap();
        assert_eq!(control.remove_timer(periodic), Ok(()));
        assert!(matches!(
            control.remove_timer(periodic),
            Err(LoopError::UnknownTimer(_))
        ));
        assert!(matches!(
            control.add_timer(TimerSpec::periodic(Duration::ZERO, |_| {})),
            Err(LoopError::InvalidTimer)
        ));
        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.generations_attached, 0);
        assert_eq!(stats.timers_registered, 2);
        assert_eq!(stats.timers_removed, 2);
        assert_eq!(stats.timers_fired, 1);
        assert_eq!(stats.peak_tasks, 1);
        assert_eq!(stats.tasks, 0);
        assert!(stats.rounds > 0);
        assert!(stats.stop_requested);
        assert!(matches!(
            control.add_timer(TimerSpec::once(Duration::ZERO, |_| {})),
            Err(LoopError::Stopped)
        ));
        assert!(control.stop_and_wait(Duration::from_millis(10)));
        let (host, _peer) = memory_pair(gen(1), mtu(1400), 8, 4096);
        assert!(matches!(
            control.attach(Box::new(host)),
            Err(LoopError::Stopped)
        ));
    }

    #[cfg(unix)]
    fn exercise_peer(peer: &mut dyn NonBlockingPacketDevice, attached: &AttachedGeneration) {
        let mut buf = vec![0u8; 1401];
        for id in 0..24u16 {
            let down = packet(40, id, 0x11);
            attached
                .downlink
                .push_timeout(&down, Duration::from_secs(2))
                .unwrap();
            let start = Instant::now();
            loop {
                match peer.try_read(&mut buf) {
                    Ok(n) => {
                        assert_eq!(n, 40);
                        assert_eq!(ipv4_id(&buf[..n]), id);
                        assert_eq!(buf[20], 0x11);
                        break;
                    }
                    Err(TryError::WouldBlock) => {
                        assert!(
                            start.elapsed() < Duration::from_secs(2),
                            "peer read stalled at {id}"
                        );
                        let _ = peer.wait_ready(Duration::from_millis(5));
                    }
                    Err(error) => panic!("peer read: {error:?}"),
                }
            }
            let up = packet(40, 1000 + id, 0x22);
            let start = Instant::now();
            loop {
                match peer.try_write(&up) {
                    Ok(()) => break,
                    Err(TryError::WouldBlock) => {
                        assert!(
                            start.elapsed() < Duration::from_secs(2),
                            "peer write stalled at {id}"
                        );
                        std::thread::sleep(Duration::from_micros(100));
                    }
                    Err(error) => panic!("peer write: {error:?}"),
                }
            }
            let n = attached
                .uplink
                .pop_timeout(&mut buf, Duration::from_secs(2))
                .unwrap();
            assert_eq!(n, 40);
            assert_eq!(ipv4_id(&buf[..n]), 1000 + id);
            assert_eq!(buf[20], 0x22);
        }
    }

    #[cfg(unix)]
    #[allow(clippy::type_complexity)]
    fn run_two_loop_instances(native: bool) -> Vec<(LoopStats, u64)> {
        let mut instances: Vec<(
            LoopControl,
            JoinHandle<LoopStats>,
            Arc<AtomicU64>,
            AttachedGeneration,
            Box<dyn NonBlockingPacketDevice>,
        )> = Vec::new();
        for _ in 0..2 {
            let (control, join) = spawn_controlled_loop(LoopConfig::default()).unwrap();
            let ticks = Arc::new(AtomicU64::new(0));
            let ticks_cb = Arc::clone(&ticks);
            control
                .add_timer(TimerSpec::periodic(Duration::from_millis(1), move |_| {
                    ticks_cb.fetch_add(1, Ordering::SeqCst);
                }))
                .unwrap();
            let (host, peer): (
                Box<dyn NonBlockingPacketDevice>,
                Box<dyn NonBlockingPacketDevice>,
            ) = if native {
                let (host, peer) = unix_datagram_pair(gen(1), mtu(1400)).unwrap();
                (Box::new(host), Box::new(peer))
            } else {
                let (host, peer) = memory_pair(
                    gen(1),
                    mtu(1400),
                    MAX_FRAMES_PER_DIRECTION,
                    MAX_BYTES_PER_GENERATION,
                );
                (Box::new(host), Box::new(peer))
            };
            let attached = control.attach(host).unwrap();
            instances.push((control, join, ticks, attached, peer));
        }
        for instance in instances.iter_mut() {
            exercise_peer(instance.4.as_mut(), &instance.3);
        }
        let start = Instant::now();
        loop {
            if instances
                .iter()
                .all(|instance| instance.2.load(Ordering::SeqCst) >= 100)
            {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(8),
                "two-instance timers did not reach 100 ticks: {:?}",
                instances
                    .iter()
                    .map(|instance| instance.2.load(Ordering::SeqCst))
                    .collect::<Vec<_>>()
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        let ticks: Vec<u64> = instances
            .iter()
            .map(|instance| instance.2.load(Ordering::SeqCst))
            .collect();
        let mut results = Vec::new();
        for (index, (control, join, tick_counter, attached, peer)) in
            instances.into_iter().enumerate()
        {
            let _ = peer;
            let _ = attached;
            assert!(
                control.stop_and_wait(Duration::from_secs(2)),
                "instance {index} did not stop"
            );
            results.push((
                join.join().unwrap(),
                tick_counter.load(Ordering::SeqCst).max(ticks[index]),
            ));
        }
        results
    }

    fn assert_instance_stats(stats: &LoopStats, ticks: u64) {
        assert!(ticks >= 100, "ticks {ticks}");
        assert!(stats.rounds >= 100, "rounds {} ticks {ticks}", stats.rounds);
        assert!(stats.timers_fired >= ticks);
        assert_eq!(stats.generations_attached, 1);
        assert_eq!(stats.generations_retired, 1);
        assert_eq!(stats.peak_generations, 1);
        assert_eq!(stats.peak_endpoint_handles, 1);
        assert_eq!(stats.peak_queue_handles, 2);
        assert_eq!(stats.endpoint_handles_created, 1);
        assert_eq!(stats.endpoint_handles_released, 1);
        assert_eq!(stats.queue_handles_created, 2);
        assert_eq!(stats.queue_handles_released, 2);
        assert_eq!(stats.active_generations, 0);
        assert_eq!(stats.endpoint_handles, 0);
        assert_eq!(stats.queue_handles, 0);
        assert_eq!(stats.tasks, 0);
        assert_eq!(stats.timers_registered, 1);
        assert_eq!(stats.timers_removed, 1);
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert_eq!(stats.downlink_pushed, 24);
        assert_eq!(stats.downlink_written, 24);
        assert_eq!(stats.uplink_received, 24);
        assert_eq!(stats.uplink_popped, 24);
        assert_eq!(stats.frames_dropped, 0);
        assert!(
            stats.writes_per_round_max >= 1 && stats.writes_per_round_max <= MAX_FRAMES_PER_ROUND
        );
        assert!(
            stats.reads_per_round_max >= 1 && stats.reads_per_round_max <= MAX_FRAMES_PER_ROUND
        );
        assert!(stats.peak_tasks >= 1);
        assert!(stats.commands_processed >= 3);
        assert!(stats.max_stop_latency > Duration::ZERO);
        assert!(stats.max_timer_latency <= Duration::from_secs(2));
        assert!(stats.stop_requested);
    }

    #[test]
    fn two_loop_instances_each_100_rounds_memory() {
        for (stats, ticks) in run_two_loop_instances(false) {
            assert_instance_stats(&stats, ticks);
        }
    }

    #[cfg(unix)]
    #[test]
    fn two_loop_instances_each_100_rounds_native_unix() {
        for (stats, ticks) in run_two_loop_instances(true) {
            assert_instance_stats(&stats, ticks);
        }
    }
    // -----------------------------------------------------------------------
    // Card-06 R3: shared instance capacity across two coexisting generations.
    //
    // Invariants:
    //   * an undecided device write keeps its shared instance reservation; a
    //     failed write neither frees nor re-adds it;
    //   * the shared budget lock is never held while a device runs, so a device
    //     callback may re-enter another generation with a non-blocking push;
    //   * a producer blocked on shared capacity is woken by a release from any
    //     generation and any direction, by a rolled-back read reservation and
    //     by a cancel/retire, and is never woken into a false success.
    // -----------------------------------------------------------------------

    fn shared_packet(id: u16) -> Vec<u8> {
        packet(40, id, 7)
    }

    fn shared_config(max_instance_frames: usize, max_instance_bytes: usize) -> LoopConfig {
        LoopConfig {
            max_instance_frames,
            max_instance_bytes,
            ..LoopConfig::default()
        }
    }

    fn shared_pair(g: u64) -> (MemoryEndpointNB, MemoryEndpointNB) {
        memory_pair(gen(g), mtu(1400), 8, 1 << 20)
    }

    fn shared_gate() -> Arc<std::sync::atomic::AtomicBool> {
        Arc::new(std::sync::atomic::AtomicBool::new(false))
    }

    fn shared_counter() -> Arc<std::sync::atomic::AtomicUsize> {
        Arc::new(std::sync::atomic::AtomicUsize::new(0))
    }

    /// Retries a non-blocking push while an idle-generation uplink probe holds
    /// a short-lived MTU reservation from the shared budget. A genuinely full
    /// budget never clears and fails this setup helper at its deadline.
    fn push_with_free_capacity(queue: &DownlinkQueue, packet: &[u8]) {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match queue.try_push(packet) {
                Ok(()) => return,
                Err(QueuePushError::Backpressure(_)) if Instant::now() < deadline => {
                    std::thread::yield_now();
                }
                Err(error) => panic!("push on an empty generation failed: {error:?}"),
            }
        }
    }

    /// Downlink write stays undecided until `gate` opens, so the frame keeps
    /// its shared instance reservation while another generation is blocked.
    /// Optionally reports a re-entrant non-blocking push into another
    /// generation from inside the device call.
    struct GatedWrite {
        inner: MemoryEndpointNB,
        gate: Arc<std::sync::atomic::AtomicBool>,
        attempts: Arc<std::sync::atomic::AtomicUsize>,
        reenter: Option<(DownlinkQueue, std::sync::mpsc::Sender<bool>)>,
    }

    impl NonBlockingPacketDevice for GatedWrite {
        fn info(&self) -> DeviceInfo {
            self.inner.info()
        }

        fn try_read(&mut self, _out: &mut [u8]) -> Result<usize, TryError> {
            Err(TryError::WouldBlock)
        }

        fn try_write(&mut self, packet: &[u8]) -> Result<(), TryError> {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            if let Some((other, report)) = self.reenter.take() {
                let _ = report.send(other.try_push(packet).is_ok());
            }
            if self.gate.load(Ordering::SeqCst) {
                self.inner.try_write(packet)
            } else {
                Err(TryError::WouldBlock)
            }
        }

        fn wait_ready(&self, _timeout: Duration) -> bool {
            false
        }

        fn cancel(&self) {
            self.inner.cancel()
        }

        fn close(&mut self) -> CloseOutcome {
            self.inner.close()
        }

        fn stats(&self) -> NonBlockingStats {
            self.inner.stats()
        }
    }

    /// Downlink write parks inside the device call until the barrier opens, so
    /// the write is provably undecided: neither the loop nor the device has
    /// decided whether the frame left the queue, and the frame must keep its
    /// shared instance reservation for as long as another generation may try
    /// to enqueue.
    struct BlockingWrite {
        inner: MemoryEndpointNB,
        entered: std::sync::mpsc::Sender<()>,
        barrier: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
        attempts: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl NonBlockingPacketDevice for BlockingWrite {
        fn info(&self) -> DeviceInfo {
            self.inner.info()
        }

        fn try_read(&mut self, _out: &mut [u8]) -> Result<usize, TryError> {
            Err(TryError::WouldBlock)
        }

        fn try_write(&mut self, packet: &[u8]) -> Result<(), TryError> {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            let _ = self.entered.send(());
            let (lock, condvar) = &*self.barrier;
            let mut open = lock.lock().unwrap_or_else(|poison| poison.into_inner());
            while !*open {
                open = condvar
                    .wait(open)
                    .unwrap_or_else(|poison| poison.into_inner());
            }
            drop(open);
            self.inner.try_write(packet)
        }

        fn wait_ready(&self, _timeout: Duration) -> bool {
            false
        }

        fn cancel(&self) {
            self.inner.cancel()
        }

        fn close(&mut self) -> CloseOutcome {
            self.inner.close()
        }

        fn stats(&self) -> NonBlockingStats {
            self.inner.stats()
        }
    }

    /// Downlink write always reports a permanent native error, so the loop
    /// retires the generation and must release its reservation exactly once.
    struct FailingWrite {
        inner: MemoryEndpointNB,
    }

    impl NonBlockingPacketDevice for FailingWrite {
        fn info(&self) -> DeviceInfo {
            self.inner.info()
        }

        fn try_read(&mut self, _out: &mut [u8]) -> Result<usize, TryError> {
            Err(TryError::WouldBlock)
        }

        fn try_write(&mut self, _packet: &[u8]) -> Result<(), TryError> {
            Err(classify_native_error(
                NativeOperation::Send,
                &std::io::Error::from(std::io::ErrorKind::Other),
            )
            .to_try_error())
        }

        fn wait_ready(&self, _timeout: Duration) -> bool {
            false
        }

        fn cancel(&self) {
            self.inner.cancel()
        }

        fn close(&mut self) -> CloseOutcome {
            self.inner.close()
        }

        fn stats(&self) -> NonBlockingStats {
            self.inner.stats()
        }
    }

    /// Device read parks inside the call until the test opens the barrier, so a
    /// read reservation is provably held while another generation is blocked.
    /// It only parks once `armed` is set, so every generation can be attached
    /// before the loop stops serving control commands.
    struct BlockingRead {
        inner: MemoryEndpointNB,
        armed: Arc<std::sync::atomic::AtomicBool>,
        entered: std::sync::mpsc::Sender<()>,
        barrier: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
        payload: Option<Vec<u8>>,
    }

    impl NonBlockingPacketDevice for BlockingRead {
        fn info(&self) -> DeviceInfo {
            self.inner.info()
        }

        fn try_read(&mut self, out: &mut [u8]) -> Result<usize, TryError> {
            if !self.armed.load(Ordering::SeqCst) {
                return Err(TryError::WouldBlock);
            }
            let _ = self.entered.send(());
            let (lock, condvar) = &*self.barrier;
            let mut open = lock.lock().unwrap_or_else(|poison| poison.into_inner());
            while !*open {
                open = condvar
                    .wait(open)
                    .unwrap_or_else(|poison| poison.into_inner());
            }
            drop(open);
            match self.payload.take() {
                Some(frame) => {
                    let len = frame.len().min(out.len());
                    out[..len].copy_from_slice(&frame[..len]);
                    Ok(len)
                }
                None => Err(TryError::WouldBlock),
            }
        }

        fn try_write(&mut self, _packet: &[u8]) -> Result<(), TryError> {
            Err(TryError::WouldBlock)
        }

        fn wait_ready(&self, _timeout: Duration) -> bool {
            false
        }

        fn cancel(&self) {
            self.inner.cancel()
        }

        fn close(&mut self) -> CloseOutcome {
            self.inner.close()
        }

        fn stats(&self) -> NonBlockingStats {
            self.inner.stats()
        }
    }

    fn open_barrier(barrier: &Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>) {
        let (lock, condvar) = &**barrier;
        *lock.lock().unwrap_or_else(|poison| poison.into_inner()) = true;
        condvar.notify_all();
    }

    fn closed_barrier() -> Arc<(std::sync::Mutex<bool>, std::sync::Condvar)> {
        Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()))
    }
    #[test]
    fn pending_downlink_write_holds_the_shared_frame_budget_until_it_is_written() {
        let attempts = shared_counter();
        let barrier = closed_barrier();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (control, join) = spawn_controlled_loop(shared_config(1, 1 << 20)).unwrap();
        let (_host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let a = control.attach(Box::new(device_a)).unwrap();
        let b = control
            .attach(Box::new(BlockingWrite {
                inner: device_b,
                entered: entered_tx,
                barrier: barrier.clone(),
                attempts: attempts.clone(),
            }))
            .unwrap();

        push_with_free_capacity(&b.downlink, &shared_packet(1));
        // The loop is parked inside the device call, so the write is undecided:
        // no result has been produced and the frame is still owned by the queue.
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("an undecided device write");
        assert!(attempts.load(Ordering::SeqCst) >= 1);

        // The undecided write still owns the only shared frame slot, so the
        // other generation cannot enqueue into capacity it does not own.
        assert_eq!(
            a.downlink.try_push(&shared_packet(2)),
            Err(QueuePushError::Backpressure(QueueLimit::Frames))
        );
        assert_eq!(a.downlink.stats().frames, 0);

        open_barrier(&barrier);
        wait_until(
            || b.downlink.stats().frames == 0,
            Duration::from_secs(2),
            "the pending write to succeed",
        );

        // The reservation is released exactly once, so the freed slot is usable
        // by the other generation.
        a.downlink
            .push_timeout(&shared_packet(2), Duration::from_secs(2))
            .unwrap();
        wait_until(
            || a.downlink.stats().frames == 0,
            Duration::from_secs(2),
            "the other generation to drain",
        );

        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.downlink_pushed, 2);
        assert_eq!(stats.downlink_written, 2);
        assert_eq!(stats.frames_dropped, 0);
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert!(stats.peak_queued_frames <= 1);
        assert!(stats.instance_frame_limit_blocks >= 1);
    }
    #[test]
    fn pending_downlink_write_holds_the_shared_byte_budget_until_it_is_written() {
        let attempts = shared_counter();
        let barrier = closed_barrier();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (control, join) = spawn_controlled_loop(shared_config(8, 60)).unwrap();
        let (_host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let a = control.attach(Box::new(device_a)).unwrap();
        let b = control
            .attach(Box::new(BlockingWrite {
                inner: device_b,
                entered: entered_tx,
                barrier: barrier.clone(),
                attempts: attempts.clone(),
            }))
            .unwrap();

        push_with_free_capacity(&b.downlink, &shared_packet(1));
        // The loop is parked inside the device call, so the write is undecided.
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("an undecided device write");
        assert!(attempts.load(Ordering::SeqCst) >= 1);

        // 40 of the 60 shared bytes stay reserved by the undecided write.
        assert_eq!(
            a.downlink.try_push(&shared_packet(2)),
            Err(QueuePushError::Backpressure(QueueLimit::Bytes))
        );
        assert_eq!(a.downlink.stats().frames, 0);

        open_barrier(&barrier);
        wait_until(
            || b.downlink.stats().frames == 0,
            Duration::from_secs(2),
            "the pending write to succeed",
        );

        // The reservation is released exactly once, so the freed bytes are
        // usable by the other generation.
        a.downlink
            .push_timeout(&shared_packet(2), Duration::from_secs(2))
            .unwrap();
        wait_until(
            || a.downlink.stats().frames == 0,
            Duration::from_secs(2),
            "the other generation to drain",
        );

        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.downlink_pushed, 2);
        assert_eq!(stats.downlink_written, 2);
        assert_eq!(stats.frames_dropped, 0);
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert!(stats.instance_byte_limit_blocks >= 1);
        assert!(stats.peak_queued_bytes <= 40);
    }

    #[test]
    fn device_callback_reenters_another_generation_without_holding_the_shared_budget() {
        let (control, join) = spawn_controlled_loop(shared_config(3, 1 << 20)).unwrap();
        let (_host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let a = control
            .attach(Box::new(GatedWrite {
                inner: device_a,
                gate: shared_gate(),
                attempts: shared_counter(),
                reenter: None,
            }))
            .unwrap();
        let (report_tx, report_rx) = std::sync::mpsc::channel();
        let b = control
            .attach(Box::new(GatedWrite {
                inner: device_b,
                gate: shared_gate(),
                attempts: shared_counter(),
                reenter: Some((a.downlink.clone(), report_tx)),
            }))
            .unwrap();

        push_with_free_capacity(&b.downlink, &shared_packet(1));
        // A timeout here means the callback deadlocked on the shared budget
        // lock, which would prove the lock is held across try_write.
        let accepted = match report_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(accepted) => accepted,
            Err(error) => panic!("device callback never returned ({error})"),
        };
        assert!(accepted);
        assert_eq!(a.downlink.stats().frames, 1);
        assert_eq!(b.downlink.stats().frames, 1);
        assert_eq!(a.downlink.stats().frames + b.downlink.stats().frames, 2);

        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.downlink_pushed, 2);
        assert_eq!(stats.frames_dropped, 2);
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert!(stats.peak_queued_frames <= 3);
    }
    #[test]
    fn cancelling_a_generation_with_a_pending_write_releases_the_shared_budget_once() {
        let gate = shared_gate();
        let attempts = shared_counter();
        let (control, join) = spawn_controlled_loop(shared_config(1, 1 << 20)).unwrap();
        let (_host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let a = control.attach(Box::new(device_a)).unwrap();
        let b = control
            .attach(Box::new(GatedWrite {
                inner: device_b,
                gate: gate.clone(),
                attempts: attempts.clone(),
                reenter: None,
            }))
            .unwrap();

        push_with_free_capacity(&b.downlink, &shared_packet(1));
        wait_until(
            || attempts.load(Ordering::SeqCst) >= 1,
            Duration::from_secs(2),
            "a pending device write",
        );
        assert_eq!(
            a.downlink.try_push(&shared_packet(2)),
            Err(QueuePushError::Backpressure(QueueLimit::Frames))
        );

        let outcome = control.cancel_generation(2).unwrap();
        assert!(outcome.retired);
        assert_eq!(outcome.dropped_frames, 1);
        assert!(b.downlink.stats().closed);
        assert_eq!(
            b.downlink.try_push(&shared_packet(3)),
            Err(QueuePushError::Cancelled)
        );

        // The freed slot is usable exactly once.
        a.downlink
            .push_timeout(&shared_packet(4), Duration::from_secs(2))
            .unwrap();
        wait_until(
            || a.downlink.stats().frames == 0,
            Duration::from_secs(2),
            "generation 1 to drain",
        );

        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.downlink_pushed, 2);
        assert_eq!(stats.downlink_written, 1);
        assert_eq!(stats.frames_dropped, 1);
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert!(stats.peak_queued_frames <= 1);
    }

    #[test]
    fn a_failing_downlink_write_retires_the_generation_and_releases_the_shared_budget_once() {
        let (control, join) = spawn_controlled_loop(shared_config(2, 1 << 20)).unwrap();
        let (_host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let a = control
            .attach(Box::new(GatedWrite {
                inner: device_a,
                gate: shared_gate(),
                attempts: shared_counter(),
                reenter: None,
            }))
            .unwrap();
        let b = control
            .attach(Box::new(FailingWrite { inner: device_b }))
            .unwrap();

        a.downlink
            .push_timeout(&shared_packet(1), Duration::from_secs(2))
            .unwrap();
        b.downlink
            .push_timeout(&shared_packet(2), Duration::from_secs(2))
            .unwrap();
        wait_until(
            || b.downlink.stats().closed,
            Duration::from_secs(2),
            "generation 2 retirement",
        );
        assert_eq!(
            b.downlink.try_push(&shared_packet(3)),
            Err(QueuePushError::Closed)
        );

        // The surviving generation keeps its own frame and reservation.
        assert_eq!(a.downlink.stats().frames, 1);
        assert_eq!(a.downlink.stats().dropped, 0);

        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.frames_dropped, 2);
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert!(stats.native_errors >= 1);
        assert!(stats.generations_retired >= 1);
        assert!(stats.peak_queued_frames <= 2);
    }

    #[test]
    fn stopping_with_a_pending_write_releases_the_shared_budget_exactly_once() {
        let gate = shared_gate();
        let attempts = shared_counter();
        let (control, join) = spawn_controlled_loop(shared_config(1, 1 << 20)).unwrap();
        let (_host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let _a = control.attach(Box::new(device_a)).unwrap();
        let b = control
            .attach(Box::new(GatedWrite {
                inner: device_b,
                gate: gate.clone(),
                attempts: attempts.clone(),
                reenter: None,
            }))
            .unwrap();

        push_with_free_capacity(&b.downlink, &shared_packet(1));
        wait_until(
            || attempts.load(Ordering::SeqCst) >= 1,
            Duration::from_secs(2),
            "a pending device write",
        );

        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.downlink_written, 0);
        assert_eq!(stats.frames_dropped, 1);
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert!(stats.peak_queued_frames <= 1);
        assert_eq!(b.downlink.stats().frames, 0);
        assert_eq!(
            b.downlink.try_push(&shared_packet(2)),
            Err(QueuePushError::Closed)
        );
    }
    #[test]
    fn real_producer_threads_interleave_two_generations_within_shared_cap() {
        let (control, join) = spawn_controlled_loop(shared_config(3, 1 << 20)).unwrap();
        let (mut host_a, device_a) = shared_pair(1);
        let (mut host_b, device_b) = shared_pair(2);
        let a = control.attach(Box::new(device_a)).unwrap();
        let b = control.attach(Box::new(device_b)).unwrap();

        let producer_a = {
            let queue = a.downlink.clone();
            std::thread::spawn(move || {
                for id in 0..40u16 {
                    queue
                        .push_timeout(&shared_packet(id), Duration::from_secs(5))
                        .unwrap();
                }
                40usize
            })
        };
        let producer_b = {
            let queue = b.downlink.clone();
            std::thread::spawn(move || {
                for id in 0..40u16 {
                    queue
                        .push_timeout(&shared_packet(100 + id), Duration::from_secs(5))
                        .unwrap();
                }
                40usize
            })
        };

        let mut seen_a = Vec::with_capacity(40);
        let mut seen_b = Vec::with_capacity(40);
        let mut buffer = vec![0u8; 1401];
        let deadline = Instant::now() + Duration::from_secs(30);
        while (seen_a.len() < 40 || seen_b.len() < 40) && Instant::now() < deadline {
            let mut progressed = false;
            if let Ok(len) = host_a.try_read(&mut buffer) {
                assert_eq!(len, 40);
                seen_a.push(ipv4_id(&buffer[..len]));
                progressed = true;
            }
            if let Ok(len) = host_b.try_read(&mut buffer) {
                assert_eq!(len, 40);
                seen_b.push(ipv4_id(&buffer[..len]));
                progressed = true;
            }
            if !progressed {
                std::thread::sleep(Duration::from_micros(200));
            }
        }

        assert_eq!(producer_a.join().unwrap(), 40);
        assert_eq!(producer_b.join().unwrap(), 40);
        assert_eq!(seen_a.len(), 40, "generation 1 lost frames");
        assert_eq!(seen_b.len(), 40, "generation 2 lost frames");
        for (index, id) in seen_a.iter().enumerate() {
            assert_eq!(*id, index as u16, "generation 1 order");
        }
        for (index, id) in seen_b.iter().enumerate() {
            assert_eq!(*id, 100 + index as u16, "generation 2 order");
        }

        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.downlink_pushed, 80);
        assert_eq!(stats.downlink_written, 80);
        assert_eq!(stats.frames_dropped, 0);
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert!(stats.peak_queued_frames <= 3);
        assert!(stats.instance_frame_limit_blocks >= 1);
    }
    #[test]
    fn uplink_pop_in_one_generation_wakes_a_producer_blocked_in_another() {
        let (control, join) = spawn_controlled_loop(shared_config(1, 1 << 20)).unwrap();
        let (mut host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let a = control.attach(Box::new(device_a)).unwrap();
        let b = control.attach(Box::new(device_b)).unwrap();

        // One uplink frame fills the single shared slot.
        host_a.try_write(&shared_packet(1)).unwrap();
        wait_until(
            || a.uplink.stats().frames == 1,
            Duration::from_secs(2),
            "an uplink frame",
        );

        let queue = b.downlink.clone();
        let producer = std::thread::spawn(move || {
            queue.push_timeout(&shared_packet(2), Duration::from_secs(2))
        });
        wait_until(
            || b.downlink.stats().blocked_waiters == 1,
            Duration::from_secs(2),
            "a blocked producer",
        );

        let mut buffer = vec![0u8; 1401];
        let start = Instant::now();
        let len = a.uplink.try_pop(&mut buffer).unwrap();
        let result = producer.join().unwrap();
        let elapsed = start.elapsed();
        assert_eq!(len, 40);
        assert!(
            result.is_ok(),
            "uplink pop must wake the producer: {result:?}"
        );
        assert!(elapsed < Duration::from_millis(400), "waited {elapsed:?}");

        wait_until(
            || b.downlink.stats().frames == 0,
            Duration::from_secs(2),
            "generation 2 to drain",
        );
        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.uplink_received, 1);
        assert_eq!(stats.uplink_popped, 1);
        assert_eq!(stats.downlink_written, 1);
        assert_eq!(stats.frames_dropped, 0);
        assert!(stats.peak_queued_frames <= 1);
    }

    #[test]
    fn a_downlink_write_in_one_generation_wakes_a_producer_blocked_in_another() {
        let gate = shared_gate();
        let attempts = shared_counter();
        let (control, join) = spawn_controlled_loop(shared_config(1, 1 << 20)).unwrap();
        let (_host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let a = control
            .attach(Box::new(GatedWrite {
                inner: device_a,
                gate: gate.clone(),
                attempts: attempts.clone(),
                reenter: None,
            }))
            .unwrap();
        let b = control.attach(Box::new(device_b)).unwrap();

        push_with_free_capacity(&a.downlink, &shared_packet(1));
        wait_until(
            || attempts.load(Ordering::SeqCst) >= 1,
            Duration::from_secs(2),
            "a pending device write",
        );

        let queue = b.downlink.clone();
        let producer = std::thread::spawn(move || {
            queue.push_timeout(&shared_packet(2), Duration::from_secs(2))
        });
        wait_until(
            || b.downlink.stats().blocked_waiters == 1,
            Duration::from_secs(2),
            "a blocked producer",
        );

        let start = Instant::now();
        gate.store(true, Ordering::SeqCst);
        let result = producer.join().unwrap();
        let elapsed = start.elapsed();
        assert!(
            result.is_ok(),
            "a downlink write must wake the producer: {result:?}"
        );
        assert!(elapsed < Duration::from_millis(400), "waited {elapsed:?}");

        wait_until(
            || a.downlink.stats().frames == 0 && b.downlink.stats().frames == 0,
            Duration::from_secs(2),
            "both generations to drain",
        );
        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.downlink_written, 2);
        assert_eq!(stats.frames_dropped, 0);
        assert!(stats.peak_queued_frames <= 1);
    }

    #[test]
    fn a_rolled_back_read_reservation_wakes_a_producer_blocked_in_another_generation() {
        let barrier = closed_barrier();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (control, join) = spawn_controlled_loop(shared_config(1, 1 << 20)).unwrap();
        let (_host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let armed = shared_gate();
        // Generation 1 parks only once armed, so both generations attach
        // first: a parked loop stops serving control commands, and while it is
        // parked this test never touches generation 1 queues.
        control
            .attach(Box::new(BlockingRead {
                inner: device_a,
                armed: armed.clone(),
                entered: entered_tx,
                barrier: barrier.clone(),
                payload: None,
            }))
            .unwrap();
        let b = control.attach(Box::new(device_b)).unwrap();

        armed.store(true, Ordering::SeqCst);
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the loop must enter the device read");

        let queue = b.downlink.clone();
        let producer = std::thread::spawn(move || {
            queue.push_timeout(&shared_packet(1), Duration::from_secs(2))
        });
        wait_until(
            || b.downlink.stats().blocked_waiters == 1,
            Duration::from_secs(2),
            "a blocked producer",
        );

        let start = Instant::now();
        open_barrier(&barrier);
        let result = producer.join().unwrap();
        let elapsed = start.elapsed();
        assert!(
            result.is_ok(),
            "a rolled back read must wake the producer: {result:?}"
        );
        assert!(elapsed < Duration::from_millis(400), "waited {elapsed:?}");

        wait_until(
            || b.downlink.stats().frames == 0,
            Duration::from_secs(2),
            "generation 2 to drain",
        );
        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.uplink_received, 0);
        assert_eq!(stats.downlink_written, 1);
        assert_eq!(stats.frames_dropped, 0);
        assert_eq!(stats.queued_frames, 0);
        assert!(stats.peak_queued_frames <= 1);
    }

    #[test]
    fn a_committed_read_reservation_keeps_a_blocked_producer_waiting_until_its_deadline() {
        let barrier = closed_barrier();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (control, join) = spawn_controlled_loop(shared_config(1, 1 << 20)).unwrap();
        let (_host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let armed = shared_gate();
        // Generation 1 queues are only touched after the barrier opens.
        let a = control
            .attach(Box::new(BlockingRead {
                inner: device_a,
                armed: armed.clone(),
                entered: entered_tx,
                barrier: barrier.clone(),
                payload: Some(shared_packet(1)),
            }))
            .unwrap();
        let b = control.attach(Box::new(device_b)).unwrap();

        armed.store(true, Ordering::SeqCst);
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the loop must enter the device read");

        let queue = b.downlink.clone();
        let finished = shared_counter();
        let finished_for_producer = finished.clone();
        let producer = std::thread::spawn(move || {
            let result = queue.push_timeout(&shared_packet(2), Duration::from_secs(1));
            finished_for_producer.fetch_add(1, Ordering::SeqCst);
            result
        });
        wait_until(
            || b.downlink.stats().blocked_waiters == 1,
            Duration::from_secs(2),
            "a blocked producer",
        );

        open_barrier(&barrier);
        wait_until(
            || a.uplink.stats().frames == 1,
            Duration::from_secs(2),
            "the read to commit",
        );
        // The read committed a queued frame, so the shared slot stays taken:
        // the commit itself must not wake the blocked producer.
        assert_eq!(finished.load(Ordering::SeqCst), 0);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(finished.load(Ordering::SeqCst), 0);
        let result = producer.join().unwrap();
        assert_eq!(
            result,
            Err(QueuePushError::Backpressure(QueueLimit::Frames))
        );

        // Popping the committed frame frees the slot for a later push.
        let mut buffer = vec![0u8; 1401];
        assert_eq!(a.uplink.try_pop(&mut buffer).unwrap(), 40);
        b.downlink
            .push_timeout(&shared_packet(3), Duration::from_secs(2))
            .unwrap();
        wait_until(
            || b.downlink.stats().frames == 0,
            Duration::from_secs(2),
            "generation 2 to drain",
        );

        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.uplink_received, 1);
        assert_eq!(stats.uplink_popped, 1);
        assert_eq!(stats.downlink_written, 1);
        assert_eq!(stats.frames_dropped, 0);
        assert_eq!(stats.queued_frames, 0);
        assert!(stats.peak_queued_frames <= 1);
    }
    #[test]
    fn every_waiter_on_the_shared_budget_wakes_when_one_generation_drains() {
        let gate = shared_gate();
        let attempts = shared_counter();
        let (control, join) = spawn_controlled_loop(shared_config(3, 1 << 20)).unwrap();
        let (_host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let a = control
            .attach(Box::new(GatedWrite {
                inner: device_a,
                gate: gate.clone(),
                attempts: attempts.clone(),
                reenter: None,
            }))
            .unwrap();
        let b = control.attach(Box::new(device_b)).unwrap();

        for id in 0..3u16 {
            a.downlink
                .push_timeout(&shared_packet(id), Duration::from_secs(2))
                .unwrap();
        }
        assert_eq!(a.downlink.stats().frames, 3);

        let queue = b.downlink.clone();
        let waiters: Vec<_> = (0..3u16)
            .map(|id| {
                let queue = queue.clone();
                std::thread::spawn(move || {
                    queue.push_timeout(&shared_packet(10 + id), Duration::from_secs(2))
                })
            })
            .collect();
        wait_until(
            || b.downlink.stats().blocked_waiters == 3,
            Duration::from_secs(2),
            "three blocked producers",
        );

        let start = Instant::now();
        gate.store(true, Ordering::SeqCst);
        let results: Vec<_> = waiters
            .into_iter()
            .map(|waiter| waiter.join().unwrap())
            .collect();
        let elapsed = start.elapsed();
        for result in &results {
            assert!(result.is_ok(), "every waiter must be woken: {result:?}");
        }
        assert!(elapsed < Duration::from_millis(800), "waited {elapsed:?}");

        wait_until(
            || a.downlink.stats().frames == 0,
            Duration::from_secs(2),
            "generation 1 to drain",
        );
        wait_until(
            || b.downlink.stats().frames == 0,
            Duration::from_secs(2),
            "generation 2 to drain",
        );
        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.downlink_pushed, 6);
        assert_eq!(stats.downlink_written, 6);
        assert_eq!(stats.frames_dropped, 0);
        assert!(stats.peak_queued_frames <= 3);
    }

    #[test]
    fn cancelling_another_generation_wakes_a_producer_blocked_on_the_shared_budget() {
        let gate = shared_gate();
        let attempts = shared_counter();
        let (control, join) = spawn_controlled_loop(shared_config(1, 1 << 20)).unwrap();
        let (_host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let a = control
            .attach(Box::new(GatedWrite {
                inner: device_a,
                gate: gate.clone(),
                attempts: attempts.clone(),
                reenter: None,
            }))
            .unwrap();
        let b = control.attach(Box::new(device_b)).unwrap();

        push_with_free_capacity(&a.downlink, &shared_packet(1));
        wait_until(
            || attempts.load(Ordering::SeqCst) >= 1,
            Duration::from_secs(2),
            "a pending device write",
        );

        let queue = b.downlink.clone();
        let producer = std::thread::spawn(move || {
            queue.push_timeout(&shared_packet(2), Duration::from_secs(2))
        });
        wait_until(
            || b.downlink.stats().blocked_waiters == 1,
            Duration::from_secs(2),
            "a blocked producer",
        );

        let start = Instant::now();
        let outcome = control.cancel_generation(1).unwrap();
        let result = producer.join().unwrap();
        let elapsed = start.elapsed();
        assert!(outcome.retired);
        assert_eq!(outcome.dropped_frames, 1);
        assert!(result.is_ok(), "cancel must wake the producer: {result:?}");
        assert!(elapsed < Duration::from_millis(400), "waited {elapsed:?}");

        wait_until(
            || b.downlink.stats().frames == 0,
            Duration::from_secs(2),
            "generation 2 to drain",
        );
        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.downlink_written, 1);
        assert_eq!(stats.frames_dropped, 1);
        assert!(stats.peak_queued_frames <= 1);
    }

    #[test]
    fn cancelling_the_waiting_generation_wakes_its_own_blocked_producer_with_an_error() {
        let gate = shared_gate();
        let attempts = shared_counter();
        let config = LoopConfig {
            max_frames_per_direction: 1,
            max_instance_frames: 8,
            max_instance_bytes: 1 << 20,
            ..LoopConfig::default()
        };
        let (control, join) = spawn_controlled_loop(config).unwrap();
        let (_host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let _a = control.attach(Box::new(device_a)).unwrap();
        let b = control
            .attach(Box::new(GatedWrite {
                inner: device_b,
                gate: gate.clone(),
                attempts: attempts.clone(),
                reenter: None,
            }))
            .unwrap();

        push_with_free_capacity(&b.downlink, &shared_packet(1));
        wait_until(
            || attempts.load(Ordering::SeqCst) >= 1,
            Duration::from_secs(2),
            "a pending device write",
        );

        let queue = b.downlink.clone();
        let producer = std::thread::spawn(move || {
            queue.push_timeout(&shared_packet(2), Duration::from_secs(3))
        });
        wait_until(
            || b.downlink.stats().blocked_waiters == 1,
            Duration::from_secs(2),
            "a blocked producer",
        );

        let start = Instant::now();
        let outcome = control.cancel_generation(2).unwrap();
        let result = producer.join().unwrap();
        let elapsed = start.elapsed();
        assert!(outcome.retired);
        assert_eq!(result, Err(QueuePushError::Cancelled));
        assert!(elapsed < Duration::from_millis(400), "waited {elapsed:?}");

        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.frames_dropped, 1);
        assert_eq!(stats.queued_frames, 0);
        // The producer was blocked by the local per-direction limit, never by
        // the shared instance budget.
        assert_eq!(stats.instance_frame_limit_blocks, 0);
    }

    /// Deterministic saturated-round proof: two generations each prefill a
    /// full 128-frame downlink queue while the device refuses writes, then a
    /// one-shot timer opens the gate. With ample device capacity the loop must
    /// process exactly MAX_FRAMES_PER_ROUND frames in a saturated round, drain
    /// every frame fairly across both generations, and drop nothing on stop.
    #[test]
    fn saturated_round_processes_exactly_32_frames_with_fairness() {
        let gate = shared_gate();
        let attempts = shared_counter();
        let (control, join) = spawn_controlled_loop(LoopConfig {
            max_frames_per_direction: MAX_FRAMES_PER_DIRECTION,
            max_bytes_per_generation: MAX_BYTES_PER_GENERATION,
            max_instance_frames: 2 * MAX_FRAMES_PER_DIRECTION,
            max_instance_bytes: 2 * MAX_BYTES_PER_GENERATION,
            max_frames_per_round_per_direction: MAX_FRAMES_PER_ROUND,
            ..LoopConfig::default()
        })
        .unwrap();
        let (_host_a, device_a) = memory_pair(gen(1), mtu(1400), 512, 1 << 20);
        let (_host_b, device_b) = memory_pair(gen(2), mtu(1400), 512, 1 << 20);
        let a = control
            .attach(Box::new(GatedWrite {
                inner: device_a,
                gate: gate.clone(),
                attempts: attempts.clone(),
                reenter: None,
            }))
            .unwrap();
        let b = control
            .attach(Box::new(GatedWrite {
                inner: device_b,
                gate: gate.clone(),
                attempts: attempts.clone(),
                reenter: None,
            }))
            .unwrap();

        for id in 0..MAX_FRAMES_PER_DIRECTION {
            a.downlink
                .push_timeout(&shared_packet(id as u16), Duration::from_secs(2))
                .unwrap();
            b.downlink
                .push_timeout(&shared_packet(1000 + id as u16), Duration::from_secs(2))
                .unwrap();
        }
        assert_eq!(a.downlink.stats().frames, MAX_FRAMES_PER_DIRECTION);
        assert_eq!(b.downlink.stats().frames, MAX_FRAMES_PER_DIRECTION);
        assert_eq!(
            a.downlink.try_push(&shared_packet(2000)),
            Err(QueuePushError::Backpressure(QueueLimit::Frames))
        );
        assert_eq!(
            b.downlink.try_push(&shared_packet(2001)),
            Err(QueuePushError::Backpressure(QueueLimit::Frames))
        );

        let gate_timer = gate.clone();
        control
            .add_timer(TimerSpec::once(Duration::ZERO, move |_| {
                gate_timer.store(true, Ordering::SeqCst);
            }))
            .unwrap();
        wait_until(
            || a.downlink.stats().frames == 0 && b.downlink.stats().frames == 0,
            Duration::from_secs(5),
            "both saturated queues to drain",
        );
        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert_eq!(stats.writes_per_round_max, MAX_FRAMES_PER_ROUND);
        assert!(stats.reads_per_round_max <= MAX_FRAMES_PER_ROUND);
        assert_eq!(stats.downlink_pushed, (2 * MAX_FRAMES_PER_DIRECTION) as u64);
        assert_eq!(
            stats.downlink_written,
            (2 * MAX_FRAMES_PER_DIRECTION) as u64
        );
        assert_eq!(stats.frames_dropped, 0);
        assert_eq!(stats.queued_frames, 0);
        assert_eq!(stats.queued_bytes, 0);
        assert!(stats.rounds >= 8);
        assert_eq!(stats.timers_fired, 1);
        assert_eq!(stats.generations_attached, 2);
        assert_eq!(stats.generations_retired, 2);
        assert_eq!(stats.active_generations, 0);
        assert_eq!(stats.queued_frames, 0);
    }

    #[test]
    fn a_blocked_producer_times_out_when_no_shared_capacity_is_released() {
        let attempts = shared_counter();
        let barrier = closed_barrier();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (control, join) = spawn_controlled_loop(shared_config(1, 1 << 20)).unwrap();
        let (_host_a, device_a) = shared_pair(1);
        let (_host_b, device_b) = shared_pair(2);
        let a = control
            .attach(Box::new(BlockingWrite {
                inner: device_a,
                entered: entered_tx,
                barrier: barrier.clone(),
                attempts: attempts.clone(),
            }))
            .unwrap();
        let b = control.attach(Box::new(device_b)).unwrap();

        push_with_free_capacity(&a.downlink, &shared_packet(1));
        // The loop is parked inside the device write, so the write is undecided
        // and its shared reservation is still held.
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("an undecided device write");
        assert!(attempts.load(Ordering::SeqCst) >= 1);

        let start = Instant::now();
        let result = b
            .downlink
            .push_timeout(&shared_packet(2), Duration::from_millis(200));
        let elapsed = start.elapsed();
        assert_eq!(
            result,
            Err(QueuePushError::Backpressure(QueueLimit::Frames))
        );
        assert!(elapsed >= Duration::from_millis(200), "waited {elapsed:?}");
        assert!(elapsed < Duration::from_secs(2), "waited {elapsed:?}");
        assert_eq!(b.downlink.stats().blocked_waiters, 0);
        assert_eq!(b.downlink.stats().frames, 0);

        open_barrier(&barrier);
        wait_until(
            || a.downlink.stats().frames == 0,
            Duration::from_secs(2),
            "the pending write to succeed",
        );

        assert!(control.stop_and_wait(Duration::from_secs(2)));
        let stats = join.join().unwrap();
        assert!(stats.instance_frame_limit_blocks >= 1);
        assert_eq!(stats.downlink_written, 1);
        assert_eq!(stats.frames_dropped, 0);
        assert_eq!(stats.queued_frames, 0);
    }
}

#[cfg(not(feature = "controlled-nonblocking"))]
#[test]
fn controlled_loop_feature_disabled_in_default_build() {}
