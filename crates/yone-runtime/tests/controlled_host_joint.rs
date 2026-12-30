#[cfg(feature = "controlled-egress")]
mod enabled {

    // Same-host joint verification of the 04 connection/control observations,
    // the 05 protected loopback egress and the 06 single-owner packet loop.
    //
    // The test-owned bridge is a byte relay, not an IP stack: each TCP payload
    // chunk read from the real loopback peer becomes one structurally valid IPv4
    // packet in the 06 downlink queue, and each host-written uplink packet is
    // written back to that TCP peer. No queue is pre-filled; the bridge only runs
    // after the engine actually connected to its listener.

    use std::io::{self, ErrorKind, Read, Write};
    use std::net::{SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream};
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;

    use yone_core::parse_config;
    use yone_packet::controlled::*;
    use yone_packet::{CloseOutcome, Generation, Mtu};
    use yone_runtime::{
        ConnectionPage, ConnectionSnapshot, ControlledEgressPurpose as Purpose, ControlledNetwork,
        ControlledProtectionError as ProtectionError, FullEngine, TrustAnchors,
    };

    const MTU: usize = 1400;
    const MAX_PAYLOAD: usize = MTU - 20;
    const BRIDGE_CHUNK: usize = 1024;
    const DIRECT_CONFIG: &str = "yone-profile: full-v2\nmode: rule\nmixed-port: 0\nbind-address: 127.0.0.1\nrules:\n  - MATCH,DIRECT\n";

    fn direct_config() -> yone_core::Config {
        parse_config(DIRECT_CONFIG).expect("joint DIRECT configuration parses")
    }

    fn deterministic_bytes(seed: u32, len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| {
                let mixed = (index as u32).wrapping_mul(37).wrapping_add(seed);
                (mixed % 251) as u8
            })
            .collect()
    }

    /// Structurally valid 20-byte IPv4 header carrying the bridge payload verbatim.
    /// The test bridge transports raw loopback TCP bytes in the IPv4 payload area; it is
    /// not an IP/UDP stack and does not compute transport checksums.
    fn ipv4_packet(id: u16, payload: &[u8]) -> Vec<u8> {
        assert!(payload.len() <= MAX_PAYLOAD, "payload exceeds joint MTU");
        let total = 20 + payload.len();
        let mut packet = vec![0u8; total];
        packet[0] = 0x45;
        packet[1] = 0;
        packet[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&id.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 0, 0, 1]);
        packet[16..20].copy_from_slice(&[10, 0, 0, 2]);
        packet[20..].copy_from_slice(payload);
        packet
    }

    fn payload_of(packet: &[u8]) -> &[u8] {
        assert!(packet.len() >= 20, "short packet from loop");
        assert_eq!(packet[0] & 0xf0, 0x40, "IPv4 version nibble");
        assert_eq!(packet[0] & 0x0f, 5, "20-byte IPv4 header");
        let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
        assert_eq!(total, packet.len(), "packet length agrees with header");
        &packet[20..]
    }

    fn read_packet_until(
        peer: &mut dyn NonBlockingPacketDevice,
        timeout: Duration,
        what: &str,
    ) -> Vec<u8> {
        let start = Instant::now();
        let mut buf = vec![0u8; MTU];
        loop {
            match peer.try_read(&mut buf) {
                Ok(length) => return buf[..length].to_vec(),
                Err(TryError::WouldBlock) => {
                    let elapsed = start.elapsed();
                    assert!(
                        elapsed < timeout,
                        "{what}: no packet delivered within {timeout:?}"
                    );
                    let slice = (timeout - elapsed).min(Duration::from_millis(2));
                    let _ = peer.wait_ready(slice);
                }
                Err(error) => panic!("{what}: nonblocking read failed: {error:?}"),
            }
        }
    }

    fn write_packet_until(
        peer: &mut dyn NonBlockingPacketDevice,
        packet: &[u8],
        timeout: Duration,
        what: &str,
    ) -> Result<(), TryError> {
        let start = Instant::now();
        loop {
            match peer.try_write(packet) {
                Ok(()) => return Ok(()),
                Err(TryError::WouldBlock) => {
                    let elapsed = start.elapsed();
                    if elapsed >= timeout {
                        return Err(TryError::WouldBlock);
                    }
                    let slice = (timeout - elapsed).min(Duration::from_millis(2));
                    let _ = peer.wait_ready(slice);
                }
                Err(error) => {
                    panic!("{what}: unexpected write failure: {error:?}");
                }
            }
        }
    }

    struct LoopChannel {
        control: LoopControl,
        join: Option<JoinHandle<LoopStats>>,
        attached: AttachedGeneration,
        host: Box<dyn NonBlockingPacketDevice>,
        _memory_fabric: Option<MemoryFabric>,
    }

    impl LoopChannel {
        fn new_memory() -> Self {
            let (control, join) = spawn_controlled_loop(LoopConfig::default()).expect("spawn loop");
            let fabric = MemoryFabric::default_budget();
            let mtu = Mtu::new(MTU).expect("joint MTU valid");
            let (loop_endpoint, host_endpoint) = fabric
                .attach(Generation::new(1).expect("nonzero generation"), mtu)
                .expect("fresh fabric accepts generation 1");
            let attached = control
                .attach(Box::new(loop_endpoint))
                .expect("loop accepts generation 1");
            assert_eq!(attached.generation, 1);
            Self {
                control,
                join: Some(join),
                attached,
                host: Box::new(host_endpoint),
                _memory_fabric: Some(fabric),
            }
        }

        fn attach_memory(&mut self, generation: u64) {
            let fabric = MemoryFabric::default_budget();
            let mtu = Mtu::new(MTU).expect("joint MTU valid");
            let (loop_endpoint, host_endpoint) = fabric
                .attach(
                    Generation::new(generation).expect("nonzero generation"),
                    mtu,
                )
                .expect("fresh fabric accepts next generation");
            let attached = self
                .control
                .attach(Box::new(loop_endpoint))
                .expect("loop accepts next generation");
            assert_eq!(attached.generation, generation);
            self.attached = attached;
            self.host = Box::new(host_endpoint);
            self._memory_fabric = Some(fabric);
        }

        #[cfg(unix)]
        fn new_native_unix() -> Self {
            let (control, join) = spawn_controlled_loop(LoopConfig::default()).expect("spawn loop");
            let mtu = Mtu::new(MTU).expect("joint MTU valid");
            let (loop_endpoint, host_endpoint) =
                unix_datagram_pair(Generation::new(1).expect("nonzero generation"), mtu)
                    .expect("unix datagram pair");
            let attached = control
                .attach(Box::new(loop_endpoint))
                .expect("loop accepts unix generation");
            assert_eq!(attached.generation, 1);
            Self {
                control,
                join: Some(join),
                attached,
                host: Box::new(host_endpoint),
                _memory_fabric: None,
            }
        }

        fn close_host(&mut self) -> CloseOutcome {
            self.host.close()
        }

        fn stop_and_join(mut self) -> LoopStats {
            let join = self.join.take().expect("loop joined once");
            assert!(
                self.control.stop_and_wait(Duration::from_secs(3)),
                "loop acknowledged stop and exited within deadline"
            );
            join.join().expect("loop thread did not panic")
        }
    }

    impl Drop for LoopChannel {
        fn drop(&mut self) {
            if let Some(join) = self.join.take() {
                let _ = self.control.stop_and_wait(Duration::from_secs(2));
                let _ = join.join();
            }
        }
    }

    struct BridgeState {
        stop: AtomicBool,
        accepted: AtomicUsize,
        downlink_bytes: AtomicU64,
        downlink_packets: AtomicU64,
        uplink_packets: AtomicU64,
        uplink_bytes: AtomicU64,
        pressure_waits: AtomicU64,
        downlink_eof: AtomicBool,
        next_id: AtomicU32,
        errors: Mutex<Vec<String>>,
    }

    impl BridgeState {
        fn new() -> Self {
            Self {
                stop: AtomicBool::new(false),
                accepted: AtomicUsize::new(0),
                downlink_bytes: AtomicU64::new(0),
                downlink_packets: AtomicU64::new(0),
                uplink_packets: AtomicU64::new(0),
                uplink_bytes: AtomicU64::new(0),
                pressure_waits: AtomicU64::new(0),
                downlink_eof: AtomicBool::new(false),
                next_id: AtomicU32::new(1),
                errors: Mutex::new(Vec::new()),
            }
        }

        fn record_error(&self, message: String) {
            if !self.stop.load(Ordering::SeqCst) {
                self.errors
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(message);
            }
        }
    }

    /// Owns only a real host loopback listener and two directional byte pumps.
    /// It never fabricates packets before real TCP bytes arrive.
    struct BridgeHub {
        addr: SocketAddr,
        state: Arc<BridgeState>,
        accept: Option<JoinHandle<()>>,
        workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    }

    impl BridgeHub {
        fn start(attached: &AttachedGeneration) -> Self {
            let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind loopback bridge");
            listener
                .set_nonblocking(true)
                .expect("nonblocking bridge listener");
            let addr = listener.local_addr().expect("bridge local address");
            let state = Arc::new(BridgeState::new());
            let workers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
            let accept_state = state.clone();
            let accept_workers = workers.clone();
            let downlink = attached.downlink.clone();
            let uplink = attached.uplink.clone();
            let accept = thread::Builder::new()
                .name("joint-bridge-accept".into())
                .spawn(move || {
                    while !accept_state.stop.load(Ordering::SeqCst) {
                        match listener.accept() {
                            Ok((stream, _)) => {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.set_nodelay(true);
                                accept_state.accepted.fetch_add(1, Ordering::SeqCst);
                                let read_clone = match stream.try_clone() {
                                    Ok(clone) => clone,
                                    Err(error) => {
                                        accept_state
                                            .record_error(format!("bridge stream clone: {error}"));
                                        continue;
                                    }
                                };
                                let down_state = accept_state.clone();
                                let downlink = downlink.clone();
                                let read_worker = thread::Builder::new()
                                    .name("joint-bridge-down".into())
                                    .spawn(move || {
                                        bridge_downlink_worker(read_clone, downlink, down_state)
                                    });
                                let up_state = accept_state.clone();
                                let up_uplink = uplink.clone();
                                let write_worker =
                                    thread::Builder::new().name("joint-bridge-up".into()).spawn(
                                        move || bridge_uplink_worker(stream, up_uplink, up_state),
                                    );
                                let mut guard = accept_workers
                                    .lock()
                                    .unwrap_or_else(|poison| poison.into_inner());
                                match read_worker {
                                    Ok(handle) => guard.push(handle),
                                    Err(error) => accept_state
                                        .record_error(format!("bridge read worker: {error}")),
                                }
                                match write_worker {
                                    Ok(handle) => guard.push(handle),
                                    Err(error) => accept_state
                                        .record_error(format!("bridge write worker: {error}")),
                                }
                            }
                            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(1));
                            }
                            Err(error) => {
                                accept_state.record_error(format!("bridge accept: {error}"));
                                break;
                            }
                        }
                    }
                })
                .expect("spawn bridge accept thread");
            Self {
                addr,
                state,
                accept: Some(accept),
                workers,
            }
        }

        fn shutdown(&mut self) {
            self.state.stop.store(true, Ordering::SeqCst);
            if let Some(accept) = self.accept.take() {
                accept.join().expect("bridge accept thread joined");
            }
            let handles: Vec<JoinHandle<()>> = {
                let mut guard = self
                    .workers
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                guard.drain(..).collect()
            };
            for handle in handles {
                handle.join().expect("bridge worker joined");
            }
        }

        fn errors(&self) -> Vec<String> {
            self.state
                .errors
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .clone()
        }

        fn assert_clean(&self, label: &str) {
            let errors = self.errors();
            assert!(errors.is_empty(), "{label}: bridge errors: {errors:?}");
        }
    }

    impl Drop for BridgeHub {
        fn drop(&mut self) {
            self.shutdown();
        }
    }

    fn bridge_downlink_worker(
        mut stream: StdTcpStream,
        downlink: DownlinkQueue,
        state: Arc<BridgeState>,
    ) {
        let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(50)));
        let mut buffer = [0u8; BRIDGE_CHUNK];
        loop {
            if state.stop.load(Ordering::SeqCst) {
                return;
            }
            match stream.read(&mut buffer) {
                Ok(0) => {
                    state.downlink_eof.store(true, Ordering::SeqCst);
                    return;
                }
                Ok(length) => {
                    state
                        .downlink_bytes
                        .fetch_add(length as u64, Ordering::SeqCst);
                    let id = state.next_id.fetch_add(1, Ordering::SeqCst) as u16;
                    let packet = ipv4_packet(id, &buffer[..length]);
                    loop {
                        if state.stop.load(Ordering::SeqCst) {
                            return;
                        }
                        match downlink.push_timeout(&packet, Duration::from_millis(20)) {
                            Ok(()) => {
                                state.downlink_packets.fetch_add(1, Ordering::SeqCst);
                                break;
                            }
                            Err(QueuePushError::Backpressure(_)) => {
                                state.pressure_waits.fetch_add(1, Ordering::SeqCst);
                            }
                            Err(QueuePushError::Closed) | Err(QueuePushError::Cancelled) => return,
                            Err(error) => {
                                state.record_error(format!("bridge downlink push: {error:?}"));
                                return;
                            }
                        }
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue
                }
                Err(error) => {
                    state.record_error(format!("bridge loopback read: {error}"));
                    return;
                }
            }
        }
    }

    fn bridge_write_all(stream: &mut StdTcpStream, payload: &[u8], state: &BridgeState) -> bool {
        let mut offset = 0usize;
        while offset < payload.len() {
            if state.stop.load(Ordering::SeqCst) {
                return false;
            }
            match stream.write(&payload[offset..]) {
                Ok(0) => return false,
                Ok(length) => offset += length,
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) => {}
                Err(error) => {
                    state.record_error(format!("bridge loopback write: {error}"));
                    return false;
                }
            }
        }
        true
    }

    fn bridge_uplink_worker(
        mut stream: StdTcpStream,
        uplink: UplinkQueue,
        state: Arc<BridgeState>,
    ) {
        let _ = stream.set_write_timeout(Some(Duration::from_millis(50)));
        let mut packet = vec![0u8; MTU];
        loop {
            if state.stop.load(Ordering::SeqCst) {
                return;
            }
            match uplink.pop_timeout(&mut packet, Duration::from_millis(20)) {
                Ok(length) => {
                    let payload = &packet[20..length];
                    state.uplink_packets.fetch_add(1, Ordering::SeqCst);
                    state
                        .uplink_bytes
                        .fetch_add(payload.len() as u64, Ordering::SeqCst);
                    if !bridge_write_all(&mut stream, payload, &state) {
                        return;
                    }
                }
                Err(QueuePopError::Timeout) | Err(QueuePopError::Empty) => continue,
                Err(QueuePopError::Closed) | Err(QueuePopError::Cancelled) => return,
                Err(error) => {
                    state.record_error(format!("bridge uplink pop: {error:?}"));
                    return;
                }
            }
        }
    }

    async fn wait_for<F: FnMut() -> bool>(what: &str, deadline: Duration, mut predicate: F) {
        let start = Instant::now();
        loop {
            if predicate() {
                return;
            }
            if start.elapsed() >= deadline {
                panic!("{what}: condition not reached within {deadline:?}");
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    async fn read_connect_response(client: &mut TcpStream) -> Vec<u8> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") && head.len() < 4096 {
            let mut byte = [0u8; 1];
            if client.read_exact(&mut byte).await.is_err() {
                break;
            }
            head.push(byte[0]);
        }
        head
    }

    async fn open_pending(
        listener: SocketAddr,
        network: &ControlledNetwork,
        target: SocketAddr,
    ) -> (TcpStream, yone_runtime::ControlledRequest) {
        let mut client = TcpStream::connect(listener)
            .await
            .expect("connect engine mixed listener");
        client
            .write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
            .await
            .expect("write CONNECT");
        timeout(Duration::from_secs(3), network.wait_for_pending(1))
            .await
            .expect("pending approval appeared within deadline");
        let requests = network.pending_requests();
        assert_eq!(requests.len(), 1, "exactly one pending request expected");
        let request = requests[0].clone();
        assert_eq!(request.purpose, Purpose::DirectTcp);
        assert_eq!(request.peer, Some(target));
        (client, request)
    }

    async fn assert_connect_denied(mut client: TcpStream, label: &str) {
        let response = timeout(Duration::from_secs(3), async {
            let mut bytes = Vec::new();
            let _ = client.read_to_end(&mut bytes).await;
            bytes
        })
        .await
        .unwrap_or_else(|_| panic!("{label}: denied client did not close"));
        assert!(
            !response.starts_with(b"HTTP/1.1 200"),
            "{label}: denied request must not receive CONNECT 200: {:?}",
            String::from_utf8_lossy(&response)
        );
    }

    async fn await_connection(
        engine: &FullEngine,
        label: &str,
        predicate: impl Fn(&ConnectionSnapshot) -> bool,
        timeout: Duration,
    ) -> ConnectionSnapshot {
        let start = Instant::now();
        loop {
            let page: ConnectionPage = engine.connection_page(0, 64).expect("connection page");
            if let Some(snapshot) = page.items.iter().rev().find(|item| predicate(item)) {
                return snapshot.clone();
            }
            if start.elapsed() >= timeout {
                panic!(
                    "{label}: no matching connection snapshot within {timeout:?}; page={:?}",
                    page.items
                );
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    async fn wait_engine_idle(engine: &FullEngine, label: &str) {
        wait_for(
            &format!("{label}: engine active resources return to zero"),
            Duration::from_secs(4),
            || {
                let resources = engine.resources();
                let stats = engine.stats();
                let page = engine.connection_page(0, 64).expect("connection page");
                resources.active == 0
                    && stats.legacy.active == 0
                    && page.active == 0
                    && page.items.iter().all(|item| item.state != "active")
            },
        )
        .await;
    }

    fn print_engine_states(engine: &FullEngine, label: &str) {
        let page = engine.connection_page(0, 64).expect("connection page");
        let rows: Vec<_> = page
            .items
            .iter()
            .map(|item| {
                (
                    item.connection_id,
                    item.generation,
                    item.state.clone(),
                    item.stage.clone(),
                    item.cancel_requested,
                    item.failure_code.clone(),
                    item.bytes_up,
                    item.bytes_down,
                )
            })
            .collect();
        eprintln!(
            "[joint] engine-state {label}: active={} total={} rows={rows:?}",
            page.active, page.total
        );
    }

    fn assert_last_engine_state(
        engine: &FullEngine,
        label: &str,
        expected_state: &str,
        expected_failure_code: Option<&str>,
        expected_cancel_requested: bool,
    ) {
        let page = engine.connection_page(0, 64).expect("connection page");
        assert_eq!(page.active, 0, "{label}: terminal connection still active");
        assert!(page.items.iter().all(|item| item.state != "active"));
        let last = page
            .items
            .last()
            .expect("terminal connection is observable");
        assert_eq!(last.state, expected_state, "{label}: state");
        assert_eq!(last.stage, expected_state, "{label}: terminal stage");
        assert_eq!(
            last.failure_code.as_deref(),
            expected_failure_code,
            "{label}: failure code"
        );
        assert_eq!(
            last.cancel_requested, expected_cancel_requested,
            "{label}: cancel flag"
        );
        assert_eq!((last.bytes_up, last.bytes_down), (0, 0), "{label}: bytes");
    }

    fn assert_zero_peer(
        bridge: &BridgeHub,
        host: &dyn NonBlockingPacketDevice,
        network: &ControlledNetwork,
        label: &str,
        expected_pending: usize,
        expected_held: usize,
    ) {
        let state = &bridge.state;
        let host_stats = host.stats();
        let net = network.stats();
        assert_eq!(
            state.accepted.load(Ordering::SeqCst),
            0,
            "{label}: real loopback peer accepted a connection"
        );
        assert_eq!(
            state.downlink_bytes.load(Ordering::SeqCst),
            0,
            "{label}: bytes read from real loopback peer"
        );
        assert_eq!(
            state.downlink_packets.load(Ordering::SeqCst),
            0,
            "{label}: bridge enqueued downlink packets"
        );
        assert_eq!(
            state.uplink_packets.load(Ordering::SeqCst),
            0,
            "{label}: bridge wrote uplink packets"
        );
        assert_eq!(
            host_stats.accepted_frames, 0,
            "{label}: host wrote no packets"
        );
        assert_eq!(host_stats.read_frames, 0, "{label}: host read no packets");
        assert_eq!(
            net.pending, expected_pending,
            "{label}: pending approval count"
        );
        assert_eq!(net.active, 0, "{label}: no committed stream");
        // R3: a pending request already owns exactly one real, still unconnected
        // socket prepared by the controlled owner; it is never handed to the host
        // and never reaches the peer. After any disposition it must be gone.
        assert_eq!(
            net.held_sockets, expected_held,
            "{label}: held OS socket count"
        );
        assert_eq!(net.approved, 0, "{label}: no approval granted");
        assert_eq!(net.connected, 0, "{label}: no protected connect");
        assert_eq!(net.released_sockets, 0, "{label}: nothing to release");
    }

    fn loop_assertions(stats: &LoopStats, label: &str) {
        assert_eq!(stats.active_generations, 0, "{label}: active generations");
        assert_eq!(stats.endpoint_handles, 0, "{label}: endpoint handles");
        assert_eq!(stats.queue_handles, 0, "{label}: queue handles");
        assert_eq!(stats.tasks, 0, "{label}: loop tasks");
        assert_eq!(
            stats.endpoint_handles_created, stats.endpoint_handles_released,
            "{label}: endpoint handles balanced"
        );
        assert_eq!(
            stats.queue_handles_created, stats.queue_handles_released,
            "{label}: queue handles balanced"
        );
        assert_eq!(stats.queued_frames, 0, "{label}: queued frames remain");
        assert_eq!(stats.queued_bytes, 0, "{label}: queued bytes remain");
        assert_eq!(
            stats.frames_dropped, 0,
            "{label}: graceful path dropped frames"
        );
        assert!(stats.writes_per_round_max <= 32, "{label}: write round cap");
        assert!(stats.reads_per_round_max <= 32, "{label}: read round cap");
        assert!(
            stats.writes_per_round_max >= 1,
            "{label}: writes made progress"
        );
        assert!(
            stats.max_stop_latency > Duration::ZERO || stats.rounds > 0,
            "{label}: measured loop"
        );
        assert!(stats.stop_requested, "{label}: stop requested");
    }

    async fn exercise_basic(
        mut channel: LoopChannel,
        label: &'static str,
        bidirectional: bool,
        finish_by_cancel: bool,
    ) {
        let mut bridge = BridgeHub::start(&channel.attached);
        let target = bridge.addr;
        let network = Arc::new(ControlledNetwork::new());
        let engine = FullEngine::with_controlled_network(
            direct_config(),
            TrustAnchors::Webpki,
            network.clone(),
        );
        let status = engine.start().await.expect("engine starts");
        let listener: SocketAddr = status
            .mixed_address
            .expect("mixed listener bound")
            .parse()
            .expect("mixed listener address parses");
        assert_eq!(engine.config_generation(), 1);
        assert_eq!(network.stats().config_generation, 1);
        assert_eq!(channel.attached.generation, 1);

        let explain = engine
            .explain("127.0.0.1", target.port())
            .expect("explain route");
        assert_eq!(explain["action"], "DIRECT", "{label}: explain action");
        assert_eq!(explain["target"], "DIRECT", "{label}: explain target");
        assert_eq!(explain["executable"], true, "{label}: explain executable");
        assert_eq!(explain["generation"], 1, "{label}: explain generation");
        assert_eq!(explain["plan"]["kind"], "direct", "{label}: explain plan");
        assert_eq!(
            explain["plan"]["dial_upstream"], true,
            "{label}: explain dials direct"
        );

        let (mut client, request) = open_pending(listener, &network, target).await;
        assert_eq!(request.config_generation, 1);
        assert_eq!(request.peer, Some(target));
        let net_pending = network.stats();
        assert_eq!(request.network_generation, net_pending.network_generation);
        assert_eq!(net_pending.created, 1);
        assert_eq!(net_pending.pending, 1);

        // Pre-approval control-plane observations: one dialing session, no peer.
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_zero_peer(&bridge, channel.host.as_ref(), &network, label, 1, 1);
        assert_eq!(channel.attached.downlink.stats().pushed, 0);
        assert_eq!(channel.attached.uplink.stats().pushed, 0);
        let pending_conn = await_connection(
            &engine,
            label,
            |item| item.state == "active",
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(
            pending_conn.generation, 1,
            "{label}: pending session generation"
        );
        assert_eq!(pending_conn.stage, "dialing", "{label}: pending stage");
        assert_eq!(pending_conn.bytes_up, 0);
        assert_eq!(pending_conn.bytes_down, 0);
        assert_eq!(engine.stats().legacy.active, 1);

        network
            .approve(request.socket_id)
            .expect("approve current pending");
        assert_eq!(
            network.approve(request.socket_id),
            Err(ProtectionError::StaleConfirmation),
            "{label}: old approval cannot be replayed"
        );
        let response_head = timeout(Duration::from_secs(3), read_connect_response(&mut client))
            .await
            .expect("CONNECT reply within deadline");
        assert!(
            response_head.starts_with(b"HTTP/1.1 200"),
            "{label}: expected 200, got {:?}",
            String::from_utf8_lossy(&response_head)
        );
        wait_for(
            &format!("{label}: real target connection accepted"),
            Duration::from_secs(3),
            || bridge.state.accepted.load(Ordering::SeqCst) == 1,
        )
        .await;
        let relaying = await_connection(
            &engine,
            label,
            |item| item.state == "active" && item.stage == "relaying",
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(relaying.generation, 1);
        let net_approved = network.stats();
        assert_eq!(net_approved.pending, 0);
        assert_eq!(net_approved.approved, 1);
        assert_eq!(net_approved.connected, 1);
        assert_eq!(net_approved.held_sockets, 1);
        assert_eq!(net_approved.active, 0, "no data byte committed yet");
        let net_epoch = net_approved.network_generation;
        assert_eq!(request.network_generation, net_epoch);

        // Real client payload -> real engine relay -> real loopback TCP -> bridge
        // -> downlink queue -> ControlledLoop -> memory/unix device -> host.
        let sent = deterministic_bytes(11, 2_621);
        client
            .write_all(&sent)
            .await
            .expect("client writes payload");
        let mut received = Vec::new();
        let mut down_packets = 0usize;
        while received.len() < sent.len() {
            let packet = read_packet_until(
                channel.host.as_mut(),
                Duration::from_secs(3),
                &format!("{label}: downlink host receive"),
            );
            let payload = payload_of(&packet);
            assert!(!payload.is_empty(), "{label}: downlink payload nonempty");
            let next = received.len() + payload.len();
            assert!(next <= sent.len(), "{label}: bridge must not invent bytes");
            assert_eq!(
                payload,
                &sent[received.len()..next],
                "{label}: downlink payload differs at byte {}",
                received.len()
            );
            received.extend_from_slice(payload);
            down_packets += 1;
        }
        assert_eq!(received, sent);
        assert_eq!(
            bridge.state.downlink_bytes.load(Ordering::SeqCst),
            sent.len() as u64
        );
        assert_eq!(
            bridge.state.downlink_packets.load(Ordering::SeqCst),
            down_packets as u64
        );
        assert_eq!(
            channel.attached.downlink.stats().pushed,
            down_packets as u64
        );
        assert!(
            down_packets >= 3,
            "{label}: payload crosses several real packets"
        );

        let mut response = Vec::new();
        let mut up_packets = 0usize;
        if bidirectional {
            response = deterministic_bytes(73, 2_347);
            let mut cursor = 0usize;
            let mut id = 100u16;
            while cursor < response.len() {
                let end = (cursor + 900).min(response.len());
                let packet = ipv4_packet(id, &response[cursor..end]);
                write_packet_until(
                    channel.host.as_mut(),
                    &packet,
                    Duration::from_secs(3),
                    &format!("{label}: host uplink write"),
                )
                .expect("host uplink packet accepted before deadline");
                cursor = end;
                id += 1;
                up_packets += 1;
            }
            let mut received_response = vec![0u8; response.len()];
            timeout(
                Duration::from_secs(3),
                client.read_exact(&mut received_response),
            )
            .await
            .unwrap_or_else(|_| panic!("{label}: response did not reach client"))
            .unwrap_or_else(|error| panic!("{label}: client read exact failed: {error}"));
            assert_eq!(
                received_response, response,
                "{label}: uplink response bytes"
            );
        } else {
            assert_eq!(
                channel.host.stats().accepted_frames,
                0,
                "{label}: host never writes a packet in zero-uplink run"
            );
        }

        wait_for(
            &format!("{label}: active connection counters reflect real bytes"),
            Duration::from_secs(3),
            || {
                let page = engine.connection_page(0, 16).expect("page");
                page.items.iter().any(|item| {
                    item.state == "active"
                        && item.bytes_up == sent.len() as u64
                        && item.bytes_down == response.len() as u64
                })
            },
        )
        .await;
        let net_data = network.stats();
        assert_eq!(
            net_data.active, 1,
            "{label}: committed active stream after payload"
        );
        assert_eq!(net_data.held_sockets, 1);
        let host_after = channel.host.stats();
        assert_eq!(host_after.read_frames, down_packets as u64);
        assert_eq!(host_after.accepted_frames, up_packets as u64);
        assert_eq!(channel.attached.uplink.stats().pushed, up_packets as u64);
        assert_eq!(
            bridge.state.uplink_packets.load(Ordering::SeqCst),
            up_packets as u64
        );
        assert_eq!(
            bridge.state.uplink_bytes.load(Ordering::SeqCst),
            response.len() as u64
        );

        // Half-close the client write side. The engine propagates FIN to the real
        // loopback TCP socket, which the bridge observes as EOF.
        client.shutdown().await.expect("client write half shutdown");
        wait_for(
            &format!("{label}: bridge sees real loopback EOF"),
            Duration::from_secs(3),
            || bridge.state.downlink_eof.load(Ordering::SeqCst),
        )
        .await;
        if finish_by_cancel {
            let cancel = channel
                .control
                .cancel_generation(1)
                .expect("cancel active loop generation");
            assert_eq!(cancel.generation, 1);
            assert!(cancel.retired);
            assert_eq!(cancel.dropped_frames, 0);
        } else {
            let _ = channel.close_host();
        }
        let completed = await_connection(
            &engine,
            label,
            |item| item.state == "completed",
            Duration::from_secs(4),
        )
        .await;
        assert_eq!(completed.generation, 1);
        assert_eq!(completed.failure_code, None);
        assert_eq!(completed.bytes_up, sent.len() as u64);
        assert_eq!(completed.bytes_down, response.len() as u64);
        let legacy_after = engine.stats().legacy;
        assert_eq!(legacy_after.bytes_up, sent.len() as u64);
        assert_eq!(legacy_after.bytes_down, response.len() as u64);
        let mut tail = Vec::new();
        timeout(Duration::from_secs(2), client.read_to_end(&mut tail))
            .await
            .unwrap_or_else(|_| panic!("{label}: client did not observe EOF"))
            .expect("client EOF read");
        assert!(tail.is_empty(), "{label}: unexpected bytes after response");

        wait_for(
            &format!("{label}: committed socket released after completion"),
            Duration::from_secs(3),
            || {
                let stats = network.stats();
                stats.active == 0 && stats.held_sockets == 0 && stats.pending == 0
            },
        )
        .await;
        let net_done = network.stats();
        assert_eq!(net_done.approved, 1);
        assert_eq!(net_done.connected, 1);
        assert!(net_done.released_sockets >= 1);
        assert_eq!(net_done.cancelled, 0, "{label}: no pending cancel recorded");
        assert_eq!(net_done.rejected, 0);
        let engine_stopped = timeout(Duration::from_secs(4), engine.stop())
            .await
            .unwrap_or_else(|_| panic!("{label}: engine stop settled"));
        let _ = engine_stopped;
        wait_engine_idle(&engine, label).await;
        let after_stop = network.stats();
        assert_eq!(after_stop.pending, 0);
        assert_eq!(after_stop.held_sockets, 0);
        assert_eq!(after_stop.active, 0);
        assert_eq!(
            after_stop.connected, 1,
            "{label}: no reconnection after stop"
        );

        let stats = channel.stop_and_join();
        loop_assertions(&stats, label);
        assert_eq!(stats.generations_attached, 1);
        assert!(stats.generations_retired >= 1);
        assert_eq!(stats.downlink_pushed, down_packets as u64);
        assert_eq!(stats.downlink_written, down_packets as u64);
        assert_eq!(stats.uplink_received, up_packets as u64);
        assert_eq!(stats.uplink_popped, up_packets as u64);
        if bidirectional {
            assert!(
                stats.reads_per_round_max >= 1,
                "{label}: uplink device reads made progress"
            );
        } else {
            assert_eq!(
                stats.reads_per_round_max, 0,
                "{label}: zero-uplink run never needs a device read"
            );
        }
        assert_eq!(stats.timers_fired, 0);
        assert!(stats.rounds >= 1);
        bridge.shutdown();
        bridge.assert_clean(label);
        eprintln!(
        "[joint] {label}: approved={} connected={} completed={} bytes_up={} bytes_down={} packets_down={} packets_up={} rounds={} write_round_max={} read_round_max={} stop_latency_us={}",
        net_done.approved,
        net_done.connected,
        completed.state,
        completed.bytes_up,
        completed.bytes_down,
        down_packets,
        up_packets,
        stats.rounds,
        stats.writes_per_round_max,
        stats.reads_per_round_max,
        stats.max_stop_latency.as_micros()
    );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn memory_zero_uplink_round_trip_host_never_writes() {
        exercise_basic(
            LoopChannel::new_memory(),
            "memory-zero-uplink",
            false,
            false,
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn unix_native_zero_uplink_round_trip_host_never_writes() {
        exercise_basic(
            LoopChannel::new_native_unix(),
            "unix-native-zero-uplink",
            false,
            true,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn memory_bidirectional_real_loopback_round_trip() {
        exercise_basic(
            LoopChannel::new_memory(),
            "memory-bidirectional",
            true,
            false,
        )
        .await;
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn unix_native_bidirectional_real_loopback_round_trip() {
        exercise_basic(
            LoopChannel::new_native_unix(),
            "unix-native-bidirectional",
            true,
            true,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sustained_one_way_downlink_pressure_still_carries_uplink_reverse_progress() {
        const LABEL: &str = "pressure-reverse-progress";
        let mut channel = LoopChannel::new_memory();
        let mut bridge = BridgeHub::start(&channel.attached);
        let target = bridge.addr;
        let network = Arc::new(ControlledNetwork::new());
        let engine = FullEngine::with_controlled_network(
            direct_config(),
            TrustAnchors::Webpki,
            network.clone(),
        );
        let listener: SocketAddr = engine
            .start()
            .await
            .expect("engine starts")
            .mixed_address
            .expect("listener")
            .parse()
            .expect("listener address parses");
        let (mut client, request) = open_pending(listener, &network, target).await;
        network
            .approve(request.socket_id)
            .expect("approve pressure connection");
        let head = timeout(Duration::from_secs(3), read_connect_response(&mut client))
            .await
            .expect("CONNECT 200 deadline");
        assert!(head.starts_with(b"HTTP/1.1 200"));
        wait_for("bridge accepted real peer", Duration::from_secs(3), || {
            bridge.state.accepted.load(Ordering::SeqCst) == 1
        })
        .await;

        // One-way pressure: the client pushes 400 KiB downlink while the host
        // deliberately does not read the downlink peer. The bridge blocks with
        // retry on downlink backpressure instead of dropping bytes or stalling.
        let sent = deterministic_bytes(191, 400 * 1024);
        let writer_bytes = sent.clone();
        let (mut client_read, mut client_write) = client.into_split();
        let writer = tokio::spawn(async move {
            client_write.write_all(&writer_bytes).await?;
            Ok::<_, io::Error>(client_write)
        });
        let downlink = channel.attached.downlink.clone();
        wait_for(
            "downlink reaches per-direction 128-frame pressure and bridge retries",
            Duration::from_secs(8),
            || {
                bridge.state.pressure_waits.load(Ordering::SeqCst) > 0
                    && downlink.stats().frames == 128
                    && bridge.state.accepted.load(Ordering::SeqCst) == 1
            },
        )
        .await;
        assert_eq!(downlink.stats().frames, 128, "downlink queue saturated");
        assert!(bridge.state.pressure_waits.load(Ordering::SeqCst) >= 1);
        let host_pending = channel.host.stats();
        assert!(
            host_pending
                .queue
                .map(|queue| queue.queued_frames_a >= 100 || queue.queued_frames_b >= 100)
                .unwrap_or(false),
            "memory device reports measured receive pressure: {:?}",
            host_pending
        );
        assert_eq!(bridge.state.downlink_eof.load(Ordering::SeqCst), false);

        // Reverse direction: the host writes uplink packets into the device while
        // downlink stays saturated and unread. The single-owner loop must keep
        // reading the device, and the bridge's independent uplink pump must keep
        // writing the real TCP stream so the client observes these bytes.
        let reverse = deterministic_bytes(212, 4_097);
        let mut offset = 0usize;
        let mut reverse_packets = 0usize;
        let mut id = 400u16;
        while offset < reverse.len() {
            let end = (offset + 1_200).min(reverse.len());
            let packet = ipv4_packet(id, &reverse[offset..end]);
            write_packet_until(
                channel.host.as_mut(),
                &packet,
                Duration::from_secs(3),
                "reverse uplink write under downlink pressure",
            )
            .expect("host uplink write succeeds before deadline");
            offset = end;
            id += 1;
            reverse_packets += 1;
        }
        let mut reverse_received = vec![0u8; reverse.len()];
        timeout(
            Duration::from_secs(4),
            client_read.read_exact(&mut reverse_received),
        )
        .await
        .expect("reverse progress reaches client under sustained pressure")
        .expect("reverse read exact");
        assert_eq!(reverse_received, reverse, "reverse payload byte-for-byte");
        assert_eq!(
            downlink.stats().frames,
            128,
            "reverse progress happened while downlink was still saturated"
        );
        assert!(
            bridge.state.pressure_waits.load(Ordering::SeqCst) >= 1,
            "downlink bridge remained under backpressure"
        );

        // Release pressure by draining the host side; verify every downlink byte
        // was delivered exactly once and in order.
        let mut downlink_received = Vec::with_capacity(sent.len());
        let mut down_packets = 0usize;
        while downlink_received.len() < sent.len() {
            let packet = read_packet_until(
                channel.host.as_mut(),
                Duration::from_secs(5),
                "pressure downlink drain",
            );
            let payload = payload_of(&packet);
            assert!(!payload.is_empty());
            let next = downlink_received.len() + payload.len();
            assert!(next <= sent.len(), "bridge invented downlink bytes");
            assert_eq!(payload, &sent[downlink_received.len()..next]);
            downlink_received.extend_from_slice(payload);
            down_packets += 1;
        }
        assert_eq!(downlink_received, sent);
        assert_eq!(
            bridge.state.downlink_packets.load(Ordering::SeqCst),
            down_packets as u64
        );
        assert_eq!(
            bridge.state.uplink_packets.load(Ordering::SeqCst),
            reverse_packets as u64
        );

        let mut write_half = timeout(Duration::from_secs(5), writer)
            .await
            .expect("downlink writer completed")
            .expect("writer task joined")
            .expect("downlink write_all succeeded");
        write_half.shutdown().await.expect("client write half FIN");
        wait_for(
            "bridge observes FIN after pressure drained",
            Duration::from_secs(3),
            || bridge.state.downlink_eof.load(Ordering::SeqCst),
        )
        .await;
        let _ = channel.close_host();
        let completed = await_connection(
            &engine,
            LABEL,
            |item| item.state == "completed",
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(completed.failure_code, None);
        assert_eq!(completed.bytes_up, sent.len() as u64);
        assert_eq!(completed.bytes_down, reverse.len() as u64);
        let legacy_after = engine.stats().legacy;
        assert_eq!(legacy_after.bytes_up, sent.len() as u64);
        assert_eq!(legacy_after.bytes_down, reverse.len() as u64);
        let mut tail = Vec::new();
        timeout(Duration::from_secs(2), client_read.read_to_end(&mut tail))
            .await
            .expect("client EOF under pressure finish")
            .expect("read tail");
        assert!(tail.is_empty());
        wait_for("pressure network released", Duration::from_secs(3), || {
            let stats = network.stats();
            stats.active == 0 && stats.held_sockets == 0 && stats.pending == 0
        })
        .await;
        let net = network.stats();
        assert_eq!(net.approved, 1);
        assert_eq!(net.connected, 1);
        assert!(net.released_sockets >= 1);
        let _ = timeout(Duration::from_secs(4), engine.stop())
            .await
            .expect("engine stop under pressure");
        wait_engine_idle(&engine, LABEL).await;

        let pressure_waits = bridge.state.pressure_waits.load(Ordering::SeqCst);
        let pressure_peak = downlink.stats().peak_frames;
        let stats = channel.stop_and_join();
        loop_assertions(&stats, LABEL);
        assert_eq!(stats.generations_attached, 1);
        assert_eq!(stats.downlink_pushed, down_packets as u64);
        assert_eq!(stats.downlink_written, down_packets as u64);
        assert_eq!(stats.uplink_received, reverse_packets as u64);
        assert_eq!(stats.uplink_popped, reverse_packets as u64);
        assert_eq!(
            stats.peak_frames_per_generation_direction, 128,
            "per-direction 128-frame peak measured"
        );
        assert_eq!(pressure_peak, 128);
        assert!(
            stats.device_would_block_writes >= 1,
            "memory device reported real write pressure"
        );
        assert!(
            stats.reads_per_round_max >= 1,
            "reverse progress required device reads"
        );
        assert!(pressure_waits >= 1, "queue push observed real backpressure");
        bridge.shutdown();
        bridge.assert_clean(LABEL);
        eprintln!(
        "[joint] {LABEL}: down_bytes={} reverse_bytes={} down_packets={} reverse_packets={} queue_peak_frames={} bridge_pressure_waits={} device_would_block_writes={} frames_dropped={} rounds={} write_round_max={} read_round_max={}",
        sent.len(),
        reverse.len(),
        down_packets,
        reverse_packets,
        stats.peak_frames_per_generation_direction,
        pressure_waits,
        stats.device_would_block_writes,
        stats.frames_dropped,
        stats.rounds,
        stats.writes_per_round_max,
        stats.reads_per_round_max
    );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stuck_approval_dispositions_never_reach_peer_and_reattach_new_generation_works() {
        const LABEL: &str = "stuck-approvals";
        let mut channel = LoopChannel::new_memory();
        let mut bridge = BridgeHub::start(&channel.attached);
        let target = bridge.addr;
        let old_attached = channel.attached.clone();
        let network = Arc::new(ControlledNetwork::new());
        let engine = FullEngine::with_controlled_network(
            direct_config(),
            TrustAnchors::Webpki,
            network.clone(),
        );
        let listener: SocketAddr = engine
            .start()
            .await
            .expect("engine starts")
            .mixed_address
            .expect("listener")
            .parse()
            .expect("listener address parses");
        assert_eq!(engine.config_generation(), 1);
        assert_eq!(network.stats().config_generation, 1);

        // 1. Reject a stuck pending approval.
        let (client, req) = open_pending(listener, &network, target).await;
        assert_eq!(req.config_generation, 1);
        assert_eq!(req.network_generation, network.stats().network_generation);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_zero_peer(
            &bridge,
            channel.host.as_ref(),
            &network,
            "pending reject",
            1,
            1,
        );
        assert_eq!(engine.resources().active, 1);
        network.reject(req.socket_id).expect("reject pending");
        assert_eq!(
            network.approve(req.socket_id),
            Err(ProtectionError::StaleConfirmation),
            "rejected approval cannot be replayed"
        );
        assert_connect_denied(client, "reject").await;
        wait_engine_idle(&engine, "reject").await;
        print_engine_states(&engine, "reject");
        assert_last_engine_state(&engine, "reject", "failed", Some("SESSION_FAILED"), false);
        assert_eq!(network.stats().rejected, 1);
        assert_zero_peer(
            &bridge,
            channel.host.as_ref(),
            &network,
            "after reject",
            0,
            0,
        );

        // 2. Approval timeout.
        let (client, req) = open_pending(listener, &network, target).await;
        network.timeout(req.socket_id).expect("timeout pending");
        assert_eq!(
            network.approve(req.socket_id),
            Err(ProtectionError::StaleConfirmation)
        );
        assert_connect_denied(client, "timeout").await;
        wait_engine_idle(&engine, "timeout").await;
        print_engine_states(&engine, "timeout");
        assert_last_engine_state(&engine, "timeout", "failed", Some("SESSION_FAILED"), false);
        assert_eq!(network.stats().timed_out, 1);
        assert_zero_peer(
            &bridge,
            channel.host.as_ref(),
            &network,
            "after timeout",
            0,
            0,
        );

        // 3. Explicit engine cancellation of the admitted connection.
        let (client, req) = open_pending(listener, &network, target).await;
        let pending_snapshot = await_connection(
            &engine,
            "cancel pending",
            |item| item.state == "active" && item.stage == "dialing",
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(pending_snapshot.generation, 1);
        assert_eq!(pending_snapshot.bytes_up, 0);
        let canceled_snapshot = engine
            .close_connection(pending_snapshot.connection_id)
            .expect("cancel admitted connection while pending approval");
        assert!(
            matches!(canceled_snapshot.state.as_str(), "cancelled" | "closed")
                || canceled_snapshot.cancel_requested
        );
        wait_for(
            "transport cancels pending on engine close",
            Duration::from_secs(3),
            || network.pending_count() == 0 && network.stats().cancelled >= 1,
        )
        .await;
        assert_eq!(
            network.approve(req.socket_id),
            Err(ProtectionError::StaleConfirmation),
            "cancelled approval cannot be replayed"
        );
        assert_connect_denied(client, "engine cancel").await;
        wait_engine_idle(&engine, "engine cancel").await;
        print_engine_states(&engine, "engine cancel");
        assert_last_engine_state(&engine, "engine cancel", "cancelled", None, true);
        assert_eq!(network.stats().pending, 0);
        assert_zero_peer(
            &bridge,
            channel.host.as_ref(),
            &network,
            "after engine cancel",
            0,
            0,
        );

        // 4. Revoke exactly one pending socket.
        let (client, req) = open_pending(listener, &network, target).await;
        let revoked_before = network.stats().revoked;
        network
            .revoke(req.socket_id)
            .expect("revoke pending socket");
        assert!(network.stats().revoked > revoked_before);
        assert_eq!(
            network.revoke(req.socket_id),
            Err(ProtectionError::UnknownSocket)
        );
        assert_eq!(
            network.approve(req.socket_id),
            Err(ProtectionError::StaleConfirmation)
        );
        assert_connect_denied(client, "revoke").await;
        wait_engine_idle(&engine, "revoke").await;
        print_engine_states(&engine, "revoke");
        assert_last_engine_state(&engine, "revoke", "failed", Some("SESSION_FAILED"), false);
        assert_eq!(network.stats().pending, 0);
        assert_zero_peer(
            &bridge,
            channel.host.as_ref(),
            &network,
            "after revoke",
            0,
            0,
        );

        // 5. revoke_all while another request is stuck.
        let (client, req) = open_pending(listener, &network, target).await;
        let revoked_before = network.stats().revoked;
        network.revoke_all();
        assert!(network.stats().revoked > revoked_before);
        assert_eq!(network.stats().pending, 0);
        assert_eq!(
            network.approve(req.socket_id),
            Err(ProtectionError::StaleConfirmation)
        );
        assert_connect_denied(client, "revoke_all").await;
        wait_engine_idle(&engine, "revoke_all").await;
        print_engine_states(&engine, "revoke_all");
        assert_last_engine_state(
            &engine,
            "revoke_all",
            "failed",
            Some("SESSION_FAILED"),
            false,
        );
        assert_zero_peer(
            &bridge,
            channel.host.as_ref(),
            &network,
            "after revoke_all",
            0,
            0,
        );

        // 6. Configuration generation rollover cancels the pending request and
        // invalidates its approval; the peer still has zero connections/packets.
        let (client, req) = open_pending(listener, &network, target).await;
        assert_eq!(req.config_generation, 1);
        let old_epoch = req.network_generation;
        let _receipt = engine
            .reload_config(DIRECT_CONFIG)
            .expect("reload config generation");
        assert_eq!(engine.config_generation(), 2);
        assert_eq!(network.stats().config_generation, 2);
        let rolled = network.stats();
        assert!(rolled.network_generation > old_epoch);
        assert_eq!(rolled.pending, 0);
        assert_eq!(
            network.approve(req.socket_id),
            Err(ProtectionError::StaleConfirmation)
        );
        assert_connect_denied(client, "reload rollover").await;
        wait_engine_idle(&engine, "reload rollover").await;
        print_engine_states(&engine, "reload rollover");
        assert_last_engine_state(
            &engine,
            "reload rollover",
            "failed",
            Some("SESSION_FAILED"),
            false,
        );
        assert_zero_peer(
            &bridge,
            channel.host.as_ref(),
            &network,
            "after reload rollover",
            0,
            0,
        );
        assert_eq!(
            engine
                .explain("127.0.0.1", target.port())
                .expect("explain gen2")["generation"],
            2
        );

        // 7. Retire the old loop generation and reattach a fresh device under the
        // new configuration generation. Old queue handles and approval are dead.
        let cancel_old = channel
            .control
            .cancel_generation(1)
            .expect("cancel old generation");
        assert_eq!(cancel_old.generation, 1);
        assert!(cancel_old.retired);
        assert_eq!(cancel_old.dropped_frames, 0);
        let old_push = old_attached
            .downlink
            .try_push(&ipv4_packet(7, b"old-generation"));
        assert!(
            matches!(
                old_push,
                Err(QueuePushError::Cancelled) | Err(QueuePushError::Closed)
            ),
            "old attached queues must be terminal after cancel: {old_push:?}"
        );
        assert_eq!(old_attached.downlink.stats().frames, 0);
        assert_eq!(
            network.approve(req.socket_id),
            Err(ProtectionError::StaleConfirmation)
        );
        bridge.shutdown();
        bridge.assert_clean("old generation bridge");
        let _ = channel.close_host();
        channel.attach_memory(2);
        assert_eq!(channel.attached.generation, 2);
        let mut bridge2 = BridgeHub::start(&channel.attached);
        let target2 = bridge2.addr;
        assert_ne!(
            target2, target,
            "fresh bridge listener for reattached generation"
        );

        let (mut client2, req2) = open_pending(listener, &network, target2).await;
        assert_eq!(req2.config_generation, 2);
        assert!(req2.socket_id > req.socket_id, "fresh socket identity");
        assert_eq!(req2.network_generation, network.stats().network_generation);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_zero_peer(
            &bridge2,
            channel.host.as_ref(),
            &network,
            "reattached pending",
            1,
            1,
        );
        // The only historical approved/connected/released counts are still zero:
        // no earlier disposition ever created a socket.
        assert_eq!(network.stats().approved, 0);
        assert_eq!(network.stats().connected, 0);
        assert_eq!(network.stats().released_sockets, 0);
        let gen2_pending = await_connection(
            &engine,
            "reattached pending",
            |item| item.generation == 2 && item.state == "active" && item.stage == "dialing",
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(gen2_pending.generation, 2);
        assert_eq!(gen2_pending.bytes_up, 0);

        network
            .approve(req2.socket_id)
            .expect("approve reattached generation");
        assert_eq!(
            network.approve(req2.socket_id),
            Err(ProtectionError::StaleConfirmation)
        );
        let head = timeout(Duration::from_secs(3), read_connect_response(&mut client2))
            .await
            .expect("reattached CONNECT reply");
        assert!(head.starts_with(b"HTTP/1.1 200"));
        wait_for(
            "reattached bridge accepted once",
            Duration::from_secs(3),
            || bridge2.state.accepted.load(Ordering::SeqCst) == 1,
        )
        .await;
        let gen2_relaying = await_connection(
            &engine,
            "reattached relaying",
            |item| item.generation == 2 && item.state == "active" && item.stage == "relaying",
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(gen2_relaying.generation, 2);
        let net2 = network.stats();
        assert_eq!(net2.approved, 1);
        assert_eq!(net2.connected, 1);
        assert_eq!(net2.held_sockets, 1);

        let request2 = b"reattached-generation-2-request-through-real-loopback";
        let response2 = b"reattached-generation-2-response-through-real-loopback";
        client2
            .write_all(request2)
            .await
            .expect("gen2 client request");
        let down_packet = read_packet_until(
            channel.host.as_mut(),
            Duration::from_secs(3),
            "reattached downlink host receive",
        );
        assert_eq!(payload_of(&down_packet), request2);
        let up_packet = ipv4_packet(900, response2);
        write_packet_until(
            channel.host.as_mut(),
            &up_packet,
            Duration::from_secs(3),
            "reattached uplink host write",
        )
        .expect("gen2 host response written");
        let mut response_seen = vec![0u8; response2.len()];
        timeout(
            Duration::from_secs(3),
            client2.read_exact(&mut response_seen),
        )
        .await
        .expect("gen2 response arrives at client")
        .expect("gen2 read exact");
        assert_eq!(response_seen, response2);
        wait_for("gen2 engine bytes counted", Duration::from_secs(3), || {
            let page = engine.connection_page(0, 16).expect("gen2 page");
            page.items.iter().any(|item| {
                item.generation == 2
                    && item.state == "active"
                    && item.bytes_up == request2.len() as u64
                    && item.bytes_down == response2.len() as u64
            })
        })
        .await;
        client2.shutdown().await.expect("gen2 client write FIN");
        wait_for(
            "reattached bridge observes loopback EOF",
            Duration::from_secs(3),
            || bridge2.state.downlink_eof.load(Ordering::SeqCst),
        )
        .await;
        let _ = channel.close_host();
        let gen2_completed = await_connection(
            &engine,
            "reattached completed",
            |item| item.generation == 2 && item.state == "completed",
            Duration::from_secs(4),
        )
        .await;
        assert_eq!(gen2_completed.failure_code, None);
        assert_eq!(gen2_completed.bytes_up, request2.len() as u64);
        assert_eq!(gen2_completed.bytes_down, response2.len() as u64);
        let legacy_gen2 = engine.stats().legacy;
        assert_eq!(legacy_gen2.bytes_up, request2.len() as u64);
        assert_eq!(legacy_gen2.bytes_down, response2.len() as u64);
        let mut tail2 = Vec::new();
        timeout(Duration::from_secs(2), client2.read_to_end(&mut tail2))
            .await
            .expect("gen2 EOF")
            .expect("gen2 tail");
        assert!(tail2.is_empty());
        wait_for(
            "gen2 committed resources released",
            Duration::from_secs(3),
            || {
                let stats = network.stats();
                stats.active == 0 && stats.held_sockets == 0 && stats.pending == 0
            },
        )
        .await;

        // 8. Stop while another gen2 approval is stuck. This is after the one
        // successful approved stream completed, so compare against its baseline.
        let accepted_before = bridge2.state.accepted.load(Ordering::SeqCst);
        let down_before = bridge2.state.downlink_packets.load(Ordering::SeqCst);
        let up_before = bridge2.state.uplink_packets.load(Ordering::SeqCst);
        let (client3, req3) = open_pending(listener, &network, target2).await;
        assert_eq!(req3.config_generation, 2);
        let gen2_stuck = await_connection(
            &engine,
            "stop pending",
            |item| item.generation == 2 && item.state == "active" && item.stage == "dialing",
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(gen2_stuck.bytes_up, 0);
        assert_eq!(gen2_stuck.bytes_down, 0);
        let cancelled_before_stop = network.stats().cancelled;
        let _stopped_status = timeout(Duration::from_secs(5), engine.stop())
            .await
            .expect("engine.stop while pending approval settles");
        assert_eq!(network.pending_count(), 0);
        assert!(network.stats().cancelled > cancelled_before_stop);
        assert_eq!(
            network.approve(req3.socket_id),
            Err(ProtectionError::StaleConfirmation)
        );
        assert_connect_denied(client3, "stop while pending").await;
        wait_engine_idle(&engine, "stop while pending").await;
        print_engine_states(&engine, "stop while pending");
        assert_last_engine_state(
            &engine,
            "stop while pending",
            "failed",
            Some("SESSION_FAILED"),
            false,
        );
        let stopped_conn = await_connection(
            &engine,
            "stop pending cancelled snapshot",
            |item| item.connection_id == gen2_stuck.connection_id,
            Duration::from_secs(2),
        )
        .await;
        assert!(
            matches!(
                stopped_conn.state.as_str(),
                "failed" | "cancelled" | "closed"
            ),
            "stopped pending connection terminal state was {}",
            stopped_conn.state
        );
        if stopped_conn.state == "failed" {
            assert_eq!(stopped_conn.failure_code.as_deref(), Some("SESSION_FAILED"));
        }
        assert_eq!(stopped_conn.generation, 2);
        assert_eq!(engine.resources().active, 0);
        assert_eq!(engine.stats().legacy.active, 0);
        // No new peer connection, no new packet was enqueued by the stuck request.
        assert_eq!(
            bridge2.state.accepted.load(Ordering::SeqCst),
            accepted_before
        );
        assert_eq!(
            bridge2.state.downlink_packets.load(Ordering::SeqCst),
            down_before
        );
        assert_eq!(
            bridge2.state.uplink_packets.load(Ordering::SeqCst),
            up_before
        );
        let final_net = network.stats();
        assert_eq!(final_net.pending, 0);
        assert_eq!(final_net.held_sockets, 0);
        assert_eq!(final_net.active, 0);
        assert_eq!(
            final_net.approved, 1,
            "only the completed gen2 request was approved"
        );
        assert_eq!(
            final_net.connected, 1,
            "only the completed gen2 request connected"
        );
        assert!(final_net.released_sockets >= 1);
        assert!(final_net.rejected >= 1);
        assert_eq!(final_net.timed_out, 1);
        assert!(final_net.revoked >= 2);
        assert!(
            final_net.cancelled >= 3,
            "engine cancel + reload rollover + stop pending"
        );

        let stats = channel.stop_and_join();
        loop_assertions(&stats, LABEL);
        assert_eq!(stats.generations_attached, 2);
        assert_eq!(stats.generations_retired, 2);
        assert!(
            stats.generations_cancelled >= 1,
            "old generation retired by cancel"
        );
        assert!(stats.generations_closed >= 1, "gen2 retired by host close");
        assert!(
            stats.reads_per_round_max >= 1,
            "reattached gen2 uplink made progress"
        );
        assert_eq!(stats.cancel_commands, 1);
        assert_eq!(stats.downlink_pushed, down_before);
        assert_eq!(stats.downlink_written, down_before);
        assert_eq!(stats.uplink_received, up_before);
        assert_eq!(stats.uplink_popped, up_before);
        assert_eq!(stats.frames_dropped, 0);
        assert!(stats.peak_generations >= 1);
        assert!(stats.peak_endpoint_handles >= 1);
        assert!(stats.peak_queue_handles >= 2);
        assert!(stats.rejected_attaches == 0);
        bridge2.shutdown();
        bridge2.assert_clean(LABEL);
        let old_host_stats = old_attached.downlink.stats();
        assert_eq!(old_host_stats.frames, 0);
        assert!(old_host_stats.closed);
        assert!(old_host_stats.cancelled);
        eprintln!(
        "[joint] {LABEL}: reject/timeout/cancel/revoke/revoke_all/reload/stop/reattach verified; connected={} approved={} rejected={} timed_out={} revoked={} cancelled={} held={} active={} released={} loop_attached={} loop_retired={} loop_cancelled={} loop_closed={} packets_down={} packets_up={} frames_dropped={}",
        final_net.connected,
        final_net.approved,
        final_net.rejected,
        final_net.timed_out,
        final_net.revoked,
        final_net.cancelled,
        final_net.held_sockets,
        final_net.active,
        final_net.released_sockets,
        stats.generations_attached,
        stats.generations_retired,
        stats.generations_cancelled,
        stats.generations_closed,
        stats.downlink_pushed,
        stats.uplink_received,
        stats.frames_dropped
    );
    }
}

#[cfg(not(feature = "controlled-egress"))]
#[test]
fn controlled_host_joint_feature_disabled_in_default_build() {}
