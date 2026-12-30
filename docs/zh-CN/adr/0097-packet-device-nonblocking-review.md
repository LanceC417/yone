[English](../../en/adr/0097-packet-device-nonblocking-review.md) | 简体中文

# ADR-0097（Proposed）：包设备非阻塞端点、共享预算与单所有者事件循环评审

- 状态：**提议 / 尚未接受**。本文记录 06 号卡 R2 对默认关闭受控实验的证据，不授予生产契约、操作系统适配器或运行时接线。
- 范围：仅 `crates/yone-packet/src/controlled.rs` 的可选 `controlled-nonblocking` 特性、其原生通道支持及包级测试（`crates/yone-packet/tests/controlled_loop.rs`、`crates/yone-packet/tests/controlled_nonblocking.rs`）。`crates/yone-packet/src/lib.rs` 中的同步 v1 契约未变。未新增依赖、未引入 `unsafe`，也不创建、保护或接受任何系统 TUN 或原始描述符。

## 1. v1 边界与评审问题

v1 在内存链路上提供单个阻塞 `read_packet(&mut self, ...)` / `write_packet(&mut self, ...)` 端点，承载原始 IPv4 包、宿主提供 MTU、代际检查、有界队列与幂等关闭。单线程无法同时等待两个方向，定时器或停止请求会被阻塞读卡住。`PacketControl` 能由另一线程唤醒阻塞调用，但不是非阻塞就绪或分离 RX/TX 契约。因此 06 号卡保留 v1 原状，在默认关闭特性后另建受控实验。

## 2. R2 受控实现

### 2.1 条件式唤醒与 OS 错误分类

- `MemoryEndpointNB`（由 `MemoryFabric::attach` 或 `memory_pair` 创建）与 `UnixDatagramEndpointNB`（`unix_datagram_pair`，`#[cfg(unix)]`）提供所有者绑定的 `try_read(&mut self, ...)`、`try_write(&mut self, ...)`、`wait_ready(&self, Duration)`、`cancel`、`close` 与 `stats`。角色计数按端点句柄实测，不再由两个对端共享。
- 内存就绪是 fabric 互斥锁保护下的条件，每次写入、读出、取消与关闭都通过条件变量通知。尚未阻塞且无入站帧的写者不会仅因存在空闲容量就被报告就绪。被容量阻塞的写者记录失败报文的长度；`wait_ready` 仅在有新入站数据、终态，或该报文在帧数、代际字节及共享实例字节上都放得下时返回真。释放的空间不足以容纳该报文时保持不就绪，避免陈旧通知与空转自旋。
- Unix 通道为每个端点分离写/读 epoch 计数，在发送遇满、成功接收（即使帧被拒绝）、取消与关闭时通知；内存能确认的队列占用才报告，原生队列占用为 `None`。原生压力行为仍依赖宿主 socket 缓冲。

| 分类 | `classify_native_error` 识别示例 | `to_try_error()` | 原生观测字段 |
|---|---|---|---|
| `TemporaryPressure` | `WouldBlock`、`Interrupted`、`TimedOut`、`ENOBUFS`（macOS/BSD 55，Linux/Android 105）、`ENOMEM`（12） | `TryError::WouldBlock` | `pressure_reads/writes` |
| `Closed` | `EBADF`（9）、`BrokenPipe`、`ConnectionReset`、`ConnectionAborted`、`NotConnected`、`UnexpectedEof` | `TryError::Packet(PacketError::QueueClosed)` | `closed_errors`、`closed` |
| `Cancelled` | `ECANCELED`（macOS/iOS 89，Linux/Android 125） | `TryError::Packet(PacketError::Cancelled)` | `cancelled_errors` |
| `Unrecoverable` | `PermissionDenied`、`InvalidInput`、`InvalidData`、`AddrNotAvailable`、`AddrInUse`、`Unsupported`、`WriteZero` | `TryError::Native(NativeError)` | `unrecoverable_errors` |
| `Unknown` | 其他任何 OS 错误 | `TryError::Native(NativeError)` | `unknown_errors`、`last_error` |

未识别 OS 错误不会被吞掉或误报为背压。`NonBlockingStats` 仅在内存队列能实测时返回 `queue: Some(QueueObservation)` 与 `dropped_frames: Some(u64)`，仅在原生通道返回 `native: Some(NativeObservation)`；原生队列占用与丢弃帧数保持 `None`，不以零冒充。完整 IPv4 写入、MTU+1、无效帧、截断/无效读取、关闭与取消均有下方测试覆盖。

### 2.2 每代预算与共享实例预算

- 内存与循环默认上限为每代每方向 `MAX_FRAMES_PER_DIRECTION = 128` 帧，以及每代双向合计 `MAX_BYTES_PER_GENERATION = 512 KiB` 字节。每次发送先检查该方向帧数与双向合计字节，任一先达到即背压（`TryError::WouldBlock` 或 `QueuePushError::Backpressure`），绝不静默丢弃已入队帧。
- 最多允许 `MAX_COEXISTING_GENERATIONS = 2` 代并存。循环的共享实例预算默认为 `512` 帧与 `1 MiB`（两代 x 两方向 x 128 帧，以及两代 x 512 KiB），峰值横跨两代记录。`MemoryFabric::with_instance_limits` 提供同样的两代结构并允许显式设置每代与实例上限。循环按统一队列状态锁顺序在设备 I/O 前预占共享预算，在途读取预占不计入已入队峰值。
- `MemoryFabric::attach` 拒绝零容量、重复存活代、过旧/非递增代与第三代存活代（`AttachError`）。循环对应返回 `LoopError::DuplicateGeneration`、`StaleGeneration`、`GenerationLimit` 或 `UnknownGeneration`；取消、关闭或对端终态会退役该代并释放预算与句柄。

### 2.3 运行中的单所有者非阻塞循环与桥接 API

`LoopConfig` / `ControlledLoop` / `spawn_controlled_loop` 在单一所有者线程运行。默认值：每方向 128 帧、每代 512 KiB、每实例 512 帧与 1 MiB、每轮每方向至多 32 帧、2 代、每轮 16 条命令与 16 个定时器、200 微秒空闲等待。`LoopConfig` 校验拒绝零上限、超过 32 的轮上限、超过两代以及零空闲等待。循环独占端点与队列状态转换，调用者与定时器只获得句柄类型。

- **控制面：** `LoopControl::attach(Box<dyn NonBlockingPacketDevice>)` 返回 `AttachedGeneration { generation, downlink, uplink }`；`cancel_generation(generation)` 返回带丢弃帧/字节与耗时的 `CancelOutcome`；`add_timer` / `remove_timer` 管理一次性或周期定时器；`stop()`、`wait_stopped(timeout)`、`stop_and_wait(timeout)` 提供有界停止。控制请求经有界通道应答，超时 5 秒，停止后返回 `LoopError::Stopped`。
- **数据面：** `DownlinkQueue::try_push` / `push_timeout(packet, timeout)` 仅接受通过冻结 v1 校验的 IPv4 帧，背压时等待容量且不丢弃；`UplinkQueue::try_pop(&mut out)` / `pop_timeout(&mut out, timeout)` 返回 `QueuePushError`（`Backpressure(QueueLimit)`、`Closed`、`Cancelled`、`Packet`）或 `QueuePopError`（`Empty`、`Timeout`、`BufferTooSmall`、`Closed`、`Cancelled`）。队列句柄通过 `QueueStats` 暴露实测帧数、字节、峰值、推送/弹出数、阻塞等待者及关闭/取消状态。
- **调度：** 每轮先处理有界命令与到期定时器，再跨代轮转每方向至多执行 32 次写与 32 次读，随后再次处理到期定时器和有界命令；仅当无待办工作时在条件变量上等待，等待受 `idle_wait` 与下一到期定时器约束。`TimerSpec::once/periodic` 回调不持队列锁执行，并通过 `TimerContext` 获得当前代与下行队列句柄。因此控制、定时器和取消可在持续负载中穿插处理，不排队在无界排空之后。`LoopStats` 记录轮数、帧/字节/队列/定时器/句柄/任务峰值、单轮读写最大值、实例上限阻塞次数、丢弃数、取消/退役计数、原生错误以及实测取消/定时器/停止耗时；不嵌入报文内容。

这组包级 API 由 04+05+06 同宿主联合测试 `crates/yone-runtime/tests/controlled_host_joint.rs` 消费。包本身仍不新增运行时桥接；联合测试位于 `yone-runtime` 的受控特性之后，只使用真实回环以及 06 队列/循环构造。

## 3. 可复现的 R2 证据

使用私有工具链目录与 target 目录离线运行。独立外部探针 `audit_r1_device.rs`（SHA-256 `16f97c496ef1c3e2801a7715157ee6a0dbd0cc802402b4bb1e16b675001e35ce`）原样复制到临时探针工作区，未修改探针。

| 检查 | Rust 工具链 | 结果 |
|---|---|---|
| 外部 `audit_r1_device`（内存与 Unix 容量释放唤醒探针） | 1.95.0 与 1.88.0 | 各退出 0，2 通过 / 0 失败 |
| `cargo test -p yone-packet --features controlled-nonblocking --test controlled_loop --locked --offline` | 1.95.0 与 1.88.0 | 各退出 0，12 通过 / 0 失败（含内存与 Unix 双循环实例各 100 轮） |
| `cargo test -p yone-packet --locked --offline`（默认构建） | 1.95.0 与 1.88.0 | 退出 0：lib 0、controlled_nonblocking 1、lifecycle_experiment 3、packet_contract 19、doctest 0 |
| `cargo test -p yone-packet --features controlled-nonblocking --locked --offline` | 1.95.0 与 1.88.0 | 退出 0：lib 分类单测 1、controlled_loop 12、controlled_nonblocking 3、lifecycle_experiment 3、packet_contract 19、doctest 0 |

`crates/yone-packet/tests/controlled_loop.rs` 覆盖两代共享帧/字节峰值与唤醒、按端点实测字段、阻塞大报文写者就绪、帧/字节/合计上限与 FIFO 生产者唤醒、32 帧轮上限及定时器与阻塞中停止、双向慢读者取消/阻塞句柄/重绑/旧代操作、等价 Unix 数据报流量、配置与定时器边界校验，以及两个独立循环实例各自至少 100 轮周期定时器与双向报文。原始证据日志与联合测试报告保留在公开仓库之外的本地评审归档中。

## 4. 未解决项与评审门槛

- 04+05+06 同宿主联合测试 `yone-runtime/tests/controlled_host_joint.rs` 已完成（6 个测试，在 Rust 1.95.0 与 1.88.0 上各连续 10 次通过）。它无预填或手工顺序地消费上述 `ControlledLoop`/`LoopControl`/队列 API，以真实回环 TCP 桥接 04 宿主/连接路径与 05 受控出口，证明零上行、双向、持续压力下反向进展以及卡住审批各种处置的零对端流量与最终资源归零。桥接器为满足 v1 包契约仅给回环 TCP 载荷合成 20 字节 IPv4 头，不是 IP 栈、TUN 或操作系统转发声明。
- 未实现系统 TUN、包 fd 适配器、FFI/运行时接线、新依赖或 `unsafe`。唯一原生通道是 Unix 上安全标准库 `UnixDatagram::pair` 测试通道；非 Unix 目标仅构建内存路径。
- 原生内核缓冲容量依赖宿主；原生统计有意将队列占用与丢弃数留为 `None`。其就绪基于对端进展事件而非精确内核占用，未知 OS 错误仍以 `TryError::Native` 上抛。
- 生产非阻塞契约、分离 RX/TX 所有权、描述符所有权/恰好一次关闭规则、异步运行时选择与 OHOS 运行时 TUN 验证仍需明确评审；这些宿主测试不构成性能或 TUN 声明。

## 5. 明确非声明

本提案不新增生产包 API、网络/TUN 能力、IPv6/分片/ICMP 支持、新依赖、`unsafe` 或 FFI 变化，也不声称生产就绪。受控内存与 Unix 测试通道是实验，不是操作系统适配。
