[English](../../en/adr/0096-outbound-protection-confirmation-proposal.md) | 简体中文

# ADR-0096（Proposed）：逐 socket 出站保护确认契约提案

- 状态：**提议/尚未接受**，未接入生产。本提案记录 05 号卡的出口清单与评审问题，不授权新 ABI、unsafe 代码、操作系统 socket 保护或生产依赖。
- 当前实现：测试构建隔离模拟宿主模块（`crates/yone-runtime/src/protection_experiment.rs`，仅 `#[cfg(test)]`），以及默认关闭的 `controlled-egress` Cargo 特性；该特性允许显式受控实例将 full-v2 DIRECT、命名传输（HTTP/SOCKS5/Shadowsocks/Trojan/VLESS 及 TLS/WebSocket 升级）、DNS（UDP/TCP/DoT/DoH 与引导）和健康探测接入进程内逐 socket 确认门（`ControlledNetwork`、`EgressPolicy`、自有 `ControlledTcpStream`/`ControlledUdpSocket`）。普通实例即使与受控特性编译进同一二进制也保持原 OS 拨号路径。未批准或启用任何系统保护 API、CLI/FFI 开关、生产默认路径、新 C 符号或生产 ABI。接线范围说明：上述路径均已接入受控拨号点。R4 新增经生产 full-v2 拨号点的真实回环受控矩阵，覆盖认证 HTTP、认证 SOCKS5、Shadowsocks `chacha20-ietf-poly1305`、VLESS TCP/TLS/WS/WSS、Trojan WSS，以及 DIRECT、健康、运行时 DNS 与重试；仍未验证的单元格在第 2、4 节明列。

## 1. 已接受方向与边界

ADR-0095 D3 确认：宿主必须在每个出站 socket 首次连接或发包前确认其保护，覆盖引导连接、DNS、健康探测和未来测速流量；失败、拒绝、超时或过期的保护必须阻断流量并回收资源，旧代的迟到确认不得生效。进程级保护只适用于另行评审的独立 VPN 进程，TUN 设备授权与出站 socket 保护分别批准。D3 尚未选择平台 API、Rust socket 创建接口、FFI/ABI 形态或生产 crate，这些仍是评审问题。

## 2. 出口清单与受控接管状态

默认（普通）引擎保持不变。在默认关闭的 `controlled-egress` 构建中，实例通过 `EgressPolicy` 显式选择 **普通** 或 **受控**；仅编入特性不会把普通实例变成受控或拒绝。受控实例固定其发布视图（实例、配置代与网络代），该视图创建的会话、解析器、TLS/WebSocket/协议握手、健康探测与重试均携带同一捕获代际。受控任务缺失上下文时以 `CONTROLLED_EGRESS_NO_SCOPE` 关闭失败，绝不回落普通拨号。受控实现没有连接池或连接复用：每次会话、每次健康探测各自拨号，重试按已解析地址逐个重新进入受控审批（`crates/yone-runtime/src/full/session.rs:864-889`），因此不存在「已批准连接复用」这一对象。

| 出口路径 | 生产实现位置 | R4 受控状态与证据 |
| --- | --- | --- |
| full-v2 DIRECT TCP | `crates/yone-runtime/src/full/session.rs` `dial_direct` 及经 `connect_direct_addr`/`connect_direct_host` 的两处 `TcpStream::connect` | 受控策略使用 `connect_tcp_{addr,host}_with_context`（用途 `DirectTcp`，受控拨号点 `session.rs:815` / `session.rs:844`）；普通策略保留直连路径。受控证据：`controlled_egress_runtime.rs`（批准前零 accept、往返、拒绝/重载/停机、旧代拒绝）与 `controlled_host_joint.rs`（仅 DIRECT，其撤销处置发生在 pending 阶段）。`ordinary_egress_runtime.rs` 是普通路径，只作普通/受控隔离证据，不得充当受控证据。R4 `controlled_egress_matrix.rs:1091`（`direct_connect_and_first_write_revocation_never_reach_target`）经生产 mixed/full-v2 路径证明两阶段：connect 执行权前撤销返回 502 且零 accept；TCP 连接后、首次中继写前撤销先延迟返回 200，随后零业务字节、零回显并完整释放资源。 |
| 命名出站 TCP / TLS / WebSocket 升级 | `crates/yone-runtime/src/full/upstream.rs:172`（`dial_tcp_tls` 内唯一受控拨号点；HTTP 命名上游经 `upstream.rs:408`、SOCKS5 命名上游经 `upstream.rs:474` 到达）；`crates/yone-transport/src/connector.rs:346`（`TransportConfig` 受控拨号；Shadowsocks/Trojan/VLESS 经 `upstream.rs:801` / `upstream.rs:808` 到达）；TLS/WS 握手叠加在已受控流上（`connector.rs:245`–`257`、`connector.rs:262`–`285`）。库级 `websocket.rs:561` / `shadowsocks.rs:737` 的受控入口在 `crates/*/src` 无调用者，仅测试使用 | 受控接线以显式策略与用途（`NamedTcp`、`NamedTls`、`WebSocket`、`HealthProbe`）调用受控连接器；默认连接器方法保持普通。R4 `crates/yone-runtime/tests/controlled_egress_matrix.rs` 经生产 full-v2 mixed 监听与 `FullEngine::with_controlled_network` 驱动全部八类真实回环夹具：`http-auth`、`socks-auth`、`ss-chacha20-ietf-poly1305`、`vless-tcp`、`vless-tls`、`vless-ws`、`vless-wss`、`trojan-wss`。`approved_named_matrix_reaches_each_real_peer_and_carries_bidirectional_echo:704` 证明认证 HTTP CONNECT、SOCKS5、Shadowsocks 加密往返，以及 VLESS/Trojan TLS/WS/WSS 双向回显，精确核对用途/对端/实例/代际、`legacy.proxied == 1`、`direct == 0` 与空闲计数；`denied_named_matrix_returns_502_without_reaching_proxy_or_origin:764` 证明 502 且代理/源站零 accept；`approved_named_matrix_revoked_before_connect_never_dials_proxy_or_origin:840` 证明已批但未获 connect 权时撤销零 accept；`connected_named_matrix_revoked_before_first_write_sends_no_protocol_bytes:951` 证明 TCP 已连后、首个协议字节前撤销，对端零字节（TLS ClientHello、WS/WSS 升级、SOCKS/HTTP/salt/VLESS/Trojan 头；Shadowsocks 延迟到首个 payload 前撤销且有响应不采用）。`trust_and_protocol_failures_return_502_without_direct_fallback:1240` 证明不受信 CA 与错误 VLESS 回复均以 502 失败关闭且无 DIRECT 回落。库级 `controlled_egress_protocols.rs` 仍作补充。无命名路径使用系统解析或 DIRECT 兜底。 |
| DNS UDP | `crates/yone-dns/src/transport.rs:165` UDP `connect_udp_addr_with_context` | 受控策略登记用途 `DnsUdp`；批准前零查询（`crates/yone-dns/tests/controlled_egress_dns.rs:264-269`）、拒绝零查询（`287-307`）、真实本地交换（`270-285`）已证；R4 `crates/yone-dns/tests/controlled_egress_dns_matrix.rs:210` / `:275` 经 `NetworkTransport::with_policy` 证明批准后连接前撤销（零数据报）与已连接后首写前撤销（零数据报），核对用途/对端/实例/代际与空闲计数。普通策略保留 OS socket。 |
| DNS TCP / DoT / DoH | `crates/yone-dns/src/transport.rs:218`（TCP、TLS 与 DoH 的 `connect_tcp_addr_with_context`；DoT/DoH 经 `transport.rs:355` `tls_connect`） | 受控策略分别使用 `DnsTcp`、`DnsTls`、`DnsHttps`（`transport.rs:213-217`）。已证：批准后真实交换（`controlled_egress_dns.rs:270-285`，DoT/DoH 使用真实 rustls 服务端）、拒绝零查询（`287-307`）、批准后换代零查询（`309-339`）；R4 `controlled_egress_dns_matrix.rs:210` / `:275` 遍历 `"udp", "tcp", "dot", "doh", "doh-bootstrap"`：批准后连接前撤销零 accept；已连接后首写前撤销时对端零 TLS ClientHello / HTTP 请求 / DNS 字节。普通策略保留 OS 拨号。 |
| DNS/DoH 引导与解析器辅助查询 | `crates/yone-dns/src/resolver.rs`、`crates/yone-dns/src/transport.rs:233-263`（引导表，缺项 `EndpointUnresolved`） | 仅显式数值端点与配置内明确的引导主机映射（`doh-bootstrap` 用例 `controlled_egress_dns.rs:234-237`）；受控路径不做系统解析，未映射主机名以 `UNRESOLVED_HOST_REJECTED_NO_SYSTEM_DNS`（`crates/yone-transport/src/controlled_egress.rs:1464`）或 `EndpointUnresolved`（`transport.rs:239` / `257` / `409`）失败。证据：节点域名拒绝 `crates/yone-transport/tests/controlled_egress.rs:173-191`、`crates/yone-runtime/tests/controlled_egress_runtime.rs:254-276`；运行时 DNS/重试矩阵 `controlled_egress_matrix.rs:1559` / `:1698` 只使用配置的 UDP DNS 与解析后的数值地址；R4 矩阵亦覆盖 `doh-bootstrap` 两阶段撤销。DNS 侧未映射主机名拒绝仍无受控专用测试（仅普通路径 `crates/yone-dns/tests/encrypted.rs:443`），此格明列为未验证，不由运行时拒绝推断。 |
| 自动与手动健康探测 | `crates/yone-runtime/src/full/health.rs` `probe_once`（`health.rs:1551`）、`run_group`（`health.rs:1657` / `1660`）、`HealthScheduler`（`health.rs:1770`）；经 `open_named_probe` 与 `dial_tcp_tls` 到达受控拨号点 `upstream.rs:172` 或 `upstream.rs:801` | 调度命令显式携带 `(runtime, EgressPolicy)` 穿过两层 spawn，探测以用途 `HealthProbe`、实例、代际和代理对端登记。已证：批准前零 accept 且 `completed_rounds == 0`（`controlled_egress_runtime.rs:561-563`）、拒绝零 accept/零 pending/零 connected（`581-603`）、批准后真实探测 `HEALTH_OK`（`564-576`）、手动探测（`606-648`）及 R4 `controlled_egress_matrix.rs:1446`（批准探测到达一个真实代理并完成 `HEALTH_OK`，核对请求字段与 `(created, approved, connected, released) == (1,1,1,1)`；拒绝零 accept、零 pending/connected、不健康且计数空闲）。未验证：健康专属的批准后连接前或已连接后首写前撤销（矩阵对命名传输与 DNS 覆盖两阶段，不含健康）、超出 `stop_engine` 后空闲计数的「停机无残留探测任务」专断，以及「缺上下文不冒充宿主拒绝」。 |
| 重试与连接复用 | `crates/yone-runtime/src/full/session.rs:864-889` 多地址重试；无复用池 | R4 `controlled_egress_matrix.rs:1698`（`runtime_dns_retry_matrix_uses_only_resolved_addresses_and_honors_rejection`）证明重试只使用已解析地址并为每个地址重新进入审批：配置的 UDP DNS `DnsUdp` 先获准，然后对失败的第一个数值地址申请 `DirectTcp`，失败后对第二个地址再次申请并成功（3 次请求、2 connected、3 released、真实回显）；第二地址拒绝返回 502、零回显、无第三/兜底请求。实现无连接复用/连接池，因此复用在所有路径上不适用。 |
| 旧运行时拨号与隐式域名解析 | `crates/yone-runtime/src/env.rs` `lookup_host`、`crates/yone-runtime/src/lib.rs` `dial_direct`、`crates/yone-runtime/src/outbound.rs` | 旧行为保持不变且没有受控模式；受控 full-v2 不调用它；未来接管必须拒绝或让其走获批门。同一二进制普通/受控实例及 legacy 隔离见 `ordinary_egress_runtime.rs`。 |
| 本地监听 bind 与 TUN 设备 | `crates/yone-runtime/src/full/mod.rs` 监听 bind；`crates/yone-packet` 内存契约 | 本地 bind 不是出站出口。TUN 设备授权是独立决定，不能用 socket 确认替代。尚无操作系统 TUN。 |
| 未来测速/测量流量 | 尚未实现 | 实现前必须先注册到同一受保护路径，不能复用未保护代码。不宣称任何能力。 |

本清单是受控实验证据，不表示生产默认路径或手机接管已安全；在获批平台契约出现前生产接管仍未获批。

## 3. 已实现的确认协议（受控实验）

1. `ControlledNetwork` 严格绑定单个引擎实例；同一网络对象给第二实例使用以 `CONTROLLED_NETWORK_CONFLICT` 失败。发布分配新的 `{instance_id, config_generation, network_generation}` 代际并激活；发布失败保留旧代际有效。
2. 每个受控连接以创建其会话/解析器/健康视图时捕获的代际登记 `{instance_id, socket_id, config_generation, network_generation, purpose, peer}`，而不是读取最新可变计数。标识在实例内单调递增。
3. 宿主可批准、拒绝、令其超时、取消、撤销或换代。默认每实例至多 64 个待确认，等待默认 2 秒（上限 2 秒且不超过请求剩余期限）；队列与定时器有界，队列满返回 `QueueFull`，迟到或重复批准返回 `StaleConfirmation`。
4. 批准后得到真实 socket 对象（`ControlledTcpStream` 包装 `TcpStream`，`ControlledUdpSocket` 包装 `UdpSocket`）上的一次性租约。首个成功写入/数据报提交之前，首写/首发与换代、撤销、停机在同一网络状态锁下原子检查，因此尚未写出的已批准 socket 不能越过换代。TCP connect-before-accept 单独设防：批准在 `connect` 前被撤销或失效时返回 `REVOKED`/`STALE_GENERATION`/`STOPPED` 且对端零 accept；已连接未写出的 socket 在换代/撤销/停机后零业务字节。
5. 首次写入/数据报提交后，已转发流遵循已发布存续语义：正常 `reload_config`/`apply_import` 换代保持存活，`revoke_all` 与 `stop` 拒绝后续 I/O 并释放租约（丢弃包装对象关闭 OS socket）。迟到批准不能绕过停机、宿主失联或显式撤销。批准、连接与释放独立计数；不以 `pending == 0` 证明 socket 已回收。
6. 错误使用稳定 `CONTROLLED_EGRESS_*` 标记，运行时映射为 `UPSTREAM_PROTECTION_DENIED`/`UPSTREAM_UNPROTECTED_IMPLICIT_DNS`，失败绝不回落 DIRECT。

## 4. 受控实验证据

隔离的 `protection_experiment.rs` 测试在 Rust 1.95.0 离线仍通过（屏障次序、拒绝/超时/队列边界、换代、两个模拟宿主 100 轮、回环 TCP）。此外在 `--features controlled-egress` 下：

- `yone-runtime` `crates/yone-runtime/tests/controlled_egress_matrix.rs` 是 R4 真实回环生产矩阵（9 项）。八类命名 `http-auth`、`socks-auth`、`ss-chacha20-ietf-poly1305`、`vless-tcp`、`vless-tls`、`vless-ws`、`vless-wss`、`trojan-wss` 经 `FullEngine::with_controlled_network` 与 mixed 监听驱动：真实双向回显（`:704`）、拒绝 502 且代理/源站零 accept（`:764`）、已批未连撤销零 accept（`:840`）、已连后首协议写前撤销对端零字节（`:951`，SS 延迟至首个 payload）、信任/协议失败无 DIRECT 回落（`:1240`）、DIRECT 两阶段（`:1091`）、健康批准/拒绝（`:1446`）、运行时 DNS 批准/拒绝且无系统解析或 DIRECT 兜底（`:1559`）、多地址重试逐地址审批（`:1698`）。每项核对请求用途/对端/实例/代际，并将 created/approved/connected/revoked/released 计数收回空闲；不使用真实节点、系统解析器或 DIRECT 兜底。库级 `controlled_egress_protocols.rs` 仍作补充。
- `yone-dns` `crates/yone-dns/tests/controlled_egress_dns_matrix.rs` 经 `NetworkTransport::with_policy` 覆盖 UDP、TCP、DoT、DoH 与 `doh-bootstrap`：批准后连接前撤销零 accept（`:210`），已连接后首写前撤销对端零数据报/零 TLS ClientHello/零 HTTP 请求字节（`:275`）。`controlled_egress_dns.rs` 保留真实交换、拒绝零服务器字节、换代与显式引导映射证据；普通 DNS 在编入特性时保持不变（普通路径证据，不作受控证据）。DNS 侧未映射主机名受控拒绝仍未验证。
- `yone-runtime` `crates/yone-runtime/tests/controlled_egress_runtime.rs` 保留直接/命名 HTTP CONNECT、拒绝/重载/停机取消、握手前换代固定代际、健康调度与手动探测、拒绝零 accept，以及普通/受控/legacy 并存证据。`ordinary_egress_runtime.rs` 仅为普通路径证据。`controlled_host_joint.rs` 仍为同宿主 04+05+06 DIRECT 回环联验，含卡住审批处置、对端零流量、资源回收与新代重挂；其撤销处置发生在 pending 阶段。
- `yone-transport` `crates/yone-transport/tests/controlled_egress.rs`、`controlled_egress_barriers.rs`、`controlled_egress_regress.rs` 证明库级所有权：批准前预留真实未连接 TCP/UDP 对象、一次性 connect 执行权、期限/过期、精确代际所有权、pending I/O 的撤销/唤醒、租约释放与有界等待者。传输测试是库级支撑证据，非生产路径矩阵行。

上述均为合成回环/离线宿主测试，不声明操作系统级 socket 保护、真机行为、TUN/VPN 转发、新 ABI 或生产就绪；受控特性保持默认关闭。R4 矩阵关闭了 R3 的命名传输、认证 HTTP、Shadowsocks 往返、WS/WSS 首写前撤销、DNS/DoT/DoH 首写前撤销、DIRECT 生产两阶段撤销与运行时重试缺口。仍未验证项在第 2、4 节明列（健康两阶段撤销/停机残留任务/缺上下文语义、DNS 侧未映射主机名拒绝）；连接复用尚未实现，因此不适用。

## 5. 待批准问题与明确非声明

- 哪些宿主操作系统 API 与最低版本获批用于逐 socket 保护（以及独立的专用进程 VPN）？怎样安全创建未连接 socket 以便在连接前完成保护，同时不在核心引入 `unsafe` 或向 JSON 传裸描述符合约？
- 新适配器采用不透明句柄的加性 C 接口、通过既有三符号的加性 JSON 方法，还是仅 Rust 嵌入接口？句柄由谁释放，取消和迟到回调如何有界？
- 接管模式中 DNS/健康探测的超时、过期和策略是什么？旧档案是否允许进入接管？如何用显式受保护的引导/socket 操作替换隐式系统解析？
- 任何生产接线或平台声明前需要哪些设备/宿主集成证据？

非声明：本实验不是操作系统 socket 保护实现、不是新 ABI、未接入生产、未验证手机、不是吞吐测试，也不减少既有协议能力。