[English](../../en/adr/0068-trojan-over-strict-tls-websocket.md) | 简体中文

# ADR-0068：严格 TLS 上可选 WebSocket 承载的 Trojan

**状态：** 接受（有限）
**日期：** 2026-12-25
**影响的契约：** `yone-transport` 在 `crates/yone-transport/src/connector.rs` 中的传输层组合；显式 full-v2 在 `crates/yone-runtime/src/full/upstream.rs` 中的命名 Trojan 上游构造。不新增核心 YAML 语法、依赖、C ABI、FFI 动作或 CLI 子命令。

**有限更新（2026-12-25）：** [ADR-0069](0069-bounded-websocket-handshake-headers.md) 仅取代下文对非空 `ws-opts.headers` 的拒绝。Trojan 仍要求严格 TLS 与 WSS；既有 VLESS/Trojan WebSocket 路径现追加有界自定义握手标头。原决策、拒绝表述与测试计数仍是该增量的历史记录。

## 背景与约束

核心解析已经接受显式 full-v2 `trojan` 节点搭配 `tls: true`、`network: ws` 以及可选 `ws-opts.path` 或 `ws-opts.headers`。传输连接器与运行时预检此前并未接通：它们只宣称支持 TCP 上的经典 TLS Trojan，并以 `TRANSPORT_UNSUPPORTED_CONFIG` 或 `TROJAN_TRANSPORT_UNSUPPORTED` 拒绝 WebSocket 包装。本增量仅补齐同一命名 Trojan 出站的这一有界执行缺口。它不引入新协议、配置键、TLS 绕过、服务器角色、UDP 转发或通用传输协商。

## 决策

- 显式 full-v2 命名 Trojan 可使用既有经典承载：强制 TLS 内的 TCP；或在该同一 TLS 连接内使用 WebSocket（WSS）。`tls` 仍为必需：核心配置仍拒绝对 Trojan 使用 `tls: false`，运行时预检保留防御性的 `TROJAN_REQUIRES_TLS` 拒绝。不存在明文 Trojan，也不存在明文 WebSocket Trojan。
- `yone-transport` 允许对 Trojan `TransportConfig` 调用 `with_websocket`，同时保留无 WebSocket 的 TCP 支持。其校验仍要求 Trojan 必须 TLS，仍拒绝在 Shadowsocks 外包装 WebSocket。既有拨号路径先严格建立 TLS，再在加密流上以掩码帧执行 RFC 6455 客户端升级，最后在该 WebSocket 字节流内发送 Trojan 密码摘要及目标请求。不新增其他不安全组合。
- 运行时预检仅将显式 TCP 或 WebSocket Trojan 形状交给连接器。WebSocket 形状保留经核心校验的路径（默认 `/` 或显式 `ws-opts.path`），并在完成 TLS 配置后交给既有传输构造器。非空 `ws-opts.headers` 仍以 `WEBSOCKET_HEADERS_UNSUPPORTED` 拒绝；gRPC 及其他承载仍以 `TROJAN_TRANSPORT_UNSUPPORTED` 拒绝。不引入自定义 WebSocket 字段、扩展或子协议协商。
- TLS 沿用严格证书链与主机名校验。`FullEngine::new` 保持内置 WebPKI 根；只有既有嵌入接口 `FullEngine::with_trust_anchors` 能提供显式信任锚，YAML、CLI 或 FFI 不能选择信任锚或关闭校验。必须先完成经校验的 TLS 会话，才发送 WebSocket 升级或 Trojan 凭据材料。
- 路由、DIRECT/REJECT 动作、DNS、自动组、重试行为、目标目的地处理、mixed 入站认证、字节计量与关闭沿用既有路径。插入的传输层仍计入同一命名 Trojan 出站及协议统计。不为 TLS、升级、认证或拨号失败新增回退。
- FFI 与需认证本地控制不新增方法、路由或可配置字段：既有 `full-v2` 执行路径已经能通过 FFI 与 CLI serve 接收同一份经核心校验的 YAML。既有 `core.capabilities.full_v2.outbound_protocols` 继续列出五个协议名称，不重塑形状；文档记载这一有界承载组合。旧版后端及离线导入校验不因本次共享的可执行命名上游路径而额外放宽。

## 备选方案与权衡

让 Trojan 继续仅限经典 TLS 可以维持较小矩阵，但已经解析的 `network: ws` 形状仍会有未解释的执行缺口。增加新的 YAML 开关没有必要，因为有界形状已明确存在。允许无 TLS 的 WebSocket 或忽略非空自定义标头均被拒绝，以保持严格传输边界并避免静默丢弃所请求字段。gRPC/H2、WebSocket 扩展、可配置 WebSocket 客户端实现、复用、UDP 与服务器监听仍是独立较大功能，并不由该承载隐含交付。

## 后果、迁移与回滚

既有 TLS/TCP 上的 Trojan 与 VLESS 行为不变，未使用 Trojan WebSocket 形状的配置保持原行为。此前被拒且没有自定义 WebSocket 标头的 Trojan `network: ws` 形状现通过预检，并复用既有有界连接器执行；畸形形状以及自定义标头或 gRPC 形状仍在拨号前失败关闭。不存在持久状态或模式迁移。回滚传输许可与运行时分支会恢复旧拒绝行为，无需改动已存配置。操作者仍负责端点信任，并需记住 TLS 终止于命名上游而非目标目的地。

## 验证与审阅

定向本地合成检查已通过：`crates/yone-transport/tests/protocols.rs` 共 13 个通过测试，新增 `unified_trojan_over_websocket_and_custom_root_tls_roundtrips`，以本地测试 CA 的 TLS 对端检查 WebSocket 升级路径、掩码 Trojan 请求字节、分片二进制回复与后续掩码载荷往返；原先的拒绝断言现记录允许的 Trojan WSS 组合，同时保留无 TLS 及 Shadowsocks WebSocket 拒绝。`crates/yone-runtime/tests/full_secure_transports.rs` 套件共 7 个通过测试，新增 `trojan_over_wss_trusted_custom_ca_frames_and_echoes_masked_payload` 与 `trojan_over_wss_refuses_default_and_wrong_custom_anchor_without_direct_fallback`。这些自包含回环对端以显式仓库测试 CA 信任检查运行时命名上游路径、40,021 字节双向计量、掩码 WebSocket 帧、脱敏 status/debug/stopped 输出，以及默认 WebPKI 或错误信任锚在升级或观察凭据前拒绝且不回退 DIRECT。`full_engine.rs` 中更新后的无拨号不支持传输回归验证自定义标头与 gRPC 拒绝。以上仅是合成对端与自定义测试 CA：不声称公共 WebPKI 正向 TLS、真实远端代理、独立生产实现互操作、部署负载、生产安全承诺，也未重跑覆盖、变异或依赖审计。