[English](../en/roadmap.md) | 简体中文

# Yone 从零开发路线

本路线图区分已交付并经本地验证的行为与未来目标。它不承诺日期、生产适用性或第三方互操作性。[ADR 索引](adr/index.md)对决策具有权威性；[兼容性](compatibility.md)与[测试](testing.md)记录证据边界。

## 1. 当前状态概览

| 阶段 | 目标 | 已记录状态（2026-12-24） |
| --- | --- | --- |
| 已发布 v0.1.0 | 严格回环内核与稳定开发边界 | 有限四 crate 基线的不可变附注标签。 |
| v0.2.0 文档基线 | 有界显式启用运行时能力、显式档案与本地诊断 | 已在私有 workspace 带日期并本地验证；本文档本身不创建标签也不公开任何内容。 |
| v0.2.0 之后的工作 | 按语义化版本与证据规则进行的后续变更 | 无已承诺范围或日期；Unreleased 变更日志记录待发变更，不意味着已进行带日期发布。 |
| Q0 测试底座 | 确定性接缝、可归因证据与诚实局限 | 尚未完成、尚未退出。2026-12-24 本地证据含精确 1.88 workspace 测试（567 通过）、原始源码覆盖基线（生产行覆盖 76.08%；每文件取单测试可执行视图并集下界，包含内联测试，丢弃 53 份子进程 profile，无分支计数）、305 项测试基线上 51/51 选定变异冒烟，以及 Q0 证据报告：16 个已执行门禁通过，10 条静态非声明仍未验证，顶层状态 incomplete。这些是带日期的本地观察，不是阈值、仅生产覆盖、全程序变异证明、远端 CI 执行或穷尽工具链验证。 |
| S5 生产垂直闭环 | 更广可执行协议、运行时 DNS 策略、生产入站模式与完整控制 | 尚未交付。有界 v0.2.0 子集继续保留，未发布的有界运行时 DNS 子集见下文 S5.2；扁平自动组子集与显式有界旧配置迁移记录于 S5.1、S5.3。它们均不建立生产交付。对于中继流量，明文之外的正向运行时证据仍仅限于合成回环 Shadowsocks AEAD（AES-128-GCM/AES-256-GCM）及 `crates/yone-runtime/tests/full_tls_trust.rs` 的四个通过测试中的三个正向测试：在嵌入方显式信任仓库测试 CA 时，覆盖本地合成 TLS HTTP CONNECT（ALPN `http/1.1`）、SOCKS5 与 Trojan；第四个验证默认 WebPKI 与错误的自定义 CA 拒绝且无直连回退。VLESS v0 也只有原始明文 TCP 覆盖，VLESS over TLS 未获正向实测。没有公共 WebPKI 下的正向 TLS、VLESS over TLS/WebSocket 或真实远端证据。 |
| S6–S8 | 系统集成、生态广度与持续验证 | 仅是未来方向；无交付承诺、审计、认证或设备验证。 |

## 2. 已交付 v0.1.0 基线

附注标签 `v0.1.0` 冻结四 crate workspace：`yone-core`、`yone-runtime`、`yone-ffi` 与仅供开发测试的 `yone-testkit`。它提供有限 rule/direct 子集的严格解析、仅 DIRECT/REJECT 的回环 mixed HTTP/SOCKS5，以及 C ABI v1。规则为 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD，以及需显式 no-resolve 的字面 IP-CIDR/IP-CIDR6，并以 MATCH 终止。CLI、命名代理执行、远端协议、UDP、DNS 策略、热重载或控制 API 均不属于该次发布。后续文件不追溯改变该标签。

## 3. v0.2.0 已交付增量及其局限

- **运行时档案。** 默认旧版行为继续可用；只有显式 `yone-profile: full-v2` 选择 `FullEngine`。两者都提供不可变进程内配置快照并固定已准入会话。full-v2 增加有界命名上游、扩展统计、原子进程内重载，以及为已配置 `select` 组手动选择。只执行其文档化子集；不支持行为绝不静默回退 DIRECT。
- **入站边界。** 一个禁用 LAN 访问的回环 mixed 监听处理 TCP HTTP CONNECT、普通 HTTP GET/HEAD 与 SOCKS5 无认证 CONNECT。没有 TUN、系统代理接管、LAN 监听、UDP/QUIC 中继、TLS 服务器入站或其他入站类型。
- **命名上游边界。** full-v2 接入 HTTP CONNECT、SOCKS5、Shadowsocks SIP004 AEAD、Trojan 与 VLESS v0 传输路径，出站 TLS 严格校验。`FullEngine::new` 保持内置 WebPKI 根；加性、仅嵌入使用的 `FullEngine::with_trust_anchors(config, trust)` 为 HTTP、SOCKS5、Trojan 与 VLESS TLS 上游的严格证书/主机名校验提供显式 `TrustAnchors` 信任源，不能经 YAML、CLI 或 FFI 配置，也不弱化校验。有界运行时回环检查正向转发明文 HTTP/SOCKS5，并针对测试内合成对端正向转发命名 Shadowsocks（AES-128-GCM 或 AES-256-GCM）与原始明文 TCP 上的 VLESS v0（`tls: false`、无 flow）。`crates/yone-runtime/tests/full_tls_trust.rs` 的四个通过测试中，三个在显式信任仓库测试 CA 时，正向覆盖本地合成 `127.0.0.1` TLS 上游：带 ALPN `http/1.1` 的 HTTP CONNECT、SOCKS5 与带载荷中继的 Trojan 认证；第四个验证默认 WebPKI 与错误的自定义 CA 拒绝该 TLS HTTP CONNECT 对端且无直连回退。这些测试未正向实测 VLESS over TLS。这些合成对端不是独立生产实现；不建立公共 WebPKI 下的正向 TLS、VLESS over TLS/WebSocket、运行时 ChaCha 中继或真实远端互操作。VMess 仍只是配置模型，WireGuard、Hysteria2、TUIC、AnyTLS 等不支持协议不可执行。
- **独立库。** `yone-dns` 提供有界报文编解码、缓存/存根解析及 UDP/TCP/DoT/DoH 客户端传输；在 v0.2.0 之后，未发布的显式 full-v2 `dns.enable: true` 路径在运行时使用其有界子集，详见 S5.2（不属于 v0.2.0 发布）。`yone-import` 离线解析已获取输入为类型化模型；独立 crate 不抓取、保存、安装或应用。另有未发布的加性、仅嵌入使用的运行时 API `FullEngine::apply_import(...)`，可在运行中的显式 full-v2 引擎内离线在内存中显式应用已取得的受支持有限导入；它不是 CLI/FFI 或保存/抓取生命周期。`yone-transport` 提供严格 TLS 与协议客户端原语，包括供加性、仅嵌入使用的 `FullEngine::with_trust_anchors` API 使用的 `TrustAnchors`；受保护路径已作为有界运行时代码接入，但不是远端验证。
- **本地工具与治理。** `yone` CLI、加性 FFI 方法与回环控制支持预览/导入检查、状态、重载及手动选择。CLI/FFI 检查不应用导入；另有未发布的仅嵌入 apply API，不经这些工具或控制面暴露。已知接口缺口：full-v2 `explain` 尚不能经公共门面获得。许可证文本、政策、双语变更日志、固定只读 CI 与手动仅产物发布草案工具不公开仓库也不认证软件。

- **v0.2.0 之后尚未发布（不属于该次发布）。** 显式 full-v2 还运行有界扁平自动 `url-test`/`fallback`/`load-balance` 组，成员为直接声明的可执行命名节点；见 S5.1。另，加性 Rust `migrate_legacy_config` 与 `migrate_legacy_config_with_trust_anchors` 只将有界旧版 `named-tcp-v1` 输入离线在内存中显式转换为固定保留选择的停止引擎；见 S5.3 与兼容性文档 6.5 节。

## 4. Q0：让测试底座可归因（尚未退出）

Q0 要求每项声明边界都有可复现证据。workspace 现有本地测试、离线锁定 Cargo 检查、双语文档检查及发布一致性脚本。仅有 CI 定义不证明远端 CI 已执行。workspace 声明 Rust 1.88 为 MSRV。2026-12-24 在 `main@93ab99ae89f527749d1126a4d2bebbab6bc4a460` 上（`aarch64-apple-darwin`）的一份有界本地执行使用隔离 rustup 工具链（minimal profile 加 rustfmt）与精确 Rust/Cargo 1.88.0，通过 `cargo check --workspace --locked --offline`、`cargo test --workspace --locked --offline` 与 `cargo fmt --all -- --check`（567 通过、0 失败、0 忽略；92 个非文档测试 harness 含三个零测试库 harness，另八个空 doctest harness）。这只是一次有界本地记录，不是对 1.88 工具链的穷尽验证、对普通宿主门禁的替代或普通宿主新一轮聚合；记录的宿主与 Rust 门禁仍为 1.95。CI 另定义精确 1.88 的 msrv job 与固定版本 cargo-audit job，但不声称远端已运行。早先报告早于当前八 crate workspace，不得当作当前总数或覆盖率重述。不声明独立审计、外部认证、移动/OHOS 真机验证或 Q0 退出。对扩展后运行时的新近可归因验证仍属未完成的底座工作。

## 5. S5：生产垂直闭环（未来，尚未交付）

- **S5.1 运行时覆盖。** 只通过显式已接受决策和测试扩展。v0.2.0 之后，尚未发布的显式 full-v2 执行扁平自动 `url-test`、`fallback` 与 `load-balance` 组，成员为直接声明的可执行命名节点，健康配置必填。并发 HTTP(S) `GET` 探测提交按 generation 隔离的观测；仅 2xx 为存活，`latency_ms` 是整次探测实际耗时，`NoopMeter` 探测不计作客户端请求或流量。`url-test` 选择延迟最低的存活成员（平局按声明顺序），`fallback` 选择首个存活成员，`load-balance` 在存活成员间按每会话尝试轮询并为新 generation 重置。完整一轮提交前或无存活成员时，路由以 `NO_AVAILABLE_PROXY` 失败关闭，绝不回退 `DIRECT`，选定后也不重试其他成员；HTTPS 探测通过已配置信任锚严格校验证书/主机名。重载/重启/应用导入为新 generation 替换观测并取消旧探测，已接受会话固定旧快照与已提交健康；重载失败保留旧观测，迟到的旧 generation 结果不能提交，停止取消未完成探测，重启从尚未观测开始。加性只读 `FullEngine::health(&self) -> FullHealthSnapshot` 只暴露已发布健康，不含 URL、请求头或凭据。不受支持的健康/运行时形态原子拒绝；不交付懒惰探测、非零容差、嵌套或中继组及运行时 provider。`full_auto_groups.rs` 的十一个测试使用本地 `127.0.0.1` 合成对端，覆盖实测延迟与切换、下一轮故障恢复、非 2xx/重定向/畸形/超时、HTTPS 失败、经命名 TLS HTTP/SOCKS5 上游的真实回显流量、重载固定/取消/重启及拒绝。HTTPS 正向仅信任仓库测试 CA；这不是公共 WebPKI、真实远端、全协议或审计证据。仍缺少：UDP/QUIC 与 TUN 中继、更广可执行规则/动作、更广自动健康策略、`relay`/嵌套/多跳组、VMess 执行、REALITY/Vision 或 VLESS 加密、gRPC/H2、多路复用与服务器端协议。运行时不可得事实 fail closed，不做猜测。
- **S5.2 DNS 策略与泄漏证据。** 在 v0.2.0 之后，未发布的显式 full-v2 `dns.enable: true` 路径通过 `yone-dns` 执行有界运行时解析：数字 IP 的 UDP/TCP nameserver、`server_name` 等于该 IP 字面量的 DoT、URL 主机为 IP 字面量的 DoH、纯精确 ASCII `nameserver-policy`/精确 `hosts`、`dns.cache`（解析器 `cache_enabled`）与 `ipv6`。仅当规则需要 `resolved_ips` 或最终 `DIRECT` 域被拨号时才解析；`DIRECT` 按原请求端口拨返回的数字 IP 且不重解析，命名上游保留原域名，`no-resolve` 仅按字面量处理。resolver 与缓存以已发布 generation 为界：成功 reload、restart 或应用导入后从新快照重建（保留显式注入的 transport），stop 或启动失败清空，被拒 reload 保留旧快照与 resolver。不支持的 DNS 字段在启动或重载时整份原子拒绝。NXDOMAIN、SERVFAIL、超时和空结果均 fail closed，不回退系统解析器或 `DIRECT`。加性、仅嵌入的 `FullEngine::with_dns_transport(...)` 可提供 transport；YAML、CLI、FFI 与控制面仍不可配置。没有系统 DNS、bootstrap、fallback、`respect-rules`、fake-IP、redir-host、DNS 入站、DoQ 或 DNSSEC，也不提供系统解析器拦截、fake-IP 报文拦截或 DNS 泄漏保证。`crates/yone-runtime/tests/runtime_dns.rs` 有 11 个针对 `127.0.0.1` 合成回环对端的通过测试，含应用导入后的 resolver 重建；它们不建立真实 DoT/DoH 互操作、公共网络或真实递归服务行为。
- **S5.3 订阅与凭据生命周期。** 离线导入不是订阅获取或激活。未发布的加性、仅嵌入使用的 `FullEngine::apply_import(...)` 可在运行中的显式 full-v2 引擎内于内存中显式应用已取得的受支持有限输入，但未交付自动订阅抓取/更新、运行时 provider 或规则 provider、保存/安装/产品化应用流水线、二维码相机/生成路径、安全凭据保险库或生产密钥管理。另，`yone-core`/`yone-runtime` 尚未发布的显式离线迁移函数只接受有界 `named-tcp-v1` 明文直接上游与扁平手动选择子集，以原子拒绝处理不支持的配置档或语义，返回固定保留选择的停止 generation 1 引擎；不增加自动迁移。`legacy_migration.rs` 的三个核心与两个运行时测试覆盖转换/拒绝及经认证明文 HTTP CONNECT 与 SOCKS5 的合成回环中继。这是有界转换，不是订阅流水线、普遍旧版兼容或真实远端证据。
- **S5.4 运维与协议证明。** 无 GUI、守护进程/系统服务、移动壳、文件监视、SIGHUP 重载、重绑、会话迁移、持久化、远程控制、认证 TLS 控制面或多跳路由。这些本地测试未建立生产就绪，仍需要更广泛运行时证据与独立互操作验证。本地 TLS 上游正向覆盖仅限于 `crates/yone-runtime/tests/full_tls_trust.rs` 的四个通过测试中的三个：在显式信任仓库测试 CA 时针对合成回环对端覆盖带 ALPN `http/1.1` 的 HTTP CONNECT、SOCKS5 与 Trojan 认证/载荷中继；第四个验证默认 WebPKI 与错误的自定义 CA 拒绝且无直连回退。VLESS over TLS 未获正向实测。尤其不存在公共 WebPKI 下的正向 TLS（包括 HTTPS CONNECT 与 Trojan）、VLESS over TLS/WebSocket、运行时 ChaCha20-IETF-Poly1305 中继或真实远端互操作证据；测试内合成对端不是独立生产实现。

## 6. S6–S8：平台与生态工作（未来）

S6 系统集成需要独立验证的桌面、服务器与设备适配器及生命周期、权限、回滚证据。S7 生态广度需要已接受、已实现并测试的协议/配置扩展，而非仅声明。S8 持续验证需要可重复的跨平台与最低工具链运行、安全维护及适当外部审查。单次有界精确 1.88 本地记录不满足这一持续验证目标。均无排期或完成声明。源码是否公开、发布产物或发布公告均为所有者另行决定；私有本地验证不得呈现为公开发布或外部保证。

## 7. 完成定义与变更纪律

路线图条目只有在仓库记录真实边界、已接受决策状态、实现、可复现测试与诚实局限后才算交付。同步更新 [README](../../README.zh-CN.md)、双语变更日志与技术文档；版本与标签遵循[发布政策](../../.github/RELEASING.md)。Proposed 模型或计划不得混入已交付声明，不得仅靠文档将未实现行为升级，也不得在不存在时暗示审计、认证、服务级别保证或生产安全。
