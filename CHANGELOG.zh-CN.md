# 变更日志

本文件按 [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) 记录 Yone 的重要变更，发布版本遵循[语义化版本 2.0.0](https://semver.org/)。

带日期的发布表示在私有仓库中已验证并批准打标签的版本，它本身不是开源公告。标签使用无前导零、无后缀的 `vMAJOR.MINOR.PATCH`；标题与 `Cargo.toml` 使用 `MAJOR.MINOR.PATCH`。`[Unreleased]` 记录尚未归入带日期发布的待发工作；带 `- Unreleased` 的标题只是规划草稿。版本递增规则与所有者人工发布清单见 [.github/RELEASING.md](.github/RELEASING.md)。

Yone 仍是早期软件。条目只描述有界实现与证据，不是安全认证、生产就绪保证或真实远端互通声明。

## [Unreleased]

### Added
- `yone-runtime`：加性、仅嵌入使用的 `FullEngine::with_trust_anchors(config, trust)` 接受显式 `TrustAnchors` 信任源（由 `yone-runtime` 从 `yone-transport` 重导出），用于 HTTP、SOCKS5、Trojan 与 VLESS TLS 上游的严格证书及主机名校验。`FullEngine::new` 保持内置 WebPKI 根；YAML、CLI 与 FFI 不能选择信任锚，校验不可关闭。
- 测试：`crates/yone-runtime/tests/full_tls_trust.rs` 的四个通过回环测试中，三个在显式信任仓库测试 CA 时，针对测试内合成对端正向覆盖 `127.0.0.1` 本地 TLS 上游：带 ALPN `http/1.1` 的 HTTP CONNECT、SOCKS5，以及带载荷中继的 Trojan 认证。第四个验证默认 WebPKI 与错误的自定义 CA 拒绝该 TLS HTTP CONNECT 对端且无直连回退。VLESS over TLS 未获正向实测。
- MSRV 实测：2026-12-24 在 `main@93ab99ae89f527749d1126a4d2bebbab6bc4a460` 上以精确 Rust/Cargo 1.88.0（`aarch64-apple-darwin`）完成一次有界本地执行，通过 `cargo check --workspace --locked --offline`、`cargo test --workspace --locked --offline` 及 `cargo fmt --all -- --check` 格式检查（567 通过、0 失败、0 忽略；92 个非文档测试 harness 与八个空 doctest harness）。这不是对 1.88 全工具链、Clippy、C FFI 或发布脚本的穷尽验证，也不替代普通宿主的 Rust 1.95 门禁。CI 定义另设精确 1.88 的专用 MSRV job 与固定版本 cargo-audit job；本记录不声称远端 workflow 已运行。
- Q0 证据刷新：2026-12-24 本地重跑入库的 `reports/q0-report.json` 记录 16 个已执行门禁全部通过，但 10 条静态非声明仍未验证，顶层状态为 `incomplete`；Q0 尚未退出。`reports/q0-coverage.json` 记录精确 Rust/Cargo 1.88.0 与 LLVM 20.1.5-rust-1.88.0-stable 下 65 个文件（57 个生产文件）的原始源码基线：生产行覆盖 19558/25706（76.08%）、函数 1696/2184（77.66%）、区域 31166/40555（76.85%）；仅开发的 `testkit_dev` 行覆盖为 84.76%。每文件取单测试可执行视图的最大值，因此是并集下界；包含内联测试，丢弃 53 份子进程/非测试 profile，3 个文件带显式零计数行，分支计数不可用。它不可与较早 1.85/LLVM 19.1.7、17 文件、94.18% 的记录比较。`reports/mutation-smoke.json` 记录 305 项测试基线（core 122、runtime 138、FFI 45）下杀死 51/51 个选定变异体（存活 0、无效 0、错误 0）。这些时点本地记录不建立覆盖率阈值、仅生产/分支覆盖、全程序变异质量、远端 CI 执行或发布就绪。
- `yone-runtime`：加性、仅嵌入使用的 `FullEngine::apply_import(&self, baseline_yaml: &str, input: &[u8], options: ImportOptions, collision_policy: ImportCollisionPolicy) -> Result<ImportApplyReceipt, RuntimeError>` 将调用方已取得的有限导入字节离线在内存中应用到运行中的显式 full-v2 引擎。无效、非 full-v2 及漂移的 baseline 都在发布前被拒绝（`IMPORT_BASELINE_INVALID`、`IMPORT_BASELINE_REQUIRES_FULL_V2`、`IMPORT_BASELINE_DRIFT`）。成功时保留已有手动选择与非 proxy 策略，并继续执行信任校验。默认 `ImportCollisionPolicy::Reject` 拒绝同名 proxy/group 冲突；显式 `Replace` 只替换同名 proxy，绝不替换 group。`ImportOptions::strict()` 为默认，遇任一被拒输入条目即拒绝整批；显式 `collect()` 保留有效条目并记录被拒计数。条目筛选后，每个待导入节点仍必须使用受支持的运行时选项且自身可执行，否则整批原子拒绝。回执只报告脱敏计数/格式元数据，绝不报告名称、凭据、端点或配置文本。成功时只发布一个 generation；任何失败均保持已发布快照不变。不经 YAML、CLI、FFI 或控制面暴露；不抓取、不写盘持久化、不迁移、不自动建组、不启用已停止引擎，也不提升不受支持的方案。
- 测试：`crates/yone-runtime/tests/import_apply.rs` 的五个测试覆盖显式替换下的真实回环 HTTP CONNECT 回显流量：已固定的旧会话保留旧合成上游凭据，新会话使用新凭据；另覆盖同名冲突、baseline/配置档/输入上限、选项及已停止引擎的原子失败与脱敏收集计数。只有 HTTP CONNECT 在成功导入流量的测试中获实测；其他支持协议共用运行时路径，但未逐一实测成功导入流量。
- `yone-runtime`：尚未发布的显式 full-v2 在 `dns.enable: true` 时现通过 `yone-dns` 执行有界解析：经 UDP/TCP/DoT 访问数字 IP 名称服务器（DoT `server_name` 必须等于该 IP 字面量）与 URL 主机为 IP 字面量的 DoH、纯精确 ASCII `nameserver-policy` 模式与精确 `hosts`、`dns.cache`（解析器 `cache_enabled`）与 `ipv6`。只有规则需要 `resolved_ips` 或最终 `DIRECT` 域时才查询 DNS；`DIRECT` 直接拨返回的数字 IP 而不重新解析，命名上游保留原域名。失败时失败关闭，无系统解析器或 `DIRECT` 回退。解析器与缓存按 generation 发布：成功重载/重启/应用导入重建，停止或启动失败清空，重载被拒时保留先前快照与缓存。不支持的 DNS 字段在启动/重载时原子拒绝；不交付 bootstrap、fallback、`respect-rules`、fake-IP、DNS 入站、DoQ 或 DNSSEC。加性、仅嵌入使用的 `FullEngine::with_dns_transport(config, trust, dns_transport)` 可注入传输，但不经 YAML、CLI、FFI 或控制面暴露。
- 测试：`crates/yone-runtime/tests/runtime_dns.rs` 的十一个测试使用本地合成 UDP/TCP DNS 服务器与回环回显对端；十个覆盖运行时解析、拒绝、失败、缓存、不支持字段与传输注入，一个覆盖应用导入后的解析器重建。适用场景下针对合成对端正向转发 HTTP CONNECT、SOCKS5 与普通 HTTP GET/HEAD；这不是真实 DoT/DoH、公共网络或独立生产实现证据，也不是 DNS 防泄漏保证。
- `yone-runtime`：尚未发布的显式 full-v2 现执行有界扁平自动 `url-test`、`fallback` 与 `load-balance` 组，成员须为直接声明的可执行命名节点。健康配置必填；不交付懒惰探测、非零容差、嵌套成员、不受支持的要求、中继或多跳，不受支持的健康/运行时形态在启动、重载或应用导入时整份原子拒绝。每个已发布 generation 拥有并发 HTTP(S) `GET` 探测所得观测健康：仅 2xx 将成员标为存活；`latency_ms` 为整次探测的实际耗时，探测使用 `NoopMeter`，不计作客户端请求或流量。`url-test` 选择存活成员中延迟最低者（平局按声明顺序），`fallback` 选择首个存活成员，`load-balance` 在存活成员间按每会话尝试轮询并为新 generation 重置。完整一轮提交前或无存活成员时，路由以 `NO_AVAILABLE_PROXY` 失败关闭，不回退 `DIRECT`，选定后也不重试其他成员；HTTPS 探测按已配置信任锚严格校验证书与主机名。成功重载/重启/应用导入替换新 generation 的观测并取消旧探测，已接受会话固定旧快照与已提交健康；重载失败保留旧观测，迟到的旧 generation 结果不能提交；停止取消未完成探测，重启从未观测状态开始。加性只读 `FullEngine::health(&self) -> FullHealthSnapshot` 只暴露当前已发布 generation 的健康，不探测也不泄露 URL、请求头或凭据。现有 CLI、FFI 与控制接口不暴露健康探测配置。
- 测试：`crates/yone-runtime/tests/full_auto_groups.rs` 的十一个通过测试使用本地 `127.0.0.1` 合成对端，覆盖实测延迟选择及切换、下一轮故障恢复、非 2xx/重定向/畸形/超时结果、HTTPS 探测严格失败、经命名 TLS HTTP 与 SOCKS5 上游的真实回显中继、重载时 generation 固定、取消、重启及不支持形态的原子拒绝。HTTPS 正向覆盖仅信任仓库测试 CA；这不是公共 WebPKI、真实远端、全协议或独立审计证据。
- `yone-core` 与 `yone-runtime`：尚未发布的加性函数 `migrate_legacy_config(source: &str) -> Result<FullEngine, RuntimeError>`（默认 WebPKI 信任锚）与 `migrate_legacy_config_with_trust_anchors(source: &str, trust: TrustAnchors) -> Result<FullEngine, RuntimeError>` 离线在内存中显式转换已提供的旧配置，不在启动、重载或导入时自动迁移，也没有 YAML 开关、CLI、FFI 或控制入口。只接受 rule 模式的 `s5-outbound: named-tcp-v1` 输入：直接明文 HTTP CONNECT/SOCKS5 上游、候选全为直接节点的扁平手动 `select` 组及可无损表达的规则，转换为严格 full-v2。成功返回停在 generation 1 的 `FullEngine`，固定保留原始手动选择（包括非首位成员）；调用方仍显式启动。返回前运行时可执行性校验使用所选信任锚。不支持的配置档、声明、被忽略段、旧版 IPv6 模式、嵌套组、不可表达规则、无效凭据或不可用选择以稳定 `LEGACY_*` 码并保留旧校验码拒绝整份输入，绝不部分转换或语义降级。核心类型 `LegacyV2Migration` 的 Debug 输出及迁移错误均脱敏，不泄露源配置或凭据。
- 测试：`legacy_migration.rs` 的三个 `yone-core` 测试与两个 `yone-runtime` 测试覆盖无损转换、稳定脱敏拒绝及运行时校验。运行时集成通过明文认证 HTTP CONNECT（RFC 7617 Basic）与 SOCKS5（RFC 1929）上游真实中继本地合成回显流量，包括手动切换、既有会话固定、字面 IP `DIRECT` 与 `REJECT`；其他支持协议未逐一迁移并实测流量。这不是普遍旧版兼容、真实远端互操作或审计。
- 依赖与 CI 治理：CI 定义新增专用精确 1.88 的 `msrv` job，以及在锁定依赖图上使用固定版本 cargo-audit 0.23.0 的 `dependency-audit` job，并新增每周检查的 Cargo/Actions Dependabot 配置。这些只是配置变更，此处不声称 GitHub Actions 已运行。本地对 `Cargo.lock`（SHA-256 `1381299b4370aef77f43c0d711df6a62913d155c789a3fa7c95451163929ad41`，142 个依赖）的审计在明文记录的例外下未返回易受攻击依赖条目，记录见 [reports/dependency-audit-0.23.0.json](reports/dependency-audit-0.23.0.json)。被忽略的已归档 `serde_yaml` / 传递依赖 `unsafe-libyaml` 公告仍是接受的迁移债务，不是已修复漏洞，也不代表零风险；见 [SECURITY.md](SECURITY.md)。

### Changed
- `yone-ffi`：加性 `full_v2` 能力声明现报告已接线的条件式 DNS 解析器与扁平自动健康组选择及各自激活要求、限制，不再总报为禁用。冻结的 `full_v2` 字段名保持不变；宿主必须读取嵌套能力/限制数据。C 契约检查与宿主集成测试已同步到确切新回执。
- `yone-transport`：尚未发布的加性 `TargetAddr::ip` 现返回 `Result` 并拒绝端口零，调用方需要处理错误。文档不再列出不存在的 `TrojanStream`/`VlessStream`，并记录 SIP004 服务端到客户端响应 salt 重放限制，不再承诺防重放。`yone-core` 文档与 ADR-0027–0035 仅描述有界、未发布接线及其局限。

### Deprecated
<!-- 在此记录 features still present but scheduled for removal here. -->

### Removed
<!-- 在此记录 removals here with migration guidance. -->

### Fixed
- `yone-core`：有界 YAML 解析现执行别名展开、总节点数与深度预算，消除之前的资源放大；畸形空文档与重复映射键保持稳定拒绝诊断。兼容测试覆盖深但在限制内的映射、超预算嵌套以及重复/空输入。这不是通用 YAML 兼容或解析器替换。
- `yone-runtime`：普通 HTTP `GET`/`HEAD` 现只向客户端中继上游 HTTP 响应，绝不在原始请求头之后把缓冲的客户端尾字节转发给共享上游，关闭该路由绕过路径。`CONNECT` 按契约仍为双向。会话准入有界；超额工作等待而不无界派生任务，关闭时取消排队等待者，活跃与等待计数均正确释放。单一绝对握手截止覆盖 DNS/路由规划、头读写与拨号期限；成功握手后的正常中继没有总时长截断。经旧引擎的 full-v2 重载被拒绝，不再当作旧版候选接受。退役健康探测任务被 join 回收而不累积。回归测试用真实合成回环对端覆盖尾字节抑制、预算饱和/取消和卡住的握手；健康测试覆盖任务退役。这些修复仅限已测路径，不是穷尽证明。
- `yone-transport`：WebSocket 解析不再在载荷字节到达前按声明长度预分配；`poll_read` 在有界控制帧/无数据进展后带唤醒让出，避免空转或无限排入 pong。新单测覆盖缺失声明的超大帧和无限控制帧。SIP004 响应 salt 重放仍是已记录限制，不是已修复缺陷。
- 仓库卫生：`scripts/check_docs.py` 现将公开源码扫描从文档扩展至 crate README 与脚本；合成账户/路径 fixture 与脚本说明不再包含贡献者的绝对主目录路径。扩展审计检查标记字符串，但不会把私有标记字面量变成源码注释。该门禁只检测其所覆盖的类别。

### Security
- 内部只读代码复核发现当时源码中可复现的资源耗尽、HTTP 尾字节夹带、无界准入、握手超时与 WebSocket 进展/预分配缺陷。修复与回归列于 Fixed；它们不构成独立安全审计、认证、完整漏洞枚举或生产就绪声明。这些内部发现没有公开公告编号。
- 依赖审计：本地 cargo-audit 0.23.0 以 `--deny warnings` 并显式忽略已归档的 `RUSTSEC-2024-0320`（`serde_yaml`）及传递依赖 `RUSTSEC-2024-0449`（`unsafe-libyaml` 0.2.11），对记录的锁文件返回零易受攻击依赖条目。这些被忽略公告是接受的归档/维护风险，不是可丢弃的误报，也尚未修复。依赖维护中的计划是以受维护且有界的实现替换已弃用 YAML 解析器，重跑兼容与畸形输入套件，并仅在依赖图不再需要时移除忽略项。不承诺迁移日期或消除风险。有界解析限制放大，但不是对归档依赖的内存安全证明。

## [0.2.0] - 2026-12-23

本带日期发布是私有仓库内完成本地验证的 v0.2.0 workspace 基线。它面向新工作取代 v0.1.0，但不修改历史 `v0.1.0` 标签。本版本不包含也不暗示独立安全审计、认证、移动端/OHOS 真机验证或生产保证。

### Added

- **显式 full-v2 运行时：** `RuntimeEngine` 只对显式顶层 `yone-profile: full-v2` 配置选择新 `FullEngine`；默认旧版引擎与显式启用的旧版明文 `named-tcp-v1`/`manual-select-v1` 行为保留。full-v2 运行时提供仅回环 mixed 监听，经 TCP 只执行 HTTP CONNECT、普通 HTTP GET/HEAD 与 SOCKS5 无认证 CONNECT；支持 DIRECT、REJECT、REJECT-DROP 与显式手动选择，绝不静默回退 DIRECT。求值缺少的运行时事实会失败关闭。不增加 UDP、TUN、DNS 策略执行、自动组、嵌套组执行、多跳或生产安全保证。
- **有界命名上游：** full-v2 运行时集成 yone-transport 路径，支持 HTTP CONNECT（可选 Basic 凭据与可选 TLS）、SOCKS5（无认证或 RFC 1929 凭据及可选 TLS）、Shadowsocks SIP004 AEAD（`aes-128-gcm`、`aes-256-gcm` 或 `chacha20-ietf-poly1305`，该档案不另加外层 TLS）、Trojan（强制 TLS 的 TCP）及无 flow 的 VLESS v0（裸 TCP 或 TLS，可选 WebSocket path）。TLS 严格校验证书链与主机名，无跳过校验选项，也不提供逐节点自定义 CA 与系统 CA 的区分。VMess 仅为配置模型并被拒绝执行；WireGuard、Hysteria2、TUIC、AnyTLS、REALITY、VLESS 加密及未支持传输均不实现。证据仅限于已编译集成与本地合成测试。运行时回环检查正向转发明文 HTTP/SOCKS5，并经测试内合成对端正向转发命名 Shadowsocks SIP004 AEAD（AES-128-GCM 或 AES-256-GCM）与原始明文 TCP 上的 VLESS v0（`tls: false`，无 flow/加密）；HTTP CONNECT 与 SOCKS5 入站往返检查双向载荷、统计与关闭行为，而不支持的密码、篡改的 Shadowsocks 回复或非法 VLESS 头均 fail closed 且不回退 DIRECT。带 TLS 的 HTTPS CONNECT 与 Trojan 只有负向运行时覆盖：不受信任的本地 TLS 端点严格校验失败，无明文泄漏、无 DIRECT 回退。这些合成对端不是独立生产实现。不声明公共 WebPKI 下的正向运行时 TLS、VLESS over TLS/WebSocket、运行时 ChaCha20-IETF-Poly1305 中继或真实远端互操作证据。
- **原子本地生命周期与手动选择：** 旧版引擎与 full-v2 运行时通过 `Engine::reload_config`/`FullEngine::reload_config` 及宿主门面支持进程内重载。成功重载返回 `previous_generation` 与 `generation`，发布经校验的不可变路由快照，并把已接受会话固定到其快照。监听地址、端口与日志级别不可变；无效候选被拒绝且不替换前一个良好快照。full-v2 支持确定性地手动选择 `select` 组内一个直接声明的可执行成员；选择不递增配置 generation。运行时记账包含加性命名路由计数、零值省略字段，以及 full-v2 按节点/协议/组的细分。不增加文件监视、SIGHUP、重绑、会话迁移、持久化、自动健康/故障转移/负载均衡或远程管理。
- **本地 CLI：** `yone` 提供 `version`、帮助、`check`、按文档旧版范围工作的离线 `explain`、离线 `preview`、脱敏离线 `import`，以及前台 `serve` 和可选令牌保护的回环控制路由 `GET /v1/status`、`POST /v1/reload`、`GET /v1/explain`、`GET /v1/groups`、`POST /v1/select`。控制接口是本地操作面，不是远程管理或抵御恶意本地进程的安全边界。
- **离线检查与导入模型：** 加性 FFI `core.preview_config` 与 `core.import_preview`、CLI `preview`/`import` 及纯离线 `yone-import` crate 检查有界调用方输入。导入器把 Clash 代理 YAML、分享链接列表或单链接、Base64/Base64url 包装和 SIP008 JSON 解析为类型化模型；严格模式拒绝不安全 TLS 选项或坏输入，收集模式报告逐条拒绝。可按 scheme 解析不等于可执行。不提供抓取、下载、保存、安装、应用、订阅更新、二维码摄像头路径或原始凭据输出。
- **独立库 crate：** `yone-dns` 提供有界 DNS 线格式编解码、缓存/桩解析、hosts/回退策略、fake-IP 分配，以及内置 UDP/TCP/DoT/DoH 客户端传输，其中加密 DoT/DoH 使用严格 TLS。`yone-dns` 未接入运行时；full-v2 拒绝 `dns.enable: true`，不声称系统解析器拦截、防泄漏保证、DNSSEC 或 DoQ。`yone-transport` 提供严格 TLS 与客户端协议原语，已集成到上述有界 full-v2 命名上游路径；`yone-cli` 提供本地二进制。
- **治理与发布工程：** 为既有 workspace 声明补齐完整 [MIT](LICENSE-MIT) 与 [Apache-2.0](LICENSE-APACHE) 文本、[SECURITY.md](SECURITY.md)、双语贡献与发布政策、固定版本只读 CI、人工触发且只生成制品的发布草案工作流，以及带自测的离线发布/版本检查器。这些文件不改变 v0.1.0 标签，也不公开私有仓库。

### Changed

- workspace 发布版本更新为 `0.2.0`，覆盖现在的八个成员 crate 与锁文件。声明的 workspace MSRV 是 Rust 1.88（edition 2021）；本日志不建立最低版本精确执行证据，历史报告也不代表本版本新的汇总测试或覆盖率总数。
- `core.info` 保留冻结的 ABI v1 基线回复及其历史版本标识，宿主可跨包版本依赖该契约；`core.capabilities.version` 报告当前包版本。ABI v1 符号与成功/错误 JSON 信封兼容。编译后的旧版 `named-tcp-v1` 能力标记按现状保留 `candidate: true`、`accepted: false`；加性 `full_v2` 能力对象只声明已接线的有界功能，并明确 DNS、自动组选择、UDP 与 TUN 关闭。
- [ADR 索引](docs/zh-CN/adr/index.md)记录最终项目所有者裁定：ADR-0018 至 ADR-0021 作为当前提案被拒绝，现有行为不变；ADR-0022 至 ADR-0026 与 ADR-0028 至 ADR-0031 维持有限接受；ADR-0027 仅在已集成的有界严格 TLS/full-v2 受保护上游范围接受。拒绝关闭的是这些当前提案，不禁止未来新 ADR。文档现已区分当前记录实现与历史提案正文。
- 双语 README、CLI、FFI、导入、兼容性、架构、测试、测试底座与路线图已校准到已实现及未完成接口。已知接口缺口如实保留：本构建中 `RuntimeEngine::explain` 对 full-v2 句柄返回 `UNSUPPORTED_PROFILE_FEATURE`，因此 CLI/控制/FFI explain 只暴露旧版结果，尽管内部存在 plan-aware full-v2 解释器。

### Fixed

- 冻结 `core.info` ABI 基线，避免包版本升级静默改写其历史基线回复；当前版本发现改由 `core.capabilities.version` 提供。不声称重命名了历史旧版能力元数据，也不声称编译后的 `named-tcp-v1` 候选标记已晋升。

### Security

- 显式 full-v2 命名上游路径强制严格 TLS 证书链/主机名校验且无跳过校验开关，拒绝不支持的动作/协议而非静默回退，拒绝运行时 `dns.enable: true`，不可得路由事实失败关闭，并保持离线检查脱敏且有界。这些是有限工程控制，不是审计证据。本条目不公告已修复漏洞或安全通告；不存在独立安全审计、外部认证或生产就绪保证。

## [0.1.0] - 2026-12-23

第一个带标签基线是有限但可运行的回环内核，不是生产就绪通用代理。`v0.1.0` 的内容就是该标签可达文件；之后新增的治理文件（完整许可证、安全政策、本变更日志、CI 与发布检查）不会追溯修改标签。

### Added

- Workspace crate `yone-core`、`yone-runtime`、`yone-ffi` 与仅供开发的 `yone-testkit`，workspace 清单声明 `MIT OR Apache-2.0`。
- `yone-core`：严格解析有限配置子集 `mode`（`rule`/`direct`）、`mixed-port`、回环 `bind-address`、`log-level` 与 `rules`；代理和组声明仅保留名称与类型供诊断。
- `yone-core`：规则 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR` 与 `IP-CIDR6`；IP 规则要求 `no-resolve` 且只匹配 IP 字面量。`rule` 模式下列表须以终结 `MATCH` 结尾；缺少或过早出现 `MATCH` 以及隐式回退 `DIRECT` 都会被拒绝。
- `yone-core`：可执行出站仅 `DIRECT` 与 `REJECT`。选择已声明代理会记录为 `unsupported` 并拒绝，绝不改道 `DIRECT`。
- `yone-runtime`：回环 mixed 监听支持 HTTP `CONNECT`、普通 HTTP `GET`/`HEAD` 转发代理及 SOCKS5 无认证 `CONNECT`，可见连接计数与上/下行字节统计。
- `yone-ffi`：C ABI v1 嵌入边界；`yone-testkit`：确定性、仅供开发使用的测试设施。

### Security

- 本基线不附带安全修复或通告，也不包含或声称独立安全审计、认证或生产就绪保证。报告渠道与范围见 [SECURITY.md](SECURITY.md)。

本发布未实现：随产品交付的 GUI、CLI、系统服务或宿主适配器；生产远端代理协议或认证；UDP、DNS、GEOIP、`RULE-SET`、TUN/VPN、自动热重载或文件监视；控制 REST API；订阅抓取或分享链接导入。后续记录与 ADR 不属于 `v0.1.0`。
