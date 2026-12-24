[English](README.md) | 简体中文

# Yone

Yone 是独立开发的 Rust 原生网络代理内核，目标是通过共享且可测试的核心支持主流平台和多种设备形态。它不是 mihomo 的 Rust 移植版：项目参考公开规范、可观察行为与生态测试向量，进行独立实现。

本 workspace 包含八个 crate、C ABI v1 头文件、本地 `yone` CLI、演示配置、验证脚本和双语文档；不包含 GUI、操作系统 VPN/TUN 服务、移动端适配器或生产部署包。

## 当前状态

本文档基线记录的最新发布为 **v0.2.0（2026-12-23）**，已在私有仓库内完成本地验证。这不是开源公告，也不证明真实远端互通。历史带注释标签 `v0.1.0` 保持不可变，其有限基线仍在下方保留。详见[变更日志](CHANGELOG.zh-CN.md)与[发布政策](.github/RELEASING.md)。

Yone 仍是早期软件。不声称已独立安全审计、取得外部合规认证、保证生产就绪、取得真实远端互通结果或验证移动端/OHOS 真机。测试底座尚未完成。报告与支持边界见 [SECURITY.md](SECURITY.md)，带日期的决定（含被拒绝提案）见 [ADR 索引](docs/zh-CN/adr/index.md)。

## v0.2.0 提供的内容

- **两种显式运行时档案。** 默认旧版档案保留 v0.1 回环引擎，并新增显式启用的明文 `named-tcp-v1` HTTP CONNECT/SOCKS5 上游及成对 `manual-select-v1`。只有显式 `yone-profile: full-v2` 配置才会通过 `RuntimeEngine`、CLI 与 FFI `runtime.create` 选择 `FullEngine`；旧版与 full-v2 配置不会静默互转。
- **有界 full-v2 运行时。** 入站是单个回环 mixed 监听，不允许 LAN 访问：经 TCP 提供 HTTP CONNECT、普通 HTTP GET/HEAD 与 SOCKS5 无认证 CONNECT。动作包括 DIRECT、REJECT、REJECT-DROP 与显式手动选择；不支持的动作或节点绝不回退 DIRECT。不提供 UDP、TUN、自动组选择或其他入站监听器。
- **命名上游。** HTTP CONNECT 可选 Basic 凭据与可选 TLS；SOCKS5 支持无认证或 RFC 1929 凭据及可选 TLS；Shadowsocks 使用 SIP004 AEAD，算法为 `aes-128-gcm`、`aes-256-gcm` 或 `chacha20-ietf-poly1305`；Trojan 为强制 TLS 的 TCP；VLESS 为无 flow 的 v0 TCP，可裸连或 TLS，并可选 WebSocket path。出站 TLS 严格校验证书链与主机名，无跳过校验开关，也不提供逐节点自定义 CA 与系统 CA 的区分配置。TLS 终止于命名上游；这不是目标 TLS 窃听/终止，也不构成生产安全保证。
- **规则与支持限制。** 纯 `full-v2` 核心建模了文档化的规则条件、动作及组/协议声明；只有 `FullEngine` 实际接线的有界子集可执行。求值仍缺少的事实（例如用户/UID、进程信息，或未启用或未提供结果的有界运行时 DNS 所对应的已解析 DNS 地址）若被求值到达，则失败关闭。VMess 仅为配置模型；WireGuard、Hysteria2、TUIC、AnyTLS 不支持。已记录的 v0.2.0 基线不提供自动 url-test、fallback、load-balance、relay、嵌套组执行或多跳；下文单列的尚未发布有界运行时自动组仅为扁平组，也不增加其余能力。
- **本地生命周期与诊断。** `yone` 可执行文件提供版本、帮助、配置检查、预览、脱敏导入检查、前台 `serve`，以及回环控制路由：状态、重载、解释、组与手动选择。两个后端均发布不可变进程内快照，将已接受连接固定于所选快照，并在成功重载后递增配置 generation。监听地址、端口与日志级别保持不可变；没有文件监视、SIGHUP 重载、重新绑定、会话迁移、持久化或远程管理。
- **离线检查。** `yone preview`、`yone import`、FFI `core.preview_config` 与 `core.import_preview` 只检查调用方已提供的有界输入，不创建运行时、不抓取订阅、不写文件、不安装也不应用任何内容。导入检查只返回脱敏元数据，不执行节点，也不是协议支持承诺。
- **治理与发布工程。** 完整 MIT/Apache-2.0 文本、安全与贡献政策、双语变更日志、固定版本只读 CI、仅生成制品的人工发布工作流，以及带自测的离线版本/变更日志检查器。这些门禁本身不会公开仓库或创建发布。

## 已记录 v0.2.0 限制

- **已记录 v0.2.0 基线中的 yone-dns 仍独立。** 该 crate 提供有界 DNS 线格式编解码、缓存/桩解析、fake-IP 分配，以及内置 UDP/TCP/DoT/DoH 客户端传输，DoT/DoH 使用严格 TLS；v0.2.0 未将其接入 `RuntimeEngine`，并会拒绝 `dns.enable: true` 的 full-v2 配置。现在由显式 full-v2 执行、尚未发布的有界子集见下文；系统解析器拦截、防泄漏保证、DNSSEC 与 DoQ 仍不可用。
- **yone-import 仅离线。** 它把已取得的 Clash 代理 YAML、单条分享链接或 URI 列表、Base64/Base64url 包装和 SIP008 JSON 解析为类型化模型，拒绝不安全 TLS 选项并可在收集模式报告逐条错误。能解析某 scheme 不等于能执行该协议。独立 crate 本身绝不抓取、保存、安装、应用或公开渲染凭据，也没有订阅自动更新或二维码摄像头/生成路径；应用已解析导入是另一项尚未发布、由嵌入方显式调用的运行时 API，见下文。
- **受保护上游证据有限。** full-v2 运行时已集成 `yone-transport` 上游路径。本地合成回环运行时检查正向转发明文 HTTP/SOCKS5，并针对测试内合成对端正向转发命名 Shadowsocks（AES-128-GCM 或 AES-256-GCM）与原始明文 TCP 上的 VLESS v0（`tls: false`，无 flow/加密）。加性嵌入 API `FullEngine::with_trust_anchors(config, trust)` 可传入显式 `TrustAnchors` 信任源（由 `yone-runtime` 从 `yone-transport` 重导出），用于 HTTP、SOCKS5、Trojan 与 VLESS TLS 上游的严格证书及主机名校验；`FullEngine::new` 保持内置 WebPKI 默认根。信任锚不能经 YAML、CLI 或 FFI 配置，校验不可关闭。`crates/yone-runtime/tests/full_tls_trust.rs` 的四个通过测试中，三个将仓库测试 CA 显式设为受信源，针对 `127.0.0.1` 上测试内合成 TLS 对端正向覆盖：带 ALPN `http/1.1` 的 HTTP CONNECT、SOCKS5 与 Trojan 认证及载荷中继通过；第四个验证默认 WebPKI 与错误的自定义 CA 拒绝该 TLS HTTP CONNECT 对端且无直连回退。这些测试未正向实测 VLESS over TLS。合成对端不是独立生产实现。不声明公共 WebPKI 下的正向 TLS、VLESS over TLS/WebSocket、运行时 ChaCha 中继或真实远端互操作证据，也不声称完成移动端/OHOS 真机验证。
- **已知接口缺口。** 本构建中 `RuntimeEngine::explain` 对 full-v2 句柄仍返回 `UNSUPPORTED_PROFILE_FEATURE`。因此 CLI 离线 `explain`、控制路由 `GET /v1/explain` 与 FFI `runtime.explain` 仍只暴露旧版解释；内部 plan-aware full-v2 解释器尚未通过公开入口接线。这不影响已接受的重载、状态或手动选择操作。
- **其他非目标。** 不提供 GUI、系统代理接管、TUN/VPN 服务、UDP/QUIC 中继、TLS 服务器入站、VMess 执行、REALITY、VLESS 加密/flow、gRPC/H2、复用、provider 下载、运行时 rule/proxy provider、SIGHUP/文件监视、认证控制面、远程管理或多跳路由。已记录的 v0.2.0 基线也没有自动健康探测/故障转移/负载均衡。下文单列的尚未发布有界自动组只为直接声明命名成员的扁平组增加基于观测到的本地 HTTP(S) 健康状态的选择；它们不是更广健康策略或生产监控。运行时绝不暗示生产加固、审计或认证。

## 尚未发布：有界运行时 DNS 解析（不在 v0.2.0 中）

- **执行范围。** 尚未发布的显式 full-v2 在 `dns.enable: true` 时通过 `yone-dns` 执行有界子集：经 UDP、TCP 或 DoT 访问数字 IP 名称服务器（DoT `server_name` 必须等于该 IP 字面量），以及URL 主机为 IP 字面量的 DoH；纯精确 ASCII `nameserver-policy` 模式与精确 `hosts` 条目；`dns.cache`（解析器 `cache_enabled`）与 `ipv6`。不提供系统 DNS、bootstrap、fallback、`respect-rules`、`fake-ip`、`redir-host`、DNS 入站监听器、DoQ 或 DNSSEC。不支持的 DNS 字段在启动与重载时被原子拒绝。内置 DoT/DoH 使用严格 WebPKI TLS。加性、仅嵌入使用的 `FullEngine::with_dns_transport(config, trust, dns_transport)` 可注入传输；它不是 YAML、CLI、FFI 或控制面设置，目标仍来自经校验的已发布 YAML。
- **解析与发布。** 只有求值需要 `resolved_ips` 的规则或最终 `DIRECT` 域时才查询 DNS。`DIRECT` 用请求端口直接拨返回的数字 IP，不重新解析；命名上游保留原域名，`no-resolve` 保持仅字面量。NXDOMAIN、SERVFAIL、超时、空结果或其他失败均失败关闭，无系统解析器或 `DIRECT` 回退。解析器与缓存属于已发布 generation：成功重载、重启及应用导入从新快照重建；停止与启动失败清空；重载被拒时保留先前快照、解析器与缓存。导入发布仍是原子的。
- **有限证据。** `crates/yone-runtime/tests/runtime_dns.rs` 的十一个测试使用本地 `127.0.0.1` 合成 UDP/TCP DNS 服务器与回显对端；十个覆盖运行时解析、失败、缓存、不支持字段与注入传输，一个覆盖应用导入后重建解析器；在适用处正向转发 HTTP CONNECT、SOCKS5 与普通 HTTP GET/HEAD。这不是真实 DoT/DoH、真实递归服务、公共网络互操作、独立生产实现或 DNS 防泄漏保证。

## 尚未发布：运行时导入应用（不在 v0.2.0 中）

- **显式嵌入 API。** 尚未发布的加性、仅嵌入使用的 Rust API `FullEngine::apply_import(&self, baseline_yaml: &str, input: &[u8], options: ImportOptions, collision_policy: ImportCollisionPolicy) -> Result<ImportApplyReceipt, RuntimeError>` 将调用方已取得的有限导入字节离线在内存中应用到运行中、显式启用的 `full-v2` 引擎。`baseline_yaml` 必须等于引擎当前已发布的语义配置快照；无效、旧版及与快照漂移的 baseline 都在发布前被拒绝（`IMPORT_BASELINE_INVALID`、`IMPORT_BASELINE_REQUIRES_FULL_V2`、`IMPORT_BASELINE_DRIFT`）。该 API 不能经 YAML、CLI、FFI 或控制面使用；它不抓取或下载输入、不写盘、不持久化订阅、不迁移旧配置、不自动创建组、不启用已停止的引擎，也不让不受支持的已解析方案变得可执行。
- **原子发布与保留状态。** 默认的严格条目处理（`ImportOptions::strict()`）遇任一被拒输入条目即拒绝整批；显式收集模式（`ImportOptions::collect()`）保留有效条目并记录被拒计数。条目筛选后，每个待导入候选仍必须使用受支持的运行时选项且自身可执行，否则无论哪种条目策略都整批原子拒绝。回执仅为脱敏计数/格式元数据，不含名称、凭据、端点或配置文本。已有手动选择和全部非 proxy 策略均被保留；会使已有手动选择失效的候选会被原子拒绝。默认（`ImportCollisionPolicy::Reject`）下，同名 proxy 或 group 使整批拒绝；显式 `Replace` 只替换同名 proxy，绝不替换 group。候选必须位于已记录运行时子集内且可执行，并通过既有信任校验。成功只发布一个 generation（`generation = previous_generation + 1`）；任何失败均保持已发布快照不变。已接受会话继续固定于旧快照，新会话使用新快照。
- **有限实测证据。** `crates/yone-runtime/tests/import_apply.rs` 的五个测试覆盖原子拒绝、脱敏计数，以及使用真实回环 HTTP CONNECT 流量、合成上游对端与凭据的显式替换集成。该流程中已固定的旧会话继续使用旧合成上游凭据，新会话使用新凭据到达新的合成上游并收到回显。只有 HTTP CONNECT 在成功导入流量的测试中获实测；其他支持协议共用运行时路径，但未逐一实测成功导入流量。该 API 不是完整用户导入生命周期，也不是生产就绪声明或不受支持方案的证据。

## 尚未发布：有界运行时自动组（不在 v0.2.0 中）

- **执行范围。** 在 v0.2.0 之后，尚未发布的显式 `full-v2` 运行时支持扁平自动 `url-test`、`fallback` 与 `load-balance` 组，其成员必须是直接声明的可执行命名节点。健康配置必填；懒惰探测、非零容差、嵌套成员及不受支持的健康/运行时要求会在启动、重载或应用导入时整份原子拒绝。不新增入站、协议、中继或多跳支持；现有 CLI、FFI 与控制接口不能配置自动探测。
- **健康与选择。** 每个已发布 generation 拥有独立观测健康状态：并发 HTTP(S) `GET` 探测仅在收到 2xx 时将成员标为存活。`latency_ms` 是整个探测的实际耗时；探测使用 `NoopMeter`，不计入客户端请求或流量。`url-test` 选择存活成员中延迟最低者（平局按声明顺序），`fallback` 选择首个存活成员，`load-balance` 在存活成员间按每会话尝试轮询并为新 generation 重置。完整一轮提交前或无存活成员时以 `NO_AVAILABLE_PROXY` 失败关闭；绝不回退 `DIRECT`，选定后拨号/中继失败也不尝试其他成员。HTTPS 探测通过同一已配置信任源严格校验证书与主机名；默认 WebPKI 或错误 CA 使成员保持不存活且无直连回退。
- **发布与诊断。** `FullEngine::health() -> FullHealthSnapshot` 只读已发布 generation 的观测，不触发探测，也不暴露 URL、请求头或凭据。成功重载、重启或应用导入为新 generation 替换观测、取消旧探测，并把已接受会话固定到旧快照及旧健康状态；迟到的旧 generation 结果不能提交。重载失败保留旧观测；停止取消未完成探测，重启从尚未观测开始。
- **有限实测。** `crates/yone-runtime/tests/full_auto_groups.rs` 的十一个测试使用本地 `127.0.0.1` 合成对端，覆盖实测延迟变化与切换、下一轮故障恢复、非 2xx/重定向/畸形/超时失败、HTTPS 严格 TLS 失败、经命名 TLS HTTP 与 SOCKS5 上游的真实回显流量、重载固定、取消、重启及不支持形态的拒绝。HTTPS 正向覆盖仅显式信任仓库测试 CA。这不是公共 WebPKI、真实远端、全协议或独立审计结果。

## 尚未发布：显式旧配置迁移（不在 v0.2.0 中）

- **显式离线 API。** 加性 Rust 函数 `migrate_legacy_config(source: &str) -> Result<FullEngine, RuntimeError>`（默认 WebPKI 信任锚）与 `migrate_legacy_config_with_trust_anchors(source: &str, trust: TrustAnchors) -> Result<FullEngine, RuntimeError>` 在内存中离线显式转换已提供的旧配置。只接受 rule 模式的 `s5-outbound: named-tcp-v1` 输入：直接明文 HTTP CONNECT/SOCKS5 上游、候选全为直接节点的扁平手动 `select` 组，以及可无损表达的规则。启动、重载或导入都不会自动迁移；没有 YAML 开关、CLI、FFI 或控制面入口暴露迁移。
- **固定选择与失败关闭。** 成功返回停在 generation 1 的 `FullEngine`，固定保留原始手动选择（包括非首位的选中成员）；调用方仍须显式启动。返回前用所选信任锚完成运行时可执行性校验。不支持的配置档、声明、被忽略段、旧版 IPv6 模式、嵌套组、不可表达规则、无效凭据或不可用选择均以稳定 `LEGACY_*` 错误码（并保留旧校验码）拒绝整份输入，绝不部分转换或语义降级。核心类型 `LegacyV2Migration` 的 Debug 输出及迁移错误均脱敏，不泄露源配置或凭据。
- **有限实测。** 三个 `yone-core` 测试与两个 `yone-runtime` 测试覆盖转换、稳定脱敏与拒绝。运行时集成通过明文认证 HTTP CONNECT（RFC 7617 Basic）与 SOCKS5（RFC 1929）上游真实回环合成对端正向转发流量，包括手动切换、既有会话固定、字面 IP `DIRECT` 与 `REJECT`；其他支持协议未逐一迁移并实测流量。这不是普遍旧版兼容、真实远端互操作、审计或发布。

## 历史已发布 v0.1.0 基线

带注释标签 `v0.1.0` 指向冻结于该标签的有限但可运行的回环内核。之后新增的治理文件、许可证、CI 与发布检查不会追溯改变它。其 workspace 有四个 crate：`yone-core`、`yone-runtime`、`yone-ffi` 与仅供开发使用的 `yone-testkit`。它提供有限 rule/direct 子集的严格解析；DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD 与带显式 no-resolve 的字面量 IP-CIDR/IP-CIDR6 规则；终结 MATCH；仅 DIRECT/REJECT 的回环 mixed HTTP/SOCKS5；以及 C ABI v1。该标签没有发布 CLI、命名代理执行、远端协议、UDP、DNS 策略、热重载或控制 API。精确历史记录见带日期的[变更日志](CHANGELOG.zh-CN.md)。

## 仓库布局

| 路径 | 内容 |
| --- | --- |
| `crates/` | 八个 workspace crate：core、runtime、FFI、testkit、CLI、DNS、import 与 transport。 |
| [`configs/demo.yaml`](configs/demo.yaml) | 合成旧版回环演示配置；无真实节点或凭据。 |
| `scripts/` | 格式、文档、工具链、发布政策与本地校验工具。 |
| `.github/` | 固定版本只读 CI、人工触发且只生成制品的发布草案工作流，以及[发布政策](.github/RELEASING.md)。 |
| `docs/en/` | 权威英文技术文档。 |
| `docs/zh-CN/` | 官方简体中文译本。 |
| [`LICENSE-MIT`](LICENSE-MIT)、[`LICENSE-APACHE`](LICENSE-APACHE) | workspace `MIT OR Apache-2.0` 声明的完整许可证文本。 |

## 构建与验证

在仓库根目录运行命令。构建与测试需要 Cargo 和 Rust 1.88 或更高版本（edition 2021），见 `Cargo.toml`。声明的 MSRV 是 Rust 1.88。一份有界本地执行记录针对 `main@93ab99ae89f527749d1126a4d2bebbab6bc4a460`（2026-12-24）上的精确 Rust/Cargo 1.88.0（`aarch64-apple-darwin`）报告：`cargo check --workspace --locked --offline`、`cargo fmt --all -- --check` 与 `cargo test --workspace --locked --offline` 通过，92 个非文档测试 harness（含三个零测试库 harness）与八个无测试的 doctest harness 合计 567 通过、0 失败、0 忽略。这只是该提交在 minimal profile 加 rustfmt 下 check/test/fmt 的有界记录，不是对 1.88 全工具链、Clippy、C FFI 或发布脚本的穷尽验证；普通宿主的 Rust 门禁仍为 Rust 1.95，记录的宿主使用 rustc/cargo 1.95.0。CI 定义另设精确 1.88 的 msrv job 与固定版本 cargo-audit job，此处不声称它们已在远端运行。入库的 2026-12-24 本地 Q0 证据记录 16 个已执行门禁全部通过，但 10 条静态非声明仍未验证，因此顶层状态仍为 incomplete，Q0 尚未退出。其原始源码生产行覆盖为 76.08%（19558/25706；包含内联测试；每文件取单测试可执行视图并集下界，丢弃 53 份子进程 profile，无分支计数），并从 305 项测试基线杀死了 51/51 个选定变异体。这些是带日期的本地观察，不是阈值、仅生产覆盖、全程序变异证明或远端 CI 结果。标准库发布检查器要求 Python 3.9 或更高版本。只使用实际安装的工具，不假定未安装的可选 linter 可用。

```bash
cargo fmt --all -- --check
cargo test --workspace --locked
bash scripts/check-docs.sh
python3 scripts/check_toolchain.py
python3 scripts/check_release.py --tag v0.2.0
python3 scripts/test_check_release.py
bash scripts/check.sh
```

直接命令分别覆盖格式、测试、文档检查、工具链声明校验与发布一致性。`bash scripts/check-docs.sh` 只核对双语结构、标识符、链接、仓库路径与围栏，不证明语义真伪或翻译质量。`scripts/check.sh` 组合 rustfmt、工具链声明、严格 Clippy 与锁定 workspace 测试；替换共享 `CARGO_TARGET_DIR` 前先查看脚本。离线发布检查器核对 workspace/crate 版本、`Cargo.lock`、变更日志结构与版本匹配、规范标签以及治理文件存在性；它不证明语义兼容，也不发布任何内容。CI 以固定版本 action 运行只读校验门禁。由所有者控制的步骤见[发布政策](.github/RELEASING.md)。

## 文档

- [架构](docs/zh-CN/architecture.md)、[兼容性](docs/zh-CN/compatibility.md)与[测试标准](docs/zh-CN/testing.md)区分已实现边界、目标设计与证据要求。
- [CLI 参考](docs/zh-CN/cli.md)、[FFI 契约](docs/zh-CN/ffi.md)与[导入基线](docs/zh-CN/import.md)描述接口与限制。
- [ADR 索引](docs/zh-CN/adr/index.md)是决定状态的权威清单。[路线图](docs/zh-CN/roadmap.md)记录已交付阶段与剩余缺口。
- [变更日志](CHANGELOG.zh-CN.md)记录带日期的发布；[贡献指南](CONTRIBUTING.zh-CN.md)说明变更、测试与报告。

## 许可证与独立性

workspace 清单声明 `MIT OR Apache-2.0`；完整文本在 [`LICENSE-MIT`](LICENSE-MIT) 与 [`LICENSE-APACHE`](LICENSE-APACHE)。详见 [CONTRIBUTING.md](CONTRIBUTING.md) 与 [CONTRIBUTING.zh-CN.md](CONTRIBUTING.zh-CN.md)。除非另有明确说明，有意提交纳入的贡献按双许可证提供；只提交你有权许可的作品并记录第三方声明。公开分发前的商标清理仍由所有者决定。

Yone 为独立实现，不包含 mihomo 或 Clash 源代码。研究公开行为、规范与测试向量不授予第三方商标权利或冲突许可证下的权利。本文件不声称已完成商标检索或正式法律认证。
