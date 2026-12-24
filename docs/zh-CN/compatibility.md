[English](../en/compatibility.md) | 简体中文

# Yone 兼容性与协议支持基线 v1.0

| 项目 | 内容 |
| --- | --- |
| 状态 | v1.0，2026-12-21 制定为范围和验收基线；2026-12-24 按 v0.2.0 本地文档基线、其记录的实现边界及有界本地 Q0 证据校准。它不是已交付功能清单、公开发布通知或新的验证报告。记录的普通宿主使用 rustc/cargo 1.95.0；已记录一次有界本地执行，使用精确 Rust/Cargo 1.88.0，位于 `main@93ab99ae89f527749d1126a4d2bebbab6bc4a460`（567 通过、0 失败、0 忽略），这不是全工具链验证，也不替代普通宿主 Rust 1.95 门禁；CI 定义另设精确 1.88 的 msrv job 与固定版本 cargo-audit job，不声称远端运行。尚未发布的有界运行时 DNS、扁平自动组与显式旧配置迁移见 6.3–6.5 节。 |
| 权威范围 | 兼容声明口径、协议/传输目录、分批范围、配置/规则/组/DNS 目标、新增与退役流程 |
| 不做的事 | 不替代[架构不变量](architecture.md)、[测试门禁](testing.md)、[Q0 蓝图](test-foundation.md)、[导入基线](import.md)或当前代码与实测记录 |
| 命名参照 | 固定版本的 [mihomo 官方元文档](https://github.com/MetaCubeX/meta-docs/tree/0ec4dad4496d905b42db3794c49b2ce690a13a5b)，用于查漏和核对名称；不是实现来源，也不表示与任一 mihomo 发行版行为等价 |

「必须/不得」是立项约束；**B1–B4 是交付依赖顺序，不是日期承诺**。表中「计划」不表示代码已存在。仓库内记录的唯一标签是历史 `v0.1.0`；v0.2.0 是私有仓库中本地验证的带日期 workspace 基线，不表示已经创建新标签或发布。第 2 节说明实际有界支持；目录目标不是普遍支持。只有完整合格证据齐全的能力才可以标记「已实测」；不声称笼统兼容。

## 1. 兼容声明口径

Yone 接受 Clash/mihomo 风格配置作为长期迁移入口，但把兼容分成四个独立声明；完成一个不等于完成另外三个。用户通过粘贴、文件、剪贴板、分享、二维码或订阅链接带入配置的渠道与格式，另按[配置导入与格式兼容基线](import.md)验收；能识别文本不等于具备协议或策略能力。

| 维度 | 成立的含义 | 成立所需证据 | 不自动包含 |
| --- | --- | --- | --- |
| 配置兼容 | 能按明示 profile 读取、规范化和校验配置 | 正反样例、边界/畸形输入、诊断位置与能力检查 | 流量能走该协议、所有参照字段都生效 |
| 策略兼容 | 规则、解析路径、组选择、重载等语义在声明范围内一致 | 固定参照版本的黑盒差分、确定期望与差异处置 | 配置格式解析成功、任意脚本/未文档化行为一致 |
| 线协议互通 | 指定协议模式/传输在真实网络两端互通 | 公开规范/标准向量、至少一个独立实现作对端、双向载荷与失败用例 | 支持该协议所有历史版本、所有传输组合或同等性能 |
| 宿主可用 | 某 OS/设备能通过真实系统接入并安全停止 | 对应真机/真系统 T7/T8 证据 | 编译成功、模拟器或其他平台经验可替代 |

- **禁止以偏概全**：不得作出「全兼容 mihomo」「完全等价」「支持某协议」等笼统声明而不写明模式、方向和已验证版本。发布、UI 与 README 必须使用「已验证」「当前切片」「规划」三类文字；路线批次不等于已有能力。
- **先识别，再校验，再启用**：配置可解析不等于可运行。启用前，Yone 必须验证所有影响路由、解析、认证、传输、系统接管或安全默认值的字段。任一必需能力不受支持时，Yone 必须明确失败，不得把目标当作 DIRECT、跳过规则或默认关闭校验。
- **兼容不等于复刻缺陷或内部实现**：Yone 不承诺相同日志文案、内存布局、错误内部细节、脚本运行时或性能跑分。参照实现的明显漏洞或不安全默认不得继承为产品默认；需要放行时，只能由显式配置承担风险，不得静默降级。
- **适用规则的表述不越界**：mihomo 的规则、组、DNS、嗅探/假 IP、平台接入和控制接口按类别逐类登记。本文列出的类别构成已知全量目录；这不等于已为所有字段或组合编写验收向量。新增项按第 8 节扩展，已在目录中的 B3/B4 项不因尚未施工而消失。

## 2. 当前记录边界（v0.2.0 本地基线与历史 v0.1.0 标签）

**记录边界（2026-12-24）。** 本基线记录的最新发布版本为 **v0.2.0（2026-12-23）**，即 workspace 包版本，在此私有仓库内本地验证。创建标签、发布产物或公开源码仍由所有者另行决定；本文不声称其中任一项已经发生。带签名注释标签 `v0.1.0` 仍是历史冻结的有限回环基线。声明的 MSRV 是 Rust 1.88。2026-12-24，一份有界本地执行在 `main@93ab99ae89f527749d1126a4d2bebbab6bc4a460` 上使用精确 Rust/Cargo 1.88.0（`aarch64-apple-darwin`），报告 `cargo check --workspace --locked --offline`、`cargo test --workspace --locked --offline` 与 `cargo fmt --all -- --check` 通过（92 个非文档测试 harness 与八个空 doctest harness 合计 567 通过、0 失败、0 忽略）。该执行使用隔离 rustup 工具链，minimal profile 加 rustfmt；它不是对 1.88 工具链的穷尽验证，也不替代普通宿主 Rust 1.95 门禁；CI 定义另设精确 1.88 的 msrv job 与固定版本 cargo-audit job，不声称远端运行。在已记录的 v0.2.0 基线之外，尚未发布的显式 full-v2 路径还执行 6.4 节的有界运行时 DNS 子集与 6.3 节的扁平自动组子集；显式离线旧配置迁移只接受 6.5 节的有界规则模式 `named-tcp-v1` 输入。这些增量不是新发布、更广兼容或生产就绪证据。较早入库的 1.85 实跑是历史而非当前最低版本证据。本文不声称真实远端互操作或移动端/OHOS 真机结果。入库本地 Q0 证据报告记录 16 个已执行门禁全部通过，但 10 条静态非声明仍未验证，顶层状态仍为 incomplete。其原始源码覆盖基线（每文件取单测试可执行视图并集下界的口径下生产行覆盖 76.08%；包含内联测试，丢弃 53 份子进程 profile，分支计数不可用）与选定变异冒烟（305 项测试基线上 51/51 杀死）是带日期的本地证据，不是阈值通过或仅生产覆盖。Q0 仍为 incomplete，尚未退出。[ADR 索引](adr/index.md)是权威：ADR-0018–0021 作为提议变更被拒绝；ADR-0022–0035 仅在各自记录的有界范围内接受。接受不是生产就绪、安全审计或外部认证声明。

| 领域 | 当前记录状态（2026-12-24） | 不作声明 |
| --- | --- | --- |
| 历史发布标签 `v0.1.0` | 带签名注释标签覆盖四个 crate：严格 YAML/规则子集与有限回环转发。其已打标签内容（包括不含后续治理文件）不受后来工作影响。 | 后来能力或治理文件不追溯纳入该标签；它不是通用或生产就绪代理。 |
| 默认旧运行时 | 所有未显式选择 full-v2 配置档的配置仍以它为默认。保留 v0.1 回环引擎与显式精确明文 `s5-outbound: named-tcp-v1` HTTP CONNECT/SOCKS5 上游、成对 `s5-select: manual-select-v1` 确定性单端点选择、计数/统计、观测销毁与进程内原子 `Engine::reload_config`。绑定地址、端口和日志级别不可变。已编译旧 FFI 发现标记保持 `candidate: true, accepted: false`。 | 不是运行时加密上游，也不含自动健康检查、故障切换、负载均衡或回退。无文件监视/SIGHUP、重新绑定、会话迁移、持久化或远程管理。 |
| 显式 full-v2 运行时 | 只有 `yone-profile: full-v2` 才经 `RuntimeEngine`、CLI 与 FFI `runtime.create` 选择 `FullEngine`。一个不允许 LAN 访问的回环 mixed 入站：TCP HTTP CONNECT、普通 HTTP GET/HEAD 与 SOCKS5 无认证 CONNECT。有界可执行规则/动作包括 DIRECT、REJECT、REJECT-DROP 与手动 `select`。命名 HTTP CONNECT（可选 Basic 凭据/TLS）、SOCKS5（无认证或 RFC1929 凭据/可选 TLS）、Shadowsocks SIP004 AEAD（AES-128-GCM、AES-256-GCM、ChaCha20-IETF-Poly1305）、强制 TLS 的 Trojan，以及无 flow/加密的 VLESS v0（原始 TCP，或带可选 WebSocket path 的 TLS）使用严格出站 TLS 证书链与主机名校验。`FullEngine::new` 使用内置 WebPKI 根；加性、仅嵌入使用的 `FullEngine::with_trust_anchors(config, trust)` 接受显式 `TrustAnchors` 信任源（由 `yone-runtime` 从 `yone-transport` 重导出）用于这些严格校验。该信任源不能经 YAML、CLI 或 FFI 配置，证书及主机名校验仍为强制。尚未发布的显式 full-v2 在 `dns.enable: true` 时可执行 6.4 节的有界运行时 DNS 子集。纯模型、声明支持或不可用运行时事实绝不授权静默回退。 | 不是生产加固，也不提供真实远端互操作证据。有界运行时回环检查正向转发明文上游，并针对测试内合成对端正向转发使用 AES-128-GCM 或 AES-256-GCM 的 Shadowsocks。`crates/yone-runtime/tests/full_tls_trust.rs` 的四个通过测试中，三个将仓库测试 CA 作为显式受信任的自定义信任锚，针对 `127.0.0.1` 上的本地合成 TLS 上游正向覆盖：带 ALPN `http/1.1` 的 HTTP CONNECT、SOCKS5，以及带载荷中继的 Trojan 认证均通过；第四个验证默认 WebPKI 与错误的自定义 CA 拒绝该 TLS HTTP CONNECT 对端且无直连回退。VLESS 仅在原始明文 TCP（`tls: false`、无 flow）上正向覆盖；这些测试未正向实测 VLESS over TLS。这些辅助对端不是独立生产实现；不建立公共 WebPKI 下的正向 TLS、VLESS over TLS/WebSocket、运行时 ChaCha 中继或真实远端互操作。无 UDP/QUIC/TUN、LAN 或 TLS 入站、VMess 执行、REALITY、VLESS 加密/flow、gRPC/H2、复用、中继/嵌套/多跳、YAML/CLI/FFI 自定义 CA 控制、跳过校验开关或普遍兼容。已记录的 v0.2.0 边界没有自动组；在其之后，尚未发布的运行时增量仅限有界 DNS（6.4 节）与直接声明可执行命名成员、基于观测 HTTP(S) 健康的扁平自动 `url-test`/`fallback`/`load-balance` 组（6.3 节）。HTTPS 健康探测采用相同严格校验与信任锚；不由此得出公共 WebPKI、真实远端、全协议或独立审计证据。显式旧配置迁移（6.5 节）是独立的有限离线转换，并非普遍旧版兼容。 |
| 本地 CLI、控制与 FFI | v0.2.0 `yone` 提供版本/帮助、离线 `check`/`validate`、`explain`、有界 `preview`/`import`，以及前台回环 `serve`；配置令牌保护控制时提供 status/reload/explain/groups/select 路由。离线 FFI `core.preview_config`/`core.import_preview` 与 CLI preview/import 不改变运行时注册表或配置，不抓取/写入/应用。加性 FFI 运行时操作覆盖 reload、groups 与手动选择；`core.capabilities` 报告当前包版本与有界功能声明，而 `core.info` 保持历史冻结。 | 已知缺口：full-v2 `RuntimeEngine::explain` 返回 `UNSUPPORTED_PROFILE_FEATURE`，所以 CLI/控制/FFI explain 只暴露旧版决策。无 GUI、守护进程、mihomo REST/WebSocket 适配器、远程管理或认证级控制服务。脱敏是响应契约，不是独立审计。 |
| 有界运行时 `yone-dns` 路径（尚未发布） | `yone-dns` crate 提供 DNS 线格式编解码、缓存/桩解析器、策略、TTL/负缓存/合并查询、fake-IP 分配器及内置 UDP/TCP/DoT/DoH 客户端传输；DoT/DoH 使用严格 WebPKI TLS。尚未发布的显式 full-v2 在 `dns.enable: true` 时只执行受限子集：经 UDP/TCP/DoT 访问数字 IP 名称服务器（DoT `server_name` 必须等于该 IP 字面量）、URL 主机为 IP 字面量的 DoH、纯精确 ASCII `nameserver-policy` 模式与精确 `hosts`、`dns.cache`（解析器 `cache_enabled`）与 `ipv6`（缓存为 false 时绕过缓存，IPv6 为 false 时过滤 AAAA）。加性、仅嵌入使用的 `FullEngine::with_dns_transport(config, trust, dns_transport)` 可注入传输，不是 YAML/CLI/FFI/控制面设置。只有需要 `resolved_ips` 的规则或最终 `DIRECT` 域才查询 DNS；命名上游保留域名，失败时失败关闭且无系统解析器或 `DIRECT` 回退。解析器/缓存按 generation 发布：成功重载/重启/应用导入时重建，停止/启动失败时清空，重载被拒时随旧快照保留。不支持的 DNS 字段在启动/重载时原子拒绝。 | 不是 DNS 入站/拦截服务；不提供系统 DNS、bootstrap、fallback、`respect-rules`、fake-IP、`redir-host`、DoQ 或 DNSSEC，也不保证 DNS 防泄漏。无真实 DoT/DoH 正向或公共网络证据，仅有本地合成 UDP/TCP/回环测试。crate 中更广的策略/传输并非全部在运行时启用。 |
| 独立 `yone-import` 库 | 纯离线有界解析已取得的 Clash 代理 YAML、明文分享 URI 列表或单链接、Base64/Base64url 包装与 SIP008 JSON 为类型化模型。默认严格校验整份输入，或收集错误；拒绝不安全的 allowInsecure/跳过证书校验形式。CLI 与 FFI 的导入检查表面只暴露完整脱敏元数据。显式 Rust 模型导出可能含秘密；检查绝不包含。 | 解析某方案不是执行、拨号、运行时支持或保存。独立 crate 绝不拨号、启用、保存或应用；不提供网络/文件输入取得、订阅下载/保存/自动更新、二维码相机/生成或安装。另有未发布的加性、仅嵌入使用的 `FullEngine::apply_import(...)`，可在运行中的显式 full-v2 引擎内离线在内存中显式应用已取得的有限导入字节，但仅限可执行运行时子集；它不是 CLI/FFI 功能，也不使任意已解析方案可执行。 |
| `yone-transport` 与集成边界 | 经显式连接器 API 提供严格 TLS（证书链/主机名校验）、RFC6455 WebSocket/WSS 字节流、Shadowsocks SIP004 AEAD、调用方 TLS 之上的 Trojan 握手与 VLESS v0 原始 TCP 头/客户端原语。有界 full-v2 命名上游路径消费这些原语。加性、仅嵌入使用的 `FullEngine::with_trust_anchors(config, trust)` 将显式 `TrustAnchors` 信任源传入这些严格 TLS 路径；它不是 YAML、CLI 或 FFI 配置。 | 有界本地运行时回环检查正向转发明文 HTTP/SOCKS5，并针对测试内合成对端正向转发命名 Shadowsocks（AES-128-GCM 或 AES-256-GCM）与原始明文 TCP 上的 VLESS v0（`tls: false`、无 flow）。`crates/yone-runtime/tests/full_tls_trust.rs` 的四个通过测试中，三个通过加性、仅嵌入使用的信任锚 API 显式信任仓库测试 CA，正向覆盖本地合成 TLS 上游：带 ALPN `http/1.1` 的 HTTP CONNECT、SOCKS5 与 Trojan；第四个验证默认 WebPKI 与错误的自定义 CA 拒绝该 TLS HTTP CONNECT 对端且无直连回退。VLESS over TLS 未获正向实测。这些辅助对端不是独立生产实现；不建立公共 WebPKI 下的正向 TLS、VLESS over TLS/WebSocket、运行时 ChaCha 中继或真实远端互操作。无 REALITY、Vision/VLESS 加密/flow、UDP/QUIC、服务端监听、TLS 入站、旧 SS 流密码、WS 扩展/子协议、复用、VMess 执行或 YAML/CLI/FFI 自定义 CA/跳过校验开关。 |
| 显式启用的纯 `full-v2` 核心模块 | 纯类型化模型、解析/校验、规则、动作、组、DNS/provider 声明、有界旧版到 full-v2 转换与本地测试；无 I/O。运行时只消费有文档的有界可执行子集；不支持或仍属 Proposed 的能力、不可用事实与仅声明的 VMess 等协议不执行，也不授权回退。 | 模型接受不是运行时支持。尚未发布的增量仅限于有界运行时 DNS（6.4 节）、扁平运行时自动组（6.3 节）与显式离线旧配置迁移（6.5 节）；不由此得出更广的运行时 DNS 策略、provider 下载/执行、普遍自动组策略、中继/嵌套/多跳或全目录兼容。除非显式选择 full-v2 或调用显式迁移 API，默认旧边界不变。 |

**已发布标签内容。** `v0.1.0` 基线比未发布 workspace 更窄。以下记录子集是历史发布范围，不是对全部后来工作的声明：

| 配置/行为 | 记录的 v0.1 状态 | 边界 |
| --- | --- | --- |
| 配置子集 | 严格单文件 YAML：`mode`（`rule`/`direct`）、数字 `mixed-port`、回环 `bind-address`、`log-level` 与 `rules`，并带已记录默认值；`proxies` 与 `proxy-groups` 仅用于声明诊断。 | 畸形、不安全或不支持的激活字段被拒绝，不静默当作可执行。 |
| 规则 | `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR` 与 `IP-CIDR6`；IP 规则要求字面量 `no-resolve`。`rule` 列表必须以终结 `MATCH` 结束。 | 缺少或过早 `MATCH` 及隐式 `DIRECT` 回退都被拒绝。不是完整 mihomo 规则兼容。 |
| 出站选择 | 只有 `DIRECT` 与 `REJECT` 可执行。 | 选择已声明远端代理会报告不支持并拒绝，绝不改道 `DIRECT`；该基线不交付远端代理、命名组、健康检查或故障切换。 |
| 入站 | 回环 `mixed` 监听：HTTP `CONNECT`、一次转发且仅回传响应的普通 HTTP `GET`/`HEAD`、SOCKS5 无认证 `CONNECT`，带连接/字节计数。 | 不声称 UDP ASSOCIATE、认证、TUN/透明捕获或非回环暴露。 |
| 控制与观测 | 进程内 C ABI v1/JSON 运行时与仅开发用 testkit，用于本地证据。 | 不交付 GUI、OS 服务、外部控制 API 或宿主适配器；外部历史宿主检查不是当前仓库验证。 |

**证据与实现限制。** 上面的历史标签表及 v0.2.0 本地检查不是新的聚合总数或独立远端对端矩阵。独立库与集成运行时测试均使用本地合成对端；附限制的已接受 ADR 不会把被拒提议（ADR-0018–0021）变成支持。尚需的证据见[测试工程标准](testing.md)、[测试底座蓝图](test-foundation.md)与[导入基线](import.md)。

## 3. 远端出站协议目录

先冻结的方向是「出站客户端连接节点」；入站服务端另列。类型名按命名参照的 `type` 值识别；每个类型的 profile 必须列清版本、模式、地址族、认证、流/UDP、传输与安全组合。**协议名出现在表里，不表示任意传输都可与之任意拼接**；未列入已验证 profile 的组合必须在编译或能力检查时拒绝。

| ID | 协议 / 类型名 | 主线验收范围（先做这些，全部计划） | 批次 |
| --- | --- | --- | --- |
| Y-P01 | HTTP / `http` | 上游 HTTP CONNECT、Basic 等代理认证、上游 TLS；目标域名透传；无 UDP | B1 |
| Y-P02 | SOCKS5 / `socks5` | 无认证与用户名密码认证；CONNECT；UDP ASSOCIATE；IPv4、IPv6 与域名目标；远端解析与错误映射 | B1 |
| Y-P03 | Shadowsocks / `ss` | 现代 AEAD 及 2022 系列；TCP/UDP；SIP002 与官方规格；旧流密码算法只作显式迁移项 | B1 |
| Y-P04 | VMess / `vmess` | 现代 AEAD 身份/载荷；TCP 与主流流式传输；UDP over stream；旧 `alterId`/MD5 迁移兼容单列 B3，不用于新配置默认 | B1 |
| Y-P05 | VLESS / `vless` | 身份校验；TLS/REALITY；Vision 流控；TCP/UDP over stream 及对应受支持传输；不自行设计加密算法 | B1 |
| Y-P06 | Trojan / `trojan` | TLS 节点；认证；TCP 与 UDP 语义；TLS 可见传输；默认证书/SNI 校验与显式覆盖分离 | B1 |
| Y-P07 | WireGuard / `wireguard` | 标准握手、密钥、PSK、允许地址、双栈与保活；通过受策略约束的网络接口转发；不自写密码学 | B2 |
| Y-P08 | Hysteria2 / `hysteria2` | QUIC 认证；双向流；UDP 转发；证书校验；带宽控制；Salamander 混淆；端口跳跃；Realm 等扩展单列，不默认继承 | B2 |
| Y-P09 | TUIC / `tuic` | v5 为基线：QUIC；Token 或 UUID+密码身份；TCP/UDP relay；流复用；取消与限额；v4 兼容单列 | B2 |
| Y-P10 | AnyTLS / `anytls` | TLS、认证、TCP/UDP、会话复用与填充策略的互通；不把参照实现的偶然行为当作规范 | B2 |
| Y-P11 | Hysteria（v1） / `hysteria` | 历史节点迁移；认证、QUIC、代理/UDP 模式及配置字段按固定规范验收 | B3 |
| Y-P12 | TUIC v4 / `tuic` | 历史 v4 节点迁移；与 v5 分开声明，v5 成功不得代替该项 | B3 |
| Y-P13 | ShadowsocksR / `ssr` | 旧节点显式迁移；仅接受有公开规范且仍在维护的密码/协议组合；弱算法默认关闭并醒目告警 | B3（条件） |
| Y-P14 | Snell / `snell` | 当前节点互通；仅在存在合法公开规格或授权独立对端时启动；不靠复制或反编译 GPL 实现补齐兼容性 | B3（条件） |
| Y-P15 | SSH / `ssh` | 标准密钥/密码认证；目标转发及有限流语义；不预先承诺 UDP | B3 |
| Y-P16 | Mieru / `mieru` | 对应版本的 TCP/UDP 传输、认证与混淆参数；仅在公开规范和独立对端都齐备后确定 profile | B3 |
| Y-P17 | Sudoku / `sudoku` | 服务器/认证、对应 TCP/UDP 模式及边界；仅在协议规格与测试对端稳定后才可以提出升格声明 | B3（条件） |
| Y-P18 | ShadowQUIC / `shadowquic` | 当前公开规范支持的 QUIC 版本；身份认证；流与 UDP over stream；JLS 等依赖单独验证 | B3 |
| Y-P19 | TrustTunnel / `trusttunnel` | 身份认证；TLS 与 QUIC 两种承载的实际支持范围；TCP/UDP；复用；基线在对固定版本实测后再细化 | B3 |
| Y-P20 | MASQUE / `masque` | IETF H2/H3 隧道；代理/目标模式与 IP 栈语义；作为拥有独立 profile 的新协议体系，不当作普通字节流 | B3 |
| Y-P21 | OpenVPN / `openvpn` | 受控 TUN 语义；证书与账号认证；UDP/TCP；数据通道密码；多种模式需要 L3，先有 ADR 再冻结支持矩阵 | B4 |
| Y-P22 | Tailscale / `tailscale` | 身份/状态目录；控制面/DERP；路由与出口节点；需要持久状态与资源预算 | B4 |
| Y-P23 | EasyTier / `easytier` | 虚拟网络身份；对等发现/传输；路由与出口节点；与普通出站分开建模 | B4 |
| Y-P24 | ZeroTier / `zerotier` | 网络 ID；身份状态；L2/L3/MTU 与底层传输；不将封包适配简化为 TCP 隧道 | B4 |

**边界说明**：

- B1–B2 是首批主线必须逐项验收的十类。先建立 TCP 基础闭环，再扩展到 QUIC/UDP/复用，不要求一次发布全部交付。B3 是长尾与新旧过渡项。B4 需要控制面、持久身份与虚拟网络栈的系统级集成，不得冒充为「再包一层 SOCKS」。
- 旧版本、旧算法、专有协议或实验特性，只有单列 profile 并有实测证据才可以声明。因缺少合法规范、维护中的库或独立对端而无法验证的项保持条件状态。没有安全默认可用时，Yone 必须明确拒绝，不得以兼容为名恢复过时弱密码套件。
- 仅复用公开协议规范、行为观察、标准和自建测试。不得把 GPL 参照实现的源码复制进 Yone。许可证、依赖与商标边界遵循[架构基线](architecture.md)和项目 [README](../../README.zh-CN.md)。

**当前实现说明（2026-12-23）：** 出站目录是目标范围，不是可用运行时协议清单。运行时执行是默认旧回环配置档加第 2 节显式有界 full-v2 子集；它不实现目录每一项或每种已解析导入格式。`yone-import` 只解析/校验已取得的类型化数据；解析到方案绝不等于执行。未发布的加性、仅嵌入使用的 `FullEngine::apply_import(...)` 将已取得的有限导入字节离线在内存中应用到运行中的显式 full-v2 引擎。其 `baseline_yaml` 必须匹配当前已发布的语义快照（否则 `IMPORT_BASELINE_DRIFT`；无效及非 full-v2 baseline 也被拒绝），成功时保留已有手动选择与非 proxy 策略。它在发布前校验同名冲突、选项、信任及运行时可执行性：默认 `ImportCollisionPolicy::Reject` 拒绝同名 proxy/group 冲突，显式 `Replace` 只替换同名 proxy，绝不替换 group。成功只发布一个新 generation；失败保持已发布快照不变。已接受会话仍固定于旧快照，新会话使用新快照。`ImportOptions::strict()` 为默认值，遇任一被拒输入条目即拒绝整批；显式 `collect()` 保留有效条目并记录被拒计数。条目筛选后，不支持的运行时选项或不可执行候选仍使整批原子拒绝。计数与回执不含名称、凭据、端点或配置文本。这不增加 CLI/FFI/控制面、抓取、磁盘持久化、订阅更新、迁移、自动建组、已停止引擎激活或对不可执行方案的支持。尚未发布的显式 full-v2 在 `dns.enable: true` 时通过 `yone-dns` 执行有界子集：数字 IP 的 UDP/TCP/DoT 名称服务器（DoT `server_name` 必须等于该 IP 字面量）、URL 主机为 IP 字面量的 DoH、纯精确 ASCII `nameserver-policy` 与精确 `hosts`、缓存与 IPv6 控制。只有需要 `resolved_ips` 的规则或最终 `DIRECT` 域才触发查询；`DIRECT` 直接拨返回的数字 IP，不重新解析，命名上游保留原域名。失败时失败关闭，无系统解析器或 `DIRECT` 回退。解析器与缓存按 generation 生效：成功重载、重启及应用导入时重建；停止或启动失败时清空；重载被拒时保留先前快照与缓存。加性、仅嵌入使用的 `FullEngine::with_dns_transport(config, trust, dns_transport)` 可注入传输，不经 YAML、CLI、FFI 或控制面暴露。`crates/yone-runtime/tests/runtime_dns.rs` 的十一个测试覆盖本地合成 UDP/TCP DNS/回显对端、失败与缓存行为、不支持字段与注入接缝；其中一个覆盖应用导入后的解析器重建，不是真实 DoT/DoH、公共网络或独立生产互操作。`crates/yone-runtime/tests/import_apply.rs` 的五个测试覆盖这些边界，以及使用两套合成上游凭据的真实回环 HTTP CONNECT 回显流量：已固定的旧会话保留旧凭据，新会话在新上游使用新凭据。只有 HTTP CONNECT 在成功导入流量的测试中获实测；其他支持协议共用运行时命名上游路径，但未逐一实测成功导入流量。`yone-transport` 的严格 TLS/WebSocket/Shadowsocks/Trojan/VLESS 原语由有界 full-v2 命名路径消费。`FullEngine::new` 保持内置 WebPKI 根；加性、仅嵌入使用的 `FullEngine::with_trust_anchors(config, trust)` 接受显式 `TrustAnchors` 信任源，用于 HTTP、SOCKS5、Trojan 与 VLESS TLS 上游的严格证书及主机名校验，不能经 YAML、CLI 或 FFI 配置。有界本地合成回环运行时证据正向转发明文 HTTP/SOCKS5，并针对测试内合成对端正向转发命名 Shadowsocks（AES-128-GCM 或 AES-256-GCM）与原始明文 TCP 上的 VLESS v0（`tls: false`、无 flow）。`crates/yone-runtime/tests/full_tls_trust.rs` 的四个通过测试中，三个通过该 API 显式信任仓库测试 CA，正向覆盖本地合成 `127.0.0.1` TLS 上游：带 ALPN `http/1.1` 的 HTTP CONNECT、SOCKS5 与 Trojan；第四个验证默认 WebPKI 与错误的自定义 CA 拒绝该 TLS HTTP CONNECT 对端且无直连回退。这些测试未正向实测 VLESS over TLS。这些辅助对端不是独立生产实现；不建立公共 WebPKI 下的正向 TLS、VLESS over TLS/WebSocket、运行时 ChaCha 中继或真实远端互操作。VMess 执行、REALITY/Vision、QUIC/UDP 或服务端监听等仍未实现。

## 4. 入站与系统接管

| 能力 | 目标范围 | 当前与边界 |
| --- | --- | --- |
| 本地代理入站 | HTTP、SOCKS5、Mixed；认证、IPv4/IPv6/域名、TCP/UDP ASSOCIATE、错误与限额完整 | v0.2.0 两个运行时配置档都只暴露一个回环 TCP mixed 监听：HTTP CONNECT、普通 HTTP GET/HEAD 与 SOCKS5 无认证 CONNECT。v0.1.0 与历史标签具有同样有限入站；full-v2 需显式启用并拒绝 LAN。不交付 UDP/QUIC、入站认证、非回环/LAN 监听、TLS 入站或 TUN。未来非回环监听必须明确授权与认证策略 |
| TUN | 各 P0 平台通过平台桥提供虚拟网卡/系统路由；内核只运行与平台无关的数据面；流/DNS/ICMP/分片/MTU 语义明确 | 规划；由 S6 与 L3 数据面专项推进。Rust 协议能正常工作并不代表 VPN 可用，不得如此宣称 |
| Redirect / TProxy | 确实支持的宿主（例如 Linux）提供透明捕获，并明确平台与权限限制 | 规划，按平台适配；不得推广为全平台通用 |
| 服务端代理监听 | 对应出站协议已验证后，为目标协议提供 mihomo 风格的服务端监听：HTTP/SOCKS5/Mixed、Shadowsocks、VMess、VLESS、Trojan、AnyTLS、Snell、Mieru、Sudoku、TrustTunnel，以及 QUIC 类协议 Hysteria2（含 Realm）、TUIC v4/v5、ShadowQUIC | 规划且独立声明；出站成功不推出服务端支持。每项必须有独立的客户端→Yone 对端实测、认证/滥用限额与资源隔离 |

服务端开放公网端口、TLS 终止、证书加载、用户认证、UDP 反射/放大和并发准入属于独立安全审查面。测试与研发中可以使用自建对端，但仅供测试的对端不得计作生产服务端能力。

## 5. 协议依赖的传输与安全层

传输与安全层作为独立 profile 复用，不为每个协议各复制一套；密码学交由维护中的密码学、TLS 和 QUIC 库承担。各协议的验收组合以其 profile 为准；以下是预定的覆盖目录：

| 目录项 | 目标与依赖 | 批次 |
| --- | --- | --- |
| TCP 与 TLS 核心 | TCP 流、TLS 1.2/1.3、SNI/ALPN、证书链/主机名/到期校验、显式 `skip-cert-verify`/SNI/ALPN 参数及其安全风险边界；客户端指纹能力按可验证兼容面单列 | B1 |
| TLS 扩展 | REALITY 随 VLESS 优先；ECH、ShadowTLS、Restls、JLS、TLSMirror 等扩展按公开发布规格、维护状态、独立对端、密码学与安全审查逐个加入，默认不与普通 TLS 混为一项 | REALITY：B1；其余按证据逐个评估（B3 起） |
| WebSocket / HTTPUpgrade | RFC6455 帧与掩码、路径/头/超时/背压、early data 及 HTTPUpgrade 模式分别验证，不依赖浏览器环境假设 | B1 |
| HTTP/2 与 gRPC | 流控、多路复用、取消与资源回收、host/path/service-name、ALPN 与 TLS 承载 | B1 |
| XHTTP / mKCP / Mekya | 参照文档中的分块、上下行、会话/缓冲或固定传输参数；尤其 XHTTP 改动快，只冻结选定版本 profile，不自动追新 | XHTTP 在 B2 后评估；其余为 B3 条件项 |
| QUIC 基础 | 标准 QUIC/TLS 1.3、流控、连接迁移/超时/0-RTT 的明确选择、拥塞控制与安全边界；由 Hysteria2/TUIC/ShadowQUIC/MASQUE 等需求驱动 | 随 B2；首个 QUIC 协议即验证基础 |
| 协议扩展 | Hysteria2 的 Salamander/端口跳跃/Realm，AnyTLS padding/session、gRPC 多路复用等特性各自有独立开关与验收；基础互通不自动代表支持附加扩展 | 随所属协议逐项 |

**当前实现说明（2026-12-23）：** 传输/安全层表是规划的覆盖目录。`yone-transport` 提供严格 TLS 校验、RFC6455 WebSocket/WSS 字节流、支持 AES-128-GCM/AES-256-GCM/ChaCha20-IETF-Poly1305 的 Shadowsocks SIP004 AEAD、基于调用方 TLS 的 Trojan，以及 VLESS v0 原始 TCP 原语。full-v2 命名路径以有界运行时形式集成这些原语；`yone-dns` 的内置 UDP/TCP/DoT/DoH 客户端传输仅通过 6.4 节尚未发布的有界 full-v2 DNS 子集接入运行时。`FullEngine::new` 保持内置 WebPKI 根；加性、仅嵌入使用的 `FullEngine::with_trust_anchors(config, trust)` 提供显式 `TrustAnchors` 信任源，用于 HTTP、SOCKS5、Trojan 与 VLESS TLS 上游的严格证书及主机名校验，不能经 YAML、CLI 或 FFI 配置。有界本地运行时回环证据包括明文 HTTP/SOCKS5，以及针对测试内合成对端，对命名 Shadowsocks（AES-128-GCM 或 AES-256-GCM）与原始明文 TCP 上的 VLESS v0（`tls: false`、无 flow）的正向转发。`crates/yone-runtime/tests/full_tls_trust.rs` 的四个通过测试中，三个通过该 API 显式信任仓库测试 CA，正向覆盖本地合成 `127.0.0.1` TLS 上游：带 ALPN `http/1.1` 的 HTTP CONNECT、SOCKS5 与 Trojan；第四个验证默认 WebPKI 与错误的自定义 CA 拒绝该 TLS HTTP CONNECT 对端且无直连回退。这些测试未正向实测 VLESS over TLS。这些合成对端不是独立生产实现；不建立公共 WebPKI 下的正向 TLS、VLESS over TLS/WebSocket、运行时 ChaCha 中继或真实远端互操作。REALITY、Vision/VLESS 加密或 flow、复用、QUIC/UDP、服务端监听、TLS 入站、旧 SS 密码、VMess/mTLS 与其他所列扩展/协议均未作为已交付运行时能力。

## 6. 配置、规则、组、DNS 与控制面目标

### 6.1 配置、订阅与 Provider

| 范围 | 目标 | 边界 |
| --- | --- | --- |
| Clash/mihomo 风格配置 | 按所属能力接受 `proxies`、`proxy-groups`、`rules`、`sub-rules`、`proxy-providers`、`rule-providers`、`dns`、`tun/listeners`、`tunnels`、`mode`，以及常规端口/绑定/日志/嗅探/性能开关，或明确拒绝 | 目标不是只解析字符串；影响激活的未支持字段不得忽略。非行为元数据（例如图标/展示）可以忽略并告知，分类表随实现推进而固化 |
| 配置模式 | `rule`、`global`、`direct` 及现有严格 `rule` 模式的目标语义；切换原子生效，失败保留上一代次 | v0.2.0 保留旧 `rule`/`direct` 默认行为，并在同一回环 mixed 入口加入显式 `full-v2` 有界策略。只有显式旧命名出站/手动选择或 full-v2 门控启用扩展行为；不支持字段被拒绝。原子进程内重载失败保留旧快照，但不交付 `global` 或完整模式切换界面。纯模型存在不是执行 |
| Proxy / Rule Provider | 本地文件、HTTP(S) 获取、周期更新、请求头、ETag/条件缓存、格式/大小/行为类型限制、规则集格式及本地回退策略 | 未实现为运行时获取或执行。独立离线导入器只把已取得文本解析成类型化模型；纯 full-v2 核心可校验 provider 声明，但运行时不下载、解析、执行或热加载 provider。缺少能力被拒绝，不按空表运行 |
| 配置导入与订阅获取 | 统一候选管线：YAML 文件/粘贴、协议分享链接、明文或 Base64 URI 列表、SIP008、二维码等输入；渠道、格式适配、预览、原子保存、显式启用与订阅更新规则遵循[导入基线](import.md) | v0.1.0 只有旧 FFI 内嵌 YAML 入口。v0.2.0 workspace `yone-import`、CLI 检查及加性 FFI 预览/导入离线解析已提供的有限数据为类型化/脱敏模型；CLI/FFI 导入表面仍只做检查，绝不抓取订阅、保存/安装/应用或启用节点。另有未发布的加性、仅嵌入使用的 `FullEngine::apply_import(...)`，可在运行中的显式 full-v2 引擎内离线在内存中显式应用已取得的有限导入字节，保留手动选择、非 proxy 策略并原子发布；它不增加订阅获取/更新、磁盘持久化、已停止引擎激活、二维码扫描或任意已解析方案的执行。解析不是运行时协议支持，脱敏 CLI/FFI 诊断不出现秘密 |
| 外部控制 API / UI | 可选 mihomo 外部控制 REST/WebSocket 兼容适配器：状态、配置/组/节点切换、重载、连接/流量/日志脱敏、代理延迟等，以固定版本下的子集提供；独立认证默认仅本地受控访问 | 不交付外部适配器或 GUI。v0.2.0 CLI 可启动令牌保护的本地回环 HTTP 控制服务器，只有 status、reload、explain、groups 与手动 select；full-v2 explain 报告该外观层缺口。它不是 mihomo REST/WebSocket 兼容、远程管理授权、TLS 控制或开放未认证控制面的许可 |

### 6.2 规则与内置动作

| 规则批次 | 预定覆盖 |
| --- | --- |
| R1 基础路由 | 当前六类规则保持精确语义；补齐 `DOMAIN-WILDCARD`、`DOMAIN-REGEX`、`DST-PORT`/`SRC-PORT`、`SRC-IP-CIDR`/`SRC-IP-SUFFIX`、`IP-SUFFIX`、`NETWORK` 等明确事实型规则；`no-resolve`、`src` 及末尾 `MATCH` 行为 |
| R2 来源上下文 | `SRC-PORT`/`IN-PORT`/`IN-TYPE`/`IN-USER`/`IN-NAME`、`DSCP`、`UID`、`PROCESS-NAME`/`PROCESS-PATH`（含通配/正则变体）；只有宿主提供且获授权的事实才可以匹配，否则对应配置明确不可用，不猜测进程身份 |
| R3 数据与组合 | `GEOIP`、`GEOSITE`、`SRC-GEOIP`、`IP-ASN`、`SRC-IP-ASN`、`RULE-SET`、`AND`/`OR`/`NOT`、`SUB-RULE`、`REMATCH-NAME`；配套 geo 数据/规则集的版本、更新、许可与体积默认不随内核捆绑。新增规则名进入本表后才实现 |
| 内置动作/策略 | 已发布 v0.1.0 与默认旧配置档只执行 `DIRECT`/`REJECT`。有界 full-v2 还执行 `REJECT-DROP` 并路由到显式声明的可手动选择可执行节点；`PASS`、`PASS-RULE`、`COMPATIBLE`、`DNS` 与 `REMATCH` 仍为按参照明确定义的目标项。`PASS`/`REMATCH` 只影响匹配流，绝不绕过策略或认证；它们不是远端加密协议 |

规则求值使用同一编译计划和解释器；未支持的规则、缺少必需事实、循环/深度/体积超限必须在启用前或相应会话中显式失败，不得跳过它们继续命中其他出口，也不得悄悄改走 `DIRECT`。

### 6.3 策略组

| 组类型/能力 | 目标语义 | 批次 |
| --- | --- | --- |
| `select`、`url-test`、`fallback` | 手动固定、按探活延迟选优、按顺序故障转移；明确超时/间隔/容差/失败阈值、后台懒惰探活与分组嵌套 | G1 |
| `load-balance`、`relay` | 明确分布策略与每会话一致性；`relay` 通过受支持的代理链逐跳连接，任一跳失败都显式返回 | G2 |
| 组通用特性 | 引入 `proxy-providers`、`include-all`/`exclude`/`filter`/`exclude-type`、隐藏/图标等展示元数据、默认选中、组递归/环拒绝、可以声明自身出口的健康检查 | G2，随 Provider/规则进度；展示字段单独归类为不改变路由 |

只有配置为自动选择或故障转移的组才可按其规则选择下一成员；`select` 组中所选节点不可用时，Yone 绝不静默切换节点或回退 `DIRECT`。组状态属于当前配置代次；修改绝不影响固定到旧代次的会话。暂停或停止会回收探测任务与连接。

**当前边界（2026-12-23）：** 上表是目标范围。v0.2.0 只对含一个直接声明的可执行命名成员的有界 full-v2 `select` 配置执行手动选择。在该发布之后，尚未发布的显式 full-v2 执行扁平自动 `url-test`、`fallback` 与 `load-balance` 组，成员为直接声明的可执行命名节点，健康配置必填。并发 HTTP(S) `GET` 探测提交按 generation 隔离的观测；仅 2xx 为存活，`latency_ms` 为整次探测实际耗时，探测使用 `NoopMeter`，不计作客户端请求或流量。`url-test` 选择延迟最低的存活成员（平局按声明顺序），`fallback` 选择首个存活成员，`load-balance` 在存活成员间按每会话尝试轮询并为新 generation 重置。完整一轮提交前或无存活成员时，路由以 `NO_AVAILABLE_PROXY` 失败关闭，不回退 `DIRECT`，选定后也不重试其他成员。HTTPS 探测通过已配置信任锚严格执行证书/主机名校验。成功重载/重启/应用导入为新 generation 替换观测并取消旧探测；已接受会话固定于旧快照与已提交健康，重载失败保留旧观测，迟到的旧 generation 结果不能提交，停止取消未完成探测，重启从尚未观测开始。加性只读 `FullEngine::health(&self) -> FullHealthSnapshot` 不暴露 URL、请求头或凭据。不交付懒惰探测、非零容差、嵌套成员、不受支持形态、`relay`、运行时 provider 支持的组或更广健康策略；不受支持形态原子拒绝。`full_auto_groups.rs` 的十一个测试使用本地合成对端：实测延迟与切换、下一轮恢复、非 2xx/重定向/畸形/超时、HTTPS 失败、经命名 TLS HTTP/SOCKS5 上游的真实回显中继、重载固定/取消/重启及拒绝。HTTPS 正向覆盖仅信任仓库测试 CA；这不是公共 WebPKI、真实远端、全协议或审计证据。手动选择不推进配置代次，绝不影响已固定的会话。

### 6.4 DNS

| 批次 | 目标范围与边界 |
| --- | --- |
| D1 基础解析 | 显式上游 UDP、TCP、DoT、DoH、DoQ；独立 upstream 生命周期/超时/并发合并/负缓存/TTL/缓存键；`nameserver-policy` 等按域名或来源选择上游、直连与代理解析分类、`respect-rules` 防环；默认不得把系统 DNS 当作静默兜底 |
| D2 高级策略 | `hosts`、fallback/fallback-filter、代理节点自身主机名的解析策略、DoH 连接复用/优先 HTTP3、显式 ECS 配置及其对缓存键的影响；`fake-ip`/响应处理涉及会话映射、泄漏面与持久化，必须先通过 ADR 与负向测试 |
| D3 集成型解析器 | `system`、`dhcp`、`tailscale`、`easytier` 仅在对应平台或网络适配器已实现并完成实测后启用；平台无法提供的来源必须明确报错，不得假称可用 |

DNS 是可观察策略的一部分：解析器请求必须遵循声明的出口/路由，分流域名解析与代理服务器主机名自举必须防环。证书校验、事务 ID/大小端、截断回退与防伪造按各传输能力验证。缓存与 `fake-ip` 以兼容为目标，不得以牺牲泄漏边界或无限增长换取字段齐全。

**当前实现说明（2026-12-23）：** `yone-dns` 是有限库，含 DNS 线格式编解码、缓存桩解析器、hosts/回退策略、fake-IP 分配器与内置 UDP/TCP/DoT/DoH 客户端传输（DoT/DoH 使用严格 WebPKI TLS）。尚未发布的显式 full-v2 运行时在 `dns.enable: true` 时只执行受限子集：数字 IP 名称服务器的 UDP/TCP/DoT（DoT `server_name` 必须等于该 IP 字面量）、URL 主机为 IP 字面量的 DoH、纯精确 ASCII nameserver-policy 与精确 hosts、缓存及 IPv6 控制。不支持的 DNS 字段在启动/重载时原子拒绝；不提供系统 DNS、bootstrap、fallback、`respect-rules`、fake-IP、`redir-host`、DNS 入站、DoQ 或 DNSSEC。只有需要 `resolved_ips` 的规则或最终 `DIRECT` 域才查询 DNS；`DIRECT` 直接拨返回的数字 IP，不重新解析，命名上游保留原域名，失败时失败关闭且无系统解析器或 `DIRECT` 回退。解析器与缓存按 generation 发布，成功重载/重启/应用导入时重建，停止或启动失败时清空，重载被拒时随先前快照保留。加性、仅嵌入使用的 `FullEngine::with_dns_transport(config, trust, dns_transport)` 可注入传输；YAML、CLI、FFI 与控制面不能。`crates/yone-runtime/tests/runtime_dns.rs` 的十一个测试使用本地合成 UDP/TCP 服务器与回环回显对端，包括应用导入后的解析器重建；它们不是真实 DoT/DoH、公共网络或独立生产实现证据，也不建立拦截/泄漏保证。纯显式启用的 full-v2 DNS 声明不是更广的运行时行为。

### 6.5 显式旧配置迁移

**尚未发布的有界显式转换（2026-12-23）。** 加性 Rust `migrate_legacy_config(source: &str) -> Result<FullEngine, RuntimeError>` 默认使用 WebPKI 信任锚；`migrate_legacy_config_with_trust_anchors(source: &str, trust: TrustAnchors) -> Result<FullEngine, RuntimeError>` 接受显式信任锚。两者只离线在内存中转换已提供的旧配置；不在启动、重载或导入时自动迁移，也没有 YAML 开关、CLI、FFI 或控制入口。它们只接受 rule 模式的 `s5-outbound: named-tcp-v1`，其中含直接明文 HTTP CONNECT/SOCKS5 上游、候选全为直接节点的扁平手动 `select` 组，以及可无损表达的规则。不支持的配置档、声明、被忽略段、旧版 IPv6 模式、嵌套组、不可表达规则、无效凭据或不可用选择，以稳定 `LEGACY_*` 码并保留旧校验码拒绝整份输入，绝不部分转换或语义降级。成功返回停在 generation 1 的 `FullEngine`，固定保留原始手动选择（包括非首位成员）。运行时可执行性校验在返回前使用所选信任锚；调用方仍须显式启动引擎。核心类型 `LegacyV2Migration` 的 Debug 输出及迁移错误均脱敏，不泄露源配置或凭据。`legacy_migration.rs` 的三个 `yone-core` 测试与两个 `yone-runtime` 测试覆盖转换、稳定脱敏拒绝及校验；运行时证据通过明文认证 HTTP CONNECT（RFC 7617 Basic）与 SOCKS5（RFC 1929）上游真实中继本地合成回环回显流量，包括手动切换、固定既有会话、字面 IP `DIRECT` 与 `REJECT`。其他支持协议未逐一迁移并实测流量。这不是普遍旧版兼容、真实远端互操作、审计或发布。

## 7. 兼容状态、验收与声明

### 7.1 状态定义

| 状态 | 含义 |
| --- | --- |
| 已实测 | 对应批次验收完成且存在可重跑证据；只可以在限定的方向/模式/版本范围内宣传 |
| 当前切片 | 只实现或验证了部分语义，并逐项写明缺口；不得用协议名替代模式范围 |
| 计划中（B/R/G/D 批次） | 已进入目标目录但尚未完成验收；不承诺发布日期 |
| 条件项 | 至少需要以下条件之一：合法公开规范、维护中的实现、独立对端、安全审查或真实需求；条件未满足时不启动对外声明 |
| 退役/移除 | 保留原 ID 与原因；废弃协议默认不得自动迁移到不安全替代，且必须提供迁移/回滚说明 |

每次证据必须记录：Yone commit/产物摘要、角色（出站/入站/导入）、精确协议版本与模式、传输/安全组合、独立对端及其版本、用例结果、平台（若声明宿主）、已知未覆盖项与安全边界。mihomo 黑盒差分必须固定 commit/版本与配置范围；参照版本升级必须重新验证，不得悄悄移动目标。

### 7.2 新增协议或能力的 Definition of Done

1. **范围和规格**：分配新的、不复用的 ID，写明协议/传输/规则或配置类别、目标批次、规范版本、允许的组合与明确排除项；核对许可、依赖来源、密码学与安全风险。
2. **配置失败先于流量**：正反配置/能力校验与清晰、脱敏的诊断；未支持、畸形、缺认证、错误证书或超限输入不得产生隐式直连、DNS 泄漏或半启用监听。
3. **正常与对抗数据面**：流/数据报以及半关闭/取消/背压/资源上限/统计边界；至少一个独立实现按公开规范互操作；生产编码器与测试 oracle 不得同源自证；存在标准向量时先运行标准向量。
4. **策略与可观察行为**：与路由/策略交互的协议必须验证规则、DNS、组选择与重载/停止；关键终态与错误可解释，秘密不得进入日志、错误或指标投影。
5. **状态与文档**：证据归档且门槛评审通过后，更新「已实测」边界、用户可读的限制与路线图；仅出站成功不得用来宣称入站、TUN、其他平台或全部传输同样可用。本文中的批次计划不因存在代码而自动变为已实测。

## 8. 新增、升格、退役与防漂移流程

1. **观察，不暗改范围**：新协议/传输/规则先在技术设计讨论或候选清单中命名。未进入目录的输入不保证兼容；实现前，先更新本文对应目录并选择 B1–B4/R/G/D 批次。已在目录中的 B3/B4 项后续实施无需单独立项，但必须按第 7.2 节通过验收。
2. **按影响分级**：常规协议/传输组合若处于既有接口和依赖规则内，只需更新兼容矩阵、测试与必要的技术记录。对于新的密码学信任模型、异步/数据报/平台边界、引入 `unsafe`/重型依赖、改变默认安全策略或系统/TUN 能力，必须先编写并接受 [ADR](adr/index.md)。B4 网络集成默认必须有独立 ADR。
3. **默认排队，不抢跑**：新出现的 B3 候选默认进入「条件/后续」，并必须证明存在真实需求或兼容价值。在升格到 B1/B2 前，必须先明确调整本基线与路线图；参照实现刚发布新版本，不得借此挪用已承诺的主线批次。合入新协议不得突破 Q0 或测试门槛。
4. **版本与模式单列**：协议版本（例如 TUIC v4/v5、Hysteria v1/v2）、不同的核心模式，以及附加传输/混淆/协议扩展，均独立判定。旧版本通过不得代替新版本通过，主协议通过也不得代替扩展通过。
5. **退役有轨迹**：Yone 仍必须解析旧配置以报告迁移错误。停止验证的项降级为「退役」，并在本文保留其 ID 与原因；不得默默删除支持承诺，也不得把原本安全的配置改走 `DIRECT`。移除公共服务端或 API 必须附带迁移提示与 ADR。
6. **复核**：在每个阶段退出、每次协议新增或重大升级以及每次发布前，相互核对本文、[README](../../README.zh-CN.md)、路线图、测试与真实产物；任何宣称超出证据时，必须立即降级并修正。今后新增的协议、规则、DNS/组/平台能力只能从目录或 ADR 进入；不得在宣传页、UI 标签或提交说明中凭空成为支持事实。

## 9. 变更记录

| 版本 | 日期 | 变化 |
| --- | --- | --- |
| v1.0 | 2026-12-21 | 首次冻结兼容声明口径、Y-P01–Y-P24 目录、传输/入站/规则/组/DNS/配置目标及新增/退役流程；当前能力仍仅为 v0.1 回环 DIRECT/REJECT 切片 |
