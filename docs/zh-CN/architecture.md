[English](../en/architecture.md) | 简体中文

# Yone 整体架构设计基线 v1.0

| 项目 | 内容 |
| --- | --- |
| 文档状态 | v1.0，2026-12-21 定稿为工程实施基线；2026-12-23 针对 v0.2.0 本地文档基线校准。下文区分已交付边界、设计目标与未来要求；设计目标不是已交付或生产就绪的证据 |
| 权威范围 | 系统边界、依赖方向、组件职责、数据/控制流、运行时语义、关键接口、资源与安全模型、变更纪律 |
| 配套文档 | [测试工程标准](testing.md)、[Q0 测试底座施工蓝图](test-foundation.md)、[分阶段路线](roadmap.md)、[兼容矩阵](compatibility.md)、[FFI 契约](ffi.md)、[ADR 规则](adr/index.md) |
| 规范用语 | 「必须/不得」是基线强制项；偏离须有已接受 ADR、风险范围与替代验证。「应」允许以事实说明理由的等效实现。「规划」表示尚未实现。 |

本文替代此前简短架构说明。产品定位保持不变：面向全类型设备、全品类的 Rust 原生网络代理内核，以同条件可验证的性能与速度、安全性和真实节点/订阅兼容性争取成为首选、超越 mihomo；mihomo 是优秀开源项目、重要参照与竞争基线，不是要照搬的代码库。主流 P0 平台为 iOS、Android、鸿蒙、Windows、macOS、Linux；电视、机顶盒、路由器、开发板、穿戴与物联网是长期附带延展线，不是能力上限。

## 1. 不变量与不可妥协项

以下编号供需求、评审和测试直接引用。测试必须覆盖对应可观察行为，不得用覆盖率或口头说明代替。

| ID | 工程不变量 | 验证方向 |
| --- | --- | --- |
| ARC-INV-01 | `yone-core` 是同步、可移植、无网络/计时/随机/宿主副作用的策略与配置层；依赖只能由平台向内指向 core，禁止反向依赖 | 编译依赖检查、注入受控环境测试、同一输入裁决确定性 |
| ARC-INV-02 | 配置、策略、网络失败和平台能力差异必须显式报告；不得静默选择未知出口、降级安全或把不支持当成功 | 每个拒绝/错误路径正反例，黑盒观察没有偷偷拨号或直连 |
| ARC-INV-03 | 只有完整解析、校验并冻结的配置快照才能对外生效；失败切换保留旧快照，不出现半新半旧配置 | 编译阶段测试、热重载失败与并发观察 |
| ARC-INV-04 | 一个逻辑会话绑定创建时的配置代次；切换不得让同一会话中段改用另一套规则/凭据 | 网络与配置并发、长连接跨切换、代次回收测试 |
| ARC-INV-05 | 节点密码、令牌、订阅地址中的秘密及认证原文不得进入摘要、错误、日志、事件、prompt/cache 或序列化输出 | 特殊标记秘密贯穿全路径搜索、panic/错误测试 |
| ARC-INV-06 | 有界输入、有限等待和背压：解析、缓存、队列、连接与缓冲不得随不可信流量无界增长；取消覆盖所有等待点 | 畸形/超限/慢读/停止竞争、资源上限与泄漏断言 |
| ARC-INV-07 | 生命周期所有权明确：start/stop 幂等且可等待，停止释放监听、映射、定时器与任务；销毁不得留下悬空句柄 | 状态机全转移、重复调用、停止时拨号/中继、进程退出测试 |
| ARC-INV-08 | 语义内核不得按平台分叉；系统权限、TUN、前后台、休眠恢复等 OS 差异只能存在于平台适配层 | 多平台同场景一致性测试，core/runtime 无 OS 条件编译分支检查 |
| ARC-INV-09 | 真实协议和传输必须使用有维护、经评审的密码/协议库实现所需密码学；默认验证对端身份，不得自行发明密码算法或默认关闭证书校验 | 标准向量、错误证书/主机名/降级/截断/重放测试、依赖审计 |
| ARC-INV-10 | 核心语义不得依赖隐藏的环境时钟、随机数、DNS、套接字或全局可变配置；测试可注入受控等价实现 | 无墙钟/公网仿真测试、多个引擎实例隔离测试、固定 seed 重现 |
| ARC-INV-11 | 观测不得阻塞或改变数据面裁决；允许按明确策略丢弃的就绪指标必须计数；关键生命周期结果由同步 API 返回而非靠日志猜测 | 满观测队列下数据仍前进、丢事件可见、日志不含秘密 |
| ARC-INV-12 | `unsafe` 只允许出现在有不变量的窄 FFI/系统边界，生产 crate 默认安全 Rust；panic 不得展开穿过 C ABI/平台回调 | unsafe 清单、Miri/边界测试、崩溃与无效句柄测试 |
| ARC-INV-13 | 计数器与字节数在明确定义的适配器边界取样，握手/控制帧与转发的业务载荷区分；统计是内核观测不是运营商计费 | 精确分桶测试、半关闭/失败/拒绝/取消不重计漏计 |
| ARC-INV-14 | 每个生产行为变更必须带同变更测试，新增协议须有独立互操作证据，修复须有可复现回归；例外显式、有限期、有风险所有者 | 测试标准门禁、验证矩阵、缺陷与例外审计 |

## 2. 系统上下文与部署形态

```mermaid
flowchart LR
    User["用户"] --> Client["客户端或宿主应用"]
    Config["通用配置、订阅、节点来源"] --> Client
    Client -->|"版本化桥接 / C ABI / NAPI"| Engine["Yone 内核<br/>配置、策略、会话、DNS、协议"]
    OS["操作系统<br/>权限、VPN/TUN、网络通知"] <-->|"系统适配接口"| Engine
    Engine -->|"受策略约束的直连或远端出口"| Net["目标网络与远端代理节点"]
    LocalOps["本机受控管理面"] -.->|"可选独立控制接口"| Engine
    Client --> UI["账号、界面、订阅管理、通知"]
    Mihomo["固定版本 mihomo 等参照"] -.->|"仅测试隔离运行、黑盒差分"| Verifier["测试平台"]
    Engine -.->|"由测试平台黑盒驱动"| Verifier
```

部署形态共用同一内核语义：

| 形态 | 宿主与桥 | 典型边界 | 当前状态 |
| --- | --- | --- | --- |
| 嵌入式库 | 手机/桌面/鸿蒙客户端进程内加载 Rust 静态或动态库，经 NAPI/JNI/Swift/C ABI 等桥 | 宿主掌管 UI、凭据输入、后台与系统授权；内核数据面不回环依赖 UI | v0.2.0 workspace 交付 Rust crate 与本地 CLI，不交付客户端或平台适配器。C ABI v1 通过加性契约支持嵌入旧版与显式 full-v2 运行时；本仓库不含 NAPI/JNI/Swift 桥。此前外部鸿蒙宿主证据是仓库外历史记录且未重跑 |
| 独立进程/CLI/服务 | 本地控制面与系统服务托管，原生库或可执行文件 | 进程隔离更强；日志/权限/升级需要独立运维边界 | v0.2.0 `yone` CLI 提供离线校验、预览、脱敏导入检查、仅旧版的离线 explain，以及带本地 status/reload/explain/groups/select 路由的前台回环 `serve`。它不是已安装守护进程；托管 OS 服务、远程 REST/WebSocket API 与生产运维边界仍为规划 |
| 系统网络扩展/服务 | OS 指定扩展、VPN 框架或守护进程，网络接口/TUN 受系统授权 | 生命周期受系统约束，不得假设永久后台；宿主负责平台策略，内核不绕过权限 | 规划，S6 |

浏览器不作为代理内核宿主；不得把控制面板和代理转发耦合在同一信任边界。

## 3. 总体逻辑架构与依赖

```mermaid
flowchart TB
    subgraph HOST["宿主与平台适配层（平台相关）"]
        UI["客户端 UI / 生命周期 / 后台策略"]
        BRIDGE["原生桥：NAPI / JNI / Apple 桥 / C ABI 客户端"]
        SYS["OS 接入：权限、TUN/VPN、网络变化、唤醒通知"]
    end
    subgraph FFI["yone-ffi（窄边界，无路由语义）"]
        API["版本化命令 / 句柄 / 输入校验 / 所有权 / panic 隔离"]
    end
    subgraph RT["yone-runtime（异步、平台无关实现）"]
        CTRL["引擎监管：生命周期、代次、取消、资源预算"]
        ROUTE["会话与路由编排：规则、解析、出站/组选择"]
        DNS["DNS 服务：解析、缓存、防环、受策略上游"]
        IN["入站适配器：HTTP/SOCKS、未来 TUN/透明数据包引擎"]
        OUT["出站与代理组：DIRECT/REJECT、远端协议连接器"]
        NET["传输与连接层：TCP/TLS/QUIC/WS 等、多路复用与池"]
        OBS["观测：受限事件、日志脱敏、指标快照"]
    end
    subgraph CORE["yone-core（同步纯逻辑）"]
        CFG["格式适配、解析、校验、编译计划"]
        RULE["规则判定、组与能力约束、解释轨迹"]
        SEC["秘密容器与非秘密投影"]
    end
    UI --> BRIDGE
    BRIDGE --> API
    SYS <-->|"受控系统能力与通知"| RT
    API --> CTRL
    CTRL --> ROUTE
    CTRL --> IN
    CTRL --> OUT
    CTRL --> DNS
    ROUTE --> RULE
    CFG --> CTRL
    DNS --> RULE
    OUT --> NET
    IN --> ROUTE
    DNS --> ROUTE
    CTRL --> OBS
    ROUTE --> OBS
    RULE -.->|"使用非秘密投影"| SEC
```

箭头表示调用/控制与数据依赖，不是每个包已经独立存在。实际实现可以合并内部模块，但不得违反方向：宿主→桥/FFI→runtime→core；平台系统能力通过显式接口由宿主/平台适配器提供，core 和协议策略代码不得直接包含按 OS 条件编译的分支。测试工具可以依赖生产 crate，生产树不得依赖测试工具。

## 4. 代码边界与演进方式

| 单元 | 必须负责 | 不得负责 | 现况 |
| --- | --- | --- | --- |
| `yone-core` | 纯模型、解析与语义校验、规则/策略、编译快照、诊断与脱敏类型；不进行套接字、DNS 查询、等待或宿主调用 | Tokio、OS API、文件/网络获取订阅、UI、在日志中输出秘密信息 | v0.1.0 基线只有严格旧 YAML/规则子集。v0.2.0 保持默认并增加显式启用命名出站/手动选择策略、预览辅助，以及单独门控的纯 `full-v2` 模块，含类型化模型、规则、组、DNS/provider 声明与校验。`FullEngine` 消费有界可执行子集；模型被接受本身不等于协议执行。core 仍不做网络、文件系统、计时或宿主 I/O |
| `yone-runtime` | `RuntimeEnv` 注入、引擎监督、会话/连接编排、DNS 服务、协议/传输/出站实现、资源/取消与观测 | UI、平台特定授权流程、绕过 core 的第二套策略 | 旧版运行时仍为默认。显式启用的明文 `named-tcp-v1`/`manual-select-v1` 扩展仍有界；显式 `yone-profile: full-v2` 选择 `FullEngine`，提供一个回环 mixed 入站、有界可执行规则/动作、经 `yone-transport` 原语接入的命名 HTTP/SOCKS5/Shadowsocks/Trojan/VLESS 出站、手动 `select`、扩展统计与原子进程内重载。TLS 严格校验：`FullEngine::new` 默认使用内置 WebPKI 根，加性嵌入 API `FullEngine::with_trust_anchors(config, trust)` 接受显式 `TrustAnchors` 信任源（由 `yone-runtime` 从 `yone-transport` 重导出），用于 HTTP、SOCKS5、Trojan 与 VLESS TLS 上游。该信任源贯穿启动/重载的选择校验、explain，以及由实际 HTTP CONNECT/SOCKS5 入站会话发起的 TLS 上游拨号；YAML、CLI 与 FFI 不能选择它，证书/主机名校验仍为强制。尚未发布的显式 full-v2 在 `dns.enable: true` 时只通过 `yone-dns` 执行有界子集：数字 IP 的 UDP/TCP/DoT 名称服务器（ADR-0070：DoT `tls://IP[:port]` 可追加单个可选 `server_name` ASCII LDH DNS 主机名作为证书身份与 SNI，规范化小写，至多 253 字节，标签长 1..=63 且仅 ASCII 字母数字或连字符、无首尾连字符或尾随点，最后标签含字母；省略查询保留 IP 身份，默认端口 853，显式 IP 覆盖及畸形或额外查询在发布前拒绝；拨号对端仍为数字地址，既有严格 TLS 验证与信任根不变）、URL 主机为数字 IP 字面量或具有显式映射的 ASCII 主机名的 DoH（ADR-0071）、纯 ASCII 的 `nameserver-policy` 形式：精确主机名、匹配某域及其子域的显式 `+.` 后缀键，以及单个尾随 `*` 字面前缀（星号前有点则保留该边界；无点时可匹配相邻字符）；另有精确 hosts、有界前导 `*.` 严格子域通配 hosts 表（精确条目优先；否则匹配严格子域的最具体后缀仅返回该表自身地址，不匹配 apex 也不合并，沿用 IPv4/IPv6 过滤，空结果失败关闭；ADR-0043）、缓存与 IPv6 控制；加性、仅嵌入使用的 `FullEngine::with_dns_transport(config, trust, dns_transport)` 可注入传输，内置 DoT/DoH 使用严格 WebPKI TLS。解析器按应答失败触发集合尝试可选的显式数字 IP `fallback` 名称服务器：省略或 `null` 的 `dns.fallback-on` 保留默认值（主端点传输/协议失败及 SERVFAIL 等错误 RCODE 可尝试，NXDOMAIN 与空 NODATA 不可），由 `transport-error`、`server-failure`、`nxdomain` 与 `empty` 组成的显式非空互异列表则替换默认值并要求至少一个备选端点；备选耗尽或返回否定应答时失败关闭（ADR-0044、ADR-0047）。任何显式非空 `fallback-filter` 节，即使仅含默认值或为空，也会在启动/重载时原子拒绝，而不是静默视作支持。不支持的 DNS 字段在启动/重载时原子拒绝；解析器与缓存按 generation 发布，在成功重载/重启/应用导入时重建，在停止或启动失败时清空。加性、仅嵌入使用的 `FullEngine::dns_cache_stats(&self) -> Option<FullDnsCacheSnapshot>` 读取所选已发布解析器的聚合计数、配置容量和仍存活条目数，无解析器时返回 `None`；它不发送 DNS 查询，可能将过期条目录入观测计数而不重置累计计数。`FullEngine::clear_dns_cache(&self) -> bool` 显式清除当前已发布解析器的正负条目（无已发布解析器时返回 `false`），推进内部失效 epoch，但不发布新路由代际，也不改变配置、选择、健康或客户端统计（ADR-0046）。计数属于解析器实例，重建时可重置，即使代际数字复用。`RuntimeEngine` 只为显式 full-v2 句柄转发这些方法；旧版返回 `None`/`false`。ADR-0046 最初仅向 Rust 嵌入方开放这些操作；加性 ADR-0048 现将同一运行时缓存接入 FFI（`runtime.dns_cache_stats` 与 `runtime.clear_dns_cache`）和需认证的本地控制面（`GET /v1/dns-cache` 与 `POST /v1/dns-cache/clear`）。这些缓存控制增量不新增缓存 YAML 调参键、第二份缓存、预热、实时缓存调参或生产监控保证。 加性 ADR-0056 最初仅面向 Rust，在同一已发布每代缓存上提供同步 `FullEngine::invalidate_dns_host(&self, host: &str) -> Result<bool, RuntimeError>` 并经 `RuntimeEngine::invalidate_dns_host` 转发；加性 ADR-0057 现将同一精确主机操作接入 FFI `runtime.invalidate_dns_host` 与需认证本地控制 `POST /v1/dns-cache/invalidate`。它先以 `yone_dns::Name::parse_host` 校验：非根规范 ASCII 查找主机名，标签非空且无通配标签，可选单个尾点，ASCII 大小写折叠。无效输入在两后端均返回固定 `INVALID_DNS_HOST` 且不回显；旧版有效调用返回 `UNSUPPORTED_PROFILE_FEATURE`，无已发布解析器的有效 full-v2 调用无副作用返回 `Ok(false)`。否则解析器只驱逐该精确规范名称的正向与负向缓存答案，保留父域、子域与无关名称；`Ok(true)` 不断言曾有条目，即使存储为空、条目缺席、过期或禁用也递增 `invalidations`。解析器共享 epoch 将任一主机的迟到填充以 `stale_fills_dropped` 拒绝，而原请求者仍可收到应答。它不等待或取消在途交换、不打开套接字或发送 DNS、不推进路由代际、不改配置/信任/选择/健康、不重置计数、不更改已交付客户端应答，也不声明缓存内容视图、调参、持久化或生产监控。聚合清空仍针对整份解析器且语义不变。ADR-0056 原始增量未新增 FFI、本地控制或 CLI 动作。ADR-0057 只为同一选择性运行时操作增加适配器：FFI 严格脱敏参数、使用生命周期门并仅返回布尔值；认证控制使用固定脱敏错误、共享动作正文字限及严格 JSON 对象，成功 data 不回显主机名。不新增缓存、解析算法、在途取消、预热、调参、YAML 键、CLI 子命令、C ABI 符号、路由代际推进或生产就绪声明。 最初独立的加性 ADR-0058 增量新增仅 Rust 的 `FullEngine::invalidate_dns_subtree(&self, apex: &str) -> Result<bool, RuntimeError>` 与 `RuntimeEngine::invalidate_dns_subtree`，底层为新的 `yone_dns::DnsResolver::invalidate_subtree(&self, host: &str) -> Result<(), DnsError>`。库解析任意规范 `Name`（根 `.` 选择全部缓存名称）；一次缓存操作跨记录类型移除所有者是 apex 或其严格虚线标签后代的全部正向与负向条目，保留父、兄弟及相似名称，共享解析器 epoch 推进一次，`invalidations` 增加一次，即使无命中或禁用缓存。运行时调用方必须传入同样的非根、无通配标签的规范 ASCII 查找主机名；两后端对非法输入返回固定 `INVALID_DNS_HOST` 不回显，旧版有效调用返回固定 `UNSUPPORTED_PROFILE_FEATURE`，无已发布解析器返回 `Ok(false)`，接受失效返回 `Ok(true)`，即使条目缺席、过期、为空或禁用。与精确失效相同，较早开始的在途填充在插入时按 `stale_fills_dropped` 被拒，共享 epoch 下也包括其他主机，而原请求者仍可收到其应答。域树失效不等待或取消在途交换、不发送 DNS 或套接字流量、不推进路由代际、不改配置/信任/hosts/选择/健康/客户端统计/TTL/容量，也不改写已返回答案；精确主机调用不会隐式扩大范围。该原始仅 Rust 增量当时不改 FFI、本地控制、CLI、YAML、C ABI 或依赖，也不声明生产就绪。加性 ADR-0059 随后经 FFI `runtime.invalidate_dns_subtree` 与独立的认证本地控制动作 `POST /v1/dns-cache/invalidate-subtree` 暴露同一域树操作，各自使用有界严格模式、固定不回显的错误投影与 `full_v2.dns_cache_subtree_invalidation_methods` 元数据；不引入第二缓存、解析语义变化、CLI 子命令、依赖或 C ABI 变更，精确主机与聚合适配器契约仍彼此独立。加性 ADR-0060 随后在同一按代际解析器上新增独立的类型级失效表面：Rust `FullEngine::invalidate_dns_host_type` 与 `RuntimeEngine::invalidate_dns_host_type` 接收精确规范主机及仅精确大写 `A` 或 `AAAA`。选择器先于主机验证（`INVALID_DNS_RECORD_TYPE`，再 `INVALID_DNS_HOST`，两后端固定不回显消息）；旧版有效输入返回固定 `UNSUPPORTED_PROFILE_FEATURE`。full-v2 无已发布解析器返回 `Ok(false)`，否则只驱逐该精确名称与所选族的正向和负向条目，保留另一族、后代、无关名称及上游缓存。每次接受调用（包括空/禁用/无条目无操作）计入一次 `invalidations` 并推进共享 epoch；任一主机之后的迟到填充均计为陈旧，而原请求者仍可能收到其应答。类型级失效不等待或取消在途查询，不发送 DNS 或上游流量，也不改 TTL/容量、路由代际、配置、信任、选择、健康、hosts、策略、客户端统计或已返回答案。FFI `runtime.invalidate_dns_host_type` 使用严格 `{runtime, host, record_type}` 模式、生命周期门与仅布尔脱敏 data，另有独立 `full_v2.dns_cache_type_invalidation_methods` 元数据；认证本地控制新增 `POST /v1/dns-cache/invalidate-type`，可选 ASCII 空白后仅含字符串 `{host, record_type}` 严格 JSON、仅 POST/无查询、JSON 媒体、共用 4096 字节上限、授权优先、固定 400/409/413/415/500 错误和 no-store 仅布尔 data。不新增缓存、YAML 键、依赖、CLI 子命令、控制令牌、C ABI 符号或后台任务。另外，加性 ADR-0049 为显式 full-v2 DNS 提供有界解析器控制：可选的 `dns.request-timeout-ms`（100–30000，默认 5000 毫秒）与 `dns.max-cname-depth`（1–32，默认 8）。省略或 `null` 使用默认；错误类型、小数、负数、溢出或越界值以 `INVALID_DNS_CONFIG` 原子拒绝，固定诊断指出字段和界限而不回显输入，未知拼写仍为 `UNSUPPORTED_DNS_FIELD`。禁用 DNS 时仍校验并保留两值，但不构建解析器。共享 `yone-dns` builder 为每代解析器接收 `Duration::from_millis` 与深度。超时按单次查询尝试等待的每个传输交换应用，而非端到端；每次主服务器或已配置回退尝试有自身预算，合并跟随者等待共享查询。超时交换属于传输错误，由既有 `fallback-on` 与失败关闭规则处理。深度限制提取所需记录类型时单个上游应答内跟随的 CNAME 链接，不是独立查询；越界是按相同既有规则处理的协议错误，不增加后续查询、不关闭循环检测，也不做跨查询追踪。不新增传输、协议、重试、解析算法、缓存调参操作、FFI 方法或依赖；`full_v2.dns.resolver_limits` 是加性描述元数据。ADR-0070 同样只为该有界显式 DoT 身份新增描述性 `full_v2.dns.dot_server_name` 元数据，不新增 FFI 动作或 ABI 符号。ADR-0071 为显式 full-v2 新增可选静态 `dns.bootstrap-hosts`：省略或 `null` 为空，否则至多 32 个规范小写 ASCII LDH 主机名（1..=253 字节，标签 1..=63，末标签含字母；无通配符、下划线、尾随点、端口或 IP 字面量）映射到一个 IP 字面量字符串或由 1..=8 个唯一 IPv4/IPv6 字面量字符串组成的非空列表。核心以固定不回显的 `INVALID_DNS_CONFIG` 拒绝畸形、非字符串、超界或规范化后重复的名称/地址，且即使禁用 DNS 也保留有效表。运行时只把主 `nameserver`、`fallback` 与 `nameserver-policy` 中实际使用的 DoH 端点主机名映射交给既有 `yone-dns` 引导构造器。每个已用主机名只有一个有效 URL 端口，默认 443；缺失映射或有效端口冲突以固定 `INVALID_DNS_CONFIG` 拒绝，不进行系统或递归查找，未用映射也不传递。DoH URL 主机名仍为 TLS 证书身份与 HTTP `Host`，严格验证、信任根、ALPN、请求及解析器重试/缓存行为不变。DoT `server_name` 绝不使用该表。FFI 仅新增描述性 `full_v2.dns.bootstrap-hosts` 元数据并更新限制说明；不新增动作、参数、CLI/控制路由、依赖或 ABI 符号。尚未发布的加性、仅嵌入使用的 `FullEngine::apply_import(...)` 可将调用方已取得的有限导入字节离线在内存中应用到运行中的显式 full-v2 引擎；它不经 YAML、CLI、FFI 或控制面暴露，也不增加下载或持久化。尚未发布的显式 full-v2 还运行有界扁平自动 `url-test`、`fallback` 与 `load-balance` 组，成员为直接声明的可执行命名节点，健康配置必填；可选的有界 `expected-status` 策略选择接受的最终状态 `200..=599`（受其默认值、显式码、通配及斜杠/区间语法约束；省略或 `null` 默认 `200..=299`；畸形或越界值原子拒绝；ADR-0039）。 可选精确健康键 `method`（ADR-0051；词汇由 ADR-0073 与 ADR-0074 扩展）只为该 generation 的每次既有探测选择请求记号 `GET`、`HEAD`、`OPTIONS` 或 `POST`：省略或 `null` 保持 `GET`，只接受这四个精确保留大小写的字符串，畸形值以 `INVALID_HEALTH_CHECK` 原子拒绝，非自动组拒绝该已识别键为 `INVALID_GROUP_OPTION`。原 ADR-0051 增量仅准入 GET 或 HEAD，ADR-0073 随后经同一请求行加入精确 OPTIONS，ADR-0074 现再加入精确 POST。HEAD 与 OPTIONS 不读取实体正文；POST 只在 `Connection: close` 后、配置字段前发送固定 `Content-Length: 0` 分帧，不发送请求正文也绝不检视响应实体正文。四个方法均由同一不变的状态策略准入。探测绝不自动换用方法，不新增其他方法、可配置正文或长度、分块上传、`Allow` 发现、CORS、重定向、重试、方法协商、额外网络操作、依赖或新探测配置入口。另由 ADR-0067 增加可选的有界 `health-check.headers`：省略/`null`/空映射不附加字段；至多 16 个忽略 ASCII 大小写唯一的 HTTP token 名称（1..=64 字节）映射到字符串值（1..=1024 个 ASCII 空格/可见字节，允许内部 HTAB，不允许首尾空白或非 HTAB 控制字符），名称与值合计至多 8192 字节。十二个保留名不能覆盖 Host、User-Agent、Accept、Connection、Content-Length、Transfer-Encoding、Proxy-Authorization、Proxy-Connection、Keep-Alive、TE、Trailer 或 Upgrade；畸形/保留/重复/超限输入原子报 `INVALID_HEALTH_CHECK`，非自动组声明该键报 `INVALID_GROUP_OPTION`。`HealthHeader` 保留原名称大小写及显式 `value()` 字节，但 Debug 脱敏值；`HealthCheck.headers` 克隆到每代探测配置。探测在恰好一次且不变的固定默认字段之后，按 ASCII 折叠名称顺序附加已验证字段，不新增方法、正文、重定向、重试、调度或算法。Yone 不加密明文 HTTP 探测字段；HTTPS 仅在既有信任验证成功后发送。快照与可序列化健康摘要不包含所配置标头及值。可选的有界 `max-failed-times`（ADR-0050）是同一 generation 内每成员连续失败探测轮阈值：省略或 `null` 默认 1，显式整数须在 `1..=255` 内，非法值以 `INVALID_HEALTH_CHECK` 原子拒绝，在非自动组上声明该键报 `INVALID_GROUP_OPTION`。原始成功重置计数、将成员标为有效存活并刷新延迟；原始失败饱和递增计数，达到界限则撤回成员并清除延迟。低于界限时仅此前已有效存活的成员保持存活与上次成功延迟；从未存活或已撤回的成员保持死亡。该阈值增量的快照曾保持结构不变并保留最新原始结果；ADR-0052 追加只读公开每节点既已追踪的原始 `consecutive_failures: u8`（初始为零，撤回后仍继续计数直至 255 饱和，原始成功归零），独立于有效存活。选择和非零容差滞回则使用阈值后的这些有效状态，因此已撤回的前任绝不受保留，后续原始成功可将其恢复。计数与偏好属于该 generation。每个 generation 的观测来自并发 HTTP(S) 探测。探测发送该 generation 配置的 `GET`、`HEAD`、`OPTIONS` 或 `POST` 方法（默认 `GET`）并沿用同一有界仅状态准入（HTTPS 采用相同的严格 TLS 校验与信任锚）；HEAD 与 OPTIONS 不检视实体正文，POST 只在 `Connection: close` 后、配置标头前发送固定 `Content-Length: 0` 分帧，不发送请求正文也不检视响应实体正文。这些探测驱动失败关闭的成员选择（完整一轮提交前或无存活成员时以 `NO_AVAILABLE_PROXY` 失败，不回退 `DIRECT`），并由 `FullEngine::health(&self) -> FullHealthSnapshot` 只读暴露。加性公共 `RuntimeEngine::health(&self) -> Option<FullHealthSnapshot>` 对旧版返回 `None`，对显式 full-v2 句柄返回 `Some(快照)`（已停止句柄报告当前 generation 与空组映射）；不触发探测也不改变路由。ADR-0053 最初增加尚未发布的仅嵌入方异步 Rust `FullEngine::probe_group_now(&self, group: &str) -> Result<FullGroupHealthSnapshot, RuntimeError>` 与仅显式 full-v2 的 `RuntimeEngine::probe_group_now` 委托。它唤醒当前运行且已发布 generation 中自动组的所属任务；未知或非自动组名返回 `GROUP_NOT_FOUND`，旧版返回 `UNSUPPORTED_PROFILE_FEATURE`，缺失、停止或退役运行时返回 `GROUP_HEALTH_UNAVAILABLE`。每组的许可上限为 `MAX_ON_DEMAND_PROBES_PER_GROUP`（16）个未完成调用者，包括已唤醒该轮的等待者；超出者得到 `GROUP_HEALTH_BUSY`，不取消或重排探测。空闲组立即运行并从提交时计算下一间隔；唤醒与进行中或新唤醒轮次合并且不重复探测、不重叠运行，共享其已提交脱敏快照。探测失败的已提交轮仍返回 `Ok` 及失败观测。等待者不持锁；丢弃 future 只释放该请求，不取消运行中或已调度轮次。重载或停止以不可用取消旧等待者，退役结果不能提交。该初始 Rust 增量未新增 YAML、CLI、FFI 或控制表面、依赖、协议、持久化、健康历史或生产就绪声明；加性 ADR-0054 经 FFI `runtime.probe_group_now` 以严格 `runtime`/`group` 模式暴露同一动作，保持相同的合并、上限、类型化错误、取消与脱敏结果，不增加探测算法、队列、YAML 键、依赖或 C ABI 符号；该 FFI 增量当时未新增 CLI 子命令或控制触发。后续 ADR-0055 通过认证回环控制 `POST /v1/groups/probe` 暴露同一动作，使用固定错误投影、脱敏快照与继承的十秒请求期限（到期不取消已调度或运行中的轮次），不新增 FFI 元数据或 ABI。探测配置与调度仍不能经 CLI、FFI 或控制设置，也不作生产可观测性或所有交错时序保证。成功重载/重启/应用导入替换观测并取消旧探测，已接受会话固定旧快照与健康；不受支持的健康/运行时形态原子拒绝。尚未发布的加性显式迁移函数 `migrate_legacy_config` 与 `migrate_legacy_config_with_trust_anchors` 只将有界旧版规则模式 `named-tcp-v1` 子集离线在内存中转换为停在 generation 1 的 `FullEngine`，固定保留原选择，不支持的配置档或语义以稳定 `LEGACY_*` 码拒绝；不增加自动迁移或 CLI、FFI、控制面暴露。尚未发布的可选 full-v2 `authentication` YAML 键仅增加有界静态明文入站准入（ADR-0041）：对 CONNECT/GET/HEAD/POST/PUT/PATCH 使用 HTTP Basic，或在客户端提供时使用 SOCKS5 RFC 1929，失败发生在路由或拨号前并返回固定脱敏响应；省略/null 保持开放，不提供 TLS 入站、凭据库、限流、锁定或通用控制面。已验证的匹配凭据仅向自身已认证 HTTP/SOCKS5 会话的既有 `IN-USER` 路由上下文提供其用户名（ADR-0045）；开放、匿名或失败会话不获得用户名，该条件仍不可用且失败关闭。该名称不转发，也不进入日志、统计标签、错误或上游消息。不声明 UDP/TUN 中继、超出已记载有界 `expected-status`、失败阈值与精确 GET/HEAD/OPTIONS/POST 方法策略的自动健康选择特性、中继/嵌套/多跳组、文件监视/SIGHUP、重绑、会话迁移、持久化、远程控制、生产审计或加密上游真实远端互操作证据。加性 ADR-0061 随后在同一缓存上另行暴露仅显式回收已到期条目的能力：Rust `FullEngine::purge_expired_dns_cache(&self) -> Option<usize>` 与 `RuntimeEngine::purge_expired_dns_cache` 对旧版或无已发布解析器的 full-v2 返回 `None`，否则返回 `Some(removed)`，空或禁用缓存包括零。FFI `runtime.purge_expired_dns_cache` 使用严格 `{"runtime":ID}`、既有句柄生命周期门、脱敏 `data:{"removed":整数或null}` 与加性 `full_v2.dns_cache_expiry_methods`；需 bearer 认证的回环控制新增严格仅 POST、无查询且无正文的 `POST /v1/dns-cache/purge-expired`，输出 no-store 的 `{"removed":整数或null}`。旧版以固定的配置档/方法专属错误拒绝。Purge 仅移除调用时已到期的条目，`expired` 按移除数增加，不增加 `invalidations` 也不推进缓存 epoch，并使在途填充保持可接纳而不判为陈旧。它不发出 DNS 或套接字流量、不等待或取消查询，也不改变存活条目、TTL/容量界限、配置、信任、选择、健康、路由代际、客户端统计、上游缓存或已返回答案。观测也可能清除到期条目；显式计数只描述本次 purge 回收的数量。不新增缓存、YAML 键、依赖、CLI 子命令、C ABI 符号、后台定时器或生产就绪声明。 原加性 ADR-0062 增量仅在显式 full-v2 的普通 HTTP 入站转发上新增精确大写 `POST`（后由 ADR-0064 与 ADR-0065 的有界写方法更新扩展）：要求一个已校验的 ASCII 十进制 `Content-Length`，取值 0 至 65536，并在请求目标语法校验后、路由、DNS、命名上游协商或拨号前，按既有十秒握手期限完整缓冲不透明正文。缺少长度返回固定 411；语法非法长度返回 400、越界长度 413、`Transfer-Encoding` 501、`Expect` 417；GET/HEAD 仍无正文，其他方法仍不支持。认证仍先执行，只有已验证用户名在 POST 上提供 `IN-USER`。既有动作、规范化标头净化、DIRECT 写半关/仅响应传输及命名上游全部适用。选定上游收到恰好一份规范化请求头与已校验正文，携带 `Connection: close` 与单一规范化内容长度；响应期间不再中继第二份客户端载荷，结果不明确的写入失败不重试。字节统计对重写请求字节使用既有 DIRECT `bytes_up` 或命名 `proxied`/节点计数。不新增流式/分块/压缩上传、trailer、`Expect`/100-continue、multipart 解析、任意方法、YAML 键、FFI 动作、控制路由、CLI 开关、依赖、后台工作线程或原生 ABI 符号。这不是通用 HTTP 合规、防请求走私、模糊测试或逐连接资源隔离证据。原加性 ADR-0063 增量随后仅新增核心 `HTTP-METHOD` 规则条件，当时取值限精确大写 `CONNECT`、`GET`、`HEAD` 与 `POST`。`HttpMethod` 是编译期枚举且解析严格；`RouteContext::with_http_method` 携带可选事实，既有三值 AND/OR/NOT 短路求值将缺失事实视为 `Unknown`，因此未知条件取反不会成为真。已认证或开放的真实 HTTP 会话仅在认证后提供自身外层请求解析的方法：CONNECT 隧道保持不透明、方法覆盖标头无效、小写或未知线上方法在路由前拒绝，SOCKS5 不提供 HTTP 方法事实。畸形载荷或规则尾随额外字段以固定 `INVALID_RULE` 失败且不回显输入。双参数离线 explain 没有 HTTP 方法事实，在依赖上下文的规则决定结果时报告 `ROUTE_CONTEXT_UNAVAILABLE` 与 `unavailable_fields:["http_method"]`，不猜测 GET。该原增量不新增 YAML 顶层键、依赖、FFI 动作、控制路由、CLI 开关、后台工作线程或 C ABI 符号。当时 ADR-0064 的历史增量（后由 ADR-0065 扩展）将精确大写 `PUT` 与 `PATCH` 和 `POST` 一并纳入同一有界完整缓冲的不透明转发路径：目标验证之后、路由/DNS/上游协商/拨号之前，在既有十秒握手期限内按一个规范 `Content-Length` 缓冲 0 至 65536 字节。认证仍先执行，仅已验证用户名提供 `IN-USER`。缺少长度为固定 411 及方法特定诊断；语法畸形或重复分帧为 400；数值溢出或超过 65536 为 413；`Transfer-Encoding` 为 501，`Expect` 为 417。GET/HEAD 仍无正文；在该六方法增量中，不支持方法返回固定 501 `only CONNECT, plain GET/HEAD and bounded POST/PUT/PATCH are supported`。一份重写规范头与一份已验证不透明正文仅经 DIRECT 或已认证命名路径写入一次，沿用记账、不发送第二份客户端副本且对结果不明确的写入失败不自动重试；不因 PUT 推定幂等。不新增流式/分块/压缩上传、trailer、`Expect`/100-continue、multipart 解析、通用 CRUD 语义或新 YAML 键/动作/依赖/ABI。该增量新增 `Put` 与 `Patch`；当时只接受 `CONNECT`、`GET`、`HEAD`、`POST`、`PUT`、`PATCH` 六个精确大写值，畸形规则仍返回固定不回显的六值诊断 `INVALID_RULE`。事实仍只来自已认证真实外层 HTTP 方法：普通 PUT/PATCH 提供自身事实，覆盖标头和大小写变体不提供，CONNECT 对隧道载荷方法保持不透明，SOCKS5 与离线 explain 缺少事实且可达时失败关闭；既有三值短路求值不变。当时 FFI 变更仍仅描述性，不新增动作、ABI 符号、配置方言或传输。ADR-0065 是下一项有限加性增量：将精确大写 `DELETE` 作为第四个有界完整缓冲的不透明写方法，与 `POST`、`PUT`、`PATCH` 共用规范单一 `Content-Length` 0 至 65536 字节、既有十秒握手期限、先目标校验后缓冲且随后才路由/DNS/上游协商/拨号，以及认证先执行且仅已验证用户名提供 `IN-USER`。DELETE 缺少长度为固定 411 `plain HTTP DELETE requires exactly one Content-Length`；解析器级畸形或重复分帧为 400；数值溢出或超过 65536 为固定 413 `plain HTTP DELETE body exceeds the 65536-byte limit`；`Transfer-Encoding` 仍为 501、`Expect` 仍为 417；正文不完整或多余尾字节沿用既有固定 400 诊断。GET/HEAD 仍无正文，其他所有方法（包括 OPTIONS、TRACE 及扩展方法）返回固定 501 `only CONNECT, plain GET/HEAD and bounded POST/PUT/PATCH/DELETE are supported`。一份重写规范头和一份已验证不透明正文仅经 DIRECT 或命名路径写入一次，沿用记账、不发送第二份客户端副本且对不明确的写入失败不自动重试；DELETE 保持不透明，不要求空正文或特定响应状态，也不推定任何源站 CRUD 语义、删除行为、一般幂等性或重试策略。不新增流式、分块或压缩上传、trailer、`Expect`/100-continue、multipart 解析、依赖、YAML 键、FFI 动作、控制路由、CLI 开关、后台工作线程或 ABI 符号。在 ADR-0065 增量时，`HttpMethod` 新增 `Delete`，当时只接受 `CONNECT`、`GET`、`HEAD`、`POST`、`PUT`、`PATCH`、`DELETE` 七个精确大写值；畸形规则当时返回固定不回显的七值诊断 `INVALID_RULE`。当时的 DELETE 事实只来自认证后的真实已解析外层 HTTP 请求：普通 DELETE 提供自身事实，小写或未知线上方法在路由前以 501 拒绝，覆盖标头和大小写变体不提供事实，CONNECT 隧道载荷保持不透明，SOCKS5 与离线 explain 缺少事实，既有三值短路在已知兄弟项决定表达式前仍令未知失败关闭。FFI 元数据变更仍仅描述性。ADR-0066 让既有可选有界 health-check.lazy 布尔值对这些自动组实际生效。省略或 null 仍解析为默认 true；只接受布尔值，畸形值保留固定 INVALID_HEALTH_CHECK 拒绝（非自动组为 INVALID_GROUP_OPTION）。运行时 AutoGroupSpec 复制已解析值，不再拒绝懒惰探测。lazy: false 保留主动启动与间隔探测，既有显式按需唤醒仍适用。lazy: true 时每代每组任务等待，不执行任何初始探测或设置间隔定时器；只有既有 Rust FullEngine/RuntimeEngine::probe_group_now、FFI runtime.probe_group_now 或需认证回环 POST /v1/groups/probe 可唤醒它，按不变的探测/信任/方法/状态/阈值/选择语义运行并提交一轮，向合并等待者答复已提交快照，然后回到等待，无自动后续。首次提交轮次前成员为 NOT_YET_PROBED，有效死亡且未实测，路由以 NO_AVAILABLE_PROXY 失败关闭。已提交成功观测保持有效存活及其观测延迟直到显式刷新，即使其年龄原本不再视为新鲜；失败保留既有原始快照与阈值后的有效状态。按 generation 的重载/停止取消与退役而无迟到提交、每组含唤醒者在内的 16 个未完成请求、合并、类型化错误以及不取消轮次的十秒控制等待期限均不变。不新增方法、路由、YAML 键、算法、依赖、持久化或 C ABI 布局。ADR-0068 当时记录为启用核心已解析的可选 Trojan WebSocket 承载，且必须位于强制严格 TLS 内：`yone-transport` 只对具备 TLS 的 Trojan `TransportConfig` 允许 WebSocket，先建立 TLS，再带掩码执行 RFC 6455 升级，最后在加密 WebSocket 字节流内发送 Trojan 请求；运行时只接受 TLS 内的 TCP 或显式 WS，保留核心已校验路径、使用内置 WebPKI 或嵌入 `FullEngine::with_trust_anchors` 的强制证书/主机名校验，并在拨号前以 `WEBSOCKET_HEADERS_UNSUPPORTED` 拒绝非空 `ws-opts.headers`、以 `TROJAN_TRANSPORT_UNSUPPORTED` 拒绝 gRPC 及其他承载。当时证据只限本地合成测试 CA 回环对端，包括默认 WebPKI/错误信任锚拒绝且不回退 DIRECT。ADR-0069 仅取代该自定义标头拒绝：`yone-transport::WebSocketConfig::with_headers` 替换可选有界自定义集合（默认为空），至多 16 个 1..=64 字节的 ASCII 字母数字或连字符名称并忽略 ASCII 大小写唯一，值为 0..=256 字节且仅允许 `0x20..=0x7e` 或 `>= 0x80`（禁止含 HTAB 的 ASCII 控制字节及 DEL）；空、空格与非 ASCII 值原样保留。十个受管/逐跳名称以及忽略 ASCII 大小写的 `Sec-WebSocket-` 命名空间均保留。使用前及写入前均校验；拒绝为固定 `TRANSPORT_WS_INVALID_CUSTOM_HEADERS`，不回显输入。握手发送不变的固定 `GET ... HTTP/1.1`、Host、Upgrade、Connection、Sec-WebSocket-Key 与 Sec-WebSocket-Version 字段，再按传入顺序追加每个经校验的 `name: value` 与 CRLF，最后为终止 CRLF。运行时把有序映射按名称升序仅提供给既有 VLESS WS（无 TLS 明文或可选 TLS 内）与强制严格 TLS 内的 Trojan WSS；构造器拒绝会在连接前映射为 `WEBSOCKET_HEADERS_UNSUPPORTED`，不重试、不回退也不改变信任。`WebSocketConfig` 的 Debug 打印自定义名称并把所有值脱敏为 `<redacted>`；运行时快照、status/stopped 输出和错误不暴露这些字段。自定义值原样发往命名上游且可含秘密；明文 VLESS WS 在线上暴露它们，TLS 终止于上游。不新增核心 YAML 键、依赖、FFI 动作或能力字段、控制路由、C ABI 符号、帧扩展、子协议协商或明文 Trojan。合成的回环检查覆盖解密 TLS 后 VLESS/Trojan WSS 精确字节、无 TLS 的原始明文 VLESS WS 字节、包括空值与重复空格的顺序、回显/计数及脱敏；公共 WebPKI 正向或真实远端证明仍缺失。ADR-0072 新增精确大写 `OPTIONS` 为第八种独立 `HTTP-METHOD` 事实（`HttpMethod::Options`；畸形规则返回固定八值 `INVALID_RULE`）。缺失事实、SOCKS5 与离线 explain 仍未知；只有已认证真实外层 HTTP 方法提供事实，覆盖标头无效，小写或混合大小写 token 在路由前仍不支持。精确 OPTIONS 仅准入无正文普通转发路径：无 Transfer-Encoding，Content-Length 缺失或恰为 ASCII 零；显式零长度标头经真实 OPTIONS 请求的单次逐跳及 Proxy-Authorization 净化重写到达 DIRECT 或已认证命名 HTTP 上游，只写一次、不重试并沿用守恒记账。声明内容或分块传递返回既有固定 501 `request bodies are not supported on plain HTTP forwarding`；请求头后的尾随字节返回既有固定 400 诊断。不新增不透明 OPTIONS 正文、`OPTIONS *`、Allow/CORS/204/207 或方法发现响应生成、重试、配置键、依赖、后台任务或引擎状态；响应仍不透明，方法名不推定幂等。原七方法分组为历史界限。 ADR-0075 为显式 full-v2 自动组增加可选的有界 `health-check.interval-ms`（整数 1..=86400000）与 `health-check.timeout-ms`（整数 1..=600000）别名。省略或 null 表示未设置；畸形、非整数、越界值以及同时非空的既有秒值与别名以固定 INVALID_HEALTH_CHECK 诊断拒绝整份配置，非自动组上的可识别时长键仍为 INVALID_GROUP_OPTION。生效值为整毫秒数，生效超时不得超过生效间隔；未设置的超时别名保留既有五秒默认值（因此仅设 interval-ms 40 会被拒绝，须将 timeout-ms 设为至多 40）。同一调度休眠与单次尝试超时使用这些生效时长。公开 HealthCheck 新增 Option<u32> 类型的 interval_ms 与 timeout_ms 字段及生效值取值方法；既有秒字段保留配置值或默认值，对结构体字面量构成源码级破坏性变化。方法、请求字节、标头、状态/信任策略、失败阈值、滞回、合并、lazy 或显式按需调度、FFI 元数据、控制路由及依赖均不变。ADR-0076 为显式 full-v2 自动组新增可选、有界、仅用于响应的 `health-check.expected-headers`。省略或 null 表示空映射；否则至多 16 个名称到字符串条目，名称是 1–64 字节 ASCII token 且忽略 ASCII 大小写唯一，值为 0–1024 字节。值每字节为 HTAB 或 `0x20..=0x7e`，允许空值，非空值首尾须为 `0x21..=0x7e` 并保留内部空格或 HTAB；名称与值长度合计至多 8192 字节。畸形映射、重复名称、非法字节、条目数及总长超限以固定不回显的 `INVALID_HEALTH_CHECK` 拒绝整份配置；非自动组的已识别键即使值为 null 或空映射也仍报 `INVALID_GROUP_OPTION`，懒惰自动组同样验证。`yone-core` 导出带 `name`/`value` 取值方法和脱敏 `Debug` 的 `HealthExpectedHeader`；公开 `HealthCheck.expected_headers: Vec<HealthExpectedHeader>` 对下游穷尽字面量或模式是源码级变化。名称规范化为 ASCII 小写并排序。既有 expected-status 策略匹配后，每个配置名称须出现，并且所有同名已解析响应字段（忽略 ASCII 名称大小写、对原始值去除首尾 SP 或 HTAB）须按字节、大小写敏感地精确等于配置值；缺失、不匹配或冲突重复通过既有原始失败记账与滞回提交新的固定失败结果 `HEALTH_HTTP_UNEXPECTED_HEADER`。状态不匹配仍以 `HEALTH_HTTP_UNEXPECTED_STATUS` 优先。请求、方法、字节、expected-status 逻辑、TLS 信任、超时、发往上游的标头、快照、懒惰/按需调度及合并均不变；配置的名称和值脱敏，绝不发送或复制到快照。不改变 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议或 C ABI 符号； ADR-0077 为显式 full-v2 自动组新增可选、仅用于响应的有界 `health-check.expected-body`：单个 0–1024 字节 UTF-8 YAML 字符串原样保留，包括换行、内部空白和非 ASCII 字节。省略或 `null` 为缺席；错误类型或超长以固定 `INVALID_HEALTH_CHECK` 原子拒绝，非自动组上的已识别键仍报 `INVALID_GROUP_OPTION`，懒惰组同样校验。`yone-core` 导出 `HealthExpectedBody`，提供 `value()`、`Clone`/`PartialEq`/`Eq` 与脱敏 `Debug`，并新增公开 `HealthCheck.expected_body: Option<HealthExpectedBody>`；这对下游穷尽字面量/模式是源码级变化，字节绝不进入快照。仅配置后在期望状态与全部期望响应标头通过时，既有探测才检查实体：HEAD 及 `1xx`/`204`/`205`/`304` 要求空期望；其他响应拒绝任意 Transfer-Encoding，要求恰有一个有效十进制 Content-Length 等于期望字节数，只读取并比较该有界声明范围，不规范化也不越界读取。失败按 ADR-0077 分别为 `HEALTH_HTTP_UNEXPECTED_BODY`、`HEALTH_INVALID_RESPONSE`、`HEALTH_RESPONSE_UNSUPPORTED_FRAMING`、`HEALTH_INCOMPLETE_BODY` 或 `HEALTH_READ_FAILED`，并作为普通负向原始探测观测按既有阈值与滞回提交。既有每次尝试超时涵盖该有界读取。请求、方法、信任、发往上游标头、时序配置、调度、懒惰/按需合并、类型化错误与快照其余均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议或 C ABI 符号；证据仅合成回环/测试 CA。 ADR-0078 为显式 full-v2 自动组新增可选有界响应实体前缀断言 `health-check.expected-body-prefix`：非空 1–1024 字节 UTF-8 YAML 字符串原样保留。省略或 `null` 为缺席；空串、畸形或超长值以固定不回显 `INVALID_HEALTH_CHECK` 原子拒绝，非自动组上的已识别键仍为 `INVALID_GROUP_OPTION`，懒惰自动组同样校验。`yone-core` 导出 `HealthExpectedBodyPrefix`，提供 `value()`、`Clone`/`PartialEq`/`Eq` 与脱敏手写 `Debug`；公开 `HealthCheck.expected_body_prefix: Option<HealthExpectedBodyPrefix>` 对穷尽字面量/模式是源码级变化。精确 expected-body 与前缀配置冲突，包括空精确字节与非空前缀同时配置，固定报 `INVALID_HEALTH_CHECK`。配置后的前缀检查仅在期望状态与已配置响应标头通过后运行；HEAD 及 `1xx`/`204`/`205`/`304` 不检查帧即完成，且不能满足非空前缀。其他响应以 `HEALTH_RESPONSE_UNSUPPORTED_FRAMING` 拒绝 Transfer-Encoding 或缺失 Content-Length，以 `HEALTH_INVALID_RESPONSE` 拒绝重复、空、带符号、非十进制或溢出的长度。声明长度短于前缀时不读取，以 `HEALTH_HTTP_UNEXPECTED_BODY` 失败。否则仅从实体偏移零按前缀字节数比较，使用已缓冲字节和有界读取；忽略额外已缓冲字节，不等待声明尾部或连接关闭，也不验证后续帧。字节不等为 `HEALTH_HTTP_UNEXPECTED_BODY`，提前 EOF 为 `HEALTH_INCOMPLETE_BODY`，I/O 失败为 `HEALTH_READ_FAILED`，既有每次尝试超时涵盖该有界读取并记录 `HEALTH_TIMEOUT`。失败按既有阈值/滞回仍为普通原始负向结果；成功前缀可提交延迟。ADR-0077 精确正文及未配置断言行为不变。请求字节、调度、信任、重试、FFI 元数据/动作/模式、路由、CLI、依赖、协议与 C ABI 均不变；证据仅合成回环/测试 CA。ADR-0079 为显式 full-v2 自动组增加可选有界 `health-check.max-response-header-bytes`（无符号 YAML 整数 256–65536；省略/`null` 保留 16384），畸形/越界值固定 `INVALID_HEALTH_CHECK`，非自动组上的已识别键为 `INVALID_GROUP_OPTION`，懒惰组同样校验。公开 `HealthCheck.max_response_header_bytes: Option<u32>` 与 `response_header_limit_bytes()` 对穷尽源码匹配是变化；上限覆盖完整响应头（状态行、字段与 CRLFCRLF），在缓冲时、解析/状态/标头/正文处理之前执行。超限为原始 `HEALTH_RESPONSE_TOO_LARGE`，无成功延迟且记账不变；不改变请求字节、时序、正文读取器、FFI 元数据/动作、路由、CLI、依赖、协议或 ABI；仅合成证据。ADR-0080 为显式 full-v2 自动组增加可选有界 `health-check.max-response-header-fields`（无符号 YAML 整数 1–256 个已解析响应标头字段；省略/`null` 不增加单独计数上限），畸形/越界值固定 `INVALID_HEALTH_CHECK`，非自动组上的已识别键为 `INVALID_GROUP_OPTION`，懒惰组同样校验。公开 `HealthCheck.max_response_header_fields: Option<u16>` 与 `response_header_limit_fields()` 对穷尽源码匹配是变化。完整响应头适合字节上限并成功解析后，计数覆盖每个已解析字段行（含重复名、空值与元数据），不含状态行与最终空行；超限为原始 `HEALTH_RESPONSE_TOO_MANY_HEADERS`，先于期望状态/标头/正文断言且不读取正文，恰好相等继续，字节与语法失败优先。不改变请求字节、时序、正文读取器、FFI 元数据/动作/模式、路由、CLI、依赖、协议或 ABI；仅合成证据。 ADR-0081 为显式 full-v2 自动组增加可选有界 `health-check.accept-chunked-body`（YAML 布尔值，默认 false）；固定不回显 `INVALID_HEALTH_CHECK` 拒绝非布尔值及未同时配置精确或前缀正文期望的 true，既有精确/前缀冲突与类型优先级保留，非自动组上的已识别键为 `INVALID_GROUP_OPTION`，懒惰组同样校验。公开 `HealthCheck.accept_chunked_body: bool` 对穷尽源码可见，并导出 `MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES = 8192`；快照不复制标志或断言。无正文期望时不读取正文。状态/标头检查后，仅显式启用、含实体、恰有一个已解析忽略大小写等于 `chunked` 的编码且无 `Content-Length` 的响应进入严格有界解码器：以 CRLF 结束的非空 ASCII 十六进制大小、声明数据及 CRLF、零终块与紧邻空尾部 CRLF；不接受扩展、非空尾部、其他或叠加编码、解压或重试。扩展/非空尾部为 `HEALTH_RESPONSE_UNSUPPORTED_FRAMING`，语法/长度歧义为 `HEALTH_INVALID_RESPONSE`，提前 EOF 为 `HEALTH_INCOMPLETE_BODY`。至多计入 8192 个实际消费的线上字节，需要更多则 `HEALTH_CHUNKED_BODY_TOO_LARGE`。精确模式要求完整相等并校验到空尾部；前缀在字节匹配后即返回，不再检查余部或 EOF。不等/额外字节为 `HEALTH_HTTP_UNEXPECTED_BODY`，I/O 为 `HEALTH_READ_FAILED`，每次尝试超时涵盖解码。失败是无成功延迟的原始负向结果；成功断言可提交延迟。零实体 HEAD/无正文状态、未启用路径、请求字节、时序、阈值、滞回、信任、路由、懒惰/合并及 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 不变；仅合成回环/测试 CA 证据。 ADR-0082 随后只为显式 full-v2 自动组的精确 `POST` 新增一个可选有界静态 `health-check.request-body`：省略/`null` 不配置正文，YAML UTF-8 字符串须为 1 至 1024 字节并逐字节保留（含空白、换行、制表符与 Unicode）。错误类型或长度、合法非 POST 配对及畸形配置以固定不回显 `INVALID_HEALTH_CHECK` 失败关闭；非自动组上已识别键为 `INVALID_GROUP_OPTION`，懒惰组同样校验。导出 `MIN_HEALTH_REQUEST_BODY_BYTES = 1`、`MAX_HEALTH_REQUEST_BODY_BYTES = 1024`、`HealthRequestBody::value() -> &str`、脱敏 `Debug` 与新的公开 `HealthCheck.request_body: Option<HealthRequestBody>`，对穷尽使用的下游属于源码级变化。未配置探测保持旧字节。配置后 POST 在 `Connection: close` 后、配置标头前以 UTF-8 字节长度填写 `Content-Length`，再在标头块之后一次写出原样正文；写入失败为 `HEALTH_WRITE_FAILED`，无重试或正向记账。探测断言、超时、阈值、滞回、信任、懒惰/合并与原始负向记账其余不变；不新增自动换用方法、JSON 校验、编码、模板、内容类型、分块、重定向、重试、FFI 元数据/动作/模式、路由、CLI、依赖或协议/ABI。证据仅合成回环/测试 CA。 ADR-0083 随后为显式 full-v2 自动 `url-test`、`fallback` 与 `load-balance` 组新增可选有界 `health-check.forbidden-headers`。它是 0 至 16 个响应标头名的 YAML 序列，每名为 1 至 64 字节 ASCII HTTP token 且忽略 ASCII 大小写唯一，保留原拼写并按 ASCII 小写排序；省略、`null` 或 `[]` 不新增禁止项。错误形态、类型、长度或 token、重复及与已配置 `expected-headers` 忽略 ASCII 大小写重叠，均以固定不回显 `INVALID_HEALTH_CHECK` 原子拒绝；非自动组上的已识别键为 `INVALID_GROUP_OPTION`，懒惰自动组同样校验。新公开字段 `HealthCheck.forbidden_headers: Vec<String>` 对穷尽字面量与模式是源码级破坏；不新增具名类型、常量、枚举或重导出。完整有界标头解析及字节/字段上限、期望状态和正向期望标头检查先于禁止项检查，后者又先于任何精确、前缀或显式启用 chunked 正文读取。任一完整已解析字段名称忽略 ASCII 大小写匹配禁止项时，无论其值、空值或重复次数，均以原始 `HEALTH_HTTP_FORBIDDEN_HEADER` 失败；不做子串匹配，不与期望标头重叠时允许响应固有字段名。空列表及此前线上字节不变；原始失败记账、阈值、滞回、信任、调度、脱敏、重试以及 FFI/控制/CLI/依赖/协议/ABI 表面不变。ADR-0084 随后为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。非布尔值以固定不回显 `INVALID_HEALTH_CHECK` 原子拒绝；`true` 必须已有精确 `expected-body`（包括空串）或 `expected-body-prefix`，否则以固定不回显 requires 错误拒绝配置，`false` 则无正文期望也合法。类型校验先于配对/冲突检查；既有精确/前缀冲突与 `accept-chunked-body` 配对错误保留优先级。非自动组拒绝任何已识别键为 `INVALID_GROUP_OPTION`，懒惰自动组同样校验。公开 `HealthCheck.expected_body_ascii_case_insensitive: bool` 对穷尽字面量与模式为源码级新增；不新增具名类型、常量、枚举、重导出、FFI 元数据/动作/模式、路由、CLI、依赖、协议或 ABI。`true` 时只有已配置的精确、前缀及显式启用分块的期望实体字节比较折叠 ASCII A-Z/a-z；非 ASCII UTF-8 与所有其他字节保持精确，长度不变。既有声明长度要求、前缀界限与保持打开时成功、严格分块成帧及已消费字节预算、有界状态/标头/禁止标头/响应优先级、结果字符串、正向延迟、原始负向尝试与失败阈值/滞回、懒惰调度/合并、信任、选择及线上请求字节均不变。不引入 Unicode 折叠或规范化、区域敏感比较、解析、解码、解压或模板。证据仅合成明文/测试 CA TLS。ADR-0085 接着为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，省略或 `null` 默认 `false`。非布尔值，以及没有非空 `expected-headers` 映射时设为 `true`，均以固定不回显 `INVALID_HEALTH_CHECK` 原子拒绝；类型错误先于配对/冲突，既有正文冲突与正文启用配对错误保留优先级，非自动组的已识别键产生 `INVALID_GROUP_OPTION`，懒惰自动组同样校验。公开 `HealthCheck.expected_headers_ascii_case_insensitive: bool` 对穷尽字面量与模式是源码级新增；不新增具名类型、常量、枚举、重导出、FFI 元数据/动作/模式、路由、CLI、依赖、协议或 ABI。为 `true` 时仅已配置期望响应标头的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写，既有外层 OWS 裁剪与至少出现一次字段检查不变，且每个同名出现都必须匹配。非 ASCII UTF-8、标点、空白、数字与空值保持精确。状态/标头/禁止标头/正文顺序、上限、结果字符串、延迟/原始记账、阈值/滞回、懒惰调度/合并、信任、选择及线上请求字节均不变；快照保持脱敏。不引入 Unicode/区域折叠、规范化、解析、解码或模板；证据仅合成明文/测试 CA TLS。 ADR-0086 随后为显式 full-v2 扁平 `url-test`、`fallback` 与 `load-balance` 自动组新增可选有界 `health-check.host-header`：由 1 至 255 个可见 ASCII 字节（`0x21..=0x7e`）组成的静态 YAML 字符串，作为不透明字段值逐字节保留；省略或 `null` 保持与先前完全相同的 URL 派生 Host 字节。错误类型、空字符串、空白、控制/DEL 字节、非 ASCII UTF-8 或超长值以固定不回显 `INVALID_HEALTH_CHECK` 原子拒绝；非自动组上的已识别键使用 `INVALID_GROUP_OPTION`，懒惰自动组同样校验。仅替换每次内层探测请求唯一的固定 `Host` 字段值；拨号目标、端口、外层代理 `CONNECT`、请求目标、TLS 服务器身份与验证、信任及路由均不变。`yone-core` 新增公开 `HealthHostHeader`，提供 `value() -> &str` 与脱敏 `Debug`，并新增 `MAX_HEALTH_HOST_HEADER_BYTES = 255` 与 `HealthCheck.host_header: Option<HealthHostHeader>`；该字段对穷尽字面量与模式是源码级变化。快照省略配置值与配置名。方法、配置标头、POST 请求正文与响应断言可与覆盖共存；结果、延迟与原始负向记账、阈值/滞回、调度/合并、懒惰行为及脱敏其余不变。不新增重试、重定向、模板、重复 Host 字段、FFI 元数据/动作/模式、控制路由、CLI、依赖、协议特性或 C ABI；证据仅合成明文/测试 CA TLS。 ADR-0087 新增有界 full-v2 `IN-PORT,<端口>,<动作>` 规则条件，可直接使用或置于 `AND`/`OR`/`NOT` 内，沿用既有以 `/` 分隔、取值 `1..=65535` 的升序数值端口与范围 `PortSet` 语法；畸形或尾随字段以固定不回显 `INVALID_RULE` 拒绝。公开 `RouteContext` 新增 `in_port: Option<u16>`（`new` 默认 `None`）与 `with_in_port(u16)`；`Some(0)` 校验失败并返回 `INVALID_CONTEXT`，`RuleCondition::InPort(PortSet)` 是新增穷尽匹配变体，因此公开上下文字面量与穷尽匹配属于源码级变化。真实运行时 HTTP CONNECT、普通 HTTP 与 SOCKS5 CONNECT 会话传递自身已接受 TCP 监听器的端口；该事实独立于目标端口与来源端口。缺失事实为三值 `Unknown`，除非外围逻辑无需该事实即可决定，否则失败关闭；离线 `explain` 没有已接受套接字，以 `ROUTE_CONTEXT_UNAVAILABLE` 报告 `in_port` 不可用。旧版将 `IN-PORT` 作为不支持规则拒绝。不新增 FFI 元数据/动作/模式或 explain 字段、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号；仅观察已接受的回环 TCP 监听器，不覆盖 UDP/QUIC/TUN、多监听器或套接字归属。证据仅合成回环。ADR-0088 为显式 full-v2 新增有界 `IN-IP-CIDR,<IPv4 CIDR>,<动作>` 与 `IN-IP-CIDR6,<IPv6 CIDR>,<动作>` 规则条件，可直接使用或置于 `AND`/`OR`/`NOT` 内，沿用既有有界 `IpNetwork` 语法与按地址族的前缀匹配。畸形或地址族不符的值以固定不回显 `INVALID_RULE` 拒绝；二者均非目的 IP 规则，`no-resolve` 以 `UNSUPPORTED_RULE_OPTION` 拒绝。`RouteContext` 新增公开 `in_ip: Option<IpAddr>`（默认 `None`）与 `with_in_ip(IpAddr)`；`RuleCondition::InIpCidr(IpNetwork)` 与 `RuleCondition::InIpCidr6(IpNetwork)` 为新增穷尽匹配变体。真实运行时会话将自身已接受 TCP 套接字的本地地址提供给 HTTP CONNECT、普通 HTTP 与 SOCKS5 CONNECT 路由，独立于目标/来源地址、端口与入站协议。缺失事实为三值 `Unknown`，除非外围逻辑无需该事实即可决定，否则失败关闭；离线 `explain` 以 `ROUTE_CONTEXT_UNAVAILABLE` 报告 `in_ip` 不可用。旧版拒绝两种条件。不新增 FFI 元数据/动作/模式或 explain 字段、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号；仅覆盖已接受本地 TCP 监听地址，不包含接口枚举、UDP/QUIC/TUN 或系统套接字归属。公开上下文字面量与穷尽规则匹配属于源码级变化。核心 `full_v2_rules` 共 25 个通过测试，含三个 ADR-0088 用例；旧版 `qf06_policy` 通过 19 个用例；运行时 `full_engine` 共 11 个通过测试，含一个 ADR-0088 真实会话用例；证据仅合成回环。 ADR-0089 为显式 full-v2 扁平自动 `url-test`、`fallback` 与 `load-balance` 组新增可选有界 `health-check.tls-server-name`。值为 1 至 253 个可见 ASCII 字节（`0x21..=0x7e`）的静态 YAML 字符串，由内核原样保留且仅对 `https://` URL 合法；省略或 `null` 保留 URL 主机的身份。错误类型、越界或纯 HTTP 配对以固定不回显 `INVALID_HEALTH_CHECK` 原子拒绝；非自动组上的已识别键使用 `INVALID_GROUP_OPTION`，懒惰自动组同样校验。运行时准备通过既有 `TlsClientBuilder::new` 验证 DNS/IP 语法，在任何探测前以固定不回显 `GROUP_HEALTH_INVALID_TLS_SERVER_NAME` 拒绝非法名。合法覆盖仅改变 HTTPS 探测的证书验证身份与 SNI：DNS 名发送该 SNI，IP 字面量不发送 SNI。拨号目标与端口、外层 CONNECT、HTTP Host（由 `host-header` 独立控制）、配置的信任锚、严格链/名校验、请求/响应契约、计时、原始失败记账、阈值/滞回、调度/合并与懒惰行为均不变。不匹配后不回退 URL 身份，不以明文回退，不绕过验证，不新增重试、动态模板、FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 变更。`yone-core` 新增公开 `HealthTlsServerName`（`value() -> &str` 与脱敏 `Debug`）、`MAX_HEALTH_TLS_SERVER_NAME_BYTES = 253` 与 `HealthCheck.tls_server_name: Option<HealthTlsServerName>`；该字段对穷尽字面量与模式是源码级变化。快照省略覆盖值与配置名。核心 `full_v2_groups` 共 42 个通过测试，含两个 ADR-0089 用例；运行时 `full::health::tests` 共 21 个，含一个新准备用例；`full_health_headers` 共 29 个，含两个仅使用回环与显式本地测试 CA 信任的新合成 TLS 正例及被拒握手用例。 ADR-0090 有限更新：显式 full-v2 `dns.bootstrap-hosts` 现将同一有界静态表扩展至命名 `tls://` DoT 名称服务器主机名，而不只覆盖 DoH URL 主机名。表语法与界限不变；仅按 URI 主机名显式映射的命名 DoT 端点取得一个映射 IP 作为 socket 对端，并保留各端点 URI 端口或默认 853。`server_name` 身份或否则 URI 主机名成为显式小写 TLS 身份与 SNI；映射只提供对端。缺失或多个映射地址以固定不回显 `INVALID_DNS_CONFIG` 原子拒绝；畸形形态仍为 `UNSUPPORTED_DNS_FEATURE`。数字 DoT 对端忽略以 `server_name` 为键的映射，允许同主机不同端口的命名端点；DoH 继续使用全部映射地址且每主机名一个有效端口。只有 DoH bootstrap 映射注册至传输层，未用映射不传递。不改变公开 Rust API 形状、YAML 键、FFI 动作/模式、控制路由、CLI 命令、依赖、信任设置、解析器/缓存行为或 C ABI 符号；既有描述性 FFI 元数据字符串原地更新。合成注入的映射级测试覆盖规范化、单 IP 约束与命名 DoT 改写，不声称实际命名 DoT TLS 握手、公共 WebPKI 或真实远端校验。 ADR-0091 为显式 full-v2 扁平自动 `url-test`、`fallback` 与 `load-balance` 组新增可选有界 `health-check.user-agent`。值为原样保留的 1 至 1024 个 ASCII 字节的静态 YAML 字符串：内部允许水平制表符和可见 ASCII，首尾字节必须为可见 ASCII。空串、仅空白、前后空白、非制表符控制字符、DEL、非 ASCII 与错误类型以固定不回显 `INVALID_HEALTH_CHECK` 原子拒绝；非自动组上的已识别键以 `INVALID_GROUP_OPTION` 拒绝，懒惰自动组同样校验。运行时准备仅替换 GET、HEAD、OPTIONS 与 POST 探测内层 HTTP 固定 `User-Agent` 字段的值；省略或 `null` 保留 `yone-health/1`。拨号目标与端口、外层 CONNECT、Host/host-header、TLS 验证身份/SNI 与信任锚、其他固定或配置标头、POST 请求正文与内容长度、响应断言及优先顺序、结果码、计时、原始失败记账、阈值/滞回、调度/合并、懒惰行为与快照均不变。自定义 `headers` 仍保留 `User-Agent`；不新增动态模板、重试、FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 变更。新增公开 `HealthUserAgent`（`value() -> &str` 与脱敏 `Debug`）、`MAX_HEALTH_USER_AGENT_BYTES = 1024` 与 `HealthCheck.user_agent: Option<HealthUserAgent>`；该字段对穷尽字面量与模式是源码级变化。定向测试通过：核心 `full_v2_groups` 共 44 个通过用例，含两个 ADR-0091 用例；运行时 `full::health::tests` 共 22 个，含一个新请求字节用例；`full_health_headers` 共 31 个，含两个使用普通合成明文与显式本地测试 CA 的 TLS 对端的新用例。证据仅合成回环/测试 CA。 ADR-0092 为显式 full-v2 扁平 `url-test`、`fallback` 与 `load-balance` 自动组新增可选 `health-check.request-body-base64`：规范带填充标准 Base64 的 YAML 字符串，解码 1–1024 字节，编码长度含端 4–1368 且为四的倍数，仅标准字母表及未用低位为零的规范尾部填充。省略或 `null` 保留所有旧请求字节。非规范编码、尾位或填充、空白、URL 安全字母表、非 ASCII 输入、错误类型、解码为零或超过 1024、编码超长及畸形值以固定不回显 `INVALID_HEALTH_CHECK` 原子拒绝。该键要求精确 `POST`，在既有方法与普通 `request-body` 校验后检查；同时配置两正文键即使分别合法也以固定 `INVALID_HEALTH_CHECK` 冲突拒绝。非自动组的已识别键以 `INVALID_GROUP_OPTION` 拒绝；lazy 同样校验。公开 `HealthRequestBodyBase64` 暴露已解码 `bytes() -> &[u8]` 且 `Debug` 脱敏；新增 `MIN_HEALTH_REQUEST_BODY_BASE64_ENCODED_BYTES = 4`、`MAX_HEALTH_REQUEST_BODY_BASE64_ENCODED_BYTES = 1368` 与 `HealthCheck.request_body_base64: Option<HealthRequestBodyBase64>`，该公开字段对穷尽字面量与模式是源码级变化。运行时复制不可变已解码字节，仅对配置的 POST 在请求头块后、flush 前一次发送原始八位组，`Content-Length` 等于解码字节长度；线上为原始字节，不是 Base64 文本。Host/TLS/User-Agent 覆盖、方法、标头、响应断言及优先顺序、结果、计时、阈值/滞回、lazy 调度/合并与原始失败记账均不变；写入失败返回 `HEALTH_WRITE_FAILED`，不重试、不续写、不 flush、不正向记账，快照省略该键与两种表示。不新增 JSON/模式验证、运行时编解码、压缩、multipart、模板、分块上传、重定向、重试、幂等保证、自动方法转换、FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更。定向测试通过：核心 `full_v2_groups` 共 46 个，含两个 ADR-0092 用例；运行时 `full::health::tests` 共 23 个，含一个新解码字节/写入失败用例；`full_health_headers` 共 33 个，含两个使用普通本地合成明文与显式信任自定义测试 CA 的 TLS 对端的新用例。证据仅合成回环/自定义测试 CA。 ADR-0093 为同一批显式 full-v2 扁平 `url-test`、`fallback` 与 `load-balance` 自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 的 YAML 字符串一次解码为 1 至 1024 个原始字节，编码长度含端 4 至 1368 且为四的倍数，仅标准字母表及未用位为零的规范尾部填充。省略或 `null` 保持此前行为。非规范编码或尾位、缺失或错位填充、空白、URL 安全字母表、非 ASCII 输入、错误类型、解码为空或超过 1024、编码超长均以固定不回显 `INVALID_HEALTH_CHECK` 原子拒绝。有效值与 `expected-body`（包括空串）及 `expected-body-prefix` 互斥；畸形 Base64 先于冲突报错，两个旧字符串键都存在时旧精确对前缀冲突优先，未配置字符串键时既有选择加入要求错误保留顺序。非自动组已识别键返回 `INVALID_GROUP_OPTION`；lazy 组同样校验。公开 `HealthExpectedBodyBase64` 暴露已解码 `bytes() -> &[u8]` 且 `Debug` 脱敏；新增编码常量 `MIN_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES = 4`、`MAX_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES = 1368` 与源码级变化字段 `HealthCheck.expected_body_base64: Option<HealthExpectedBodyBase64>`。运行时只使用既有有界精确单一 `Content-Length` 原始实体路径，区分大小写逐八位组比较，不接受 chunked、不折叠 ASCII、不新增结果码：状态、期望头与禁止头优先级、分帧与读取界限、无实体失败、计时、阈值/滞回、lazy 调度/合并、信任、原始记账、线上字节与快照脱敏均不变。不新增 JSON/模式验证、运行时 Base64 编解码、压缩、字符集转码、前缀匹配、Unicode 折叠、模板、重定向、重试、FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；解码期望不作为秘密受到调试脱敏保护。定向测试通过：核心 `full_v2_groups` 共 48 个，含两个 ADR-0093 用例；运行时 `full::health::tests` 共 24 个，含一个新原始二进制匹配器用例（运行时库 64 个）；`full_health_headers` 共 35 个，含两个新用例：保持打开的本地合成明文 HTTP 与显式信任自定义测试 CA 的 TLS 正例，以及十三个明文与一个受信 TLS 负例。证据仅合成回环/自定义测试 CA。 **ADR-0094：有界原始 Base64 期望响应正文前缀（有限更新）。** 显式 full-v2 扁平 `url-test`、`fallback` 与 `load-balance` 自动组新增可选 `health-check.expected-body-base64-prefix`：规范带填充标准 Base64 一次解码为 1..1024 个非空原始字节（编码 4..1368、为四的倍数、标准字母表、规范末尾填充、未用位为零）。省略/`null` 表示未配置；畸形/错误类型/越界以固定不回显的 `INVALID_HEALTH_CHECK` 原子拒绝，lazy 同样验证，非自动组出现已识别键报 `INVALID_GROUP_OPTION`。它与 `expected-body`（含空串）、`expected-body-prefix` 及 `expected-body-base64` 互斥；新值畸形先于冲突，旧冲突保持优先级与消息，且新键不满足 chunked 接受或 ASCII 折叠的旧字符串期望要求。`yone-core` 新增 `HealthExpectedBodyBase64Prefix`（`bytes() -> &[u8]`、脱敏 `Debug`）与源码级变化 `HealthCheck.expected_body_base64_prefix`，复用既有编码长度常量。运行时只用既有有界原始单一 `Content-Length` 前缀路径，区分大小写，关闭 chunked 接受与 ASCII 折叠。状态、期望头与禁止头检查先于正文；分帧、无效/重复长度、声明长度过短、有界前缀读取、不匹配、提前 EOF 及读取/超时结果均沿用。前缀匹配后忽略未读声明尾与对端关闭。结果、延迟、原始负向记账、阈值/滞回、lazy 调度/合并、信任/选择及线上字节/快照脱敏均不变；不新增常量、枚举/结果变体、FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 符号；解码期望不作为秘密受到保护。定向测试通过：核心 `full_v2_groups` 共 50 个含两个 ADR-0094 用例，运行时 `full::health::tests` 共 25 个含一个新内联用例（运行时库 65 个），`full_health_headers` 共 37 个含两个新用例：保持打开的本地合成明文与显式信任自定义测试 CA 的 TLS 正例只读取二进制前缀，另加十四个明文与一个受信 TLS 负例。证据仅合成回环/自定义测试 CA。 |
| `yone-ffi` | 稳定 C ABI、句柄存活/代次、版本、序列化校验、错误映射、线程/所有权、禁止 unwind 跨边界 | 路由/规则、网络策略、把 Rust 内部布局暴露给宿主 | C ABI v1 保留三个冻结符号、严格 JSON 信封、有界所有权字符串与 panic 围栏。v0.2.0 增加计算型 `core.capabilities`（含有界 `full_v2` 功能声明）、有界脱敏离线 `core.preview_config`/`core.import_preview`，以及加性运行时重载/组/选择与只读健康观测操作。编译旧版发现标记仍为 `candidate: true, accepted: false`；`core.info.version` 历史冻结，`core.capabilities.version` 报告包版本。尚未发布的接线将 full-v2 句柄的门面、CLI、控制与 FFI 解释转发至 plan-aware `FullEngine::explain`，离线且无健康探测或选择副作用；旧版决策保持冻结。加性 `runtime.health` 方法与 `full_v2.health_observation_methods` 能力声明只暴露既有快照，不配置或触发探测；ADR-0053 最初增加仅嵌入方的异步 Rust `FullEngine::probe_group_now`/`RuntimeEngine::probe_group_now` 请求，每组限十六个未完成调用者；加性 ADR-0054 经 FFI `runtime.probe_group_now` 暴露同一动作并声明 `full_v2.health_probe_methods`，而 `runtime.health`/`health_observation_methods` 仍只读。ADR-0067 后续只为有界附加探测字段新增描述性 `full_v2.automatic_groups.requires.headers` 元数据，不新增 FFI 动作或 ABI 符号。这两个 Rust 与 FFI 增量当时未新增 CLI 子命令或控制触发；后续 ADR-0055 另增认证回环动作，不改变这一 FFI 表面。ADR-0048 以加性 `runtime.dns_cache_stats` 与 `runtime.clear_dns_cache` 暴露既有缓存观测/清空操作，并声明 `full_v2.dns_cache_observation_methods`/`dns_cache_control_methods` 元数据，统计为纯读而清空使用句柄生命周期门；ADR-0056 原始增量未新增 FFI 方法、能力字段或 ABI 变化。加性 ADR-0057 随后将同一选择性运行时操作接入 `runtime.invalidate_dns_host`，新增 `full_v2.dns_cache_selective_invalidation_methods` 并使用句柄生命周期门；成功 data 仅 `{"invalidated":BOOLEAN}`。既有 FFI 动作仍为聚合观测与整份解析器清空，不改变 C ABI 符号或签名；原始仅 Rust 的 ADR-0058 域树增量当时不新增 FFI 方法、能力字段、控制路由或 ABI 变更，既有聚合与精确主机适配器保持不变。后续加性 ADR-0059 以 FFI `runtime.invalidate_dns_subtree`、独立的 `full_v2.dns_cache_subtree_invalidation_methods` 声明和受句柄生命周期门保护的路径暴露同一域树操作，仅返回 `{"invalidated":BOOLEAN}` 且不回显 apex；其 FFI 与认证本地控制适配器不新增 C ABI 符号、缓存、调参键或路由代际推进。加性 ADR-0060 随后以相同 FFI 句柄门模式新增严格 `runtime.invalidate_dns_host_type`，仅返回 `{"invalidated":BOOLEAN}`，另有独立 `full_v2.dns_cache_type_invalidation_methods`；对应认证本地控制动作为 `POST /v1/dns-cache/invalidate-type`。这些类型级适配器复用既有解析器，不新增 C ABI 符号、缓存、依赖、调参键或路由代际推进。既有聚合、精确主机与域树操作及元数据保持契约。加性 ADR-0061 另行把仅过期回收接入 FFI `runtime.purge_expired_dns_cache`（严格仅 runtime 参数、生命周期门、脱敏 `data:{"removed":整数或null}` 与 `full_v2.dns_cache_expiry_methods` 元数据），以及认证本地控制 `POST /v1/dns-cache/purge-expired`；不新增 C ABI 符号、缓存算法、调参或路由代际行为。 原 ADR-0062 增量仅公开当时 GET/HEAD/POST 范围的描述性 `full_v2.plain_http_forwarding` 状态（单一 Content-Length 最多 65536 字节、完整缓冲不透明正文、不支持 Transfer-Encoding/Expect/流式），并向 `full_v2.inbound_authentication.protocols` 加入 `http_forward_bounded_post`；该增量当时不新增 FFI 动作、C ABI 符号、后台状态或传输实现。原 ADR-0063 增量随后仅公开当时精确大写四方法条件的描述性 `full_v2.http_method_rules` 元数据，记载真实外层 HTTP 事实来源、SOCKS5/离线 explain 的不可用事实、三值短路及不检查隧道或覆盖标头；该增量当时不新增 FFI 动作、C ABI 符号、控制路由、配置方言或传输实现。当时 ADR-0064 的历史增量（后由 ADR-0065 扩展）只更新这一描述性能力表面：`http_method_rules.allowed_values` 当时包含六个精确大写方法；`plain_http_forwarding.methods` 列出 GET/HEAD/POST/PUT/PATCH，`bounded_write_methods` 列出 POST/PUT/PATCH；共享 `bounded_write_body` 描述单 Content-Length、65536 字节、不透明完整缓冲、无传输编码、无 Expect、无流式策略；原 `post` 策略对象作为兼容别名保持相同形状；`inbound_authentication.protocols` 保留 `http_forward_bounded_post`，新增 `http_forward_bounded_put` 与 `http_forward_bounded_patch`。该增量不改变 FFI 动作、控制路由、C ABI 符号、配置方言、传输实现或 `core.info` 基线。在 ADR-0065 增量时，仅扩展了这些描述性元数据：当时 `http_method_rules.allowed_values` 包含含 DELETE 在内的七个精确大写方法；当时 `plain_http_forwarding.methods` 列出 GET/HEAD/POST/PUT/PATCH/DELETE，`bounded_write_methods` 列出 POST/PUT/PATCH/DELETE；共享 `bounded_write_body` 保持同一有界不透明策略，原 `post` 对象仍是同形兼容别名，`inbound_authentication.protocols` 当时保留以前名称并新增 `http_forward_bounded_delete`。该增量未新增 FFI 动作、控制路由、C ABI 符号、配置方言或传输实现，也未改变 `core.info` 基线。加性 `full_v2.inbound_authentication` 能力对象描述这些有界准入设置，不增加符号或操作。同一 ADR-0066 增量只把描述性 full_v2.automatic_groups.requires.lazy 能力成员从布尔 false 更新为对象：config_key 为 "lazy"，optional 为 true，null_uses_default 为 true，default 为 true，modes 将布尔 false 映射到 "eager_startup_and_interval_rounds"、布尔 true 映射到 "explicit_on_demand_only_no_automatic_rounds_or_timers"，且 retains_committed_observations_until_explicit_refresh 为 true。这一非加性元数据形状变更要求预期布尔值的消费者适配；不新增 FFI 动作、参数、结果、错误、C ABI 符号、配置方言或 core.info 变更。既有 probe_group_now 动作仍是 lazy 组的唯一显式触发方式。宿主原生桥留在本仓库之外。ADR-0068 当时不改变任何 FFI 动作、控制路由或 `core.capabilities.full_v2.outbound_protocols`：保留既有 `trojan` 条目与 YAML 执行路径，仅补充 TLS 内可选 WS 承载文档，不变更 ABI 或依赖。ADR-0069 同样不改变 FFI 动作、能力元数据、控制路由或 ABI：既有显式 full-v2 YAML `ws-opts.headers` 映射经已接线的运行时路径到达有界传输；FFI 与本地控制均不暴露独立标头编辑操作或标头值，`outbound_protocols` 仍列出相同五个协议。ADR-0071 同样不改变 FFI 动作、控制路由或 ABI：只为新增的可选静态 YAML 表增加描述性 `full_v2.dns.bootstrap-hosts` 元数据，为显式映射的 DoH 主机名提供 socket 对端，同时 URL 主机名仍为 TLS 身份与 HTTP `Host`；不暴露隐式或系统引导。ADR-0072 只修改描述性元数据：`http_method_rules.allowed_values` 含 OPTIONS 在内共八个精确大写方法；`plain_http_forwarding.methods` 列出 GET/HEAD/OPTIONS/POST/PUT/PATCH/DELETE，新增 `bodyless_forward_methods` 列出 GET/HEAD/OPTIONS，而 `bounded_write_methods` 仍为 POST/PUT/PATCH/DELETE，`bounded_write_body`/`post` 保持形状；`inbound_authentication.protocols` 加性包含 `http_forward_options`。不新增 FFI 动作、参数、结果、C ABI 符号、控制路由、配置方言或 core.info 变更。 |
| 平台适配器（按需新增） | OS 系统接口、事件循环桥、权限/后台/TUN/网络通知；尽量薄且有契约测试 | 复制路由/规则/DNS 策略、持有节点秘密缓存的另一份副本 | 仍按需规划；本 workspace 不交付适配器。此前外部鸿蒙宿主验证是仓库外历史证据且未重跑；不声称移动/OHOS 真机验证 |
| `yone-testkit`（开发专用） | 受控时钟/解析/拨号/流、脚本对端、仅测试设施故障、任务/超时探针与有界资源/观测计数 | 进入发布库、暴露生产测试后门、依赖应用 UI | 仅开发用 crate，不是产品功能或部署依赖。为本地回归套件提供确定性时钟、有界内存流/网络、脚本对端与资源/观测探针。包括针对测试内合成对端的 full-v2 回环检查在内的有限合成验证，不证明独立协议一致性、真实远端互操作、物理真机覆盖、全面 OS 故障行为或生产就绪 |
| 独立一致性执行器（后续） | 跨语言/进程场景、参照差分、录制和报告 | 决定内核线上语义、把参照代码静态链入生产 | S5 起按需规划；尚未交付 |

v0.1.0 基线由三个生产 crate 起步；v0.2.0 workspace 含八个 crate：core、runtime、FFI、testkit、CLI、DNS、import 与 transport。`RuntimeEngine` 只为显式 `full-v2` 配置选择完整引擎；旧版仍为默认。runtime 内按 `engine/snapshot/session/policy_glue/inbound/outbound/group/dns/transport/protocol/relay/observe` 等职责分模块，名称可按实现调整，但职责边界不得模糊成一个全局管理器。只有出现独立复用、稳定公共契约、可选功能隔离或不安全边界等实证需要时才拆分 crate；不得按每个协议或平台机械拆包。新增或改变 crate、增删跨层依赖、引入 `unsafe`/平台不兼容依赖必须走 ADR。

## 5. 配置、订阅与快照编译

```mermaid
flowchart LR
    SRC["不可信字节<br/>YAML / 订阅 / 分享链接 / 本地控制输入"] --> DEC["格式适配器<br/>严格解码、大小/深度限制"]
    DEC --> DOC["原始文档 + 位置/来源"]
    DOC --> SEM["类型化模型与语义校验<br/>引用、组环、能力、地址/端口、规则末尾"]
    SEM -->|"错误：带代码/位置，不输出秘密"| ERR["拒绝该候选配置"]
    SEM -->|"通过"| PLAN["CompiledPlan<br/>不可变、规范化 ID、规则表、能力声明"]
    PLAN --> SECRET["秘密引用绑定受控容器"]
    PLAN --> SNAP["RuntimeSnapshot(generation N)<br/>非秘密公共投影 + 私有执行计划"]
    SNAP --> RUN["引擎启用/切换的唯一输入"]
```

- **源适配与获取分离**：格式解码、分享链接转换、订阅载荷解析属于可移植配置能力，应尽量留在 Rust 配置层；网络下载是受控 I/O，可由宿主或未来内核下载适配器执行，二者输入边界明确。下载响应必须有大小上限、重定向策略、超时与错误分类，不能只靠 UI 捕获异常。渠道、格式目录、二维码本地处理、导入预览及订阅刷新规则见[配置导入与格式兼容基线](import.md)。
- **显式导入应用（未发布）**：加性、仅嵌入使用的 `FullEngine::apply_import(...)` 只接受调用方已取得的有限导入字节，对运行中的显式 `full-v2` 引擎离线在内存中应用。其 baseline 必须等于当前已发布的语义配置快照；无效、旧版或漂移的 baseline 在发布前失败（`IMPORT_BASELINE_INVALID`、`IMPORT_BASELINE_REQUIRES_FULL_V2`、`IMPORT_BASELINE_DRIFT`）。成功时保留已有手动选择与非 proxy 策略；发布前对整个候选校验同名冲突、选项、信任与运行时协议可执行性，成功时只在 generation + 1 发布一次，失败则原子保持原状。已接受会话继续固定于旧快照，新会话使用新快照。默认 `ImportCollisionPolicy::Reject` 拒绝同名 proxy 或 group 冲突；显式 `Replace` 只替换同名 proxy，绝不替换 group。`ImportOptions::strict()` 为默认值，遇任一被拒输入条目即拒绝整批；显式 `collect()` 保留有效条目并记录被拒计数。条目筛选后，每个待导入候选仍必须使用受支持的运行时选项且自身可执行，否则整批原子拒绝。回执只报告脱敏计数和格式元数据，绝不报告名称、凭据、端点或配置文本。这不是 CLI、FFI 或配置文本入口；不提供抓取、磁盘持久化、自动建组、旧配置迁移或激活不可执行方案。
- **阶段不得混用**：解析成功不代表语义可用；任何必填能力不支持、组循环、无效规则引用、超出边界或需静默降级的组合都使候选配置失败。仅为向前兼容而忽略的未知字段必须按既定策略产生可见警告，不得吞掉导致策略改变的拼写错误。
- **标识稳定**：入站/出站/组/规则/解析器使用类型化 ID，重名会被拒绝；对外错误含稳定代码与可选规则/源位置，不得把内存地址或内部枚举布局当契约。
- **秘密不参与公共编译产物**：敏感参数由秘密引用绑定；`Debug`、序列化、摘要、FFI 返回和错误只使用脱敏投影。配置指纹用于变更检测时不得成为可离线猜秘密的明文摘要，生产可使用域分离的带密钥摘要，或仅对非秘密结构计算摘要。
- **快照不可变**：启用后定义、规则表、解析策略不得原地修改。健康状态、选择器当前项、缓存属于由运行时监管的 per-generation 状态，修改不得反向污染冻结计划。
- **生成代次**：切换先完整构建 N，再原子发布；失败保持 N−1。旧代次在最后一个固定它的会话/操作释放后回收；强制撤销凭据或立即断流用显式停止/重启策略，不得默默等旧连接过期。

## 6. 策略、路由与会话主路径

```mermaid
flowchart TD
    IN["归一化入站请求<br/>来源、目标 Domain/IP、端口、网络类型、所需能力"] --> PIN["固定 generation 与请求上下文"]
    PIN --> EVAL["纯规则游标按顺序判定"]
    EVAL -->|"需要 IP 事实且规则允许解析"| RES["运行时调用受策略约束的 DNS<br/>取回地址后带同一事实继续游标"]
    RES --> EVAL
    EVAL -->|"REJECT"| REJ["明确策略拒绝"]
    EVAL -->|"DIRECT 或命名出站/组"| SEL["解析代理组到具体出站<br/>核验能力矩阵与循环/深度"]
    SEL --> CAP{"能力满足?"}
    CAP -->|"否"| UNSUP["显式不支持/配置或路由错误，不回退"]
    CAP -->|"是"| DIAL["拨号/远端连接、认证、建立隧道"]
    DIAL --> RELAY["双向/数据报中继与取消"]
    REJ --> OBS["终态与观测"]
    UNSUP --> OBS
    RELAY --> OBS
```

- **纯策略不偷做 I/O**：规则函数只接收已知事实并返回判定或「需解析」意图；运行时负责解析、重试/继续游标并确保规则顺序与命中解释一致。`no-resolve` 等语义不能被便捷封装破坏；没有 DNS 能力不得把 IP 规则当域名规则。
- **域名尽量保留到远端**：策略不强迫本地解析且出站支持目标透传时，把 Domain 原样交给远端解析，减少泄漏与错误 CDN 调度；需要本地规则判定/直连时才解析，并保留原始域名用于探测、日志脱敏和兼容语义。
- **两阶段选择**：规则先产生抽象动作（DIRECT/REJECT/指定出站或组）；组解析到具体出站是运行时基于冻结定义与受控状态完成。选择器明确选择不可用不得偷偷换另一个，自动策略的候选、上限、失败条件与回退由配置定义并可观察；缺省不允许回退 DIRECT。
- **能力先验校验**：编译/连接前检查入站所需流/UDP/多路复用/半关闭等与出站能力，运行期遇到对端不支持的处理必须明确并使客户端协议得到可解释失败，不能把错误伪装成 EOF 成功。
- **规则解释与真实执行同源**：诊断 API 返回的命中规则必须来自同一编译计划与同一判定算法，不允许先跑一个执行器、再调用另一份解释器猜原因。

## 7. 连接、传输、协议与数据报模型

必须区分三个对象：**承载连接 Link**（到直连目标或代理服务器的传输，可能认证、加密、多路复用或池化）、**逻辑流 Stream**（一次入站请求/出站目标的可靠双向字节序列，可能共享 Link）、**数据报会话 Flow**（保留包边界；可带关联，或采用 UDP-over-stream）。HTTP keep-alive 的不同请求、QUIC 多路流不得共用一个路由结果或一个取消域。

| 接口族 | 契约 | 禁止泄漏/误用 |
| --- | --- | --- |
| 传输 `Transport` | 提供到明确端点的可靠字节流、多路复用流或数据报承载；声明安全属性、ALPN/元数据、成本/复用能力与失败语义 | 将 UDP 强行纳入 `AsyncRead/AsyncWrite` 字节流；把未认证的 channel 当安全传输 |
| 代理协议入站/出站 | 各自处理客户端或代理服务器一侧的认证、地址格式、请求/响应、帧和错误；出站连接器返回可转发载荷的流/数据报会话 | 在多个协议复制路由规则、把秘密信息写入日志或把解析失败当空响应 |
| 逻辑流 | 可靠字节双向、独立背压与取消；明确半关闭能否传播，取消一路不得误伤共享连接的其他路 | 把整个 Link 的取消传播成其他正常流失败 |
| 数据报 | 保留消息边界、目标地址语义、大小与分片能力；实时业务不得因应用层保序/重传得到错误语义 | 用字节流切包后无长度规则导致粘包/丢边界 |
| 中继与计数 | 在业务载荷边界复制；FIN/半关闭/错误/取消唯一归属；计数在成功传输处取样 | 把内部重试/握手/控制帧算入客户业务字节而不说明 |

- **协议与传输正交组合**：同一代理协议可在适用传输上运行，同一传输可承载不同协议，但兼容组合由声明矩阵校验而非字符串拼接。能力不成立的组合在计划/创建阶段失败。
- **连接池按安全域隔离**：键至少包含出口身份、端点、传输/安全参数、认证身份与凭据代次；不同租户/配置/安全上下文不得混用。池有时间/TTL/空闲回收与上限，失效连接可判别且不得用旧认证试探新目标。
- **流复用与取消**：连接级错误影响所有依赖流；单流错误只结束该会话（除非协议要求关连接）。连接在最后一个流释放后按生命周期回收；停止时根取消域覆盖所有子任务。
- **v0.1 普通 HTTP 在单次转发后仅回传响应**：已准入并验证的无体 GET/HEAD 经重写后只向上游写一次；之后仅中继上游到客户端的响应字节。随请求头预取及稍后到达的客户端字节同样丢弃，绝不送往源站。即使客户端写端仍保持打开，上游正常 EOF 也完成响应与计数。CONNECT 与 SOCKS5 CONNECT 仍为双向中继，保留半关闭与初始负载语义。这不是通用 HTTP/1.1 源站或完整 RFC 9112 一致性声明，也不宣称证明可抵御请求走私。
- **该子集中逐跳元数据与消息分帧分离**：字段值仅裁剪 HTTP SP/HTAB。固定及 `Connection` 提名的逐跳字段均剥离，包括 `TE`、`Trailer`、`Upgrade`、`Proxy-Authorization`、`Proxy-Authenticate` 与 `Transfer-Encoding`，Host 按 ADR-0016 由已验证的绝对权威重写。`TE` 不是分帧且不推导请求体；`Transfer-Encoding` 或任何非规范/非零 Content-Length 在拨号前保持既有 501 拒绝。不实现 Trailer 转发、HTTP Upgrade/101、代理认证挑战或请求体转发。SOCKS5 在 DNS/拨号前拒绝非零 RSV；成功绑定地址与失败码的互操作变更已在 ADR-0021 被拒绝，尚未实现。
- **安全默认值**：TLS/QUIC 等使用维护中的库，校验证书链、有效时间与主机名/SNI/ALPN；不得实现自创密码。协议设计本身不安全时不得靠包装成自定义 Rust 实现宣称安全。密钥/认证数据只进协议必要接口。
- **先具体后抽象**：Q0 只建立已证实需要的注入点；首个真实远端协议和其独立互操作测试应推动流/数据报/能力接口定形，不能先为想象的所有协议写万能框架。

## 8. DNS 服务与泄漏边界（有界解析尚未发布；更完整服务仍为规划）


**当前边界（2026-12-23）：** `yone-dns` 仍是有限库；尚未发布的显式 full-v2 运行时在 `dns.enable: true` 时只消费其中受限的 DNS 子集：经 UDP、TCP 或 DoT 访问数字 IP 名称服务器（ADR-0070：DoT `tls://IP[:port]` 可追加单个可选 `server_name` ASCII LDH DNS 主机名作为证书身份与 SNI，规范化小写，至多 253 字节，标签长 1..=63 且仅 ASCII 字母数字或连字符、无首尾连字符或尾随点，最后标签含字母；省略查询保留 IP 身份，默认端口 853，显式 IP 覆盖及畸形或额外查询在发布前拒绝；拨号对端仍为数字地址，既有严格 TLS 验证与信任根不变）、URL 主机为数字 IP 字面量或具有显式映射的 ASCII 主机名的 DoH（ADR-0071）、纯 ASCII 的 `nameserver-policy` 形式：精确主机名、匹配某域及其子域的显式 `+.` 后缀键，以及单个尾随 `*` 字面前缀（星号前有点则保留该边界；无点时可匹配相邻字符）；另有精确 `hosts` 条目与单独校验的有界前导 `*.` 严格子域通配 hosts 表（精确条目优先；匹配严格子域的最具体后缀仅返回该表自身地址，不合并也不匹配其自身 apex，沿用 IPv4/IPv6 过滤，空结果失败关闭；ADR-0043）、`dns.cache`（布尔值或用于设定启用状态、容量与 TTL 界的有界映射）、可选的有限每交换超时与应答内 CNAME 深度控制（ADR-0049）与 `ipv6`。该 crate 还提供超出此路径范围的策略与 fake-IP 分配器。可选的显式数字 IP `fallback` 名称服务器按解析器应答失败触发集合选择：省略或 `null` 的 `dns.fallback-on` 保留默认值（主端点传输/协议失败及 SERVFAIL 等错误 RCODE 可尝试备选，NXDOMAIN 与空 NODATA 不尝试），由 `transport-error`、`server-failure`、`nxdomain` 与 `empty` 组成的显式非空互异列表替换默认值并要求至少一个备选端点；备选耗尽或返回否定应答时失败关闭（ADR-0044、ADR-0047）。任何显式非空 `fallback-filter`（含仅默认值或空映射）都被原子拒绝，因此不执行自定义过滤。不支持的 DNS 字段在启动与重载时原子拒绝；不提供系统 DNS、隐式或通用 bootstrap、隐式否定应答回退、`respect-rules`、`fake-ip`、`redir-host`、DNS 入站监听器、DoQ 或 DNSSEC，也不提供系统 DNS 拦截或防泄漏保证。内置 DoT/DoH 使用严格 WebPKI TLS；加性、仅嵌入使用的 `FullEngine::with_dns_transport(config, trust, dns_transport)` 可提供显式传输，不经 YAML、CLI、FFI 或控制面暴露，目标来源仍是经校验的已发布 YAML。解析器还提供加性选择性缓存失效原语：按精确名称驱逐（ADR-0056），以及 ADR-0058 对 apex 及其严格虚线标签后代的域树驱逐。运行时经 Rust API 为显式 full-v2 暴露整份清空与选择性失效；FFI 与本地控制经各自原有动作覆盖聚合清空和精确名称失效，加性 ADR-0059 适配器另行暴露同一域树操作，不改变这些契约。ADR-0060 另加类型级操作，只驱逐精确规范主机选定 `A` 或 `AAAA` 族的正负条目；其他族、后代与无关名称保留。Rust 门面、严格 FFI 方法 `runtime.invalidate_dns_host_type` 与认证控制路由 `POST /v1/dns-cache/invalidate-type` 共享同一解析器 epoch/计数策略与固定不回显校验；旧版后端拒绝有效类型级调用。加性 ADR-0061 经 Rust `FullEngine`/`RuntimeEngine::purge_expired_dns_cache`、FFI `runtime.purge_expired_dns_cache` 与认证控制 `POST /v1/dns-cache/purge-expired` 新增仅显式回收已到期条目的能力；仅回收调用时已到期条目，计入 `expired` 而不增加 `invalidations` 或推进 epoch，并保留存活条目与在途填充准入。 加性 ADR-0062 在这一有界运行时路径上将普通 HTTP 转发扩展到完整缓冲、最多 65536 字节的不透明 POST 正文、单一规范化 Content-Length、拨号前固定帧错误拒绝及既有认证、路由与字节统计；不提供流式上传、分块传输、任意方法或新入站监听器。ADR-0072 新增精确大写 OPTIONS 为第八种 HTTP-METHOD 事实，并仅允许无传输编码且 Content-Length 缺失或恰为零的无正文普通转发；不新增不透明 OPTIONS 上传、OPTIONS *、Allow/CORS 生成、FFI/控制动作或依赖。

只有规则需要 `resolved_ips` 或最终 `DIRECT` 域时才查询 DNS。`DIRECT` 用请求端口直接拨返回的数字 IP，不重新解析；命名上游保留原域名，`no-resolve` 保持仅字面量。查询失败、NXDOMAIN、SERVFAIL、超时或空结果均失败关闭，无系统解析器或 `DIRECT` 回退。解析器与缓存属于已发布 generation：成功重载、重启与应用导入从新快照重建；停止与启动失败清空；重载被拒时保留先前快照、解析器与缓存。未启用 DNS 时原路径不变。下文的更完整运行时 DNS 服务与泄漏边界仍是规划要求，不是已交付行为。
DNS 同时服务两类调用者：拦截的本机/局域网 DNS 请求，以及策略或直连在运行时需要的名称解析。两者共用明确策略与缓存语义，但来源和目的写入请求上下文。

```mermaid
flowchart LR
    Q["DNS 入站请求或内部解析意图"] --> R["解析路由：按来源、域名策略、代次选择解析器/上游"]
    R --> P["同一策略体系<br/>约束上游出口/防环"]
    P --> C["有界缓存与合并进行中的相同查询"]
    C -->|"命中且未过期"| A["返回带 TTL/来源的结果"]
    C -->|"未命中"| U["显式上游：UDP/TCP/DoT/DoH 等"]
    U --> C
    P -->|"策略拒绝/无可用解析器"| E["显式 DNS 错误，不偷用系统 DNS"]
```

- **上游必须显式**：默认不使用宿主系统 DNS 兜底，除非配置明确声明；解析 DoH/DoT/域名型上游服务器自身的地址需要显式 bootstrap 方案，防自举环和策略绕行。
- **防环与分类**：DNS 查询自身走策略并带「正在解析 DNS」上下文，循环到同一解析需求时能够被检测并失败；异常/失败可计入独立诊断但不得无限重试。
- **缓存与隐私**：缓存键包含解析路径/代次等影响结果的域，避免不同上游/出口串数据；必须遵守正/负缓存 TTL 与容量上限；若支持 ECS，必须显式配置且成为缓存键一部分，不得默认泄漏更细客户端定位。
- **假 IP/嗅探等扩展需单独 ADR**：影响会话目标、域名还原、持久映射与泄漏面的能力不得随手塞进缓存；须先固定其生命周期、重启与兼容语义。`yone-dns` crate 包含 fake-IP 分配器，但它未接入运行时；尚未发布的有界解析路径不实现 fake-IP、拦截、还原、持久化或会话集成。
- **验证不止解析成功**：覆盖劫持/伪造响应防护（按选定传输的安全属性）、TTL/负缓存、同时查询合并有界、上游超时/部分响应、策略拒绝和 DNS 绕行/泄漏负向测试。

## 9. 运行时监管、并发与资源模型

### 9.1 引擎状态机

```mermaid
stateDiagram-v2
    [*] --> Created: create(validated plan)
    Created --> Starting: start
    Starting --> Running: 必需监听/资源均就绪
    Starting --> Failed: 失败并回滚部分资源
    Running --> Stopping: stop / 致命内部错误
    Starting --> Stopping: stop 竞争
    Stopping --> Stopped: 取消并等待拥有任务结束
    Failed --> Stopped: 资源清理确认
    Stopped --> Stopping: 销毁前置清理
    Stopped --> [*]
    Created --> Stopped: destroy/未启动取消
```

- **全有或全无启动**：在有 Tokio 上下文或注入执行环境中启动，按计划申请资源；必需入站全部成功才对外 Running，部分绑定失败逆序回滚；可选能力缺失如影响声明则编译期解决，不得在运行期静默忽略。
- **幂等与状态可查**：在 Running 状态重复调用 start 返回既有状态，不重复绑定监听；重复 stop 已停返回稳定结果。非法迁移返回稳定生命周期错误，不得 panic 或破坏资源。销毁只接受已定义的状态，或先显式安全停止；FFI 不得用悬空句柄访问已释放引擎。
- **取消而非泄漏**：引擎拥有全部衍生任务（结构化 JoinSet/任务组）；拨号、握手、解析、定时器、中继每个等待点可取消。stop 先阻断新接纳，再取消活动会话并等待拥有任务终止，才报告 Stopped；超时属内部异常必须显式返回/标记，不得谎报干净停止。
- **运行期真实跟踪集合监管**：运行中，accept 循环在等待准入许可及等待连接时回收已完成的跟踪处理器，不轮询空集合。真实跟踪集合规模由实际并发而非累计会话数约束：空闲尾部回落到零，峰值长度不超过会话上限。许可能在 accept 前预留，仅在获准时绑定租约并持有到处理器结束或取消；关停优先，停止新接纳并取消/回收全部跟踪处理器。回收分支保持挂起的 accept future 固定，不重建；注入的 accept 错误保持逐操作命中/耗尽次数语义。每个已接纳会话恰有一个正常、失败或取消终态。
- **提交至退出的完成信号与关停可见性**：生命周期完成守卫只退役自身代次，即使任务在首次 poll 前即被释放。待清理工作绝不报告为仍在接纳新流量。旧版状态使用 `running`/`stopped`，不改变 ABI 枚举；full-v2 状态可报告 `running`、`stopping` 或 `stopped`，受跟踪工作退出后最终返回 `stopped`。显式 awaited Rust `stop()` 仅在取消并回收后在生命周期串行保护内返回；取消 `stop()` future 将清理移交拥有守卫，并发 `start()` 等待退役。释放最后一个 Rust `Engine` 句柄在 `Drop` 请求关停但不阻塞，依赖执行器继续轮询，不构成同步完成保证。Tokio 上下文与关停约束见 `TokioEnv` 文档。
- **调度器与环境注入**：`Engine` 接收显式的运行时环境能力，不按全局 `OnceLock` 隐式决定语义。生产可为多引擎共享显式管理的 I/O 执行器以节省线程，也可由宿主提供执行环境；测试注入受控时钟/网络/RNG。句柄注册表只是边界查找，不存路由状态。现有 FFI 全局运行时在 Q0 按 ADR 解耦而不破坏 C ABI。

### 9.2 并发、背压与预算

| 资源/路径 | 约束与所有权 | 必须验证 |
| --- | --- | --- |
| 接纳与新会话 | 准入许可/信号量在读取大量工作前获取；满载时对新会话施加背压，而不是用无界 task/channel 排队 | 阈值边界、停止时满队列、慢客户端不拖垮健康检查 |
| 流中继缓冲 | 每方向有界，只在成功写出后继续读；不支持半关闭的协议有明确映射，尾部不得无界缓存 | 慢读反压、FIN 两方向、复位/取消唯一终态、内存峰值 |
| DNS/组探测/UDP 映射 | 限制并行查询/探测数、负缓存、映射 TTL/LRU 与最大条目数；过期回收可取消 | 查询风暴、超时、过期/关闭后任务无残留 |
| 配置大小/解析/头部 | 配置/规则/订阅、代理握手头、帧长与解压展开均有上限并设定深度/数量；先验证长度再分配 | 超限、嵌套、压缩炸弹、畸形 UTF-8、部分读 |
| 观测 | 有界/可采样队列；满载丢弃可丢观测并显式计数，绝不阻塞转发或改变路由 | 遥测 sink 停止/变慢，数据面进度与丢弃计量 |

CPU 密集操作（密钥派生、压缩等）不得在异步执行线程长时间阻塞；必要时使用受控阻塞池/预算，队列与并发同样有界。性能优化（批量、复用缓冲、减少复制/锁）必须有同条件对照和正确性回归；不得为跑分恶化安全性或取消性。

## 10. 观测、错误与控制面

- **错误模型**：稳定机器码 + 类别（配置/能力/策略/传输/协议/资源/生命周期/内部）+ 可读消息 + 可选位置/规则索引。是否可重试由类别与上下文明确，不能靠匹配消息文本。面向用户/日志/FFI 的文本脱敏，原始秘密不得进入错误链。内部根因保留给受控诊断但不序列化凭据。
- **计数器分层**：`accepted` 记录进入协议处理；终态计数区分已完成旧版 `direct`、已完成命名 `proxied`、策略 `rejected`、显式 `unsupported`、`failed` 与 `cancelled`；`named_failed` 是 `failed` 的诊断子集，不是另一终态。完成会话守恒为 `accepted = active + direct + proxied + rejected + unsupported + failed + cancelled`。加性命名计数器与握手线路诊断为零时省略；full-v2 还提供 `reject_drop` 与按节点/协议/组的细分映射。计数器语义是内存内核观测，不是运营商计费；跨重载归属跟随固定代次。
- **字节取样**：入/出方向分别在载荷接口成功读/写后累计，语义是内核在该边界观测到的字节，不是物理网卡/系统计费。握手、认证、代理控制帧与帧头不计入业务载荷；普通 HTTP 代理转发的请求头/体属于业务载荷；TLS 隧道内是密文载荷字节。拒绝或握手失败在载荷开始前不应增加业务字节。
- **事件/日志**：生命周期和拒绝必须可由返回值/稳定状态确定；日志是诊断，不是唯一正确性来源。日志等级可调，默认尽量少记录秘密与敏感目标，调试增强也须显式授权与脱敏。事件可能丢时由指标体现，不承诺无界可靠队列。
- **控制面**：与代理数据端口分离，默认仅在受控本地接口可用；若支持网络管理接口，必须单独选择监听、认证/授权、CSRF/DNS rebinding 等边界并做负向安全测试，不得为了方便而默认暴露到网络。命令幂等性、版本协商和并发语义须明确。REST 兼容仅是可能的适配器，不是内部架构本体。

## 11. 宿主桥、FFI 与系统接入

- **桥接层薄而稳定**：平台 UI/账号/通知/密钥库/订阅界面归宿主；代理语义、配置验证、数据面归 Rust。客户端使用同一能力而非各自实现规则，才可能做到全平台一致。
- **异步与线程**：NAPI 等不得阻塞 UI 线程；重操作走异步工作或由 Rust 执行器推进并安全完成回调。C ABI 版本、JSON 信封与释放函数有契约测试；回调内不得持内部锁重入、不得抛异常/panic 进宿主。宿主卸载或退出前必须能够停止并销毁引擎，引擎任务不得引用失效桥对象。
- **系统接入适配器**：向 runtime 提供监听与收发包、TUN 句柄与就绪状态、网络变化/休眠恢复通知及必要权限状态；OS 拨号约束、源地址绑定、防火墙/DNS 配置由适配层按平台执行。内核不得假设有 root 或绕过应用商店或平台权限。
- **TUN/透明接入是高风险独立子系统**：IP 包不是字节流；需要经过评审的 IP/TCP/UDP/必要错误包与会话重建能力（可集成维护中的库而非贸然自写完整 TCP/IP 栈），边界接入流/数据报/入站适配接口。分片、ICMP、MTU、背压、系统回路与 DNS 泄漏均有明确定义和测试；未支持的包类型政策明确，不得假成功吞包。每平台真机证据不可互相替代。

## 12. 安全、隐私与信任边界

| 不可信输入 | 首要威胁 | 强制控制/验证 |
| --- | --- | --- |
| 配置、订阅、分享链接 | 畸形/深度/别名/压缩炸弹、规则绕过、凭据泄漏、诱导不安全降级 | 严格限制、语义校验、秘密隔离、fuzz/负向测试、错误不回显 |
| 本地代理客户端 | 畸形协议、慢读、半关闭、跨认证访问、资源耗尽、目标注入 | 每协议状态机/长度校验/限额，入站认证和能力边界 |
| 远端节点/传输对端 | 中间人、错误证书、降级、截断/重放/跨流混淆、恶意大数据 | 默认强验证、能力/安全属性匹配、连接安全域隔离、超时缓解、标准向量与对抗测试 |
| DNS 环境/上游 | 伪造、劫持、泄漏、缓存污染、循环依赖 | 显式上游和解析路径、安全传输选项、域隔离、TTL/负缓存、泄漏负向测试；不承诺没有证据的绝对匿名 |
| 本机日志/诊断/桥调用者 | 秘密或目的地元数据泄漏、悬空句柄、重入、非法 UTF-8 | 脱敏类型、边界长度/所有权校验、日志/错误/FFI 全路径测试、最小暴露 |

密码学只使用经过评审的标准库/协议实现；自研内容限于 Yone 的协议状态机、组合和适配，并在声明范围内要求标准向量、负向测试与互操作验证。对 `FullEngine` 而言，显式自定义信任锚仅可通过加性嵌入 API `FullEngine::with_trust_anchors(config, trust)` 提供；它不关闭证书链或主机名校验，不是 YAML、CLI 或 FFI 配置，其有界本地测试证据也不是公共 WebPKI 互操作声明。内存中秘密生命周期尽量短并在释放时清理；须承认操作系统交换/崩溃转储不在纯用户态绝对保证内，并配合日志/崩溃报告脱敏和平台能力。`unsafe`/FFI/平台原生代码列入专项审查；依赖审查、版本锁定、漏洞/许可/来源审计与供应链更新是发布门禁要求，不因本地测试通过就声称完成。在测试证明之前，Yone 不得发布「抗审查、不可追踪、零泄漏、无漏洞」等绝对安全表述。

## 13. 性能与资源设计原则

性能是长期竞争力，但必须由同条件测量证明，不由「Rust 比 Go 快」推导。架构保留异步 I/O、可复用缓冲/内存池、零不必要复制、批量/连接复用与按设备裁剪可选功能的能力；任何优化必须带基准、内存/CPU/延迟/尾延迟和长期稳定性数据，不得破坏取消、边界校验或语义。编译期功能裁剪可减小体积和内存占用，但不得在语义未明示时改变规则或安全默认值。每类 P0 与延展硬件都必须先取得实测资源用量与基线，再确定预算与默认策略。测量规范与发布证据见[测试标准](testing.md)。

## 14. 基线如何防止漂移

1. **单一权威与单一事实来源**：本文件确定架构，测试标准确定质量门禁，施工蓝图确定 Q0 实施，路线图确定阶段顺序，兼容矩阵确定声明支持。代码评审先对照这些文档；同一规则不得在多地各写一个版本。
2. **偏离必须显式**：改变不变量、依赖方向、crate 边界、公共 ABI/命令语义、配置兼容范围、加密/存储/信任边界、测试门槛或平台优先级的，先提交 ADR；状态、备选、取舍、后果、验证、迁移与回退写清。临时试验留在测试分支/隔离原型，不得悄悄变成生产依赖。
3. **文档与代码同变更**：行为或契约变化时，必须在同一次提交中更新文档、验证矩阵和测试；不能等「以后再补」。过期图示或把未实现声明写成已实现属于缺陷。
4. **例外有时效**：只有范围明确的临时豁免，记录原因、风险所有者、替代验证、到期条件；核心安全与正确性不变量不得以「赶进度」为由获得永久豁免。豁免到期后必须修复，或正式升格为经批准的架构决定。
5. **周期性复核**：在每个阶段退出、新增协议及平台发布前，由实现者对照测试标准清单复核；发现文档、矩阵、代码或实测不一致，先停声明并修复，不得靠更新宣传覆盖事实。
