[English](../../en/adr/0023-explicit-named-tcp-v1-outbound-candidate.md) | 简体中文

# ADR-0023：显式 `named-tcp-v1` 出站候选与执行计划边界

- 状态：接受——仅限显式启用的 named-tcp-v1 明文 TCP 出站档案（2026-12-23 决定）。
- 日期：2026-12-22
- 影响契约：可选顶层键 `s5-outbound`；`proxies`、`proxy-groups` 与规则目标的严格候选解析；`yone-core` 中的 `Action::NamedProxy`、`OutboundProtocol`、`OutboundCredentials`、`OutboundEndpoint`、`RoutePlan`、`Config::resolve_plan` 与 `Config::route_plan`；诊断与脱敏。未启用的旧配置、C ABI 版本与既有 FFI 信封不变。

## 当前处置（2026-12-23）

- **决定：** 接受显式 `s5-outbound: named-tcp-v1` 档案作为有限基线能力。未使用该精确启用值时，旧有声明、诊断与路由均不变。启用后，有界校验允许规定的 HTTP CONNECT 与 SOCKS5 TCP 命名节点、凭据及文档化决策/计划契约所表达的规则目标。
- **证据：** 核心配置/档案与决策测试（包括 `crates/yone-core/tests/s5_slices.rs`）以及 ADR-0025 引用的运行时回环证据覆盖解析、严格拒绝、脱敏与选定命名路由。接受依据是有界本地合成证据，不是外部代理互通或安全认证。
- **后果：** 显式启用时命名上游路由不再只是候选，但仅限于明文 TCP 档案。出站到代理的外层 TLS、目标 TLS、UDP/QUIC、自动组、健康检查、回退 DIRECT 与生产就绪保证均未被本记录接受。真实凭据经明文 TCP 对路径观察者可见；接受不等于建议部署。ADR-0027 对受保护运行时档案仍为提议。
- **记录历史：** 下方原提案章节保留为设计历史，记录接受前状态；本日处置就状态取代其中的未接受措辞。

## 背景与约束

Yone v0.1 有意把既有 `proxies` 和 `proxy-groups` 仅当作声明。命名规则目标解析为 `Action::UnsupportedTarget`，绝不执行或转为 `DIRECT`；未知顶层节作为被忽略项报告。该行为保护旧配置，但无法表达可执行的出站节点。

若默认执行既有声明，旧配置会被静默改变，包括拼写错误、代理组以及数据面并未实现的协议。因此可执行的命名节点被限定在一个显式且完全精确的候选值内。该启用开关选择严格候选解析器和独立的执行计划；它不会使命名出站支持成为已接受功能。运行时握手及其测试属于单独的集成工作，本记录既不声称远端互操作，也不声称 TLS 保护。

## 决定（提议）

### 1. 单一显式启用开关，默认保持旧行为

1. 顶层键为 `s5-outbound`。在非空映射根中，缺省或 YAML `null` 保留旧的仅声明解析器和所有旧决策结果。该键被识别，因此不会作为被忽略节告警，但不会启用任何功能。
2. 只有精确的 YAML 字符串 `named-tcp-v1`（`NAMED_TCP_V1_PROFILE`）启用本候选。其他所有值（包括其他字符串、不同大小写或前后空白、数字、布尔值、序列、映射及空字符串）都以 `UNSUPPORTED_S5_OUTBOUND_PROFILE` 失败；不回显被拒绝的原始值。
3. 启用候选时，只允许九个既有顶层键（`mixed-port`、`bind-address`、`allow-lan`、`mode`、`log-level`、`ipv6`、`proxies`、`proxy-groups`、`rules`）外加 `s5-outbound`。其他键以 `UNKNOWN_TOP_LEVEL_SECTION` 失败，非字符串键以 `INVALID_CONFIG` 失败。此模式下未知节绝不静默忽略。
4. `mode: direct` 仍在检查规则或节点前返回 `Action::Direct`/`RoutePlan::Direct`，且不要求终止 `MATCH`。本档案不会自动启用路由、改变回环绑定限制，也不改变既有模式、端口、日志、规则匹配器或规则顺序语义。规则模式配置仍要求有效终止 `MATCH`。

### 2. 严格候选节点契约

`proxies` 仅在候选路径上进行严格校验；执行时不复用旧声明收集器。`MAX_NAMED_OUTBOUNDS` 为 `256`；`NAMED_TCP_V1_PROFILE` 是上文的唯一档案字符串。

| 输入 | 接受的含义 | 拒绝与诊断代码 |
| --- | --- | --- |
| `proxies` | 缺省或 `null`：空列表。最多 256 个映射的序列。 | 非序列：`INVALID_CONFIG`。超过 256 项：`TOO_MANY_NAMED_OUTBOUNDS`。 |
| 节点映射 | 键均为精确白名单中的字符串的映射。 | 非映射项：`INVALID_NAMED_OUTBOUND`。任意未知、不同拼写或非字符串字段：`UNSUPPORTED_OUTBOUND_FIELD`，仅列出允许字段。 |
| `name` | 1 到 64 字节的 ASCII 图形字符（`0x21..=0x7E`），排除逗号；因此不含空白、逗号或 ASCII 控制字符。原样存储与匹配，不裁剪或大小写折叠。 | `INVALID_OUTBOUND_NAME`。以不区分大小写方式匹配 `DIRECT`、`REJECT`、`REJECT-DROP`、`PASS`、`COMPATIBLE` 或 `GLOBAL` 的名称：`RESERVED_OUTBOUND_NAME`。与先前项精确重复（区分大小写）：`DUPLICATE_OUTBOUND`。 |
| `type` | 精确的 `http` → `OutboundProtocol::HttpConnect`，或精确的 `socks5` → `OutboundProtocol::Socks5`。 | 缺省、null、非字符串、其他大小写或任何其他值：`UNSUPPORTED_OUTBOUND_TYPE`。 |
| `server` | 由 Rust `IpAddr` 解析的 IP 字面量（以规范文本形式输出，包括压缩的小写 IPv6），或以小写输出的 ASCII DNS 主机名：点分标签，每个 1–63 字节字母数字/连字符且首尾不得为连字符，总计至多 253 字节，无根点或空标签，末标签至少包含一个字母。拒绝方案前缀、host:port、方括号、路径、用户信息、区域 ID、下划线、空格、非 ASCII 以及畸形的点分数字 IPv4 写法。 | 缺省、null、非字符串或无效文本：`INVALID_OUTBOUND_SERVER`。 |
| `port` | 可解码为 `u64` 且位于 `1..=65535` 的整数被接受并转换为 `u16`。已解码的 `u64` 不在此区间（包括 `0`、`65536`、`70000`、`4294967295` 和 `18446744073709551615`）时以 `INVALID_PORT` 拒绝。超出 YAML/u64 可表示范围的数字标量更早在 YAML 解析层失败为 `CONFIG_YAML_INVALID`，而非 `INVALID_PORT`。负整数、布尔值、字符串、浮点数、null 及其他非整数在字段校验中不能产生所需的 `u64`，均为 `INVALID_PORT`。 | 此处所列字段校验失败为 `INVALID_PORT`；仅超大数字标量更早以 `CONFIG_YAML_INVALID` 失败。 |
| `username`、`password` | 两字段均缺省 → 无认证；或均存在，为非空字符串、各自至多 255 字节且不含 ASCII 控制字节（包括 NUL、制表符、换行与 DEL）。值是不透明数据，逐字节保留，绝不裁剪或规范化。 | 缺少其一、任一项为 null/非字符串、为空、超过 255 字节或含 ASCII 控制字符：`INVALID_NAMED_CREDENTIALS`。 |
| `proxy-groups` | 缺省、`null` 或空序列：接受且不声明任何组。非序列属于无效配置。 | 任意非空序列：`UNSUPPORTED_PROXY_GROUPS`。组不被解析、选择或作为目标提供。 |
| 规则目标 | 既有规则语法、匹配器校验、顺序及 `DIRECT`/`REJECT` 大小写不敏感行为。规则模式下目标必须为 `DIRECT`、`REJECT` 或精确等于一个已校验节点名，后者产生 `Action::NamedProxy`。 | 未知、大小写不同或组目标：既有 `UNKNOWN_TARGET` 错误与消息。严格启用配置不会产生成功的 `UnsupportedTarget` 决策。 |

所有严格字段诊断只标识字段或从零开始的 `proxies[index]`，不包含被拒绝的原始值、未知字段名、用户名或密码。既有旧诊断保持其原有行为。

### 3. `Decision` 只保留策略；执行细节是独立的计划

1. 启用配置匹配命名节点规则时返回 `Decision { action: Action::NamedProxy, target: node_name, rule, rule_index, host, port }`。`host` 与 `port` 与以往一样是规范化后的目标请求。序列化 `action` 为 `NAMED_PROXY`；其他字段和 JSON 形状不变。决策绝不包含节点地址、上游端口、协议选择或凭据。`Action::UnsupportedTarget` 为旧声明保留；`ConfigSummary` 保持既有形状，仅以 `DeclaredOutbound` 元数据列出启用节点（`name`、`kind` = `http`/`socks5`、`group: false`）。
2. `Config::resolve_plan(&Decision)` 针对同一配置重新评估 `decision.host` 与 `decision.port`，并要求与所给决策完全相等。伪造、过期或篡改 action、target、命中规则/索引、host 或 port 会返回 `INVALID_DECISION`（或重新评估产生的普通输入错误）。`Config::route_plan(host, port)` 是先评估再解析的便捷方法。两者均为纯函数，不做 DNS 查询、拨号或 I/O。
3. 解析结果为 `RoutePlan::Direct`、`RoutePlan::Reject` 或 `RoutePlan::NamedProxy(OutboundEndpoint)`。旧 `UnsupportedTarget` 决策解析为 `UNSUPPORTED_TARGET` 而非端点。端点携带精确节点名、所选协议、规范代理主机、代理端口及可选凭据。运行时据此计划执行代理握手，无需重新解析 YAML 或访问私有配置字段。

```rust
pub const MAX_NAMED_OUTBOUNDS: usize = 256;
pub const NAMED_TCP_V1_PROFILE: &str = "named-tcp-v1";

pub enum Action { Direct, Reject, UnsupportedTarget, NamedProxy }
pub enum OutboundProtocol { HttpConnect, Socks5 }

pub struct OutboundCredentials { /* private fields */ }
impl OutboundCredentials {
    pub fn username(&self) -> &str;
    pub fn password(&self) -> &str;
}

pub struct OutboundEndpoint { /* private fields */ }
impl OutboundEndpoint {
    pub fn name(&self) -> &str;
    pub fn protocol(&self) -> OutboundProtocol;
    pub fn host(&self) -> &str;
    pub fn port(&self) -> u16;
    pub fn credentials(&self) -> Option<&OutboundCredentials>;
}

pub enum RoutePlan { Direct, Reject, NamedProxy(OutboundEndpoint) }
impl Config {
    pub fn decide(&self, host: &str, port: u16) -> Result<Decision, RouteError>;
    pub fn resolve_plan(&self, decision: &Decision) -> Result<RoutePlan, RouteError>;
    pub fn route_plan(&self, host: &str, port: u16) -> Result<RoutePlan, RouteError>;
}
```

`OutboundCredentials`、`OutboundEndpoint` 与 `RoutePlan` 有意不实现 `Serialize` 或 `Display`。`OutboundCredentials` 的自定义 `Debug` 仅输出 `OutboundCredentials(<redacted>)`；`OutboundEndpoint` 与 `RoutePlan` 通过该脱敏形式派生 `Debug`。`Config` 的手动 `Debug` 对旧配置逐字段保持旧派生表示，仅在非空时追加末尾 `named_outbounds` 列表；嵌套凭据仍脱敏。显式访问器及克隆的计划值是数据面读取密钥的唯一途径。

### 4. TCP 协议意图、认证与信任边界

- `HttpConnect` 表示先与代理节点建立普通 TCP 连接，再做 HTTP `CONNECT`；配置凭据时携带 `Basic` 认证，缺省则无认证。`Socks5` 表示普通 TCP 后执行 SOCKS5 TCP `CONNECT`；无凭据时使用无认证，有凭据时使用 RFC 1929 用户名/密码。这些是计划变体的语义；`yone-core` 本身不编码或发送握手字节、不解析任何名称，也不打开套接字。
- 本档案只选择到代理的 TCP，不提供到代理的 TLS、证书或主机名验证、SNI、混淆、UDP 或 QUIC、BIND、代理链、dialer 代理、负载均衡、故障转移或组选择。`tls`、`sni`、`skip-cert-verify`、`udp`、`flow`、`ws-opts`、`dialer-proxy` 等字段属于硬错误而非忽略提示。因此不会被误认为明文凭据或所期望的 TLS 信任已受保护。受保护传输需要单独评审的设计及额外档案。
- 凭据按配置原样保存在普通不可变进程字符串中，无静态加密、密钥管理器集成、清零或针对失陷进程的保护。脱敏避免经 `Debug` 或严格错误意外输出，并让密钥不进入 `Decision`、摘要及计划序列化（本身不可用）；它不限制调用访问器的代码。回环测试使用合成值；真实凭据应视为敏感本地输入。
- 除路径受信任或隔离于回环外，普通 TCP 会向路径旁观者暴露流量及任何 Basic 或 RFC 1929 交互。上游代理还会获知请求目标并承载目标流量；本候选不作匿名性、端点认证或远端互操作声明。随附示例只使用合成凭据与回环地址。

## 备选方案与取舍

- 根据 `proxies` 是否存在、模式覆盖或节点名称推断启用，会把旧声明甚至组变成执行对象。要求唯一精确档案键使旧决策表与回滚边界保持显式。
- 忽略未知顶层键、未知节点字段或非空组，会让 TLS/UDP/链式配置看起来已生效，但数据面实际忽略它们。拒绝这些内容比旧解析更严格，但仅限显式启用内部。
- 把节点端点或凭据直接放入 `Decision`，或允许序列化 `RoutePlan`，会扩大可观测面和 FFI/日志暴露。经重新校验的纯计划保持序列化策略精简，同时为运行时提供显式承载凭据、已脱敏且不可序列化的对象。
- 接受任意代理 URL、带方括号主机或把畸形点分数字 IPv4 当作 DNS 名，会产生有歧义的拨号目标。IP/规范 DNS 的划分更窄；要求末标签含字母以避免把畸形 IPv4 接受为主机名。
- 本提议仅限普通 TCP 上的 `http` 与 `socks5`。到代理的 TLS 及非 TCP 传输延后另行设计，不以模拟或静默降级处理。

## 后果、迁移与回滚

未启用的配置仍保持仅声明摘要与决策，包括 `UnsupportedTarget` 与忽略节告警。新增 `Action` 变体后，运行时与适配器代码必须显式处理 `NamedProxy`，不得强转为 `DIRECT` 或 `UnsupportedTarget`。本 ADR 不新增依赖、Cargo 清单/锁文件改动、导出 C 符号、C ABI 版本升级或 FFI 信封变化；向 FFI 暴露新 action 需单独集成评审。启用配置用经过校验的 `declared_outbounds` 元数据替代仅声明代理告警。

回滚移除候选解析器、严格字段、计划类型/方法及 `Action::NamedProxy`，并同步更新下游匹配。旧配置无需迁移。部署也可先移除 `s5-outbound` 或设为 `null` 返回旧声明语义，同时单独回滚运行时集成；命名目标随后再次解析为 `UnsupportedTarget` 而非 `Direct`。没有持久状态或线格式被迁移。

## 验证与评审

2026-12-22 在隔离 B 副本中，使用专用构建目标目录运行 `cargo test -p yone-core --locked --offline`：57 通过，0 失败（既有 41 项，加上 `crates/yone-core/tests/s5_named_outbound.rs` 的 16 项新集成测试；0 项文档测试）。新测试覆盖旧配置缺省/null/`~`/空值等价与声明、上文全部校验规则及错误类别、256/257 上限、精确名称、重复/保留/未知引用、`direct` 模式、仅存于 B 的回环示例配置、错误与 `Debug` 中秘密哨兵不回显、序列化决策、执行计划中的规范端点与精确凭据，以及伪造/过期决策拒绝。这些仅是对合成数据的纯核心测试；未使用外部网络或真实凭据，且此处不声称已验证运行时握手、FFI 暴露或真实互操作。项目所有者接受与独立运行时安全评审仍待完成。
