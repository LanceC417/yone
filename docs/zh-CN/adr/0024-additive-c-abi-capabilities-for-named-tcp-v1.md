[English](../../en/adr/0024-additive-c-abi-capabilities-for-named-tcp-v1.md) | 简体中文

# ADR-0024：为 named-tcp-v1 候选新增的加性 C ABI 能力发现

- 状态：接受——面向有限命名路由（含显式 full-v2 档案）的加性能力发现与统计契约（2026-12-23 决定）；ABI v1 与冻结的 `core.info` 回复保持兼容。
- 日期：2026-12-22
- 影响契约：加性只读 JSON 方法 `core.capabilities`；冻结的 `core.info` 回复、ABI v1、信封与导出 C 符号；候选运行时中加性的扩展 `runtime.status` 统计。ADR-0023 仍是独立的路由与凭据提议契约。

## 当前处置（2026-12-23）

- **决定：** 接受加性的 JSON 发现与记账契约。ABI v1、三个导出 C 符号与信封保持兼容。冻结的 `core.info` 回复仅保留历史含义，不随包版本变化：其 `version` 为冻结的 `CORE_INFO_VERSION`（`0.1.0`），基线能力值也不变。与之不同，`core.capabilities.version` 报告当前 `yone_core::VERSION` 包版本（现为 `0.2.0`）。宿主必须区分稳定 ABI 身份与发布版本。
- **实现现状：** 旧版 `named-tcp-v1` 字段按现状保留，包括保守的 `candidate: true` 与 `accepted: false`；它们是线上事实，须按字面读取。`core.capabilities` 还包含加性的 `full_v2` 对象，声明显式启用的 `yone-profile: full-v2` 档案：入站 `["mixed"]`、可执行出站协议名 `http`/`socks5`/`shadowsocks`/`trojan`/`vless`、通过 `runtime.groups`/`runtime.select_group` 手动选择及原子重载；并明确报告 `dns_enabled: false`、`automatic_group_selection: false`、`udp: false` 与 `tun: false`。这些是有界能力声明，不表示每个已声明协议都有运行时回环互通证据，也不表示每种配置模型协议可执行。
- **记账与证据：** `proxied`、`named_failed`、`handshake_bytes_up` 与 `handshake_bytes_down` 四项统计为加性且零值省略；旧字段、守恒关系、脱敏与生命周期串行化不变。冻结基线、能力投影、统计与脱敏由 FFI 测试和 C 宿主契约检验；受保护上游的本地回环证据仅限 ADR-0027 的有界范围。接受不建立生产安全就绪、真实远端互通、UDP/TUN 或 DNS 接线。下方原章节为历史提议文本。
## 背景与约束

ABI v1 宿主已解析 `core.info`。其已接受回复中的 `capabilities` 含 `"named_outbound_execution": false`，既有黄金回复与宿主检查也如此。该值是冻结基线投影的一部分：即使 FFI 模块链接了能够执行命名出站路由的候选运行时，原地修改它也会破坏逐字节兼容性。静默修改还会向从未为该信号设计的旧宿主报告能力，并把候选功能与已接受功能混为一谈。

但宿主确实需要真实、机器可读的方法来区分旧库与候选库，发现精确的启用方式和协议，并解释新计数器，而不是从版本字符串猜测结构。底层路由决定属于 ADR-0023。本记录仅通过既有 C ABI 暴露加性能力元数据与加性运行时观测，不重新定义路由、认证、运行时环境或传输安全。

## 决定（提议）

### 1. 保持 ABI v1 与冻结的 `core.info` 回复不变

仅保留 `crates/yone-ffi/include/yone.h` 声明的三个导出 C 符号：`yone_invoke_json`、`yone_string_free` 与 `yone_abi_version`。其签名、所有权规则、错误信封与 `yone_abi_version() == 1` 不变。每个非 NULL 回复（包括错误回复）仍恰好调用一次 `yone_string_free`；释放任意指针、复制指针或已释放指针仍然无效。

无论旧构建还是候选构建，`core.info` 都与已接受 ABI v1 基线逐字节相同。特别是其基线能力投影仍为 `named_outbound_execution: false`。这有意不是「链接的候选构建无法执行命名路由」的实时陈述。既有调用者和黄金输出测试不得为迁就候选而弱化。`core.info` 不注入实时运行时状态、配置、协商凭据或可变功能开关。

### 2. 在既有信封内新增一个只读发现方法

候选构建经 `yone_invoke_json` 分派新 JSON 方法 `core.capabilities`；它不是第四个 C 符号。请求使用既有对象信封，其中 `method` 为字符串。其 `params` 成员可省略或为 JSON `null`，两种形式返回相同逻辑数据。任何显式 params 值（包括 `{}`、数组、字符串或含无关字段的对象）都以 `INVALID_PARAMS` 及固定且不回显的消息 `core.capabilities takes no params` 失败。既有信封校验不变。该方法只读：不创建运行时、不启动监听或连接、不读取凭据且不启用任何功能。

本候选的逻辑成功数据形状如下。示例中的成员顺序仅用于说明；消费者按字段名读取，不依赖文本顺序。

```json
{
  "ok": true,
  "data": {
    "name": "yone",
    "version": "0.1.0",
    "abi_version": 1,
    "named_outbound_execution": true,
    "profile": "named-tcp-v1",
    "outbound_protocols": ["http", "socks5"],
    "stats": {
      "extended_fields": ["proxied", "named_failed", "handshake_bytes_up", "handshake_bytes_down"],
      "zero_values_omitted": true
    },
    "activation": {
      "config_key": "s5-outbound",
      "value": "named-tcp-v1",
      "requires_explicit_opt_in": true,
      "default_enabled": false
    },
    "candidate": true,
    "accepted": false
  }
}
```

此处的 `named_outbound_execution: true` 表示所链接的构建实现了候选能力，可在运行时被显式配置时使用；它不表示已启用任何运行时、代理可达或功能已被接受。`activation` 对象陈述唯一启用输入：传给 `runtime.create` 的配置中，顶层 `s5-outbound` 设为精确 YAML 字符串 `named-tcp-v1`。`candidate: true` 与 `accepted: false` 是明确状态标记。宿主不得把本方法或成功回复呈现为所有者接受，也不得从版本号或 `core.info` 推断支持命名出站。不实现该方法的库返回常规错误信封；宿主将其视为缺少本可选发现方法。

### 3. 投影加性运行时统计，不改变旧快照

候选运行时在公开统计快照中新增四个字段：`proxied`、`named_failed`、`handshake_bytes_up` 与 `handshake_bytes_down`。FFI 继续经既有 `runtime.status` 方法报告快照；它不添加特权计数器端点，也不单独记账。所有计数器递增及序列化仍以运行时为唯一真源。

| 字段 | 非零时候选语义 | 零值处理 |
| --- | --- | --- |
| `proxied` | 经命名上游通过 HTTP CONNECT 或 SOCKS5 成功中继的已完成会话。此类成功递增 `proxied`，不递增 `direct`。 | 省略。 |
| `named_failed` | 选路为命名上游的终态失败会话，包括拨号、握手、认证与建连后中继失败。它是 `failed` 的诊断子集，不是额外终态。 | 省略；`failed` 仍包含这些会话。 |
| `handshake_bytes_up` | 命名路由在线上发送的握手字节：客户端 HTTP 或 SOCKS5 协商字节，以及运行时发往上游的 CONNECT、认证与命令字节。不包含隧道载荷。 | 省略。 |
| `handshake_bytes_down` | 命名路由在线上接收或写出的握手字节：上游 HTTP CONNECT 响应头与 SOCKS5 方法、认证和应答帧，以及运行时写往客户端的成功或固定通用失败回复。HTTP CONNECT 头之后的字节属于隧道载荷。 | 省略。 |

四个字段均为加性字段，候选统计序列化省略零值。只有当显式启用的命名运行时实际处理命名路由时它们才可能非零，因此旧运行时永不序列化它们。既有字段保留名称、类型和含义，包括此前就序列化的零值。具体而言，运行中的旧快照仍恰好有原有九个字段，旧空闲、错误、摘要、解释与生命周期回复保持基线形状。已启用命名运行时的配置仍报告既有摘要与策略解释字段；本变更不在那里添加凭据、端点或新决策变体。

对已启用运行时，按 `crates/yone-runtime/src/lib.rs` 的终态守恒，「proxied` 参与：已接受会话等于 `active + direct + proxied + rejected + unsupported + failed + cancelled`。「named_failed` 已计入 `failed`，不再加入该和。业务字节计数器 `bytes_up` 与 `bytes_down` 不含握手字节；两个握手计数器分别描述命名协商与通用命名失败回复。因此失败的命名认证尝试可增加 `failed`、`named_failed` 与握手字节计数，而 `proxied`、`bytes_up` 和 `bytes_down` 保持为零并在适用处省略。计数器只是观测，不是认证证明、计费记录或安全边界。

终态记账是异步的。等待结果的宿主按常规生命周期契约轮询 `runtime.status`，直到可见的终态计数符合预期；它不得仅凭客户端回复推断成功，也不得从即时快照推断最终总数。`core.capabilities.stats.extended_fields` 给出字段名，`zero_values_omitted: true` 说明省略规则。宿主必须容忍扩展字段缺省，不得要求旧库提供它们。

### 4. 秘密不进入 FFI 可见值与诊断

凭据只存在于显式启用的配置与运行时真实上游线上交换中。它们不是 `core.info`、`core.capabilities`、运行时摘要、`runtime.explain`、状态计数、错误回复或通用失败响应体的一部分。命名配置校验遵循 ADR-0023 的不回显诊断；缺失或格式错误的凭据字段只标识结构位置或字段名，绝不包含所给值。上游 HTTP 407 或 RFC 1929 认证拒绝与其他命名上游握手失败一样映射为同一个固定通用网关失败，无论所提交密码是否正确。本记录不会使凭据被加密、清零或在套接字层可安全打印：回环测试对端必然在线上收到合成值，明文 TCP 路径上的观察者也能看到它们。

## 备选方案与取舍

- 在候选构建上把 `core.info.capabilities.named_outbound_execution` 改为 `true` 会使既有回复依赖构建功能并破坏冻结黄金字节。保留基线投影并新增显式发现方法对新宿主略繁琐，却完整保留旧宿主。
- 升级 ABI 版本或导出 C 能力函数会为加性 JSON 元数据扩大编译接口。复用既有信封与三符号保持二进制和所有权兼容。
- 让宿主从版本字符串、旧代理声明存在或仅解析成功猜测支持会把声明与执行混为一谈。带精确档案、协议、启用方式及候选/接受标记的结构化方法为宿主提供可检查答案，而不假装功能已接受。
- 即使为零也总是序列化四个新计数器会改变旧统计形状并增大旧回复。零值省略保持旧投影字节兼容；代价是启用模式的消费者须把缺省计数器视为零，并参考公布的字段列表。
- 在既有统计快照之外添加另一套计数器命名空间会产生第二条记账路径和更多需保持一致的表象。扩展运行时快照保留单一真源，让 FFI 继续只是投影。

## 后果、迁移与回滚

旧配置、宿主、黄金回复和生命周期语义无需迁移。新宿主可在既有 ABI v1 调用路径探测 `core.capabilities`，要求与其设计匹配的精确候选档案，并将错误回复视为旧库。能力发现只是建议，永不替代显式启用。部署所有者另行决定候选是否可接受；在被替代决定记录接受之前，`candidate: true` 与 `accepted: false` 必须保持可见。

回滚能力发现会移除加性方法及其文档；`core.info` 与 ABI v1 不变。回滚运行时命名执行或扩展计数器会恢复旧统计形状；消费者本就必须容忍字段缺省，所以持久化观测与宿主无需数据迁移。按 ADR-0023，移除 `s5-outbound` 或设为 null 仍选择仅声明行为。本提议不改变任何持久状态、线上协议、依赖、Cargo 清单、锁文件或导出符号。

## 验证与评审

B3 候选证据只使用合成凭据、操作系统分配的回环端口与进程内独立协议对端；不使用外部网络、真实代理、真实节点或真实凭据。`crates/yone-ffi/tests/s5_named_ffi.rs` 的 Rust 集成套件调用真实导出函数，检查基线黄金值、两种命名协议、认证失败记账、畸形配置脱敏及句柄退休。`crates/yone-ffi/tests/c_host/s5_named_contract.c` 的独立 C11 宿主包含 `crates/yone-ffi/include/yone.h`，链接静态库并直接调用导出符号，涵盖请求/响应字节、上游线上观测、生命周期失效及每个回复仅释放一次。其运行脚本为 `crates/yone-ffi/tests/c_host/run_s5_named.sh`。

可重复的离线公开演示是在已安装 Rust 与 C 工具链的受支持 macOS 主机上，从仓库根目录运行 `bash scripts/s5_named_demo.sh`。它使用锁定依赖图离线构建，运行 Rust 与 C 检查，只输出脱敏后的公开记录，详细证据保留在仓库外。起草时，专用 FFI 库单元测试为 6 通过，三个新 Rust 集成测试通过，C11 宿主报告 202 检查、0 失败。这些计数是起草时的候选观测，不是接受证据。它们不替代既有 FFI 套件或已接受 C 严格契约回归，也不证明远端互操作、上游 TLS 保护、UDP 或 QUIC 支持、生产就绪或项目所有者接受；这些仍属独立评审与鉴定工作。
