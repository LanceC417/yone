[English](../../en/adr/0086-bounded-health-probe-host-header-override.md) | 简体中文

# ADR-0086：自动组健康探测的有界 Host 标头覆盖

- 状态：接受（有限）
- 日期：2026-12-25
- 受影响契约：显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 自动组 YAML 新增可选健康键 `host-header`；`yone-core` 新增公开 `HealthHostHeader`、`MAX_HEALTH_HOST_HEADER_BYTES` 与 `HealthCheck.host_header`，`yone-runtime` 仅替换内层探测请求固定 `Host` 字段值。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。
- 有限更新：补充 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md)、[ADR-0076](0076-bounded-expected-response-header-health-assertions.md)、[ADR-0077](0077-bounded-expected-response-body-health-assertions.md)、[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md)、[ADR-0079](0079-bounded-health-response-head-ceiling.md)、[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md)、[ADR-0081](0081-bounded-chunked-response-body-acceptance.md)、[ADR-0082](0082-bounded-configured-post-health-request-bodies.md)、[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md)、[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 与 [ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 的有界状态策略、方法、调度、计时、请求/响应配置及断言。省略或 `null` 时，所有连接目标、URL 派生行为、响应处理与记账均不变。

## 背景与约束

自动健康探测已从配置 URL authority 派生并发送固定 `Host` 字段。部分显式配置的虚拟主机健康端点实际通过 IP 地址、本地测试端点或端口转发的合成对端到达，但需要不同 Host 值以选择目标虚拟主机。用户需要单次静态、有界的字段覆盖，而不改变实际拨号的对端、请求目标、外层代理 `CONNECT`、TLS 服务器身份或任何断言与调度策略。这是合成健康探测的显式配置选项，不是通用主机路由、DNS 或证书验证特性。

## 决策

对显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 自动组，可选 `health-check.host-header` 接受由 1 至 255 个可见 ASCII 字节（含 `0x21` 至 `0x7e`）组成的 YAML 字符串。省略或 `null` 表示不覆盖。合法字符串逐字节原样保留，包括字母大小写、冒号、点、方括号或可见标点；该值是不透明静态字段值，不解析为主机名、URI、IP 地址或端口。空字符串、空格、制表符、控制字节、DEL、非 ASCII UTF-8 及非字符串 YAML 值原子拒绝整份配置，返回 `INVALID_HEALTH_CHECK` 与固定不回显诊断 `proxy-groups[{index}] host-header must be a string of 1 to 255 visible ASCII bytes`。既有方法校验、请求正文解析与 POST 配对先运行；即使懒惰自动组也校验本键。非自动组上的已识别键始终产生既有 `INVALID_GROUP_OPTION` 诊断，说明健康检查字段仅适用于自动组，包括 `null`、`false`、序列、映射或畸形值。拒绝后不提交任何配置。

`HealthCheck` 在 `request_body` 后新增公开 `host_header: Option<HealthHostHeader>`，对下游穷尽结构字面量与模式是源码级变化。`HealthHostHeader` 提供 `value(&self) -> &str`；其手动 `Debug` 输出 `HealthHostHeader { value: "<redacted>" }`。`HealthCheck` 既有 `Debug` 因此只体现选项是否存在而不披露配置值。不新增枚举变体或错误结果。该值可与任何既有探测方法、配置请求标头、POST 请求正文、响应断言、计时、上限、阈值或懒惰模式共存；配置请求标头仍保留 `Host`，因此本选项提供唯一的固定 Host 字段。

运行时将已校验值复制到不可变的 generation 规格。每次探测交换（包括每个间隔轮次或合并的显式刷新）的请求行、`User-Agent`、`Accept`、`Connection: close`、可选 `Content-Length`、配置请求标头与可选原始 POST 正文均不变。仅内层 HTTP 请求头中 `Host: ` 后的值使用配置覆盖，而非 URL authority。省略时保持先前完全相同的请求字节。连接解析、端口、外层代理 `CONNECT` 请求行与 authority、请求目标路径与查询、TLS 服务器名与证书/主机名验证、信任锚与路由均不变。覆盖值既不输出到快照也不持久化。健康快照保留既有脱敏，从不包含该值、键名、类型或包装。

响应解析、状态/标头/禁止标头/正文断言优先级、超时、消费字节上限、结果字符串、正向延迟记账、原始负向尝试与连续失败阈值、滞回、懒惰仅显式行为、合并与 generation 检查均未改变。失败的探测按既有策略仅发送一次带覆盖的请求；不重试、不重定向、不回退到 URL Host。不新增动态模板、多个 Host 字段、URL 解析改变、FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

## 备选与权衡

修改探测 URL 主机名被否决，因为它也改变拨号目标、代理请求 authority 与 TLS 验证身份；本意仅在同一有界对端上选择虚拟主机。任意重复 `Host` 请求标头被否决，因为探测已发送一个固定 Host，重复会造成冲突的路由语义。接受空白、非 ASCII、控制字节或任意长度被否决，以保持有界可见 ASCII 请求字段。从响应数据、模板或重定向派生 Host 属于本静态配置之外的动态行为，被否决。另设独立 URL 覆盖机制被推迟，因为会复制并改变既有连接与信任契约。

## 后果、迁移与回滚

省略该键或设为 `null` 的现有配置产生完全相同的先前请求字节。配置值后有意让对端按该 Host 值解释请求，但仍连接并验证配置 URL authority。使用穷尽 `HealthCheck` 构造或模式的下游 Rust 代码须适配新字段；引用新类型或常量的代码可从 `yone_core` 公开重导出导入。删除该键或设为 `null` 即恢复 URL 派生 Host，无需对端改变、数据迁移或持久化状态改变。该值在调试与快照中脱敏，但仍作为配置 Host 发送到合成探测线上；运营者不得将秘密放入其中。证据仅使用合成回环明文 HTTP 与显式信任自定义测试 CA 的 TLS 对端，不是公共 WebPKI 验证、生产负载或真实远端互通。

## 验证与复核

`crates/yone-core/tests/full_v2_groups.rs` 的两项新用例覆盖三类自动组省略/`null` 与显式可见 ASCII 值、原样保留与脱敏、255 字节含端边界、与配置方法、标头、POST 正文、响应断言及计时共存，以及错误类型、空/空白/控制/非 ASCII/超长值与非自动组已识别键的固定不回显拒绝。`crates/yone-runtime/src/full/health.rs` 的一项新内联运行时用例通过本地双向流交换实际探测请求覆盖 GET、HEAD、OPTIONS 与 POST：默认 GET 保留 URL 派生 Host，各覆盖仅替换固定 Host 值，配置标头与 POST 正文字节保持完整。`crates/yone-runtime/tests/full_health_headers.rs` 的两项新集成用例使用本地合成明文 HTTP 与显式信任自定义测试 CA 的 TLS 对端：明文 GET 与受信 TLS HEAD 的显式覆盖按需成功，保持既有 `HEALTH_OK` 记账、外层 `CONNECT` 与 URL/信任验证不变，并脱敏快照；一项返回意外状态的明文负向用例证明覆盖只发送一次，保持原始失败记账且不泄漏配置或秘密。所有证据均为合成；不作出公共 WebPKI 或真实远端声明。

在最终文档状态上，完整串行离线验收通过 `cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check`。工作区测试日志记录 107 条测试结果行、791 个通过、0 失败、0 忽略与 0 个 measured；文档门禁配对 99 份双语文档、198 个显式语言切换、每对 754 个稳定 ID、1,515 个本地链接与 1,048 条仓库路径，并检查 48 条根文件引用、1,460 个标题、1,186 个表格行、20 个 Mermaid 图、30 个公开文本文件及其他结构项。这些只是结构检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写。


- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

English: [English](../../en/adr/0086-bounded-health-probe-host-header-override.md) | [简体中文](../../zh-CN/adr/0086-bounded-health-probe-host-header-override.md)

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
