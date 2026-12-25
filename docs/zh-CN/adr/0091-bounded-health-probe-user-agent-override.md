[English](../../en/adr/0091-bounded-health-probe-user-agent-override.md) | 简体中文

# ADR-0091：自动组健康探测的有界 User-Agent 覆盖

- 状态：接受（有限）
- 日期：2026-12-25
- 受影响契约：显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 自动组 YAML 新增可选健康键 `user-agent`；`yone-core` 新增公开 `HealthUserAgent`、`MAX_HEALTH_USER_AGENT_BYTES` 与 `HealthCheck.user_agent`，`yone-runtime` 仅替换内层探测请求固定 `User-Agent` 字段值。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。
- 有限更新：补充 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md)、[ADR-0076](0076-bounded-expected-response-header-health-assertions.md)、[ADR-0077](0077-bounded-expected-response-body-health-assertions.md)、[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md)、[ADR-0079](0079-bounded-health-response-head-ceiling.md)、[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md)、[ADR-0081](0081-bounded-chunked-response-body-acceptance.md)、[ADR-0082](0082-bounded-configured-post-health-request-bodies.md)、[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md)、[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md)、[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md)、[ADR-0086](0086-bounded-health-probe-host-header-override.md) 与 [ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 的有界状态策略、方法、调度、计时、请求/响应配置及断言。省略或 `null` 时，所有请求字节、连接目标、响应处理与记账均不变。

## 背景与约束

自动健康探测已经发送固定字段 `User-Agent: yone-health/1`。部分显式配置的健康端点需要可识别的静态监控代理标识或按 User-Agent 选择响应，而现有配置 `headers` 映射有意保留 `User-Agent`，无法替换该固定字段。用户需要一个有界静态覆盖，不引入重复字段、动态模板、非 ASCII 规范化，也不改变探测方法、正文、连接对端、TLS 身份或任何断言与调度策略。这是合成健康探测的显式配置选项，不是通用标头、浏览器指纹模拟或模板特性。

## 决策

对显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 自动组，可选 `health-check.user-agent` 接受 1 至 1024 字节的 YAML 字符串。每个字节必须是水平制表符（`0x09`）或 ASCII 空格至波浪号（含端 `0x20` 至 `0x7e`）；首尾字节必须是可见 ASCII（含端 `0x21` 至 `0x7e`）。省略或 `null` 表示不覆盖。合法字符串逐字节原样保留，包括内部空格与制表符、标点及字母大小写。空字符串、仅空白、前后空格或制表符、回车、换行、其他控制字符、DEL、非 ASCII UTF-8 及非字符串 YAML 值会原子地拒绝配置，返回 `INVALID_HEALTH_CHECK` 与固定不回显诊断 `proxy-groups[{index}] user-agent must be a string of 1 to 1024 ASCII bytes without non-tab controls or leading or trailing whitespace`。既有方法校验、请求正文解析及 POST 配对、Host 标头校验、TLS 服务器名校验及 HTTPS 配对先行；即使 lazy 自动组也验证此键。非自动组的已识别键总是返回既有 `INVALID_GROUP_OPTION`，说明 health-check 字段仅适用于自动组，包括 `null`、`false`、序列、映射或畸形值。拒绝后不提交任何配置。

`HealthCheck` 在 `host_header` 后新增公开 `user_agent: Option<HealthUserAgent>`，对下游穷尽结构体字面量与模式是源码级变化。`MAX_HEALTH_USER_AGENT_BYTES` 为 `1024`。`HealthUserAgent` 暴露 `value(&self) -> &str`；其手动 `Debug` 打印 `HealthUserAgent { value: "<redacted>" }`。因此 `HealthCheck` 既有 `Debug` 只显示该选项是否存在，不披露配置值。不新增枚举变体或错误结果。该值可与任何既有探测方法、配置请求标头、POST 请求正文、响应断言、计时、上限、阈值或 lazy 模式共存；配置请求标头仍保留 `User-Agent`，所以本选项提供唯一的固定 User-Agent 字段。

运行时将已校验值复制到不可变代际规范。每次探测交换（包括每个周期轮次或合并的显式刷新）的 GET、HEAD、OPTIONS 与 POST 都沿用原请求行、`Host`（URL authority 或独立有界 `host-header`）、`Accept`、`Connection: close`、可选 `Content-Length`、配置请求标头及可选原始 POST 正文。仅内层 HTTP 请求头中 `User-Agent: ` 后的值使用配置覆盖，而非 `yone-health/1`。未配置时精确保留旧请求字节。连接解析、端口、外层代理 `CONNECT` 请求行与 authority、请求目标路径和查询、TLS 服务器名、证书/主机名验证、信任锚与路由均不变。覆盖值不进入快照，也不持久化。健康快照保持既有脱敏，绝不包含值、键名、类型或包装。

响应解析、状态/标头/禁止标头/正文断言优先级、超时、消费字节上限、结果字符串、正向延迟记账、原始负向尝试与连续失败阈值、滞回、lazy 仅显式行为、合并与代际检查均不变。失败探测按既有策略只发送一次覆盖请求；不重试、不重定向、不回退到 `yone-health/1`。不新增动态模板、多个 User-Agent 字段、编码转换、FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

## 备选与权衡

允许通过现有请求 `headers` 映射设置 `User-Agent` 被拒绝，因为探测已发出该字段，第二次出现会造成歧义；专用有界键保持单一明确值。多个 User-Agent 字段、模板、环境替换或从响应派生值被拒绝，因为它们是动态或歧义的。接受非 ASCII 文本、控制字符、前后空白或任意长度被拒绝，以保持单一有界 ASCII 字段且不做规范化。通过副作用改变探测方法或正文被拒绝，因为它们是独立配置契约。

## 后果、迁移与回滚

省略该键或设为 `null` 的既有配置产生与原先完全相同的请求字节。配置值有意只改变对端观察到的 User-Agent 值，连接、TLS 与所有其他请求及响应行为仍按配置。使用穷尽 `HealthCheck` 构造或模式的下游 Rust 代码必须适配新字段；命名新类型或常量的代码可从 `yone_core` 公开重导出导入。删除该键或设为 `null` 即恢复 `yone-health/1`，无需对端更改、数据迁移或持久状态变更。该值在调试和快照中脱敏，但仍会作为配置的 User-Agent 发送到合成探测线上；操作者不得在其中放置秘密。证据仅使用合成回环明文 HTTP 与显式信任自定义测试 CA 的 TLS 对端，不是公共 WebPKI 验证、生产负载或真实远端互通。

## 验证与复核

`crates/yone-core/tests/full_v2_groups.rs` 的两项新用例覆盖三类自动组与四种方法省略/`null` 及显式值、内部空格和制表符保留、脱敏、1024 字节含端上限、与配置 Host/TLS 覆盖、POST 正文、标头、响应断言和计时共存，以及错误类型、空/空白/控制/非 ASCII/超长值与非自动组已识别键的固定不回显拒绝。`crates/yone-runtime/src/full/health.rs` 的一项新内联运行时用例通过本地双向流交换实际探测请求覆盖 GET、HEAD、OPTIONS 与 POST：默认 GET 保留 `yone-health/1`，各覆盖仅替换固定 User-Agent 值，配置标头与 POST 正文字节保持完整。`crates/yone-runtime/tests/full_health_headers.rs` 的两项新集成用例使用本地合成明文 HTTP 与显式信任自定义测试 CA 的 TLS 对端：明文 GET 与受信 TLS HEAD 的显式覆盖按需成功，保持既有 `HEALTH_OK` 记账、外层 `CONNECT`、URL/信任验证不变，并脱敏快照；一项返回意外状态的明文负向用例证明覆盖只发送一次，保持原始失败记账且不泄漏配置或秘密。所有证据均为合成；不作出公共 WebPKI 或真实远端声明。

在最终文档状态上，完整串行离线验收通过：格式、文档检查、拒绝警告的 Clippy、工作区测试与空白检查均以 0 退出。工作区日志记录 107 条测试结果行、811 个通过、0 失败、0 忽略与 0 个 measured；文档门禁配对 104 份双语文档，仅做结构检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写。

English: [English](../../en/adr/0091-bounded-health-probe-user-agent-override.md) | [简体中文](../../zh-CN/adr/0091-bounded-health-probe-user-agent-override.md)

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
