[English](../../en/adr/0092-bounded-base64-health-post-request-bodies.md) | 简体中文

# ADR-0092：健康探测的有界 Base64 编码原始 POST 请求正文

- 状态：接受（有限）
- 日期：2026-12-26
- 受影响契约：显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 自动组 YAML 新增可选健康键 `request-body-base64`；`yone-core` 新增公开 `HealthRequestBodyBase64`、`MIN_HEALTH_REQUEST_BODY_BASE64_ENCODED_BYTES`、`MAX_HEALTH_REQUEST_BODY_BASE64_ENCODED_BYTES` 与 `HealthCheck.request_body_base64`，`yone-runtime` 在显式 POST 探测中一次写入已解码原始字节。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。
- 有限更新：补充 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md)、[ADR-0076](0076-bounded-expected-response-header-health-assertions.md)、[ADR-0077](0077-bounded-expected-response-body-health-assertions.md)、[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md)、[ADR-0079](0079-bounded-health-response-head-ceiling.md)、[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md)、[ADR-0081](0081-bounded-chunked-response-body-acceptance.md)、[ADR-0082](0082-bounded-configured-post-health-request-bodies.md)、[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md)、[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md)、[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md)、[ADR-0086](0086-bounded-health-probe-host-header-override.md)、[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 与 [ADR-0091](0091-bounded-health-probe-user-agent-override.md) 的有界状态策略、方法、调度、计时、请求配置及响应断言。省略或 `null` 时，所有请求字节、连接目标、响应处理与记账均不变。

## 背景与约束

ADR-0082 允许一项有界静态 UTF-8 POST 请求正文，足以表达文本健康负载，却无法在 YAML 中无歧义地表示 NUL、非 UTF-8 八位组或二进制控制序列等任意原始字节。合成健康端点的操作者有时需要少量固定二进制实体。配置语言应接受这些字节的规范文本传输形式，一次验证，并通过既有有界 POST 路径发送精确解码后的八位组。不需要运行时请求编码、JSON/模式验证、动态正文生成、额外标头或任何探测结果变化。

## 决策

对显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 自动组，可选 `health-check.request-body-base64` 接受 YAML 字符串，必须是 1 至 1024 个解码字节的规范带填充标准 Base64 编码。省略或 `null` 表示无 Base64 请求实体。编码长度须为 4 至 1368 字节（含端）且为四的倍数。仅接受标准字母表 `A-Z`、`a-z`、`0-9`、`+` 与 `/`。`=` 只能作为规范尾部填充：最后一个量子为 1 字节且四个未用低位为零时使用 `==`，为 2 字节且两个未用低位为零时使用 `=`，完整量子不加填充。未填充或过多填充、非末尾填充、未用位非零、空白或换行、URL 安全 `-` 或 `_`、非 ASCII 字符、错误 YAML 类型、解码输出为空、超过 1024 解码字节及编码字符串超出含端界限时，配置原子地以 `INVALID_HEALTH_CHECK` 与固定不回显诊断 `proxy-groups[{index}] request-body-base64 must be a string of canonical padded standard Base64 encoding 1 to 1024 bytes` 拒绝。接受的值只在配置解析时解码一次；不接受宽松规范化、省略填充或替代字母表。

该键要求精确方法 `POST`。语法有效的编码值搭配省略（默认 `GET`）、`GET`、`HEAD`、`OPTIONS` 或 `null` 方法时，以 `INVALID_HEALTH_CHECK` 与 `proxy-groups[{index}] request-body-base64 requires method POST` 失败；本键的 `null` 仍表示缺省，可与任何方法共存。既有方法校验与普通 `request-body` 解析（含普通正文自身的 POST 配对）先行。Base64 格式与 POST 配对校验之后，同时配置普通 `request-body` 与 `request-body-base64` 会以 `INVALID_HEALTH_CHECK` 与 `proxy-groups[{index}] request-body and request-body-base64 cannot both be configured` 拒绝，即使普通值本身合法。两键可分别省略或设为 `null`。所有拒绝诊断均固定，绝不回显编码或解码值。lazy 自动组同样验证。非自动组的该已识别键总是返回既有 `INVALID_GROUP_OPTION`，说明 health-check 字段仅适用于自动组，包括 `null`、序列、映射、数字或畸形字符串。拒绝后不提交任何配置。

`HealthCheck` 在 `request_body` 后新增公开 `request_body_base64: Option<HealthRequestBodyBase64>`，对下游穷尽结构体字面量与模式是源码级变化。`MIN_HEALTH_REQUEST_BODY_BASE64_ENCODED_BYTES` 为 `4`，`MAX_HEALTH_REQUEST_BODY_BASE64_ENCODED_BYTES` 为 `1368`。`HealthRequestBodyBase64` 是不透明已解码字节值，暴露 `bytes(&self) -> &[u8]`；其手动 `Debug` 打印 `HealthRequestBodyBase64 { bytes: "<redacted>" }`。因此 `HealthCheck` 既有 `Debug` 仅显示选项是否存在，不披露两种表示。不新增枚举变体或错误结果。该键可在普通 `request-body` 缺省时与任何既有配置请求标头、Host 覆盖、TLS 服务器名、User-Agent 覆盖、响应断言、计时、上限、阈值或 lazy 模式共存。

运行时将已解码字节复制到不可变代际规范。每次探测交换中，配置的 Base64 实体只在 POST 发送：既有固定请求头在 `Connection: close` 之后、配置标头之前携带等于解码字节数的 `Content-Length`，随后是配置标头、空行，并在 flush 前一次 `write_all` 写入原始解码字节。线上传输原始八位组（含 NUL、CR、LF、非 UTF-8 或非 ASCII 字节），而非 Base64 文本。该键省略或为 `null` 时，GET、HEAD、OPTIONS 与 POST 保留与原先完全相同的字节，包括固定零长度 POST 请求头，以及单独配置普通 `request-body` 时的既有行为。连接目标、外层代理 CONNECT 字节、Host、TLS 身份与信任、请求方法、配置标头及响应处理均不变。值在调试输出中脱敏，且不进入健康快照；快照保持既有脱敏，绝不包含键名、包装、编码字符串、解码字节或配置值。

请求头、正文或 flush 写入失败仍返回既有固定 `HEALTH_WRITE_FAILED`；失败交换不重试、不续写、不记录正向延迟或成功，既有原始负向尝试、连续失败阈值、滞回、lazy 仅显式行为、合并及代际检查均不变。不提供 JSON 或模式验证、字符集转码、压缩、multipart 构造、模板、环境或文件间接、分块上传、重定向、重试、幂等保证或自动方法转换。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。证据仅合成回环与显式信任自定义测试 CA 的 TLS；放入请求正文的秘密仍会在该线上传输，不受调试脱敏保护。

## 备选与权衡

使用单独 base64 键而非给 `request-body` 加前缀或 YAML 二进制标签，可保持既有 UTF-8 契约不变并避免隐式解码规则。接受缺失填充、URL 安全字母表、空白或非规范尾位的宽松解码器被拒绝，因为多种拼写可解码为同一字节并模糊验证。也考虑十六进制或数字数组，但标准带填充 Base64 紧凑且常见；规范规则使接受结果确定。拒绝在每次探测时解码，改为一次解析时验证与不可变已解码字节。允许普通与 Base64 正文并存并规定优先级被拒绝，因为存在歧义；允许非 POST 方法被拒绝，因为只有显式 POST 路径携带请求实体。

## 后果、迁移与回滚

省略该键或设为 `null` 的配置保持与原先完全一致的行为与字节。配置有效规范值有意只改变选定 POST 探测的 `Content-Length` 与原始请求实体；其他策略保持独立。使用穷尽 `HealthCheck` 字面量或模式的下游 Rust 代码必须适配新字段；命名新类型或常量的代码可从 `yone_core` 公开重导出导入。删除该键或设为 `null` 即恢复旧零正文或普通正文请求，无需对端更改、数据迁移或持久状态。解码字节可供运行时使用并发送到探测线上，所以 Debug 与快照脱敏不是加密；操作者不得将其当作秘密存储。证据仅使用本地合成对端，不是公共 WebPKI 验证、生产流量或真实远端互通。

## 验证与复核

`crates/yone-core/tests/full_v2_groups.rs` 的两项新用例覆盖三类自动组省略/`null` 与规范一、二、三及多字节量子、含 NUL、CR、LF 与非 UTF-8 的二进制八位组、解码脱敏、与其他探测配置共存、1368 字符/1024 字节含端边界，以及非规范编码、非零未用位、错位或缺失填充、错误字母表与空白、错误类型、解码长度零或超过 1024、编码超长、非 POST 未配对、与普通 `request-body` 冲突、lazy 验证及非自动组已识别键的固定不回显拒绝。`crates/yone-runtime/src/full/health.rs` 的一项新内联运行时用例证明四种方法未配置时字节不变、规范小体/二进制/1024 字节正文按字节精确 `Content-Length` 原样发送解码内容、解码 Debug 脱敏，以及请求头或正文部分写入失败后不重试、不续写、不 flush。`crates/yone-runtime/tests/full_health_headers.rs` 的两项新集成用例使用本地合成明文 HTTP 与显式信任自定义测试 CA 的 TLS 对端：显式解码二进制 POST 正文在成功时只被观察一次，外层 CONNECT 不变且快照脱敏；返回意外状态的明文对端证明只发送一次并保持既有原始失败记账且无泄漏。所有证据均为合成；不作出公共 WebPKI 或真实远端声明。

在最终文档状态上，完整串行离线验收通过：格式、文档检查、拒绝警告的 Clippy、工作区测试与空白检查均以 0 退出。工作区日志记录 107 条测试结果行、816 个通过、0 失败、0 忽略与 0 个 measured；文档门禁配对 105 份双语文档，仅做结构检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写。

English: [English](../../en/adr/0092-bounded-base64-health-post-request-bodies.md) | [简体中文](../../zh-CN/adr/0092-bounded-base64-health-post-request-bodies.md)

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
