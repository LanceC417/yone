[English](../../en/adr/0093-bounded-base64-expected-response-body-health-assertions.md) | 简体中文

# ADR-0093：健康探测的有界 Base64 解码原始期望响应正文

- 状态：接受（有限）
- 日期：2026-12-26
- 受影响契约：显式 full-v2 扁平 url-test、fallback 与 load-balance 自动组 YAML 新增可选健康键 expected-body-base64；yone-core 新增公开 HealthExpectedBodyBase64、MIN_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES、MAX_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES 与 HealthCheck.expected_body_base64，yone-runtime 将解码后的原始字节作为有界精确响应实体断言比较。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。
- 有限更新：补充 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md)、[ADR-0076](0076-bounded-expected-response-header-health-assertions.md)、[ADR-0077](0077-bounded-expected-response-body-health-assertions.md)、[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md)、[ADR-0079](0079-bounded-health-response-head-ceiling.md)、[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md)、[ADR-0081](0081-bounded-chunked-response-body-acceptance.md)、[ADR-0082](0082-bounded-configured-post-health-request-bodies.md)、[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md)、[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md)、[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md)、[ADR-0086](0086-bounded-health-probe-host-header-override.md)、[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md)、[ADR-0091](0091-bounded-health-probe-user-agent-override.md)、[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 的有界状态策略、方法、调度、计时、请求配置及响应断言。省略或 `null` 时所有请求、响应、结果与记账不变。

## 背景与约束

ADR-0077 允许用 UTF-8 YAML 字符串给出精确期望响应正文，足以描述文本健康端点，但无法无歧义地直接表达任意原始字节，例如 NUL、非 UTF-8 八位组或二进制控制序列。部分合成健康端点返回小型固定二进制实体。配置语言应接受这些字节的规范文本传输，一次验证，并沿用现有有界单一 Content-Length 响应路径比较精确解码八位组。运行时不需要响应解码、压缩、Unicode 折叠、chunked 选择加入、JSON/模式验证或新结果码。

## 决策

对显式 full-v2 扁平 url-test、fallback 与 load-balance 自动组，可选 health-check.expected-body-base64 接受一个 YAML 字符串，它必须是 1 至 1024 个解码字节的规范带填充标准 Base64 编码。省略或 null 表示没有 Base64 响应正文断言。编码长度必须为 4 至 1368 字节（含两端）且为四的倍数。仅接受标准字母表 A-Z、a-z、0-9、+ 与 /。= 只能作为规范末尾填充出现：最后仅剩一个字节量子时用 ==，且四个未用低位必须为零；最后剩两个字节量子时用 =，且两个未用低位必须为零；完整量子不加填充。未填充或过度填充、非末位填充、非零未用位、空白或换行、URL-safe 的 - 或 _、非 ASCII 字符、错误 YAML 类型、解码输出为空、解码超过 1024 字节以及编码超出闭区间，均以 INVALID_HEALTH_CHECK 原子拒绝配置，固定不回显诊断：proxy-groups[{index}] expected-body-base64 must be a string of canonical padded standard Base64 encoding 1 to 1024 bytes。接受的值只在配置解析时解码一次；不接受宽松规范化、省略填充或替代字母表。lazy 自动组同样验证。非自动组出现这个已识别键总是返回既有 INVALID_GROUP_OPTION，说明健康检查字段只适用于自动组；null、序列、映射、数字或畸形字符串均如此。拒绝不会提交配置。

该键与两个既有字符串正文断言互斥。有效 Base64 值与 expected-body（包括空字符串）或 expected-body-prefix 同时配置时，以 INVALID_HEALTH_CHECK 失败，固定诊断：proxy-groups[{index}] expected-body-base64 cannot be combined with expected-body or expected-body-prefix。若三者同时存在，先检查既有 expected-body 与 expected-body-prefix 冲突，因此有效 Base64 加二者报旧精确对前缀冲突；畸形 Base64 值在这些冲突检查之前先报错。有效 Base64 值可独立与省略或 null 的旧键共存。Base64 断言刻意只使用现有精确单一 Content-Length 路径：它不启用 ASCII 大小写折叠，也不启用 chunked 接受。有效 Base64 值加 accept-chunked-body: true 且两个字符串断言都未设置时，报既有 proxy-groups[{index}] accept-chunked-body requires expected-body or expected-body-prefix；仅加 expected-body-ascii-case-insensitive: true 时，报既有 proxy-groups[{index}] expected-body-ascii-case-insensitive requires expected-body or expected-body-prefix；两个布尔值都为 true 且两个字符串断言均未设置时，先报 chunked 要求。这些旧要求诊断及顺序不变。所有诊断固定，绝不回显编码值或解码值。

HealthCheck 在 expected_body_prefix 后新增公开字段 expected_body_base64: Option<HealthExpectedBodyBase64>；对下游穷尽结构体字面量与模式匹配是源码级变化。MIN_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES 为 4，MAX_HEALTH_EXPECTED_BODY_BASE64_ENCODED_BYTES 为 1368。HealthExpectedBodyBase64 是不透明解码字节值，提供 bytes(&self) -> &[u8]；其手动 Debug 打印 HealthExpectedBodyBase64 { bytes: "<redacted>" }。HealthCheck 既有 Debug 因此只显示选项存在，不泄漏两种表示。不新增枚举变体或结果码。该键可与请求标头、明文或 Base64 POST 请求体、Host 覆盖、TLS 服务器名、User-Agent 覆盖、响应标头断言、计时、上限、阈值或 lazy 模式共存。它独立于请求体配置，可用于任何合法探测方法，但非空解码期望永远不能匹配无实体响应。

运行时把已解码字节复制进不可变代际规格。状态接受、期望响应头检查与禁止响应头检查保留既有顺序，位于正文断言之前。配置后，Base64 断言以精确模式调用既有有界原始实体匹配器，chunked 接受与 ASCII 大小写折叠均关闭。对普通响应，出现任意 Transfer-Encoding 或缺 Content-Length 返回 HEALTH_RESPONSE_UNSUPPORTED_FRAMING；重复、空、非数字或溢出的长度返回 HEALTH_INVALID_RESPONSE。声明长度不等于期望字节数时不读实体，返回 HEALTH_HTTP_UNEXPECTED_BODY。长度相等时，从已缓冲输入及随后按需读取的流中恰好取得声明字节，受该长度与既有每次尝试超时约束，并与解码期望逐八位组比较。ASCII 字母区分大小写，非 ASCII 与控制八位组精确匹配，不应用 Unicode、区域设置或规范化规则。声明长度之外的尾字节不读不比，精确正文匹配后可在对端保持连接打开时完成。提前 EOF 返回 HEALTH_INCOMPLETE_BODY，读取失败返回 HEALTH_READ_FAILED，外层每次尝试超时返回 HEALTH_TIMEOUT。对 HEAD 与无实体状态 1xx、204、205、304，实体为空且不检查分帧；每个接受的 Base64 期望都非空，因此这些响应返回 HEALTH_HTTP_UNEXPECTED_BODY 而不读正文。

成功保留 HEALTH_OK、观测延迟、尝试计数及所有既有策略。失败保留既有原始负向记账、连续失败阈值、滞回、lazy 仅显式调度、合并与代际检查；失败断言不重试、不自动后续、不计正向成功。请求方法与字节、连接目标、外层代理 CONNECT、TLS 身份与信任、响应头解析与上限均不变。编码字符串、包装类型、解码字节与配置不出现在健康快照中，既有脱敏不变。不新增 JSON 或模式验证、解压缩、传输解码、字符集转码、前缀匹配、大小写折叠、模板、环境变量或文件间接、重定向或重试。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。证据仅来自合成回环与显式信任的自定义测试 CA TLS；解码期望对运行时可用，并不作为秘密受到调试脱敏保护。

## 备选与权衡

采用独立 Base64 键，而不是在 expected-body 中加前缀、二进制 YAML 标签或隐式解码器，可保持既有 UTF-8 精确与前缀契约不变。拒绝接受缺少填充、URL-safe 字母表、空白或非规范尾位的宽松解码器，因为同一字节序列会有多种写法并模糊验证。不在每次探测时解码，而在解析时验证一次并保存不可变解码字节。不允许 Base64 与 expected-body 或 expected-body-prefix 同时配置再定优先级，因为语义不明确。刻意把首个有界原始字节断言限制在现有单 Content-Length 精确路径，不扩展到 chunked 分帧、前缀匹配或 ASCII 折叠，也不改变既有选择加入要求错误或混合分帧、解码与比较规则；需要那些字符串特性的配置仍可原样使用 expected-body、expected-body-prefix、accept-chunked-body 或 expected-body-ascii-case-insensitive。

## 后果、迁移与回滚

省略该键或设为 null 的配置保留此前精确行为与线上字节。配置有效规范值会明确为所选探测新增精确原始响应实体断言；成功与失败策略仍独立于请求配置方式。使用穷尽 HealthCheck 字面量或模式的下游 Rust 代码需适配新字段；命名新类型或常量的代码可从 yone_core 公开重导出导入。移除该键或设为 null 即恢复此前响应处理，无需改变对端、数据迁移或持久状态。该断言比较响应字节，但不清理、验证或保证对端可信，不是 Web 应用防火墙或端点卫生控制。证据仅使用合成本地对端，不代表公共 WebPKI 验证、生产流量或真实远端互通。

## 验证与复核

crates/yone-core/tests/full_v2_groups.rs 新增 expected_body_base64_defaults_and_explicit_decoded_bytes_are_bounded_redacted 与 expected_body_base64_rejects_noncanonical_wrong_types_bounds_conflicts_and_non_auto_groups_without_echo 两例，覆盖三类自动组的省略/null 与规范一、二、三及多字节量子、含 NUL、CR、LF 与非 UTF-8 的二进制八位组、解码值脱敏、与其他探测配置共存、1368 编码字符/1024 字节边界，以及拒绝非规范编码、非零未用位、错位或缺失填充、错误字母表与空白、错误类型、解码为零或超过 1024、编码超长、与精确或前缀断言冲突、旧选择加入要求错误、lazy 验证和非自动组识别键，且不回显输入。crates/yone-runtime/src/full/health.rs 新增内联运行时用例 expected_body_base64_matches_binary_bytes_exactly_with_existing_content_length_bounds，证明缓冲与分段二进制实体的精确原始匹配、ASCII 字节区分大小写、长度错误、截断读取、不支持分帧、重复或畸形长度的既有单 Content-Length 界限与结果、无实体状态或 HEAD，以及真实交换路径上成功与不匹配时 GET 请求字节不变。crates/yone-runtime/tests/full_health_headers.rs 新增两个集成用例，使用本地合成明文 HTTP 与显式信任的自定义测试 CA TLS 对端：正例对端发送完整声明的二进制实体后追加未读尾字节并保持连接打开，按需探测提交 HEALTH_OK，外层 CONNECT、请求字节与脱敏快照不变；十三个明文负例与一个受信 TLS 负例覆盖状态、期望头与禁止头优先级、ASCII 大小写不匹配、二进制不匹配、声明长度短于或长于期望、chunked 与缺分帧、重复及畸形长度、截断正文和无实体响应，保留原始失败记账与脱敏，无泄漏。全部证据仅合成，不作公共 WebPKI 或真实远端声明。

在最终文档状态上，完整串行离线验收通过：格式、文档检查、拒绝警告的 Clippy、工作区测试与空白检查均以 0 退出。工作区日志记录 107 条测试结果行、821 个通过、0 失败、0 忽略与 0 个 measured；文档门禁配对 106 份双语文档，仅做结构检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写。

英文：[English](../../en/adr/0093-bounded-base64-expected-response-body-health-assertions.md) | [简体中文](../../zh-CN/adr/0093-bounded-base64-expected-response-body-health-assertions.md)

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
