[English](../../en/adr/0079-bounded-health-response-head-ceiling.md) | 简体中文

# ADR-0079：自动组健康探测的有界可配置响应头上限

- 状态：已接受（有界）
- 日期：2026-12-25
- 影响契约：显式 `full-v2` 自动组 YAML 新增可选健康键 `max-response-header-bytes`；`yone-core` 新增有界常量、`HealthCheck` 上的 `max_response_header_bytes` 字段及有效 `response_header_limit_bytes()` 访问器；`yone-runtime` 将该上限应用到既有明文 HTTP 与显式受信测试 CA HTTPS 探测的完整响应头。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议或 C ABI 符号。
- 有限更新：扩展 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md)、[ADR-0076](0076-bounded-expected-response-header-health-assertions.md)、[ADR-0077](0077-bounded-expected-response-body-health-assertions.md) 与 [ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md) 所用的响应头资源上限。请求、方法、状态/标头/正文期望、时序、阈值、滞回、信任、调度与懒惰/按需行为其余均不变。
- 有限更新（2026-12-25）：[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md) 新增可选的 1 至 256 个已解析响应标头字段计数上限。 在完整响应头适合字节上限并成功解析后，新增可选的独立已解析标头字段数上限；两个上限均允许时，字节、时序、请求及其他策略不变。
- 有限更新（2026-12-25）：[ADR-0081](0081-bounded-chunked-response-body-acceptance.md) 新增可选 `health-check.accept-chunked-body`，默认 false；true 必须已有精确或前缀正文期望，并将显式选择的分块成帧子集限定为无 Content-Length 的单一 `chunked` 编码、严格空尾部语法与 8192 个已消费线上字节。既有未配置行为保留；状态、标头、方法、请求、时序、阈值、滞回、信任、调度与懒惰行为其余不变。

- 有限更新（2026-12-25）：ADR-0082 仅为出站 POST 探测新增可选有界静态请求正文字节。入站完整响应头字节上限、解析顺序、状态/标头/正文优先级与负向记账不变；请求正文字节是出站配置，不消耗也不改变响应头预算。 [ADR-0082](0082-bounded-configured-post-health-request-bodies.md)

## 背景与约束

健康探测此前对所有响应头执行固定 16 KiB 上限，不论运维方端点为何。有些就绪端点拥有合法的大型横幅或标头块，而在受限部署中独立配置更小上限能减少解析器分配。全局提高硬编码上限会削弱既有配置的边界；无限制读取响应头或增加流式响应解析器，会远超本项需求扩大攻击面。

## 决策

对显式 `full-v2` 平面 `url-test`、`fallback` 与 `load-balance` 组，可选 `health-check.max-response-header-bytes` 接受一个 YAML 无符号整数，从 `MIN_HEALTH_MAX_RESPONSE_HEAD_BYTES = 256` 到 `MAX_HEALTH_MAX_RESPONSE_HEAD_BYTES = 65536`（含两端）。省略或 `null` 表示缺席（`None`），保留旧有效上限 `DEFAULT_HEALTH_MAX_RESPONSE_HEAD_BYTES = 16 * 1024 = 16384`。带引号数字字符串、浮点数、布尔值、负数、集合、零、255 或大于 65536 的值以 `INVALID_HEALTH_CHECK` 与固定不回显诊断 `proxy-groups[{index}] max-response-header-bytes must be an integer from 256 to 65536` 原子拒绝整份配置。非自动组上的已识别键（含 `select` 或 `relay`，即使值为 `null`）产生 `INVALID_GROUP_OPTION`；懒惰自动组同样校验。

`yone-core` 导出三个常量，并为 `HealthCheck` 新增公开字段 `max_response_header_bytes: Option<u32>`。其 `response_header_limit_bytes(&self) -> usize` 在显式配置时返回该值，缺席返回 16384。新增公开字段对下游穷尽结构体字面量与模式是源码级变化；FFI 能力/动作/模式形状与 C ABI 不变。配置上限是普通有界配置，不是秘密；快照不复制配置，并保持既有脱敏。

准备阶段将有效上限写入每个自动组运行时规格。既有泛型探测交换对完整响应头执行该上限：状态行、全部标头字段及终止 CRLFCRLF。一旦 CRLFCRLF 出现并得到 `head_len = position + 4`，超过上限即失败为 `HEALTH_RESPONSE_TOO_LARGE`；已缓冲字节超过上限且仍未出现完整分隔符也以同一结果失败。此大小检查先于响应解析、期望状态匹配、期望标头检查及精确或前缀正文处理。完整响应头长度恰好相等被接受。无需配置任何期望即可启用该上限。

该上限为包含式，计的是有界探测缓冲区中的线上字节，包含请求所选状态行及结束分隔符，而非仅标头名或值。提高上限允许最多 64 KiB 的更大完整响应头；降低它可能拒绝旧 16 KiB 默认会接受的响应。它不改变请求字节、目标、方法、请求超时、调度计时器、HTTP 正文限制、正文读取器或响应帧解析器。它不启用分块传输解码、压缩、流式、重试或通用 HTTP 服务器。

超过上限的响应是普通负向原始探测观测 `HEALTH_RESPONSE_TOO_LARGE`，按既有每次尝试超时、阈值、有效健康、滞回、合并、等待者与代际规则提交。它绝不可能成为成功或计入成功延迟声明；配置上限值不会复制进快照。省略该键或设为 null 时，有效 16 KiB 上界及可观测行为与先前实现一致。

## 备选与权衡

保持固定 16 KiB 上限更简单，但无法适应有界更大端点响应头或运维方自选较小分配上限。按方法或组类型覆盖会让语义更复杂，却没有证据显示线上上界需不同。无限制读取导致无界缓冲风险；增量解析器或流式标头迭代器会更大，且并非验证有界行为所需。十进制整数字节避免含糊单位后缀，固定 `u32` 存储足以容纳已验证的小范围。

## 后果、迁移与回滚

省略该键的既有配置保留先前 16 KiB 行为。显式启用的运维方可把允许的响应头提高到至多 64 KiB 或降低到 256 字节；低于该范围的值被拒绝而不是截断。使用穷尽 `HealthCheck` 构造或模式的下游 Rust 代码需适配，而序列化配置模式仅通过显式选项放宽。移除常量、字段、访问器、运行时规格字段与比较即恢复先前固定上界。不新增依赖、协议、FFI 元数据/动作/模式、路由、CLI、`core_info` ABI 或 C 符号。

## 验证与复核

核心用例检查常量、三种自动组类型的省略/null 默认、256、16384、32768 与 65536 的含界值、有效取值方法、保留旧计时字段、畸形/错误类型/越界且不回显的拒绝、懒惰校验与非自动拒绝。合成回环集成用例检查明文 HTTP 上 256、16384、32768 与 65536 字节完整响应头的含界接受、显式测试 CA 信任 TLS 上接受高于旧默认的更大响应头，以及默认、最小值、显式 32768 与 TLS 默认路径对超出一字节的响应在状态分类前返回 `HEALTH_RESPONSE_TOO_LARGE`。它们还验证懒惰启动零轮且无自动探测、既有请求字节精确不变、原始负向失败记账无延迟，以及快照脱敏。这些是有界合成观测，不是公共 WebPKI、生产加固或真实远端证据。

在最终文档状态上，离线全量串行验收全部通过：`cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check` 均退出码 0。工作区测试日志记录 107 条测试结果行、754 个通过、0 失败、0 忽略；文档门禁配对 92 份双语文档，仅执行结构一致性检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告既未重跑也未改写。

- 有限更新（2026-12-25）：[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 新增可选有界禁止响应标头名，在已配置期望状态与正向期望标头匹配之后、正文断言之前检查。匹配完整字段名使原始尝试以 HEALTH_HTTP_FORBIDDEN_HEADER 失败；未配置时先前契约与线上字节不变，既有校验、上限、调度、原始失败记账与脱敏继续有效。

- 有限更新（2026-12-25）：[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。true 必须已有精确或前缀正文期望，仅在既有有界的精确、前缀或显式分块响应实体字节比较内折叠 ASCII A-Z/a-z；非 ASCII UTF-8 及其他字节、长度、成帧、读取界限、失败结果、时序、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

英文：[English](../../en/adr/0079-bounded-health-response-head-ceiling.md) | [简体中文](../../zh-CN/adr/0079-bounded-health-response-head-ceiling.md)

- 有限更新（2026-12-25）：[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，默认 `false`。true 必须已有非空 `expected-headers` 映射，仅对已配置期望响应标头断言的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写且每个同名出现都必须匹配，非 ASCII UTF-8、标点、空白、数字、空值、解析、上限、结果字符串、正文检查、计时、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
