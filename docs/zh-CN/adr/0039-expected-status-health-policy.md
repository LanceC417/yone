[English](../../en/adr/0039-expected-status-health-policy.md) | 简体中文

# ADR-0039：自动组健康探测的有界 expected-status 策略

- 状态：接受（有限）
- 日期：2026-12-24
- 修订：仅修订 [ADR-0034](0034-flat-automatic-health-groups.md) 的健康结果准入规则；原文原本只接受 2xx。扁平自动组形态、调度、[ADR-0036](0036-url-test-latency-hysteresis.md) 的 URL-test 延迟滞回、严格 TLS 信任、generation 发布、失败关闭选择及不提供 CLI/FFI/控制配置入口均不变。
- 影响的契约：显式 `full-v2` 自动组 YAML 新增可选 `expected-status`；`yone-core` 在 `HealthCheck.expected_status` 中暴露 `ExpectedStatus`；运行时健康探测匹配已解析的最终状态；`core.capabilities` JSON 中加性的 `full_v2.automatic_groups.requires.expected_status` 对象说明该策略。不新增协议、依赖、C ABI 符号或版本、CLI 命令或 FFI/控制设置。

- 有限更新（2026-12-24）：[ADR-0050](0050-bounded-health-failure-threshold.md) 允许原始失败探测轮在达到配置的连续失败界限前，让此前存活成员保留上次成功延迟并保持有效存活。状态准入、默认快速失败行为以及下文其余探测与选择限制不变；本段记录较晚的有界增量。

- 有限更新（2026-12-25）：[ADR-0076](0076-bounded-expected-response-header-health-assertions.md) 在配置的状态策略匹配后，增加可选有界响应标头断言。缺失、不匹配或冲突的期望标头产生 `HEALTH_HTTP_UNEXPECTED_HEADER`；状态准入、匹配顺序以及未配置期望标头时的全部默认行为均不变。
- 有限更新（2026-12-25）：[ADR-0077](0077-bounded-expected-response-body-health-assertions.md) 仅在状态准入及全部期望响应标头通过后，增加可选有界精确响应正文断言。未配置 `expected-body` 时不读取实体字节，既有策略不变；已配置正文的失败按相同计数、阈值与滞回作为普通负向观测。
- 有限更新（2026-12-25）：[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md) 仅在状态及已配置响应标头通过后增加可选有界期望响应正文前缀断言。期望状态策略、失败优先级与负向观测记账不变。
有限更新（2026-12-25）：[ADR-0079](0079-bounded-health-response-head-ceiling.md) 允许在 256–65536 范围内可选配置完整响应头字节上限，默认保留旧 16 KiB 边界。先于解析及状态/标头/正文处理执行该上限；请求线上字节、其他策略及允许响应头范围内的行为不变。
- 有限更新（2026-12-25）：[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md) 新增可选的 1 至 256 个已解析响应标头字段计数上限。 仅在完整解析后且期望状态匹配前检查计数；状态策略与原始失败记账其余不变。
- 有限更新（2026-12-25）：[ADR-0081](0081-bounded-chunked-response-body-acceptance.md) 新增可选 `health-check.accept-chunked-body`，默认 false；true 必须已有精确或前缀正文期望，并将显式选择的分块成帧子集限定为无 Content-Length 的单一 `chunked` 编码、严格空尾部语法与 8192 个已消费线上字节。既有未配置行为保留；状态、标头、方法、请求、时序、阈值、滞回、信任、调度与懒惰行为其余不变。

- 有限更新（2026-12-25）：ADR-0082 为显式 POST 探测新增可选有界静态 UTF-8 请求正文字节（1 至 1024 字节），按声明的 Content-Length 发送一次。省略时状态准入、响应处理、原始失败记账、阈值与滞回不变；请求体配置不改变响应状态准入方式。 [ADR-0082](0082-bounded-configured-post-health-request-bodies.md)


- 有限更新（2026-12-25）：[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 新增可选有界禁止响应标头名，在已配置期望状态与正向期望标头匹配之后、正文断言之前检查。匹配完整字段名使原始尝试以 HEALTH_HTTP_FORBIDDEN_HEADER 失败；未配置时先前契约与线上字节不变，既有校验、上限、调度、原始失败记账与脱敏继续有效。

## 背景与约束

本增量之前，每次自动组探测仅将 HTTP 状态 200 至 299 视为存活。部分操作者需要描述有界健康端点，其成功标准例如是实测 302 或 429。接受任意正则表达式、状态类别、响应体或第二次抓取，会把探测从有界状态观测扩张为未指明边界的健康框架。

其他代理配置语言可能选择通配默认或更广语法。Yone 不继承该默认：省略键的既有配置必须保留记录的 2xx 行为，无法识别或格式错误的健康策略必须整份拒绝候选，不得忽略、近似或允许据此选择另一成员。

## 决定

对显式 `full-v2` 扁平自动组 `url-test`、`fallback` 与 `load-balance`，可选 YAML 健康键 `expected-status` 解析为公开、可复制的 `ExpectedStatus` 位图。省略键或显式写入 YAML null 得默认闭区间 200 至 299。显式整数仅在 200 至 599 内接受。显式字符串要么是单字符 `*`，要么是长度 1 至 127 的 ASCII 表达式：以斜杠分隔若干项，每项为三位状态码或由两个三位状态码构成的升序闭区间 `NNN-MMM`。每个状态码必须位于 200 至 599，每个区间的前码不得大于后码。空项、空格、加号、`2xx` 等状态类别、任意通配位置及星号与其他项混写均不接受。

已解析位图是字面值与闭区间的并集；重叠与相邻区间无害，不保留额外优先级。显式 `*` 设置 200 至 599 的全部状态。`ExpectedStatus::matches` 仅接受该有界数字域中已表示的状态，不匹配 1xx、600 或更大值。无效 YAML 类型、超出域的值、畸形表达式及超过 127 字符的字符串以 `INVALID_HEALTH_CHECK` 拒绝配置。在非自动组上提供此已识别健康键以 `INVALID_GROUP_OPTION` 拒绝。不支持的键与组形态仍在启动、重载或应用导入时整份原子拒绝。

运行时以原有严格语法校验完整有界 HTTP 响应头，返回其数字状态，再对每次探测比较该状态与组内已解析策略。因此配置的 302 或 429 可将成员标为存活；配置的 `*` 覆盖状态 200 至 599 的任意语法有效最终响应。这不启用重定向跟随、接受畸形响应头、把中间 1xx 响应当作成功、接受 600 状态，也不把 TLS、传输或超时失败转为成功。语法有效但状态不匹配的响应返回 `HEALTH_HTTP_UNEXPECTED_STATUS`，该轮不把成员标为存活。此未发布诊断码取代旧的 `HEALTH_HTTP_NON_2XX`，因为旧名已无法描述显式接受非 2xx 的策略。省略与 null 策略仍和以前一样只接受 200 至 299。

既有的整次探测 `latency_ms`、并发调度、按 generation 发布、取消、严格配置的 TLS 信任、`NoopMeter` 隔离与选择算法不变。`url-test` 仍只在存活成员中使用实测延迟及有界滞回。`FullEngine::health` 仍是只读脱敏快照，不探测，也不暴露策略 URL、标头或凭据。

加性 `core.capabilities` JSON 在 `full_v2.automatic_groups.requires.expected_status` 记录该要求：optional 为 true、默认范围 200..299、显式整数范围 200..599、显式通配符 `*`，以及最多 127 字符、码域 200..599、分隔符 `/` 与 `-` 且升序闭区间的显式表达式。不存在经 FFI、CLI 或回环控制的配置传输；这些表面不能设置探测策略。C ABI 版本与导出符号不变。

## 备选方案与取舍

- 采用 `*` 作为省略默认：拒绝，因为会把此前失败的 3xx 或 5xx 悄然变成健康成员，未经操作者显式决定就扩大既有配置语义。
- 接受任意三位 HTTP 码、状态类别、逗号列表或空白：拒绝，因为有界语言有意更小且明确；严格解析与 200..599 域避免暗示支持 1xx、非标准 600+ 或畸形响应。
- 只接受单整数或仅 200..299：拒绝，因为有界端点常暴露多个精确状态或较小闭区间；仅精确单状态会不必要地狭窄，而加入闭区间并不需要新增解析器类别。
- 经 FFI 或控制重载暴露策略：本次增量拒绝，因为需要独立模式、能力协商与对等性审阅；离线 YAML 模型、运行时及只读能力记录构成此次完整边界。

## 后果、迁移与回退

省略 `expected-status` 或写 null 的既有配置保持默认 2xx 准入行为。此前被拒绝、格式正确的显式整数 200..599 或受支持表达式现执行记录的有界策略；不支持与畸形值继续失败关闭。无需模式版本、持久化状态或自动配置改写。回退到较早运行时会拒绝包含该此前不支持键的配置；要跨该边界保持可移植的使用者应省略该键，除非依赖较新运行时。

这仍只是合成与本地健康探测的有界状态策略，不是生产健康、重定向语义、真实远端互操作、TLS 信任扩大或穷尽正确性证明。

## 验证与重审

`crates/yone-core/tests/full_v2_groups.rs` 新增两个核心测试覆盖默认/null 保留、显式整数、通配符、重叠与相邻闭区间、200..599 之外的成员关系、畸形语法、超长字符串、错误类型与非自动组拒绝。`crates/yone-runtime/tests/full_auto_groups.rs` 新增运行时端到端测试使用本地命名合成 HTTP 对端，覆盖显式 503、通配符、组合闭区间、默认/null 失败、缺失状态码失败、畸形响应头及跨轮次变化状态，并核验选择、探测延迟与尝试次数；该组 13 项测试在本地通过。FFI 单元与集成测试验证加性能力对象。这些本地合成结果不是公共 WebPKI TLS、真实远端或独立生产证据。本次增量未重跑或改写覆盖率、变异冒烟与依赖审计报告；既有带日期记录仍是各自记录修订的基线。

- 有限更新（2026-12-25）：[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。true 必须已有精确或前缀正文期望，仅在既有有界的精确、前缀或显式分块响应实体字节比较内折叠 ASCII A-Z/a-z；非 ASCII UTF-8 及其他字节、长度、成帧、读取界限、失败结果、时序、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，默认 `false`。true 必须已有非空 `expected-headers` 映射，仅对已配置期望响应标头断言的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写且每个同名出现都必须匹配，非 ASCII UTF-8、标点、空白、数字、空值、解析、上限、结果字符串、正文检查、计时、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
