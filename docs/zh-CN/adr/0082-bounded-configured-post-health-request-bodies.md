[English](../../en/adr/0082-bounded-configured-post-health-request-bodies.md) | 简体中文

# ADR-0082：自动组 POST 健康探测的显式有界配置请求体

- 状态：已接受（有界）
- 日期：2026-12-25
- 影响契约：显式 `full-v2` 自动组 YAML 新增可选健康键 `request-body`；`yone-core` 导出 `MIN_HEALTH_REQUEST_BODY_BYTES = 1`、`MAX_HEALTH_REQUEST_BODY_BYTES = 1024`、`HealthRequestBody` 以及公开字段 `HealthCheck.request_body: Option<HealthRequestBody>`；`yone-runtime` 在 POST 健康探测尝试中把该静态 UTF-8 字节原样发送一次作为正文，并声明其精确字节长度。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议或 C ABI 符号。
- 有限更新：补充 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md)、[ADR-0076](0076-bounded-expected-response-header-health-assertions.md)、[ADR-0077](0077-bounded-expected-response-body-health-assertions.md)、[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md)、[ADR-0079](0079-bounded-health-response-head-ceiling.md)、[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md) 与 [ADR-0081](0081-bounded-chunked-response-body-acceptance.md) 的有界状态策略、探测方法、调度与响应断言。省略或 `null` 此可选键时，请求、零正文 POST、调度、时序、阈值、滞回、信任、路由及响应接受保持不变。

## 背景与约束

自动组探测已经可以使用精确大写 `POST` 及既有固定的零字节请求实体与 `Content-Length: 0`。某些显式配置的合成端点要求少量固定载荷，例如 JSON 探测文档。这是静态可配置的健康检查请求，而非通用 HTTP 客户端或秘密替换设施。允许任意标头注入、模板、从其他配置派生凭据、动态序列化、压缩、分块上传或自动重试，会把安全与资源边界扩大到这些端点不需要的范围。有界字面 UTF-8 正文及精确字节数已经足够，并使所有既有默认请求逐字节不变。

## 决策

对显式 `full-v2` 平面 `url-test`、`fallback` 与 `load-balance` 组，可选 `health-check.request-body` 只接受一个包含 1 至 1024 个 UTF-8 字节（含端点）的 YAML 字符串，完全按解码结果保留，不裁剪、规范化、转换、转义或插值。省略或 `null` 表示未配置正文。字符串长度限制按 UTF-8 字节而非字符数；在字节界限内的前导及尾随空白、制表符、换行、JSON 标点、引号、非 ASCII 字节及看似空但仅含空白的字符串均逐字保留。任何非字符串类型、空字符串或超过 1024 字节的值均以 `INVALID_HEALTH_CHECK` 和固定诊断 `proxy-groups[{index}] request-body must be a string of 1 to 1024 UTF-8 bytes` 拒绝配置，且不回显所配置值。该已识别键出现在非自动组时（含 `select` 或 `relay` 且即使值为 `null`）产生 `INVALID_GROUP_OPTION`；懒惰自动组同样校验。

`request-body` 仅与显式解析为 `POST` 的方法搭配时合法。先解析 `method`：非法方法拼写或类型保留其既有方法错误，先于正文解析。合法非 POST 方法（默认 `GET`、显式 `GET`、`HEAD` 或 `OPTIONS`）搭配畸形正文时先报告正文校验错误；合法非空正文搭配任何合法非 POST 方法，以 `INVALID_HEALTH_CHECK` 和固定 `proxy-groups[{index}] request-body requires method POST` 拒绝。`POST` 不带 `request-body`（含 `null`）仍合法，并发送既有零字节请求。配置请求字节独立于期望响应状态、期望响应标头、响应标头界限、精确/前缀/分块响应断言、时序与失败阈值；其既有冲突与校验保留各自固定错误。

`yone-core` 导出公开 `HealthRequestBody`，含 `value(&self) -> &str`、手动脱敏的 `Debug` 呈现 `HealthRequestBody { value: "<redacted>" }`、含端点的界限 `MIN_HEALTH_REQUEST_BODY_BYTES = 1` 与 `MAX_HEALTH_REQUEST_BODY_BYTES = 1024`，并随完整模块类型重新导出。`HealthCheck` 新增公开 `request_body: Option<HealthRequestBody>`，对下游穷尽结构体字面量和模式属于源码级变化。所配置的值不进入运行时健康观测，包装类型调试输出与 `HealthCheck` 调试输出均对字节脱敏。这些是静态配置字节，并不承诺任意已配置值在传输请求的线上字节中不存在。

每次实际探测尝试在准备阶段把可选的已配置正文复制进该代次所用的不可变运行时规格。懒惰调度不变：不新增初始或周期轮次，也不新增按需路由或 API；只有确实启动的显式探测轮次才发送已配置正文。并发等待者合并为共享轮次、代际检查、每次尝试超时、信任、上游路由、失败阈值、滞回、原始负向观测、成功延迟及快照脱敏均继续有效。不新增自动后续或重试；每次另行调度或请求的探测尝试都是独立普通请求，因此已配置 POST 正文可能在后续尝试再次发送，不得假定幂等。

每次已启动的 `POST` 尝试按如下方式构成请求：

- 既有方法特定请求行、固定 `Host`、`User-Agent: yone-health/1`、`Accept: */*` 和 `Connection: close` 标头保持不变。配置了正文时标头 `Content-Length` 携带精确 UTF-8 字节长度（1 至 1024）。它位于这些固定标头之后、既有配置 `headers` 条目之前；后者的顺序、校验和脱敏不变。`GET`、`HEAD` 和 `OPTIONS`，以及未配置字节的 `POST`，保留先前标头顺序和精确字节，包括无正文 POST 的 `Content-Length: 0`。
- 在终止空标头行之后，所配置的正文字节按声明实体原样写入一次。不验证或转换 JSON、Unicode、换行、内容类型或编码；探测不从字节推断 `Content-Type`。唯一新增声明是 UTF-8 字节长度。请求成帧仍为单一 `Content-Length`，绝不用 `Transfer-Encoding`，且无分块、压缩、签名、多部分组装、由正文派生认证或第二实体。
- 写请求头、写正文或刷新完整请求任一步失败都返回既有固定原始失败 `HEALTH_WRITE_FAILED`；部分写入不回滚也不续写，随后不重试或重定向。既有每次尝试超时覆盖整个交换，仍可产生 `HEALTH_TIMEOUT`；字节可能已到达对端。失败至多发送该唯一一次尝试写序列，绝不转为成功。
- 构造请求不改响应处理：写完后，既有有界状态、响应标头与响应正文/分块规则只应用于从对端收到的字节。请求体配置既不修改也不启用入站响应期待或接受模式。

所有普通探测观测保持既有健康策略。成功响应记录通常延迟与存活；原始失败尝试仍计失败且绝不贡献成功延迟。请求体不复制进健康快照、健康解释、FFI 观测、日志或指标。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议功能或 C ABI 符号。

## 备选与权衡

让 POST 永远无正文最安全，但无法访问要求固定载荷的端点。接受任意 YAML 值或自动把配置序列化为 JSON 会引入隐式格式、类型强制、大小或呈现问题，并锁定序列化契约。模板展开、动态生成、签名或插值需要为出站健康正文设计信任及秘密处理规则，应属于另行设计的设施而非本键。拒绝允许 GET/HEAD/OPTIONS 正文，因为其语义与缓存预期不同且既有探测无此需要；省略方法解析为 GET，不会隐式升级为 POST。拒绝分块或压缩上传及自动重试，因为单个小型固定长度实体已经足够且有界。字面字符串、显式字节数与仅 POST 规则让运维方看清线上成本与副作用边界。

## 后果、迁移与回滚

未配置 `request-body` 的既有配置保留先前请求字节、无正文 POST 行为、调度和响应处理。运维方显式选择固定正文时必须另行配置 `method: POST`；非 POST 方法搭配非空正文会被拒绝而非静默更改。使用穷尽 `HealthCheck` 构造或匹配的下游 Rust 代码须适配新增公开可选字段及导入类型。在周期 POST 探测可能产生副作用的环境中，必须考虑每个普通探测轮次都会携带已配置字节。移除该键、公开字段/类型/常量与运行时写路径，并恢复无正文 POST 的生成，即回滚行为。不引入 FFI 元数据/动作/模式、路由、CLI 命令、依赖、协议或 C ABI 变更；全部证据仅限合成回环或显式测试 CA。

## 验证与复核

`crates/yone-core/tests/full_v2_groups.rs` 新增两个核心用例，验证三种自动组类型的省略/null 及显式正文默认值、对空白、JSON 标点、引号、制表符、CRLF 和非 ASCII 文本的逐字保留、与其他健康断言及毫秒时序共存、包装与父类型调试输出脱敏、多字节 UTF-8 下含端点的 1024 字节界限、固定不回显的错误类型及空/超长错误、方法顺序与仅 POST 错误、懒惰校验及非自动组拒绝。`crates/yone-runtime/src/full/health.rs` 的内存双工流内联运行时用例驱动生产交换：GET、HEAD、OPTIONS 与无正文 POST 保持精确旧字节；配置后的 POST 声明 UTF-8 字节长度并发送原始空白、换行、制表符、CRLF 与多字节字节；可拒绝测试流证明请求头与部分正文写入失败都成为 `HEALTH_WRITE_FAILED`，不重试、不续写、不刷新。

`crates/yone-runtime/tests/full_health_headers.rs` 新增的合成集成用例使用明文 HTTP 及显式信任的自定义测试 CA TLS 对端，捕获精确外层与内层帧。正向用例以懒惰零轮 `NOT_YET_PROBED` 启动，随后一次显式 `probe_group_now` 分别发送：显式配置的明文 POST，其 JSON 式正文含非 ASCII 文本及前后空白；以及显式配置的受信 TLS POST，其正文含 YAML 解码出的换行和制表符字节。两者都保留先前外层 CONNECT 与内层请求头字段，携带精确声明的 `Content-Length` 和逐字正文，提交一次成功 `HEALTH_OK` 原始观测并符合预期尝试数、失败数和代际，并断言脱敏快照不含秘密正文或标头值。失败路径集成用例配置期望状态 204 而明文对端返回 503：已配置正文连同长度声明恰好被捕获一次，提交的原始失败为 `HEALTH_HTTP_UNEXPECTED_STATUS`，一次尝试、一次连续失败、无延迟且不存活，快照不出现正文、其配置键或无关秘密值。这些是合成观测，不能证明幂等性、生产端点兼容、公共 WebPKI 校验或真实远端互通。

在最终文档状态上，离线全量串行验收通过：`cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check` 全部退出码 0。工作区测试日志记录 107 条测试结果行、770 个通过、0 失败、0 忽略与 0 个 measured；文档门禁配对 95 份双语文档，其结构检查不是翻译语义证明。历史覆盖率、变异冒烟与依赖审计报告既未重跑也未改写。

- 有限更新（2026-12-25）：[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 新增可选有界禁止响应标头名，在已配置期望状态与正向期望标头匹配之后、正文断言之前检查。匹配完整字段名使原始尝试以 HEALTH_HTTP_FORBIDDEN_HEADER 失败；未配置时先前契约与线上字节不变，既有校验、上限、调度、原始失败记账与脱敏继续有效。

- 有限更新（2026-12-25）：[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。true 必须已有精确或前缀正文期望，仅在既有有界的精确、前缀或显式分块响应实体字节比较内折叠 ASCII A-Z/a-z；非 ASCII UTF-8 及其他字节、长度、成帧、读取界限、失败结果、时序、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

英文：[English](../../en/adr/0082-bounded-configured-post-health-request-bodies.md) | [简体中文](../../zh-CN/adr/0082-bounded-configured-post-health-request-bodies.md)

- 有限更新（2026-12-25）：[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，默认 `false`。true 必须已有非空 `expected-headers` 映射，仅对已配置期望响应标头断言的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写且每个同名出现都必须匹配，非 ASCII UTF-8、标点、空白、数字、空值、解析、上限、结果字符串、正文检查、计时、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
