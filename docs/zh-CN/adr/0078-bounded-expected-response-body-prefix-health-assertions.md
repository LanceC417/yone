[English](../../en/adr/0078-bounded-expected-response-body-prefix-health-assertions.md) | 简体中文

# ADR-0078：自动组健康探测的有界期望响应正文前缀断言

- 状态：已接受（有界）
- 日期：2026-12-25
- 影响契约：显式 `full-v2` 自动组 YAML 新增可选健康键 `expected-body-prefix`；`yone-core` 新增有界 `HealthExpectedBodyPrefix`、`MIN_HEALTH_EXPECTED_BODY_PREFIX_BYTES` 及 `HealthCheck` 上的 `expected_body_prefix` 字段；`yone-runtime` 在配置后可选比较并只读取既有有界明文 HTTP 与受信 HTTPS 探测的实体开头字节。不新增 FFI 动作或元数据变化、控制路由、CLI 命令、依赖、协议或 C ABI 符号。
- 有限更新：仅当配置 `expected-body-prefix` 时，扩展 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md)、[ADR-0076](0076-bounded-expected-response-header-health-assertions.md) 与 [ADR-0077](0077-bounded-expected-response-body-health-assertions.md) 所执行的响应准入。精确正文断言、请求、状态策略、时序、阈值、滞回、信任、调度与懒惰/按需语义其余均不变。
有限更新（2026-12-25）：[ADR-0079](0079-bounded-health-response-head-ceiling.md) 允许在 256–65536 范围内可选配置完整响应头字节上限，默认保留旧 16 KiB 边界。先于解析及状态/标头/正文处理执行该上限；请求线上字节、其他策略及允许响应头范围内的行为不变。
- 有限更新（2026-12-25）：[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md) 新增可选的 1 至 256 个已解析响应标头字段计数上限。 字段数超限先于可选期望正文前缀读取；允许计数范围内的其他行为不变。
- 有限更新（2026-12-25）：[ADR-0081](0081-bounded-chunked-response-body-acceptance.md) 新增可选 `health-check.accept-chunked-body`，默认 false；true 必须已有精确或前缀正文期望，并将显式选择的分块成帧子集限定为无 Content-Length 的单一 `chunked` 编码、严格空尾部语法与 8192 个已消费线上字节。既有未配置行为保留；状态、标头、方法、请求、时序、阈值、滞回、信任、调度与懒惰行为其余不变。

- 有限更新（2026-12-25）：ADR-0082 仅为出站 POST 探测新增可选有界静态请求正文字节，不改可选 expected-body-prefix 处理。配置请求字节既不读取响应，也不启用或改变前缀匹配、精确正文冲突、分块显式启用、成帧错误或脱敏快照。 [ADR-0082](0082-bounded-configured-post-health-request-bodies.md)

## 背景与约束

当就绪横幅只是更长有效响应的开头、尾部动态生成或变化时，精确实体正文期望并不合适。要求整个声明实体到达会把健康状态与无关内容绑定，而任意正文缓冲或内容解码会扩大解析器与资源耗尽面。显式、小型的前缀字节断言让探测确认开头标记而无需读取其余内容，其刻意代价是不校验完整正文，也不证明剩余内容已经到达。

## 决策

对显式 `full-v2` 平面 `url-test`、`fallback` 与 `load-balance` 组，可选 `health-check.expected-body-prefix` 接受一个非空 YAML 字符串，长度从 1 到 `MAX_HEALTH_EXPECTED_BODY_BYTES = 1024` 个 UTF-8 字节。省略或 `null` 表示缺席（`None`）。每个字节原样保留，不裁剪、不规范化、不解码；空格、HTAB、换行与非 ASCII UTF-8 按编码后的字节数计算。非字符串、映射、序列、数字、布尔值、空字符串或超过 1024 UTF-8 字节的字符串以 `INVALID_HEALTH_CHECK` 和固定不回显诊断 `proxy-groups[{index}] expected-body-prefix must be a string of 1 to 1024 UTF-8 bytes` 拒绝整份配置。非自动组上的已识别键（含 `select`、`relay`，即使 `null` 或空）为 `INVALID_GROUP_OPTION`。懒惰自动组同样校验。

已配置前缀不能与已配置精确正文并存。当 `expected-body` 与 `expected-body-prefix` 均非 null 时，配置以 `INVALID_HEALTH_CHECK` 及固定不回显诊断 `proxy-groups[{index}] expected-body and expected-body-prefix cannot both be configured` 拒绝。这也包括前缀为非空字符串而精确正文为空字符串的组合。省略或 `null` 各自保持缺席，因此一个模式可配置而另一个省略或为 `null`。

`yone-core` 导出 `HealthExpectedBodyPrefix`，内含私有 UTF-8 `String`，提供 `value(&self) -> &str`、`Clone`、`PartialEq`、`Eq` 及仅打印 `HealthExpectedBodyPrefix { value: "<redacted>" }` 的手写 `Debug`；`MIN_HEALTH_EXPECTED_BODY_PREFIX_BYTES` 为 1，并复用既有 1024 字节正文最大值。`HealthCheck` 新增公开 `expected_body_prefix: Option<HealthExpectedBodyPrefix>`，对下游穷尽结构体字面量与模式是源码级变化。配置字节可通过 API 显式读取，但从调试输出中省略，绝不复制进健康快照。不新增构建器 DSL、表达式、正则、子串搜索、仅哈希摘要或请求正文配置。

既有有界探测交换、请求字节与每次尝试超时不变。运行时解析语法有效响应后，先应用期望状态（不匹配为 `HEALTH_HTTP_UNEXPECTED_STATUS`），再匹配所有期望响应标头（不匹配为 `HEALTH_HTTP_UNEXPECTED_HEADER`）。配置 `expected-body` 时其 ADR-0077 精确正文规则不变。配置 `expected-body-prefix` 时仅在状态与标头通过后执行前缀断言。对 `HEAD` 或语义无正文的最终状态 `1xx`、`204`、`205`、`304`，实体即零字节，不检查也不消费帧；非空前缀不可能匹配，产生 `HEALTH_HTTP_UNEXPECTED_BODY`。

对其他已配置前缀的响应，任意值的 Transfer-Encoding 都以 `HEALTH_RESPONSE_UNSUPPORTED_FRAMING` 拒绝，包括与 Content-Length 并存。必须恰有一个 Content-Length 字段：缺失为 `HEALTH_RESPONSE_UNSUPPORTED_FRAMING`，重复、空值、带符号、非 ASCII 数字或无符号 64 位溢出为 `HEALTH_INVALID_RESPONSE`。声明长度短于配置前缀长度时，不读取实体即以 `HEALTH_HTTP_UNEXPECTED_BODY` 失败。否则运行时从实体开头逐字节精确比较恰好前缀长度，大小写、空白与换行均敏感；先计入头部之后已缓冲的字节，之后读取量绝不超过剩余前缀长度。它绝不读取该前缀长度之后的内容，比较时也忽略超过前缀长度的已缓冲字节。读满后不等产生 `HEALTH_HTTP_UNEXPECTED_BODY`；前缀读满前 EOF 为 `HEALTH_INCOMPLETE_BODY`；实体读取 I/O 错误为 `HEALTH_READ_FAILED`。前缀匹配即成功，不等待声明实体的其余字节、前缀之后的额外字节或对端关闭连接；未观测的尾部不受校验。既有每次尝试超时覆盖整个交换及该有界读取，到期仍为 `HEALTH_TIMEOUT`。

`expected-body-prefix` 缺席时，响应头解析、完成方式与已配置精确正文处理不变，不新增前缀读取或帧检查。已配置前缀的失败是普通负向原始探测观测，按既有连续失败、max-failed-times、有效健康与滞回规则提交，不赋予成功延迟声明。它共享明文 HTTP 与显式受信测试 CA TLS 探测路径；方法、目标、请求标头、调度、懒惰唤醒、合并、等待者上限、代际检查、快照与路由形状均不变。匹配前缀仅是针对开头标记的有界观测，不证明完整实体已收到、尾部正确、支持任意正文大小、流式 API、重定向、重试、分块/压缩解码、字符规范化或通用内容校验。

## 备选与权衡

精确正文匹配仍可用，但可能使仅因被忽略或动态尾部而不同的有效响应失败。读取完整实体会要求等待与就绪状态无关的内容。仅前缀匹配刻意接受未校验的剩余部分：配置前缀之后的字节，包括后续错误页或损坏，都不能使该探测结果转负。此显式选项偏好最小且确定性的就绪标记，不声称更强的响应校验。摘要或解码文本匹配会隐藏编码规则或增加复杂度，正则/子串使位置与成本可变。严格 Content-Length 帧拒绝含糊传输帧而非猜测；公开类型与字段需要下游源码适配，除非隐藏状态或改变 ABI。

## 后果、迁移与回滚

省略该键或设为 null 的配置行为如旧，绝不读取前缀字节。新断言是显式 `full-v2` 数据；旧二进制以原子拒绝新键而非静默忽略。移除该类型、常量、访问器、字段与有界前缀分支即恢复先前行为。不引入冻结的 `core_info` ABI、C 布局、FFI 模式/动作/结构、依赖、控制路由、CLI 命令或线上变化。证据仅合成回环与测试 CA；不构成生产就绪、通用 HTTP 符合性、完整正文或连接健康保证、覆盖率或变异阈值、依赖审计状态、公共 WebPKI 信任或真实远端互操作声明。

## 验证与复核

核心用例覆盖三种组类型上的省略/null、空字符串与非字符串拒绝、ASCII 与多字节 UTF-8 边界、原样保留及脱敏、懒惰校验、非自动拒绝以及与 `expected-body` 的冲突。运行时内联用例覆盖匹配与不等前缀、精确有界读取且不读尾部或不保留多余缓冲、声明长度不足、读取/EOF/帧/非法长度处理及 HEAD 或无正文状态。集成用例覆盖保持连接不关闭的明文 GET 与受信测试 CA TLS POST 对端，仅发送远长于标记的声明下的开头标记；核对精确线上请求与脱敏快照。负向用例覆盖状态、标头与正文优先级，TE/缺失/重复/畸形长度，过短或不等前缀，提前 EOF 与 TLS 拒绝情形，且不泄漏配置或观测秘密。以上均为有界合成 `127.0.0.1` 观测，不是真实远端或公共 WebPKI 证据。

在最终文档状态上，离线全量串行验收通过：`cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check` 全部退出码 0；工作区测试日志记录 107 条测试结果行、750 个通过、0 失败、0 忽略；文档门禁配对 91 份双语文档，其结构检查不是翻译语义证明。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写，证据仍仅合成回环或显式测试 CA 信任。

- 有限更新（2026-12-25）：[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 新增可选有界禁止响应标头名，在已配置期望状态与正向期望标头匹配之后、正文断言之前检查。匹配完整字段名使原始尝试以 HEALTH_HTTP_FORBIDDEN_HEADER 失败；未配置时先前契约与线上字节不变，既有校验、上限、调度、原始失败记账与脱敏继续有效。

- 有限更新（2026-12-25）：[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。true 必须已有精确或前缀正文期望，仅在既有有界的精确、前缀或显式分块响应实体字节比较内折叠 ASCII A-Z/a-z；非 ASCII UTF-8 及其他字节、长度、成帧、读取界限、失败结果、时序、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

英文：[English](../../en/adr/0078-bounded-expected-response-body-prefix-health-assertions.md) | [简体中文](../../zh-CN/adr/0078-bounded-expected-response-body-prefix-health-assertions.md)

- 有限更新（2026-12-25）：[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，默认 `false`。true 必须已有非空 `expected-headers` 映射，仅对已配置期望响应标头断言的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写且每个同名出现都必须匹配，非 ASCII UTF-8、标点、空白、数字、空值、解析、上限、结果字符串、正文检查、计时、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
