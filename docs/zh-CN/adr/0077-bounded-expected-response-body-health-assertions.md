[English](../../en/adr/0077-bounded-expected-response-body-health-assertions.md) | 简体中文

# ADR-0077：自动组健康探测的有界精确响应正文断言

- 状态：已接受（有界）
- 日期：2026-12-25
- 影响契约：显式 `full-v2` 自动组 YAML 新增可选健康键 `expected-body`；`yone-core` 新增有界 `HealthExpectedBody`、`MAX_HEALTH_EXPECTED_BODY_BYTES` 及 `HealthCheck` 上的 `expected_body` 字段；`yone-runtime` 在配置后可选读取并比较既有有界明文 HTTP 与受信 HTTPS 探测的响应实体正文。不新增 FFI 动作或元数据变化、控制路由、CLI 命令、依赖、协议或 C ABI 符号。
- 有限更新：仅当探测配置了期望正文字节时，扩展 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md) 与 [ADR-0076](0076-bounded-expected-response-header-health-assertions.md) 所执行的响应准入。请求、状态策略、时序、阈值、滞回、信任、调度与懒惰/按需语义其余均不变。
- 有限更新（2026-12-25）：[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md) 增加与已配置精确正文互斥的有界开头前缀模式。精确 expected-body 校验、优先级、有界读取与未配置行为不变。
有限更新（2026-12-25）：[ADR-0079](0079-bounded-health-response-head-ceiling.md) 允许在 256–65536 范围内可选配置完整响应头字节上限，默认保留旧 16 KiB 边界。先于解析及状态/标头/正文处理执行该上限；请求线上字节、其他策略及允许响应头范围内的行为不变。
- 有限更新（2026-12-25）：[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md) 新增可选的 1 至 256 个已解析响应标头字段计数上限。 字段数超限先于可选期望正文处理且不读取正文；允许计数范围内的其他行为不变。
- 有限更新（2026-12-25）：[ADR-0081](0081-bounded-chunked-response-body-acceptance.md) 新增可选 `health-check.accept-chunked-body`，默认 false；true 必须已有精确或前缀正文期望，并将显式选择的分块成帧子集限定为无 Content-Length 的单一 `chunked` 编码、严格空尾部语法与 8192 个已消费线上字节。既有未配置行为保留；状态、标头、方法、请求、时序、阈值、滞回、信任、调度与懒惰行为其余不变。

- 有限更新（2026-12-25）：ADR-0082 仅为出站 POST 探测新增可选有界静态请求正文字节，绝不改变可选 expected-body 检查。出站配置独立于响应正文配置：不读取响应实体、不启用精确/前缀/分块接受，也不改既有有界正文、成帧与失败记账规则。 [ADR-0082](0082-bounded-configured-post-health-request-bodies.md)

## 背景与约束

状态码与响应标头检查无法确认正文携带的有限纯文本就绪标记。将任意正文作为健康输入会引入无界缓冲、内容解码、分块或压缩帧处理以及通用响应脚本风险。探测需要一条显式、小型且按字节精确的期望，同时未配置的探测仍保持仅检查标头。

## 决策

对显式 `full-v2` 平面 `url-test`、`fallback` 与 `load-balance` 组，可选 `health-check.expected-body` 接受一个 YAML 字符串，最多 `MAX_HEALTH_EXPECTED_BODY_BYTES = 1024` 个 UTF-8 字节，可为空字符串。省略或 `null` 表示缺席（`None`）。字符串每个字节原样保留，不裁剪、不规范化、不解码；换行、HTAB、空格与非 ASCII UTF-8 按编码后的字节数计算。非字符串、映射、序列、数字、布尔值或超过 1024 UTF-8 字节的字符串以 `INVALID_HEALTH_CHECK` 和固定不回显诊断 `proxy-groups[{index}] expected-body must be a string of 0 to 1024 UTF-8 bytes` 拒绝整份配置。非自动组上的已识别键（含 `select`、`relay`，即使 `null` 或空）为 `INVALID_GROUP_OPTION`。懒惰自动组同样校验。

`yone-core` 导出 `HealthExpectedBody`，内含私有 UTF-8 `String`，提供 `value(&self) -> &str`、`Clone`、`PartialEq`、`Eq` 及仅打印 `HealthExpectedBody { value: "<redacted>" }` 的手写 `Debug`。`HealthCheck` 新增公开 `expected_body: Option<HealthExpectedBody>`，对下游穷尽结构体字面量与模式是源码级变化。配置字节可通过 API 显式读取，但从 `HealthCheck`/快照调试输出中省略，绝不复制进健康快照。不新增构建器 DSL、表达式、仅哈希摘要或请求正文配置。

既有有界探测交换、请求字节与每次尝试超时不变。运行时解析语法有效响应后，先应用期望状态（不匹配为 `HEALTH_HTTP_UNEXPECTED_STATUS`），再匹配所有期望响应标头（不匹配为 `HEALTH_HTTP_UNEXPECTED_HEADER`）。仅二者均通过且配置了 `expected_body` 才校验实体字节。对 `HEAD` 或语义无正文的最终状态 `1xx`、`204`、`205`、`304`，实体即零字节，不检查也不消费帧：空期望成功，非空期望产生 `HEALTH_HTTP_UNEXPECTED_BODY`。

对其他已配置响应，任意值的 Transfer-Encoding 都以 `HEALTH_RESPONSE_UNSUPPORTED_FRAMING` 拒绝，包括与 Content-Length 并存。必须恰有一个 Content-Length 字段：缺失为 `HEALTH_RESPONSE_UNSUPPORTED_FRAMING`，重复、空值、带符号、非 ASCII 数字或无符号 64 位溢出为 `HEALTH_INVALID_RESPONSE`。声明长度不等于期望长度时，不读取实体即以 `HEALTH_HTTP_UNEXPECTED_BODY` 失败。否则只按该声明数量逐字节比较，大小写、空白与换行均精确敏感；先计入头部之后已缓冲的字节，之后读取量绝不超过剩余声明长度，超过声明长度且已缓冲的字节不参与比较。读满后不等产生 `HEALTH_HTTP_UNEXPECTED_BODY`；读满前 EOF 为 `HEALTH_INCOMPLETE_BODY`；实体读取 I/O 错误为 `HEALTH_READ_FAILED`。既有每次尝试超时覆盖整个交换及该有界读取，到期仍为 `HEALTH_TIMEOUT`。

`expected_body` 缺席时，响应头解析与完成方式不变，不新增实体读取或帧检查。已配置正文的失败是普通负向原始探测观测，按既有连续失败、max-failed-times、有效健康与滞回规则提交，不赋予成功延迟声明。它通过共享明文 HTTP 与显式受信测试 CA TLS 路径生效；方法、目标、标头、调度、懒惰唤醒、合并、等待者上限、代际检查、快照与路由形状均不变。不新增重定向、重试、分块/压缩解码、字符规范化、正则、子串搜索、超过 1024 的可配置正文大小或通用响应解析。

## 备选与权衡

忽略正文本已可行但不能断言就绪载荷。分块解码或不依赖长度的读取会扩大解析器与重试/攻击面。匹配解码后文本会隐式引入字符编码语义；采用显式 0–1024 字节配置的原始字节精确匹配确定且有界。要求无歧义 Content-Length 并对含糊帧失败关闭比通用 HTTP 客户端更严格，刻意排除流式、压缩与 HTTP/2+。公开类型与字段需要下游源码适配；只有藏着配置状态或改变 ABI 才能规避。

## 后果、迁移与回滚

省略该键或设为 null 的配置行为如旧，绝不读取实体字节。新断言是显式 `full-v2` 数据；旧二进制以原子拒绝新键而非静默忽略。移除该类型、常量、访问器、字段与有界读取即恢复先前行为。不引入冻结的 `core_info` ABI、C 布局、FFI 模式/动作、依赖、控制路由、CLI 命令或线上变化。证据仅合成回环与测试 CA；不构成生产就绪、通用 HTTP 符合性、覆盖率或变异阈值、依赖审计状态、公共 WebPKI 信任或真实远端互操作声明。

## 验证与复核

全量验收前的定向检查观察到：`crates/yone-core/tests/full_v2_groups.rs` 中 `expected_health_body` 过滤两个测试通过（20 个过滤）；命中新内联测试 `expected_response_body_assertion_requires_exact_declared_length_and_reads_no_beyond` 的 `full::health::tests` 子集十个测试全部通过；`crates/yone-runtime/tests/full_health_headers.rs` 全部九个测试通过。核心用例覆盖三种组类型的省略/null、空值与多字节 UTF-8 精确边界、脱敏及畸形非字符串/超长拒绝，以及懒惰/非自动用途。内联用例覆盖精确与不等的声明长度、保留已缓冲多余字节且不读取、部分读取、提前 EOF、不支持的帧与非法长度。集成用例覆盖保持连接不关闭的明文 GET 与受信测试 CA TLS POST 成功、请求字节不变与快照脱敏；状态/标头/正文失败优先级；缺失、不匹配、重复、畸形与不支持的帧；提前 EOF；以及仅在配置后启用、空值、204 与 HEAD 期望。以上均为有界合成 `127.0.0.1` 观测，不是真实远端或公共 WebPKI 证据。

在最终文档状态上，离线全量串行验收通过：`cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check` 全部退出码 0。工作区测试日志记录 107 条测试结果行、745 个通过、0 失败、0 忽略；文档门禁配对 90 份双语文档，其结构检查不是翻译语义证明。 历史覆盖率、变异冒烟与依赖审计报告未重跑或改写。

- 有限更新（2026-12-25）：[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 新增可选有界禁止响应标头名，在已配置期望状态与正向期望标头匹配之后、正文断言之前检查。匹配完整字段名使原始尝试以 HEALTH_HTTP_FORBIDDEN_HEADER 失败；未配置时先前契约与线上字节不变，既有校验、上限、调度、原始失败记账与脱敏继续有效。

- 有限更新（2026-12-25）：[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。true 必须已有精确或前缀正文期望，仅在既有有界的精确、前缀或显式分块响应实体字节比较内折叠 ASCII A-Z/a-z；非 ASCII UTF-8 及其他字节、长度、成帧、读取界限、失败结果、时序、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

英文：[English](../../en/adr/0077-bounded-expected-response-body-health-assertions.md) | [简体中文](../../zh-CN/adr/0077-bounded-expected-response-body-health-assertions.md)

- 有限更新（2026-12-25）：[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，默认 `false`。true 必须已有非空 `expected-headers` 映射，仅对已配置期望响应标头断言的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写且每个同名出现都必须匹配，非 ASCII UTF-8、标点、空白、数字、空值、解析、上限、结果字符串、正文检查、计时、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
