[English](../../en/adr/0076-bounded-expected-response-header-health-assertions.md) | 简体中文

# ADR-0076：自动组健康探测的有界精确响应标头断言

- 状态：接受（有限）
- 日期：2026-12-25
- 影响的契约：显式 `full-v2` 自动组 YAML 新增可选健康键 `expected-headers`；`yone-core` 新增公开类型 `HealthExpectedHeader` 及 `HealthCheck` 的 `expected_headers` 字段；`yone-runtime` 在既有有界明文 HTTP 与受信 HTTPS 探测中按断言检查已解析响应标头。不新增 FFI 动作或元数据变化、错误码、控制路由、CLI 命令、依赖、协议或 C ABI 符号。
- 有限更新：仅当探测配置了期望标头时，扩展 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0067](0067-bounded-custom-health-probe-headers.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md) 与 [ADR-0075](0075-bounded-millisecond-health-probe-timing.md) 所执行的响应准入。请求字节、状态策略、时序、阈值、滞回、信任、调度与懒惰/按需语义其余均继续有效。
- 有限更新（2026-12-25）：[ADR-0077](0077-bounded-expected-response-body-health-assertions.md) 在状态及全部已配置期望响应标头匹配后增加可选有界期望响应正文断言。标头准入顺序与值、请求字节、时序、阈值、滞回、信任、调度与状态其余不变；未配置期望正文时不读取。
- 有限更新（2026-12-25）：[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md) 在状态及已配置响应标头匹配后增加可选有界期望响应正文前缀断言。前缀模式与已配置精确正文互斥，绝不改变标头检查、请求字节或未配置行为。
有限更新（2026-12-25）：[ADR-0079](0079-bounded-health-response-head-ceiling.md) 允许在 256–65536 范围内可选配置完整响应头字节上限，默认保留旧 16 KiB 边界。先于解析及状态/标头/正文处理执行该上限；请求线上字节、其他策略及允许响应头范围内的行为不变。
- 有限更新（2026-12-25）：[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md) 新增可选的 1 至 256 个已解析响应标头字段计数上限。 超过可选字段数上限时以 `HEALTH_RESPONSE_TOO_MANY_HEADERS` 在期望响应标头断言前失败；允许计数范围内的其他行为不变。
- 有限更新（2026-12-25）：[ADR-0081](0081-bounded-chunked-response-body-acceptance.md) 新增可选 `health-check.accept-chunked-body`，默认 false；true 必须已有精确或前缀正文期望，并将显式选择的分块成帧子集限定为无 Content-Length 的单一 `chunked` 编码、严格空尾部语法与 8192 个已消费线上字节。既有未配置行为保留；状态、标头、方法、请求、时序、阈值、滞回、信任、调度与懒惰行为其余不变。

- 有限更新（2026-12-25）：ADR-0082 仅为 POST 探测在读取响应前新增可选有界静态请求正文字节。请求标头顺序、响应状态及期望标头断言、标头计数/字节上限、脱敏与全部响应接受规则不变；配置出站正文既不蕴含也不启用任何响应标头期望。 [ADR-0082](0082-bounded-configured-post-health-request-bodies.md)


- 有限更新（2026-12-25）：[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 新增可选有界禁止响应标头名，在已配置期望状态与正向期望标头匹配之后、正文断言之前检查。匹配完整字段名使原始尝试以 HEALTH_HTTP_FORBIDDEN_HEADER 失败；未配置时先前契约与线上字节不变，既有校验、上限、调度、原始失败记账与脱敏继续有效。

## 背景与约束

健康探测已可约束最终已解析 HTTP 状态并发送有界静态请求标头。受限探测也可能需要在把 HTTP 状态视为成功之前确认响应标记，例如应用健康版本或内容类型。把任意响应正文作为健康输入会把探测耦合到成帧或正文字节解析；接受不受限正则、缺失字段通配或部分值匹配又会令契约不再有界明确。通用响应脚本或监控不在本增量范围内。

## 决策

对显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 组，可选 `health-check.expected-headers` 接受 YAML 映射，或 YAML `null` 表示空。省略该键同样表示空。映射至多 16 项。每个名称必须是 1–64 个 HTTP token 字节（RFC 9110 `token`，ASCII 不区分大小写）的 YAML 字符串，且任意两名不得忽略 ASCII 大小写后相等。每个值必须是 0–1024 字节的 YAML 字符串；每字节为 HTAB 或 `0x20..=0x7e`，非空值的首尾字节须为 `0x21..=0x7e`。因此允许空值，保留内部空格或 HTAB，但拒绝首尾空白、仅空白值、DEL、控制字符、非 ASCII 与非字符串标量。所有条目的名称长度与值长度总和至多 8192 字节。映射形状、名称、值、重复、条目数或总和非法均以 `INVALID_HEALTH_CHECK` 和固定不回显诊断拒绝整份配置。非自动组（含 `select` 或 `relay`）声明此已识别键，即使省略、为 `null` 或空，仍报 `INVALID_GROUP_OPTION`。懒惰自动组按相同规则校验。

`yone-core` 导出 `HealthExpectedHeader { name: String, value: String }`，提供 `name()` 与 `value()` 取值方法。解析器将名称规范化为 ASCII 小写，并按名称排序断言。其手动 `Debug` 及 `HealthCheck` 的调试表示脱敏配置值。`HealthCheck` 新增公开字段 `expected_headers: Vec<HealthExpectedHeader>`，对下游穷尽结构体字面量与模式是源码级变化；既有请求 `headers` 字段及其校验不变。这是响应标头配置，不是额外请求标头。

既有有界探测不改变交换过程。解析出语法有效 HTTP 响应并保留状态与字段后，运行时先应用不变的已配置状态策略。状态匹配成功后，每个配置的期望名称须至少出现一次，名称比较忽略 ASCII 大小写。该名称的所有已观测出现（包括不同大小写或重复字段），其原始字段值去除首尾 SP 或 HTAB（OWS）后必须与配置值完全相等。余下值按字节精确、大小写敏感比较，包括内部空格或 HTAB 及空值。任何缺失断言、值不匹配或重复同名冲突产生新固定失败结果 `HEALTH_HTTP_UNEXPECTED_HEADER`。状态不匹配仍在考虑标头断言前产生 `HEALTH_HTTP_UNEXPECTED_STATUS`。传输、TLS 信任、超时（`HEALTH_TIMEOUT`）与响应语法失败保留既有结果。

期望标头失败是普通负向原始探测观测：该轮按既有失败计数、有效健康阈值与滞回规则提交，不产生成功延迟声明。请求目标、方法、序列化请求字节、探测节奏、单次超时、最大连续失败次数、连续失败计数、合并、等待者界限、显式唤醒、懒惰策略、generation 检查、快照标头或公开健康状态形状均不变。期望标头绝不发送到上游，也不暴露于快照；它们不进入用于健康评估的已存探测观测。既有明文 HTTP 与测试 CA 受信 TLS 路径共用本检查；不增加重定向跟随、正文检查、通配/子串查找或新信任绕过。

## 替代方案与取舍

测试响应正文需要额外的有界成帧/正文读取，并引入与标头断言无关、依赖 HEAD/OPTIONS 方法的规则。正则或子串匹配带来更高解析成本与歧义。只看首个重复字段会使结果依赖字段顺序。按折叠名称对所有已解析同名值作精确匹配足够小、确定，并符合 RFC 字段列表歧义处理。其局限是有意严格：无害的额外空白或值不同的重复字段会失败，比较前会去除 OWS。两个新公开项与一个公开字段要求下游适配源码，优于隐藏配置或 ABI 变化。

## 后果、迁移与回滚

省略该字段或设为 null 的既有配置行为不变，也不进行额外标头比较。使用期望标头的配置是显式 `full-v2` 数据；Yone 不持久化也不改写它们。旧版二进制会原子拒绝新键，不会静默忽略断言。回退移除公开类型、取值方法、字段与比较，恢复此前准入。冻结的 `core_info` ABI、C 布局、FFI 模式、依赖或线上协议不变。证据为有界合成回环与测试 CA 观测；不建立生产就绪、覆盖率或变异阈值、依赖审计状态、公共 Web PKI 信任或真实远端互通结论。

## 验证与复核

完整验收前，定向本地检查通过：`cargo test --offline --locked -p yone-core --test full_v2_groups expected_health_headers` 通过两个匹配测试，18 个被过滤；运行时内联定向测试 `response_header_assertions_trim_ows_match_names_ignoring_case_and_require_all_occurrences` 在库测试运行中通过；`cargo test --offline --locked -p yone-runtime --test full_health_headers` 全部六个测试通过。新增集测观察到配置断言在显式唤醒后对明文 HTTP 204 与受信自定义测试 CA TLS 200 成功，外层 CONNECT 与内层请求字节不变，支持 OWS 与重复相同字段，快照脱敏；随后因缺失、大小写、内部空白、重复冲突及意外值产生 `HEALTH_HTTP_UNEXPECTED_HEADER` 提交；状态不匹配保留 `HEALTH_HTTP_UNEXPECTED_STATUS`。这些均为合成 `127.0.0.1` 观测。

在最终文档状态上，离线全量串行验收通过：`cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check` 全部退出码 0。工作区测试日志记录 107 条测试结果行、739 个通过、0 失败、0 忽略；文档门禁配对 89 份双语文档，其结构检查不是翻译语义证明。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写。 这些仍是有界合成观测，不构成生产、公共 Web PKI、真实远端互通或翻译质量证明。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

[English](../../en/adr/0076-bounded-expected-response-header-health-assertions.md) | 简体中文

- 有限更新（2026-12-25）：[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。true 必须已有精确或前缀正文期望，仅在既有有界的精确、前缀或显式分块响应实体字节比较内折叠 ASCII A-Z/a-z；非 ASCII UTF-8 及其他字节、长度、成帧、读取界限、失败结果、时序、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，默认 `false`。true 必须已有非空 `expected-headers` 映射，仅对已配置期望响应标头断言的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写且每个同名出现都必须匹配，非 ASCII UTF-8、标点、空白、数字、空值、解析、上限、结果字符串、正文检查、计时、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
