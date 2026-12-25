[English](../../en/adr/0085-bounded-ascii-case-insensitive-expected-response-header-values.md) | 简体中文

# ADR-0085：有界 ASCII 大小写无关的期望响应标头值健康断言

- 状态：接受（有限）
- 日期：2026-12-25
- 受影响契约：显式 `full-v2` 自动组 YAML 新增可选健康键 `expected-headers-ascii-case-insensitive`；`HealthCheck` 新增公开 `expected_headers_ascii_case_insensitive: bool`，`yone-runtime` 仅对已配置期望响应标头的值应用 ASCII 字母大小写折叠。不新增公开具名类型、常量、枚举变体或重导出、FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。
- 有限更新：补充 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md)、[ADR-0076](0076-bounded-expected-response-header-health-assertions.md)、[ADR-0077](0077-bounded-expected-response-body-health-assertions.md)、[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md)、[ADR-0079](0079-bounded-health-response-head-ceiling.md)、[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md)、[ADR-0081](0081-bounded-chunked-response-body-acceptance.md)、[ADR-0082](0082-bounded-configured-post-health-request-bodies.md) 与 [ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 的有界状态策略、方法、调度、计时、标头与正文断言。省略该键、设为 `null` 或 `false` 时，已配置断言、请求、调度、阈值、滞回、信任、路由与快照保持不变。

## 背景与约束

期望响应标头名本已忽略 ASCII 大小写比较，但配置值在裁去外层可选空白后逐字符精确比较。部分显式配置的健康端点返回就绪标记、版本标签或状态词，其 ASCII 字母大小写仅作展示，而标点、空白、数字与非 ASCII UTF-8 字符仍承载含义。运营者需要显式启用这些值的 ASCII 字母大小写无关，同时不引入 Unicode 规范化、区域规则、正则、解码、模板或改变字段上限。这是合成健康探测的静态比较策略，不是响应等价、内容校验或安全控制。

## 决策

对显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 自动组，可选 `health-check.expected-headers-ascii-case-insensitive` 接受 YAML 布尔值。省略或 `null` 表示 `false`；显式 `true` 与 `false` 得到保留。其他任何值，包括整数、字符串、序列或映射，原子拒绝整份配置，返回 `INVALID_HEALTH_CHECK` 与固定不回显诊断 `proxy-groups[{index}] expected-headers-ascii-case-insensitive must be a boolean`。

`true` 必须搭配非空已配置 `expected-headers` 映射。缺失、`null` 或空映射以 `INVALID_HEALTH_CHECK` 与固定诊断 `proxy-groups[{index}] expected-headers-ascii-case-insensitive requires expected-headers` 失败。`false` 在没有标头期望时也合法。类型校验先于配对与冲突检查。同时配置精确与前缀正文期望保留既有冲突诊断；两者同时适用时，既有正文期望配对错误（包括无正文期望而启用 `accept-chunked-body`）先于本新标头配对错误报告。非自动组只要包含已识别键，即使值为 `null`、`false`、字符串、序列或映射，也以既有 `INVALID_GROUP_OPTION` 仅健康检查字段诊断失败。懒惰自动组接受同样校验。拒绝后不提交任何配置。

`HealthCheck` 新增公开 `expected_headers_ascii_case_insensitive: bool`，对下游穷尽结构字面量与模式是源码级变化。不引入新具名类型、公开常量、枚举变体或重导出。运行时准备将已校验布尔值复制到私有的不可变 generation 规格。健康快照保留既有脱敏，不新增期望标头名、值、本开关或其键名。

该布尔值只改变已配置期望响应标头值的比较方式。为 `true` 时，观察值与期望值中的 ASCII 字母 `A` 至 `Z` 与 `a` 至 `z` 同字母另一大小写相等；其他每个字符，包括非 ASCII UTF-8 字符、标点、空格、制表符与数字，必须精确匹配。空期望值在既有外层 OWS 裁剪后仍要求观察值为空。为 `false` 或省略时，值保持区分大小写且精确。既有外层可选空白裁剪、标头解析、字段名匹配与上限均不变：

- 期望标头字段名始终忽略 ASCII 大小写比较，与本布尔值无关。其他字段名从不重命名或改写。
- 每个已配置期望名必须在完整已解析响应字段中至少出现一次。为 `true` 时，每个名称忽略 ASCII 大小写相同的观察字段，其值必须以 ASCII 大小写无关方式等于配置值；为 `false` 时，每个此类出现必须逐字符精确等于配置值。缺失期望名、冲突的重复出现或任何不匹配出现都使断言失败。匹配始终是整值相等，绝不是子串、前缀、后缀、通配或正则匹配。
- 响应头语法、响应头字节上限、已解析字段数上限、状态匹配、期望标头匹配与禁止标头匹配保持既有顺序。标头值在实体正文处理之前求值。本布尔值既不改变禁止标头检查，也不为该检查折叠标头值。

新布尔值不改变任何结果字符串。成功比较产生既有 `HEALTH_OK` 与既有正向延迟记账；值或出现次数不匹配产生既有 `HEALTH_HTTP_UNEXPECTED_HEADER`，并按既有策略记录原始负向尝试与连续失败。错误状态仍先产生 `HEALTH_HTTP_UNEXPECTED_STATUS`；禁止字段仍在期望标头通过后产生 `HEALTH_HTTP_FORBIDDEN_HEADER`；已配置正文结果、超时、阈值、滞回、懒惰调度、仅显式刷新、合并等待、信任、路由与选择均未改变。断言绝不重试、重定向或后续跟进。所有方法的请求字节（包括配置请求标头与 POST 请求正文）保持不变。不新增 Unicode 大小写折叠、规范化、区域敏感比较、响应解码、正文字节比较改变、FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

## 备选与权衡

无条件让所有期望标头值大小写无关被否决，因为配置值故意默认精确且可能区分大小写敏感。逐 Unicode 或区域敏感折叠被否决，因为它将健康策略耦合到语言与规范化规则，可能改变文本长度，并超出有界 ASCII 标记需求。解析时小写化存储值被否决，因为会模糊配置原值且仍需谨慎处理非 ASCII。逐值选项映射、正则或谓词表达式属于更广的配置与求值面，也被否决。将标头名与值拆分为独立选项族会搅动公开配置，却不会改变这一单一行为。

## 后果、迁移与回滚

省略该键或保持 `null`、`false` 的现有配置保留标头值精确行为；响应标头名本已忽略 ASCII 大小写。启用后有意接受所有已配置期望标头值出现中的 ASCII 字母大小写差异。依赖这些值 ASCII 大小写区分的运营者必须不设置或设为 false。标点、空白、数字、非 ASCII UTF-8 字符与重复标头一致性仍然重要。使用穷尽 `HealthCheck` 构造或模式的下游 Rust 代码须适配新公开字段。删除该键或设为 `false` 即恢复先前值比较，无需数据迁移、重新部署对端或持久化状态改变。不改变 FFI 布局、线上协议、依赖或快照模式。证据使用合成回环对端与显式信任的自定义测试 CA，不是公共 WebPKI 验证、生产负载或真实远端互通。

## 验证与复核

`crates/yone-core/tests/full_v2_groups.rs` 的两项新用例验证三类自动组省略、`null` 与显式值在有或无期望标头时的行为；显式 `true` 搭配多个有序期望值、空值与含内部空格值、脱敏 `Debug`、与已配置 POST 请求正文、禁止标头、折叠正文期望、显式分块解码及失败阈值共存；固定不回显类型错误（含与正文冲突并存）；必须非空配对；既有正文与禁止标头冲突优先级；懒惰校验及非自动组拒绝已识别键。`crates/yone-runtime/src/full/health.rs` 的一项新内联运行时用例验证已准备的可选配置、全部同名出现匹配、仅 ASCII 折叠而内部空白、标点、数字与非 ASCII 字符（例如非 ASCII 大小写对与 Kelvin 符号）保持精确，以及严格默认行为。`crates/yone-runtime/tests/full_health_headers.rs` 的两项新集成用例使用本地合成明文 HTTP 与显式信任自定义测试 CA 的 TLS 对端：ASCII 字母折叠的期望标头值匹配成功，与精确正文或前缀正文断言无关，受信对端保持打开继续服务，保留既定线上请求字节并提交脱敏快照；十项明文负向矩阵覆盖字母不符并带禁止标头与错误正文、内部空白差异、ASCII 期望遇非 ASCII Kelvin 符号、缺失字段、空期望遇非空值、冲突重复出现、标点差异、错误状态优先、禁止标头先于正文及逐字节精确正文断言保留，保持既有结果、原始负向记账且不泄漏期望或秘密。

在最终文档状态上，完整串行离线验收通过 `cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check`。工作区测试日志记录 107 条测试结果行、786 个通过、0 失败、0 忽略与 0 个 measured；文档门禁配对 98 份双语文档、196 个显式语言切换、每对 720 个稳定 ID、1,443 个本地链接与 1,028 条仓库路径，并检查 48 条根文件引用、1,448 个标题、1,184 个表格行、20 个 Mermaid 图、30 个公开文本文件及其他结构项。这些只是结构检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。


- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

English: [English](../../en/adr/0085-bounded-ascii-case-insensitive-expected-response-header-values.md) | [简体中文](../../zh-CN/adr/0085-bounded-ascii-case-insensitive-expected-response-header-values.md)

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
