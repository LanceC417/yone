[English](../../en/adr/0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) | 简体中文

# ADR-0084：有界 ASCII 大小写无关的期望响应正文健康断言

- 状态：接受（有限）
- 日期：2026-12-25
- 受影响契约：显式 `full-v2` 自动组 YAML 新增可选健康键 `expected-body-ascii-case-insensitive`；`HealthCheck` 新增公开 `expected_body_ascii_case_insensitive: bool`，`yone-runtime` 仅在已配置的精确、前缀或显式接受分块的响应正文断言内应用 ASCII 字母大小写折叠。不新增公开具名类型、常量、枚举、FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。
- 有限更新：补充 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md)、[ADR-0076](0076-bounded-expected-response-header-health-assertions.md)、[ADR-0077](0077-bounded-expected-response-body-health-assertions.md)、[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md)、[ADR-0079](0079-bounded-health-response-head-ceiling.md)、[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md)、[ADR-0081](0081-bounded-chunked-response-body-acceptance.md)、[ADR-0082](0082-bounded-configured-post-health-request-bodies.md) 与 [ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 的有界状态策略、方法、调度、计时、标头与响应断言。省略该键、设为 `null` 或 `false` 时，已配置断言、请求、调度、阈值、滞回、信任、路由与快照保持不变。

## 背景与约束

已配置的期望正文与前缀断言逐字节精确比较响应实体。部分显式配置的健康端点以字母大小写仅作展示的 ASCII 标记作答，例如就绪词，而标点、空白、数字与非 ASCII UTF-8 字节仍承载含义。运营者需要可选启用 ASCII 字母大小写无关，同时不引入 Unicode 规范化、区域规则、正则、解码、压缩、模板或改变读取界限。这是合成健康探测的静态比较策略，不是响应等价、内容校验或安全控制。

## 决策

对显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 自动组，可选 `health-check.expected-body-ascii-case-insensitive` 接受 YAML 布尔值。省略或 `null` 表示 `false`；显式 `true` 与 `false` 得到保留。其他任何值，包括整数、字符串、序列或映射，原子拒绝整份配置，返回 `INVALID_HEALTH_CHECK` 与固定不回显诊断 `proxy-groups[{index}] expected-body-ascii-case-insensitive must be a boolean`。

`true` 必须已有已配置的 `expected-body` 或 `expected-body-prefix`，包括空精确字符串。否则以 `INVALID_HEALTH_CHECK` 与固定诊断 `proxy-groups[{index}] expected-body-ascii-case-insensitive requires expected-body or expected-body-prefix` 失败。`false` 在没有正文期望时也合法。类型校验先于配对与冲突检查；同时配置精确与前缀保留既有冲突诊断；响应没有期望时，既有 `accept-chunked-body` 配对错误先于本新配对错误。非自动组只要包含已识别键，即使值为 `null`、`false`、字符串或序列，也以既有 `INVALID_GROUP_OPTION` 仅健康检查字段诊断失败。懒惰自动组接受同样校验。拒绝后不提交任何配置。

`HealthCheck` 新增公开 `expected_body_ascii_case_insensitive: bool`，对下游穷尽结构字面量与模式是源码级变化。不引入新具名类型、公开常量、枚举变体或重导出。运行时准备将已校验布尔值复制到私有的不可变 generation 规格。健康快照保留既有脱敏，不新增正文期望、本开关或其名称。

该布尔值只改变已经配置的期望实体如何比较。为 `true` 时，每个被比较字节若为 ASCII 字母 `A` 至 `Z` 或 `a` 至 `z`，与忽略 ASCII 大小写后的同一字母另一大小写相等；其他每个字节，包括非 ASCII UTF-8 字节及所有标点或空白字节，必须精确相等。折叠不改变字节长度。为 `false` 或省略时仍逐字节精确比较。既有响应成帧、声明长度要求、前缀读取界限、解码后的分块字节、外层单次尝试超时与失败结果均不变：

- 精确 `expected-body` 仍要求声明实体长度等于已配置期望字节长度；读取声明范围并按 ASCII 字母折叠逐字节比较。长度不符仍在未读取无关实体的情况下失败。
- `expected-body-prefix` 仍要求声明长度至少为已配置前缀字节长度，仅读取该数量的实体字节并按 ASCII 字母折叠逐字节比较。未验证尾部不检查也不等待，因此匹配的折叠前缀仍可成功而同时对端保持打开。
- 显式 `accept-chunked-body: true` 时，在既有严格成帧与线上消费上限之后，精确或前缀模式均以相同折叠比较解码后的分块数据字节。分块大小语法、扩展、尾部、终止块、传输编码拼写与大小上限均不进行大小写折叠或其他改变。

响应状态、期望标头、禁止标头、响应头条字节与已解析字段上限及成帧检查保持先于正文处理的顺序。新布尔值不改变任何结果字符串：成功的折叠比较产生既有 `HEALTH_OK`；不匹配及不完整或畸形实体在相同优先级下产生既有失败，例如 `HEALTH_HTTP_UNEXPECTED_BODY`。绝不重试、重定向或后续跟进。正向延迟记账、原始负向尝试与连续失败、失败阈值、滞回、懒惰调度、仅显式刷新、合并等待、信任与选择策略均未改变。所有方法的线上请求字节（包括已配置 POST 请求正文）保持不变。不新增 Unicode 大小写折叠、规范化、区域敏感比较、后缀或包含匹配、JSON 或文本解析、字符集解码、压缩或传输编码扩展、正则、模板、上传机制、FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

## 备选与权衡

逐 Unicode 或区域敏感大小写折叠被否决，因为它将健康策略耦合到语言与规范化规则，可能改变文本长度，并超出有界 ASCII 标记需求。解析时直接小写化配置值被否决，因为会模糊配置原值且仍需谨慎处理非 ASCII 字节。始终大小写无关被否决，因为既有精确比较故意逐字节精确且必须保持默认。解码、解压或内容感知 JSON 比较属于独立且更广的解析面，亦被否决。单独比较器类型或额外依赖会扩大公开 API，却不改变这条小谓词。

## 后果、迁移与回滚

省略该键、设为 `null` 或保持 `false` 的现有配置保留逐字节精确行为。启用后有意在选定实体比较中接受 ASCII 字母大小写差异；依赖 ASCII 字母大小写区分的运营者必须不设置或设为 false。标点、空格、制表符、数字、非 ASCII UTF-8 字节与期望字节长度仍然重要。使用穷尽 `HealthCheck` 构造或模式的下游 Rust 代码须适配新公开字段。删除该键或设为 `false` 即恢复先前比较，无需迁移数据。不改变持久化状态、FFI 布局、线上协议或依赖。证据使用合成回环对端与显式信任的自定义测试 CA，不是公共 WebPKI 验证、生产负载或真实远端互通。

## 验证与复核

`crates/yone-core/tests/full_v2_groups.rs` 的两项新用例验证三类自动组的省略、`null` 与显式值，空或非空精确与前缀期望搭配，显式值在懒惰和分块配置下保留，与其他健康选项共存，脱敏 `Debug`，固定不回显类型错误，配对要求，既有冲突与显式接受错误优先级，懒惰校验及非自动组拒绝已识别键。`crates/yone-runtime/src/full/health.rs` 的两项新内联运行时用例验证字节谓词及既有长度、消费与成帧界限下的精确、前缀和显式分块折叠；ASCII 字母折叠而标点、空白、数字与非 ASCII 字节仍精确，诊断不变。`crates/yone-runtime/tests/full_health_headers.rs` 的两项新集成用例使用本地合成明文 HTTP 与显式信任自定义测试 CA 的 TLS 对端：折叠精确明文与折叠前缀受信 TLS 对端保持打开时匹配成功，保留既定线上请求字节并提交脱敏快照；标点、非 ASCII 大小写、错误状态、错误期望标头、禁止标头、未配置分块成帧及截断实体失败矩阵保留既有结果与原始负向记账，快照既不暴露期望也不暴露秘密。

在最终文档状态上，完整串行离线验收通过 `cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check`。工作区测试日志记录 107 条测试结果行、781 个通过、0 失败、0 忽略与 0 个 measured；文档门禁配对 97 份双语文档、194 个显式语言切换、每对 690 个稳定 ID、1,379 个本地链接与 1,008 条仓库路径，并检查 48 条根文件引用、1,436 个标题、1,182 个表格行、20 个 Mermaid 图、30 个公开文本文件及其他结构项。这些只是结构检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。


- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

English: [English](../../en/adr/0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) | [简体中文](../../zh-CN/adr/0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md)

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
