[English](../../en/adr/0081-bounded-chunked-response-body-acceptance.md) | 简体中文

# ADR-0081：自动组健康探测显式有界接受分块响应正文

- 状态：已接受（有界）
- 日期：2026-12-25
- 影响契约：显式 `full-v2` 自动组 YAML 新增可选健康键 `accept-chunked-body`；`yone-core` 导出 `MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES = 8192`，并为 `HealthCheck` 新增公开 `accept_chunked_body: bool` 字段；`yone-runtime` 仅对显式启用且已配置精确正文或正文前缀断言的探测解码严格有界的 `Transfer-Encoding: chunked` 子集。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议或 C ABI 符号。
- 有限更新：补充 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md)、[ADR-0076](0076-bounded-expected-response-header-health-assertions.md)、[ADR-0077](0077-bounded-expected-response-body-health-assertions.md)、[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md)、[ADR-0079](0079-bounded-health-response-head-ceiling.md) 与 [ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md) 的有界正文断言与探测管线。无此显式选择时，传输编码拒绝、精确/前缀模式、请求、状态/标头检查、时序、阈值、滞回、信任、调度与懒惰/按需行为继续有效。

- 有限更新（2026-12-25）：ADR-0082 仅为出站 POST 探测新增可选有界静态请求正文字节，使用等于字面 UTF-8 字节长度的单一 Content-Length，绝不使用 Transfer-Encoding。显式启用的分块响应解码子集、8192 个已消费字节预算、与期望响应的交互及省略键时的全部行为不变；出站正文不启用也不改入站分块接受。 [ADR-0082](0082-bounded-configured-post-health-request-bodies.md)

## 背景与约束

既有精确正文与前缀断言要求无歧义的单一十进制 `Content-Length`，并拒绝任何 `Transfer-Encoding`。该默认值失败关闭，对既有配置仍属必要。合成 HTTP/1.1 对端也可能以 `Transfer-Encoding: chunked` 成帧实体。静默接受会改变旧行为并扩大成帧接受范围；实现通用传输编码栈还会接受扩展、尾部、编码列表、压缩或歧义长度，而此有界健康探测既不需要也无法验证它们。因此可选显式启用仅为一个严格且资源有界的子集开放，专门比较原本已有界的期望实体字节。

## 决策

对显式 `full-v2` 平面 `url-test`、`fallback` 与 `load-balance` 组，可选 `health-check.accept-chunked-body` 只接受 YAML 布尔值。省略或 `null` 为 `false`，保留此前对传输编码正文断言的拒绝。非布尔类型值以 `INVALID_HEALTH_CHECK` 和固定不回显诊断 `proxy-groups[{index}] accept-chunked-body must be a boolean` 拒绝整份配置。非自动组上的已识别键（含 `select` 或 `relay`，即使值为 `null`）产生 `INVALID_GROUP_OPTION`；懒惰自动组同样校验。

`true` 必须同时配置 `expected-body` 或 `expected-body-prefix`，包括显式空字符串的精确正文期望。两者均未配置时以 `INVALID_HEALTH_CHECK` 和固定诊断 `proxy-groups[{index}] accept-chunked-body requires expected-body or expected-body-prefix` 拒绝配置。畸形布尔类型先于期待检查失败；同时配置精确正文与前缀保留既有冲突错误。`false` 无论是否带期待均合法且不启用解码。`yone-core` 新增公开 `HealthCheck.accept_chunked_body: bool`，对下游穷尽结构体字面量和模式是源码级变化，并导出固定上限 `MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES = 8192`。标志是普通有界配置：快照仍不复制配置或断言，精确正文、前缀及已配置标头在 `Debug` 与健康观测中保持脱敏。FFI 能力/动作/模式形状与 C ABI 不变。

每次探测尝试在准备阶段把标志复制进既有运行时规格。既有每次尝试超时、信任、请求字节、供给、合并与代际规则不变。只有所配置状态及期望响应标头检查通过后，既有正文阶段才应用以下规则：

- 未配置期望正文或前缀时不读取任何实体字节，单独开启标志也无效。`HEAD` 与语义无正文的最终状态（`1xx`、`204`、`205`、`304`）在成帧识别之前保留零实体行为：空精确期望匹配，非空精确正文或前缀期望在既有检查后失败，对这些响应不解码传输编码或长度。
- 对无 `Transfer-Encoding` 的含实体响应，无论标志为 `false` 或 `true`，既有严格单一 `Content-Length` 及精确/前缀读取器不变。
- 标志为 `false` 时任何 `Transfer-Encoding` 仍返回 `HEALTH_RESPONSE_UNSUPPORTED_FRAMING`。标志为 `true` 时仅接受恰好一个 `Transfer-Encoding` 字段且其已解析值忽略 ASCII 大小写等于 `chunked`。多个传输编码字段、其他编码、列表或参数返回 `HEALTH_RESPONSE_UNSUPPORTED_FRAMING`；同时出现任何 `Content-Length` 字段返回 `HEALTH_INVALID_RESPONSE`。
- 显式启用的解码器只接受以 CRLF 结束的非空 ASCII 十六进制块大小（两种数字大小写与引导零均可），每个非零块后恰为该数量的原始数据字节与 CRLF。零大小是最后一块，随后只接受紧邻的空尾部终止 CRLF。块扩展及非空尾部返回 `HEALTH_RESPONSE_UNSUPPORTED_FRAMING`；空白、符号、非十六进制数字、裸 LF、畸形 CRLF 或溢出大小返回 `HEALTH_INVALID_RESPONSE`；提前 EOF 返回 `HEALTH_INCOMPLETE_BODY`。解码后字节与配置的 UTF-8 期望按原始大小写敏感比较，不做规范化、解压或重试。
- 只有该分块语法实际消费的字节（大小行、块数据、数据 CRLF 及终止空尾部 CRLF）计入 `MAX_HEALTH_CHUNKED_BODY_WIRE_BYTES` 预算。已缓冲字节仅在消费时计数，流读取以剩余预算为上限（每次读取至多 1024 字节）。恰好消费 8192 字节的合法帧被允许；需要再消费预算之外任何字节时以固定 `HEALTH_CHUNKED_BODY_TOO_LARGE` 失败。未消费的预取字节及后续字节不计数。
- 精确匹配要求解码字节等于已配置期望且没有额外实体字节。它校验分块成帧直到零终块与空尾部；若在已解出全部期望字节后下一非零块大小已经保证存在额外解码字节，则可在读取该数据前直接判为不匹配。前缀匹配恰在已解码并比较所配置前缀长度后立即返回，不读取也不校验当前块余部或 CRLF、后续块、终止尾部或 EOF。字节不等或精确模式下多出字节返回 `HEALTH_HTTP_UNEXPECTED_BODY`；在所需前缀尚未完整之前，成帧与界限失败仍先报告。流 I/O 失败返回 `HEALTH_READ_FAILED`，外层既有每次尝试超时覆盖整个解码并以 `HEALTH_TIMEOUT` 结束。

这些结果均是既有阈值、有效健康、滞回与记账下的普通原始探测观测。失败绝不贡献成功延迟；被接受的精确断言或完成的前缀断言作为正常成功探测记录延迟。可选标志与断言绝不进入快照。不改变请求字节、方法、发往上游的标头、调度计时器、懒惰/按需规则、信任规则、重试、重定向或选择策略。

## 备选与权衡

继续拒绝全部传输编码是最安全默认值，并在省略该键时保留。自动接受分块成帧会在无运维方同意时扩大旧行为。通用 HTTP 传输编码解码器引入扩展、尾部、叠加编码与压缩复杂度，并暴露超出小期望值的资源消耗。显式启用的严格单一子集、仅空尾部规则、已消费线上字节预算及精确/前缀的提前终止，让解码成本显式有界，同时歧义错误保持失败关闭。按已消费而非预取字节记账，避免把无关缓冲输入归咎于该解码器；限制每次读取避免越过剩余预算过量拉取。故意排除接受并忽略任意尾部或扩展，因为本比较不需要其解析和资源限制。

## 后果、迁移与回滚

既有配置保留先前行为，包括拒绝传输编码断言及无期待时不读正文。运维方仅可随正文期望显式选择启用，且只接受上文单一严格成帧；压缩、叠加编码、带扩展或尾部的正文仍不受支持。使用穷尽 `HealthCheck` 字面量或模式的下游 Rust 代码须适配新增公开字段。序列化配置仅通过显式启用改变。移除该键、公开字段与常量并恢复先前成帧闸门即回滚行为。不新增依赖、协议功能、FFI 元数据/动作/模式、控制路由、CLI 命令、`core_info` ABI 或 C 符号；证据仍仅限合成回环与显式测试 CA。

## 验证与复核

`crates/yone-core/tests/full_v2_groups.rs` 的核心用例验证三种自动组类型的省略/null/false 默认值、显式 true 搭配空/非空精确及前缀期望、懒惰校验、期望脱敏、含界 8192 常量、错误类型与未配对启用且不回显的固定错误、冲突优先级及非自动组拒绝。运行时内联用例使用真实内存交换：精确模式检查严格块大小与终止符、引导零、十六进制混合大小写、空尾部、缺少块、EOF 与畸形成帧、含界线上字节预算及超一字节、内容不等、状态/标头优先级、`Content-Length` 歧义及非分块编码；前缀模式验证无需校验尾部或等待对端关闭即可提前成功。`crates/yone-runtime/tests/full_health_headers.rs` 的合成回环集成用例使用保持打开的明文 HTTP 与显式测试 CA HTTPS 对端：精确明文 GET 与受信 TLS POST 前缀保持既有线上请求字节及脱敏快照；当前缀匹配后，即使后续尾部非法且无终止块、对端仍保持打开，探测仍成功。失败关闭用例覆盖未启用、畸形及不完整块、扩展、非空尾部、长度歧义、数据不等、成帧超限、状态/标头优先级与 TLS EOF，并断言脱敏快照和原始负向记账。这些是有界合成观测，不是公共 WebPKI、生产加固、通用分块解码或真实远端证据。

在最终文档状态上，离线全量串行验收通过：fmt、文档门禁、拒绝警告的 clippy、工作区测试与差异检查均退出码 0。工作区日志记录 107 条测试结果行、765 个通过、0 失败、0 忽略与 0 个 measured；文档门禁配对 94 份双语文档，仅做结构检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告既未重跑也未改写。

- 有限更新（2026-12-25）：[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 新增可选有界禁止响应标头名，在已配置期望状态与正向期望标头匹配之后、正文断言之前检查。匹配完整字段名使原始尝试以 HEALTH_HTTP_FORBIDDEN_HEADER 失败；未配置时先前契约与线上字节不变，既有校验、上限、调度、原始失败记账与脱敏继续有效。

- 有限更新（2026-12-25）：[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。true 必须已有精确或前缀正文期望，仅在既有有界的精确、前缀或显式分块响应实体字节比较内折叠 ASCII A-Z/a-z；非 ASCII UTF-8 及其他字节、长度、成帧、读取界限、失败结果、时序、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

英文：[English](../../en/adr/0081-bounded-chunked-response-body-acceptance.md) | [简体中文](../../zh-CN/adr/0081-bounded-chunked-response-body-acceptance.md)

- 有限更新（2026-12-25）：[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，默认 `false`。true 必须已有非空 `expected-headers` 映射，仅对已配置期望响应标头断言的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写且每个同名出现都必须匹配，非 ASCII UTF-8、标点、空白、数字、空值、解析、上限、结果字符串、正文检查、计时、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
