[English](../../en/adr/0083-bounded-forbidden-response-header-health-assertions.md) | 简体中文

# ADR-0083：自动组有界禁止响应标头健康断言

- 状态：已接受（有界）
- 日期：2026-12-25
- 影响契约：显式 `full-v2` 自动组 YAML 新增可选健康键 `forbidden-headers`；`HealthCheck` 新增公开字段 `forbidden_headers: Vec<String>`，`yone-runtime` 在已提交探测响应含任一配置的禁止响应标头字段时拒绝该响应。不新增公开类型、常量、FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议功能或 C ABI 符号。
- 有限更新：补充 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md)、[ADR-0076](0076-bounded-expected-response-header-health-assertions.md)、[ADR-0077](0077-bounded-expected-response-body-health-assertions.md)、[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md)、[ADR-0079](0079-bounded-health-response-head-ceiling.md)、[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md)、[ADR-0081](0081-bounded-chunked-response-body-acceptance.md) 与 [ADR-0082](0082-bounded-configured-post-health-request-bodies.md) 的有界状态策略、方法、调度、时序、标头与响应断言。省略或 `null` `forbidden-headers` 时，响应接受、请求、调度、阈值、滞回、信任、路由与快照均不变。

## 背景与约束

期望响应标头断言验证指定字段存在且值为所需内容。某些显式配置的健康端点需要互补的否定断言：只要选中响应标头字段出现，无论值为何，响应即不健康。这是合成健康探测的静态响应接受规则，并非通用 Web 应用防火墙、标头清理器、缓存规则、安全控制，也不保证对端会发送或遵守任何标头。通用通配符、子串匹配、值表达式、正则、大型列表、响应重写及请求标头抑制均超出所需范围。

## 决策

对显式 `full-v2` 平面 `url-test`、`fallback` 与 `load-balance` 自动组，可选 `health-check.forbidden-headers` 接受零至十六个标头字段名的 YAML 序列，或 `null`（等价于省略及空序列）。每个元素必须是 1 至 64 字节的 YAML 字符串，仅含既有已配置健康标头名接受的 ASCII HTTP token 字符。名称忽略 ASCII 大小写唯一；`Server` 与 `server` 等重复会拒绝配置。解析器保留原拼写并按 ASCII 小写名排序，因此公开向量具有确定性而不规范化所配置拼写。值可以含响应固有名称，如 `Server`、`Connection`、`Content-Length`、`Content-Type` 或 `Set-Cookie`；请求保留名限制不适用。空串或纯空白名称、分隔符、非 ASCII 文本、数字、布尔值、null 项及嵌套序列均非法。畸形形状或超长产生 `INVALID_HEALTH_CHECK` 及固定诊断 `proxy-groups[{index}] forbidden-headers must be a sequence of 0 to 16 ASCII HTTP header name strings`；任何无效条目或忽略大小写重复产生固定诊断 `proxy-groups[{index}] forbidden-headers entries must be 1 to 64 ASCII HTTP token strings and unique ignoring ASCII case`，不回显输入。这些诊断不受所配置方法或正文期待影响。

禁止名不得与已配置期望响应标头名忽略 ASCII 大小写重叠。任一方向重叠都以 `INVALID_HEALTH_CHECK` 及固定诊断 `proxy-groups[{index}] forbidden-headers and expected-headers must not overlap ignoring ASCII case` 拒绝配置，否则正向期待一旦匹配该配置将始终拒绝。非自动组含已识别 `forbidden-headers` 键（包括 `null`、空列表或畸形内容）时，以既有 `INVALID_GROUP_OPTION` 及仅允许自动组健康检查字段的固定错误失败。懒惰自动组与主动自动组接受同样校验。校验具有原子性，拒绝后不提交任何配置。

`HealthCheck` 新增公开 `forbidden_headers: Vec<String>`，对下游穷尽结构体字面量和模式属于源码级变化。不引入新命名类型、公开常量、枚举变体或重导出。运行时准备阶段把已校验名称复制进该代次不可变自动组规格。既有探测方法（含带可选有界请求字节的精确 `POST`）可与禁止响应标头断言共存，因为二者涉及相反方向。静态名称属于配置元数据而非探测响应观测；发射的健康快照保留既有脱敏，不新增禁止标头观测。特别地，本功能并不新增对端确实不含不受欢迎标头的证据，只把含已配置名称的响应当作拒绝。

完整响应头已接收且受界限约束、已解析，并检查完整标头字节上限及已解析字段数上限后，一次探测尝试按以下顺序评价响应断言：

1. 期望状态必须匹配，否则应用既有 `HEALTH_HTTP_UNEXPECTED_STATUS`。
2. 所有已配置期望响应标头必须匹配所需值，否则应用既有 `HEALTH_HTTP_UNEXPECTED_HEADER`。
3. 每个已配置禁止字段名必须在 ASCII 大小写折叠下不存在，否则尝试以新增原始结果 `HEALTH_HTTP_FORBIDDEN_HEADER` 失败。
4. 仅在该检查之后，已配置精确、前缀或显式启用的分块响应正文断言才检查实体。因此被禁止响应会在读取任何期望正文前失败，而更早的状态、期望标头、响应头上限或畸形响应失败保持优先。

禁止匹配按仅 ASCII 大小写折叠比较完整已解析响应字段名。任意出现均拒绝响应，与该字段值无关（含空值）；重复或不同大小写副本仍拒绝。不同字段名不会仅因包含、前缀或扩展禁止名而匹配：例如禁止 `X-Health` 不匹配 `X-Health-Probe`。结果为同一固定原始结果，不披露哪个禁止字段匹配或其值。被拒绝尝试递增尝试数与连续原始失败，并遵循既有存活、失败阈值、滞回、延迟与快照策略：不贡献成功延迟、绝不转为成功、不调度重试或后续轮次，也不写入任何持久历史。合并等待者收到与其他原始探测失败相同的已提交失败快照。禁止列表为空时，每条既有响应接受路径与默认线上交换均不变。

每种探测方法的请求字节（含固定零正文 GET/HEAD/OPTIONS/POST，以及显式配置正文的 POST）均不变。状态规则、期望标头匹配、响应标头字节及字段上限、精确/前缀/分块响应正文接受、期限处理、每次尝试超时、懒惰仅显式调度、合并、路由、选择、信任校验与原始失败记账均保持原样，除非上述明确新增断言。不新增 FFI 元数据、动作、模式、控制路由、CLI 命令、依赖、协议功能或 C ABI 符号。

## 备选与权衡

通过期望标头值或正则表达不存在被拒绝，因为不存在不是值。把禁止名当作子串模式或通配规则容易造成意外匹配与文档歧义，对于精确字段名并不必要。把期望名与禁止名合并到一个列表会失去清晰冲突错误及正负区分。拒绝响应重写或请求剥离：探测必须观测并判断对端响应，而非修改它。只允许显式小型名称列表以保持成本与语义有界；该功能不是通用策略引擎，也不证明端点卫生。

## 后果、迁移与回滚

省略 `forbidden-headers`，或设为 `null`、空序列的配置保留先前行为。启用该键的运维方接受这些响应字段名任意出现都会使探测尝试失败（包括合成对端或中间设备添加的标头），且不得同时把相同名称配置为期望标头。使用穷尽 `HealthCheck` 构造或模式的下游 Rust 代码须适配新增公开字段。移除该键、公开字段、解析器接线、运行时谓词与结果即恢复先前接受行为。不迁移存储状态、不改变 FFI 或线上契约，也无持久化。全部测试与证据仅限合成回环及显式信任的自定义测试 CA 观测；不证明公共 WebPKI 校验、生产安全过滤或真实远端互通。

## 验证与复核

`crates/yone-core/tests/full_v2_groups.rs` 新增两个用例，验证三种自动组类型省略、`null` 与空列表默认值；显式排序并保留原拼写、响应固有名称及 token 标点、含端点十六条上限、与已配置方法、标头、时序、阈值及响应断言共存；脱敏调试输出；错误形状、超长列表、非法条目、重复及双向重叠的固定不回显错误；懒惰校验；以及非自动组拒绝已识别键。`crates/yone-runtime/src/full/health.rs` 新增内联运行时用例直接检查大小写折叠完整名存在性、空值、重复字段、子串与超串不误匹配及空列表恒等。`crates/yone-runtime/tests/full_health_headers.rs` 新增两个集成用例使用本地合成明文 HTTP 与显式信任的自定义测试 CA TLS 对端：在配置不存在禁止名并带状态、期望标头及正文断言时仍恰一次提交预期成功，且不改变既有外层/内层请求字节或暴露配置名称与秘密；禁止名作为完整响应字段出现时在状态及正向标头检查后以固定原始结果失败，保持失败记账不变，且不咨询后续正文期待。失败快照保持脱敏，不声称端点或真实远端兼容。

最终文档状态上的完整串行离线验收通过格式、文档结构、警告即错误的 Clippy、工作区测试与差异检查；工作区日志记录 107 条测试结果行、775 个通过、0 失败、0 忽略与 0 个 measured，文档门禁配对 96 份双语文档，仅做结构检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告既未重跑也未改写。

- 有限更新（2026-12-25）：[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。true 必须已有精确或前缀正文期望，仅在既有有界的精确、前缀或显式分块响应实体字节比较内折叠 ASCII A-Z/a-z；非 ASCII UTF-8 及其他字节、长度、成帧、读取界限、失败结果、时序、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

英文：[English](../../en/adr/0083-bounded-forbidden-response-header-health-assertions.md) | [简体中文](../../zh-CN/adr/0083-bounded-forbidden-response-header-health-assertions.md)

- 有限更新（2026-12-25）：[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，默认 `false`。true 必须已有非空 `expected-headers` 映射，仅对已配置期望响应标头断言的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写且每个同名出现都必须匹配，非 ASCII UTF-8、标点、空白、数字、空值、解析、上限、结果字符串、正文检查、计时、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
