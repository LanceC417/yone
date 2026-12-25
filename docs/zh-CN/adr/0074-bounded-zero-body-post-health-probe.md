[English](../../en/adr/0074-bounded-zero-body-post-health-probe.md) | 简体中文

# ADR-0074：自动组有界健康探测的显式 POST 方法与固定零长度帧

- 状态：接受（有限）
- 日期：2026-12-25
- 影响的契约：显式 `full-v2` 自动组 YAML 沿用可选健康键 `method`，并新增精确大写 `POST`；`yone-core` 新增 `HealthProbeMethod::Post`，其 `as_str` 返回 `POST`；运行时既有探测请求仅对该所选方法增加固定标头 `Content-Length: 0`；既有 `core.capabilities` 元数据字段 `full_v2.automatic_groups.requires.method` 报告 `allowed_values: ["GET", "HEAD", "OPTIONS", "POST"]`。不新增 YAML 键、协议、端点、网络取数、依赖、C ABI 符号或版本、CLI 命令、FFI 动作、控制路由或可配置探测正文。
- 有限更新：仅取代 [ADR-0051](0051-bounded-health-probe-method.md) 的显式方法词表，以及 [ADR-0073](0073-bounded-options-health-probe-method.md) 新增的方法及三值元数据范围。默认 `GET`、省略与 `null`、其余探测形态、状态策略、信任、超时、间隔、失败阈值、配置标头与按需调度均沿用既有决定。
- 有限更新（2026-12-25）：[ADR-0075](0075-bounded-millisecond-health-probe-timing.md) 新增可选有界毫秒间隔与超时输入，并把有效时长用于相同探测（包括 `POST`）。探测方法、固定零长度帧、标头、状态策略、信任、阈值与调度决定均不变。

- 有限更新（2026-12-25）：[ADR-0076](0076-bounded-expected-response-header-health-assertions.md) 在状态匹配后增加可选精确响应标头断言。POST 固定零长度成帧、请求标头、方法词表、元数据及全部其他探测行为均不变。
- 有限更新（2026-12-25）：[ADR-0077](0077-bounded-expected-response-body-health-assertions.md) 在状态与标头匹配后增加可选有界期望响应正文断言。POST 固定零长度请求成帧、请求标头、方法词表、元数据及全部其他探测行为均不变；未配置期望正文时不读取。
- 有限更新（2026-12-25）：[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md) 在状态及已配置响应标头检查后增加可选有界期望响应正文前缀断言。POST 及其他请求字节、固定分帧与时序其余不变。
有限更新（2026-12-25）：[ADR-0079](0079-bounded-health-response-head-ceiling.md) 允许在 256–65536 范围内可选配置完整响应头字节上限，默认保留旧 16 KiB 边界。先于解析及状态/标头/正文处理执行该上限；请求线上字节、其他策略及允许响应头范围内的行为不变。
- 有限更新（2026-12-25）：[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md) 新增可选的 1 至 256 个已解析响应标头字段计数上限。 在期望状态匹配前统计已解析响应字段；零正文 POST 探测与请求字节不变。
- 有限更新（2026-12-25）：[ADR-0081](0081-bounded-chunked-response-body-acceptance.md) 新增可选 `health-check.accept-chunked-body`，默认 false；true 必须已有精确或前缀正文期望，并将显式选择的分块成帧子集限定为无 Content-Length 的单一 `chunked` 编码、严格空尾部语法与 8192 个已消费线上字节。既有未配置行为保留；状态、标头、方法、请求、时序、阈值、滞回、信任、调度与懒惰行为其余不变。

- 有限更新（2026-12-25）：ADR-0082 仅为显式解析为 POST 的探测新增可选有界静态请求正文字节。省略或 null 的 request-body 时，POST 保留精确固定 Content-Length: 0 与零字节正文；配置 1 至 1024 个 UTF-8 字节时，Content-Length 声明该字节长度，字面字节在既有标头之后写入一次。响应处理、原始失败记账、重试以及所有未配置新键的零正文行为均不变。 [ADR-0082](0082-bounded-configured-post-health-request-bodies.md)


- 有限更新（2026-12-25）：[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 新增可选有界禁止响应标头名，在已配置期望状态与正向期望标头匹配之后、正文断言之前检查。匹配完整字段名使原始尝试以 HEALTH_HTTP_FORBIDDEN_HEADER 失败；未配置时先前契约与线上字节不变，既有校验、上限、调度、原始失败记账与脱敏继续有效。

## 背景与约束

自动组有界探测已支持精确保留大小写的 `GET`、`HEAD` 或 `OPTIONS` 方法。部分由运维者控制的健康端点接受语法为空的 `POST`，并可能对其他方法回答不同状态。在不增加请求内容的前提下支持该方法，比增加通用 HTTP 客户端或可配置正文更窄。它也不同于 Yone 的普通 HTTP 转发：其有界写入路径彼此独立，不作为探测证据复用。

探测不得仅为发送方法记号而增加可配置载荷、内容类型、传输编码或分块正文字段。固定零长度帧必须无歧义，也不得成为既有自定义探测标头的覆盖途径。Yone 仍不从 URL、状态或 `Allow` 响应标头推断方法，也不在方法间协商或回退。

## 决策

对显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 组，可选 YAML 健康键 `method` 现只接受四个区分大小写的字符串 `GET`、`HEAD`、`OPTIONS` 与 `POST`。省略或写 YAML `null` 仍选择默认 `GET`。小写或混合大小写拼写（如 `post` 或 `Post`）、前后或内部空白、`POST OPTIONS`、其他方法、空值与非字符串值均以 `INVALID_HEALTH_CHECK` 及固定带索引、不回显输入的诊断整份拒绝配置。非自动组（包括 `select` 或 `relay`）上的已识别 `method` 键无论取值仍为 `INVALID_GROUP_OPTION`。

三种自动组类型在明文 HTTP 与 HTTPS 探测上都使用所选方法。`POST` 是既有 HTTP/1.1 请求行的方法记号，沿用配置的请求目标、`Host`、固定 `User-Agent: yone-health/1`、`Accept` 与 `Connection: close`。仅当所选方法为 `POST` 时，运行时请求构建器在 `Connection: close` 之后及任何另行校验的 ADR-0067 配置标头之前，加入单个固定字段 `Content-Length: 0`。终止空行之后不发出任何请求正文字节。不提供可配置正文、`Content-Type`、传输编码或分块，既有标头校验器继续针对自定义覆盖保留 `Content-Length` 名称。`GET`、`HEAD` 与 `OPTIONS` 请求字节保持不变，这些方法不获得新长度字段。

探测仍受既有响应头读取上界约束，停在解析出的头部边界，即使服务器对 `POST` 应答正文也不检视实体。其状态仅由既有有界 `expected-status` 策略准入：匹配状态仍记为 `HEALTH_OK`，其他状态记为 `HEALTH_HTTP_UNEXPECTED_STATUS`。`405` 应答仍不算成功，除非运维者通过该既有策略显式准入 `405`。服务器行为、成功状态或任何响应字段均不证明端点语义、重试安全性、幂等性或对其他方法的支持。不引入重定向跟随、探测重试、自动回退、方法协商、`Allow` 发现或 CORS 行为。

方法仍是所属 generation 持有的配置数据，不是逐客户端或逐轮选择。TLS 信任锚、明文或 TLS 选择、间隔、超时、generation 取消、延迟测量、原始结果记账、expected-status 匹配、连续失败阈值、保留的有效健康、主动调度及带界限等待者的显式按需合并均不变。方法及固定标头不写入路由事实、日志、响应或会话记账。不新增探测算法、计时器、控制动作或生产传输路径。

公开 Rust 枚举 `HealthProbeMethod` 新增 `Post`，`as_str` 将其映射为 `POST`；解析器只接受这一精确拼写。新增变体对下游穷尽匹配是源码级变化，需要添加 `Post` 分支。既有描述性元数据 `full_v2.automatic_groups.requires.method` 保持键、可选性、默认值与范围，但 `allowed_values` 现为 `["GET", "HEAD", "OPTIONS", "POST"]`；消费者不得硬编码旧的三值列表。冻结的 `core_info` ABI 基线、C 布局及既有调用签名不变。不新增 FFI 动作、参数、结果、错误、CLI 命令，或回环控制配置或触发。

## 替代方案与取舍

保留三方法词表可避免修改穷尽 Rust 枚举，但无法向具有该契约的运维健康端点发送有界空 `POST`。接受任意、忽略大小写或带空白的方法会使解析与线上行为失去边界。增加正文、内容类型或调用方控制的长度会把状态探测变成通用请求设施，并扩大信任、记账与重试范围。不带显式长度的 POST 会留下请求帧歧义。只对所选方法增加单个固定零长度字段范围窄且可检查，但下游穷尽匹配及元数据消费者需适配，旧版二进制也将拒绝 `POST`。

## 后果、迁移与回滚

省略 `method`、使用 `null` 或选择 `GET`、`HEAD`、`OPTIONS` 的配置保持既有行为及线上字节，无需迁移。显式 `POST` 是普通 `full-v2` 配置数据；Yone 不持久化也不改写它。旧版二进制拒绝 `POST`，不会替换为其他方法，因此降级须选择其接受的方法。回退代码会移除枚举分支，恢复三值词表且不再发出该条件固定字段。元数据内容按上文改变；既有方法线上格式、存储格式、信任策略及 C ABI 布局不变。全部正向线上证据均为合成回环或显式测试 CA 证据，不是外部互操作。本文不建立生产就绪、公网端点行为、覆盖率或变异阈值、依赖审计状态或生产监控结论。

## 验证与复核

定向本地检查在完整验收前通过。`crates/yone-core/tests/full_v2_groups.rs` 保留两个定向解析用例：`health_probe_method_defaults_and_explicit_values_are_exact` 现亦在三种自动组类型上覆盖精确 `POST` 与 `as_str`，`malformed_probe_method_is_rejected_without_echo_or_manual_fallback` 亦覆盖小写、混合大小写及带空白的 `POST`、尾随词元与非自动组用途且不回显输入。运行时内联标头测试 `prepared_request_heads_keep_fixed_defaults_and_append_only_configured_headers` 断言带固定零长度及后续配置标头的精确 `POST` 请求。`crates/yone-runtime/tests/full_auto_groups.rs` 改名后的 `health_probe_methods_default_to_get_and_exact_head_options_or_post_change_wire_request` 允许合成对端接受 `HEAD` 或 `OPTIONS` 或 `POST`，观察全部四种方法，检查三种自动组的成功零长度 `POST` 探测，而 GET 变体仍遇 `405` 失败关闭。`crates/yone-runtime/tests/full_health_headers.rs` 新增的 `post_probe_adds_fixed_zero_content_length_on_plain_and_trusted_tls_peers_and_remains_on_demand` 依次驱动明文 HTTP 与测试 CA TLS 对端，证明懒惰组未发送初始探测，再在显式刷新后观察精确请求行与配置标头并检查脱敏快照。FFI 库与宿主能力检查镜像四值元数据。定向运行记录 13 个通过测试、无失败。

文档同步后，最终文档状态上的离线全量串行验收（`cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check`）全部退出码 0；工作区测试日志记录 107 条测试结果行、729 个通过、0 失败、0 忽略。本增量未重跑或改写入库历史报告，也未重跑覆盖率、变异冒烟或依赖审计测量。

- 有限更新（2026-12-25）：[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。true 必须已有精确或前缀正文期望，仅在既有有界的精确、前缀或显式分块响应实体字节比较内折叠 ASCII A-Z/a-z；非 ASCII UTF-8 及其他字节、长度、成帧、读取界限、失败结果、时序、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，默认 `false`。true 必须已有非空 `expected-headers` 映射，仅对已配置期望响应标头断言的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写且每个同名出现都必须匹配，非 ASCII UTF-8、标点、空白、数字、空值、解析、上限、结果字符串、正文检查、计时、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
