[English](../../en/adr/0073-bounded-options-health-probe-method.md) | 简体中文

# ADR-0073：自动组有界健康探测的显式 OPTIONS 方法

- 状态：接受（有限）
- 日期：2026-12-25
- 影响的契约：显式 `full-v2` 自动组 YAML 沿用可选健康键 `method`；`yone-core` 新增 `HealthProbeMethod::Options`，其 `as_str` 返回 `OPTIONS`；既有运行时探测请求行发送所选方法；既有 `core.capabilities` 元数据字段 `full_v2.automatic_groups.requires.method` 报告 `allowed_values: ["GET", "HEAD", "OPTIONS"]`。不新增 YAML 键、协议、端点、运行时生产路径、网络取数、依赖、C ABI 符号或版本、CLI 命令、FFI 方法或控制设置。
- 有限更新：仅取代 [ADR-0051](0051-bounded-health-probe-method.md) 的两值显式方法词表。默认 `GET`、省略与 `null`、探测形态、状态策略、信任、超时、间隔、失败阈值与按需调度均沿用既有决定。
- 后续有限更新（2026-12-25）：[ADR-0074](0074-bounded-zero-body-post-health-probe.md) 新增精确大写 `POST`，使用固定 `Content-Length: 0` 且不发送请求正文；`HealthProbeMethod` 新增 `Post`，描述性 `allowed_values` 变为 `["GET", "HEAD", "OPTIONS", "POST"]`。下文的三方法及三值表述记录本 ADR 的 R38 范围；省略或 `null` 仍默认 `GET`，既有 `GET`、`HEAD` 与 `OPTIONS` 请求字节不变，其他全部边界继续有效。

- 有限更新（2026-12-25）：[ADR-0076](0076-bounded-expected-response-header-health-assertions.md) 在状态匹配后增加可选精确响应标头断言。OPTIONS 请求字节、方法词表、元数据及全部其他探测行为均不变。
- 有限更新（2026-12-25）：[ADR-0077](0077-bounded-expected-response-body-health-assertions.md) 在状态与标头匹配后增加可选有界期望响应正文断言。OPTIONS 请求字节、方法词表、元数据及全部其他探测行为均不变；未配置期望正文时不读取。
- 有限更新（2026-12-25）：[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md) 在状态及已配置响应标头检查后增加可选有界期望响应正文前缀断言。OPTIONS 请求字节、方法策略与时序其余不变。
有限更新（2026-12-25）：[ADR-0079](0079-bounded-health-response-head-ceiling.md) 允许在 256–65536 范围内可选配置完整响应头字节上限，默认保留旧 16 KiB 边界。先于解析及状态/标头/正文处理执行该上限；请求线上字节、其他策略及允许响应头范围内的行为不变。
- 有限更新（2026-12-25）：[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md) 新增可选的 1 至 256 个已解析响应标头字段计数上限。 在期望状态匹配前统计已解析响应头字段；OPTIONS 请求字节及允许响应头范围内的其他行为不变。
- 有限更新（2026-12-25）：[ADR-0081](0081-bounded-chunked-response-body-acceptance.md) 新增可选 `health-check.accept-chunked-body`，默认 false；true 必须已有精确或前缀正文期望，并将显式选择的分块成帧子集限定为无 Content-Length 的单一 `chunked` 编码、严格空尾部语法与 8192 个已消费线上字节。既有未配置行为保留；状态、标头、方法、请求、时序、阈值、滞回、信任、调度与懒惰行为其余不变。

- 有限更新（2026-12-25）：ADR-0082 仅对精确 POST 新增可选有界静态请求正文字节。OPTIONS 保持无正文，既不发 Content-Length 也不发 Transfer-Encoding；其请求字节、方法词表、元数据及其他探测行为均不变。 [ADR-0082](0082-bounded-configured-post-health-request-bodies.md)


- 有限更新（2026-12-25）：[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 新增可选有界禁止响应标头名，在已配置期望状态与正向期望标头匹配之后、正文断言之前检查。匹配完整字段名使原始尝试以 HEALTH_HTTP_FORBIDDEN_HEADER 失败；未配置时先前契约与线上字节不变，既有校验、上限、调度、原始失败记账与脱敏继续有效。

## 背景与约束

自动组健康探测已支持精确保留大小写的 `GET` 或 `HEAD`。部分由运维者控制的健康端点区分只读 `OPTIONS` 检查与这两种方法，并可能对其他方法回答不同状态。在 Yone 既有有界探测请求中复用所选方法，比另加一套探测机制或通用 HTTP 客户端范围更窄。

Yone 不从 URL、状态或 `Allow` 标头推断方法，也不在方法之间回退。探测请求正文、重定向、`OPTIONS *`、CORS 响应生成与协议特有准入不在本决定之内。

## 决策

对显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 组，可选 YAML 健康键 `method` 现只接受三个区分大小写的字符串 `GET`、`HEAD` 和 `OPTIONS`。省略或写 YAML `null` 仍选择默认 `GET`。小写或混合大小写、前后或内部空白、其他方法、空值与非字符串仍以 `INVALID_HEALTH_CHECK` 及固定带索引、不回显输入的诊断整份拒绝配置。非自动组（包括 `select` 或 `relay`）上的已识别 `method` 键无论取值仍是 `INVALID_GROUP_OPTION`。不存在自动降级、升级或方法协商。

三种自动组类型在明文 HTTP 与 HTTPS 探测上都使用所选方法。`OPTIONS` 是既有 HTTP/1.1 请求行的方法记号，沿用配置的请求目标、`Host`、固定 `User-Agent: yone-health/1`、`Accept`、`Connection: close`、头部结束标记及另行校验的有界配置标头。探测不获得正文。它仍受既有响应头读取上界约束，停在解析出的头部边界，不跟随重定向也不检视实体正文。最终状态只由既有有界 `expected-status` 策略准入，匹配状态仍记为 `HEALTH_OK`；不在策略内的状态无论方法均记为 `HEALTH_HTTP_UNEXPECTED_STATUS`。`Allow` 标头或其他方法的不同状态既不改变已配置探测，也不证明端点行为。尤其 `OPTIONS` 探测的 `405` 不算成功，除非运维者通过既有策略显式准入 `405`。

配置范围与归属不变。方法属于所属 generation，不是逐客户端选择。TLS 信任锚、明文或 TLS 选择、每轮间隔和超时、generation 取消、延迟测量、原始结果记账、expected-status 匹配、连续失败阈值与保留的有效健康均不变。主动探测与显式按需轮次（包括合并及有界等待者）沿用既有行为。方法不从路由事实推断，也不写入路由事实、日志、响应或会话记账。运行时无需新的生产探测实现：其泛型请求行已经发送所选方法。

`yone-core` 公开枚举 `HealthProbeMethod` 新增 `Options`；`as_str` 将其映射到 `OPTIONS`，既有解析器只接受这一精确字符串。新增变体对下游穷尽匹配是源码级变化，需要添加 `Options` 分支。既有描述性元数据字段 `full_v2.automatic_groups.requires.method` 保持键、可选性、默认值与范围，但其 `allowed_values` 现为 `["GET", "HEAD", "OPTIONS"]`；消费者不得硬编码旧的两值列表。冻结的 `core_info` ABI 基线、C 布局及既有调用签名不变。没有新的 FFI 动作、CLI 命令或回环控制配置或触发方式。

## 替代方案与取舍

只保留 `GET` 与 `HEAD` 可避免另一种方法相关的服务器差异，但无法通过同一状态策略显式检查有界 `OPTIONS` 端点。接受任意或大小写不敏感方法会把显式枚举变成开放式方法表面。把探测 `Allow` 标头当作自动发现或回退会引入额外解析、请求与含混准入。复用既有探测路径使改动只限显式词表条目，并保留失败关闭的选择。

## 后果、迁移与回滚

省略 `method`、设为 `null` 或使用 `GET`、`HEAD` 的配置保持既有行为，无需迁移。显式 `OPTIONS` 是普通 `full-v2` 配置数据；Yone 不持久化也不改写它。旧版二进制拒绝 `OPTIONS`，不会换用其他方法探测，因此降级须选择其接受的方法。回退代码会移除该变体并恢复两值词表。元数据内容按上文改变；线上格式、磁盘格式、信任策略及 C ABI 布局不变。本文不建立生产就绪、公网端点行为、覆盖率或变异阈值、依赖审计状态，或与独立实现互操作的结论。

## 验证与复核

定向本地检查通过。`crates/yone-core/tests/full_v2_groups.rs` 运行两个定向解析用例：`health_probe_method_defaults_and_explicit_values_are_exact` 覆盖三种自动组的省略默认、`null`、显式 `GET`、`HEAD` 与 `OPTIONS` 及 `as_str`；`malformed_probe_method_is_rejected_without_echo_or_manual_fallback` 覆盖小写与带空白的 `OPTIONS`、尾随词元、其他方法、错误类型及非自动组，且不回显输入。`crates/yone-runtime/tests/full_auto_groups.rs` 运行改名后的方法用例 `health_probe_methods_default_to_get_and_exact_head_or_options_change_wire_request`：其合成回环目标只接受 `HEAD` 或 `OPTIONS`，记录实际收到的方法，显示 `url-test`、`fallback` 与 `load-balance` 的 `OPTIONS` 探测成功，而默认、显式及 null `GET` 组遇 `405` 失败关闭，并检查保留健康与路由。`crates/yone-runtime/tests/full_health_headers.rs` 的新用例 `options_probe_is_exact_on_plain_and_trusted_tls_peers_and_remains_on_demand` 依次驱动明文 HTTP 与自定义测试 CA 的 TLS 对端，在显式按需刷新后观察精确 `OPTIONS` 请求行及不变的固定与配置标头，确认懒惰模式无初始探测，并检查脱敏快照。FFI 库与宿主能力检查确认镜像的三值元数据。全部正向线上证据均为合成回环或测试 CA 证据。文档同步后，离线全量串行验收通过：格式与差异检查、文档门禁、拒绝警告的工作区 Clippy 及工作区测试均退出 0；测试日志共 107 条结果、728 个通过、0 失败、0 忽略。本增量未重跑或改写入库历史报告，也未重跑覆盖率、变异冒烟或依赖审计，不据此声称生产就绪或独立互通。

- 有限更新（2026-12-25）：[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。true 必须已有精确或前缀正文期望，仅在既有有界的精确、前缀或显式分块响应实体字节比较内折叠 ASCII A-Z/a-z；非 ASCII UTF-8 及其他字节、长度、成帧、读取界限、失败结果、时序、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，默认 `false`。true 必须已有非空 `expected-headers` 映射，仅对已配置期望响应标头断言的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写且每个同名出现都必须匹配，非 ASCII UTF-8、标点、空白、数字、空值、解析、上限、结果字符串、正文检查、计时、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
