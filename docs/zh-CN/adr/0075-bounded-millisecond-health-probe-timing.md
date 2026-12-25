[English](../../en/adr/0075-bounded-millisecond-health-probe-timing.md) | 简体中文

# ADR-0075：自动组健康探测的显式有界毫秒间隔与超时覆盖

- 状态：接受（有限）
- 日期：2026-12-25
- 影响的契约：显式 `full-v2` 自动组 YAML 新增可选健康键 `interval-ms` 与 `timeout-ms`；`yone-core` 的 `HealthCheck` 新增公开字段 `interval_ms`、`timeout_ms`（类型 `Option<u32>`）及有效值方法 `interval_milliseconds()`、`timeout_milliseconds()`；`yone-runtime` 把有效毫秒值以 `Duration::from_millis` 用于既有探测调度器与每次尝试超时。不新增 FFI 动作、错误码、控制路由、CLI 命令、依赖、协议或 C ABI 符号。
- 有限更新：只扩展 [ADR-0050](0050-bounded-health-failure-threshold.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md) 与 [ADR-0074](0074-bounded-zero-body-post-health-probe.md) 所述既有自动组探测的时序输入及有效值毫秒换算。整秒设置、方法、标头、状态规则、失败阈值、信任与调度策略其余均继续有效。

- 有限更新（2026-12-25）：[ADR-0076](0076-bounded-expected-response-header-health-assertions.md) 在状态匹配后增加可选精确响应标头断言，不改变毫秒时序输入、换算、调度或超时行为。
- 有限更新（2026-12-25）：[ADR-0077](0077-bounded-expected-response-body-health-assertions.md) 在状态与标头匹配后增加可选有界期望响应正文断言。毫秒输入、换算与调度不变；既有每次尝试超时现在涵盖所配置的有界读取，未配置期望正文时不新增读取。
- 有限更新（2026-12-25）：[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md) 增加可选有界期望响应正文前缀断言，其仅前缀读取仍受既有每次尝试超时约束。间隔与超时字段、校验及调度不变。
有限更新（2026-12-25）：[ADR-0079](0079-bounded-health-response-head-ceiling.md) 允许在 256–65536 范围内可选配置完整响应头字节上限，默认保留旧 16 KiB 边界。先于解析及状态/标头/正文处理执行该上限；请求线上字节、其他策略及允许响应头范围内的行为不变。
- 有限更新（2026-12-25）：[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md) 新增可选的 1 至 256 个已解析响应标头字段计数上限。 在已解析响应头上、期望状态匹配前检查计数；间隔/超时调度及每次尝试超时行为不变。
- 有限更新（2026-12-25）：[ADR-0081](0081-bounded-chunked-response-body-acceptance.md) 新增可选 `health-check.accept-chunked-body`，默认 false；true 必须已有精确或前缀正文期望，并将显式选择的分块成帧子集限定为无 Content-Length 的单一 `chunked` 编码、严格空尾部语法与 8192 个已消费线上字节。既有未配置行为保留；状态、标头、方法、请求、时序、阈值、滞回、信任、调度与懒惰行为其余不变。

- 有限更新（2026-12-25）：ADR-0082 仅为 POST 探测新增可选有界静态请求正文字节。请求头、正文写入及最终刷新仍受既有每次尝试超时约束，可返回 HEALTH_WRITE_FAILED 或普通外层 HEALTH_TIMEOUT 且不重试；间隔与超时输入、有效毫秒换算、调度及懒惰触发均不变。 [ADR-0082](0082-bounded-configured-post-health-request-bodies.md)


- 有限更新（2026-12-25）：[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 新增可选有界禁止响应标头名，在已配置期望状态与正向期望标头匹配之后、正文断言之前检查。匹配完整字段名使原始尝试以 HEALTH_HTTP_FORBIDDEN_HEADER 失败；未配置时先前契约与线上字节不变，既有校验、上限、调度、原始失败记账与脱敏继续有效。

## 背景与约束

自动组健康探测此前只接受整秒的 `interval` 与 `timeout`：默认间隔 300 秒、范围 1–86400 秒，默认超时 5 秒、范围 1–600 秒。因此运行时无法表达有界本地探测的亚秒级主动节奏或超时。直接改变既有键的单位会静默重新解释现有配置，通用计时器或主动监控调度器又远超时长换算，会改变契约范围。

探测已有有界调度、每次尝试取消与按需合并。本增量只在相同换算点公开更细时间单位，不改变调度哪些工作、懒惰组何时可运行或结果如何提交。

## 决策

对显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 组，可选健康键 `interval-ms` 与 `timeout-ms` 接受 YAML 无符号整数，范围分别为 `1..=86400000` 与 `1..=600000`。省略键或给 YAML `null` 表示没有该覆盖值。任何其他显式值，包括零、负整数、小数、字符串、布尔、列表或映射，均以 `INVALID_HEALTH_CHECK` 和固定带索引诊断 `proxy-groups[{index}] interval-ms must be an integer from 1 to 86400000 milliseconds` 或 `proxy-groups[{index}] timeout-ms must be an integer from 1 to 600000 milliseconds` 拒绝整份配置，不回显输入。非自动组（包括 `select` 或 `relay`）上的已识别时序键仍报 `INVALID_GROUP_OPTION`。

旧键及其校验保留。新旧值可交叉搭配，但同一对中的整秒键与毫秒别名不得同时指定非空值。`interval` 与非空 `interval-ms` 同用报 `INVALID_HEALTH_CHECK` 及 `proxy-groups[{index}] interval and interval-ms must not both specify a value`；`timeout` 与非空 `timeout-ms` 同用报 `proxy-groups[{index}] timeout and timeout-ms must not both specify a value`。`null` 或省略别名不冲突。特别地，仅设 `interval-ms` 仍带旧超时默认五秒，该有效超时必须容纳于覆盖后的间隔内，因此 40 ms 间隔需要另行覆盖至多 40 ms 的超时。

运行时准入前先以毫秒解析有效时长。有效超时是非空 `timeout-ms`，否则为旧超时乘以 1000；有效间隔是非空 `interval-ms`，否则为旧间隔乘以 1000。如果有效超时大于有效间隔，整份配置以 `INVALID_HEALTH_CHECK` 和固定带索引诊断 `proxy-groups[{index}] timeout must not exceed interval` 拒绝。不自动夹取、缩减默认超时或重新解释单位。混合单位因此按有效值约束：1000 ms 间隔配两秒超时无效，一秒间隔配 1001 ms 超时同样无效。

`HealthCheck` 仍将 `interval_seconds` 与 `timeout_seconds` 保存为旧键配置值或默认值，即使覆盖提供有效时长。它另存 `interval_ms: Option<u32>` 与 `timeout_ms: Option<u32>`。加性公开方法 `interval_milliseconds()` 与 `timeout_milliseconds()` 在存在覆盖时返回覆盖值，否则将相应旧整秒字段饱和乘以 1000 并返回 `u32`。两个新公开结构体字段对下游穷尽结构体字面量或模式是源码级变化，需要适配；不新增枚举成员。

构造 `AutoGroupSpec` 时，`yone-runtime` 现通过上述有效值方法以 `Duration::from_millis` 得出两个 `Duration`，并保留零值及超时大于间隔守卫。既有按比例流逝的调度休眠消费间隔时长；既有每次尝试的 `tokio::time::timeout` 消费超时时长。超时仍产生既有失败结果 `HEALTH_TIMEOUT` 且无成功延迟；generation 取消或停止会丢弃进行中的尝试且不得提交。探测方法、请求目标或字节、标头、状态匹配、连续失败阈值、原始/有效健康、滞回、合并、等待者界限、显式按需动作或懒惰策略均不改变。懒惰组仍不调度自动轮或计时器，主动组沿用既有调度。毫秒配置只是时长输入，不保证唤醒精度、延迟准确性、公平性或远端响应速度。

## 替代方案与取舍

把 `interval` 与 `timeout` 重新解释为毫秒会破坏现有整秒配置。增加浮点秒会引入更宽也更难校验的表示。为更细时长引入通用计时器或主动后台编排既无必要，也会改变生命周期保证。两个可选整数覆盖保留全部旧 YAML 值，且使解析后的界限显式。代价是两个公开字段、对穷尽结构体使用者的源码变化，以及必须考虑混合单位和一对设置中另一半的旧默认值。

## 后果、迁移与回滚

省略两个新键的现有配置解析为相同时长，线上及调度行为保持。使用毫秒的配置是显式 `full-v2` 数据，Yone 不持久化也不改写。旧版二进制拒绝新键，不会按秒解释，因此降级须移除它们并改用受支持的整秒值。回退实现会移除字段和方法，恢复仅整秒时长换算。既有运行探测在内部消费解析后的时长，冻结的 `core_info` ABI、C 布局、FFI 模式及描述性方法元数据均不变。证据仍为有界合成回环与测试 CA 观测；本决定不建立生产监控、覆盖率或变异阈值、依赖审计状态或真实远端互操作结论。

## 验证与复核

定向本地检查在完整验收前通过：`cargo test --offline --locked -p yone-core --test full_v2_groups` 通过 18 个测试，包括 `millisecond_timing_overrides_resolve_exactly_across_automatic_kinds` 与 `malformed_millisecond_timing_and_alias_conflicts_are_rejected_without_echo`；运行时定向 `millisecond` 运行的三个匹配测试全部通过，23 个被过滤。`crates/yone-runtime/tests/full_auto_groups.rs` 中，`millisecond_interval_and_timeout_drive_six_eager_healthy_rounds_before_the_legacy_second_cadence` 对本地合成对端配置 100 ms 间隔和 100 ms 超时，在三秒以内观察到至少六个已提交健康轮，而无需等待旧版整秒节奏。`millisecond_timeout_cancels_each_hanging_probe_before_the_legacy_second_cadence` 在挂起本地对端上使用 75 ms 与 25 ms，观察到至少五个已提交 `HEALTH_TIMEOUT` 失败、无延迟、失败的有效健康以及每次读取均被取消。`lazy_millisecond_timing_schedules_no_rounds_and_keeps_explicit_on_demand_commit` 使用懒惰毫秒配置，空闲时观察到零个自动轮，然后恰好一个显式提交轮。这些测试均为合成 `127.0.0.1` 观测。

文档同步后，最终文档状态上的离线全量串行验收通过：`cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check` 全部退出码 0。工作区测试日志记录 107 条测试结果行、734 个通过、0 失败、0 忽略。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写；证据仍为有界本地合成观测，不建立生产时序、亚秒精度、公共 Web PKI 或真实远端互通。
- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

[English](../../en/adr/0075-bounded-millisecond-health-probe-timing.md) | 简体中文

- 有限更新（2026-12-25）：[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。true 必须已有精确或前缀正文期望，仅在既有有界的精确、前缀或显式分块响应实体字节比较内折叠 ASCII A-Z/a-z；非 ASCII UTF-8 及其他字节、长度、成帧、读取界限、失败结果、时序、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，默认 `false`。true 必须已有非空 `expected-headers` 映射，仅对已配置期望响应标头断言的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写且每个同名出现都必须匹配，非 ASCII UTF-8、标点、空白、数字、空值、解析、上限、结果字符串、正文检查、计时、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
