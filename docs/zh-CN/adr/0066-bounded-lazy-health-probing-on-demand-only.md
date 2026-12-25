[English](../../en/adr/0066-bounded-lazy-health-probing-on-demand-only.md) | 简体中文

# ADR-0066：有界懒惰自动组健康探测＝仅显式按需调度

**状态：** 接受（有限）
**日期：** 2026-12-25
**受影响契约：** `crates/yone-runtime/src/full/health.rs` 的自动组健康调度；`crates/yone-runtime`、`crates/yone-ffi` 与 `crates/yone-cli` 既有显式探测动作；`crates/yone-ffi/src/lib.rs` 中描述性的 `core.capabilities.full_v2.automatic_groups.requires.lazy` 元数据。

**有限更新（2026-12-25）：** [ADR-0075](0075-bounded-millisecond-health-probe-timing.md) 为既有调度与每次尝试超时增加可选有界毫秒间隔与超时输入。懒惰组仍不调度自动轮或计时器；仅显式按需策略、合并与等待者界限均不变。

**有限更新（2026-12-25）：** [ADR-0076](0076-bounded-expected-response-header-health-assertions.md) 在既有交换的状态匹配后增加可选有界期望响应标头检查。懒惰校验、仅显式调度、合并、等待者界限与提交保持原策略。
**有限更新（2026-12-25）：** [ADR-0077](0077-bounded-expected-response-body-health-assertions.md) 在既有交换的状态与已配置响应标头检查后，增加可选有界期望响应正文检查。懒惰校验、仅显式调度、自动计时器、合并、等待者界限与提交保持原策略。
**有限更新（2026-12-25）：**[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md) 在既有交换的状态及已配置响应标头检查后增加可选有界期望响应正文前缀断言。懒惰校验、仅显式调度、自动定时器、合并、等待者上限与提交保持策略。
**有限更新（2026-12-25）：**[ADR-0079](0079-bounded-health-response-head-ceiling.md) 允许在 256–65536 范围内可选配置完整响应头字节上限，默认保留旧 16 KiB 边界。先于解析及状态/标头/正文处理执行该上限；请求线上字节、其他策略及允许响应头范围内的行为不变。
**有限更新（2026-12-25）：** [ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md) 新增可选的 1 至 256 个已解析响应标头字段计数上限。 懒惰与按需调度不变；显式计数上限仅适用于已启动探测，且在完整响应头解析后、状态/标头/正文断言前检查。
**有限更新（2026-12-25）：** [ADR-0081](0081-bounded-chunked-response-body-acceptance.md) 新增可选 `health-check.accept-chunked-body`，默认 false；true 必须已有精确或前缀正文期望，并将显式选择的分块成帧子集限定为无 Content-Length 的单一 `chunked` 编码、严格空尾部语法与 8192 个已消费线上字节。既有未配置行为保留；状态、标头、方法、请求、时序、阈值、滞回、信任、调度与懒惰行为其余不变。


**有限更新（2026-12-25）：** [ADR-0082](0082-bounded-configured-post-health-request-bodies.md) ADR-0082 为已启动的 POST 探测新增可选有界静态 UTF-8 请求正文。懒惰校验仍适用，仅显式请求触发轮次，不新增计时器、自动后续、动作或路由；合并后的已启动轮次可发送所配置字节一次，失败不重试。懒惰调度规则与等待者界限不变。


- 有限更新（2026-12-25）：[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 新增可选有界禁止响应标头名，在已配置期望状态与正向期望标头匹配之后、正文断言之前检查。匹配完整字段名使原始尝试以 HEALTH_HTTP_FORBIDDEN_HEADER 失败；未配置时先前契约与线上字节不变，既有校验、上限、调度、原始失败记账与脱敏继续有效。

## 背景与约束

核心配置模型早已把 `health-check.lazy` 接受为布尔值，省略或 `null` 时默认 `true`（ADR-0034）。运行时此前对所有正值都以 `GROUP_HEALTH_LAZY_UNSUPPORTED` 拒绝，并要求 `lazy: false`，所以只运行启动加间隔的探测。ADR-0053、ADR-0054、ADR-0055 随后为该主动调度加入了有界显式按需轮次。本有限增量让既有布尔值真正生效：`lazy: false` 保留主动周期探测，`lazy: true` 不调度任何自动探测，只使用已记载的显式动作。

这是调度决策，不是可达性推断。懒惰组在被某个调用方显式要求探测前没有观测。一次后续已提交的成功轮会一直保有路由资格，直到另一显式轮替换它，无论该测量变得多旧；调用方选择承担这种陈旧风险。不引入健康 TTL、过期定时器、后台刷新、历史、SLA、生产监控、真实远端证据、新传输、新依赖或新 YAML 键。不受支持的健康/运行时形态仍在启动、重载或应用导入时整份原子拒绝。

## 决策

- 核心解析不变：省略或 `null` 的 `lazy` 值为 `true`，三种扁平自动组类型均接受布尔值，错类型或错值以 `INVALID_HEALTH_CHECK` 拒绝配置。懒惰组仍须满足其他所有健康校验，包括 URL、间隔、超时、成员、可执行出站、状态策略、方法，以及 `fallback`/`load-balance` 零容差。运行时不再对合法布尔值发出 `GROUP_HEALTH_LAZY_UNSUPPORTED`。
- `lazy: false` 显式选择既有的主动调度：所属任务在 generation 发布时立即探测一轮，之后按配置间隔探测。既有的协调式按需唤醒对主动组仍然有效，不受本决策改变。
- `lazy: true`（含省略或 `null`）是仅显式按需调度。所属任务不执行初始探测，不持有间隔睡眠或周期定时器。它等待既有 Rust `FullEngine::probe_group_now` / `RuntimeEngine::probe_group_now`、FFI `runtime.probe_group_now`，或需认证回环控制 `POST /v1/groups/probe`。唤醒通过既有所属任务执行该组的一轮探测，并按既有原始结果、阈值、滞回、方法、状态与 TLS 规则提交。被该轮通知的等待者共享这次已提交快照；答复后任务返回等待，不调度后续轮。并发调用沿用既有所属任务线性化与合并规则，包括每 generation、每组至多 16 个未完成请求的上限。
- 首次显式轮提交前，懒惰组的快照报告 `NOT_YET_PROBED`、`alive: false`、无延迟、零尝试、零连续失败、零已完成轮。依赖它的路由以 `NO_AVAILABLE_PROXY` 失败关闭，不拨号 DIRECT，也不隐式探测。显式触发的轮可以失败，但仍按既有类型化结果与阈值提交失败快照；一次已提交的成功轮可由普通组算法选中，并且有意在之后周期计时器滴答间保留，因为懒惰组没有计时器。只有后续显式轮替换该观测。停止/重载退役、取消旧等待者、迟到退役结果不得提交，以及按 generation 隔离均不变。
- 既有的三种公开探测动作、其严格参数形状、脱敏快照、固定错误码/消息、队列界限、合并、重载/停止取消及控制面 408 行为均不变。特别地，不新增 API、FFI 动作、控制路由、CLI 子命令、YAML 键、C ABI 符号或状态存储；只读 `health` 表面自身仍绝不探测或调度探测。离线 `explain` 不推断观测，也不触发轮次。
- FFI 能力仍只作描述，不是线上协议模式或可执行策略。其 `full_v2.automatic_groups.requires.lazy` 成员从布尔 `false` 更新为对象 `{"config_key":"lazy","optional":true,"null_uses_default":true,"default":true,"modes":{"false":"eager_startup_and_interval_rounds","true":"explicit_on_demand_only_no_automatic_rounds_or_timers"},"retains_committed_observations_until_explicit_refresh":true}`。将该信息成员解释为布尔的消费者必须改为读取对象；除此之外不改变 ABI 布局、版本标记、方法名或响应形状。

## 备选方案与权衡

在首次路由查找时隐式懒惰探测会把数据面请求耦合到隐藏的网络轮次，可能意外阻塞或扩大拨号，因此不采用；必须由显式调用方刷新。按 TTL 使已提交观测过期被拒，因为这会在此增量之外发明配置表面、定时器、失败策略和竞态语义。继续把 `lazy: true` 当作硬错误也被拒，因为这忽略核心文档早已写明的仅显式偏好。要求新探测 API 并无必要，因为有界显式动作已经存在，并保留其任务所有权与脱敏边界。

## 后果、迁移与回滚

使用 `lazy: false` 的配置保留主动启动与间隔探测。省略 `lazy`、使用 `null` 或设为 `true` 的配置此前被拒，现在会启动，在显式触发前不调度自动轮。希望升级后自动刷新的运维方须配置 `lazy: false`；懒惰组的调用方须调用一种显式动作，否则在首次成功前路由失败关闭。由于懒惰组的成功观测不会过期，调用方必须在故障后刷新才能得知故障。回滚会恢复对所有正值的旧拒绝；若不希望回滚导致该失败，应先把配置改回 `lazy: false`。不改变持久化格式。

## 验证与审阅

定向 `crates/yone-runtime/tests/full_auto_groups.rs` 套件通过 23 个本地合成回环测试，保留原 20 个用例并新增三个：`lazy_default_and_null_groups_never_auto_probe_and_explicit_refresh_is_exact` 检查跨组类型的省略、`null` 与 true 模式越过间隔仍不探测，仅刷新所请求的组，保留已提交结果，并在后续显式成功或失败时替换；`reload_from_eager_to_lazy_and_stop_cancel_rounds_without_auto_or_late_commits` 检查主动到懒惰的重载、无定时器或迟到旧代提交、停止取消等待者以及停止后不提交；`lazy_first_explicit_round_coalesces_concurrent_waiters_without_a_followup_round` 检查三个并发首次调用等待在一个门控显式轮后、共享一次已提交快照且不产生自动后续轮。既有重载/取消测试改用畸形 `lazy` 候选，证明非法重载仍整份原子拒绝。以上是使用受控时钟/对端的有界本地合成观测，不是真实远端、生产监控、穷尽并发交错、重跑覆盖率、重跑变异或依赖审计证据。本增量不改写历史固定报告。

- 有限更新（2026-12-25）：[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。true 必须已有精确或前缀正文期望，仅在既有有界的精确、前缀或显式分块响应实体字节比较内折叠 ASCII A-Z/a-z；非 ASCII UTF-8 及其他字节、长度、成帧、读取界限、失败结果、时序、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，默认 `false`。true 必须已有非空 `expected-headers` 映射，仅对已配置期望响应标头断言的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写且每个同名出现都必须匹配，非 ASCII UTF-8、标点、空白、数字、空值、解析、上限、结果字符串、正文检查、计时、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
