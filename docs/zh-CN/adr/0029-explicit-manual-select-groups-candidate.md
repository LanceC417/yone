[English](../../en/adr/0029-explicit-manual-select-groups-candidate.md) | 简体中文

# ADR-0029：命名出站候选的显式手动选择组

- 状态：接受——用于 named-tcp-v1 档案的有限、显式、确定性 manual-select-v1 手动组（2026-12-23 决定）；不是健康检查或自动选择功能。
- 日期：2026-12-23；当前处置更新于 2026-12-24
- 影响的契约：选择性解析顶层 `s5-select`；规则指向组时的 `Decision.action` 与 `Decision.target`；现有 `Config::resolve_plan` 的返回形状。不修改运行时、FFI、依赖或清单。

## 当前处置（2026-12-24 更新）

- **2026-12-24 更新：** 旧版 `s5-select` 契约保持手动且不变。显式 `full-v2` 另有 ADR-0034 对直属成员扁平 `url-test`、`fallback`、`load-balance` 的有限决定；自动运行时选择不是旧版特性，也不扩大本手动选择范围。

- **决定：** 仅与旧版 `named-tcp-v1` 精确启用声明一起接受 `s5-select: manual-select-v1` 扩展。它允许有界、具名、显式有序的手动组，成员须为校验合格的命名出站节点；规则命中组时选择已配置的手动成员，而非 DIRECT、自动策略或隐式回退。超出该契约的组、环路、缺失或无效成员及不支持档案一律拒绝，不猜测。
- **证据：** `crates/yone-core/tests/s5_slices.rs` 的核心档案/决策测试及 `crates/yone-runtime/tests/s5_manual_select_runtime.rs` 的合成对端运行时回环选择/失败测试覆盖旧版计划与路由行为。独立的 `full-v2` 档案也通过 `runtime.groups`/`runtime.select_group` 和本地控制路由实现确定性的单一直属可执行命名节点手动选择；这不改变精确的 `s5-select` 契约。
- **后果：** 手动选择是确定且可观察的。旧版 `s5-select` 不包含自动健康探测、负载均衡、延迟择优、故障转移或多跳。`full-v2` 手动选择仍要求含单一直属可执行命名成员的 `select` 组；重载后失效或不兼容的已选成员不会被迁移。非 select 组另受治理：ADR-0034 只接受文档记载的直属成员扁平自动类型，其他形态仍拒绝。本记录不增加生产安全或公共互操作声明。下方原提案章节为历史记录。

## 背景

精确启用的 `s5-outbound: named-tcp-v1` 候选（ADR-0023）刻意对非空 `proxy-groups` 返回 `UNSUPPORTED_PROXY_GROUPS`。它只支持单个命名代理节点、经校验的 HTTP CONNECT 或 SOCKS5 端点及回环诊断。现在需要一种显式办法，让规则选取一个命名目的地，同时不把组变成不受支持的隐式路由或自动负载均衡。旧配置（包括使用旧式 `proxy-groups` 声明的配置）必须保留逐字节的决策、摘要、警告和诊断。无效或有歧义的选择必须安全失败关闭，绝不回退到其他组成员或 DIRECT。

## 决定（提议）

### 显式启用与兼容性

`s5-select` 是配套顶层键。它唯一被认可的值是精确的 YAML 字符串 `manual-select-v1`（`MANUAL_SELECT_V1_PROFILE`），且仅当 `s5-outbound` 也是精确字符串 `named-tcp-v1` 时生效。下表固定了兼容性边界：

| 配置 | 结果 |
| --- | --- |
| `s5-outbound` 缺省、`null` 或不是精确命名配置 | 旧式解析与决策。`s5-select` 是未知而被忽略的节，照常在 `ignored_sections`/`warnings` 中告警；即便其值无效或存在匹配每个目标的规则序列。既有 `proxy-groups` 声明保持旧行为。 |
| 精确命名配置，`s5-select` 缺省 | 不变的单节点候选行为，包括对非空 `proxy-groups` 返回 `UNSUPPORTED_PROXY_GROUPS`。空或 `null` 的 `proxy-groups` 仍同以前被接受。 |
| 精确命名配置，`s5-select` 存在且值不是精确的 `manual-select-v1` | `UNSUPPORTED_S5_SELECT_PROFILE`，包括 `null`、空串、错误类型、空白变体或不支持的配置。 |
| 精确命名配置与精确手动配置 | 严格命名校验加以下经校验的手动选择组。该已认可键被消费，不产生被忽略节或警告。 |

手动选择只支持 `select`，没有健康检查、延迟测量、自适应探测、自动切换、随机选择、回退或由规则指向的组成员变更。`mode: direct` 配置仍会被校验，但每个匹配的决策都短路为 `Action::Direct`，因此不使用配置的选择；这里没有运行时开关来启用配置，配置本身保持显式启用。

### 组模式与校验

`proxy-groups` 是映射的 YAML 序列，上限为 `MAX_SELECT_GROUPS = 256`。每个映射只允许 `name`、`type`、`proxies` 和 `select`。校验严格且确定，按配置顺序进行：

1. 组的 `name` 必填；组名与成员名使用命名节点记号文法：非空 ASCII 可打印图形字符，最多 64 个，不含空白、逗号或控制字符。精确拼写被保留，不修剪、不折叠大小写，不能为空。保留的内置名称（`DIRECT`、`REJECT`、`REJECT-DROP`、`PASS`、`COMPATIBLE`、`GLOBAL`）不区分大小写地禁止。重复组名以及组名与已声明节点名碰撞均被拒绝。大小写不同就是不同拼写，没有隐式规范化。
2. `type` 必须是精确字符串 `select`；其他类型为 `UNSUPPORTED_PROXY_GROUP_TYPE`。没有自动或内置组类型。
3. `proxies` 必须是非空序列，至多 `MAX_SELECT_GROUP_MEMBERS = 256` 项。每项是 ASCII 命名节点记号，不得为保留名称，且在该组内不得精确重复。项可以是已声明节点或另一已声明 select 组；允许前向引用。未知名称、错误拼写和环均为错误。成员次序不带任何优先级。
4. `select` 是必填的 ASCII 命名节点记号，并必须精确等于该组自身某个 `proxies` 项。因此每个组显式选择一个成员。组也可被嵌套选择；解析沿这些显式链走到已声明的命名节点。环被拒绝，所以解析总会终止。

解析完全部组之后，再检查成员引用、名称碰撞和环。环检测覆盖全部已声明的组边，包括没有规则引用或没有被选中的组；未被选中的环仍属无效配置。未知字段、错误 YAML 类型、坏名称、缺必填值、未知成员及环产生稳定错误码。诊断最多给配置索引和固定允许字段名，绝不包含被拒绝的值、凭据或任意输入。这些限制约束校验工作与解析链；组不附带任何资源探测或运行时状态。

### 规则匹配、决策与计划

手动配置下，指向精确已声明节点的规则保持旧行为；规则也可以指向精确已声明组名。规则引用对照已声明节点和组检查，未知目标仍返回 `UNKNOWN_TARGET`。匹配产生 `Action::NamedProxy`，其中 `Decision.target` 等于规则所配置目标（若匹配组则为其拼写）；`Decision.host` 与 `Decision.port` 仍是规范化后的请求目标。`Decision` 不含代理端点、被选成员、凭据或运行时结果，其序列化形状和动作拼写与命名候选相同。

`Config::resolve_plan(&decision)` 按接收方当前策略求值，仅当决策精确等于该目标的新鲜决策时才接受。失配返回通用 `INVALID_DECISION`，绝不回显任何不匹配的键。对匹配到的组，计划沿该组配置的 `select` 经任意嵌套组到达最终已声明节点，并为这个唯一节点返回 `RoutePlan::NamedProxy(OutboundEndpoint)`。端点的 `name()` 是最终节点名，可与 `Decision.target` 中的组名不同；其 `protocol()`、`host()`、`port()` 及可选脱敏凭据是该节点经校验的数据。指向缺失或不受支持节点的规则或选择不得静默落到其他位置。旧式/声明动作保持其现有结果。失败后不探测、不排序、不尝试其他组成员。

`Decision` 是普通、公开、可序列化的策略输出。新鲜求值一致性是策略一致性，不是真实性令牌、签名、能力凭证，也不防御调用方主动构造另一个有效新鲜决策。返回的计划是给执行层的数据，不代表连接已发生。`Config::resolve_plan` 的方法签名不变。静态检查显示现有运行时调用点可接收端点已换为所选节点、同时保留决策组标签与原始目标主机/端口的计划。运行时包现有两项真实回环候选测试已实际演练该集成（见验证）；该证据仍只是本提议候选的合成回环证据，不等于接受。

### 失败码

新分支的固定代码为：`UNSUPPORTED_S5_SELECT_PROFILE`、`TOO_MANY_PROXY_GROUPS`、`INVALID_PROXY_GROUP`、`UNSUPPORTED_PROXY_GROUP_FIELD`、`INVALID_GROUP_NAME`、`RESERVED_GROUP_NAME`、`UNSUPPORTED_PROXY_GROUP_TYPE`、`EMPTY_PROXY_GROUP`、`INVALID_GROUP_CANDIDATES`、`TOO_MANY_GROUP_MEMBERS`、`INVALID_GROUP_MEMBER`、`RESERVED_GROUP_MEMBER`、`DUPLICATE_GROUP_MEMBER`、`INVALID_GROUP_SELECTION`、`SELECTION_NOT_CANDIDATE`、`DUPLICATE_GROUP_NAME`、`UNKNOWN_GROUP_MEMBER`、`CYCLIC_PROXY_GROUP`。组名与成员记号继续使用既有的命名节点校验错误。这些代码描述严格显式启用分支的候选行为，不改变旧诊断。

## 考虑过的备选方案

- **在 `named-tcp-v1` 内自动启用 `proxy-groups`。** 拒绝：旧文件用组作声明，已有自己的警告与决策行为；把其存在直接解释为可执行路由属于静默启用及兼容性破坏。两个精确键组成单独配置。
- **复用任意既有组名或自动 url-test/fallback 类型。** 拒绝：只复用名称会把无关模式耦合；基于健康/延迟的选择会引入状态、时钟、探测与故障策略，超出这个纯策略层。这里只允许显式固定选择。
- **容忍环并解析到 DIRECT 或首成员。** 拒绝：无效或有歧义的运营方选择必须在校验时失败，而不是意外路由。连未被引用的环也拒绝，避免以后加规则时激活坏数据。
- **让选择成为可变实时指针或运行时命令。** 此候选拒绝：决策与计划会依赖配置快照中不可见的可变控制状态。调用方可主动更换配置；核心不添加控制通道。

## 后果、信任限制与回滚

该功能是规则目标到一个所配置命名节点目的地的诚实手动映射。规则仍只能产生命名配置的动作，不启用通用路由、发现、自动故障切换或 DIRECT 回退，也不增加机密性。与 ADR-0023/ADR-0028 相同，明文 HTTP CONNECT 与 SOCKS5 凭据不受网络观察者保护；上游传输安全与已认证代理信任仍是另行待定门槛，不是本提议保证。测试只使用合成名称/凭据与回环规模的示例配置。

既有配置无需迁移。移除 `s5-select` 后手动配置退回原来的严格节点配置，非空组会被拒绝；移除两个键则回到旧行为。回滚实现支持时，依赖手动配置的配置会安全失败关闭而非另行路由。没有需要撤销的持久状态或磁盘迁移。

## 验证

2026-12-23 在隔离核心目标目录运行 `cargo test -p yone-core --locked --offline`：66 项通过，0 项失败，包括 57 项既有测试与 9 项新 `s5_slices` 测试（2 项 ADR-0028 的 DNS 边界案例、7 项手动选择案例）。手动选择案例覆盖旧行为隔离（含被忽略节值）、精确显式启用与无效配置值、保留名称、重名/重复成员、组类型/字段/容器、空与超限组/成员、缺失或未知选择、未知与前向引用、未选中边上的环、确定性的嵌套与替代选择、direct 模式短路且仍校验、调试/错误输出中合成秘密脱敏、篡改决策拒绝，以及随附的 `configs/s5-manual-select-loopback.yaml` 示例。严格节点的字段/端口/主机校验原样继承，并由既有命名出站测试演练。另外，`cargo test -p yone-runtime --locked --offline` 在隔离目标目录实跑通过 77 项，其中新增两项 `s5_manual_select_runtime.rs` 真实 Tokio 回环集成案例：嵌套手动组选中显式指定的 HTTP Basic 节点、忽略排在前面的未选中 SOCKS 候选，核对外层 CONNECT authority/Basic 线上字节、隧道回显及统计资源释放；另一个验证选中节点返回带合成远端标记的 403 时仅向客户端给通用 502 并以命名失败结束、不回退。运行时夹具使用随机回环端口和等价临时纯数据 `Config`，没有直接启动已入库的固定端口示例。仅核心测试证明配置行为；运行时案例只证明这些合成回环路径，不证明上游 TLS、真实外部互操作或抵御恶意本地进程。本 ADR 保持提议，不改变任何运行时能力的接受状态。
