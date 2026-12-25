[English](../../en/adr/0040-read-only-health-observation-facade.md) | 简体中文

# ADR-0040：经运行时门面、FFI 与本地控制暴露的加性只读健康观测

- 状态：接受（有限）
- 日期：2026-12-24
- 影响的契约：`yone-runtime` 未发布加性方法 `RuntimeEngine::health(&self) -> Option<FullHealthSnapshot>`；FFI 加性方法 `runtime.health`，将已发布快照直接作为 `data` 返回；本地控制路由 `GET /v1/health`，将同一快照作为 `data` 返回；加性 `core.capabilities` 字段 `full_v2.health_observation_methods`；运行时宿主、FFI 与 CLI 控制测试。不修改配置模式、探测策略、协议、C ABI 符号或版本、`core.info` 回复、依赖或持久化。
- 有限更新（2026-12-25）：[ADR-0052](0052-observable-health-consecutive-failures.md) 只对同一返回快照的每个健康节点增加只读原始 `consecutive_failures: u8` 字段。上述方法、认证、旧版错误、路由、脱敏与副作用边界均不变。进一步有限更新（2026-12-25）：[ADR-0053](0053-on-demand-automatic-group-probe.md) 另行增加仅嵌入方的异步按需探测请求。本文描述的 `health` 方法、FFI `runtime.health` 与 `GET /v1/health` 保持只读且绝不触发探测。FFI 加性更新（2026-12-25）：[ADR-0054](0054-additive-ffi-on-demand-health-probe.md) 将独立的 Rust 动作暴露为 `runtime.probe_group_now`；它是动作，不属于这些只读方法或其 `health_observation_methods` 声明。

## 背景与约束

显式 `full-v2` 引擎已在每轮探测完成后发布只读、脱敏的 `FullEngine::health` 快照。快照报告当前 generation 与已观测的自动组状态，不暴露探测 URL、请求头、账户或凭据。v0.2.0 的 CLI、FFI 与本地控制记录中没有健康观测表面，而仅持有 `RuntimeEngine` 的嵌入者也没有此既有只读视图的公开访问器。

有用的观测表面必须与配置和主动探测分离。它不得启动或重启引擎、安排立即探测、重置延迟或尝试次数、改变已选或首选成员、递增 generation，或把已停止引擎变为运行状态。不得扩大旧版或 v0.2.0 契约，不得接受远程或未认证控制流量，也不得泄漏公开快照有意省略的值。畸形请求和处于错误状态的运行时句柄必须像相邻只读组与选择方法一样失败关闭。

## 决定

`yone-runtime` 宿主门面新增只读方法 `RuntimeEngine::health(&self) -> Option<FullHealthSnapshot>`。在显式 `full-v2` 后端上返回 `Some` 及当前已发布观测（任何健康发布之前则是当前 generation 与空组映射）；旧版返回 `None`，保留其没有自动组的性质。该方法不接收配置、不触发探测、不修改引擎。已停止的 full-v2 引擎仍有当前 generation，因而返回 `Some` 且无存活的已发布健康运行时，以空组映射表示。已停止或运行中的引擎一旦退役或销毁，其句柄不再可用。

FFI 新增同步加性方法 `runtime.health`，严格 JSON 参数为 `{"runtime": ID}`。在可用的 full-v2 句柄上返回 `ok: true`，`data` 直接是快照对象 `{generation, groups}`；它不启动引擎或创建新的探测计划。旧版句柄不论处于何种可用状态，均返回稳定的 `UNSUPPORTED_PROFILE_FEATURE` 错误，消息为 `runtime.health requires yone-profile: full-v2`。缺失、畸形或多余参数沿用既有请求校验失败，不存在句柄返回 `RUNTIME_NOT_FOUND`，已退役或其他不可用句柄由既有句柄可用性检查拒绝。可用句柄无需 Tokio 运行时或生命周期操作，因为这是对已发布 generation 的同步读取。`core.info`、其冻结 ABI 历史及所有导出 C 符号不变。

本地回环控制表面在现有 status、groups 与 select 路由旁新增 `GET /v1/health`。它沿用既有认证边界与方法检查，不接受查询参数或请求体（否则 `INVALID_REQUEST`），并以既有 `ok`/`data` 回复信封和 no-store 缓存策略直接返回快照。旧版以 HTTP 409 和 `UNSUPPORTED_PROFILE_FEATURE` 失败，说明健康观测需要 `yone-profile: full-v2`。该路由只读；不重载配置、不启动引擎、不调用探测。同路径其他方法由路由器拒绝，未认证调用者得到既有认证错误且不包含快照值。

加性能力条目 `full_v2.health_observation_methods` 为 `["runtime.health"]`，只公布观测方法名。与相邻组选择方法列表一样，它描述已接线方法，不证明某引擎正在运行、存在任何组或探测曾成功。响应除既有已记载快照字段外，不新增健康 URL、信任锚、请求头、凭据、探测计划或策略。能力新增可被发现，且不改变冻结的 `core.info` 回复。

## 备选方案与取舍

- 新增会触发探测或经 CLI、FFI、控制启用探测计划的健康方法：本次增量拒绝。这会是配置与生命周期边界变更，涉及超出只读观测门面的并发、限流与授权问题。
- 为调试返回探测 URL、请求头、信任材料或认证字段：拒绝。已发布快照有意脱敏，新表面复用它，不另建更丰富的模式或暴露配置秘密。
- 让 `RuntimeEngine::health` 对旧版总是返回空快照而非 `Option::None`：拒绝，因为会模糊尚无观测组的 full-v2 generation 与不实现自动组的后端。旧版语义保持显式，FFI 与控制表面可用既定错误码拒绝不支持的配置档。
- 新增 C ABI 导出或改变 `core.info`：拒绝，因为既有加性 JSON 调度与能力模式已支持新方法，无需破坏版本化 ABI 或冻结发现回复。观测方法名就是 FFI 新增的全部内容。

## 后果、迁移与回退

既有配置、探测、选择、generation 发布及控制/FFI 行为不变，除非调用者调用新只读方法或路由。宿主可用 `RuntimeEngine::health` 观察既有 full-v2 状态而无需深入 `FullEngine`；旧版嵌入者观察到 `None`。调用者仍须把快照视为有界观测，而非生产监控服务、健康历史、活性保证或触发探测的指令。读取健康不产生持久化或远程管理认证。回退到较早运行时会移除加性方法、路由与能力字段；调用者须和以前一样处理未知方法或路由。无需迁移或配置改写。

这仍是有界本地健康状态的只读视图，不是生产就绪、独立安全审阅、真实远端互操作或穷尽正确性证据。

## 验证与重审

新增与扩展的本地测试检查了旧版和 full-v2 宿主上的门面、两种可用状态及销毁；FFI 能力对象、严格参数失败、旧版错误、销毁后不可用、已停止空组、运行中脱敏字段及第二代发布；以及控制路由的认证、方法与查询/请求体拒绝、旧版失败、直接 `data` 形态、脱敏、已停止与运行中读取，以及重载后 generation 更新。针对性的本地测试运行通过；最终全工作区验证结果记录在交付报告中。这些自动测试使用合成本地对端，不声明生产网络证据。本次增量未重跑或改写带日期的覆盖率、变异或依赖审计报告；它们仍是历史基线记录。
