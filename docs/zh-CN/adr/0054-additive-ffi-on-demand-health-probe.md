[English](../../en/adr/0054-additive-ffi-on-demand-health-probe.md) | 简体中文

# ADR-0054：有界按需自动组探测的加性 FFI 暴露

- 状态：接受（有限）
- 日期：2026-12-25
- 影响的契约：尚未发布的 `yone-ffi` 新增 JSON FFI 方法 `runtime.probe_group_now`，参数严格为 `{"runtime": ID, "group": NAME}`，并新增 `core.capabilities` 字段 `full_v2.health_probe_methods: ["runtime.probe_group_now"]`。`full_v2.health_observation_methods` 仍为 `["runtime.health"]`。不新增 C ABI 符号或版本、YAML 键、配置模式、CLI 命令、回环控制路由、探测算法、选择或阈值规则、依赖或持久化。
- 对 [ADR-0053](0053-on-demand-automatic-group-probe.md) 的有限更新：Rust `FullEngine::probe_group_now` 与 `RuntimeEngine::probe_group_now` 操作及其界限不变；本决策通过既有 FFI 分发暴露同一动作。[ADR-0040](0040-read-only-health-observation-facade.md)、[ADR-0051](0051-bounded-health-probe-method.md) 与 [ADR-0052](0052-observable-health-consecutive-failures.md) 的只读边界继续描述各自方法与元数据。
- 有限更新（2026-12-25）：[ADR-0055](0055-authenticated-on-demand-probe-control.md) 后续通过需认证的回环控制 `POST /v1/groups/probe` 暴露同一按需动作。下文中无控制触发的历史表述描述本仅 FFI 增量；其 FFI 契约、动作与 `core.capabilities` 元数据不变。

有限更新（2026-12-25）：[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md) 使这一不变的 FFI 动作成为 `health-check.lazy: true` 自动组的唯一触发方式，此类组现在不调度自动探测。该决定还把描述性 `requires.lazy` 能力成员从布尔 `false` 更新为模式对象；本文的 FFI 动作、参数、结果与错误不变。

## 背景与约束

ADR-0053 新增了显式异步请求，让已运行的显式 `full-v2` 自动组立即提交一轮新探测。当时只有持有 `FullEngine` 或 `RuntimeEngine` 的 Rust 嵌入方可调用。已通过 JSON FFI 启动、停止、重载和读取健康的绑定或宿主，若不经过 Rust 门面便无法使用这一有界动作。

新触发入口不能创建第二套探测实现或第二个队列；它必须复用运行时的代际归属、合并、背压、取消、退役与脱敏快照。尤其不能在等待探测时持有句柄生命周期门，否则会阻止本应解除等待的停止或重载。这是面向显式动作的加性适配器，不是后台监控、定时器 API、回调或推送流、限速服务或生产就绪声明。

## 决策

`yone_invoke_json` 识别 `runtime.probe_group_now`，只解析一个严格参数对象：`runtime` 为无符号整数句柄，`group` 为字符串。字段缺失、类型错误、额外或重复字段、非对象参数与畸形信封均以 `INVALID_PARAMS` 和既有固定模式诊断拒绝。缺失、已销毁或未知句柄为 `RUNTIME_NOT_FOUND`。处理器调用既有运行时门面，不自行解析探测配置、打开套接字或实现健康检查。

调用异步等待所请求组的下一已提交轮次，成功后直接以 `data` 返回脱敏 `FullGroupHealthSnapshot`。其字段只有 `kind`、`completed_rounds` 与 `nodes`；每个节点只含 `alive`、`latency_ms`、`outcome`、`attempts` 与原始 `consecutive_failures`。探测失败的已提交轮仍是成功调用并返回未成功快照；无效请求、退役、不可用与队列耗尽才是类型化错误。探测 URL、应答正文、标头、凭据、配置秘密与调用者身份不进入该回复。

模式与可用性语义原样继承，不扩大范围：只支持显式 `full-v2`。旧版返回 `UNSUPPORTED_PROFILE_FEATURE`，固定消息为 `on-demand health probing requires yone-profile: full-v2`；未启动、已停止或没有活动探测运行时的 full-v2 句柄返回 `GROUP_HEALTH_UNAVAILABLE`；缺失或手动组返回 `GROUP_NOT_FOUND`。每组最多 16 个未完成请求的既有上限包含已唤醒任务的调用者；更多调用者收到 `GROUP_HEALTH_BUSY`，不延迟或取消进行中或已预定的轮次。并发调用者共享已提交轮；排空后才到达的请求可以唤醒下一轮；退役代的迟到结果不能提交或作为当前结果返回。

FFI 适配器在等待前检查句柄可用性，并有意不跨该等待持有句柄生命周期门。因此它只在既有 stop、reload 或 destroy 路径之外委托等待，不阻塞这些路径。停止与重载退役当前代，使待处理等待者以 `GROUP_HEALTH_UNAVAILABLE` 结束；新 FFI 测试挂起真实回环探测并确认上述生命周期调用在探测调用者等待期间完成。这里不为所有可能的并发 destroy 或调度交错新增结果保证。`runtime.health` 与 `GET /v1/health` 仍是纯只读观察者。

`core.capabilities.full_v2.health_probe_methods` 加性声明 `["runtime.probe_group_now"]` 为已接线动作；既有 `health_observation_methods` 仍为 `["runtime.health"]`。它们仅声明能力，不证明引擎正在运行、存在任何组或探测成功。仍没有 CLI 命令、回环控制触发、YAML 唤醒键、预热或历史监控操作。

## 备选方案与取舍

- 保持该动作仅 Rust 可用。本增量拒绝：既有 FFI 宿主需要显式的异步方式请求同一有界轮次，而不自行实现另一套健康状态机。
- 持有生命周期门直到该轮提交。拒绝：停止与重载会等待本应被它们取消的调用者，destroy 也可能被任意探测拖延。
- 增设 FFI 自有调度器、缓存或工作池。拒绝：会重复归属、许可与代际检查，并可能返回陈旧或未同步的数据。
- 为请求暴露回调、流事件或可配置超时。暂缓：它们增加回调生命周期、缓冲或时限契约，超出一次有限请求共享既有轮次的范围。调用者等待提交、取消或类型化错误。
- 将繁忙或不可用探测当作普通未成功快照返回。拒绝：这些情况没有提交轮次，类型化错误可避免把被拒绝的工作混同实测健康。

## 后果、迁移与回滚

FFI 宿主可以显式请求新鲜已提交健康观测，并须处理 `ApiError` 的既有类型化错误；从未选择该方法的普通调用者不会看到 `runtime.health` 行为或能力数组的改变。已接受调用可按 ADR-0053 所述提前增加探测轮，并改变观测延迟、健康结果、选择与下一次周期等待。停止、重载与 destroy 不再仅因为已准入探测来自 FFI 就等待它。

回滚从未发布适配器移除分发分支与加性 `health_probe_methods` 字段，保留 Rust 动作与全部只读表面。无需配置或持久化迁移。本决策不是生产监控、负载测试或安全审计声明，也不建立延迟、吞吐或公平性保证。

## 验证与审阅

`crates/yone-ffi/tests/full_on_demand_probe.rs` 的未发布本地合成回环测试实际通过四个场景：畸形、旧版、未知、不可用、已停止与已退役请求的固定错误；对受门控的空闲组立即刷新脱敏快照，经过已提交失败与恢复且无须等待 `interval`；探测被挂起时停止与重载仍能完成并取消等待者，无陈旧提交且新 generation 仍可用；以及有界未完成 FFI 调用者共享进行中轮次，包括繁忙背压和提交后释放。能力与宿主契约测试同时断言加性元数据与不变的节点五字段结构。全部对端与探测均为本地合成回环服务。这些是适配器与有界并发检查，不是真实远端互操作或全部调度交错证明。本增量未重新生成或改写覆盖率、变异与依赖审计报告；既有固定基线仍是历史。
