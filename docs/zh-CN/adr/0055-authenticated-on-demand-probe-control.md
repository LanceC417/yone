[English](../../en/adr/0055-authenticated-on-demand-probe-control.md) | 简体中文

# ADR-0055：按需自动组探测的认证回环控制

- 状态：接受（有限）
- 日期：2026-12-25
- 影响的契约：尚未发布的 `yone-cli` 本地回环控制新增 `POST /v1/groups/probe`，沿用既有 Bearer 授权与 JSON 信封。它接受最多 4096 字节、只含一个 JSON 对象 `{"group": NAME}` 的 application/json 正文，并委托既有 `RuntimeEngine::probe_group_now`。不新增 YAML 键、CLI 子命令、FFI 方法、`core.capabilities` 字段、C ABI 变更、探测算法、队列、持久化、认证机制、远端监听或 TLS 设置。
- 对 [ADR-0053](0053-on-demand-automatic-group-probe.md) 与 [ADR-0054](0054-additive-ffi-on-demand-health-probe.md) 的有限更新：那些增量没有控制路由触发入口。本决策通过既有的认证本地控制监听暴露同一显式异步动作；不改变 Rust 或 FFI 方法语义、界限、错误码或快照结构。[ADR-0040](0040-read-only-health-observation-facade.md) 中 `GET /v1/health`、`runtime.health` 与 `RuntimeEngine::health` 的只读角色保持不变。

有限更新（2026-12-25）：[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md) 使这一不变的认证路由成为 `health-check.lazy: true` 自动组的显式触发方式之一，此类组现在不调度初始或间隔探测。`lazy: false` 保留主动探测。路由形状、错误、十秒等待期限与不取消语义不变。

## 背景与约束

本地控制监听已经提供需要认证的状态、列组、手动选择、重载与 DNS 缓存检视或清空。运维者和本地脚本可以观察自动探测组，或通过 Rust 门面与 JSON FFI 请求显式探测，但没有用于该动作的控制路由。增加本地入口必须复用既有每代健康状态机、合并、有界未完成请求、取消与脱敏投影，不能另造探针或第二个队列。

这是小型本地动作，不是远程管理或监控产品。它不新增定时刷新、推送事件、持久历史、动态健康调参语法或新信任边界。只有显式 full-v2 引擎暴露它；旧版引擎失败关闭。

## 决策

本地控制监听识别 `POST /v1/groups/probe`。既有 Bearer 授权先于方法、查询、媒体类型、正文或运行时分发检查，因此未授权调用者不会得知请求形状或组是否存在。非 POST 方法返回 405 并附 `Allow: POST`。携带查询成分（即使为空）返回 400 `INVALID_REQUEST`，固定消息为 `probe takes no query`。

Content-Type 必填；任何 `;` 参数前的媒体类型必须为 `application/json`，按 ASCII 大小写不敏感比较，缺失或不支持的类型返回 415 与既有固定诊断。正文最多 4096 原始字节，超出由既有有界读取器返回 413 `PAYLOAD_TOO_LARGE`。这与手动选择已经使用的有界动作正文和内容类型规则相同。

正文在 ASCII 空白后必须以 JSON 对象开头，可在字节上限内带尾随空白，而且必须只解码出一个对象，其中仅有字符串字段 `group`。缺失或额外字段、重复字段、其他类型、空、截断、非对象输入与位置数组均返回 400 `INVALID_REQUEST`，固定消息为 `probe JSON must contain only a string group field`，不回显调用者提供的文本。`group` 值必须是 1 到 64 UTF-8 字节且不含 Unicode 控制字符；无效值返回 400 `INVALID_REQUEST` 与 `group must be 1 to 64 UTF-8 bytes without control characters`。它是组标识，不是调用者身份，不写入日志或回包。

形状校验成功后，路由等待既有 `RuntimeEngine::probe_group_now`，轮次提交时返回 200 `{"ok":true,"data":SNAPSHOT}`。快照只含 `kind`、`completed_rounds` 与 `nodes`；每个节点只含 `alive`、`latency_ms`、`outcome`、`attempts` 与原始 `consecutive_failures`。配置探测失败的轮次仍已提交，所以成功返回该快照。探测 URL、应答数据、标头、凭据、令牌、配置秘密与调用者身份不会出现在任何回复中。响应保留本地控制服务器的 `Cache-Control: no-store` 与 JSON 内容类型。

模式与运行时错误固定投影为类型化响应，不转发运行时消息或输入：

- 旧版引擎返回 409 `UNSUPPORTED_PROFILE_FEATURE`，消息为 `on-demand health probing requires yone-profile: full-v2`。
- 缺失或手动选择组返回 404 `GROUP_NOT_FOUND`，消息为 `no automatic group with this name is configured in this generation`。
- 未启动、已停止或没有活动探测运行时的 full-v2 引擎返回 409 `GROUP_HEALTH_UNAVAILABLE`，消息为 `no active automatic-group probe runtime is available for this generation`。
- 单组超过既有 16 个未完成请求上限（包含已唤醒任务的调用者）返回 429 `GROUP_HEALTH_BUSY`，消息为 `the on-demand probe queue for this group is full; retry after an in-flight round completes`。
- 其他运行时错误返回 500 `INTERNAL_ERROR`，固定消息为 `runtime operation failed`。

只有所属代成功提交后才会成功返回。处理器没有自己的探测循环、队列、定时器或健康状态。它继承唤醒与合并语义：调用者可以加入已调度或进行中的轮次，多个调用者可共享一个已提交快照，排空后的调用者可以唤醒空闲组的下一轮。超容量请求被拒绝，不取消或延迟已准入工作。重载或停止可退役当前代，使等待者以不可用结束；退役代的迟到结果不能作为新一代提交。

既有十秒控制的请求超时仍同时覆盖读取请求与路由动作。健康探测有自己配置的交换期限，可以更早提交，也可能提交失败结果，此时仍返回 200 与该快照。若控制期限先到期，调用者得到 408 `REQUEST_TIMEOUT` 与 `request timed out`，没有快照。丢弃超时等待者释放其名额，但不取消已调度或运行中的探测轮。若所属代仍是当前代，该轮仍可提交并影响之后的健康或选择；迟到快照不会交付给已超时调用者。该路由不是取消操作，也不新增逐请求超时覆盖或重试保证。

FFI 能力数组继续只描述 FFI 方法。`runtime.probe_group_now` 与 `full_v2.health_probe_methods` 不变，`core.capabilities` 不新增控制路由列表。Rust 嵌入方、FFI 调用者与此本地路由都到达同一运行时实现。

## 备选方案与取舍

- 只依靠 Rust 或 FFI。本增量拒绝：使用认证控制监听的本地脚本需要同一显式动作，而不必嵌入运行时。
- 新增专用 CLI 子命令。拒绝：既有控制监听已是本地操作接口，另一传输会重复认证、限额与错误投影。
- 通过通用反序列化接受任意 JSON 字符串或位置数组。拒绝：契约是一个含组名的有界对象；接受位置数组会把畸形动作变成运行时查找。
- 增加路由自有队列或带轮询的异步任务标识。拒绝：运行时已经在既有有界轮次上合并，第二作业生命周期会重复归属并可能暴露陈旧结果。调用者等待提交、类型化拒绝、退役或继承的期限。
- 为探测移除或延长通用控制超时。拒绝：挂起的网络交换不能无限占用回环处理器。取舍明确：超时调用者得不到快照，也不能推断发生了取消，尽管该轮仍可能完成。
- 返回原始运行时或配置错误。拒绝：固定投影避免回显输入，并把凭据、端点与探测内部细节挡在本地控制回复之外。

## 后果、迁移与回滚

尚未发布的本地控制接口增加一个加性路由；既有路由及不使用它的调用者保持不变。已接受请求可按与 Rust、FFI 动作相同的方式提前刷新已提交健康，改变观测延迟或结果、原始失败计数、自动选择及后续流量。408 只表示控制调用者停止等待；已调度或运行中的轮次仍可能结束。本地自动化必须考虑这一行为。

无需配置或持久化迁移。回滚移除该路由与测试，保留 Rust、FFI 动作和所有只读观察路由。这不是远程管理、控制监听传输加密、新认证机制、生产监控服务，也不声明公平性或覆盖全部并发交错。

## 验证与审阅

`crates/yone-cli/src/control.rs` 中四个新增测试针对本地合成回环对端通过。它们覆盖：认证先于形状检查；严格方法、查询、媒体类型、4096 字节、对象与标识校验；不回显或泄漏秘密；HEAD 即时刷新与已提交失败、恢复；旧版、未知、手动、不可用错误投影；有界未完成调用者、429 背压及共享一个进行中轮次；以及控制期限。超时测试中，对端挂起已调度轮次超过十秒控制期限；调用者得到脱敏 408，配置的探测期限长于该控制期限，释放对端后原轮仍会提交并允许后续显式轮次。所有对端均为本地合成服务。这些是有界适配器与并发检查，不是全部 destroy 或调度交错、真实远端操作的证明。本增量未重新生成或改写覆盖率、变异与依赖审计报告；既有固定基线仍是历史。
