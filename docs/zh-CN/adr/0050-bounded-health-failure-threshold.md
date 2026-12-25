[English](../../en/adr/0050-bounded-health-failure-threshold.md) | 简体中文

# ADR-0050：自动组健康检查的有界连续失败阈值

- 状态：接受（有限）
- 日期：2026-12-24
- 影响的契约：显式 `full-v2` 自动组 YAML 新增可选健康键 `max-failed-times`；`yone-core` 公开 `HealthCheck::max_failed_times: u8` 与 `MAX_HEALTH_CONSECUTIVE_FAILURES = 255`；运行时在选择前把阈值应用于按 generation 隔离的有效健康状态；加性 `core.capabilities` JSON 增加 `full_v2.automatic_groups.requires.max_failed_times`。不新增探测协议、网络取数、依赖、C ABI 符号或版本、CLI 命令、FFI 方法或控制设置。
- 修订：仅修订 [ADR-0034](0034-flat-automatic-health-groups.md) 中此前存活成员的逐轮撤回规则，以及 [ADR-0039](0039-expected-status-health-policy.md) 的状态准入细化。默认仍为一次失败探测轮后即快速失败。
- 有限更新（2026-12-25）：[ADR-0052](0052-observable-health-consecutive-failures.md) 将既已追踪的原始连续失败计数作为只读快照字段公开，不改变阈值、有效健康、选择或原始状态准入。
- 有限更新（2026-12-25）：[ADR-0075](0075-bounded-millisecond-health-probe-timing.md) 为既有间隔与超时输入新增可选有界毫秒别名，并把其有效时长用于相同探测。失败阈值、原始连续失败计数、有效健康与选择均不变。

## 背景与约束

既有运行时仅在受约束探测按 `expected-status` 策略成功时把成员标为存活。本增量之前，下一轮失败探测会立即撤回该成员，即使它刚刚还健康。健康端点偶发瞬态失败的运维者缺少受支持的方法来容忍有界次数的连续失败，同时保留失败关闭路由。

Yone 不推断其他实现的复测次数、时间窗口、错误率或可达性。省略配置必须保留既有快速失败行为。此前未建立存活状态的成员不得仅因失败次数仍低于阈值而变为可选，失败探测也绝不能计作成功观测。

## 决定

对显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 组，可选 YAML 健康键 `max-failed-times` 是连续失败探测轮数的阈值。省略或写入 YAML `null` 得默认值 `1`。显式无符号整数仅在闭区间 `1..=255` 内接受。错误类型、小数、带符号数、零或更大的整数以 `INVALID_HEALTH_CHECK` 拒绝整份配置，并返回固定带组索引、不回显输入的诊断。在非自动组上声明此已识别健康键（包括 `select` 或 `relay`）报 `INVALID_GROUP_OPTION`；不接受未知拼写。即使其他运行时要求拒绝该组，此值仍被解析校验并保留；不启用任何新组类型或懒惰探测。

每个运行时 generation 为每个直接声明成员维护自己的连续失败计数。原始成功的探测轮将计数重置为零，把有效成员设为存活并刷新实测延迟。原始失败的探测轮以饱和方式递增计数。达到配置阈值时成员变为有效死亡并清除延迟。低于阈值时，此前已经有效存活的成员保留存活状态和上次成功延迟；从未存活或已经撤回的成员保持死亡且无延迟。只读快照仍记录最新一轮原始结果。因此在阈值之下失败累积时，`alive: true` 或保留的 `latency_ms` 描述有效路由状态与上次成功测量，而 `outcome` 描述最新原始尝试。每个已提交一轮使 `completed_rounds` 与每个成员的 `attempts` 递增；已提交轮中缺失的成员结果记录为 `HEALTH_PROBE_NOT_COMPLETED`，并按失败轮计数。取消仍阻止该轮提交。

所有选择都使用阈值后的有效状态，而非原始失败观测。`fallback` 选首个有效存活成员；`load-balance` 仅在有效存活成员间按每会话尝试轮询；零容差 `url-test` 在有效存活成员中选择保留的成功延迟最低者。非零容差 `url-test` 中，暂仍存活的前任以保留的上次成功延迟参与，因此有界滞回在容忍失败期间仍有效，已被撤回的前任不保留也不选中。后续原始成功可把有效死亡成员作为新候选恢复。阈值计数与偏好的成员仅属于自身 generation：重载、重启或应用导入从新计数开始，旧 generation 的迟到结果不能提交或更改替代者。本增量不更改探测 URL、状态策略、超时、间隔、TLS 信任、结果诊断分类、重试计划、快照结构或路由失败规则。特别是选定后拨号仍不重试其他组成员。

加性 `core.capabilities` 字段 `full_v2.automatic_groups.requires.max_failed_times` 将元数据描述为 `config_key: "max-failed-times"`、`optional: true`、默认 `1`、闭区间整数范围 `1..=255` 与 scope `consecutive_failed_probe_rounds_per_member_within_generation`。它只描述已有 YAML；仍不存在经 FFI、CLI 或回环控制配置或触发探测的途径，快照也不暴露新计数器或秘密。

## 备选方案与取舍

保留立即撤回更简单，却无法表达有界瞬态失败容忍。基于墙钟区间、百分比、重试退避或按探测错误类别计数的方案会引入不同调度与策略语义；有界连续轮计数复用既有提交机制，并在单测中具有确定性。拒绝允许无界或零阈值：零没有有用含义，无界计数会掩盖持续失败。大于一的阈值有意在失败累积期间接受一段有界旧成功延迟参与路由；这一取舍明示在快照字段，并不构成健康保证或保证保留成员能无限期承载流量。

## 后果、迁移与回滚

省略 `max-failed-times`、设为 `null` 或使用 `1` 的配置行为如旧，无需迁移。显式阈值是普通 full-v2 配置数据；Yone 不持久化或回写。不识别此键的旧二进制会拒绝它而非静默忽略，因此降级须移除。回滚代码会为所有成员恢复快速失败。能力字段是加性元数据，既有消费者可忽略。不改变布局、磁盘格式、线协议或既有 FFI 调用。本增量不产生覆盖率、变异、依赖审计、生产监控或安全认证结论。

## 验证与评审

`crates/yone-core/tests/full_v2_groups.rs` 有 12 个通过测试，包括 `max_failed_times_default_preserved_and_inclusive_bounds_are_exact` 与 `malformed_or_out_of_range_max_failed_times_is_rejected`，检查省略、null、各闭区间边界、非法类型和值、非自动组、校验优先级及不回显输入的固定诊断。`crates/yone-runtime/src/full/health.rs` 有 6 个通过的内联测试，包括对存活基线、保留延迟、达到阈值撤回、恢复重置、失败计数饱和、默认快速失败及阈值后 `url-test` 滞回的确定性覆盖。`crates/yone-runtime/tests/full_auto_groups.rs` 有 14 个通过测试；新增的计时本地回环场景用合成对端检查容忍失败、成功后重置、达到界限撤回、失败关闭路由与恢复。FFI 单测与宿主能力测试镜像加性元数据。全部正向证据为本地进程内或合成回环证据，不是公共端点、真实时钟 SLA、覆盖率阈值或独立实现证据；本增量未重新生成入库历史报告。
