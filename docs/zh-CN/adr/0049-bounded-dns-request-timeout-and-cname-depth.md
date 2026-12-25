[English](../../en/adr/0049-bounded-dns-request-timeout-and-cname-depth.md) | 简体中文

# ADR-0049：有界每交换 DNS 请求超时与应答内 CNAME 链深度

- 状态：接受（有限）
- 日期：2026-12-24
- 影响的契约：加性公开 `yone-core` DNS 字段 `DnsConfig::request_timeout_ms` 与 `DnsConfig::max_cname_depth`（含 `MIN_`/`MAX_`/`DEFAULT_` 常量）、full-v2 模型的加性可选键 `dns.request-timeout-ms` 与 `dns.max-cname-depth`、接入既有共享解析器的 `request_timeout` 与 `max_cname_depth`，以及加性 `core.capabilities.full_v2.dns.resolver_limits` FFI 元数据。不新增解析算法、传输、查询类型、依赖、C ABI 布局、FFI 方法、CLI/控制路由或可调缓存操作。

## 背景与约束

共享 `yone-dns` 解析器已经应用每交换超时和单个上游应答内允许跟随的 CNAME 链接数上限。其默认为 5000 毫秒与 8 条链接，builder 接受正的 `Duration` 和 `1..=32` 的深度。显式 full-v2 运行时此前使用这些默认值，却未在 YAML 中暴露任一界限。对于有意使用较慢 nameserver 或存在特殊但有效应答链的运维者，没有受支持的途径调整任一限制，且一次查询在运行时失败关闭前可能对每个主上游交换等待五秒。

本增量接入既有解析器控制，不重新设计 DNS 解析、不增加重试、不改变回退触发条件，也不扩充传输支持。核心仍是纯配置校验；运行时仍是显式启用、按 generation 隔离的外部解析器，不使用系统 DNS 回退。

## 决定

`DnsConfig` 携带 `request_timeout_ms: u32` 与 `max_cname_depth: usize`。默认值为 `DEFAULT_DNS_REQUEST_TIMEOUT_MS = 5000`、`MIN_DNS_REQUEST_TIMEOUT_MS = 100`、`MAX_DNS_REQUEST_TIMEOUT_MS = 30000`、`DEFAULT_DNS_CNAME_DEPTH = 8`、`MIN_DNS_CNAME_DEPTH = 1` 与 `MAX_DNS_CNAME_DEPTH = 32`。在 full-v2 YAML 模型中，省略或 `null` 的 `dns.request-timeout-ms` 选择默认值，显式 YAML 无符号整数必须位于 `100..=30000`。省略或 `null` 的 `dns.max-cname-depth` 选择默认值，显式无符号整数必须位于 `1..=32`。错误类型、小数、负值、超出以上范围的值及溢出整数均以 `INVALID_DNS_CONFIG` 拒绝，诊断固定指出字段与界限而不回显输入。未知拼写仍为 `UNSUPPORTED_DNS_FIELD`。这些字段即使 `dns.enable` 为 false 也会在校验后保存在核心模型；禁用时不构造解析器。

full-v2 运行时为一代构建共享解析器时，把 `Duration::from_millis(u64::from(dns.request_timeout_ms))` 传给既有 `request_timeout` builder 选项，把 `dns.max_cname_depth` 传给 `max_cname_depth`。超时界限适用于解析器为单次查询尝试等待的每个传输交换，包括携带 CNAME 的应答之交换；它不是整次查询的端到端截止时间。一次查询可能尝试多个主 nameserver 与已配置回退端点，每个都有自身交换预算，合并的跟随者也等待共享查询。超时交换是传输错误。既有回退策略随后可在 `transport-error` 启用时选择显式配置的回退 nameserver；否则解析失败关闭，代理会话失败，不进行系统 DNS 查询或 DIRECT 回退。新设置不增加失败类别、重试次数或回退顺序。

深度界限仅适用于提取所请求记录类型时，单个上游应答内串联的 CNAME 链接：深度 2 允许该应答内跟随两条链接后到达匹配数据，而需要第三条链接的应答按协议错误拒绝。它不是独立 DNS 查询的数量，不触发额外后续查询，也不关闭循环检测。CNAME 环路及冲突链接在每一个接受的深度仍被拒绝。深度失败属于受既有回退与失败关闭规则约束的传输/协议类解析失败，不是返回部分地址的理由。

为启动、成功重载、重启或应用导入通过既有 full-v2 路径构建的每个解析器，都从该候选的已校验配置读取这些字段，因此旧已发布 generation 保留自身解析器和界限。不新增配置节、持久化、对已发布解析器的热调参、网络协议、系统解析器使用、上游实现或信任锚。`core.capabilities.full_v2.dns.resolver_limits` 是加性描述元数据，列出两个字段名、默认值、闭区间范围、适用单位与作用域；它不是新的调用、ABI 变化或部署设置的保证。

## 备选方案与取舍

保留硬编码可能避免新配置，却阻止对慢但合法或复杂但合法应答的有界调优。仅暴露整次查询超时需要跨服务器、回退及合并跟随者取消，并可能截断合法故障转移；既有每交换预算更窄且已有测试。接受任意正超时和深度会允许退化近零或过长等待；选择的超时下界为 100 毫秒、上界为 30 秒，深度沿用共享解析器 `1..=32` 校验。我们拒绝字符串时长语法、仅秒整数及隐式截断，改用显式毫秒单位并原子拒绝错误值。剩余取舍是尝试多个服务器或回退时总查询延迟可超过配置的每交换界限；这被如实记录，而非宣称为端到端 SLA。

## 后果、迁移与回滚

省略两个键、将其设为 `null`，或已经使用此前默认值的配置行为不变，无需迁移。显式设置是普通 full-v2 配置数据，Yone 不持久化或回写。不识别这些键的旧二进制会把它们作为不支持的 DNS 字段拒绝，而非静默忽略，因此降级需移除这些键。回退到硬编码默认值属于本增量的源码层回滚；磁盘格式、网络线协议或既有 FFI 调用均不变。旧消费者可忽略加性能力对象。这一有界控制面不建立生产就绪、主机调度压力下的时序保证、审计、覆盖率或独立互操作结论。

## 验证与评审

`crates/yone-core/tests/full_v2_dns.rs` 有 12 个通过测试，其中 `dns_resolver_limits_defaults_and_inclusive_boundaries_are_exact` 检查缺省/null/默认值、闭区间边界、禁用时保留与 profile 相等，`malformed_or_unbounded_dns_resolver_limits_are_rejected_without_echo` 检查错误类型、小数、带符号或越界数字、未知拼写及哨兵值脱敏。`crates/yone-runtime/src/full/dns.rs` 有 7 个通过的内联单测，其中 `resolver_receives_default_and_explicit_request_limits` 检查所构建解析器的有效配置。`crates/yone-runtime/tests/runtime_dns.rs` 有 22 个通过测试，含两项合成回环新增：`configured_per_exchange_timeout_fails_closed_without_system_lookup_or_direct_dial` 对故意丢弃的合成查询使用 250 毫秒界限，观察到有界失败关闭 HTTP 502、无 DIRECT 拨号或 echo，且实测时长低于 5 秒默认值；`configured_cname_depth_follows_bounded_chain_and_rejects_a_deeper_answer` 配置深度 2，经两链接 CNAME 应答完成回显转发，并以 HTTP 502、无 echo 拒绝三链接应答。后者使用测试夹具内实际编码的 DNS 应答，每个原始名称仅观察一条查询。包含加性 `resolver_limits` 对象的 FFI 能力期望在定向 `yone-ffi` 单测与 `host_full_v2` 主机检查中通过。这些都是本地合成检查，不是公网 DNS、真实远端或生产证据。本增量不重新生成或改写覆盖率、变异或依赖审计报告。
