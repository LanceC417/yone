[English](../../en/adr/0046-embedder-dns-cache-control.md) | 简体中文

# ADR-0046：有界运行时 DNS 的仅嵌入缓存观测与显式清空

- 状态：接受（有限）
- 日期：2026-12-24
- 影响契约：加性 `yone-runtime` `FullDnsCacheSnapshot`、`FullEngine::dns_cache_stats`、`FullEngine::clear_dns_cache` 及 `RuntimeEngine` 转发；运行时单元与回环测试。不新增配置键、依赖、缓存实现、线上行为、C ABI 符号、FFI 方法、CLI 命令或控制端点。
- 有限更新（2026-12-24）：[ADR-0048](0048-wired-dns-cache-observation-and-control.md) 后续经加性 FFI 方法与需认证本地控制路由暴露同一组操作。下文仅 Rust 使用的声明描述本 ADR 当时增量；既有缓存语义及非目标均保持不变。
- 有限更新（2026-12-25）：[ADR-0056](0056-selective-dns-cache-invalidation-by-host.md) 在同一解析器缓存上新增加性仅 Rust 嵌入方精确主机失效方法。聚合计数与整份清空保留；该增量不改变 FFI 与本地控制暴露范围。
- 有限更新（2026-12-25）：[ADR-0058](0058-bounded-dns-cache-subtree-invalidation.md) 在同一 `yone-dns` 缓存上新增独立的仅 Rust 域树失效。其单次 `invalidations` 事件与共享 epoch 涵盖该新操作；聚合观测、整份解析器清空及既有 FFI/控制适配器保持契约。
- 有限更新（2026-12-25）：[ADR-0059](0059-subtree-invalidation-adapters.md) 经加性 FFI 与需认证本地控制适配器暴露 ADR-0058 的域树操作。聚合观测、整份解析器清空及其计数保持契约；新适配器不新增缓存语义。

- 有限更新（2026-12-25）：[ADR-0060](0060-typed-dns-cache-invalidation-adapters.md) 新增 Rust 类型化主机操作及独立的加性 FFI/控制路由，只针对精确 A 或 AAAA 条目。接受的调用使聚合 `invalidations` 加一并共享缓存 epoch；观测字段与整份解析器清空保持契约。

有限更新（2026-12-25）：[ADR-0061](0061-explicit-expired-dns-cache-purge.md) 经 Rust、FFI 与认证控制面新增显式过期条目回收。它将回收的到期条目计入 expired，但不增加 invalidations、不推进 epoch，也不把迟到填充归为陈旧；聚合观测与整份清空保持原契约。

## 背景与约束

ADR-0042 为未发布的显式 `full-v2` 运行时 DNS 路径提供了按代际隔离的有界缓存调参。使用 Rust 引擎的嵌入方可调整容量与 TTL，但已发布的解析器既不提供聚合缓存计数，也不能在不替换路由代际的情况下显式丢弃缓存答案。既有 `yone-dns` 解析器已经拥有该缓存，维护统计量及用于拒绝过期填充的 epoch，并提供 `cache_stats` 与 `clear_cache`。另建缓存或增加带失效副作用的新 DNS 查询路径会引入不一致和额外攻击面。

本增量只暴露该既有实例的小型仅嵌入视图与显式失效。它不是生产监控、远程控制面、缓存内容内省、逐记录管理或防泄漏声明。计数属于解析器实例，不是跨进程生命周期的稳定身份。

## 决定

`FullEngine::dns_cache_stats(&self) -> Option<FullDnsCacheSnapshot>` 读取观测时已发布的解析器。没有已发布解析器时返回 `None`：启动前、停机、运行时 DNS 被禁用，以及重载禁用之后。配置已禁用缓存（`cache: false`）时仍有已发布解析器，报告零活动并保留配置的 `max_entries`。加性 `FullDnsCacheSnapshot` 派生 `Debug`、`Clone`、`Copy`、`PartialEq`、`Eq` 与 `Serialize`；只含 `generation: u64`、`entries: usize`、`max_entries: usize`，以及 `u64` 计数 `hits`、`misses`、`negative_hits`、`insertions`、`evictions`、`expired`、`invalidations` 与 `stale_fills_dropped`。绝不包含缓存名称、地址、记录、TTL 或策略规则。

这些计数就是既有解析器缓存统计，自该解析器实例构建起累计。成功重载、重启或应用导入导致重建时使用全新计数；被拒重载保留旧解析器及其计数。路由 `generation` 标识对应快照，但停机后再次运行可复用代际数字而解析器和计数已重置。调用方不得把 `(generation, counters)` 当作进程全局单调日志。`misses` 统计启用缓存的查询未命中任意仍存活条目（含已过期条目）；`hits` 包含负数命中。`invalidations` 统计缓存失效事件（包括清空已空的缓存），`stale_fills_dropped` 报告因观测到的失效 epoch 已过期而在插入时被拒绝的完成结果。本增量在运行时暴露的唯一失效路径是整份清空；这些方法不暴露底层的按名称或类型失效助手。

观测委托既有缓存统计操作，不发送任何 DNS 流量、不清除存活条目、不重置计数也不推进路由代际。与底层库观测一样，它可能顺带清除已到期条目并计入 `expired`。解析器句柄在运行时锁内克隆，释放锁后再观测，因此快照对选中的实例自身一致；并发重载或停机可能在该调用返回前替换已发布解析器。

`FullEngine::clear_dns_cache(&self) -> bool` 克隆此时已发布的解析器，在释放锁后调用其既有清空操作。存在已发布解析器并已调用清空时返回 `true`，包括缓存禁用或已经为空的情形；否则无副作用地返回 `false`。清空移除缓存的正数与负数答案，使 `invalidations` 加一并推进既有内部缓存 epoch，因此清空前已开始的填充完成后不能写入缓存。它不等待在途查询、不发送 DNS 流量、不推进路由代际、不改配置、TLS 信任、选择或健康观测、不重置客户端统计，也不改写已经返回给会话的答案。它不是按主机失效、TTL 覆盖、容量调参、预热、持久化或控制面操作。

`RuntimeEngine::dns_cache_stats` 与 `RuntimeEngine::clear_dns_cache` 转发明示 full-v2 句柄，旧版句柄返回 `None` 与 `false`。YAML、CLI、令牌认证的本地控制面、FFI 与 C ABI 表面保持不变，不获得缓存遥测、刷新或调参操作。不新增依赖。

## 备选方案与权衡

- 暴露远程或 FFI 缓存端点：本增量拒绝。显式清空改变活动状态，需要单独认证、有界请求、兼容性与威胁分析；嵌入方已经持有自有句柄。
- 为清空缓存而重启整个引擎、重载配置或递增路由代际：拒绝。那些操作也会替换无关的选择、健康与路由快照；清空缓存刻意更窄。
- 增加按名称驱逐、条目枚举、TTL 修改、自适应容量、预取、陈旧服务或预热：超出范围。表面保持聚合、有界且仅观测或清空。
- 继续完全私有化缓存状态：对服务器仍是合理的保守选择，但限制需要有限运行反馈的嵌入方。本可选加性观测复用既有统计，不新增采集机制。

## 后果、迁移与回滚

既有配置、路由、协议行为与非 DNS API 不变。Rust 调用方可选择读取计数或清空当前解析器，无需发布新配置。清空活动解析器是可见副作用，调用方应按自身缓存生命周期意图安排调用；引擎不承诺跨代际重置、清理在途网络工作、持久审计轨迹或超出类型化 Rust 字段的指标命名与 SDK 兼容性。

移除这些加性方法需要 Rust 调用方停止使用它们，但不涉及配置或线上协议迁移。不涉及 YAML 降级、FFI 兼容垫片或持久状态。本项目仍为未发布、由回环证据支持的早期工作，本增量不退出 Q0，也不建立生产就绪。

## 验证与审阅

`crates/yone-runtime/src/full/dns_control.rs` 的单元覆盖映射并序列化每个聚合字段，`crates/yone-runtime/src/host.rs` 检查旧版和启动前 full-v2 转发返回 `None`/`false`。`crates/yone-runtime/tests/runtime_dns.rs` 的本地合成回环用例 `cache_control_reports_counters_and_clears_only_the_published_resolver` 覆盖正数与负数命中、显式清空与重填、驱逐、观测触发的到期、重载至新代际、停机、重启、缓存禁用与 DNS 禁用。既有 `yone-dns` 测试覆盖底层 epoch 与统计机制。本增量不建立并发墙钟竞争自由或生产运维保证，也不重跑或改写历史覆盖、变异或依赖审计报告。
