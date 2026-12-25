[English](../../en/adr/0048-wired-dns-cache-observation-and-control.md) | 简体中文

# ADR-0048：将既有 DNS 缓存观测与清空接入有界 FFI 与本地控制面

- 状态：接受（有限）
- 日期：2026-12-24
- 修订范围：仅修订 [ADR-0046](0046-embedder-dns-cache-control.md) 记载的暴露边界；缓存归属、快照字段、计数语义、失效 epoch 行为与所有非目标不变。
- 影响的契约：加性 `yone-ffi` 方法 `runtime.dns_cache_stats` 与 `runtime.clear_dns_cache`、加性 `core.capabilities.full_v2` 数组 `dns_cache_observation_methods` 与 `dns_cache_control_methods`，以及加性需认证 `yone-cli` 控制路由 `GET /v1/dns-cache` 与 `POST /v1/dns-cache/clear`。不新增 C ABI 符号或二进制布局、配置键、依赖、缓存实现、预热、调参操作、协议或远程控制。
- 有限更新（2026-12-25）：[ADR-0056](0056-selective-dns-cache-invalidation-by-host.md) 后续在同一解析器上新增仅 Rust 嵌入方的精确主机失效方法。它不扩展 FFI 或本地控制：`runtime.clear_dns_cache` 与 `POST /v1/dns-cache/clear` 仍为整份解析器动作，`runtime.dns_cache_stats` 仍为聚合观测。
- 有限更新（2026-12-25）：[ADR-0058](0058-bounded-dns-cache-subtree-invalidation.md) 仅在同一解析器上新增一个仅 Rust 的域树失效操作。这些 FFI 方法、能力与控制路由仍是聚合观测和整份解析器清空，不暴露域树移除。
- 有限更新（2026-12-25）：[ADR-0059](0059-subtree-invalidation-adapters.md) 后续经独立加性适配器暴露 ADR-0058 的域树操作。本文记录的聚合统计、整份解析器清空及 FFI/控制契约不变。

- 有限更新（2026-12-25）：[ADR-0060](0060-typed-dns-cache-invalidation-adapters.md) 新增独立的类型级失效适配器。聚合观测、整份解析器清空及既有精确/域树方法和路由保持不变。

有限更新（2026-12-25）：[ADR-0061](0061-explicit-expired-dns-cache-purge.md) 新增独立的仅回收过期条目 FFI 方法 runtime.purge_expired_dns_cache 与控制动作 POST /v1/dns-cache/purge-expired。既有聚合观测与整份缓存清空的方法、路由和计数保持原行为。

## 背景与约束

ADR-0046 曾将既有按 generation 解析器缓存的聚合观测与显式清空仅作为 Rust 嵌入方法提供。运行时已经持有唯一缓存，FFI 也已有只读健康快照与需认证的本地控制。经 FFI 或回环控制服务器集成的使用方无需另写 Rust 即可查看或显式失效同一份缓存；在任一适配器中复制缓存逻辑既不安全也不必要。

本增量仅经适配器暴露既有操作，不改变解析器、缓存策略、路由、信任或应答语义。这些表面仍是有界本地操作，不是监控服务、远程管理、缓存内容 API 或抵御恶意本地进程的安全边界。

## 决定

`runtime.dns_cache_stats` 精确接收 `{"runtime":ID}`。对于显式 `full-v2` 句柄，它执行与 `FullEngine::dns_cache_stats` 相同的纯同步读：不取生命周期门、不启动引擎、不发 DNS 流量、不重置，也不推进路由 generation。没有已发布解析器（包括启动前、停机或 DNS 禁用）时 `data` 为 `null`；已发布解析器但 `cache: false` 时报告零活动快照及配置的 `max_entries`。否则 `data` 是脱敏对象，含 `generation`、`max_entries`、`entries`、`hits`、`misses`、`negative_hits`、`insertions`、`evictions`、`expired`、`invalidations` 与 `stale_fills_dropped`。与 Rust API 一样，观测可顺带清除已过期条目，并发重载或停机可能在该调用返回前替换解析器。计数属于该解析器实例，重建时即使路由 generation 数字复用也可重置。

`runtime.clear_dns_cache` 精确接收 `{"runtime":ID}`。对于显式 `full-v2`，它在 start、stop、reload、destroy 及其他受门控操作共享的句柄生命周期门下运行，然后将 `{"cleared":BOOLEAN}` 作为 `data` 返回。`true` 表示存在已发布解析器并调用了清空，包括缓存禁用或已经为空；`false` 表示不存在且未失效任何内容。它只清除当前已发布解析器的正负缓存条目，推进其内部失效 epoch 使更早开始的在途完成在插入时被拒；不等待在途查询，不发 DNS 或代理流量，不推进路由 generation，也不改变已发布配置、信任、选择、健康、客户端统计或已返回答案。退役句柄仍拒绝观察不可用句柄的调用。

两方法对旧版句柄返回 `UNSUPPORTED_PROFILE_FEATURE`，消息按方法区分（`runtime.dns_cache_stats requires yone-profile: full-v2` 与 `runtime.clear_dns_cache requires yone-profile: full-v2`）。缺失或已退役 ID 返回 `RUNTIME_NOT_FOUND`；畸形、缺失或多余参数按 FFI 参数错误拒绝。加性能力数组为 `full_v2` 下的 `dns_cache_observation_methods:["runtime.dns_cache_stats"]` 与 `dns_cache_control_methods:["runtime.clear_dns_cache"]`；只声明已接线方法，不声明运行时状态、已发布解析器、缓存内容或生产监控质量。既有 FFI 动作、响应与 C ABI 保持兼容；不新增导出函数。

既有需令牌认证的本地控制服务器新增 `GET /v1/dns-cache` 与 `POST /v1/dns-cache/clear`，两者沿用现有响应信封与 `Cache-Control: no-store`。两者不接收查询或正文，清空也不需要内容类型。非空查询或正文返回 HTTP 400 `INVALID_REQUEST` 及固定路由消息，其他方法由既有路由器以 `METHOD_NOT_ALLOWED` 拒绝，认证先于这些表面检查。旧版句柄返回 HTTP 409 `UNSUPPORTED_PROFILE_FEATURE` 及固定的观测/失效消息。成功读取直接以 `data` 返回同一快照或 `null`；成功清空返回 `{"cleared":BOOLEAN}`。响应不含令牌、凭据、解析器端点、缓存名称、地址、TTL 或答案。两路由均不触发解析、预热、调参、持久化或配置重载。控制调用只观测或清空各自调用时已发布的 full-v2 解析器；不承诺跨请求事务或并发墙钟竞争自由。

## 备选方案与取舍

另建缓存或在 FFI/CLI 复制计数会与解析器真实失效 epoch 和状态发生偏差。暴露缓存键或单条记录会泄露查询元数据，超出聚合操作范围。增加调参、预热或逐主机失效需要新的策略与配置契约，而非接入既有行为。继续只供 Rust 使用可避免适配器，却会使已支持的运维表面不完整。这些有界适配器使清空经既有生命周期门串行；统计仍是不取门的读取，调用方必须容忍 Rust API 已记载的发布竞态。

## 后果、迁移与回滚

既有旧版与 full-v2 FFI 调用方及控制客户端无需变更，可按需采用加性方法与元数据。ADR-0046 的 Rust API 及统计/清空语义保持不变；其历史上尚无 FFI 或控制面的声明描述当时增量，而非当前契约。没有配置迁移、持久化或线上协议变化。移除新路由/方法或元数据需要协调的加性表面弃用；只回退适配器会恢复仅 Rust 边界，但不改变缓存或运行时实现。

## 验证与评审

`crates/yone-ffi/tests/full_dns_cache.rs` 含两个回环用例。其一以合成 UDP DNS 服务器与 CONNECT 请求验证启动前无统计、未命中与插入、命中、显式失效、重新插入、重载后全新计数与 generation、停机返回 `null`/false、重启计数重置及退役句柄拒绝。其二检查旧版及畸形/未知请求、无解析器或禁用缓存行为与无副作用。`crates/yone-cli/src/control.rs` 新增的两个需认证测试检查停止/运行/停止行为、generation 延续、严格查询/正文/方法/认证响应、脱敏载荷、旧版映射及被拒请求不改状态。FFI 单元与 `host_full_v2.rs` 能力期望包含两个加性数组。全工作区串行离线门禁之前，定向格式、测试与 clippy 已通过；这些是本地合成检查，不是真实网络、生产监控、并发墙钟竞争或新的审计/覆盖/变异证据。
