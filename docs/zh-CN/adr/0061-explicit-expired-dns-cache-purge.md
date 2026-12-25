[English](../../en/adr/0061-explicit-expired-dns-cache-purge.md) | 简体中文

# ADR-0061：显式回收每代 DNS 缓存中的已过期条目

- 状态：接受（有限）
- 日期：2026-12-25
- 影响：[ADR-0042](0042-bounded-dns-cache-policy-tuning.md) 中现有有界每代 DNS 缓存之上的加性维护。它保留 [ADR-0046](0046-embedder-dns-cache-control.md) 的整份清空与失效、[ADR-0056](0056-selective-dns-cache-invalidation-by-host.md) 的精确主机失效、[ADR-0058](0058-bounded-dns-cache-subtree-invalidation.md) 的子树失效、[ADR-0060](0060-typed-dns-cache-invalidation-adapters.md) 的类型级失效及各自适配器。
- 受影响契约：加性 Rust 方法 FullEngine::purge_expired_dns_cache(&self) -> Option<usize> 与同签名 RuntimeEngine::purge_expired_dns_cache；加性 FFI 方法 runtime.purge_expired_dns_cache，严格参数 {runtime}，能力数组 full_v2.dns_cache_expiry_methods = ["runtime.purge_expired_dns_cache"]；加性认证控制 POST /v1/dns-cache/purge-expired，无查询或正文。不新增 YAML 键、依赖、缓存、解析算法、DNS 记录类型、CLI 子命令、C ABI 符号、控制令牌、后台任务、过期定时器或容量/TTL 设置。

## 背景与约束

每个已发布的 full-v2 generation 可以拥有有界正向及负向 DNS 缓存，每条记录的过期时间由配置的 TTL 界限决定。过期条目在查找时已被忽略，并可能在插入或缓存统计观测中惰性回收。嵌入方或本地操作员也可能希望在自行选择的时刻回收已经到期的条目并获知移除了多少条，而不使缓存失效或改变其生命周期策略。既有 cache_stats() 返回累计计数且自身可能回收过期记录，因此其 expired 计数不是某次显式操作回收的数量。既有整份清空或精确、子树、类型级失效范围更广：它们移除仍存活记录并推进缓存 epoch，使迟到在途填充被拒。解析器与缓存库已提供过期条目回收。本增量把这一有界维护动作暴露给运行时及加性适配器，而不引入第二缓存或过期策略。

## 决策

FullEngine::purge_expired_dns_cache 短暂读取当前已发布解析器，再请求该选中解析器回收到期条目。引擎尚未启动、已停止，或 full-v2 配置没有启用解析器时返回 None。存在已发布解析器时返回 Some(removed)：在缓存锁下观察到已过期并移除的条目数，空缓存或已配置但禁用的缓存为零。计数不证明某名称曾被查询，也不是累计统计。操作仅移除过期时间已经到达的正向及负向条目。仍存活的正负条目保留。每个被移除条目计入既有 expired 计数。操作不增加 invalidations，不推进缓存 generation 或失效 epoch，因此不会把已接纳的在途填充归为陈旧。它不取消或等待在途查找；过期名称可再次查询，也可由已在途的完成重新填充。它不发送 DNS 查询、不打开套接字、不拨号。它不改 TTL 截断、容量、负 TTL、配置、路由 generation、信任、选择、健康、hosts、nameserver 策略、客户端统计或已返回答案。并发重载或停止可能发布另一解析器，但一次调用只作用于其选中的解析器。这是同步缓存维护，不是后台回收器或对并发替换的墙钟保证。

RuntimeEngine::purge_expired_dns_cache 具有相同签名。显式 full-v2 引擎委托 FullEngine 方法。旧版引擎返回 None，与既有 Rust 缓存观测门面对无 full-v2 缓存表面的表达一致。Rust 方法没有选择器，因此旧版没有独立无效输入情形。FFI 与控制适配器按下述固定错误显式拒绝旧版，因此那里的旧版 null 代表不支持而不是成功清理。

FFI 方法 runtime.purge_expired_dns_cache 要求命名 JSON 对象恰好只含无符号整数 runtime，无其他成员。缺失、错误类型、位置数组、未知、额外或重复字段返回固定 INVALID_PARAMS / params do not match the method schema。未知或已销毁句柄返回 RUNTIME_NOT_FOUND / no runtime with id {id}。异步适配器取得既有运行句柄生命周期门，检查可用性后调用运行时方法。旧版引擎返回固定 UNSUPPORTED_PROFILE_FEATURE，消息为 "runtime.purge_expired_dns_cache requires yone-profile: full-v2"。运行中的 full-v2 引擎成功时，无已发布解析器只返回 data {"removed": null}，存在解析器则返回 {"removed": n}，n 为无符号整数，禁用缓存或空缓存也可为零。已停止的 full-v2 运行时成功并返回 null。适配器不增加配置输入、主机选择器、凭据或响应回显。能力对象仅新增加性数组 full_v2.dns_cache_expiry_methods，包含 runtime.purge_expired_dns_cache；既有观测、整份清空、选择性失效及其他能力条目保持不变。C ABI 与 core 信息冻结未变。

认证回环控制动作是 POST /v1/dns-cache/purge-expired。Bearer 授权先于方法、查询、正文与运行时检查。它仅接受 POST，否则固定 405 METHOD_NOT_ALLOWED 且 Allow: POST。任何查询或非空正文返回 400 INVALID_REQUEST，消息为 "dns-cache purge-expired takes no query or body"；空正文不需要内容类型或 JSON 解析。运行中或已停止 full-v2 引擎上的有效请求返回标准 no-store 信封，无已发布解析器时仅 {"ok": true, "data": {"removed": null}}，存在解析器时仅 {"ok": true, "data": {"removed": n}}，n 为无符号整数。旧版引擎有效输入映射为 409 UNSUPPORTED_PROFILE_FEATURE，消息为 "DNS cache expiration purge requires yone-profile: full-v2"。其他运行时失败使用固定 500 INTERNAL_ERROR / runtime operation failed，不转发内部诊断。不回显令牌、主机、凭据、URL、端点或配置。动作不增加运行时设置、主机筛选、试运行模式或自动调度；既有缓存路由与 CLI 表面其余不变。

## 备选方案与权衡

使用 clear_cache 或任何失效来移除过期条目还会丢弃存活条目、推进失效 epoch 并拒绝迟到在途填充，这是不同契约。读取 cache_stats 触发其惰性回收不报告该次观测移除了多少条，因为返回的 expired 是累计值。把过期回收并入普通查找不增加可观测表面，也没有给调用方显式维护决定。周期性后台回收器或 TTL 调整会引入超出本有界调用的调度、唤醒及生命周期语义。Rust 仅返回 usize 无法区分缺少解析器与解析器无可移除条目；Option<usize> 保留这一区别。FFI 用 null 与无符号整数表达同一区别，并因 FFI 有显式类型化错误通道而拒绝旧版。控制动作不接受选择器，避免发明第二套日期、TTL、主机或记录类型方言。过期条目回收也不是选择性移除存活条目；调用方需要这些效果时使用精确、类型级、子树或整份缓存失效并接受其 epoch 后果。

## 后果、迁移与回滚

现有配置、调用方与适配器请求保持行为。新调用方选择加性 Rust 方法、FFI 方法/能力或控制路由。无需配置迁移、持久化格式、新 profile 或重启。显式回收可减少条目数而不增加 invalidations 或拒绝在途工作；expired 计数按移除数量增加。缓存过期仍受既有 TTL 设置约束，本操作不修改它们。回滚适配器保留 Rust 操作与既有缓存控制；回滚门面方法只移除这一显式回收暴露。无需数据迁移。这些契约未发布，不退出 Q0，不建立生产监控，也不使 Yone 生产就绪。

## 验证与审阅

crates/yone-dns/src/cache.rs 中既有暂停时钟单测 purge_expired_and_validation 已加强，覆盖到期的与存活的、正向与负向条目。它回收两条到期条目（到期负向条目为 NXDOMAIN，保留的存活负向条目为 NoError），检查移除后缓存 generation 未变、存活的正负条目仍可使用，并确认携带原 generation 的迟到填充在过期条目回收后仍被接纳；同时保留同一缓存的 TTL 界限断言。crates/yone-runtime/tests/runtime_dns.rs 两条新合成回环测试为 explicit_expired_purge_reclaims_only_due_entries_and_is_not_an_invalidation 与 explicit_expired_purge_leaves_in_flight_fills_on_the_unchanged_epoch。它们检查到期与存活条目、仅过期名称重新查询上游、invalidations 与 stale 计数不变、显式维护不发 DNS 包也不拨号上游，以及经门控的在途填充成功后进入缓存而未被作为陈旧丢弃。聚焦的新运行时回环测试使用到期的与存活的正面 A 条目；负向条目的过期回收由暂停时钟缓存单测直接覆盖。runtime_dns.rs 套件现三十条通过测试。crates/yone-ffi/tests/full_dns_cache.rs 新测试 ffi_expired_purge_reclaims_due_entries_without_invalidating_live_counters 检查真实有界 TTL 到期、回收条目计数、失效与陈旧计数不变、不回显私有数据、同代重填、停止 null 与未知句柄错误；既有严格、旧版、禁用及无解析器情形已扩充。该文件现九条通过测试。crates/yone-cli/src/control.rs 既有 dns_cache_control_is_authenticated_strict_and_follows_the_published_generation 与 legacy_control_rejects_dns_cache_surfaces_without_hiding_auth_errors 已为新路由扩充；控制模块仍二十一条通过测试。它们用真实回环 HTTP 检查认证先行、方法/查询/正文严格性、no-store 信封、full-v2 跨启动重载停止的 null/零移除响应、失效计数不变、固定旧版拒绝与脱敏错误。该控制夹具不进行 DNS 查找，因此只证明适配器接线、响应形状、generation 与计数保持；实际过期回收和在途填充行为由运行时与 FFI 合成测试证明。host 门面测试覆盖旧版与 full-v2 启动前、停止及无 DNS 的启动后情形。定向格式化与测试已通过；工作区完整串行离线验收结果写入进展汇报。这些是本地合成对端检查，不是真实上游、生产性能、穷尽并发或安全审计证据。固定的覆盖率、变异与依赖审计报告未重跑、未改写。
