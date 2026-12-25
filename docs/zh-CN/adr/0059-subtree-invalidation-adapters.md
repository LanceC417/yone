[English](../../en/adr/0059-subtree-invalidation-adapters.md) | 简体中文

# ADR-0059：以加性 FFI 与认证本地控制暴露 DNS 缓存域树失效

- 状态：接受（有限）
- 日期：2026-12-25
- 影响范围：[ADR-0058](0058-bounded-dns-cache-subtree-invalidation.md) 既有每代 DNS 域树失效操作上的加性适配器。不改变 [ADR-0056](0056-selective-dns-cache-invalidation-by-host.md) 的精确主机语义、解析器算法或既有失效动作的仅精确行为。
- 影响的契约：加性 FFI 方法 `runtime.invalidate_dns_subtree`，严格参数 `{runtime, apex}`，并新增加性能力数组 `full_v2.dns_cache_subtree_invalidation_methods = ["runtime.invalidate_dns_subtree"]`；加性认证本地控制 `POST /v1/dns-cache/invalidate-subtree`，严格 JSON 正文 `{apex}`。既有 Rust `DnsResolver`、`FullEngine`、`RuntimeEngine` 签名不变。不新增 YAML 键、依赖、缓存、CLI 子命令、C ABI 符号、控制令牌、算法、持久状态或后台任务。

- 有限更新（2026-12-25）：[ADR-0060](0060-typed-dns-cache-invalidation-adapters.md) 新增独立的类型级失效适配器与能力数组。这些域树 FFI 与控制方法、模式、响应及域树语义保持不变。

有限更新（2026-12-25）：[ADR-0061](0061-explicit-expired-dns-cache-purge.md) 新增独立的仅过期回收适配器。这些域树 FFI 方法、能力、控制路由、响应和语义保持不变。

## 背景与约束

[ADR-0058](0058-bounded-dns-cache-subtree-invalidation.md) 为每个已发布 `full-v2` 解析器拥有的有界正向与负向缓存增加标签边界域树失效。其最初增量只经 Rust API 暴露该操作。既有 FFI 消费者与认证回环操作者可清空整份缓存或失效一个精确主机，却无法在不枚举未知子名称、又不丢弃无关名称的情况下针对一个 apex 及其后代。

两个适配器已有受限请求边界、生命周期顺序、固定脱敏诊断及既有失效动作的测试。新能力应复用这些边界和唯一运行时校验规则，不新增第二缓存、后缀语法或适配器专属 DNS 名称解释。特别地，暴露域树失效不得把旧精确主机动作放宽为通配操作，也不得让旧配置看起来受支持。

## 决定

运行时仍是该操作及校验的唯一权威。两个适配器把调用方 apex 字符串原样交给 `RuntimeEngine::invalidate_dns_subtree`。按既有主机规则接受非根、可规范化的 ASCII 查找主机名；无效语法返回固定 `INVALID_DNS_HOST` 且不回显，并优先于后端可用性。旧配置上有效 apex 返回固定 `UNSUPPORTED_PROFILE_FEATURE`，消息为 `DNS cache subtree invalidation requires yone-profile: full-v2`。在 full-v2 上，无已发布解析器返回 `Ok(false)`；已有已发布解析器返回 `Ok(true)`，即使存储禁用、为空、已过期或不含匹配名称。驱逐只限规范名称等于 apex 或在标签边界为严格后代的精确缓存条目，覆盖正负条目及记录类型。父、兄弟和相似名称保留。一次接受调用推进缓存 epoch 一次，聚合 `invalidations` 增加一次；任何主机在 epoch 推进前开始的迟到填充均在插入时被拒并计入 `stale_fills_dropped`。已返回的答案不改写。两个适配器都不等待或取消在途查询，不发送 DNS 或上游流量，不改路由代际、配置、选择、健康、hosts、策略或客户端统计，也不证明曾有条目存在。

FFI 方法 `runtime.invalidate_dns_subtree` 只接受恰有无符号整数 `runtime` 与字符串 `apex` 的具名 JSON 对象；缺失、错类型、重复、未知、额外位置参数和位置数组形状均返回固定 `INVALID_PARAMS` / `params do not match the method schema`。未知或已销毁 id 返回 `RUNTIME_NOT_FOUND` / `no runtime with id {id}`。它在登记可用性并调用同步运行时操作期间使用既有运行时句柄生命周期锁，因此清空、重载、停止及其他生命周期工作不能悄悄启动后端。它仅返回 `{"invalidated": bool}` 为 `data`，绝不回显 apex 或配置，不新增 C ABI 入口或改变 core 信息冻结。FFI 能力对象新增加性数组 `full_v2.dns_cache_subtree_invalidation_methods`，只含 `runtime.invalidate_dns_subtree`。`dns_cache_selective_invalidation_methods` 仍只列精确操作 `runtime.invalidate_dns_host`；缓存观测与整份清空数组不变。

认证回环控制动作为 `POST /v1/dns-cache/invalidate-subtree`。Bearer 授权先于方法、查询、媒体类型、正文或运行时分发。它要求 POST（否则既有固定 `405 METHOD_NOT_ALLOWED`，带 `Allow: POST`），拒绝任何查询并返回 `400 INVALID_REQUEST` / `dns-cache invalidate-subtree takes no query`，要求内容类型且媒体类型为 `application/json`（分号后的参数不区分大小写地忽略；缺内容类型报告 `a content type is required`，错误类型报告 `dns-cache invalidate-subtree requires application/json`，二者都是 `415 UNSUPPORTED_MEDIA_TYPE`），并共享动作正文 4096 字节上限及传输层拒绝，返回 `413 PAYLOAD_TOO_LARGE` / `request body exceeds the byte limit`。ASCII 空白后正文必须以具名 JSON 对象开始，并严格解码为仅一个字符串 `apex`；畸形、重复、未知、额外、位置数组和截断形状返回 `400 INVALID_REQUEST` / `dns-cache invalidate-subtree JSON must contain only a string apex field`。有效正文调用同一同步运行时方法。`INVALID_DNS_HOST` 映射为 `400` 及固定无效主机消息；旧配置有效输入映射为 `409 UNSUPPORTED_PROFILE_FEATURE` 及固定域树不支持消息；其他运行时错误映射为 `500 INTERNAL_ERROR` / `runtime operation failed`，不转发内部信息。成功使用标准 `no-store` 信封，仅含 `{"ok": true, "data": {"invalidated": bool}}`。不回显令牌、apex、凭据、URL 或解析器端点。既有精确路由不变，也不新增 CLI 子命令。

## 备选方案与取舍

把既有精确主机参数的前导 `*.` 或后缀当作域树请求会静默重解释旧输入，并模糊两个错误与语义契约。复用一个带可选模式或动作字段的路由会扩大接受形状，使严格兼容更难推理。独立显式方法与路由让所请求操作在每个边界都可见，同时共享运行时校验、计数器和 epoch。第二套适配器本地解析器或缓存视图也许能避免一次调用，却会与 Rust API 分叉，因此刻意不引入。如 ADR-0058 已记录，域树失效在既有有界缓存锁内扫描；这些适配器不增加复杂度保证或生产性能声明。

## 影响、迁移与回滚

既有 FFI 客户端、本地控制客户端、配置和精确主机调用保持行为。新调用方必须显式选用新方法、能力数组或控制路径，并提供 `apex` 而非 `host` 成员。无需序列化配置迁移或新配置档案。每次接受域树调用在共享聚合快照中仍是一个失效事件，与适配器、被移除条目数量或存储是否为空无关。回滚这些适配器增量会恢复 ADR-0058 仅 Rust 表面，同时保留解析器与运行时域树操作、精确失效和聚合清空；没有需回滚的持久格式。这些是尚未发布的加性契约，不是发布或生产就绪声明。

## 验证与审阅

`crates/yone-ffi/tests/full_dns_cache.rs` 现有六项通过测试，其中两项属于本增量。`ffi_subtree_invalidation_evicts_apex_descendants_and_preserves_neighbors` 用已注册 full-v2 运行时对抗本地合成 DNS 与目标回环对端：填充 apex、两个后代、父、兄弟和两个相似主机，观察被驱逐名称的新 DNS 查询与重新填充，而邻居仍命中且无新查询，以证明规范失效只移除预期域树；检查单次聚合失效事件及整份清空计数、重载到第二代并重置计数、停止时有效调用无操作、无效固定错误以及已销毁运行时拒绝。`invalid_subtree_ffi_method_is_strict_sanitized_and_never_starts_a_runtime` 检查旧版无效优先于不支持诊断、full-v2 无 DNS 运行时在启动前后都返回 false 且不发布解析器、畸形与重复参数、无效非根/通配/长度/字符 apex 不回显或不改状态、未知 id 及已销毁句柄。

`crates/yone-cli/src/control.rs` 现有十九项通过的控制模块测试，其中两项属于本增量。`subtree_invalidation_control_is_authenticated_strict_and_tracks_published_generations` 对 full-v2 引擎驱动真实回环 HTTP：检查授权优先级与脱敏、停止时有效无操作与无效错误、规范及带 charset JSON 获接受且仅返回布尔脱敏响应、无效 apex 处理、4096 与 4097 字节处的方法/查询/媒体/形状/传输边界拒绝、与整份清空及精确失效共享失效计数、重载后新代计数及停止行为。`subtree_invalidation_control_legacy_rejects_without_hiding_auth_or_shape_errors` 证明鉴权与形状诊断仍先于旧版拒绝，且两个运行时诊断都脱敏。控制夹具没有正向缓存条目，只证明适配器接线与计数事件；驱逐本身由运行时与 FFI 合成回环套件证明。实现期间定向格式检查、FFI、能力、主机与控制测试及严格 clippy 已通过。这些检查使用本地合成对端，不建立生产就绪、真实远端互操作、穷尽并发证明或性能。未为本增量重跑或改写已固定的覆盖率、变异与依赖审计报告。
