[English](../../en/adr/0060-typed-dns-cache-invalidation-adapters.md) | 简体中文

# ADR-0060：运行时门面与加性适配器中的有界类型级 DNS 缓存失效

- 状态：接受（有限）
- 日期：2026-12-25
- 影响：[ADR-0042](0042-bounded-dns-cache-policy-tuning.md) 中现有每代 DNS 缓存上的加性类型级失效。复用现有解析器的应答记录类型语义，不取代 [ADR-0056](0056-selective-dns-cache-invalidation-by-host.md) 的精确主机失效或 [ADR-0058](0058-bounded-dns-cache-subtree-invalidation.md) 的子树失效、[ADR-0057](0057-additive-invalidation-adapters.md) 与 [ADR-0059](0059-subtree-invalidation-adapters.md) 的适配器，也不取代整份缓存清空。
- 受影响契约：加性 Rust 方法 FullEngine::invalidate_dns_host_type(&self, host: &str, record_type: &str) -> Result<bool, RuntimeError> 与同签名的 RuntimeEngine::invalidate_dns_host_type；加性 FFI 方法 runtime.invalidate_dns_host_type，严格参数 {runtime, host, record_type}，能力数组 full_v2.dns_cache_type_invalidation_methods = ["runtime.invalidate_dns_host_type"]；加性认证控制 POST /v1/dns-cache/invalidate-type，严格 {host, record_type} JSON。不新增 YAML 键、依赖、缓存、CLI 子命令、C ABI 符号、控制令牌、后台任务或 TTL/容量设置。

有限更新（2026-12-25）：[ADR-0061](0061-explicit-expired-dns-cache-purge.md) 新增经 Rust、FFI 与控制暴露的独立仅过期条目回收。它不选择记录类型、不移除存活条目、不推进 epoch，也不改变这些类型级失效契约。

## 背景与约束

每个已发布的 full-v2 generation 可以拥有以规范名称与记录类型为键的有界正向及负向 DNS 缓存。既有 A/AAAA 选择是实际解析器操作，不是新存储模型。嵌入方或本地操作员可能需要在地址变化后只丢弃某主机的某一地址族，同时保留另一族与无关名称。整份清空范围过宽，精确主机失效移除两族，子树失效跨越名称；这些操作均不接受记录类型选择器。既有适配器已有严格请求形状、生命周期顺序与脱敏固定错误，因此这一有界扩展应透传运行时既有操作，而不是新增第二解析器、缓存或策略方言。

## 决策

FullEngine::invalidate_dns_host_type 与 RuntimeEngine::invalidate_dns_host_type 接收主机字符串及精确大写选择器 "A" 或 "AAAA"。运行时先验证选择器，再验证既有非根、可规范化 ASCII 查找主机的无通配标签规则。错误选择器返回固定 INVALID_DNS_RECORD_TYPE，消息为 "DNS cache invalidation record_type must be exactly A or AAAA"；无效主机返回固定 INVALID_DNS_HOST 及既有主机消息。诊断不回显选择器、主机或凭据。两门面上无效输入均优先于后端可用性。旧版配置下有效参数对返回固定 UNSUPPORTED_PROFILE_FEATURE，消息为 "typed DNS cache invalidation requires yone-profile: full-v2"。full-v2 无已发布解析器返回 Ok(false)；存在已发布解析器返回 Ok(true)，即使缓存禁用、存储为空或过期、指定主机不存在或仅另一族被缓存。因此接受调用不证明曾有条目。

成功调用复用现有解析器操作，仅针对该规范精确名称与应答记录类型。它移除仅该族的匹配正向与负向条目；同名的另一族、其他名称和后代保留。每次被接受的调用即使存储为空或缓存禁用也使聚合 invalidations 加一，并使共享缓存 epoch 推进一次。在推进之前启动的任意主机迟到填充在插入时被拒并计入 stale_fills_dropped，但原请求者仍可能收到已计算答案。缓存仍有界，TTL、容量和负缓存策略不变。该方法相对缓存操作同步：不等待或取消在途查询，不发送 DNS 或上游流量，不在运行时修改解析器设置，不改写已返回答案，也不改路由 generation、已发布配置、信任、选择、健康、hosts、策略或客户端统计。它窄于精确主机失效，且不作用于外部上游缓存。这些是未发布加性 API，不是生产监控或通用缓存一致性声明。

FFI 方法 runtime.invalidate_dns_host_type 要求命名 JSON 对象恰好含无符号整数 runtime、字符串 host 和字符串 record_type。缺失、错误类型、位置数组、未知、额外或重复字段返回固定 INVALID_PARAMS / params do not match the method schema。未知或已销毁句柄返回 RUNTIME_NOT_FOUND / no runtime with id {id}。异步适配器使用既有运行句柄生命周期门，再调用同步运行时方法；不跨缓存调用持有门，也不启动已停止或旧版引擎。成功 data 仅为 {"invalidated": bool}，不回显主机、选择器或配置。能力对象新增加性数组 full_v2.dns_cache_type_invalidation_methods，只含 runtime.invalidate_dns_host_type。既有精确、子树、观测及整份清空数组与动作保持不变；core 信息冻结与 C ABI 未变。

认证回环控制动作是 POST /v1/dns-cache/invalidate-type。Bearer 授权先于方法、查询、媒体类型、正文与运行时分发。它仅接受 POST，否则固定 405 METHOD_NOT_ALLOWED 且 Allow: POST；任何查询返回 400 INVALID_REQUEST / dns-cache invalidate-type takes no query。要求内容类型和 application/json 媒体类型，大小写不敏感忽略分号之后参数。缺内容类型报告 a content type is required；其他媒体类型报告 dns-cache invalidate-type requires application/json，均为 415 UNSUPPORTED_MEDIA_TYPE。该路由共用含传输层有界拒绝的 4096 字节动作正文上限，超限为 413 PAYLOAD_TOO_LARGE / request body exceeds the byte limit。正文去除 ASCII 空白后必须以命名 JSON 对象开头并严格解码为仅字符串 host 与 record_type 成员。畸形、缺失、错误类型、重复、额外、未知、位置与截断形状返回 400 INVALID_REQUEST / dns-cache invalidate-type JSON must contain only string host and record_type fields。有效输入即使在引擎停止时仍到达运行时，因此停止或无解析器情况下有效类型请求可返回 {"invalidated": false}。INVALID_DNS_RECORD_TYPE 映射为 400 及固定选择器消息；INVALID_DNS_HOST 映射为 400 及固定主机消息；旧版有效输入映射为 409 UNSUPPORTED_PROFILE_FEATURE 及固定类型不支持消息；其他运行时错误映射为 500 INTERNAL_ERROR / runtime operation failed，不转发内部信息。成功使用标准 no-store 信封，仅 {"ok": true, "data": {"invalidated": bool}}。不回显令牌、主机、选择器、凭据、URL 或端点。既有精确、子树、整份清空、观测路由与 CLI 表面保持不变。

## 备选方案与权衡

在既有通用失效路由上增加可选类型成员会扩大既有严格模式，并使省略容易与双族驱逐或子树行为混淆。独立显式方法与动作名称使请求范围明确并保留旧客户端。接受小写、数字、通配、CNAME 或多类型选择器要么猜测意图，要么扩大到既有 A/AAAA 缓存族选择之外，因此拒绝而不规范化。复用现有解析器调用可共享精确标签匹配、单次 epoch 与既有计数，避免第二套失效机制。这也意味着操作有意计数接受的无操作，且只影响进程内有界缓存；需要更广范围的调用方可明确使用子树失效或整份清空。任意记录类型的通用 FFI 或控制 API 被有意延后。

## 后果、迁移与回滚

现有配置、Rust 调用方和适配器请求保留行为、错误码与序列化。新调用方选择新方法、能力数组或路由并提供 host 与 record_type。无需配置迁移、持久化格式、新 profile 或重启。每次接受类型调用在所属解析器中是一个聚合失效事件，无论移除条目数量、适配器或空状态。回滚加性适配器保留底层 Rust 类型方法与所有旧操作；回滚门面方法只移除这一新选择范围。无需数据迁移。这些契约未发布，不退出 Q0，也不使 Yone 生产就绪。

## 验证与审阅

crates/yone-runtime/tests/runtime_dns.rs 中合成本地双族 DNS 与目标回环对端的 typed_invalidation_evicts_only_the_selected_family_and_preserves_other_entries 证明驱除 A 后重新查询 A 而 AAAA 仍命中，再驱除 AAAA 后仅重新查询 AAAA，并检查计数、单次失效事件、停止无操作、无效优先与脱敏。整个 runtime_dns.rs 套件现为二十八条通过测试。crates/yone-ffi/tests/full_dns_cache.rs 新增 ffi_typed_invalidation_evicts_only_the_selected_family_and_preserves_other_entries 与 invalid_typed_dns_ffi_method_is_strict_sanitized_and_never_starts_a_runtime；该文件现八条通过测试，覆盖按族重取与保留命中、生命周期/重载/重启、畸形和重复参数、旧版无效优先于不支持、无解析器、脱敏与未知句柄。crates/yone-cli/src/control.rs 新增 typed_dns_invalidation_control_is_authenticated_strict_and_tracks_published_generations 与 typed_invalidation_control_legacy_rejects_without_hiding_auth_or_shape_errors；控制模块现二十一条通过测试。真实回环 HTTP 检查授权、方法/查询/媒体/形状与 4096 字节边界、脱敏错误、跨重载与停止的计数、与整份清空及旧路由共享失效计数。控制夹具不填充正向缓存条目，只证适配器接线、双重校验、事件与 generation；实际族驱逐由运行时和 FFI 合成套件证明。host 门面测试覆盖 legacy/full 启动前、运行中和停止时行为与校验优先级。定向格式化、运行时/FFI/CLI 测试与严格 clippy 已通过；工作区完整串行离线验收结果写入进展汇报。这些是本地合成对端检查，不构成真实上游、生产性能、穷尽并发证明或安全审计证据。固定的覆盖率、变异与依赖审计报告未重跑、未改写。
