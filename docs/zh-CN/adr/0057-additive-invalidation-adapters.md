[English](../../en/adr/0057-additive-invalidation-adapters.md) | 简体中文

# ADR-0057：将按主机名选择性 DNS 缓存失效加性接入 FFI 与认证本地控制

- 状态：接受（有限）
- 日期：2026-12-25
- 修订范围：仅修订 [ADR-0056](0056-selective-dns-cache-invalidation-by-host.md) 的适配器暴露边界。既有的精确主机解析器语义，以及 [ADR-0046](0046-embedder-dns-cache-control.md) 与 [ADR-0048](0048-wired-dns-cache-observation-and-control.md) 的聚合缓存观测和整份解析器清空均不变。
- 影响的契约：加性同步 FFI 方法 `runtime.invalidate_dns_host`、加性 `core.capabilities.full_v2.dns_cache_selective_invalidation_methods` 数组，以及加性需认证本地控制路由 `POST /v1/dns-cache/invalidate`。不新增配置键、依赖、缓存、解析算法、协议、线上格式、C ABI 符号或二进制布局、预热、调参操作、CLI 子命令、远程控制或 TLS 监听器。
- 有限更新（2026-12-25）：[ADR-0058](0058-bounded-dns-cache-subtree-invalidation.md) 在解析器/运行时边界新增独立的仅 Rust 域树失效。这些 FFI 与本地控制适配器仍只暴露 ADR-0056 精确主机失效；其能力元数据、模式与响应不变。
- 有限更新（2026-12-25）：[ADR-0059](0059-subtree-invalidation-adapters.md) 新增独立的域树 FFI 方法、能力数组和控制路由。这些精确主机适配器、能力数组、模式与响应不变；两个适配器均不将 `*.host` 重新解释为域树。

- 有限更新（2026-12-25）：[ADR-0060](0060-typed-dns-cache-invalidation-adapters.md) 新增独立的类型级失效 FFI 与控制动作及新能力数组。这些精确主机适配器、模式与响应保持不变。

有限更新（2026-12-25）：[ADR-0061](0061-explicit-expired-dns-cache-purge.md) 新增独立的仅过期回收 FFI 与控制适配器，不放宽这些精确主机失效。其模式、能力数组及响应保持不变。

## 背景与约束

尚未发布的显式 `full-v2` 引擎已经提供按精确查找主机名同步选择性失效（ADR-0056）。FFI 与需认证回环控制服务器已经暴露聚合观测与整份解析器清空，但未暴露这个既有的选择性操作。经这些适配器集成的调用方若只想丢弃一个主机名，要么清掉无关的已缓存名称，要么替换路由代际。

该操作已经由运行时与 `yone-dns` 实现、校验并拥有。在任一适配器中复制缓存键、名称解析或驱逐逻辑都会制造第二套方言和另一个状态所有者。因此适配器只转发既有操作，不新增缓存或校验路径。

## 决定

ADR-0056 记载的 Rust 签名与行为不变。主机名必须为 `yone_dns::Name::parse_host` 接受的非根规范 ASCII 查找名称：可打印 ASCII 标签且不含反斜线，无通配标签，每标签最多 63 字节，完整线上名称最多 255 字节，ASCII 大小写折叠为小写，可选最多一个尾点。被拒名称返回固定不回显的 `INVALID_DNS_HOST` 诊断。旧版有效调用返回 `UNSUPPORTED_PROFILE_FEATURE`；无已发布解析器的有效 full-v2 调用返回 `Ok(false)`；接受的失效返回 `Ok(true)`，即使名称缺席、条目过期，或存储为空或禁用。只驱逐该规范名称的正向与负向条目。共享缓存 epoch 拒绝任一主机的迟到填充，而在失效前已开始的请求者仍可能收到其应答。该操作不等待或取消在途交换、不打开套接字、不发 DNS 或代理流量、不推进路由代际、不改配置、信任、选择、健康或客户端统计、不重置累计计数，也不改写已返回答案。

加性 FFI 方法 `runtime.invalidate_dns_host` 接收严格 JSON 对象 `{"runtime":ID,"host":STRING}`：两个字段均必填，`runtime` 为无符号整数句柄 ID，不允许额外、重复或位置字段。畸形参数返回 `INVALID_PARAMS`，固定消息为 `params do not match the method schema`。缺失、未知或已退役句柄返回 `RUNTIME_NOT_FOUND`。该动作修改解析器自有缓存状态，因此与 start、stop、reload、整份清空、组选择及 destroy 共用句柄生命周期门。它不启动引擎或创建运行时。旧版在运行时门面确认主机名语法有效后，返回 `UNSUPPORTED_PROFILE_FEATURE` 与 `selective DNS cache invalidation requires yone-profile: full-v2`；无效主机名在两后端都返回 `INVALID_DNS_HOST`。成功响应为 `ok:true`，`data` 只含 `{"invalidated":BOOLEAN}`；错误不带 data，固定诊断不回显提交的主机名。加性 `full_v2.dns_cache_selective_invalidation_methods` 数组为 `["runtime.invalidate_dns_host"]`。它声明已接线方法，不表示引擎正在运行、已有发布解析器或缓存条目、失效成功或存在第二缓存。既有 `dns_cache_observation_methods` 与 `dns_cache_control_methods` 保持聚合观测与整份清空的含义。

加性控制路由 `POST /v1/dns-cache/invalidate` 由既有需令牌认证的回环监听器提供。Bearer 认证先于方法、查询、媒体类型、正文形状、主机名校验或引擎分发。路由只接受 POST（否则 HTTP 405 `METHOD_NOT_ALLOWED` 并带 `Allow: POST`），不接受查询，并要求分号前媒体类型按 ASCII 大小写不敏感等于 `application/json` 的 Content-Type；分号参数与既有 JSON 动作路由一样忽略。缺失 Content-Type 返回 415 `UNSUPPORTED_MEDIA_TYPE` 与 `a content type is required`；其他媒体类型返回 415 与 `dns-cache invalidate requires application/json`。传输层执行共享的 4096 字节动作正文字限；超限正文返回 413 `PAYLOAD_TOO_LARGE` 与 `request body exceeds the byte limit`，并在处理器前有界排空。最多 4096 字节且只含一个对象 `{"host":STRING}` 的正文可被接受。ASCII 空白后的首字节必须是 `{`，以排除派生结构体可能接受的位置数组；未知、重复或缺失字段、错误类型、非对象 JSON、无效 UTF-8 与非空白尾随数据返回 400 `INVALID_REQUEST` 与固定消息 `dns-cache invalidate JSON must contain only a string host field`。路由将字符串原样转发给 `RuntimeEngine::invalidate_dns_host`，绝不应用第二套主机名语法。

控制错误投影固定且脱敏。无效运行时主机语法返回 HTTP 400 `INVALID_DNS_HOST` 与运行时固定消息。有效的旧版输入返回 HTTP 409 `UNSUPPORTED_PROFILE_FEATURE` 与 `selective DNS cache invalidation requires yone-profile: full-v2`。意外运行时失败返回 HTTP 500 `INTERNAL_ERROR` 与 `runtime operation failed`，不转发运行时错误文本或输入。有效 full-v2 请求返回 HTTP 200，使用既有 `ok:true`、`Cache-Control: no-store`、既有 JSON 内容类型，且 `data` 恰为 `{"invalidated":BOOLEAN}`。已停止或无解析器的 full-v2 引擎成功返回 `false`；存在已发布解析器则即使没有匹配条目、缓存被禁用或缓存为空也返回 `true`。`true` 或 HTTP 200 均不证明曾有条目、联系过 DNS 或未来查询会成功。响应不回显请求主机名、缓存答案、解析器端点、配置或凭据。该表面仍是明文本地回环控制，不提供 TLS、远程绑定、新认证或新超时策略。

## 替代方案与取舍

保持仅 Rust 失效是安全的，但会让 FFI 与本地控制操作者为单个变化的主机名清空全部缓存名称。公开按主机缓存转储或媒体类型专用 DNS API 被拒绝：既有操作只需要一个名称并返回一次确认，而不是缓存内容。宽松位置数组解码、多个临时字段、其他内容类型、通配符或后缀模式均被拒绝，以保留一个严格形状与一套主机名语法。新增 C ABI 符号没有必要，因为既有 JSON 分发与能力元数据均为加性。在适配器重新实现失效也被拒绝，因为会重复解析器的 epoch 与计数语义。

## 后果、迁移与回滚

既有 FFI 调用方、控制客户端、配置文件、路由与聚合缓存操作均无需改变。调用方可选择采用新方法、元数据与路由。修改性失效与同句柄生命周期操作串行，但并发只读观测可能看到它之前或之后的状态；不新增跨全部观测方的墙钟线性化、持久审计、OS 缓存清除、递归缓存清除或生产监控保证。驱逐可使该名称之后的查询再次询问 DNS，并在交换失败时继承普通失败关闭行为。聚合清空仍针对整份解析器，保持原错误与响应形状。

没有持久状态或配置迁移。只回退适配器会移除 FFI 方法、元数据字段、控制路由及其测试，不改变 ADR-0056 的 Rust API、`yone-dns` 或聚合观测与清空。ADR-0056 历史上的仅 Rust 声明继续描述当时增量；ADR-0057 扩展其暴露。这仍是未发布的早期工作，由本地合成回环测试提供证据。它不退出 Q0、不建立生产就绪、不提供远程控制，也不声称穷尽的并发、侧信道或互操作验证。

## 验证与审阅

`crates/yone-runtime/tests/runtime_dns.rs` 中既有的三条 ADR-0056 用例继续作为运行时操作的驱逐、代际与迟到填充证据；本增量不改运行时或 `yone-dns` 代码。`crates/yone-ffi/tests/full_dns_cache.rs` 现有四个通过的本地合成测试。`ffi_selective_invalidation_evicts_exact_hosts_and_preserves_the_others` 使用带 TTL 约束答案的合成 UDP 解析器与回环 CONNECT 目标，验证按规范名称驱逐一个正向条目而另一个仍命中、缺席名称确认、重新插入、共享失效计数、聚合清空、重载至全新代际计数、停止/重启行为及退役句柄拒绝，且不回显主机名或凭据。`invalid_dns_host_ffi_method_is_strict_sanitized_and_never_starts_a_runtime` 检查旧版与无效输入优先级、无 DNS 配置的 full-v2 引擎返回 `false` 且不发布统计、无效主机名表以固定诊断拒绝且不改状态、严格畸形及重复参数、未知句柄与已停止/销毁句柄。库测试及 `crates/yone-ffi/tests/host_full_v2.rs` 的 FFI 能力期望包含加性数组；定向能力测试和全部四个宿主契约测试通过。

`crates/yone-cli/src/control.rs` 有十七个通过的控制模块测试，含两个新增需认证回环用例。`selective_dns_invalidation_control_is_authenticated_strict_and_tracks_published_generations` 覆盖跨方法的缺失与错误令牌且不回显、停止引擎成功返回 `false`、运行中规范名称成功返回只含布尔值的 `true`、无效主机名诊断且不改状态、错误方法带 `Allow: POST`、拒绝查询、缺失与错误媒体类型、含位置数组的畸形形状、4096/4097 字节边界、聚合清空后选择性失效、重载后第二代计数及停止引擎行为。该控制夹具只计确认次数，本身不插入缓存条目。`selective_invalidation_control_legacy_rejects_without_hiding_auth_or_shape_errors` 检查认证与请求形状错误不会被旧版后端掩盖、畸形主机名优先级以及固定脱敏旧版错误。合成 FFI 用例提供真实正向条目驱逐证据；控制用例提供需认证请求、响应、错误投影与计数证据。这些是本地回环与单元观察，不是真实上游互操作、生产监控或对每种并发调度的证明。本增量不重跑或改写历史依赖、变异与覆盖报告。
