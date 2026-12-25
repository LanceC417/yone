[English](../../en/adr/0072-bounded-bodyless-options-forwarding.md) | 简体中文

# ADR-0072：有界无请求体 OPTIONS 转发与第八种精确 HTTP 方法事实

**状态：** 接受（有限）
**日期：** 2026-12-25
**受影响契约：** `crates/yone-core/src/full/rule.rs` 中显式 full-v2 的 `HttpMethod` 与 `HTTP-METHOD` 规则求值；`crates/yone-runtime/src/full/session.rs` 的普通 HTTP 分派；`crates/yone-ffi/src/lib.rs` 中加性、仅描述性的 `core.capabilities.full_v2` 元数据。不新增 YAML 键、依赖、FFI 动作、控制路由、CLI 子命令或 C ABI 符号。

有限更新（2026-12-25）：[ADR-0087](0087-bounded-in-port-local-listener-rule.md) 新增独立的 `IN-PORT` 规则条件与基于有界 `PortSet` 的可选 `RouteContext.in_port` 事实。真实运行时 HTTP CONNECT、普通 HTTP 转发与 SOCKS5 会话现向路由提供已接受连接的本地监听端口；离线 explain 缺少该套接字事实并报告 `in_port` 不可用。OPTIONS 词表、无请求体转发与线上字节均不变。

- 有限更新（2026-12-25）：[ADR-0088](0088-bounded-in-ip-cidr-local-listener-rules.md) 新增独立的 `IN-IP-CIDR` 与 `IN-IP-CIDR6` 条件，基于有界 IPv4/IPv6 CIDR 及可选 `RouteContext.in_ip` 事实。真实 HTTP CONNECT、普通 HTTP 与 SOCKS5 会话提供已接受本地监听地址；离线 explain 报告 `in_ip` 不可用并失败关闭。认证、HTTP 方法、转发与线上行为不变。

## 背景与约束

ADR-0063 引入精确方法事实，ADR-0064/0065 增加有界 PUT/PATCH/DELETE 转发，留下七种大写方法名和四种带帧正文转发方法。精确大写 `OPTIONS` 明确在该词表之外，不能进入路由或到达源站。标准客户端可以发出普通路径目标的 OPTIONS 请求，而现有普通 HTTP 引擎已经有完备、有界的请求路径，可在有界范围内转发一次无请求体请求。本增量仅补上这一窄能力及其独立路由事实。它不实现通用 HTTP 服务器、星号形式 `OPTIONS *`、自动 Allow/CORS 响应、能力发现或新正文转发路径。

## 决策

- `HttpMethod` 新增独立的 `Options` 变体。其字符串形式和 `parse` 仅接受精确大写 `OPTIONS`，作为 CONNECT、GET、HEAD、POST、PUT、PATCH、DELETE 之后的第八种已知方法。`HTTP-METHOD,OPTIONS,Target` 是合法的精确规则。畸形或大小写不同的选择器（包括 `options`、`Options`、TRACE、任意扩展及解析值中的尾随选择器空白）以固定 `INVALID_RULE` 诊断 `HTTP-METHOD value must be exactly CONNECT, GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS` 拒绝，不回显输入。
- 规则求值仍为三值。已知 OPTIONS 方法只满足其精确谓词，不满足其他方法谓词。在没有已知 HTTP 方法的上下文中，包括 SOCKS5、离线嵌入求值和不提供方法的 HTTP 入站上下文，`HTTP-METHOD` 及其针对 OPTIONS 的否定仍为 Unknown；只有匹配的非方法规则或 MATCH 决定时才会落到 MATCH。运行时仅从已认证普通 HTTP 请求行的真实方法取得事实。覆盖标头、凭据名、路径以及出站隧道内字节都不能提供或改变它。
- 在显式 full-v2 混合监听器上，既有 Basic 认证检查仍先于方法分类、路由和拨号。缺失或无效凭据一律得到原固定 407 响应。认证成功的凭据按 ADR-0045 在该会话中可供 IN-USER 使用；不引入新身份来源，也不转发凭据。
- 仅普通绝对形式或源站形式路径且目标有效的普通 HTTP OPTIONS 才可转发，并且只走 GET 与 HEAD 共用的无请求体分支。`Transfer-Encoding` 必须缺失，`Content-Length` 必须缺失或恰好为 ASCII `0`。缺失内容长度可接受；语法允许的精确零声明留在既有标头路径，不会被当作已缓冲内容。任何非零声明、非精确值或传输编码均在无体分支以 HTTP 501 `Not Implemented` 和固定纯文本详情 `request bodies are not supported on plain HTTP forwarding` 拒绝。无体请求在标头之后附带的字节得到 HTTP 400 `Bad Request` 与 `unexpected request bytes after header`。这些拒绝按既有定义计入 `unsupported` 或 `failed` 会话结果，不解析目标、不写入源站或上游、不转发正文，也不新增分配式上传或流式路径。
- 线上方法名区分大小写。精确大写 OPTIONS 是已知方法；`options` 与 `Options` 仍不受支持，HTTP 501 固定详情为 `only CONNECT, plain GET/HEAD/OPTIONS and bounded POST/PUT/PATCH/DELETE are supported`。真实 GET 携带 OPTIONS 覆盖标头不会被转换。TRACE 和任意方法仍不支持。带声明内容的 OPTIONS 按上述规则拒绝，不会改归带帧写方法。
- 认证和路由解析后，真实 Options 事实与已认证 IN-USER 身份参与普通核心决策，包括 AND/OR/NOT、REJECT 和命名路由。被拒的 OPTIONS 对非 drop REJECT 收到既有 403 响应。获准请求由既有普通 HTTP 代码以真实 OPTIONS 方法、已校验源站形式路径和原始端到端字段重写一次；逐跳字段与 Proxy-Authorization 被移除，绝对形式主机按既有无体方法处理。不存在第二个请求、覆盖方法改写、重试、自动回退 DIRECT 或生成的 Allow/204/207 响应。DIRECT 与命名 HTTP 上游投递及字节统计沿用既有路径。上游响应不透明转发，不据其推导 CORS 策略或按方法路由。不为 OPTIONS 人为赋予幂等性、可缓存性或源站能力保证。
- 既有失败仍显式且类型化：认证按上述为 407；上游拨号或写入失败沿用有界失败路径且不自动重试；中继失败按既有失败结果计数。成功请求沿用同一 DIRECT 或 Proxied 统计，并受既有会话限制与取消约束。不新增统计字段、计数器、后台工作或持久状态。
- FFI 仅改变描述性元数据。`full_v2.http_method_rules.allowed_values` 增加第八项 OPTIONS；`full_v2.plain_http_forwarding.methods` 列出 GET、HEAD、OPTIONS、POST、PUT、PATCH、DELETE；加性字段 `bodyless_forward_methods` 列出 GET、HEAD、OPTIONS。`bounded_write_methods`、`bounded_write_body` 及旧 `post` 别名仍只描述四种带帧 POST/PUT/PATCH/DELETE。`inbound_authentication.protocols` 在既有前向协议标签中增加 `http_forward_options`。这些标签不创建动作或参数、不改变 C ABI，也不供元数据施加策略。无新 CLI 参数、控制路由或运行时配置字段；现有显式 full-v2 YAML 激活该行为。

## 备选方案和权衡

永久把 OPTIONS 排除在词表之外可保持更小的方法面，但仍会让客户端无法经显式 full-v2 使用常规路径形式 OPTIONS，也无法单独路由真实 OPTIONS 事实。把 OPTIONS 当作 GET 或 DELETE 别名不可取，因为真实方法事实、诊断与规则必须保持精确。本有界增量拒绝把 OPTIONS 加入四种带帧写方法：那会暴露新的可能带内容的前向路径，并模糊仅写能力的描述；既有无体分支已能在不缓冲或解释内容的前提下提供有用、保守的转发。实现 OPTIONS * 发现、自动 Allow/CORS、服务器端预检缓存、TRACE 与任意扩展方法属于更大的服务器/产品范围，带有超出普通代理跳数的安全与策略后果，因此不在范围内。

## 后果、迁移和回滚

既有 CONNECT、GET、HEAD、带帧 POST/PUT/PATCH/DELETE 及被拒的其他方法流量保持契约，唯一变化是此前不支持的精确大写 OPTIONS 现被识别；若既有请求依赖这种 OPTIONS 无条件返回 501，行为会按本决策有意改变。公共 Rust `HttpMethod` 枚举新增变体，下游穷尽匹配必须处理 `Options`。枚举完整方法列表的 FFI 元数据消费者应读取扩展后的数组和加性 `bodyless_forward_methods`；读取已知键的宽容消费者不受影响。ABI 布局与版本、YAML 方言迁移、持久状态和后台探测均不变。回滚删去变体、OPTIONS 分支、元数据增量、测试及本契约，无需数据迁移。该增量仅适用于显式 full-v2，不将其提升为生产就绪。

## 验证和审阅

`crates/yone-core/tests/full_v2_rules.rs` 的核心规则测试覆盖第八变体的精确 parse/as_str 行为、固定诊断、其他已知方法保持独立、未提供事实的否定仍为 Unknown，以及无方法上下文。运行时 `crates/yone-runtime/tests/full_plain_post.rs` 新增合成回环测试 `options_forwards_bodyless_requests_by_verified_identity_and_keeps_exact_boundaries`：已认证 Alice 选 DIRECT，Bob 选命名 HTTP 上游；观察重写后的线上请求、不透明空响应及计数；凭据和令牌不会出现在转发的重写请求中；缺失或错误认证保持 407；覆盖标头不能让 GET 取得 OPTIONS 路由；小写或混合大小写方法仍不支持；声明内容或尾随字节在到达目标前被拒。既有 POST 与 DELETE 畸形请求测试也固定真实 OPTIONS 带声明内容在无体分支被拒。FFI 能力自检与宿主契约测试核对元数据副本，不为 OPTIONS 新增 FFI 调用。这些测试仅为本地合成回环证据，不是公共源站互操作、浏览器 CORS 合规、生产 HTTP 网关审计，也不是未完成增量的覆盖率或变异证据。本 ADR 不重写或重跑历史覆盖、变异与依赖审计报告。
