[English](../../en/adr/0063-http-method-routing-condition.md) | 简体中文

# ADR-0063：显式 full-v2 入站的有界 HTTP-METHOD 规则

- 状态：接受（有限）
- 日期：2026-12-25
- 影响：`crates/yone-core/src/full/rule.rs`、`crates/yone-core/src/full/mod.rs`、`crates/yone-runtime/src/full/session.rs`、`crates/yone-runtime/src/full/context.rs` 以及加性 FFI 能力元数据 `full_v2.http_method_rules`。

**有限更新（2026-12-25）：** [ADR-0064](0064-bounded-put-and-patch-forwarding.md) 新增 `PUT` 与 `PATCH`，将精确事实扩展为六个值。下方三值语义、未知事实检查及原四方法范围均为历史；后续 [ADR-0065](0065-bounded-delete-forwarding-and-method-fact.md) 新增第七种精确事实 `DELETE`，三值语义不变。

有限更新（2026-12-25）：[ADR-0072](0072-bounded-bodyless-options-forwarding.md) 新增 `OPTIONS` 为第八种精确大写规则事实，并仅允许其无请求体普通 HTTP 转发。三值求值、缺失事实和其他界限不变。

有限更新（2026-12-25）：[ADR-0087](0087-bounded-in-port-local-listener-rule.md) 新增独立的 `IN-PORT` 规则条件与基于有界 `PortSet` 的可选 `RouteContext.in_port` 事实。真实运行时 HTTP CONNECT、普通 HTTP 转发与 SOCKS5 会话现向路由提供已接受连接的本地监听端口；离线 explain 缺少该套接字事实并报告 `in_port` 不可用。HTTP 方法、精确方法事实及其三值求值均不变。

- 有限更新（2026-12-25）：[ADR-0088](0088-bounded-in-ip-cidr-local-listener-rules.md) 新增独立的 `IN-IP-CIDR` 与 `IN-IP-CIDR6` 条件，基于有界 IPv4/IPv6 CIDR 及可选 `RouteContext.in_ip` 事实。真实 HTTP CONNECT、普通 HTTP 与 SOCKS5 会话提供已接受本地监听地址；离线 explain 报告 `in_ip` 不可用并失败关闭。认证、HTTP 方法、转发与线上行为不变。

## 背景与约束

显式 `yone-profile: full-v2` 已在同一回环 mixed 监听器上支持 HTTP CONNECT、普通 GET、普通 HEAD 和有界普通 POST（ADR-0062）。规则可匹配域名、地址、端口、网络、入站类型和已验证用户名，但不能匹配外层 HTTP 请求方法。从请求头或隧道正文猜测方法可能被伪造，或窥探必须保持不透明的流。

本次只增加覆盖运行时已识别四种 HTTP 方法的编译期方法条件。它不是 HTTP 解析器扩展、TLS 拦截、请求头分类器、流式传输或新上游协议，也不构成生产就绪声明。不新增依赖、YAML 顶层键、FFI 动作、控制路由、CLI 子命令、统计字段或 C ABI 符号。

## 决策

- 核心导出恰为 `Connect`、`Get`、`Head`、`Post` 的 `HttpMethod`。`as_str` 返回大写 `CONNECT`、`GET`、`HEAD` 或 `POST`。`parse` 和 `HTTP-METHOD` 规则载荷只接受这些精确大写拼写。字段两侧空白沿用原规则分词行为；内部空白、混合大小写、其他方法、空值和额外字段均返回 `INVALID_RULE`，不回显输入。
- `RouteContext` 新增可选 `http_method: Option<HttpMethod>` 及 `with_http_method`。`RuleCondition::HttpMethod(expected)` 在事实相等时为已知真、不同时为已知假、不存在方法事实时为 `Unknown`。既有三值 AND/OR/NOT 短路不变。例如已知真兄弟可确定 OR，而对缺失事实取 NOT 仍未知，不能落入后续规则。
- 真实 HTTP 入站只在认证成功之后，仅从本连接已解析的外层请求方法提供事实。CONNECT 提供 `Connect`；已支持的普通 GET、HEAD 和有界 POST 仅在进入路由时分别提供 `Get`、`Head`、`Post`。小写或不受支持的线上方法在路由前被拒，绝不默认为 GET。`X-HTTP-Method-Override` 等覆盖头不是输入。SOCKS5 不提供 HTTP 方法事实；成功认证的具体请求路由上下文可含已验证用户名（ADR-0045），但不含 `http_method`。
- CONNECT 隧道只按外层 CONNECT 路由。建立后转发不解析内部方法（包括内部 POST）用于路由或计数。新条件不暴露或改变已验证用户名、凭据检查、expected-status 健康探测、DNS 策略或组选择。
- 未知事实按既有路由上下文守卫失败关闭：会话路由遇到可达未知条件产生 `ROUTE_CONTEXT_UNAVAILABLE` 语义并使用既有失败回复，而非 DIRECT。离线双参数 `RuntimeEngine::explain(host, port)` 没有具体已解析请求方法，也不为 HTTP 或 SOCKS5 候选臆测方法。解释走到未知 `HTTP-METHOD` 叶时报告 `reason: ROUTE_CONTEXT_UNAVAILABLE`、`executable: false`、`unavailable_fields: ["http_method"]`。确定的短路或更早的已知真终结规则仍可给出已证明解释。
- FFI 能力只新增描述性对象 `full_v2.http_method_rules`：条件 `HTTP-METHOD`，允许值顺序 `["CONNECT", "GET", "HEAD", "POST"]`，仅精确大写，事实来源 `parsed_outer_inbound_http_request_method`，HTTP 入站存在事实，SOCKS5 和双参数 HTTP 解释缺失事实失败关闭，三值短路，不读覆盖头且不检查隧道正文。不新增或改变 FFI 方法、ABI 布局或 legacy 能力。

## 备选方案和权衡

- 拒绝读取覆盖头或窥探隧道：请求头由客户端控制，隧道正文是不透明上游载荷。
- 拒绝对缺失事实默认 GET，或在否定中默认假：SOCKS5、不受支持的方法和离线解释都不能证明这些值。既有失败关闭上下文报告让不确定性可见。
- 不支持任意扩展方法、WebSocket 升级路由、通过方法规则匹配 CONNECT 目标端口或超出 ADR-0062 的请求体。任意 token 规则会扩大到运行时实际不能转发和验证的方法面。

## 后果、迁移和回滚

不含 `HTTP-METHOD` 的配置保持原路由。新配置可精确大写区分 CONNECT、GET、HEAD、POST，包括与 IN-USER 等已有事实的嵌套组合。已验证的 SOCKS5 身份不会获得 HTTP 动词。对加性 `RuleCondition` 或 `HttpMethod` API 做穷尽匹配的 Rust 源码可能需要新分支；这是源码 API 增加，不是 ABI 变化。回滚条件需移除使用它的配置，否则将作为不受支持规则语法解析失败。不涉及存储状态或数据迁移。这仍属未发布、显式选择的 full-v2 切片，不退出 Q0，也不交付生产 HTTP 一致性。

## 验证和审阅

本修订的定向本地合成回环与离线测试通过：

- `cargo test --offline --locked -p yone-core --test full_v2_rules`：17 通过，包括两个新用例，覆盖四种精确方法事实、事实缺失、三值组合、域名优先级和畸形载荷诊断不回显输入。
- `cargo test --offline --locked -p yone-runtime --test full_plain_post`：7 通过，包括两个新用例：命名 CONNECT 承载透明内部 POST，GET 到达合成命名网关，HEAD/POST 到达本地上游源；伪造请求头及小写/不支持方法从不路由，并由真实 GET 阳性对照。同一套件保留五个有界 POST 用例。
- `cargo test --offline --locked -p yone-runtime --test full_inbound_authentication`：7 通过，包括新用例：已验证 SOCKS5 用户 alice 仅以用户名确定 OR；bob 走到 NOT HTTP-METHOD 时收到失败而非猜测的 DIRECT。
- `cargo test --offline --locked -p yone-runtime --test full_explain_facade`：7 通过，包括新用例：可达谓词报告 `http_method` 不可用，而确定真的 OR 兄弟可证明 DIRECT。
- FFI 能力元数据在生产与两处测试预期镜像：库能力测试 1 通过，`host_full_v2` 4 通过。

完整工作区串行离线门禁记录在本增量进展汇报中。证据只覆盖本地合成对端和离线求值，不是真实上游互操作、生产安全审阅、覆盖率重跑或变异/依赖审计证据。既有固定报告未改。
