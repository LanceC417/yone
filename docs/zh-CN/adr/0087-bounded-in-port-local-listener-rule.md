[English](../../en/adr/0087-bounded-in-port-local-listener-rule.md) | 简体中文

# ADR-0087：按接入本地监听端口匹配的有界 IN-PORT 规则条件

- 状态：接受（有限）
- 日期：2026-12-25
- 受影响契约：显式 `full-v2` 路由规则新增 `IN-PORT` 条件；`yone-core` 新增公开 `RouteContext.in_port`、`RouteContext::with_in_port`、`RuleCondition::InPort` 与有界上下文校验；`yone-runtime` 为真实 HTTP CONNECT、普通 HTTP 与 SOCKS5 会话提供已接受 TCP 套接字的本地监听端口，并在离线 explain 中报告该事实不可用。旧版路由继续拒绝该条件。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。
- 有限更新：补充 [ADR-0045](0045-verified-inbound-identity-rule-context.md)、[ADR-0062](0062-bounded-plain-http-post.md)、[ADR-0063](0063-http-method-routing-condition.md)、[ADR-0064](0064-bounded-put-and-patch-forwarding.md)、[ADR-0065](0065-bounded-delete-forwarding-and-method-fact.md) 与 [ADR-0072](0072-bounded-bodyless-options-forwarding.md) 的路由上下文与转发契约。新增独立的本地监听端口事实，不改变认证、HTTP 方法、请求字节、载荷转发或响应行为。

- 有限更新（2026-12-25）：[ADR-0088](0088-bounded-in-ip-cidr-local-listener-rules.md) 新增独立的 `IN-IP-CIDR` 与 `IN-IP-CIDR6` 条件，基于有界 IPv4/IPv6 CIDR 及可选 `RouteContext.in_ip` 事实。真实 HTTP CONNECT、普通 HTTP 与 SOCKS5 会话提供已接受本地监听地址；离线 explain 报告 `in_ip` 不可用并失败关闭。认证、HTTP 方法、转发与线上行为不变。

## 背景与约束

既有 full-v2 端口条件回答不同问题：`DST-PORT` 匹配请求的目的端口，`SRC-PORT` 匹配客户端远端源端口。在同一本地端口上接受 HTTP CONNECT、普通 HTTP 转发与 SOCKS5 的监听器，需要按接受连接的本地监听端口路由。用目的端口或源端口替代会静默选中错误规则。离线解释没有已接受套接字，不得猜测运行中监听器的端口。本增量仅限于对显式提供或运行时观察到的本地端口进行静态解析的条件；不新增端口发现、套接字查询、通配语法、UDP/QUIC 或 TUN 行为。

## 决策

显式 `full-v2` 规则可使用 `IN-PORT,<端口集合>,<目标>`，同一叶子也可出现在有界 `AND`、`OR`、`NOT` 表达式内。值沿用与 `SRC-PORT`、`DST-PORT` 相同的有界 `PortSet` 语法与限制：1 至 65535 的十进制端口号及递增范围，以 `/` 分隔。畸形值在配置解析时失败，返回 `INVALID_RULE`、既有规则索引及固定不回显消息 `IN-PORT value must be port numbers or ascending ranges separated by /`；空字段仍使用通用的不平衡分隔符或空字段诊断。`RuleCondition::InPort(PortSet)` 是新公开枚举变体，`kind()` 为 `IN-PORT`。旧版解析以 `UNSUPPORTED_RULE` 明确拒绝 `IN-PORT`，而非跳过。

`RouteContext` 新增公开 `in_port: Option<u16>`，在 `RouteContext::new` 中默认 `None`，并提供 `with_in_port(mut self, port: u16) -> Self`。使用穷尽公开结构体字面量的既有调用方须补字段。显式提供 `Some(0)` 会被上下文校验以 `INVALID_CONTEXT` 及固定消息 `in_port must be between 1 and 65535` 拒绝；其余任意 `u16` 都是合法显式事实。求值为独立的三值逻辑：`Some(actual)` 当且仅当解析集合包含该端口时为真，`None` 为未知。顶层内核决策只选择最终条件为真的规则；未知叶子会被跳过，并可能到达后续规则或无匹配规则。嵌套逻辑运算符传播未知的方式与其他上下文事实相同，因此已知为假的 AND 分支或已知为真的 OR 分支仍会短路。

在真实运行时会话中，`handle_session` 在读取协议字节前读取已接受客户端套接字的本地地址，并通过 `SessionRoute`、`RouteQuery` 与 `resolve_http_route` 携带其可选端口。路由上下文构造器仅在本地地址可用时加入 `with_in_port`。HTTP CONNECT、普通明文 HTTP 转发与 SOCKS5 均使用该已接受本地端口；目的端口、对端源端口和 URL 派生值从不填入它。若无法观察本地地址，该事实保持缺失，运行时路由解析在需要未解析的 IN-PORT 规则时失败关闭。运行时上下文求值器镜像内核求值，并将缺失事实命名为 `in_port`；因此 `first_context_gap` 通过既有错误报告从 1 起算的规则索引与 `ROUTE_CONTEXT_UNAVAILABLE`。与其他事实一样，使未知条件被短路的确定为假分支不会被过度拒绝。

离线 `FullEngine::explain` 构造不含套接字的路由上下文，不提供 `in_port`。若解释在到达确定为真的终止规则前遇到 IN-PORT 规则，则返回 `executable: false`、原因 `ROUTE_CONTEXT_UNAVAILABLE`、`unavailable_fields: ["in_port"]` 及既有 `context_rule_index`；不执行 DNS 查询、拨号或探测，也绝不借用运行中引擎的端口。不新增解释请求字段、CLI 选项、控制端点、FFI 元数据/动作/模式或 ABI 符号。显式嵌入方可调用 `RouteContext::with_in_port` 与 `decide_context`；该 API 信任所提供事实，不检查套接字。其他路由条件、目的规划、组选择、认证与 HTTP 语义均不变。这只是有界 TCP 已接受监听器事实，不是 UDP、QUIC、TUN、多监听器枚举或系统级套接字归属。

## 备选与权衡

重载 `SRC-PORT` 或 `DST-PORT` 被否决，因为这些事实描述不同套接字，且既有配置依赖其含义。从目的端口、URL、代理组或运行时状态推断本地端口被否决，因为会捏造路由事实。在离线 explain 中将该事实视为始终已知被否决，因为那里不存在已接受连接。接受任意端口表达式或服务名被否决，改用既有有界数值 `PortSet`。UDP/TUN 事实、动态模板或 FFI 参数被推迟到本切片之外；嵌入方仍可显式提供 `with_in_port`，无需扩大运行时表面。

## 后果、迁移与回滚

不使用 `IN-PORT` 的配置保持先前决策与线上行为。真实运行时会话获得一个由其已经接受的套接字派生的可选上下文事实；忽略它的规则不受影响。使用穷尽 `RuleCondition` 匹配的下游 Rust 代码须处理 `InPort`，穷尽 `RouteContext` 结构体字面量须提供 `in_port`。离线 explain 对该条件刻意保守：真实会话中成功的规则，在无套接字解释时可能报告不可用。删除 IN-PORT 规则即可恢复先前行为，无需对端改变、持久化或数据迁移。不引入秘密、新持久化状态或新日志字段。证据仅限于合成回环监听器、本地回显/源站对端与预留临时端口；不是生产监听器部署、UDP/TUN 证据或安全审计。

## 验证与复核

`crates/yone-core/tests/full_v2_rules.rs` 的两项新用例使该套件达到二十二个通过测试。`in_port_matches_only_the_local_listener_fact_and_keeps_axes_separate` 检查缺失事实跳过、含 1 与 65535 的精确与范围边界、与等于规则值的目的端口和源端口相互独立、显式 `with_in_port`、零端口上下文拒绝，以及不回显输入的固定畸形值诊断。`in_port_participates_in_three_valued_logical_rules` 在本地端口缺失、匹配与不匹配时检验 OR、AND 与 NOT。`crates/yone-core/tests/qf06_policy.rs` 中既有旧版不支持条件断言把 `IN-PORT` 加入明确拒绝列表；该套件保持十九个通过测试。`crates/yone-runtime/tests/full_engine.rs` 的一项新运行时集成用例 `in_port_routes_real_sessions_by_bound_listener_and_offline_explain_fails_closed` 使该套件达到十个通过测试。它预留临时回环端口，令引擎绑定该精确端口，证明相邻端口的 REJECT 规则不会触发，并将真实 HTTP CONNECT、SOCKS5 与普通 HTTP 转发经精确端口 DIRECT 规则路由至本地合成回显/源站对端；同一引擎的离线 explain 报告 `in_port` 不可用及上下文规则索引 1，且无副作用。这些仅是合成回环观测。

在最终文档状态上，完整串行离线验收通过 `cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check`。工作区测试日志记录 107 条测试结果行、794 个通过、0 失败、0 忽略与 0 个 measured；文档门禁配对 100 份双语文档、200 个显式语言切换、每对 768 个稳定 ID、1,547 个本地链接与 1,104 条仓库路径，并检查 48 条根文件引用、1,472 个标题、1,188 个表格行、20 个 Mermaid 图、30 个公开文本文件及其他结构项。这些只是结构检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写。 证据仅合成回环。

English: [English](../../en/adr/0087-bounded-in-port-local-listener-rule.md) | [简体中文](../../zh-CN/adr/0087-bounded-in-port-local-listener-rule.md)
