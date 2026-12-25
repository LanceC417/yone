[English](../../en/adr/0088-bounded-in-ip-cidr-local-listener-rules.md) | 简体中文

# ADR-0088：按接入本地监听地址匹配的有界 IN-IP-CIDR 与 IN-IP-CIDR6 规则条件

- 状态：接受（有限）
- 日期：2026-12-25
- 受影响契约：显式 `full-v2` 路由规则新增 `IN-IP-CIDR` 与 `IN-IP-CIDR6`；`yone-core` 新增公开 `RouteContext.in_ip`、`RouteContext::with_in_ip`、`RuleCondition::InIpCidr` 与 `RuleCondition::InIpCidr6`；`yone-runtime` 为真实 HTTP CONNECT、普通 HTTP 与 SOCKS5 会话提供已接受 TCP 套接字的本地 IP 地址，并在离线 explain 中报告该事实不可用。旧版路由继续拒绝这两种条件。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。
- 有限更新：补充 [ADR-0045](0045-verified-inbound-identity-rule-context.md)、[ADR-0062](0062-bounded-plain-http-post.md)、[ADR-0063](0063-http-method-routing-condition.md)、[ADR-0064](0064-bounded-put-and-patch-forwarding.md)、[ADR-0065](0065-bounded-delete-forwarding-and-method-fact.md)、[ADR-0072](0072-bounded-bodyless-options-forwarding.md) 与 [ADR-0087](0087-bounded-in-port-local-listener-rule.md) 的路由上下文与转发契约。新增独立的本地监听地址事实，不改变认证、HTTP 方法、请求字节、载荷转发或响应行为。

## 背景与约束

既有 full-v2 地址条件回答不同问题：`IP-CIDR` 与 `IP-CIDR6` 描述目的地址，`SRC-IP-CIDR`、`SRC-IP-CIDR6` 与 `SRC-IP-SUFFIX` 描述客户端远端地址。拥有多个本地地址的主机，或只在特定本地地址接受连接的代理，可能需要按实际接受连接的本地监听地址路由。用目的地址或源地址替代会静默选中错误规则。离线解释没有已接受套接字，不得猜测运行中监听器的地址。本增量仅限于对显式提供或运行时观察到的本地 IP 地址进行两种静态解析的地址族专用条件；不新增接口枚举、套接字查询、DNS 解析、通配语法、UDP/QUIC 或 TUN 行为。

## 决策

显式 `full-v2` 规则可使用 `IN-IP-CIDR,<IPv4 CIDR>,<目标>` 或 `IN-IP-CIDR6,<IPv6 CIDR>,<目标>`，任一叶子也可出现在有界 `AND`、`OR`、`NOT` 表达式内。二者沿用与其他 CIDR 规则相同的有界 `IpNetwork` 类型、CIDR 语法与前缀地址族匹配。`IN-IP-CIDR` 只接受 IPv4 网络，`IN-IP-CIDR6` 只接受 IPv6 网络。畸形值、地址族不符的网络和缺少前缀的输入在配置解析时失败，返回 `INVALID_RULE`、既有从 1 起算的规则索引及固定不回显消息 `IN-IP-CIDR value must be an IPv4 CIDR` 或 `IN-IP-CIDR6 value must be an IPv6 CIDR`；空载荷仍使用通用的不平衡分隔符或空字段诊断。二者均非目的 IP 规则，因此可选 `no-resolve` 修饰符会以 `UNSUPPORTED_RULE_OPTION` 及既有固定消息 `no-resolve is only valid on destination IP rules` 被拒绝。`RuleCondition::InIpCidr(IpNetwork)` 与 `RuleCondition::InIpCidr6(IpNetwork)` 是新公开枚举变体，`kind()` 值分别为 `IN-IP-CIDR` 与 `IN-IP-CIDR6`。旧版解析以 `UNSUPPORTED_RULE` 明确拒绝二者，而非跳过。

`RouteContext` 新增公开 `in_ip: Option<IpAddr>`，在 `RouteContext::new` 中默认 `None`，并提供 `with_in_ip(mut self, ip: IpAddr) -> Self`。使用穷尽公开结构体字面量的既有调用方须补字段。每个 `IpAddr` 值（包括未指定地址）都是合法显式事实；不新增上下文校验拒绝。求值为独立的三值逻辑：`Some(actual)` 当且仅当所选 CIDR 包含该地址时为真，`None` 为未知。地址族边界沿用既有 IP 规则：IPv4 条件绝不匹配 IPv6 值，IPv6 条件绝不匹配 IPv4 值，IPv4 映射的 IPv6 字面量仍属 IPv6。顶层内核决策只选择最终条件为真的规则；未知叶子会被跳过，并可能到达后续规则或无匹配规则。嵌套逻辑运算符传播未知的方式与其他上下文事实相同，因此已知为假的 AND 分支或已知为真的 OR 分支仍会短路。条件仅检查所提供的本地地址：目的主机、已解析目的地址、源地址、端口与入站协议从不替代它。

在真实运行时会话中，`handle_session` 在读取协议字节前读取已接受客户端套接字的本地地址，并通过 `SessionRoute`、`RouteQuery` 与 `resolve_http_route` 将其可选 IP 地址与本地端口一起携带。路由上下文构造器仅在本地地址可用时加入 `with_in_ip`。HTTP CONNECT、普通明文 HTTP 转发与 SOCKS5 均使用该已接受本地地址；配置的绑定设置、目的地址、已解析地址、对端源地址和 URL 派生值从不填入它。若无法观察本地地址，该事实保持缺失，运行时路由解析在需要未解析的 IN-IP-CIDR 或 IN-IP-CIDR6 规则时失败关闭。运行时上下文求值器镜像内核求值，并将缺失事实命名为 `in_ip`；因此 `first_context_gap` 通过既有错误报告从 1 起算的规则索引与 `ROUTE_CONTEXT_UNAVAILABLE`。与其他事实一样，使未知条件被短路的确定为假分支不会被过度拒绝。

离线 `FullEngine::explain` 构造不含套接字的路由上下文，不提供 `in_ip`。若解释在到达确定为真的终止规则前遇到 IN-IP-CIDR 或 IN-IP-CIDR6 规则，则返回 `executable: false`、原因 `ROUTE_CONTEXT_UNAVAILABLE`、`unavailable_fields: ["in_ip"]` 及既有 `context_rule_index`；不执行 DNS 查询、拨号或探测，也绝不从运行中引擎、配置或目的主机借用地址。不新增解释请求字段、CLI 选项、控制端点、FFI 元数据/动作/模式或 ABI 符号。显式嵌入方可调用 `RouteContext::with_in_ip` 与 `decide_context`；该 API 信任所提供事实，不检查套接字。其他路由条件、目的规划、组选择、认证与 HTTP 语义均不变。这只是有界 TCP 已接受监听器地址事实，不是 UDP、QUIC、TUN、接口枚举、多监听器发现或系统级套接字归属。

## 备选与权衡

重载 `IP-CIDR`、`IP-CIDR6`、`SRC-IP-CIDR` 或 `SRC-IP-CIDR6` 被否决，因为这些事实描述不同端点，且既有配置依赖其含义。从目的地址、已配置绑定地址、URL、代理组或运行时状态推断本地地址被否决，因为会捏造路由事实。在离线 explain 中将该事实视为始终已知被否决，因为那里不存在已接受连接。新增通配符、CIDR 列表或统一双栈条件被否决，改用既有按地址族区分的有限 `IpNetwork` 语法。在本地事实上接受 `no-resolve` 被否决，因为它在这里没有含义。UDP/TUN 事实、接口名、动态模板或 FFI 参数被推迟到本切片之外；嵌入方仍可显式提供 `with_in_ip`，无需扩大运行时表面。

## 后果、迁移与回滚

不使用 `IN-IP-CIDR` 或 `IN-IP-CIDR6` 的配置保持先前决策与线上行为。真实运行时会话获得一个由其已经接受的套接字派生的可选上下文事实；忽略它的规则不受影响。使用穷尽 `RuleCondition` 匹配的下游 Rust 代码须处理 `InIpCidr` 与 `InIpCidr6`，穷尽 `RouteContext` 结构体字面量须提供 `in_ip`。离线 explain 对这些条件刻意保守：真实会话中成功的规则，在无套接字解释时可能报告不可用。删除这些规则即可恢复先前行为，无需对端改变、持久化或数据迁移。不引入秘密、新持久化状态或新日志字段。证据仅限于合成回环监听器与本地回显/源站对端；不是生产多地址部署、UDP/TUN 证据或安全审计。

## 验证与复核

`crates/yone-core/tests/full_v2_rules.rs` 的三项新用例使该套件由二十二个增至二十五个通过测试。`in_ip_cidr_matches_only_the_local_listener_fact_and_keeps_axes_separate` 检查缺失事实跳过、IPv4 与 IPv6 前缀边界、IPv4 全匹配行为、包含 IPv4 映射 IPv6 字面量的地址族隔离、显式 `with_in_ip`，以及与可能形似规则值的源地址、端口和入站协议相互独立。`in_ip_cidr_participates_in_three_valued_logical_rules` 在本地地址缺失、匹配与不匹配时检验 OR、AND 与 NOT。`in_ip_cidr_rejects_malformed_values_families_and_no_resolve_options` 检查畸形及地址族不符 CIDR 与被拒绝 `no-resolve` 选项的固定不回显诊断。既有上下文校验测试也接受显式未指定本地 IPv4 地址。`crates/yone-core/tests/qf06_policy.rs` 中既有旧版不支持条件断言把两种条件都加入明确拒绝列表；该套件保持十九个通过测试。`crates/yone-runtime/tests/full_engine.rs` 的一项新运行时集成用例 `in_ip_cidr_routes_real_sessions_by_bound_listener_address_and_offline_explain_fails_closed` 使该套件由十个增至十一个通过测试。它令引擎在合成回环监听器上启动，证明相邻地址的 REJECT 规则不会触发，并将真实 HTTP CONNECT、SOCKS5 与普通 HTTP 转发经本地 `/8` DIRECT 规则路由至本地合成回显/源站对端；同一引擎的离线 explain 报告 `in_ip` 不可用及上下文规则索引 1，且无副作用。这些仅是合成回环观测。

在最终文档状态上，完整串行离线验收通过 `cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check`。工作区测试日志记录 107 条测试结果行、798 个通过、0 失败、0 忽略与 0 个 measured，包括 `crates/yone-core/tests/full_v2_rules.rs` 的 25 个通过测试、`crates/yone-core/tests/qf06_policy.rs` 的 19 个与 `crates/yone-runtime/tests/full_engine.rs` 的 11 个。文档门禁配对 101 份双语文档、202 个显式语言切换、每对 784 个稳定 ID、1,583 个本地链接与 1,208 条仓库路径，并检查 48 条根文件引用、1,484 个标题、1,190 个表格行、20 个 Mermaid 图、30 个公开文本文件及其他结构项。这些只是结构检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写。

English: [English](../../en/adr/0088-bounded-in-ip-cidr-local-listener-rules.md) | [简体中文](../../zh-CN/adr/0088-bounded-in-ip-cidr-local-listener-rules.md)
