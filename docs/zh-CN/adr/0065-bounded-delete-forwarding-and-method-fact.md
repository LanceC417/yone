[English](../../en/adr/0065-bounded-delete-forwarding-and-method-fact.md) | 简体中文

# ADR-0065：有界普通 HTTP DELETE 转发与第七种精确方法事实

**状态：** 接受（有限）
**日期：** 2026-12-25
**受影响契约：** `crates/yone-runtime/src/full/session.rs` 与 `crates/yone-core/src/full/rule.rs` 中显式 `yone-profile: full-v2` 普通 HTTP 转发和路由；`crates/yone-ffi/src/lib.rs` 中描述性的 `core.capabilities.full_v2.http_method_rules`、`plain_http_forwarding` 与 `inbound_authentication.protocols` 元数据。

有限更新（2026-12-25）：[ADR-0072](0072-bounded-bodyless-options-forwarding.md) 新增 OPTIONS 为独立的第八种方法事实，仅走无请求体转发。DELETE、其四种带帧写方法同伴和原七方法增量仍为不变的历史界限。

有限更新（2026-12-25）：[ADR-0087](0087-bounded-in-port-local-listener-rule.md) 新增独立的 `IN-PORT` 规则条件与基于有界 `PortSet` 的可选 `RouteContext.in_port` 事实。真实运行时 HTTP CONNECT、普通 HTTP 转发与 SOCKS5 会话现向路由提供已接受连接的本地监听端口；离线 explain 缺少该套接字事实并报告 `in_port` 不可用。DELETE 转发、四种有界写入方法、方法事实与线上字节均不变。

- 有限更新（2026-12-25）：[ADR-0088](0088-bounded-in-ip-cidr-local-listener-rules.md) 新增独立的 `IN-IP-CIDR` 与 `IN-IP-CIDR6` 条件，基于有界 IPv4/IPv6 CIDR 及可选 `RouteContext.in_ip` 事实。真实 HTTP CONNECT、普通 HTTP 与 SOCKS5 会话提供已接受本地监听地址；离线 explain 报告 `in_ip` 不可用并失败关闭。认证、HTTP 方法、转发与线上行为不变。

## 背景与约束

ADR-0064 将有界缓冲的普通 HTTP 转发形式扩展到 PUT 与 PATCH，并公开六种精确 `HTTP-METHOD` 值。该处理器已经在各写入方法间共享认证、路由、分帧检查、标头净化、DIRECT 或已认证命名路径转发及字节记账。本次有限增量把精确大写 DELETE 增为第四种有界写入方法和第七种精确方法事实，不新增解析器、重试策略或传输。

这是对不透明请求的转发决策，不代表 REST 语义、源站资源删除、幂等性或通用 HTTP/1.1 合规。运行时不会在 DELETE 结果不明确时重试，也不检查实体正文。OPTIONS、TRACE 和任意扩展方法仍不支持，流式上传、传输编码、trailer、`Expect`/`100-continue`、解压和 multipart 解析也不支持。GET 与 HEAD 仍无正文。不新增依赖、YAML 键、FFI 动作、控制路由、CLI 子命令、原生 ABI 符号、后台任务或持久化格式。

## 决策

- `HttpMethod` 新增 `Delete`；`as_str` 返回精确大写 `DELETE`。`parse` 和 `HTTP-METHOD` 规则载荷只接受七个大写值 `CONNECT`、`GET`、`HEAD`、`POST`、`PUT`、`PATCH`、`DELETE`。小写、混合大小写、直接调用 `parse` 时两侧有空白的值、其他 token 和规则额外字段均无效；畸形规则返回 `INVALID_RULE`，固定诊断为 `HTTP-METHOD value must be exactly CONNECT, GET, HEAD, POST, PUT, PATCH or DELETE`，绝不回显载荷。既有三值短路求值不变。
- 真实 HTTP 会话只在入站认证成功后、仅根据本连接已解析外层请求方法提供方法事实。到达路由的普通 DELETE 提供 `Delete`。忽略 `X-HTTP-Method-Override` 等覆盖标头；小写或混合大小写线上 token 在路由前以固定 501 拒绝。SOCKS5 与双参数离线 `explain` 都没有 HTTP 方法事实。可达否定或合取中的未知事实失败关闭；已经确定真的 OR 兄弟仍可决定规则。CONNECT 隧道保持不透明，内部 DELETE 或其他载荷字节不提供路由事实。
- 普通 HTTP 处理器接受精确大写 POST、PUT、PATCH、DELETE 作为有界写入方法。DELETE 要求恰好一个非空 ASCII 十进制 `Content-Length`，数值最多 **65536 字节**；接受前导零和两侧 HTTP 可选空白，转发长度规范化。缺少长度返回 411，固定诊断 `plain HTTP DELETE requires exactly one Content-Length`；语法畸形或重复分帧在读取正文前用既有固定 400 拒绝。数值溢出或超过 65536 返回 413，固定诊断 `plain HTTP DELETE body exceeds the 65536-byte limit`。`Transfer-Encoding` 返回 501，`Expect` 返回 417，均在读取正文前。分块上传、trailer、`100-continue`、流式、解压与 multipart 解析仍不支持。
- 完整不透明正文在请求目标语法验证后、路由解析/DNS/命名上游协商/源站拨号前，按既有会话握手期限缓冲。字节不足或超时返回固定 400 `incomplete HTTP request body`；超出声明返回固定 400 `unexpected request bytes after body`。入站认证仍先执行，仅已验证的凭据用户名提供 `IN-USER`。恰好一份重写头和一份已验证正文进入所选 DIRECT 或已认证命名路径，不转发第二份客户端副本，也不重试结果不明确的写入。标头净化、写半关闭、仅响应传输、DIRECT 或命名精确字节记账及有界响应转发均与 POST/PUT/PATCH 共用；DELETE 不要求空正文或特定响应状态。
- 其他方法返回固定 501 `only CONNECT, plain GET/HEAD and bounded POST/PUT/PATCH/DELETE are supported`。既有功能规则和动作原样适用；命中 `HTTP-METHOD,DELETE` 本身不删除资源、不保证源站能力，也不改变上游响应。GET、HEAD 与 CONNECT 行为不变。
- FFI 能力仍为描述性加性元数据。`http_method_rules.allowed_values` 列出全部七个精确方法。`plain_http_forwarding.methods` 列出 `GET`、`HEAD`、`POST`、`PUT`、`PATCH`、`DELETE`；`bounded_write_methods` 为 `["POST", "PUT", "PATCH", "DELETE"]`，`bounded_write_body` 保持共享的单 Content-Length、65536 字节、不透明、完整缓冲、无传输编码、无 Expect、无流式策略。较早的 `post` 别名保持同样形状。`inbound_authentication.protocols` 保留较早条目并加性列出描述性的 `http_forward_bounded_delete`；实际 FFI 动作、ABI 和认证规则不变。

## 备选方案和权衡

只在路由枚举增加 `Delete` 而让线上方法继续返回 501，会使已声明的方法事实没有实际可测的普通请求路径。单设 DELETE 无正文路径被拒绝，因为这会复制分帧与诊断逻辑，并无谓地禁止较大的不透明 DELETE 正文；共享有界写路径已在拨号前拒绝超限和畸形输入。接纳任意扩展方法或从载荷字节猜测方法被拒绝，因为表面无界且破坏隧道不透明性。自动重试被拒绝，因为运行时不能建立幂等性。保留较早元数据键可避免静默改变形状，代价是有意保留描述性兼容别名。

## 后果、迁移与回滚

既有 GET、HEAD、CONNECT、POST、PUT 与 PATCH 行为无需迁移。以前被拒绝的精确大写 DELETE 现在仅在认证、分帧、大小、不透明缓冲和路由均成功时成功；畸形、超限或不支持的形式在源站拨号前失败。对 `HttpMethod` 做穷尽匹配的 Rust 源码可能需要 `Delete` 分支，这是源码层面的加性 API 变更，不是 ABI 变化。使用 `HTTP-METHOD,DELETE` 的配置回滚时需同时移除这些规则或换回较早运行时，否则解析返回 `INVALID_RULE`。没有持久状态或缓存格式迁移。这仍是未发布、显式选择的 full-v2 切片，不交付源站 CRUD 行为、通用 HTTP 合规、HTTP/2、TLS 拦截、UDP/TUN 或生产就绪。

## 验证和审阅

本修订定向本地合成回环和离线检查通过：`yone-core` 的 `full_v2_rules` 19 个测试通过，包含 `delete_is_a_distinct_exact_http_method_fact_and_fails_closed_without_it`；运行时 `full_plain_post` 12 个测试通过，包含 `delete_forwards_bounded_opaque_bodies_directly_and_through_authenticated_upstream_with_exact_rules_and_accounting`，并覆盖 DELETE 特定分帧和防伪造/大小写用例，同时保留 PUT/PATCH 回归；`full_inbound_authentication` 8 个测试通过，新增一个已验证的 SOCKS5 身份，其唯一放行规则要求 NOT DELETE，因此对缺失事实失败关闭；`full_explain_facade` 7 个测试通过，包含不可用的 POST/PUT/PATCH/DELETE 谓词。FFI 库能力检查 1 个、`host_full_v2` 4 个通过，元数据镜像一致。完整串行离线工作区门禁记录在本增量进展汇报中。测试仅本地合成对端证据，不是源站删除、生产 CRUD/负载/安全证明、覆盖率重跑或变异/审计证据。既有固定报告未改。
