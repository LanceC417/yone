[English](../../en/adr/0064-bounded-put-and-patch-forwarding.md) | 简体中文

# ADR-0064：有界普通 HTTP PUT/PATCH 转发与精确方法事实

**状态：** 接受（有限）
**日期：** 2026-12-25
**受影响契约：** `crates/yone-runtime/src/full/session.rs` 与 `crates/yone-core/src/full/rule.rs` 中显式 `yone-profile: full-v2` 普通 HTTP 转发和路由；`crates/yone-ffi/src/lib.rs` 中描述性的 `core.capabilities.full_v2.http_method_rules`、`plain_http_forwarding` 与 `inbound_authentication.protocols` 元数据。

**有限更新（2026-12-25）：** [ADR-0065](0065-bounded-delete-forwarding-and-method-fact.md) 将有界写入方法增至精确大写 `DELETE`，将 `HTTP-METHOD` 增至七个精确事实，修订不支持方法与畸形规则的固定诊断，并扩展描述性 FFI 元数据。下文六方法范围与测试计数描述本 ADR 原始增量，其余既有交付行为不变。

有限更新（2026-12-25）：[ADR-0072](0072-bounded-bodyless-options-forwarding.md) 后续新增独立的 OPTIONS 精确事实，仅走无请求体转发。PUT/PATCH 仍走有界不透明正文路径，原方法界限仍作为历史记录成立。

有限更新（2026-12-25）：[ADR-0087](0087-bounded-in-port-local-listener-rule.md) 新增独立的 `IN-PORT` 规则条件与基于有界 `PortSet` 的可选 `RouteContext.in_port` 事实。真实运行时 HTTP CONNECT、普通 HTTP 转发与 SOCKS5 会话现向路由提供已接受连接的本地监听端口；离线 explain 缺少该套接字事实并报告 `in_port` 不可用。PUT/PATCH 正文、成帧、方法事实与线上字节均不变。

- 有限更新（2026-12-25）：[ADR-0088](0088-bounded-in-ip-cidr-local-listener-rules.md) 新增独立的 `IN-IP-CIDR` 与 `IN-IP-CIDR6` 条件，基于有界 IPv4/IPv6 CIDR 及可选 `RouteContext.in_ip` 事实。真实 HTTP CONNECT、普通 HTTP 与 SOCKS5 会话提供已接受本地监听地址；离线 explain 报告 `in_ip` 不可用并失败关闭。认证、HTTP 方法、转发与线上行为不变。

## 背景与约束

ADR-0062 只增加完整缓冲的普通 HTTP POST 形式。ADR-0063 把已解析外层 HTTP 请求方法作为编译期规则事实，当时只覆盖已支持的四种方法。既有有界不透明转发路径已提供认证、路由、上游选择、DNS 策略、标头重写与记账，不检查实体语义。本次有限扩展将精确大写 PUT 与 PATCH 纳入同一普通转发形式，并为 `HTTP-METHOD` 增加这两个精确事实。

这不是通用 HTTP/1.1 或 RFC 合规声明、流式上传路径，也不承诺上游 CRUD 语义。特别地，不能仅因 HTTP 称 PUT 幂等就在写入结果不明确时重试。GET 与 HEAD 仍无正文；DELETE、OPTIONS、TRACE 及任意扩展方法仍不支持。不新增依赖、YAML 键、FFI 动作、控制路由、CLI 子命令、原生 ABI 符号或后台任务。

## 决策

- `HttpMethod` 新增 `Put` 和 `Patch`；`as_str` 返回精确大写 `PUT` 与 `PATCH`。`parse` 和规则载荷只接受六个大写值 `CONNECT`、`GET`、`HEAD`、`POST`、`PUT`、`PATCH`。其他拼写或额外字段仍返回 `INVALID_RULE`，固定诊断为 `HTTP-METHOD value must be exactly CONNECT, GET, HEAD, POST, PUT or PATCH`，不回显输入。既有三值短路求值不变。
- 真实 HTTP 会话只在入站认证成功后、仅根据本连接已解析外层请求方法提供事实。到达路由的普通 PUT/PATCH 分别提供 `Put`/`Patch`。忽略覆盖请求头，小写或混合大小写线上方法在路由前仍以固定 501 拒绝；SOCKS5 与双参数离线 `explain` 没有方法事实。可达否定或合取中的未知事实失败关闭；已确定真的 OR 兄弟仍可决定规则。CONNECT 隧道保持不透明，内部 PUT/PATCH 载荷同样不检查。
- 普通 HTTP 处理器接受精确大写 POST、PUT、PATCH 作为有界写入方法。每种都要求恰好一个非空 ASCII 十进制 `Content-Length`，数值最多 **65536 字节**；接受前导零和两侧 HTTP 可选空白，转发采用规范长度。缺少长度返回 411 和方法特定的固定诊断；语法畸形或重复分帧在读取正文前沿用既有 400。数值溢出或超过 65536 返回 413；`Transfer-Encoding` 返回 501，`Expect` 返回 417，均在读取正文前。分块上传、trailer、`100-continue`、流式、解压、multipart 解析和通用 trailer 仍不支持。
- 完整不透明正文按既有会话握手期限缓冲，时机在目标语法验证之后、路由/DNS/命名上游协商/源站拨号之前。字节不足或超时返回固定 400 `incomplete HTTP request body`；超过声明长度返回固定 400 `unexpected request bytes after body`。入站认证仍先执行，仅已验证用户名提供 `IN-USER`。仅一份重写头及一份已验证正文写入所选 DIRECT 或已认证命名路径，不转发第二份客户端副本，也不重试结果不明确的写入。标头净化、写半关闭、仅响应传输及 DIRECT 或命名的精确字节记账与 POST 共用。
- 不支持的方法返回固定 501 `only CONNECT, plain GET/HEAD and bounded POST/PUT/PATCH are supported`。既有功能规则和动作原样适用于 PUT/PATCH，不意味着事务语义或资源存在性。上游响应按与 POST 相同的有界转发行为传递。
- FFI 能力仍为描述性加性元数据。`http_method_rules.allowed_values` 列出全部六个精确方法。`plain_http_forwarding.methods` 列出 `GET`、`HEAD`、`POST`、`PUT`、`PATCH`；`bounded_write_methods` 为 `["POST", "PUT", "PATCH"]`，`bounded_write_body` 记录共享的单 Content-Length、65536 字节、不透明、完整缓冲、无传输编码、无 Expect、无流式策略。较早的 `post` 策略对象保留同样形状以维持元数据兼容。`inbound_authentication.protocols` 保留 `http_forward_bounded_post`，并加性列出描述性的 `http_forward_bounded_put`、`http_forward_bounded_patch`；实际 FFI 动作、ABI 和认证规则不变。

## 备选方案和权衡

只扩展 `HTTP-METHOD` 而不让 PUT/PATCH 进入实际已测试的普通请求路径，会造成不完整的路由表面，因此拒绝。把任意 token 当方法或转发任意正文需要超出本有界切片的更广分帧、语义与安全证据。自动重试 PUT 被拒绝，因为运行时不能证明源站幂等性。保留既有 `post` 元数据字段并另加共享的 `bounded_write_body` 描述，避免静默改变已发布能力形状；代价是描述性 JSON 中有意保留兼容别名。

## 后果、迁移与回滚

既有 GET、HEAD、CONNECT 与 POST 行为无需迁移；以前不支持的精确大写 PUT/PATCH 现在仅在认证、分帧、大小和路由均成功时成功。畸形、过大或不支持请求在源站拨号前失败。对 `HttpMethod` 做穷尽匹配的 Rust 源码可能需要新分支，是源码层面的加性 API 变更，不是 ABI 变化。使用 `HTTP-METHOD,PUT` 或 `HTTP-METHOD,PATCH` 的配置回滚时需同时移除这些规则或换回旧运行时，否则解析返回 `INVALID_RULE`。不改变持久状态或缓存格式。这仍是未发布、显式选择的 full-v2 切片，不交付通用上传、幂等事务、HTTP/2、TLS 拦截、UDP/TUN 或生产就绪。

## 验证和审阅

本修订定向本地合成回环和离线检查通过：`yone-core` 的 `full_v2_rules` 18 个测试通过，包括独立 PUT/PATCH 事实及精确畸形载荷拒绝；运行时 `full_plain_post` 11 个测试通过，覆盖 DIRECT 与已认证命名的 PUT/PATCH、最大尺寸不透明正文、拨号前分帧拒绝、真实方法规则和防伪造/大小写，同时保留 POST 回归；`full_inbound_authentication` 8 个测试通过，增加 SOCKS5 对 PUT 与 PATCH 的不确定性；`full_explain_facade` 7 个测试通过，包含不可用的 PUT/PATCH 谓词。FFI 库能力检查 1 个、`host_full_v2` 4 个通过，元数据镜像一致。完整串行离线工作区门禁记录在本增量进展汇报中。测试仅本地合成对端证据，不是真实上游 CRUD 行为、生产负载/安全证明、覆盖率重跑或变异/审计证据。既有固定报告未改。
