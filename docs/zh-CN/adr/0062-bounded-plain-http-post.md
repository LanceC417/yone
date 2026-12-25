[English](../../en/adr/0062-bounded-plain-http-post.md) | 简体中文

# ADR-0062：有界普通 HTTP POST 请求体转发

**状态：** 接受（有限）
**日期：** 2026-12-25
**受影响契约：** `crates/yone-runtime/src/full/session.rs` 中显式 `yone-profile: full-v2` 的普通 HTTP 转发；`crates/yone-ffi/src/lib.rs` 中加性的 `core.capabilities.full_v2.plain_http_forwarding` 与 `inbound_authentication.protocols` 元数据。

**有限更新（2026-12-25）：** [ADR-0064](0064-bounded-put-and-patch-forwarding.md) 将精确大写 PUT 与 PATCH 纳入同一有界完整缓冲的不透明转发策略；POST、GET/HEAD 和原兼容元数据保留。下方仅 POST 的历史边界描述本增量当时范围；后续 [ADR-0065](0065-bounded-delete-forwarding-and-method-fact.md) 新增有界 DELETE 与第七种方法事实，不改变共享 POST 策略。

有限更新（2026-12-25）：[ADR-0087](0087-bounded-in-port-local-listener-rule.md) 新增独立的 `IN-PORT` 规则条件与基于有界 `PortSet` 的可选 `RouteContext.in_port` 事实。真实运行时 HTTP CONNECT、普通 HTTP 转发与 SOCKS5 会话现向路由提供已接受连接的本地监听端口；离线 explain 缺少该套接字事实并报告 `in_port` 不可用。POST 请求正文、成帧、标头重写、响应处理与线上字节均不变。

有限更新（2026-12-25）：[ADR-0088](0088-bounded-in-ip-cidr-local-listener-rules.md) 新增独立的 `IN-IP-CIDR` 与 `IN-IP-CIDR6` 条件，基于有界 IPv4/IPv6 CIDR 及可选 `RouteContext.in_ip` 事实。真实 HTTP CONNECT、普通 HTTP 与 SOCKS5 会话提供已接受本地监听地址；离线 explain 报告 `in_ip` 不可用并失败关闭。认证、HTTP 方法、转发与线上行为不变。

## 背景与约束

显式 full-v2 运行时此前只转发无请求体的普通 HTTP GET/HEAD，或经 CONNECT 建立的隧道。这排除了常见的有界表单上传，尽管入站认证、主机路由、上游选择、DNS 策略与记账已适用于其 HTTP CONNECT/GET/HEAD 路径。legacy 引擎、named-tcp-v1 的普通 HTTP 测试及冻结的 `core.info` ABI 基线保留各自历史契约。

本增量增加一种完整缓冲的普通 HTTP POST 形式。它不是流式传输、通用 HTTP/1.1 或 RFC 9112 合规声明，也不能从固定分帧推断请求走私抗性或生产吞吐保证。

## 决策

- 只有精确大写方法 `POST` 进入新路径。必须恰有一个 `Content-Length` 头，值为非空 ASCII 十进制数字，数值上限 **65536 字节**。接受前导零及 HTTP 可选空白，转发头采用规范形式。缺少长度返回 411；语法非法返回 400，有界数值解析失败或越界返回 413；有序头解析器拒绝仍为既有畸形请求 400。
- POST 上任何 `Transfer-Encoding` 或 `Expect` 在读取正文前拒绝（分别 501、417）。不实现分块、压缩传输编码、trailer、100-continue、multipart 解析、压缩、流式或续传上传。GET/HEAD 仍无请求体并保留既有检查；其他方法仍不支持，固定 501 诊断现在也说明可用有界 POST。
- 完整不透明正文用会话既有握手截止时间（10 秒）缓冲，包括随请求头预读的字节。字节不足或超时返回固定 400 `incomplete HTTP request body`；已预读且超过声明长度的字节返回固定 400 `unexpected request bytes after body`。仅在请求目标语法验证后、路由解析/DNS/命名协商或源站拨号前读取。被拒绝或不完整的请求绝不到达上游。
- 普通 HTTP 认证先执行，其已验证用户名仍是 POST 的 `IN-USER` 唯一来源。路由和动作不变。重写请求保留端到端头，移除逐跳头和入站 `Proxy-Authorization`，像 GET/HEAD 一样规范绝对形式 `Host`，剥除源站形式 fragment，附加 `Connection: close` 与唯一规范 `Content-Length`。入站或上游凭据都不会作为普通应用数据转发。
- 只有一份重写请求头及随后已验证的不透明正文被写入所选 DIRECT 源站或已认证命名 HTTP CONNECT/SOCKS5 隧道。响应阶段不再转发第二份客户端字节。DIRECT 保留写半关闭与仅响应传输。成功时沿用 DIRECT `bytes_up` 或命名 `proxied`/节点记账，恰按重写请求字节计；成功转发前的失败不增加转发字节。写入失败结果不明确时不重试 POST。
- 加性 FFI 能力发现描述 `plain_http_forwarding`（GET/HEAD/POST、单 Content-Length、65536 字节、不透明正文在路由/拨号前完整缓冲、不支持传输编码、Expect 或流式），并在认证协议中列出 `http_forward_bounded_post`。不新增 FFI 调用、控制路由、CLI 标志、YAML 键、依赖、原生 ABI 符号、后台任务或持久状态。

## 备选方案与权衡

流式分块或任意长度上传需要背压、上传中途上游失败语义、trailer 策略及更广合规；仍不在范围内。把带正文的 GET/HEAD 当成 POST 会静默改变既有契约。全部拒绝正文实现更小，但无法服务有界 POST 用途。每条准入连接最多缓冲 64 KiB 简化顺序性与可测性，明确以拒绝更大上传为代价；这不是资源隔离声明。

## 后果、迁移与回滚

既有客户端无需迁移。此前不支持的精确大写 POST 现在仅通过分帧和大小规则且路由请求成功时才成功；没有静默放宽 legacy 拒绝。该变更加性，可在运行时与元数据中回退，无需数据迁移。不改变持久缓存、选择或配置格式。不交付 TLS 入站、透明代理、HTTP/2、分块上传、任意方法、UDP/TUN、生产限速或远程管理。

## 验证与审阅

`crates/yone-runtime/tests/full_plain_post.rs` 新增五个通过的合成回环测试：DIRECT 不透明二进制正文、绝对/源站目标及至 65536 字节的精确正文/头/记账；分段缓冲、无提前拨号与提前 EOF；经已认证命名 HTTP CONNECT 上游且不泄露入站凭据；拨号前固定的畸形/过大/Expect/TE/重复长度错误；以及仅用已验证入站用户名的 `IN-USER` 允许/REJECT。`crates/yone-ffi` 能力快照同步加性元数据。这些仅本地合成对端证据，不是真实远端互操作、负载、模糊测试或穷尽协议安全证明。本增量不重跑或改写历史覆盖、变异和依赖审计报告。
