[English](../../en/adr/0017-connection-nominated-hop-by-hop-header-stripping.md) | 简体中文

# ADR-0017：明文 HTTP 转发中剥离 Connection 指定的逐跳头

- 状态：接受
- 日期：2026-12-22
- 受影响契约：明文 HTTP 代理请求解析及拨号到源站前的转发逐跳字段；QF-04、QF-08、QF-09、QF-10；ARC-INV-02 与 ARC-INV-14。

## 背景与约束

明文 HTTP 代理在本地解析客户端请求、应用路由策略并拨号上游后再转发。其早先的固定逐跳过滤器只丢弃 `proxy-connection`、`proxy-authorization`、`connection` 与 `keep-alive`。HTTP/1.1 请求还可以在一个或多个 `Connection` 头中指定连接专用字段。源码审查确认，旧固定名称过滤器会把 `Connection` 指定的自定义字段原样转发到上游源站；本记录不声称对旧码逐例运行验证。转发此类字段会让原本只面向本代理跳的内容越过跳边界。

修正必须在拨号上游前剥离这些被指定的字段，并显式拒绝非法选项，以及指定转发器用于路由或分帧字段的选项。它必须保留已接受请求的既有语义，包括 ADR-0016 的 authority 一致 Host 处理、路径与查询转发、仅支持 GET/HEAD、字节计数以及 C ABI v1 契约。它仍局限于既有明文 HTTP GET/HEAD 转发路径，不新增依赖、`unsafe` 代码、C ABI v1 符号或信封变更，也不改变 FFI 或配置语义。

## 决定

1. `crates/yone-runtime/src/lib.rs` 的 `HttpRequest` 携带归一化、去重的 `connection_options` 列表。解析器读取所有 `Connection` 头，按逗号拆分其值，对每项裁剪空格与水平制表符，将合法名称转为 ASCII 小写，忽略空项，并让每个不同字段名只保留一次。每个非空项必须符合 RFC HTTP token 规则；非法 token、控制字节与非 ASCII 字符均被拒绝。指定 `Host` 或 `Content-Length` 的选项会以大小写不敏感方式被拒绝。
2. 非法选项 token 以及路由或分帧字段指定在请求解析阶段失败，因此客户端收到 `400 Bad Request` 与 `malformed proxy request`，且不会发生上游拨号。同一解析阶段继续在任何直连拨号前拒绝畸形请求，不计入任何已转发字节。
3. 转发时代理保留既有请求语义，但跳过其固定逐跳字段以及小写名称出现在 `connection_options` 中的每个字段。这适用于跨多个 `Connection` 头指定、不同字母大小写的名称，以及普通自定义字段名，同样适用于固定名称。普通端到端字段仍到达源站，转发器仍追加自己的 `Connection: close`。

## 备选方案与取舍

只保留固定逐跳移除列表是改动最小的方案，但它会让任何由 `Connection` 指定的自定义字段越过跳边界，而这正是缺陷所在。

拒绝所有包含 `Connection` 选项的请求可以避免泄露被指定字段，但同时会拒绝合法逐跳用法与常见既有流量，范围超出缺陷所需。

静默忽略非法选项或静默丢弃被指定的路由与分帧字段会掩盖畸形或有歧义的请求。拨号前显式 `400` 拒绝使策略决定与转发行为保持一致，符合 ARC-INV-02。

用通用 HTTP 栈替换转发器，或实现完整的 RFC 9110/9112 连接选项重写，会扩大协议面并可能需要依赖。有界解析器与转发过滤器使改动可审计，且不新增依赖、不改变配置与 ABI 契约。

## 后果、迁移与回退

已接受且格式正确的请求现在会在到达源站前移除 `Connection` 指定的自定义字段，普通端到端字段则按既有方式转发。非法选项以及指定 `Host` 或 `Content-Length` 的选项在拨号前失败。既有 C ABI 调用方、FFI 行为与配置语义无需迁移，因为这些契约均未改变。回退会恢复固定名称过滤器，并有意重新引入被指定自定义字段的转发；必须记录为重新打开的缺陷。

本决定仅限明文 HTTP GET/HEAD 转发路径。它不涉及 CONNECT 隧道内的原始字节、SOCKS5 中继、TLS 或远端协议，也不声称完整符合 RFC 9110 或 RFC 9112、防护所有 HTTP 请求走私变体、覆盖所有可能的 `Connection` 语义，或建立广泛并发、变异或覆盖率门禁。既有登记测试与完整工作区门禁证据与本增量相邻，但不替代其限制。

## 验证与重审

`crates/yone-runtime/src/lib.rs` 有两项纯单元测试：新增的 Connection 选项测试检查空格与水平制表符裁剪、ASCII 小写化、去重与空列表处理，并检查含空格、标点、`Host`、`Content-Length` 及非 ASCII 选项被拒绝；既有的 `forwarded_host_value` 测试覆盖默认与非默认端口下域名、IPv4 与方括号 IPv6 的格式。

两项新增的真实 `TokioEnv` 回环回归位于 `crates/yone-runtime/tests/qf08_runtime_gaps.rs`，均使用独立原始源站：

- `plain_http_removes_connection_nominated_fields_before_forwarding` 发送跨多个 `Connection` 头、大小写混合指定的自定义字段，以及一个普通自定义字段与 `Proxy-Authorization`。它断言源站捕获的精确原始字节（仅请求行、小写 `host`、普通 `x-keep` 字段与代理的 `Connection: close`，随后空行）、精确源站响应、一个已接受的 direct 会话，以及精确的上游与下游字节计数。
- `plain_http_rejects_invalid_or_routing_connection_options_before_dial` 发送五例被拒请求：选项内含空格、非 token 标点、`Host`、`Content-Length` 与非 ASCII 选项。每例都必须收到精确的 `400 Bad Request` `malformed proxy request` 响应，递增 accepted 与 failed 计数而 direct 会话保持为零，原始源站捕获保持为空，且上游与下游字节保持为零。

修复后相关定向套件连续 30 轮通过。实测完整工作区有 162 项通过的 Rust 测试（core 35、runtime 17、FFI 32 与仅开发用 testkit 78；原始 18 项加新增 144 项）、81 项 Python 标准库自测与 15 项通过的本地门禁；机器可读报告仍为 `incomplete`，保留十项未验证。最新稳定 LLVM 覆盖记录生产代码行 1,998/2,082（95.97%）、区域 3,068/3,199（95.90%）与函数 213/227（93.83%）；core 99.20%、runtime 93.63%、FFI 97.02% 与仅开发用 testkit 92.23%；分支仍为 0/0 不可用。`reports/q0-coverage.json` 的 SHA-256 为 `333eddabebde9765867e6a1d5e76aa1ecf010eb9fde28c13f81ae1d13ecc3de7`。

这些是本地确定性与回环回归，不是远端互操作、所有转发变体或完整 HTTP 语义的证明。记录仍缺独立远端协议对端、持续 fuzz、运行时日志/tracing、原始 panic/stderr 与崩溃转储脱敏、强制覆盖与变异门禁，以及干净主机 CI。若明文 HTTP 转发增加其他方法或请求体、其他协议路径或更强的符合性声明，必须重审。
