[English](../../en/adr/0070-bounded-dot-server-name-identity.md) | 简体中文

# ADR-0070：显式 full-v2 运行时 DNS 的有界 DoT server-name 身份

- 状态：接受（有限）——仅显式 `full-v2` 的数字 DoT 端点可带可选、显式的 DNS 主机名证书身份；只修订 [ADR-0032](0032-runtime-dns-integration.md) 的 DoT 身份限制。
- 日期：2026-12-25
- 影响的契约：`dns.nameserver`、`dns.fallback` 与 `dns.nameserver-policy` 的 DoT URI 字符串、核心配置规范化、既有运行时 `yone-dns` DoT TLS 传输，以及加性描述性 `core.capabilities` 元数据。旧版引擎、非显式 `full-v2` 的 YAML、其他传输、信任策略与 C ABI 符号均不变。
- 有限更新（2026-12-25）：[ADR-0071](0071-bounded-static-doh-bootstrap-hosts.md) 另行允许 DoH 端点主机名的显式静态字面量映射。它不改变 DoT `server_name`；后者仍须数字对端，绝不使用引导表。
- 有限更新（2026-12-25）：[ADR-0090](0090-bounded-named-dot-static-bootstrap.md) 仅对命名 `tls://` 端点取代仅数字对端的 DoT 限制：既有 `dns.bootstrap-hosts` 将规范 URI 主机名映射到恰好一个静态 IP 时，运行时把该端点重写为数字对端并保留不变的 DNS `server_name` 身份（显式或 URI 主机）。数字 DoT 对端不变，且忽略以 `server_name` 为键的映射。DoT 仍绝不查询系统或隐式 DNS 引导；本 ADR 原规则作为该有界决策的历史保留。

## 背景与约束

`yone-dns` 早已将 TLS 名称服务器 URI 解析为数字 IP 端点及可选 `server_name`，校验该身份并用它做 SNI 与证书名称验证。此前运行时子集拒绝端点 IP 字面量以外的每个覆盖值，因此即使经已知数字地址访问加密解析器，操作者也无法使用签发给 DNS 名称的证书。

用于证书验证的主机名不能悄然变成经环境 DNS 解析的端点。因此传输边界保持两个独立事实：连接对端是来自已配置 URI 的数字 IP 字面量；TLS 服务器身份默认是该 IP 字面量，或为显式写出的 DNS 主机名。此处不新增引导解析器、系统查询、URL 路径、替代 SNI 来源或信任锚设置。

## 决定

仅对显式 `full-v2` 接受 `tls://IP[:port]?server_name=<ASCII DNS hostname>` 形式的可选 `server_name` 查询参数。相同 URI 契约适用于所有接受 TLS 名称服务器的位置：主 `nameserver` 条目、`fallback` 条目以及 `nameserver-policy` 端点。TLS 默认端口仍为 `853`；省略端口时按该默认值规范化，显式 `1..=65535` 端口保留。数字对端语法沿用既有有界 IPv4 或方括号 IPv6 authority，而不是 DNS 名称。

`server_name` 是单个可选查询参数，不是新增 YAML 键。空查询、未知或错误大小写的键、重复参数、额外参数、第二个 `?`、片段、路径、空白、用户信息或畸形端点均由核心以 `INVALID_DNS_SERVER` 拒绝。显式身份必须是 ASCII LDH DNS 主机名：至多 253 字节，一个或多个以点分隔的标签各长 1 到 63 字节，仅 ASCII 字母、数字或连字符，标签不得以连字符开头或结尾，不得有尾随点，最后标签至少含一个 ASCII 字母，且不是 IP 字面量、通配符、下划线或百分号编码。接受的 ASCII 在规范 URI 中转为小写。核心对其他 scheme 保留其既有独立、有界建模规则；运行时端点仍要求数字 IP。

运行时名称服务器映射中，省略查询保留默认 IP 字面量身份。存在查询时仅接受有界 ASCII DNS 主机名，并以 `UNSUPPORTED_DNS_FEATURE` 拒绝显式 IP 字面量（包括与对端相同的 IP）及其他查询形式。无效 YAML 在 start、reload 或导入应用发布前被拒；无效重载或导入应用保持此前已发布 generation 不变。主端、备选与策略映射采用一致校验。

解析后的 `yone-dns` TLS 端点仍包含未变的数字对端地址，以及显式或默认服务器名。既有严格 rustls 证书链与 DNS 名称验证使用该名称。此处不变更任何 TLS 验证器、WebPKI 信任根、证书固定、ALPN、重试策略、代理回退或 DNS 缓存规则。仅嵌入的 `FullEngine::with_dns_transport` 缝仍可用于受控证据，它不是 YAML、CLI、FFI 或控制面设置。

FFI `core.capabilities` 只增加描述性 `full_v2.dns.dot_server_name` 对象：规范形式、可选查询、默认端口、数字端点要求、有界显式身份规则、唯一允许的查询参数及未变的验证。不新增 FFI 方法、动作、参数、成功形状或 ABI 符号；不新增 CLI 或本地控制动作；不新增依赖，由标准 `yone-dns` 传输与既有 rustls 代码执行验证。

## 备选方案与权衡

- 只保留 IP 身份：最简单且不变，但无法为已知 DoT 地址验证签发给 DNS 名称的证书。
- 接受主机名端点并解析它：配置自然，却引入引导/环境解析问题、扩大 DNS 策略并创建第二条名称解析路径，拒绝。
- 接受任意 URI 查询或 IP 身份覆盖，或放宽名称校验：兼容性更广，却会引入有歧义的 URI 语义或记载 ASCII LDH 子集之外的身份，拒绝，转而采用单一有界、转为小写 DNS 身份。
- 新增独立 YAML 对象或秘密/信任配置：本增量无必要且会扩大 schema 与管理面；既有 URI 参数足够并保持数字拨号。
- 忽略证书名称而只依赖加密传输：拒绝，因为缺少对端身份验证的加密不符合既有信任契约。

## 后果、迁移与回滚

不带 `server_name` 查询的既有配置和此前默认 IP 行为继续规范化为 853 端口并保留 IP 身份。此前本应报不支持身份错误的有效 DNS 主机名配置现在可执行既有 TLS 路径；不进行自动迁移或改写源配置。其他不受支持的 DNS 字段、DoH 主机名端点、非数字 TLS 对端、自定义查询参数及旧版配置行为仍拒绝或不变。

选择 DNS 名称会影响已配置数字对端的证书验证与 SNI。操作者必须确保端点实际以受信任证书提供该身份；本增量不发现端点、不提供 TLS 之外的解析器认证、不固定密钥、不新增 DNSSEC。`server_name` 中的 DNS 名称不用于解析选择对端，改变它只改变该数字端点预期的 TLS 身份。ADR-0032 中旧的仅 IP 身份限制由本有限更新限定；其历史决定及所有流量/策略边界保留。

回滚可恢复代码及文档至此前拒绝非 IP 身份的状态；不引入持久状态、schema 迁移或持久缓存。复用了既有数字与加密传输原语，而非替换它们。

## 验证与审阅

`crates/yone-core/tests/full_v2_dns.rs` 新增两项聚焦测试（此增量时文件共 14 个）覆盖规范小写名称、显式端口、默认 853、IPv4/IPv6 数字 authority、主/备选/策略映射、可接受标签与长度边界，以及畸形查询/主机名矩阵和不回显的 `INVALID_DNS_SERVER` 诊断。`crates/yone-runtime/src/full/dns.rs` 新增内联映射测试（该过滤套件共 8 个）覆盖显式名称及被拒显式 IP 或畸形覆盖。现有 `crates/yone-runtime/tests/runtime_dns.rs` 注入传输整合新增 TLS 策略用例，只观察解析后的名称与数字对端，不声称真实 TLS。

既有 `yone-dns` 合成加密测试作为支持证据复跑：显式信任本地测试 CA 的 DoT 服务器在 `server_name=localhost` 下成功解析、缓存并处理负应答；不受信信任锚与错误服务器名安全失败关闭。它们不是公共 WebPKI 互操作、公网解析器测试或新的生产安全证据。定向 FFI 能力单测与 `host_full_v2` 快照测试仅确认加性元数据。本次增量全部定向检查已在本地合成基座通过；完整 workspace 验收记录在轮次汇报中。冻结覆盖率、变异冒烟与依赖审计报告未重跑或改写。不声称生产就绪、移动端、系统 DNS 拦截、DNS 防泄漏保证或退出 Q0。
