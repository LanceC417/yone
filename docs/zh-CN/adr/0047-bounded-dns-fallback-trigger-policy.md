[English](../../en/adr/0047-bounded-dns-fallback-trigger-policy.md) | 简体中文

# ADR-0047：有界 DNS 回退触发策略

- 状态：接受（有限）
- 日期：2026-12-24
- 修订范围：仅限 [ADR-0044](0044-bounded-explicit-dns-fallback.md) 中运行时显式 DNS fallback 只能采用默认过滤策略的限制。备选端点准入、主名称服务器、解析器策略类别、`hosts`、策略优先级、缓存、IPv6 过滤、信任、generation 所有权以及对所有显式非 null `fallback-filter` 的拒绝均不变。
- 影响的契约：显式 `full-v2` 运行时 DNS 的新可选键 `dns.fallback-on`；加性核心类型 `DnsFallbackPolicy`、`DnsConfig::fallback_on` 与 `DnsConfig::fallback_on_explicit`；描述性 FFI `full_v2.dns.fallback_policy` 及更新后的 `full_v2.dns.restrictions` 文案。不新增依赖、协议、C ABI 符号或结构字段、CLI 选项、FFI/控制面操作或解析器实现。

## 背景与约束

ADR-0044 仅以所供解析器的固定默认策略接纳显式数字 IP 备选名称服务器。该策略可在主服务器传输失败及允许的错误响应码后尝试备选端点，但绝不用于 `NXDOMAIN` 或空 `NODATA`。所供解析器已经独立表示这四类情形，因此对既有字段进行有界声明不需要新解析器或 GeoIP/CIDR 数据。

旧 `fallback-filter` 模型还包含依赖地理位置和网络的选择。静默映射整个模型，或把显式写出的过滤器当作不生效占位，都会错误表达运行时实际执行的内容。本次增量因此只对显式配置的备选端点开放既有应答失败类别中的显式选择。

## 决定

对于 `dns.enable: true` 的显式 `full-v2` 配置，可选 `dns.fallback-on` 可省略、为 `null`，或为至多四个互异触发名的非空列表。准确接纳的名称为 `transport-error`、`server-failure`、`nxdomain` 与 `empty`。省略或 `null` 保留历史策略：启用 `transport-error` 与 `server-failure`，禁用 `nxdomain` 与 `empty`，`DnsConfig::fallback_on_explicit` 为 false。畸形、空、重复、过长或未知列表整份使配置解析失败；诊断不回显任意输入。显式有效列表将 `fallback_on_explicit` 设为 true，并完全替换默认值，与顺序无关。因此只列 `nxdomain` 会禁用默认服务器失败触发，而不是追加到默认值。

`dns.fallback-on` 要求至少一个显式数字 IP `dns.fallback` 名称服务器。没有时属于无效配置（`INVALID_DNS_CONFIG`），不是静默忽略的选择器。触发策略不改变备选端点 URI 准入；没有备选名称服务器时不要求 `fallback-on`。既有 `yone-dns` `FallbackFilter` 字段映射如下：`transport-error` 涵盖主端点超时、传输失败、畸形应答与协议错误；`server-failure` 涵盖 `SERVFAIL` 或 `REFUSED` 等 DNS 错误响应码，不含 `NXDOMAIN`；`nxdomain` 涵盖主端点权威 `NXDOMAIN`；`empty` 涵盖主端点无匹配记录的 `NOERROR` 应答（`NODATA`）。核心只记录所选布尔策略，绝不合成 DNS 应答。

既有解析器只对所选类别尝试显式备选列表。未选中类别的主应答不查询备选。选中的备选尝试失败或返回否定应答时查询失败关闭；没有系统解析器、隐式端点或 `DIRECT` 回退，也不声明生产重试/退避。解析器、配置的触发策略与缓存仍归已发布 generation 所有，成功重载、重启或应用导入时重建；发布被拒时保留旧快照。显式非 null `dns.fallback-filter` 即使重述默认值或为空仍原子不受支持。`fallback-on` 不是旧过滤器的别名，也不启用 GeoIP、CIDR、应答编辑或 fake-IP 选择。

加性 FFI 能力对象 `full_v2.dns.fallback_policy` 描述 `config_key: "dns.fallback-on"`、`default_triggers: ["transport-error", "server-failure"]`、`explicit_triggers: ["transport-error", "server-failure", "nxdomain", "empty"]`、`requires_explicit_fallback: true` 与 `replaces_defaults: true`。描述性 restrictions 条目同步更新。这只是元数据，不是新增 FFI 操作、ABI 布局变化或显式配置文件之外的操作控制面。

## 备选方案与取舍

- 执行旧 GeoIP/CIDR `fallback-filter`：拒绝，因为需要此有界切片之外的数据与语义，只接受语法而不执行会造成误导。
- 将显式触发与默认值取并集：拒绝，因为只列否定应答类别的操作者仍会意外在服务器失败时回退。非空显式列表替换默认集合。
- 接受没有配置备选端点的 `fallback-on`：拒绝，因为选择器不可能生效。校验失败使该错误可见。
- 让否定应答无条件回退或增加自动重试：拒绝。触发类别是显式的，失败或耗尽仍失败关闭，而不变成更广可用性策略。

## 后果、迁移与回退

省略 `fallback-on` 或设为 `null` 的既有配置保留默认过滤行为。操作者可逐已发布 generation 显式选择否定应答回退，或退出默认服务器失败回退。使用 `fallback-on` 的配置需要至少一个已接纳的 `fallback` 端点；不认识该键的旧运行时可能拒绝它们，可移植配置可以省略。回退时移除 `dns.fallback-on` 或恢复先前运行时。显式非 null `fallback-filter` 仍被拒绝直到移除或设为 `null`；不自动改写。这是未发布的有界增量，不是发布、生产就绪或安全保证。

## 验证与重审

`crates/yone-core/tests/full_v2_dns.rs` 在本次增量直接通过十个测试，包括 `fallback_on_explicit_lists_replace_defaults_and_are_order_independent` 与畸形策略拒绝检查。`crates/yone-runtime/tests/runtime_dns.rs` 使用本地合成 `127.0.0.1` DNS 与回显对端直接通过二十个测试：新增 `explicit_fallback_on_replaces_defaults_in_the_runtime_resolver` 使用独立映射的 UDP 主端点与 TCP 备选对端，检查显式 `[nxdomain, empty]` 在这两类应答上故障转移而 `SERVFAIL` 失败关闭不查询备选，再检查选择 `[server-failure]` 的新 generation 对 `SERVFAIL` 切换而 `NXDOMAIN` 与 `NODATA` 失败关闭。测试检查查询日志、传输/服务器身份、计数与回显字节；既有默认策略测试保留。定向 FFI 能力与宿主测试已用更新后的加性元数据通过。这些是本地合成检查，不是公共 DNS、生产递归服务或独立互操作证据。未重跑覆盖率、变异与依赖审计基线；全工作区验证与这些定向结果分别记录。
