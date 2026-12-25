[English](../../en/adr/0044-bounded-explicit-dns-fallback.md) | 简体中文

# ADR-0044：仅在默认过滤策略下启用有界显式 DNS fallback

- 状态：接受（有限）
- 日期：2026-12-24
- 修订范围：仅限 [ADR-0032](0032-runtime-dns-integration.md) 中运行时拒绝 `dns.fallback` 与 `dns.fallback-filter` 的范围。名称服务器形式、`hosts`、策略优先级、缓存、IPv6 过滤、信任、generation 所有权及所有其他不支持字段的拒绝均不变。
- 影响的契约：主动启用的显式 `full-v2` 且 `dns.enable: true` 的运行时 DNS；核心 `DnsConfig::fallback_filter_explicit` 标记；描述性 FFI `full_v2.dns.restrictions` 条目。不新增 YAML 键、第三方依赖、协议、C ABI 符号或字段、CLI 选项或 FFI/控制面设置。
- 有限更新（2026-12-24）：[ADR-0047](0047-bounded-dns-fallback-trigger-policy.md) 为这些显式端点新增既有触发类别的 `dns.fallback-on` 显式选择。省略/null 时 ADR-0044 的默认策略保留；显式非 null `fallback-filter` 的拒绝不变。

## 背景与约束

有界 DNS 模型已经保存 `dns.fallback` 与 `dns.fallback-filter`，所供解析器也已有带默认过滤策略的显式 fallback 列表。运行时此前把备选列表连同过滤器一并拒绝，导致操作者即使仅依赖既有默认策略，也无法声明用于主服务器失败的备选数字 IP 名称服务器。

旧过滤器模型包含依赖 GeoIP 与 CIDR 的选择。把显式过滤器当作不生效的占位会接受一个其预期路由并未执行的声明。因此本次增量只接纳默认策略下的备选端点列表。不新增过滤数据获取、负答应 fallback、环境系统 DNS、生产解析器或新网络证据类型声明。

## 决定

对于已启用 `dns.enable: true` 的显式 `full-v2` 引擎，`dns.fallback` 可提供额外名称服务器 URI，采用与主列表相同的已接纳数字 IP 端点形式。每个解析后的备选端点都经相同 URI 准入并交给既有 `yone-dns` 解析器构建器，属于已发布 generation。此接线不引入新传输或第三方 crate。

fallback 仅沿用既有默认 `FallbackFilter`：主传输/协议失败及默认允许的服务器失败错误 RCODE（如 `SERVFAIL`）可尝试显式备选列表。`NXDOMAIN` 与成功但为空的 `NODATA` 是默认策略下的否定应答，不会对备选列表重试。这些是实际记录的正向与负向场景，并非对所有 DNS 错误组合的声明。备选端点失败或耗尽时解析失败关闭；无系统解析器、未配置端点或 `DIRECT` 回退，也不声称具备生产重试/退避矩阵。

核心解析器记录 `dns.fallback-filter` 是否作为非 null YAML 值显式出现。省略或 `null` 使标记为 false。启用 DNS 时，显式存在且非 null 的映射在启动或重载时整份原子拒绝，即使它仅重述默认值或为空。非 null 过滤器因此绝不会作为不生效占位被静默忽略。启用路径构建 DNS 时，无论 `fallback` 是否有内容都会执行该拒绝；禁用 DNS 的配置段不构建解析器，也不应用过滤器。这些不受支持的过滤器段仍使用既有 `UNSUPPORTED_DNS_FEATURE` 分类；受支持语法的畸形输入保留既有无效配置分类。

解析器、备选端点与缓存仍归已发布 generation 所有，成功重载、重启或应用导入时重建，发布被拒时随旧快照保留。加性 FFI 修改仅更新描述性 `full_v2.dns.restrictions` 文案。不新增凭据、过滤器数据库、provider 或遥测。

## 备选方案与取舍

- 执行旧 GeoIP/CIDR 过滤器：拒绝，因为需要此有界切片之外的数据、语义与校验。只接受过滤器语法会让人误以为其分类已生效。
- 忽略所有显式过滤器，包括只重述默认值的声明：拒绝，因为非 null 配置段会静默无效果。要求省略或 `null` 使仅默认值的边界显式。
- 让否定应答也尝试 fallback：拒绝，因为既有默认策略有意区分权威否定应答与传输/服务器失败。改变该策略需要独立决定与测试。
- 接纳任意明文备选名称服务器或 bootstrap 链：拒绝；端点仍仅接受数字 IP，系统 DNS 仍不可用。

## 后果、迁移与回退

省略 `fallback` 与 `fallback-filter` 的配置保持行为。此前被拒、采用已接纳数字 IP 形式的 fallback URI 列表现在可在默认有资格失败时提供有界故障切换。含显式非 null `fallback-filter` 的配置（包括仅写入默认值的旧示例）仍被拒绝，直到移除该段或设为 `null`；不会自动改写。

拒绝 `fallback` 的旧运行时可能不接受使用此新增能力的配置；可移植配置可省略该列表。回退时移除 `dns.fallback` 或恢复拒绝它的运行时。这是未发布的有界增量，不是新发布、生产就绪、更广 DNS 兼容或安全保证。

## 验证与重审

`crates/yone-core/tests/full_v2_dns.rs` 直接通过九个测试，包括显式与省略标记检查及显式 null 场景。`crates/yone-runtime/tests/runtime_dns.rs` 在该增量当时直接通过十八个测试（该套件后续随 ADR-0046 与 ADR-0047 增加）：拒绝矩阵覆盖仅默认值的显式映射与空映射，注入传输 fixture 省略显式默认过滤器，新增本地合成回环测试检查主服务器超时与 `SERVFAIL` 切换到独立映射的备选端点、`NXDOMAIN` 或空 `NODATA` 不切换，以及备选失败关闭且不回退 `DIRECT`；同时检查 DNS 查询顺序、计数守恒与回显字节。这些是本地合成 `127.0.0.1` 对端，不是公共 DNS、生产递归服务或独立实现。本次增量未重跑覆盖率、变异与依赖审计基线，全工作区验证与这些定向结果分别记录。
