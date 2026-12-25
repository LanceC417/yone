[English](../../en/adr/0042-bounded-dns-cache-policy-tuning.md) | 简体中文

# ADR-0042：full-v2 DNS 解析器缓存策略的有界调参

- 状态：接受（有限）
- 日期：2026-12-24
- 影响的契约：未发布显式 `full-v2` 的 `dns.cache` 配置取值与运行时接线；加性 `yone-core` `DnsCachePolicy`、`MAX_DNS_CACHE_ENTRIES`、`MAX_DNS_CACHE_TTL_SECONDS` 与 `DnsConfig::cache_policy`，同时保留既有 `DnsConfig::cache: bool`；FFI `core.capabilities` 的加性元数据 `full_v2.dns.cache_policy`；核心、运行时与 FFI 测试及文档。不新增 C ABI 符号、`core.info` 回复、版本、默认行为、DNS 传输、第三方依赖或缓存实现。

有限更新（2026-12-24）：[ADR-0046](0046-embedder-dns-cache-control.md) 最初为嵌入方加性提供聚合观测，并可显式清空既有按代际缓存；[ADR-0048](0048-wired-dns-cache-observation-and-control.md) 后续将同一组操作接入加性 FFI 方法与需认证本地控制，不增加配置调参。本决定的配置语法、默认值和调参边界继续成立；下文原始备选中拒绝新缓存统计的取舍只针对本 ADR 的最初增量。

有限更新（2026-12-25）：[ADR-0061](0061-explicit-expired-dns-cache-purge.md) 在同一缓存上增加显式回收已到期条目的加性操作。它不改变 TTL、容量或配置规则，也不失效存活条目或推进失效 epoch。

## 背景与约束

已记录的 v0.2.0 运行时未执行运行时 DNS。未发布的有界 `full-v2` DNS 集成（ADR-0032 及其有限后续）从 `yone-dns` 执行解析器，并已拥有按 generation 归属的有界缓存。该库公开正向和负向 TTL 界、条目容量及启用开关，但运行时配置此前只接受布尔 `dns.cache` 值，数值界限始终使用库默认值。

嵌入者与操作者需要一种小型、显式的方式调整有界缓存寿命与容量，而不增加第二个缓存、绕过解析器或弱化失败行为。既有省略、`null`、`true` 与 `false` 配置必须保持兼容。输入必须在发布时严格校验、具有有限界限和可预测默认值，并限定于既有主动启用的运行时 DNS 路径。这是缓存策略调参，不声称防泄漏、解析器高可用或生产就绪。

## 决定

`dns.cache` 在显式 `full-v2` 的 enhanced normal DNS 配置中仍为可选。省略该键、`null` 或 `true` 启用解析器缓存并使用默认策略；`false` 跳过缓存读写而保留默认策略。也可接受映射，且只允许可选键 `enabled`、`max-entries`、`min-ttl`、`max-ttl` 与 `negative-ttl`。映射内省略或为 `null` 的字段使用默认值，`enabled` 默认为 `true`，存在时必须是布尔值。整个键取非布尔、非映射、非 null 值时拒绝。

数值字段均为固定范围内的无符号整数。`max-entries` 为 1 至 `MAX_DNS_CACHE_ENTRIES`（4096），默认 1024。`min-ttl` 为 0 至 `MAX_DNS_CACHE_TTL_SECONDS`（86400）秒，默认 0；`max-ttl` 为 1 至 86400，默认 86400；`negative-ttl` 为 1 至 86400，默认 60。`min-ttl` 不得大于 `max-ttl`。负数、小数、布尔值、字符串、列表与越界整数均拒绝而非强制转换。未知映射键以 `UNSUPPORTED_DNS_FIELD` 失败；无效值类型、范围或 TTL 关系以 `INVALID_DNS_CONFIG` 失败。诊断只命名静态字段或约束，不回显不受信输入值。所有字段（包括 `enabled: false` 时的界值）都在发布前整份解析并校验。

加性公开核心模型为 `DnsCachePolicy { max_entries: usize, min_ttl: u32, max_ttl: u32, negative_ttl: u32 }`，默认 1024、0、86400 与 60，与既有 `yone-dns` 缓存默认值一致。`DnsConfig` 保留布尔 `cache` 字段并加性携带 `cache_policy`。既有合法布尔与 `null` 配置得到与以前相同的启用状态和数值默认值。

运行时把已解析策略传给既有 `yone-dns` 构建器：`cache_enabled`、`cache_capacity`、`cache_ttl(min_ttl, max_ttl)` 与 `negative_ttl`。正向缓存 TTL 被钳制到配置的最小值与最大值，有效 TTL 为零的记录不入缓存，容量沿用既有机会式过期与有界 LRU 淘汰；`negative-ttl` 是负向应答未提供可用 SOA 衍生 TTL 时的有界回退。关闭缓存跳过缓存读写，既有在途请求合并保持不变。解析器及其缓存仍归每个已发布运行时 generation 所有：成功重载、重启或应用导入按新快照重建，失败重载保留先前已发布快照，退役阻止迟到填充变为可见。缓存不持久化、不跨 generation 预热，也不作为可变实时状态暴露。

FFI `core.capabilities` 在 `dns` 下增加描述性对象 `full_v2.dns.cache_policy`，包含 `optional: true`、`default_enabled: true`、`boolean_or_mapping: true`、`null_uses_defaults: true`、`disabled_retains_bounds: true`，以及上述字段类型、整数界、单位、默认值与约束 `min-ttl <= max-ttl`。既有 FFI 方法、C 符号、CLI 命令与本地控制端点不新增缓存检查、清空、预热或实时调参表面。操作者只能经与其他 DNS 字段相同的有界配置发布路径选择其策略。

## 备选方案与取舍

- 新增多个顶层 DNS 键或独立的缓存对象：拒绝，改用既有 `dns.cache` 键上的单个加性映射。布尔与 null 简写保持兼容，调参仍集中分组，且未知键仍可检测。
- 把零当作无限容量或接受无界 TTL：拒绝。容量、TTL 与条目存储保持有限，超过默认值的请求显式失败；仅因最小 TTL 是合法钳制下界才允许取零，而停用缓存仍采用既有布尔语义。
- 引入过期仍服务、后台刷新、重试、预热或自适应大小：超出范围。到期使既有查询路径在既定界限内重新查询；失败仍失败关闭，不回退系统 DNS 或 DIRECT。
- 替换 `yone-dns` 缓存，或经新控制 API 暴露缓存统计：本次增量拒绝。复用既有有界实现与 generation 生命周期，不声称新增可观测性、持久化或运维控制。

## 后果、迁移与回退

省略 `dns.cache`、使用 `null`、布尔值或默认值的配置保持原有启用状态与有效界限。显式取值的映射仅改变主动启用该策略的配置的解析器缓存行为，每次重启或新 generation 都从遵循该已发布策略的新缓存开始。无效调参整份原子拒绝启动或重载，而非静默回退到无界或部分应用策略。

回退调参时，将映射换回先前的布尔值（或省略该键），经既有路径发布新配置。只接受布尔或 null `dns.cache` 的旧运行时可能拒绝映射而非执行它；不能假定它们会遵守或安全忽略已配置的数值界限。不发生自动降级转换。本次增量不增加缓存加密、持久化、超出有界条目数与 TTL 策略的内存上限保证或生产加固声明。

## 验证与重审

`crates/yone-core/tests/full_v2_dns.rs` 的核心测试覆盖兼容简写、省略与 null 字段默认值、显式最大值与代表性界限、禁用时策略保留，以及固定且不回显的畸形/未知/越界矩阵。运行时单元测试断言已解析策略到达真实 `yone-dns` 解析器配置。`crates/yone-runtime/tests/runtime_dns.rs` 的回环合成套件现含十六个测试；三个新增端到端用例覆盖 `min-ttl` 将零 TTL 应答提升为缓存命中、按实测访问序列触发容量受限淘汰，以及 `max-ttl` 使更长寿命应答到期。到期用例等待超过界限，不断言紧时钟边界；`negative-ttl` 传递由接线测试及既有 `yone-dns` 暂停时钟底层缓存测试核验。FFI 单元与宿主测试镜像加性元数据。所有正向流量证据仍仅来自本地合成回环；本次增量不重跑覆盖率、变异或依赖审计报告，最终工作区验证记录于交付报告。
