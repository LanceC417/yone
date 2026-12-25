[English](../../en/adr/0058-bounded-dns-cache-subtree-invalidation.md) | 简体中文

# ADR-0058：按规范 apex 有界失效 DNS 缓存域树

- 状态：接受（有限）
- 日期：2026-12-25
- 影响范围：既有每代 `yone-dns` 解析器的加性缓存操作及其 Rust 嵌入表面。不修订 [ADR-0056](0056-selective-dns-cache-invalidation-by-host.md) 的精确主机语义或 [ADR-0057](0057-additive-invalidation-adapters.md) 的适配器契约。
- 影响的契约：加性公开方法 `DnsResolver::invalidate_subtree(&self, host: &str) -> Result<(), DnsError>`；加性 Rust 嵌入方法 `FullEngine::invalidate_dns_subtree(&self, apex: &str) -> Result<bool, RuntimeError>` 与 `RuntimeEngine::invalidate_dns_subtree`。既有 `FullDnsCacheSnapshot.invalidations` 与 `stale_fills_dropped` 覆盖该操作，不新增快照字段。不新增 YAML 键、依赖、缓存、FFI 方法或能力、CLI 子命令、控制路由、C ABI 符号、持久状态或后台任务。
- 有限更新（2026-12-25）：[ADR-0059](0059-subtree-invalidation-adapters.md) 经加性 FFI `runtime.invalidate_dns_subtree` 与需认证本地控制 `POST /v1/dns-cache/invalidate-subtree` 暴露同一域树操作。上文的当时仅 Rust 与未新增适配器声明描述本 ADR 原始增量。解析器/运行时权威与语义、配置、依赖及原 Rust 表面不变；聚合与精确主机适配器保持独立。

- 有限更新（2026-12-25）：[ADR-0060](0060-typed-dns-cache-invalidation-adapters.md) 在同一解析器上新增独立精确名称类型级操作及对应适配器。域树失效、其计数语义与适配器不变；两操作不隐式调用对方。

有限更新（2026-12-25）：[ADR-0061](0061-explicit-expired-dns-cache-purge.md) 新增独立的仅过期维护，移除到期条目而不推进 epoch 或不增加 invalidations。域树失效、其计数与适配器保持原行为。

## 背景与约束

尚未发布的显式 `full-v2` 引擎已在每个已发布的每代 `yone-dns` 解析器内拥有有界正向与负向缓存。[ADR-0046](0046-embedder-dns-cache-control.md) 暴露聚合观测与整份解析器清空；[ADR-0056](0056-selective-dns-cache-invalidation-by-host.md) 新增精确名称驱逐；[ADR-0057](0057-additive-invalidation-adapters.md) 仅经 FFI 与需认证本地控制暴露该精确操作。

嵌入方有时需要丢弃一个 apex 连同其全部后代，同时保留无关的已缓存答案。子名称未知时逐个枚举精确名称并不完整。清空整份缓存范围过宽，还会触及域树外的名称。替换路由代际会改变超出缓存的内容，并要求发布新的配置快照。库已拥有规范 DNS 名称与标签边界后缀比较，新增第二套缓存索引、通配路由方言或名称解析器只会复制状态和校验。

安全与可靠性约束很窄。删除不能把字符串后缀误作 DNS 标签后缀。查找主机名不得悄悄变成通配模式或根名称。操作不得发送 DNS 流量、捏造缓存条目、取消调用方、重置其他运行时状态，也不得保证某些名称原本存在。既有精确主机和聚合行为必须保持不变。

## 决定

`Cache::invalidate_subtree(&self, apex: &Name)` 是既有缓存映射上的 crate 私有原语。它在既有锁内只保留缓存名称不是 apex 子域的条目，复用既有规范标签比较。apex 自身及虚线标签边界上的每个真后代均跨所有记录类型被移除，含缓存的正向和负向条目。父、兄弟、无关及相似名称被保留。整次移除只推进缓存代际 epoch 一次并让 `invalidations` 增加一次，即使没有条目命中或缓存禁用。不新增独立的按子树计数器、锁、任务或计时器。

公开库操作为 `DnsResolver::invalidate_subtree(&self, host: &str) -> Result<(), DnsError>`。它用 `Name::parse` 规范化参数，因此 ASCII 大小写和一个可选尾点不区分名称；畸形名称返回 `DnsError::InvalidName` 且不改缓存状态。库边界接受一般已解析 DNS 名称：特别是根 `.` 匹配每个缓存名称。要求查找主机语法的调用方必须先以 `Name::parse_host` 校验再调用。与其他显式缓存失效一样，它不等待或取消在途查询，不发送查询，不改 TTL、容量或配置，也不清除上游缓存。其 epoch 推进前已开始的完成结果之后不能插入，计入过期填充；请求者仍可能收到那个已开始的应答。精确名称失效、按类型失效及整份缓存清空均不变。

Rust 嵌入操作为 `FullEngine::invalidate_dns_subtree(&self, apex: &str) -> Result<bool, RuntimeError>`。它先以与精确主机失效相同的 `Name::parse_host` 边界校验 apex：非根、无数值通配标签的 ASCII DNS 查找主机名，按 ASCII 大小写及一个可选尾点规范化。空输入、根 `.`、畸形标签、非 ASCII 文本、过长标签以及前导或内嵌 `*` 均返回固定 `INVALID_DNS_HOST` 错误，不回显输入也不触及解析器。特别地，前导 `*.` 被拒绝而非展开。校验先于可用性检查，所以无效输入不能区分停机、旧版或无解析器的引擎。

校验成功后，Full 引擎在既有锁内短暂克隆当时已发布的解析器，释放该锁，再请求该解析器失效域树。`Ok(false)` 表示选取时没有已发布解析器。`Ok(true)` 表示已在已发布解析器上调用该操作，包括其缓存禁用、为空、已过期或不含匹配名称的情况；这不证明曾有条目存在。只影响该解析器中的条目。域树外既有缓存条目仍可用，hosts 表、名称服务器策略、上游缓存、选择、健康、客户端统计及路由代际均不受影响。返回的聚合快照保持既有形状：一次接受调用为整棵域树让 `invalidations` 增加一次，任何在 epoch 推进前开始的填充均在插入时被拒并计入 `stale_fills_dropped`。已经返回给会话的答案不被改写。

`RuntimeEngine::invalidate_dns_subtree(&self, apex: &str)` 是同一规则的后端中立 Rust 外观。两后端都先用相同固定 `INVALID_DNS_HOST` 错误校验。旧配置的有效调用没有域树失效表面，返回固定 `UNSUPPORTED_PROFILE_FEATURE`，消息为 `DNS cache subtree invalidation requires yone-profile: full-v2`；Full 委托给 `FullEngine`。本增量是仅 Rust 的加性表面。不更改 FFI 方法、能力数组、CLI 子命令、需认证本地控制动作或 C ABI 布局。既有 FFI 与本地控制失效适配器仍只做精确主机失效；域树移除不是路由查找、后缀策略或 hosts 通配功能。

## 备选方案与取舍

重复调用精确主机失效需要知道每个后代，无法完整。整份解析器清空更简单，但会丢弃无关的缓存名称，且已有独立契约。新增持久域树索引或 trie 可能避免扫描条目，但缓存本已有界，既有加锁映射可应用同一标签边界谓词，无需第二个状态所有者；本 ADR 不声明大缓存性能。现在暴露通配语法或直接接 FFI 与控制面会增加另一套输入语法、适配器错误矩阵和集成审查，内核新证据却很有限。让这些适配器保持仅精确是主动控制范围，并非声称域树失效必须永远仅限 Rust。

库接受一般已解析名称，而运行时拒绝根与通配标签。这保留通用解析器边界，同时在不可信调用模式进入运行时处执行更窄的查找主机契约。尤其不能把库的根行为当作运行时绕道：`RuntimeEngine` 与 `FullEngine` 永不接受根作为 apex。

## 影响、迁移与回滚

既有配置、精确主机调用与聚合清空保持行为。新调用方显式选择加性库或 Rust 方法；没有序列化配置迁移或持久缓存转换。既有失效计数器与 epoch 现在还涵盖域树调用，因此观察计数的调用方每次接受域树调用看到一个失效事件，而非每个被移除条目一个。共享 epoch 可能丢弃任一主机的迟到填充，不只是后代。域树移除仅限选定的已发布解析器及具体缓存条目；它不等待在途工作，不声明墙钟竞争自由或生产监控。回滚加性方法和测试会保留既有精确与聚合缓存控制；没有需回滚的持久格式。

## 验证与审阅

`crates/yone-dns/tests/resolver_mock.rs` 的离线模拟传输测试 `subtree_invalidation_evicts_apex_descendants_and_negatives_at_label_boundaries` 注入 A 与 AAAA 答案、真后代、负向后代以及父、兄弟、相似与前缀相似名称。它检查规范 apex 输入、移除多个条目只增加一次计数、保留缓存邻居、移除后重新查询后代、无效输入无副作用、缺席名称调用、禁用缓存，以及根匹配余下所有条目。`crates/yone-runtime/src/host.rs` 既有外观单测还覆盖旧版有效与无效调用，以及 Full 启动前、运行中无 DNS 与停止后的情况。

`crates/yone-runtime/tests/runtime_dns.rs` 的两条新增本地合成回环测试覆盖实际接线运行时。`subtree_invalidation_evicts_apex_descendants_and_negatives_without_touching_neighbors` 填充正向答案与缓存负向后代，翻转合成权威，验证一次域树调用移除两类条目而四个邻居无需线上查询仍命中，然后展示后代新查询及已纠正的负向答案。`subtree_invalidation_drops_a_late_descendant_fill_without_cancelling_the_requesters_answer` 暂停注入的后代查询，失效其祖先，证明请求者仍收到并使用该应答而它不被缓存，随后展示新填充提交并服务。这些测试仅用本地合成对端。实现期间定向格式检查、运行时 DNS 套件与严格 clippy 已通过；它们不建立生产就绪、真实递归解析器互操作、穷尽并发证明或大规模性能。未为本增量重跑或改写已固定的覆盖率、变异与依赖审计报告。
