[English](../../en/adr/0098-host-control-snapshot-cursors-and-safe-display.md) | 简体中文

# ADR-0098：有界宿主控制快照、游标与安全展示名称

- 状态：有限实现的候选（未提交），2026-12-29。仅扩展 04 号卡增加的 JSON 方法；既有三个 C 符号、旧版方法和默认路由保持不变。

## 1. 决定

`runtime.snapshot`、`runtime.connections` 与 `runtime.close_connection` 继续作为 `yone_invoke_json` 的加性 JSON 方法。快照由固定的实例/代际/选择修订视图构造；每次成功手动选择推进 `selection_revision` 而不改变 `generation`。`host_snapshot` 保持只读、不触发健康探测或轮询位置，区分运行时监听就绪与 `business_probe:"not_performed"`。组 `available` 采用与真实运行时一致的可执行/预检规则（不支持协议、嵌套组、信任/预检失败和无健康自动成员为 false），不只看配置是否可解析。组成员与连接分页返回不透明 `next_cursor`，绑定实例、代际、选择/健康/轮询视图及活动与保留连接视图。续页调用要求原始 `group_offset`/`member_offset`（或连接 `offset`）省略或为 0，并固定原始页大小与窗口；非零裸 offset、同时提供两种游标、畸形/篡改/类型错误令牌返回 `INVALID_CURSOR`，视图变化返回 `STALE_CURSOR`。组游标页每组总从 `members_offset:0` 开始；成员游标回到其原始组内的精确位置继续。耗尽时游标为 null。默认页大小 32，硬上限 64。

含凭据形态的风险配置名展示为有界标签 `[redacted node g{generation}-{index}]`、`[redacted group g{generation}-{index}]`，或当前配置中已不存在的历史名称所用的 `[redacted node g{generation}-unknown-{ordinal}]`。分配时先保留全部正常配置名，碰撞则追加唯一数字后缀，因此映射为单射且不会覆盖统计或健康中的正常/历史键。标签含内部 ASCII 空格，而合法原始出站名不含空格，因此生成的标签永远不是可选身份，也不能声明为原始配置名；选择仍接受精确原始配置身份，包括不含空格的旧标签同形普通真名。解释先用原始身份求值路由候选与计划（包括入站协议比较），再对输出投影脱敏，因此脱敏不会改变路由。

## 2. 兼容性

旧版 `core.info`、三个导出符号、旧运行时形状与正常名称保持既有字段、类型与路由语义。仅新增 `runtime.snapshot`、`runtime.connections`、`runtime.close_connection` 与能力加性字段。另列旧接口隐私修正：旧版 `runtime.create` 配置摘要与 `runtime.explain` 决策投影到同一展示命名空间，不改变字段名、类型、ABI 或普通值；旧版摘要规则与自由文本一并脱敏，保存的声明视图跟随成功 reload。配置中含凭据形态 URI 的风险名称在快照、统计映射、健康快照、状态、解释、组选择与回执中展示为抗碰撞的有界代际-索引标签；正常名称与内部路由身份不变。展示标签不能作为选择输入。错误码 `INVALID_CURSOR`、`STALE_CURSOR`、`INVALID_PAGINATION`、`CONNECTION_ID_EXHAUSTED`、`CONNECTION_NOT_FOUND`、`CONNECTION_NOT_ACTIVE` 为加性。

## 3. 生命周期与隐私

唯一 `SessionGuard` 在登记连接时、spawn 前创建并移入 future，确保未轮询即丢弃、取消、异常或停止时恰好终结一次。连接 ID 在进程内全局不同且永不复用；耗尽显式拒绝。会话守卫未轮询即被丢弃时恰好记录一次 `cancelled` 终态，而非猜测失败；显式完成按其结果记账。活动与终态快照分别记录成功写出的握手字节和业务字节（部分写仅计一次，不虚构失败字节）。每实例终态历史最多 64 条，不保存目标、URL、请求头或凭据。连接游标哈希覆盖完整活动与保留视图，并在控制锁下从一致快照切片；取消请求标记、阶段、计数或终态转换都会使旧令牌失效。

## 4. 证据

永久测试包括 `crates/yone-runtime/tests/host_control_snapshot.rs`（跨快照/统计/健康/解释的单射抗碰撞脱敏、原始选择身份、重载代际隔离、组游标成员偏移重置与冲突检查、成员绝对窗口、连接游标固定窗口与视图变化失效、历史统计分离）、`crates/yone-runtime/src/full/connections.rs` 单元测试（未轮询 `SessionGuard` 取消与守恒、整视图哈希变化、终态历史上限与 ID 不复用）和 `crates/yone-ffi/tests/host_control.rs`（C ABI 快照、解释、选择、游标拒绝/陈旧、取消与重载，以及旧版创建摘要/解释脱敏并保留普通值与内置目标）。既有测试覆盖稳定 ID、跨实例隔离、真实 CONNECT/普通 HTTP/SOCKS5/命名路径字节计数、24/96/256 成员续页、组可用性、分页界限与文本/释放检查。证据仍为各卡批次目录内本地未提交工作；不意味着生产启用。
