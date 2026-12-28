[English](../../en/adr/0095-host-owned-packet-device-boundary-and-stack-selection.md) | 简体中文

# ADR-0095：宿主所有的逐包设备边界与 IPv4 用户态网络栈选型

- 状态：提议（未接受）——本 ADR 不授权生产 runtime、FFI、CLI 或 TUN 集成。
- 日期：2026-12-28
- 受影响契约：拟议可选实验 crate `yone-packet` 版本 1（`PacketDevice`、`PacketControl`、raw IPv4 `MemoryLink`、`DeviceGrant`、`PacketSession` 与 `GenerationGate`）；拟议未来平台逐包适配与未来网络栈依赖。本卡不改变任何现有 `yone-core`、`yone-runtime`、`yone-cli`、`yone-ffi` 行为、控制路由、配置键、依赖或 C ABI 符号。
- 相关决定：[ADR-0001](0001-documentation-language-and-boundaries.md)、[ADR-0004](0004-local-source-coverage-baseline.md)、[ADR-0027](0027-tls-upstream-auth-trust-boundary.md)、[ADR-0028](0028-dns-responsibility-and-target-preservation.md)、[ADR-0029](0029-explicit-manual-select-groups-candidate.md)、[ADR-0032](0032-runtime-dns-integration.md)、[ADR-0033](0033-explicit-offline-import-application.md)、[ADR-0034](0034-flat-automatic-health-groups.md)、[ADR-0036](0036-url-test-latency-hysteresis.md)、[ADR-0037](0037-explicit-plus-dot-dns-suffix-policies.md)、[ADR-0038](0038-trailing-star-dns-literal-prefix-policies.md)、[ADR-0046](0046-embedder-dns-cache-control.md)、[ADR-0053](0053-on-demand-automatic-group-probe.md)、[ADR-0055](0055-authenticated-on-demand-probe-control.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)。

## 上下文与约束

手机产品需要一条有界的内核边界：承接宿主创建并授权的 IPv4 逐包设备，并在以后承载 TCP、UDP 流量时不返工流计数、保护与生命周期。参考手机宿主中，VPN 权限、接口创建与销毁、socket 保护以及 IPv6 未覆盖时是否允许启动，都由平台层负责。Yone 不得申请系统权限、创建 VPN 接口、修改系统代理、操作证书或访问真实节点。

初始实验剖面为宿主传入的 IPv4 `172.19.0.1/30`、DNS `172.19.0.2` 与 MTU 1400。这些是输入而非常量：契约接受宿主传入 68 至 65535 的任意 MTU，并拒绝其它值。IPv6 不属于契约版本 1。`Coverage::IPV4_ONLY` 明确报告 `ipv4 = true, ipv6 = false`；宿主决定是否以仅 IPv4 启动。不支持地址族必须明确报告，绝不能静默丢弃或替换成直连路径。

已接受基线保持 legacy 行为、显式 `full-v2`、三个既有 C ABI 导出，以及 `core.capabilities` 报告 UDP、TUN 不支持。Q0 尚未退出，其 10 条静态项仍未验证。本卡只是受控契约工作。生产数据面不得依赖 UI、RPC、设备硬件或无限制配置面。

## 决定（提请所有者接受）

### 1. 逐包边界

如所有者接受本 ADR，采用一个可选、版本化、同步逐包边界。每次读或写恰好传输一个完整 raw IPv4 包，包含 IPv4 头与载荷，不带额外长度前缀、成帧头或尾。长度必须等于 IPv4 总长度字段，不得短于 IPv4 头，须通过首部长度与总长度结构检查，且不得超过宿主 MTU。校验和、分片/重组、ICMP 以及 TCP、UDP 语义属于未来 IP 栈，不在本契约中实现。不支持地址族和畸形包显式失败。

拟议 trait 为 `PacketDevice: Send`：`info()` 返回不可变的代际、MTU 与覆盖范围；`control()` 返回仅绑定该代的可克隆 `PacketControl`；`read_packet(&mut self, out)` 阻塞等待一个包、取消或关闭；`write_packet(&mut self, packet)` 在有界背压下阻塞，直至整包被接受或报错；`close()` 幂等。一个端点需要独占可变借用，因此同一端点不能并发读或写。取消通过独立线程安全句柄执行，不能触达新一代。

契约自身不启动工作线程。未来 runtime 可以由每代专用的工作线程驱动一个端点，但端点仍只能有一个所有者，且阻塞读写期间不得持有核心调度、UI 或平台锁。取消由另一线程通过 `PacketControl` 发起，必须及时唤醒阻塞调用；除非平台语义已确认安全并经过测试，适配器不能仅靠关闭仍被同一调用读取的描述符来唤醒。

所有权与复制规则显式表达。调用方拥有输入和接收缓冲区。接收到的字节仅在本次调用期间借用；适配器必须在返回前释放由适配器持有的分配。写入仅在调用期间借用数据包，适配器必须在返回前复制或把所有权交给 OS。内部接收缓冲短于宿主 MTU 时，在取走任何包之前返回 `PACKET_BUFFER_TOO_SMALL`。绝不把部分写入报告为成功。

背压有界且局限于逐包路径。确定性 `MemoryLink` 为每个方向提供由宿主给定容量的有界包队列。队列满时写者阻塞，直到消费者腾位、取消或关闭；不会为腾出空间而静默丢弃已排队字节。关闭或取消会释放排队包并唤醒等待者。关闭丢弃待处理包、唤醒阻塞的读者和写者，首次返回 `Closed`，随后返回 `AlreadyClosed` 且不重复释放。`cancel_generation` 幂等，唤醒其自身阻塞调用并阻止该代继续使用。

宿主适配器拥有 OS 描述符、创建与销毁、平台保护和与 OS 间的复制。Yone 只拥有被交给它的授权端点，必须在关闭或失败时释放。绝不能从 JSON 携带的任意整数选择、关闭或接管描述符。原型中的 `DeviceGrant` 是结构化令牌而非密码学认证：只有真实宿主适配器在宿主完成授权并创建设备后才会构造它。`PacketSession::attach(None)` 在打开或读取任何内容之前以 `PACKET_NO_AUTHORIZED_DEVICE` 失败。

代际非零且单调。`GenerationGate::activate` 只接受严格更新的代；`admit` 只接收当前代，旧代晚到结果计入 stale 且不暴露其字节。`retire` 只清除当前代。旧代晚到结果不能取消、写入或关闭新设备。重复启动须使用严格更新的新代；重复停止幂等。面向 OS 阻塞调用、就绪与唤醒的生产适配绑定属于未来工作；在 OHOS 上尚未证明同步 trait。

可选平台描述符适配路径（提议，未实现）。若以后选用，则由 `yone-core` 与 `yone-runtime` 之外受 feature 门控的适配器通过显式原生交接接收宿主已授权并完成保护的 OS 逐包描述符，绝不经 JSON、整数配置键或环境变量传递。宿主与适配器必须记录是复制描述符还是移交唯一所有权：若复制，各自只关闭自己的副本；若移交，适配器只关闭一次，宿主不得再次关闭。适配器保持每次调用一个 raw IPv4 包，拒绝或绝不提交超大、截断的包，把 OS 就绪状态映射到阻塞调用且不丢包，MTU 变更只通过替换代际生效，并提供代际内唤醒机制，使取消或关闭能唤醒阻塞 I/O，且描述符与缓冲区只释放一次。重复关闭无害，旧适配器不能唤醒、关闭或写入更新代。保护仍是宿主在流量前确认的前提；适配器不申请 VPN 权限、不创建接口、不修改代理或证书、不绕过 fail-closed 错误。OHOS 的描述符、唤醒与交叉编译行为仍未测试。

### 2. 用户态网络栈比较

至少两条成熟的用户态网络栈可行。本卡只有 `smoltcp` 在离线环境可用并实际编译；`lwIP` 列为未编译备选，不构成实测。

| 评价项 | `smoltcp` 0.14.0（最小 `alloc, medium-ip, proto-ipv4, socket-tcp`） | `lwIP`（后续选定并固定版本） |
| --- | --- | --- |
| 许可证与独立分发 | 上游 crate 元数据标明 `smoltcp` 为 0BSD，`managed` 为 0BSD；实际依赖为 MIT OR Apache-2.0 以及 Unlicense OR MIT；完成常规声明审查后可独立分发。 | BSD-3-Clause 风格 C 库；原则上可独立分发，但采用前须审查固定版源码、声明及平台移植。 |
| MSRV 与工具链 | crate 要求 Rust 1.91（edition 2024）。实测在工作区工具链 1.88.0 下失败、1.95.0 下成功。若保持工作区 MSRV 1.88，采用它存在冲突，除非所有者调整 MSRV 政策或另选并经实测验证的版本。 | 无 Rust MSRV；需要 C 编译器与目标 SDK 集成。本卡未构建。 |
| 依赖图 | 最小特性集在隔离工程中实测编译 8 个 crate，lock 共 18 条（含可选 `defmt` 的仅锁条目）；最小集合不需要默认的 `libc`、`log`。 | 源码引入与移植层会增加项目自维护 C 构建衔接及平台 SDK 耦合；确切依赖图取决于所选移植与配置。 |
| 内存与产物体积 | 宿主机测量：debug 测试二进制 945,696 字节，release 493,040 字节；最小 rlib 合计 debug 约 5.49 MB、release 约 4.62 MB；debug 编译峰值 RSS 约 209 MB。这些是构建测量，不是运行时堆或手机 RSS。运行时 socket 缓冲仍需显式预算。 | 未测量；缓冲池可配置，但手机占用和编译成本仍需实测。 |
| 移动平台 | 纯 Rust、与目标无关的 crate；本卡只测试了宿主机 macOS 执行。未做 OHOS 或其他手机交叉编译，采用前仍须验证。 | 成熟可移植 C，原则上适合嵌入式与手机移植；本卡未测试 OHOS 集成。 |
| IPv4 TCP 与 UDP | 在 Rust 1.95.0 下 debug/release 均通过 IPv4 TCP 确定性回环冒烟（模拟时间 4,000 ms、6 次 poll、交换 27 字节）。未启用或测试 UDP。 | 配置后历史上支持 IPv4 TCP 与 UDP；本卡没有本地源码、构建或流量证据。 |
| 维护与测试成本 | 依赖面小，具备确定性轮询/测试模型；仍需版本固定、安全更新和运行时集成维护。 | 移植成熟的便携 C 栈，但 C 移植维护、配置、构建集成与安全更新需要评审成本。 |
| 证据等级 | 已实测：离线编译、1.88 下 MSRV 失败、1.95 下确定性 TCP 冒烟。未接入 Yone，无 UDP，无 OHOS 构建。 | 本地未验证：离线缓存和工具链中不存在，未编译、未运行。 |

建议只在所有者明确决定如何处理 Rust 1.91 要求后继续评估 `smoltcp`；在声明的 1.88 MSRV 仍有约束时，不能将其加入工作区。仅在授权提供离线源码、支持 OHOS 的移植方案与实测构建证据后，才把 `lwIP` 作为备选。本阶段拒绝自研 TCP 栈：重传、拥塞控制、定时器、重组、窗口与攻击面处理的正确性和维护负担都过高。禁止复制或改写 mihomo 或外部宿主实现。

### 3. 宿主调用时序与所有权

拟议启动顺序：宿主决定仅 IPv4 覆盖是否可接受，若需要 IPv6 则拒绝启动；宿主取得平台授权并创建 VPN 接口；宿主以 fail-closed 方式保护所有所需 socket 或进程流量；宿主创建逐包适配器并把已授权设备包装进 `DeviceGrant`；Yone 接管一个 `PacketSession` 或代际并有界读写 raw IPv4 包；停止、失败、权限丢失或替换时，Yone 仅取消并关闭自己这一代、释放其端点，随后宿主销毁 OS 接口并清理平台状态。

| 资源或动作 | 宿主负责 | Yone 负责 | 失败与释放规则 |
| --- | --- | --- | --- |
| VPN 权限、接口创建与销毁 | 是 | 否 | 平台失败时不得挂接；接口清理仍由宿主负责。 |
| OS 描述符与 socket 保护 | 是 | 不直接访问 OS 描述符 | 任何流量前必须确认保护；保护缺失或丢失即 fail-closed，绝不回落到直连。 |
| 授权后的逐包端点 | 移交前拥有 | `PacketSession::attach` 之后拥有 | 关闭/取消唤醒等待者，并仅释放一次适配器分配；重复关闭无害。 |
| 栈 socket、缓冲与定时器 | 否 | 网络栈获批后由 Yone 负责 | 按代际配置有界池并显式拆除；尚未实现，也没有设备侧预算。 |
| 代际身份与晚到结果 | 提供设备代 | gate 强制只接收当前代 | 旧结果计数后拒绝，不得影响替代代。 |
| DNS/地址映射策略 | 提供接口 DNS 并决定是否拦截 | 使用已接受的核心 DNS 语义 | 无静默直连 DNS 或代理绕过；IPv6 DNS/AAAA 处理需宿主明确决定。 |
| 遥测与诊断 | 宿主 UI/状态 | 仅固定错误码，不含包字节或宿主路径 | 错误不得打印载荷、凭据、路径或原始配置。 |

### 4. 所有者一次验收的决策清单

| 编号 | 待决事项 | 建议选项 | 反对证据或成本 |
| --- | --- | --- | --- |
| D1 | TUN 与逐包边界：是否接受 raw IPv4 逐包边界、同步阻塞语义与代际所有权？ | 接受 `yone-packet` v1 作为可选实验契约，继续宿主适配实验；接入 runtime 与 ABI 前保持隔离，待后续另行接受。 | OS 读写就绪、唤醒、描述符关闭与真实手机调度下的背压尚未验证；缺 IPv6、分片、ICMP。 |
| D2 | 网络栈依赖：选 `smoltcp`、`lwIP` 还是暂缓？ | 若所有者接受把 MSRV 提高到至少 1.91 或解耦 MSRV，优先用 `smoltcp` 做受控评估；否则暂缓或资助离线 `lwIP` 移植探索。 | `smoltcp` 在 Rust 1.88 失败，缺本地 UDP 与 OHOS 证据且尚未集成；`lwIP` 本卡未编译、未测量。 |
| D3 | 保护机制与 fail-closed 策略：保护什么、何时保护？ | 宿主必须在流量前确认 VPN 授权、socket/进程保护且不存在未保护泄漏路径；任何保护不确定都阻断启动/流量。 | 需在真实 OHOS 上用宿主 API 验证；本卡没有真机或模拟器证据。 |
| D4 | ABI 扩展：本卡无变更；以后是否新增可选逐包适配符号？ | 三个旧符号不变；若以后需要，新增独立可选版本化 C ABI，使用不透明句柄与有界调用，绝不接受任意 JSON fd 整数。 | 新 ABI 增加绑定、安全审查与兼容范围；D1–D3 被接受前没有变更 ABI 的理由。 |
| D5 | 默认策略：显式开启 `full-v2`、显式 feature、不得静默直连？ | 保持 legacy 行为、显式 `full-v2`、TUN/UDP capability 为 false，不支持流量 fail-closed。不默认开启 TUN，不新增默认出站。 | 有意限制早期手机实验必须用显式实验构建。 |
| D6 | 03–04 公开应用/查询契约：复用现有 `FullEngine::apply_import`、runtime DNS/查询与组接口，还是新增宿主 API？ | 复用 ADR-0033、ADR-0032、ADR-0029、ADR-0034 已接受边界；03–04 应界定有界宿主子集，只有新语义或 ABI 才另立 ADR。当前不重复立项。 | 现有公开接口尚未形成稳定手机宿主 RPC 契约。 |
| D7 | 10 的 DNS/域名映射：现有 nameserver-policy、hosts 与 runtime DNS 是否足够承载 TUN DNS？ | 复用上文已接受 DNS ADR，并让宿主传入的 DNS `172.19.0.2` 保持为配置；任何 fake-IP、嗅探、DNS 拦截或新域名映射语义均须新 ADR。 | TUN DNS 查询与 AAAA/IPv6 行为需要宿主明确设计；既有 ADR 不定义 fake-IP 或 TUN 拦截。 |
| D8 | 12 的测速与吞吐租约：是否授权新的实测吞吐租约模型？ | 未发现已接受的租约 ADR。所有者须决定 12 仅使用既有有界健康探测，还是引入需新 ADR 的吞吐租约功能；不得把延迟滞回或健康探测当作吞吐证据。 | 新测量负载、租约隔离、取消与公平性影响核心调度与安全，需另立范围。 |
| D9 | 14 的组选取语义：仅保留现有手动选择与扁平自动组，还是新增组类型/策略？ | 当前语义复用 ADR-0029、ADR-0034、ADR-0036 及有界健康探测 ADR；任何新组类型、延迟评分变更或多标准选择都需新 ADR。当前不重复立项。 | 扩大策略可能静默改变路由；现有证据只覆盖既有扁平组。 |
| D10 | 08 与 15 的 UDP 协议子集：哪个已有 TCP 支持的加密协议扩展 UDP 子集？ | 仅作候选：在一个显式命名 Shadowsocks 节点上支持 Shadowsocks SIP004 AEAD UDP（ChaCha20-Poly1305 与 AES-128/256-GCM），复用 Yone 既有 TCP 协议支持与已缓存的 AES-GCM、ChaCha20Poly1305 crate。 | 本地没有独立 UDP 对端二进制（有 `go`，无 `ssserver`/`sslocal`/`go-shadowsocks2`）；SIP004 UDP 成帧、防重放、NAT 映射过期与中继行为须用固定版独立本地对端在回环上验证。02 未实现或测试。验证成本：固定并审查独立对端，产出 SIP004 成帧与两种 AEAD 的 nonce/tag 向量，在回环上验证防重放、NAT 映射过期与代际生命周期；工作量尚未界定，须在 D10 接受后另立专项卡。 |

D10 是面向 08 与 15 的候选，不是已接受的协议承诺。15 须先有独立回环回归与生命周期证据，才能声明 UDP 支持；02 不新增 Shadowsocks UDP。03–04 只有在独立契约内可推进，生产数据面须等待 D1–D5 被接受。

### 5. 可执行的排期分支

以下分支只是排序提议，不是已接受的卡计划。只有所有者可选择分支或接受 ADR。

| 分支 | 触发条件 | 允许的后续工作 | 停止或退出条件 |
| --- | --- | --- | --- |
| A | D1、D3、D5 已接受；D2 接受提高或解耦 MSRV，并授权离线 `smoltcp` 评估。 | 在独立已接受契约内推进 03–04；另立卡做 feature 门控宿主适配探索与 `smoltcp` 集成探索，不进入 runtime 默认路径。 | OHOS 交叉编译、移植、保护或运行时预算测试失败即停止；此前不声明生产 TUN 或 UDP。 |
| B | D1 已接受，但 D2 暂缓或 MSRV 保持 1.88。 | 保持 `yone-packet` 可选；继续确定性契约与适配就绪原型；独立推进 03–04。 | 不得把 `smoltcp` 或 `lwIP` 加入工作区；栈集成与生产数据面保持阻断。 |
| C | D2 在授权离线源码与 OHOS 移植方案后选择 `lwIP`。 | 在工作区依赖之外隔离做 `lwIP` 构建、移植、回环 TCP/UDP 与内存测量；保持 `yone-packet` 中立。 | 许可证、移植、工具链或内存证据失败即停止；未经新决定不得增加默认依赖。 |
| D | D1、D3 或 D5 被拒绝，或无法证明手机上 fail-closed 保护。 | 暂停生产 TUN 工作；按所有者指示保留或移除可选契约；legacy、`full-v2` 与 C ABI 不变；03–04 可在独立契约下继续。 | 不默认开启 TUN，不回落直连；不声明手机数据面。 |
| E | D6–D10 未决或仅部分接受。 | 只实现已接受子集；D10 UDP 必须有固定版独立本地对端，以及回环成帧、AEAD、防重放和生命周期测试。 | 未授权的 fake-IP、吞吐租约、新组策略或 Shadowsocks UDP 保持阻断。 |

## 备选与取舍

拒绝用 JSON 或整数字段传递描述符来承载逐包数据：这会给每包带来序列化开销、所有权歧义以及不安全的关闭描述符能力。拒绝把 raw IP 包暴露为字节流的接口：那会丢失包边界，并让写入把无关数据包拼在一起。拒绝把 TUN 并入 legacy 引擎或默认启用：那会在未接受前改变平台与安全边界，并破坏现有 capability 保证。拒绝自研完整 TCP：风险与维护负担不成比例。在 MSRV 获批前直接把 `smoltcp` 加进工作区 lockfile 也被拒绝，因为会静默抬高或破坏声明的构建下限。

## 后果、迁移与回退

如获接受，本 ADR 只授权实验契约与受控栈评估，除非所有者明确记录更大范围。现有配置、legacy 行为、`full-v2` 行为、UDP/TUN capability 报告与三个 C ABI 导出不变。回退只需移除可选 `yone-packet` 工作区成员、其测试与文档更新；没有持久用户数据、runtime 路由或 ABI 迁移。未来平台适配器或网络栈集成必须独立 feature 门控，并在提出生产声明前有自身可接受决定与回退点。

本卡后仍存在的缺口：没有生产 OS 适配器、没有网络栈与契约集成、没有真实 TUN、UDP/ICMP/分片/重组或 IPv6 数据面、没有手机 DNS 泄漏或保护测试、没有 runtime 内存预算与稳定手机 ABI。Q0 保持 incomplete，10 条静态未验证声明不变。计划中或未验证能力必须如实标注。

## 验证与评审

实验 crate 无外部依赖并禁止 unsafe 代码。确定性测试覆盖 MTU 1400 与 1280 下有效双向 raw IPv4 包、伪造/畸形与 IPv6 拒绝、MTU 边界与超大包拒绝、满队列背压与顺序、取消阻塞读者、重复关闭、旧代晚到结果、无授权拒绝、两个独立设备实例和编译期自定义消费者。`smoltcp` 隔离构建与回环冒烟只对确切 0.14.0 crate、最小特性集和 Rust 1.95.0 成立；1.88.0 的 MSRV 失败记录为阻断结果。`lwIP` 未编译。对 UDP、OHOS、运行时内存或宿主保护不作实测声明。

评审应分别接受、修订或拒绝 D1–D10 每一项。未经所有者签核，不得把本 ADR 标为 Accepted。Codex 对 02 的只读验收不等于自批这些决定。

English: [English](../../en/adr/0095-host-owned-packet-device-boundary-and-stack-selection.md) | [简体中文](../../zh-CN/adr/0095-host-owned-packet-device-boundary-and-stack-selection.md)
