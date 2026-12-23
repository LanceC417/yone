[English](../en/compatibility.md) | 简体中文

# Yone 兼容性与协议支持基线 v1.0

| 项目 | 内容 |
| --- | --- |
| 状态 | v1.0，2026-12-21 制定；是范围和验收基线，不是已实现清单 |
| 权威范围 | 兼容声明口径、协议/传输目录、分批范围、配置/规则/组/DNS 目标、新增与退役流程 |
| 不做的事 | 不替代[架构不变量](architecture.md)、[测试门禁](testing.md)、[Q0 蓝图](test-foundation.md)、[导入基线](import.md)或当前代码与实测记录 |
| 命名参照 | 固定版本的 [mihomo 官方元文档](https://github.com/MetaCubeX/meta-docs/tree/0ec4dad4496d905b42db3794c49b2ce690a13a5b)，用于查漏和核对名称；不是实现来源，也不表示与任一 mihomo 发行版行为等价 |

「必须/不得」是立项约束；**B1–B4 是交付依赖顺序，不是日期承诺**。表中的「计划」不表示代码已经存在。只有实测证据、版本、范围和限制齐全的能力，才可以写入「已实测」；当前只有第 2 节列出的回环切片。

## 1. 兼容声明口径

Yone 接受 Clash/mihomo 风格配置作为长期迁移入口，但把兼容分成四个独立声明；完成一个不等于完成另外三个。用户通过粘贴、文件、剪贴板、分享、二维码或订阅链接带入配置的渠道与格式，另按[配置导入与格式兼容基线](import.md)验收；能识别文本不等于具备协议或策略能力。

| 维度 | 成立的含义 | 成立所需证据 | 不自动包含 |
| --- | --- | --- | --- |
| 配置兼容 | 能按明示 profile 读取、规范化和校验配置 | 正反样例、边界/畸形输入、诊断位置与能力检查 | 流量能走该协议、所有参照字段都生效 |
| 策略兼容 | 规则、解析路径、组选择、重载等语义在声明范围内一致 | 固定参照版本的黑盒差分、确定期望与差异处置 | 配置格式解析成功、任意脚本/未文档化行为一致 |
| 线协议互通 | 指定协议模式/传输在真实网络两端互通 | 公开规范/标准向量、至少一个独立实现作对端、双向载荷与失败用例 | 支持该协议所有历史版本、所有传输组合或同等性能 |
| 宿主可用 | 某 OS/设备能通过真实系统接入并安全停止 | 对应真机/真系统 T7/T8 证据 | 编译成功、模拟器或其他平台经验可替代 |

- **禁止以偏概全**：不得作出「全兼容 mihomo」「完全等价」「支持某协议」等笼统声明而不写明模式、方向和已验证版本。发布、UI 与 README 必须使用「已验证」「当前切片」「规划」三类文字；路线批次不等于已有能力。
- **先识别，再校验，再启用**：配置可解析不等于可运行。启用前，Yone 必须验证所有影响路由、解析、认证、传输、系统接管或安全默认值的字段。任一必需能力不受支持时，Yone 必须明确失败，不得把目标当作 DIRECT、跳过规则或默认关闭校验。
- **兼容不等于复刻缺陷或内部实现**：Yone 不承诺相同日志文案、内存布局、错误内部细节、脚本运行时或性能跑分。参照实现的明显漏洞或不安全默认不得继承为产品默认；需要放行时，只能由显式配置承担风险，不得静默降级。
- **适用规则的表述不越界**：mihomo 的规则、组、DNS、嗅探/假 IP、平台接入和控制接口按类别逐类登记。本文列出的类别构成已知全量目录；这不等于已为所有字段或组合编写验收向量。新增项按第 8 节扩展，已在目录中的 B3/B4 项不因尚未施工而消失。

## 2. 当前实测边界（v0.1 回环切片）

**当前记录状态（2026-12-23 验收续作；已记录本轮新鲜本地候选实跑，Q0 仍未完成）。** 下文的 v0.1 回环边界与此前已接受基线仍为已交付内容；早先带日期的聚合总数是历史记录。本轮续作记录 **306 项 Rust 测试通过（0 失败、0 忽略）**——core 76、runtime 85、FFI 38、testkit 107——以及 Python 3.15.3 与 3.9.6 下各 **161 项自测通过**。Q0 仍为 incomplete，尚未退出。新鲜本地原始源码覆盖率在匹配的 Rust 1.85.0 / LLVM 19.1.7 工具下测得；它含内联测试，不是仅生产代码。S5 的 ADR-0023 至 ADR-0031 切片仍为 Proposed；C3/C4 现有有界、默认关闭、仅 Rust 的实验候选，并非已接受能力或生产部署。

生命周期批（沿用 ADR-0012 既有完成语义，不改写该已接受 ADR）在运行期间回收已完成的跟踪任务，不再只在关停时 join。ProbeEnv 测试观察真实跟踪集合而非只看 active 计数：串行和有界并发战役各自超过 128 次会话；空闲时真实长度回到零，持有会话时峰值受并发上限约束并达到上限，资源租约归零；stop 回收全部在途任务，分别记录正常完成、零字节取消与 panic/错误。未首次 poll 的 accept 任务完成守卫关闭启动/重绑幽灵 `running` 窗口；取消 stop 等待不会提前发布清理完成，后续 stop/status/start 观察真实清理，最后 Engine 所有者 Drop 不在析构内阻塞。显式 stop 仍等待清理；最后所有者 Drop 是非阻塞协作兜底。FFI 退役、回滚和幂等约束不变。这是有界本地证据，不证明所有停止交错或真实时钟时延；见 [TokioEnv 退出契约](architecture.md)。

普通 HTTP 批把普通转发与隧道分开（已先实现，但受 [ADR-0022](adr/0022-plain-http-response-only-relay-amendment.md) 的项目所有者决定约束，该 ADR 为 Proposed）。经校验的无请求体 GET/HEAD 只重写并提交一次，之后只有上游响应字节流回客户端；随头部预取或后来到达的客户端字节均不转发；上游正常 EOF 即使客户端仍保持写半关，也正常完成响应、字节计数和许可释放。CONNECT 与 SOCKS5 保持双向半关闭和初始负载；建立后的中继不受握手计时器约束。Connection 提名字段按大小写不敏感剥离，绝对形式 Host 按实际拨号 authority 重写；分帧只认 Transfer-Encoding，与逐跳元数据 TE 分开；Trailer、Upgrade 和不适用代理认证字段在本子集丢弃。Content-Length 仅经 SP/HTAB 裁剪后校验 ASCII 数字；端口只接受十进制数字；畸形/不支持的 400/501 行为在拨号前测试。SOCKS5 非零 RSV 在 DNS/拨号前拒绝。实际绑定地址回报和更细拨号失败映射仍未实现，见 [ADR-0021](adr/0021-socks5-reply-address-and-failure-mapping.md) 提案。可控分段与独立 Tokio 回环源站覆盖普通 HTTP/1.0 与 1.1 GET/HEAD、响应 EOF、慢速流、取消，以及拒绝时零 DNS、零连接、零上行业务字节；不证明完整 RFC 9110/9112 一致性、跨平台延迟数据关闭行为、普遍防走私或响应总时限/大小上限。

FFI 批要求最外层 JSON 为对象、`runtime.*` 参数为对象（`core.info` 可省略或为 null）；使用保留顺序的严格反序列化器在重复键所在层级拒绝，而非先转 Value；未知字段、类型、编码、大小和脱敏规则保持。原始 JSON 经真实导出符号覆盖等长位置数组、重复字段、正常参数换序、稳定错误码及无句柄/监听/实例副作用。两个 unsafe 析构函数写明有效 NUL 终止输入、缓冲区存活、同库一次释放、NULL 与 unwind 前提。请求字符串先按 C 字符串读取，再实施解码后的 2 MiB 上限，宿主必须预检分配；符号、ABI 版本、信封、依赖及全局注册表上限均未改变。见 [FFI 契约](ffi.md) 与[双语错误码目录](error-codes.md)。

开发工具批使模糊回放只接受数据，执行程序来自可信本机构建或显式本地 probe，限制回放大小/时限并脱敏公开报告；覆盖率明确标记原始 `src` 含内联测试，拒绝工具链不匹配、工具成功退出时的 LLVM 警告及畸形/漂移证据，并记录新鲜本地原始源码基线。声明的 MSRV 是 Rust 1.88（由锁定的 DNS/URL 依赖图抬高；尚未记录 1.88 精确最低版本执行）；`scripts/check_toolchain.py` 从 Cargo.toml 读取它，要求活动 rustc/cargo 不低于该版本，并核验 [reports/msrv-1.85-execution.json](../../reports/msrv-1.85-execution.json) 中隔离精确最低版本实跑证据。2026-12-23 rustc/cargo 1.85.0 通过 `cargo test --workspace --locked --offline`（306 项通过、0 失败、0 忽略）；普通宿主验证使用 rustc/cargo 1.95.0。Python 工具旧语法声明与实测记录见[测试门禁](testing.md)（3.9.6 与 3.15.3 各 161 项自测）。Clippy 是无需全局 allow 的可重复严格门禁。

配置/testkit 批新增 6 项核心边界测试和 15 项 testkit 边界测试，覆盖 DOMAIN-KEYWORD 不可匹配值、原始 Unicode 与 ASCII A-label 域名、IPv6 校验/no-resolve 边界（保留 IPv6 文字地址可被关键词命中的既有事实）、MemoryNetwork 取消安全的 Connect 等待者、临时端口耗尽/游标/范围复用，以及 scripted peer 有界 ReadHead 达到上限仍无终止符时及时失败。生产配置语义不变；[ADR-0018](adr/0018-domain-keyword-validation-and-leading-dot-semantics.md)、[ADR-0019](adr/0019-explicit-unicode-idna-and-a-label-boundary.md)、[ADR-0020](adr/0020-yaml-parser-replacement-compatibility-and-regression.md) 仍为 Proposed，本轮不替换 `serde_yaml`。
供所有者评审的 S5 候选记录仍在 [ADR-0023 至 ADR-0031](adr/index.md) 下保持提议状态，均非已接受基线决定。仅精确顶层 `s5-outbound: named-tcp-v1` 设置启用严格校验的纯 TCP HTTP 代理（CONNECT，可选 Basic 认证）和 SOCKS5（无认证或 RFC 1929 用户名/密码）命名出站路径；缺省、null 或其他旧声明保持原行为。[ADR-0029](adr/0029-explicit-manual-select-groups-candidate.md)（**C2**）仍是候选核心策略：仅与精确命名 profile 一起的精确 `s5-select: manual-select-v1` 解析确定性显式手工选择组；没有健康探测、按排序择优、故障转移、回退、重试或自动 DIRECT。候选不增加 TLS 或 UDP；ADR-0027 仍是未来信任边界提议。[ADR-0028](adr/0028-dns-responsibility-and-target-preservation.md)（**C1**）仍是提议中的边界澄清与纯核心契约。[ADR-0030](adr/0030-atomic-config-snapshot-reload.md)（**C3**，Proposed）现有默认关闭、仅 Rust 实验 API `Engine::reload_config`：不可变完整快照、单调代际、原子拒绝、连接固定、stop 优先生命周期及最后租约回收；无 FFI、CLI、文件监视、信号、重新绑定或会话迁移。[ADR-0031](adr/0031-offline-import-preview.md)（**C4**，Proposed）现有纯 Rust 实验 API `preview_config_bytes`：有界候选与可选显式基线字节、全有或全无严格解析、最小化非秘密投影与粗粒度语义差异；无 FFI、CLI、文件读取、应用权限或生产启用。两者均未接受；有界合成回环测试不建立真实远端互操作、生产就绪或 Q0 退出。

**早先快照是历史，不是当前总数。** 修复前 2026-12-22 记录为 162 项 Rust 测试（core 35、runtime 17、FFI 32、testkit 78），其覆盖率混用 rustc LLVM 22.1.2 与 Apple LLVM 21.0.0 工具；原始源码数字（95.97%，1998/2082）虽含内联测试却被误标生产，当前工具拒绝该不匹配。被取代的基线 181 变异战役与更早报告仍为历史。本轮续作有意将 [reports/q0-coverage.json](../../reports/q0-coverage.json) 替换为 2026-12-23 在精确 Rust/Cargo 1.85.0 与匹配 LLVM 19.1.7 下测得的新鲜原始源码基线（SHA-256 `90f14270dbef6603f4af547fbd59d531b3e4fcc92daa60713861232f24f728dd`）：生产范围原始聚合行 94.18%（5342/5672）、core 98.78%、runtime 91.97%、FFI 94.85%、仅开发 testkit 94.29%。活动宿主 Rust 1.95.0 / 匹配 LLVM 22.1.2 运行虽退出 0，仍因 `warning: 94 functions have mismatched data` 被拒绝。当前覆盖是含内联测试的原始源码，不是仅生产代码；分支覆盖不可用且阈值仍未验证。

| 配置/行为 | v0.1 实际状态 | 边界 |
| --- | --- | --- |
| YAML 顶层 mapping；数字标量；`mode`、`mixed-port`、`bind-address`、`allow-lan` | 支持子集，含明确默认值与容差 | 非法 YAML 语法/限制、空文档和非 mapping 根值报错。超出 YAML/u64 可表示范围的数字标量在解析层以 `CONFIG_YAML_INVALID` 失败，不是 `INVALID_PORT`。`mode` 省略/null 默认 `rule`；仅接受 `rule`/`direct` 的 ASCII 大小写变体并规范为小写，其他字符串为 `UNSUPPORTED_MODE`，非字符串为 `INVALID_CONFIG`。`mixed-port` 省略/null 默认 7890；0 请求操作系统分配端口，其余只接受 0..65535 的整数（否则 `INVALID_PORT`）。`bind-address` 省略/null 默认 `127.0.0.1`；存在的字符串去除首尾空白后解析为 IP 字面量，且仅允许回环绑定。`allow-lan` 只接受 `false`（或省略/null）；`true` 为 `UNSUPPORTED_FIELD`，其他类型为 `INVALID_CONFIG`。 |
| `proxies`、`proxy-groups` | 仅声明 | 保留脱敏摘要用于诊断；选到节点返回 `unsupported` 并拒绝，不连接、不回退 |
| `log-level`、`ipv6`；`dns`、`tun` 等其他顶层段 | 解析/校验，或忽略并警告 | `log-level` 省略/null 默认 `info`；存在的字符串规范为 ASCII 小写，必须是 `silent`、`error`、`warning`、`info` 或 `debug`，否则为 `INVALID_CONFIG`（含非字符串）。`ipv6` 边界详见下文。上述行为均不表示日志、IPv6、DNS 防泄漏或 TUN 已实现；**v0.1 忽略 `dns`/`tun` 只是当前边界，目标版本必须按第 6 节在不满足启用条件时拒绝** |
| 规则 | `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`、`IP-CIDR6`、末尾 `MATCH` | 精确域不匹配子域；后缀匹配遵守标签边界；IP 规则必须显式使用 `no-resolve` 且只匹配 IP 字面量；必须有且仅有一个末尾 `MATCH`；其他规则明确拒绝 |
| 入站 | 回环 `mixed`：HTTP CONNECT、纯 HTTP GET/HEAD 正向代理、SOCKS5 无认证 CONNECT | 无 UDP ASSOCIATE、认证、TUN/透明接管、系统 VPN 或服务端监听 |
| 出站 | 仅 `DIRECT`、`REJECT` | 对 HTTP CONNECT、纯 HTTP GET/HEAD、SOCKS5 CONNECT 的直连与拒绝处理；无远端代理、命名组、健康检查或故障转移 |
| 控制/观测 | 进程内 C ABI / NAPI 与有限 UI 计数（宿主、NAPI 与 UI 工作位于本仓库之外）；配置只由运行时嵌入/FFI 传入 | 无 mihomo 外部控制 API；无面向用户的文件、粘贴、剪贴板、分享或扫码导入；无订阅拉取或更新；无动态配置；无独立服务。见[导入基线](import.md) |

审查任何「已支持」声明时，以本表和可重跑证据为准；下文的 B1–B4 都是目标。

以下边界是本切片对六类规则和 `ipv6` 的实测口径，仅描述当前核心，不构成对 mihomo 配置或路由全面兼容的声明。

- **主机规范化与 A-label。** 目的主机先去掉首尾 Unicode 空白；去空白后最多 255 字节。带方括号的主机必须是 IPv6 字面量。否则先尝试标准库 IPv4/IPv6 解析器，并采用其规范文本。其余主机按 ASCII 转小写，去掉一个末尾根点，长度必须为 1–253 字节，且仅接受 ASCII 字母、数字、`-`、`_`、`.`，不得含空标签。原始非 ASCII 主机标签（如 `bücher.example` 或 `例え.example`）返回 `INVALID_HOST`。不做 IDNA/UTS #46 映射、punycode 编解码或非 ASCII 大小写折叠。ASCII `xn--` 标签只是不透明域文本：拼写按 ASCII 转小写，但不校验其载荷，也不与 Unicode 拼写比较；因此 `bücher.example` 规则和 `xn--bcher-kva.example` 规则彼此不同。
- **域规则值。** `DOMAIN` 与 `DOMAIN-SUFFIX` 的值先去掉首尾空白以及首尾所有点，再按 ASCII 转小写并执行同一套 ASCII 域校验；值内部不得出现空标签。`DOMAIN` 只匹配完整规范化主机；`DOMAIN-SUFFIX` 只匹配后缀本身或标签边界点之后的后缀，不匹配任意部分标签。
- **关键词规则值与匹配。** `DOMAIN-KEYWORD` 的值去掉开头所有 ASCII 点并按 ASCII 转小写后保存。末尾点有语义，其他位置的点按字面参与匹配。保存值必须非空，且不得含 ASCII 空白或 ASCII 控制字节。其他字节按原样接受，包括 `*`、`?`、`/`、`[`、`]`、全角冒号、Unicode 字母以及值内部的非 ASCII 标点或空白；其中一些永远不可能出现在规范化主机中。匹配就是规范化主机上的普通子串包含判断，也作用于规范化的 IP 文本。因此标点或 ASCII 冒号关键词可以命中 IPv6 字面量；`DOMAIN-KEYWORD` 没有字面量类型闸门，也没有域语法白名单。规则按配置顺序求值，所以 IP 规则之前的关键词可先命中字面量，而命中的 IP 规则之后的关键词不会到达。
- **IP 规则与 `no-resolve`。** `IP-CIDR` 只接受 IPv4 网络，`IP-CIDR6` 只接受 IPv6 网络。两者都要求显式第四字段为 `no-resolve`（ASCII 大小写不敏感）；省略或提供其他选项会被拒绝。它们只匹配已被识别为自身地址族的 IP 字面量且位于网络内的目的主机；IPv4 映射的 IPv6 字面量仍是 IPv6。域名、看似地址的名称或另一地址族的字面量不会命中，也不会触发解析。`no-resolve` 记录这种仅字面量行为，不是启用 DNS 或隐藏查询的开关。
- **`ipv6` 开关。** `ipv6` 可以省略、为 `null`、`true` 或 `false`；其他值（包括带引号字符串和数字）返回 `INVALID_CONFIG`，消息为 `ipv6 must be a boolean`。接受的开关不保留在解析摘要里，也不启用、停用或改变核心路由与监听选择。无论开关省略还是为 false，`IP-CIDR6` 都仍对 IPv6 字面量分类，回环 IPv6 `bind-address` 也仍走现有回环绑定检查。这是配置与判定证据，不是对端到端 IPv6 代理或系统栈支持的声明。

**尚待决定的提案，不是已接受基线决定：** [ADR-0018](adr/0018-domain-keyword-validation-and-leading-dot-semantics.md)、[ADR-0019](adr/0019-explicit-unicode-idna-and-a-label-boundary.md)、[ADR-0020](adr/0020-yaml-parser-replacement-compatibility-and-regression.md)、[ADR-0021](adr/0021-socks5-reply-address-and-failure-mapping.md) 及直到 ADR-0031 的记录仍为 Proposed。ADR-0018–0020 探讨更严格关键词配置、显式 Unicode/IDNA 边界与未来 YAML 解析器替换要求；均未接受。[ADR-0022](adr/0022-plain-http-response-only-relay-amendment.md) 记录本地已实现的纯 HTTP 修复方向修订，也仍为 Proposed 待所有者决定。ADR-0023–0031 同样仍为 Proposed：命名出站/手工选择及 C3/C4 是本地合成证据候选；C3/C4 仅 Rust 实验 API 不授权生产启用、FFI/CLI 暴露、自动重载/应用或接受。已交付基线行为的断言仍有效。

## 3. 远端出站协议目录

先冻结的方向是「出站客户端连接节点」；入站服务端另列。类型名按命名参照的 `type` 值识别；每个类型的 profile 必须列清版本、模式、地址族、认证、流/UDP、传输与安全组合。**协议名出现在表里，不表示任意传输都可与之任意拼接**；未列入已验证 profile 的组合必须在编译或能力检查时拒绝。

| ID | 协议 / 类型名 | 主线验收范围（先做这些，全部计划） | 批次 |
| --- | --- | --- | --- |
| Y-P01 | HTTP / `http` | 上游 HTTP CONNECT、Basic 等代理认证、上游 TLS；目标域名透传；无 UDP | B1 |
| Y-P02 | SOCKS5 / `socks5` | 无认证与用户名密码认证；CONNECT；UDP ASSOCIATE；IPv4、IPv6 与域名目标；远端解析与错误映射 | B1 |
| Y-P03 | Shadowsocks / `ss` | 现代 AEAD 及 2022 系列；TCP/UDP；SIP002 与官方规格；旧流密码算法只作显式迁移项 | B1 |
| Y-P04 | VMess / `vmess` | 现代 AEAD 身份/载荷；TCP 与主流流式传输；UDP over stream；旧 `alterId`/MD5 迁移兼容单列 B3，不用于新配置默认 | B1 |
| Y-P05 | VLESS / `vless` | 身份校验；TLS/REALITY；Vision 流控；TCP/UDP over stream 及对应受支持传输；不自行设计加密算法 | B1 |
| Y-P06 | Trojan / `trojan` | TLS 节点；认证；TCP 与 UDP 语义；TLS 可见传输；默认证书/SNI 校验与显式覆盖分离 | B1 |
| Y-P07 | WireGuard / `wireguard` | 标准握手、密钥、PSK、允许地址、双栈与保活；通过受策略约束的网络接口转发；不自写密码学 | B2 |
| Y-P08 | Hysteria2 / `hysteria2` | QUIC 认证；双向流；UDP 转发；证书校验；带宽控制；Salamander 混淆；端口跳跃；Realm 等扩展单列，不默认继承 | B2 |
| Y-P09 | TUIC / `tuic` | v5 为基线：QUIC；Token 或 UUID+密码身份；TCP/UDP relay；流复用；取消与限额；v4 兼容单列 | B2 |
| Y-P10 | AnyTLS / `anytls` | TLS、认证、TCP/UDP、会话复用与填充策略的互通；不把参照实现的偶然行为当作规范 | B2 |
| Y-P11 | Hysteria（v1） / `hysteria` | 历史节点迁移；认证、QUIC、代理/UDP 模式及配置字段按固定规范验收 | B3 |
| Y-P12 | TUIC v4 / `tuic` | 历史 v4 节点迁移；与 v5 分开声明，v5 成功不得代替该项 | B3 |
| Y-P13 | ShadowsocksR / `ssr` | 旧节点显式迁移；仅接受有公开规范且仍在维护的密码/协议组合；弱算法默认关闭并醒目告警 | B3（条件） |
| Y-P14 | Snell / `snell` | 当前节点互通；仅在存在合法公开规格或授权独立对端时启动；不靠复制或反编译 GPL 实现补齐兼容性 | B3（条件） |
| Y-P15 | SSH / `ssh` | 标准密钥/密码认证；目标转发及有限流语义；不预先承诺 UDP | B3 |
| Y-P16 | Mieru / `mieru` | 对应版本的 TCP/UDP 传输、认证与混淆参数；仅在公开规范和独立对端都齐备后确定 profile | B3 |
| Y-P17 | Sudoku / `sudoku` | 服务器/认证、对应 TCP/UDP 模式及边界；仅在协议规格与测试对端稳定后才可以提出升格声明 | B3（条件） |
| Y-P18 | ShadowQUIC / `shadowquic` | 当前公开规范支持的 QUIC 版本；身份认证；流与 UDP over stream；JLS 等依赖单独验证 | B3 |
| Y-P19 | TrustTunnel / `trusttunnel` | 身份认证；TLS 与 QUIC 两种承载的实际支持范围；TCP/UDP；复用；基线在对固定版本实测后再细化 | B3 |
| Y-P20 | MASQUE / `masque` | IETF H2/H3 隧道；代理/目标模式与 IP 栈语义；作为拥有独立 profile 的新协议体系，不当作普通字节流 | B3 |
| Y-P21 | OpenVPN / `openvpn` | 受控 TUN 语义；证书与账号认证；UDP/TCP；数据通道密码；多种模式需要 L3，先有 ADR 再冻结支持矩阵 | B4 |
| Y-P22 | Tailscale / `tailscale` | 身份/状态目录；控制面/DERP；路由与出口节点；需要持久状态与资源预算 | B4 |
| Y-P23 | EasyTier / `easytier` | 虚拟网络身份；对等发现/传输；路由与出口节点；与普通出站分开建模 | B4 |
| Y-P24 | ZeroTier / `zerotier` | 网络 ID；身份状态；L2/L3/MTU 与底层传输；不将封包适配简化为 TCP 隧道 | B4 |

**边界说明**：

- B1–B2 是首批主线必须逐项验收的十类。先建立 TCP 基础闭环，再扩展到 QUIC/UDP/复用，不要求一次发布全部交付。B3 是长尾与新旧过渡项。B4 需要控制面、持久身份与虚拟网络栈的系统级集成，不得冒充为「再包一层 SOCKS」。
- 旧版本、旧算法、专有协议或实验特性，只有单列 profile 并有实测证据才可以声明。因缺少合法规范、维护中的库或独立对端而无法验证的项保持条件状态。没有安全默认可用时，Yone 必须明确拒绝，不得以兼容为名恢复过时弱密码套件。
- 仅复用公开协议规范、行为观察、标准和自建测试。不得把 GPL 参照实现的源码复制进 Yone。许可证、依赖与商标边界遵循[架构基线](architecture.md)和项目 [README](../../README.zh-CN.md)。

## 4. 入站与系统接管

| 能力 | 目标范围 | 当前与边界 |
| --- | --- | --- |
| 本地代理入站 | HTTP、SOCKS5、Mixed；认证、IPv4/IPv6/域名、TCP/UDP ASSOCIATE、错误与限额完整 | 当前仅有回环子集；非回环监听必须有明确授权与认证策略；不得默认暴露开放代理 |
| TUN | 各 P0 平台通过平台桥提供虚拟网卡/系统路由；内核只运行与平台无关的数据面；流/DNS/ICMP/分片/MTU 语义明确 | 规划；由 S6 与 L3 数据面专项推进。Rust 协议能正常工作并不代表 VPN 可用，不得如此宣称 |
| Redirect / TProxy | 确实支持的宿主（例如 Linux）提供透明捕获，并明确平台与权限限制 | 规划，按平台适配；不得推广为全平台通用 |
| 服务端代理监听 | 对应出站协议已验证后，为目标协议提供 mihomo 风格的服务端监听：HTTP/SOCKS5/Mixed、Shadowsocks、VMess、VLESS、Trojan、AnyTLS、Snell、Mieru、Sudoku、TrustTunnel，以及 QUIC 类协议 Hysteria2（含 Realm）、TUIC v4/v5、ShadowQUIC | 规划且独立声明；出站成功不推出服务端支持。每项必须有独立的客户端→Yone 对端实测、认证/滥用限额与资源隔离 |

服务端开放公网端口、TLS 终止、证书加载、用户认证、UDP 反射/放大和并发准入属于独立安全审查面。测试与研发中可以使用自建对端，但仅供测试的对端不得计作生产服务端能力。

## 5. 协议依赖的传输与安全层

传输与安全层作为独立 profile 复用，不为每个协议各复制一套；密码学交由维护中的密码学、TLS 和 QUIC 库承担。各协议的验收组合以其 profile 为准；以下是预定的覆盖目录：

| 目录项 | 目标与依赖 | 批次 |
| --- | --- | --- |
| TCP 与 TLS 核心 | TCP 流、TLS 1.2/1.3、SNI/ALPN、证书链/主机名/到期校验、显式 `skip-cert-verify`/SNI/ALPN 参数及其安全风险边界；客户端指纹能力按可验证兼容面单列 | B1 |
| TLS 扩展 | REALITY 随 VLESS 优先；ECH、ShadowTLS、Restls、JLS、TLSMirror 等扩展按公开发布规格、维护状态、独立对端、密码学与安全审查逐个加入，默认不与普通 TLS 混为一项 | REALITY：B1；其余按证据逐个评估（B3 起） |
| WebSocket / HTTPUpgrade | RFC6455 帧与掩码、路径/头/超时/背压、early data 及 HTTPUpgrade 模式分别验证，不依赖浏览器环境假设 | B1 |
| HTTP/2 与 gRPC | 流控、多路复用、取消与资源回收、host/path/service-name、ALPN 与 TLS 承载 | B1 |
| XHTTP / mKCP / Mekya | 参照文档中的分块、上下行、会话/缓冲或固定传输参数；尤其 XHTTP 改动快，只冻结选定版本 profile，不自动追新 | XHTTP 在 B2 后评估；其余为 B3 条件项 |
| QUIC 基础 | 标准 QUIC/TLS 1.3、流控、连接迁移/超时/0-RTT 的明确选择、拥塞控制与安全边界；由 Hysteria2/TUIC/ShadowQUIC/MASQUE 等需求驱动 | 随 B2；首个 QUIC 协议即验证基础 |
| 协议扩展 | Hysteria2 的 Salamander/端口跳跃/Realm，AnyTLS padding/session、gRPC 多路复用等特性各自有独立开关与验收；基础互通不自动代表支持附加扩展 | 随所属协议逐项 |

## 6. 配置、规则、组、DNS 与控制面目标

### 6.1 配置、订阅与 Provider

| 范围 | 目标 | 边界 |
| --- | --- | --- |
| Clash/mihomo 风格配置 | 按所属能力接受 `proxies`、`proxy-groups`、`rules`、`sub-rules`、`proxy-providers`、`rule-providers`、`dns`、`tun/listeners`、`tunnels`、`mode`，以及常规端口/绑定/日志/嗅探/性能开关，或明确拒绝 | 目标不是只解析字符串；影响激活的未支持字段不得忽略。非行为元数据（例如图标/展示）可以忽略并告知，分类表随实现推进而固化 |
| 配置模式 | `rule`、`global`、`direct` 及现有严格 `rule` 模式的目标语义；切换原子生效，失败时保留上一代次 | 当前只支持 `rule`/`direct` 子集；`direct`/`global` 是目标，不声称已经实现 |
| Proxy / Rule Provider | 本地文件、HTTP(S) 获取、周期更新、请求头、ETag/条件缓存、格式/大小/行为类型限制、规则集格式及本地回退策略 | 当前未实现；下载与解析分离，缓存与响应有界，凭据不进入 URL 日志。允许的 Provider 字段以实际实现的子系统为准；缺少能力必须拒绝，而不是空表运行 |
| 配置导入与订阅获取 | 统一候选管线：YAML 文件/粘贴、协议分享链接、明文或 Base64 URI 列表、SIP008、二维码等输入；渠道、格式适配、预览、原子保存、显式启用与订阅更新规则遵循[导入基线](import.md) | 当前只有通过 FFI 传入内嵌 YAML 字符串的路径；无面向用户的导入渠道，也无订阅下载或刷新。不得把分享链接冒称为 YAML 的等价替代；只有对应协议明确验证过的模式才可以执行。解析与能力诊断不输出凭据；未支持的激活字段拒绝 |
| 外部控制 API / UI | 可选的 mihomo 外部控制 REST/WebSocket 兼容适配器：状态、配置/组/节点切换、重载、连接/流量/日志脱敏、代理延迟等能力，以固定版本下的子集提供；独立认证默认仅本地受控访问 | 不是完成首批协议闭环的前置条件，不承诺所有 dashboard 私有扩展；内部稳定的控制/FFI 接口仍是主接口，不开放未授权远程管理面 |

### 6.2 规则与内置动作

| 规则批次 | 预定覆盖 |
| --- | --- |
| R1 基础路由 | 当前六类规则保持精确语义；补齐 `DOMAIN-WILDCARD`、`DOMAIN-REGEX`、`DST-PORT`/`SRC-PORT`、`SRC-IP-CIDR`/`SRC-IP-SUFFIX`、`IP-SUFFIX`、`NETWORK` 等明确事实型规则；`no-resolve`、`src` 及末尾 `MATCH` 行为 |
| R2 来源上下文 | `SRC-PORT`/`IN-PORT`/`IN-TYPE`/`IN-USER`/`IN-NAME`、`DSCP`、`UID`、`PROCESS-NAME`/`PROCESS-PATH`（含通配/正则变体）；只有宿主提供且获授权的事实才可以匹配，否则对应配置明确不可用，不猜测进程身份 |
| R3 数据与组合 | `GEOIP`、`GEOSITE`、`SRC-GEOIP`、`IP-ASN`、`SRC-IP-ASN`、`RULE-SET`、`AND`/`OR`/`NOT`、`SUB-RULE`、`REMATCH-NAME`；配套 geo 数据/规则集的版本、更新、许可与体积默认不随内核捆绑。新增规则名进入本表后才实现 |
| 内置动作/策略 | 当前 `DIRECT`/`REJECT`；目标 `REJECT-DROP`、`PASS`、`PASS-RULE`、`COMPATIBLE`、`DNS`、`REMATCH` 按参照明确定义；`PASS`/`REMATCH` 只影响匹配流程，不得绕过策略或认证。它们不是远端加密协议 |

规则求值使用同一编译计划和解释器；未支持的规则、缺少必需事实、循环/深度/体积超限必须在启用前或相应会话中显式失败，不得跳过它们继续命中其他出口，也不得悄悄改走 `DIRECT`。

### 6.3 策略组

| 组类型/能力 | 目标语义 | 批次 |
| --- | --- | --- |
| `select`、`url-test`、`fallback` | 手动固定、按探活延迟选优、按顺序故障转移；明确超时/间隔/容差/失败阈值、后台懒惰探活与分组嵌套 | G1 |
| `load-balance`、`relay` | 明确分布策略与每会话一致性；`relay` 通过受支持的代理链逐跳连接，任一跳失败都显式返回 | G2 |
| 组通用特性 | 引入 `proxy-providers`、`include-all`/`exclude`/`filter`/`exclude-type`、隐藏/图标等展示元数据、默认选中、组递归/环拒绝、可以声明自身出口的健康检查 | G2，随 Provider/规则进度；展示字段单独归类为不改变路由 |

只有配置为自动选择或故障转移的组才可以按规则选择下一个成员；`select` 组中已选节点不可用时，Yone 不得悄悄切换节点或回退 `DIRECT`。组状态属于当前配置代次；修改不得影响固定到旧代次的会话。暂停或停止会回收探测任务与连接。

### 6.4 DNS

| 批次 | 目标范围与边界 |
| --- | --- |
| D1 基础解析 | 显式上游 UDP、TCP、DoT、DoH、DoQ；独立 upstream 生命周期/超时/并发合并/负缓存/TTL/缓存键；`nameserver-policy` 等按域名或来源选择上游、直连与代理解析分类、`respect-rules` 防环；默认不得把系统 DNS 当作静默兜底 |
| D2 高级策略 | `hosts`、fallback/fallback-filter、代理节点自身主机名的解析策略、DoH 连接复用/优先 HTTP3、显式 ECS 配置及其对缓存键的影响；`fake-ip`/响应处理涉及会话映射、泄漏面与持久化，必须先通过 ADR 与负向测试 |
| D3 集成型解析器 | `system`、`dhcp`、`tailscale`、`easytier` 仅在对应平台或网络适配器已实现并完成实测后启用；平台无法提供的来源必须明确报错，不得假称可用 |

DNS 是可观察策略的一部分：解析器请求必须遵循声明的出口/路由，分流域名解析与代理服务器主机名自举必须防环。证书校验、事务 ID/大小端、截断回退与防伪造按各传输能力验证。缓存与 `fake-ip` 以兼容为目标，不得以牺牲泄漏边界或无限增长换取字段齐全。

## 7. 兼容状态、验收与声明

### 7.1 状态定义

| 状态 | 含义 |
| --- | --- |
| 已实测 | 对应批次验收完成且存在可重跑证据；只可以在限定的方向/模式/版本范围内宣传 |
| 当前切片 | 只实现或验证了部分语义，并逐项写明缺口；不得用协议名替代模式范围 |
| 计划中（B/R/G/D 批次） | 已进入目标目录但尚未完成验收；不承诺发布日期 |
| 条件项 | 至少需要以下条件之一：合法公开规范、维护中的实现、独立对端、安全审查或真实需求；条件未满足时不启动对外声明 |
| 退役/移除 | 保留原 ID 与原因；废弃协议默认不得自动迁移到不安全替代，且必须提供迁移/回滚说明 |

每次证据必须记录：Yone commit/产物摘要、角色（出站/入站/导入）、精确协议版本与模式、传输/安全组合、独立对端及其版本、用例结果、平台（若声明宿主）、已知未覆盖项与安全边界。mihomo 黑盒差分必须固定 commit/版本与配置范围；参照版本升级必须重新验证，不得悄悄移动目标。

### 7.2 新增协议或能力的 Definition of Done

1. **范围和规格**：分配新的、不复用的 ID，写明协议/传输/规则或配置类别、目标批次、规范版本、允许的组合与明确排除项；核对许可、依赖来源、密码学与安全风险。
2. **配置失败先于流量**：正反配置/能力校验与清晰、脱敏的诊断；未支持、畸形、缺认证、错误证书或超限输入不得产生隐式直连、DNS 泄漏或半启用监听。
3. **正常与对抗数据面**：流/数据报以及半关闭/取消/背压/资源上限/统计边界；至少一个独立实现按公开规范互操作；生产编码器与测试 oracle 不得同源自证；存在标准向量时先运行标准向量。
4. **策略与可观察行为**：与路由/策略交互的协议必须验证规则、DNS、组选择与重载/停止；关键终态与错误可解释，秘密不得进入日志、错误或指标投影。
5. **状态与文档**：证据归档且门槛评审通过后，更新「已实测」边界、用户可读的限制与路线图；仅出站成功不得用来宣称入站、TUN、其他平台或全部传输同样可用。本文中的批次计划不因存在代码而自动变为已实测。

## 8. 新增、升格、退役与防漂移流程

1. **观察，不暗改范围**：新协议/传输/规则先在技术设计讨论或候选清单中命名。未进入目录的输入不保证兼容；实现前，先更新本文对应目录并选择 B1–B4/R/G/D 批次。已在目录中的 B3/B4 项后续实施无需单独立项，但必须按第 7.2 节通过验收。
2. **按影响分级**：常规协议/传输组合若处于既有接口和依赖规则内，只需更新兼容矩阵、测试与必要的技术记录。对于新的密码学信任模型、异步/数据报/平台边界、引入 `unsafe`/重型依赖、改变默认安全策略或系统/TUN 能力，必须先编写并接受 [ADR](adr/index.md)。B4 网络集成默认必须有独立 ADR。
3. **默认排队，不抢跑**：新出现的 B3 候选默认进入「条件/后续」，并必须证明存在真实需求或兼容价值。在升格到 B1/B2 前，必须先明确调整本基线与路线图；参照实现刚发布新版本，不得借此挪用已承诺的主线批次。合入新协议不得突破 Q0 或测试门槛。
4. **版本与模式单列**：协议版本（例如 TUIC v4/v5、Hysteria v1/v2）、不同的核心模式，以及附加传输/混淆/协议扩展，均独立判定。旧版本通过不得代替新版本通过，主协议通过也不得代替扩展通过。
5. **退役有轨迹**：Yone 仍必须解析旧配置以报告迁移错误。停止验证的项降级为「退役」，并在本文保留其 ID 与原因；不得默默删除支持承诺，也不得把原本安全的配置改走 `DIRECT`。移除公共服务端或 API 必须附带迁移提示与 ADR。
6. **复核**：在每个阶段退出、每次协议新增或重大升级以及每次发布前，相互核对本文、[README](../../README.zh-CN.md)、路线图、测试与真实产物；任何宣称超出证据时，必须立即降级并修正。今后新增的协议、规则、DNS/组/平台能力只能从目录或 ADR 进入；不得在宣传页、UI 标签或提交说明中凭空成为支持事实。

## 9. 变更记录

| 版本 | 日期 | 变化 |
| --- | --- | --- |
| v1.0 | 2026-12-21 | 首次冻结兼容声明口径、Y-P01–Y-P24 目录、传输/入站/规则/组/DNS/配置目标及新增/退役流程；当前能力仍仅为 v0.1 回环 DIRECT/REJECT 切片 |
