[English](../../en/adr/0099-d2-smoltcp-isolated-and-d10-datagram-preparation.md) | 简体中文

# ADR-0099：D2 隔离 smoltcp 核查与 D10 数据报前置

- 状态：仅准备证据，2026-12-29（R2 更新）。不向 Yone 工作区增加 smoltcp 或任何新依赖，不改变工作区 MSRV 1.88，不实现生产 UDP，也不启动 07/08 号卡。

## 1. D2 隔离结果

工作区外工程 `<TMP>/yone-d2-smoltcp`（临时目录占位符；实际机器路径只出现在原始诊断日志中）使用 Rust 1.95.0（stable 与 +1.95.0 均为 `rustc 1.95.0 (59807616e 2026-04-14)`）及离线缓存 `smoltcp 0.14.0` 源码；包元数据声明 edition 2024、rust-version 1.91、0BSD 许可。缓存 `.crate` SHA-256 为 `b6f8b28ad56c6e35524a37dd492af5d1a47e31e1a4d175cd12f89c075f01980f`；0BSD 许可证文本保存在本批次 diagnostics 中。构建仅用授权的离线缓存与路径依赖，未联网。R2 未改动 R1 的工作区外夹具。

R1 宿主 release 测试通过：环回合成 IPv4 TCP 流量 `192.0.2.10:65000 -> 192.0.2.1:8080`（非本机 TEST-NET 地址）、从原始 TX IPv4/TCP 字节捕获客户端原始五元组、hello/world 交换、观察到 FIN 半关闭、计数分配器峰值 21,865 字节/末值 21,777 字节、14 个追踪包、21 个模拟毫秒定时器。这是一次有界合成栈探针，不是真实操作系统发包。R2 在其独立的工作区外 OHOS 探针中重跑了同一个有界宿主环回 TCP hello/world/close 样例：release 测试 1 个通过、0 个失败。

R2 D2 已在同批次 `diagnostics/d2/REPORT.md` 形成独立隔离 raw-harness 最终报告（离线 `--locked` release 测试 1 个通过、0 个失败）：锁定唯一 `smoltcp 0.14.0`，0BSD 许可证与 R1 留档摘要相同，锁定共 18 个包（1 个本地根包加 17 个 registry `.crate`，摘要全部与锁文件匹配）。R2 保留且不推翻 R1 已记录的数值；其独立夹具使用不同内存基线，不得与 R1 曲线拼接。已验证结果：默认 `any_ip=false` 对未配置目标 `198.51.100.77` 的 SYN 无响应（0 包、仍 `Listen`）；显式 `set_any_ip(true)` 后回 checksum 合法、源地址为 `198.51.100.77` 的 SYN-ACK，且仅配置 1 个接口 IP；坏 TCP checksum 的 SYN 被丢弃。完整端点与精确源端口保留；对端先 FIN 后服务器在 `CloseWait` 仍可发 27B 反向数据并随 FIN 发出，在 `FinWait2` 后仍接收 33B 晚到反向数据，`TimeWait` 按 10,000 ms 关闭。单个监听 socket 同 poll 收到两个 SYN 时只接受 1 个、另一个回 `RST|ACK`；3 个监听 socket 的同端口池接受 3 条并发流（含两个不同源 IP 共用源端口 43001），交叉投递 0 字节。RX 窗口 1024→324→0，溢出 100B 发送被拒绝且 ACK 不前进；应用排空后窗口更新为 1024，重试 100B 成功（窗口 924）。256B TX 环上 `send_slice(700)` 首写接受 256B，随后实际分批 256/256/188 = 700B，最终队列 0、对端字节一致。每 poll 仅 1 个 TX token、两个 socket 各排 12000B 时，固定插入顺序下 A 发出全部 8760B 而 B 饥饿（`tx_denied=6`）；交替重排后 A/B 各 3 次、各 4380B，句柄不变。这是应用层调度缓解，不是 smoltcp 内置公平队列。延迟 ACK 为 10 ms（7 ms 数据→17 ms 发 ACK，16 ms 不发）；初始 RTO 1000 ms，7 ms 首发后在 1007/3007 ms 重传同 seq/载荷，ACK 取消下一到期且无迟到重传；`CLOSE_DELAY=10000 ms`，10012 ms 仍 `TimeWait`、10013 ms `Closed`。旧进程 close 发出 FIN，drop 回收 8862B 回到 5762B 冷基线；新监听器对旧流数据回 `RST`、保持 `Listen`/rx=0、不恢复旧流，相同四元组以新 SYN/ISN 可重连；未发现持久化/恢复 API，因此不承诺零中断重启，需要应用层重连监督。

所有权/内存（全局计数分配器，统计请求堆字节，仅合成包）：以 `Vec` 预分配替代 R1 的四处 `Box::leak`；原始运行冷基线 5762B。单连接监听/建立/各向 1KiB 交换的稳定增量/峰值增量：8192/8192；8288/8684；8288/11528；拆除回到 5762B、残余 0、回收 8288B。四连接：32768/32768；32864/33260；32864/39176；拆除回到 5762B、残余 0、回收 32864B。换新目录复现冷基线 5767B（+5B），全部 delta 与行为一致、绝对峰值整体 +5B；稳定指标应引用 delta。峰值包含测试侧临时分配，不是 RSS 或手机内存预算。D2 报告限制：仅合成 IPv4/TCP 包；未验证真实网络、Loopback、Android/OHOS 运行时、TLS/HTTP、真实吞吐/延迟/功耗及手机整机内存。其余生产依赖缺口包括并发同端口容量上限、持续负载下完整背压/队列压力、超出这些有界场景的公平性/计时器行为、异常路径与 OS 资源回收；以上均不改变本 ADR 的仅准备定位。

OHOS R1 交叉最终链接使用已安装目标的 stable（唯一安装 `aarch64-unknown-linux-ohos` 的工具链，其 rustc 精确匹配 1.95.0）与 SDK clang/sysroot：导出 `yone_d2_smoltcp_capability_probe` 调用真实 `smoltcp::wire::Ipv4Packet::fill_checksum`，构建静态归档并链接 C 可执行文件。该 R1 可执行文件是 ELF64 AArch64，含 151 个已定义 smoltcp 符号，但其入口只到达校验和计算，未到达接口/socket/轮询路径。

OHOS R2 在新的工作区外夹具 `<TMP>/yone-r2-ohos-d2` 中补齐这一静态链接引用缺口，使用私有离线缓存与 target 目录，全程 `--locked --offline`。C 入口现在同时调用 R1 校验和能力探针与 `yone_r2_smoltcp_tcp_poll_probe`。后者驱动内存 `Loopback` 介质和带 TEST-NET-1 地址 `192.0.2.10/24`、`192.0.2.1/24` 的 `smoltcp` `Interface`，使用两个 `tcp::Socket`、`listen(8080)`、从源端口 65000 `connect`、hello/world 交换与关闭，并对 `Interface::poll` 最多调用 5,000 次；不调用真实网卡或 OS socket。宿主 release 测试：1 个通过、0 个失败。交叉 `--release --locked --offline` 构建退出码 0；SDK clang 最终链接退出码 0，此前 C 诊断源码中 printf 换行转义错误导致的首次失败（退出码 1）已保留记录并修正。

R2 最终可执行文件为 5,632,344 字节的 ELF64 小端 AArch64 PIE（`Type DYN`），动态链接到解释器 `/lib/ld-musl-aarch64.so.1`，`NEEDED` 仅 `libc.so`，`BIND_NOW` 且无 RPATH/RUNPATH，带调试信息、未剥离；SHA-256 `75a610363a458a717b153f397e500b6ebeb1a8290493dd3cfb71558b151ffc5b`。符号表保留两个探针导出（`.symtab` 中 `GLOBAL DEFAULT FUNC`：`yone_d2_smoltcp_capability_probe` @ `0x54230`，大小 `0x64`；`yone_r2_smoltcp_tcp_poll_probe` @ `0x54294`，大小 `0xe1c`），共 3,255 个已定义符号，其中 114 个已定义 `smoltcp::` 符号（60 个全局 `T`、54 个局部 `t`）；`smoltcp::` 未定义符号为 0。R2 导出探针反汇编实际调用 `smoltcp::iface::interface::Interface::poll`（单一静态调用点 `0x54714`，位于上界 5,000 的循环中）、`tcp::Socket::new`、`tcp::Socket::send_slice` 与 `tcp::Socket::recv_slice`；`Interface::new`、`Socket::listen`、`Socket::connect` 被内联进探针，但其符号保留。非内联的 `Interface::poll` 函数体调用 `Loopback::receive`、`RxToken::consume`、`InterfaceInner::has_neighbor` 与 `tcp::Socket::dispatch`；`SocketSet::add` 也被直接调用。导入的 libc 符号包含 Rust `std` 通用运行时的 `socket`/`poll` 等静态导入；这些导入不是运行调用的证据，探针反汇编路径只在内存设备上调用 `smoltcp`/`core` 代码。原始 readelf、nm 与 objdump 摘要及可移植探针源码归档位于本批次 `diagnostics/ohos/` 目录，索引见其 `README.md`。

以上仍只是静态交叉构建/链接与宿主测试证据：R2 AArch64 可执行文件**未在 OHOS 设备、模拟器上执行**，不声称 OHOS 运行时网络、生产 UDP 或任何互操作。未增加工作区依赖，lwIP 仍仅保留为候选。

## 2. D10 本地对端与契约问题

R2 处置：接受本地缺少获准独立对端这一准备缺口。R1 审计（沿用原件，未重复空搜）记录 `PATH` 上的 `go` 为 go1.26.3 darwin/arm64，`ss-server`、`sslocal`、`ssserver`、`go-shadowsocks2` 均不在本地 `PATH`；离线缓存未找到获准的固定版本独立 UDP 对端二进制。R2 未再空搜、未下载、未安装，也未用自建回环夹具冒充独立对端。R1 原始审计保存在 `diagnostics/d10/`；原始日志中的机器特定路径仅为审计输出。D10 没有互操作证据，下列两个契约行均保持延期。

可执行的后续获取与审批清单是本批次 `diagnostics/d10/` 目录中的 `d10-followup-acquisition-approval-checklist.md`。仅针对 AEAD 行，推荐的候选类别是独立第三方实现、以固定版本发布的 `ssserver`。在任何批准或获取前，必须填写并由所有者批准其确切上游项目/渠道、版本或 commit、制品与字节数、上游公布及本地复算的 SHA-256、许可证/声明、CLI/版本事实与仅回环启动配方；本文不预称这些值。审批关卡要求所有者批准范围、许可证审阅、独立于 Yone 代码、单一获批获取方式、工作区外隔离暂存、使用前完整性校验、在 OS 沙箱或仅回环网络限制下绑定数值回环地址且无系统 DNS 或 DIRECT 回退、一次性测试凭据卫生，以及按固定版二进制事实验证的精确启动配方。自建替代与 Yone 自身测试绝不计作独立互操作证据。

两个数据报契约是独立行，分别审批对端与证据，R2 均未实现：(a) 普通 SOCKS5 UDP ASSOCIATE（RFC 1928 方法协商、UDP ASSOCIATE、UDP 请求头与回环 BND 地址）需要尚未选定的独立 SOCKS5 UDP 中继对端；`ssserver` 单独不是 SOCKS5 中继，若后续选用成对的 `sslocal` 前置，须作为独立候选另行审批并记录其加密链路。(b) 单个显式命名的 Shadowsocks SIP004 AEAD 子集：仅使用 `chacha20-ietf-poly1305` 这一 AEAD 方法，仅回环 IPv4 UDP，以推荐的固定版独立 `ssserver` 作为待审批服务端候选；排除其他密码、TCP、SIP022 风格密码、插件、obfs、ACL 与管理 API。任一行获批或通过测试都不自动满足另一行。

后续审批与测试的不变契约边界：每个数据报拥有一个有界包缓冲；适配器明确复制或转让所有权且恰好释放一次。截断/超长使用 MTU+1 接收缓冲或等价机制检测，并返回明确计数/错误，绝不把部分载荷作为成功。每实例/代际预算覆盖待处理数据报、字节、任务与 UDP 映射；代际切换取消并作废旧完成、回收 socket/映射；不得隐式系统 DNS、不得 DIRECT 回退、不得启用生产 UDP 能力。AEAD nonce/tag 测试向量、重放行为、NAT/映射过期与独立互操作仍留待后续分别批准。不实现生产 UDP/TUN，也不启动 08 号卡。

## 3. 明确非声明

D2/D10 不改变工作区依赖或锁文件；不实现生产 UDP/TUN，不新增 ABI 或运行时集成；不声明独立 UDP 对端互操作；不涉及真实设备、模拟器执行或跨网络流量；也不启动 07 或 08 号卡。R2 OHOS 制品是已链接但未在目标执行的 AArch64 文件，D2 宿主探针是隔离合成栈测试，D10 `ssserver` 候选尚未获取、尚未批准。D2 宿主探针与 OHOS 静态链接证据仅是准备证据；静态可执行文件中的通用 libc 导入与符号存在不构成运行时网络行为。
