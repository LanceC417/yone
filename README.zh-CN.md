[English](README.md) | 简体中文

# Yone

Yone 是独立开发的 Rust 原生网络代理内核，面向主流平台与全类型设备。其长期目标是在从资源受限设备到主流桌面、手机和服务器的异构硬件上成为首选内核，并在同条件、可验证的性能与速度、安全性以及真实节点和订阅兼容性上超越 mihomo。Yone 既不是「mihomo 的 Rust 版」，也不是仅面向轻量设备的替代品。

Yone 尊重 mihomo 这一成熟的开源实现及其重要基线地位，通过公开规范、公开行为、测试向量和设计记录研究其生态，同时保持独立的产品与工程方向。长期目标覆盖主流平台和全类型设备；v0.1 有意限定为首个验证切片，并不代表架构的上限。

本仓库包含内核 crate、C ABI 头文件、演示配置、验证脚本与双语文档，不附带客户端 GUI、CLI、系统服务或特定宿主的原生适配器；外部宿主应用以独立项目的形式集成 Yone。

## 当前状态与 v0.1 范围

首个交付切片 v0.1 是功能有限但可运行的回环内核，其已实现并验证的范围如下：

- 严格解析配置子集：`mode`（`rule`/`direct`）、`mixed-port`、回环 `bind-address`、`log-level` 和 `rules`；`proxies` 与 `proxy-groups` 只保留名称和类型用于诊断。
- 规则 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR` 和 `IP-CIDR6`；IP 规则要求携带 `no-resolve` 且只匹配 IP 字面量。`rule` 模式下规则列表必须以一条终结 `MATCH` 规则收尾；缺少 `MATCH` 或 `MATCH` 不在末尾都会被拒绝，禁止隐式回退到直连。
- 可执行出站只有 `DIRECT` 和 `REJECT`。选中已声明节点的规则会被记为 `unsupported` 并拒绝，绝不回退到 `DIRECT`。
- 回环 mixed 监听支持 HTTP `CONNECT`、纯 HTTP `GET`/`HEAD` 正向代理和 SOCKS5 无认证 `CONNECT`，并统计连接数与上下行可见字节数。
- 同步纯规则核心、Tokio 异步数据面和 C ABI v1 边界。GUI、CLI 与系统服务层尚未实现。

2026-12-21 最初记录的 v0.1 验证基线包括 18 项通过的 Rust 测试（10 项纯核心规则集成测试、4 项调用实际 C ABI 的测试和 4 项 runtime 回环端到端测试），以及外部临时 HarmonyOS 宿主应用在 HarmonyOS API 26 真机（2026-12-21）上通过的 6 项设备端检查。该探针经设备代理，针对内置 `REJECT` 与 `DIRECT` 路径验证了 HTTP `CONNECT`、纯 HTTP `GET`/`HEAD` 和 SOCKS5 无认证 `CONNECT`；它还验证了该宿主集成中的受控停止、重启与统计刷新。临时宿主应用、其 C++ NAPI 适配器、原生 UI、HAP 打包和设备代理验证均属于本纯 Rust 仓库之外独立的宿主集成，并不随本仓库交付；本仓库不声称已交付 HarmonyOS 客户端或完成 HarmonyOS 整体集成。这些检查只覆盖有限的 `DIRECT`/`REJECT` 切片，提供功能冒烟与回归证据，并不证明完整协议栈、成熟完整的测试体系或性能。

**当前记录状态（2026-12-23 验收续作；已记录本轮新鲜本地候选实跑，Q0 仍未完成）。** 已接受的 v0.1 基线与原始 18 项测试证据仍为历史记录；早先带日期的聚合总数不在此重述为实时统计。本轮续作记录 **306 项 Rust 测试通过（0 失败、0 忽略）**——core 76、runtime 85、FFI 38、testkit 107——以及 Python 3.15.3 与 3.9.6 下各 **161 项自测通过**；Q0 仍为 incomplete，尚未退出。[ADR-0028](docs/zh-CN/adr/0028-dns-responsibility-and-target-preservation.md)（**C1**，DNS 责任与目标保留）仍是提议中的边界澄清与纯核心契约。[ADR-0029](docs/zh-CN/adr/0029-explicit-manual-select-groups-candidate.md)（**C2**，显式手工选择组）仍是提议中的候选；此前 runtime-s5 切片记录 77 项通过，当前 runtime 包记录 **85 项通过、0 失败、0 忽略**，其中含两项合成回环手工选择用例和八项新增 C3 测试。这是有界本地证据，不建立完整矩阵、真实远端互操作、接受或生产就绪。[ADR-0030](docs/zh-CN/adr/0030-atomic-config-snapshot-reload.md)（**C3**，原子配置快照重载）与 [ADR-0031](docs/zh-CN/adr/0031-offline-import-preview.md)（**C4**，离线导入预览）仍为 **Proposed（提议）**，但现有有界、默认关闭、仅 Rust 的实验候选：显式 `Engine::reload_config` 发布不可变完整快照并让连接固定所选用代际；纯函数 `preview_config_bytes` 对可选显式基线返回脱敏的离线语义预览。二者不增加 FFI、CLI、文件监视、信号、自动应用或生产启用，也均未接受。**A4** `scripts/check_toolchain.py` 核对声明的 MSRV Rust 1.88 与锁定依赖元数据及限定范围双语政策一致。该下界由锁定的 ICU 2.4 URL/DNS 依赖图抬高；当前 1.88 的最低版本精确执行尚未验证。此前隔离工具链（**rustc/cargo 1.85.0**，306 项通过）仅作为历史证据保留于 [reports/msrv-1.85-execution.json](reports/msrv-1.85-execution.json)，普通宿主工具链记录为 1.98.1。任何候选都不改变已接受基线，也不授权生产使用。

已接受的基线中尚未实现：生产级远端代理协议与认证、UDP、DNS、GEOIP、`RULE-SET`、TUN/VPN、自动热重载/文件监视/信号、控制 REST API、面向用户的文件/粘贴/剪贴板/分享/二维码导入、分享链接解析，以及订阅获取与刷新。C1 不增加 runtime DNS；C2 是尚未接受的显式手工选择候选；C3/C4 是尚未接受、默认关闭、仅 Rust 的实验候选，均不会把这些变成已接受能力。协议、传输、规则、策略组、DNS 与导入基线描述规划中的兼容范围和验收标准，并非已接受功能。Q0 仍未完成：不存在完整 Q0 退出。仍未具备或验证的包括真实远端协议与认证、动态 DNS 行为、广泛 OS/资源探针与回滚矩阵、真实时钟恰界计时、持续模糊测试、干净主机 CI、发布/真机重验、仅生产代码覆盖率和强制阈值。本轮续作的**新鲜本地原始源码覆盖率基线**记录在 [reports/q0-coverage.json](reports/q0-coverage.json)：精确 MSRV Rust/Cargo 1.85.0 与匹配的 rustup LLVM 工具 19.1.7 退出码 0 且无 LLVM 诊断；原始 `crates/*/src` 聚合行覆盖为 core 98.78%（1535/1554）、runtime 91.97%（3162/3438）、FFI 94.85%（645/680）、生产范围聚合 94.18%（5342/5672）、仅开发 testkit 94.29%（1683/1785）。宿主当前 Rust 1.95.0 / LLVM 22.1.2 与匹配 LLVM 22.1.2 工具的测量被拒绝，因为 `llvm-cov export` 即使退出 0 仍报告 `warning: 94 functions have mismatched data`。这些原始源码树含内联 `#[cfg(test)]` 模块（包括 `preview.rs`、`outbound.rs` 和内联 `snapshot_tests.rs`），未做仅生产代码扣减；分支计数器不可用，阈值未验证，候选合成回环测试不建立真实远端互操作或生产就绪。

## 供所有者评审的 S5 候选记录（提议中，尚未接受）

S5 候选代码与评审记录已在本主工作树中通过 [ADR-0023 至 ADR-0031](docs/zh-CN/adr/index.md) 提供；这些记录均为“提议”，不是已接受的基线决定。上文的 v0.1 状态与证据仍是已交付基线及其历史记录；候选不重写它们，也不授权生产使用。

候选仅以精确的顶层显式配置 `s5-outbound: named-tcp-v1` 启用严格校验的 `http`（纯 HTTP `CONNECT`，可带可选 Basic 代理认证）或 `socks5`（无认证，或 RFC 1929 用户名/密码）上游节点，且代理连接为纯 TCP。缺省或 `null` 保持旧有的仅声明行为。另外，按 [ADR-0029](docs/zh-CN/adr/0029-explicit-manual-select-groups-candidate.md)，配套的精确显式配置 `s5-select: manual-select-v1` 只在精确 `named-tcp-v1` 配置下被识别；它是提议中的核心候选策略，用于确定性的显式手工选择组并解析到单个已验证命名端点，并非自动组选择。候选不向上游代理提供 TLS，也不支持 UDP、健康探测、自动选择、代理组故障转移或回退与重试；命名出站失败绝不变成 `DIRECT`。回环验证仅使用合成凭据。ADR-0027 只记录未来 TLS 与上游认证信任边界的提议，不代表已实现 TLS，也不构成完整的 `Y-P01` 声明。

其余提议分别覆盖增量式 C ABI 能力（ADR-0024）、命名出站统计与握手计量（ADR-0025）、非阻塞观测清理与退役工作线程记账（ADR-0026）、TLS/上游认证边界（ADR-0027）、DNS 责任与目标保留边界（ADR-0028，C1）、显式手工选择组（ADR-0029，C2 候选）、原子配置快照重载（ADR-0030，C3 仅 Rust 实验候选），以及离线导入预览（ADR-0031，C4 仅 Rust 实验候选）。具体规范、候选实现证据与局限以各链接记录正文为准；全部仍为 Proposed。

候选验证已在本主工作树中针对生产代码路径运行，仅使用合成凭据与本地回环对端；不建立真实远端互操作性或生产就绪性，也不代表 Q0 退出。从仓库根目录、依赖已离线预置且目标目录隔离时，本地候选检查包括：

```bash
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/tmp/yone-s5-candidate-target}"
bash scripts/check-docs.sh
bash scripts/check.sh
cargo test --workspace --locked --offline  # 工作区测试套件
python3 scripts/q0_report.py --output reports/q0-report.json  # 最终本地 Q0 证据报告
bash scripts/s5_named_demo.sh  # macOS：离线回环 C ABI 演示；仅合成数据，保存脱敏记录
cargo test --locked --offline -p yone-core --test s5_named_outbound
cargo test --locked --offline -p yone-runtime --test s5_named_outbound --test s5_named_plain_http --test s5_observer_exit --test s5_observer_exit_registry
cargo test --locked --offline -p yone-ffi --test s5_named_ffi
cargo build --locked --offline -p yone-ffi --lib
sh crates/yone-ffi/tests/c_host/run_s5_named.sh "$CARGO_TARGET_DIR"  # macOS C 宿主回归
```

若已预置的离线依赖位于默认 Cargo 缓存之外，另将 `CARGO_HOME` 导出为该缓存。C 宿主运行器当前仅在 macOS 上链接。早先带日期的本地验证快照（含有界冒烟结果）保留为历史记录。本轮续作记录 306 项 Rust 测试通过及 Python 3.15.3 与 3.9.6 下各 161 项自测通过；Q0 仍为 incomplete。新鲜生成的 Q0 报告区分其调用新执行的门禁与入库本地证据：当前覆盖率门禁审计入库新鲜原始源码测量的摘要、源码库存与重算指标，不重跑覆盖率；明确未验证的非声明继续保留。完整性门禁失败时返回非零；如实标为 `incomplete` 不代表 Q0 退出或覆盖率声明。有界冒烟通过仅表示其有限范围未观察到所列失败或存活者。所报候选结果绝不表示提议已被接受：相关 ADR 仍为提议。

## 仓库结构

| 路径 | 内容 |
| --- | --- |
| `crates/yone-core/` | 无 I/O、不依赖 Tokio 的配置、规则求值与策略决策。 |
| `crates/yone-runtime/` | 连接生命周期、限时握手与拨号、中继，以及连接/字节计数。 |
| `crates/yone-ffi/` | C ABI 实现、句柄注册表、内嵌 Tokio runtime，以及公共头文件 `crates/yone-ffi/include/yone.h`。 |
| `configs/demo.yaml` | v0.1 回环演示配置，仅使用内置 `DIRECT`/`REJECT` 规则，不含真实节点或凭据。 |
| `scripts/` | 格式与测试检查、文档门禁、本地 Q0 证据报告生成器、有界 parser fuzz 运行器、选定核心变异冒烟运行器、独立语义 oracle 运行器、实时独立对端互操作运行器与本地覆盖率基线聚合器及其各自的自测，以及可选的 OHOS 交叉编译封装脚本。 |
| `docs/en/` | 权威英文技术文档。 |
| `docs/zh-CN/` | 完整官方简体中文译本。 |

## 构建与验证

请从仓库根目录运行以下命令。构建与测试需要 Cargo 和 Rust 1.88 或更高版本（edition 2021）。声明的 MSRV 是 Rust 1.88，取自 `Cargo.toml`；工具链检查要求活动 rustc/cargo 不低于该版本并报告实际版本，不要求历史记录列出它们。当前 1.88 下界的最低版本精确执行尚未验证；依赖升级前，2026-12-23 已在隔离工具链记录历史基线实跑：rustc/cargo 1.85.0 通过 `cargo test --workspace --locked --offline`（306 项通过，0 失败，0 忽略）；见 [reports/msrv-1.85-execution.json](reports/msrv-1.85-execution.json)。2026-12-22/23 普通宿主验证使用 rustc/cargo 1.95.0（rustc LLVM 22.1.2）；这是记录证据，不是对活动工具链的要求。标准库 Python 工具要求 Python 3.9 或更高版本；兼容性实测使用 Python 3.9.6 与 3.15.3（各 161 项自测）。可选的本地覆盖率测量另需已安装且 LLVM 主版本与当前 rustc 匹配的 `llvm-profdata` 与 `llvm-cov`；工具不匹配及工具成功退出时的 LLVM 警告都会明确失败而不写出基线。匹配工具实跑记录如下：Rust 1.85.0 + LLVM 工具 19.1.7 产出新鲜原始源码基线；活动 Rust 1.95.0 + LLVM 工具 22.1.2 因 `warning: 94 functions have mismatched data` 被拒绝。可选的 OHOS 交叉编译需要包含 `aarch64-unknown-linux-ohos-clang` 的 HarmonyOS 原生 SDK；当 SDK 不在脚本默认位置时，请设置 `OHOS_SDK_NATIVE_ROOT`。交叉编译只生成 Rust 静态库，由独立宿主将其链接进自己的原生桥接层。

```bash
bash scripts/check.sh        # rustfmt、MSRV 声明核验、严格 clippy 与全部 Rust 测试
bash scripts/check-docs.sh   # 双语结构、链接、公开语境与公开 C 头文件路径门禁
python3 scripts/q0_report.py --output reports/q0-report.json  # 本地 Q0 证据报告
python3 scripts/q0_interop.py --output reports/interop-smoke.json  # 有界实时独立对端回环冒烟
python3 scripts/q0_semantic_fuzz.py --output reports/semantic-fuzz.json  # 独立语义 oracle 离线战役
python3 scripts/q0_coverage.py --output reports/q0-coverage.json  # 实测本地覆盖率基线
python3 scripts/q0_mutation.py --output reports/mutation-smoke.json  # 选定核心变异冒烟
bash scripts/build-ohos.sh   # 可选：为 AArch64 OHOS 交叉编译 libyone_ffi.a
```

前两条命令验证本仓库。报告命令重跑本地 rustfmt、Rust 测试、文档结构、标准库运行器自测，以及五类有界冒烟（parser 变异、语义策略、实时回环、持久语料和选定工作区变异）。它写出 JSON，区分其调用新执行的门禁、入库证据与明确未验证项；覆盖率门禁审计入库本轮本地实测的新鲜原始源码基线摘要、自洽工具链、当前源码库存及重算指标，不重跑覆盖率，也绝不把原始源码说成仅生产代码。完整性门禁失败时返回非零；如实标为 `incomplete` 不代表 Q0 退出或覆盖率声明。有界冒烟通过只表示其有限战役未观察到所列失败或存活者。本轮续作记录 306 项 Rust 测试通过及 Python 3.15.3 与 3.9.6 下各 161 项自测通过；Q0 仍未完成。覆盖率命令在 Rust LLVM 插桩及匹配的已安装 `llvm-profdata`/`llvm-cov` 下运行工作区测试；严格诊断拒绝工具链不匹配、畸形证据以及工具成功退出时的警告（例如 mismatched data）。

## 开发者快速开始与本地闭环

最小、仅回环的嵌入示例位于 [crates/yone-runtime/examples/local_gateway.rs](crates/yone-runtime/examples/local_gateway.rs)。它是开发者示例，不是生产守护进程或已接受的公共控制接口。它拒绝非回环绑定地址，不打印提供的配置或凭据，在显式启动后打印实际 mixed 监听地址，并在标准输入收到一个换行或 EOF 后显式优雅停止：

```bash
cargo build --locked --offline -p yone-runtime --example local_gateway
cargo run --locked --offline -p yone-runtime --example local_gateway -- /path/to/synthetic.yaml
```

一键真实客户端检查使用已安装的 `curl` 作为流量客户端，以及两个独立编写、仅依赖 Python 标准库的上游进程（带认证 HTTP CONNECT 与带认证 SOCKS5）。它覆盖普通 HTTP、HTTP CONNECT 与 SOCKS5 三种入站分别经各命名上游到达自建目标，然后只停掉 HTTP 上游，验证失败请求既未到达目标也未偷偷走另一上游，而 SOCKS 路线仍正常。它只用合成凭据与回环；这些自编对端进程**不是第三方互操作证据**，也不代表生产 TLS。脱敏摘要打印到标准输出，可用 `--output` 写到公共报告之外的位置：

```bash
python3 -B scripts/yone_local_closed_loop.py --output /tmp/yone-local-closed-loop.json
```

该开发者示例只使用基线 Rust runtime 行为与仍为提议中的命名出站/手动选择实验候选；它不代表任何 ADR 已接受，不暴露 C3/C4，不启用 TLS，也不改变 ABI v1。本地闭环通过不表示 Q0 已退出或 S5 已可投入生产。

## 文档

英文文档是权威技术规范；简体中文文档是结构等价、规范含义完整一致的官方译本。每份文档均以语言切换链接开头。[双语术语表](docs/zh-CN/glossary.md)记录术语译法与稳定标识符。

- [架构基线 v1.0](docs/zh-CN/architecture.md) — 系统边界与依赖规则、不变式、配置与路由流、生命周期、DNS 设计、FFI、安全、资源与变更约束。
- [兼容性与协议支持基线 v1.0](docs/zh-CN/compatibility.md) — 声明口径、已实测 v0.1 切片、`Y-P01`–`Y-P24` 兼容维度、规划中的 B1–B4 协议/传输批次、入站/规则/策略组/DNS 范围、验收，以及能力新增或退役。
- [测试工程标准 v1.0](docs/zh-CN/testing.md) — 风险分层、`T0`–`T9`、用例设计、确定性、覆盖率与变异目标，以及发布证据。
- [Q0 测试底座施工蓝图 v1.0](docs/zh-CN/test-foundation.md) — 规划中的注入接口、testkit 模块与内存网络/时钟/故障能力、`QF-01`–`QF-10` 依赖关系及退出条件。
- [开发路线图](docs/zh-CN/roadmap.md) — 从基础建设到宿主应用/HarmonyOS 探针切片及后续规划阶段的阶段顺序，以及退出标准与变更纪律。
- [C ABI v1 与 FFI 契约](docs/zh-CN/ffi.md) — 头文件、JSON 调用与返回信封、方法及数据、所有权与限制，以及宿主适配器职责。
- [配置导入与格式兼容基线](docs/zh-CN/import.md) — 规划中的导入渠道、YAML/URI/Base64/SIP008 及分享链接/订阅格式、本地二维码处理、预览、原子保存、显式启用与分批验收。
- [架构决定记录](docs/zh-CN/adr/index.md) — ADR 流程、模板、基线索引，以及改变架构、契约或门禁的决定记录。
- [双语术语表](docs/zh-CN/glossary.md) — 规范关键词、稳定术语与标识符，以及中文译法。

## 许可与独立性

工作区元数据暂将许可标为 `MIT OR Apache-2.0`。该标识只是拟定方案，不构成最终许可决定，也不能替代许可证全文；正式发布以项目所有者确认许可并补齐许可证全文为前提。

当前实现为独立编写，不包含 mihomo 或 Clash 的源代码。对 mihomo 的研究以公开规范、公开行为、测试向量和设计记录为主，不复制 GPL 源码。兼容 YAML 配置格式与代理协议，不授予任何第三方商标权利。Yone 尚未完成目标市场的商标检索。
