[English](README.md) | 简体中文

# Yone

Yone 是独立开发的 Rust 原生网络代理内核。项目长期目标是通过共享且可测试的核心，支持主流平台与多种设备形态。它不是「mihomo 的 Rust 版」：项目研究生态中的公开规范、可观察行为与测试向量，同时保留独立实现与产品方向。

本仓库包含 workspace crate、C ABI 头文件、演示配置、校验脚本与双语技术文档；不随仓库交付客户端 GUI、操作系统网络服务或专有设备适配器。

## 当前状态

Yone 仍处于早期阶段。唯一已打标签的发布是有限回环基线 `v0.1.0`（2026-12-23）。该标签之后的工作**尚未发布**，不是 `v0.2.0` 发布、带日期的承诺或功能范围保证。[ADR 索引](docs/zh-CN/adr/index.md)中的带日期记录区分附明确限制的已接受决策与仍为 Proposed 的提议。

项目不声称已进行独立安全审计、取得外部合规认证、具备生产就绪保证或保证远端互操作。当前报告与支持边界见 [SECURITY.md](SECURITY.md)。

## 已发布的 v0.1.0 基线

带注释标签 `v0.1.0` 指向有限但可运行的回环内核。标签内容已冻结；之后新增的治理文件、许可证文本、CI 与发布检查不会追溯改变该标签。

- 严格解析配置子集 `mode`（`rule`/`direct`）、`mixed-port`、回环 `bind-address`、`log-level` 与 `rules`；`proxies` 与 `proxy-groups` 仅用于声明诊断。
- 规则 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR` 与 `IP-CIDR6`；IP 规则要求 `no-resolve` 且只匹配字面量。`rule` 列表必须以终结 `MATCH` 结束；缺少或过早出现 `MATCH` 及隐式回退 `DIRECT` 都会被拒绝。
- 可执行出站只有 `DIRECT` 与 `REJECT`。选择已声明代理会报告为不支持并拒绝，绝不改道至 `DIRECT`。
- 回环 mixed 监听支持 HTTP `CONNECT`、明文 HTTP `GET`/`HEAD` 与 SOCKS5 无认证 `CONNECT`，提供可见的连接与字节计数。
- `yone-core`、`yone-runtime`、`yone-ffi` 与仅供开发使用的 `yone-testkit` crate，包括 [`yone.h`](crates/yone-ffi/include/yone.h) 记录的 C ABI v1 边界。

## 本分支尚未发布的开发内容

以下工作存在于发布标签之后的 workspace 中，均有明确边界、在适用处需显式启用，不会把 v0.1.0 或项目变成生产就绪代理。

- **有限明文命名出站：** 精确显式启用的 `s5-outbound: named-tcp-v1` 配置支持严格校验的明文 HTTP `CONNECT` 与 SOCKS5 TCP 上游代理，失败时明确报错且不回退。成对出现的精确 `s5-select: manual-select-v1` 确定性选择一个已验证命名端点；不增加自动健康探测、负载均衡、重试或故障切换。回环测试使用合成凭据与本地自编对端，不构成真实远端互操作证据。
- **运行时统计与重载：** 加性能力/统计字段及非阻塞观测工作线程销毁伴随有限的命名出站配置；确切限制见 [FFI 契约](docs/zh-CN/ffi.md)。显式进程内 `Engine::reload_config` 原子发布经验证的不可变路由快照，固定既有连接并让停止/销毁优先。绑定地址、端口与日志级别保持不可变；没有文件监视、SIGHUP 重载、会话迁移、持久化或远程控制。
- **独立库：** `yone-dns` 是有界的独立 DNS 线格式编解码、缓存/桩解析库，内置 UDP/TCP/DoT/DoH 客户端（DoT/DoH 使用严格 TLS 证书校验）、hosts/回退策略与 fake-IP 分配。`yone-import` 是纯离线有界解析库，解析已取得的 Clash 代理 YAML、分享链接 URI 列表/单链接、Base64 包装与 SIP008 JSON，产出类型化模型并可报告被拒绝项，但绝不执行节点。`yone-transport` 是独立的严格 TLS、RFC6455 WebSocket/WSS、Shadowsocks SIP004 AEAD、Trojan 与 VLESS v0 TCP 客户端原语库。这些 crate 只有本地合成测试，未接入运行时或系统 DNS，不提供运行时加密上游，也不构成真实远端互操作证据；ADR-0027 仍为 Proposed。
- **离线诊断与 CLI：** `yone` 可执行文件提供版本查询、离线配置检查/解释、有界离线草稿预览、脱敏导入检查，以及带可选令牌保护控制路由的本地回环 `serve`。`yone preview` 与 `yone import` 绝不抓取、保存、激活、安装或应用配置。[CLI 参考](docs/zh-CN/cli.md)记录界限、输出与退出行为。
- **FFI 加性检查：** `core.preview_config` 与 `core.import_preview` 提供离线预览与脱敏导入元数据，不创建运行时句柄、改变注册表、访问网络或写入文件系统。请求信封仍约束输入；响应绝不包含原始配置、秘密或订阅载荷。脱敏是已记载的响应契约，不是审计或认证。
- **治理与发布工程：** 完整许可证文本、安全政策、双语贡献与变更日志政策、固定版本且只读的 CI 校验、仅生成制品的人工发布工作流，以及离线发布/版本一致性检查器。这些门禁本身不会公开私有仓库或批准发布。

## 尚未实现或不作承诺

本仓库不交付 GUI、系统 VPN/TUN 服务或宿主适配器。生产级远端代理协议与认证、运行时加密传输路径、UDP 中继、运行时策略 DNS 解析、系统 DNS 拦截、DNSSEC 或 DoQ、GEOIP、`RULE-SET`、订阅抓取/自动更新、二维码扫描/导入与远程管理均未作为可用功能接受。离线类型化模型解析与独立客户端原语不会让节点可执行，也不等于运行时功能，仍为 Proposed 的 ADR-0027 不因代码存在而改变。显式启用的纯 `full-v2` 核心模块只提供策略模型、校验与本地测试；runtime、CLI 与 FFI 均不暴露或执行它。默认引擎仍是旧基线加上上文所述有界未发布增量。测试底座与质量门禁仍不完整；通过有界合成测试不证明广泛互操作、安全认证或生产就绪。

## 仓库布局

| 路径 | 内容 |
| --- | --- |
| `crates/` | 八个 workspace crate：核心、运行时、FFI、测试工具、CLI、DNS、导入与传输库。 |
| [`configs/demo.yaml`](configs/demo.yaml) | 合成 v0.1 回环演示配置；不含真实节点或凭据。 |
| `scripts/` | 格式、文档、发布策略与有界本地验证工具。 |
| `.github/` | 固定版本只读 CI、人工触发且仅生成制品的工作流，以及[发布政策](.github/RELEASING.md)。 |
| `docs/en/` | 权威英文技术文档。 |
| `docs/zh-CN/` | 完整官方简体中文译本。 |
| [`LICENSE-MIT`](LICENSE-MIT)、[`LICENSE-APACHE`](LICENSE-APACHE) | workspace `MIT OR Apache-2.0` 声明的完整许可证文本。 |

## 构建与验证

在仓库根目录运行命令。构建与测试目前需要 Cargo 和 Rust 1.88 或更新版本（edition 2021），见 workspace `Cargo.toml` 的声明。标准库实现的发布检查器要求 Python 3.9 或更新版本。现有验证 shell 脚本可能需要 Linux 或 macOS 上的 POSIX shell。不要假定已经安装可选的未安装工具。

```bash
bash scripts/check.sh
bash scripts/check-docs.sh
python3 scripts/check_release.py --tag v0.1.0
python3 scripts/test_check_release.py
```

`scripts/check.sh` 覆盖 rustfmt、工具链声明、严格 Clippy 与锁定依赖的 workspace 测试。`scripts/check-docs.sh` 覆盖双语结构、标识符、链接、路径与围栏平衡，不证明语义或翻译质量。发布检查器核对 workspace 版本一致、`Cargo.lock`、变更日志结构及规范标签格式；其自测同时覆盖负例。CI 只运行验证门禁，不发布、打标签或上传发布制品。由所有者控制的人工步骤见[发布政策](.github/RELEASING.md)。

## 文档

- [架构基线](docs/zh-CN/architecture.md)、[兼容性基线](docs/zh-CN/compatibility.md)与[测试标准](docs/zh-CN/testing.md)描述边界、规划支持与证据要求；计划不等于已交付功能。
- [CLI 参考](docs/zh-CN/cli.md)、[FFI 契约](docs/zh-CN/ffi.md)与[导入基线](docs/zh-CN/import.md)描述接口与限制。
- [ADR 索引](docs/zh-CN/adr/index.md)是决策状态的权威清单。[路线图](docs/zh-CN/roadmap.md)记录分阶段目标与当前证据限制。
- [变更日志](CHANGELOG.zh-CN.md)记录已发布事实与未发布工作。[贡献指南](CONTRIBUTING.zh-CN.md)说明变更、测试与报告。

## 许可证与独立性

workspace 清单声明 `MIT OR Apache-2.0`；完整文本在 [`LICENSE-MIT`](LICENSE-MIT) 与 [`LICENSE-APACHE`](LICENSE-APACHE)。治理细节见 [CONTRIBUTING.md](CONTRIBUTING.md)。除非另有明确说明，有意提交纳入的贡献按双许可证提供；只提交你有权按此许可的作品并记录第三方声明。公开分发前任何商标清理仍由项目所有者负责。

Yone 为独立实现，不包含 mihomo 或 Clash 的源代码。研究公开行为、规范与测试向量不授予第三方商标权利，也不改变相互冲突的许可证。本文件不声称已完成目标市场商标检索或正式法律认证。
