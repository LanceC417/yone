# 变更日志

这里记录 Yone 的所有重要变更。格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，发布版本遵循 [语义化版本 2.0.0](https://semver.org/lang/zh-CN/)。

在本日志中，发布指带标签且写明日期的 workspace 版本，本身并不宣布公开分发。发布标签采用不带前导零和后缀的 `vMAJOR.MINOR.PATCH`，而标题与 `Cargo.toml` 使用不带 `v` 的 `MAJOR.MINOR.PATCH`。以 `- Unreleased` 结尾的标题只是规划草稿，不是已发布版本。版本规则、发布清单与发布边界见 [.github/RELEASING.md](.github/RELEASING.md)。

Yone 仍处于早期阶段。条目只说明某版本实现了什么，不构成安全认证或生产就绪保证。

## [Unreleased]

### Added

<!-- 可向后兼容的新增内容准备公开时记录在这里。 -->
- **未发布的运行时工作：** 显式启用的明文 `named-tcp-v1` HTTP CONNECT/SOCKS5 命名出站、配对的确定性 `manual-select-v1`（只选择一个已验证端点）、加性运行时统计及观测工作线程销毁。除非选择受支持的显式配置档，默认旧引擎不变；针对这些工作的已编译 FFI 发现标记仍为 `candidate: true, accepted: false`。回环测试使用合成凭据与本地自编对端；不是生产 TLS、自动健康检查/故障切换、运行时加密上游或真实远端互操作。
- **未发布的重载与诊断：** 显式进程内原子 `Engine::reload_config`、加性 `runtime.reload`、带本地 `serve` 控制路由的 `yone` CLI，以及有界的 `yone preview`/`yone import` 和加性离线 FFI `core.preview_config`/`core.import_preview`。绑定地址、端口与日志级别保持不可变。输入有界，导入输出脱敏；不包含抓取、保存、安装、应用、文件监视/SIGHUP、会话迁移或远程管理。纯显式启用的 `full-v2` 核心模块不由 runtime、CLI 或 FFI 暴露或执行。
- **未发布的库工作：** 独立的 `yone-dns`、`yone-import` 与 `yone-transport` crate 及本地合成测试。`yone-dns` 有 DNS 线格式/缓存/桩解析逻辑、fake-IP 分配与内置 UDP/TCP/DoT/DoH 传输（DoT/DoH 使用严格 TLS；未接入运行时，不使用系统 DNS，无 DNSSEC/DoQ）。`yone-import` 把已取得的 Clash 代理 YAML、分享 URI 列表/单链接、Base64 包装与 SIP008 解析为类型化模型，支持严格整份导入或收集被拒项；绝不拨号/执行、抓取/保存/应用，也没有二维码相机路径。`yone-transport` 包含独立的严格 TLS、WebSocket/WSS、Shadowsocks SIP004 AEAD、Trojan 与 VLESS v0 TCP 客户端原语；REALITY/Vision/VLESS 加密或流控、UDP、复用、VMess/mTLS 与服务端监听不在其中。它们都不构成运行时集成、生产加密上游或真实远端互操作证据。
- **发布治理：** 完整的 [MIT](LICENSE-MIT) 与 [Apache-2.0](LICENSE-APACHE) 文本、[SECURITY.md](SECURITY.md)、双语贡献/发布政策、固定版本的只读 CI 与仅生成制品的人工发布工作流，以及带自测的离线发布一致性检查器。这些文件不改变标签 `v0.1.0`，也不宣布公开发布。

### Changed
<!-- 记录向后兼容的行为或文档变更。 -->

- **未发布的文档：** ADR 记录与双语索引现区分有限的已接受界面与提议；README、CLI、FFI 与导入文档描述已实现限制，不把 Planned 或 Proposed 工作当作已交付的生产支持。

### Deprecated
<!-- 记录仍可使用但计划移除的功能。 -->

### Removed
<!-- 记录移除内容及迁移指引。 -->

### Fixed
<!-- 记录向后兼容的错误修复。 -->

### Security
<!-- 记录已修复漏洞或实质性的安全边界变化；不得声称已完成审计。 -->

- 新增真实反映现状的报告与贡献政策，并记录输入边界与脱敏契约。不宣布已修复漏洞、安全审计、认证或生产就绪保证。

## [0.2.0] - Unreleased

> 这里只是规划结构：`0.2.0` 尚未发布、没有发布日期，也不承诺任何功能。`docs/` 中的候选或 Proposed 工作不是已接受的发布能力。只有所有者批准确切范围，且版本升级通过发布检查后，才把 `Unreleased` 换成实际日期。

### Added
<!-- 在此记录计划新增内容；若尚未接受候选功能，应保持为空，不要声称已交付。 -->

### Changed
<!-- 在此记录计划变更。 -->

### Deprecated
<!-- 在此记录计划弃用的内容。 -->

### Removed
<!-- 在此记录计划移除的内容。 -->

### Fixed
<!-- 在此记录计划修复的问题。 -->

### Security
<!-- 在此记录计划开展的安全工作；不得描述并未发生的审计。 -->

## [0.1.0] - 2026-12-23

首个带标签基线是有限功能的回环内核，不是可用于生产环境的通用代理。`v0.1.0` 的内容以该标签可达文件为准；之后在主线补充的完整许可证文本、安全政策、本变更日志、CI 与发布检查都不会追溯改变该标签。

### Added

- `yone-core`、`yone-runtime`、`yone-ffi` 与仅供开发使用的 `yone-testkit` 组成的 workspace；workspace 清单声明 `MIT OR Apache-2.0`。
- `yone-core`：严格解析有限配置子集 `mode`（`rule`/`direct`）、`mixed-port`、回环 `bind-address`、`log-level` 与 `rules`；代理和策略组声明只保留名称与类型用于诊断。
- `yone-core`：支持 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR` 与 `IP-CIDR6` 规则；IP 规则要求 `no-resolve` 且只匹配 IP 字面量。`rule` 模式的规则列表必须以终结 `MATCH` 结束；缺少、过早出现 `MATCH` 以及隐式回退 `DIRECT` 都会被拒绝。
- `yone-core`：可执行出站仅有 `DIRECT` 与 `REJECT`。规则选择已声明代理时记为 `unsupported` 并拒绝，绝不改道至 `DIRECT`。
- `yone-runtime`：回环混合监听器支持 HTTP `CONNECT`、明文 HTTP `GET`/`HEAD` 正向代理和 SOCKS5 无认证 `CONNECT`，提供连接计数及可见的上行/下行字节统计。
- `yone-ffi`：C ABI v1 嵌入边界；`yone-testkit`：确定性、仅供开发使用的测试设施。

### Security

- 此基线不包含安全修复或安全公告。项目没有进行独立安全审计、认证或生产就绪保证，也不在此声称这些结论。报告方式与范围见 [SECURITY.md](SECURITY.md)。

本版本尚未实现：随仓库交付的 GUI、CLI、系统服务或宿主适配器；生产远程代理协议或认证；UDP、DNS、GEOIP、`RULE-SET`、TUN/VPN、自动热重载或文件监视、控制 REST API、订阅获取及分享链接导入。之后的候选记录与 Proposed ADR 仍以各自状态为准，不属于 `v0.1.0`。
