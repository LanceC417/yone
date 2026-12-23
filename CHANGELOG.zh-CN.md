# 变更日志

这里记录 Yone 的所有重要变更。格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，发布版本遵循 [语义化版本 2.0.0](https://semver.org/lang/zh-CN/)。

在本日志中，发布指带标签且写明日期的 workspace 版本，本身并不宣布公开分发。发布标签采用不带前导零和后缀的 `vMAJOR.MINOR.PATCH`，而标题与 `Cargo.toml` 使用不带 `v` 的 `MAJOR.MINOR.PATCH`。以 `- Unreleased` 结尾的标题只是规划草稿，不是已发布版本。版本规则、发布清单与发布边界见 [.github/RELEASING.md](.github/RELEASING.md)。

Yone 仍处于早期阶段。条目只说明某版本实现了什么，不构成安全认证或生产就绪保证。

## [Unreleased]

### Added
<!-- 可向后兼容的新增内容准备公开时记录在这里。 -->

### Changed
<!-- 记录向后兼容的行为或文档变更。 -->

### Deprecated
<!-- 记录仍可使用但计划移除的功能。 -->

### Removed
<!-- 记录移除内容及迁移指引。 -->

### Fixed
<!-- 记录向后兼容的错误修复。 -->

### Security
<!-- 记录已修复漏洞或实质性的安全边界变化；不得声称已完成审计。 -->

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
