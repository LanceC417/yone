[English](../../en/adr/0033-explicit-offline-import-application.md) | 简体中文

# ADR-0033：运行中 full-v2 引擎的显式内存导入应用

- 状态：接受（有限）——仅新增嵌入者 API；ADR-0031 的离线预览边界保持独立。
- 日期：2026-12-24
- 影响的契约：加性 `FullEngine::apply_import`、`ImportCollisionPolicy`、`ImportOptions` 的使用与脱敏 `ImportApplyReceipt`；显式 full-v2 的快照、generation、DNS 与自动健康状态所有权。不授权 CLI/FFI/control 应用命令、文件写入器、持久订阅或新协议。

## 背景与约束

ADR-0031 接受离线解析、预览与脱敏检查，但不包含运行时应用。操作者仍需把已经取得的批次应用到显式 full-v2 引擎，且不能重启、不能让预览被误当作授权。直接导入任意配置文本会使一次数据更新替换监听器、路由、组、DNS 或信任，偷偷破坏会话或不支持特性。

## 决定

接受仅在运行中引擎上的 `FullEngine::apply_import(&self, baseline_yaml: &str, input: &[u8], options: ImportOptions, collision_policy: ImportCollisionPolicy) -> Result<ImportApplyReceipt, RuntimeError>`。输入必须已经由调用者取得且受文档载明解析上限约束；该方法不联网获取、不写磁盘。显式 full-v2 baseline 必须可解析且语义等于当前发布配置；无效、档案不符或漂移的 baseline 在发布前拒绝。解析复用共享 `yone-import` 路径，不使用更宽松的私有文法。

只有经校验的 HTTP/SOCKS5/Shadowsocks/VLESS/Trojan 可执行节点有资格，须与运行时协议一致、选项严格并在配置信任下预检。默认 `Reject` 拒绝冲突；显式 `Replace` 只可替换既有同名 proxy，不能替换组。严格模式遇任一被拒条目整份拒绝；显式 collect 报告计数，但若被接受条目仍无法执行，整次应用拒绝。仅 proxy 节点可变：运行时不可变字段、规则、DNS、组、路由、provider 与其他非 proxy 配置必须等于 baseline。保留既有手动选择并重新校验。任何失败均保持原子性。

成功时经检查加法恰递增一次 generation，追加或替换节点，重建解析器并准备新 generation 健康状态，取消旧调度器所有权并发布一个不可变快照。回执仅含格式元数据、计数与 generation，不含名称、凭据、端点或配置文本。已固定会话继续使用旧快照。成功后再调用必须以新发布 baseline 为基线；预览结果或 baseline 字符串都不是授权票据。

## 备选方案与取舍

- 导入整份 YAML 候选：表面更简单，却能改变安全关键的监听器、规则与信任。拒绝。本 API 在操作者提供的 full-v2 baseline 内转换受限节点批次，不是通用配置上传。
- 把预览当提交票据或由 FFI/CLI 解析导入：有接受过期内容风险并扩大权限面。拒绝；这些入口只作检查。
- 每次导入都重启：避免进程内变化但失去连续性且不能固定既有会话。经独立测试的显式发布操作更窄、更可观察。

## 后果、迁移与回退

现有调用者无需迁移。仅 Rust 嵌入者能调用；不交付发布、安装、自动更新、后台刷新、provider 获取、凭据保险库或列表之外的新协议。本处不导入组与 DNS。回退可删除加性 API 且不影响普通加载/预览；绝不能为回退而削弱原子性并留下部分应用。成功导入是有限可用能力，不是公共网络互操作证明。

## 验证与重审

`crates/yone-runtime/tests/import_apply.rs` 覆盖导入节点正向 HTTP 回环转发、冲突/baseline/校验/停止失败、原子回执脱敏及新旧会话行为；`runtime_dns.rs` 还覆盖解析器重建。其他协议未经此 API 逐一正面证明。接受协议、选项规范化、信任或 DNS/健康重建变化，或提出持久化、定时更新及更广 CLI/FFI 权限时重审；声明须经确切源码修订的最终集成门禁。
