[English](../../en/adr/index.md) | 简体中文

# 架构决策记录（ADR）

Yone 当前基线是[整体架构 v1.0](../architecture.md)、[测试工程标准 v1.0](../testing.md)、[Q0 测试底座蓝图 v1.0](../test-foundation.md)与[开发路线](../roadmap.md)。本文规定如何记录会改变这些基线的决定，避免口头约定或代码先行造成漂移。

## 何时必须写 ADR

- 改变架构不变量、crate 或依赖方向、公共 C ABI、命令、配置语义或支持矩阵。
- 引入或替换协议、传输、DNS 行为、密码学、序列化、调度器、系统接入或高风险第三方依赖。
- 改变测试底座的注入、确定性或隔离保证、覆盖率或发布门槛、允许的例外或平台证据等级。
- 性能或安全取舍（例如以内存换吞吐、安全默认值），以及可能使已写约束失效的重构。

普通缺陷修复、不改变契约的内部实现细节和错字修正不需要 ADR。不确定时，先判断该改动是否改变其他人、测试或宿主应用可依赖的承诺。

## 编号、状态与流程

- 文件：`docs/en/adr/NNNN-short-title.md` 为权威版本，`docs/zh-CN/adr/NNNN-short-title.md` 为其正式中文译本。编号四位递增，不复用。标识符、协议名与代码术语保持原样。
- 状态：提议 → 接受或拒绝。被替代的记录写明“已被 ADR-NNNN 替代”。接受后的正文不悄悄重写；决定改变时另开 ADR。允许修正错字，并保留修正说明。
- 每份 ADR 写明背景与约束、问题、现实可选方案及代价、决定、后果与迁移、验证证据和重审触发条件。安全、平台与兼容取舍必须说明不选其他方案的理由。
- 先合并或保存 ADR，再按决定修改代码与权威文档。破坏性 ABI 或配置变更还需要迁移与弃用窗口。临时探索留在隔离分支；原型已经存在不构成必须接受决定的理由。
- 项目所有者是产品优先级与不可妥协约束的最终决定者。降低质量门槛、改变长期定位或接受不可逆成本，必须在 ADR 中记录所有者的明确确认。紧急安全修复可采取受控临时措施，但之后必须补齐决定与后续测试。

## 模板

```markdown
# ADR-NNNN：短标题

- 状态：提议 / 接受 / 拒绝 / 已被替代
- 日期：YYYY-MM-DD
- 影响的基线条款或需求编号：

## 背景与约束
为什么当前设计不够或出现了什么新事实；不可冲突的架构不变量与约束。

## 决定
决定，以及具体到能够实施和验证的边界。

## 备选方案与取舍
实际可行的方案及未采用的理由；不要只列一个选项再夸它。

## 后果、迁移与回退
收益、代价、兼容/数据/许可/平台影响、迁移步骤，以及如何回退或最终移除该决定。

## 验证与重审
需要哪些测试、基准或安全证据；哪些新事实会触发重审。
```

## 基线索引

| ADR | 状态 | 影响 |
| --- | --- | --- |
| [ADR-0001](0001-documentation-language-and-boundaries.md) | 接受 | 确立英文权威的双语文档、稳定 ASCII 路径、角色化的公开叙述以及公开/私人资料边界。 |
| [ADR-0002](0002-explicit-runtime-environment-and-test-facilities.md) | 接受 | 引入显式 RuntimeEnv 边界、仅用于开发的 testkit 以及确定性时间、流与网络设施，不改变 C ABI。 |
| [ADR-0003](0003-bounded-session-admission-and-observation-sink.md) | 接受 | 增加有限的环境提供会话上限与有界异步观测 sink；C ABI 与配置不变。 |
| [ADR-0004](0004-local-source-coverage-baseline.md) | 接受 | 增加本地稳定 LLVM 源码覆盖率测量与可重新生成的基线产物；不强制阈值，不测量分支，不改变依赖或 ABI。 |
| [ADR-0005](0005-local-independent-seeded-semantic-policy-oracle.md) | 接受 | 增加仅开发探针与标准库独立固定种子语义策略 oracle，提供有界本地证据；不改变生产依赖、ABI 或覆盖率。 |
| [ADR-0006](0006-explicit-cancellation-terminal-accounting.md) | 接受 | 为状态与事件增加显式取消计数及零字节取消观测；C ABI v1 符号与信封保持不变。 |
| [ADR-0007](0007-c-abi-nested-runtime-containment-and-destroy-rollback.md) | 接受 | 通过真实 C ABI 围栏包含嵌套 Tokio 宿主 panic 调用并恢复失败的销毁句柄；C ABI v1 符号与信封保持不变。 |
| [ADR-0008](0008-live-loopback-independent-peer-interoperability-smoke.md) | 接受 | 增加仅开发运行时示例、标准库独立对端运行器与有界实时回环冒烟报告；不变更生产依赖、ABI 或覆盖范围。 |
| [ADR-0009](0009-redacted-engine-debug-projection.md) | 接受 | 为 Engine 手写只含生命周期、资源与观测摘要的 Debug 投影，不含配置或环境内部数据；C ABI v1 符号与信封保持不变。 |
| [ADR-0010](0010-development-only-selected-core-mutation-smoke.md) | 接受 | 增加仅开发用选定核心变异冒烟、失败关闭分类与有界报告；不变更生产依赖、ABI 或覆盖范围。 |
| [ADR-0011](0011-per-handle-c-abi-lifecycle-serialization-and-retirement.md) | 接受 | 按句柄串行化并永久退役 C ABI 运行时，避免并发 start/stop 复活或使用已销毁句柄；ABI v1 符号与信封保持不变。 |
| [ADR-0012](0012-cancellation-safe-engine-lifecycle-completion.md) | 接受 | 让代次守卫持有引擎停止清理，使取消的 stop 在重启或后续 stop 完成前结束加入，并显式计入取消；不变更 ABI 或依赖。 |
| [ADR-0013](0013-non-reflecting-c-abi-request-error-diagnostics.md) | 接受 | 将反射请求内容的 serde 与未知方法细节替换为固定 C ABI 请求形状错误消息；不变更错误码、信封、ABI 或依赖。 |
| [ADR-0014](0014-strict-pre-dial-http-request-validation.md) | 接受 | 在拨号前拒绝畸形、带控制字节或分帧有歧义的明文 HTTP 请求，同时保留已接受 GET/HEAD 转发；不变更依赖、ABI 或错误码。 |
| [ADR-0015](0015-handshake-timeout-scope-for-established-relays.md) | 接受 | 在已建立 CONNECT、SOCKS5 或明文 HTTP 中继开始时释放握手超时；不变更依赖、ABI 或重试策略。 |
| [ADR-0016](0016-authority-consistent-absolute-form-host-forwarding.md) | 接受 | 在转发到源站前按已拨号绝对形式 authority 替换或插入 Host；不变更依赖、ABI 或配置。 |
| [ADR-0017](0017-connection-nominated-hop-by-hop-header-stripping.md) | 接受 | 在转发明文 HTTP 请求前剥离 Connection 选项指定的字段，并在拨号前拒绝非法或指定路由/分帧字段的选项；不变更依赖、ABI 或配置。 |
| [ADR-0018](0018-domain-keyword-validation-and-leading-dot-semantics.md) | 拒绝 | 拒绝：拟议的前导点与关键词文法限制未获采纳，旧解析与匹配保持不变。
| [ADR-0019](0019-explicit-unicode-idna-and-a-label-boundary.md) | 拒绝 | 拒绝：拟议的 Unicode/IDNA 边界未获采纳，不增加 IDNA 能力或映射。
| [ADR-0020](0020-yaml-parser-replacement-compatibility-and-regression.md) | 拒绝 | 拒绝：仅列要求的解析器替换提案未获采纳；未选择替代解析器或依赖。
| [ADR-0021](0021-socks5-reply-address-and-failure-mapping.md) | 拒绝 | 拒绝：拟议的 SOCKS5 应答与失败映射变更未获采纳，既有应答不变。
| [ADR-0022](0022-plain-http-response-only-relay-amendment.md) | 接受 | 接受（有限）：仅对已验证的普通 HTTP 修正 ADR-0015：重写请求头只转发一次，之后只向上游读取并向客户端传响应；CONNECT/SOCKS5 保持双向。不变更 ABI 或配置，不扩展其他协议承诺。
| [ADR-0023](0023-explicit-named-tcp-v1-outbound-candidate.md) | 接受 | 接受（有限）：以显式 `s5-outbound: named-tcp-v1` 启用严格校验的明文 HTTP CONNECT/SOCKS5 TCP 出站节点及独立脱敏执行计划。旧配置与决策不变；不声称 TLS 或生产就绪。
| [ADR-0024](0024-additive-c-abi-capabilities-for-named-tcp-v1.md) | 接受 | 接受（有限）：以加性只读 `core.capabilities` 方法公布显式启用所需信息，并扩展四条零值省略的命名统计字段；ABI v1、三个导出 C 符号及冻结的 `core.info` 回复不变。编译后的 FFI 发现标记仍报告 `candidate: true, accepted: false`；文档接受不改变该标记，也不授权真实凭据。
| [ADR-0025](0025-named-outbound-stats-and-handshake-accounting.md) | 接受 | 接受（有限）：对显式启用的明文 `named-tcp-v1` HTTP CONNECT/SOCKS5 TCP 命名出站路由提供运行时处理：禁止回退，区分握手期限，并加性记录 `proxied`、`named_failed`、`handshake_bytes_up` 与 `handshake_bytes_down` 统计。仅限已记载的明文配置，不是一般远端互通或生产批准。
| [ADR-0026](0026-non-blocking-observation-teardown-and-retired-worker-accounting.md) | 接受 | 接受（有限）：非阻塞观测销毁以 `wait_for_retired_observation_workers` 宿主原语记录活跃与退役工作线程，并加性新增 `NamedProxy` 观测结果；协作式 Rust 回调不会被强杀，其他集成限制仍见 ADR-0003 与 ADR-0026。
| [ADR-0027](0027-tls-upstream-auth-trust-boundary.md) | 接受 | 接受（有限）：仅对显式 opt-in `full-v2` 的命名上游采用严格 TLS 与已列协议；明文旧版不变。不声称生产安全、移动端或真实远端互操作。运行时 DNS 与自动组是 ADR-0032 和 ADR-0034 的独立有限决定。 |
| [ADR-0028](0028-dns-responsibility-and-target-preservation.md) | 接受 | 接受（有限）：明文 `named-tcp-v1` 路由的 DNS 责任边界：运行时只解析配置的代理端点，目标主机与端口原样保留在代理请求中。核心策略保持无 DNS；不声称解析器安全或生产互操作。
| [ADR-0029](0029-explicit-manual-select-groups-candidate.md) | 接受 | 接受（有限）：仅与精确 `named-tcp-v1` 配置同用的确定性显式 `s5-select: manual-select-v1`，解析到一个已验证命名端点。不自动探测健康、不做负载均衡、故障切换，也不改变旧配置。
| [ADR-0030](0030-atomic-config-snapshot-reload.md) | 接受 | 接受（有限）：有界进程内原子快照重载：显式 `Engine::reload_config` 发布不可变路由快照并返回 `previous_generation`/`generation`，固定既有连接，stop/destroy 优先，拒绝无效候选且不回显值。本地 CLI 控制路由与加性 `runtime.reload` FFI 方法暴露该能力；绑定地址/端口/日志级别不可变，无文件监视、SIGHUP、重新绑定、会话迁移、持久化或远程控制。
| [ADR-0031](0031-offline-import-preview.md) | 接受 | 接受（有限）：有界只读离线预览，采用全有或全无规范校验与脱敏语义差异，并提供脱敏导入检查。通过纯 Rust API、本地 CLI `preview`/`import` 及加性 FFI `core.preview_config`/`core.import_preview` 暴露。不包含抓取、订阅启用、安装、运行时应用、文件写入或稳定 C ABI 模式承诺。
| [ADR-0032](0032-runtime-dns-integration.md) | 接受 | 接受（有限）：显式 `full-v2` 的可选运行时 DNS，按 generation 拥有，仅支持记载的数字 UDP/TCP/DoT、IP 字面量 DoH、hosts/策略/缓存/ipv6 子集及仅嵌入者传输注入。缺失事实失败关闭；无环境回退、DoQ、DNSSEC、fake-IP 执行或公共解析器互操作声明。 |
| [ADR-0033](0033-explicit-offline-import-application.md) | 接受 | 接受（有限）：加性 Rust `FullEngine::apply_import` 将已经取得且有界的批次应用到语义匹配的已发布 full-v2 baseline，仅拒绝或替换合格 proxy，原子发布 generation、DNS 与健康状态并返回脱敏回执。不联网、不持久化、无 CLI/FFI 应用路由或额外协议声明。 |
| [ADR-0034](0034-flat-automatic-health-groups.md) | 接受 | 接受（有限）：显式 `full-v2` 的直属成员扁平 `url-test`、`fallback` 与 `load-balance` 组由运行时按严格形态与探测上限执行健康选择，按 generation 隔离并提供只读快照。无嵌套组、DIRECT 回退、UDP 探测、公共 SLA 或生产安全声明。 |
| [ADR-0035](0035-explicit-legacy-full-v2-migration.md) | 接受 | 接受（有限）：仅对精确明文 `named-tcp-v1` 交集提供显式离线 Rust 转换，生成有类型 full-v2 配置或保留选择的已停止第 1 代引擎。不支持特性整份拒绝；无自动迁移、磁盘写入器、CLI/FFI 转换或安全升级。 |
