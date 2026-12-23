[English](../../en/adr/0032-runtime-dns-integration.md) | 简体中文

# ADR-0032：显式 full-v2 的有界运行时 DNS 集成

- 状态：接受（有限）——仅显式 `full-v2` 运行时在记载的子集内执行 DNS；重定 ADR-0028 与 ADR-0031 原先记录的独立交付边界。
- 日期：2026-12-24
- 影响的契约：`yone-profile: full-v2` 中可选 `dns` 配置、每 generation 的解析器所有权与路由事实、仅嵌入使用者的传输注入。旧 `Engine`、冻结的 `core.info` 及所有非显式 `full-v2` 配置保持不变。

## 背景与约束

纯核心只建模 DNS 配置，不执行解析；`yone-dns` 已提供有界报文、缓存与存根设施，却未参与运行时策略。因此需要地址事实的 full-v2 规则无法执行。直接使用环境系统解析会跨越策略与信任边界、绕过代次清理，并使行为依赖宿主配置。DNS 也不能替代代理上游身份认证。

## 决定

仅对显式 full-v2 接受运行时 DNS，且只接受经校验的可执行子集：`dns.enable: true` 激活由已发布 generation 拥有的解析器。支持数字 IP 的 UDP、TCP 与 DoT 名称服务器；DoT 的 `server_name` 必须等于该 IP 字面量。DoH 仅接受 URL 主机为 IP 字面量的端点。支持精确 ASCII `nameserver-policy` 键与精确 `hosts` 条目、通过解析器缓存设置实现 `dns.cache` 以及 `ipv6`，具体见文档。不支持的字段在 start/reload/import 发布前整份拒绝而非忽略。

仅在规则需要 `resolved_ips` 或最终动作为 `DIRECT` 且目标是域名时解析。`DIRECT` 拨号返回的数字 IP 而不再次解析；命名上游保留原始目标域名。缺失或解析失败均安全失败关闭，不使用环境解析器回退、系统 DNS 重试或 DIRECT 回退。DNS 配置在核心中保持纯模型，套接字与缓存属于运行时。成功 reload、restart 与应用导入会发布新状态；拒绝保留旧 generation 与缓存；取消停止旧所有者，迟到结果不能影响新 generation。`FullEngine::with_dns_transport` 仅作为嵌入者注入缝，YAML、CLI 与 FFI 不能注入传输。

同一发布纪律也适用于其他显式生命周期操作，包括 ADR-0033 导入应用与 ADR-0034 健康组。本地 CLI/FFI 检查不启用解析器。

## 备选方案与取舍

- 仅用系统解析器或全局解析器：集成较小，却隐藏路由与泄漏策略、引入环境相关结果并缺少代次所有权。拒绝。
- 立刻暴露所有已解析 DNS 选项：表面兼容更广，但 fallback、bootstrap、respect-rules 解析器选择、fake-IP 与 redir-host 都需要额外策略与泄漏决定。本轮拒绝。
- 永远只保留独立 DNS 库：安全但使需解析的 full-v2 规则不可用。接受有界运行时子集保留可用路径，不声称完整 DNS 策略。

## 后果、迁移与回退

旧配置不变。操作者必须显式启用且仅使用获接受子集与形态。此决定不包含 DoQ、DNSSEC、DoH 主机名 bootstrap、fake-IP 或 redir-host 执行、TUN/透明代理截获、接管系统 DNS 或防泄漏保证，也不建立公共/真实 DoT/DoH 互操作与生产安全证据。回退可停用可执行 DNS 子集并原子拒绝启用的 full-v2 DNS；不得静默回退到旧解析器。日后由嵌入者实现的数据持久化不属于本决定。

## 验证与重审

`crates/yone-runtime/tests/runtime_dns.rs` 用有界本地合成 UDP/TCP 解析器、回环路由、hosts/策略/缓存、失败与注入验证；其他 TLS/DNS 合成向量属于 `yone-dns`。它们不是公共互联网或独立解析器互操作证据。新增传输/协议、公共名称 bootstrap、fallback 规则、系统集成、缓存持久化或信任变更时重审；对所声明的确切源码修订须以最终集成门禁为准。
