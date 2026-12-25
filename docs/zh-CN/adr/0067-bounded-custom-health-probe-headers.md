[English](../../en/adr/0067-bounded-custom-health-probe-headers.md) | 简体中文

# ADR-0067：自动组健康探测的有界自定义 HTTP 标头

**状态：** 接受（有限）
**日期：** 2026-12-25
**受影响契约：** crates/yone-core/src/full/group.rs 中的自动组健康配置与 HealthHeader；crates/yone-runtime/src/full/health.rs 的 HTTP(S) 探测请求发送；crates/yone-ffi/src/lib.rs 中加性、描述性的 core.capabilities.full_v2.automatic_groups.requires.headers 元数据。

**有限更新（2026-12-25）：** [ADR-0076](0076-bounded-expected-response-header-health-assertions.md) 另行增加可选期望响应标头断言。本 ADR 的自定义请求标头配置、线上发送、界限与脱敏均不改变。

## 背景与约束

显式 full-v2 已对扁平自动组通过选定的命名成员发送有界 HTTP(S) GET 或 HEAD 探测（ADR-0034、ADR-0051、ADR-0066）。此前每次尝试都使用相同固定请求字段：Host、User-Agent: yone-health/1、Accept: */* 与 Connection: close。部分合成或私有健康端点要求静态请求标头，例如授权令牌、API 密钥、Cookie 或追踪标识。本增量只新增受界限约束的静态额外请求字段映射。

不新增模板、环境变量展开、凭据库、响应标头断言、响应正文检查、重定向、重试、认证方案、协议、依赖、CLI 子命令、FFI 动作或控制路由。不使探测成为生产监控或外部互操作证据。

## 决策

- 核心 `HealthCheck` 新增 `headers: Vec<HealthHeader>`。HealthHeader 提供 name() 与 value() 访问器；其 `Debug` 输出将值脱敏为 `redacted` 标记。探测摘要绝不序列化已配置标头。值可能敏感，并按普通未加密配置文本保存；访问器显式向嵌入方暴露它们。
- health-check.headers 可选。省略、null 或空映射表示空列表，并保持旧探测请求字节。非映射、超过 16 项或任何非法条目以 INVALID_HEALTH_CHECK 整份原子拒绝配置。非自动组即使值为 null 或空也以 INVALID_GROUP_OPTION 拒绝该键。
- 名称必须为 1 到 64 个 ASCII HTTP token 字节。线上保留配置的大小写，发送时按 ASCII 小写名排序以保证确定性。忽略 ASCII 大小写后重复的名称被拒。忽略 ASCII 大小写匹配的十二个保留名为 host、user-agent、accept、connection、content-length、transfer-encoding、proxy-authorization、proxy-connection、keep-alive、te、trailer 与 upgrade。它们不能覆盖固定请求字段、分帧或逐跳处理。其余合法 token 字段，包括 Authorization、Cookie 与 X-* 字段，均可接受。
- 值必须是 1 到 1024 字节的字符串。仅接受 ASCII 0x20 到 0x7E 与内部 HTAB（0x09）；首尾字节必须为 0x21 到 0x7E。空值、首尾空格或制表符、CR、LF、DEL、其他控制字符、非 ASCII 字节和非字符串值均拒。全部名称与值合计字节数不得超过 8192。诊断是固定消息，不回显标头名或值。这些规则防止字段注入与请求分帧歧义，并不构成通用 HTTP 字段值语法。
- 运行时把每个已验证自定义字段追加到固定字段之后，每项为名称、冒号、单空格、值、CRLF，最后空行。不变更值格式，也不改变固定方法、请求目标、Host、User-Agent、Accept 或 Connection。明文与 TLS 探测、主动与显式按需轮都使用同一发送路径。既有方法、expected-status、超时、阈值、滞回、偏好、记账、取消与信任规则不变。HTTP 的额外字段位于已建立隧道请求内，不出现在外层代理 CONNECT；HTTPS 保留既有 TLS 保护与信任锚。已配置标头在每次探测尝试都会发送给健康目标，运营者必须选择可信端点与配置通道。
- 既有健康快照、FFI/控制探测数据保持形状：kind、completed_rounds 及每节点 alive、latency_ms、outcome、attempts、consecutive_failures。它们不报告已配置标头、URL 或凭据。核心 Debug 脱敏并不保证任意调用方调试输出或外部代理不能观察已配置的值。
- FFI core.capabilities 只新增描述性的 full_v2.automatic_groups.requires.headers 对象。声明 config_key headers、optional true、null_uses_empty true、default {}、max_entries 16、name 为 token 规则且至多 64、value 为 ASCII 规则且至多 1024、combined_name_value_max_bytes 8192、保留名列表、appended_after_fixed_probe_headers_on_each_probe 及 health_snapshots_exclude_headers true。不新增方法、响应字段、C ABI 布局或可执行策略。

## 备选方案与权衡

允许自定义 Host、User-Agent、Accept、Connection 或分帧字段会把重复字段优先级与请求走私策略带入每个对端。拒绝它们可保持请求行与分帧无歧义，同时仍提供用途明确的字段。随意接受字节或裁剪值可能改变语义或允许字段注入，因此该子集有意窄于 HTTP。环境变量插值与密钥管理器被拒，因为会引入超出有界请求功能的信任、生命周期和脱敏义务。不检查响应标头或正文：存活仍只取决于严格解析的最终状态是否匹配 expected-status。

## 后果、迁移与回滚

未配置 headers 的配置行为不变，包括覆盖或不提供方法，以及明文/TLS 对端。此前该未知键被拒；现在仅在所述自动组契约下接受。移除此增量会恢复旧拒绝行为与旧请求字节。运营者添加授权字段时须记得值存在于配置内存中，且每次探测都会发送，包括后续调度轮的重试。不存在持久状态迁移。回滚即移除该功能及这些字段；没有旧数据格式依赖它。

## 验证与审阅

核心 full_v2_groups.rs 现有 16 个通过测试，包括两个新标头测试，覆盖默认、顺序、大小写、空白保留、脱敏、token 与值语法、保留与重复拒绝，以及含边界和超限的界限。运行时 health 单元测试现为 8 个，断言精确的默认和自定义请求头。新的合成回环套件 crates/yone-runtime/tests/full_health_headers.rs 有 2 个通过测试：带 expected-status 204 的按需明文 GET，以及使用仓库测试 CA 信任的 TLS HEAD fallback 探测。两者都捕获精确外层 CONNECT 与内层请求头，证明已配置额外字段不出现在外层 CONNECT，且每个自定义字段在探测内恰好出现一次；并检查快照不含名称、值或 URL。这些是本地合成对端，不是公共 WebPKI、真实远端服务、部署负载或静态存储秘密的保证。FFI 能力与宿主契约元数据测试通过。本增量未重新生成或改写历史覆盖、变异与依赖审计报告。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。
