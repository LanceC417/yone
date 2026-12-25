[English](../../en/adr/0089-bounded-health-probe-tls-server-name-override.md) | 简体中文

# ADR-0089：HTTPS 健康探测的有界 TLS 服务器名覆盖

- 状态：接受（有限）
- 日期：2026-12-25
- 受影响契约：显式 `full-v2` 自动组（`url-test`、`fallback`、`load-balance`）接受可选 `health-check.tls-server-name`；`yone-core` 新增公开 `MAX_HEALTH_TLS_SERVER_NAME_BYTES = 253`、`HealthTlsServerName`（`value()` 与脱敏 `Debug`）及 `HealthCheck.tls_server_name: Option<HealthTlsServerName>`；`yone-runtime` 仅将该覆盖用于 HTTPS 探测的证书验证与 SNI。旧版路由与非自动组不接受此键。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。
- 有限更新：补充 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0067](0067-bounded-custom-health-probe-headers.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md)、[ADR-0076](0076-bounded-expected-response-header-health-assertions.md)、[ADR-0077](0077-bounded-expected-response-body-health-assertions.md)、[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md)、[ADR-0079](0079-bounded-health-response-head-ceiling.md)、[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md)、[ADR-0081](0081-bounded-chunked-response-body-acceptance.md)、[ADR-0082](0082-bounded-configured-post-health-request-bodies.md)、[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md)、[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md)、[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 与 [ADR-0086](0086-bounded-health-probe-host-header-override.md) 的 HTTPS 健康探测契约。它将 TLS 验证/SNI 身份与拨号目标及 HTTP Host 字段分离；状态、正文、分帧、时序、记账与信任要求保持不变。

## 背景与约束

HTTPS 健康探测可能需要拨号到字面 IP 或负载均衡端点，而对端展示的却是另一 DNS 名的证书。反之，URL 主机名也可能需要按显式选择的名称或 IP 地址进行证书验证与 SNI。此决策之前，HTTPS 探测总是从 URL 主机派生 TLS 身份，而 `host-header` 只能修改 HTTP Host 字段。静默回退到 URL 身份、关闭证书验证、重写拨号目标或更改 HTTP Host 都会削弱或混淆不同契约。本增量仅增加一个可选、静态、有界的健康探测身份覆盖；它不是通用出站代理 TLS 选项、DNS 覆盖、重定向策略或绕过证书验证的开关。

## 决策

显式 `full-v2` 扁平自动组 `url-test`、`fallback` 或 `load-balance` 可配置 `health-check.tls-server-name`。省略或 YAML `null` 表示不覆盖。否则值必须是 1 至 253 个可见 ASCII 字节（`0x21..=0x7e`）的 YAML 字符串，原样保留，不裁剪、不折叠大小写。空串、空白或控制字节、非 ASCII 字节、整数、布尔、浮点、序列与映射失败，返回 `INVALID_HEALTH_CHECK` 及固定不回显消息 `proxy-groups[{index}] tls-server-name must be a string of 1 to 253 visible ASCII bytes`。内核解析只检查该字节界限。非空值仅在配置 URL 以 `https://` 开头时合法；否则解析失败，返回 `INVALID_HEALTH_CHECK` 及 `proxy-groups[{index}] tls-server-name requires an https URL`。该已识别键出现在 `select` 或 `relay` 组（包括 `null`、空值或畸形值）时以既有 `INVALID_GROUP_OPTION` 诊断失败。`lazy: true` 的自动组受到相同验证。解析失败不回显所提供值。既有 method、request-body 与 host-header 诊断保持优先；此键在其后、响应断言字段之前解析。

`HealthTlsServerName` 是新公开值类型，含私有存储、`Clone`、`PartialEq`、`Eq`、`pub fn value(&self) -> &str` 与手动 `Debug`，后者打印 `HealthTlsServerName { value: "<redacted>" }`。`HealthCheck` 新增 `pub tls_server_name: Option<HealthTlsServerName>`；使用穷尽结构体字面量或模式的 Rust 下游代码须处理新字段。不新增枚举、能力标志或 FFI 元数据形状。健康快照与普通调试输出绝不暴露配置值。

运行时准备委托既有 `TlsClientBuilder::new(override)` 做 DNS/IP 语法验证。合法 DNS 名与 IPv4、IPv6 或方括号 IPv6 字面量获接受；下划线、通配符、尾点、越界地址或超长标签等非法名在任何探测前失败，返回 `GROUP_HEALTH_INVALID_TLS_SERVER_NAME` 及固定不回显消息 `health-check tls-server-name is not a valid TLS DNS or IP server name`。纯 HTTP 配对错误已由内核解析原子拒绝。省略或 `null` 覆盖对所有方法与 URL 保留 URL 主机身份。合法覆盖仅适用于 HTTPS 探测；纯 HTTP 探测没有 TLS 身份。

每次 HTTPS 探测仍通过命名代理或直连路径拨号配置 URL 的主机与端口。外层 CONNECT 目标、拨号 DNS 规划与全部 URL 派生请求目标字节不变。仅探测握手的 `TlsClientBuilder::new(...)` 身份变为配置的覆盖值，既有传输层将它同时用于严格证书名校验与 SNI。DNS 覆盖发送该 SNI；IP 字面量覆盖不发送 SNI，符合传输层既有定义。既有配置的信任锚、链验证与严格名校验仍为必需。覆盖绝不因不匹配而回退到 URL 主机，绝不以明文替代失败握手，绝不改变代理 TLS 凭据、ALPN 或证书策略。探测内层 HTTP `Host` 字段仍从 URL 权威派生，除非独立 `host-header` 选项覆盖该字段；`tls-server-name` 绝不重写它。`host-header` 同样仍不影响 TLS 身份。两选项可与任意支持的探测方法（`GET`、`HEAD`、`OPTIONS`、`POST`）、配置的请求头或请求体、响应断言与调度选项共存，不改变其契约。

证书名称或链拒绝按既有策略是一次普通原始失败探测：不记录成功延迟，失败尝试与连续失败记账照常生效，不尝试重试、后续轮次、替代身份或明文请求。在合成证据中，被拒握手记录 `HEALTH_TLS_HANDSHAKE_FAILED`，且没有内层请求字节到达对端。成功握手保持 `HEALTH_OK` 及既有延迟/失败记账语义；调度、按需合并、阈值、滞回、超时处理与脱敏快照不变。本决策不在健康检查之外新增配置，不引入动态模板、Unicode 或 IDNA 转换、证书固定或禁用验证、路由或 FFI 表面，也不新增依赖。

## 备选与权衡

复用 `host-header` 作为 TLS 身份被否决，因为 HTTP 虚拟主机选择与 TLS 证书验证相互独立且经常有意不同。不匹配时回退 URL 主机被否决，因为这会掩盖配置错误并削弱显式验证意图。布尔禁用验证或仅 SNI 选项被否决，因为会丢弃严格身份校验。内核接受任意字符串而不做运行时验证被否决，因为 TLS 名具有更严格 DNS/IP 语法。更改拨号目标或 URL 被否决，因为证书身份与连接目的属于不同选择。通用出站 TLS 覆盖、自动证书名发现与提供商专用模板不在本有界切片内。

## 后果、迁移与回滚

既有配置省略此键，保持先前 HTTPS 身份与线上行为。新配置可拨号一个地址而验证所选 DNS 名或 IP 字面量。使用穷尽 `HealthCheck` 字面量或模式的 Rust 下游代码须增加新的可选字段。内核接受任何可见 ASCII 值，运行时可在准备时拒绝语法非法的 TLS 名；需要提前验证的调用方使用运行时路径。删除 `tls-server-name` 即恢复 URL 主机身份，无需对端、信任库或持久状态迁移。快照与调试输出省略配置值；错误不回显它。证据仅限使用本地测试 CA 与本地证书的合成回环对端，不是公共 WebPKI、真实远端主机或安全审计。

## 验证与复核

`crates/yone-core/tests/full_v2_groups.rs` 的两项新用例 `tls_server_name_defaults_and_explicit_values_are_bounded_preserved_and_redacted` 与 `tls_server_name_rejects_wrong_types_bounds_http_urls_and_non_auto_groups_without_echo` 使该套件由四十个增至四十二个通过测试。它们覆盖省略与 `null`、DNS、IPv4、方括号 IPv6 及 253 字节值、原样保留与脱敏、非法类型与界限、纯 HTTP 配对、诊断优先顺序、lazy 验证以及非自动组上的已识别键。新增一项内联运行时测试 `tls_server_name_preparation_preserves_defaults_and_rejects_invalid_override_names` 使 `full::health::tests` 由二十个增至二十一个通过测试（库测试共五十九个），检查默认身份缺失、合法覆盖保持拨号权威且调试脱敏，以及非法 TLS 名的固定错误。运行时既有的 `TlsClientBuilder::new(&url.host)` 检查仍以 `GROUP_HEALTH_INVALID_URL` 防护畸形 URL 权威；内核解析只检查有界 URL 字符串形状。

`crates/yone-runtime/tests/full_health_headers.rs` 的两项新用例使该套件由二十七个增至二十九个通过测试。`configured_tls_server_name_overrides_identity_and_sni_without_changing_dial_target_or_http_host` 使用普通本地合成对端与显式测试 CA。URL 主机为 `127.0.0.1`、覆盖为 `proxy.test` 时，对端观察 SNI `proxy.test`，证书匹配该覆盖，外层 CONNECT 仍指向 `127.0.0.1:443`，内层 HTTP Host 仍为 `127.0.0.1`。URL 主机为 `localhost`、覆盖为 IP 字面量 `127.0.0.1` 时，对端使用本地 IP SAN 证书，握手成功且线上无 SNI，而外层 CONNECT 与 HTTP Host 仍为 `localhost`。两者均保持先前捕获的请求字节与脱敏快照。`invalid_tls_server_name_overrides_and_untrusted_chains_fail_handshake_once_without_plaintext_or_leaks` 检查三个容忍 TLS 拒绝的关闭对端：不匹配证书的 DNS 覆盖、不能借用 URL DNS 名的 IP 字面量覆盖，以及名称匹配但链不受信任的证书。每种情况仅到达针对原拨号目标的未变外层 CONNECT，内层明文请求字节为零，记录一次原始失败探测，且快照省略覆盖值、秘密请求头与配置。证据仅为合成。

在最终文档状态上，完整串行离线验收通过 `cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check`。工作区测试日志记录 107 条测试结果行、803 个通过、0 失败、0 忽略与 0 个 measured；文档门禁配对 102 份双语文档，仅做结构检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写。

English: [English](../../en/adr/0089-bounded-health-probe-tls-server-name-override.md) | [简体中文](../../zh-CN/adr/0089-bounded-health-probe-tls-server-name-override.md)

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
