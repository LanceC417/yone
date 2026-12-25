[English](../../en/adr/0051-bounded-health-probe-method.md) | 简体中文

# ADR-0051：自动组有界健康探测的显式 GET 或 HEAD 方法

- 状态：接受（有限）
- 日期：2026-12-25
- 影响的契约：显式 `full-v2` 自动组 YAML 新增可选健康键 `method`；`yone-core` 公开 `HealthCheck::method: HealthProbeMethod` 与带 `as_str` 的 `HealthProbeMethod::{Get, Head}`；运行时在既有 HTTP(S) 健康探测请求行使用所选方法；加性 `core.capabilities` JSON 增加 `full_v2.automatic_groups.requires.method`。不新增协议、端点、网络取数、依赖、C ABI 符号或版本、CLI 命令、FFI 方法或控制设置。
- 仅修订 [ADR-0034](0034-flat-automatic-health-groups.md) 的探测请求，并沿用后续有界细化。探测 URL、状态策略、信任、超时、间隔与失败阈值均不变。
- 有限更新（2026-12-25）：[ADR-0053](0053-on-demand-automatic-group-probe.md) 另行增加仅嵌入方 Rust 的已运行自动组按需探测请求。`method` 配置、只读元数据，以及不提供 FFI、CLI 或回环控制触发的边界均不变。
- 有限更新（2026-12-25）：[ADR-0073](0073-bounded-options-health-probe-method.md) 仅取代两值显式方法词表。现在也接受精确大写 `OPTIONS`，`HealthProbeMethod` 新增 `Options`，描述性元数据 `allowed_values` 变为 `["GET", "HEAD", "OPTIONS"]`。默认 `GET`、校验与失败关闭、既有探测形态及其他全部边界不变。
- 有限更新（2026-12-25）：[ADR-0074](0074-bounded-zero-body-post-health-probe.md) 在显式方法词表中新增精确大写 `POST`；探测随后只在配置标头前发出固定字段 `Content-Length: 0`，不发送请求正文。`HealthProbeMethod` 新增 `Post`，描述性元数据 `allowed_values` 变为 `["GET", "HEAD", "OPTIONS", "POST"]`。先前的 `GET` 与 `HEAD` 行为、校验及其他全部边界不变。
- 有限更新（2026-12-25）：[ADR-0075](0075-bounded-millisecond-health-probe-timing.md) 新增可选有界毫秒间隔与超时输入，并把有效时长用于相同探测。方法词表、探测请求字节、状态策略、信任、标头与调度决定均不变。

- 有限更新（2026-12-25）：[ADR-0076](0076-bounded-expected-response-header-health-assertions.md) 为相同所选方法探测在状态匹配后增加可选精确响应标头断言。方法、请求成帧与字节、信任、时序以及发送到上游的标头均不变。
- 有限更新（2026-12-25）：[ADR-0077](0077-bounded-expected-response-body-health-assertions.md) 为相同所选方法探测在状态与已配置标头检查通过后增加可选有界期望响应正文断言。请求、方法、成帧、信任、时序与发往上游的标头均不变；未配置期望正文时不读取。
- 有限更新（2026-12-25）：[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md) 在既有探测方法上，于状态及已配置响应标头检查后增加可选有界期望响应正文前缀断言。请求字节、方法策略与时序不变；非空前缀绝不匹配 HEAD 或语义无正文的最终状态。
有限更新（2026-12-25）：[ADR-0079](0079-bounded-health-response-head-ceiling.md) 允许在 256–65536 范围内可选配置完整响应头字节上限，默认保留旧 16 KiB 边界。先于解析及状态/标头/正文处理执行该上限；请求线上字节、其他策略及允许响应头范围内的行为不变。
- 有限更新（2026-12-25）：[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md) 新增可选的 1 至 256 个已解析响应标头字段计数上限。 在已解析响应头上、期望状态匹配前检查字段数；请求方法与线上字节不变。
- 有限更新（2026-12-25）：[ADR-0081](0081-bounded-chunked-response-body-acceptance.md) 新增可选 `health-check.accept-chunked-body`，默认 false；true 必须已有精确或前缀正文期望，并将显式选择的分块成帧子集限定为无 Content-Length 的单一 `chunked` 编码、严格空尾部语法与 8192 个已消费线上字节。既有未配置行为保留；状态、标头、方法、请求、时序、阈值、滞回、信任、调度与懒惰行为其余不变。

- 有限更新（2026-12-25）：ADR-0082 新增仅与解析结果精确 POST 搭配的可选有界静态请求正文字节；省略/null 保留无正文 POST 与固定 Content-Length: 0，显式正文则发送一个等于其 UTF-8 字节长度的 Content-Length 并原样发送字节一次。GET、HEAD、OPTIONS 保持无正文请求，方法词表及全部描述性 FFI 元数据不变。 [ADR-0082](0082-bounded-configured-post-health-request-bodies.md)


- 有限更新（2026-12-25）：[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md) 新增可选有界禁止响应标头名，在已配置期望状态与正向期望标头匹配之后、正文断言之前检查。匹配完整字段名使原始尝试以 HEALTH_HTTP_FORBIDDEN_HEADER 失败；未配置时先前契约与线上字节不变，既有校验、上限、调度、原始失败记账与脱敏继续有效。

## 背景与约束

既有自动组健康探测始终发送 HTTP `GET`。有些合成或运维者控制的健康端点提供只读 `HEAD` 检查，对 `GET` 返回其他状态，例如 `405 Method Not Allowed`。调用方缺少有界方式来请求 `HEAD`，同时保留 Yone 既有的仅状态准入与失败关闭的组选择。

Yone 不从 URL、状态或其他实现推断方法。省略设置必须保留 `GET`。任意扩展方法、方法正文、可配置探测标头、跟随重定向及协议特有检查都会使探测表面超出状态准入决策；本增量不引入这些能力。

## 决策

对显式 `full-v2` 扁平 `url-test`、`fallback` 与 `load-balance` 组，可选 YAML 健康键 `method` 只改变每次既有健康探测的 HTTP 请求方法。省略或写 YAML `null` 使用默认值 `GET`。唯一接受的显式值是精确保留大小写的字符串 `GET` 和 `HEAD`。小写或混合大小写、前后或内部空白、其他方法、空值、整数、布尔、序列及映射均整份拒绝为 `INVALID_HEALTH_CHECK`，并给出固定的带索引诊断，不回显输入。把此可识别健康键写在非自动组（包括 `select` 或 `relay`，即使值为 `null` 或 `GET`）上是 `INVALID_GROUP_OPTION`；未知拼写不被接受。不存在从 `HEAD` 自动降级到 `GET`，也不为 `GET` 自动升级。

全部自动组类型及明文 HTTP 和 HTTPS 探测一致使用所选方法。探测将 `HEAD` 或 `GET` 作为 HTTP/1.1 请求行的方法记号，沿用既有请求目标、`Host`、固定 `User-Agent: yone-health/1`、`Accept`、`Connection: close` 与头部结束标记。`HEAD` 不获得可配置的正文或额外标头。探测仍受既有响应头读取上界约束，在解析出的头部边界停止，不跟随重定向也不检视实体正文。最终响应状态仅由既有有界 `expected-status` 策略准入，成功仍记为 `HEALTH_OK`；不在策略内的状态无论方法均记为 `HEALTH_HTTP_UNEXPECTED_STATUS`。服务器可以对 `HEAD` 与 `GET` 给出不同应答；Yone 不保证某端点实现某方法。尤其 `HEAD` 探测的 `405` 不算成功，除非运维者通过既有状态策略显式准入 `405`。

TLS 信任锚、明文或 TLS 选择、每轮间隔和超时、generation 归属、取消、延迟测量、原始结果、expected-status 匹配、连续失败阈值及保留的有效健康状态均不变。方法是所属 generation 的配置数据，不是客户端会话或逐轮选择。不新增生产 retry/backoff、连接迁移、探测目标、UDP/TUN、DNS 改动、秘密处理或路由回退。方法不写入日志、响应或会话计账。

加性 `core.capabilities` 字段 `full_v2.automatic_groups.requires.method` 将元数据描述为 `config_key: "method"`、`optional: true`、默认 `"GET"`、`allowed_values: ["GET", "HEAD"]`，范围为 `http_request_method_for_each_health_probe_within_generation`。它只描述现有 YAML；没有新的 FFI、CLI 或回环控制方式配置或触发探测。既有请求、响应与 C ABI 布局不变。

## 替代方案与取舍

只保留 `GET` 可避免方法相关的服务器差异，但无法服务有意区分 `HEAD` 与 `GET` 的有界健康端点。接受任意方法、大小写不敏感值或 YAML 别名会使配置不够明确，并在没有当前需求时扩大协议契约。允许探测遇某状态后从 `HEAD` 回退到 `GET` 可能掩盖失败检查或造成额外请求，故被拒绝。支持 `HEAD` 的用处正是仅状态准入可能无需响应实体，但这不保证中介、缓存或服务器语义，也不把健康检查变成通用 HTTP 客户端。

## 后果、迁移与回滚

省略 `method`、设为 `null` 或使用 `GET` 的配置行为不变，无需迁移。显式 `HEAD` 是普通 full-v2 配置数据；Yone 不持久化也不回写。不认识此键的旧版二进制会拒绝而非静默忽略，因此降级须移除该键。回退代码会对所有探测恢复 `GET`。能力字段为加性元数据，调用方可忽略。布局、磁盘格式、线上协议、信任策略及既有 FFI 调用均不变。本增量不推出覆盖、变异、依赖审计、生产监控、互操作或安全认证结论。

## 验证与复核

`crates/yone-core/tests/full_v2_groups.rs` 有 14 个通过测试，包含 `health_probe_method_defaults_and_explicit_values_are_exact` 与 `malformed_probe_method_is_rejected_without_echo_or_manual_fallback`，检查省略、null、三种自动组上的两显式值和诊断不回显及手动组拒绝。`crates/yone-runtime/tests/full_auto_groups.rs` 有 15 个通过测试；`health_probe_method_defaults_to_get_and_explicit_head_changes_wire_request` 使用记录收到方法的合成回环 HTTP 目标，仅对 `HEAD` 回 `200`，对其他方法回 `405`。它检查各自动组的默认与显式 GET/HEAD、有效健康、失败关闭的不匹配及一次经 HEAD 探测组的成功路由。FFI 单元及宿主能力测试镜像加性元数据。全部正向证据均为本地合成回环证据，不是公网端点、真实时钟 SLA、覆盖率阈值或独立实现证据；本增量未重跑入库历史报告。

- 有限更新（2026-12-25）：[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-body-ascii-case-insensitive`，默认 `false`。true 必须已有精确或前缀正文期望，仅在既有有界的精确、前缀或显式分块响应实体字节比较内折叠 ASCII A-Z/a-z；非 ASCII UTF-8 及其他字节、长度、成帧、读取界限、失败结果、时序、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md) 为显式 full-v2 自动组新增可选布尔 `health-check.expected-headers-ascii-case-insensitive`，默认 `false`。true 必须已有非空 `expected-headers` 映射，仅对已配置期望响应标头断言的值折叠 ASCII A-Z/a-z；字段名仍忽略 ASCII 大小写且每个同名出现都必须匹配，非 ASCII UTF-8、标点、空白、数字、空值、解析、上限、结果字符串、正文检查、计时、阈值、滞回、懒惰校验与调度、信任、选择、线上请求、FFI 元数据/动作、路由、CLI、依赖、协议与 ABI 均不变。

- 有限更新（2026-12-25）：[ADR-0086](0086-bounded-health-probe-host-header-override.md) 为显式 full-v2 扁平自动组新增可选 `health-check.host-header`。它仅替换每次内层探测请求固定 Host 字段的值；URL/端口、外层 CONNECT、请求目标、TLS 服务器身份与信任验证均不变，省略或 `null` 保持 URL 派生的完全相同字节。静态值为 1 至 255 个可见 ASCII 字节并原样保留；错误类型、越界或字符以及非自动组上的已识别键均以固定不回显诊断原子失败。仅请求 Host 字段改变；配置请求标头、POST 正文、方法、响应断言、计时、阈值、滞回、懒惰调度/合并、原始失败记账、脱敏与快照仍遵守既有契约。不新增 FFI 元数据/动作/模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。

- 有限更新（2026-12-25）：[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md) 为显式 full-v2 自动组 HTTPS 健康探测新增可选有界 `health-check.tls-server-name`。它仅更改 TLS 证书验证身份与 SNI（IP 字面量不发 SNI）；拨号目标、外层 CONNECT、HTTP Host（独立 `host-header`）、信任要求、请求字节、响应断言、结果与记账、时序、lazy 调度、合并、阈值与滞回不变。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成回环/测试 CA。

- 有限更新（2026-12-25）：[ADR-0091](0091-bounded-health-probe-user-agent-override.md) 为显式 full-v2 自动探测新增可选有界静态 health-check.user-agent。它仅替换 GET/HEAD/OPTIONS/POST 内层请求固定 User-Agent 字段值；省略/null 保留 yone-health/1。拨号目标、外层 CONNECT、Host/host-header、TLS 身份/信任、其他标头、POST 正文、响应断言、结果、计时、阈值、滞回、lazy 调度、合并及原始记账均不变。配置的 health-check.headers 仍保留 User-Agent。不新增 FFI 元数据/动作/路由/CLI/依赖/协议/ABI；证据仅合成。

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 仅为显式 `full-v2` 扁平自动组新增可选 `health-check.expected-body-base64`：规范带填充标准 Base64 字符串一次解码为 1 至 1024 个原始字节。它只通过逐原始八位组比较断言已配置的精确单一 `Content-Length` 响应实体，关闭 chunked 接受与 ASCII 折叠；省略或 `null` 保留此前行为。该键与 `expected-body` 及 `expected-body-prefix` 互斥；既有冲突与选择加入要求错误、全部请求配置、状态/期望头/禁止头优先级、分帧与读取界限、结果、计时、阈值、滞回、lazy 调度、合并、信任、原始记账、线上字节及快照脱敏均不变。不新增 FFI 元数据/动作/模式、控制路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。

- 有限更新（2026-12-26）：[ADR-0094](0094-bounded-base64-expected-response-body-prefix-health-assertions.md) 为显式 full-v2 扁平自动组新增可选 health-check.expected-body-base64-prefix，将规范带填充标准 Base64 一次解码为 1 至 1024 个非空原始字节，沿用既有有界原始单一 Content-Length 路径仅比较区分大小写的响应实体前缀。它与 expected-body、expected-body-prefix 及 expected-body-base64 互斥；畸形输入先于冲突被拒，旧冲突保持优先，且不满足 chunked 接受或 ASCII 折叠的旧选择加入要求。省略或 null 不改变行为。不改变 FFI 元数据/动作/模式、路由、CLI、依赖或 ABI；证据仅合成。
