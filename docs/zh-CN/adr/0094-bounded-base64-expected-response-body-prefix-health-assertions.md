[English](../../en/adr/0094-bounded-base64-expected-response-body-prefix-health-assertions.md) | 简体中文

# ADR-0094：健康探测的有界 Base64 解码原始期望响应正文前缀

- 状态：接受（有限）
- 日期：2026-12-26
- 受影响契约：显式 full-v2 扁平 url-test、fallback 与 load-balance 自动组 YAML 新增可选健康键 expected-body-base64-prefix；yone-core 新增公开 HealthExpectedBodyBase64Prefix 与 HealthCheck.expected_body_base64_prefix，yone-runtime 将解码后的原始字节作为有界响应实体前缀断言比较。复用既有 Base64 长度常量。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。
- 有限更新：补充 [ADR-0039](0039-expected-status-health-policy.md)、[ADR-0051](0051-bounded-health-probe-method.md)、[ADR-0066](0066-bounded-lazy-health-probing-on-demand-only.md)、[ADR-0073](0073-bounded-options-health-probe-method.md)、[ADR-0074](0074-bounded-zero-body-post-health-probe.md)、[ADR-0075](0075-bounded-millisecond-health-probe-timing.md)、[ADR-0076](0076-bounded-expected-response-header-health-assertions.md)、[ADR-0077](0077-bounded-expected-response-body-health-assertions.md)、[ADR-0078](0078-bounded-expected-response-body-prefix-health-assertions.md)、[ADR-0079](0079-bounded-health-response-head-ceiling.md)、[ADR-0080](0080-bounded-parsed-response-header-field-ceiling.md)、[ADR-0081](0081-bounded-chunked-response-body-acceptance.md)、[ADR-0082](0082-bounded-configured-post-health-request-bodies.md)、[ADR-0083](0083-bounded-forbidden-response-header-health-assertions.md)、[ADR-0084](0084-bounded-ascii-case-insensitive-expected-response-body-health-assertions.md)、[ADR-0085](0085-bounded-ascii-case-insensitive-expected-response-header-values.md)、[ADR-0086](0086-bounded-health-probe-host-header-override.md)、[ADR-0089](0089-bounded-health-probe-tls-server-name-override.md)、[ADR-0091](0091-bounded-health-probe-user-agent-override.md)、[ADR-0092](0092-bounded-base64-health-post-request-bodies.md)、[ADR-0093](0093-bounded-base64-expected-response-body-health-assertions.md) 的有界状态策略、方法、调度、计时、请求配置及响应断言。省略或 null 时所有请求、响应、结果与记账不变。

## 背景与约束

ADR-0078 允许用非空 UTF-8 YAML 字符串给出响应正文前缀断言。部分合成端点暴露的小型二进制协议标识或魔数前缀不是合法 UTF-8，而更大声明实体的其余部分可以是任意字节，判断存活未必需要读取它们。ADR-0093 已将规范带填充标准 Base64 字符串一次验证解码为有界原始字节。独立的前缀断言应复用这一严格文本传输与既有有界前缀读取路径，不改变精确匹配、chunked 选择加入或 ASCII 折叠。

## 决策

对显式 full-v2 扁平 url-test、fallback 与 load-balance 自动组，可选 health-check.expected-body-base64-prefix 接受一个 YAML 字符串，它必须是规范带填充标准 Base64 编码的 1 至 1024 个解码字节。省略或 null 表示没有 Base64 前缀断言。编码长度包含端点须为 4 至 1368 字节且能被四整除；仅接受 A-Z、a-z、0-9、+ 与 /，只允许规范末尾 == 或 = 填充且未用低位为零。空串、未填充、过度填充、非末位填充、非零未用位、空白、URL-safe 字符、非 ASCII 输入、错误 YAML 类型、解码零字节或超过 1024 字节，均以 INVALID_HEALTH_CHECK 原子拒绝配置，固定不回显诊断 proxy-groups[{index}] expected-body-base64-prefix must be a string of canonical padded standard Base64 encoding 1 to 1024 bytes。只在解析时解码一次，不接受宽松规范化或替代字母表。lazy 自动组同样验证。非自动组出现这个已识别键总是返回既有 INVALID_GROUP_OPTION 健康检查字段诊断，包括 null、数组、映射、数字和畸形字符串。

新断言与 expected-body（包括空字符串）、expected-body-prefix 和 expected-body-base64 互斥。有效新值与其中任一同时配置，以 INVALID_HEALTH_CHECK 失败，固定诊断 proxy-groups[{index}] expected-body-base64-prefix cannot be combined with expected-body, expected-body-prefix or expected-body-base64。畸形新输入先于冲突检查报错。旧正文键之间的既有冲突保留此前优先级与消息。新前缀断言单独不满足 accept-chunked-body 或 expected-body-ascii-case-insensitive 的旧字符串期望要求；没有旧字符串正文期望而启用任一布尔值仍报既有要求错误。两种选择加入都不适用于新原始前缀：它始终使用有界原始单一 Content-Length 前缀路径，区分大小写，关闭 chunked 接受与 ASCII 折叠。诊断绝不回显编码或解码值。

HealthCheck 在 expected_body_base64 后新增公开字段 expected_body_base64_prefix: Option<HealthExpectedBodyBase64Prefix>，对下游穷尽结构体字面量与模式匹配是源码级变化。HealthExpectedBodyBase64Prefix 是不透明解码字节值，提供 bytes(&self) -> &[u8]；其手动 Debug 打印 HealthExpectedBodyBase64Prefix { bytes: "<redacted>" }。不新增常量、枚举变体或结果码：沿用既有编码闭区间 4/1368、解码上限 1024 与非空前缀下界。该键可与请求标头、明文或 Base64 POST 请求体、Host 或 TLS 服务器名覆盖、User-Agent、响应标头断言、计时、上限、阈值与 lazy 模式共存。它独立于请求体配置，可用于任何合法探测方法；非空解码前缀不能匹配无实体响应。

运行时把解码字节复制进不可变代际规格。状态接受、期望响应头检查与禁止响应头检查保留既有顺序，位于正文断言之前。既有原始实体匹配器以前缀模式（exact: false）调用，chunked 接受与 ASCII 折叠均关闭。对普通响应，出现任意 Transfer-Encoding 或缺 Content-Length 返回 HEALTH_RESPONSE_UNSUPPORTED_FRAMING；重复、空、非数字或溢出的长度返回 HEALTH_INVALID_RESPONSE。声明长度短于解码前缀时不读实体字节，返回 HEALTH_HTTP_UNEXPECTED_BODY。否则从已缓冲字节及随后按需读取的流中恰好取得前缀长度，受该前缀长度与既有每次尝试超时约束，并与解码期望逐八位组比较。ASCII 字母区分大小写，非 ASCII 与控制八位组精确匹配，不应用 Unicode、区域设置或规范化规则。匹配前缀后以 HEALTH_OK 完成，不读取声明实体的余部、不检查尾字节、不要求对端 EOF 或关闭连接。声明实体的其余部分不被验证。前缀不匹配返回 HEALTH_HTTP_UNEXPECTED_BODY，前缀读完前提前 EOF 返回 HEALTH_INCOMPLETE_BODY，I/O 读取失败返回 HEALTH_READ_FAILED，外层每次尝试超时返回 HEALTH_TIMEOUT。对 HEAD 与无实体状态 1xx、204、205、304，实体为空且不检查分帧；每个接受的解码前缀都非空，因此这些响应返回 HEALTH_HTTP_UNEXPECTED_BODY 而不读正文。

成功保留 HEALTH_OK、观测延迟、尝试计数与既有策略。失败保留原始负向记账、连续失败阈值、滞回、lazy 仅显式调度、合并与代际检查；失败断言不重试、不自动后续、不计正向成功。请求、线上字节、拨号目标、外层 CONNECT、TLS 身份与信任、响应头解析与上限不变。编码字符串、包装类型、解码字节与配置不出现在健康快照中，既有脱敏不变。不新增解压缩、传输解码、字符集转码、精确 Base64 匹配变更、ASCII 折叠、模板、环境变量或文件间接、重定向或重试。不新增 FFI 元数据、动作或模式、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。证据仅来自合成回环与显式信任的自定义测试 CA TLS；解码期望对运行时可用，并不作为秘密受到调试脱敏保护。

## 备选与权衡

独立键避免改变 ADR-0078 字符串前缀语义或 ADR-0093 精确语义。拒绝用前缀标志重载精确 Base64 键，因为那会使互斥关系复杂，并可能悄然改变读取边界。拒绝宽松 Base64 拼写，因为同一原始前缀会有多种编码。复用既有严格解码器与有界前缀读取器，使解析、界限、结果字符串与失败记账保持一致。原始 Base64 前缀对 chunked 分帧、ASCII 折叠或其他文本转换的扩展暂缓；那些特性仍限于既有字符串期望契约。

## 后果、迁移与回滚

省略该键或设为 null 的配置保留此前精确行为与线上字节。配置规范值会明确新增原始响应前缀断言；它只验证开头解码字节，不是完整正文、内容类型、语义或端点安全验证。使用穷尽 HealthCheck 字面量或模式的下游 Rust 代码需适配新字段；命名新类型的代码可从 yone_core 公开重导出导入。移除该键或设为 null 即恢复此前响应处理，无需改变对端、数据迁移或持久状态。证据仅使用合成本地对端，不代表公共 WebPKI 验证、生产流量或真实远端互通。

## 验证与复核

crates/yone-core/tests/full_v2_groups.rs 新增 expected_body_base64_prefix_defaults_and_explicit_decoded_prefixes_are_bounded_redacted 与 expected_body_base64_prefix_rejects_noncanonical_wrong_types_conflicts_and_non_auto_groups_without_echo 两例，覆盖三类自动组的省略/null 与规范一、二、三及多字节量子、含 NUL、CR、LF 与非 UTF-8 的任意二进制八位组、解码值脱敏、与其他探测配置共存、1368 编码字符/1024 字节闭区间边界，以及拒绝非规范编码、错误填充或未用位、错误字母表与空白、错误类型、零或超大解码值、编码超长、与全部三个旧正文键冲突、旧优先级及选择加入要求错误、lazy 验证和非自动组识别键，且不回显输入。crates/yone-runtime/src/full/health.rs 新增内联运行时用例 expected_body_base64_prefix_reads_only_the_decoded_prefix_exactly_under_existing_content_length_bounds，证明缓冲与分段二进制实体的有界原始前缀匹配、ASCII 区分大小写、忽略尾字节与 GET 请求字节不变，以及短于或长于前缀的声明长度、截断、不支持分帧、畸形或重复长度、chunked 与无实体响应经真实交换路径的既有结果。crates/yone-runtime/tests/full_health_headers.rs 新增两个集成用例，使用本地合成明文 HTTP 与显式信任的自定义测试 CA TLS 对端，在更大声明长度下只发送期望二进制前缀后追加未读尾字节并保持连接打开：按需探测提交 HEALTH_OK，外层 CONNECT、内层请求字节与脱敏快照不变。十四个明文负例与一个受信 TLS 负例覆盖状态、期望头与禁止头优先级、ASCII 区分大小写与二进制不匹配、较短或较大声明长度、chunked、缺失、重复与畸形长度、截断前缀及无实体响应，保留原始失败记账与脱敏，无泄漏。全部证据仅合成，不作公共 WebPKI 或真实远端声明。

最终文档状态上的串行离线验收通过全部五项门禁（`cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check`），退出码均为零。工作区日志 /tmp/yone-r59-final-verify.log 记录 107 条测试结果行、826 个通过、0 失败、0 忽略与 0 个 measured；文档门禁配对 107 份双语文档、检查 214 个显式语言切换，仅做结构检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写。

英文：[English](../../en/adr/0094-bounded-base64-expected-response-body-prefix-health-assertions.md) | [简体中文](../../zh-CN/adr/0094-bounded-base64-expected-response-body-prefix-health-assertions.md)
