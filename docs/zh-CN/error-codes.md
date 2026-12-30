[English](../en/error-codes.md) | 简体中文

# Yone 错误码

本目录列出 Yone v0.1 在 C ABI、配置解析器、路由求值器与运行时生命周期中定义的错误码。请求形状与响应所有权见 [C ABI 参考](ffi.md)。

## 响应契约

失败的 C ABI 调用返回 `ok=false`，并带有 `error.code` 与 `error.message`。请根据稳定的错误码分支；除下文注明的固定消息外，消息只是诊断文本，不是稳定 API。与规则有关的配置错误还会带有 `rule_index`，即所配置规则列表中从 1 开始的下标。

C ABI 在分派前校验请求信封与方法参数。因此，被拒绝的形状、未知字段、缺失字段、错误类型与重复参数键不会分配运行时、绑定监听器或改变生命周期状态。固定的请求形状与参数诊断不回显被拒绝的输入。配置诊断属于另一个边界：它们可能包含调用方声明的名称、下标或源位置，因此记录时也应像对待配置内容一样谨慎。

## C ABI 请求错误

| 错误码 | 含义 |
| --- | --- |
| `REQUEST_TOO_LARGE` | 请求在终止 NUL 之前的 UTF-8 输入字节数超过 2,097,152 字节。C ABI 在读完整个 NUL 终止的 C 输入并验证其为 UTF-8 后、解析 JSON 前检查此上限；上限并不限制读取（见[请求读取与宿主预检](ffi.md#请求上限与-c-字符串生命周期)）。固定消息：`request exceeds 2097152 bytes`。 |
| `INVALID_REQUEST` | 指针为空、文本不是有效 UTF-8，或输入不是一个含字符串 `method` 与可选 `params` 成员的合法 JSON 对象。数组、按位置传参的请求、尾随输入、未知信封键，以及缺失、重复或类型错误的信封字段都会被拒绝。固定消息为 `request is not valid JSON` 或 `request must be a JSON object with a string method and optional params`，或特定的指针/UTF-8 消息。 |
| `INVALID_PARAMS` | 已识别的方法收到了错误参数。对于 `runtime.*`，`params` 必须是恰含所需字段且类型正确的对象；非对象、缺失或未知字段、越界或浮点整数、重复键（包括同一键的转义拼写）都会在分派前被拒绝。方法 schema 的固定消息为 `params do not match the method schema`。`core.info` 只接受省略或为 null 的 `params`；其他任何情况返回固定消息 `core.info takes no params`。 |
| `UNKNOWN_METHOD` | 信封带有字符串方法名，但它不是已识别的 Yone 操作。固定消息：`method is not a recognized Yone operation`。 |

## 配置错误

这些错误来自配置校验，通常通过 `runtime.create` 返回。被拒绝的配置不会创建运行时句柄。

| 错误码 | 含义 |
| --- | --- |
| `CONFIG_TOO_LARGE` | 配置超过 1,048,576 字节。固定消息为 `configuration exceeds 1048576 bytes`；校验在 YAML 解析前停止。 |
| `CONFIG_YAML_INVALID` | YAML 语法或解码限制无效，根值为空或不是映射，或数字标量超出 YAML/u64 解码模型可表示的范围（例如超大的命名出站端口）。这种超范围数字先在解析层失败为 `CONFIG_YAML_INVALID`，不会作为 `INVALID_PORT` 进入字段校验。语法诊断在可用时附带源位置，而不返回原始解析器错误。 |
| `UNSUPPORTED_MODE` | `mode` 在 v0.1 中不可执行。仅支持 `rule` 与 `direct` 的 ASCII 大小写变体，并规范为小写。省略 `mode` 或显式为 null 时采用默认值 `rule`。其他字符串以此错误码拒绝；非字符串值为 `INVALID_CONFIG`。 |
| `INVALID_PORT` | 在配置中，`mixed-port` 省略或显式为 null 时采用默认值 7890；否则必须是 0 到 65535 的整数，不然为 `INVALID_PORT`。0 表示由操作系统分配端口，供嵌入/测试使用。严格校验的命名出站 `port` 必须是解码为 `u64` 且处于 1 到 65535 的整数；0、更大的已解码 `u64` 值及到达字段校验的非整数均为 `INVALID_PORT`。超出 YAML/u64 可表示范围的数字标量更早以 `CONFIG_YAML_INVALID` 失败，而非此错误码。路由阶段的 `INVALID_PORT` 在下文单独列出。 |
| `INVALID_BIND_ADDRESS` | `bind-address` 省略或显式为 null 时采用默认值 `127.0.0.1`；否则存在的字符串会去除首尾空白，且必须是 IP 字面量。主机名或畸形字面量以此错误码拒绝；非字符串值为 `INVALID_CONFIG`。合法但非回环的字面量改用 `NON_LOOPBACK_BIND`。 |
| `NON_LOOPBACK_BIND` | `bind-address` 是合法 IP 字面量，但不是回环地址。Yone v0.1 拒绝非回环监听。 |
| `UNSUPPORTED_FIELD` | 已知字段请求了不支持的能力。特别是 `allow-lan: true` 以此错误码拒绝；省略、显式为 null 或 `false` 采用默认的仅回环行为。`allow-lan` 的非布尔值为 `INVALID_CONFIG`。 |
| `INVALID_CONFIG` | 没有更具体错误码可用的通用结构校验失败：例如值类型错误、非字符串顶层键、畸形代理/分组声明，或 `rules` 不是字符串序列。`log-level` 省略或显式为 null 时采用默认值 `info`；存在的字符串规范为 ASCII 小写，必须是 `silent`、`error`、`warning`、`info` 或 `debug` 之一，否则使用本错误码（包括非字符串值）。 |
| `RESERVED_OUTBOUND_NAME` | 声明的代理或代理组不区分大小写地使用了保留名称，例如 `DIRECT` 或 `REJECT`。诊断可能指出声明位置与名称。 |
| `DUPLICATE_OUTBOUND` | 代理或代理组重复声明了该配置中已经声明过的出站名称。诊断可能包含重复的名称。 |
| `INVALID_RULE` | 规则格式错误，或对本来支持的规则使用了无效值：例如非字符串条目、空字段或字段数错误、无效域名或网络，或 `MATCH` 不是最后一条。附带 `rule_index`。 |
| `MISSING_MATCH` | 在 `rule` 模式下，规则没有以终结 `MATCH` 规则结尾；禁止隐式直连回退。此错误不带 `rule_index`。 |
| `UNSUPPORTED_RULE_OPTION` | `IP-CIDR` 或 `IP-CIDR6` 规则缺少必需的 `no-resolve` 选项，或提供了额外/不支持的选项。附带 `rule_index`。 |
| `UNSUPPORTED_RULE` | 规则类型已知但 v0.1 未实现，或类型无法识别。Yone 会拒绝它，而不是跳过。附带 `rule_index`。 |
| `UNKNOWN_TARGET` | 规则目标既不是 `DIRECT`、`REJECT`，也不是配置中显式声明的出站名称。附带 `rule_index`。 |

规则指向已声明的命名代理或分组，在配置或解释时都不算错误：它被接受为决策为 `UNSUPPORTED_TARGET` 的规则，因为 v0.1 不执行命名出站。只有未声明的目标才产生 `UNKNOWN_TARGET`。

## 运行时生命周期错误

| 错误码 | 含义 |
| --- | --- |
| `BIND_FAILED` | `runtime.start` 无法绑定或准备监听器。诊断包含请求的套接字地址及底层操作系统错误。 |
| `START_FAILED` | 启动在完成前握手失败；例如接受循环在发出就绪信号前结束。 |
| `RUNTIME_LIMIT` | `runtime.create` 因标识符空间耗尽而无法分配另一个运行时标识符。不会创建句柄。 |
| `RUNTIME_NOT_FOUND` | 请求的运行时 id 未知、已被销毁，或属于被并发 destroy 退役的句柄。已经关联到退役句柄的生命周期调用也会返回此错误。消息包含该数字 id。 |
| `RUNTIME_UNAVAILABLE` | 内嵌宿主运行时的 I/O 线程无法初始化。消息以 `unable to start Yone I/O threads:` 开头。 |
| `INVALID_PAGINATION` | `runtime.snapshot` 或 `runtime.connections` 的页大小不在 `1..=64`。固定消息 `page limit must be between 1 and 64`；偏移可为任意非负整数，超出总数时返回空页与空 `next_offset`。 |
| `INVALID_CURSOR` | 续页游标畸形或类型错误、与裸偏移混用，或无游标却提供非零裸偏移。须使用返回的 `next_cursor`/组 `members_next_cursor`。 |
| `STALE_CURSOR` | 格式正确的游标不再匹配所属运行时实例、配置代际、选择修订、健康/轮询视图或连接视图。 |
| `CONNECTION_ID_EXHAUSTED` | 进程内单调连接标识空间耗尽；绝不复用或回绕标识。 |
| `CONNECTION_NOT_FOUND` | `runtime.close_connection` 的 `connection_id` 在本运行时实例中不存在，包括另一实例的 ID。固定消息 `no connection with this identifier exists in this runtime`。 |
| `CONNECTION_NOT_ACTIVE` | `runtime.close_connection` 的 `connection_id` 已进入本实例保留的终态记录，不能再取消。固定消息 `connection is no longer active`。 |
| `UNSUPPORTED_PROFILE_FEATURE` | `runtime.snapshot`、`runtime.connections` 与 `runtime.close_connection` 仅支持显式 full-v2；旧版句柄返回相应的 `runtime.<method> requires yone-profile: full-v2` 消息。 |
| `INTERNAL_ERROR` | C 边界围住了 Rust panic，或最终响应无法编码。panic 响应使用固定消息 `a Rust panic was contained at the FFI boundary`；编码失败使用 `response encoding failed`。围住 panic 不代表成功，不应盲目重试；见 [C ABI 参考](ffi.md) 中的生命周期包含说明。 |

## 离线导入复查发现码（未发布）

`yone review`、`review_config`、`review_import` 与 `review_input` 生成 `yone.import-review.v1`，不会创建运行时。`findings[].code` 与 `features[].code` 是稳定的符号标识；严格解析器与导入器原有的错误码保持既有含义。以下复查专用码是加性的，不会把被拒的复查变成 CLI 失败：CLI 仍以退出码 0 返回 `ok: true` 与 `data.rejected: true`。CLI 参数错误退出 2（`REVIEW_USAGE`、`REVIEW_INPUT_REQUIRED`、`REVIEW_BASELINE_REQUIRED`、`COMPAT_TAKES_NO_ARGUMENTS`）；读取/尺寸错误退出 3（`INPUT_TOO_LARGE`、`INPUT_READ_FAILED`、`CONFIG_TOO_LARGE`、`CONFIG_READ_FAILED`、`CONFIG_NOT_UTF8`）；无效或旧版基线退出 1（例如 `REVIEW_BASELINE_REQUIRES_FULL_V2` 或严格解析器的错误码）。

| 错误码 | 含义 |
| --- | --- |
| `REVIEW_BASELINE_REQUIRES_FULL_V2` | 基线不是 full-v2。复查不会转换旧版基线，也不会基于它应用差异；这是运行时错误/CLI 退出 1。 |
| `REVIEW_CANDIDATE_INVALID` / `REVIEW_CANDIDATE_REJECTED` | 投影出的候选无法解析或未通过运行能力校验。复查记录发现并给出 `would_apply: false`，绝不激活。 |
| `IMPORT_NAME_COLLISION` | 在 Reject 冲突策略下或导入列表内部出现目标名称冲突；发现项包含受影响下标。`--replace` 仅预览替换，仍不会激活新代。 |
| `COLLECT_PARTIAL_REJECTED` | Collect 模式保留有效项，但至少拒绝一项。报告为 `partial: true`、`rejected: true` 且 `applicable_for_apply: false`。 |
| `NODE_OPTION_UNSUPPORTED` / `NODE_RUNTIME_PREFLIGHT_REJECTED` / `PROTOCOL_NOT_EXECUTABLE` | 已解析的节点变体无法在此执行：不支持的传输/选项/加密/流控、TLS 预检拒绝，或该协议没有可执行运行计划。 |
| `RULE_TARGET_NOT_EXECUTABLE` / `RULE_TARGET_UNRESOLVED` | 已解析规则指向当前模式无可执行运行计划的节点、组或动作，或目标无法解析。报告受影响规则字段/索引，绝不丢弃或回落 DIRECT。 |
| `ROUTE_CONTEXT_UNAVAILABLE` | 规则需要所选模式或当前宿主无法提供的运行时上下文（如 `PROCESS-NAME`）；报告标为依赖宿主，而非静默按可执行处理。离线复查在有界残余条件化简后，对 HTTP 与 SOCKS5 残余不同的 `IN-TYPE` 路径（含嵌套分支）也使用该码，字段为 `rules[index].inbound`；它报告潜在限制，并不声称所有请求都会失败。化简结果相同的条件仍可复查，真实运行时与 explain 行为不变。 |
| `DEFAULT_ACTION_TARGET_MISSING` / `DEFAULT_ACTION_TARGET_NOT_EXECUTABLE` / `DEFAULT_ACTION_PASS_UNSUPPORTED` | 最终默认动作指向不存在或不可执行的目标，或使用不支持的 PASS；如实报告，不回落 DIRECT。 |
| `LEGACY_DECLARATION_ONLY` / `LEGACY_DECLARATION_ONLY_TARGET` / `LEGACY_UNSUPPORTED_SECTION` | 旧版声明或被忽略段不会执行；分类会明确报告，而不是静默视为已生效。 |
| `FEATURE_NOT_ASSESSED_AFTER_PARSE_FAILURE` | 严格解析器在下游功能可被判断前就拒绝了文档；这不表示该功能受支持。 |

完整配置诊断发现项绝不授权应用；只有对照显式 full-v2 基线的合格节点增量订阅复查才可能使 `would_apply` 为 true。功能发现项使用大写标识，例如 `HOST_MANAGED_CONTROL_PLANE`、`REDIR_PORT_UNSUPPORTED`、`TUN_ENABLE_REQUIRES_HOST`、`TUN_OPTIONS_REQUIRE_HOST`、`ALLOW_LAN_REFUSED`、`PROVIDERS_REQUIRE_HOST`、`LISTENERS_REQUIRE_HOST`、`DNS_EXECUTABLE`、`DNS_REQUIRES_HOST`、`ORDERED_TERMINAL_MATCH`、`MISSING_TERMINAL_MATCH` 与 `DEFAULT_ACTION_*`。请同时查看 `findings[].class` 与 `features[].class`，以区分可执行、仅可解析、宿主处理和拒绝结果。`yone compat` 通过 `yone.compatibility-matrix.v1` 暴露静态能力声明与限制；见 [import.md](import.md)。

## 路由求值错误

这些错误来自 `runtime.explain` 在查找与参数校验之后的阶段。它们不带 `rule_index`。

| 错误码 | 含义 |
| --- | --- |
| `INVALID_HOST` | 目标主机为空或过长、方括号 IPv6 语法畸形，或不是可接受的有效域名/IP 字面量。 |
| `INVALID_PORT` | 目标端口为零。错误的 JSON 类型与超出 16 位无符号范围的值会更早以 `INVALID_PARAMS` 拒绝。 |
| `NO_MATCHING_RULE` | 规则求值到达末尾时既没有匹配，也没有终结 `MATCH`。已接受的 `rule` 配置必须包含终结 `MATCH`，因此这是防御性的不变量失败，而非普通路由结果。 |

坏目标只会让解释调用返回错误；运行时不会停止，也不会发送流量。
