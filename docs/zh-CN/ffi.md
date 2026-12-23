[English](../en/ffi.md) | 简体中文

# C ABI v1 与 JSON 请求信封

| 项目 | 内容 |
| --- | --- |
| 状态 | 冻结的 ABI v1 入口及加性方法；版本 0.2.0、日期 2026-12-23 的包只有本地验证证据 |
| 头文件 | `crates/yone-ffi/include/yone.h` 记录三个导出符号与调用方义务 |
| 边界 | 进程内 C 上的 JSON，不是网络服务；调用方不得假定每项声明的能力都已接入编译后的运行时 |

## 导出的 C 符号

| 符号 | 契约 |
| --- | --- |
| `uint32_t yone_abi_version(void)` | 返回 1。ABI 主版本保持冻结；`core.info` 保留历史版本值，`core.capabilities` 报告当前包版本。 |
| `char *yone_invoke_json(const char *request)` | 接受一个 NUL 结尾 UTF-8 JSON 请求，返回由同一已链接库/构建分配、由调用方持有的 NUL 结尾 UTF-8 JSON 响应。 |
| `void yone_string_free(char *value)` | 释放 `yone_invoke_json` 分配的响应；空指针是无操作。绝不能用它释放任意字符串或跨库字符串。 |

请求必须是非空、有效、NUL 结尾的 C 字符串，含终止 NUL 至多 2,097,152 字节。NULL 不解引用并返回 `INVALID_REQUEST` 错误信封；畸形 UTF-8、悬空指针、缺失终止符或写入输入对调用方均属无效。宿主必须在传入前预检大小，因为读取仅在终止符停止。返回的指针必须且只能用 `yone_string_free` 释放一次；释放后或交给其他分配器使用均无效。

## 请求与响应信封

请求是一个带 `"method"` 与可选 `"params"` 的 JSON 对象。重复键、尾随数据、畸形信封或顶层类型错误产生 `INVALID_REQUEST`；未知方法产生 `UNKNOWN_METHOD`。每个方法以 `INVALID_PARAMS` 和固定的脱敏消息拒绝未知字段及错误参数类型，不回显不可信输入。成功响应是 `{"ok":true,"data":...}`；失败是 `{"ok":false,"error":{"code":"...","message":"..."}}`，适用的配置/路由错误还可带数字 `rule_index`。错误码见[错误码](error-codes.md)。分派内部 panic 会被隔离并报告为 `INTERNAL_ERROR`，不得跨 C 边界展开。

## 核心方法

| 方法 | 参数与结果 |
| --- | --- |
| `core.info` | 仅允许省略或 null `params`，否则 `INVALID_PARAMS`。返回冻结名称 `yone`、历史 `version` `0.1.0`、`abi_version` 1、内置出站与原始基线能力：YAML 配置、mixed 入站、HTTP CONNECT/普通 HTTP GET/HEAD/SOCKS5 CONNECT 传输、六种旧版匹配器，以及 named-outbound 执行、UDP、核心 DNS 均为 false。 |
| `core.capabilities` | 仅允许省略或 null `params`。返回名称 `yone`、当前包 `version`、ABI 版本及旧版 `named-tcp-v1` 事实：显式启用键 `s5-outbound: named-tcp-v1`、默认禁用，HTTP/SOCKS5 上游协议、扩展统计字段，以及 `candidate:true`、`accepted:false`。编译的旧版标记有意保留历史值，同时 ADR-0024 作为加性契约被接受。独立 `full_v2` 对象声明显式 `yone-profile: full-v2`：命名 HTTP/SOCKS5/Shadowsocks/Trojan/VLESS 出站、经本 API 手动选组、原子重载与 mixed 入站，而 `udp`、`tun` 仍为 false。`dns_enabled: true` 与 `automatic_group_selection: true` 表示运行时已有条件实现，并不表示每个配置都默认启用：嵌套 `dns` 对象要求显式启用 `dns.enable`（默认 false）、提供明确的数值型 UDP/TCP/DoT/DoH 端点、`enhanced-mode` 为 normal、策略键为精确 ASCII 主机名，且不支持 fallback、bootstrap 或 respect-rules 路由。嵌套 `automatic_groups` 对象将选择限定为带健康检查 URL 的 `url-test`/`fallback`/`load-balance`，必须显式 `lazy:false`、`tolerance:0`，成员为直接声明的可执行节点。这些是有界能力声明，不是默认激活、生产保证，也不表示每种已声明的形式都已实际执行或可互操作。 |
| `core.preview_config` | 固定对象 `{"config":STRING}`，可选 `"baseline":STRING`。每个字符串至多 1,048,576 UTF-8 字节，否则 `CONFIG_TOO_LARGE`。调用 `preview_config_bytes` 生成离线候选报告；不创建运行时、不修改配置、不使用网络或读取文件。 |
| `core.import_preview` | 固定对象 `{"input":STRING}`，可选布尔 `"collect"` 默认 false。输入至多 4,194,304 UTF-8 字节，否则 `INPUT_TOO_LARGE`。默认严格；collect 保留有效节点与拒绝元数据。返回脱敏字段 `format`、`base64_layers`、`inner_format`、`nodes`（`name`、`server`、`port`、`protocol`）及 `rejected`（`index`、`code`、`message`）。原始输入、凭据与未报告字段绝不进入该结果。除方法上限外还受整体请求信封上限约束。 |

`core.info.version` 为 ABI 消费者有意冻结，不跟随 workspace 包版本。当前包身份应使用 `core.capabilities.version`，实际接入能力应查能力列表。两者都不能替代阅读已记录的局限。

## 运行时方法族

| 方法 | 参数与结果 |
| --- | --- |
| `runtime.create` | `{"config":STRING}`，至多 1 MiB，否则 `CONFIG_TOO_LARGE`。解析配置并返回 `runtime` ID 与 `summary`。只有显式 `yone-profile: full-v2` 选择完整引擎；其他受支持配置用旧版引擎。失败不创建句柄。 |
| `runtime.start` | `{"runtime":ID}`。启动所选引擎并返回状态；已在运行是幂等成功。绑定/启动失败为脱敏错误。 |
| `runtime.stop` | `{"runtime":ID}`。停止受跟踪工作并返回最终状态；停止已停止运行时是幂等成功。 |
| `runtime.status` | `{"runtime":ID}`。返回当前旧版或 full-v2 状态与统计。正在关闭的句柄可报告 stopping，直至受跟踪工作退出。 |
| `runtime.reload` | `{"runtime":ID,"config":STRING}`，至多 1 MiB。校验并原子发布运行中运行时的替换快照，返回 `previous_generation` 与 `generation`。无效、不支持、不可变字段或非运行情况都保留先前快照。绑定地址、端口与日志级别不可变。 |
| `runtime.explain` | `{"runtime":ID,"host":STRING,"port":PORT}`。离线旧版决策解释，不解析、不拨号。**已知缺口：**在门面暴露其 plan-aware 解释器前，full-v2 目前返回 `UNSUPPORTED_PROFILE_FEATURE`。 |
| `runtime.groups` | `{"runtime":ID}`。full-v2 返回按组键控的 `selections` 与配置 `generation`。旧版返回 `UNSUPPORTED_PROFILE_FEATURE`。读取不做健康检查。 |
| `runtime.select_group` | `{"runtime":ID,"group":STRING,"member":STRING}`。full-v2 为已配置 `select` 组手动选择一个直接声明的可执行命名节点。嵌套组、其他类型、未知成员及不支持协议返回类型化错误，如 `GROUP_NOT_FOUND`、`GROUP_KIND_UNSUPPORTED`、`UNKNOWN_GROUP_MEMBER` 或 `GROUP_NESTING_UNSUPPORTED`。成功返回 `group`、`previous`、`selected` 与 `generation`。选择不递增配置 generation；既有会话固定于其准入时选择，后续准入使用新选择。不隐含自动健康检查、均衡、故障转移或回退。 |
| `runtime.destroy` | `{"runtime":ID}`。注销句柄，必要时停止运行时并等待关闭，返回 `runtime`、`destroyed:true` 与 `final_status`。之后对该 ID 的操作返回 `RUNTIME_NOT_FOUND`；调用方仍不得把陈旧指针或 ID 当作认证。 |

同一句柄的生命周期、重载、组读取与手动选择由内部门串行；销毁一旦先获准，排队操作便不能重启或使用已注销句柄。不同句柄的操作相互独立。失败的重载或选择不回滚已有效快照。选择可在监听器状态之外独立执行；它改变路由选择，不改变监听器或配置 generation。

## 状态与统计

旧版与完整状态都提供 `state`、`mixed_address`（仅接受连接时存在）与 `stats`。完整状态另有 `generation`。基础统计始终包含 `accepted`、`active`、`direct`、`rejected`、`unsupported`、`failed`、`cancelled`、`bytes_up` 与 `bytes_down`。加性计数器 `proxied`、`named_failed`、`handshake_bytes_up`、`handshake_bytes_down` 为零时省略。`failed` 包含子集 `named_failed`；不得把它再加作另一个终态。完成会话守恒为 `accepted = active + direct + proxied + rejected + unsupported + failed + cancelled`。握手计数器是线路诊断，不是隧道载荷。完整统计还含 `reject_drop` 以及 `by_node`、`by_protocol`、`by_group` 细分映射，字段为 `sessions`、`succeeded`、`failed`、`unsupported`、`cancelled`、`bytes_up`、`bytes_down`。计数器是内存诊断，不是计费或证明。

## 请求上限与 C 字符串生命周期

`yone_invoke_json` 只接受在调用期间保持存活、可读且以 NUL 终止的 C 字符串的非空指针。此 ABI 没有调用方提供的缓冲区长度。空请求指针会作为 `INVALID_REQUEST` 拒绝且不解引用；非法、悬空或未终止的非空指针违反契约并产生未定义行为。宿主必须在调用前于自有的可信缓冲区内读取并限制输入。

对合法非空请求，库读取至终止 NUL，校验 UTF-8，并在 JSON 解析前把超过 2,097,152 字节 UTF-8 载荷（不含 NUL）的请求拒绝为 `REQUEST_TOO_LARGE`。读取至 NUL 的过程不受此上限约束；宿主预检才是安全边界。方法级输入上限另行叠加：运行时配置文本与每个 `core.preview_config` 字符串最多 1,048,576 字节，而 `core.import_preview` 最多接受 4,194,304 字节输入，但仍受整个信封上限约束。

非空响应指针是为返回字符串分配的库自有内存。按需复制或消费后，须调用同一产生该响应的已链接库/构建所提供的 `yone_string_free` 对该指针恰好释放一次。不得经其他分配器、另一库实例或以不匹配的释放操作释放它。`yone_string_free(NULL)` 是无操作。分派内部受控的 panic 返回 `INTERNAL_ERROR` 响应；不得有任何展开跨越 C 边界。

## 相关契约

- [CLI 与本地控制 API](cli.md)
- [架构与已记录边界](architecture.md)
- [兼容性概览](compatibility.md)
- [导入边界](import.md)
- [发布政策](../../.github/RELEASING.md)
