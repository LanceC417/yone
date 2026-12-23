[English](../en/ffi.md) | 简体中文

# Yone C ABI v1

头文件位于 `crates/yone-ffi/include/yone.h`。所有文本均采用 UTF-8，不含内嵌 NUL；跨 FFI 边界的 JSON 内存所有权明确。

```c
char *reply = yone_invoke_json("{\"method\":\"core.info\"}");
puts(reply);
yone_string_free(reply);
```

| 方法 | params | data |
| --- | --- | --- |
| `core.info` | 无或省略 | `name`、`version`、`abi_version`、`built_in_outbounds`、`capabilities` |
| `core.capabilities` | 无或省略 | 加性候选能力发现；绝不改变冻结的 `core.info` |
| `core.preview_config` | `{config: string, baseline?: string}` | 加性离线预览，返回草稿报告且不改变运行时状态；每个字符串上限为 1,048,576 字节（`CONFIG_TOO_LARGE`） |
| `core.import_preview` | `{input: string, collect?: boolean}` | 加性离线导入检查，仅返回脱敏报告元数据；`collect` 默认 `false`，输入字符串上限为 4,194,304 字节（`INPUT_TOO_LARGE`） |
| `runtime.create` | `{config: string}` | `{runtime: id, summary}`；解析失败不创建句柄 |
| `runtime.explain` | `{runtime, host, port}` | 纯决策：`action`、`target`、`rule`、`rule_index`、`host`、`port` |
| `runtime.reload` | `{runtime, config}` | 加性、仅运行中的原子替换，返回 `previous_generation` 与 `generation`；与句柄生命周期串行化，拒绝时脱敏 |
| `runtime.start` | `{runtime}` | `state`、`mixed_address`、`stats`；重复启动幂等 |
| `runtime.stop` | `{runtime}` | 取消并等待后返回最终状态；重复停止幂等 |
| `runtime.status` | `{runtime}` | `state`、`mixed_address`、`stats` |
| `runtime.destroy` | `{runtime}` | 让并发生命周期调用退役、停止并移除句柄；之后访问返回 `RUNTIME_NOT_FOUND` |

返回值始终是 JSON 字符串：成功时 `ok=true` 并携带 `data`，失败时 `ok=false` 并携带 `error.code`/`error.message`；规则错误可附带 `rule_index`（从 1 起始）。`yone_string_free(NULL)` 为空操作。除 `core.info` 外，请显式传入 `params`；未知字段或错误类型会报错。请求上限为 2,097,152 UTF-8 字节（2 MiB），配置上限为 1,048,576 字节（1 MiB）。ABI 版本可通过 `yone_abi_version()` 读取。

请求形状受到严格约束。请求必须是一个 JSON 对象，含字符串 `method`，并可含 `params`；尾随输入、信封重复键、缺失或类型错误的 `method` 以及未知信封字段都返回 `INVALID_REQUEST`。数组（包括按位置传参的形式）不是合法请求。对于 `core.info`，`params` 必须省略或为 `null`；每个 `runtime.*` 方法则必须提供 JSON 对象，且恰好包含该方法规定的命名字段。非对象 `params`、未知或缺失字段、错误类型（例如浮点 `port` 或 `runtime: "1"`）、`params` 对象内的重复键（包括用 JSON 转义拼写的键）都会返回 `INVALID_PARAMS`，`core.info` 则返回其固定参数错误。校验在分派前完成，因此被拒绝的 `runtime.create`、`runtime.start`、`runtime.stop` 或 `runtime.destroy` 不会分配运行时、启动监听器或改变生命周期状态。上述请求形状与参数错误使用固定消息，绝不回显被拒绝的输入；完整目录见[错误码](error-codes.md)。

## 请求上限与 C 字符串生命周期

`core.preview_config` 与 `core.import_preview` 属于加性离线检查方法。名称与类型错误沿用上文的严格参数规则。预览将候选与可选基线对照并返回不具约束力的草稿报告；它不接受配置，也不证明运行时等价。导入检查只返回脱敏投影（`format`、`base64_layers`、`inner_format`、含 `name`/`server`/`port`/`protocol` 的 `nodes`，以及含 `index`/`code`/`message` 的 `rejected` 条目），绝不返回原始输入或配置内容。`collect: false` 时遇到拒绝条目即报错；`collect: true` 时保留有效条目并将逐项错误记入 `rejected`（严格模式的拒绝列表始终为空）。两个方法都不读取文件、不抓取订阅、不拨号联网、不安装或应用数据、不触碰运行时注册表，也不改变引擎状态。计入 JSON 信封开销后，2 MiB 请求上限仍约束这两个方法，因此较大的导入名义上限可由 CLI 库路径使用，而不能由单个 FFI 请求达到；脱敏是响应契约，不是安全审计。

2 MiB 请求上限是分派前的检查，并不限制读取 C 字符串。除 NULL 指针（不解引用并返回 `INVALID_REQUEST`）外，`yone_invoke_json` 会先读取调用方 NUL 终止输入直到终止符，并验证其为 UTF-8；只有完成这些读取与校验后，才会在解析 JSON 前以 `REQUEST_TOO_LARGE` 拒绝输入字节数（不含终止符）超过 2,097,152 的请求。因此，即使输入超限，指针也必须指向可读、合法 NUL 终止且在整次调用期间保持存活且不被修改的缓冲区。终止符缺失、指针无效或悬空，或并发释放，都可能在返回任何错误前导致未定义行为；C ABI 不会限制寻找终止符时读取多远。宿主适配器必须在复制、分配或构造 C 字符串之前，按编码后的 UTF-8 字节长度预检并拒绝超限请求，预留空间至多 2 MiB 加终止 NUL。未预检而直接转发时，合法且已终止的 UTF-8 输入仍会得到 `REQUEST_TOO_LARGE`，但只能在完整读取输入之后。相同的指针存活期与所有权规则见头文件和 Rust [`# Safety` 契约](../../crates/yone-ffi/src/lib.rs)。

`stats` 是数值快照，包含 `accepted`、`active`、`direct`、`rejected`、`unsupported`、`failed`、`cancelled`、`bytes_up` 与 `bytes_down`。ABI v1 导出符号及成功/错误信封未变，但 `cancelled` 是附加 JSON 字段：严格 schema 消费方必须接受它。强制停止未完成的已接纳会话会使 `cancelled` 增加一次，并在配置观测时发出 `session_finished` 事件，其 `outcome` 为 `cancelled`、字节计数为零；部分中继字节不计入。该快照来自 relaxed 原子计数，不是跨计数器的单一事务不变量。

## 宿主适配器职责

C ABI 是本仓库内的契约。适配器实现位于宿主侧；外部鸿蒙宿主集成所用的临时 C++ NAPI 适配器不在本仓库内交付。

宿主应用不直接解析 C 指针。适配层调用 C ABI，并以宿主运行时的原生形式暴露结果。例如，该临时宿主侧 C++ NAPI 适配器导出 `abiVersion(): number` 与 `invokeJson(request: string): Promise<string>`，在 NAPI 工作线程上执行每个请求，并在释放 Rust 响应后兑现 Promise。应用侧代码（例如 ArkTS）校验 envelope，并将错误映射为领域错误。该适配层不缓存配置、不记录请求内容，也不做隐式重试。

并发说明：Rust 注册表使用互斥锁保护句柄查找/移除；每个句柄拥有跨 `start`、`stop` 与 `destroy` 异步等待持有的 Tokio 生命周期互斥锁，并有由 `destroy` 置为退役的可用标志。已排队或从退役句柄克隆出的 start/stop 调用返回 `RUNTIME_NOT_FOUND`；正在进行的 start 持有闸门，因此 destroy 等待它结束后再停止引擎。在退役前已获准的 explain/status 可与 destroy 重叠；退役后到达的调用返回 `RUNTIME_NOT_FOUND`。`stop`/`destroy` 会等待任务结束，不应从内核 I/O 线程自身调用。不同平台和硬件档位上仍需对线程与内存资源进行压力观察。嵌套宿主调用会被围栏拦截：从另一个 Tokio 执行器上下文调用导出的 `start`、`stop` 或 `destroy` 时，内嵌宿主运行时会在操作执行前 panic，外层 C 围栏返回通用 `INTERNAL_ERROR`，无需测试专用路径。start 与 stop 状态保持不变且可重试。destroy 在等待停止期间保留已移除的句柄；若停止展开，则恢复句柄与可用标志，因此 status 仍能找到它，同步宿主工作线程也可重试。原 20 项真实 C ABI 契约套件覆盖这三类调用并连续重复 30 轮通过。另有三项真实 C ABI 并发用例检查不同句柄隔离、混合/畸形注册表流量及并发 status/explain/重复 stop；它们本身不建立完整同句柄竞态矩阵。新增一项真实 C ABI 回归用线程屏障同步同一句柄的 `start` 与 `destroy`：记录的探针运行中，旧实现在 2,000 轮里有 25 轮于 destroy 返回后仍留有可达监听器；按句柄串行化/退役修复在本机连续 50 次、每次 2,000 轮通过。这是回归检查，不是穷尽公平性或停止延迟证明。另一项集成用例审计随机响应脱敏。该 crate 现有 33 项测试：5 项单元测试与 28 项真实 C ABI 集成测试（21 项契约，其中包含严格对象形状回归、3 项其他并发/生命周期用例、1 项同句柄 start/destroy 竞态回归、1 项随机响应脱敏和 2 项随机请求错误脱敏；ADR-0013）。独立 C11 宿主夹具（`crates/yone-ffi/tests/c_host/strict_contract.c`，在 macOS 上由 `run.sh` 链接真实静态库与公共头文件运行）不依赖 Cargo 的 Rust 测试框架校验严格对象契约与生命周期；其 115 项检查不计入这 33 项 crate 测试。有界同句柄竞态证据记录于 ADR-0011。应从同步宿主工作线程而非 Tokio 运行时调用阻塞生命周期方法。Tokio 可能向 stderr 打印诊断；原始 panic/stderr 负载、OS 中止与崩溃转储不在响应脱敏覆盖范围内。
