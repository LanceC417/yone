# Yone C ABI 真实流量宿主套件 / Real-Flow C Host Suite

本目录在保留原有零流量 C ABI 契约测试的同时，新增一套通过公共头文件 `include/yone.h` 与真实静态库 `libyone_ffi.a` 驱动的真实回环流量验收。C11 宿主不直接链接任何 Rust 内部模块，只调用公开导出符号；Python 标准库编排器启动可控的合成回环源站与原始 TCP 客户端。所有数据均为合成的回环测试数据。

This directory keeps the original zero-traffic C ABI contract intact and adds a real-loopback acceptance suite compiled through the public `include/yone.h` and linked against the real static `libyone_ffi.a`. The C11 host calls only exported symbols. A Python stdlib orchestrator runs controllable synthetic loopback origins and raw TCP clients. All data is synthetic and loopback-only.

## 文件 / Files

| 文件 | 作用 |
| --- | --- |
| `strict_contract.c` | 原有零流量契约，原样保留；仍独立执行 115 项检查。 |
| `run.sh` | 原有入口；仅在完成原 115 项检查后追加调用新套件，旧行为与输出保留。 |
| `real_flow_host.c` | 新增通用 C11 宿主：命令行 stdin/stdout 控制协议；加载合成 YAML；管理回复指针的生命周期；提供同句柄竞争命令。 |
| `real_flow_orchestrator.py` | 新增 Python 标准库编排器：合成源站、分包响应闸门、原始 TCP 客户端、状态轮询、断言与脱敏报告。 |
| `run_real_flow.sh` | 新增独立入口：用公共头文件与真实归档编译新的 C11 宿主，再运行编排器。 |
| `README.md` | 本双语说明。 |

## 运行 / Running

在 macOS 上，先离线构建设定目标目录中的 FFI 静态库，再运行入口。无需安装依赖或访问外网。

```
sh crates/yone-ffi/tests/c_host/run.sh /absolute/path/to/dedicated-target
# Standalone real-flow suite (default 64 rounds per race):
sh crates/yone-ffi/tests/c_host/run_real_flow.sh /absolute/path/to/dedicated-target
YONE_REAL_FLOW_RACE_ROUNDS=128 sh crates/yone-ffi/tests/c_host/run_real_flow.sh /absolute/path/to/dedicated-target
```

`run_real_flow.sh` 接受一个参数：Cargo 目标目录的绝对路径；读取 `<target>/debug/libyone_ffi.a`。原有 `run.sh` 的参数、编译方式、临时目录清理、115 项检查及其输出均保留。新套件第一次检查失败时以非零状态退出，编排器会停止并回收宿主进程与临时资源。

The host runner takes one argument, the absolute Cargo target directory, and reads its `debug/libyone_ffi.a`. It compiles with `-std=c11 -Wall -Wextra -Werror -pedantic -pthread` and the same macOS frameworks as the original contract runner. Override the compiler or Python executable with `CC` / `PYTHON` if desired. Cleanup of both temporary build and config directories is automatic.

## 发布说明 / Release note

- **中文**：A3 交付完成于 `crates/yone-ffi/tests/c_host/`：保留 `strict_contract.c` 与旧 115 项零流量检查；新增真实回环 GET、拒绝零上游流量、终态/字节/指针释放审计与 pthread 屏障竞争测试。未修改任何生产 Rust、FFI 库或脚本；全部验证仅使用自建回环合成数据与独占目标目录。
- **English**: A3 adds the real-flow C11 host, stdlib orchestrator, runner and this bilingual note under `crates/yone-ffi/tests/c_host/` while preserving the original strict contract and its 115 zero-traffic checks. No production Rust or FFI code was modified. Verification uses only self-built loopback synthetic traffic and the dedicated target directory.

## 目录清单与职责

| Item | Purpose |
| --- | --- |
| `strict_contract.c` | Unchanged original zero-traffic contract; still 115 independent checks. |
| `run.sh` | Original entrypoint; after the old strict check, invokes the new real-flow runner. |
| `real_flow_host.c` | New reusable C11 host and stdin/stdout command server; owns and audits every returned non-NULL reply pointer. |
| `real_flow_orchestrator.py` | New Python stdlib oracle with synthetic origins, gated split responses, raw TCP client, status polling, envelope/state assertions, and desensitized reporting. |
| `run_real_flow.sh` | New standalone compiler-and-run launcher for the real-flow suite. |
| `README.md` | Bilingual usage, protocol, assertions, and extension notes. |

## 中文说明

### 1. 公共 ABI 与无猜测就绪

C11 宿主只通过公共 `yone.h` 调用 `yone_abi_version`、`yone_invoke_json`、`yone_string_free`。启动时检查 ABI 为 1 并输出固定问候；每次控制命令生成严格 JSON 请求交给真实的 `yone_invoke_json`。`CREATE` 从文件读取合成 YAML 并转义嵌入 `runtime.create` 参数，不依赖 C 侧 YAML 解析器。

不靠固定睡眠等待代理就绪：只有 `runtime.start` 返回成功、处于 running 且给出 `mixed_address` 时，C 宿主才输出 `READY` 行；Python 收到该行并解析真实端口后才发起回环 TCP 连接。正常 GET 完成后，中继工作线程可能在客户端收到完整响应与 FIN 后稍晚才记入统计，因此编排器在客户端 EOF 后通过导出的 `runtime.status` 作有界（5 秒）的真实轮询，观察 `direct=1`、`active=0` 及精确字节总数；不是用睡眠猜测就绪或成功。

### 2. 指针所有权包装

宿主在互斥锁保护下登记每个非 NULL 返回指针；实际 FFI 调用在锁外执行。若出现重复指针即拒绝继续。所有成功与错误回复（包括被销毁句柄返回的 `RUNTIME_NOT_FOUND` 字符串）都登记，直到 `QUIT` 才统一通过 `yone_string_free` 各释放一次。C 侧断言 `returned == freed == unique` 且 `live == 0`，输出 `OWNERSHIP`；Python 再校验 `returned > 0`、三计数相等、`live=0`，并要求宿主以零状态退出并输出 `BYE`。不存在测试层提前释放或重复释放。

### 3. 真实流量场景

#### 3.1 普通回环 GET（DIRECT）

合成 YAML 为 `rule` 模式、`mixed-port: 0`、`bind-address: 127.0.0.1`、静默日志，规则依次为 `DOMAIN-SUFFIX,blocked.invalid,REJECT`、`IP-CIDR,127.0.0.0/8,DIRECT,no-resolve`、`MATCH,REJECT`。控制面 `explain` 必须返回完整 DIRECT 决策：`action/target=DIRECT`、规则 `IP-CIDR,127.0.0.0/8,DIRECT`、`rule_index=2`、目标 host/port 精确。

Python 启动独立的 `127.0.0.1` 临时端口源站。原始 TCP 客户端发送一条无消息体的绝对形式 `GET http://127.0.0.1:<origin>/v1/ordinary?...`，带有故意改写的 `Host: origin.synthetic.invalid:<origin>`、合成丢弃占位凭证、逐跳字段、`Connection` 中指定的自定义扩展字段和应保留字段。源站逐字节核对实际收到的请求头：

- 请求行改为源站相对路径，Host 改写成实际源站 `127.0.0.1:<origin>`；
- 删除 `Keep-Alive`、`Proxy-Connection`、`Proxy-Authorization`、`Proxy-Authenticate`、`TE`、`Trailer`、`Upgrade` 以及 `Connection` 点名的两个 `X-Synthetic-Strip-*` 字段；
- 保留的 `User-Agent`、`X-Yone-Synthetic`、`Accept` 按原相对顺序以小写字段名转发；末尾追加 `Connection: close`；
- 源站累计只收到精确的 208 字节请求头，头后没有额外字节。因当前中继仅接受无消息体 GET，夹具不发送会被前置拒绝的 `Transfer-Encoding` 或非零 `Content-Length`；其余逐跳形式均已覆盖。

源站生成 20,521 字节确定性二进制业务体（含 NUL/CR/LF 与非零字节），响应头与业务体共 20,657 字节。它按 167、8193、12297 字节三个分片发送，后两片由闸门显式放行；客户端在 167 与 8360 字节边界观察并精确比对部分前缀，最后比对完整响应。源站、客户端与导出 `runtime.status` 的统计必须一致：`accepted=1`、`direct=1`、`bytes_up=208`、`bytes_down=20657`、`active=0`，其余计数为零。

随后 `STOP` 返回 `stopped`、`mixed_address=null` 且统计保留；再次 `STATUS` 仍为终态；`DESTROY` 的 `destroyed=true`、`final_status` 为同一终态。旧句柄上的 `STATUS`、`EXPLAIN`、`START`、`STOP`、`DESTROY` 都返回 `RUNTIME_NOT_FOUND` 与精确消息 `no runtime with id <id>`，均无 `READY`，每个错误字符串仍被宿主登记并恰好释放一次；旧代理地址的新回环连接必须实际得到 `ECONNREFUSED`。

#### 3.2 拒绝路由（REJECT，零源站流量）

第二个合成 YAML 把 `IP-CIDR,127.0.0.1/32,REJECT,no-resolve` 置于首条。`explain` 必须返回完整 REJECT 决策（`rule_index=1`）。每次拒绝场景使用全新源站，其处理函数一被调用就会报错；启动、READY、explain、GET、status、stop、destroy 与旧句柄无效调用全程后，源站的 accept 数、累计接收字节数、连接记录数均为零。原始客户端得到精确的本地 135 字节 `403 Forbidden` 响应（固定文本与正文 `Yone: blocked by REJECT rule`）。导出统计为 `accepted=1`、`rejected=1`、`active=0`、`direct=0`、`bytes_up=0`、`bytes_down=0`，停后终态一致；旧句柄失效并拒绝连接。

#### 3.3 同句柄并发交错（pthread 屏障）

默认每种竞争 64 轮，可用 `YONE_REAL_FLOW_RACE_ROUNDS` 调整。每轮新建并启动一个代理，C 宿主用可移植的 pthread 互斥量与条件变量屏障同时释放两个工作线程；两个请求在释放前已构造，`yone_invoke_json` 在登记互斥锁之外执行。屏障无时间猜测；释放后两个调用真实并发进入 FFI，主线程等待二者结束并返回两个原始回复，由 Python 检查合法线性化并审计释放。创建顺序只是调度偏置，不是结果预设；观察到哪种合法顺序都必须满足断言。

| 竞争 | 允许的已接纳调用结果 | 必须始终成立 |
| --- | --- | --- |
| `stop` 对 `destroy` | stop 先获接纳：返回 stopped、地址释放、零统计；或已退休：`RUNTIME_NOT_FOUND`。 | destroy 成功、终态 stopped、旧句柄无效、端口拒绝连接、零源站流量。 |
| `status` 对 `destroy` | status 先获接纳：零统计的 running（地址仍为代理）或 stopped（地址为空）；或已退休错误。 | destroy 成功、终态 stopped、旧句柄无效、零源站流量。 |
| `explain` 对 `destroy` | explain 先获接纳：完整 DIRECT 决策；或已退休错误。 | destroy 成功、终态 stopped、旧句柄无效、零源站流量。 |

套件要求每种竞争的分支计数之和等于轮数；并且必须实际观察到至少一次已获接纳的 `status` 与 `explain` 并发于 destroy，同时接受 stop/destroy 的任一种合法结果。竞争场地使用一个拒绝拨号哨兵源站作为 explain 目标，并断言全程零 accept、零接收、零错误。由于各分支断言数量不同，总检查数会随调度合法波动；回复总数、释放数、唯一数三者相等且非零；退出码与 `RESULT: PASS` 是判定依据。

### 4. 脱敏输出

终端只打印固定标签、计数、字节长度与（失败时的）偏移量。不打印真实或合成的原始请求头、凭证、响应体、配置内容或指针地址。夹具中的 `Proxy-Authorization` 是明显的回环合成占位值，被故意放在客户端输入中以验证逐跳剥离和输出脱敏，从未用于任何真实认证。测试不代表任何真实审批、上线授权或生产安全认证。

### 5. 给 B 的命名出站复用说明

宿主协议不硬编码 DIRECT 固件：`CREATE` 可加载任意有效的合成 YAML（包括命名出站配置），普通命令与 `RACE` 只依赖 FFI 控制面。Python 中的 `HostDriver`、`SyntheticServer`、`RawClient`、`SplitResponseResponder` 和断言函数是独立构建块；B 可在新文件或后续扩展中用任意原始载荷（例如命名 HTTP 出站或 SOCKS/HTTP CONNECT 握手）及自定义源站处理函数驱动同一宿主，同时保持现有 A3 场景与严格契约不变。若 B 需要新的控制命令或不同回复槽，扩展宿主协议即可，现有命令语义保持兼容。

## English Guide

### 1. Public ABI and evidence-based readiness

The C11 host calls only `yone_abi_version`, `yone_invoke_json`, and `yone_string_free` from `yone.h`. It checks ABI 1 at startup and emits a fixed greeting. Every control command builds strict JSON for the real exported `yone_invoke_json`. `CREATE` reads synthetic YAML from a file and JSON-escapes it into `runtime.create` parameters, so C needs no YAML parser.

Readiness is never a fixed sleep. The host emits `READY` only after a successful `runtime.start` reports `running` and a `mixed_address`; Python consumes that line, parses the actual bound loopback port, and only then connects. After a normal GET reaches EOF at the client, the relay worker may still be recording stats, so the oracle polls the exported `runtime.status` with a bounded five-second deadline until it observes `direct=1`, `active=0` and the exact byte totals. The poll uses real exported control-plane replies rather than guessing that a delay is sufficient.

### 2. Reply ownership wrapper

Every non-NULL reply pointer is registered under a mutex; the FFI call itself runs outside that tracking lock. A duplicate pointer is fatal. Both success and error strings, including `RUNTIME_NOT_FOUND` returned for a destroyed handle, remain registered until `QUIT`, when each is freed exactly once through `yone_string_free`. C asserts `returned == freed == unique` and `live == 0` in `OWNERSHIP`. Python additionally requires `returned > 0`, equality of the three counts, `live=0`, clean exit zero, and `BYE`. No test layer frees a reply early or twice.

### 3. Real scenarios

**Ordinary DIRECT GET.** The synthetic rule-mode YAML uses ephemeral port zero, loopback bind, silent logs, and rules `DOMAIN-SUFFIX,blocked.invalid,REJECT`, `IP-CIDR,127.0.0.0/8,DIRECT,no-resolve`, `MATCH,REJECT`. `explain` must return the complete DIRECT decision with the literal rule, index 2, and origin host/port. A raw TCP client sends an absolute-form bodyless GET with a deliberately wrong synthetic Host, a synthetic placeholder credential, hop-by-hop fields, Connection-nominated extension headers and headers that must survive. The origin compares exact received bytes: relative request target; Host rewritten to actual `127.0.0.1:<origin>`; `Keep-Alive`, `Proxy-Connection`, `Proxy-Authorization`, `Proxy-Authenticate`, `TE`, `Trailer`, `Upgrade` and the two Connection-nominated `X-Synthetic-Strip-*` fields removed; kept fields lower-cased in original relative order; appended `Connection: close`; exactly a 208-byte head and no trailing bytes. Because this relay accepts only bodyless GET/HEAD, the fixture omits `Transfer-Encoding` and nonzero `Content-Length`, which would be rejected before dialing; all other hop-by-hop forms are covered.

The origin produces a deterministic 20,521-byte binary body including NUL/CR/LF and nonzero bytes; response head plus body is 20,657 bytes. It sends three chunks of 167, 8193 and 12297 bytes, with explicit gates before chunks two and three. The client checks exact partial prefixes at 167 and 8360 bytes before each gate is released, then exact complete response bytes. Origin accounting, client bytes and exported status agree: `accepted=1`, `direct=1`, `bytes_up=208`, `bytes_down=20657`, `active=0`, all other counters zero. `STOP` returns `stopped`, null `mixed_address` and retained stats; a separate `STATUS` remains terminal. `DESTROY` returns `destroyed=true` and terminal `final_status`. All five old-handle operations return `RUNTIME_NOT_FOUND` with exact `no runtime with id <id>`, no `READY`, and error strings that still get audited and freed once. A new connect to the retired proxy address must return `ECONNREFUSED`.

**REJECT with zero origin traffic.** A second synthetic YAML places `IP-CIDR,127.0.0.1/32,REJECT,no-resolve` first; `explain` returns the complete REJECT decision with index 1. Each rejection run uses a fresh origin whose handler raises if ever called. Across start/READY/explain/GET/status/stop/destroy and old-handle probes, origin accepts, received bytes and connection records stay zero. The client receives the exact local 135-byte `403 Forbidden` response with the fixed `Yone: blocked by REJECT rule` body. Exported stats are `accepted=1`, `rejected=1`, `active=0`, `direct=0`, `bytes_up=0`, `bytes_down=0`; stopped/destroyed states preserve them and the retired listener refuses connections.

**Same-handle pthread interleavings.** Default 64 rounds per campaign, configurable through `YONE_REAL_FLOW_RACE_ROUNDS`. Each round creates and starts a fresh runtime. Two C worker threads wait on a portable pthread mutex/condition barrier with the main thread; both strict JSON requests are prebuilt, and `yone_invoke_json` runs outside the reply-tracking mutex. No timed barrier is used. Python accepts only valid linearizations and audits every returned pointer:

| Race | Permitted admitted result | Always required |
| --- | --- | --- |
| `stop` vs `destroy` | Stop admitted first returns stopped with null address and zero stats; alternatively retired `RUNTIME_NOT_FOUND`. | Destroy succeeds, final status stopped, old handle invalid, refused listener, zero origin traffic. |
| `status` vs `destroy` | Status admitted first sees either running with zero stats and the bound address, or stopped with null address; alternatively retired error. | Same invariants as above. |
| `explain` vs `destroy` | Explain admitted first returns the complete DIRECT decision; alternatively retired error. | Same invariants as above. |

Each campaign's branch counts must sum to the number of rounds. The suite requires at least one genuinely admitted in-flight status and explain overlapping destroy, and both valid stop/destroy result kinds are accepted. A fresh forbidden sentinel origin is used as the explain target and must remain at zero accepts, zero bytes and zero errors. Check totals can vary across legal schedules because branches make different numbers of assertions; nonzero equal returned/freed/unique counts, exit zero and `RESULT: PASS` are the acceptance evidence.

### 4. Desensitization and scope

Only fixed labels, counters, lengths and failure offsets are printed. Raw headers, credentials, response bodies, config contents and pointer addresses are never printed. The `Proxy-Authorization` value is an obvious synthetic loopback placeholder deliberately placed in client input to verify hop-by-hop stripping; it is not a real credential and no real authentication is claimed or exercised. Nothing here asserts real approval, deployment authorization or production security certification. No external network, package download, or install is used.

### 5. Reuse for named outbound (agent B)

The host control plane does not hard-code DIRECT fixtures: `CREATE` loads any valid synthetic YAML, including named-proxy configurations, and the ordinary commands plus `RACE` depend only on the public FFI. `HostDriver`, `SyntheticServer`, `RawClient`, `SplitResponseResponder` and the assertion helpers are reusable Python building blocks. B can drive the same host with arbitrary raw TCP payloads and custom origin handlers for named HTTP outbound or SOCKS/HTTP CONNECT probes in new files or additive flows. If new control commands or reply slots are needed, extend the host protocol while keeping existing command meanings and all current A3 checks intact.

## 宿主行协议 / Host Line Protocol

| Direction | Line | Meaning |
| --- | --- | --- |
| host to driver | `HELLO yone-c-real-flow 1 abi=1` | Fixed startup identity after ABI check. |
| driver to host | `CREATE <config-path>` | Read a synthetic YAML file; exported `runtime.create`. Reply slot `create`. |
| driver to host | `START <id>` / `STATUS <id>` / `STOP <id>` / `DESTROY <id>` | Exported runtime control calls; reply slots `start`, `status`, `stop`, `destroy`. |
| driver to host | `EXPLAIN <id> <host> <port>` | Exported `runtime.explain`; reply slot `explain`. |
| driver to host | `RACE <id> <opA> <opB> [host port]` | Two barrier-released calls; ops are stop/destroy/status/explain; target is required for explain. Reply slots `a.<opA>` and `b.<opB>`. |
| host to driver | `REPLY <seq> <slot> <raw-json>` | One raw FFI reply, possibly an error envelope; its non-NULL pointer is owned by the host audit. |
| host to driver | `READY <seq> <mixed_address>` | Emitted only for successful START after extracting running state and bound address. |
| host to driver | `ERROR <seq> <op> <reason>` then `DONE` | Malformed request or invalid control operation detected by the host. |
| host to driver | `DONE <seq> <OP>` | Command boundary after all READY/REPLY lines. |
| driver to host | `QUIT` | Free all tracked pointers once, emit `OWNERSHIP`, `DONE` and `BYE`, exit zero if audit passes. |
| host to driver | `OWNERSHIP returned=N freed=N unique=N live=0` | Mandatory audit after all normal and RACE replies. |

## 验证命令与观察 / Verification Commands and Observations

```
CARGO_TARGET_DIR=/absolute/path/to/dedicated-target \
  cargo build --offline --locked -p yone-ffi --lib
sh crates/yone-ffi/tests/c_host/run.sh /absolute/path/to/dedicated-target

CARGO_TARGET_DIR=/absolute/path/to/dedicated-target \
  cargo test --offline --locked -p yone-ffi --test qf07_start_destroy_race
```

预期结构：旧契约固定输出 `C host contract: 115 checks passed through the public header and real static library`；新套件输出真实 ABI 宿主报告与 `RESULT: PASS`。以下为本实现一次完整运行的观察示例（竞争分支与总检查数随合法调度变化）：

```
C host contract: 115 checks passed through the public header and real static library
Yone C11 real-flow suite: PASS
Host: yone-c-real-flow/1 ABI 1 through public yone.h and static libyone_ffi.a
Checks: 15292 total
Direct: rewritten_head=208B complete_response=20657B business_body=20521B chunks=[167, 8193, 12297] partial_prefixes=[167, 8360] status_polls=1
Reject: local_response=135B origin_accepted=0 origin_bytes=0 status_polls=1
Race stop/destroy: rounds=64 stop_ok_then_destroy=31 stop_not_found=33 all_destroy_ok
Race status/destroy: rounds=64 admitted_running=62 admitted_stopped=0 status_not_found=2 all_destroy_ok
Race explain/destroy: rounds=64 admitted_direct=60 explain_not_found=4 all_destroy_ok
Ownership: returned=1754 freed=1754 unique=1754 live=0 (C asserts + Python checks)
RESULT: PASS
```

保留既有 Rust qf07 回归：源码定义 `const ROUNDS: usize = 2000;`，每轮通过屏障竞争 start/destroy。离线锁定测试结果为 `1 passed; 0 failed`，测试名 `start_racing_destroy_never_leaves_a_listening_handle`。同一个独占 CARGO_TARGET_DIR 用于构建与测试，不复用或删除原构建目标。

The existing Rust qf07 regression is preserved: its source defines `const ROUNDS: usize = 2000;` and races start/destroy through a barrier each round. The offline locked test result is `1 passed; 0 failed` for `start_racing_destroy_never_leaves_a_listening_handle`. The dedicated CARGO_TARGET_DIR is used for build and tests; the original build target is neither reused nor deleted.

## full-v2 FFI host contract / Full-v2 FFI Host Contract

`full_v2_contract.c` is a standalone C11 host using only the public `include/yone.h` and the real static `libyone_ffi.a`. It checks the frozen exact `core.info`, additive `core.capabilities`, full-v2 create/start/status/group selection/reload/stop/destroy behavior, sanitized validation errors, lifecycle lock effects, immutable reload rejection, and unchanged legacy behavior. It uses only synthetic configuration (loopback bind-address and unused loopback or `.invalid` upstream entries); it does not contact an external network.

```
CARGO_TARGET_DIR=/absolute/path/to/cargo-target \
  cargo build --offline -p yone-ffi --lib
sh crates/yone-ffi/tests/c_host/run_full_v2_contract.sh /absolute/path/to/cargo-target
```

The runner accepts one absolute Cargo target directory, uses only the macOS Security/CoreFoundation/SystemConfiguration link flags, and removes its temporary build directory unless `FULL_V2_C_HOST_KEEP_BUILD_DIR` selects an existing directory to keep. The contract prints fixed labels and a summary only; it never prints runtime replies or configuration secrets.


### 04 host control consumer / 04 宿主控制消费者

- **English**: Host control snapshot, bounded group/member pagination, selection revision, connection observation and per-instance cancellation are exercised by `host_control_consumer.c` through the public `include/yone.h` only, linked against the real static archive. Build the library with `cargo build --offline --locked -p yone-ffi --lib` and run `sh crates/yone-ffi/tests/c_host/run_host_control.sh /absolute/path/to/cargo-target`. The legacy 33 checks are preserved, and the R2 suite adds authenticated DIRECT HTTP and named HTTP CONNECT upstream roundtrips through synthetic loopback fixtures, two simultaneously active instances numbering connections independently from 1, close/destroy and double-destroy pthread races, failed reload followed by successful reload with pinned old-generation sessions and new-generation sessions, ABI/NULL/malformed-request hygiene, privacy checks, and `yone_string_free` lifetime accounting (145 checks total). The consumer uses synthetic loopback configuration only, frees every reply with `yone_string_free`, and never contacts an external host. The runner wraps the whole binary in an outer watchdog (`HOST_CONTROL_C_TIMEOUT_SECONDS`, default 90, positive integer); timeout exits 124.
- **中文**：`host_control_consumer.c` 仅包含公开 `include/yone.h` 并链接真实静态库，保留原有 33 项检查，并新增 R2 回归（共 145 项）：合成回环上游的真实认证 DIRECT HTTP 与命名 HTTP CONNECT 转发、两个同时运行实例各自从 1 编号连接且同号取消互不影响、close/destroy 与 double-destroy 多线程竞争、失败 reload 后旧连接与新会话及成功 reload 后旧连接固定在旧代/新连接进入新一代、ABI/NULL/畸形请求与 `yone_string_free` 释放计数和隐私检查。仅使用合成回环配置，不访问外部网络。运行脚本为整个消费者进程提供外层 watchdog（`HOST_CONTROL_C_TIMEOUT_SECONDS`，默认 90 秒，须为正整数），超时退出码为 124。
