[English](../en/cli.md) | 简体中文

# Yone 本地 CLI 与回环控制 API

| 项目 | 内容 |
| --- | --- |
| 状态 | v0.2.0 带日期发布基线（2026-12-23），已本地验证；面向受支持本地构建环境的 Rust 二进制，不是系统服务或 GUI |
| 范围 | 离线配置检查、旧版路由解释、预览/导入检查、前台回环 mixed 入站（支持两种运行时档案），以及显式本地生命周期/手动选择操作 |
| 非目标 | TUN/VPN 或系统代理接管、GUI、守护进程安装、订阅下载、远程管理、TLS 服务器入站或生产凭据管理 |

## 命令

`yone` 二进制由 `crates/yone-cli` 通过 `cargo build -p yone-cli --bin yone` 构建。命令输出一个 JSON 结果对象；错误在标准错误输出 JSON 并以非零码退出。退出码：2 用法错误，3 输入 I/O/大小错误，4 无效配置或未通过校验的路由/导入查询，1 运行时/控制失败。输入上限按字节计数；`-` 从标准输入读取相应输入。

| 命令 | 行为 |
| --- | --- |
| `yone version` / `--version` / `-V` | 输出 CLI 包版本、核心版本与 ABI 版本。 |
| `yone check --config FILE` / `validate --config FILE` | 读取有界 UTF-8 配置输入并按所选档案校验，不拨号目标。 |
| `yone explain --config FILE HOST PORT` | 通过 `RuntimeEngine::explain` 给出离线决策解释，不解析 DNS、不拨号。**当前缺口：** full-v2 配置返回 `UNSUPPORTED_PROFILE_FEATURE`，因为宿主门面尚未暴露内部 plan-aware 解释器；这里只提供旧版决策。 |
| `yone preview --config FILE [--baseline FILE]` | 每个输入最多 1 MiB，离线生成非约束性候选预览，可选对照基线。绝不接受、安装或应用配置。 |
| `yone import [--collect] --input FILE` | 对至多 4 MiB UTF-8 做离线有界脱敏导入检查。默认严格模式遇拒绝即失败；`--collect` 保留有效条目并报告逐条拒绝元数据。不抓取、保存、安装、执行或应用任何内容。 |
| `yone serve --config FILE [--control ADDR --control-token-env ENV]` | 前台启动 `RuntimeEngine` 并输出启动回执。显式 `yone-profile: full-v2` 选择 `FullEngine`，其他受支持配置用旧版引擎。SIGINT/SIGTERM 触发有序关闭。 |

旧版档案保留其有限规则子集与显式明文 `s5-outbound`/`s5-select` 扩展。full-v2 需要显式档案键，只接受禁用 `allow_lan` 的回环 mixed 监听；可执行 TCP 入站是 HTTP CONNECT、普通 HTTP GET/HEAD 与 SOCKS5 无认证 CONNECT。不支持的规则/动作/协议会被拒绝或报告，绝不回退 DIRECT。full-v2 命名上游与严格 TLS 边界见 [README](../../README.zh-CN.md)；运行时不提供 UDP、TUN、运行 DNS、订阅抓取或远程管理。

## 本地控制 API

`serve` 的 `--control` 与 `--control-token-env` 必须同时提供。控制服务器要求回环绑定地址，以及从指定环境变量读取的非空令牌；它不记录令牌，也不接受空值。每个请求需 `Authorization: Bearer TOKEN`。每连接只服务一个受限 HTTP/1.1 请求；拒绝歧义分帧，响应设置 `Cache-Control: no-store`。这是本地操作接口，不是远程管理，也不是抵御恶意本地进程的安全边界。

| 路由 | 请求 | 结果 |
| --- | --- | --- |
| `GET /v1/status` | 无查询、无正文 | `data` 包含当前 `status` 与 `config_generation`。旧版状态含 `state`、`mixed_address` 与 `stats`；full-v2 状态含 `state`、`mixed_address`、`generation` 及扁平扩展统计，包括 `reject_drop`、`by_node`、`by_protocol` 与 `by_group`。 |
| `POST /v1/reload` | `application/json` 的 JSON `{"config":"..."}`，或 `application/yaml`、`text/yaml`、`application/x-yaml` 的原始 YAML | 对运行中引擎原子校验并发布替换快照，返回 `previous_generation` 与 `generation`。无效、不支持、不可变字段、已停止或停止中返回脱敏错误且保留先前快照。 |
| `GET /v1/explain?host=HOST&port=PORT` | 恰好这两个查询参数 | 委托离线 `RuntimeEngine::explain`。旧版返回冻结决策形状；full-v2 目前报告门面解释缺口，而非 plan-aware 结果。不解析 DNS、不拨号。 |
| `GET /v1/groups` | 无查询、无正文 | full-v2 返回当前手动 `selections` 与配置 `generation`；旧版句柄以 `UNSUPPORTED_PROFILE_FEATURE` 拒绝。 |
| `POST /v1/select` | 仅 JSON 固定形状 `{"group":"...","member":"..."}`，标识符有界 | full-v2 校验配置的 `select` 组与直接声明的可执行命名成员，发布手动选择并返回 `group`、`previous`、`selected` 与 `generation`。嵌套、不支持类型、不可执行、未知或畸形选择一律拒绝。选择不递增配置 generation；既有会话保持固定快照/选择。 |

重载只是本地显式进程内替换。监听地址、mixed 端口与日志级别不可变。既有已接受会话固定于其快照，新连接使用成功替换后的快照。full-v2 重载绝不降为旧版。手动选择仅适用于含一个直接声明可执行命名节点的 `select` 组，不是自动健康探测、故障转移、负载均衡、中继链或嵌套选择。没有文件监视、SIGHUP 重载、重绑、会话迁移、持久化、远程控制，也不为控制服务器提供 TLS。

## 相关契约

- [FFI 信封与加性操作](ffi.md)
- [路线图与剩余缺口](roadmap.md)
- [导入边界](import.md)
- [错误码](error-codes.md)
- [发布政策](../../.github/RELEASING.md)
