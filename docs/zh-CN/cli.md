[English](../en/cli.md) | 简体中文

# Yone 本地 CLI 与回环控制 API

| 项目 | 内容 |
| --- | --- |
| 状态 | v0.2 开发基线；Linux/macOS Rust 可执行文件，不是系统服务或 GUI |
| 范围 | 解析并校验配置文件、解释路由、运行回环 mixed 入站，以及在本地原子重载活跃引擎 |
| 非目标 | TUN/系统代理接管、GUI、后台服务安装、自动订阅下载、远程控制或凭据管理 |

## 命令

`yone` 二进制由 `cargo build -p yone-cli --bin yone` 从 `crates/yone-cli` 构建。每个结果打印一个 JSON 对象。错误以 JSON 打印到标准错误并返回非零退出码：2 用法错误、3 输入 I/O、4 配置或路由查询无效、1 运行时或控制失败。`--config -` 从标准输入读取配置字节，适用与文件相同的有限 UTF-8 规则。

| 命令 | 行为 |
| --- | --- |
| `yone version` | 以 JSON 输出二进制、核心与 C ABI 版本。 |
| `yone check --config FILE` | 最多读取 1 MiB，要求 UTF-8 与 YAML，按所选严格档案校验并输出配置摘要；不会拨号访问网络目标。 |
| `yone explain --config FILE HOST PORT` | 先校验，再输出命中的规则、动作、目标与规则号；不做 DNS 解析或拨号，端口 0 被路由校验拒绝。 |
| `yone serve --config FILE [--control ADDR --control-token-env ENV]` | 在前台启动引擎，输出启动回执，并在 SIGINT 或 SIGTERM 后干净停止。默认 mixed 监听仅限回环。两个控制参数必须同时提供，令牌从指定环境变量读取且不写入日志。 |

## 本地控制 API

可选控制服务器拒绝非回环绑定地址与空令牌。请求须携带 `Authorization: Bearer 令牌` 并访问下列三条路由之一。每个连接仅处理一次 HTTP/1.1 请求；服务器限制首部、请求体大小、并发与处理时间，拒绝含糊分帧，并发送 `Cache-Control: no-store`。它属于本地运维接口，不是远端 API，也不构成防御敌意本地进程的安全边界。

| 路由 | 请求 | 结果 |
| --- | --- | --- |
| `GET /v1/status` | 无请求体 | 生命周期状态与当前配置代次。 |
| `POST /v1/reload` | `application/json` 的 JSON `{"config":"..."}`，或 `application/yaml`、`text/yaml`、`application/x-yaml` 的原始 YAML | 原子替换内存配置后的 `previous_generation` 与 `generation`。 |
| `GET /v1/explain?host=HOST&port=PORT` | 恰好这两个查询参数 | 指定主机与端口的规则决定；支持百分号编码的 IPv6。 |

重载仅允许运行中的引擎，发布前校验完整候选，且仅接受可热替换的路由数据。监听地址、端口与日志级别不可变。非法候选、已停止或正在停止的引擎、不可变字段修改与代次耗尽返回脱敏错误并保留旧路由快照；不回显配置值或解析器消息。已经接受的连接保持其选中时的快照。当前实现不监视文件、不安装信号处理器、不重新绑定监听、不迁移会话、不提供策略组切换，也不持久化状态。

## 相关契约

- [FFI 信封与加性操作](ffi.md)
- [路线图与当前交付阶段](roadmap.md)
- [导入边界](import.md)
- [错误码](error-codes.md)
