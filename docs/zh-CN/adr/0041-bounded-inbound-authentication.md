[English](../../en/adr/0041-bounded-inbound-authentication.md) | 简体中文

# ADR-0041：full-v2 mixed 入站的可选有界用户名密码认证

- 状态：接受（有限）
- 日期：2026-12-24
- 影响的契约：未发布显式 `full-v2` 顶层 `authentication` 配置及核心/运行时执行；加性 `yone-core` `InboundCredential`、`MAX_INBOUND_CREDENTIALS`、`MAX_INBOUND_CREDENTIAL_BYTES` 与 `FullProfile::authentication`；FFI `core.capabilities` 的加性 `full_v2.inbound_authentication` 元数据；运行时、核心、FFI 与导入应用测试。不新增 C ABI 符号、`core.info` 回复、版本、默认旧版行为、入站传输、出站协议、凭据库或新的第三方依赖版本。
- 有限更新（2026-12-24）：[ADR-0045](0045-verified-inbound-identity-rule-context.md) 只对已认证会话把已验证的匹配凭据用户名提供给既有 `IN-USER` 路由上下文。准入、协议回复与转发不变；开放或失败会话不获得用户名。

## 背景与约束

已记录的 v0.2.0 运行时在单个回环 TCP mixed 监听上接受 HTTP `CONNECT`、普通 HTTP `GET`/`HEAD` 与 SOCKS5 `CONNECT`，不要求客户端认证。显式启用的 `full-v2` 引擎现已可路由至命名上游，因此对共享回环监听的嵌入者而言，增加本地应用层准入检查有价值。这不是操作系统访问控制的替代：可连接到端口的其他本地进程会受凭据检查约束，但能读取配置或进程内存的本地对端已经掌握秘密。

新增行为必须在键省略或为 null 时保持默认开放兼容性。它须保持为有界静态凭据列表而非通用身份系统，绝不将监听扩展到 LAN、增加 TLS 服务端或改变出站认证。秘密不得进入错误文本、脱敏调试输出、普通日志或上游协议消息。畸形配置、有歧义的 HTTP 授权以及畸形或未提供的 SOCKS5 认证必须在任何目标路由、DNS 解析或上游拨号前失败关闭。

## 决定

`authentication` 是显式 `full-v2` 专用顶层 YAML 键。缺失或 `null` 保留既有未认证回环行为。其他值必须为包含一至 `MAX_INBOUND_CREDENTIALS`（64）个字符串的非空列表，每项形如 `username:password` 并在首个冒号处分割。用户名与密码各为 1 至 `MAX_INBOUND_CREDENTIAL_BYTES`（255）字节的可见 ASCII `0x21..=0x7e`，不含空格、控制字符或非 ASCII。用户名必须唯一且不得含冒号；密码可以含更多冒号。值是不透明字节，绝不裁剪或规范化。形状错误、空列表、重复用户名、超额条目或越界分段以 `INVALID_AUTHENTICATION` 失败且不回显值。非 `full-v2` 配置携带 `authentication` 以 `UNSUPPORTED_AUTHENTICATION_PROFILE` 拒绝。核心将凭据对作为脱敏 `SecretString` 分量存入 `InboundCredential`；调试输出脱敏，显式访问器仅供协议适配器取得引用。

当已发布配置档具有非空凭据列表时，mixed 入站上的每条 HTTP 请求分支（包括 `CONNECT`、普通 `GET` 与 `HEAD`）都要求恰好一条 `Proxy-Authorization: Basic` 值。方案比较不区分大小写。凭据令牌必须是 `username:password` 的标准规范 Base64，最多 684 个编码字节（255 + 1 + 255 原始字节的编码上界），无非规范填充位或额外结构。缺失、重复、畸形或不匹配的头会在解析或分派请求路由前产生固定 HTTP 407 回复及 `Proxy-Authenticate: Basic realm="Yone"`；不回显任何已配置凭据。已授权 HTTP 请求消费该头，既有逐跳过滤在转发前移除 `Proxy-Authorization`，所以入站凭据不会发送给命名上游。

当列表非空时，SOCKS5 监听仅当客户端提供用户名密码方法 `0x02`（RFC 1929）时才选择它；绝不因为客户端同时提供方法 `0x00` 就降级。未提供 `0x02` 时回复既有无可用方法响应并关闭。选择 `0x02` 后，它读取并校验版本 1 子协商，用户名和密码字段均须非空且各不超过 255 字节。只有匹配已配置凭据对才返回成功状态 `0x00`；畸形帧、版本错误、空字段、未知身份或错误密码返回失败状态 `0x01` 并关闭。目标请求不会先被解析、解析域名或拨号。成功后既有 SOCKS5 CONNECT 处理不变。列表为空时两种协议都保留既有无认证行为。

比较设计通过在决定前对所有已配置凭据对及填充长度累积相等性，避免依据凭据内容提前退出。这是防御性实现措施，不是抵御所有时序通道、编译器变换或恶意本地观察的形式化证明。HTTP 与 SOCKS5 认证发生于既有明文回环监听；凭据不在本地对端传输过程中受保护，也不在 YAML 或进程内受保护。可选上游 TLS 只在下游入站准入后认证并加密 Yone 到上游这一跳。

离线应用导入按语义比较已发布 baseline，包括 `authentication`。传入入站凭据列表不同的 baseline 会以 `IMPORT_BASELINE_DRIFT` 失败且不发布；对未变 baseline 的成功导入保留入站认证策略。没有任何导入、重载或选择 API 在正常配置生命周期之外自行增加、轮换或移除凭据。本次增量不提供用户数据库、持久化、密码哈希、限流、锁定、密码修改、密钥轮换、HTTP Digest/Bearer 入站、超出 `0x02` 的 SOCKS 方法协商、TLS 入站或通用认证控制面。

FFI `core.capabilities` 新增描述性加性对象 `full_v2.inbound_authentication`：`conditional: true`、激活键 `authentication`、`default_enabled: false`、`omitted_or_null: "open_unauthenticated"`、机制 `["http_basic","socks5_rfc1929"]`、协议 `["http_connect","http_forward_get_head","socks5_connect"]`、`tls_inbound: false`、凭据数界 1..64、分段字节界 1..255、可打印 ASCII 界 33..126、唯一且不含冒号的用户名，以及规范 HTTP 令牌/版本事实。既有 FFI 运行时方法、`core.info` 与 C 符号集合不变；CLI 与本地控制不新增入站凭据管理表面。

## 备选方案与取舍

- 无条件开启认证或要求每个 full-v2 配置至少一份凭据：拒绝，以保留依赖已记载开放回环默认值的既有 v0.2.0 与当前配置。省略与 null 仍为显式兼容行为，而显式空列表被拒绝而不是静默开放。
- 新增 TLS 服务端入站、哈希密码数据库、多 realm 或 OAuth/SOCKS GSSAPI：超出本次有界增量。监听仍是明文回环；TLS 上游仍是独立出站信任边界。不交付本地流量机密性或强身份管理。
- 对失败 HTTP Basic 请求重试质询循环、发出详细认证诊断或记录被拒用户名：拒绝。固定单次 407 与固定 SOCKS5 状态减少回显与预言机表面；不存在成功率限制或账户锁定。
- 把认证视为出站节点凭据或独立代理特性：拒绝。入站准入是 full-v2 运行时策略，与已配置出站代理凭据无关；转发 HTTP 消息前移除入站认证，绝不将其替换为上游认证。

## 后果、迁移与回退

不含 `authentication` 及 `authentication: null` 的既有配置行为不变。显式 full-v2 使用者可添加最多 64 个静态凭据对；客户端随后必须在路由前提供匹配的 HTTP Basic 或 SOCKS5 RFC 1929 凭据。检查失败在任何源站/上游连接前拒绝会话，仅对主动选择启用的配置改变客户端可见错误。YAML 中的凭据仍是敏感输入：操作者必须限制文件权限并避免日志或不受信工具。导入 baseline 比较及校验现包含此键。

回退到较旧运行时会移除解析与执行；旧运行时可能拒绝未知 `authentication` 键，而非以开放状态运行它。操作者回退时须在考虑防护减弱后主动移除该键。本次增量不自动迁移、转换凭据或将已启用认证降级为开放模式。能力元数据为加性且可发现；消费者须如以前一样容忍未知能力字段。

这是明文回环 mixed 监听上的有界应用层准入，不是生产加固、形式化侧信道保证、远程访问认证或安全审计。

## 验证与重审

核心解析测试覆盖开放默认值、密码含冒号的合法最大凭据对、脱敏，以及广泛畸形/超额/重复/越界拒绝矩阵且不回显秘密。运行时单元测试覆盖缺失/null 默认、规范 HTTP Basic 接受与拒绝形式、重复与畸形头、规范 Base64 与长度界、恒定时间辅助函数及每个已配置凭据对；`crates/yone-runtime/tests/full_inbound_authentication.rs` 的 SOCKS5 集成测试覆盖经认证与被拒的 HTTP CONNECT/GET、未授权尝试不达上游、方法 `0x02` 选择不降级、错误/空/未知/畸形 SOCKS5 子协商、成功中继，以及缺失或 null 配置的开放兼容。FFI 单元与宿主测试镜像加性能力对象。`import_apply.rs` 套件补充带认证 baseline 漂移及成功导入保留策略覆盖，被拒请求绝不达上游。所有正向流量证据使用测试内配置的本地合成回环对端与明文凭据；不声称真实远端、生产 TLS 客户端、独立互操作、审计、覆盖或变异重跑。最终工作区验证记录于交付报告。
