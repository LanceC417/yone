[English](../../en/adr/0069-bounded-websocket-handshake-headers.md) | 简体中文

# ADR-0069：VLESS 与 Trojan WebSocket 握手的有界自定义标头

**状态：** 接受（有限）
**日期：** 2026-12-25
**影响的契约：** `yone-transport` 在 `crates/yone-transport/src/websocket.rs` 中的 `WebSocketConfig::with_headers` 与 RFC 6455 客户端升级构造；显式 full-v2 在 `crates/yone-runtime/src/full/upstream.rs` 中的命名上游构造。核心已经解析有界 `ws-opts.headers` 映射。不新增 YAML 键、依赖、C ABI、FFI 动作、控制路由或 CLI 子命令。

## 背景与约束

ADR-0068 让核心已解析的 Trojan WebSocket 承载在强制严格 TLS 内可执行，但有意以 `WEBSOCKET_HEADERS_UNSUPPORTED` 拒绝非空 `ws-opts.headers`；VLESS WebSocket 同样无法发送这些字段。核心已为两个命名协议接受有界映射，静默忽略会误述所请求的握手，而把所有自定义标头视为本质上不安全又会让这一有界形状无法实现。本增量只补齐传输握手与运行时 WebSocket 路径透传已有解析字段的执行缺口。它不是新代理协议、路由特性、TLS 策略、FFI 能力动作或通用 WebSocket 客户端。

## 决策

- 核心保留既有 `ws-opts.headers` 语法：最多 16 个字符串名称到字符串值的映射；名称由 1 至 64 个 ASCII 字母数字或连字符字节组成，值至多 256 字节且不含 ASCII 控制字节，名称忽略 ASCII 大小写必须唯一。核心以 `INVALID_TRANSPORT` 拒绝畸形映射，并在有序映射中原样保存接受的名值。本增量不新增核心解析器或 YAML 字段。
- `yone-transport` 新增 `WebSocketConfig::with_headers`。新配置没有自定义标头，产生的请求字节与以前相同。传入标头会在使用前校验整个集合：至多 16 项；名称由 1 至 64 个 ASCII 字母数字或 `-` 字节组成并忽略 ASCII 大小写唯一；值为 0 至 256 字节，每字节须在 `0x20..=0x7e` 或 `>= 0x80`，因此禁止含 HTAB 的 ASCII 控制字节及 DEL。允许空值、空格（含首尾及内部重复空格）和非 ASCII UTF-8 字节并原样保留，不裁剪、规范化或重新编码。十个受管或逐跳名称及整个 `Sec-WebSocket-` 命名空间忽略 ASCII 大小写保留，禁止自定义。再次调用 `with_headers` 会替换而非扩充前一组。拒绝时返回 `TRANSPORT_WS_INVALID_CUSTOM_HEADERS`，不回显输入。
- 握手在写入前重新校验配置。它发送未改变的固定起始请求：`GET <path> HTTP/1.1`、`Host`、`Upgrade: websocket`、`Connection: Upgrade`、生成的 `Sec-WebSocket-Key` 和 `Sec-WebSocket-Version: 13`。仅在这些字段之后，按传入顺序逐项追加经校验的 `name: value` 与 CRLF，然后终止空行。运行时有序映射按键名升序提供配对，保留原始名称大小写和值字节。保留名称不能覆盖固定的升级、连接、WebSocket、分帧或代理管理字段。严格 RFC 6455 应答校验与客户端帧掩码不变。
- `yone-runtime` 只在既有 VLESS WebSocket 路径（无 TLS 的明文 WS，或显式 TLS 内的 WS）及 Trojan 强制严格 TLS 内的 WSS，将非空已解析标头交给该 API。不启用明文 Trojan。传输构造器拒绝的任何配置都映射到既有有界 `WEBSOCKET_HEADERS_UNSUPPORTED` 失败，发生在建立连接之前，不回显输入且不回退。gRPC/H2、其他不支持传输、WebSocket 扩展和子协议协商仍未实现，不因新增标头而可接受。既有 TCP 路径不变。
- 这些是发给已配置命名上游的握手字段：不是 HTTP 请求正文、目标源站特性、健康探测标头（ADR-0067）、TLS 凭据或身份证明。明文 VLESS WS 上它们和固定升级请求一样在线上可见。在 TLS 内，它们仅在客户端与该上游之间的这段 TLS 会话受保护；TLS 仍终止于上游而非最终目的地。上游可以记录或转发这些字段。值可能携带秘密，调用方必须保护配置与诊断：`yone-transport::WebSocketConfig` 手写 `Debug` 只打印自定义标头名称，值为 `<redacted>`。运行时快照、status/stopped 输出与错误不新增标头值。这不声称每个嵌入应用或上游都能安全处理凭据。
- 路由、DNS、入站认证、自动组、重试/回退行为、帧限制、字节计量和生命周期沿用既有路径。不新增 FFI 方法、能力字段或 C ABI 符号，`core.capabilities.full_v2.outbound_protocols` 保持原形状。FFI 与需认证本地控制仅通过既有的显式 full-v2 YAML 执行路径到达此行为；没有独立标头编辑 API、在线标头修改或任意出站控制。校验不拨号；保留或畸形集合不能绕过 TLS 或变成 DIRECT 动作。

## 备选方案与权衡

继续拒绝所有非空标头映射，会使受支持 WebSocket 传输的 Authorization、Cookie 或追踪字段虽然已有核心语法却无法使用。不经校验把任意 YAML 键当作原始 HTTP 传递被拒，因为 CR/LF 注入、覆盖 host/upgrade、重复大小写变体、超大字段及逐跳或 proxy-authorization 混淆会造成请求走私和策略问题。自动添加凭据、Cookie、压缩或扩展也被拒，因为那将超出声明的静态标头集合。通用逐协议标头脚本设施、gRPC 元数据、服务端 HTTP 升级策略、可配置帧扩展和公共 WebPKI 互操作证据仍是独立较大工作。

## 后果、迁移与回滚

省略 `ws-opts.headers` 或指定 null/空的既有 VLESS/Trojan WebSocket 配置，产生与以前相同的起始请求。此前仅因不支持自定义 WebSocket 标头而失败的非空标头，现在会到达 VLESS WS 与 Trojan WSS 的有界传输和运行时路径；核心或传输规则判为无效的配置继续失败关闭。操作者应预期这些字段会到达命名上游，不得在其中放入 CR/LF 或禁止的受管名称。不存在持久模式或状态迁移。回滚 `with_headers` 调用与运行时映射会恢复旧固定标头请求及 `WEBSOCKET_HEADERS_UNSUPPORTED` 拒绝，无需改动已存配置。回滚或本增量都不降级 TLS。

## 验证与审阅

全工作区门禁之前，以下定向本地检查已通过：`cargo test --offline --locked -p yone-transport --lib websocket::tests` 共 12 个通过测试，含新增 `custom_headers_are_bounded_validated_and_redacted`（边界、保留名及命名空间、忽略大小写重复、控制字节拒绝、合法可见/非 ASCII 字节透传、替换、脱敏与固定错误码）及 `handshake_appends_validated_custom_headers_after_fixed_headers`（经内存双工对端校验精确原始握手）。`cargo test --offline --locked -p yone-runtime --test full_secure_transports` 共 10 个通过测试，新增 `vless_over_wss_trusted_custom_headers_are_exactly_appended_and_redacted`、`trojan_over_wss_trusted_custom_headers_preserve_order_empty_value_and_redaction` 与 `plaintext_vless_ws_custom_headers_are_sent_in_order_without_tls`。这些自包含回环测试检查精确解密后的 TLS 或明文升级字节、包括空值与重复空格的自定义字段顺序、双向回显、协议与字节计数、脱敏的 status/stopped/debug 输出，以及明确为明文且无 TLS 接受证据的 VLESS WS 路径。两个 TLS WSS 用例只使用显式仓库测试 CA 信任及合成对端；明文用例有意对既有受支持 VLESS 形状不使用 TLS。受影响 crate 的定向 clippy 也已以警告为错误通过。这是有界合成证据，不是公共 WebPKI 正向互操作、真实远端代理测试、生产安全或性能证据，也未重跑覆盖、变异或依赖审计。
