[English](../../en/adr/0090-bounded-named-dot-static-bootstrap.md) | 简体中文

# ADR-0090：命名 DoT 名称服务器的有界静态单地址引导

- 状态：接受（有限）
- 日期：2026-12-25
- 受影响契约：显式 `full-v2` DNS 配置在 `dns.nameserver`、`dns.fallback` 与 `dns.nameserver-policy` 中为命名 `tls://` DoT 端点复用既有可选静态 `dns.bootstrap-hosts` 表。`yone-runtime` 仅将已校验的命名 DoT URI 重写为既有的数字对端 TLS 形式并附带显式 DNS `server_name`；`yone-core` 保留其规范命名 DoT URI 形状与映射界限。既有描述性 `full_v2.dns.bootstrap-hosts` FFI 元数据字符串原地更新。不新增 YAML 键、FFI 动作或模式字段、控制路由、CLI 命令、依赖、协议特性或 C ABI 符号。
- 有限更新：补充 [ADR-0070](0070-bounded-dot-server-name-identity.md) 并扩展 [ADR-0071](0071-bounded-static-doh-bootstrap-hosts.md) 的静态引导契约。不改变 DoH 引导行为、数字 DoT 对端、严格 TLS 验证或信任锚。

## 背景与约束

此前 `dns.bootstrap-hosts` 只为显式映射的 DoH 主机名提供 socket 对端。DoT 端点可以用 `server_name` 命名其证书身份，但连接对端仍须为数字 IP 字面量。若运维方在没有可用系统解析器时需要为 DoT 主机名拨号固定 IP，便无法显式配置连接对端。隐式复用操作系统解析器会破坏运行时故障关闭的 DNS 边界。既有静态表已具备严格 ASCII LDH 主机名、忽略大小写唯一键与 IP 字面量校验，因此本增量将其复用于命名 DoT，并以更严格的单地址规则约束，而不引入另一张表或新的解析器引导机制。

## 决策

启用 `dns.enable: true` 的显式 `full-v2` DNS 配置可在 `dns.nameserver`、`dns.fallback` 或 `dns.nameserver-policy` 中使用命名 `tls://` 端点。既有可选 `dns.bootstrap-hosts` 映射保持不变：省略或 YAML `null` 为空；否则将至多 32 个规范小写 ASCII LDH 主机名映射到一个 IP 字面量或由 1 至 8 个唯一 IP 字面量组成的序列。其键和值验证、规范化及固定不回显错误仍属 ADR-0071。本用途不放宽映射语法或界限。

命名 DoT 端点使用内核解析器既有的规范 URI 形状：`tls://<ASCII LDH 主机名>[:端口]`，端口默认 853，主机名规范化为小写。最多接受一个 `?server_name=<ASCII LDH DNS 主机名>` 查询；身份规范化为小写，且必须是 DNS 主机名而非 IP 字面量。其他查询参数、路径、凭据、片段、数字简写主机、下划线、通配符、尾随点与零端口由既有内核验证拒绝为不支持的 DoT 形式。本增量不新增 URI 语法。

运行时先尝试既有数字对端 `NameServer::parse` 路径。带或不带显式 DNS `server_name` 的数字 DoT 端点保持不变，且绝不查询引导映射，即使某映射键等于其 `server_name`。只有解析器无法作为数字对端接受的命名 DoT URI 才进入重写。运行时按规范 URI 主机名查找映射，而非按显式 `server_name` 身份或待解析的 DNS 名查找。映射缺失时，准备阶段原子失败，返回 `INVALID_DNS_CONFIG` 及固定消息 `DoT nameserver hostnames require an explicit single-address dns.bootstrap-hosts mapping; system resolution and implicit bootstrap are unsupported`。若映射主机的地址数不是恰好一个，准备阶段原子失败，返回 `INVALID_DNS_CONFIG` 及 `DoT nameserver hostnames require exactly one mapped IP address in dns.bootstrap-hosts`。错误不回显配置主机或地址。畸形或不支持的 URI 形式不会被修复，保留既有通用 `UNSUPPORTED_DNS_FEATURE` 诊断。

对于获准的命名 DoT 端点，单个映射的 IPv4 或 IPv6 地址与端点有效端口组成数字 `SocketAddr`；IPv6 在重写 URI 中加方括号。传给解析器的重写数字对端 DoT URI 为 `tls://<映射 IP>:<有效端口>?server_name=<有效身份>`，其中有效身份是显式 `server_name`（若存在），否则为 URI 主机名；二者均为小写规范 DNS 名。因此解析器按该 DNS 名执行既有严格证书身份与 SNI 校验，同时只连接映射的 IP 与端口。证书验证、配置的信任锚、ALPN、传输超时、重试与缓存策略均不变。映射项只提供 socket 对端：不关闭验证、不在显式 `server_name` 存在时替换证书名，也不触发任何环境 DNS 查询。

命名 DoT 端点可在不同端口上使用同一映射主机名，因为每个端点自带有效端口，且 DoT 端口不注册到 DoH 的逐主机端口表。DoH 行为不变：已映射 DoH 主机名仍使用全部映射地址，且在全部 DoH 列表中对同一主机名须约定一个有效端口，默认 443。多地址映射对 DoH 仍合法，但该主机名用作命名 DoT 对端时被拒绝。未使用映射绝不传给解析器传输层；只有 DoH 引导注册到达该层，命名 DoT 端点在解析器构建前已是数字形式。不新增系统 DNS、`default-nameserver` 引导、隐式引导、`respect-rules` 路由或新解析器能力。

`full_v2.dns.bootstrap-hosts` 下既有描述性 FFI 元数据原地更新以说明更广范围：三个 DNS 服务器列表中的 DoH URL 与命名 `tls://` DoT 端点；DoH 每主机名一端口/默认 443，而命名 DoT 按端点 URI 端口/默认 853 的有效端口规则；DoH URL 主机作为证书身份与 HTTP Host，而命名 DoT URI 主机或显式 `server_name` 作为 TLS 身份与 SNI；命名 DoT 要求单个映射 IP；数字 DoT 对端不变且忽略以 `server_name` 为键的映射；以及更新后的限制说明。其键、形状、动作、请求模式与既有界限元数据不变。内核公开 Rust 类型、字段与常量不变；本增量仅涉及运行时映射与描述性元数据。

## 备选与权衡

新增独立 DoT 引导表被否决，因为会重复严格主机名与 IP 校验，并为同一静态映射意图制造两份重叠事实来源。命名 DoT 从多个映射地址中选一个被否决，因为会引入有界解析器契约中不存在的选择与故障转移策略；DoH 可使用全部地址，但命名 DoT 要求无歧义的单对端。按显式 `server_name` 查找映射被否决，因为 `server_name` 选择证书身份而非网络目的，且数字对端必须不变。未显式映射即接受普通 UDP/TCP/TLS 主机名被否决，因为需要系统或隐式 DNS 引导。让解析器自行解析命名 DoT 主机名也因同一故障关闭原因被否决。通用解析器引导、轮换或健康检查 DoT 地址列表、自动 DoT 故障转移与命名 DoT 的公共 WebPKI 证据仍不在本有界切片内。

## 后果、迁移与回滚

既有配置不受影响：数字 DoT 对端与全部 DoH 映射保持先前行为，映射模式未变。运维方现可为命名 DoT 端点提供固定单个静态 IP 作为 IPv4 或 IPv6 对端，同时保留独立 DNS 证书身份，默认取 URI 主机名。代价是此类端点不能使用多地址映射或隐式解析；缺失或多地址映射在发布任何运行或重载前失败。删除命名 DoT 端点或相关映射即可恢复先前配置，无需持久状态迁移。快照与错误不回显映射值。证据为合成注入传输与内核/运行时映射证据，不是真实远端 DoT 握手、公共 WebPKI、生产解析器故障转移或安全审计。

## 验证与复核

`crates/yone-core/tests/full_v2_dns.rs` 现共十七个通过测试。新增 `named_dot_endpoints_canonicalize_host_identity_and_port_for_bootstrap_mapping` 覆盖规范小写主机与身份、nameserver/fallback/policy 列表的默认与显式端口、数字 DoT 保留，以及按 URI 主机而非身份查找映射。既有畸形 DoT 测试增加坏主机、前导连字符主机、零端口与坏 `server_name` 情形。本增量不改变内核生产解析行为，仅更新说明注释。

`crates/yone-runtime/src/full/dns.rs` 的两项新内联测试使 `full::dns::tests` 由九个增至十一个通过测试（库测试共六十一个）。`explicit_named_dot_bootstrap_hosts_rewrite_only_the_numeric_peer_and_preserve_tls_identity` 检查解析器配置的 nameserver 与引导注册，覆盖 IPv4、IPv6、默认与显式端口、显式与默认身份、数字保留、fallback 与 policy 映射以及 DoH 注册隔离。`named_dot_bootstrap_requires_exactly_one_mapped_ip_and_keeps_malformed_forms_unsupported` 检查精确的缺失与多地址诊断、按 URI 主机查找、单 IPv6 方括号重写与不变的不支持畸形形式。`crates/yone-runtime/tests/runtime_dns.rs` 扩展现有三十项套件：不支持矩阵对未映射 DoT 主机名预期 `INVALID_DNS_CONFIG` 并增加多地址映射拒绝；`injected_transport_is_used_after_yaml_mapping_for_all_builtin_endpoint_kinds` 使用合成注入 DNS 传输观察四条新增 policy 用例：默认端口命名 DoT、另一端口命名 DoT、经 URI 主机映射的显式身份，以及带以身份命名映射键的数字 DoT 对端。注入传输只记录解析后服务器键；实际证书验证仍为既有解析器传输契约，此处不新增握手测试。FFI 库十项测试与 `host_full_v2` 四项测试随更新后的描述性元数据通过。

在最终文档状态上，完整串行离线验收通过 `cargo fmt --all -- --check`、`bash scripts/check-docs.sh`、`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`、`cargo test --offline --locked --workspace --no-fail-fast` 与 `git diff --check`。工作区测试日志记录 107 条测试结果行、806 个通过、0 失败、0 忽略与 0 个 measured。文档门禁配对 103 份双语文档、206 个显式语言切换、每对 828 个稳定 ID、1,679 个本地链接与 1,290 条仓库路径，并检查 48 条根文件引用、1,508 个标题、1,194 个表格行、20 个 Mermaid 图、30 个公开文本文件及其他结构项。这些只是结构检查，不证明翻译语义。历史覆盖率、变异冒烟与依赖审计报告未重跑或改写。

English: [English](../../en/adr/0090-bounded-named-dot-static-bootstrap.md) | [简体中文](../../zh-CN/adr/0090-bounded-named-dot-static-bootstrap.md)

- 有限更新（2026-12-26）：[ADR-0092](0092-bounded-base64-health-post-request-bodies.md) 为显式 full-v2 扁平自动组新增可选且与普通正文互斥的 `health-check.request-body-base64`，解析时一次解码为 1 至 1024 字节的规范带填充标准 Base64，仅允许搭配精确 POST。配置后只改变 POST 请求实体及按解码字节数计算的 `Content-Length`，在响应处理前一次写入原始字节；省略或 `null` 保留所有旧请求字节，状态、标头、响应断言、方法、计时、阈值、滞回、lazy 校验、信任、选择、脱敏、原始失败记账及不重试行为均不变。无 FFI 元数据/动作/模式、路由、CLI、依赖、协议或 C ABI 变更；仅合成证据。
