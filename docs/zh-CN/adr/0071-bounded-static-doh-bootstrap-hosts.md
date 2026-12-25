[English](../../en/adr/0071-bounded-static-doh-bootstrap-hosts.md) | 简体中文

# ADR-0071：显式 full-v2 DoH 主机名的有界静态引导映射

- 状态：接受（有限）——仅显式 `full-v2` 的 DoH 端点主机名可使用显式静态 IP 映射。它只修订 [ADR-0032](0032-runtime-dns-integration.md) 仅数字 IP DoH 端点的限制，以及 [ADR-0070](0070-bounded-dot-server-name-identity.md) 的 DoT 域名身份收窄。
- 日期：2026-12-25
- 影响的契约：新的可选 `dns.bootstrap-hosts` YAML 映射、核心配置解析与脱敏诊断、运行时 DNS 构造器及传输对端选择、加性描述性 FFI `core.capabilities` 元数据，以及既有 `yone-dns` DoH 解析器。不新增 FFI 方法、CLI 子命令、本地控制动作、C ABI 符号、信任根修改或依赖。
- 有限更新（2026-12-25）：[ADR-0090](0090-bounded-named-dot-static-bootstrap.md) 为 `dns.nameserver`、`dns.fallback` 与 `dns.nameserver-policy` 中的命名 `tls://` DoT 端点复用不变的既有可选静态表，按规范 URI 主机名查找且要求恰好一个映射 IPv4/IPv6 地址；运行时将此类端点重写为携带显式或 URI 主机 DNS `server_name` 的数字 TLS 对端。DoH 仍使用全部映射地址，并在全部 DoH 列表中对每主机名约定一个有效端口（默认 443）；DoT 使用各端点 URI 端口（默认 853）。数字 DoT 对端保持不变并忽略映射。既有描述性 `full_v2.dns.bootstrap-hosts` 元数据字符串原地更新，不新增键、动作或模式字段。原仅 DoH 规则作为该有界决策的历史保留。

## 背景与约束

`yone-dns` 已提供 `DnsConfigBuilder::bootstrap_host(host, SocketAddr)`，可为 DoH 端点的 DNS 主机名使用显式映射对端，同时仍以该主机名作为 TLS 证书身份与 HTTP `Host`。没有映射时它不能直接拨号主机名端点。运行时此前仅接受 URL 主机已是 IP 字面量的 DoH，所以操作者无法将 DoH 端点命名在已知地址上。

引导机制不能变成环境名称解析。DoH 端点的 host 部分在发送任何加密 DNS 查询前就需要已知 socket 对端。查询宿主系统解析器、递归查询已配置 DNS 名称服务器、默认名称服务器列表或未配置的映射会增加第二条查找路径和潜在循环。ADR-0070 另行允许数字 DoT 对端使用 DNS 身份，并不把 DoT 端点主机名映射到地址。

## 决定

仅显式 `full-v2` 在 `dns` 内新增可选键 `bootstrap-hosts`。省略或 `null` 映射为空表。否则必须是至多 32 个主机条目的映射。每个键必须为可规范化的 ASCII DNS 主机名：1 至 253 个 ASCII 字节，以点分标签组成，每标签 1 至 63 个 ASCII 字母、数字或连字符且首尾不为连字符、无空标签，最后标签至少含一个 ASCII 字母；不允许通配符、下划线、百分号编码、尾随点、端口或 IP 字面量。键规范化为小写；仅 ASCII 大小写不同的重复键被拒绝。

每个值为单个字符串 IP 字面量，或由 1 至 8 个字符串 IP 字面量组成的非空列表。接受 IPv4 与 IPv6 字面量；含端口、主机名或其他类型的值被拒绝。地址仅通过拒绝保证去重：同一主机的重复地址无效。核心以固定 `INVALID_DNS_CONFIG` 诊断拒绝畸形条目，不回显所给名称、地址或值。类型、界限、重复名称与重复地址均会被校验并保留，即使 `dns.enable` 为 false。未知同级键仍不支持。

运行时构造 DNS 时，该映射仅为 URL 主机为 DNS 名称的 DoH 名称服务器提供 socket 对端。跨主 `dns.nameserver`、`dns.fallback` 与 `dns.nameserver-policy` 使用的 URL 主机名只能有一个有效端口，未写时默认 `443`。已映射主机名用于冲突的有效端口时以固定 `INVALID_DNS_CONFIG` 拒绝；运行时不猜测，也不创建多条引导记录。未映射的 DoH 主机名以固定 `INVALID_DNS_CONFIG` 拒绝，而不是查找。未被 DoH 端点使用的映射不会传给解析器。解析器为每个已用主机名接收 `<映射 IP>:<有效 URL 端口>` 对端。

DoH URL 主机名仍为 TLS 服务器身份与 HTTP `Host`；既有严格证书验证与信任根不变。映射只提供 socket 地址，不放松校验、不添加信任锚、不改变 ALPN、不重写请求、不跟随重定向，也不发起额外 DNS 查找。DoT `server_name` 保持 ADR-0070 的数字对端模型，绝不使用 `dns.bootstrap-hosts`。配置在发布前校验；被拒重载或导入保留先前代际。成功重载、重启与应用导入从新快照重建解析器。不改变运行时重试、解析器缓存或回退算法。

FFI `core.capabilities` 仅新增描述性 `full_v2.dns.bootstrap-hosts` 元数据对象，说明键、界限、规范化、仅字面量地址、有效端口唯一性、作用范围、身份与非引导限制，并更新 DNS 限制说明。不新增动作或参数形状，也不新增 CLI 或本地控制动作。不新增依赖：运行时把经校验的表映射到既有 `yone-dns` 构造器。

## 备选方案与权衡

- 让宿主系统或已配置名称服务器解析 DoH 端点：方便，但增加第二解析路径、循环依赖与策略绕过。拒绝。
- 实现完整引导解析器、DoT 对端域名解析或动态发现：范围更宽且增加网络状态，超出本有界增量。只接受静态字面量对端。
- 接受任意主机名、URL userinfo、值中的端口、通配映射或重复项：扩大歧义与输入面。拒绝，采用严格 ASCII LDH 键与仅字面量唯一地址。
- 复用 DoT `server_name` 或 hosts 覆盖来选择 DoH 对端：混淆 TLS 身份、DNS 应答与传输引导。保持分离。
- 仅增加嵌入方构造器 API 而不接 YAML：避免模式扩展，却阻断正常经校验配置路径。静态表足够小，可在核心校验；既有注入传输仍为仅嵌入方的测试控制。

## 后果、迁移与回滚

既有使用数字 IP DoH 端点的显式 full-v2 配置保持不变，不需映射。此前因 DoH URL 写出主机名而失败的配置，现在仅当每个已用主机名有显式映射且有效端口一致时才能启动。没有自动迁移或环境回退。`bootstrap-hosts` 不提供系统 DNS、隐式解析器引导、默认名称服务器引导、DoT 主机名对端解析、`respect-rules`、回退或缓存种子。操作者仍须选择可达地址和正确 TLS 名称；既有 DoH 传输在建立 TLS 时按顺序尝试映射地址，若均未连接则报告最后连接错误；这不是可达性、健康检查或每个地址成功故障转移的保证。

回滚则将代码与文档还原为先前拒绝 DoH 主机名端点的行为。本增量不改变持久状态、C ABI、已发布标签或外部服务。旧 ADR 关于仅数字 IP DoH 端点的陈述保留为限定于当时决策的历史，通过指向本 ADR 的有限更新加以限定；其他 DNS 范围、TLS 与旧版边界均保持。

## 验证与审阅

`crates/yone-core/tests/full_v2_dns.rs` 新增两个聚焦核心测试（本增量该文件共 16 个），覆盖缺省/空映射、规范化、字符串与列表字面量、IPv4/IPv6 界限、`enable: false` 时保留及不回显的 `INVALID_DNS_CONFIG` 拒绝矩阵。`crates/yone-runtime/src/full/dns.rs` 内联运行时构造器测试新增一例（该过滤套件共 9 个），验证映射 SocketAddr、有效端口及缺失映射或同主机冲突有效端口拒绝。既有 `runtime_dns.rs` 拒绝矩阵更新为把 DoH 主机名映射失败归为 `INVALID_DNS_CONFIG`；其 30 个测试函数未增加，也不是正向加密运行时往返。

`crates/yone-dns/tests/encrypted.rs` 新增两个真实合成回环加密 DoH 测试（本增量该文件共 8 个）：HTTP/2 ALPN 与 HTTP/1.1 分别使用主机名 URI（HTTPS 方案、主机 `localhost`、URI 路径 `/dns-query`）、显式 `bootstrap_host("localhost", addr)` 和仅测试 CA。验证映射对端、经加密 DoH 成功解析 A 与 AAAA、缓存命中且无额外上游交换。FFI 能力单测与 `host_full_v2` 快照仅确认加性描述元数据。所有证据均为显式测试 CA 信任的本地合成回环；不是公共 WebPKI 正向证据、真实远端解析器、生产 DNS 防泄漏或独立互操作证明。冻结的覆盖率、变异冒烟与依赖审计报告未重跑或改写。本增量的完整工作区验收记录在轮次报告中；不声明生产就绪或 Q0 退出。