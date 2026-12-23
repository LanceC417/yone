[English](../../en/adr/0019-explicit-unicode-idna-and-a-label-boundary.md) | 简体中文

# ADR-0019：显式化 Unicode、IDNA 与 A-label 边界

- 状态：提议
- 日期：2026-12-22
- 影响的基线条款或需求编号：配置兼容（§2 主机规范化、域规则与国际化名称）、路由输入校验及互通声明。本提案尚未接受，不增加任何 IDNA 能力。

## 背景与约束

Yone 基于 ASCII 域文本或 IP 字面量路由；它既不解析 DNS，也不实现 IDNA。当前刻画显示出清晰但仅部分成文的边界。目的主机会先修剪，并可能按 IP 字面量解析；余下的域路径在按 ASCII 转小写、去掉一个末尾根点后，只接受 ASCII 字母、数字、`-`、`_` 与 `.`。原始 Unicode 名称如 `bücher.example`、`café.example` 或 `例え.example`、Unicode 形似点与全角 ASCII 字母均返回 `INVALID_HOST`。名称中的全角字母或 Unicode 空格不会被规范化成 ASCII 对应物。direct 模式执行同一主机规范化，也拒绝它们。

相反，`XN--BCHER-KVA.Example.` 这类 ASCII A-label 会被接受，经 ASCII 转小写并去根点得到 `xn--bcher-kva.example`。它不会被解码为 Unicode 拼写。通用域语法是唯一检查：像 `xn--.example` 这样载荷看似为空的 A-label 形状字符串，以及包含下划线的 `_dmarc.example`，都作为普通 ASCII 域文本通过。这种宽容是既有主机语法，不是认定这些字符串是有效注册 DNS 名或有效 IDNA 标签。同样，`DOMAIN`/`DOMAIN-SUFFIX` 的规则值拒绝原始 Unicode，却接受 ASCII A-label 拼写。`DOMAIN-KEYWORD` 目前接受原始 Unicode 拼写，而规范化原始主机不可能包含它，因此永远无法命中它表面想匹配的名称。

若没有显式决定，被接受的 ASCII 域可能被误当作 IDNA 支持承诺；而标点剥离或区域相关大小写折叠也可能日后以看似无害的规范化名义加入。两者都会改变路由等价关系。IDNA 各 profile 在映射表、Unicode 版本、点变体与 deviation 处理上互不相同；这不是可以在主机规范化器里自行发明的实现细节。

## 决定

以下边界供所有者重审，尚不是更大范围已接受或实施的策略。

1. 把仅 ASCII 的目的主机与域规则匹配定为显式契约，而非字符检查的偶然结果。在现有首尾空白修剪后，主机路径上的原始 Unicode 拼写返回 `INVALID_HOST`；`DOMAIN`/`DOMAIN-SUFFIX` 规则值为原始 Unicode 时返回带规则序号的 `INVALID_RULE`。不做尽力而为的映射、NFKC/NFKD 规范化、依赖区域设置的大小写折叠或 Unicode 到 ASCII 的音译。IP 字面量规范化仍单独处理。
2. 可寻址的国际化名称按调用方提供的 A-label 对待。ASCII A-label 拼写由普通 ASCII 域语法接受，只按 ASCII 规则转小写，并保持不透明。Yone 不解码 punycode、不校验 A-label 载荷、不执行 IDNA 标签长度规则、不把 Unicode 与 A-label 拼写视为等价，也不查询 DNS。因此在此边界下 `xn--.example` 和 `_dmarc.example` 仍是语法接受的 ASCII 文本；声称某 A-label 可注册或代表某 Unicode 字符串需要外部 IDNA 校验器，不属于 Yone 的保证。
3. 不得把原始 Unicode 关键词拼写接受为失效规则。与 ADR-0018 结合时它被关键词字母表拒绝。若所有者采纳本边界而不采纳 ADR-0018，仍提议对非 ASCII 关键词字节给出同样失败关闭的 `INVALID_RULE` 诊断。冒号等可出现在规范 IP 文本中的 ASCII 标点不受影响。用户若想针对国际化名称，应提供预期的 A-label；若需要关键词，则提供显式 ASCII 关键片段；Yone 不会静默推导该片段。
4. 任何真正 IDN 输入、Unicode 折叠、punycode 编解码或 A-label 校验都需要另行接受的 ADR。该 ADR 必须选定一个 profile（例如严格 IDNA2008 或固定版本的 UTS #46 选项集）、Unicode 表版本、采用映射还是拒绝、依赖与许可影响、错误类别、迁移行为及官方一致性向量。本提案不授权部分 IDNA 辅助函数、依赖或自动转换。

## 备选方案与取舍

完整自动 UTS #46 映射能接受更多用户拼写，却引入庞大的映射及 Unicode 版本契约，可能把外观不同的输入等同，而且必须定义每项转换和 deviation。未完成此工作就采用有安全相关的别名变更风险。严格 IDNA2008 行为减少映射歧义，却仍需固定 Unicode 版本、校验规则与依赖，也不等同于通用 A-label 解码。仅为匹配把已接受 A-label 解码为 Unicode，还需规范等价和易混淆策略，而路由输入仍以 ASCII 文本到达。部分尽力映射最缺乏辩护力，因为两个实现可能选择性地分歧。

保持仅 ASCII 更小且失败关闭，但排除粘贴国际化原始名称的用户，并把 A-label 转换负担交给调用方。这是明确的产品代价，不是完整 IDN 支持的证据。接受不透明 A-label 而不校验其载荷维持既有宽容主机语法，避免声称注册有效性；更严格的 A-label 校验器会是另一项破坏性变更。拒绝失效 Unicode 关键词提升配置诚实度，却收窄当前可接受拼写，所以所有者重审须接受该兼容代价，或带着成文迁移计划推迟。

## 后果、迁移与回退

若获接受，原始 Unicode 主机与域规则值的成文行为不变；它成为显式兼容边界，不得被描述为符合 IDNA。混合大小写 ASCII A-label 保持当前规范化结果。影响既有可接受输入的行为变更是拒绝原始 Unicode 关键词（通过 ADR-0018 的字母表或本提案的关键词条款）。已有效使用 ASCII 域或 A-label 的配置不受影响。需要 IDN 规则或目的地的用户，须以独立且经过校验的转换产生预期 A-label，并配置该不透明拼写；不承诺静默转换或自动改写。

本提案没有依赖、Cargo、ABI、线协议或运行时变更。实施前回退即不改代码。若未来接受实施后再回退，恢复接受不可匹配 Unicode 关键词等于明知地重新引入失效规则，必须记录；重引入自动 Unicode 映射需要新决定，不只是代码回退。

## 验证与重审

当前刻画覆盖原始 Unicode 主机、形似点与全角字母、混合大小写 ASCII A-label 规范化、不透明 `xn--` 接受及与原始 Unicode 关键词的对照。这些测试固定当前行为，并未实施本 ADR。未来实现必须保留独立 ASCII 语法 oracle，显式断言从不解码 punycode，并包含差异用例证明 Unicode 与其视觉等价的宽度/大小写折叠拼写不会别名。反例必须区分路由输入上的 `INVALID_HOST` 与配置上的带序号 `INVALID_RULE`，且必须包含 ASCII 冒号关键词仍命中规范 IPv6。若日后提议完整 IDNA，官方一致性向量、版本固定、依赖审查与迁移测试都是额外门禁。

实现落地后必须做变异检查，包括折叠非 ASCII 大小写、对主机做 NFKC 规范化、映射表意句号或全角字母、剥离附加符号、静默解码 A-label 或拿它与 Unicode 关键词校验等价，以及把原始 Unicode 关键词接受为失效规则。每项都必须被杀死。负面审查必须权衡排除原始 IDN 用户、容忍语法上不透明 A-label 与下划线、破坏性拒绝失效 Unicode 关键词，以及没有任何 Unicode 或易混淆保证。任何接受原始 Unicode 路由输入或承诺 IDNA 等价的要求，都是另行提出并接受设计的重审触发条件；在此之前保持仅 ASCII 边界并明示未知。
