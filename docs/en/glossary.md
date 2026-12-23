English | [简体中文](../zh-CN/glossary.md)

# Bilingual glossary

This glossary keeps recurring normative terms and stable identifiers consistent across Yone’s English and Simplified Chinese documents. The English technical document remains authoritative; the Chinese column is translation guidance, not an alternate architecture or license. A literal gloss may be rephrased naturally when the surrounding sentence preserves the same strength, uncertainty, and scope.

## Normative keywords

| English | Official Chinese rendering | Requirement |
| --- | --- | --- |
| MUST / MUST NOT / MUST be | 必须 / 不得 | An absolute requirement or prohibition. Do not weaken it to “should”, “usually”, or “建议”. |
| SHOULD / SHOULD NOT | 应当 / 不应 | A recommended course; an exception needs the reason allowed by the surrounding document. Do not present a recommendation as an observed fact. |
| MAY | 可以 | A genuinely permitted option, not a promised feature. |
| Planned / Target / Not implemented | 规划 / 目标 / 未实现 | Distinguishes a design commitment from capability already demonstrated. Never translate these as “available” or “verified”. |

These words retain their normal non-normative sense outside requirement statements. The source document controls whether a sentence is normative.

## Stable terms

| English term | Chinese term | Usage note |
| --- | --- | --- |
| Yone | Yone | Product name; do not translate or abbreviate. |
| kernel | 内核 | The independently developed proxy kernel, not an operating-system kernel unless explicitly stated. |
| host | 宿主 | An application or environment that embeds Yone through a public interface; it is a separate project. |
| client | 客户端 | A user-facing application, distinct from the kernel even when distributed together. |
| data plane / control plane | 数据面 / 控制面 | Forwarding and policy execution versus configuration, supervision, and observable state. |
| inbound / outbound | 入站 / 出站 | Do not translate these as import/export features. |
| protocol / transport | 协议 / 传输 | A wire-level communication contract versus the carrying channel; names such as HTTP, TLS, and QUIC stay unchanged. |
| configuration | 配置 | Parsed settings and their semantics; preserve exact field names in code formatting. |
| subscription | 订阅 | A remote or imported provider of configurations; not a payment or mailing-list subscription in this project. |
| snapshot | 快照 | An immutable compiled view used by traffic; not a filesystem or VM snapshot unless named as such. |
| rule / rule index | 规则 / 规则索引 | Preserve rule indices in diagnostic examples; an index is not a new rule identifier. |
| policy group | 策略组 | A routing selection structure; preserve group identifiers verbatim. |
| DIRECT / REJECT | DIRECT / REJECT | Outbound or policy names; keep uppercase tokens unchanged. |
| TUN | TUN | A system virtual network interface mode; do not replace with a product or library name. |
| DNS / UDP / TCP / TLS | DNS / UDP / TCP / TLS | Protocol names remain unchanged. |
| ABI / FFI | ABI / FFI | Binary interface versus a foreign-function boundary; expand only when first defining the interface. |
| evidence / gate / baseline | 证据 / 门禁 / 基线 | Evidence is recorded support, not proof beyond its declared scope; a gate is an admission check; a baseline is a tracked reference that changes through review. |
| deterministic | 确定性 | Predictable from stated inputs and controls; do not claim randomness, timing, or network independence that the text does not guarantee. |
| platform | 平台 | Preserve specific OS/architecture qualifiers; “supported” requires the stated evidence level. |

## Stable identifiers

API methods, configuration keys, environment variables, commands, file paths, status codes, protocol names, and identifiers such as `ARC-INV-01`, `Y-P01`, `TS-01`, `QF-01`, `CH-01`, and `ADR-0001` are not translated. A range retains both endpoints in translation. If an identifier is absent from a translation, add it alongside the equivalent sentence rather than replacing the canonical token.