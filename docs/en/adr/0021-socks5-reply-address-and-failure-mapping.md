English | [简体中文](../../zh-CN/adr/0021-socks5-reply-address-and-failure-mapping.md)

# ADR-0021: SOCKS5 reply bound address and failure mapping

- Status: Rejected — the current proposal is rejected as a whole (project-owner decision, 2026-12-23); existing SOCKS5 replies and failure mapping remain unchanged.
- Date: 2026-12-22
- Affected contracts: RFC 1928 §4–§6 SOCKS5 CONNECT wire replies; host interoperability; possible future extension of explicit environment observations; QF-04, QF-08, QF-09.

## Current disposition (2026-12-23)

- **Decision:** Reject the current proposal as a whole. The current SOCKS5 success replies and failure mapping remain unchanged. This closes the present proposal, not the possibility of a future new ADR with an explicit environment-observation design and independent raw-client evidence.
- **Implementation check:** The SOCKS5 inbound still uses the fixed reply prefix `socks_reply(code) = [5, code, 0, 1, 0, 0, 0, 0, 0, 0]`. A successful reply does not report a real local bound endpoint, and the proposed fine-grained network, host, refusal and malformed-address mapping is not implemented. Read-side reply validation for outbound proxies is a separate path and does not change inbound replies.
- **Consequences:** Existing SOCKS5 peers observe the same reply bytes and callers must not depend on a populated `BND.ADDR`/`BND.PORT`. The rejected proposal changes released v0.1 server behavior and lacks independent implementation evidence; it is not adopted now. Any future remapping must not expand into UDP ASSOCIATE, BIND or inbound authentication.


## Context and constraints

RFC 1928 §4 reserves RSV as X'00'. Current runtime code rejects a nonzero RSV with reply X'01' (general SOCKS server failure) before policy evaluation, DNS resolution or dialing; this is a conformance fix covered by regression tests, not by the reply changes proposed here. Section 6 also describes the success reply's BND.ADDR and BND.PORT as the address and port bound by the server for the connection, and defines distinct failure codes for network unreachable (X'03'), host unreachable (X'04'), connection refused (X'05'), TTL expired (X'06') and other cases.

The current prefix is `socks_reply(code) = [5, code, 0, 1, 0, 0, 0, 0, 0, 0]`. Every success therefore reports ATYP IPv4 with unspecified-zero address and port, not an observed local endpoint of the outbound stream. Every direct-dial failure, including resolution failure, timeout and connection refusal, becomes X'05'. Unsupported command X'07' and unknown address type X'08' are already distinct. A rule REJECT returns X'02' and an UnsupportedTarget decision currently also uses X'02'. Some clients ignore BND for CONNECT and treat all failures generically, so changing reply bytes is host-visible and needs review rather than an unannounced conformance rewrite.

The change must not add authentication, UDP ASSOCIATE, BIND, remote outbound protocols, a new dependency or a C ABI v1 symbol/envelope change. Any new observation capability must remain explicit in `RuntimeEnv`; production code must not probe Tokio sockets directly or make testkit a production dependency. No proposal here authorizes changing existing integer status values, C ABI error codes or configuration semantics.

## Decision (proposed, not implemented)

1. Keep the reserved-byte and unsupported-command/address-type pre-dial rejections. For a successful CONNECT, report the outbound stream's actual locally bound address family, address and port in network byte order: ATYP X'01' with four IPv4 octets or X'04' with sixteen IPv6 octets. A host's IPv4/IPv6 loopback client must be able to parse the reply without assuming unspecified zero. The environment must expose a narrowly scoped observation of the established direct stream's local endpoint; stream adapters that cannot observe it must report that explicitly instead of fabricating a plausible address. The preferred shape is a separate proposed environment capability reviewed before landing, not an implicit default returning zeros that silently recreates the old reply.
2. Classify dial failure before encoding the wire reply. A definitive connection-refused result maps to X'05'; definitive network-unreachable and host-unreachable results map to X'03' and X'04'; resolution failure with no usable destination maps to X'04' without disclosing resolver details; a local dial deadline maps to X'01' general failure rather than claiming a remote TTL expired (X'06'); policy rejection stays X'02'; an unsupported command stays X'07'; an unknown ATYP stays X'08'. Malformed address bytes for a supported ATYP, such as an empty or invalid UTF-8 domain, should be reviewed for X'01' rather than conflated with an unsupported ATYP. The classification must come from an explicit environment/transport result, not string matching or unstable OS errno guesses.
3. Keep this document Proposed until the project owner accepts the host-visible change, the observation/failure-classification environment contract is approved, and an independent raw SOCKS5 client matrix covers each reply, byte count and absence of upstream traffic on failures. No success BND or failure-classification code change is included in this repair round.

## Alternatives and trade-offs

Keeping the existing zero bound endpoint and single X'05' failure maximizes compatibility with clients that ignore these fields and requires no environment API work, but gives misleading diagnostics and hides network-versus-refused failures. Returning the requested destination address in BND fields is cheap but wrong: for CONNECT the bound endpoint belongs to the proxy's outgoing socket, not the target. Mapping every timeout to X'06' misreports a local handshake deadline as an IP TTL result. Adding raw socket access to production code would bypass injected environments and test determinism; making every adapter implement a breaking required method would enlarge compatibility risk, so a separate capability or explicitly handled adapter extension needs its own review.

## Consequences, migration, and rollback

If accepted, SOCKS5 clients observe real local endpoint bytes and more specific failure codes; clients that parse only REP and ignore BND bytes need no change, while byte-exact fixtures and error-code-specific clients do. No stored configuration or ABI version migrates. Rollback restores the unspecified-zero success reply and generic-X'05' dial failures and reverts any environment capability; doing so must be recorded as a deliberate compatibility rollback. This proposal alone adds no runtime behavior.

## Verification and review

Required before acceptance: deterministic `TestEnv` cases for IPv4 and IPv6 endpoint observation, every policy/dial classification and malformed input, proving zero DNS, zero dial and zero upstream payload bytes for rejected cases; a real loopback `TokioEnv` case using an independent raw peer that compares BND.ADDR/BND.PORT with the origin-observed proxy-side local endpoint; timeout classification with the manual clock; and preservation of existing CONNECT half-close, initial-payload, cancellation and byte-accounting tests. Reopen review if a host adapter cannot expose local endpoints, if an OS reports ambiguous dial failures, or if independent clients reject non-zero BND fields. These bounded checks would not prove every SOCKS5 client or network error.
