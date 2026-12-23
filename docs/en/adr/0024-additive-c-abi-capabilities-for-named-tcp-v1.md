English | [简体中文](../../zh-CN/adr/0024-additive-c-abi-capabilities-for-named-tcp-v1.md)

# ADR-0024: Additive C ABI capability discovery for the named-tcp-v1 candidate

- Status: Accepted — additive capability-discovery and statistics contract for the bounded named routes, including the explicit full-v2 profile (decided 2026-12-23); ABI v1 and the frozen `core.info` reply are unchanged.
- Date: 2026-12-22
- Affected contracts: the additive read-only JSON method `core.capabilities`; the frozen `core.info` reply, ABI v1, envelope and exported C symbols; additive extended `runtime.status` statistics in the candidate runtime. ADR-0023 remains the separate proposed routing and credential contract.

## Current disposition (2026-12-23)

- **Decision:** Accept the additive JSON discovery and accounting contract. ABI v1, its three exported C symbols and the envelope stay compatible. The frozen `core.info` reply remains historical and does not change with package releases: its `version` is the frozen `CORE_INFO_VERSION` (`0.1.0`) and its baseline capability values are unchanged. In contrast, `core.capabilities.version` reports the current `yone_core::VERSION` package version (now `0.2.0`). Hosts must distinguish the stable ABI identity from the release version.
- **Implemented discovery:** The legacy `named-tcp-v1` fields remain as implemented, including conservative `candidate: true` and `accepted: false`; these are wire facts and must be read literally. `core.capabilities` also includes an additive `full_v2` object advertising the opt-in `yone-profile: full-v2` profile: inbounds `["mixed"]`, executable outbound protocol names `http`, `socks5`, `shadowsocks`, `trojan` and `vless`, manual selection by `runtime.groups` and `runtime.select_group`, and atomic reload. It explicitly reports `dns_enabled: false`, `automatic_group_selection: false`, `udp: false` and `tun: false`. These are bounded capability declarations, not a claim that every advertised protocol has runtime loopback interoperability evidence or that every config-model protocol is executable.
- **Accounting and evidence:** The four `proxied`, `named_failed`, `handshake_bytes_up` and `handshake_bytes_down` statistics are additive and zero-omitted; legacy fields, conservation, sanitization and lifecycle serialization remain unchanged. The frozen baseline, capability projection, statistics and redaction are exercised by the FFI tests and C host contracts; local loopback evidence for protected upstreams is bounded as described in ADR-0027. Acceptance does not establish production security readiness, real-remote interoperability, UDP/TUN or DNS integration. The original sections below are historical proposal text.

## Context and constraints

ABI v1 hosts already parse `core.info`. Its accepted reply includes `"named_outbound_execution": false` under `capabilities`, as do the existing golden replies and host checks. That value is part of the frozen baseline projection: changing it in place would break byte-level compatibility even though the FFI module links a candidate runtime that can execute named outbound routes. A silent change would also give old hosts a capability signal they were never built to consume, and would blur a candidate feature with an accepted one.

Hosts nevertheless need a truthful, machine-readable way to distinguish a legacy library from a candidate library, discover the exact opt-in and protocols, and interpret new counters without inferring schema from a version string. The underlying routing decision belongs to ADR-0023. This record only exposes additive capability metadata and additive runtime observations through the existing C ABI; it does not redefine routing, authentication, the runtime environment or transport security.

## Decision (proposed)

### 1. Keep ABI v1 and the frozen `core.info` reply unchanged

The only exported C symbols remain those declared in `crates/yone-ffi/include/yone.h`: `yone_invoke_json`, `yone_string_free` and `yone_abi_version`. Their signatures, ownership rules, error envelope and `yone_abi_version() == 1` are unchanged. `yone_string_free` is still called exactly once for every non-NULL reply, including error replies; freeing an arbitrary, copied or already-freed pointer remains invalid.

`core.info` stays byte-for-byte identical to the accepted ABI v1 baseline on legacy and candidate builds. In particular, its baseline capability projection still says `named_outbound_execution: false`. This is deliberately not a live statement that the linked candidate cannot execute named routes. Existing callers and golden-output tests must not be weakened to accommodate the candidate. No live runtime status, configuration, negotiated credential or mutable feature flag is injected into `core.info`.

### 2. Add one read-only discovery method inside the existing envelope

A candidate build exposes `core.capabilities` as a new JSON method dispatched through `yone_invoke_json`; it is not a fourth C symbol. Requests use the existing object envelope with a string `method`. Its `params` member may be omitted or JSON `null`, and both forms return the same logical data. Any explicit params value, including `{}`, an array, a string or an object with unrelated fields, fails with `INVALID_PARAMS` and the fixed, non-reflecting message `core.capabilities takes no params`. Existing envelope validation is unchanged. The method is read-only: it creates no runtime, starts no listener or connection, reads no credential and enables nothing.

The logical success data shape on this candidate is shown below. Member order in this example is illustrative; consumers use named fields, not textual ordering.

```json
{
  "ok": true,
  "data": {
    "name": "yone",
    "version": "0.1.0",
    "abi_version": 1,
    "named_outbound_execution": true,
    "profile": "named-tcp-v1",
    "outbound_protocols": ["http", "socks5"],
    "stats": {
      "extended_fields": ["proxied", "named_failed", "handshake_bytes_up", "handshake_bytes_down"],
      "zero_values_omitted": true
    },
    "activation": {
      "config_key": "s5-outbound",
      "value": "named-tcp-v1",
      "requires_explicit_opt_in": true,
      "default_enabled": false
    },
    "candidate": true,
    "accepted": false
  }
}
```

`named_outbound_execution: true` here means that this linked build implements the candidate capability when a runtime is explicitly configured for it. It does not mean any runtime is enabled, any proxy is reachable, or the feature is accepted. The `activation` object states the only enabling input: top-level `s5-outbound` set to the exact YAML string `named-tcp-v1` in a configuration passed to `runtime.create`. `candidate: true` and `accepted: false` are explicit status markers. A host must not present this method or a successful reply as owner acceptance, and must not infer named support from a version number or from `core.info`. A library that does not implement the method returns its normal error envelope; hosts treat that as absence of this optional discovery method.

### 3. Project the additive runtime statistics without changing legacy snapshots

The candidate runtime adds four fields to its public statistics snapshot: `proxied`, `named_failed`, `handshake_bytes_up` and `handshake_bytes_down`. The FFI continues to report snapshots through the existing `runtime.status` method; it adds no privileged counter endpoint and performs no independent accounting. The runtime remains the single source of truth for all counter increments and for serialization.

| Field | Candidate meaning when non-zero | Zero handling |
| --- | --- | --- |
| `proxied` | Completed sessions successfully relayed through a named upstream, using HTTP CONNECT or SOCKS5. Such a success increments `proxied`, not `direct`. | Omitted. |
| `named_failed` | Terminal failed sessions whose selected route was a named upstream, including dial, handshake, authentication and post-establishment relay failures. It is a diagnostic subset of `failed`, not an extra outcome. | Omitted; `failed` still includes these sessions. |
| `handshake_bytes_up` | Named-route handshake bytes sent on the wire: client HTTP or SOCKS5 negotiation bytes plus runtime-to-upstream CONNECT, authentication and command bytes. Tunnel payload is excluded. | Omitted. |
| `handshake_bytes_down` | Named-route handshake bytes received or written on the wire: upstream HTTP CONNECT response head and SOCKS5 method, authentication and reply frames, plus runtime-to-client success or generic failure replies. HTTP bytes after the CONNECT head are tunnel payload. | Omitted. |

All four fields are additive and zero-valued fields are omitted by the candidate statistics serialization. They can become non-zero only when an explicitly enabled named runtime actually handles a named route, so a legacy runtime never serializes them. Existing fields, including their established zero values where previously serialized, keep their names, types and meaning. In particular a running legacy snapshot keeps exactly its nine baseline fields, and legacy idle, error, summary, explain and lifecycle replies retain their baseline shapes. Configuration of an enabled named runtime still reports its existing summary and policy explanation fields; this change does not add credentials, endpoints or new decision variants there.

For an enabled runtime, `proxied` participates in terminal conservation as stated by `crates/yone-runtime/src/lib.rs`: accepted sessions equal `active + direct + proxied + rejected + unsupported + failed + cancelled`. `named_failed` does not appear in that sum because it is already counted in `failed`. Business byte counters `bytes_up` and `bytes_down` exclude handshake bytes; the two handshake counters separately describe named negotiation and generic named failure replies. A failed named authentication attempt therefore can increase `failed`, `named_failed` and handshake byte counters while leaving `proxied`, `bytes_up` and `bytes_down` zero and omitted where applicable. Counters are observations, not authentication proofs, billing records or a security boundary.

Because terminal accounting is asynchronous, a host waiting for a result polls `runtime.status` through the normal lifecycle contract until the expected terminal counters are visible; it must not infer success from a client reply alone or infer a final total from an immediate snapshot. `core.capabilities.stats.extended_fields` names the fields and `zero_values_omitted: true` states the omission rule. Hosts must tolerate absent extended fields and must not require them from a legacy library.

### 4. Keep secrets out of FFI-visible values and diagnostics

Credentials are carried only in the explicitly opted-in configuration and the runtime's real upstream wire exchange. They are not part of `core.info`, `core.capabilities`, runtime summaries, `runtime.explain`, status counters, error replies or the generic failure body. Named configuration validation follows the non-reflecting diagnostics of ADR-0023; missing or malformed credential fields identify only a schema location or field, never the supplied value. An upstream HTTP 407 or RFC 1929 authentication rejection is projected to the same fixed generic gateway failure as other named upstream handshake failures, regardless of whether the submitted password was correct. This record does not make credentials encrypted, zeroized or safe to print at the socket layer: loopback test peers necessarily receive the synthetic values on their wire, and an on-path observer of plain TCP can see them.

## Alternatives and trade-offs

- Changing `core.info.capabilities.named_outbound_execution` to `true` on the candidate would make one existing reply depend on build features and break frozen golden bytes. Keeping the baseline projection intact and adding an explicit discovery method is more verbose for new hosts but preserves old ones exactly.
- Bumping the ABI version or exporting a C capability function would widen the compiled interface for information that is additive JSON metadata. Reusing the existing envelope and three symbols keeps binary and ownership compatibility.
- Letting hosts guess support from a version string, presence of legacy proxy declarations or successful parsing alone would confuse declarations with execution. A structured method with exact profile, protocol, activation and candidate/accepted markers gives hosts a checkable answer without pretending acceptance.
- Always serializing the four new counters, even as zeros, would change the legacy statistics shape and grow old replies. Omission at zero keeps legacy projections byte-compatible; the trade-off is that enabled-mode consumers must treat an absent counter as zero and consult the advertised field list.
- Adding another counter namespace outside the existing statistics snapshot would create a second accounting path and more surface to keep consistent. Extending the runtime snapshot keeps one source of truth and lets FFI remain a projection.

## Consequences, migration and rollback

Legacy configs, hosts, golden replies and lifecycle semantics require no migration. New hosts can probe `core.capabilities` on the existing ABI v1 call path, require the exact candidate profile they were designed for, and treat an error reply as an older library. Capability discovery is advisory and never a substitute for explicit opt-in. Deployment owners decide separately whether the candidate is acceptable; `candidate: true` and `accepted: false` must remain visible until a superseding decision records acceptance.

Rolling back capability discovery removes the additive method and its documentation; `core.info` and ABI v1 do not change. Rolling back runtime named execution or extended counters returns the legacy statistics shape; consumers must already tolerate absent fields, so persisted observations and hosts need no data migration. Removing `s5-outbound` or setting it to null continues to select declaration-only behavior under ADR-0023. No persistent state, wire protocol, dependency, Cargo manifest, lockfile or exported symbol is changed by this proposal.

## Verification and review

The B3 candidate evidence uses synthetic credentials and only operating-system-assigned loopback ports and in-process independent protocol peers; no external network, real proxy, real node or real credential is used. The Rust integration suite in `crates/yone-ffi/tests/s5_named_ffi.rs` calls the real exported functions and checks baseline goldens, both named protocols, authentication failure accounting, malformed configuration redaction and retirement. The independent C11 host in `crates/yone-ffi/tests/c_host/s5_named_contract.c` includes `crates/yone-ffi/include/yone.h`, links the static library, and exercises the exported symbols directly, including request/response bytes, upstream wire observations, lifecycle invalidation and single release per reply. Its runner is `crates/yone-ffi/tests/c_host/run_s5_named.sh`.

The reproducible offline public demonstration is `bash scripts/s5_named_demo.sh` from the repository root on a supported macOS host with the Rust and C toolchains already installed. It builds offline using the locked dependency graph, runs the Rust and C checks, and emits only a sanitized public transcript while retaining detailed evidence outside the repository. At the time of drafting, the dedicated FFI library unit tests reported 6 passed, the three new Rust integration tests passed, and the C11 host reported 202 checks with 0 failures. These counts are draft-time candidate observations, not evidence of acceptance. They do not replace the pre-existing FFI suites or the accepted C strict-contract regression. They also do not establish remote interoperability, TLS-to-upstream protection, UDP or QUIC support, production readiness or project-owner acceptance; those remain separate review and qualification work.
