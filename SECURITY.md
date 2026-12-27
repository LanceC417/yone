# Security Policy

Yone is an early-stage, independently developed Rust network proxy kernel. The latest version baseline is v0.2.0, which expands the limited v0.1.0 loopback verification baseline with independently tested protocol libraries and a bounded, opt-in full-v2 runtime. It is not a production-ready general-purpose proxy. This policy explains how to report a suspected vulnerability and what support to expect; it is not an audit report, a security certification, a warranty, a bug-bounty program, or a service-level agreement.

## Supported versions

| Version | Security support |
| --- | --- |
| v0.2.0 | Best-effort review of reports about the documented, implemented behavior in this release. Any fix is published in a new tag at maintainer discretion; an existing tag is never moved. |
| v0.1.0 | Superseded limited loopback baseline; no separate security-fix commitment. Reports that also affect the latest version are handled under the v0.2.0 entry. |
| Untagged commits, local builds, and candidate, planned, or preview features | Not a supported release version. Reproduce the report on v0.2.0 when possible, or identify the exact commit and explain why the issue matters to the supported release. |

No independent security audit, certification, or formal secure-development attestation has been completed for Yone. Passing local tests, documentation gates, or CI does not establish that the project is free of vulnerabilities or suitable for production use.

## Dependency and vulnerability maintenance

The repository records a local `cargo-audit` 0.23.0 result in [reports/dependency-audit-0.23.0.json](reports/dependency-audit-0.23.0.json): for the recorded lockfile it returned zero vulnerable-package entries with `RUSTSEC-2024-0320` (`serde_yaml`) and `RUSTSEC-2024-0449` (transitive `unsafe-libyaml` 0.2.11) explicitly ignored. Both are archived, deprecated dependency advisories retained as accepted migration debt; ignoring them does not mean they are false positives, harmless, or fixed. Bounded YAML parsing limits resource amplification but is not a memory-safety proof for that dependency. The planned maintenance step is to replace the deprecated YAML parser with a maintained bounded implementation, rerun the compatibility and malformed-input suites, and remove an ignore only after the dependency graph no longer requires it. No date or completed fix is promised.

The CI definition adds an exact-1.88 MSRV job and a pinned `cargo-audit` check of the committed lockfile graph, and Dependabot is configured for weekly Cargo and Actions update pull requests. These configuration entries are not evidence that remote CI ran; dependency update pull requests require review and do not change the lockfile automatically. An advisory outside the accepted archive exceptions must block the audit job and be handled before any release claim; exceptions and migration debt belong in the changelog and this policy.

## Reporting a vulnerability

Do not open a public issue containing exploit details, credentials, real node subscriptions, private keys, customer data, or unredacted logs. If a secret is exposed, treat it as compromised and rotate it with its issuer; deleting a message is not enough.

1. If GitHub shows **Report a vulnerability** under this repository's Security tab, use that private vulnerability-reporting flow.
2. If that flow is unavailable, contact the project owner or an existing maintainer through an existing private channel or a public request containing no incident details, and ask for a private security channel. No security email address or PGP key is currently published; do not guess an address or publish exploit details while requesting a channel.

A useful report includes:

- the affected tag or commit, operating system, architecture, and Rust version;
- a minimal configuration using synthetic values only, plus the affected protocol and path;
- reproduction steps or a small proof of concept, the observed result, and the security impact;
- whether the issue is already public or shared elsewhere, and any planned disclosure date;
- an optional suggested fix or mitigation.

Please redact secrets, personal data, private hostnames, and real subscription URLs before sending logs or evidence.

## Scope and safe testing

In scope for the v0.2.0 supported surface: memory-safety or undefined-behavior issues at the Rust or C ABI boundary; handle-ownership or lifetime violations under the documented contract; remotely reachable panics, hangs, or resource exhaustion in supported parsing, loopback handling, or the documented full-v2 protocol paths; a rule or routing bypass that escapes the documented `DIRECT`/`REJECT` behavior; a bypass of the documented loopback binding restriction; and unintended disclosure of secrets through a supported interface. Protocol libraries and the opt-in runtime are distinct products; evidence for one does not establish upstream interoperability or production hardening for the other. Untagged main-branch work adds bounded opt-in runtime DNS, flat automatic health groups and explicit offline legacy migration as unreleased candidate behavior, not a supported release or a higher version guarantee; a report against it must identify the exact revision and relevance as described under Supported versions.

Out of scope as security findings against the released v0.2.0 baseline by themselves: capabilities absent from that release (including DNS integration, UDP or TUN operation, automatic selection or failover, a GUI, and system services); unsupported protocol modes or configurations; unsupported SOCKS5 no-authentication operation on the documented loopback-only path; tests against systems or accounts you do not own or have explicit permission to test; and vulnerabilities in separate host applications, adapters, or third-party services. Report those to their respective owners. The bounded unreleased candidates do not silently promote those features into the release support surface.

Use synthetic credentials and local loopback peers in any proof of concept. Do not access, disrupt, or exfiltrate data from systems you do not own or lack permission to test.

## Handling and disclosure

Maintainers review reports on a best-effort basis. There is no guaranteed acknowledgment time, remediation deadline, or bounty, and this policy does not create a legal safe harbor, waiver, payment obligation, or warranty. If a report is accepted, maintainers will coordinate validation, mitigation, release notes, and disclosure with the reporter when practical. Please allow a reasonable private period for a fix and a new tagged release before publishing details; existing tags are left unchanged so users can tell which version is affected.
