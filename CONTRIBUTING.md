English | [简体中文](CONTRIBUTING.zh-CN.md)

# Contributing to Yone

Yone welcomes participation from developers, protocol reviewers, translators, testers, and documentation editors across language communities. Participation is judged by technical quality and respectful collaboration, not by nationality, language, identity, or employer.

## Scope and language

This repository contains the independently developed Rust kernel and its public documentation. Client applications, operating-system integrations, and temporary test hosts are separate projects; do not submit their credentials, user data, or private working notes here. English is authoritative for public normative documents, and Simplified Chinese is the fully maintained official translation. Start with the [bilingual glossary](docs/en/glossary.md) and [documentation governance decision](docs/en/adr/0001-documentation-language-and-boundaries.md).

## Before changing a contract

- Open a focused issue or discussion before a large refactor, new protocol or transport, dependency with security-sensitive code, configuration behavior, or public interface change. Describe the problem, constraints, realistic alternatives, and evidence; do not rely on an unstated private conversation.
- Follow the [architecture baseline](docs/en/architecture.md), [testing standard](docs/en/testing.md), and [Q0 test-foundation blueprint](docs/en/test-foundation.md). These describe both current evidence and planned work; label unimplemented capability as planned, not available.
- Record decisions that change invariants, contracts, gates, or irreversible trade-offs in an architecture decision record under [the ADR process](docs/en/adr/index.md). A prototype is evidence for a proposal, not authorization to skip review.
- Changes to implementation and normative documentation land together. Update both languages in the same change, or use the visible emergency synchronization rule in ADR-0001 for a security-sensitive temporary English-first landing.

## Code and tests

- Use the repository’s Rust toolchain and keep changes scoped. Run `cargo fmt --all -- --check` and `bash scripts/check.sh` from the repository root. The existing suite currently proves only the small v0.1 configuration, rule, FFI, and loopback forwarding slice.
- Add or update tests for behavior changes, including negative and boundary cases where applicable. A passing count is not coverage evidence. For networking, test injection and determinism boundaries follow the testing documents; do not add arbitrary sleeps to hide races.
- Preserve unsafe-code boundaries and audit any new dependency or native interface. FFI changes must keep exported C ABI symbols, error behavior, ownership, and request limits consistent with [the FFI contract](docs/en/ffi.md).
- Hardware, HarmonyOS, or other host evidence is welcome as reproducible results with tool versions, host conditions, exact artifacts, and limitations. It does not replace in-repository automated tests or imply every client supports the same path.

## Documentation and translation

- Edit the English authoritative file under `docs/en/` and its complete Chinese peer at the same relative path under `docs/zh-CN/`. Root `README.md` pairs with `README.zh-CN.md`; this guide pairs with `CONTRIBUTING.zh-CN.md`.
- Run `bash scripts/check-docs.sh`. It verifies crosslinks, language switches, relative links, heading anchors, balanced fences, and parallel structure or identifier inventory. Passing the gate does not prove semantic equivalence or translation quality.
- Translation review preserves normative strength, uncertainty, capability status, security warnings, numbers, and identifiers. Do not turn SHOULD into MUST or planned into implemented. Automated drafting requires human review for security, protocol, licensing, and quality-gate text.
- Describe the project and defined roles impersonally. Do not publish local absolute paths, unreviewed plans, conversation identifiers, personal preferences, or links to private notes. Put sensitive working notes outside the Git worktree; `/.local/` is only a root-level convenience ignore and is not a security boundary.

## Privacy, security, and licensing

- Never submit passwords, tokens, private keys, signing material, real subscriptions or node credentials, customer data, or unredacted logs. If a secret is exposed, treat it as compromised and rotate it through its issuer; deleting a public message is insufficient.
- Report a suspected vulnerability privately as described in [SECURITY.md](SECURITY.md). Do not publish exploit details in a public issue or put secrets in a report; if no private channel is available, request one with only a non-sensitive description. No security contact email has been published yet.
- Submit only original work or material with compatible terms and clear attribution. Compatibility research uses public specifications, behavior, tests, and design notes; do not copy GPL or other restricted source into this repository or its build without an accepted licensing decision.
- Yone is dual-licensed under your choice of `MIT OR Apache-2.0`; the complete texts are in [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE). Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion is provided under both licenses, without additional terms or conditions. Only submit work you are entitled to license this way, and record any third-party notices. Contribution does not imply acceptance or a promise of compensation, and it is not a security audit or certification. Trademark clearance before any public release remains a separate project-owner decision.

## Review and roles

- Contributors provide focused changes with tests, evidence, and explicit limitation statements. Reviewers assess correctness, security, compatibility, and whether claims match evidence. Maintainers steward repository access, release gates, and response to reports. The project owner is the final authority for priorities, non-negotiable constraints, licenses, and acceptance of irreversible risk.
- Review is technical and evidence-based. Disagreement about preferences does not justify hostile language; unresolved design trade-offs should be recorded in a proposal or ADR instead of hidden in review threads.
- No service-level response time, roadmap date, or release commitment is promised by submitting a contribution or review comment. Failure to meet an unstated schedule is not a reason to weaken tests, invent evidence, or merge unsafe code.
