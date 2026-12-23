English | [简体中文](../../zh-CN/adr/0018-domain-keyword-validation-and-leading-dot-semantics.md)

# ADR-0018: Strict DOMAIN-KEYWORD validation and explicit leading-dot semantics

- Status: Rejected — the current proposal is rejected as a whole (project-owner decision, 2026-12-23); legacy parsing and routing remain unchanged.
- Date: 2026-12-22
- Affected baseline clauses or requirement IDs: configuration compatibility (§2 rule support and §5 migration), `DOMAIN-KEYWORD` parsing/normalization, matching on canonical IP literals, and the policy oracle. This proposal is not accepted and changes no implementation.

## Current disposition (2026-12-23)

- **Decision:** Reject the current proposal as a whole. Its strict keyword grammar and leading-dot rejection are not adopted. This closes the present proposal, not forever: a different change may be brought later as a new ADR with compatibility and migration evidence.
- **Implementation check:** Legacy parsing and routing are unchanged: surrounding input is trimmed, leading ASCII dots are removed, ASCII is lowercased, and matching remains substring-based on the normalized host. The opt-in full-v2 profile has a narrower ASCII validator, but it still trims leading dots; that separate grammar is not adoption of this record.
- **Consequences:** No parser, oracle or migration change is authorized now. Existing configurations keep their released behavior. The historical characterization and proposal below remain as rationale; they do not describe an accepted restriction.


## Context and constraints

The current core deliberately accepts a much wider `DOMAIN-KEYWORD` language than it can ever match. Field trimming and splitting are followed by removal of every leading ASCII dot, ASCII lowercasing, and rejection only of an empty result or ASCII whitespace/control bytes. The value is otherwise preserved and matched by plain substring containment on the normalized destination host. Canonical IPv4/IPv6 spelling includes dots and colons, so keywords are not domain-only: an ASCII-colon keyword can and does match IPv6 literals, while IPv4 literals and names in the same configuration may fall through to another rule.

Boundary characterization of the current core establishes the consequences. A value such as `*`, `?`, `/`, `[`, `]`, a fullwidth colon, Unicode letters, and non-ASCII internal spaces is accepted into the summary yet cannot occur in a normalized host. A keyword with ASCII colons can match `[2001:0DB8::1]` after it becomes canonical `2001:db8::1`, while the same keyword cannot match an IPv4 literal. Existing policy assertions also deliberately pin that `DOMAIN-KEYWORD,...TrAcK.ExAmPle.,DIRECT` is stored as `track.example.` and that an anchorless `.track` is stored as `track` and matches `backtrack.example`. The trailing dot is significant; the leading dots are silently rewritten today.

That permissiveness makes configuration spellings look effective when they are unusable or mean something different after normalization. Changing acceptance or normalization is a public configuration and routing compatibility change. It must preserve explicit IPv6-literal matching, must not substitute a generic hostname whitelist that drops useful colon keywords, and must not silently ignore a configured keyword. Yone still has no DNS resolution or IDNA mapping in this area.

## Decision

The following is the decision proposed for owner review, not an accepted rule of the current implementation.

1. Define one explicit ASCII keyword alphabet: after existing outer field trimming, a raw keyword must be nonempty and consist only of ASCII letters, digits, `-`, `_`, `.` and `:`. Uppercase ASCII is accepted and folded to lowercase as today. No other byte is accepted. Spaces/control remain rejected, and unmatchable non-ASCII letters, Unicode spaces, wildcard-like punctuation and brackets are rejected too rather than stored as dead rules.
2. Colon remains deliberately permitted because it is meaningful in canonical IPv6 text. Hyphen, underscore and dot remain permitted because normalized names and canonical IPv4/mapped-IPv6 forms can contain them. This is a necessary-alphabet check for keywords, not a DNS label grammar or a promise that every accepted keyword is useful in every rule context.
3. Remove the leading-dot rewrite. Any raw value beginning with `.` is rejected; it is not trimmed to another keyword. Trailing dots and interior dots remain literal and significant, so a trailing-dot keyword continues to match only where the normalized host actually contains that dot. ASCII case folding is the only normalization retained.
4. Under this proposal the failure is a fail-closed rule diagnostic with `INVALID_RULE` and the one-based rule index. The diagnostic must not reflect the configured value. It is reported when the configuration is parsed, before any routing decision. Rules that already satisfy the stricter contract keep their order and match as plain substrings on normalized hosts, including canonical IP literals.
5. Adoption requires updating the contract tests and the independent external oracle by an explicitly reviewed implementation change. Existing assertions that accept leading-dot stripping or dead bytes characterize the old contract and are not oracle defects. This ADR does not authorize editing them while it remains Proposed.

## Alternatives and trade-offs

Keeping today’s lenient acceptance avoids breaking configurations and preserves observed normalization, but continues to accept keywords that can never match and silently reinterprets leading dots. Emitting only a warning would still leave ambiguous routing intent and would not make unusable rules effective. Automatically trimming all leading dots in configuration is the current behavior; continuing it conflicts with explicit spelling. Preserving leading dots literally would turn formerly effective `.track` configurations into a different substring and is less predictable than rejecting them. Rewriting punctuation out of keywords is unsafe because it changes their meaning.

A DNS-label whitelist would be simpler but wrong for this matcher: it would reject colon-bearing IPv6 keywords and potentially other normalized-host spellings, violating the no-blind-whitelist constraint. Moving keywords after IP rules would avoid the IPv6 overlap but would change documented first-match rule order. Restricting keywords to domain-looking values is a larger policy question for the owner; if desired, it must be explicit and must define how existing IPv6 keyword configurations are refused or migrated, not achieved by quietly dropping rules.

## Consequences, migration and rollback

On any future acceptance, configurations containing leading-dot keywords or bytes outside the alphabet become parse errors instead of accepted rules. This is an intentional narrowing of accepted configuration and may break previously accepted files. Affected users must remove leading dots where they intended the existing spelling, replace unmatchable punctuation, and express legacy IPv6-literal intent with an ASCII keyword allowed here or an appropriate IP rule. Unicode keywords are not automatically converted to punycode; that belongs to the separately proposed boundary in ADR-0019. No automatic rewrite of stored user configuration is proposed.

Ordinary lowercase keywords that already meet the alphabet, significant trailing-dot matching, ASCII case-insensitive spelling, IPv6 overlap, literal-only IP decisions and rule ordering are unchanged under the proposal. There is no dependency, ABI, error-envelope or runtime change. Rollback before implementation is simply to leave the current parser and documentation unchanged. If implemented after acceptance, rollback to the loose grammar would reintroduce silent rewriting and dead-keyword acceptance; it would require a new recorded decision and restored characterization tests, not a silent edit to accepted ADR text.

## Verification and review

Current evidence is characterization only: deterministic core boundary tests and existing policy assertions pass against the unchanged production parser. No stricter parser, updated oracle or mutation run is claimed. Before implementation, a future accepted change needs an independent oracle written from the proposed contract, not copied from production. Its positive corpus must include ASCII upper/lower mix, digits, `-`, `_`, literal dots, significant trailing dots, canonical and expanded IPv6 colon cases, IPv4 and mapped-IPv6 shapes, and first-match ordering against IP rules. Its negative corpus must include each rejected byte class, leading single/multiple dots, dot-only, ASCII whitespace/control internal values, raw Unicode letters and punctuation, and exact `INVALID_RULE` code/index with no configured-value reflection. The existing leading-dot normalization cases in the shared policy suite and the new characterization cases must be deliberately migrated, with a diff identifying every old assertion changed.

Required mutation checks once code exists include reinstating leading-dot stripping, widening the alphabet for one byte, dropping colon, removing trailing-dot significance, changing ASCII folding, bypassing order, and returning an unindexed or reflected error. Each must be killed by the new contract tests; no mutation score is asserted now. Negative review must address the compatibility break, the absence of a migration window, the possibility that strict rejection is less portable for loose third-party configurations, and the deliberate IPv6 colon exception. Owner approval of the compatibility cost and migration policy is required before this proposal can become Accepted.
