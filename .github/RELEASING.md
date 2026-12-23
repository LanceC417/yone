# Release and semantic-versioning policy

This document is the maintainer policy for Yone versions, release notes, tags, and automation. It summarizes how the project applies [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html); the specification remains authoritative for terms such as public API and incompatible change. Yone is early-stage software, so a version number is a compatibility signal, not a security certification or production-readiness guarantee.

## Versioning policy

- The root `Cargo.toml` `[workspace.package].version` is the single source of truth. Every workspace member must resolve to that same version; members should inherit it with `version.workspace = true`, just as they inherit `license.workspace = true`.
- A version is exactly `MAJOR.MINOR.PATCH`: three non-negative decimal integers, no leading zeroes, no `v` prefix in `Cargo.toml` or changelog headings, and no prerelease or build suffix. The release tag adds exactly one lowercase `v`: `vMAJOR.MINOR.PATCH` (for example, `v0.1.0`).
- `CHANGELOG.md` uses `## [Unreleased]` for pending changes, `## [X.Y.Z] - Unreleased` only for a planning draft, and `## [X.Y.Z] - YYYY-MM-DD` for a released version. Only a dated entry records a release; a planning draft or a Proposed ADR is not a release claim.
- Released tags are immutable. Never move, replace, or reuse a tag, even if a later release fixes a defect. The existing `v0.1.0` tag identifies the verified, limited loopback baseline; governance files added on later commits do not alter what that tag contains.
- The workspace crates share one version, including internal or dev-only crates, because they are released together. Do not version workspace path dependencies independently.
- List workspace members as explicit, normalized relative directory paths under `[workspace].members`; the release checker deliberately does not expand glob or parent-directory member entries.

## Version bump rules

| Kind of change | Required bump | Guidance |
| --- | --- | --- |
| Incompatible change to a documented, released public surface | `MAJOR` from `1.0.0`; `MINOR` while major is `0` | Includes removing or renaming public items, changing signatures, ABI layout or handle contracts, or changing documented routing/configuration semantics so existing valid consumers can break. Add migration notes. |
| Backward-compatible new public capability or public API | `MINOR` | Additive configuration or API accepted for release, new supported behavior, and promotion of a capability into the supported surface. New features must not ship as a `PATCH`. |
| Backward-compatible bug or security fix only | `PATCH` | Restores the documented contract without requiring consumers to change or withdrawing a promised feature. Include a changelog entry and, for a security fix, an accurate advisory/reference when available. |
| Internal refactor, tests, docs, or dependency maintenance with no released behavior change | No version bump by itself | Record notable user-visible documentation changes under `Unreleased` if useful. A version is assigned only by the release process. |

Before `1.0.0`, Semantic Versioning permits anything to change in a minor release. Yone adopts the stricter project rule that `0.y.z` patch releases (`z > 0`) contain only backward-compatible fixes. Incompatible changes to a released `0.y` public surface require the next minor (`0.(y+1).0`) and explicit migration notes; they are never hidden in a patch. Major zero does not promise that candidates, Proposed ADRs, or unreleased opt-in experiments are stable public API.

Compatibility is judged against the documented behavior of the most recent released version, not against an unaccepted candidate. A fix that makes buggy behavior follow the existing documented contract is a `PATCH`; intentionally changing that contract is breaking and needs the higher bump. Dependency/security updates that alter required compatibility follow the same rule. When the classification is uncertain, describe the consumer impact in the pull request, choose the higher bump when compatibility may break, and let the owner decide before release.

## Changelog conventions

- `CHANGELOG.md` is the English record and `CHANGELOG.zh-CN.md` is its Simplified Chinese translation. Keep the same section order, version headings, dates, `Unreleased` status, and category headings in both files; translate the content, not the stable version/category tokens.
- Use the categories `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, and `Security`. Keep all six placeholder headings, in that order, in `[Unreleased]` and in a planning draft, with HTML comments when there is nothing real to record. Do not put invented bullets in placeholders.
- Keep exactly one `[Unreleased]` section first. Version sections follow in descending semantic-version order, each version appearing once. A released section must be dated with a real ISO calendar date and contain visible bullet entries. A planning section ends in `- Unreleased` and has no date.
- On release, move the applicable entries into the dated version section and reconcile every entry with the approved scope. Do not describe Proposed ADRs, candidate code, local evidence, or the current continuation as accepted or shipped unless that release actually includes the capability. Never claim an audit, certification, or external endorsement that did not occur.
- The checked-in `0.2.0` entry is dated `2026-12-23` and records the owner-authorized private release baseline after the local gates pass. The workspace version is `0.2.0`. This records the local baseline only; creating the tag, pushing it, or publishing separate release notes remains an explicit owner decision. New work after that baseline belongs under `Unreleased` and does not silently alter the released section.

## Release checklist

1. **Owner approval:** agree the release scope, exact version, date, changelog wording, and any security/license statements. Confirm which documented capabilities are accepted and released; Proposed or experimental work is not promoted merely by cutting a release.
2. **Version:** update `[workspace.package].version` in root `Cargo.toml`. Confirm each member still resolves to it and to `MIT OR Apache-2.0`.
3. **Lockfile:** update `Cargo.lock` through Cargo after the version bump (for example an intentional `cargo check --workspace --offline` without `--locked` during preparation), review the diff, and commit it. Never hand-edit checksums or third-party records. The final verification and CI use `--locked`.
4. **Changelog:** convert the planning heading to `## [X.Y.Z] - YYYY-MM-DD` only when dated content is approved, fill both language files, and remove contradictory draft/placeholder wording. Leave `[Unreleased]` empty or ready for future work.
5. **Local gates:** from the repository root, after preparation, run `python3 scripts/check_release.py --tag vX.Y.Z` (the example becomes `--tag v0.2.0` only when that is the proposed version), `python3 scripts/test_check_release.py`, `bash scripts/check-docs.sh`, and `bash scripts/check.sh`. The CI job also runs formatting, strict Clippy, and all workspace tests with `--locked`.
6. **Review and merge:** open the release pull request and require the CI checks on the exact commit to pass. Review the diff; automation does not decide compatibility. The owner decides when and how the reviewed commit is merged.
7. **Manual tag decision:** only after approval and merge may an authorized maintainer create a signed annotated tag on that exact commit, for example `git tag -s vX.Y.Z -m "Yone vX.Y.Z"`, then explicitly push that single tag if publishing to the private remote is intended. These are manual owner actions, not commands for the automation or for an unreviewed draft. Never force-move a published tag.
8. **Release/publishing decision:** GitHub Releases, asset publication, changing repository visibility, making a public announcement, or distributing to any registry are separate explicit owner decisions. The private repository stays private by default; no workflow performs these actions.

## Automation boundaries

- `.github/workflows/ci.yml` is the read-only pull-request and main-branch verification pipeline. It installs its pinned Rust toolchain explicitly, restores a Rust/Cargo cache keyed for this workspace, and runs formatting, Clippy, all workspace tests with `--locked`, the documentation gate, and this release checker. CI results are test evidence for that revision, not a guarantee of correctness or security.
- `.github/workflows/release.yml` is a manual, non-publishing draft. Its only outputs are a source archive, checksum, and commit record uploaded as short-lived GitHub Actions workflow artifacts. It has read-only repository permissions, uses no publishing secrets, creates no Git tag, GitHub Release, registry package, or announcement, and never changes repository visibility. Workflow artifacts inherit repository access controls and expire; they are not a public release or legal approval.
- Third-party actions are pinned to full upstream commit SHAs with version comments. Review and update those pins deliberately; do not replace them with floating tags for convenience.
- `scripts/check_release.py` is an offline structural gate, not Cargo, a legal reviewer, a signature verifier, or a compatibility oracle. It checks workspace member version/license resolution, Cargo.lock records for workspace-local packages, changelog structure/version coverage, governance files, and `--tag` syntax/version equality. `cargo test --workspace --locked` proves that third-party dependency resolution matches the committed lockfile. Maintainers remain responsible for semantic compatibility classification, legal/license review, truthful security wording, actual tag signatures, and the decision to publish.
