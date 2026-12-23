English | [简体中文](../../zh-CN/adr/0001-documentation-language-and-boundaries.md)

# ADR-0001: Documentation languages, authority, and repository boundaries

- Status: Accepted
- Date: 2026-12-21
- Affected scope: All public repository documentation, its authoritative language, naming, voice, and the boundary between public and private material

## Context and constraints

Yone is an independently developed Rust-native network proxy kernel with a global, all-platform ambition. It is initiated and led by a Chinese team, while contributors, users, and reviewers are expected to come from many language communities. Its documentation must therefore be readable around the world without treating Chinese readers as a second class or hiding governance inside personal notes.

The initial design documents were written in Simplified Chinese under ASCII filenames. That was adequate for a local design phase, but it left three questions unanswered: which language controls when translations diverge, whether filenames should change with the language, and which material belongs in a public repository at all. Those questions must be settled together; translating the text alone would leave drift, broken links, and accidental publication as recurring risks.

The repository is standalone. Client applications and platform hosts are separate projects with their own repositories, releases, and local-only material. Yone documents only the kernel, its public interfaces, verification, and project-wide governance.

## Decision

### 1. English is authoritative for public normative documents

Normative technical documents are published in two complete, reviewed versions: an English authoritative text under `docs/en/` and an official Simplified Chinese translation under `docs/zh-CN/`. The English file controls interpretation if the two texts temporarily conflict. Chinese is an official, fully maintained language, not a summary or optional extra.

The root `README.md` is the English default entry and `README.zh-CN.md` is the complete Chinese entry. `CONTRIBUTING.md` is the English default; `CONTRIBUTING.zh-CN.md` is its complete Chinese counterpart. Each document starts with a direct link to its counterpart. The default language is chosen for global entry and GitHub presentation, not as a statement about who may lead the project.

A normative change updates both languages in the same change. A security fix may land in English first only when delay would increase risk; the change must then record a visible Chinese synchronization task and complete it promptly. Emergency process does not permit silently stale Chinese safety instructions.

Stable identifiers, API methods, configuration keys, protocol names, commands, status codes, and requirement IDs such as `ARC-INV-01` and `Y-P05` are not translated. The [bilingual glossary](../glossary.md) fixes recurring terms and normative keywords. Automated translation may prepare a draft but is not sufficient review for security, licensing, protocol, or quality-gate text.

### 2. Public filenames are stable ASCII English slugs

Public documentation paths use English lowercase descriptive slugs. Language is represented by the locale directory, not by translating the filename or adding language suffixes inside the directory:

```text
docs/
  en/
    architecture.md
    adr/0001-documentation-language-and-boundaries.md
  zh-CN/
    architecture.md
    adr/0001-documentation-language-and-boundaries.md
```

Every normative document has the same relative path in both locale directories. Headings and prose carry the language; URLs remain stable and ASCII. Filenames do not contain dates, version labels, personal names, or words such as “final” and “new”; version and status belong in the document.

Architecture decision records use four-digit monotonic numbering in `docs/en/adr/NNNN-short-title.md` and `docs/zh-CN/adr/NNNN-short-title.md`. The English ADR is authoritative and the Chinese file is its official translation. Accepted ADRs are historical decisions; they are superseded, not silently rewritten.

### 3. Public prose addresses the project and roles

Normative prose describes what Yone or the system MUST do. Procedures use direct imperatives. Responsibilities belong to defined roles such as contributor, maintainer, reviewer, or project owner, and to the project rather than to a named individual. Specifications do not narrate personal preferences, rely on being read by the current maintainer, or assume that a particular private conversation occurred.

There is one legitimate exception: an attributed historical record may name its author as a matter of provenance. It still states the decision and consequences as project history rather than as a personal claim on current policy.

Technical documents may quote private reasoning only as a reviewed, publicable motivation. Internal conversation identifiers, local absolute paths, unreviewed plans, and links into private directories never appear in public documentation. The public repository must stand on its own.

### 4. Public, private, and generated material have separate homes

| Material | Location | Default visibility and rule |
| --- | --- | --- |
| Reviewed specifications, public API docs, accepted ADRs, public roadmap, contribution and governance docs | Repository locale paths and root governance files | Public. Versioned, reviewed, and subject to bilingual pairing. Only material suitable for immediate worldwide publication belongs here. |
| Public proposals and drafts | Repository draft/RFC area or public discussion, explicitly marked Proposed or Draft | Public from the moment it is uploaded. A draft is not a commitment and must say what is not yet verified. |
| Private working notes, commercial analysis, unpublished priorities, legal advice, customer or account material, undisclosed security detail | Outside every Git worktree by default, for example a sibling `<project>-private/` directory | Private. Never part of a release artifact. Public docs never link to it; it may reference public docs one way. |
| Passwords, tokens, private keys, signing material, real node subscriptions, customer data | Dedicated secret storage or the issuing tool’s protected local storage | Never committed, never placed in a documentation directory, and never protected only by `.gitignore`. |
| Build output, caches, IDE state, generated signing artifacts | Tool-required paths, ignored by root rules by category | Not documentation. Never moved into a private-notes directory or treated as shareable source. |

Human-authored private notes do not receive one `.gitignore` entry per file or per subdirectory. Prefer keeping them outside the repository entirely. If a local convenience directory inside the repository is unavoidable, use exactly one root-level ignored directory, `/.local/`, documented once in the root `.gitignore`. It is unversioned and has no authority. `.gitignore` is not a confidentiality or access-control boundary: it does not untrack a committed file, cannot prevent force-add or packaging mistakes, and is not a substitute for secret storage.

Language and visibility are independent. Chinese public documentation is normal; an English private note is still private. Each repository owns its own boundary. Host applications, client applications, and other repositories do not inherit Yone’s ignore rules or vice versa.

### 5. Documentation checks enforce pairing rather than trust memory

`scripts/check-docs.sh` is the local documentation gate. For the declared normative document set it checks that English and Chinese peers exist at the same relative paths, that language-switch targets exist, that relative Markdown file links resolve, that heading anchors used by local links exist, that fenced code blocks are balanced, and that mirrored documents preserve their structural inventory (heading counts, table rows, and Mermaid diagram counts). Stable requirement IDs are additionally checked by the document-specific gate once every baseline has a paired identifier inventory; adding an ID or changing it requires updating both languages.

The gate detects structural omissions and broken navigation. It cannot prove semantic equivalence or translation quality. Reviewers remain responsible for checking meaning, preserving uncertainty and normative force, and rejecting a translation that silently strengthens or weakens the English source.

## Alternatives and trade-offs

| Alternative | Benefit | Why it was not chosen |
| --- | --- | --- |
| Chinese is authoritative; English is a mirror | Easiest for the initiating team and preserves original phrasing | Global contributors would depend on a translation for normative meaning, and reviewers would have to change Chinese even when reviewing in English. This weakens the stated global participation goal. |
| Chinese normative plus English landing page only | Lowest ongoing cost | The repository is then not bilingual in a substantive sense: non-Chinese readers cannot review architecture, safety rules, compatibility, or gates. It was rejected for a project inviting worldwide contribution. |
| Two equally authoritative texts with no conflict rule | Appears symmetrical | Any real divergence creates an unresolved ambiguity in compatibility, security, or licensing claims. A single tie-breaker is necessary; responsibility for both texts remains shared. |
| Translate filenames or keep `.zh-CN` suffixes beside English slugs | Looks natural in one language | Translated paths break cross-language tooling and are harder to type or cite; redundant suffixes duplicate information already expressed by locale directories. |
| Rely on per-file `.gitignore` entries and ignore rules to protect local notes | Convenient initially | Scatters policy, hides accidental adds poorly, and creates a false sense of confidentiality. Centralization plus external private storage is safer and easier to audit. |

## Consequences, migration, and rollback

- All existing core public documents are migrated into `docs/en/` and `docs/zh-CN/` with paired links; the old mixed-language paths are removed rather than kept as competing authorities. Root README and contribution documents carry explicit language switches.
- Public text that named temporary host applications is made standalone. Historical device evidence is retained as evidence about an external host integration, with its scope limits; host source and host-specific build steps are not claimed to be part of this repository.
- Every normative change is reviewed in both languages. This costs more than a single-language document. The project accepts that cost where documentation is part of the public contract; private notes are translated only when their audience needs it.
- If bilingual capacity is later insufficient, the project must explicitly revise this ADR. Silently abandoning parity, letting Chinese drift, or presenting a partial translation as authoritative is not an allowed fallback.
- Rollback means superseding this ADR through the normal ADR process and migrating links deliberately. Reverting translations or filenames without an alternative governance rule would recreate ambiguity and is not a rollback of the decision.

## Verification and review

- Run `bash scripts/check-docs.sh` locally; repository CI is expected to invoke the same gate once hosted. Documentation-only and code changes both retain the existing Rust check entry `bash scripts/check.sh` when code or FFI behavior is touched.
- Reviewers verify that bilingual pairs agree on capability status (implemented, planned, rejected), MUST/SHOULD/MAY strength, security warnings, identifiers, and limits. Structural checks passing is necessary but not sufficient.
- Reconsider this ADR when governance admits maintainers with different primary languages, when a published translation error affects compatibility or security, or before any external release that changes license or contribution terms. Such an event produces a new ADR rather than an edit to this accepted record.
