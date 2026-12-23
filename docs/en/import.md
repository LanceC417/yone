English | [简体中文](../zh-CN/import.md)

# Yone configuration import and format compatibility baseline v1.0

| Item | Content |
| --- | --- |
| Status | v1.0, established 2026-12-21 as the import scope and acceptance baseline; calibrated 2026-12-23 for the documented v0.2.0 workspace baseline, validated locally in private. The only historical annotated tag remains `v0.1.0`. Future channels and targets are not delivered features |
| Authoritative scope | How users hand nodes and configuration to Yone: channels, data formats, share links, subscriptions, QR codes, preview, and update rules |
| Companion documents | Protocol and field capabilities: [compatibility baseline](compatibility.md); test gates: [testing engineering standard](testing.md); stages: [roadmap](roadmap.md) |
| Current conclusion | The historical tagged `v0.1.0` accepts only embedded YAML through the legacy FFI runtime. The documented v0.2.0 workspace baseline adds a maintained pure offline bounded `yone-import` parser, CLI preview/redacted import inspection, additive offline FFI inspection, pure opt-in full-v2 policy models, and a bounded full-v2 runtime executing only its recorded supported profile subset. It still has no GUI file picker, paste/clipboard automation, QR scanning, subscription fetching/update, saving, installation, activation or execution of parsed schemes by the import pipeline. |

## 1. Import compatibility is a separate layer

Import success, a runnable protocol, and equivalent configuration semantics are three different things. For example, a QR code may contain a VLESS share link: a client can decode it, which proves only that the importer recognizes the text; if the corresponding VLESS version, transport, and security mode have not passed protocol validation, the node can only be shown as “not yet supported” and MUST NOT be dialed or presented as usable. Conversely, the same mihomo YAML obtained from a file, a paste box, or an HTTPS URL MUST enter the same parser and capability checks; no entry point may quietly execute more fields or intercept fewer fields than another.

```mermaid
flowchart LR
    A["Channels: paste, file, clipboard, sharing, QR code, URL"] --> B["Obtain bounded text or bytes"]
    B --> C["Encoding/container decoding: Base64, QR, etc."]
    C --> D["Format adaptation: YAML, share URI, SIP008"]
    D --> E["Canonical validation and per-item capability report"]
    E --> F["Preview: supported nodes, rules, and gaps"]
    F -->|User confirms| G["Atomically save the new configuration/subscription"]
    F -->|Reject or fail| H["Keep the existing configuration; start no new traffic"]
    G --> I["Enter the runtime only after separate explicit enablement"]
```

- **Channels** answer “where the input comes from”; **format adapters** answer “what structure the bytes have”; **protocol/policy capabilities** answer “whether the imported content can run”. QR codes and subscription URLs are channels/carriers, not protocols, and not configuration formats.
- The import adaptation layer sits between the host and the core, and product UI is replaceable; the host is responsible for full downloads, clipboard reads, camera permissions, and file selection. The core receives only candidate configurations and source metadata that have been length-limited, decoded, and validated, and does not depend on a GUI, system file paths, or a QR code library.
- Import only produces a **candidate configuration or subscription**. After saving, it can be browsed, edited, and deleted; enabling system traffic takeover still goes through normal explicit authorization and configuration switching, and Yone MUST NOT automatically start a VPN/proxy because a link was opened, a code was scanned, or a push was received. Imported content MUST NOT expand default network capabilities.

## 2. Current measured state and target boundaries

| Capability | Actual recorded state (2026-12-23) | Target attribution |
| --- | --- | --- |
| Kernel configuration intake | The historical `v0.1.0` tagged FFI `runtime.create` accepts bounded UTF-8 embedded Clash/mihomo-style YAML and validates its strict legacy subset. The v0.2.0 workspace keeps that default and adds explicit `yone-profile: full-v2` selection through `RuntimeEngine`, CLI and FFI, validating bounded inline YAML only within the recorded profile subset. Historical external HarmonyOS host integration is outside this repository and was not rerun here. Configuration intake itself neither saves imports nor enables nodes. | Internal development interface, not a general user import feature. The bounded full-v2 runtime can execute only its recorded named-upstream subset, not arbitrary parsed schemes or the whole protocol catalog. |
| Paste / file / clipboard / system sharing | No GUI picker, clipboard access or system-share automation exists. The v0.2.0 workspace CLI `yone preview` and `yone import` read only an already-supplied `--config`/`--input` path or stdin as bounded bytes; additive FFI preview/import accept bounded strings. CLI stdin is an explicit text stream, not clipboard integration. | IM1/IM2 GUI and system channels remain planned; local explicit CLI/stdin is only an offline inspection surface, not save or enablement. |
| QR code | No camera scanning, gallery recognition, QR decode from images, generation or sharing exists in this workspace or its libraries. | IM1, planned; claimed only after host-permission and real-device evidence. |
| Subscription URL, automatic update | No component in this workspace fetches a URL, stores a subscription or token, schedules refresh or updates automatically. Offline preview/import never performs network access. | IM1 manual import/refresh; IM2 update lifecycle remain future targets. |
| Share links and Base64 lists | The released runtime does not import these forms. The v0.2.0 workspace `yone-import` parses already-supplied plaintext URI lists/single links, Base64/Base64url wrappers and SIP008 JSON into typed models, using strict whole-input validation or collecting rejected entries. `yone preview`/`yone import` and additive FFI expose bounded redacted inspection only. Parsing never dials, executes, enables the runtime or saves; many parsed schemes have no runtime protocol implementation. | IM1 per-protocol/per-format runtime acceptance remains future; format parsing is not runtime support or interoperability. |
| Provider download | `proxy-providers`/`rule-providers` are not acquired, resolved or executed by the runtime. The pure opt-in full-v2 core can model/validate declarations in local tests, and the offline importer handles already-fetched proxy text only; neither performs provider download, periodic update, hot-loading or activation. | Any runtime Provider feature requires its separate recorded acceptance under compatibility Section 6.1 and is not equivalent to initial import or pure model validation. |

IM1–IM3 are delivery dependency batches without release-date commitments. Parsing a scheme into a typed model does not make it executable: “well-formed” is not “available” or “executable”. The import pipeline never promotes a parsed scheme into runtime support; only the separately recorded bounded runtime profiles are executable, and the ADR index is authoritative. No release is implied by this importer calibration.

## 3. Import channel catalog

| ID | Channel | Target behavior | Constraints |
| --- | --- | --- | --- |
| CH-01 | Paste/edit text | The user pastes YAML, single or multi-line share links, or Base64 text into an explicit import edit area; content-format inspection determines the adapter, and when ambiguous, the user chooses | MUST NOT upload arbitrary clipboard text in the background, parse addresses from it, or automatically save or enable it; MUST display the byte limit and the over-limit error |
| CH-02 | Local file/document selection | Content is obtained from the system file picker; a single configuration file or URI text; extensions are only hints and do not determine security validation | Retains only the minimum permissions necessary for reading; MUST NOT scan the entire gallery/filesystem; subsequent imports MUST NOT re-prompt for permission |
| CH-03 | Explicit clipboard paste | Reads the clipboard once only when the user actively clicks “Import from clipboard”; the source type may be previewed first; supports share-link or subscription-URL text | MUST NOT poll or read the clipboard covertly at startup or when returning to the foreground; MUST NOT automatically open URLs found on the clipboard; MUST NOT write back to the clipboard |
| CH-04 | Remote subscription URL | The user enters it at the subscription entry point or supplies it through a QR code/link; after confirmation, fetches the HTTP(S) response and parses it according to Section 5; explicit manual refresh is available | The URL may be a long-lived credential; MUST NOT automatically treat a scanned URL as a subscription request; MUST NOT execute directives contained in the response; uses the host's direct network by default and states this before the request, avoiding a proxy bootstrap loop |
| SH-01 | Camera QR scan | Scans one QR code only after the user authorizes the camera, decodes it locally, and then enters the same format recognition and preview | Permission is requested only while in use; MUST NOT occupy the camera in the background; MUST NOT upload images to third parties or cloud recognition; if permission is denied, paste or image selection remains available |
| SH-02 | QR code in gallery/image | The user selects one local image; the QR code is decoded on-device; handles rotation/scaling produced by ordinary camera capture | Reads only the selected image; limits pixels and decoding resources to defend against abnormally large images/decompression bombs; a non-QR image produces an ordinary error and MUST NOT trigger automatic network access |
| SH-03 | System share/open-with, drag and drop | When the platform genuinely supports it, hands the selected YAML/text/URL to Yone's import preview in the host; on desktop, configuration files can be dragged in | Sharing only introduces a candidate and MUST NOT bypass confirmation/capability checks; whether system suggestions appear and availability on each platform depend on the platform, and support on all platforms MUST NOT be claimed |
| SH-04 | Product deep links/external URL schemes | Conditional item: only first-party schemes explicitly registered by Yone and with validatable parameters; third-party schemes such as `clash://` are assessed item by item according to platform support | A deep link may only open a preview; it MUST NEVER carry plaintext private-key/password parameters or trigger automatic download, saving, or enablement; unregistered schemes MUST be rejected |

Ordinary HTTPS web-page opening, system broadcasts, and arbitrary intents MUST NOT directly serve as import channels. Clipboard history collection, full gallery scanning, and background automatic import are not implemented by default.

## 4. Data format and container catalog

| ID | Format | Target and position adopted by Yone | Batch |
| --- | --- | --- | --- |
| F-01 | Clash/mihomo-style YAML full configuration | UTF-8 text (tolerates common BOMs/line endings); supports the top-level configuration listed in the compatibility baseline; YAML is data only and MUST NOT load arbitrary code/tags/objects; aliases and nesting are bounded | IM1; fields track capabilities from B1 onward |
| F-02 | Plaintext share URI list | One `protocol://…` per line; blank lines and standalone comment lines starting with `#` are allowed; unknown non-empty lines, truncated URIs, or over-limit entries MUST be reported and MUST NOT be silently dropped while reporting success | IM1, with the corresponding link adapter |
| F-03 | Base64-wrapped F-02 | Common v2rayN-style subscription carrier; accepts standard/URL-safe alphabets, canonical variants with or without trailing `=`, and line breaks/whitespace; after decoding, byte and entry limits still apply | IM1; no unbounded recursive unwrapping; nesting MUST be unambiguously explained by one registered format |
| F-04 | Single or few share links | Obtained from the clipboard, text, or a QR code; recognizes the corresponding protocol adapter and MUST NOT guess arbitrary URLs into nodes | IM1, see Section 6 |
| F-05 | SIP008 JSON | Shadowsocks public online configuration specification v1: JSON `version`/`servers`, with strict type, size, and plugin support checks; MUST NOT be treated as a generic JSON configuration entry point | IM3 first-batch adaptation candidate; plugins execute only options already permitted by the protocol |
| F-06 | WireGuard `.conf` | A dedicated adapter parses standard sections/keys and maps them to the WireGuard node model; MUST NOT be treated as Clash YAML, and unknown content MUST NOT be treated as a valid tunnel based on its filename | IM3, with Y-P07 capabilities |
| F-07 | mihomo Provider document | Loaded when enabled by the `proxy-providers`/`rule-providers` subsystem; may contain proxies/payload lists or rule sets | Not an alternative entry point to F-01; MUST NOT be conflated with initial manual import |

- **Not currently committed**: arbitrary Clash plugin scripts, Clash Premium closed-source configurations/databases, arbitrary sing-box/Xray full JSON configurations, full Surge/Loon configurations, SSD/subscription-conversion-panel private formats, unbounded Base64 layering, or splitting an entire large configuration into animated QR codes. These may enter candidate evaluation, but MUST NOT be treated as supported by Yone by default just because another client can import them.
- Automatic format detection gives priority to the entry point/format explicitly chosen by the user; when structure and limits cannot determine it reliably, it offers a choice or explicitly rejects it, and MUST NOT make forced guesses based on a fixed `Content-Type` or extension. The YAML and plain-text parsers MUST NOT fall back to consuming each other's input.
- Export/backup is a separate direction: an internal backup schema newly introduced by Yone is not automatically compatible with other clients; exporting QR codes or text that contain credentials is not part of this baseline by default, and any implementation MUST separately define confirmation and redaction rules.

## 5. Subscription URLs and remote resources

| Topic | Baseline rule |
| --- | --- |
| URL is a channel, not a format | One subscription URL may return full YAML, plaintext URIs, Base64 URIs, or SIP008; a successful request, HTTP 200, or the presence of some response header does not imply content compatibility. Parse the bounded response body with allowed adapters; empty/error pages MUST NOT be saved as a valid subscription |
| Transport security | HTTPS with certificate/hostname verification is required by default; plaintext HTTP or skipping verification appears only as an explicitly labeled low-security option with a risk warning and separate user selection, and MUST NOT be inherited by default from a QR scan; redirects have a count limit, and credentials such as Authorization/Cookie are not forwarded across origins |
| Request boundaries | Timeouts, response byte limits, post-decompression limits, redirect and concurrency limits; limit first and then read as a stream, and MUST NOT rely on the server's Content-Length; distinguish transient failures from format errors across updates, and MUST NOT install partial results after cancellation |
| No automatic fetching of nested resources | When `proxy-providers`/`rule-providers` URLs appear in imported YAML, list the resources pending confirmation first, and MUST NOT access the network covertly during preview; only once the Provider feature is complete, the user explicitly enables it, and its sources are confirmed are they fetched/updated under their respective rules |
| Saving and updating | A subscription record includes the source URL (a secret), display name, format/adapter, last valid generation, ETag/Last-Modified (if applicable), and update policy. Initial import and subsequent manual/periodic refresh reuse the same transaction; periodic refresh MUST be explicitly enabled by the user and MUST respect system background restrictions |
| Failure and drift | 304 keeps the old valid content; on timeout, invalid certificate, malformed/over-limit content, removal of an in-use node, or loss of support for a required rule, reject the new generation and keep the old generation, and state the reason; after a failure, Yone MUST NOT quietly switch to DIRECT or delete only part of an in-use group. If a successful refresh removes a selected node, it SHOULD also explicitly notify the user and handle the selection atomically without tearing the active session |
| Credentials and privacy | Subscription URLs/query tokens and share-link passwords are treated as secrets: edit fields are masked by default, and logs, events, crash summaries, statistics, and URL displays are redacted; they are stored in platform secure storage or local storage with explicit permission/encryption boundaries, ordinary backups/exports of sources require a warning, and secrets MUST NOT be embedded in diagnostics |

Subscription services may return different formats depending on User-Agent or source, and Yone does not guarantee that an arbitrary subscription provider is equally compatible with all clients. Yone explicitly declares its default identifier; allowing users to set a non-secret compatible User-Agent individually for a subscription MAY be offered as an advanced option, but Yone MUST NOT forge the identity of another authenticated client, and MUST NOT present a private format that requires a specific UA as a standard. Subscription conversion services are external trust parties; import results still require local validation and cannot replace explicit certificate verification.

## 6. Share links and protocol mapping

Link adapters map `text → node candidate` and are responsible only for field decoding and normalization; executability is still determined by the [protocol catalog](compatibility.md). The coverage of protocol names and the coverage of sharing schemes do not imply each other.

| Protocol/capability | Share-link target | Boundaries and batch |
| --- | --- | --- |
| HTTP proxy Y-P01 | Explicit `http://[user:pass@]host:port…` proxy links | HTTP conflicts in form with HTTPS web/subscription addresses; parse as a node only when the user selects “proxy node” or it can be unambiguously identified; MUST NEVER treat a pasted https link as a proxy or download it automatically. From B1 |
| SOCKS5 Y-P02 | `socks5://[user:pass@]host:port#name` | SOCKS4/4a is not the same protocol and MUST NOT be converted automatically just because the prefixes are similar. From B1 |
| Shadowsocks Y-P03 | SIP002 `ss://`; supports the userinfo encoding variants specified by the standard; plugin parameters MUST be accepted by the protocol implementation | Legacy whole-string Base64 is compatible only after a separately listed test passes; bad padding/algorithm names are reported explicitly. From B1; for SIP002, see the standard specification |
| VMess Y-P04 | v2rayN-style `vmess://` (version, fields, and size-limited JSON) | This is an ecosystem convention rather than a certified standard and MUST be version-pinned with samples/interoperability; strict type and transport-parameter checks apply, and legacy `alterId` follows the protocol migration rules. From B1 |
| VLESS Y-P05 | `vless://uuid@host:port?…` | flow/encryption/security/type and other fields all enter capability checks; when REALITY/WS/gRPC or similar parameters are missing or unknown, the link MUST NOT degrade to bare TLS/TCP. From B1 |
| Trojan Y-P06 | `trojan://password@host:port?…` | SNI/ALPN/certificate allowance parameters are explicit; skip-verify MUST NOT be enabled by default by the importer or client. From B1 |
| WireGuard Y-P07 | The node is expressed by YAML configuration/Provider fields; standard `.conf` files go through F-06 | No general `wireguard://` link syntax is committed. B2 node; IM3 file adaptation |
| Hysteria2 Y-P08 | `hysteria2://` and the alias `hy2://` | Authentication strings containing special characters are encoded per that URI specification; obfuscation/port-hopping/profile options are checked item by item; extensions such as Realm MUST NOT be passed off as supported. From B2 |
| TUIC Y-P09 | `tuic://` | Distinguish v4/v5 by field and match Y-P12/Y-P09; missing fields MUST NOT be filled with guessed default credentials. From B2 |
| AnyTLS Y-P10 | `anytls://` | Password and prefix naming are preserved; TLS/session options follow the specification; from B2 |
| B3/B4 long tail | Each protocol and version is registered only after a public/stable link specification and adapter samples exist; for example, SSR's `ssr://` may be supported only after the SSR capability is implemented | Public generic links are not fabricated for Snell and similar protocols; Tailscale/OpenVPN and similar protocols cannot be started directly from one URI; the ability of YAML to carry node fields does not mean the protocol already has a node model or is executable |

General link rules: scheme is case-insensitive per the URI specification but is normalized to the registered name; names in the fragment are UTF-8 decoded and length-limited for display text only; defaults for host/port/credentials/SNI/transport parameters may come only from that protocol's public specification, and values MUST NOT be filled in by guessing. Unknown fields related to security, routing, or transport always make the entry non-executable; pure notes or known harmless display fields may be explicitly ignored. When the number and boundaries of entries cannot be determined, the parser MUST NOT “skip bad lines and keep the rest” to pretend overall success.

## 7. QR codes are a payload channel, not a new format

Scanning a code or recognizing an image yields a piece of text or a URL, which is still identified according to Sections 4–6. The IM1 target is a **single standard QR code**, with common payloads being a subscription URL, one protocol share URI, a short plaintext URI list, or a Base64 subscription body. A QR code itself defines no field semantics; YAML validation MUST NOT be skipped just because “what was scanned is YAML”.

- **Local processing**: Camera frames or the selected image are decoded only on-device; no remote image-recognition service is called; camera permission and gallery-selection access are requested separately and with minimal scope. Image recognition MUST NOT automatically read other photos.
- **Confirmation boundary**: Scan results are first classified locally. Only data that looks like a share URI enters a node adapter; when it looks like a URL and does not contain a directly recognizable proxy link, show the redacted target domain and ask whether to download it as a subscription; by default, Yone MUST NOT automatically request unfamiliar URLs, open the browser, or enable the configuration.
- **Bounded resources and ambiguity**: Limit per-frame/per-image bytes, pixels, recognition time, and QR code version; when one image contains multiple codes with unclear meaning, reject it or let the user explicitly choose one, and MUST NOT assemble them in sequence; split animated codes, colored/proprietary codes, barcode reading, and OCR recognition are outside IM1. When excessive YAML length makes a QR code unsuitable, prompt the user to use a YAML file or subscription; MUST NOT treat splitting and reassembling codes as ordinary QR code support.
- **Errors and retries**: Successful decoding with invalid content and image-recognition failure are distinct errors; decoded text MUST NEVER enter ordinary logs. When the camera or gallery is unavailable or permission is denied, other channels remain available, and screenshots or the clipboard MUST NOT be used to covertly bypass permissions.

## 8. Preview after parsing, atomicity, and enablement

1. **Complete decoding and validation**: Apply total-size and depth limits to import units, and reject truncated data or unconsumed trailing data; normalize YAML, URI, Provider, and protocol fields into a candidate configuration. Parsers MUST NOT make network requests, start the kernel, or modify routes or DNS on the live network.
2. **Capability report**: List available, missing, and pending-confirmation dynamic resources and their corresponding reasons per node, per rule, and per capability. A support report MUST NOT consider only syntactic success; unsupported activation fields, protocols/versions, transport/security combinations, rules, DNS, or input types all show gaps, and credentials are shown only as redacted identifiers.
3. **Partial-import discipline**: Syntax/encapsulation errors reject the entire unit. A mixed list containing currently unsupported entries may be previewed, but gaps are not treated as success by default; the user may explicitly choose “Keep existing configuration” or “Import supported subset only”. Choosing the latter MUST show which entries/features were discarded and generate a new candidate; it MUST NOT delete the original import-source evidence or disguise the result as full success; when that protocol is supported later, the content is re-imported from the original source. If rules/groups depend on nodes that were not imported, dangling references MUST NOT be left behind with a quiet fallback to DIRECT.
4. **Separation of saving and enabling**: After confirmation, atomically save the candidate and source information; failure or cancellation leaves the existing configuration unchanged. Enabling performs runtime capability and platform checks again, and switching/rollback obeys the configuration-generation rules in the [architecture baseline](architecture.md). Import completion notices distinguish “Saved” from “Enabled”, and subscription refresh MUST NOT trigger a VPN permission prompt on its own.
5. **Editing and deletion**: Local YAML/links are distinguishable from subscription sources, and updating a subscription MUST NOT silently overwrite a manually edited profile; deleting a source or node states whether the current selection/group references are removed and preserves a recoverable boundary. Each valid import retains redacted diagnostics for explanation and does not store drafts the user has not chosen.

## 9. Batched scope, status, and acceptance

| Batch | Target scope |
| --- | --- |
| IM1 usable import main path | F-01–F-04; CH-01–CH-04, SH-01–SH-02; YAML from local file/paste/URL, plaintext and Base64 share lists, registered single share links for B1/B2; scanning and image selection to recognize a single QR code; preview, explicit partial import, atomic saving, and separation of explicit enablement |
| IM2 lifecycle and system entry points | User-enabled periodic subscription refresh, validators/cache/rollback, and notifications; system share/open-with, drag and drop, subscription grouping, and update history on each applicable platform; secure storage/migration of subscription secrets |
| IM3 extended format adaptation | SIP008, WireGuard `.conf`, and legacy subscription/other ecosystem formats evaluated against real demand; each adapter has its own version and evidence and does not automatically expand IM1/IM2 output |

| Import status term | Evidence requirement |
| --- | --- |
| Not implemented/IM planned | Included in this baseline but with no user-usable implementation; everything in this catalog defaults to this status except the developer interface in Section 2 |
| Candidate/format recognized | Only a node candidate or error report has been parsed; dialing has not been proven, and the protocol MUST NOT be displayed as “supported” |
| Channel/format measured | A fixed Yone version, samples, real-device/emulator boundaries, and tests all pass; cross-channel claims require comparative evidence of the same semantics/result, and QR codes additionally require real camera/image samples |
| Subscription updatable | Initial import, successful refresh, 304, malformed responses, over-limit responses, removal of in-use selections, and rollback are all measured; when automatic background operation is unverified, only manual refresh is claimed |

Import acceptance covers at least:

- **Equivalence**: The same YAML entering the same version via paste, file, URL, or a QR code containing a URL generates the same normalized configuration/diagnostics and rejection reasons; single-URI, list, and Base64 decoding are consistent; ID/name generation is deterministic.
- **Encoding and boundaries**: UTF-8/BOM/CRLF, percent encoding, Base64 alphabets and padding, truncation/invalid characters/empty lists/duplicate names/deep nesting/alias cycles/large numbers/type confusion/over-limit unpacking; any parse failure results in no network dialing and no partial save. Test inputs use synthetic credentials and secret sentinels, and real subscriptions MUST NOT be written into the repository.
- **Network**: Certificate errors, wrong host, redirect loops/cross-origin headers, request timeout/cancellation, empty/HTML/partial responses, oversized headers that are not read in full, 304, ETag changes, and server 5xx; all failures preserve the existing valid configuration. Subscription URL tokens MUST NOT appear in logs/events/exceptions.
- **QR code**: Fixed golden image samples (normal, rotated/scaled, empty code, multiple codes, large/corrupt images); camera permission denial/revocation, image-selection cancellation, and camera interruption are covered by host real-device tests. The image-decoding oracle is separate from business-format parsing, and interoperability MUST NOT be proven only by encoding and decoding with the same implementation.
- **Capabilities and security**: A link declaring REALITY/gRPC or a specific transport combination is non-executable when the corresponding implementation is missing or does not match registered capabilities; unknown security fields MUST NOT cause a downgrade; partial-import notices are accurate; a scanned URL MUST NEVER access the network without user confirmation; imported or refreshed content MUST NEVER bypass explicit enablement/certificate verification/no-leak rules.

## 10. Additions and retirement

A new channel is first registered with a CH ID; a new format/link is first registered as F-xx or a Section 6 protocol entry, with its specification source, container, and field limits stated, and is connected to the unified preview and acceptance. Adding a format adapter does not mean the protocol joins a B batch; implementing a protocol feature also does not automatically make all link/QR code/subscription schemes available. An IM3 adapter may first read content while keeping the node unavailable, executing it only once protocol and interoperability evidence is complete. A retired scheme, field alias, third-party format, or channel retains its original ID and rejection/migration notes, and MUST NOT quietly direct old usage to another protocol or to default direct connection.

## 11. Change log

| Version | Date | Change |
| --- | --- | --- |
| v1.0 | 2026-12-21 | First freeze of import channels CH-01–CH-04 and SH-01–SH-04, formats F-01–F-07, share-link-to-protocol mapping, QR code boundaries, subscription security/update, atomic preview, IM1–IM3, and acceptance; user import is still not implemented |
