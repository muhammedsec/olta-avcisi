# Local YARA-X attachment scanning

The runtime imports only packaged JavaScript and WASM. It fetches packaged rules,
licenses and metadata through URLs relative to `extension/lib/yara_engine.mjs`.
It never contacts a reputation service or downloads remote code or rules.
Sample bytes are never executed, uploaded, evaluated or passed to a subprocess.

## Integration

```js
import { initialize, scanArtifact, dispose } from '../lib/yara_engine.mjs';

const state = await initialize(); // status: ready | unavailable
const raw = await scanArtifact(originalBytes, { path: 'invoice.docx', kind: 'raw' });
const inner = await scanArtifact(extractedBytes, {
  path: 'invoice.docx!word/_rels/settings.xml.rels', kind: 'extracted'
});
// Call on worker shutdown when graceful cleanup is possible.
await dispose();
```

Input must be `Uint8Array`. `initialize()` caches one promise and one compiled
inventory in memory. Scans create/free their own scanner. All temporary compilers
and rules are freed; `dispose()` frees cached rules and permanently closes that
engine instance. A terminated Worker releases its complete WASM heap.

Run the engine in a module Worker owned by the extension/offscreen document.
Successful scans return `status: "complete"`, `valid: true`, and
`outcome: "matched" | "no_match"`. Other statuses are `unavailable`,
`skipped_limit`, `timeout`, and `error`; they mean incomplete coverage.
`no_match` never means an attachment is safe. `errors` contains objects with
`code` and `message` (and rule/path for compile failures).

Results include byte offsets/lengths, rule identifier, namespace, tags, severity,
category, source revision/URL/license/hash, and artifact path/kind. Evidence
contains no copied sample bytes. Structural results have `type: "hunting"`,
`verdict: "suspicious"`, low/medium `confidence`, and `family: null`.
Only the six original ReversingLabs signatures have `type: "detection"`,
`verdict: "malicious"`, high confidence, and a named signature family.
All additionally imported family research signatures have `type: "hunting"`,
`verdict: "suspicious"`, and medium confidence, even when they name a family.
That is a signature verdict; corroboration is still needed for attribution.
Filenames and extensions never participate in family detection.

Every match exposes `author` and `attribution` alongside original metadata.
**DRL 1.1 requires retaining the rule author in messages based on matches.**
The caller should display `match.attribution` (or at least `match.author`) with
the rule identifier, and preserve it in reports/exports. Do not strip it in UI
summaries. The packaged per-rule header also retains source URL and license.

**YARA-X 1.25.0's WASM timeout is not enforced.** Although the API exports
`setTimeoutMs`, the pinned source's WASM branch explicitly discards `timeout_ms`:
[upstream source](https://github.com/VirusTotal/yara-x/blob/ae2d36586f36726d268d634437ec23c701d941f2/js-wasm/src/lib.rs).
The engine calls that API, reports `timeoutEnforced: false` and
`requiresWorkerDeadline: true`, and caps artifact size at 16 MiB, reported pattern
offsets at three, and returned rules at 32. Pattern storage is separately capped
at 4,096: YARA-X's storage cap changes `#pattern` semantics, so using three there
would break imported occurrence-count rules. The imported count rules require
`>10`; the updater rejects high literal count thresholds pending review.
**The parent must enforce a wall-clock
deadline and terminate the Worker.** A JavaScript timer inside the scanning Worker
cannot interrupt synchronous WASM. Rules also have structural filesize guards.
Compile-time memory and execution are not separately bounded by the WASM API.

Extension CSP requires `script-src 'self' 'wasm-unsafe-eval'`; remote scripts and
`'unsafe-eval'` are unnecessary. The wrapper explicitly loads verified WASM bytes,
avoiding Node's unsupported `fetch(file:)` and MIME-sensitive streaming. Its
relative URLs work from a nested module Worker. The caller must separately expose
the offscreen/Worker flow and any archive extraction. This subsystem does not
extract ZIP/DOCX, decompress VBA, deobfuscate scripts, or emulate Office.

## Pinned inventory

| Component | Pin | License |
| --- | --- | --- |
| Official npm `@virustotal/yara-x` | `1.25.0`, git `ae2d36586f36726d268d634437ec23c701d941f2` | BSD-3-Clause |
| ReversingLabs rules | `e0a0be54aa1e11ccfd6854e4f19e9476f328fd84` | MIT |
| OltaAvcisi structural rules | `20261127-v1` | MIT |
| Signature-Base | `fffcaa4d3931d791a2553f01457966144418a316` | DRL-1.1, exceptions excluded |
| Embee Research | `ac56d6f6fd2a30c8cb6e5c0455d6519210a8b0f4` | DRL-1.1 |
| MalGamy | `1f538fcd5fe6d8aeec6c8a8394a785b69872b7a7` | DRL-1.1 |
| InQuest | `922e6a8a24027152935b1a1ec8f07912a57dbf2b` | MIT |

Actual npm metadata was read from the registry on 2026-11-27. The published
tarball was verified against registry SHA-512 SRI before copying unmodified
JS/WASM/types. No package lifecycle scripts ran. Original license notices are
bundled. `extension/vendor/yara-x/PROVENANCE.json` records acquisition URLs and
SRI; `extension/data/yara_manifest.json` records every asset's SHA-256/size,
source rule counts, revisions and limits.

WASM SHA-256:
`70ae51aa75699b46241156b60f785f0677405ecf99861cca835bb1ac1499028b`.
JavaScript SHA-256:
`c8f1cf9d7112facf3269ef01dc94e373252bd0c8611cde3a0b1adfbb43730673`.

The active subset has **79 rules**: six original ReversingLabs signatures, six
local structural rules, 45 Signature-Base rules, five Embee rules, three MalGamy
rules, and 14 InQuest rules. Family research coverage now includes XWorm,
Remcos, AgentTesla, FormBook and Lumma. These are real upstream signatures, not
inventions or filename heuristics. Most target historical 2022–2023 unpacked
variants and have **not** been validated against current family specimens.
The 2026 CoralWave rule is explicitly labeled as a Remcos-associated loader,
not a universal Remcos rule. No blanket current-family sensitivity is claimed.

Document/script coverage includes Office template injection, DDE, Equation/OLE
exploit-like content, MHTML relationship obfuscation, macro filesystem actions,
hidden XLM sheets, suspicious IQY links, PDF credential-leak structures, LNK
commands, SVG script carriers, RTF obfuscation, shell/script encoding, and
RAR path traversal indicators. Generic and exploit-like rules are always hunting
signals, including rules whose upstream name contains a CVE number.

`extension/data/yara/source_catalog.json` is the reviewed build-time input.
`extension/data/yara/discovery_report.json` and a hashed bundle copy record
**864 discovered rule files, 46 reviewed files, 71 candidate rules, 67 imported,
one licensing exclusion, three policy exclusions, and zero compile failures**
for the four new sources. The report lists nonselected paths and every candidate
decision. The excluded BSD-2-Clause file is `gen_rtf_malver_objects.yar`;
excluded broad/expensive rules are `Universal_Exploit_Strings`,
`Base64_Encoded_Powershell_Directives`, and `MC_Office_DDE_Command_Execution`.
GPL community rules, Elastic-2.0, unlicensed sources, and Malpedia CC exceptions
are not relabeled as MIT/DRL. This is **six source groups, not thousands of
repositories**. Catalog-based discovery scales review without pretending that
all discovered content is imported or appropriate for runtime use. The runtime
still caps inventories at 128 rules and 2 MiB of rule text; current rule text is
about 139 KiB. No bound increase was needed.

## CVE evidence

`cve_map.json` is intentionally empty, including for imported Equation rules.
No reviewed CISA KEV/cvelistV5 mapping was supplied by this build. A generic Office feature, macro, JavaScript
extension or malware-family match does not prove a specific CVE or exploitation.
Future mappings must use the exact `namespace:identifier` key and include `id`,
`evidence`, `reference`, `metadataSource`, `metadataRevision`, and
`metadataSha256`. Enrich these only from reviewed, pinned CISA KEV/cvelistV5
metadata. Results label such records `status: "candidate_association"`,
`evidenceLevel: "rule_association"`, and `confirmed: false`. Metadata enrichment
is not a universal vulnerability detector. No CVE data is fetched at runtime.
Results also expose `confirmedExploitation: false` and `cveStatus: "not_assessed"`
when there is no reviewed association. An upstream CVE label is not KEV proof.

## Updates and recovery

```powershell
node tools/update_yara.mjs --check
node tools/update_yara.mjs --check --source embee,malgamy
node tools/update_yara.mjs --discover
node tools/update_yara.mjs --discover --source signaturebase,embee
node tools/update_yara.mjs --import-reviewed
node tools/update_yara.mjs --refresh
node tools/update_yara.mjs --refresh --source embee
node tools/update_yara.mjs --rollback
```

`--check` verifies asset sizes/hashes, license presence, identities/counts and
compiles each rule separately before the complete inventory. Any failure rejects
the whole inventory with a per-rule error; no silent partial rule set is used.
All rules are local `.yar` data. The source does not use includes or filesystem
callbacks. Each selected file is exactly one rule.

`--discover` reads pinned repository trees, fetches only explicitly reviewed
candidate paths, checks source licenses and per-file overrides, and compiles
individual rules. It writes a discovery report, but does not activate anything.
`--import-reviewed` builds and activates that full catalog plus the original
baseline. The splitter handles comments/literals/regex, preserves original
rule bodies, imports and preamble notices, and records upstream byte ranges and
SHA-256 separately from each derived single-rule file. Private helpers/includes
are not synthesized; unsupported dependencies are reported. Source identities,
URLs, commits, hashes and family policy are data in the catalog, not hardcoded
to an immutable twelve-rule set. Adding a source still requires human review.

`--check --source` verifies the named installed subset. `--refresh --source`
regenerates only named catalog sources while preserving checked local files and
previous discovery decisions for other sources. A full refresh regenerates all
catalog sources; nothing is automatically pulled from an unreviewed branch.

`--refresh` is a reproducible re-fetch of allowlisted sources at their reviewed
commit, not an unreviewed pull of latest rules. Download redirects are rejected;
size and hashes are checked. It stages a new immutable bundle, copies local
curated rules and licenses, compiles everything, preserves the checked previous
manifest, and activates through one atomic manifest rename. Existing bundle
directories stay available, so concurrent readers can finish on the previous
inventory. Failed preparation removes only the new staging directory and leaves
active unchanged. A lock prevents concurrent updater writers; a crash can leave
`data/yara/update.lock` requiring manual removal once no updater is running.
`--rollback` verifies and atomically restores `previous_manifest.json`, including
when active is damaged. Restart the Worker after changing the active inventory.

New engine versions and source commits require deliberate source/hash/policy
edits and a new build. The updater never replaces runtime JS/WASM from the web.
The first internal `--bootstrap` mode is only for creating the initial manifest;
it refuses to overwrite an existing one. Rules and manifest hashes detect
packaging corruption; they are not a signing trust boundary against an attacker
who can replace the entire extension.

## Verification and actual sample evidence

```powershell
node tools/yara_test.mjs
node tools/yara_test.mjs --browser --artifact 'C:/Users/pentester/Downloads/HalkBank_03838_Dekont.js'
```

Tests cover local initialization/cache, all six structural positives using inert
nonexecuting token/XML/PDF text (ASCII and UTF-16 where applicable), clean and
near-miss inputs, extension/name independence, offset count limits, oversized
artifacts, disposal, absent/corrupted assets, per-rule compilation failure and
identity mismatch. Existing originals passed via `--artifact` are read only as
bytes. No specimen is synthesized or executed.

On 2026-11-27, Node 22.23.2 and Chrome 158.0.8127.38 passed all ten expanded tests
in approximately nine seconds. Browser initialization was about 0.94 seconds;
scanning 16 MiB of benign bytes was about 0.14 seconds. These are measured
fixtures, not a guarantee for adversarial bytes. The 128-rule bound was retained.
The browser
test runs the actual packaged engine in a module Worker under strict CSP from a
loopback harness. This confirms browser WASM execution and local URL resolution;
it does **not** certify the packaged MV3 offscreen/service-worker lifecycle.
The parent integration must verify that separately. Positive sensitivity of the
six third-party family signatures has not been validated against family samples.
Update refresh and rollback were also exercised successfully.
Both selected-source and complete catalog refresh paths were exercised. Ten
upstream `text_as_hex` style warnings are retained; there are no rule compile
errors. No third-party source was silently rewritten to remove those warnings.

Original `HalkBank_03838_Dekont.js`: 117,195 bytes; SHA-256
`b5f75afad9af09efbb9a9782f332689a650921cb462365f2bca84a1c6efff579`.
It matches only `Olta_Script_Encoded_Persistence`, medium confidence, suspicious
structural evidence, **no family and no CVE association**. Matched byte offsets:

| Pattern | Offset(s) | Length |
| --- | --- | --- |
| fromCharCode | 87726 | 12 |
| ExpandEnvironmentStrings | 88301, 115682, 116254 | 24 |
| CopyFile | 116044 | 8 |
| CreateTextFile | 88596, 116547 | 14 |
| `/xml` with surrounding spaces | 116701 | 6 |
| `.Run(` | 116758 | 5 |

These are static primitives consistent with encoded scheduled persistence. This
is not an XWorm determination. No original DOCX was present at the tested download
path; extracted Office structural coverage was verified with inert XML data.
