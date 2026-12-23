Attachment engine API (3.0.0)
=============================

`PGAttachments` is a browser/worker-compatible static inspector. It never executes
scripts, macros, embedded programs or document actions; it never fetches URLs.
`init(rules)` loads the local attachment rules. Initialization is also automatic.

```js
const result = await PGAttachments.analyzeAll(attachments, {
  onArtifact: async ({bytes, path, kind}) => {
    // Optional local YARA/signature scanner. bytes is a borrowed Uint8Array.
    // Await your scan; do not modify or retain these bytes without copying them.
  },
  limits: {entryBytes: 16_000_000} // Optional lower limits only.
});
```

`analyzeOne(attachment, options)` returns one item with the same scanner options.
An attachment is `{filename, mime?, data}` or `{filename, mime?, data_b64}`, where
the data is strict standard base64 (ASCII whitespace and unpadded input accepted).
Empty base64 means an explicitly empty file; an absent field is an error. For local
callers and tests, `{filename, mime?, bytes: Uint8Array}` avoids base64 allocation.
Caller-provided bytes must remain unchanged until the promise settles.

The hook is awaited once for every inspected structural artifact path: the raw
root; ZIP children; RTF decoded object bytes; OLE1 native data; CFB streams; decoded
PDF streams; recovered CFB subobjects. Identical bytes at different structural
paths are separate occurrences. Paths are `$<inputIndex>:<encoded filename>` with
`!/<entryIndex>:<encoded child name>` suffixes, never disk paths. `kind` is a
recognized magic type (`zip`, `rtf`, `ole`, `pdf`, `pe`, `html`, etc.) or the role
(`archive`, `cfb_stream`, `rtf_object`, `ole_native`, `pdf_stream`, `embedded`, `raw`).
Rejected, encrypted, unsupported-codec and over-limit entries have diagnostics but
no fabricated extracted bytes or hook invocation. Hook failures become
`artifact_hook` errors and force a partial result. The hook return value is ignored:
the caller owns merging signature findings into its verdict. Exceptions are not
silently treated as a negative scan. Hashes cover the raw input only.

Result contract
---------------

The aggregate result contains:

* `engine_version`, `status`, `errors`, `coverage`, `limits`, `counters`.
* `risk` and legacy `max_risk`: maximum item score, 0–100.
* `risk_model: "ordinal-capability-policy"`, `capabilities`, `items`, `reasons`,
  `urls`, `qr_urls`.

Each item contains `filename`, `mime`, `size`, `sha256`, `kind`, `engine_version`,
`status`, `errors`, `coverage`, `counters`, `risk`, `risk_model`, `risk_groups`,
`capabilities`, `indicators`, `reasons`, `urls`, `qr_urls`. A capability is
`{id, weight, evidence: string[]}`. A risk group is
`{id, score, capabilities: string[]}`. Errors are
`{path, code, message, status}`. Coverage entries are
`{path, kind, bytes, scope, status}`. Their scope states what was inspected, not
that the content is benign. Children can have individual gaps even when their
parent container directory was parsed successfully; always consult top-level
status and errors. Input rejection has a coverage entry with zero inspected bytes.

`status` has exactly four values:

* `complete`: the documented static inspection profile completed within limits,
  with no reported gaps. This is not proof that an attachment is benign.
* `partial`: some content was inspected but there are unsupported, malformed,
  encrypted, resource-limited, or scanner-failure gaps; also used for limit rejection.
* `unsupported`: there was no supported inspection for the supplied content.
* `error`: input was absent/invalid or the input list was invalid, so inspection
  could not start. Mixed successful/failed inputs aggregate to `partial`.

An empty list completes with zero risk; an omitted attachment body does not.
Missing base64 attachments stay in `items`. Count-truncated inputs are counted in
`inputs_requested` and have an aggregate `input_count_limit` diagnostic.

`risk` is an ordinal dangerous-capability policy score, not a malware probability.
Items/aggregates with error or unsupported status and no observed capability use
`risk: null` rather than reporting a fabricated zero-risk measurement.
Correlated capabilities are grouped using a maximum; explicit structural floors
apply to combinations such as RTF object data plus automatic object update.
Macro/script/PE presence establishes a dangerous capability, not malicious intent.
Coverage is independent of risk: zero risk with partial/unsupported/error status
must never be presented as a successful clean scan. High-risk incomplete files
still retain their observed risk. An outer worker deadline must discard unfinished
jobs and return an incomplete result; this library does not implement worker timers.

Resource ceilings (per analyzeAll invocation)
--------------------------------------------

| Limit | Hard ceiling |
|---|---:|
| Inputs | 30 |
| One raw input | 50,000,000 bytes |
| Total raw inputs | 100,000,000 bytes |
| One actual extracted/decompressed object | 32,000,000 bytes |
| All actual expanded bytes | 96,000,000 bytes |
| Inspected structural objects | 1,000 |
| Recursive child depth (raw root = 0) | 5 |
| RTF brace nesting | 256 |
| Text extraction per artifact | 4,000,000 bytes |
| URLs per input | 100 |
| Image pixels | 4,000,000 |

Limits can only be lowered with `options.limits`; defaults are also exported as
`PGAttachments.limits`. `counters` report accepted input/expanded bytes and inspected
objects. CFB allocation metadata consumes expansion budget too. Nested extraction
is charged at each layer. Streaming decompression checks every emitted chunk
before keeping it and cancels immediately on a ceiling breach; a rejected chunk
is not retained or counted. The browser codec may allocate its own output chunk
internally; the engine cannot control that native allocation. Diagnostic and
capability evidence arrays are also bounded. The caller's initial encoded/input
allocation is outside the engine's control.

Supported profile and explicit limits
-------------------------------------

ZIP store/deflate records check central/end bounds, local names/flags/methods,
descriptors, actual expanded sizes and CRC32. Encrypted, ZIP64, split and other
compression methods produce gaps. The streaming API is required for compression:
there is no unbounded whole-buffer fallback. Both generic ZIP and OOXML recursively
dispatch common child formats. OOXML relationships support both quote forms and
basic XML entities; DTD/entity expansion is unsupported.

The linear RTF tokenizer consumes full control words and signed numeric parameters,
escaped braces/backslashes/hex characters, ignored destinations, binary runs and
bounded decoded objdata. Object groups hidden beneath nominally ignored
destinations receive conservative forensic recovery and an explicit
`rtf_hidden_object` gap; arbitrary objdata text in ignored destinations is ignored.
Malformed groups, odd/nonhex object data, unsupported Unicode fallback and limits
are visible. RTF interpretation differences are not represented as complete scans.

CFB validates sector sizes, chain indices/cycles and stream sizes. OLE1 counted
strings/native data and CFB stream headers/classes yield structural evidence.
Office binary record semantics, VBA compression/p-code, encrypted content and
OLE1 presentation records are not fully interpreted and create gaps. Embedded
`MZ` alone is never PE evidence: DOS offset, PE signature, COFF machine/section
counts, optional-header magic and section table bounds must agree.

PDF inspects escaped name/action tokens outside strings/comments and bounded
plain/Flate streams. Ordinary `/OpenAction` destination arrays/GoTo actions add
no execution capability. `/Launch` and JavaScript action names do. A plain PDF
within the supported lexical profile can complete; object/xref streams,
unsupported filters/parameters, encryption, uncertain stream lengths and malformed
stream bounds create gaps. The engine is not a PDF renderer, signature validator,
full reference-graph resolver, or JavaScript evaluator. The coverage profile states
these boundaries even when a supported ordinary PDF completes.

HTML smuggling requires correlated script decode, Blob construction and delivery
primitives. Base64 images and isolated `atob` examples do not suffice. Static JS
heuristics cannot establish dataflow; script bodies create a dynamic-semantics gap.
Educational command mentions in TXT do not create an executable capability.
LNK uses bounded strings and reports its missing full target-block semantics.
RAR/7z/CAB/disk images/OneNote and unknown binary formats have explicit gaps.

QR needs local jsQR, createImageBitmap and OffscreenCanvas. PNG/GIF/JPEG dimensions
are checked before bitmap creation; unsupported dimension formats are not decoded.
Decoded dimensions are checked again, and bitmaps close in `finally`. QR checks
one image frame; additional frames are reported as a gap. Decoder/API absence and
decoding errors are visible. Image format support is deliberately conservative.

Regression verification
-----------------------

`node tools/attachment_engine_test.js` uses only in-memory inert fixtures.
`node tools/attachment_engine_test.js --rfq [directory]` additionally reads the
existing RFQ RTF and DOCX as bytes, asserts risk >=85, and prints observed coverage,
capabilities and counters. Neither path executes or downloads attachment content.
