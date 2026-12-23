# Client security release: verification and limits

## Architecture
The deployed runtime is `extension/`. Python files are legacy/offline tooling,
not a required service. Gmail calls go to Gmail directly. Attachment bytes are
processed in a disposable module Worker owned by a local MV3 offscreen document.
No attachment is opened in Word, executed, rendered as active HTML, or uploaded
to a scanning service. PDF parsing is static. QR uses local jsQR.

`background.js -> attachment_client.js -> analysis.html -> attachment_worker.mjs`
loads the packaged parser and YARA-X assets. A queue of four jobs and a 25-second
wall-clock deadline bound jobs; the host terminates a timed-out Worker. Parser
budgets bound actual expanded bytes, object count, depth and image pixels.

## Meaning of results
- `complete`: supported inspection profile completed, **not proof of benignity**.
- `partial`: some content unavailable, malformed, encrypted, too large, or unparsed.
- `unsupported`: there is no adequate parser/codec for this item.
- `error`: inspection could not start or the Worker failed/timed out.

Incomplete results cannot produce a safe mail verdict. Observed dangerous
capabilities still trigger policy quarantine even if other parts are unreadable.
This is not equivalent to confirmed malware. Family-signature matches, structural
YARA findings and capability policy are reported separately. A score is ordinal,
not a calibrated probability. A missing hash/YARA match means unknown, not clean.

## Sources and updates
The YARA manifest pins engine/rule versions, hashes and licenses. See `docs/YARA.md`
for the admitted inventory and update/rollback commands. Runtime never imports
remote executable code. New rules must pass compilation, performance and benign
corpus checks before release. A public GitHub repository is not public-domain.

`node tools/update_cve_catalog.mjs --refresh` retrieves CISA KEV metadata at build
time with timeout and size limits. A previous local catalog is backed up before
replacement. `--refresh` is not required to scan mail. Relevant advisory context
is not an exploit verdict; an Equation object alone cannot confirm a CVE.

`.github/workflows/security-data.yml` provides weekly/manual build-time refresh
and tests when hosted in a GitHub repository. It uploads a candidate data artifact;
it does not deploy or blindly trust new rules. New source revisions need review
and pinned hashes. Actions availability/quotas depend on the hosting account.

## Verification
Run `node tools/run_security_tests.mjs` from the project root. This runs parser,
scoring, MIME/Gmail-mock, header-trust, Worker timeout, local YARA, benign-document,
inert transport and real Chromium extension checks. Real malware inputs, where
present, are read as bytes only. Source-dated campaign inputs and conflicts are
recorded in `tools/security_corpus/manifest.json`; run
`node tools/campaign_static_test.mjs` to regenerate their detector evidence.

Three newly synthesized fixtures contain no downloader, shellcode, persistence,
credential theft or executable attack. They exercise nested archives, remote
template metadata and an inert SVG script element inside MIME messages. They
test feature coverage only, not zero-day detection rate.

## Deployment
Reload the unpacked extension after upgrading; existing running Workers contain
old code. Use Chrome/Chromium MV3 with offscreen, module Worker and WebAssembly
support. The manifest enables `wasm-unsafe-eval` only, not general `unsafe-eval`.
Do not distribute `tools/security_corpus/samples` as part of the extension.
Only `extension/` is the deployable package.

## Remaining boundaries
- Live Gmail authorization and provider quotas require user-account validation;
  automated tests use mocked Gmail and never change mailbox state.
- A DOM-only view cannot supply all original MIME attachments; use Gmail API or
  import the EML. The UI reports this gap instead of silently assuming no files.
- RAR/7z/encrypted content, large disk images, VBA p-code and some PDF/Office
  semantics remain incomplete. No arbitrary limit bypass to claim full coverage.
- No execution/emulation: dynamically generated/decrypted payloads can remain
  unknown. CAPTCHA/ClickFix landing content may be unavailable from the email.
- A small benign corpus cannot establish a population false-positive rate.
- Current browser fixtures with three benign PDF attachments produced no YARA
  matches and no quarantine, but the existing text model still assigned warning
  to the accompanying neutral Turkish message. This is a measured mail-model
  false alarm, not an attachment detection; wider language/model calibration is
  still needed. The NDSS PDF also has explicit PDF-reference coverage gaps.
- The scanner is not an endpoint antivirus or guarantee against all new attacks.
- Provider authentication results establish domain evidence, not message safety;
  compromised legitimate accounts may pass SPF/DKIM/DMARC.
