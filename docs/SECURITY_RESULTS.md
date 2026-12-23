# 3.5.11 verification results

Final command: `node tools/run_security_tests.mjs` → exit 0, **18/18 suites**.
Test setup: `cd tools && npm ci`; browser suite: `python tools/browser_security_test.py`.

| Criterion | Result | Evidence |
|---|---|---|
| Local client execution | PASS | Chromium MV3, offscreen document, module Worker, YARA WASM; no external analysis service |
| No clean verdict for missing/error/unsupported inspection | PASS | Scoring, ingestion, parser, timeout and final-error regression tests |
| Streaming extraction budgets | PASS | ZIP forged-size/CRC, CFB cycles, depth/input/QR tests |
| Gmail attachment ingestion | Mock verified | Recursive MIME, attachment endpoint, retry/timeout/limits; no live account login |
| Versioned local signatures | PASS | YARA-X 1.25.0, 79 rules, pinned MIT/DRL sources; integrity/compile/rollback tests |
| CVE evidence separation | PASS | 479 advisory records; related component context never confirms exploitation |
| Samsung display-name spoof | PASS | text 0.9222 + URL 94.9 + free hosting → **quarantine 85**; `security_scoring_test.js` |
| Team Cymru DoH | PASS (manual) | EICAR 100%, imagecodecbo.exe 10%, unknown hashes `not_found`; NXDOMAIN is not clean |
| Real Chromium fixtures | PASS | 6 cases; `tools/security_corpus/browser_results.json` |
| Three inert synthetic mail deliveries | PASS | Nested archive 85+, remote template 60, active SVG 40; not malware or zero-day benchmark |
| Real campaign corpus | PASS (static) | `node tools/campaign_static_test.mjs`; hashes verified against manifest |

The benign PDF fixture produces no YARA match and no quarantine; the neutral
Turkish cover message can still trigger the mail model's warning band. This is
an observed residual false alarm, not an attachment detection. Unknown
static/dynamic content remains unknown.

Package: `dist/OltaAvcisi-3.5.11-client.zip`, 9,279,702 bytes,
SHA-256 `fcbaa6d1cdac2668850c58dc4a0b8ba0102d920594467c09a51240e3a3957b9c`.
It contains only extension assets; no backend, malware research specimens, or
abuse.ch API key. Reload/reinstall the unpacked extension to activate the new code.

## Eval-driven fixes (corpus run, see `docs/EVAL_RESULTS.md`)

Five engine defects were found by the labelled-corpus run. The package above
includes all five; the 3.5.0 and 3.5.1 zips are kept as backups.

| Fix | File | Effect |
|---|---|---|
| Display-name brand spoof raised the band floor without receiver auth evidence, and the 550k trademark token pool (which contains personal names) was treated like a curated brand list | `lib/mail_rules.js`, `lib/scoring.js` | Real-ham warning rate 58.7% → 0.3%; synthetic legit 38% → 0%; REAL AUC 0.780 → 0.991 |
| Concatenated-brand matcher built a 550k-token prefix index lazily: 3,517 ms block on the first matching mail | `lib/mail_rules.js` | Worst-case mail analysis 5,574 ms → 39.4 ms, same score/band |
| `has_at_sign` was `url.includes("@")`, so an anonymised recipient address in the fragment (`#user@example.org`) counted as an authority-component trick: 79 of 97 single-flag escapes carried only that false flag | `lib/scoring.js` | Flag list now uses `new URL().username`; the model feature is untouched (retraining required, tracked as a limitation) |
| URL evidence weight was `min(1, flags/2)`, so a 100-scoring URL with one flag was halved; 74% of all escapes sat in that bucket | `lib/scoring.js` | Tiered weight 0.50 / 0.85 / 1.00, plus strong-vs-weak flag classes and two corroboration gates |
| `FREE_HOSTING` did not list anonymous publish hosts (`ipfs.io`, `*.r2.dev`, `*.ipfs.dweb.link`, `arweave.net`); 60 real phishing URLs there scored 100 with zero flags | `lib/scoring.js` | New `içerik-adresli depolama` strong flag (evidence only, not a model input) |

Net effect on the real corpus (400 Nazario phishing / 300 SpamAssassin ham):
quarantine recall 29.5% → **58.8%**, F1 0.455 → **0.740**, precision and FPR
unchanged at **1.000 / 0.000**, warning-or-above recall 93.3% → 76.2% with
FPR 59.3% → **0.34%**.

`security_scoring_test.js` gained seven assertions covering the five fixes
(fragment `@` vs authority `@`, bucket-host evidence, "URL score alone cannot
quarantine", "URL score plus one independent strong flag quarantines", registry
tier alone cannot raise the band, and the trusted-header warning floor).
Re-run: **18/18 suites PASS**.

`3.5.3` = `3.5.2` engine + internal string cleanup only (demo e-mail address,
comments); no behavioral change. `3.5.4` adds Outlook Web host enablement
(outlook.live.com / outlook.office.com / outlook.office365.com via the generic
adapter; Gmail/Proton-specific auto-move paths are inert there). `3.5.5` adds two test-readiness features: the
`autoFetchLinkContent` setting (default on) — when off, the extension makes no
network request for file-extension links found in analyzed mails — and an
opt-in local test recorder (Options → "Canlı test kaydı") that accumulates
analysis results on-device (≤1500 entries) with one-click JSON export.
`3.5.6` adds two recorder fields (native-filter warning match, engine
`latency_ms`) and scopes the warning scan to `[role="main"]` with a 60k-char
cap. `3.5.7` is the pre-test check-up: the generic webmail adapter now reads
inside the main reading region, infers the sender from sender selectors or a
bare address element, and skips nav/aside blocks; recorder gains `cold_start`.
No scoring thresholds, weights or quarantine gates changed in 3.5.3–3.5.8
(engine = 3.5.2). `3.5.8` applies the pilot findings from the live
Gmail/Proton/Outlook run: (1) registry-tier display-brand false positives on
personal names — `data/tr_person_names.json` (13,272 given names + 2,128
surnames, ASCII-normalized) now excludes person-name tokens from the 550k
trademark registry tier and from live-registry candidate export
(`setPersonNames`); (2) Proton adapter merges display name and address when
they live in separate elements; (3) generic adapter strips residual angle
brackets (`Trendyol Kargo<>`) and keeps the visible name when the Outlook
reading pane exposes no address. Adapter test extended to 21 cases; scoring
test covers the person-name stoplist.

`3.5.9` adds the secondary text model and remaining pilot/eval fixes:
(1) `models/mail_aux.json` (0.85 MB, TF-IDF word 1-2 + char_wb 3-5 → L2
logistic regression, trained on the development split only: Nazario 2023-2024
238 phishing + 149 SpamAssassin ham + 44 generic legitimate templates; the
2025 validation split and the synthetic tracks were not used in training);
`PGInference.fromJSON(url, mail, aux)` exposes the combined probability
`mailProbability = max(primary, aux)`, so the Turkish/primary model is never
weakened while classic English phishing text is recovered. Helpers
`mailProbabilityBase` / `mailProbabilityAux` are available for tests. Measured
on the held-out validation split (2025 + half of SA-ham): text AUC
0.981 → 0.993, quarantine recall 0.556 → 0.697, warning-or-above recall
0.758 → 0.890, quarantine FPR 0.000 in both; synthetic legitimate stays
100/100 safe (see `docs/EVAL_RESULTS.md` §8). (2) `emailRules` joined-name
guard: concatenated personal names (`Mehmet Kaya` → `mehmetkaya`,
`Selin Arslan` → `selinarslan`) no longer match registry-tier brand tokens;
a display whose tokens are all person names/functional words skips the
registry tier entirely. (3) `url_features.js` `splitHost` fallback now treats
the last label as the suffix and the previous label as the domain for TLDs
missing from the PSL (e.g. reserved `.example`), so brand impersonation
features and flags work on such test/live hosts. (4) eval harness parity:
`tools/eval/run_eval.js` loads PSL, `data/tr_person_names.json` and
`brand_tokens.meta.fonksiyonel_kelime_filtresi` exactly like `background.js`,
and defaults to the packaged aux model (`--noaux` reverts); the dev/validation
ham split uses a deterministic md5 id hash instead of Python's randomized
`hash()`. No scoring thresholds, weights or quarantine gates changed.
`training/README.md` records the PSL-parity URL retrain experiment: the
retrained model scored higher on the URL probe (0.906 vs 0.825 AUC) but lower
on the real email corpus URL AUC (0.769 vs 0.824) and worse end-to-end recall,
so the production `url_trees.json` was kept. `tools/aux_model_test.js` added
to the suite (load, `max()` composition contract, primary/aux parity on fixed
probes, model copy hash equality, joined name stoplist, `splitHost`).


`3.5.10` = perf + adapter + FP-fuzz fixes. (1) Cold-start stall removed:
`PGMailRules.setBrandTokens` filtered 550,958 tokens with a Shannon-entropy
filter on every service-worker wake (2,625 ms measured; `ensureLocal` runs
before the first analysis). The token Set is now built lazily (only the default-off
TMview candidate layer needs it); cold init 2.88 s -> 0.23 s in Node. The
per-analysis `chrome.storage.local` "cache" (up to 300 full result objects read
and written on every mail) became an in-memory 120-entry cache; settings are
read once per analysis instead of three times; continuous-DOM mutation debounce
has a 600 ms max-wait; the content script sends a throttled WARMUP on user
interaction so the MV3 worker does not sleep between opening mails. (2) Live FP
pilot adapter fixes: Proton sender badge ("Sıfır erişim şifrelemesi ile
kaydedildi") is stripped from the display name; the Outlook generic adapter
excludes recipient fields ("Kime:Siz <own address>") from sender resolution; the
Proton phase-2 (header-enriched) payload keeps attachments/native_warning so an
attachment-based quarantine is not dropped. (3) `tools/fp_fuzz.js` (26
legitimate TR/EN scenarios x 16 mutations = 400 variants) found 64 flagged
legit variants (62 warning, 2 quarantine): text-only warning fired at
`textAdj >= 0.85` on long legitimate transactional mails (primary model scores
0.82-0.99 while aux scores 0.14-0.29), and the BEC gate
`famText && famRule && urlScore >= 50` quarantined a legitimate IBAN/payment
mail that also linked a Google Drive file (URL score 72.5, zero flags).
Adopted: text-only warning threshold 0.85 -> 0.90 and BEC gate requires
`urlScore >= 90 || bestFlags.length >= 1` (fuzz FPs 64 -> 56, quarantine FPs
2 -> 0; real-corpus quarantine recall 0.725 -> 0.707, warning+ 0.920 -> 0.909,
FPR unchanged 0.000; those 7 phish stay in the warning band). Relaxing
counter-evidence without trusted headers was rejected because
`security_scoring_test.js` showed forged auth claims plus attacker-supplied
negative rules could suppress phishing. Adapter tests 21 -> 24; suite 18/18.

`3.5.11` = language-aware text fusion (English calibration). The primary text
model over-scores legitimate English business mail (invoices, orders,
statements: 0.82-0.99) while the secondary model (`mail_aux`, trained with
legitimate templates) scores the same texts 0.14-0.39; `max(primary, aux)` let
the primary false signal through. `lib/inference.js` now detects Turkish text
(Turkish-specific letters, or absence of German umlauts with ö/ü, or >=3
distinct Turkish stem groups for ASCII Turkish) and applies: Turkish ->
`max(primary, aux)`; non-Turkish -> if `aux < 0.45` return `aux` (veto the
primary score), else `max(primary, aux)`. `looksTurkish` is exported and the
fusion contract is pinned in `tools/aux_model_test.js` (EN phishing 0.8049,
EN legit security alert 0.1273, TR legit 0.3051, EN legit invoice 0.1441,
ASCII TR phishing 0.9703). Measured on the held-out validation split: text
AUC 0.9933 -> 0.9928, phish >=0.85 106/162 unchanged, phish >=0.70 151 -> 150,
ham >=0.50 5 -> 4; end-to-end eval metrics identical to 3.5.10 (REAL all
quarantine recall 0.707, warning+ 0.909, FPR 0.000; validation 0.684 / 0.890).
Fuzz (400 legitimate TR/EN variants): flagged 56 (14.0%) -> 34 (8.5%), all in
the warning band, quarantine FPs 0; remaining 34 are legitimate IBAN / bank
account-change / password-reset mails with BEC-style wording (kept as warning
by design; no auto-move). Retraining aux with 13 extra legitimate templates
was tried and rejected (validation pos>=0.7 127 -> 112-118, no fuzz gain).
Suite 18/18; adapter test 24 cases.
