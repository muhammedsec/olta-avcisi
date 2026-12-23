// k_local_check.cjs — K-01..K-05'i canlı DOM benzeri gövdeyle puanla
"use strict";
const fs = require("fs"), path = require("path");
const ROOT = "C:/Users/pentester/Desktop/oltaavcisi", EXT = path.join(ROOT, "extension");
for (const f of ["lib/util.js", "lib/url_features.js", "lib/mail_rules.js", "lib/headers.js", "lib/scoring.js", "lib/intel.js", "lib/inference.js", "lib/pipeline.js", "lib/eml.js"]) require(path.join(EXT, f));
const R = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const urlModel = R(path.join(EXT, "models/url_trees.json"));
const mailModel = R(path.join(EXT, "models/mail_linear.json"));
const auxModel = R(path.join(EXT, "models/mail_aux.json"));
const popular = R(path.join(EXT, "data/popular.json"));
const btRaw = R(path.join(EXT, "data/brand_tokens.json"));
globalThis.PGUrlFeatures.init(fs.readFileSync(path.join(EXT, "data/psl.txt"), "utf8"));
const pn = R(path.join(EXT, "data/tr_person_names.json"));
globalThis.PGMailRules.setPersonNames((pn.names || []).concat(pn.surnames || []));
if (btRaw.meta && btRaw.meta.fonksiyonel_kelime_filtresi) globalThis.PGMailRules.setFunctionalWords(btRaw.meta.fonksiyonel_kelime_filtresi);
const inf = globalThis.PGInference.fromJSON(urlModel, mailModel, auxModel);
globalThis.PGPipeline.init({ inference: inf, popular, brandTokens: new Set(btRaw.tokens || btRaw) });
function stripHtml(html) {
  return String(html || "").replace(/<(script|style)[\s\S]*?<\/\1>/gi, " ").replace(/<br\s*\/?>|<\/p>|<\/div>/gi, "\n")
    .replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/[ \t]+/g, " ").trim();
}
const ids = process.argv.slice(2).length ? process.argv.slice(2) : ["K-01", "K-02", "K-03", "K-04", "K-05"];
for (const id of ids) {
  const mail = globalThis.PGEML.parse(fs.readFileSync(path.join(ROOT, "test-results/corpus", id + ".eml"), "latin1"));
  const m2 = Object.assign({}, mail, { body: stripHtml(mail.body_html), headers: {} });
  const r = globalThis.PGPipeline.analyzeMail(m2, {});
  console.log(`\n${id}: score=${r.score} band=${r.band} text_prob=${r.text_prob} text_adj=${r.text_adjusted} tokens=${r.tokens} rule=${r.rule_delta}`);
  console.log(`  from=${JSON.stringify(m2.from)} policy=${r.policy}`);
  console.log(`  url=${r.top_url} url_score=${r.url_score} flags=${JSON.stringify(r._debug.url_flags)}`);
  console.log(`  reasons=${JSON.stringify((r.reasons || []).slice(0, 7))}`);
}
