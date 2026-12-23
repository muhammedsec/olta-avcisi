// _fp_probe.cjs — geçici FP avı koşucusu (proje kopyasına dokunmaz)
"use strict";
const fs = require("fs"), path = require("path");
const ROOT = path.resolve(__dirname, ".."), EXT = path.join(ROOT, "extension");
for (const f of ["lib/util.js", "lib/url_features.js", "lib/mail_rules.js", "lib/headers.js", "lib/scoring.js", "lib/intel.js", "lib/inference.js", "lib/pipeline.js"]) require(path.join(EXT, f));
const R = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
globalThis.PGUrlFeatures.init(fs.readFileSync(path.join(EXT, "data/psl.txt"), "utf8"));
const pn = R(path.join(EXT, "data/tr_person_names.json"));
globalThis.PGMailRules.setPersonNames((pn.names || []).concat(pn.surnames || []));
const btRaw = R(path.join(EXT, "data/brand_tokens.json"));
if (btRaw.meta && btRaw.meta.fonksiyonel_kelime_filtresi) globalThis.PGMailRules.setFunctionalWords(btRaw.meta.fonksiyonel_kelime_filtresi);
const urlModel = R(path.join(EXT, "models/url_trees.json"));
const mailModel = R(path.join(EXT, "models/mail_linear.json"));
const auxModel = R(path.join(EXT, "models/mail_aux.json"));
const popular = R(path.join(EXT, "data/popular.json"));
const inf = globalThis.PGInference.fromJSON(urlModel, mailModel, auxModel);
globalThis.PGPipeline.init({ inference: inf, popular, brandTokens: new Set(btRaw.tokens || btRaw) });

const mode = process.argv[2] || "mail";
const input = process.argv[3] ? JSON.parse(fs.readFileSync(process.argv[3], "utf8")) : null;

function showMail(m) {
  const mail = { subject: m.subject, from: m.from, body: m.body, links: m.links || [], headers: m.headers || {}, source: m.source || "dom" };
  const r = globalThis.PGPipeline.analyzeMail(mail, {});
  const d = r._debug || {};
  console.log(`\n=== ${m.id || "?"} ===`);
  console.log(`score=${r.score} band=${r.band} text_prob=${r.text_prob} text_adj=${d.text_adjusted} tokens=${d.tokens} url_score=${r.url_score} rule=${r.rule_delta} policy=${r.policy}`);
  console.log(`from=${JSON.stringify(m.from)}`);
  console.log(`top_url=${r.top_url} flags=${JSON.stringify(d.url_flags || [])} dbHit=${r.display_brand_hit} tier=${r.display_brand_tier}`);
  console.log(`reasons=${JSON.stringify((r.reasons || []).slice(0, 10))}`);
  if (r.url_reasons && r.url_reasons.length) console.log(`url_reasons=${JSON.stringify(r.url_reasons.slice(0, 8))}`);
}

if (mode === "url") {
  const urls = input || [];
  for (const u of urls) {
    const r = globalThis.PGPipeline.analyzeUrl(u);
    console.log(`URL ${u}\n  score=${r.score} prob=${r.model_prob} flags=${JSON.stringify(r.features ? globalThis.PGScoring.urlFlags(r.features, u) : [])}\n  reasons=${JSON.stringify((r.reasons || []).slice(0, 8))}`);
  }
} else if (mode === "mail") {
  for (const m of (input || [])) showMail(m);
} else if (mode === "text") {
  for (const t of (input || [])) {
    const text = t.subject + "\n" + globalThis.PGMailRules.maskPii(globalThis.PGMailRules.cleanBody(t.body));
    console.log(`\nTEXT ${t.id || "?"}: base=${inf.mailProbabilityBase(text).toFixed(4)} aux=${inf.mailProbabilityAux(text).toFixed(4)} fused=${inf.mailProbability(text).toFixed(4)}`);
  }
}
