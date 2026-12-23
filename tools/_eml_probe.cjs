// _eml_probe.cjs — kullanıcı .eml dosyalarını debug'lı analiz eder
"use strict";
const fs = require("fs"), path = require("path");
const ROOT = "C:/Users/pentester/Desktop/oltaavcisi", EXT = path.join(ROOT, "extension");
for (const f of ["lib/util.js", "lib/url_features.js", "lib/mail_rules.js", "lib/headers.js", "lib/scoring.js", "lib/intel.js", "lib/inference.js", "lib/pipeline.js", "lib/eml.js"]) require(path.join(EXT, f));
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

const files = process.argv.slice(2);
for (const f of files) {
  const raw = fs.readFileSync(f, "latin1");
  const m = globalThis.PGEML.parse(raw);
  console.log("\n==================================================");
  console.log("FILE", path.basename(f));
  console.log("from:", m.from, "| subject:", (m.subject || "").slice(0, 80));
  console.log("links:", (m.links || []).length, "| headers keys:", Object.keys(m.headers || {}).slice(0, 6), "| source:", m.source);
  const text = (m.subject || "") + "\n" + globalThis.PGMailRules.maskPii(globalThis.PGMailRules.cleanBody(m.body || ""));
  console.log("text tokens:", text.split(/\s+/).filter(Boolean).length, "base:", inf.mailProbabilityBase(text).toFixed(4), "aux:", inf.mailProbabilityAux(text).toFixed(4), "fused:", inf.mailProbability(text).toFixed(4));
  console.log("rules:", JSON.stringify(globalThis.PGMailRules.emailRules({ subject: m.subject, from: m.from, body: m.body, headers: m.headers || {} }, globalThis.PGPipeline.analyzeUrls(m.links || [], globalThis.PGMailRules._domainOf(m.from)), { brandTokens: new Set(btRaw.tokens || btRaw) })));
  const r = globalThis.PGPipeline.analyzeMail(m, {});
  console.log(`RESULT score=${r.score} band=${r.band} policy=${r.policy} text_prob=${r.text_prob} text_adj=${r.text_adjusted} tokens=${r.tokens} url_score=${r.url_score} rule=${r.rule_delta}`);
  console.log("top_url:", r.top_url);
  console.log("flags:", JSON.stringify(r._debug.url_flags));
  console.log("reasons:", JSON.stringify(r.reasons));
  console.log("url_reasons:", JSON.stringify(r.url_reasons));
  console.log("headers:", JSON.stringify(r.headers ? { trusted: r.headers.trusted, available: r.headers.available, summary: r.headers.summary, auth: r.headers.auth, strong: r.headers.strong, delta: r.headers.delta, reasons: r.headers.reasons } : null));
  // en yüksek URL'ler
  const urls = globalThis.PGPipeline.analyzeUrls(m.links || [], globalThis.PGMailRules._domainOf(m.from));
  for (const u of (urls.urls || []).slice().sort((a, b) => (b.score || 0) - (a.score || 0)).slice(0, 5)) {
    console.log(`  URL score=${u.score} rule=${u.rule_score || 0} same=${!!u.same_domain} ${u.url.slice(0, 110)} | reasons=${JSON.stringify((u.reasons || []).slice(0, 5))} | flags=${JSON.stringify(globalThis.PGScoring.urlFlags(u.features, u.url))}`);
  }
}
