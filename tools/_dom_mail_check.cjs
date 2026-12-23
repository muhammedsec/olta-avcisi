// _dom_mail_check.cjs — 3 gerçek EML'i DOM benzeri (ek yok, source dom, untrusted headers) koşar
"use strict";
const fs = require("fs"), path = require("path"), glob = require("fs");
const ROOT = "C:/Users/pentester/Desktop/oltaavcisi", EXT = path.join(ROOT, "extension");
for (const f of ["lib/util.js", "lib/url_features.js", "lib/mail_rules.js", "lib/headers.js", "lib/scoring.js", "lib/intel.js", "lib/inference.js", "lib/pipeline.js", "lib/eml.js"]) require(path.join(EXT, f));
const R = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
globalThis.PGUrlFeatures.init(fs.readFileSync(path.join(EXT, "data/psl.txt"), "utf8"));
const pn = R(path.join(EXT, "data/tr_person_names.json"));
globalThis.PGMailRules.setPersonNames((pn.names || []).concat(pn.surnames || []));
const btRaw = R(path.join(EXT, "data/brand_tokens.json"));
if (btRaw.meta && btRaw.meta.fonksiyonel_kelime_filtresi) globalThis.PGMailRules.setFunctionalWords(btRaw.meta.fonksiyonel_kelime_filtresi);
const inf = globalThis.PGInference.fromJSON(R(path.join(EXT, "models/url_trees.json")), R(path.join(EXT, "models/mail_linear.json")), R(path.join(EXT, "models/aux_model.json".replace("aux_model", "mail_aux"))));
globalThis.PGPipeline.init({ inference: inf, popular: R(path.join(EXT, "data/popular.json")), brandTokens: new Set(btRaw.tokens || btRaw) });
const dir = "C:/Users/pentester/Downloads";
const pats = ["Abacus", "Proton Mail account", "ChatGPT Plus"];
for (const f of fs.readdirSync(dir)) {
  if (!pats.some((p) => f.includes(p)) || !f.endsWith(".eml")) continue;
  const m = globalThis.PGEML.parse(fs.readFileSync(path.join(dir, f), "latin1"));
  m.attachments = []; m.attachment_input_status = "complete"; m.source = "dom"; m.header_list = undefined; m.header_provenance = undefined;
  const r = globalThis.PGPipeline.analyzeMail(m, {});
  console.log(f.slice(0, 55), "| score", r.score, "band", r.band, "| text", r.text_prob, "url", r.url_score, "rule", r.rule_delta, "| policy", r.policy, "| flags", JSON.stringify(r._debug.url_flags), "| db", r.display_brand_hit, r.display_brand_tier);
}
