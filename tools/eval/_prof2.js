// _prof2.js — analyzeMail içindeki global çağrıları sarmalayıp süre dökümü çıkarır.
"use strict";
const fs = require("fs"), path = require("path");
const EXT = path.resolve(__dirname, "../../extension");
["util", "url_features", "mail_rules", "headers", "scoring", "intel", "inference", "pipeline", "eml"]
  .forEach((m) => require(path.join(EXT, "lib", m + ".js")));
const readJSON = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const inf = globalThis.PGInference.fromJSON(readJSON(path.join(EXT, "models/url_trees.json")), readJSON(path.join(EXT, "models/mail_linear.json")));
const bt = readJSON(path.join(EXT, "data/brand_tokens.json"));
globalThis.PGPipeline.init({ inference: inf, popular: readJSON(path.join(EXT, "data/popular.json")), brandTokens: new Set(bt.tokens) });

const stat = {};
function wrap(ns, name) {
  const o = globalThis[ns]; if (!o || typeof o[name] !== "function") return;
  const orig = o[name];
  o[name] = function (...a) {
    const t = process.hrtime.bigint();
    try { return orig.apply(this, a); }
    finally {
      const k = ns + "." + name;
      stat[k] = (stat[k] || 0) + Number(process.hrtime.bigint() - t) / 1e6;
    }
  };
}
const map = {
  PGUrlFeatures: ["extract", "features", "signalBoost", "defang", "normalize"],
  PGMailRules: ["ruleScore", "emailRules", "cleanBody", "maskPii", "registeredDomain", "isTrustedDomain", "brandCandidates"],
  PGHeaders: ["analyze"], PGScoring: ["scoreMail", "urlFlags"], PGIntel: ["check"], PGInference: [],
};
for (const [ns, fns] of Object.entries(map)) for (const f of fns) wrap(ns, f);
wrap("PGPipeline", "analyzeUrl");

const raw = fs.readFileSync(path.join(__dirname, "corpus", process.argv[2] || "real_phish/nz_0017.eml"), "latin1");
const mail = globalThis.PGEML.parse(raw);
const t = process.hrtime.bigint();
const res = globalThis.PGPipeline.analyzeMail(mail, {});
const total = Number(process.hrtime.bigint() - t) / 1e6;
console.log("analyzeMail: %s ms  score=%s band=%s", total.toFixed(1), res.score, res.band);
const rows = Object.entries(stat).sort((a, b) => b[1] - a[1]);
for (const [k, v] of rows.slice(0, 12)) console.log("  %-34s %8.1f ms", k, v);
