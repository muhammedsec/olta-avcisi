// _urlwhy.js — neden 100? gerekçe + özellik dökümü.
"use strict";
const fs = require("fs"), path = require("path");
const EXT = path.resolve(__dirname, "../../extension");
["util", "url_features", "mail_rules", "headers", "scoring", "intel", "inference", "pipeline", "eml"]
  .forEach((m) => require(path.join(EXT, "lib", m + ".js")));
const J = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
globalThis.PGPipeline.init({
  inference: globalThis.PGInference.fromJSON(J(path.join(EXT, "models/url_trees.json")), J(path.join(EXT, "models/mail_linear.json"))),
  popular: J(path.join(EXT, "data/popular.json")),
  brandTokens: new Set(J(path.join(EXT, "data/brand_tokens.json")).tokens),
});

const urls = process.argv.slice(2);
for (const u of urls) {
  const vec = globalThis.PGUrlFeatures.extract(u);
  const f = globalThis.PGUrlFeatures.features(u);
  const prob = globalThis.PGInference.fromJSON; // noop
  const r = globalThis.PGPipeline.analyzeUrl(u);
  console.log("==================================================");
  console.log(u);
  console.log("  score:", r.score, "| reasons:", (r.reasons || []).join(" · "));
  const on = Object.entries(f).filter(([, v]) => v === 1).map(([k]) => k);
  const num = Object.entries(f).filter(([, v]) => typeof v === "number" && v !== 0 && v !== 1);
  console.log("  bayraklar:", on.join(", ") || "-");
  console.log("  sayisal:", num.map(([k, v]) => k + "=" + v).join(", "));
}
