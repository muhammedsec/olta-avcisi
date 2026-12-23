// _probe_crude.js — crude kacislarinin URL/ozellik dokumu
"use strict";
const fs = require("fs"), path = require("path");
const EXT = path.resolve(__dirname, "../../extension");
["util", "url_features", "mail_rules", "headers", "scoring", "intel", "inference", "pipeline", "eml"]
  .forEach((m) => require(path.join(EXT, "lib", m + ".js")));
const readJSON = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const inf = globalThis.PGInference.fromJSON(readJSON(path.join(EXT, "models/url_trees.json")), readJSON(path.join(EXT, "models/mail_linear.json")));
const bt = readJSON(path.join(EXT, "data/brand_tokens.json"));
globalThis.PGPipeline.init({ inference: inf, popular: readJSON(path.join(EXT, "data/popular.json")), brandTokens: new Set(bt.tokens) });

const rows = fs.readFileSync(path.join(__dirname, "results.jsonl"), "utf8").split(/\r?\n/).filter(Boolean).map(JSON.parse);
const miss = rows.filter((r) => r.track === "synth_crude" && r.band !== "quarantine" && r.band !== "warning").slice(0, 8);
for (const r of miss) {
  const raw = fs.readFileSync(path.join(__dirname, "corpus", r.id), "latin1");
  const mail = globalThis.PGEML.parse(raw);
  const u = (mail.links || [])[0] || "";
  const vec = u ? globalThis.PGUrlFeatures.extract(u) : null;
  const f = u ? globalThis.PGUrlFeatures.features(u) : {};
  const a = u ? globalThis.PGPipeline.analyzeUrl(u) : null;
  console.log("--------------------------------------------------");
  console.log("id=%s score=%s band=%s text=%s links=%d", r.id, r.score, r.band, r.text_prob, r.links);
  console.log("  subject=%s", String(mail.subject || "").slice(0, 60));
  console.log("  url=%s", u.slice(0, 90));
  const interesting = Object.entries(f).filter(([k, v]) => v === 1 || (typeof v === "number" && v > 1)).map(([k, v]) => k + "=" + v);
  console.log("  feats=%s", interesting.join(" ") || "(yok)");
  console.log("  analyzeUrl score=%s reasons=%s", a && a.score, a && (a.reasons || []).join(" | ").slice(0, 160));
  console.log("  pipeline reasons=%s", (r.reasons || []).join(" | ").slice(0, 200));
}
