#!/usr/bin/env node
// Realist mesru (HAM) benchmark kosucusu — Olta Avcisi cekirdek pipeline.
// Kullanim:
//   node run_benchmark.js [--trusted-auth] [--ext <extension_dir>] [--out <jsonl>] [--summary <json>] [--noaux]
// EML modu (varsayilan): tools/eval/run_eval.js ile ayni (ham EML; auth beyanlari guvenilmez).
// --trusted-auth: Gmail API'nin alici kaynakli Authentication-Results yolunu modeller
//                 (source=gmail-api + header_list); canli Gmail davranisini temsil eder.
"use strict";
const fs = require("fs");
const path = require("path");

const HERE = __dirname;
const ROOT = path.resolve(HERE, "../..");
const ARGS = process.argv.slice(2);
const argOf = (name, def) => { const i = ARGS.indexOf(name); return i >= 0 ? ARGS[i + 1] : def; };
const EXT = path.resolve(argOf("--ext", path.join(ROOT, "extension")));
const TRUSTED = ARGS.includes("--trusted-auth");
const OUT = argOf("--out", path.join(HERE, TRUSTED ? "results_trusted.jsonl" : "results_eml.jsonl"));
const SUMMARY = argOf("--summary", path.join(HERE, TRUSTED ? "summary_trusted.json" : "summary_eml.json"));
const MANIFEST = argOf("--manifest", path.join(HERE, "manifest.jsonl"));

// Modul kayit sirasi onemli (globalThis.PG* zinciri) — tools/eval/run_eval.js ile ayni.
require(path.join(EXT, "lib/util.js"));
require(path.join(EXT, "lib/url_features.js"));
require(path.join(EXT, "lib/mail_rules.js"));
require(path.join(EXT, "lib/headers.js"));
require(path.join(EXT, "lib/scoring.js"));
require(path.join(EXT, "lib/intel.js"));
require(path.join(EXT, "lib/inference.js"));
require(path.join(EXT, "lib/pipeline.js"));
require(path.join(EXT, "lib/eml.js"));

const readJSON = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const urlModel = readJSON(path.join(EXT, "models/url_trees.json"));
const mailModel = readJSON(path.join(EXT, "models/mail_linear.json"));
const auxModel = ARGS.includes("--noaux") ? null : readJSON(path.join(EXT, "models/mail_aux.json"));
const popular = readJSON(path.join(EXT, "data/popular.json"));
const btRaw = readJSON(path.join(EXT, "data/brand_tokens.json"));
const brandTokens = new Set(Array.isArray(btRaw) ? btRaw : btRaw.tokens);
globalThis.PGUrlFeatures.init(fs.readFileSync(path.join(EXT, "data/psl.txt"), "utf8"));
try {
  const pn = readJSON(path.join(EXT, "data/tr_person_names.json"));
  globalThis.PGMailRules.setPersonNames((pn.names || []).concat(pn.surnames || []));
} catch { /* opsiyonel */ }
if (btRaw.meta && btRaw.meta.fonksiyonel_kelime_filtresi) {
  globalThis.PGMailRules.setFunctionalWords(btRaw.meta.fonksiyonel_kelime_filtresi);
}
// Offline harness paritesi: istihbarat listesi yuklenmez (run_eval.js gibi).
globalThis.PGIntel.init({ urls: [], domains: [] });
const inf = globalThis.PGInference.fromJSON(urlModel, mailModel, auxModel || undefined);
const initInfo = globalThis.PGPipeline.init({ inference: inf, popular, brandTokens });

const rows = fs.readFileSync(MANIFEST, "utf8").split(/\r?\n/).filter(Boolean).map(JSON.parse);
const out = fs.openSync(OUT, "w");
const records = [];
let ok = 0, fail = 0;

for (const row of rows) {
  const abs = path.join(HERE, row.path);
  const rec = {
    id: row.id, category: row.category, difficulty: row.difficulty, label: 0,
    expected: "safe", note: row.note,
    score: null, band: "error", text_prob: null, text_adjusted: null, tokens: null,
    url_score: null, url_score_raw: null, rule_delta: null, policy: null,
    display_brand_hit: null, display_brand: null, from_domain: null,
    header_available: null, header_trusted: null, header_summary: null,
    url_flags: [], links: 0, top_url: null, ms: null, error: null, reasons: [],
  };
  try {
    const raw = fs.readFileSync(abs, "latin1");
    const mail = globalThis.PGEML.parse(raw);
    if (TRUSTED) {
      // Gmail API'nin alici kaynakli A-R yolunu simüle et: source + header_list.
      mail.source = "gmail-api";
      mail.provenance = "gmail-api";
      mail.header_list = mail.raw_headers;
      mail.header_provenance = { source: "gmail-api", authentication_validated: false };
    }
    const a = process.hrtime.bigint();
    const res = globalThis.PGPipeline.analyzeMail(mail, {});
    const b = process.hrtime.bigint();
    rec.score = res.score;
    rec.band = res.band;
    rec.text_prob = res.text_prob;
    rec.text_adjusted = res.text_adjusted;
    rec.tokens = res.tokens;
    rec.url_score = res.url_score;
    rec.url_score_raw = res.url_score_raw;
    rec.rule_delta = res.rule_delta;
    rec.policy = res.policy;
    rec.display_brand_hit = res.display_brand_hit;
    rec.display_brand = res.display_brand;
    rec.from_domain = res.mail_from_domain;
    rec.header_available = res.header_available;
    rec.header_trusted = !!(res.headers && res.headers.trusted);
    rec.header_summary = res.headers && res.headers.summary || null;
    rec.url_flags = (res._debug && res._debug.url_flags) || [];
    rec.top_url = res.top_url || null;
    rec.links = (mail.links || []).length;
    rec.ms = Number(b - a) / 1e6;
    rec.reasons = (res.reasons || []).slice(0, 8);
    ok++;
  } catch (e) {
    rec.error = String(e && e.message || e).slice(0, 300);
    fail++;
  }
  fs.writeSync(out, JSON.stringify(rec) + "\n");
  records.push(rec);
}
fs.closeSync(out);

const byBand = {}, byCategory = {};
for (const r of records) {
  byBand[r.band] = (byBand[r.band] || 0) + 1;
  const c = byCategory[r.category] = byCategory[r.category] || { n: 0, band: {}, max_score: 0, ids: [] };
  c.n++; c.band[r.band] = (c.band[r.band] || 0) + 1;
  c.max_score = Math.max(c.max_score, r.score || 0);
  if (r.band !== "safe") c.ids.push(r.id + " (" + r.band + ", " + r.score + ")");
}
const nonSafe = records.filter((r) => r.band !== "safe").sort((a, b) => (b.score || 0) - (a.score || 0));
const summary = {
  date: "2026-12-25",
  mode: TRUSTED ? "trusted-auth (Gmail API receiver A-R)" : "eml-import (offline harness parity)",
  extension: EXT,
  pipeline: initInfo,
  total: records.length, ok, fail,
  bands: byBand,
  safe_rate: +(records.filter((r) => r.band === "safe").length / Math.max(1, records.length)).toFixed(4),
  warning_plus: nonSafe.length,
  quarantine: records.filter((r) => r.band === "quarantine").length,
  by_category: byCategory,
  non_safe: nonSafe.map((r) => ({
    id: r.id, category: r.category, band: r.band, score: r.score, text_prob: r.text_prob,
    url_score: r.url_score, rule_delta: r.rule_delta, policy: r.policy, url_flags: r.url_flags,
    top_url: r.top_url, reasons: r.reasons,
  })),
  top_scores: records.slice().sort((a, b) => (b.score || 0) - (a.score || 0)).map((r) => ({
    id: r.id, band: r.band, score: r.score, text_prob: r.text_prob, url_score: r.url_score,
    rule_delta: r.rule_delta, policy: r.policy, url_flags: r.url_flags,
  })),
};
fs.writeFileSync(SUMMARY, JSON.stringify(summary, null, 2), "utf8");
console.log(JSON.stringify({
  mode: summary.mode, total: summary.total, ok, fail, bands: summary.bands,
  safe_rate: summary.safe_rate, warning_plus: summary.warning_plus, quarantine: summary.quarantine,
  out: OUT, summary: SUMMARY,
}, null, 2));
if (nonSafe.length) {
  console.log("\nNON-SAFE:");
  for (const r of nonSafe) {
    console.log(`  ${r.id} | ${r.band} | score=${r.score} | pText=${r.text_prob} | u=${r.url_score} | rule=${r.rule_delta} | flags=${(r.url_flags || []).join(",")} | ${r.policy}`);
  }
}
