#!/usr/bin/env node
// run_eval.js — Olta Avcisi korpus degerlendirme kosucusu (headless, ag YOK)
// Kullanim: node run_eval.js [--limit N] [--out results.jsonl]
"use strict";
const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "../..");
const EXT = path.join(ROOT, "extension");

// Modul kayit sirasi onemli (globalThis.PG* zinciri)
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
const ARGS = process.argv.slice(2);
const argOf = (name, def) => { const i = ARGS.indexOf(name); return i >= 0 ? ARGS[i + 1] : def; };
const URLMODEL_PATH = argOf("--urlmodel", path.join(EXT, "models/url_trees.json"));
const AUXMODEL_PATH = ARGS.includes("--noaux") ? "" :
  argOf("--auxmodel", fs.existsSync(path.join(EXT, "models/mail_aux.json")) ? path.join(EXT, "models/mail_aux.json") : "");
const urlModel = readJSON(URLMODEL_PATH);
const mailModel = readJSON(path.join(EXT, "models/mail_linear.json"));
const popular = readJSON(path.join(EXT, "data/popular.json"));
const btRaw = readJSON(path.join(EXT, "data/brand_tokens.json"));
const brandTokens = new Set(Array.isArray(btRaw) ? btRaw : btRaw.tokens);
// Canlı eklenti paritesi (background.js): PSL, kişi adı stoplist'i, işlev kelimeleri yüklenir.
globalThis.PGUrlFeatures.init(fs.readFileSync(path.join(EXT, "data/psl.txt"), "utf8"));
try {
  const pn = readJSON(path.join(EXT, "data/tr_person_names.json"));
  globalThis.PGMailRules.setPersonNames((pn.names || []).concat(pn.surnames || []));
} catch { /* opsiyonel */ }
if (btRaw.meta && btRaw.meta.fonksiyonel_kelime_filtresi) {
  globalThis.PGMailRules.setFunctionalWords(btRaw.meta.fonksiyonel_kelime_filtresi);
}

const t0 = Date.now();
const auxModel = AUXMODEL_PATH ? readJSON(path.resolve(AUXMODEL_PATH)) : null;
// Canlı eklenti ile aynı birleşim: fromJSON(url, mail, aux) → mailProbability = max(birincil, ikincil).
const inf = globalThis.PGInference.fromJSON(urlModel, mailModel, auxModel || undefined);
const initInfo = globalThis.PGPipeline.init({ inference: inf, popular, brandTokens });
const loadMs = Date.now() - t0;

const args = process.argv.slice(2);
const getArg = (name, def) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : def;
};
const LIMIT = parseInt(getArg("--limit", "0"), 10) || 0;
const OUT = getArg("--out", path.join(__dirname, "results.jsonl"));
const MANIFEST = path.join(__dirname, "corpus", "manifest.jsonl");

const rows = fs.readFileSync(MANIFEST, "utf8").split(/\r?\n/).filter(Boolean).map(JSON.parse);
const use = LIMIT ? rows.slice(0, LIMIT) : rows;

const out = fs.openSync(OUT, "w");
let ok = 0, fail = 0, n = 0;
const byTrack = {};
const tStart = Date.now();

for (const row of use) {
  n++;
  const abs = path.join(__dirname, row.path);
  let rec = {
    id: row.id, label: row.label, track: row.track, source: row.source,
    score: null, band: "error", text_prob: null, url_score: null,
    rule_delta: null, display_brand_hit: null, insufficient: null,
    policy: null, display_brand: null, from_domain: null, url_flags: [],
    links: 0, ms: null, error: null, reasons: [],
  };
  try {
    const raw = fs.readFileSync(abs, "latin1");
    const mail = globalThis.PGEML.parse(raw);
    const a = process.hrtime.bigint();
    const res = globalThis.PGPipeline.analyzeMail(mail, {});
    const b = process.hrtime.bigint();
    rec.score = res.score;
    rec.band = res.band;
    rec.text_prob = res.text_prob;
    rec.url_score = res.url_score;
    rec.url_score_raw = res.url_score_raw != null ? res.url_score_raw : res.url_score;
    rec.rule_delta = res.rule_delta;
    rec.display_brand_hit = res.display_brand_hit;
    rec.insufficient = res.insufficient;
    rec.policy = res.policy;
    rec.display_brand = res.display_brand;
    rec.from_domain = res.mail_from_domain;
    rec.url_flags = (res._debug && res._debug.url_flags) || [];
    rec.text_adjusted = res.text_adjusted != null ? res.text_adjusted : null;
    rec.tokens = res.tokens != null ? res.tokens : null;
    rec.top_url = res.top_url || null;
    rec.links = (mail.links || []).length;
    rec.ms = Number(b - a) / 1e6;
    rec.reasons = (res.reasons || []).slice(0, 5);
    ok++;
    byTrack[row.track] = byTrack[row.track] || { n: 0, band: {} };
    byTrack[row.track].n++;
    byTrack[row.track].band[res.band] = (byTrack[row.track].band[res.band] || 0) + 1;
  } catch (e) {
    rec.error = String(e && e.message || e).slice(0, 200);
    fail++;
  }
  fs.writeSync(out, JSON.stringify(rec) + "\n");
  if (n % 100 === 0) {
    const el = (Date.now() - tStart) / 1000;
    process.stderr.write(`  ${n}/${use.length} | ${el.toFixed(0)}s | ${(n / el).toFixed(1)} mail/s\n`);
  }
}
fs.closeSync(out);

console.log(JSON.stringify({
  model_load_ms: loadMs,
  pipeline: initInfo,
  total: use.length, ok, fail,
  elapsed_s: Math.round((Date.now() - tStart) / 1000),
  by_track: byTrack,
  out: OUT,
}, null, 2));
