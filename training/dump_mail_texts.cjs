// dump_mail_texts.cjs — EML korpusundan metin dökümü (aux metin modeli eğitimi için).
// PGEML.parse kullanır → eğitim ile çıkarım aynı gövde çıkarımı (parite).
// Çıktı: training/data/mail_texts.jsonl  {id, track, source, split, label, subject, body}
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const ROOT = path.resolve(__dirname, "..");
const EXT = path.join(ROOT, "extension", "lib");
require(path.join(EXT, "util.js"));
require(path.join(EXT, "eml.js"));

const EVAL = path.join(ROOT, "tools", "eval");
const manifest = fs.readFileSync(path.join(EVAL, "corpus", "manifest.jsonl"), "utf8")
  .split(/\r?\n/).filter(Boolean).map(JSON.parse);

function hamSplit(id) {
  const h = crypto.createHash("md5").update(id).digest("hex").slice(0, 8);
  return (parseInt(h, 16) % 2 === 0) ? "dev" : "val";
}
function splitOf(row) {
  if (row.track === "real_phish") return (row.source === "nazario-2023" || row.source === "nazario-2024") ? "dev" : "val";
  if (row.track === "real_ham") return hamSplit(row.id);
  return row.track;
}

const out = [];
for (const row of manifest) {
  const p = path.join(EVAL, row.path);
  if (!fs.existsSync(p)) continue;
  const m = globalThis.PGEML.parse(fs.readFileSync(p, "latin1"));
  out.push({ id: row.id, track: row.track, source: row.source, split: splitOf(row), label: row.label,
    subject: m.subject || "", body: m.body || "", body_html: m.body_html || "" });
}
// Pilot mailleri (varsa) — yalnız sanity kontrolü için, eğitime girmez.
const pilotDir = path.join(ROOT, "test-results", "corpus");
if (fs.existsSync(pilotDir)) {
  for (const id of ["T-01", "T-02", "T-03"]) {
    const p = path.join(pilotDir, id + ".eml");
    if (!fs.existsSync(p)) continue;
    const m = globalThis.PGEML.parse(fs.readFileSync(p, "latin1"));
    out.push({ id: "pilot/" + id, track: "pilot", source: "pilot", split: "pilot", label: id === "T-02" ? 0 : 1,
      subject: m.subject || "", body: m.body || "", body_html: m.body_html || "" });
  }
}
const dest = path.join(__dirname, "data", "mail_texts.jsonl");
fs.writeFileSync(dest, out.map((r) => JSON.stringify(r)).join("\n") + "\n");
console.log("mail_texts.jsonl:", out.length, "kayıt");
