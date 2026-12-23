// extract_features.cjs — URL veri setini 38 özellik vektörüne çevir.
// Tek kaynak: extension/lib/url_features.js (eğitim ile çıkarım birebir aynı çıkarıcıyı kullanır).
// PSL PARİTESİ: canlı eklenti background.js'te PGUrlFeatures.init(psl) çağırır; eğitim de
// aynı PSL ile çıkarır. (Eski sürüm PSL'siz çıkarıyordu → train/serve skew; düzeltildi.)
"use strict";
const fs = require("fs");
const path = require("path");
const fileURLToPath = (p) => path.resolve(__dirname, p);

const EXT = path.resolve(__dirname, "..", "extension", "lib");
require(path.join(EXT, "url_features.js"));
const PSL = fs.readFileSync(path.resolve(__dirname, "..", "extension", "data", "psl.txt"), "utf8");
globalThis.PGUrlFeatures.init(PSL);

const TSV = fileURLToPath(process.argv[2] || "data/url_dataset.tsv");
const OUT = fileURLToPath(process.argv[3] || "data/features.jsonl");

const names = globalThis.PGUrlFeatures.FEATURE_NAMES;

const lines = fs.readFileSync(TSV, "utf8").split(/\r?\n/);
let skipped = 0, written = 0;
const out = fs.openSync(OUT, "w");

for (let i = 1; i < lines.length; i++) {
  const line = lines[i];
  if (!line) continue;
  const parts = line.split("\t");
  if (parts.length < 2) continue;
  const url = parts[0];
  const label = parts[1];
  const f = globalThis.PGUrlFeatures.features(url);
  if (!f) { skipped++; continue; }
  const feat = names.map((k) => (f[k] || 0));
  fs.writeSync(out, JSON.stringify({ url, label, feat }) + "\n");
  written++;
  if (written % 10000 === 0) process.stderr.write(`  ${written}\n`);
}

fs.closeSync(out);
console.log(`features.jsonl: ${written} yazıldı, ${skipped} geçersiz URL atlandı (${names.length} özellik)`);