// scenario_probe.js — gerçek dünya senaryoları: yeni kapılar aşırı mı ateşliyor?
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

const CASES = [
  ["meşru banka linki", "https://www.akbank.com/tr-tr/sayfalar/default.aspx", 0],
  ["lookalike domain", "https://akbank-23.com/giris", 1],
  ["marka + ücretsiz hosting", "https://akbank-destek.vercel.app/hesap", 1],
  ["google docs phishing", "https://docs.google.com/drawings/d/1NgkdkPxXd6K6oG7U3gZrXbDhYf9zunvO0dCk/edit", 1],
  ["meşru google docs", "https://docs.google.com/document/d/1AbCdEfGhIjKlMnOpQrStUvWxYz1234567890/edit", 0],
  ["ipfs phishing", "https://ipfs.io/ipfs/QmX1ZHxXFbjmGhzd7qaNgATAfTv8LnZD98VZQFy6f55mAe?filename=round", 1],
  ["meşru ipfs (NFT)", "https://ipfs.io/ipfs/QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG/readme", 0],
  ["r2 bucket phishing", "https://pub-260222a8520d446f8cf25cb840566990.r2.dev/index.html", 1],
  ["meşru CDN r2", "https://pub-abc123.r2.dev/assets/app.css", 0],
  ["tubitak resmi", "https://www.tubitak.gov.tr/tr/duyuru/2204-a", 0],
  ["kısaltıcı", "https://bit.ly/3xYzAbC", 1],
  ["meşru e-ticaret", "https://www.trendyol.com/siparislerim", 0],
  ["punycode taklit", "https://xn--akbank-9zb.com/giris", 1],
  ["IP ile erişim", "http://185.62.190.44/admin/login.php", 1],
  ["path'te marka", "https://random-site.com/akbank/login", 1],
  ["normal kurumsal", "https://mail.google.com/mail/u/0/#inbox", 0],
];

console.log("%-26s %-6s %-6s %-6s %s", "senaryo", "skor", "bayrak", "beklenen", "URL");
let bad = 0;
for (const [name, url, expectPhish] of CASES) {
  const r = globalThis.PGPipeline.analyzeUrl(url);
  const fl = globalThis.PGScoring.urlFlags(r.features, url);
  const verdict = (r.score >= 65) ? 1 : 0;
  const ok = verdict === expectPhish ? "OK" : "SAPMA";
  if (ok === "SAPMA") bad++;
  console.log("%-26s %-6.1f %-6d %-6s %s | %s", name, r.score, fl.length,
    expectPhish ? "phish" : "meşru", ok, url.slice(0, 52));
  if (fl.length) console.log("%-26s %s", "", "→ " + fl.join(", "));
}
console.log("\nSapma: %d/%d", bad, CASES.length);
