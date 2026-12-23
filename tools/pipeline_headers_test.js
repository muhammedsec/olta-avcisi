// pipeline_headers_test.js — Pipeline + başlık analizi entegrasyonu
const fs = require("fs");
const path = require("path");
const ROOT = path.resolve(__dirname, "..");
const EXT = path.join(ROOT, "extension");

const U = require(path.join(EXT, "lib", "util.js"));
const INF = require(path.join(EXT, "lib", "inference.js"));
const UF = require(path.join(EXT, "lib", "url_features.js"));
const INTEL = require(path.join(EXT, "lib", "intel.js"));
const RULES = require(path.join(EXT, "lib", "mail_rules.js"));
const FUSION = require(path.join(EXT, "lib", "fusion.js"));
const SCORING = require(path.join(EXT, "lib", "scoring.js"));
const HEADERS = require(path.join(EXT, "lib", "headers.js"));
const PIPE = require(path.join(EXT, "lib", "pipeline.js"));

globalThis.PGUtil = U;
globalThis.PGUrlFeatures = UF;
globalThis.PGIntel = INTEL;
globalThis.PGMailRules = RULES;
globalThis.PGFusion = FUSION;
globalThis.PGScoring = SCORING;
globalThis.PGHeaders = HEADERS;

UF.init(fs.readFileSync(path.join(EXT, "data", "psl.txt"), "utf8"));
INTEL.init(JSON.parse(fs.readFileSync(path.join(EXT, "data", "intel.json"), "utf8")));
const inf = INF.fromJSON(
  JSON.parse(fs.readFileSync(path.join(EXT, "models", "url_trees.json"), "utf8")),
  JSON.parse(fs.readFileSync(path.join(EXT, "models", "mail_linear.json"), "utf8")));
PIPE.init({ inference: inf, popular: JSON.parse(fs.readFileSync(path.join(EXT, "data", "popular.json"), "utf8")) });

let pass = 0, fail = 0;
function ok(c, m, extra) {
  if (c) { console.log("  PASS " + m); pass++; }
  else { console.log("  FAIL " + m + (extra ? " :: " + JSON.stringify(extra) : "")); fail++; }
}

const spoofHeaders = {
  "authentication-results": "mx.google.com; spf=fail smtp.mailfrom=evil.example; dkim=fail header.i=@evil.example; dmarc=fail header.from=paypal.com",
  "dkim-signature": "v=1; a=rsa-sha256; d=evil.example; s=x; b=abc",
  "return-path": "<x@evil.example>",
};

const spoof = PIPE.analyzeMail({
  subject: "Hesabınız askıya alındı — hemen doğrulayın",
  from: "PayPal <security@paypal.com>",
  body: "Sayın müşterimiz, hesabınız askıya alındı. 24 saat içinde doğrulayın: http://paypal.com.evil.example/login",
  links: ["http://paypal.com.evil.example/login"],
  headers: spoofHeaders,
}, { identity: 1.0 });
console.log("spoof mail:", { band: spoof.band, score: spoof.score, rule: spoof.rule_delta,
  header: spoof.header_available, strong: spoof.headers && spoof.headers.strong, policy: spoof.policy });
ok(spoof.header_available === true, "başlık analizi pipeline'a girdi");
ok(spoof.headers && spoof.headers.strong === true, "spoof bayrağı sonuçta");
ok(spoof.band !== "safe", "spoof mail safe değil");
ok(spoof.score >= 70, "spoof skor tabanı 70");
ok(spoof.reasons.some((r) => r.includes("DMARC fail")), "DMARC gerekçesi sonuçta");

// Bu meşru örnek, alıcı tarafından sağlanan Gmail API sonuçlarını modeller (headers_test.js'teki
// receiver() gibi). Ham EML başlığı aynı pass beyanını taşısa da güvenilmez sayılır; bu yüzden
// güvenilir başlık kaynağı olmadan kısa/yüksek olasılıklı bildirim uyarı bandında kalabilir.
const legitHeaders = {
  "authentication-results": "mx.google.com; spf=pass smtp.mailfrom=linkedin.com; dkim=pass header.i=@linkedin.com; dmarc=pass header.from=linkedin.com",
  "dkim-signature": "v=1; a=rsa-sha256; d=linkedin.com; s=sel; b=abc",
  "return-path": "<bounce@linkedin.com>",
};
const legit = PIPE.analyzeMail({
  subject: "Boreal Capital Management şirketinden tanıyor olabileceğiniz biri",
  from: "LinkedIn <messages-noreply@linkedin.com>",
  body: "Ruben Hernandez ve diğerleri LinkedIn'de sizinle bağlantı kurmak istiyor. Görüntüle: https://www.linkedin.com/comm/feed/",
  links: ["https://www.linkedin.com/comm/feed/"],
  headers: legitHeaders,
  source: "gmail-api",
  header_list: Object.entries(legitHeaders).map(([name, value]) => ({ name, value })),
  header_provenance: { source: "gmail-api", authentication_validated: false },
}, { identity: 0.9 });
console.log("legit mail:", { band: legit.band, score: legit.score, header: legit.header_available,
  strong: legit.headers && legit.headers.strong, policy: legit.policy });
ok(legit.header_available === true, "meşru mailde başlık mevcut");
ok(legit.headers && legit.headers.strong === false, "meşru mail spoof değil");
ok(legit.band === "safe", "meşru LinkedIn safe");

console.log(`\nSONUÇ: ${pass} PASS / ${fail} FAIL`);
process.exit(fail ? 1 : 0);
