// url_defang_test.js — hxxp/[.] gibi defanged URL'ler normalize ediliyor mu?
const fs = require("fs");
const path = require("path");
const EXT = path.join(__dirname, "..", "extension");
const UF = require(path.join(EXT, "lib", "url_features.js"));
const INF = require(path.join(EXT, "lib", "inference.js"));
const INTEL = require(path.join(EXT, "lib", "intel.js"));
const RULES = require(path.join(EXT, "lib", "mail_rules.js"));
const SCORING = require(path.join(EXT, "lib", "scoring.js"));
const PIPE = require(path.join(EXT, "lib", "pipeline.js"));

UF.init(fs.readFileSync(path.join(EXT, "data", "psl.txt"), "utf8"));
INTEL.init(JSON.parse(fs.readFileSync(path.join(EXT, "data", "intel.json"), "utf8")));
PIPE.init({
  inference: INF.fromJSON(
    JSON.parse(fs.readFileSync(path.join(EXT, "models", "url_trees.json"), "utf8")),
    JSON.parse(fs.readFileSync(path.join(EXT, "models", "mail_linear.json"), "utf8"))),
  popular: JSON.parse(fs.readFileSync(path.join(EXT, "data", "popular.json"), "utf8")),
});
globalThis.PGUrlFeatures = UF; globalThis.PGIntel = INTEL; globalThis.PGMailRules = RULES;
globalThis.PGScoring = SCORING; globalThis.PGPipeline = PIPE;

let pass = 0, fail = 0;
function ok(c, m, extra) { if (c) { console.log("  PASS " + m); pass++; } else { console.log("  FAIL " + m + (extra ? " :: " + JSON.stringify(extra) : "")); fail++; } }

const cases = [
  ["hxxps://paypal.com.evil[.]example/login", "paypal.com.evil.example"],
  ["hxxp://evil[.]example/a", "evil.example"],
  ["https://example[.]com/x", "example.com"],
  ["hxxps://secure-paypal[.]com[.]evil[.]example", "secure-paypal.com.evil.example"],
];
for (const [u, host] of cases) {
  const p = UF._helpers.parseUrl(u);
  console.log(u, "->", p && p.host);
  ok(!!p && p.host === host, "defang host: " + host);
  ok(!!UF.extract(u), "defang features: " + u);
}

const mail = PIPE.analyzeMail({
  subject: "Hesabınız askıya alındı",
  from: "PayPal <security@paypal.com>",
  body: "Doğrulayın: hxxps://paypal.com.evil[.]xyz/login",
  links: [],
  headers: {},
}, { identity: 0 });
console.log("pipeline:", mail.band, mail.score, mail.top_url);
ok(mail.url_score > 0, "defanged link pipeline'a girdi");
ok(mail.band !== "safe", "defanged link riskli");

console.log(`\nSONUÇ: ${pass} PASS / ${fail} FAIL`);
process.exit(fail ? 1 : 0);
