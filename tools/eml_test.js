// eml_test.js — Canva .eml: domain çıkarımı + BIMI snapshot + kimlik + skor
const fs = require("fs");
const path = require("path");
const EXT = path.join(__dirname, "..", "extension");

globalThis.PGUtil = require(path.join(EXT, "lib", "util.js"));
const EML = require(path.join(EXT, "lib", "eml.js"));

const BIMI = require(path.join(EXT, "lib", "bimi.js"));
const ID = require(path.join(EXT, "lib", "identity.js"));
const UF = require(path.join(EXT, "lib", "url_features.js"));
const INTEL = require(path.join(EXT, "lib", "intel.js"));
const RULES = require(path.join(EXT, "lib", "mail_rules.js"));
const SCORING = require(path.join(EXT, "lib", "scoring.js"));
const INF = require(path.join(EXT, "lib", "inference.js"));
const PIPE = require(path.join(EXT, "lib", "pipeline.js"));


globalThis.PGUrlFeatures = UF; globalThis.PGIntel = INTEL; globalThis.PGMailRules = RULES;
globalThis.PGScoring = SCORING;

UF.init(fs.readFileSync(path.join(EXT, "data", "psl.txt"), "utf8"));
INTEL.init(JSON.parse(fs.readFileSync(path.join(EXT, "data", "intel.json"), "utf8")));
BIMI.init(JSON.parse(fs.readFileSync(path.join(EXT, "data", "bimi_snapshot.json"), "utf8")));
ID.init({ brands: {} });
PIPE.init({
  inference: INF.fromJSON(
    JSON.parse(fs.readFileSync(path.join(EXT, "models", "url_trees.json"), "utf8")),
    JSON.parse(fs.readFileSync(path.join(EXT, "models", "mail_linear.json"), "utf8"))),
  popular: JSON.parse(fs.readFileSync(path.join(EXT, "data", "popular.json"), "utf8")),
});

const rawPath = process.argv[2] || "C:/Users/pentester/Downloads/test_data/Canva kodunuz_ 289781.eml";
const raw = fs.readFileSync(rawPath, "utf8");
const p = EML.parse(raw);
console.log("subject:", p.subject);
console.log("from:", p.from);
console.log("domains:", JSON.stringify(p.domains, null, 1));
console.log("auth:", p.auth);
console.log("links:", p.links.length);

// snapshot-only (ağ yok)
const hosts = [p.domains.from, p.domains.return_path, ...(p.domains.dkim || []), ...(p.domains.links || [])];
const map = {};
for (const h of hosts) {
  const reg = BIMI.registered(h);
  if (!reg || map[reg]) continue;
  const snap = BIMI.snapshotLookup(reg);
  map[reg] = snap || { domain: reg, present: false };
}
const id = ID.score(p, map);
console.log("identity:", id.score, id.label, "|", id.entity);
console.log("bimi:", id.details.bimi);

const result = PIPE.analyzeMail({
  subject: p.subject, from: p.from, body: p.body, links: p.links, headers: p.headers,
  attachments: p.attachments || [],
}, { identity: id.score });
console.log("attachments:", (p.attachments||[]).map(a=>a.filename));
console.log("RESULT:", result.band, result.score, "| policy:", result.policy);
console.log("reasons:", result.reasons.slice(0, 5));
