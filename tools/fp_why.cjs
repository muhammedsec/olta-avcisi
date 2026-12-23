// fp_why.js — FP-01..03 metin modeli ayrıştırması
"use strict";
const fs = require("fs"), path = require("path");
const ROOT = "C:/Users/pentester/Desktop/oltaavcisi", EXT = path.join(ROOT, "extension");
for (const f of ["lib/util.js", "lib/mail_rules.js", "lib/eml.js", "lib/inference.js"]) require(path.join(EXT, f));
const R = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const inf = globalThis.PGInference.fromJSON(null, R(path.join(EXT, "models/mail_linear.json")), R(path.join(EXT, "models/mail_aux.json")));
for (const id of ["FP-01", "FP-02", "FP-03"]) {
  const mail = globalThis.PGEML.parse(fs.readFileSync(path.join(ROOT, "test-results/corpus", id + ".eml"), "latin1"));
  const text = mail.subject + "\n" + globalThis.PGMailRules.maskPii(globalThis.PGMailRules.cleanBody(mail.body));
  const b = inf.mailProbabilityBase(text), a = inf.mailProbabilityAux(text);
  const toks = text.split(/\s+/).filter(Boolean).length;
  console.log(`${id}: base=${b.toFixed(4)} aux=${a.toFixed(4)} max=${Math.max(b, a).toFixed(4)} tokens=${toks} subject=${JSON.stringify(mail.subject)}`);
  console.log("   body first:", JSON.stringify(mail.body.slice(0, 180)));
}
