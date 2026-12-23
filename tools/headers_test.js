// headers_test.js — SPF/DKIM/DMARC alignment + spoof kararı testi
const H = require("../extension/lib/headers.js");
const S = require("../extension/lib/scoring.js");
// These fixtures model receiver-supplied results, not imported EML claims.
const receiver = (headers, from) => H.analyze(headers, from, { source: "gmail-api",
  header_list: Object.entries(headers).map(([name, value]) => ({ name, value })) });

let pass = 0, fail = 0;
function ok(c, m, extra) {
  if (c) { console.log("  PASS " + m); pass++; }
  else { console.log("  FAIL " + m + (extra ? " :: " + JSON.stringify(extra) : "")); fail++; }
}

// 1) Meşru LinkedIn bildirimi
const legit = receiver({
  "authentication-results": "mx.google.com; spf=pass smtp.mailfrom=linkedin.com; dkim=pass header.i=@linkedin.com header.s=sel; dmarc=pass header.from=linkedin.com",
  "dkim-signature": "v=1; a=rsa-sha256; d=linkedin.com; s=sel; b=abc",
  "return-path": "<bounce@linkedin.com>",
}, "LinkedIn <messages-noreply@linkedin.com>");
console.log("legit:", { auth: legit.auth, aligned: legit.aligned, strong: legit.strong, delta: legit.delta, summary: legit.summary });
ok(legit.available, "başlık mevcut");
ok(legit.auth.spf === true && legit.auth.dkim === true && legit.auth.dmarc === true, "SPF/DKIM/DMARC pass");
ok(legit.aligned === true, "DKIM From ile hizalı");
ok(legit.strong === false, "meşru mail spoof değil");
ok(legit.delta === 0, "meşru mailde alignment cezası yok");

// 2) Spoof: From paypal.com, Return-Path/DKIM evil.example, hepsi fail
const spoof = receiver({
  "authentication-results": "mx.google.com; spf=fail smtp.mailfrom=evil.example; dkim=fail header.i=@evil.example; dmarc=fail header.from=paypal.com",
  "dkim-signature": "v=1; a=rsa-sha256; d=evil.example; s=x; b=abc",
  "return-path": "<x@evil.example>",
}, "PayPal <security@paypal.com>");
console.log("spoof:", { auth: spoof.auth, aligned: spoof.aligned, strong: spoof.strong, delta: spoof.delta, reasons: spoof.reasons });
ok(spoof.auth.dmarc === false, "DMARC fail algılandı");
ok(spoof.aligned === false, "DKIM hizasız");
ok(spoof.strong === true, "güçlü spoof bayrağı");
ok(spoof.delta >= 25, "alignment cezası uygulandı");
ok(spoof.reasons.some((r) => r.includes("DMARC fail")), "DMARC gerekçesi var");

// 3) ESP: Canva, DKIM d=amazonses.com ama header.i=@canva.com
const esp = receiver({
  "authentication-results": "mx.google.com; spf=pass; dkim=pass header.i=@canva.com; dmarc=pass header.from=canva.com",
  "dkim-signature": "v=1; d=amazonses.com; s=ses; b=abc",
  "return-path": "<bounce@amazonses.com>",
}, "Canva <no-reply@canva.com>");
console.log("esp:", { aligned: esp.aligned, esp_only: esp.esp_only, strong: esp.strong, delta: esp.delta });
ok(esp.aligned === true, "header.i alignment yakalandı");
ok(esp.strong === false, "ESP kaynaklı meşru mail spoof sayılmadı");

// 4) ARC pass: DMARC fail olsa bile forwarder zinciri doğrulandıysa strong=false
const arc = receiver({
  "authentication-results": "mx.google.com; spf=fail smtp.mailfrom=list.example; dkim=fail header.i=@list.example; dmarc=fail header.from=paypal.com; arc=pass",
  "dkim-signature": "v=1; d=list.example; s=x; b=abc",
  "return-path": "<bounce@list.example>",
}, "PayPal <security@paypal.com>");
console.log("arc:", { arc: arc.auth.arc, strong: arc.strong, delta: arc.delta });
ok(arc.auth.arc === true, "ARC pass algılandı");
ok(arc.strong === false, "ARC pass varken spoof strong değil");

// 5) Başlık yok (DOM modu)
const none = H.analyze({}, "a@b.com");
ok(none.available === false, "başlık yoksa available=false");

// 5) Skorlama: spoof, kimlik 1.0 olsa bile bastırılamaz
const scSpoof = S.scoreMail({
  textProb: 0.02, text: "merhaba ".repeat(80), ruleDelta: spoof.delta,
  urls: { urls: [], max_score: 0, evidence: false },
  identity: 1.0, headers: spoof,
});
console.log("score spoof:", { band: scSpoof.band, score: scSpoof.score, policy: scSpoof.policy });
ok(scSpoof.band === "warning", "spoof en az warning");
ok(scSpoof.score >= 70, "spoof skor tabanı 70");
ok(!String(scSpoof.policy).includes("kimlik doğrulandı"), "kimlik bastırması spoof'ta çalışmadı");

// 6) Skorlama: meşru LinkedIn senaryosu (text 95.82, URL 48.9, identity 0.9)
const scLegit = S.scoreMail({
  textProb: 0.9582, text: "a ".repeat(323), ruleDelta: 0,
  urls: { urls: [{ url: "https://www.linkedin.com/comm/feed/", score: 48.9, features: {} }], max_score: 48.9, evidence: false },
  identity: 0.9, headers: legit,
});
console.log("score legit:", { band: scLegit.band, score: scLegit.score, policy: scLegit.policy });
ok(scLegit.band === "safe", "meşru LinkedIn safe kaldı");
ok(scLegit.score < 65, "meşru LinkedIn skoru < 65");

// 7) Kısa BEC: gövde uzunluğu skora girmese de yüksek metin + güçlü kural uyarıyı korumalı
const scBec = S.scoreMail({
  textProb: 0.98, text: "IBAN değişti acil hemen ".repeat(4), ruleDelta: 25,
  urls: { urls: [], max_score: 0, evidence: false },
  identity: 0.9, headers: null,
});
console.log("score short BEC:", { band: scBec.band, score: scBec.score, policy: scBec.policy });
ok(scBec.band === "warning", "kısa BEC uyarı bandında");
ok(scBec.score >= 65, "kısa BEC skoru >= 65");

console.log(`\nSONUÇ: ${pass} PASS / ${fail} FAIL`);
process.exit(fail ? 1 : 0);
