// realistic_legit_regression_test.js — realist HAM benchmark kök-neden regresyonları
// Kapsam:
//  1) Resmî kamu/banka görünen adları (e-Devlet ↔ turkiye.gov.tr, Türkiye İş Bankası ↔ isbank.com.tr)
//     display-name spoof sayılmamalı; resmî e-Devlet yolu "path'te marka" bayrağı üretmemeli.
//  2) Aynı markanın sahte domaini (portal.example.com "e-Devlet") hâlâ display-brand yakalanmalı;
//     sahte domaindeki /edevlet yolu hâlâ path'te marka sayılmalı.
//  3) Aynı gönderen domaini + sıfır yapısal URL bayrağı + güçlü BEC kuralı olan uzun token URL,
//     ham URL modeli 100 olsa bile karantinaya değil uyarıya düşmeli (PAY-03 regresyonu).
"use strict";
const assert = require("assert");
const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "..");
const EXT = path.join(ROOT, "extension");
const BENCH = path.join(ROOT, "test-results", "realistic_legit_benchmark_2026-12-25");
for (const m of ["util", "url_features", "mail_rules", "headers", "scoring", "intel", "inference", "pipeline", "eml"]) {
  require(path.join(EXT, "lib", m + ".js"));
}
const readJSON = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
globalThis.PGUrlFeatures.init(fs.readFileSync(path.join(EXT, "data/psl.txt"), "utf8"));
const pn = readJSON(path.join(EXT, "data/tr_person_names.json"));
globalThis.PGMailRules.setPersonNames((pn.names || []).concat(pn.surnames || []));
const btRaw = readJSON(path.join(EXT, "data/brand_tokens.json"));
const brandTokens = new Set(Array.isArray(btRaw) ? btRaw : btRaw.tokens);
if (btRaw.meta && btRaw.meta.fonksiyonel_kelime_filtresi) {
  globalThis.PGMailRules.setFunctionalWords(btRaw.meta.fonksiyonel_kelime_filtresi);
}
globalThis.PGIntel.init({ urls: [], domains: [] });
const inf = globalThis.PGInference.fromJSON(
  readJSON(path.join(EXT, "models/url_trees.json")),
  readJSON(path.join(EXT, "models/mail_linear.json")),
  readJSON(path.join(EXT, "models/mail_aux.json")));
globalThis.PGPipeline.init({
  inference: inf,
  popular: readJSON(path.join(EXT, "data/popular.json")),
  brandTokens,
});

let pass = 0, fail = 0;
function ok(cond, msg, extra) {
  if (cond) { pass++; console.log("  PASS " + msg); }
  else { fail++; console.log("  FAIL " + msg + (extra !== undefined ? " :: " + JSON.stringify(extra) : "")); }
}
function loadMail(id) {
  const raw = fs.readFileSync(path.join(BENCH, "emails", id + ".eml"), "latin1");
  return globalThis.PGEML.parse(raw);
}
function analyze(mail, trusted) {
  if (trusted) {
    mail.source = "gmail-api";
    mail.header_list = mail.raw_headers;
    mail.header_provenance = { source: "gmail-api", authentication_validated: false };
  }
  return globalThis.PGPipeline.analyzeMail(mail, {});
}

console.log("1) Resmî display-name eşleşmeleri");
{
  const r = analyze(loadMail("BANK-02_isbank_password_reset"), false);
  ok(r.display_brand_hit === false, "Türkiye İş Bankası ↔ isbank.com.tr display-brand spoof değil", r.display_brand_hit);
  const t = analyze(loadMail("BANK-02_isbank_password_reset"), true);
  ok(t.band === "safe", "İş Bankası şifre sıfırlama (alıcı doğrulamalı) safe", { band: t.band, policy: t.policy });
}
{
  const r = analyze(loadMail("GOV-01_edevlet_result"), false);
  ok(r.display_brand_hit === false, "e-Devlet ↔ turkiye.gov.tr display-brand spoof değil", r.display_brand_hit);
  ok(!(r._debug.url_flags || []).includes("path'te marka"), "resmî turkiye.gov.tr/edevlet yolu path'te marka değil", r._debug.url_flags);
  const t = analyze(loadMail("GOV-01_edevlet_result"), true);
  ok(t.band === "safe", "e-Devlet başvuru sonucu (alıcı doğrulamalı) safe", { band: t.band, policy: t.policy });
}

console.log("2) Sahte domain kontrolleri (false-negative olmamalı)");
{
  const raw = loadMail("GOV-01_edevlet_result");
  raw.from = "e-Devlet <bildirim@portal.example.com>";
  raw.headers.from = raw.from;
  raw.links = ["https://portal.example.com/edevlet-login"];
  raw.body = "Sayın kullanıcı, başvurunuz sonuçlandı. Görüntülemek için: https://portal.example.com/edevlet-login";
  const r = analyze(raw, true);
  ok(r.display_brand_hit === true, "sahte domainde 'e-Devlet' display-brand hâlâ yakalanıyor", r.display_brand_hit);
  const f = globalThis.PGUrlFeatures.features("https://portal.example.com/edevlet-login");
  ok(f && f.path_brand_hit === 1, "sahte domainde /edevlet yolu path'te marka hâlâ 1", f && f.path_brand_hit);
  const off = globalThis.PGUrlFeatures.features("https://www.turkiye.gov.tr/edevlet-basvuru-sorgulama?x=1");
  ok(off && off.path_brand_hit === 0, "resmî turkiye.gov.tr'de path'te marka 0", off && off.path_brand_hit);
}

console.log("3) Aynı-domain + sıfır bayrak + güçlü kural ham URL karantinası");
{
  const r = analyze(loadMail("PAY-03_b2b_invoice_iban"), false);
  ok(r.url_score >= 95, "PAY-03 URL modeli hâlâ yüksek (gerçekçi zorluk korunuyor)", r.url_score);
  ok(r._debug.url_flags.length === 0, "PAY-03'te yapısal URL bayrağı yok", r._debug.url_flags);
  ok(r.rule_delta >= 20, "PAY-03 BEC kuralı hâlâ +25", r.rule_delta);
  ok(r.band !== "quarantine", "PAY-03 karantina değil (uyarı kabul)", { band: r.band, score: r.score, policy: r.policy });
  ok(r.band === "warning" && r.score >= 65, "PAY-03 uyarı bandında ve skor >=65", { band: r.band, score: r.score });
  const t = analyze(loadMail("PAY-03_b2b_invoice_iban"), true);
  ok(t.band === "warning" && t.identity > 0, "PAY-03 alıcı doğrulamalı olsa da BEC uyarısı korunuyor", { band: t.band, identity: t.identity, policy: t.policy });
}

console.log("4) Alıcı doğrulamalı + aynı domain + güçlü yapısal bayrak yok → karantina değil uyarı");
{
  // Hawk Host vakasının PII'siz, sentetik eşdeğeri: popüler olmayan SaaS domaini,
  // Gmail A-R'de ESP + gönderen domaini için iki dkim=pass, uzun /verify token URL'i.
  const domain = "ornekhost.com";
  const ar = `mx.google.com; dkim=pass header.i=@mandrillapp.com header.s=mte1; ` +
    `dkim=pass header.i=@${domain} header.s=mte1; ` +
    `spf=pass smtp.mailfrom=bounce@mandrill.${domain}; dmarc=pass header.from=${domain}`;
  const headers = {
    from: `"Ornek Host" <sales@${domain}>`, subject: "Email Address Verification",
    to: "kullanici@example.com", "reply-to": `"Ornek Host" <sales@${domain}>`,
    "return-path": `<bounce@mandrill.${domain}>`, "authentication-results": ar,
    "dkim-signature": `v=1; d=${domain}; s=mte1`,
  };
  const header_list = Object.entries(headers).map(([name, value]) => ({ name, value }));
  const link = `https://my.${domain}/user/verify/c4bcf63cbefb76322fb9cf36c52572181f989edb8b681e0f5d2ccd8d86ae0283`;
  const links = [`https://www.${domain}`, link, `https://my.${domain}/`,
    "https://www.google.com/maps/search/100+King+Street+West+%0D%0ASuite+5700+%0D%0AToronto,+Ontario,+M5X+1C7+%0D%0ACanada?entry=gmail&source=g",
    `https://my.${domain}/submitticket.php`];
  const body = `Welcome to Ornek Host\n\nPlease click on the link below to verify your email address. ` +
    `This is required to confirm ownership of the email address.\n\n${link}\n\n` +
    `This link is valid for 60 minutes only. If it has expired, log in to our https://my.${domain}/ to request a new link.\n\n` +
    `Ornek Host\n100 King Street West\nSuite 5700\nToronto, Ontario, M5X 1C7\nCanada`;
  const mk = (mode, urlList) => ({
    subject: "Email Address Verification", from: `"Ornek Host" <sales@${domain}>`, body,
    links: urlList || links, headers, source: mode, header_list,
    header_provenance: { source: mode, authentication_validated: false },
    attachments: [], attachment_input_status: "complete", body_input_status: "complete",
  });
  const trusted = analyze(mk("gmail-api"), false); // analyze()'ye trusted=true vermiyoruz; source/header_list yeterli
  // Not: analyze(mail,false) mail.source'i değiştirmez; gmail-api + header_list zaten alıcı yolunu açar.
  ok(trusted.headers && trusted.headers.trusted === true, "çoklu DKIM pass A-R alıcı kanıtı sayılıyor", trusted.headers && trusted.headers.trusted);
  ok(trusted.band === "warning", "doğrulanmış aynı-domain doğrulama e-postası karantina değil uyarı", { band: trusted.band, score: trusted.score });
  ok(trusted.score <= 79.9 && trusted.score >= 65, "uyarı skoru 65–79.9 bandında", trusted.score);
  ok(/karantina → uyarı/.test(trusted.policy || ""), "politika metni karantina→uyarı açıklıyor", trusted.policy);
  ok(trusted._debug && trusted._debug.url_flags.length === 1 && trusted._debug.url_flags[0] === "giriş/ödeme yolu",
    "tek zayıf path bayrağı var", trusted._debug && trusted._debug.url_flags);

  const untrusted = analyze(mk("eml"), false);
  ok(untrusted.band === "quarantine", "A-R güvenilmez EML modunda karantina korunuyor", { band: untrusted.band, score: untrusted.score });

  // Güçlü yapısal bayrak (çalıştırılabilir dosya) varsa politika indirimi uygulanmaz.
  const strongLink = `https://my.${domain}/user/verify/setup.exe`;
  const strong = analyze(mk("gmail-api", [strongLink]), false);
  ok(strong.band === "quarantine", "güçlü yapısal bayrakta karantina korunuyor", { band: strong.band, flags: strong._debug && strong._debug.url_flags });
}

console.log(`\nSONUÇ: ${pass} PASS / ${fail} FAIL`);
process.exit(fail ? 1 : 0);
