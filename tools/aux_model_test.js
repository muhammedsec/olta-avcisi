// aux_model_test.js — ikincil metin modeli (mail_aux.json) yükleme, birleşim ve parite testi
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const assert = require("node:assert/strict");
const ROOT = path.resolve(__dirname, "..");
require(path.join(ROOT, "extension/lib/inference.js"));
require(path.join(ROOT, "extension/lib/url_features.js"));
require(path.join(ROOT, "extension/lib/mail_rules.js"));
require(path.join(ROOT, "extension/lib/headers.js"));
require(path.join(ROOT, "extension/lib/scoring.js"));
require(path.join(ROOT, "extension/lib/intel.js"));
require(path.join(ROOT, "extension/lib/pipeline.js"));

const EXT = path.join(ROOT, "extension");
const readJSON = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const urlModel = readJSON(path.join(EXT, "models/url_trees.json"));
const mailModel = readJSON(path.join(EXT, "models/mail_linear.json"));
const auxModel = readJSON(path.join(EXT, "models/mail_aux.json"));

// 1) model dosyası ve meta
assert.equal(auxModel.kind, "tfidf_linear_aux");
assert.ok(auxModel.char.tokens.length > 10000 && auxModel.word.tokens.length > 5000, "kelime dağarcığı");
assert.ok(typeof auxModel.svc.coef === "string" && auxModel.svc.coef.length > 1000, "coef b64");

// 2) eğitim çıktısı ile paket model aynı (varsa)
const trainCopy = path.join(ROOT, "training", "models", "mail_aux.json");
if (fs.existsSync(trainCopy)) {
  const h = (p) => crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
  assert.equal(h(trainCopy), h(path.join(EXT, "models", "mail_aux.json")), "training ↔ extension modeli aynı olmalı");
}

// 3) yükleme + birleşim sözleşmesi
const inf = globalThis.PGInference.fromJSON(urlModel, mailModel, auxModel);
assert.equal(inf.meta.aux, true);
assert.equal(typeof inf.mailProbabilityBase, "function");
assert.equal(typeof inf.mailProbabilityAux, "function");
const onlyBase = globalThis.PGInference.fromJSON(null, mailModel);
assert.equal(onlyBase.meta.aux, false, "aux verilmezse davranış eski (tek model)");

// 3.5.11 dil-duyarlı füzyon sözleşmesi:
//   TR metin            → max(birincil, ikincil)
//   non-TR & aux < 0.45 → ikincil (birincil modelin İngilizce iş metni yanılgısı bastırılır)
//   non-TR & aux >= 0.45→ max(birincil, ikincil)
const LT = globalThis.PGInference.looksTurkish;
assert.equal(typeof LT, "function");
const fusedExpect = (text, b, a) => (LT(text) ? Math.max(b, a) : (a < 0.45 ? a : Math.max(b, a)));

const probes = [
  ["Your account has been suspended. We detected unusual activity on your account. " +
   "Verify your identity immediately to restore access: confirm your password and billing details.",
   { base: 0.5719, aux: 0.8049, comb: 0.8049, tr: false }],
  ["Security alert for your account. A new sign-in to your GitHub account was detected from a " +
   "recognized device. If this was you, no action is needed. If not, review your activity and change your password.",
   { base: 0.1679, aux: 0.1273, comb: 0.1273, tr: false }],
  ["Toplantı notları. Merhaba ekip, bugünkü toplantı notlarını ve sonraki adımları paylaşıyorum. " +
   "Sorularınız için yazabilirsiniz.",
   { base: 0.0005, aux: 0.3051, comb: 0.3051, tr: true }],
  ["Your invoice is ready. Invoice #1024 for your monthly subscription is available in your account. " +
   "The payment will be charged to the card on file on the due date. Thank you for your business.",
   { base: 0.1790, aux: 0.1441, comb: 0.1441, tr: false }],
  ["Sayin musterimiz, hesabiniz askiya alinacak. Sifrenizi dogrulamak icin asagidaki baglantiya tiklayin " +
   "ve bilgilerinizi guncelleyin.",
   { base: 0.9703, aux: 0.3531, comb: 0.9703, tr: true }],
];
for (const [text, exp] of probes) {
  const b = inf.mailProbabilityBase(text), a = inf.mailProbabilityAux(text), c = inf.mailProbability(text);
  assert.ok(Math.abs(b - exp.base) < 0.002, "base parite: " + b + " vs " + exp.base);
  assert.ok(Math.abs(a - exp.aux) < 0.002, "aux parite: " + a + " vs " + exp.aux);
  assert.equal(LT(text), exp.tr, "dil tespiti");
  assert.ok(Math.abs(c - exp.comb) < 0.002, "füzyon paritesi: " + c + " vs " + exp.comb);
  assert.ok(Math.abs(c - fusedExpect(text, b, a)) < 1e-9, "füzyon sözleşmesi");
  assert.ok(Math.abs(onlyBase.mailProbability(text) - b) < 1e-9, "aux'suz yol değişmedi");
}
// 4) ikincil model İngilizce phish'i yükseltir; meşru İngilizce iş metninde birincil modelin
//    yüksek skoru (ör. fatura) aux düşükken bastırılır; ASCII Türkçe phish TR sayılır ve taşınır.
assert.ok(inf.mailProbabilityAux(probes[0][0]) > 0.75, "EN phishing yüksek");
assert.equal(probes[0][1].comb, 0.8049);
assert.ok(probes[3][1].base > probes[3][1].aux || probes[3][1].aux < 0.45, "meşru İngilizce fatura: aux düşük → comb = aux");
assert.equal(probes[4][1].tr, true, "ASCII Türkçe phish TR tespit edilmeli");
assert.equal(probes[4][1].comb, 0.9703, "Türkçe phish birincil modelden taşınır");

// 5) kişi adı joined stoplist'i (registry-tier FP): "Mehmet Kaya" → "mehmetkaya" marka sayılmaz
const pn = readJSON(path.join(EXT, "data/tr_person_names.json"));
globalThis.PGMailRules.setPersonNames([].concat(pn.names || [], pn.surnames || []));
const btRaw = readJSON(path.join(EXT, "data/brand_tokens.json"));
const btSet = new Set(btRaw.tokens || []);
globalThis.PGMailRules.setBrandTokens(btRaw.tokens || []);
const rPerson = globalThis.PGMailRules.emailRules({
  from: "Mehmet Kaya <mehmet@ornek.com>", subject: "Toplantı",
  body: "Merhaba, yarınki toplantı notlarını paylaşıyorum. Uygun olduğunuzda dönüş yapın.", headers: {},
}, { max_score: 0 }, { brandTokens: btSet });
assert.equal(rPerson.display_brand_hit, false, "kişi adı joined eşleşmesi marka sayılmamalı");
const rSpoof = globalThis.PGMailRules.emailRules({
  from: "Trendyol Kargo <info@powerlife.com.tr>", subject: "Kargo",
  body: "Kargonuz teslim edilemedi, adresinizi doğrulayın.", headers: {},
}, { max_score: 0 }, { brandTokens: btSet });
assert.equal(rSpoof.display_brand_hit, true, "gerçek marka yakalanmalı");

// 5b) Proton arayüz rozeti skorlama görünen adından da temizlenir (3.5.12 savunma)
const rProtonBadge = globalThis.PGMailRules.emailRules({
  from: "Sıfır erişim şifrelemesi ile kaydedildi Akbank Güvenlik <info@powerlife.com.tr>", subject: "Hesap",
  body: "Hesabınız kısıtlandı, kimliğinizi doğrulayın.", headers: {},
}, { max_score: 0 }, { brandTokens: btSet });
assert.equal(rProtonBadge.display_brand_hit, true, "Akbank markası hâlâ yakalanmalı");
assert.equal(rProtonBadge.display_brand, "akbank güvenlik", "rozet görünen addan temizlenmeli: " + rProtonBadge.display_brand);
assert.ok(!(rProtonBadge.reasons || []).some((x) => /sıfır erişim/i.test(x)), "rozet gerekçelere sızmamalı");

// 6) PSL'siz/rezerve TLD splitHost düzeltmesi: domain son etiket değil bir önceki etiket
globalThis.PGUrlFeatures.init(fs.readFileSync(path.join(EXT, "data/psl.txt"), "utf8"));
const host = globalThis.PGUrlFeatures._helpers.splitHost("trendyol-kargo-teslimat.example");
assert.equal(host.domain, "trendyol-kargo-teslimat");
assert.equal(host.suffix, "example");

console.log("PASS aux model (yükleme, dil-duyarlı füzyon, parite, kişi adı stoplist, splitHost)");
