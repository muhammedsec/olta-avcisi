"use strict";
const assert = require("node:assert/strict");
const scoring = require("../extension/lib/scoring.js");
require("../extension/lib/mail_rules.js");
const base = { textProb: 0.01, text: "Gundelik toplantinin notlari ekte bulunmaktadir. ".repeat(15), ruleDelta: 0, urls: { urls: [] } };
for (const status of ["partial", "error", "unsupported"]) {
  const r = scoring.scoreMail({ ...base, attachmentStatus: status });
  assert.equal(r.band, "insufficient", status);
}
assert.equal(scoring.scoreMail({ ...base, attachmentStatus: "complete" }).band, "safe");
assert.equal(scoring.scoreMail({ ...base, attachmentStatus: "complete", bodyStatus: "partial" }).band, "insufficient");
assert.equal(scoring.scoreMail({ ...base, attachmentStatus: "partial", attachmentRisk: 92 }).band, "quarantine");
assert.equal(scoring.scoreMail({ ...base, attachmentStatus: "complete", attachmentVerdict: "malicious" }).band, "quarantine");
assert.equal(scoring.scoreMail({ ...base, text: "x ".repeat(80), textProb: 0.99, identity: 1,
  headers: { available: true, trusted: false, strong: false, auth: { spf: true, dkim: true, dmarc: true }, aligned: true }
}).band, "warning", "untrusted headers and BIMI cannot suppress suspicious text");
assert.equal(scoring.scoreMail({ ...base, text: "x ".repeat(80), textProb: 0.99, identity: 1,
  headers: { available: true, trusted: true, strong: false, auth: { spf: true, dkim: true, dmarc: true }, aligned: true },
  attachmentRisk: 95
}).band, "quarantine", "authenticated sender cannot suppress high-risk attachment");
for (const claimedPass of [false,true]) {
  const r=scoring.scoreMail({...base,textProb:0.99,ruleDelta:claimedPass?-20:-5,headers:{
    available:true,trusted:false,auth_all_none:!claimedPass,auth:{dmarc:claimedPass?true:null},strong:false
  }});
  assert.equal(r.band,"warning","forged auth pass cannot unlock newsletter counter-evidence");
}
assert.ok(scoring.urlFlags({ has_arch_ext: 1 }, "https://example.invalid/dl/belge.zip").includes("arşiv indirme"));
const spoofArchive = scoring.scoreMail({
  textProb: 0.94,
  text: "Sipariş belgeniz ekte yer almaktadır. ".repeat(30),
  ruleDelta: 15,
  urls: { urls: [{ url: "https://powerlife.com.tr/dl/Siparis_Belgesi_8841.zip", score: 53.6,
    features: { has_arch_ext: 1 } }], evidence: false },
  display_brand_hit: true, auth_domain: "powerlife.com.tr", display_brand: "hepsiburada",
  display_brand_tier: "curated",
});
assert.equal(spoofArchive.band, "quarantine", "display-name spoof + archive link + high text must quarantine");
assert.ok(spoofArchive.score >= 85);
// Sicil-havuzu (registry) eşleşmesi güvenilir başlık yoksa tek başına karantina tabanı kuramaz:
// 550k token kişi adı ve genel kelime içerir; "Owen Byrne" ≠ marka taklidi.
const registryOnly = scoring.scoreMail({
  textProb: 0.35,
  text: "Merhaba, yarın görüşelim. ".repeat(6),
  ruleDelta: 0,
  urls: { urls: [{ url: "https://example.org/", score: 10, features: {} }], evidence: false },
  display_brand_hit: true, auth_domain: "permafrost.net", display_brand: "owen byrne",
  display_brand_tier: "registry",
});
assert.notEqual(registryOnly.band, "quarantine", "registry token alone must not quarantine");
assert.notEqual(registryOnly.band, "warning", "registry token alone must not raise the band without auth evidence");
// Aynı sinyal güvenilir (alıcı doğrulamalı) başlıkla geldiğinde uyarı tabanı korunur.
const registryTrusted = scoring.scoreMail({
  textProb: 0.35,
  text: "Merhaba, yarın görüşelim. ".repeat(6),
  ruleDelta: 15,
  urls: { urls: [{ url: "https://example.org/", score: 10, features: {} }], evidence: false },
  headers: { available: true, trusted: true, strong: false, auth: { spf: true, dkim: true, dmarc: true } },
  display_brand_hit: true, auth_domain: "permafrost.net", display_brand: "owen byrne",
  display_brand_tier: "registry",
});
assert.equal(registryTrusted.band, "warning", "trusted-context display-brand mismatch keeps the warning floor");
const samsung = scoring.scoreMail({
  textProb: 0.9222,
  text: "Samsung Account e-posta doğrulaması gerekiyor. ".repeat(20),
  ruleDelta: 0,
  urls: { urls: [{ url: "https://muhammedsec.github.io/afyon15promax/phishtest/samsung/index.html",
    score: 94.9, features: { has_free_hosting: 1 } }], evidence: false },
  mail_from_domain: "powerlife.com.tr",
  display_brand_hit: true, auth_domain: "powerlife.com.tr", display_brand: "samsung",
});
assert.equal(samsung.band, "quarantine", "Samsung high-text + high-URL + free-hosting must quarantine");
assert.ok(samsung.score >= 85, "Samsung quarantine score >= 85, got " + samsung.score);
assert.ok(samsung.components.url_flags.includes("ücretsiz hosting"));

// ── URL kanıt ağırlığı ve "@" tanımı (3.5.2) ──
// "@" yalnız yetki bileşeninde kanıttır: fragment'taki alıcı adresi (@) bayrak üretmez.
assert.deepEqual(scoring.urlFlags({ has_at_sign: 1 }, "https://example.com/a#jose@monkey.org"), [],
  "fragment'taki @ yapısal kanıt değildir");
assert.ok(scoring.urlFlags({ has_at_sign: 1 }, "https://user:pass@example.com/a").includes("@ işareti"),
  "yetki bileşenindeki @ kanıttır");

// İçerik-adresli depolama (IPFS/R2/Arweave) anonim yayın alanıdır — ayrı kanıt.
assert.ok(scoring.urlFlags({}, "https://pub-abc123.r2.dev/index.html").includes("içerik-adresli depolama"));
assert.deepEqual(scoring.urlFlags({}, "https://example.com/haber"), [],
  "sıradan URL yapısal kanıt üretmez");

// Yüksek URL skoru TEK BAŞINA karantina değildir: ikinci kanıt ailesi şart.
const urlOnly = scoring.scoreMail({
  textProb: 0.05, text: "Toplantı notları ektedir. ".repeat(12), ruleDelta: 0,
  urls: { urls: [{ url: "https://www.example.com/haber/2026", score: 100, features: {} }], evidence: false },
});
assert.notEqual(urlOnly.band, "quarantine", "URL modeli tek başına karantina üretmemeli");
// Aynı skor + bağımsız yapısal kanıt → karantina.
const urlPlusFlag = scoring.scoreMail({
  textProb: 0.05, text: "Toplantı notları ektedir. ".repeat(12), ruleDelta: 0,
  urls: { urls: [{ url: "https://pub-abc123.r2.dev/hesap", score: 100, features: {} }], evidence: false },
});
assert.equal(urlPlusFlag.band, "quarantine", "yüksek URL + bağımsız yapısal kanıt karantina");
assert.ok(urlPlusFlag.score >= 80);

// ── Kişi adı stoplist'i (3.5.8): registry-tier display-brand FP'si ──
// Pilot: "Mehmet Kaya"/"Selin Arslan" görünen adları registry tier'da marka sanılıp
// +15 alıyordu. Kişi adı/soyadı token'ları registry eşleşmesinden dışlanır; gerçek marka yakalanır.
{
  const MR = globalThis.PGMailRules;
  const bt = new Set(["mehmet", "selin", "trendyol", "kaya", "arslan"]);
  MR.setBrandTokens([...bt]);
  const setRes = MR.setPersonNames(["mehmet", "selin", "kaya", "arslan"]);
  assert.equal(setRes.count, 4);
  const legitPerson = MR.emailRules({
    from: "Mehmet Kaya <mehmet@ornek.com>", subject: "Toplantı notu",
    body: "Merhaba, yarınki toplantı için notları paylaşıyorum. Uygun olduğunuzda dönüş yapın.",
    headers: {},
  }, { max_score: 0 }, { brandTokens: bt });
  assert.equal(legitPerson.display_brand_hit, false, "kişi adı marka sayılmamalı");
  assert.equal(legitPerson.delta, 0, "kişi adından display-brand cezası gelmemeli");
  const spoofBrand = MR.emailRules({
    from: "Trendyol Kargo <info@powerlife.com.tr>", subject: "Kargo bildirimi",
    body: "Kargonuz teslim edilemedi, adresinizi doğrulayın.", headers: {},
  }, { max_score: 0 }, { brandTokens: bt });
  assert.equal(spoofBrand.display_brand_hit, true, "gerçek marka registry tier'da yakalanmalı");
  assert.equal(spoofBrand.display_brand_tier, "registry");
  assert.equal(spoofBrand.delta, 15);
  assert.deepEqual(MR.brandCandidates("Mehmet Kaya <mehmet@ornek.com>", 3), [],
    "kişi adı canlı sicil adayı olarak dışarı gönderilmemeli");
  MR.setPersonNames([]);
}

require("../extension/lib/cve_context.js");
PGCveContext.init({advisories:[{id:"CVE-2017-11882",title:"Equation Editor"}]});
const advisories=PGCveContext.forAttachments([{filename:"sample.docx",capabilities:[{id:"legacy_equation"}]}]);
assert.equal(advisories.length,1);
assert.equal(advisories[0].confirmed,false);
assert.equal(advisories[0].status,"related_advisory");
console.log("PASS scoring coverage/trust and non-assertive CVE context checks");
