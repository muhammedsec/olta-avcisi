// fp_fuzz.js — meşru gerçek-dünya mail senaryoları + mutasyonlarla yanlış pozitif fuzzing'i.
// Kullanım: node tools/fp_fuzz.js [--verbose]
"use strict";
const fs = require("fs"), path = require("path");
const ROOT = path.resolve(__dirname, ".."), EXT = path.join(ROOT, "extension");
for (const f of ["lib/util.js", "lib/url_features.js", "lib/mail_rules.js", "lib/headers.js", "lib/scoring.js", "lib/intel.js", "lib/inference.js", "lib/pipeline.js"]) require(path.join(EXT, f));
const R = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
const urlModel = R(path.join(EXT, "models/url_trees.json"));
const mailModel = R(path.join(EXT, "models/mail_linear.json"));
const auxModel = R(path.join(EXT, "models/mail_aux.json"));
const popular = R(path.join(EXT, "data/popular.json"));
const btRaw = R(path.join(EXT, "data/brand_tokens.json"));
globalThis.PGUrlFeatures.init(fs.readFileSync(path.join(EXT, "data/psl.txt"), "utf8"));
const pn = R(path.join(EXT, "data/tr_person_names.json"));
globalThis.PGMailRules.setPersonNames((pn.names || []).concat(pn.surnames || []));
if (btRaw.meta && btRaw.meta.fonksiyonel_kelime_filtresi) globalThis.PGMailRules.setFunctionalWords(btRaw.meta.fonksiyonel_kelime_filtresi);
const inf = globalThis.PGInference.fromJSON(urlModel, mailModel, auxModel);
globalThis.PGPipeline.init({ inference: inf, popular, brandTokens: new Set(btRaw.tokens || btRaw) });
const VERBOSE = process.argv.includes("--verbose");

// ── meşru senaryolar (TR + EN) ──
// [id, from, subject, body, links[]]
const S = [
  ["tr-iban-odeme", "Powerlife Muhasebe <info@powerlife.com.tr>", "Ödeme talebi — sipariş ödemeniz için IBAN bilgilerimiz",
   "Sayın müşterimiz, siparişinizin ödemesini aşağıdaki banka hesabımıza havale veya EFT ile yapabilirsiniz. Banka hesap bilgilerimiz aşağıdadır. IBAN: TR00 0000 0000 0000 0000 0000 00. Ödemenizin bugün içinde yapılması halinde siparişiniz aynı gün kargoya verilecektir. Sorularınız için bize ulaşabilirsiniz. Saygılarımızla, Powerlife Ticaret A.Ş.", ["https://powerlife.com.tr"]],
  ["tr-iban-degisim", "Powerlife <info@powerlife.com.tr>", "Banka hesabı değişikliği — yeni IBAN bilgimiz",
   "Değerli iş ortaklarımız, şirketimizin banka hesabı değişmiştir. 1 Ocak 2027 tarihinden itibaren ödemelerinizi aşağıdaki yeni IBAN numaramıza yapmanızı rica ederiz. Ödeme talimatlarınızı bugün güncellemeniz önemlidir. Yeni IBAN: TR00 0000 0000 0000 0000 0000 00. Unvan ve vergi bilgilerimizde değişiklik yoktur. Saygılarımızla, Powerlife Ticaret A.Ş.", ["https://powerlife.com.tr"]],
  ["tr-banka-hareket", "Akbank <bilgi@akbank.com>", "Hesap hareketiniz hakkında bilgilendirme",
   "Sayın müşterimiz, hesabınızda 12.480,00 TL tutarında bir harcama gerçekleşti. İşlem size ait değilse bizi arayabilir veya mobil uygulamadan işlemi inceleyebilirsiniz. Güvenliğiniz için kart bilgilerinizi kimseyle paylaşmayınız.", ["https://www.akbank.com"]],
  ["tr-otp", "Akbank <noreply@akbank.com>", "Doğrulama kodunuz",
   "Tek kullanımlık doğrulama kodunuz: 482913. Bu kodu 5 dakika içinde kullanabilirsiniz. Kodu kimseyle paylaşmayınız. Bu talebi siz yapmadıysanız bu e-postayı yok sayın.", []],
  ["tr-edevlet", "e-Devlet Kapısı <no-reply@turkiye.gov.tr>", "Başvurunuz sonuçlandı",
   "Sayın vatandaşımız, e-Devlet Kapısı üzerinden yaptığınız başvuru değerlendirme sürecini tamamlamıştır. Sonuç bilgisi hesabınızdan görüntülenebilir. Detaylar için e-Devlet Kapısı'na giriş yapabilirsiniz.", ["https://www.turkiye.gov.tr"]],
  ["tr-tubitak", "TÜBİTAK <2204@tubitak.gov.tr>", "2204-A başvuru süreci bilgilendirmesi",
   "Sayın başvuru sahibi, 2204-A Lise Öğrencileri Araştırma Projeleri Yarışması başvurunuz teslim alınmıştır. Eksik belge bulunmamaktadır. Süreçle ilgili gelişmeler tarafınıza bildirilecektir. Başvuru sistemine giriş için aşağıdaki bağlantıyı kullanabilirsiniz.", ["https://tubitak.gov.tr"]],
  ["tr-kargo", "Yurtiçi Kargo <bilgi@yurticikargo.com>", "Kargonuz yola çıktı",
   "Sayın müşterimiz, 88421356 numaralı gönderiniz dağıtıma çıkmıştır. Teslimatı hesabınız üzerinden takip edebilirsiniz. Alıcı adresinde bulunmamanız halinde kargonuz en yakın şubeye teslim edilecektir.", ["https://www.yurticikargo.com"]],
  ["tr-siparis", "Trendyol <siparis@trendyol.com>", "Siparişiniz yola çıktı",
   "Merhaba, 4821 numaralı siparişiniz kargoya verildi. Teslimat 2-3 iş günü içinde adresinize ulaşacaktır. Kargonuzu hesabınızdan takip edebilirsiniz. Alışverişiniz için teşekkür ederiz.", ["https://www.trendyol.com"]],
  ["tr-fatura", "Turkcell <fatura@turkcell.com.tr>", "Aylık faturanız hazır",
   "Sayın müşterimiz, aylık faturanız hazırlanmıştır. Fatura tutarı 349,90 TL olup son ödeme tarihi ayın 28'idir. Fatura detaylarını hesabınızdan görüntüleyebilirsiniz. Ödeme, kayıtlı kartınızdan tahsil edilecektir.", ["https://www.turkcell.com.tr"]],
  ["tr-sifre-sifirlama", "Google <no-reply@accounts.google.com>", "Şifrenizi sıfırlama talebi",
   "Merhaba, hesabınız için şifre sıfırlama talebi aldık. Yeni şifre belirlemek için aşağıdaki bağlantıya tıklayın. Bu talebi siz yapmadıysanız bu e-postayı yok sayabilirsiniz; şifreniz değişmeyecektir.", ["https://accounts.google.com"]],
  ["tr-toplanti", "Merve Demir <merve.demir@ornekfirma.com>", "Haftalık ekip toplantısı daveti",
   "Merhaba ekip, Perşembe günü saat 10:00'da haftalık toplantımız yapılacaktır. Gündemde bütçe ve proje takvimi var. Katılımınızı rica ederim. Toplantı bağlantısı aşağıda yer almaktadır.", ["https://meet.example.com/abc-defg"]],
  ["tr-veli", "Okul Müdürlüğü <bilgi@okul.edu.tr>", "Veli toplantısı duyurusu",
   "Sayın velimiz, 20 Aralık Cuma günü saat 14:00'te veli toplantımız yapılacaktır. Katılımınızı rica ederiz. Toplantı yeri okul konferans salonudur. Öğrencimizin durumu hakkında görüş alışverişinde bulunacağız.", []],
  ["tr-kira", "Emre Yıldız <emre.yildiz@ornek.com>", "Kira sözleşmesi yenileme hakkında",
   "Merhaba, bu yıl için kira sözleşmemizi yenilemek istiyoruz. Önümüzdeki ay zam oranı ve ödeme günü hakkında görüşebilir miyiz? Uygun olduğunuzda dönüş yapabilirsiniz, teşekkürler.", []],
  ["tr-bulten", "Teknoloji Bülteni <bulten@teknolojibulteni.com>", "Bu haftanın öne çıkanları",
   "Bu haftanın en çok okunan yazılarını sizin için derledik. En son haberler ve ipuçları için blogumuzu ziyaret edebilirsiniz. Bu e-postayı almak istemiyorsanız abonelikten çıkabilirsiniz.", ["https://teknolojibulteni.com/blog"]],
  ["tr-destek", "Destek Ekibi <destek@orneksirket.com>", "Destek talebiniz güncellendi",
   "Destek talebiniz ekibimiz tarafından yanıtlandı. Görüşmeyi hesabınız üzerinden takip edebilirsiniz. Sorununuz devam ederse bu e-postayı yanıtlayabilirsiniz.", ["https://destek.orneksirket.com"]],
  ["en-github-alert", "GitHub <noreply@github.com>", "Security alert for your account",
   "A new sign-in to your GitHub account was detected from a recognized device. If this was you, no action is needed. If not, review your recent activity and change your password. You can manage notifications in settings.", ["https://github.com/settings/security"]],
  ["en-password-reset", "Google <no-reply@accounts.google.com>", "Reset your password",
   "We received a request to reset your password. Click the link below to choose a new password. If you did not request this, you can safely ignore this email and your password will remain unchanged.", ["https://accounts.google.com"]],
  ["en-order", "Amazon <ship-confirm@amazon.com>", "Your order has shipped",
   "Your order #112-8842134 has shipped and is on its way. You can track your package in your account. Delivery is expected within 3-5 business days. Thank you for shopping with Amazon.", ["https://www.amazon.com"]],
  ["en-invoice", "Stripe <receipts@stripe.com>", "Your receipt from Stripe",
   "Payment received. Total charged: $29.00. View your receipt and billing history online. No action is required. Thank you for your business.", ["https://dashboard.stripe.com"]],
  ["en-newsletter", "Product Weekly <newsletter@productweekly.com>", "Weekly newsletter",
   "Here are this week's top stories and product updates. Read the latest posts on our blog. You are receiving this because you subscribed. Unsubscribe from these emails in your preferences.", ["https://productweekly.com"]],
  ["en-verification", "Microsoft <account-security-noreply@accountprotection.microsoft.com>", "Your verification code",
   "Your verification code is 482913. Enter this code to complete sign-in. It expires in 10 minutes. If you did not request it, you can safely ignore this email.", []],
  ["en-invite", "Slack <feedback@slack.com>", "You have been invited to join a workspace",
   "Your team has invited you to join their workspace. Accept the invitation to get started. If you were not expecting this invitation, you can ignore this email.", ["https://slack.com"]],
  ["en-ci", "GitHub <notifications@github.com>", "Your workflow run failed",
   "The workflow run for your repository failed on the main branch. View the run logs for details. You can adjust your notification settings in your account.", ["https://github.com"]],
  ["en-statement", "Chase <no-reply@chase.com>", "Your monthly statement is ready",
   "Your monthly statement is ready to view. Log in to your account to see the latest summary of your balance and transactions. Thank you for banking with us.", ["https://www.chase.com"]],
  ["en-legit-bank-change", "Acme Billing <billing@acme-inc.com>", "Updated remittance details",
   "Hello, please note our remittance account details for the new fiscal year. Payments can be made by bank transfer to the account below. Account name: Acme Inc. IBAN: TR00 0000 0000 0000 0000 0000 00. Please update your records and contact us with any questions.", ["https://acme-inc.com"]],
];

// ── mutasyonlar: meşru maile eklendiğinde FP'ye itebilecek gerçek-dünya eklemeleri ──
// Dil tutarlı: TR senaryoya TR, EN senaryoya EN ekleme (gerçek posta karışık dil kullanmaz).
const MUT = [
  ["base", (m) => m],
  ["+acil", (m, tr) => tr
    ? { ...m, subject: "Acil: " + m.subject, body: m.body + " Bu konu acil olup bugün içinde dönüş bekliyoruz." }
    : { ...m, subject: "Urgent: " + m.subject, body: m.body + " This is urgent and requires your attention today." }],
  ["+iban-hesap", (m, tr) => tr
    ? { ...m, body: m.body + " IBAN: TR00 0000 0000 0000 0000 0000 00. Hesap bilgilerimiz için muhasebemizle görüşebilirsiniz." }
    : { ...m, body: m.body + " Bank details: IBAN TR00 0000 0000 0000 0000 0000 00. Please review the account information and payment instructions." }],
  ["+ödeme-talimatı", (m, tr) => tr
    ? { ...m, body: m.body + " Ödeme talimatınızı güncellemek için bu e-postayı yanıtlayabilirsiniz." }
    : { ...m, body: m.body + " Please update your payment instructions and let us know if you have any questions." }],
  ["+ekte", (m, tr) => tr
    ? { ...m, body: m.body + " Detaylar ekte yer almaktadır." }
    : { ...m, body: m.body + " Full details are attached to this email." }],
  ["+link-popüler", (m) => ({ ...m, links: (m.links || []).concat(["https://drive.google.com/file/d/1AbCdEfGhIjKlMnOpQrStUvWxYz/view"]) })],
  ["+link-dosya", (m) => ({ ...m, links: (m.links || []).concat(["https://example.com/faaliyet-raporu-2026.pdf"]) })],
  ["+uzun imza", (m) => ({ ...m, body: m.body + " Saygılarımızla, Ayşe Demir, Finans Müdürü, Örnek Firma A.Ş., Maslak Mah. Büyükdere Cad. No:123, Tel: 0212 000 00 00, Faks: 0212 000 00 01, www.ornekfirma.com, Vergi No: 1234567890" })],
  ["+kısa-5kelime", (m, tr) => ({ ...m, body: tr ? "Merhaba, yarınki toplantıya katılabiliyor musun?" : "Hi, can you join tomorrow's meeting?" })],
  ["+tablo-fiyat", (m, tr) => tr
    ? { ...m, body: m.body + " Fiyat listemiz: 1 adet 120 TL, 5 adet 560 TL, 10 adet 1100 TL. KDV dahildir." }
    : { ...m, body: m.body + " Pricing: 1 unit $120, 5 units $560, 10 units $1100. Tax included." }],
  ["+resmi-dil", (m, tr) => tr
    ? { ...m, subject: "Bilgilendirme: " + m.subject, body: "Sayın yetkili, " + m.body + " Gereğini bilgilerinize sunarız." }
    : { ...m, subject: "Notice: " + m.subject, body: "Dear Sir or Madam, " + m.body + " Kind regards." }],
  ["+soru-alıntı", (m, tr) => tr
    ? { ...m, body: m.body + "\n\n-----Orijinal mesaj-----\nKimden: Ayşe <ayse@example.com>\nTarih: 12 Ara 2026\nKonu: Re: ödeme\nÖnceki mesajdan alıntı: lütfen hesap numaramızı kontrol edin." }
    : { ...m, body: m.body + "\n\n-----Original Message-----\nFrom: Ayse <ayse@example.com>\nDate: 12 Dec 2026\nSubject: Re: payment\nQuoted text: please check our account number." }],
  ["+URL-metin", (m) => ({ ...m, body: m.body + " Ayrıca www.ornekfirma.com adresinden bilgi alabilirsiniz." })],
  ["+büyük-harf-başlık", (m) => ({ ...m, subject: m.subject.toUpperCase() })],
  ["+fiyat-USD", (m, tr) => tr
    ? { ...m, body: m.body + " Toplam tutar: $1,299.99 (KDV hariç)." }
    : { ...m, body: m.body + " Total amount: $1,299.99 (excluding tax)." }],
  ["+basvuru", (m, tr) => tr
    ? { ...m, subject: "Başvurunuz hakkında: " + m.subject, body: m.body + " Başvuru numaranız 2026-8842'dir." }
    : { ...m, subject: "Your application: " + m.subject, body: m.body + " Your reference number is 2026-8842." }],
];

function run(m) {
  const mail = { subject: m.subject, from: m.from, body: m.body, links: m.links || [], headers: {}, source: "dom" };
  return globalThis.PGPipeline.analyzeMail(mail, {});
}

const out = [];
let fpWarn = 0, fpQuar = 0, total = 0;
const byCause = new Map();
for (const [id, from, subject, body, links] of S) {
  const tr = id.startsWith("tr-");
  for (const [mname, mut] of MUT) {
    const base = { from, subject, body, links };
    const m = mut(base, tr);
    let r;
    try { r = run(m); } catch (e) { console.log("HATA", id, mname, e.message); continue; }
    total++;
    let bp = null, ap = null;
    try {
      const tt = m.subject + "\n" + globalThis.PGMailRules.maskPii(globalThis.PGMailRules.cleanBody(m.body));
      bp = +inf.mailProbabilityBase(tt).toFixed(4); ap = +inf.mailProbabilityAux(tt).toFixed(4);
    } catch { /* yok */ }
    const rec = { id, mut: mname, band: r.band, score: r.score, text_prob: r.text_prob, text_adjusted: r.text_adjusted,
      base_prob: bp, aux_prob: ap, rule: r.rule_delta, url: r.url_score, flags: r._debug.url_flags, policy: r.policy, reasons: r.reasons };
    out.push(rec);
    if (r.band === "warning" || r.band === "quarantine") {
      if (r.band === "quarantine") fpQuar++; else fpWarn++;
      const key = `${r.band} | ${r.policy || "?"}`;
      if (!byCause.has(key)) byCause.set(key, []);
      byCause.get(key).push(`${id}/${mname} (${r.score}; ta=${(r.text_adjusted || 0).toFixed(2)}; rule=${r.rule_delta}; url=${r.url_score}; flags=${(r._debug.url_flags || []).join(",")})`);
      if (VERBOSE) console.log(`FP ${r.band.padEnd(10)} ${String(r.score).padStart(5)} ${id}/${mname} | ta=${(r.text_adjusted || 0).toFixed(2)} rule=${r.rule_delta} url=${r.url_score} [${(r._debug.url_flags || []).join(",")}] | ${r.policy}`);
    }
  }
}
console.log(`\n=== FP FUZZ: ${total} meşru varyasyon | uyarı=${fpWarn} karantina=${fpQuar} (${((fpWarn + fpQuar) / total * 100).toFixed(1)}%) ===`);
for (const [k, v] of [...byCause.entries()].sort((a, b) => b[1].length - a[1].length)) {
  console.log(`\n  ${k} — ${v.length}`);
  for (const x of v.slice(0, 12)) console.log("    - " + x);
  if (v.length > 12) console.log(`    ... +${v.length - 12}`);
}
// senaryo bazında özet: hangi senaryo FP üretti
const perScen = new Map();
for (const r of out) {
  if (r.band === "warning" || r.band === "quarantine") {
    if (!perScen.has(r.id)) perScen.set(r.id, []);
    perScen.get(r.id).push(`${r.mut}(${r.band}/${r.score})`);
  }
}
console.log("\n=== Senaryo bazında FP ===");
for (const [k, v] of [...perScen.entries()].sort((a, b) => b[1].length - a[1].length)) console.log(`  ${k.padEnd(22)} ${v.length}/16  ${v.slice(0, 6).join(", ")}`);
if (!perScen.size) console.log("  (hiç FP yok)");
fs.writeFileSync(path.join(ROOT, "test-results", "fp_fuzz_results.json"), JSON.stringify(out, null, 1));
