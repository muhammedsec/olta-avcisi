// relations_fp_test.js — generic ilişki/bağlam katmanı regresyon testleri (3.5.14)
"use strict";
const assert = require("node:assert/strict");
const fs = require("fs"), path = require("path");
const ROOT = path.resolve(__dirname, ".."), EXT = path.join(ROOT, "extension");
for (const f of ["lib/util.js", "lib/url_features.js", "lib/mail_rules.js", "lib/headers.js", "lib/scoring.js", "lib/intel.js", "lib/inference.js", "lib/pipeline.js"]) require(path.join(EXT, f));
const R = (p) => JSON.parse(fs.readFileSync(p, "utf8"));
globalThis.PGUrlFeatures.init(fs.readFileSync(path.join(EXT, "data/psl.txt"), "utf8"));
const pn = R(path.join(EXT, "data/tr_person_names.json"));
globalThis.PGMailRules.setPersonNames((pn.names || []).concat(pn.surnames || []));
const btRaw = R(path.join(EXT, "data/brand_tokens.json"));
if (btRaw.meta && btRaw.meta.fonksiyonel_kelime_filtresi) globalThis.PGMailRules.setFunctionalWords(btRaw.meta.fonksiyonel_kelime_filtresi);
const inf = globalThis.PGInference.fromJSON(R(path.join(EXT, "models/url_trees.json")), R(path.join(EXT, "models/mail_linear.json")), R(path.join(EXT, "models/aux_model.json".replace("aux_model", "mail_aux"))));
globalThis.PGPipeline.init({ inference: inf, popular: R(path.join(EXT, "data/popular.json")), brandTokens: new Set(btRaw.tokens || btRaw) });

function run(m) {
  return globalThis.PGPipeline.analyzeMail({
    subject: m.subject || "", from: m.from || "", body: m.body || "",
    links: m.links || [], headers: m.headers || {}, source: "dom", attachments: [],
  }, {});
}

// 1) ESP/ödeme relay'i: Stripe, Abacus.AI adına ödeme maili gönderiyor; Reply-To abacus.ai
{
  const r = run({
    from: "Abacus.AI <failed-payments+acct_1GElrRI1t19amW9R@stripe.com>",
    subject: "$10.00 payment to Abacus.AI was unsuccessful again",
    body: "Your $10.00 payment to Abacus.AI was unsuccessful again. Please update your payment method to keep your subscription active. You can view the invoice online.",
    headers: { "Reply-To": "Abacus.AI <support@abacus.ai>" },
    links: [
      "https://abacus.ai",
      "https://59.email.stripe.com/CL0/https:%2F%2Finvoice.stripe.com%2Fi%2Facct_1GElrRI1t19amW9R%2Flive_abc/1/010101a28bb460c0/xyz=452",
      "https://stripe.com/1/010101a28bb460c0/xyz=452",
    ],
  });
  assert.equal(r.display_brand_hit, false, "ESP relay display-brand spoof sayılmamalı");
  assert.equal(r.band, "safe", "Stripe→Abacus.AI relay maili safe olmalı: " + r.score + " " + r.band);
}

// 2) Ürün → ana şirket ailesi: ChatGPT / openai.com
{
  const r = run({
    from: "ChatGPT <noreply@email.openai.com>",
    subject: "ChatGPT Plus'ta dot'unla tanış",
    body: "ChatGPT Plus ile yeni özellikleri keşfedin. Bu hafta sizin için seçtiğimiz ipuçlarına göz atın. Abonelik tercihlerinizi hesabınızdan yönetebilirsiniz.",
    headers: { "List-Unsubscribe": "<https://u.email.openai.com/asm/unsubscribe/?user_id=1>" },
    links: [
      "https://chatgpt.com/dots?entry_id=458982ae-7df4-4584-b496-142eb91918dc&deep_link_id=79cb4218-3105-4101-9292-b6904e3cf2ce&auth_modal=1",
      "https://u.email.openai.com/ls/click?upn=u001.abcdefghijklmnopqrstuvwxyz0123456789",
    ],
  });
  assert.equal(r.display_brand_hit, false, "ChatGPT openai.com ailesinin resmi ürünü sayılmalı");
  assert.equal(r.band, "safe", "ChatGPT/OpenAI maili safe olmalı: " + r.score + " " + r.band);
}

// 3) Proton resmi bildirimi: aynı domain unsubscribe + negatif kural, metin yüksek
{
  const r = run({
    from: "Proton <no-reply@mail.proton.me>",
    subject: "You have 1 new message(s) in your Proton Mail account p**************",
    body: "You have 1 new message(s) in your Proton Mail account. Log in to Proton Mail to read it. You are receiving this notification because you enabled email notifications. You can manage notifications in settings.",
    headers: { "Precedence": "bulk", "List-Unsubscribe": "<https://account.proton.me/unsubscribe/64#eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.longtoken>" },
    links: [
      "https://mail.proton.me",
      "https://proton.me/",
      "https://proton.me/support/notification-email",
      "https://account.proton.me/unsubscribe/64#eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJpYXQiOjE3OTA4MTY1NTkuODU2MDI4MSwiZXhwIjoxNzkzNDA4NTU5fQ.longtoken",
    ],
  });
  assert.equal(r.band, "safe", "Proton resmî bildirimi safe olmalı: " + r.score + " " + r.band);
}

// 4) Resmî marka compound domain'i: araskargo.com.tr marka taklidi sanılmamalı
{
  const u = globalThis.PGPipeline.analyzeUrl("https://www.araskargo.com.tr/hesap/giris");
  assert.ok(!(u.reasons || []).some((x) => /Marka taklidi/.test(x)), "araskargo resmî domaini marka taklidi olmamalı");
  assert.ok(u.score < 35, "araskargo resmî URL skoru düşük olmalı, got " + u.score);
  const m = run({
    from: "Aras Kargo <bilgi@araskargo.com.tr>",
    subject: "Hesabınız için güvenlik doğrulaması",
    body: "Sayın müşterimiz, hesabınıza yeni bir giriş algıladık. Girişi siz yapmadıysanız hesabınızı doğrulamak ve şifrenizi güncellemek için hesabınıza giriş yapmanız gerekmektedir.",
    links: ["https://www.araskargo.com.tr/hesap/giris"],
  });
  assert.notEqual(m.band, "quarantine", "Aras Kargo resmî güvenlik maili karantina olmamalı");
  assert.ok(m.score < 80, "Aras Kargo resmî maili 'sahte mail' eşiğini (80) aşmamalı: " + m.score);
}

// 5) Kişi adı / sözlük kelimesi curated marka ile çakışmamalı
{
  const a = run({
    from: "Aras Yılmaz <aras.yilmaz@ornekfirma.com>",
    subject: "Yarınki toplantı hakkında",
    body: "Merhaba ekip, yarınki toplantı için hazırlıklarımı tamamladım. Sunumu sabah paylaşacağım. Katılım durumunuzu bana iletebilirsiniz.",
    links: [],
  });
  assert.equal(a.display_brand_hit, false, "Aras Yılmaz kişi adı marka sayılmamalı");
  assert.equal(a.band, "safe", "Aras Yılmaz maili safe olmalı: " + a.score);
  const g = run({
    from: "Garanti Temizlik <garantitemizlik@gmail.com>",
    subject: "Aylık temizlik hizmeti bilgilendirmesi",
    body: "Sayın müşterimiz, aylık temizlik hizmetimiz planlandığı gibi devam etmektedir. Bir sonraki hizmet tarihi 24 Aralık Perşembe günüdür. Sorularınız için bize ulaşabilirsiniz.",
    links: ["https://ayhantemizlik.com/randevu"],
  });
  assert.notEqual(g.display_brand_tier, "curated", "Garanti Temizlik sözlük kelimesi curated marka taklidi sayılmamalı");
  assert.equal(g.band, "safe", "Garanti Temizlik maili safe olmalı: " + g.score);
}

// 6) İlişki grafiği phishing'i bozmamalı: Sahte marka hâlâ yakalanmalı
{
  const r = run({
    from: "Trendyol Kargo <info@powerlife.com.tr>",
    subject: "Kargo bildirimi",
    body: "Kargonuz teslim edilemedi, adresinizi doğrulayın. Acil işlem gereklidir.",
    links: [],
  });
  assert.equal(r.display_brand_hit, true, "sahte Trendyol görünen adı hâlâ yakalanmalı");
  assert.ok(["warning", "quarantine"].includes(r.band), "sahte marka en az uyarı olmalı");
}
console.log("PASS generic relations/context FP regression checks");
