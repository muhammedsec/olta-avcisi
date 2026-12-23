# -*- coding: utf-8 -*-
"""train_mail_aux.py — İkincil (İngilizce ağırlıklı) metin modeli eğit + inference.js formatında dışa aktar.

Neden: Birincil metin modeli (mail_linear.json, 310k özellik) Türkçe + modern phish'te güçlü
(fikir: 0.984 AUC) ama İngilizce "password expires / mailbox quota" gibi klasik desenlerde
temkinli kalıyor. Bu ikincil model, geliştirme kümesindeki (Nazario 2023-2024 phish + ham'ın
yarısı) gerçek metinlerle eğitilir; doğrulama kümesi (Nazario 2025 + ham'ın diğer yarısı)
eğitime HİÇ girmez. Amaç: pipeline'da `text_prob = max(birincil, ikincil)`.

Çıktı: training/models/mail_aux.json  (inference.js 'mailProbability' ile aynı biçim)
"""
import base64, hashlib, json, os, re, struct, sys
import numpy as np
from scipy.sparse import hstack
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score, average_precision_score

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.abspath(__file__))
TXT = os.path.join(ROOT, "data", "mail_texts.jsonl")
OUT = os.path.join(ROOT, "models", "mail_aux.json")
os.makedirs(os.path.dirname(OUT), exist_ok=True)

MIN_DF = 2
MAX_LEN = 4000
C_REG = 1.0
TEMPLATE_WEIGHT = 0.5

# ── Genel meşru şablonlar (İngilizce + Türkçe) — "security alert / password reset / invoice"
# gibi gerçek meşru postaların ikincil modelde FP üretmemesi için negatif örnekler.
LEGIT_EN = [
    "Security alert for your account. A new sign-in to your {svc} account was detected from a recognized device. If this was you, no action is needed. If not, review your recent activity and change your password. Manage notifications in settings. This email was sent to you because you have an account with {svc}.",
    "Your {svc} password was changed. If you did not make this change, reset your password and review your account activity. This is an automated message.",
    "New sign-in from Chrome on Windows. We noticed a new sign-in to your {svc} account. You can review your devices and recent security activity at any time.",
    "Your order has shipped. Order #{num} is on its way and should arrive within 3-5 business days. Track your package in your account. Thank you for shopping with {svc}.",
    "Thanks for your order. We received your order #{num}. We will email you when your items ship. Delivery is estimated for next week.",
    "Your invoice is ready. Invoice #{num} for your monthly subscription is available in your account. The payment will be charged to the card on file on the due date.",
    "Your receipt from {svc}. Payment received. Total charged: ${num}. View your receipt and billing history online. No action is required.",
    "Your monthly statement is ready to view. Log in to your account to see the latest summary of your balance and transactions.",
    "Monthly newsletter: product updates, tips and community news. Read the latest stories on our blog. You are receiving this because you subscribed. Unsubscribe from these emails in your preferences.",
    "Thanks for subscribing to our newsletter. You can unsubscribe at any time using the link below. Reply to this email if you have questions.",
    "Invitation: weekly team meeting on Thursday at 10:00. Please join the call and review the agenda before the meeting. Contact the organizer if you have questions.",
    "Reminder: your appointment is scheduled for tomorrow at 14:30. Reply to confirm or reschedule.",
    "Your verification code is {num}. Enter this code to complete sign-in. It expires in 10 minutes. If you did not request it, you can safely ignore this email.",
    "Welcome to {svc}. Your account is ready. Get started by completing your profile and inviting your team.",
    "Your support ticket #{num} has been updated. Our team replied to your request. View the conversation in your account.",
    "Delivery update: your parcel is delayed by one day due to weather conditions. We apologize for the inconvenience. Track your package for updates.",
    "Your application has been received and is under review. We will contact you with the result in the coming days. Thank you for your interest.",
    "Your subscription renews on {date}. You can manage or cancel your subscription anytime in your account settings before the renewal date.",
    "Your password reset request was received. Click the link to choose a new password. If you did not ask for a password reset, ignore this email and your password will remain unchanged.",
    "Account summary: your balance is ${num} and your latest transactions are listed below. Log in to see more details.",
    "We noticed a login to your account from a new browser. If this was you, you can dismiss this alert. If not, please secure your account.",
]
LEGIT_TR = [
    "Güvenlik uyarısı: Hesabınıza yeni bir cihazdan giriş yapıldı. Bu giriş size aitse herhangi bir işlem yapmanıza gerek yoktur. Değilse hesap etkinliğinizi inceleyip şifrenizi değiştirin.",
    "Şifreniz başarıyla değiştirildi. Bu değişikliği siz yapmadıysanız hesabınızı güvenceye alın.",
    "Siparişiniz yola çıktı. Kargonuzu hesabınız üzerinden takip edebilirsiniz. Alışverişiniz için teşekkür ederiz.",
    "Aylık faturanız hazır. Fatura detaylarını hesabınızdan görüntüleyebilirsiniz. Ödeme, kayıtlı kartınızdan tahsil edilecektir.",
    "Hesap özetiniz hazır. Güncel hesap hareketlerinizi görmek için giriş yapabilirsiniz.",
    "Veli toplantısı duyurusu. Sayın velimiz, veli toplantımız rehberlik saatinde yapılacaktır. Katılımınızı rica ederiz.",
    "Başvurunuz sonuçlandı. Başvurunuz değerlendirme sürecini tamamlamıştır. Sonuç bilgisi e-posta ile tarafınıza iletilecektir.",
    "Değerlendirmeniz için teşekkür ederiz. Görüşleriniz bizim için değerlidir. Anketimizi dilediğiniz zaman tamamlayabilirsiniz.",
    "Toplantı daveti: Perşembe günü saat 10:00'da haftalık ekip toplantısı yapılacaktır. Gündemi inceleyip katılmanız rica olunur.",
    "Doğrulama kodunuz: 482913. Bu kodu giriş işlemini tamamlamak için kullanabilirsiniz. Kod 10 dakika geçerlidir.",
    "Aboneliğiniz yenilenecek. Aboneliğinizi hesap ayarlarınızdan dilediğiniz zaman yönetebilirsiniz. Bu bir bilgilendirme mesajıdır.",
    "Bülten: yeni ürün ve hizmet duyurularımızı sizin için derledik. En son haberler için blogumuzu ziyaret edebilirsiniz. Abonelikten çıkmak için tercihlerinizi düzenleyin.",
    "Destek talebiniz güncellendi. Ekibimiz talebinizi yanıtladı. Görüşmeyi hesabınızdan takip edebilirsiniz.",
    "Başvuru süreci bilgilendirmesi: Evraklarınız teslim alınmıştır. Eksik belge bulunmamaktadır. Süreçle ilgili gelişmeler tarafınıza bildirilecektir.",
    "Ayın sonu özeti: hesap hareketleriniz ve bakiye bilgileriniz aşağıda listelenmiştir. Detaylar için hesabınıza giriş yapabilirsiniz.",
    "Yeni giriş bildirimi: Hesabınıza tanınan bir cihazdan giriş yapıldı. Bu giriş size aitse işlem yapmanıza gerek yoktur. Değilse şifrenizi güncelleyin.",
]


def templates():
    out = [t.format(svc=svc, num=num, date=date)
           for t in LEGIT_EN
           for svc in ("GitHub", "Microsoft", "Google", "Example")
           for num in ("1024", "88412")
           for date in ("March 3", "1 May")]
    out += list(LEGIT_TR) * 2
    return out


def prep(subject, body):
    t = (subject or "") + "\n" + (body or "")
    t = re.sub(r"hxxps?://\S+", " ", t)
    t = re.sub(r"https?://\S+", " ", t)
    t = re.sub(r"monkey\.org", " ", t, flags=re.I)
    t = re.sub(r"\bmonkey\b|\bjose\b", " ", t, flags=re.I)
    return re.sub(r"\s+", " ", t).strip()[:MAX_LEN]


def b64f(arr):
    a = np.asarray(arr, dtype=np.float32)
    return base64.b64encode(struct.pack("<%df" % len(a), *a.tolist())).decode("ascii")


def main():
    rows = [json.loads(l) for l in open(TXT, encoding="utf-8") if l.strip()]
    for r in rows:
        r["txt"] = prep(r.get("subject"), r.get("body"))
    real = [r for r in rows if r["track"] in ("real_phish", "real_ham")]
    tr = [r for r in real if r["split"] == "dev"]
    va = [r for r in real if r["split"] == "val"]
    syn_legit = [r for r in rows if r["track"] == "synth_legit"]
    syn_real = [r for r in rows if r["track"] == "synth_realistic"]
    syn_crude = [r for r in rows if r["track"] == "synth_crude"]
    pilot = [r for r in rows if r["track"] == "pilot"]
    print("eğitim (dev): %d (phish=%d) | doğrulama (val): %d (phish=%d)" % (
        len(tr), sum(1 for r in tr if r["label"] == 1), len(va), sum(1 for r in va if r["label"] == 1)))

    tpl = templates()
    texts = [r["txt"] for r in tr] + tpl
    y = np.array([r["label"] for r in tr] + [0] * len(tpl), dtype=int)
    sw = np.concatenate([np.ones(len(tr)), np.full(len(tpl), TEMPLATE_WEIGHT)])

    word = TfidfVectorizer(ngram_range=(1, 2), min_df=MIN_DF, sublinear_tf=True, lowercase=True,
                           token_pattern=r"(?u)\b\w\w+\b")
    char = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=MIN_DF, sublinear_tf=True, lowercase=True)
    Xw = word.fit_transform(texts)
    Xc = char.fit_transform(texts)
    X = hstack([Xc, Xw]).tocsr()          # sıra: char, word (inference.js coef sırası)
    clf = LogisticRegression(C=C_REG, max_iter=3000, class_weight="balanced", solver="liblinear")
    clf.fit(X, y, sample_weight=sw)

    def predict(rs):
        Xr = hstack([char.transform([r["txt"] for r in rs]), word.transform([r["txt"] for r in rs])]).tocsr()
        return clf.predict_proba(Xr)[:, 1]

    pva = predict(va)
    yva = np.array([r["label"] for r in va])
    print("VAL  ikincil  AUC=%.4f AP=%.4f | pos>=.7 %d/%d neg>=.5 %d/%d neg>=.7 %d/%d" % (
        roc_auc_score(yva, pva), average_precision_score(yva, pva),
        int(((pva >= .7) & (yva == 1)).sum()), int((yva == 1).sum()),
        int(((pva >= .5) & (yva == 0)).sum()), int((yva == 0).sum()),
        int(((pva >= .7) & (yva == 0)).sum()), int((yva == 0).sum())))
    if "text_prob" in va[0]:
        base_va = np.array([r["text_prob"] for r in va])
        print("VAL  birincil  AUC=%.4f AP=%.4f | pos>=.7 %d/%d neg>=.5 %d/%d neg>=.7 %d/%d" % (
            roc_auc_score(yva, base_va), average_precision_score(yva, base_va),
            int(((base_va >= .7) & (yva == 1)).sum()), int((yva == 1).sum()),
            int(((base_va >= .5) & (yva == 0)).sum()), int((yva == 0).sum()),
            int(((base_va >= .7) & (yva == 0)).sum()), int((yva == 0).sum())))
        comb = np.maximum(base_va, pva)
        print("VAL  max()    AUC=%.4f AP=%.4f | pos>=.7 %d/%d neg>=.5 %d/%d neg>=.7 %d/%d" % (
            roc_auc_score(yva, comb), average_precision_score(yva, comb),
            int(((comb >= .7) & (yva == 1)).sum()), int((yva == 1).sum()),
            int(((comb >= .5) & (yva == 0)).sum()), int((yva == 0).sum()),
            int(((comb >= .7) & (yva == 0)).sum()), int((yva == 0).sum())))

    for nm, sub in [("synth_legit", syn_legit), ("synth_realistic", syn_real), ("synth_crude", syn_crude), ("pilot", pilot)]:
        if not sub:
            continue
        p = predict(sub)
        print("  %-16s n=%3d  ikincil>=.5 %3d  >=.7 %3d  >=.85 %3d" % (
            nm, len(sub), int((p >= .5).sum()), int((p >= .7).sum()), int((p >= .85).sum())))
        if nm == "pilot":
            print("    pilot:", [(r["id"], round(float(v), 3)) for r, v in zip(sub, p)])

    # ── dışa aktar: inference.js formatı ──
    w_names = list(word.get_feature_names_out())
    w_idf = word.idf_
    c_names = list(char.get_feature_names_out())
    c_idf = char.idf_
    coef = clf.coef_[0].astype(np.float32)
    n_c, n_w = len(c_names), len(w_names)
    assert len(coef) == n_c + n_w, (len(coef), n_c, n_w)
    # sayısal özellikler (12) bu modelde kullanılmıyor → katsayı 0
    coef_full = np.concatenate([coef, np.zeros(12, dtype=np.float32)])
    out = {
        "kind": "tfidf_linear_aux",
        "model_name": "aux-en-svc_platt",
        "max_len": MAX_LEN,
        "threshold": 0.5,
        "n_features": n_c + n_w + 12,
        "char": {"n": n_c, "ngram": [3, 5], "tokens": c_names, "idf": b64f(c_idf)},
        "word": {"n": n_w, "ngram": [1, 2], "tokens": w_names, "idf": b64f(w_idf)},
        "numeric": {"mean": b64f(np.zeros(12)), "scale": b64f(np.ones(12))},
        "svc": {"coef": b64f(coef_full), "intercept": float(clf.intercept_[0])},
        "platt": {"coef": 1.0, "intercept": 0.0},
        "meta": {
            "trained_on": "Nazario 2023-2024 (dev) + SA-ham dev yarısı + 44 meşru şablon (ağırlık %.1f)" % TEMPLATE_WEIGHT,
            "validated_on": "Nazario 2025 + SA-ham val yarısı (eğitime girmedi)",
            "val_auc": round(float(roc_auc_score(yva, pva)), 5),
            "C": C_REG, "min_df": MIN_DF, "template_weight": TEMPLATE_WEIGHT,
            "n_train": int(len(tr) + len(tpl)),
        },
    }
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, separators=(",", ":"))
    print("\n[OK] %s (%d bayt, char=%d word=%d)" % (OUT, os.path.getsize(OUT), n_c, n_w))

    # parite için birkaç örnek skor (Node tarafından doğrulanacak)
    probes = [r["txt"] for r in va[:3]] + [r["txt"] for r in syn_legit[:2]]
    print("PROBE_PROBS", [round(float(x), 6) for x in predict([{"txt": p} for p in probes])])
    json.dump(probes, open(os.path.join(ROOT, "data", "_aux_probe.json"), "w", encoding="utf-8"), ensure_ascii=False)


if __name__ == "__main__":
    main()
