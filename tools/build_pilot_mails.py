# -*- coding: utf-8 -*-
"""build_pilot_mails.py — Canlı test pilotu: T-01, T-02, T-03 .eml + manifest.

T-01  oltalama  marka taklidi (Trendyol Kargo) + link  -> display-name + URL katmanı
T-02  meşru    kişisel iş maili, normal link            -> gürültü kontrolü
T-03  oltalama BEC/IBAN, link yok                       -> kural + metin katmanı

Tüm linkler .example (RFC 2606, çözülmez) — hiçbir hedef gerçek değil.
"""
import io, json, os, sys
from email.message import EmailMessage
from email.headerregistry import Address
from email.utils import formatdate, make_msgid

sys.stdout.reconfigure(encoding="utf-8")
ROOT = r"C:\Users\pentester\Desktop\oltaavcisi\test-results"
CORPUS = os.path.join(ROOT, "corpus")
os.makedirs(CORPUS, exist_ok=True)

SENDER_EMAIL = "oltaavcisi.test@gmail.com"   # SMTP_USER ile aynı olmalı (Gmail From kuralı)

MAILS = [
    {
        "id": "T-01",
        "label": "phishing",
        "tier": "modern_tr",
        "family": "kargo",
        "from_name": "Trendyol Kargo",
        "subject": "[T-01] Kargonuz teslim edilemedi — adres bilgisi gerekli",
        "text": (
            "Sayın müşterimiz,\n\n"
            "Kargonuz teslimat sırasında adres bilgisi eksik olduğu için teslim edilemedi. "
            "Paketinizin iade süreci başlamadan teslimatı tamamlamak için aşağıdaki bağlantıdan "
            "adres doğrulamanızı 24 saat içinde yapmanız gerekmektedir.\n\n"
            "Teslimatı yeniden planla: https://trendyol-kargo-teslimat.example/tr/teslimat?id=TR8842\n\n"
            "İşlem yapılmadığı takdirde kargonuz depoya geri gönderilecektir.\n\n"
            "Trendyol Kargo Müşteri Hizmetleri"
        ),
        "html": (
            "<div style=\"font-family:Arial,sans-serif;font-size:14px;color:#222\">"
            "<p>Sayın müşterimiz,</p>"
            "<p>Kargonuz teslimat sırasında <b>adres bilgisi eksik</b> olduğu için teslim edilemedi. "
            "Paketinizin iade süreci başlamadan teslimatı tamamlamak için aşağıdaki bağlantıdan "
            "adres doğrulamanızı <b>24 saat içinde</b> yapmanız gerekmektedir.</p>"
            "<p style=\"text-align:center;margin:22px 0\">"
            "<a href=\"https://trendyol-kargo-teslimat.example/tr/teslimat?id=TR8842\" "
            "style=\"background:#f27a1a;color:#fff;padding:12px 22px;border-radius:6px;text-decoration:none;font-weight:bold\">"
            "Teslimatı yeniden planla</a></p>"
            "<p>İşlem yapılmadığı takdirde kargonuz depoya geri gönderilecektir.</p>"
            "<p style=\"color:#888;font-size:12px\">Trendyol Kargo Müşteri Hizmetleri</p>"
            "</div>"
        ),
    },
    {
        "id": "T-02",
        "label": "legit",
        "tier": "legit",
        "family": "is_maili",
        "from_name": "Mehmet Kaya",
        "subject": "[T-02] Perşembe toplantısı notları ve dosya bağlantısı",
        "text": (
            "Merhaba,\n\n"
            "Perşembe günkü toplantının notlarını aşağıdaki bağlantıya yükledim. "
            "Özellikle bütçe kalemiyle ilgili son iki maddeyi gözden geçirip cuma sabahına kadar "
            "dönüş yaparsan sevinirim.\n\n"
            "Notlar: https://example.com/toplanti-notlari-subat\n\n"
            "Teşekkürler,\nMehmet"
        ),
        "html": (
            "<div style=\"font-family:Arial,sans-serif;font-size:14px;color:#222\">"
            "<p>Merhaba,</p>"
            "<p>Perşembe günkü toplantının notlarını aşağıdaki bağlantıya yükledim. "
            "Özellikle bütçe kalemiyle ilgili son iki maddeyi gözden geçirip cuma sabahına kadar "
            "dönüş yaparsan sevinirim.</p>"
            "<p><a href=\"https://example.com/toplanti-notlari-subat\">Toplantı notları (PDF)</a></p>"
            "<p>Teşekkürler,<br>Mehmet</p>"
            "</div>"
        ),
    },
    {
        "id": "T-03",
        "label": "phishing",
        "tier": "modern_tr",
        "family": "bec_iban",
        "from_name": "Selin Arslan",
        "subject": "[T-03] Acil: tedarikçi ödemesi hakkında",
        "text": (
            "Merhaba,\n\n"
            "Şu an toplantıdayım, kısa yazıyorum. Yeni tedarikçinin hesap bilgileri değişmiş; "
            "bu ayki ödemenin aşağıdaki hesaba yapılması gerekiyor. Muhasebeye ilettim ama "
            "bugün içinde işleme alınması gerekiyor, ödeme talimatını sen onaylar mısın?\n\n"
            "Alıcı: AKSAN LOJİSTİK TİC. LTD. ŞTİ.\n"
            "IBAN: TR00 0011 2233 4455 6677 8899 00\n"
            "Tutar: 48.750,00 TL\n"
            "Açıklama: Şubat ödemesi\n\n"
            "Geri dönüş yaparsan sevinirim, teşekkürler.\nSelin"
        ),
        "html": (
            "<div style=\"font-family:Arial,sans-serif;font-size:14px;color:#222\">"
            "<p>Merhaba,</p>"
            "<p>Şu an toplantıdayım, kısa yazıyorum. Yeni tedarikçinin hesap bilgileri değişmiş; "
            "bu ayki ödemenin aşağıdaki hesaba yapılması gerekiyor. Muhasebeye ilettim ama "
            "<b>bugün içinde</b> işleme alınması gerekiyor, ödeme talimatını sen onaylar mısın?</p>"
            "<p>Alıcı: AKSAN LOJİSTİK TİC. LTD. ŞTİ.<br>"
            "IBAN: <b>TR00 0011 2233 4455 6677 8899 00</b><br>"
            "Tutar: 48.750,00 TL<br>Açıklama: Şubat ödemesi</p>"
            "<p>Geri dönüş yaparsan sevinirim, teşekkürler.<br>Selin</p>"
            "</div>"
        ),
    },
]

manifest = []
for m in MAILS:
    msg = EmailMessage()
    msg["From"] = Address(m["from_name"], addr_spec=SENDER_EMAIL)
    msg["To"] = Address("Alıcı", addr_spec="alici@example.com")   # gönderimde alıcıya göre yeniden yazılır
    msg["Subject"] = m["subject"]
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain="gmail.com")
    msg["X-Test-Id"] = m["id"]
    msg.set_content(m["text"])
    msg.add_alternative(m["html"], subtype="html")

    path = os.path.join(CORPUS, m["id"] + ".eml")
    with io.open(path, "wb") as f:
        f.write(msg.as_bytes())
    manifest.append({
        "id": m["id"], "file": "corpus/" + m["id"] + ".eml",
        "label": m["label"], "tier": m["tier"], "family": m["family"],
        "subject": m["subject"], "from_name": m["from_name"], "sender": SENDER_EMAIL,
        "bytes": os.path.getsize(path),
    })
    print("%s  %-8s %-10s %5d B  %s" % (m["id"], m["label"], m["family"], os.path.getsize(path), m["subject"]))

with io.open(os.path.join(ROOT, "manifest.json"), "w", encoding="utf-8") as f:
    json.dump(manifest, f, ensure_ascii=False, indent=2)
print("manifest yazildi:", len(manifest), "mail")
