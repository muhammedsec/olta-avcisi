# -*- coding: utf-8 -*-
"""
Olta Avcisi — Realist Sentetik Mesru (HAM) Benchmark, 20 e-posta.
Tum mesajlar sentetiktir; hicbir aliciya gonderilmemistir.
Gercek marka alan adlari yalnizca gercekci senaryo simülasyonu icindir.
Kisisel veri icermez: alicilar example.com, adlar kurgu, IBAN ornek/gecersizdir.

Cikti:
  emails/<id>.eml
  manifest.jsonl  (id, path, label=0, track=realistic_legit, category, note, difficulty)
"""
import html
import json
import os
import re
from datetime import datetime, timezone, timedelta
from email import policy
from email.message import EmailMessage
from email.utils import format_datetime

HERE = os.path.dirname(os.path.abspath(__file__))
EMAILS = os.path.join(HERE, "emails")
os.makedirs(EMAILS, exist_ok=True)

TZ = timezone(timedelta(hours=3))
BASE_DATE = datetime(2026, 12, 25, 9, 0, tzinfo=TZ)
URL_RE = re.compile(r"https?://[^\s<>\"']+")


def text_to_html(text: str) -> str:
    parts = []
    for block in re.split(r"\n\s*\n", text.strip()):
        pieces = []
        pos = 0
        for m in URL_RE.finditer(block):
            pieces.append(html.escape(block[pos:m.start()]))
            u = m.group(0).rstrip(".,;")
            pieces.append(
                '<a href="%s" style="color:#1a73e8;text-decoration:none;word-break:break-all;">%s</a>'
                % (html.escape(u, quote=True), html.escape(u))
            )
            pos = m.end()
        pieces.append(html.escape(block[pos:]))
        inner = "".join(pieces).replace("\n", "<br>\n")
        parts.append('<p style="margin:0 0 14px 0;font-size:14px;line-height:1.65;color:#333;">%s</p>' % inner)
    return (
        '<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1"></head>'
        '<body style="margin:0;padding:24px;background:#f4f5f7;font-family:Arial,Helvetica,sans-serif;">'
        '<table role="presentation" width="100%%" cellpadding="0" cellspacing="0"><tr><td align="center">'
        '<table role="presentation" width="600" cellpadding="0" cellspacing="0" '
        'style="background:#ffffff;border-radius:8px;padding:28px;">'
        '<tr><td>%s</td></tr></table></td></tr></table></body></html>'
    ) % "\n".join(parts)


def make_eml(
    *,
    eid: str,
    category: str,
    sender: str,
    recipient: str,
    subject: str,
    body: str,
    auth_domain: str,
    ar_from: str = "",
    reply_to: str = "",
    list_unsubscribe: str = "",
    html_body: bool = True,
    difficulty: str = "hard",
    note: str = "",
):
    """Build a realistic RFC822 EML with receiver-style auth headers."""
    ar_from = ar_from or auth_domain
    msg = EmailMessage(policy=policy.SMTP)
    msg["From"] = sender
    msg["To"] = recipient
    msg["Subject"] = subject
    msg["Date"] = format_datetime(BASE_DATE)
    msg["Message-ID"] = "<%s@%s>" % (eid.replace("_", "-"), auth_domain)
    msg["Return-Path"] = "<bounce@%s>" % auth_domain
    msg["Received"] = (
        "from mail-sor-f41.google.com (mail-sor-f41.google.com [209.85.220.41]) "
        "by mx.google.com with SMTPS id %s for <%s>; Fri, 25 Dec 2026 06:00:00 -0800 (PST)"
        % (eid[:12].replace("-", ""), recipient)
    )
    # Gercek Gmail alici basligi bicimi: mx.google.com; ... (EML ice aktarimda
    # guvenilmez sayilir; --trusted-auth modunda alici kaynakli olarak modellenir.)
    msg["Authentication-Results"] = (
        "mx.google.com; dkim=pass header.i=@%s header.s=sel header.b=QwErTyUi; "
        "spf=pass (google.com: domain of bounce@%s designates 209.85.220.41 as permitted sender) smtp.mailfrom=%s; "
        "dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=%s"
        % (auth_domain, auth_domain, auth_domain, ar_from)
    )
    msg["DKIM-Signature"] = (
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d=%s; s=sel; t=1798178400; "
        "bh=Q2xvdWRUZXN0RGtpbVNoYTI1NkJhc2U2NEJsb2NrRGlnZXN0; b=ZmFrZWRraW1zaWduYXR1cmU"
        % auth_domain
    )
    if reply_to:
        msg["Reply-To"] = reply_to
    if list_unsubscribe:
        msg["List-Unsubscribe"] = list_unsubscribe
        msg["List-Unsubscribe-Post"] = "List-Unsubscribe=One-Click"
    msg.set_content(body, subtype="plain", charset="utf-8", cte="quoted-printable")
    if html_body:
        msg.add_alternative(text_to_html(body), subtype="html", charset="utf-8", cte="quoted-printable")

    raw = msg.as_bytes()
    path = os.path.join(EMAILS, eid + ".eml")
    with open(path, "wb") as fh:
        fh.write(raw)
    return {
        "id": eid,
        "path": "emails/" + eid + ".eml",
        "label": 0,
        "track": "realistic_legit",
        "category": category,
        "difficulty": difficulty,
        "note": note,
        "bytes": len(raw),
    }


# ─────────────────────────────────────────────────────────────────────────────
# 20 e-posta
# ─────────────────────────────────────────────────────────────────────────────
ITEMS = []

ITEMS.append(make_eml(
    eid="ACC-01_google_password_reset",
    category="sifre_sifirlama",
    sender="Google <no-reply@accounts.google.com>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Şifrenizi sıfırlama talebi",
    auth_domain="google.com",
    ar_from="google.com",
    note="Resmi Google sifre sifirlama; cok uzun AccountChooser URL; 'sifre sifirlama' islemsel ifadesi.",
    body="""Merhaba Merve,

Google Hesabınız (merve.ozturk@example.com) için şifre sıfırlama talebi aldık.

Şifrenizi sıfırlamak için aşağıdaki bağlantıyı kullanın:
https://accounts.google.com/AccountChooser?continue=https%3A%2F%2Fmyaccount.google.com%2Fsigninoptions%2Fpassword%3Fhl%3Dtr%26utm_source%3Dreset&hl=tr&authuser=0&flowName=GlifWebSignIn&flowEntry=AccountRecovery&approval_token=AH4sI8hQ2pX9mK7vR3nT1wY6zB5cD0eF4gH8jL2mN7pQ9rS3tU6vW1xY5zA8bC

Bağlantı 1 saat boyunca geçerlidir ve yalnızca bir kez kullanılabilir.

Bu talebi siz yapmadıysanız bu e-postayı yok sayabilirsiniz. Şifrenizi kimseyle paylaşmayın.

Google Hesap Ekibi
""",
))

ITEMS.append(make_eml(
    eid="ACC-02_microsoft_password_reset",
    category="sifre_sifirlama",
    sender="Microsoft hesabı <account-security-noreply@accountprotection.microsoft.com>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Microsoft hesabınız için parola sıfırlama",
    auth_domain="microsoft.com",
    ar_from="microsoft.com",
    note="Resmi Microsoft parola sifirlama; alt alan adi + cok uzun URL; 'parola' terimi.",
    body="""Merhaba Merve Öztürk,

Microsoft hesabınız için parola sıfırlama isteği aldık.

Parolanızı sıfırlamak için aşağıdaki bağlantıyı kullanın:
https://account.live.com/password/reset?mkt=tr-TR&u=https%3A%2F%2Faccount.microsoft.com%2Fsecurity%2Fverify%3Fstitch%3Dd9f2a7c4e1b34f6a8c2e7d9b1a5e3f60%26client_id%3D000000004C12AE6F&ru=https%3A%2F%2Flogin.live.com%2Foauth20_authorize.srf%3Fclient_id%3D000000004C12AE6F%26scope%3Dservice%3A%3Aemail%26response_type%3Dtoken&flowToken=AQABAAAAACwzX2k9v4mT7xQ1r5s6t7u8v9w0xY2zA3bC4dE5fG6hJ7kL8mN9pQ0rS1tU2vW3xY4zA5

Bu isteği siz yapmadıysanız hesabınızın güvenliğini kontrol etmenizi öneririz. Parolanızı kimseyle paylaşmayın.

Microsoft hesap ekibi
""",
))

ITEMS.append(make_eml(
    eid="ACC-03_forwarded_it_reset",
    category="sifre_sifirlama_iletme",
    sender="Ayşe Demir <ayse.demir@ornekfirma.com.tr>",
    recipient="BT Destek <bt.destek@ornekfirma.com.tr>",
    subject="Fwd: Şifre sıfırlama bağlantınız",
    auth_domain="ornekfirma.com.tr",
    ar_from="ornekfirma.com.tr",
    note="Kurumsal kullanici tarafindan iletilen (Fwd:) BT sifre sifirlama maili; bilinmeyen sirket domaini, uzun SSO token URL.",
    body="""Merhaba,

BT ekibinin gönderdiği şifre sıfırlama e-postasını iletiyorum. Dün akşam yeni iş istasyonu kurulumu sonrası hesabım kilitlenmişti, bağlantı hâlâ geçerli olabilir.

İyi çalışmalar,
Ayşe

---------- Forwarded message ---------
From: BT Destek <bt.destek@ornekfirma.com.tr>
Date: 24 Aralık 2026 Perşembe 16:42
Subject: Şifre sıfırlama bağlantınız
To: Ayşe Demir <ayse.demir@ornekfirma.com.tr>

Merhaba Ayşe,

Kurumsal hesabınız için şifre sıfırlama bağlantınız aşağıdadır. Bağlantı 30 dakika içinde kullanılmalıdır:
https://sso.ornekfirma.com.tr/auth/reset?token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJheXNlLmRlbWlyIiwidGVuYW50Ijoib3JuZWtmaXJtYSIsImV4cCI6MTc2NjY0MjQwMH0.7fK2mQ9xR4vT8nB1cD5eG0hJ3kL6pS2uW8yZ4aF7bM1qC9dE3gH6jK0nP5rT2vX8zA

Saygılarımızla,
BT Destek
""",
))

ITEMS.append(make_eml(
    eid="ACC-04_trendyol_password_reset",
    category="sifre_sifirlama",
    sender="Trendyol <no-reply@trendyol.com>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Şifre sıfırlama isteğiniz hakkında",
    auth_domain="trendyol.com",
    ar_from="trendyol.com",
    note="Resmi Trendyol sifre sifirlama; uzun JWT query URL; popüler domain.",
    body="""Merhaba Merve,

Trendyol hesabınız için şifre sıfırlama talebi aldık. Yeni şifrenizi belirlemek için aşağıdaki bağlantıyı kullanabilirsiniz:

https://www.trendyol.com/uyelik/sifre-sifirla?token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VySWQiOjQ4NzI5MTYzLCJleHAiOjE3NjY2NDYwMDAsImlhdCI6MTc2NjY0MjQwMH0.k3M9pQ2rT7vX1zB4cD8eF0gH5jL2nS6uW9yA3bC7dE1fG4hJ8kM2pR5tV9xZ3aB6cD

Bu bağlantı 60 dakika geçerlidir. Talebi siz yapmadıysanız bu e-postayı dikkate almayın.

Trendyol Müşteri Deneyimi
""",
))

ITEMS.append(make_eml(
    eid="VER-01_getir_email_verification",
    category="eposta_dogrulama",
    sender="Getir <no-reply@getir.com>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Getir hesabınız için doğrulama kodunuz",
    auth_domain="getir.com",
    ar_from="getir.com",
    note="E-posta dogrulama kodu + link; /hesap/dogrulama yolu path_tr_kw bayragi; islemsel istisna.",
    body="""Merhaba,

Getir hesabınızı doğrulamak için tek kullanımlık doğrulama kodunuz: 482913

Kodu uygulamadaki ilgili alana girin veya aşağıdaki bağlantıyı kullanın:
https://www.getir.com/hesap/dogrulama?code=482913&email=merve.ozturk%40example.com&utm_source=email&utm_medium=transactional

Bu kodu kimseyle paylaşmayın. Kod 10 dakika geçerlidir.

Getir
""",
))

ITEMS.append(make_eml(
    eid="VER-02_garanti_otp",
    category="eposta_dogrulama",
    sender="Garanti BBVA <bilgi@garantibbva.com.tr>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="İşlem doğrulama kodunuz",
    auth_domain="garantibbva.com.tr",
    ar_from="garantibbva.com.tr",
    html_body=False,
    note="Kisa banka OTP maili; link yok; dogrulama kodu + tek kullanimlik; kisa govde.",
    body="""Sayın müşterimiz,

İnternet bankacılığı işleminizi onaylamanız için tek kullanımlık doğrulama kodunuz: 736284

Bu kodu banka çalışanları dahil kimseyle paylaşmayın.
""",
))

ITEMS.append(make_eml(
    eid="VER-03_university_activation",
    category="eposta_dogrulama",
    sender="Anadolu Üniversitesi <ogrenciisleri@anadolu.edu.tr>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Öğrenci portalı hesap etkinleştirme",
    auth_domain="anadolu.edu.tr",
    ar_from="anadolu.edu.tr",
    note="Universite hesap etkinlestirme; .edu.tr, popüler olmayan domain; /hesap/dogrulama yolu + uzun token URL.",
    body="""Sayın Merve Öztürk,

Anadolu Üniversitesi Öğrenci Portalı hesabınız oluşturuldu. Hesabınızı etkinleştirmek ve ilk girişinizi yapmak için aşağıdaki bağlantıyı kullanın:

https://ogrenciportal.anadolu.edu.tr/hesap/dogrulama?token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJvZ3JlbmNpTm8iOiIyMDI2MDQ4NzI5MSwiZXhwIjoxNzY2NjQ5NjAwfQ.8nB2vC5xZ1mK4pQ7rT0wY3uI6oP9aS2dF5gH8jL1kM4nR7tV0xA3bE6cD9fG2hJ5kM8

Bağlantı 48 saat geçerlidir. Sorularınız için öğrenci işleri birimine yazabilirsiniz.

Saygılarımızla,
Anadolu Üniversitesi
""",
))

ITEMS.append(make_eml(
    eid="PAY-01_trendyol_invoice",
    category="odeme_fatura",
    sender="Trendyol <siparis@trendyol.com>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Siparişiniz için e-Arşiv Faturanız",
    auth_domain="trendyol.com",
    ar_from="trendyol.com",
    note="E-ticaret e-Arsiv fatura; tutar/odeme/kart/siparis terimleri; uzun fatura URL.",
    body="""Merhaba Merve,

24 Aralık 2026 tarihli TY-84729163 numaralı siparişinizin e-Arşiv Faturanız hazırlandı.

Fatura tutarı: 1.249,90 TL
Ödeme yöntemi: Kredi kartı (tek çekim)
Teslimat: Standart teslimat

Faturanızı görüntülemek veya indirmek için:
https://www.trendyol.com/siparislerim/fatura?orderId=84729163&invoiceId=INV-2026-84729163&token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJvcmRlcklkIjo4NDcyOTE2MywiZXhwIjoxNzY3MjQ3MjAwfQ.9qW2eR5tY8uI1oP4aS7dF0gH3jK6lZ9xC2vB5nM8mQ1wE4rT7yU0iO3pA6sD9fG2h

Faturanızla ilgili sorularınız için Yardım Merkezi'ni ziyaret edebilirsiniz.

Trendyol
""",
))

ITEMS.append(make_eml(
    eid="PAY-02_enerjisa_bill",
    category="odeme_fatura",
    sender="Enerjisa <bilgi@enerjisa.com.tr>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Elektrik faturanız hazır — son ödeme 30 Aralık",
    auth_domain="enerjisa.com.tr",
    ar_from="enerjisa.com.tr",
    note="Elektrik faturasi; popüler olmayan enerji sirketi domaini; /fatura/odeme yolu path bayragi + uzun query.",
    body="""Sayın Merve Öztürk,

01–30 Kasım 2026 dönemine ait elektrik faturanız hazırlanmıştır.

Fatura tutarı: 842,60 TL
Son ödeme tarihi: 30 Aralık 2026
Tesisat numarası: 847291635001

Faturanızı görüntülemek ve ödeme yapmak için:
https://www.enerjisa.com.tr/hesabim/fatura/odeme?tesisatNo=847291635001&donem=202611&tutar=842.60&token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ0ZXNpc2F0IjoiODQ3MjkxNjM1MDAxIiwiZXhwIjoxNzY3MTUwODAwfQ.3cF6hJ9kL2mN5pQ8rS1tV4wX7yZ0aB3cD6eF9gH2jK5lM8nP1qR4sT7uV0wX3yZ6a

Otomatik ödeme talimatınız varsa bu bildirimi dikkate almayınız.

Enerjisa Müşteri Hizmetleri
""",
))

ITEMS.append(make_eml(
    eid="PAY-03_b2b_invoice_iban",
    category="odeme_fatura",
    sender="Muhasebe <muhasebe@ornekfirma.com.tr>",
    recipient="Satın Alma <satin.alma@example.com>",
    subject="Ödeme bildirimi: Aralık faturası ve güncel IBAN bilgisi",
    auth_domain="ornekfirma.com.tr",
    ar_from="ornekfirma.com.tr",
    note="B2B tedarikci faturasi; 'yeni IBAN', 'banka hesabimiz degisti', 'odeme talimati', 'ekteki fatura' -> BEC +25 tetikleyicileri; sirket domaini + uzun URL.",
    body="""Sayın yetkili,

Aralık 2026 dönemine ait faturamızı ve ödeme talimatımızı bilginize sunarız. Banka hesabımız değiştiği için bundan sonraki ödemelerinizi aşağıdaki yeni IBAN numaramıza yapmanızı rica ederiz.

Yeni IBAN numaramız: TR00 0000 0000 0000 0000 0000 00
Ödenecek tutar: 18.450,00 TL
Fatura numarası: ORN-2026-1248

Fatura detayları için:
https://portal.ornekfirma.com.tr/fatura/2026-12?faturaNo=ORN-2026-1248&token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJmYXR1cmFObyI6Ik9STi0yMDI2LTEyNDgiLCJleHAiOjE3NjcyNDcyMDB9.5dH8jK1lM4nP7qR0sT3uV6wX9yZ2aB5cD8eF1gH4jK7lM0nP3qR6sT9uV2wX5yZ8a

Ekteki faturayı kontrol edip ödeme talimatınızı güncellemenizi rica ederiz.

Saygılarımızla,
Muhasebe Departmanı
Örnek Firma A.Ş.
""",
))

ITEMS.append(make_eml(
    eid="PAY-04_turkcell_bill",
    category="odeme_fatura",
    sender="Turkcell <bilgi@turkcell.com.tr>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Aylık faturanız hazır",
    auth_domain="turkcell.com.tr",
    ar_from="turkcell.com.tr",
    note="Telekom fatura bildirimi; popüler domain; uzun query URL; tutar/odeme/son odeme terimleri.",
    body="""Sayın Merve Öztürk,

2026 Aralık dönemi Turkcell faturanız 489,75 TL olarak hazırlanmıştır. Son ödeme tarihi 28 Aralık 2026'dır.

Fatura detaylarınızı görüntülemek ve ödeme yapmak için:
https://www.turkcell.com.tr/hesabim/fatura?donem=202612&hatNo=05320000000&tutar=489.75&token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJkb25lbSI6IjIwMjYxMiIsImV4cCI6MTc2NzE1MDgwMH0.2bE5gH8jK1lM4nP7qR0sT3uV6wX9yZ2aB5cD8eF1gH4jK7lM0nP3qR6sT9uV2wX5yZ8aB

Faturanızla ilgili sorularınız için 532'yi arayabilirsiniz.

Turkcell
""",
))

ITEMS.append(make_eml(
    eid="URL-01_linkedin_tracking",
    category="uzun_guvenli_url",
    sender="LinkedIn <notifications-noreply@linkedin.com>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Gönderiniz öne çıktı: 128 görüntüleme",
    auth_domain="linkedin.com",
    ar_from="linkedin.com",
    list_unsubscribe="<https://www.linkedin.com/comm/unsubscribe?code=AQG9x2K7pL4mN8vR&midToken=AQG9x2K7pL4mN8vR>, <mailto:unsubscribe@linkedin.com>",
    note="LinkedIn bildirimi; cok uzun takip URL'leri + List-Unsubscribe + abonelikten cik; popüler domain.",
    body="""Merhaba Merve,

Paylaştığınız "Kod incelemesinde dikkat edilmesi gerekenler" gönderisi bu hafta 128 görüntüleme aldı.

Gönderinizin performansını görüntülemek için:
https://www.linkedin.com/comm/network/subscribe?email=merve.ozturk%40example.com&lipi=urn%3Ali%3Apage%3Aemail_email_guest_digest_01%3B9f2a7c4e-1b3d-4f6a-8c2e-7d9b1a5e3f60&midToken=AQG9x2K7pL4mN8vR&midSig=3tY6uI9oP2aS5dF8gH1jK4lM7nQ0wE3rT6yU9iO2pA5sD8fG1hJ4kL7zX0cV3bN6m&trk=eml-email_guest_digest_01-header-0-profile_generic&trkEmail=eml-email_guest_digest_01-header-0-profile_generic-null-9f2a7c4e%7E1b3d%7E4f6a%7E8c2e%7E7d9b1a5e3f60%7Eroot

Bu bildirimi almak istemiyorsanız hesap ayarlarınızdan e-posta tercihlerinizi güncelleyebilirsiniz. Abonelikten çıkmak için:
https://www.linkedin.com/comm/unsubscribe?code=AQG9x2K7pL4mN8vR&midToken=AQG9x2K7pL4mN8vR&lipi=urn%3Ali%3Apage%3Aemail_email_guest_digest_01%3B9f2a7c4e-1b3d-4f6a-8c2e-7d9b1a5e3f60&trk=eml-email_guest_digest_01-footer-0-unsubscribe

LinkedIn
""",
))

ITEMS.append(make_eml(
    eid="URL-02_google_docs_share",
    category="uzun_guvenli_url",
    sender="Google <drive-shares-dm-noreply@google.com>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="\"2027 Bütçe Taslağı\" sizinle paylaşıldı",
    auth_domain="google.com",
    ar_from="google.com",
    note="Google Docs paylasim bildirimi; klasik phishing sablonuna benzer metin, uzun docs.google.com URL; resmi domain.",
    body="""Merhaba Merve,

Mehmet Kaya sizinle bir Google Docs belgesi paylaştı:
"2027 Bütçe Taslağı"

Belgeyi görüntülemek için:
https://docs.google.com/document/d/1vK8mN2pQ5rT9wX3yZ6aB0cD4eF7gH1jK5lM9nP2qR6sT8uV3wX7yZ0aB4cD6eF/edit?usp=sharing&ouid=109876543210987654321&rtpof=true&sd=true

Bu e-posta Google tarafından Mehmet Kaya adına gönderilmiştir. Belgeye erişiminiz yoksa Google hesabınızla giriş yapmanız istenebilir.

Google Drive
""",
))

ITEMS.append(make_eml(
    eid="URL-03_yurticikargo_tracking",
    category="uzun_guvenli_url",
    sender="Yurtiçi Kargo <bilgi@yurticikargo.com>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Gönderiniz yola çıktı — Takip No: 847291635",
    auth_domain="yurticikargo.com",
    ar_from="yurticikargo.com",
    note="Kargo takip bildirimi; popüler domain; uzun gonderi-sorgulama URL; 'hesabiniza giris' ifadesi.",
    body="""Sayın Merve Öztürk,

847291635 numaralı gönderiniz teslimata hazırlanıyor. Gönderinizin güncel durumunu takip etmek için:
https://www.yurticikargo.com/tr/online-servisler/gonderi-sorgulama?gonderiNo=847291635&takipKodu=YK-2026-847291635&token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJnb25kZXJpTm8iOiI4NDcyOTE2MzUiLCJleHAiOjE3NjcyNDcyMDB9.6gJ9kM2nP5qR8sT1uV4wX7yZ0aB3cD6eF9gH2jK5lM8nP1qR4sT7uV0wX3yZ6aB9cD2eF5g

Teslimat öncesi adres bilgilerinizi kontrol etmek isterseniz hesabınıza giriş yapabilirsiniz.

Yurtiçi Kargo
""",
))

ITEMS.append(make_eml(
    eid="BANK-01_garanti_card_alert",
    category="banka_islem",
    sender="Garanti BBVA <bilgi@garantibbva.com.tr>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Kart harcama bildirimi",
    auth_domain="garantibbva.com.tr",
    ar_from="garantibbva.com.tr",
    html_body=False,
    note="Kisa kart harcama bildirimi; link yok; tutar/harcama/kart; kisa govde.",
    body="""Sayın Merve Öztürk,

Garanti BBVA kredi kartınızla 1.249,90 TL tutarında harcama yapılmıştır.

İşyeri: TEKNOLOJİ MARKET A.Ş.
Tarih: 24.12.2026 18:42
Kart: **** **** **** 4821

Kartınızı siz kullanmadıysanız mobil uygulamamızdaki "Kartımı Dondur" özelliğini kullanabilir veya 444 0 333'ü arayabilirsiniz.

Garanti BBVA
""",
))

ITEMS.append(make_eml(
    eid="BANK-02_isbank_password_reset",
    category="banka_islem",
    sender="Türkiye İş Bankası <bilgi@isbank.com.tr>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="İnternet Şubesi şifre sıfırlama talebiniz",
    auth_domain="isbank.com.tr",
    ar_from="isbank.com.tr",
    note="Banka sifre sifirlama onayi; popüler domain; uzun token URL; islemsel istisna.",
    body="""Sayın müşterimiz,

İnternet Şubemiz için şifre sıfırlama talebiniz alınmıştır. Yeni şifrenizi belirlemek için aşağıdaki bağlantıyı kullanabilirsiniz:

https://www.isbank.com.tr/tr/hesabim/sifre-sifirla?token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJrdWxsYW5pY2lJZCI6Ijg0NzI5MTYzIiwiZXhwIjoxNzY2NjQ2MDAwfQ.4aB7cD0eF3gH6jK9lM2nP5qR8sT1uV4wX7yZ0aB3cD6eF9gH2jK5lM8nP1qR4sT7uV0wX3yZ

Bağlantı 15 dakika geçerlidir. Bu talebi siz yapmadıysanız müşteri hizmetlerimizi arayın.

Türkiye İş Bankası
""",
))

ITEMS.append(make_eml(
    eid="BANK-03_stripe_receipt_en",
    category="banka_islem",
    sender="Stripe <receipts@stripe.com>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Your receipt from Acme Cloud",
    auth_domain="stripe.com",
    ar_from="stripe.com",
    note="Ingilizce Stripe odeme makbuzu; odeme relay/ESP yapisi; uzun pay.stripe.com URL; dil fuzyonu testi.",
    body="""Hi Merve,

Thanks for your payment of ₺1,249.90 to Acme Cloud on December 24, 2026.

Invoice number: AC-2026-1248
Payment method: Visa •••• 4821
Receipt URL:
https://pay.stripe.com/receipts/acct_1Nx8K2LkP9qR/Ch2k9v4mT7xQ?receipt_token=ch_3Q2k9v4mT7xQ1r5s6t7u8v9w&utm_source=email&utm_medium=receipt

You can view or download your receipt at any time using the link above. If you have questions about this charge, reply to this email or contact Acme Cloud support.

Stripe, Inc.
""",
))

ITEMS.append(make_eml(
    eid="CORP-01_hr_payslip",
    category="kurumsal_ik",
    sender="İnsan Kaynakları <ik@ornekfirma.com.tr>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Aralık 2026 maaş bordronuz yayınlandı",
    auth_domain="ornekfirma.com.tr",
    ar_from="ornekfirma.com.tr",
    note="Kurumsal IK bordro bildirimi; bilinmeyen sirket domaini; uzun portal token URL; maas/bordro/gizli.",
    body="""Sayın Merve Öztürk,

Aralık 2026 dönemine ait maaş bordronuz İK portalında yayınlanmıştır. Bordronuzu görüntülemek için aşağıdaki bağlantıyı kullanabilirsiniz:

https://portal.ornekfirma.com.tr/ik/bordro/2026-12?token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJlbXBsb3llZUlkIjoiNDg3MjkxNjMiLCJkb25lbSI6IjIwMjYtMTIiLCJleHAiOjE3NjcyNDcyMDB9.7kL2mN5pQ8rS1tU4vW7xY0zA3bC6dE9fG2hJ5kM8nP1qR4sT7uV0wX3yZ6aB9cD2eF5gH8jK1

Bağlantı 7 gün geçerlidir. Bordro bilgileriniz gizlidir; bağlantıyı başkalarıyla paylaşmayınız.

İnsan Kaynakları Departmanı
Örnek Firma A.Ş.
""",
))

ITEMS.append(make_eml(
    eid="CORP-02_teams_meeting",
    category="kurumsal_toplanti",
    sender="Mehmet Kaya <mehmet.kaya@ornekfirma.com.tr>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Toplantı daveti: 2027 bütçe değerlendirmesi",
    auth_domain="ornekfirma.com.tr",
    ar_from="ornekfirma.com.tr",
    note="Kurumsal Teams toplantı daveti; sirket domaini ile microsoft.com linki farklı; cok uzun meetup-join URL; toplanti parolasi.",
    body="""Merhaba Merve,

26 Aralık 2026 Cuma günü 10:00–11:30 arasında 2027 bütçe değerlendirmesi için çevrimiçi toplantı yapacağız. Katılımınızı bekliyorum.

Toplantıya katılmak için:
https://teams.microsoft.com/l/meetup-join/19%3ameeting_OTk4NzI5MTYzLWI2YzQtNGY1Mi1hOGQ3LTViM2M0ZDU2YjEyM%40thread.v2/0?context=%7B%22Tid%22%3A%22a1b2c3d4-e5f6-4789-abcd-0123456789ab%22%2C%22Oid%22%3A%2284729163-1234-4567-89ab-cdef01234567%22%7D

Toplantı kimliği: 418 739 265 02
Parola: 7Qm2Xr

Görüşmek üzere,
Mehmet Kaya
Finans Direktörü
""",
))

ITEMS.append(make_eml(
    eid="GOV-01_edevlet_result",
    category="kamu_edevlet",
    sender="e-Devlet <bildirim@turkiye.gov.tr>",
    recipient="Merve Öztürk <kullanici@example.com>",
    subject="Başvurunuz sonuçlandı",
    auth_domain="turkiye.gov.tr",
    ar_from="turkiye.gov.tr",
    note="e-Devlet basvuru sonucu; popüler resmi domain; uzun basvuru-sorgulama URL.",
    body="""Sayın Merve Öztürk,

e-Devlet üzerinden yaptığınız başvuru değerlendirilmiş ve sonuçlanmıştır.

Başvuru numarası: 2026-8472916
Başvuru konusu: 2204-A Lise Öğrencileri Araştırma Projeleri Yarışması
Sonuç: Değerlendirme tamamlandı

Başvuru detaylarınızı görüntülemek için:
https://www.turkiye.gov.tr/edevlet-basvuru-sorgulama?basvuruNo=2026-8472916&kurum=tubitak&token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJiYXN2dXJ1Tm8iOiIyMDI2LTg0NzI5MTYiLCJleHAiOjE3NjcyNDcyMDB9.2cD5eF8gH1jK4lM7nP0qR3sT6uV9wX2yZ5aB8cD1eF4gH7jK0lM3nP6qR9sT2uV5wX8yZ

Bu e-posta bilgilendirme amaçlıdır. Sorularınız için ilgili kurumla iletişime geçebilirsiniz.

e-Devlet
""",
))

assert len(ITEMS) == 20, len(ITEMS)
assert len({x["id"] for x in ITEMS}) == 20

with open(os.path.join(HERE, "manifest.jsonl"), "w", encoding="utf-8", newline="\n") as fh:
    for row in ITEMS:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")

print("wrote", len(ITEMS), "eml files to", EMAILS)
for row in ITEMS:
    print(f"{row['id']:38s} {row['category']:24s} {row['bytes']:6d} B")
