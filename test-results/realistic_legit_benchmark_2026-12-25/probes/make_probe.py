# -*- coding: utf-8 -*-
"""Tanı probe'u: 20'lik resmî setin dışında, kök neden doğrulaması için.
PROBE-01: popüler olmayan şirket domaininden doğrudan (Fwd değil) şifre sıfırlama;
aynı-domain uzun token URL; güçlü işlemsel negatif kural. 20'lik sete dahil DEĞİLDİR.
"""
import html, json, os, re
from datetime import datetime, timezone, timedelta
from email import policy
from email.message import EmailMessage
from email.utils import format_datetime

HERE = os.path.dirname(os.path.abspath(__file__))
TZ = timezone(timedelta(hours=3))
URL_RE = re.compile(r"https?://[^\s<>\"']+")

def text_to_html(text):
    parts = []
    for block in re.split(r"\n\s*\n", text.strip()):
        pieces, pos = [], 0
        for m in URL_RE.finditer(block):
            pieces.append(html.escape(block[pos:m.start()]))
            u = m.group(0).rstrip(".,;")
            pieces.append('<a href="%s">%s</a>' % (html.escape(u, quote=True), html.escape(u)))
            pos = m.end()
        pieces.append(html.escape(block[pos:]))
        parts.append("<p>%s</p>" % "".join(pieces).replace("\n", "<br>"))
    return '<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"></head><body>%s</body></html>' % "\n".join(parts)

eid = "PROBE-01_direct_corp_reset"
body = """Merhaba Ayşe,

Kurumsal hesabınız için şifre sıfırlama talebi aldık. Yeni şifrenizi belirlemek için aşağıdaki bağlantıyı kullanabilirsiniz:

https://sso.ornekfirma.com.tr/auth/reset?token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJheXNlLmRlbWlyIiwidGVuYW50Ijoib3JuZWtmaXJtYSIsImV4cCI6MTc2NjY0MjQwMH0.7fK2mQ9xR4vT8nB1cD5eG0hJ3kL6pS2uW8yZ4aF7bM1qC9dE3gH6jK0nP5rT2vX8zA

Bağlantı 30 dakika içinde kullanılmalıdır ve yalnızca bir kez geçerlidir.

Bu talebi siz yapmadıysanız BT Destek ile iletişime geçin. Şifrenizi kimseyle paylaşmayın.

BT Destek
"""
msg = EmailMessage(policy=policy.SMTP)
msg["From"] = "BT Destek <bt.destek@ornekfirma.com.tr>"
msg["To"] = "Ayşe Demir <ayse.demir@ornekfirma.com.tr>"
msg["Subject"] = "Şifre sıfırlama talebiniz"
msg["Date"] = format_datetime(datetime(2026, 12, 25, 9, 0, tzinfo=TZ))
msg["Message-ID"] = "<probe-01@ornekfirma.com.tr>"
msg["Return-Path"] = "<bounce@ornekfirma.com.tr>"
msg["Received"] = "from mail-sor-f41.google.com ([209.85.220.41]) by mx.google.com; Fri, 25 Dec 2026 06:00:00 -0800 (PST)"
msg["Authentication-Results"] = ("mx.google.com; dkim=pass header.i=@ornekfirma.com.tr header.s=sel; "
    "spf=pass (google.com: domain of bounce@ornekfirma.com.tr designates 209.85.220.41 as permitted sender) smtp.mailfrom=ornekfirma.com.tr; "
    "dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=ornekfirma.com.tr")
msg["DKIM-Signature"] = "v=1; a=rsa-sha256; d=ornekfirma.com.tr; s=sel; bh=ZmFrZQ==; b=ZmFrZQ=="
msg.set_content(body, subtype="plain", charset="utf-8", cte="quoted-printable")
msg.add_alternative(text_to_html(body), subtype="html", charset="utf-8", cte="quoted-printable")
out = os.path.join(HERE, eid + ".eml")
with open(out, "wb") as f:
    f.write(msg.as_bytes())
with open(os.path.join(HERE, "manifest.jsonl"), "w", encoding="utf-8", newline="\n") as f:
    f.write(json.dumps({"id": eid, "path": "probes/" + eid + ".eml", "label": 0, "track": "probe",
                        "category": "sifre_sifirlama_probe", "difficulty": "hard",
                        "note": "Popüler olmayan şirket domaininden doğrudan şifre sıfırlama; aynı-domain uzun token URL."}, ensure_ascii=False) + "\n")
print("wrote", out)
