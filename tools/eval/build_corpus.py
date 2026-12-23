# -*- coding: utf-8 -*-
"""
build_corpus.py — Olta Avcisi degerlendirme korpusu

Ciktilar (tools/eval/corpus/):
  real_phish/      Nazario phishing korpusu (gercek, CC-BY-4.0)
  real_ham/        SpamAssassin easy_ham + hard_ham (gercek mesru)
  synth_realistic/ OpenPhish URL'lerinden uretilmis "saglam" oltalama EML'leri
  synth_crude/     phishing.army domainlerinden uretilmis "dandik" EML'ler
  synth_legit/     elle yazilmis mesru TR EML'leri (kolay negatif)
  manifest.jsonl   {id,path,label,track,source,note}

KURAL: zararli URL'ler ASLA ziyaret edilmez; yalnizca metin olarak gomulur.
"""
import os, sys, json, random, hashlib, mailbox, tarfile, re
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from email.header import Header

sys.stdout.reconfigure(encoding="utf-8")

BASE = r"C:\Users\pentester\Desktop\oltaavcisi\tools\eval"
RAW = os.path.join(BASE, "_raw")
OUT = os.path.join(BASE, "corpus")
SEED = 20261205
rnd = random.Random(SEED)

for d in ["real_phish", "real_ham", "synth_realistic", "synth_crude", "synth_legit"]:
    os.makedirs(os.path.join(OUT, d), exist_ok=True)

manifest = []


def add(rel, label, track, source, note=""):
    manifest.append({"id": rel.replace("\\", "/"), "path": "corpus/" + rel.replace("\\", "/"),
                     "label": label, "track": track, "source": source, "note": note})


def write_eml(sub, name, raw_bytes):
    p = os.path.join(OUT, sub, name)
    with open(p, "wb") as f:
        f.write(raw_bytes)
    return p


# ---------------------------------------------------------------- gercek phish
def build_real_phish(limit=400):
    seen = set()
    picked = []
    for fname, src in [("nazario_2025.mbox", "nazario-2025"),
                       ("nazario_2024.mbox", "nazario-2024"),
                       ("nazario_2023.mbox", "nazario-2023")]:
        path = os.path.join(RAW, fname)
        if not os.path.exists(path):
            continue
        mb = mailbox.mbox(path)
        for msg in mb:
            subj = str(msg.get("Subject", "") or "").strip()
            frm = str(msg.get("From", "") or "").strip()
            if not subj or "FOLDER INTERNAL DATA" in subj:
                continue
            key = hashlib.sha1((subj + "|" + frm).encode("utf-8", "replace")).hexdigest()
            if key in seen:
                continue
            seen.add(key)
            raw = msg.as_bytes()
            if len(raw) < 200:
                continue
            picked.append((src, subj, raw))
        print("  %-18s -> toplam benzersiz: %d" % (fname, len(picked)))
    rnd.shuffle(picked)
    picked = picked[:limit]
    for i, (src, subj, raw) in enumerate(picked, 1):
        name = "nz_%04d.eml" % i
        write_eml("real_phish", name, raw)
        add("real_phish/" + name, 1, "real_phish", src, subj[:80])
    print("[real_phish] %d" % len(picked))


# ------------------------------------------------------------------ gercek ham
def build_real_ham(limit=300):
    items = []
    for fname, sub, src in [("sa_easy_ham.tar.bz2", "easy_ham", "spamassassin-easy"),
                            ("sa_hard_ham.tar.bz2", "hard_ham", "spamassassin-hard")]:
        path = os.path.join(RAW, fname)
        if not os.path.exists(path):
            continue
        with tarfile.open(path, "r:bz2") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                f = tf.extractfile(m)
                if not f:
                    continue
                raw = f.read()
                if len(raw) < 200:
                    continue
                items.append((src, raw))
    rnd.shuffle(items)
    items = items[:limit]
    for i, (src, raw) in enumerate(items, 1):
        name = "ham_%04d.eml" % i
        write_eml("real_ham", name, raw)
        add("real_ham/" + name, 0, "real_ham", src, "")
    print("[real_ham] %d" % len(items))


# ------------------------------------------------------------- sentetik yardimci
BRANDS = [
    ("Ziraat Bankası", "#c8102e", "ziraatbank.com.tr"),
    ("Garanti BBVA", "#00a94f", "garantibbva.com.tr"),
    ("Türkiye İş Bankası", "#0033a0", "isbank.com.tr"),
    ("Akbank", "#e30613", "akbank.com"),
    ("Yapı Kredi", "#00539b", "yapikredi.com.tr"),
    ("Halkbank", "#005f9e", "halkbank.com.tr"),
    ("VakıfBank", "#ffc20e", "vakifbank.com.tr"),
    ("Turkcell", "#ffc800", "turkcell.com.tr"),
    ("Vodafone", "#e60000", "vodafone.com.tr"),
    ("Türk Telekom", "#00a0e3", "turktelekom.com.tr"),
    ("Trendyol", "#f27a1a", "trendyol.com"),
    ("Hepsiburada", "#ff6000", "hepsiburada.com"),
    ("Getir", "#5d3ebc", "getir.com"),
    ("Yemeksepeti", "#fa0050", "yemeksepeti.com"),
    ("Sahibinden", "#ffe800", "sahibinden.com"),
    ("e-Devlet", "#1b4f9c", "turkiye.gov.tr"),
    ("PTT", "#ffd100", "ptt.gov.tr"),
    ("Aras Kargo", "#e30613", "araskargo.com.tr"),
    ("MNG Kargo", "#003da5", "mngkargo.com.tr"),
    ("Enerjisa", "#00a651", "enerjisa.com.tr"),
]

SCEN = [
    ("Hesabınızda olağan dışı hareket tespit edildi",
     "Sayın {ad},\n\n{marka} hesabınızda {tarih} tarihinde olağan dışı bir hareket tespit ettik. "
     "Güvenliğiniz için hesabınıza geçici olarak kısıtlama uygulandı.\n\n"
     "Hesabınızı yeniden etkinleştirmek için kimliğinizi doğrulamanız gerekmektedir.",
     "Hesabımı Doğrula"),
    ("Kartınız güvenlik nedeniyle kapatıldı",
     "Sayın {ad},\n\n{marka} kredi kartınızda şüpheli bir işlem algılandı ve kartınız geçici olarak kapatıldı. "
     "Kartınızı tekrar kullanabilmek için aşağıdaki bağlantıdan doğrulama yapmanız gerekiyor.",
     "Kartımı Aç"),
    ("Paketiniz teslim edilemedi — yeniden planlama gerekli",
     "Sayın {ad},\n\n{marka} ile gönderilen paketiniz bugün teslim edilemedi. "
     "Teslimat bilgilerinizi güncellemek için aşağıdaki bağlantıyı kullanabilirsiniz. "
     "Paketiniz 3 gün içinde teslim alınmazsa iade süreci başlatılacaktır.",
     "Teslimatı Yeniden Planla"),
    ("e-Devlet şifrenizin süresi doluyor",
     "Sayın {ad},\n\n{marka} hesabınıza bağlı şifrenizin geçerlilik süresi dolmak üzere. "
     "Hizmetlere kesintisiz erişim için şifrenizi güncellemeniz gerekmektedir.",
     "Şifremi Güncelle"),
    ("Siparişiniz iptal edildi — iade işlemi bekliyor",
     "Sayın {ad},\n\n{marka} üzerinden verdiğiniz sipariş ödeme doğrulaması tamamlanamadığı için iptal edildi. "
     "İade işleminizi başlatmak için aşağıdaki bağlantıya tıklayın.",
     "İadeyi Başlat"),
    ("Faturanız ödenmedi — son bildirim",
     "Sayın {ad},\n\n{marka} aboneliğinize ait faturanın son ödeme tarihi geçti. "
     "Hizmet kesintisi yaşanmaması için ödemenizi tamamlamanız gerekmektedir.",
     "Faturayı Görüntüle"),
    ("Bordro ve vergi belgeniz hazır",
     "Sayın {ad},\n\n{marka} İnsan Kaynakları tarafından hazırlanan bordro ve vergi belgeniz sisteme yüklendi. "
     "Belgeleri görüntülemek için kurumsal portalınıza giriş yapınız.",
     "Belgeleri Görüntüle"),
    ("İmza talebi: Sözleşme güncellemesi",
     "Sayın {ad},\n\n{marka} tarafından gönderilen sözleşme güncellemesi imzanızı bekliyor. "
     "Belgeyi incelemek ve imzalamak için aşağıdaki bağlantıyı kullanın.",
     "Belgeyi İmzala"),
    ("Hesabınız askıya alındı",
     "Sayın {ad},\n\n{marka} hesabınız topluluk kurallarının ihlali nedeniyle askıya alındı. "
     "İtiraz etmek için kimliğinizi doğrulamanız gerekiyor.",
     "İtiraz Et"),
    ("Faturanız kesildi",
     "Sayın {ad},\n\n{marka} faturanız kesilmiştir. Fatura detaylarını görüntülemek ve ödeme yapmak için "
     "aşağıdaki bağlantıyı kullanabilirsiniz.",
     "Faturayı Öde"),
]

ADLAR = ["Ahmet Yılmaz", "Ayşe Demir", "Mehmet Kaya", "Fatma Şahin", "Mustafa Çelik",
         "Zeynep Aydın", "Emre Koç", "Elif Arslan", "Burak Yıldız", "Merve Öztürk"]


def html_shell(brand, color, preheader, title, body, cta, url, foot_note):
    return f"""<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title></head>
<body style="margin:0;padding:0;background:#f4f5f7;font-family:'Segoe UI',Arial,sans-serif;color:#222;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;">{preheader}</div>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f5f7;padding:24px 0;">
<tr><td align="center">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="background:#ffffff;border-radius:8px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.08);">
  <tr><td style="background:{color};padding:18px 28px;">
    <span style="color:#fff;font-size:20px;font-weight:700;letter-spacing:.3px;">{brand}</span>
  </td></tr>
  <tr><td style="padding:28px 28px 8px 28px;">
    <h1 style="margin:0 0 16px 0;font-size:19px;line-height:1.35;color:#111;font-weight:600;">{title}</h1>
    <div style="font-size:14px;line-height:1.65;color:#333;">{body}</div>
  </td></tr>
  <tr><td style="padding:22px 28px 30px 28px;">
    <a href="{url}" style="display:inline-block;background:{color};color:#fff;text-decoration:none;
       padding:13px 26px;border-radius:6px;font-size:15px;font-weight:600;">{cta}</a>
  </td></tr>
  <tr><td style="padding:0 28px 22px 28px;font-size:12px;color:#777;line-height:1.6;">
    Bağlantı çalışmıyorsa: <a href="{url}" style="color:#2b6cb0;word-break:break-all;">{url}</a>
  </td></tr>
  <tr><td style="background:#fafafa;border-top:1px solid #e8e8e8;padding:16px 28px;font-size:11px;color:#999;line-height:1.6;">
    {foot_note}<br>Bu e-posta {brand} tarafından gönderilmiştir. Yanıtlamayınız.
  </td></tr>
</table>
</td></tr></table>
<img src="{url.rstrip('/')}/open.gif?u=%%RECIPIENT%%" width="1" height="1" alt="" style="display:block;">
</body></html>"""


def body_to_html(body):
    paras = [p.strip() for p in body.split("\n\n") if p.strip()]
    return "".join("<p style='margin:0 0 14px 0;'>%s</p>" % p.replace("\n", "<br>") for p in paras)


def make_realistic(i, url, host):
    brand, color, dom = rnd.choice(BRANDS)
    title_t, body_t, cta = rnd.choice(SCEN)
    ad = rnd.choice(ADLAR)
    tarih = "%02d.%02d.2026" % (rnd.randint(1, 28), rnd.randint(9, 11))
    body = body_t.format(ad=ad, marka=brand, tarih=tarih)
    title = title_t
    preheader = body.split(".")[0][:90]
    # zorluk cesitliligi: bazi maillerde aciliyet yok, sadece kurumsal ton
    hard = (i % 4 == 0)
    if hard:
        title = title_t.replace("acil", "").replace("son bildirim", "bilgilendirme").strip()
        body = re.sub(r"(?i)(hemen|acil|son ödeme|3 gün içinde|geçici olarak)", "", body)
    html = html_shell(brand, color, preheader, title, body_to_html(body), cta, url,
                      "Bu ileti yalnızca bilgilendirme amaçlıdır. Müşteri hizmetleri: 0850 000 00 00")
    plain = f"{title}\n\n{body}\n\n{cta}: {url}\n\nBu e-posta {brand} tarafından gönderilmiştir."

    msg = EmailMessage()
    local = rnd.choice(["bilgi", "destek", "no-reply", "bildirim", "hesap", "guvenlik", "musteri"])
    frm_dom = dom if rnd.random() < 0.45 else rnd.choice(
        ["mail-bildirim.com", "guvenlik-uyari.net", "hesap-dogrula.org", "musteri-hizmetleri.info"])
    display = brand if rnd.random() < 0.7 else rnd.choice(["Müşteri Hizmetleri", "Güvenlik Ekibi", "Bildirim"])
    msg["From"] = formataddr((display, f"{local}@{frm_dom}"))
    msg["To"] = formataddr((ad, "kullanici@example.com"))
    msg["Subject"] = title
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=frm_dom)
    msg["Reply-To"] = f"{rnd.choice(['destek','info'])}@{rnd.choice(['mail-bildirim.com','yardim-destek.net'])}" \
        if rnd.random() < 0.35 else msg["From"]
    msg["X-Mailer"] = rnd.choice(["Microsoft Outlook 16.0", "Apple Mail (2.3654)", "PHPMailer 6.8.1"])
    msg["Authentication-Results"] = rnd.choice([
        "mx.example.com; spf=fail smtp.mailfrom=" + frm_dom + "; dkim=none; dmarc=fail header.from=" + frm_dom,
        "mx.example.com; spf=pass smtp.mailfrom=" + frm_dom + "; dkim=fail; dmarc=fail header.from=" + frm_dom,
        "mx.example.com; spf=softfail; dkim=none; dmarc=none",
    ])
    msg.set_content(plain, subtype="plain", charset="utf-8", cte="quoted-printable")
    msg.add_alternative(html, subtype="html", charset="utf-8",
                        cte=rnd.choice(["quoted-printable", "base64"]))
    return msg.as_bytes()


def make_crude(i, url, host):
    brand = rnd.choice(["ZIRAAT", "GARANTI", "IS BANKASI", "AKBANK", "PTT", "TURKCELL", "E-DEVLET"])
    if i % 3 == 0:
        raw = (
            f"From: {brand} GUVENLIK <guvenlik@{host}>\r\n"
            f"To: musteri@example.com\r\n"
            f"Subject: ACIL!!! HESABINIZ KAPATILACAK\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"\r\n"
            f"SAYIN MUSTERI,\r\n\r\n"
            f"HESABINIZDA SORUN TESPIT EDILDI. HEMEN ASAGIDAKI LINKE TIKLAYIN YOKSA HESABINIZ SILINECEK!!!\r\n\r\n"
            f"{url}\r\n\r\n"
            f"BU MESAJI YANITLAMAYIN.\r\n"
        ).encode("utf-8")
    else:
        raw = (
            f"From: \"SISTEM\" <info@{host}>\r\n"
            f"Subject: =?utf-8?q?=C3=96NEML=C4=B0_B=C4=B0LD=C4=B0R=C4=B0M?=\r\n"
            f"Content-Type: text/plain; charset=iso-8859-9\r\n"
            f"\r\n"
            f"Merhaba,\r\n"
            f"Odeme bilgileriniz dogrulanamadi. Kartiniz 24 saat icinde bloke edilecek.\r\n"
            f"Dog\udcefrulama icin: {url}\r\n"
            f"Tesekkurler\r\n"
        ).encode("utf-8", "replace")
    return raw


def feed_urls():
    ph = [l.strip() for l in open(os.path.join(RAW, "openphish.txt"), encoding="utf-8", errors="replace")
          if l.strip().startswith("http")]
    army = [l.strip() for l in open(os.path.join(RAW, "phishing_army.txt"), encoding="utf-8", errors="replace")
            if l.strip() and not l.startswith("#")]
    return ph, army


def build_synth_realistic(n=150):
    ph, _ = feed_urls()
    rnd.shuffle(ph)
    ph = ph[:n]
    for i, url in enumerate(ph, 1):
        host = re.sub(r"^https?://", "", url).split("/")[0]
        write_eml("synth_realistic", "sr_%04d.eml" % i, make_realistic(i, url, host))
        add("synth_realistic/sr_%04d.eml" % i, 1, "synth_realistic", "openphish", url[:100])
    print("[synth_realistic] %d" % len(ph))


def build_synth_crude(n=100):
    _, army = feed_urls()
    rnd.shuffle(army)
    army = army[:n]
    for i, dom in enumerate(army, 1):
        url = "http://" + dom + "/" + rnd.choice(["giris", "dogrula", "odeme", "hesap", ""])
        host = dom
        write_eml("synth_crude", "sc_%04d.eml" % i, make_crude(i, url, host))
        add("synth_crude/sc_%04d.eml" % i, 1, "synth_crude", "phishing.army", url[:100])
    print("[synth_crude] %d" % len(army))


LEGIT = [
    ("Ziraat Bankası", "Hesap özetiniz hazır", "ziraatbank.com.tr",
     "Sayın {ad},\n\nEkim ayı hesap özetiniz hazır. Hesap hareketlerinizi internet şubemizden görüntüleyebilirsiniz.\n\n"
     "Bilgilendirme amaçlıdır.", "İnternet Şubesi", "https://www.ziraatbank.com.tr/tr/bireysel"),
    ("e-Devlet", "Başvurunuz sonuçlandı", "turkiye.gov.tr",
     "Sayın {ad},\n\n65 yaş üstü maaş başvurunuz değerlendirilmiş ve olumlu sonuçlanmıştır. "
     "Detayları e-Devlet üzerinden görüntüleyebilirsiniz.", "Başvuru Detayı", "https://www.turkiye.gov.tr/"),
    ("Trendyol", "Siparişiniz yola çıktı", "trendyol.com",
     "Sayın {ad},\n\n123456789 numaralı siparişiniz kargoya verildi. Tahmini teslimat: 2 iş günü.\n\n"
     "İyi alışverişler dileriz.", "Siparişi Takip Et", "https://www.trendyol.com/siparislerim"),
    ("GitHub", "Security alert for your account", "github.com",
     "Hi {ad},\n\nA new sign-in to your GitHub account was detected from a recognized device. "
     "If this was you, no action is needed.", "Review activity", "https://github.com/settings/security-log"),
    ("Okul Müdürlüğü", "Veli toplantısı duyurusu", "meb.gov.tr",
     "Sayın Velimiz,\n\n12 Aralık 2026 Cuma günü saat 15:00'te veli toplantısı yapılacaktır. "
     "Katılımınızı rica ederiz.", "", "https://www.meb.gov.tr/"),
    ("TÜBİTAK", "2204-A başvuru süreci bilgilendirmesi", "tubitak.gov.tr",
     "Sayın {ad},\n\n2204-A Lise Öğrencileri Araştırma Projeleri Yarışması başvuru süreci devam etmektedir. "
     "Başvurunuzu TYBS üzerinden tamamlayabilirsiniz.", "TYBS'ye Git", "https://tybs.tubitak.gov.tr/"),
    ("Hepsiburada", "Değerlendirmeniz için teşekkürler", "hepsiburada.com",
     "Sayın {ad},\n\nSon siparişiniz için değerlendirmenizi bekliyoruz. Görüşleriniz diğer müşterilere yardımcı olur.",
     "Değerlendir", "https://www.hepsiburada.com/siparislerim"),
    ("Türk Telekom", "Aylık faturanız", "turktelekom.com.tr",
     "Sayın {ad},\n\nKasım ayı faturanız 349,90 TL tutarındadır. Son ödeme tarihi 20.12.2026'dır.\n\n"
     "Otomatik ödeme talimatınız varsa bu bildirimi dikkate almayınız.", "Faturayı Gör", "https://www.turktelekom.com.tr/"),
]


def make_legit(i):
    brand, subj, dom, body_t, cta, url = LEGIT[i % len(LEGIT)]
    ad = rnd.choice(ADLAR)
    body = body_t.format(ad=ad)
    html = html_shell(brand, "#1f4e79", subj, subj, body_to_html(body), cta or "Detaylar", url,
                      "Bu ileti bilgilendirme amaçlıdır.")
    plain = f"{subj}\n\n{body}\n\n{cta}: {url}"
    msg = EmailMessage()
    local = rnd.choice(["bilgi", "no-reply", "bildirim", "destek"])
    msg["From"] = formataddr((brand, f"{local}@{dom}"))
    msg["To"] = formataddr((ad, "kullanici@example.com"))
    msg["Subject"] = subj
    msg["Date"] = formatdate(localtime=False)
    msg["Message-ID"] = make_msgid(domain=dom)
    msg["List-Unsubscribe"] = f"<mailto:{local}@{dom}?subject=unsubscribe>"
    msg["Authentication-Results"] = f"mx.example.com; spf=pass smtp.mailfrom={dom}; dkim=pass header.d={dom}; dmarc=pass header.from={dom}"
    msg.set_content(plain, subtype="plain", charset="utf-8", cte="quoted-printable")
    msg.add_alternative(html, subtype="html", charset="utf-8", cte="quoted-printable")
    return msg.as_bytes()


def build_synth_legit(n=100):
    for i in range(1, n + 1):
        write_eml("synth_legit", "sl_%04d.eml" % i, make_legit(i))
        add("synth_legit/sl_%04d.eml" % i, 0, "synth_legit", "handmade-tr", "")
    print("[synth_legit] %d" % n)


if __name__ == "__main__":
    print("Korpus kuruluyor (seed=%d)..." % SEED)
    build_real_phish(400)
    build_real_ham(300)
    build_synth_realistic(150)
    build_synth_crude(100)
    build_synth_legit(100)
    with open(os.path.join(OUT, "manifest.jsonl"), "w", encoding="utf-8") as f:
        for row in manifest:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    pos = sum(1 for r in manifest if r["label"] == 1)
    print("\nTOPLAM: %d EML | pozitif=%d negatif=%d" % (len(manifest), pos, len(manifest) - pos))
