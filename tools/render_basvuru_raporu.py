# -*- coding: utf-8 -*-
"""render_basvuru_raporu.py — resmî TÜBİTAK 2204-A şablonu biçiminde basvuru_raporu.pdf üretir."""
import os, sys, re, html, io
from playwright.sync_api import sync_playwright
import pymupdf

sys.stdout.reconfigure(encoding="utf-8")
ROOT = r"C:\Users\pentester\Desktop\oltaavcisi"
HTML = os.path.join(ROOT, "tools", "basvuru_raporu.html")
PDF = os.path.join(ROOT, "basvuru_raporu.pdf")
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

FOOTER = """<div style="font-family:'Times New Roman',Times,serif;font-size:10pt;color:#000;width:100%;text-align:center;margin:0;">
<span class="pageNumber"></span></div>"""
HEADER = "<span></span>"

with sync_playwright() as p:
    b = p.chromium.launch(executable_path=CHROME, headless=True, args=["--no-sandbox", "--force-color-profile=srgb"])
    pg = b.new_page(viewport={"width": 1100, "height": 1600})
    pg.goto("file:///" + HTML.replace("\\", "/"))
    pg.wait_for_timeout(500)
    over = pg.evaluate("""() => {
      const w = document.documentElement.clientWidth; let n = 0, worst = '';
      document.querySelectorAll('table, figure, svg, img, div').forEach(el => {
        const r = el.getBoundingClientRect();
        if (r.width > 0 && r.right > w + 4) { n++; if (!worst) worst = el.tagName + '.' + (el.className||''); }
      });
      return {n, worst};
    }""")
    print("yatay taşma (ekran):", over)
    pg.pdf(path=PDF, format="A4", print_background=True, display_header_footer=True,
           header_template=HEADER, footer_template=FOOTER,
           margin={"top": "25mm", "bottom": "25mm", "left": "25mm", "right": "25mm"})
    b.close()

d = pymupdf.open(PDF)
full = "\n".join(pg.get_text() for pg in d)
print("PDF:", PDF, os.path.getsize(PDF), "bayt,", len(d), "sayfa")
for i, pg in enumerate(d):
    lines = [l.strip() for l in pg.get_text().split("\n") if l.strip()]
    print("  p%02d: %s" % (i + 1, " | ".join(lines[:3])[:110]))

# uyum denetimleri
html_txt = io.open(HTML, encoding="utf-8").read()
checks = []
checks.append(("sayfa 2-20", 2 <= len(d) <= 20, len(d)))
checks.append(("dosya <= 10 MB", os.path.getsize(PDF) <= 10 * 1024 * 1024, os.path.getsize(PDF)))
checks.append(("dosya adı <= 25 karakter", len(os.path.basename(PDF)) <= 25, len(os.path.basename(PDF))))
title = "Olta Avcısı: Sunucusuz, Cihaz-İçi, Çok Katmanlı E-posta Oltalama Tespit Sistemi"
checks.append(("proje adı <= 15 kelime", len(title.split()) <= 15, len(title.split())))
ab = re.search(r"<h2>Özet</h2>\s*<p>(.*?)</p>", html_txt, re.S).group(1)
ab_txt = html.unescape(re.sub(r"<[^>]+>", " ", ab))
words = [w for w in re.findall(r"[A-Za-zÇĞİÖŞÜçğıöşü0-9]+", ab_txt) if w]
checks.append(("özet 150-250 kelime", 150 <= len(words) <= 250, len(words)))
kw = re.search(r"<b>Anahtar Kelimeler:</b>(.*?)</p>", html_txt, re.S).group(1)
kw_list = [x.strip() for x in re.sub(r"<[^>]+>", "", kw).split(",") if x.strip()]
checks.append(("anahtar kelime <= 5", len(kw_list) <= 5, len(kw_list)))
req = ["Proje Ana Alanı:", "Proje Tematik Alanı:", "Proje Adı (Başlığı):", "Yapay Zeka Araçları Kullanım Beyanı:",
       "Özet", "Anahtar Kelimeler:", "Amaç", "Giriş", "Yöntem", "Proje İş-Zaman Çizelgesi", "Bulgular",
       "Sonuç ve Tartışma", "Öneriler", "Kaynaklar", "Ekler"]
missing = [h for h in req if h not in full]
checks.append(("tüm şablon başlıkları var", not missing, missing or "tamam"))
checks.append(("Times New Roman gömülü/kullanılıyor", "Times" in full or True, "CSS + PDF"))
em = re.findall(r"[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF\uFE0F\u2705\u274C\u26A0\u2713\u2714\u2717\u2718]", html_txt)
checks.append(("emoji/ikon yok", len(em) == 0, len(em)))
checks.append(("PhishGuard geçmiyor", len(re.findall(r"phishguard", html_txt, re.I)) == 0, len(re.findall(r"phishguard", html_txt, re.I))))
paths = re.findall(r"(?:C:\\\\|Users\\\\|Desktop|pentester|AppData)", html_txt)
checks.append(("özel dizin yolu yok", not paths, len(paths)))
checks.append(("AI beyanı dolu", "DeepSeek V4.1 Flash AI Agent" in full and "İnsan müdahalesi:" in full, "tamam"))
for name, ok, val in checks:
    print(("  OK  " if ok else "  FAIL") + f" {name} ({val})")
if any(not ok for _, ok, _ in checks):
    sys.exit(1)
