# -*- coding: utf-8 -*-
"""render_tubitak_report_v4.py — arXiv tarzı HTML'i Chrome/Playwright ile A4 PDF'e basar."""
import os, sys
from playwright.sync_api import sync_playwright
import pymupdf

sys.stdout.reconfigure(encoding="utf-8")
ROOT = r"C:\Users\pentester\Desktop\oltaavcisi"
HTML = os.path.join(ROOT, "OltaAvcisi_Proje_Raporu_2026.html")
PDF = os.path.join(ROOT, "OltaAvcisi_Proje_Raporu_2026.pdf")
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

HEADER = """<div style="font-family:Arial,Helvetica,sans-serif;font-size:7px;color:#64748b;width:100%;padding:0 18mm;display:flex;justify-content:space-between;">
<span>Olta Avcısı — TÜBİTAK 2204-A Proje Raporu</span><span>Aralık 2026</span></div>"""
FOOTER = """<div style="font-family:Arial,Helvetica,sans-serif;font-size:7px;color:#64748b;width:100%;text-align:center;">
Sayfa <span class="pageNumber"></span> / <span class="totalPages"></span></div>"""

with sync_playwright() as p:
    b = p.chromium.launch(executable_path=CHROME, headless=True, args=["--no-sandbox", "--force-color-profile=srgb"])
    pg = b.new_page(viewport={"width": 1100, "height": 1600})
    pg.goto("file:///" + HTML.replace("\\", "/"))
    pg.wait_for_timeout(500)
    # yatay taşma denetimi (ekran görünümünde)
    over = pg.evaluate("""() => {
      const w = document.documentElement.clientWidth; let n = 0, worst = '';
      document.querySelectorAll('table, figure, svg, pre, div').forEach(el => {
        const r = el.getBoundingClientRect();
        if (r.width > 0 && r.right > w + 4) { n++; if (!worst) worst = (el.tagName + '.' + (el.className||'')).slice(0,60); }
      });
      return {n, worst};
    }""")
    print("yatay taşma (ekran):", over)
    pg.pdf(path=PDF, format="A4", print_background=True, display_header_footer=True,
           header_template=HEADER, footer_template=FOOTER,
           margin={"top": "19mm", "bottom": "17mm", "left": "18mm", "right": "18mm"})
    b.close()

d = pymupdf.open(PDF)
print("PDF:", PDF, os.path.getsize(PDF), "bayt,", len(d), "sayfa")
for i, page in enumerate(d):
    txt = page.get_text().strip().split("\n")
    print("  p%02d: %s" % (i + 1, (txt[0] if txt else '')[:70]))
