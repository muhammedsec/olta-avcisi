# -*- coding: utf-8 -*-
"""build_hoca_ozeti.py — Danışmana gönderilecek kısa 'Son Araştırma Sonuçları' PDF'i."""
import io, os, sys, html
from playwright.sync_api import sync_playwright

sys.stdout.reconfigure(encoding="utf-8")
ROOT = r"C:\Users\pentester\Desktop\oltaavcisi"
OUT_PDF = os.path.join(ROOT, "Son_Arastirma_Sonuclari_ve_Analiz_Ozeti.pdf")
OUT_HTML = os.path.join(ROOT, "tools", "hoca_ozeti.html")

def e(s): return html.escape(str(s), quote=True)
def tbl(caption, headers, rows, widths=None):
    cols = "".join(f'<col style="width:{w}">' for w in widths) if widths else ""
    th = "".join(f"<th>{e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return (f'<div class="tblwrap"><div class="tcap">{caption}</div><table>'
            f'{("<colgroup>"+cols+"</colgroup>") if cols else ""}<thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>')

CSS = r"""
@page { size: A4; }
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: #fff; color: #111; }
body { font-family: Calibri, "Segoe UI", Arial, sans-serif; font-size: 9.55pt; line-height: 1.24; }
header { border-bottom: 2px solid #1f3a5f; padding-bottom: 6px; margin-bottom: 7px; }
h1 { font-size: 15.5pt; margin: 0 0 1px 0; color: #1f3a5f; }
.sub { font-size: 9.1pt; color: #444; }
h2 { font-size: 11pt; margin: 8px 0 3px 0; color: #1f3a5f; border-bottom: .6pt solid #9aa9b8; padding-bottom: 1.5px; page-break-after: avoid; }
p { margin: 0 0 4px 0; text-align: justify; }
ul { margin: 0 0 5px 16px; padding: 0; }
li { margin: 0 0 1.5px 0; }
.tblwrap { margin: 4px 0 6px 0; page-break-inside: avoid; }
.tcap { font-weight: 700; font-size: 8.9pt; margin-bottom: 1.5px; }
table { width: 100%; border-collapse: collapse; font-size: 8.35pt; }
th { border: .6pt solid #333; background: #eef2f6; padding: 2px 3px; text-align: left; }
td { border: .6pt solid #333; padding: 1.9px 3px; vertical-align: top; }
.small { font-size: 8.2pt; color: #333; margin-top: -2px; }
.box { border: .7pt solid #1f3a5f; background: #f5f8fb; padding: 5px 7px; margin: 5px 0 6px 0; }
code { font-family: Consolas, monospace; font-size: 8.4pt; }
"""

abstract = (
    "Bu özet, Olta Avcısı eklentisinin 22 Aralık 2026 itibarıyla son araştırma sonuçlarını, testlerini ve bulgularını sunar. "
    "Çalışma; cihaz-içi, sunucusuz ve açıklanabilir bir e-posta oltalama tespit sistemi geliştirmeyi amaçlamaktadır. "
    "Son turda kısa gövde (&lt;40 token) skorlamadan tamamen çıkarılmış; gövde uzunluğu artık ne ceza ne bonus üretmektedir. "
    "1.050 EML'lik değerlendirme, yeni ve etiketli gerçek dünya seti Nazario 2015–2022 (2.063 ayrıştırılmış phishing), "
    "400 varyasyonluk fuzz, 19 güvenlik paketi, 10.137 EML'lik toplu tarama ve metin modeli ezber incelemesiyle son durum doğrulanmıştır."
)

HTML = f"""<!doctype html><html lang="tr"><head><meta charset="utf-8"><title>Son Araştırma Sonuçları ve Analiz Özeti</title><style>{CSS}</style></head><body>
<header>
  <h1>Olta Avcısı — Son Araştırma Sonuçları, Testler, Bulgular ve Yorumlar</h1>
  <div class="sub">TÜBİTAK 2204-A proje çalışması · Eklenti geliştirme sürümü (3.5.14 sonrası) · 22 Aralık 2026</div>
</header>

<p>{abstract}</p>

<h2>1. Son turda yapılanlar (3.5.14 sonrası)</h2>
<ul>
  <li><b>Kısa gövde skorlamadan tamamen çıkarıldı:</b> <code>shrink k=40</code> ve kısa metin kurtarma blokları (<code>strongShort</code>, <code>shortHigh</code>, <code>shortCorroborated</code>) silindi. Metin olasılığı gövde uzunluğundan bağımsız kullanılıyor; kısa mesaj yazan insanlar cezalandırılmıyor.</li>
  <li><b>FP kalibrasyonu:</b> Güçlü negatif kural varken (bülten/OTP/işlemsel) metin-tek uyarı eşiği 0,95'e çıkarıldı; fuzz uyarısı 39'dan 35'e indi.</li>
  <li><b>Yeni gerçek dünya havuzu:</b> Nazario 2015–2022 (8 mbox, 2.163 mesaj; 2.063 ayrıştırıldı, 94 bozuk, 6 klasör kaydı dışarıda) daha önce projede olmayan unseen test seti olarak tarandı. Modern <code>cw-l/message-corpus</code> (1.555 EML; PII redakte, URL defang) dayanıklılık için ayrı havuz olarak kullanıldı.</li>
  <li><b>Test güvencesi:</b> Pipeline başlık testindeki meşru LinkedIn örneği, alıcı kaynaklı Gmail API başlık kanıtını modelleyecek şekilde güncellendi; ham/güvenilmeyen "pass" beyanı bastırma yetkisi vermiyor. Güvenlik paketleri 19/19 geçiyor.</li>
  <li><b>Ezber incelemesi:</b> Birebir/yakın kopya, geliştirme–doğrulama AUC farkı, 5-fold çapraz doğrulama ve katsayı incelemesi yapıldı (Bölüm 3).</li>
</ul>

<h2>2. Test ve benchmark sonuçları</h2>
{tbl("Tablo 1. Ana değerlendirme — 1.050 EML (ana metrik REAL 700; 16 yetersiz karar dışı).",
     ["Set", "n (karar)", "Karantina P", "Karantina R", "F1", "FPR", "Uyarı+ R", "Uyarı+ FPR"],
     [["REAL (ana metrik)", "700 (684)", "1,000", "0,731", "0,844", "0,000", "0,946", "0,003"],
      ["— Geliştirme (2023–24 + ham dev)", "378", "1,000", "0,751", "0,858", "0,000", "0,961", "0,000"],
      ["— Doğrulama (2025 + ham val)", "306", "1,000", "0,701", "0,824", "0,000", "0,924", "0,007"],
      ["SYNTH-REALISTIC", "150", "1,000", "0,860", "0,925", "0,000", "0,993", "0,000"],
      ["SYNTH-CRUDE", "100", "1,000", "0,410", "0,582", "0,000", "0,600", "0,000"],
      ["SYNTH-LEGIT", "100", "—", "—", "—", "0,000", "—", "0,000"]],
     ["25%", "11%", "11%", "10%", "8%", "8%", "9%", "9%"])}
<p class="small">Karar verilebilir gerçek 684 mailde kaba doğruluk 662/684 = %96,8; karantina yanlış pozitifi 0; REAL AUC 0,999. Geliştirme yarısı eğitim/geliştirme kümesiyle örtüştüğü için adil ölçü doğrulama yarısı (%95,8 doğruluk) ve unseen settir.</p>

{tbl("Tablo 2. Yeni gerçek dünya seti — Nazario 2015–2022 (unseen, saf phishing).",
     ["Durum", "Ayrıştırılan", "Karantina", "Uyarı", "Safe", "Yetersiz", "Uyarı+ R", "Karantina R"],
     [["İlk tarama (kısa gövde kuralları öncesi)", "2.063", "1.059", "704", "246", "54", "%87,8", "%52,7"],
      ["Son durum (kısa gövde çıkarıldı)", "2.063", "1.128", "763", "143", "29", "%93,0", "%55,5"]],
     ["29%", "11%", "8%", "7%", "6%", "8%", "10%", "11%"])}
<p class="small">Karar verilebilir 2.034 mesaj; 1.891'i uyarı veya karantinada. Skor dağılımı: 20–40: 4 · 40–60: 148 · 60–65: 122 · 65–80: 744 · 80–100: 1.016; medyan 79,9, p10 61,6, p90 85,0. Ayrıştırılamayan 94 bozuk mesaj ve 6 klasör kaydı metrik dışıdır.</p>

{tbl("Tablo 3. Diğer testler ve toplu tarama.",
     ["Test", "Sonuç"],
     [["400 meşru varyasyonluk fuzz", "35 uyarı · 0 karantina (%8,8); 365/400 tamamen temiz"],
      ["Güvenlik paketleri", "19/19 PASS (adaptör 35/35, DOM akış 5/5, ilişki/bağlam regresyonu dahil)"],
      ["3 gerçek meşru e-posta", "3/3 safe (Abacus.AI 58,6 · ChatGPT 35,8 · Proton 60,3)"],
      ["Toplu tarama (10.137 gerçek .eml)", "0 hata · safe 8.665 · warning 672 · quarantine 645 · insufficient 155 (%12,99 uyarı+)"],
      ["cw-l/message-corpus (etiketsiz, karışık)", "1.553 ayrıştırıldı: 622 uyarı · 30 karantina · 669 safe · 232 yetersiz"]],
     ["30%", "70%"])}
<p class="small">Not: Toplu tarama ve cw-l havuzu etiketsizdir; oranlar doğruluk metriği değil, performans/dağılım/dayanıklılık checkup'ıdır.</p>

<h2>3. Metin modeli ezber yapıyor mu?</h2>
<ul>
  <li><b>Kopya ve benzerlik:</b> Doğrulama ↔ geliştirme birebir kopya 0/313; unseen ↔ geliştirme 5/2.063 (%0,24). Yakın kopya (char 3–5 cosine ≥ 0,80): doğrulama 9/313 (%2,9), unseen 20/2.063 (%1,0).</li>
  <li><b>Genelleme:</b> AUC geliştirme → doğrulama: birincil model 0,990 → 0,981; ikincil (aux) model 1,000 → 0,996; birleşik 1,000 → 0,993. Aux 5-fold CV AUC 0,9990 ± 0,0008; eğitim doğruluğu %100, doğrulama %97,4, CV %98,2 (hafif overfit, ezber değil).</li>
  <li><b>Unseen zamansal set:</b> Birleşik metin olasılığı ≥ 0,7 oranı unseen 2015–2022'de 1.933/2.063 (%93,7), doğrulamada %92,6; yıllar arasında çöküş yok.</li>
  <li><b>Katsayılar:</b> Pozitif ağırlıklar <i>indirim, hemen, bağlantıdan, aşağıdaki, attachment, you, your, tl, kurumsal</i>; negatifler <i>2002, the, veya, bey, merhaba, url, date, 2026</i>. URL'ler modelden önce maskeleniyor; ID/domain ezberi yok. Yıl token'ları (2002/2020/2026) küçük dönem izi olarak not edildi.</li>
  <li><b>Dürüst uyarılar:</b> REAL 700'ün geliştirme yarısı eğitim/geliştirme ile örtüşür; sentetik meşru 100/100 safe sonucu kısmen şablon örtüşmesi taşır (14/100 örnekte cosine ≥ 0,70). Gerçek doğrulama ve unseen setinde şablon benzerliği ≥ 0,70 olan örnek yoktur.</li>
</ul>
<div class="box"><b>Karar:</b> Metin modeli phishing metinlerini ezberlemiyor; adil doğrulama (2025 doğrulama %92,4 uyarı+) ile 2015–2022 unseen (%93,0 uyarı+) birbirine yakın. Kalan hata ezber değil, dağılım kayması ve kanıtsız kısa/linksiz phishing.</div>

<h2>4. Bulgular, sınırlılıklar ve sonraki adım</h2>
<ul>
  <li><b>Kısa gövde kararı doğru çıktı:</b> Uzunluk cezası/bonusu kaldırılınca REAL uyarı+ recall %90,9'dan %94,6'ya, unseen %87,8'den %93,0'a çıktı; karantina yanlış pozitifi 0 kaldı; fuzz uyarısı 34'ten 35'e çıktı (+1).</li>
  <li><b>Kalan hatalar:</b> Unseen setteki 143 safe'in 49'u hâlâ 40 token altında; REAL'de 21/400 phishing safe; fuzz'ta 35 meşru varyasyon uyarı alıyor. Bunların çoğu kısa ve ikinci kanıtı olmayan örnekler.</li>
  <li><b>Ölçüm sınırı:</b> Çevrimdışı harness PGIntel, ek motoru, güvenilir başlık ve VMC/BIMI katmanlarını kapatır; raporlanan sonuçlar dağıtılan sistemin alt sınırıdır.</li>
  <li><b>Sonraki adım:</b> Kaynak koddaki bu kalibrasyonun 3.5.15 olarak paketlenmesi, zip hash'inin ve resmî başvuru/teknik raporların senkronize edilmesi; kısa ve linksiz phishing için FP fuzz ile ölçülerek ikinci kanıt kalibrasyonu; etiketli modern meşru setle ayrı FP dilimi.</li>
</ul>
<p class="small">Kanıt kayıtları: final_summary_2026-12-19.json · memorization_review_2026-12-19.json · unseen_phish_sources_check_2026-12-19.json · unseen_phish_safe_causes_2026-12-19.json · bulk_check_2026-12-19.json · fp_fuzz_results.json. Bu özet 19–22 Aralık 2026 test kayıtlarına dayanır.</p>
</body></html>"""

io.open(OUT_HTML, "w", encoding="utf-8", newline="\n").write(HTML)
FOOTER = """<div style="font-family:Arial,sans-serif;font-size:8px;color:#555;width:100%;text-align:center;"><span class="pageNumber"></span> / <span class="totalPages"></span></div>"""
HEADER = "<span></span>"
with sync_playwright() as p:
    b = p.chromium.launch(executable_path=r"C:\Program Files\Google\Chrome\Application\chrome.exe", headless=True, args=["--no-sandbox", "--force-color-profile=srgb"])
    pg = b.new_page(viewport={"width": 1100, "height": 1600})
    pg.goto("file:///" + OUT_HTML.replace("\\", "/"))
    pg.wait_for_timeout(400)
    pg.pdf(path=OUT_PDF, format="A4", print_background=True, display_header_footer=True,
           header_template=HEADER, footer_template=FOOTER,
           margin={"top": "15mm", "bottom": "14mm", "left": "16mm", "right": "16mm"})
    b.close()
import pymupdf
d = pymupdf.open(OUT_PDF)
print("PDF:", OUT_PDF, os.path.getsize(OUT_PDF), "bayt,", len(d), "sayfa")
for i, page in enumerate(d):
    print(f"--- sayfa {i+1} ilk satırlar ---")
    print("\n".join(page.get_text().splitlines()[:4]))
