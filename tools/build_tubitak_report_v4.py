# -*- coding: utf-8 -*-
"""build_tubitak_report_v4.py — Olta Avcısı TÜBİTAK 2204-A raporu (arXiv tarzı, emojisiz, akış şemalı)."""
import io, os, sys, html

sys.stdout.reconfigure(encoding="utf-8")
ROOT = r"C:\Users\pentester\Desktop\oltaavcisi"
OUT_HTML = os.path.join(ROOT, "OltaAvcisi_Proje_Raporu_2026.html")

def esc(s):
    return html.escape(str(s), quote=True)

def tbl(caption, headers, rows, widths=None, cls="", note=""):
    cols = ""
    if widths:
        cols = "<colgroup>" + "".join(f'<col style="width:{w}">' for w in widths) + "</colgroup>"
    th = "".join(f"<th>{h}</th>" for h in headers)
    body = []
    for r in rows:
        tds = "".join(f"<td>{c}</td>" for c in r)
        body.append(f"<tr>{tds}</tr>")
    cap = f'<caption><span class="tcap">Tablo {caption}.</span> {note}</caption>' if note else f'<caption><span class="tcap">Tablo {caption}.</span></caption>'
    return (f'<table class="tbl {cls}">{cap}{cols}<thead><tr>{th}</tr></thead>'
            f'<tbody>{"".join(body)}</tbody></table>')

def fig(num, svg, caption):
    return (f'<figure class="fig"><div class="figbox">{svg}</div>'
            f'<figcaption><span class="tcap">Şekil {num}.</span> {caption}</figcaption></figure>')

def eq(s):
    return f'<div class="eq">{s}</div>'

# ══════════════════════════ ŞEKİL 1: AKIŞ ŞEMASI (sade, tek renk ailesi) ══════════════════════════
def flow_svg():
    W, H = 760, 610
    p = [f'<svg viewBox="0 0 {W} {H}" width="100%" xmlns="http://www.w3.org/2000/svg" font-family="Arial, Helvetica, sans-serif">']
    p.append('<defs><marker id="arr" markerWidth="9" markerHeight="9" refX="7" refY="4.5" orient="auto"><path d="M0,0 L9,4.5 L0,9 z" fill="#475569"/></marker></defs>')
    def box(x, y, w, h, fill="#ffffff", stroke="#334155", rx=3, sw=1.2, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ''
        p.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')
    def txt(x, y, s, size=10.5, fill="#111827", weight="500", anchor="middle", style="normal"):
        p.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" font-weight="{weight}" text-anchor="{anchor}" font-style="{style}">{esc(s)}</text>')
    def arrow(x1, y1, x2, y2, col="#475569", w=1.5):
        p.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{col}" stroke-width="{w}" marker-end="url(#arr)"/>')
    def line(x1, y1, x2, y2, col="#475569", w=1.2):
        p.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{col}" stroke-width="{w}"/>')

    # Girdi katmanı
    ins = [("Gmail DOM", 8), ("Proton DOM", 194), ("Outlook DOM", 380), (".eml / URL / sayfa", 566)]
    for t, x in ins:
        box(x, 4, 186, 36, "#f8fafc")
        txt(x + 93, 26, t, 11.5, "#111827", "600")
        arrow(x + 93, 40, x + 93, 58)
    # Adaptör katmanı
    box(8, 60, 744, 44, "#eef2f6")
    txt(380, 78, "İÇERİK BETİĞİ + ADAPTÖRLER", 11.8, "#111827", "700")
    txt(380, 94, "from, konu, gövde ve bağlantı çıkarımı · Proton rozet temizliği · Outlook alıcı alanı dışlama · WARMUP ile servis çalışanını sıcak tutma", 9.0, "#334155", "400")
    arrow(380, 104, 380, 120)
    # Service worker
    box(8, 122, 744, 42, "#ffffff")
    txt(380, 140, "SERVİS ÇALIŞANI — ANALYZE_MAIL / ensureLocal()", 11.5, "#111827", "700")
    txt(380, 156, "9,28 MB tek paket · soğuk başlatma 234 ms (önce 2.882 ms) · 120 kayıtlık bellek önbelleği · ayarlar tek okuma", 9.0, "#334155", "400")
    # Beş kanal
    lanes = [
        ("1 · METİN", ["mail_linear", "310.594 özellik", "TF-IDF + LinearSVC + Platt", "mail_aux · 44.792 özellik", "dil-duyarlı füzyon → p_metin"], 8),
        ("2 · URL", ["38 yapısal özellik", "PSL 6.871 kural", "LightGBM · 600 ağaç", "75.000 düğüm · izotonik", "14 bayrak + sinyal"], 158),
        ("3 · KURAL", ["13 BEC kalıbı", "8 aciliyet kalıbı", "display-brand · 56 marka", "550.958 marka tokeni", "15.400 kişi adı"], 308),
        ("4 · BAŞLIK", ["SPF · DKIM · DMARC", "ARC + hizalama", "güvenilir alıcı kanıtı", "sahte 'auth pass' beyanı", "spoof / ret politikası"], 458),
        ("5 · EK", ["offscreen doc + Worker", "ZIP AES / ZipCrypto", "OOXML · RTF · OLE · PDF", "LNK · HTML · SVG · QR", "YARA-X WASM · 79 kural"], 608),
    ]
    for ttl, lines, x in lanes:
        w = 138
        arrow(x + w/2, 166, x + w/2, 184)
        box(x, 186, w, 126, "#f8fafc")
        p.append(f'<rect x="{x}" y="186" width="{w}" height="20" fill="#1f3a5f"/>')
        txt(x + w/2, 200, ttl, 9.8, "#ffffff", "700")
        for j, ln in enumerate(lines):
            txt(x + 8, 222 + j * 16.5, ln, 8.4, "#111827", "400", "start")
        arrow(x + w/2, 314, x + w/2, 332)
    # Skorlama
    box(8, 334, 744, 62, "#eef2f6")
    txt(380, 354, "KANIT-AĞIRLIKLI SKORLAMA VE İKİ BAĞIMSIZ KANIT AİLESİ KAPISI", 11.6, "#111827", "700")
    txt(380, 371, "skor = 0,60 · metin_kanıtı + 0,30 · URL_ağırlığı + 0,10 · kural_ağırlığı", 9.6, "#111827", "600")
    txt(380, 387, "kısa metin → prior'a çekme (k=40) · model tek başına karantina üretemez · kanıt yoksa 'güvenli' değil 'yetersiz'", 8.7, "#334155", "400")
    # Bantlar
    bands = [("YETERSİZ", "kanıt eksik — karar yok", 8), ("GÜVENLİ", "skor < 65", 194), ("UYARI", "65 – 79", 380), ("KARANTİNA", "≥ 80 · iki kanıt ailesi", 566)]
    for ttl, sub, x in bands:
        box(x, 412, 186, 48, "#ffffff", "#334155", 2, 1.4)
        txt(x + 93, 432, ttl, 10.8, "#111827", "700")
        txt(x + 93, 449, sub, 8.6, "#334155", "400")
        arrow(x + 93, 396, x + 93, 410)
    arrow(380, 462, 380, 478)
    # Eylem
    box(8, 480, 744, 48, "#1f3a5f")
    txt(380, 500, "KARAR → BANNER + GEREKÇELER + YÖNLENDİRME", 11.4, "#ffffff", "700")
    txt(380, 517, "80+ skorda otomatik silme/taşıma yok · kısa uyarı + 'Phishing olarak bildir' / 'Spam olarak bildir' yönlendirmesi · tüm analiz cihazda", 8.8, "#e2e8f0", "400")
    # Cihaz sınırı
    box(8, 544, 744, 46, "#ffffff", "#64748b", 2, 1.0, "5,4")
    txt(380, 563, "CİHAZ SINIRI: e-posta, ek ve analiz sonucu cihazdan çıkmaz · 0 sunucu · 0 telemetri", 9.8, "#1f3a5f", "700")
    txt(380, 579, "Ağ yalnız kullanıcı açarsa: Gmail OAuth, Proton başlık zenginleştirme, hash istihbaratı veya dosya bağlantısı indirme", 8.7, "#334155", "400")
    p.append('</svg>')
    return "".join(p)

CSS = r"""
@page { size: A4; }
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: #ffffff; color: #111827; }
body { font-family: "Cambria", "Georgia", "Times New Roman", serif; font-size: 9.75pt; line-height: 1.40; text-align: justify; hyphens: auto; }
.titleblock { text-align: center; margin: 0 0 6mm 0; }
.runhead { font-family: Arial, Helvetica, sans-serif; font-size: 8pt; letter-spacing: .04em; color: #475569; text-transform: uppercase; margin-bottom: 4mm; }
h1.title { font-size: 17.5pt; line-height: 1.18; font-weight: 700; margin: 0 0 2.2mm 0; text-align: center; }
.subtitle { font-size: 11pt; font-style: italic; color: #1f3a5f; margin: 0 0 2.6mm 0; text-align: center; }
.meta { font-family: Arial, Helvetica, sans-serif; font-size: 8.4pt; color: #334155; margin-top: 1.5mm; text-align: center; }
.abstract { margin: 4mm 10mm 2.5mm 10mm; font-size: 9.3pt; line-height: 1.38; }
.abstract p { margin: 0; }
.keywords { margin: 0 10mm 5mm 10mm; font-size: 8.8pt; text-align: left; }
h2 { font-size: 12.4pt; font-weight: 700; margin: 5.2mm 0 2.0mm 0; padding-bottom: .7mm; border-bottom: .6pt solid #334155; page-break-after: avoid; text-align: left; }
h3 { font-size: 10.4pt; font-weight: 700; margin: 3.4mm 0 1.3mm 0; page-break-after: avoid; text-align: left; }
p { margin: 0 0 2.1mm 0; orphans: 2; widows: 2; }
ul, ol { margin: 0 0 2.2mm 0; padding-left: 5.6mm; }
li { margin: 0 0 .9mm 0; }
b, strong { font-weight: 700; }
.small { font-size: 8.5pt; }
.muted { color: #475569; }
.tcap { font-weight: 700; }
table.tbl { width: 100%; border-collapse: collapse; margin: 2.2mm 0 3.2mm 0; font-family: Arial, Helvetica, sans-serif; font-size: 8.0pt; line-height: 1.28; text-align: left; page-break-inside: avoid; break-inside: avoid; }
table.tbl caption { caption-side: top; text-align: left; font-family: "Cambria", Georgia, serif; font-size: 8.8pt; line-height: 1.3; margin-bottom: 1.2mm; color: #111827; }
table.tbl thead { display: table-header-group; }
table.tbl thead th { border-top: 1.3pt solid #111827; border-bottom: .7pt solid #111827; padding: 1.1mm 1.2mm; vertical-align: bottom; font-weight: 700; background: #f3f4f6; }
table.tbl td { border-bottom: .3pt solid #c7cdd4; padding: .95mm 1.2mm; vertical-align: top; }
table.tbl tbody tr:last-child td { border-bottom: 1.3pt solid #111827; }
table.tbl tr { page-break-inside: avoid; }
table.tbl.small { font-size: 7.5pt; }
table.tbl.tiny { font-size: 7.1pt; }
.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.c { text-align: center; }
.nowrap { white-space: nowrap; }
figure.fig { margin: 3.4mm 0 3.8mm 0; page-break-inside: avoid; }
.figbox { border: .5pt solid #94a3b8; padding: 2.5mm 2.5mm 1.8mm 2.5mm; background: #ffffff; }
figure.fig figcaption { font-size: 8.8pt; line-height: 1.32; margin-top: 1.6mm; text-align: left; }
.eq { text-align: center; font-size: 10.2pt; margin: 2.0mm 0 2.4mm 0; font-style: italic; }
.note { border-left: 2.2pt solid #1f3a5f; padding: 1.4mm 0 1.4mm 3mm; margin: 2.2mm 0 2.8mm 0; font-size: 9.1pt; }
.twocol { display: grid; grid-template-columns: 1fr 1fr; gap: 5mm; }
.threecol { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 4mm; }
ol.refs { font-size: 8.3pt; line-height: 1.34; padding-left: 6mm; }
ol.refs li { margin-bottom: 1.4mm; }
code { font-family: Consolas, "Courier New", monospace; font-size: 8.4pt; }
.refhead { font-weight: 700; }
.keep { page-break-inside: avoid; }
.pagebreak { page-break-before: always; }
"""

# ══════════════════════════ BELGE ══════════════════════════
S = []
S.append('''
<div class="titleblock">
  <div class="runhead">TÜBİTAK 2204-A Lise Öğrencileri Araştırma Projeleri Yarışması · Proje Raporu</div>
  <h1 class="title">Olta Avcısı: Sunucusuz, Cihaz-İçi, Çok Katmanlı E-posta Oltalama Tespit Sistemi</h1>
  <div class="subtitle">Tehdit Manzarası, Model Verileri, Analiz Mimarisi, Deneysel Sonuçlar ve Rakip Analizi</div>
  <div class="meta">Aralık 2026 · Eklenti sürümü 3.5.14 · Chrome / Edge Manifest V3 · 9,28 MB tek paket</div>
</div>

<div class="abstract"><p><b>Özet.</b> E-posta tabanlı oltalama, 2025'te de en yaygın siber suç türü olmayı sürdürdü: FBI IC3 2025 raporunda 1.008.597 şikâyetin 191.561'i phishing/spoofing, 24.768 iş e-postası uzlaşması (BEC) ise 3,05 milyar dolar kayıp üretti. Verizon DBIR 2025 ihlallerin %60'ında insan unsurunu, giriş vektörlerinin %16'sını oltalama olarak raporluyor; KnowBe4 eğitimsiz kullanıcılarda başlangıç tıklama oranını %33,1 ölçüyor. Mevcut çözümler bulut ağ geçitlerine, URL kara listelerine veya sunucu gerektiren açık kaynak arka uçlara dayanıyor; Proton Mail'in uçtan uca şifreli içeriğini hiçbiri okuyamıyor. Bu çalışmada, tamamen tarayıcı içinde çalışan 9,28 MB'lık bir Manifest V3 eklentisi olan Olta Avcısı geliştirildi. Sistem; iki dil-duyarlı metin modeli, 600 ağaçlık URL modeli, kural motoru, SPF/DKIM/DMARC katmanı ve cihazda çalışan statik ek analizini (YARA-X WASM, ZIP/OOXML/PDF/QR) kanıt-ağırlıklı skorlamayla birleştirir. Gerçek 700 e-postada AUC 0,995, karantina yanlış pozitif oranı %0,000, uyarı ve üzeri recall %90,9 ölçüldü; 400 meşru varyasyonda karantina yanlış pozitifi sıfırdı. Sıcak analiz 1–5 ms, soğuk başlatma 234 ms sürüyor ve e-posta ile ekler cihazdan çıkmıyor.</p></div>
<div class="keywords"><b>Anahtar kelimeler:</b> oltalama tespiti · e-posta güvenliği · cihaz-içi makine öğrenmesi · Manifest V3 · kanıt-ağırlıklı skorlama · ek analizi · KVKK</div>
''')

# ── 1 GİRİŞ ──
S.append('''
<h2>1. Giriş</h2>
<p>E-posta, kurumsal ve bireysel iletişimin hâlâ en geniş yüzeyi olmasına karşın savunma hattı çoğunlukla iki uçta sıkışmıştır: gönderenin altyapısını denetleyen bulut ağ geçitleri ve kullanıcıyı bağlantıya tıkladıktan sonra uyaran tarayıcı eklentileri. Bu iki uç arasındaki bölge — e-postanın kullanıcının gelen kutusunda açıldığı an — hem saldırganın en fazla kanıt bıraktığı hem de kullanıcının karar vermek için en az zamana sahip olduğu yerdir. Bu çalışmanın çıkış noktası, bu bölgeyi sunucusuz, açıklanabilir ve cihazdan veri çıkarmayan bir analiz katmanıyla doldurmaktır.</p>
<p>Piyasadaki çözümlerin ortak sınırı gizlilik ile kapsam arasındaki ödünleşimdir. Bulut ağ geçitleri güçlü sandbox ve itibar verisine sahiptir ancak e-postayı kuruluş altyapısından çıkarır, kurumsal lisans gerektirir ve Proton Mail gibi uçtan uca şifreli kutuların içeriğini göremez. URL kara listesi eklentileri milyonlarca adresi engelleyebilir; ancak e-posta metnini, başlık tutarsızlığını, marka taklidini veya eki incelemez. Açık kaynak arka uçlu sistemler güçlü transformer modelleri kullanabilir; fakat FastAPI, Docker veya PyTorch gerektirdikleri için son kullanıcının tarayıcısında çalışmaz, Türkçe ve Proton desteği çoğunlukla yoktur. Raporlama eklentileri ise tespit yapmaz; yalnızca kullanıcının şüphesini yöneticiye iletir.</p>
<p>Olta Avcısı, bu dört yaklaşımın kesişiminde duran bir MV3 eklentisidir. Çalışmanın katkıları şu başlıklarda özetlenebilir:</p>
<ol>
<li><b>Sunucusuz, cihaz-içi mimari:</b> 344 dosyalık 9,28 MB tek paket; harici model indirmesi, arka uç sunucusu, telemetri veya hesap zorunluluğu yoktur. Soğuk başlatma 234 ms, sıcak analiz 1–5 ms'dir.</li>
<li><b>Beş bağımsız kanıt kanalı ve iki aileli karar kapısı:</b> metin, URL, kural, başlık ve ek kanalları ayrı ayrı kanıt üretir; karantina için en az iki bağımsız kanıt ailesi zorunludur. Kanıt yoksa sonuç "güvenli" değil "yetersiz" olur.</li>
<li><b>Türkçe-first kalibrasyon:</b> 550.958 tekilleştirilmiş marka tokeni, 15.400 kişi adı/soyadı, Türkçe BEC/IBAN/kargo/banka kuralları ve Türkçe/İngilizce ayrımı yapan dil-duyarlı füzyon.</li>
<li><b>Üç webmail + Proton E2E + .eml:</b> Gmail, Proton Mail ve Outlook Web adaptörleri; Proton'un çözülmüş DOM/iframe içeriği, Outlook'un alıcı alanı dışlama düzeltmesi ve saha testinden çıkan sürüm iyileştirmeleri.</li>
<li><b>Yüksek riskte net yönlendirme:</b> 80 ve üzeri skorda otomatik silme/taşıma yapılmaz; banner kısa ve dikkat çekici bir uyarıyla e-postanın sahte olabileceğini söyler, üstteki üç nokta veya üst çubuktan "Phishing / Kimlik avı olarak bildir" ya da "Spam olarak bildir"/silme adımını gösterir.</li>
</ol>
<p>Raporun izleyen bölümleri şöyle düzenlenmiştir. Bölüm 2 güncel tehdit manzarasını birincil raporlardan sayılarla kurar. Bölüm 3 mevcut çözümleri ve rakipleri kod/CRX düzeyindeki bulgularla analiz eder. Bölüm 4 sistem mimarisini ve akış şemasını, Bölüm 5 analiz katmanları ile karar mekanizmasını, Bölüm 6 veri kümelerini ve eğitim disiplinini açıklar. Bölüm 7 deneysel sonuçları, Bölüm 8 canlı saha testlerini ve 3.5.13 yönlendirme katmanını, Bölüm 9 farkımızı ve dürüst konumumuzu, Bölüm 10 sınırlılıkları, etik ve KVKK çerçevesini ele alır; Bölüm 11 sonuçtur.</p>
''')

# ── 2 TEHDİT MANZARASI ──
S.append('''
<h2>2. Tehdit Manzarası ve Etkilenen Gruplar</h2>
<h3>2.1 IC3 2025: hacim ile kayıp farklı suç türlerinde yoğunlaşıyor</h3>
<p>FBI Internet Crime Complaint Center (IC3) 2025 raporu, 1.008.597 şikâyet ve 20,877 milyar dolar bildirilen kayıpla 2024'e göre kayıpta yaklaşık %26 artışa işaret eder. Şikâyet sayısında 191.561 ile phishing/spoofing ilk sıradadır; ancak kayıp sıralamasında BEC 3,0466 milyar dolar ile ikinci, yatırım dolandırıcılığı 8,6486 milyar dolar ile birincidir. Bu ayrım projenin tasarımını doğrudan etkiler: oltalama yalnızca "tıklanınca kaybedilen" bir olay değil, daha büyük bir sosyal mühendislik zincirinin giriş kapısıdır.</p>
''')
S.append(tbl(1, ["Suç türü", "Şikâyet (2025)", "Kayıp (milyar $)", "Not"], [
    ["Phishing / spoofing", "191.561", "0,2158", "En çok bildirilen tür; 2024: 193.407"],
    ["Extortion", "89.129", "—", "Kayıp ilk 8'de değil"],
    ["Investment", "72.984", "8,6486", "En yüksek kayıp"],
    ["Data breach", "67.456", "1,3149", "Kurumsal veri sızıntısı"],
    ["Non-payment", "56.478", "0,5034", "Ödeme/sipariş dolandırıcılığı"],
    ["Tech support", "47.794", "2,1347", "Sahte teknik destek"],
    ["Government impersonation", "32.424", "0,7979", "Kamu kurumu taklidi"],
    ["Identity theft", "31.675", "—", "Kimlik bilgisi kötüye kullanımı"],
    ["BEC (iş e-postası uzlaşması)", "24.768", "3,0466", "Vaka başına ortalama 123.005 $"],
    ["Employment", "24.688", "—", "Sahte iş teklifleri"],
], widths=["27%", "15%", "17%", "41%"], note="IC3 2025 Internet Crime Report'tan seçilmiş suç türleri (tutarlar milyar dolar; — ilk 8 kayıp listesinde yer almıyor)."))
S.append('''
<p>Üç yıllık eğilim daha çarpıcıdır: phishing şikâyetleri 2023'te 298.878 iken 2025'te 191.561'e gerilemiş, buna karşın phishing kaybı 18,7 milyon dolardan 215,8 milyon dolara (yaklaşık 11,5 kat) çıkmıştır. BEC şikâyetleri 21.489'dan 24.768'e, kaybı 2,95 milyar dolardan 3,05 milyar dolara yükselmiştir. BEC, phishing şikâyetlerinin yalnızca %12,9'u kadar hacme sahipken 14,1 katı kayıp üretmektedir; BEC ödemelerinin %86'sı banka havalesi/ACH kanalından geçmektedir. Aynı rapor 60 yaş ve üzeri kullanıcılarda 201.266 şikâyet ve 7,7 milyar dolar kayıp, 40–49 yaş grubunda 2,96 milyar dolar kayıp; yapay zekâ ile ilişkili 22.364 şikâyet ve 893 milyon dolar kayıp; kripto bağlantılı 11,37 milyar dolar kayıp bildirmektedir.</p>
''')
S.append(tbl(2, ["Yaş grubu", "Şikâyet", "Bildirilen kayıp", "Yorum"], [
    ["60+ yaş", "201.266", "7,7 milyar $", "Hem hacim hem kayıpta ilk sırada"],
    ["40–49 yaş", "167.066", "2,96 milyar $", "İkinci en yüksek kayıp"],
    ["30–39 yaş", "153.293", "1,7 milyar $", "Orta yaş grubu"],
    ["50–59 yaş", "124.820", "3,7 milyar $", "Hacimde dördüncü, kayıpta ikinci"],
    ["20–29 yaş", "112.069", "563 milyon $", "Genç yetişkinler"],
    ["20 yaş altı", "31.254", "67 milyon $", "En düşük hacim ve kayıp"],
], widths=["18%", "14%", "18%", "50%"], note="IC3 2025 yaş kırılımı; şikâyet sayıları toplamı yaş bildiren vakaları yansıtır."))
S.append('''
<h3>2.2 DBIR, APWG, KnowBe4 ve USOM: dört ayrı aynadan aynı boşluk</h3>
<p>Verizon 2025 DBIR, 139 ülkeden 22.052 olay ve 12.195 ihlali inceler; ihlallerin %60'ında insan unsuru vardır. Giriş vektörleri kimlik bilgisi kötüye kullanımı %22, zafiyet sömürüsü %20, phishing %16 ve diğer vektörler %42'dir. Sosyal mühendislik 4.009 olay ve 3.405 ihlal üretmiş; sosyal aksiyonların %57'si phishing, %30'u pretexting, %14'ü prompt bombing olarak sınıflanmıştır. Eğitim sonrası raporlama oranı %5'ten %21'e çıkarken eğitime rağmen medyan tıklama oranı %1,5'te kalmıştır; bu, insan eğitiminin gerekli ama tek başına yeterli olmadığını gösterir.</p>
<p>APWG 2025 raporları QR kod kötüye kullanımının (quishing) ölçeğini ortaya koyar: Q2 2025'te 635.672 benzersiz kötü niyetli QR kodu 1.642 markayı hedeflemiş, en çok taklit edilen marka 3.543 QR kodu ile DHL olmuştur. Q3'te sayı %13 artışla 716.306'ya çıkmış, Q4'te %9 düşüşle 651.839'a ve 866 benzersiz markaya gerilemiştir. KnowBe4 2025 kıyaslaması 14,5 milyon kullanıcı ve 62,4 bin kuruluşta başlangıç phishing tıklama oranını %33,1 ölçmekte; düzenli eğitimin tıklamayı %86 azalttığını, eğitimli çalışanların bildirim oranının 4 kat arttığını göstermektedir.</p>
<p>Türkiye tarafında USOM/BTK verileri yoğunluğu doğrular: 2025 sonunda koordinasyon altında 101.500'ü aşkın zararlı bağlantı erişime kapatılmış, 6.805 güvenlik bildirimi yapılmış, 14 sektörel ve 2.401 kurumsal SOME ile 8.393 siber güvenlik uzmanı görev almıştır. Ocak 2025'te 64.115, Ekim 2025'te 74.205 oltalama alan adı engellenmiş; bir haftada 424.156 adrese 282 milyon erişim engeli uygulanmıştır. Bir hakemli çalışma USOM verileriyle 2022'de 72.209, 2023'te 105.000'den fazla oltalama alan adına işaret eder. Sarıca'nın 5.000 Türkçe oltalama sitesi üzerindeki OCR analizinde 65 kurumsal marka hedeflenmiş, alan adlarının %7,1'i typosquatting olarak sınıflanmış, en sık istenen veriler TCKN (%29,8) ve parola (%21,4) olmuştur.</p>
''')
S.append(tbl(3, ["Kaynak", "Temel sayı", "Proje için anlamı"], [
    ["Verizon DBIR 2025", "22.052 olay / 12.195 ihlal; %60 insan unsuru; giriş vektörlerinde phishing %16", "E-posta açıldığı anda çalışan içerik + başlık + URL kanıtı gerekli"],
    ["APWG 2025 (QR)", "Q2 635.672 → Q3 716.306 → Q4 651.839 benzersiz QR; DHL 3.543", "QR görselleri ek motorunda jsQR ile çözülmeli; yalnız URL listesi yetmez"],
    ["KnowBe4 2025", "%33,1 başlangıç PPP; eğitimle −%86 tıklama; 4× raporlama", "Kullanıcı eğitimi tamamlayıcı; otomatik ve açıklanabilir analiz şart"],
    ["USOM / BTK 2025", "101.500+ engelli bağlantı; 74.205 oltalama alan adı (Ekim); 2.401 kurumsal SOME", "Türkçe kalibrasyon ve yerel marka token havuzu doğrudan ihtiyaç"],
], widths=["18%", "40%", "42%"], note="Dört birincil kaynağın proje tasarımına yansıyan ortak paydası."))
S.append('''
<h3>2.3 Etkilenen gruplar ve beş halkalı saldırı zinciri</h3>
<p>Etkilenen gruplar yalnız yaşla değil, saldırı yüzeyiyle de ayrışır. Bankacılık ve ödeme müşterileri hesap kısıtlama, doğrulama kodu ve IBAN/ödeme değişikliği senaryolarıyla; kargo ve e-ticaret kullanıcıları takip bildirimi, iade ve kampanya temalarıyla; kamu/e-Devlet kullanıcıları destek ödemesi ve kimlik doğrulama vaadiyle; kurumlar ve KOBİ'ler ise tedarikçi/ödeme talimatı değişikliğiyle karşılaşır. IC3'te 24.768 BEC vakası ve 3,05 milyar dolar kayıp, DBIR'da ihlallerin %30'unda üçüncü tarafın rol alması bu grupların ortak kırılganlığını gösterir. Oltalama zinciri tipik olarak beş halkadan oluşur:</p>
<ol>
<li><b>Tetik e-postası:</b> görünen ad, marka, konu ve aciliyet; yeni alan adı, ücretsiz barındırma veya kısa bağlantı.</li>
<li><b>Güven oluşturma:</b> kargo, fatura, e-Devlet, banka veya kampanya bağlamı; tutarlı kurumsal dil ve imza.</li>
<li><b>Eylem tuzağı:</b> kimlik doğrulama formu, OTP paylaşımı, IBAN değişikliği, zararlı ek veya QR kod.</li>
<li><b>Para veya hesap devri:</b> hesap devralma, sahte ödeme talimatı, kripto veya yatırım transferi.</li>
<li><b>Kalıcı zarar:</b> veri sızıntısı, itibar kaybı ve sonraki saldırılar için kurban listesi.</li>
</ol>
<p>Savunma hattı en çok 1–3. halkalarda kırılır. Geleneksel yaklaşımlar ya e-posta kullanıcıya ulaşmadan sunucuda karar verir ya da yalnız bağlantı tıklandıktan sonra devreye girer. Olta Avcısı tam bu aralıkta, e-posta açıldığı anda, kullanıcının kendi tarayıcısında devreye girer; zararlı bağlantıya tıklanmadan önce kanıtları gösterir ve gerektiğinde eyleme geçer.</p>
''')

# ── 3 MEVCUT ÇÖZÜMLER / RAKİP ──
S.append('''
<h2>3. Mevcut Çözümler, Rakip Analizi ve Boşluk</h2>
<p>Rakip analizi iki kaynaktan yürütüldü: (i) yedi açık kaynak depo klonlanıp kod, bağımlılık, lisans ve güvenlik açıkları düzeyinde incelendi; (ii) dört kapalı kaynak Chrome Eklentisi (CRX) indirilip manifest, izin, ana makine erişimi ve küçültülmüş paket içindeki uç noktalar taranarak tersine mühendislik yapıldı. Bulgular, rakiplerin güçlü olduğu eksenlerle birlikte dürüstçe aşağıdadır.</p>
<h3>3.1 Açık kaynak ve eklenti tabanlı çözümler</h3>
''')
S.append(tbl(4, ["Ürün", "Tür / lisans", "Çalışma yeri", "Ne yapıyor?", "Kritik boşluk / inceleme bulgusu"], [
    ["PhishLens", "Açık kaynak, AGPL-3.0; 33,7k satır (22.274 Py + 11.434 JS), 63 test", "Chrome + FastAPI (bulut veya self-host Docker)", "DistilBERT + LIME, bağlantı istihbaratı (Safe Browsing/PhishTank/URLhaus/Spamhaus), Gmail SPF/DKIM/DMARC, ek OCR/QR/makro", "Varsayılan bulut: e-posta ve ek sunucuya gider; Türkçe yok (8 dil); Proton yok; 24 saat hash'li sonuç önbelleği; model CC BY-NC"],
    ["PhishSafe", "Açık kaynak, lisans dosyası yok; 1,07k satır", "Chrome MV3, cihaz-içi", "5.000 kelimelik TF-IDF + lojistik regresyon (248 KB); typosquat/homograph/anchor/ek adı sezgileri", "Tek model; başlık doğrulaması yok; ek içeriği yok; innerHTML ile gerekçe basma XSS riski; Proton yok; bağımsız ölçüm yok"],
    ["PhishMate", "Açık kaynak, Apache-2.0", "Chrome + yerel Flask :5000", "BERT (torch), AbuseIPDB ve dns.google çağrıları", "Flask debug=True, 0.0.0.0, açık CORS; model repoda yok (yer tutucu); harici API anahtarı; arka uç şart"],
    ["GyoMail ve aynı sınıf açık kaynak denemeler", "Açık kaynak", "Chrome + FastAPI/Redis", "DistilRoBERTa / SVM / BART; bazı türevlerde SIEM dışa aktarımı ve gösterge paneli", "Arka uç şart; test az; bazı depolarda varsayılan JWT/parola değerleri; GyoMail yalnız Gmail"],
    ["PhishDetect", "Açık kaynak, GPL", "MV2 eklenti + Go sunucu", "IOC akışı, YARA, Safe Browsing API, rapor paylaşımı", "MV2 Chrome'da çalışmaz; son commit 2022; içerik tabanlı ML modeli yok"],
    ["KnowBe4 Phish Alert Button", "Kapalı kaynak, kurumsal; CRX MV3", "Gmail eklentisi + bulut", "Raporlama: e-postayı siler veya yöneticiye iletir; Datadog'a günlük gönderir", "Tespit motoru yok; içerik ve rapor buluta gider; kurumsal lisans şart"],
], widths=["13%", "14%", "17%", "28%", "28%"], cls="tiny", note="Açık kaynak repoların ve KnowBe4 eklentisinin kod/CRX incelemesi (Aralık 2026)."))
S.append('''
<h3>3.2 Ticari bulut ağ geçitleri ve URL koruma eklentileri</h3>
''')
S.append(tbl(5, ["Ürün", "Tür / lisans", "Çalışma yeri", "Ne yapıyor?", "Kritik boşluk / inceleme bulgusu"], [
    ["Defender for Office 365 / Proofpoint / Mimecast / Barracuda", "Kapalı kaynak, kurumsal bulut", "SMTP ağ geçidi / bulut", "Safe Attachments detonation, Safe Links, ZAP, posta kutusu istihbaratı, kimlik taklidi koruması", "Bulut ve pahalı lisans; Proton E2E içeriğini okuyamaz; son kullanıcıda cihaz-içi analiz yok"],
    ["Netcraft Extension", "Kapalı kaynak, ücretsiz; CRX MV3 (v2.1.2)", "Eklenti + akış/bulut", "URL kara listesi (mirror2.extension.netcraft.com), blocked_visit günlüğü, site raporu ve URL ihbarı", "E-posta içeriği ve ek analizi yok; risk puanı sunucuda; telemetri; kapalı kod"],
    ["Avira Browser Safety", "Kapalı kaynak, ücretsiz; CRX MV3 (v4.3.1.75)", "Eklenti + bulut", "urlite.ff.avast.com URL itibarı, nophish beyaz listesi, AdGuard motoru, teklif API'si", "cookies + <all_urls>; analytics ve teklifler; CSP'de localhost:4000; e-posta analizi yok"],
    ["Malwarebytes Browser Guard", "Kapalı kaynak, freemium; CRX MV3 (v3.3.12), 30,5 MB", "Eklenti + yerel veritabanı", "9 DNR kural seti, büyük kara liste, scam_heuristic; MALWARE/SCAM/PHISHING/AD türleri", "Şişkin paket (açık hali 62 MB); Amplitude telemetrisi; nativeMessaging; e-posta içeriği yok"],
], widths=["14%", "15%", "14%", "28%", "29%"], cls="tiny", note="Ticari ürünlerin resmi dokümanları ve CRX paketlerinin statik incelemesi."))
S.append('''
<h3>3.3 Boşluk matrisi ve kod düzeyi kanıtlar</h3>
<p>Aşağıdaki matris, yedi ihtiyacın hangi çözüm sınıfında karşılandığını özetler. "Kısmen" değerlendirmeleri, ihtiyacın yalnız bulut tarafında veya yalnız bir kanalda karşılandığı durumları gösterir.</p>
''')
S.append(tbl(6, ["İhtiyaç", "Bulut ağ geçidi", "URL / kara liste eklentisi", "PhishLens (OSS)", "PhishSafe (OSS)", "Olta Avcısı"], [
    ["Tamamen cihaz-içi, sunucusuz", "Hayır (bulut)", "Kısmen (eklenti + bulut itibarı)", "Hayır (varsayılan bulut / Docker)", "Evet", "Evet (0 sunucu, 0 telemetri)"],
    ["Proton Mail E2E içeriği", "Hayır", "Hayır", "Hayır", "Hayır", "Evet (çözülmüş DOM/iframe)"],
    ["E-posta + URL + başlık + ek birlikte", "Evet (bulutta)", "Hayır (yalnız URL)", "Evet (buluta göndererek)", "Kısmen (metin + basit sezgi)", "Evet (beş kanal birlikte)"],
    ["Eklerin statik tersine mühendisliği", "Evet (bulut detonation)", "Hayır", "Evet (bulut OCR/makro)", "Hayır (yalnız dosya adı)", "Evet (YARA-X + ZIP/OOXML/PDF/QR)"],
    ["Kanıt ağırlıklı, iki bağımsız aile kuralı", "Kısmen (yönetim politikası)", "Hayır", "Kısmen (ajan skorları)", "Hayır (tek model)", "Evet (gerekçeli + kapılar)"],
    ["Türkçe kalibrasyon", "Kısmen (çok dilli bulut)", "Hayır", "Hayır (8 dilde TR yok)", "Hayır (İngilizce)", "Evet (550k token + 15,4k ad + TR BEC)"],
    ["Yüksek riskte net yönlendirme", "Evet (ZAP, bulutta)", "Kısmen (site engelleme)", "Hayır (genel uyarı)", "Hayır", "Evet (80+ skorda kısa Türkçe yönlendirme)"],
    ["Kullanıcı maliyeti / kurulum", "Hayır (lisans)", "Evet (ücretsiz)", "Kısmen (self-host maliyeti)", "Evet", "Evet (9,28 MB tek zip)"],
], widths=["21%", "15%", "16%", "15%", "13%", "20%"], cls="tiny", note="Yedi ihtiyaç ekseninde çözüm sınıflarının karşılaştırması."))
S.append('''
<p>Kod ve CRX incelemesinden çıkan somut kanıtlar şunlardır: Netcraft eklentisi URL akışını <code>mirror2.extension.netcraft.com</code> üzerinden alır, engellenen ziyaretleri <code>toolbar.netcraft.com/blocked_visit</code> adresine bildirir ve ihbarı <code>report.netcraft.com/api/v2/report/urls</code> üzerinden yapar. Avira, URL itibarını <code>urlite.ff.avast.com/v3/urlinfo</code> üzerinden sorgular; nophish beyaz listesi, gömülü teklif API'si ve <code>analytics.avcdn.net</code> telemetrisi içerir; CSP'sinde <code>localhost:4000</code> barındırır. Malwarebytes'ın 30,5 MB'lık CRX'i 9 DNR kural seti, yerel veritabanı ve Amplitude telemetrisi taşır; açık hali 62 MB'a ulaşır. KnowBe4 PAB, raporlama günlüklerini <code>pab-datadog.knowbe4.com/datadog/sendPabLog</code> adresine gönderir ve tespit üretmez. Açık kaynak tarafta PhishLens'in <code>AnalyseRequest</code> şeması ham e-postayı base64 (<code>raw_email_b64</code>), düz metni, gönderen bilgisini ve istemci bağlamını sunucuya taşır; PhishSafe gerekçe metnini <code>innerHTML</code> ile basar; PhishMate Flask uygulamasını <code>debug=True</code> ve <code>0.0.0.0</code> ile açar, model dosyası depoda yer almaz; GyoMail türevlerindeki bazı depolarda varsayılan JWT/parola değerleri görülür. Bu bulgular, rakiplerin güçlü olduğu noktaları (bulut detonation, ölçekli URL itibarı, çok dilli transformer) yok saymadan, cihaz-içi ve Türkçe odaklı bir kesişimin boş olduğunu gösterir.</p>
<div class="note"><b>Kesin boşluk:</b> Kullanıcının gelen kutusunda, e-posta açıldığı anda, veri cihazdan çıkmadan, Türkçe'ye kalibre edilmiş, Proton dahil üç webmailde çalışan, ekleri statik olarak inceleyen, kanıt gösteren ve yüksek riskte kullanıcıyı net biçimde yönlendiren bir sistem yoktur. Olta Avcısı bu kesişim için yazılmıştır.</div>
''')

# ── 4 MİMARİ ──
S.append('''
<h2>4. Sistem Mimarisi ve Uçtan Uca Akış</h2>
<p>Olta Avcısı dört çalışma zamanı bileşeninden oluşur: webmail sayfasına enjekte edilen içerik betiği, arka planda modelleri ve kuralları koşturan servis çalışanı, ek ayrıştırması için offscreen belge ve modül worker'ı ile cihazda kalan depolama. Şekil 1 akışı özetler.</p>
''')
S.append(fig(1, flow_svg(), "Olta Avcısı analiz akışı. Webmail DOM'u veya .eml/URL/sayfa girdisi adaptörlerden geçerek servis çalışanına ulaşır; beş bağımsız kanıt kanalı paralel çalışır, kanıt-ağırlıklı skorlama ve iki aileli kapı dört banttan birini üretir; karar gerekçeli banner ve eyleme dönüşür. Tüm adımlar cihaz sınırı içindedir."))
S.append('''
<h3>4.1 Çalışma sırası</h3>
<ol>
<li><b>Okuma ve normalleştirme:</b> İçerik betiği açık e-postayı adaptörle okur; konu, gönderen, gövde, bağlantılar, ek adayları ve mesaj kimliği çıkarılır. Gmail'de birden çok gövde arasından açık olan seçilir; Proton gönderen satırındaki "Sıfır erişim şifrelemesi ile kaydedildi" rozeti temizlenir; Outlook'ta "Kime: Siz" alıcı alanı gönderen sanılmaz.</li>
<li><b>Yük üretimi ve hızlı yanıt:</b> İçerik betiği <code>ANALYZE_MAIL</code> mesajıyla servis çalışanını çağırır. Servis çalışanı ilk açılışta <code>ensureLocal()</code> ile modelleri, kural tablolarını, marka tokenlarını, PSL'yi ve YARA paketini yükler; sıcak çağrılarda 120 kayıtlık bellek önbelleği kullanılır.</li>
<li><b>Beş kanal:</b> Metin (iki model + dil-duyarlı füzyon), URL (38 özellikli LightGBM + yapısal bayraklar), kural (13 BEC, 8 aciliyet, display-brand, kişi adı istisnaları), başlık (SPF/DKIM/DMARC/ARC hizalama ve güvenilir alıcı kanıtı ayrımı) ve ek (offscreen + worker; ZIP/OOXML/RTF/OLE/PDF/LNK/HTML/SVG/QR + YARA-X WASM) kanalları çalışır.</li>
<li><b>Skorlama ve kapılar:</b> Kanıtlar ağırlıklı skora dönüşür; iki bağımsız kanıt ailesi kuralı ve bant eşikleri uygulanır. Kanıt eksikse "güvenli" değil "yetersiz" döner.</li>
<li><b>Açıklama ve yönlendirme:</b> Banner skor, bant, metin olasılığı, URL skoru, kural deltası, başlık özeti ve gerekçeleri gösterir. Skor 80 ve üzerindeyse hiçbir otomatik silme/taşıma yapılmaz; banner kısa ve dikkat çekici bir uyarı kutusuyla "bu mail sizi kandırmak için hazırlanmış sahte bir e-posta" der, üstteki üç nokta veya üst çubuktan "Phishing / Kimlik avı olarak bildir" ya da "Spam olarak bildir"/silme adımını gösterir.</li>
</ol>
<h3>4.2 Gizlilik sınırı ve isteğe bağlı ağ çağrıları</h3>
<p>E-posta gövdesi, başlıkları, bağlantıları ve ek baytları hiçbir sunucuya gönderilmez; telemetri, analytics veya uzaktan model indirmesi yoktur. Ağa yalnızca kullanıcı açarsa dört işlem çıkar: Gmail OAuth ile Google API'sine erişim, Proton başlık zenginleştirme, hash istihbaratı (abuse.ch/Cymru) ve isteğe bağlı dosya bağlantısı indirme. Bu çağrıların tümü Ayarlar'dan kapatılabilir; kapalıyken eklenti tamamen çevrimdışı çalışır.</p>
<h3>4.3 3.5.13 yüksek risk yönlendirmesi: otomatik silme/taşıma yok</h3>
<p>3.5.12'de Gmail ve Outlook için yerleşik DOM düğmesine tıklayan otomatik taşıma eklenmişti; ancak sağlayıcı arayüzleri dil, menü düzeni ve okuma bölmesi davranışına göre değiştiği için bu aktivite güvenilir değildi. 3.5.13'te otomatik taşıma/silme tamamen kaldırıldı: <code>content.js</code> karantina bandında artık <code>MOVE_QUARANTINE</code> çağırmıyor, DOM düğmesine tıklamıyor ve geri alma düğmesi göstermiyor; tarama modundaki <code>autoMoveSpam</code> varsayılanı kapatıldı ve Ayarlar'daki ilgili onay kutusu kaldırıldı. Yerine skor 80 ve üzerine çıktığında banner'ın üstünde kısa bir "DİKKAT" kutusu belirir: "Bu mail sizi kandırmak için hazırlanmış sahte bir e-posta! Aldırış etmeyin, linke tıklamayın. Üstteki üç nokta (⋮) menüsünden veya üst çubuktan 'Phishing / Kimlik avı olarak bildir' deyin. Bu seçenek yoksa 'Spam olarak bildir' ya da silin." Kutu yalnızca yönlendirme yapar; posta kutusunda hiçbir değişiklik yapmaz, yanlış pozitifte kullanıcının postasına dokunulmaz. Ayrıca genel adaptörün kendi banner metnini e-posta gövdesi sanmasını önlemek için okuma döngüsünde eklenti arayüzü dışarıda bırakılır.</p>
<h3>4.4 3.5.14 genel ilişki ve bağlam katmanı</h3>
<p>Saha ve FP avı incelemeleri, asıl kırılganlığın tek bir kural değil, kanıtların kaynağı ve birbiriyle ilişkisi olduğunu gösterdi. 3.5.14'te üç generic katman eklendi: (i) <b>marka aile/ESP relay grafiği</b> — ChatGPT→openai.com, Gmail→google.com gibi ürün–ana şirket ilişkileri ve Stripe gibi ödeme/ESP aracılarının görünen markanın domainiyle Reply-To/link üzerinden doğrulanması; (ii) <b>URL kanonikleştirme</b> — Stripe <code>/CL0/</code> sarmalayıcılarının hedefe açılması, <code>unsubscribe/preferences</code> URL'lerinde JWT/query temizliği ve yalnız aynı kuruluş + popüler altyapıda takip URL'si tavanı; (iii) <b>bağlam duyarlı eşikler</b> — aynı-domain unsubscribe + negatif kural veya doğrulanmış ESP relay bağlamında metin-tek uyarı eşiğinin 0,95'e çıkarılması. Ayrıca zayıf <code>giriş/ödeme yolu</code> bayrağı gate 4/5'te tek başına yeterli sayılmaz. Bu katmanlarla üç gerçek meşru e-posta (Abacus.AI/Stripe ödeme bildirimi, Proton resmî bildirimi, ChatGPT/OpenAI kampanyası) 68,7/62,1/65 uyarıdan 58,6/60,3/35,8 güvenli banda indi; 10.137 EML'lik toplu tarama 0 hatayla tamamlandı. Generic ilişki/bağlam regresyonları güvenlik paketine eklendi (19/19). Kalan sınırlılıklar: 34 fuzz uyarı FP'si, banka değişikliği + ZIP gibi az sayıda BEC-benzeri meşru finans maili ve marka grafiğinin veri olarak genişletilmesi ihtiyacıdır.</p>
''')

# ── 5 KATMANLAR ──
S.append('''
<h2>5. Analiz Katmanları ve Karar Mekanizması</h2>
<h3>5.1 Metin kanalı: iki model ve dil-duyarlı füzyon</h3>
<p>Metin kanalı iki ayrı modeli birleştirir. Birincil model <b>mail_linear</b>, karakter 3–5 ve kelime 1–2 TF-IDF özellikleri (214.024 + 96.559 = 310.594) üzerinde LinearSVC ve Platt kalibrasyonu kullanır; eşik 0,554, azami uzunluk 4.000 karakter, boyut 6,24 MB, ~1.900 karakterde 0,60 ms'dir. İkincil model <b>mail_aux</b> 44.792 özellikli L2 lojistik regresyondur (C=1, min_df=2); yalnız geliştirme kümesi ve 44 meşru şablon varyasyonuyla (755 örnek) eğitilmiştir; doğrulama AUC'si 0,9962, boyutu 0,81 MB, hızı 0,35 ms'dir. Birincil model Türkçe oltalama metinlerinde güçlü olmakla birlikte İngilizce meşru iş metinlerinde (fatura, sipariş, ekstre) 0,82–0,99 arası yüksek skorlar üretebiliyordu.</p>
<p>3.5.11'de eklenen dil-duyarlı füzyon bu yanılgıyı azaltır. <code>looksTurkish(text)</code> üç koşulla metnin Türkçe olup olmadığına karar verir: (i) ç, ğ, ı, İ, ş harflerinden en az ikisi; (ii) ö/ü en az üç ve ä/ß yok; (iii) ASCII Türkçe için 32 kök grubundan en az üç eşleşme. Türkçe metinde olasılık <i>max(birincil, ikincil)</i>, Türkçe olmayan metinde ikincil model 0,45'in altındaysa <i>ikincil</i> (veto), değilse yine <i>max</i> olarak belirlenir. Böylece İngilizce meşru iş metinlerinde birincil modelin aşırı skoru bastırılırken Türkçe oltalama metinlerinde birincil modelin duyarlılığı korunur.</p>
<h3>5.2 URL kanalı</h3>
<p>URL modeli 38 el yapımlı özellik kullanır: marka taklidi ve token eşleşmesi, Levenshtein tabanlı typo mesafesi, yol içinde marka veya Türkçe anahtar kelime, kısaltıcı, punycode, ücretsiz barındırma, içerik-adresli depolama, dosya/script uzantıları ve benzeri. LightGBM 600 ağaç ve 75.000 düğümle sınıflandırır; 179 noktalık izotonik kalibrasyon ve 0,611 eşiği kullanılır. Boyut 1,91 MB; tek URL için 0,012 ms, tüm <code>analyzeUrl</code> hattı 0,24 ms'dir. Modele ek olarak 14 yapısal bayrak ve sinyal katmanı (DDNS, kısaltıcı + hedef, kullanıcı içerikli alan + korroborasyon) çalışır. Gerçek korpusta URL AUC'si 0,824'tür (geliştirme 0,875, doğrulama 0,763).</p>
<h3>5.3 Kural ve marka kanalı</h3>
<p>Kural motoru 13 BEC kalıbı, 8 aciliyet kalıbı; bülten/liste (−20), OTP/işlemsel (−30) ve abonelikten çıkma (−10) düzeltmeleri içerir. Display-brand katmanı 56 seçili (curated) markayı ve 550.958 tekilleştirilmiş marka tokeninden oluşan sicili kullanır; 15.400 kişi adı/soyadı stoplisti (13.272 ad + 2.128 soyad) "Mehmet Kaya / Selin Arslan" gibi kişi adlarının marka sayılmasını engeller. Kural deltası; display-name marka taklidi, IBAN/ödeme değişikliği, OTP talebi, bülten istisnaları ve gönderen kimliği uyuşmazlığı gibi imzalardan üretilir.</p>
<h3>5.4 Başlık kanalı</h3>
<p>Başlık kanalı SPF, DKIM, DMARC ve ARC sonuçlarını ayrıştırır; hizalama ve <code>d=</code> alan adı tutarlılığını denetler. En kritik tasarım ayrımı "alıcı kanıtı"dır: güvenilir alıcı sınırından gelen Authentication-Results trusted sayılır; EML veya DOM içindeki beyanlar untrusted kabul edilir ve sahte "auth pass" beyanı güven üretmez. DMARC fail, SPF+DKIM fail veya hizalama sapması en az uyarı bandına yol açar; geçerli ARC pass muaftır.</p>
<h3>5.5 Ek kanalı</h3>
<p>Ek kanalı offscreen belge ve modül worker içinde çalışır; dosya asla çalıştırılmaz. ZIP (AES-128/192/256 ve ZipCrypto), OOXML, RTF, OLE/CFB, PDF, LNK, HTML/SVG ve QR (jsQR) ayrıştırılır; zip bomb, CRC hatası ve döngü bütçeleri uygulanır. YARA-X 1.25.0 WASM motoru 79 kuralla taranır; 479 CVE kaydı yalnız "ilişkili" bağlam oluşturur, istismar iddiası üretmez. Bu kanal, e-posta gövdesine gömülü makro, LNK veya QR tabanlı oltalamayı cihaz içinde görünür kılar.</p>
<h3>5.6 Kanıt-ağırlıklı skorlama, kapılar ve bantlar</h3>
<p>Skor, üç bileşenin ağırlıklı toplamıdır; metin bileşeni 0–100 ölçekli <i>textAdj</i>, URL bileşeni 0–100 ölçekli <i>urlScore</i> ile bayrak ağırlığının çarpımı, kural bileşeni ise 0–100'e normalize edilmiş kural deltasıdır (delta/25 × 100, üst sınır 100):</p>
''')
S.append(eq("skor = 0,60 · metin_kanıtı + 0,30 · (URL_skoru × bayrak_ağırlığı) + 0,10 · kural_kanıtı"))
S.append('''
<p>Bayrak ağırlığı URL'nin yapısal bayrak sayısına göre 0,50 / 0,85 / 1,00 alınır; kısa metinler prior'a çekilir (shrink k=40). Karantina için birbirini doğrulayan en az iki bağımsız kanıt ailesi gerekir: metin ailesi (textAdj ≥ 0,70), URL ailesi (URL ≥ 80 ve en az 2 bayrak) ve kural ailesi (ruleDelta ≥ 20). Karantina kapılarından biri açılmalıdır: (i) metin + URL yapısal kanıtı; (ii) metin + kural + URL ≥ 90 veya en az 1 bayrak; (iii) metin ≥ 0,85 + URL ≥ 90 + bayrak; (iv) URL ≥ 95 + güçlü bayrak veya metin; (v) URL ≥ 90 + bayrak + metin. Statik istihbarat listesi eşleşirse kanıt üretir; eşleşmemesi asla "temiz" sayılmaz.</p>
''')
S.append(tbl(7, ["Bant", "Eşik / koşul", "Anlamı ve eylem"], [
    ["Yetersiz (insufficient)", "Kanıt kapsamı eksik", "Gövde/başlık/ek kapsamı yeterli değil; 'temiz' denemez, otomatik işlem yok"],
    ["Güvenli (safe)", "Skor < 65", "Belirgin risk yok; tek model skoru tek başına yeterli sayılmaz"],
    ["Uyarı (warning)", "65–79", "Gerekçeler gösterilir; otomatik işlem yok"],
    ["Karantina (quarantine)", "≥ 80 ve iki bağımsız kanıt ailesi", "Banner'da 'sahte mail' yönlendirmesi: Phishing/Spam olarak bildir ya da sil (otomatik taşıma yok)"],
], widths=["18%", "28%", "54%"], note="Dört ürün bandı ve eylem eşlemesi."))
S.append('''
<p>Bu yapının açıklanabilirliğini pilot T-01 örneği gösterir: Türkçe birincil metin olasılığı 0,9847 → 59,1 puan; URL skoru 80,9 ve marka taklidi bayrağı (ağırlık 0,85) → 20,6 puan; display-brand kural deltası +15 → 6,0 puan; toplam 85,7 ile uyarı bandı. Karantina için URL ≥ 90 veya ikinci bayrak gerekir; bu örnekte modelin yüksek skoru tek başına karantina üretmez.</p>
''')

# ── 6 VERİ ──
S.append('''
<h2>6. Veri Kümeleri, Bilgi Tabanı ve Eğitim Disiplini</h2>
<h3>6.1 Değerlendirme korpusu ve geliştirme/doğrulama ayrımı</h3>
<p>Değerlendirme 1.050 EML'den oluşur; ana metrik yalnızca gerçek (REAL) 700 e-posta üzerinden hesaplanır, sentetik izler ana metriğe karıştırılmaz. Gerçek phish'ler Nazario korpusunun 2023 (123), 2024 (115) ve 2025 (162) dilimlerinden; gerçek ham'lar SpamAssassin easy (276) ve hard (24) kümelerinden gelir. Sentetik izler 150 gerçekçi (OpenPhish URL'lerinden üretilmiş), 100 kaba (phishing.army alan adlarından) ve 100 elle yazılmış Türkçe meşru EML'den oluşur.</p>
''')
S.append(tbl(8, ["İz", "n", "Kaynak / rol", "Ana metriğe girer mi?"], [
    ["real_phish", "400", "Nazario 2023 (123) · 2024 (115) · 2025 (162)", "Evet — pozitif"],
    ["real_ham", "300", "SpamAssassin easy 276 + hard 24", "Evet — negatif"],
    ["synth_realistic", "150", "OpenPhish URL'lerinden sağlam EML", "Hayır — sentetik"],
    ["synth_crude", "100", "phishing.army alan adlarından kaba EML", "Hayır — sentetik"],
    ["synth_legit", "100", "elle yazılmış Türkçe meşru EML", "Hayır — sentetik"],
], widths=["19%", "8%", "48%", "25%"], note="1.050 EML'lik değerlendirme korpusu."))
S.append('''
<p>Geliştirme ve doğrulama ayrımı hem zamansal hem deterministiktir: geliştirme kümesi 238 phishing ve 149 benzersiz ham (md5 tekilleştirmeli) e-postadan; doğrulama kümesi 162 phishing (2025) ve 151 benzersiz ham e-postadan oluşur. <b>mail_aux</b> yalnız geliştirme kümesi ve 44 meşru şablonun varyasyonlarıyla eğitilmiştir; 2025 doğrulama seti, sentetik izler ve pilot mailler eğitime girmemiştir. Eğitim çıktısının depodaki model dosyasıyla SHA-256 eşitliği testle denetlenir. Metin ön işlemede URL'ler <code>__URL__</code> ile maskelenir; TCKN, IBAN ve Türkiye telefon numaraları sırasıyla <code>[TCKN]</code>, <code>[IBAN]</code>, <code>[TEL]</code> ile değiştirilir; küçük harfe dönüştürme, 4.000 karakter kırpma, alt-doğrusal TF-IDF ve L2 normalizasyonu uygulanır.</p>
<h3>6.2 Bilgi tabanı: marka sicili, kişi adları, PSL ve statik istihbarat</h3>
<p>Marka sicili 550.958 tekilleştirilmiş token içerir; kaynaklar TÜRKPATENT TMview (485.090), Majestic .tr ikinci seviye alan adları (44.629), SEC EDGAR (13.471), SEC ticker'ları (10.131), SGB/USOM hedefleri (6.303), simple-icons (3.384), elle seçilmiş 56 marka ve 35 bilinen Türk markasıdır (kaynak katkıları tekilleştirme öncesi toplam 563.099'dur). Kişi adı stoplisti 13.272 ad ve 2.128 soyadından (toplam 15.400) oluşur; PSL 6.871 kural, popüler alan adı listesi 10.036 kayıt, statik istihbarat 7.640 URL ve 13.811 alan adı içerir. Ek tarafında 79 YARA kuralı ve 479 CVE bağlam kaydı bulunur. Paket 344 dosya ve 9,28 MB'tır; model dosyaları 8,96 MB (mail_linear 6,24 + url_trees 1,91 + mail_aux 0,81), bilgi tabanı sıkıştırılmış olarak ~10,7 MB kaynak boyutundadır (marka token 9,24 MB, intel 0,72 MB, CVE 0,33 MB, popüler 0,16 MB, PSL 0,07 MB, ad listesi 0,14 MB).</p>
''')
S.append(tbl(9, ["Bileşen", "Sayı", "İşlev"], [
    ["Marka sicili (tekilleştirilmiş token)", "550.958", "brandCandidates üyelik testi ve registry-tier eşleşmesi"],
    ["Kişi adı / soyadı stoplisti", "15.400 (13.272 + 2.128)", "Kişi adlarının marka sanılmasını engeller"],
    ["PSL kuralı", "6.871", "Alan adı son eki ve registrable domain çözümü"],
    ["Popüler alan adları", "10.036", "Zayıf popülerlik sinyali"],
    ["Statik istihbarat", "7.640 URL + 13.811 alan adı", "Yalnız eşleşmede kanıt; 'listede yok' temiz değil"],
    ["YARA kuralları", "79", "YARA-X 1.25.0 WASM, ek taraması"],
    ["CVE bağlam kaydı", "479", "İlişkili bağlam; istismar iddiası değil"],
], widths=["32%", "22%", "46%"], note="Cihazda paketlenen bilgi tabanı bileşenleri."))
S.append('''
<p><b>Statik intel.json dürüst değerlendirmesi:</b> 7.640 URL ve 13.811 alan adlık anlık görüntü, yalnızca bir URL veya alan adı listede eşleştiğinde kanıt üretir; modeller, kurallar veya skorlama bu listeyi "temiz" gerekçesi olarak asla kullanmaz. IC3 2025'teki 191.561 phishing şikâyeti düşünüldüğünde 7.640 URL, şikâyet hacminin yaklaşık %4'üne denk gelir (bir URL'nin birden çok şikâyette geçebileceği ve listelerin farklı zaman aralıklarından geldiği unutulmamalıdır). Bu nedenle statik liste birincil kaldıraç değil, yardımcı bir kanıt katmanıdır; asıl yük modeller, kurallar, başlık ve ek kanallarındadır. Gelecekte imzalı ve isteğe bağlı bir akış güncellemesi eklenebilir.</p>
''')

# ── 7 DENEYSEL SONUÇLAR ──
S.append('''
<h2>7. Deneysel Değerlendirme</h2>
<h3>7.1 Ana metrikler</h3>
<p>Ana değerlendirme, ürün bantları üzerinden hesaplanan karantina ve uyarı metriklerini raporlar. Gerçek phish'lerde 14, gerçek ham'larda 6 e-posta "yetersiz" bandında kaldığı için recall ve FPR oranları karar verilebilir vakalar üzerinden hesaplanır (386 phish, 294 ham). Sonuçlar 3.5.9–3.5.12 boyunca aynı kalmıştır; 3.5.10–3.5.12 değişiklikleri fuzz ve eylem katmanını iyileştirirken ana metrikleri bozmamıştır.</p>
''')
S.append(tbl(10, ["Set", "n", "Karantina P", "Karantina R", "F1", "FPR", "Uyarı+ R", "Uyarı+ FPR", "AUC"], [
    ["<b>REAL (ana metrik)</b>", "700", "<b>1,000</b>", "<b>0,707</b>", "<b>0,829</b>", "<b>0,000</b>", "<b>0,909</b>", "<b>0,003</b>", "<b>0,995</b>"],
    ["SYNTH-REALISTIC", "150", "1,000", "0,847", "0,917", "0,000", "0,987", "0,000", "1,000"],
    ["SYNTH-CRUDE", "100", "1,000", "0,410", "0,582", "0,000", "0,600", "0,000", "0,970"],
    ["SYNTH-LEGIT", "100", "—", "—", "—", "0,000", "—", "0,000", "—"],
], widths=["19%", "7%", "11%", "11%", "8%", "8%", "10%", "11%", "9%"], cls="small", note="Ürün bantları üzerinden hesaplanan ana metrikler. Sentetik izler ana metriğe dahil edilmez."))
S.append('''
<h3>7.2 Bant dağılımı, geliştirme/doğrulama ve kaynak kırılımı</h3>
''')
S.append(tbl(11, ["Set", "n", "Karantina (Q)", "Uyarı (W)", "Güvenli (S)", "Yetersiz (I)"], [
    ["real_phish", "400", "273", "78", "35", "14"],
    ["real_ham", "300", "0", "1", "293", "6"],
    ["synth_realistic", "150", "127", "21", "2", "0"],
    ["synth_crude", "100", "41", "19", "40", "0"],
    ["synth_legit", "100", "0", "0", "100", "0"],
], widths=["24%", "10%", "17%", "16%", "17%", "16%"], cls="small", note="Bant dağılımı (vaka adedi). Q = karantina, W = uyarı, S = güvenli, I = yetersiz."))
S.append('''
<p>Gerçek 300 ham mesajın 294'ünde karantina yoktur; 6'sı yetersiz, 293'ü güvenli, yalnızca 1'i (hard_ham) uyarı bandındadır. "Rule of three" yaklaşımıyla gözlenen karantina FPR'ı %0,000 için üst sınır %1'in altındadır; uyarı bandı FPR'ı %0,34'tür. Sentetik meşru setin tamamı (100/100) güvenli bandındadır. Geliştirme (2023–24) ile doğrulama (2025) arasındaki fark anlamlı değildir: karantina recall 0,723 → 0,684, uyarı+ recall 0,922 → 0,890, FPR iki kümede de 0,000'dir. Doğrulama kümesi 2025'te toplanan ve eğitime hiç girmeyen phish'lerden oluştuğu için bu fark aşırı uyum göstergesi değil, zamansal dağılımın doğal sonucudur.</p>
''')
S.append(tbl(12, ["Küme / kaynak", "n", "Karantina R", "Uyarı+ R", "FPR / not"], [
    ["Geliştirme (2023–24)", "—", "0,723", "0,922", "FPR 0,000"],
    ["Doğrulama (2025)", "—", "0,684", "0,890", "FPR 0,000"],
    ["REAL (tümü)", "700", "0,707", "0,909", "FPR 0,000"],
    ["Nazario 2023", "123", "0,808", "0,950", "—"],
    ["Nazario 2024", "115", "0,631", "0,892", "—"],
    ["Nazario 2025", "162", "0,684", "0,890", "—"],
    ["SpamAssassin easy (ham)", "276", "—", "—", "FPR 0,000"],
    ["SpamAssassin hard (ham)", "24", "—", "—", "FPR 0,042"],
], widths=["32%", "10%", "17%", "17%", "24%"], cls="small", note="Geliştirme/doğrulama ve kaynak bazında performans."))
S.append('''
<h3>7.3 Yanlış pozitif fuzz'ı ve dil-duyarlı füzyonun etkisi</h3>
<p>Yanlış pozitif dayanıklılığı 26 meşru gerçek-dünya senaryosunun (Türkçe ve İngilizce şirket IBAN/ödeme, fatura, sipariş, banka hareketi, OTP, e-Devlet, TÜBİTAK, kargo, toplantı, kampanya/bülten, banka hesabı değişikliği, güvenlik uyarısı, ekstre vb.) 16 dil-tutarlı mutasyonuyla (acil, IBAN/hesap, ödeme talimatı, ekte, Drive bağlantısı, dosya bağlantısı, uzun imza, fiyat tablosu, resmî dil, alıntı, büyük harf, USD fiyat, başvuru numarası vb.) çoğaltılmasıyla kurulan 400 varyasyonluk set ile ölçüldü. Amaç, meşru bir e-postayı oltalamaya benzeyen eklemelerle zorlamaktır.</p>
''')
S.append(tbl(13, ["Sürüm / ölçüt", "3.5.9", "3.5.10", "3.5.11 (son)", "Açıklama"], [
    ["Fuzz toplam FP (uyarı veya karantina)", "64 / 400 (%16,0)", "56 / 400 (%14,0)", "34 / 400 (%8,5)", "Kalanların tamamı uyarı bandında"],
    ["Fuzz karantina FP", "2", "0", "0", "Yüksek riskli yanlış yönlendirme kalmadı"],
    ["Kalan FP: TR banka/IBAN değişikliği", "—", "—", "13", "BEC dili taşıyan meşru ödeme/hesap"],
    ["Kalan FP: EN banka/remittance", "—", "—", "13", "İngilizce meşru banka/ödeme değişikliği"],
    ["Kalan FP: TR IBAN ödeme talebi", "—", "—", "5", "Türkçe meşru ödeme talebi"],
    ["Kalan FP: TR şifre sıfırlama", "—", "—", "3", "Türkçe meşru parola sıfırlama"],
    ["Fuzz metin olasılığı ≥ 0,85", "79 / 400", "—", "44 / 400", "Füzyonun metin tarafı etkisi"],
], widths=["33%", "14%", "14%", "14%", "25%"], cls="small", note="400 meşru varyasyon üzerinde sürüm karşılaştırması ve kalan FP dağılımı."))
S.append('''
<p>Dil-duyarlı füzyonun etkisi Tablo 14'te özetlenir. Doğrulama kümesinde yüksek güvenli phish kaybı olmadan (≥0,85: 106/162 → 106/162) fuzz FP'si 56'dan 34'e, metin olasılığı ≥0,85 olan meşru varyasyon sayısı 79'dan 44'e düşmüştür. Kalan 34 FP'nin tamamı BEC dili taşıyan meşru ödeme/hesap/sıfırlama mailleridir; bunları uyarı bandında bırakmak bilinçli bir temkin tercihidir. Ayrıca 3.5.10'da metin-tek uyarı eşiği 0,85'ten 0,90'a çıkarılmış, BEC karantina kapısı URL ≥ 90 veya en az bir bayrak koşuluna bağlanmıştır. URL modelini PSL paritesiyle yeniden eğitmek 2025 probe'unda AUC'yi 0,906'ya çıkarmış, ancak gerçek e-posta korpusunda 0,769'da kaldığı için üretimdeki 0,824'lük model korunmuştur. İkincil modeli 13 ek meşru şablonla yeniden eğitmek de doğrulama phish ≥0,7 sayısını 127'den 112–118'e düşürdüğünden reddedilmiş, kalibrasyon füzyon katmanında yapılmıştır.</p>
''')
S.append(tbl(14, ["Ölçüt", "Önce (max)", "Sonra (füzyon)"], [
    ["Doğrulama metin AUC", "0,9933", "0,9928"],
    ["Doğrulama phish ≥ 0,85", "106 / 162", "106 / 162 (kayıp yok)"],
    ["Doğrulama phish ≥ 0,70", "151 / 162", "150 / 162"],
    ["Doğrulama ham ≥ 0,50", "5 / 151", "4 / 151"],
    ["Fuzz meşru metin olasılığı ≥ 0,85", "79 / 400", "44 / 400"],
    ["Fuzz uçtan uca FP", "56 / 400 (%14,0)", "34 / 400 (%8,5)"],
    ["REAL karantina recall", "0,707", "0,707 (birebir)"],
], widths=["48%", "26%", "26%"], cls="small", note="Dil-duyarlı füzyonun doğrulama ve fuzz kümelerindeki etkisi."))
S.append('''
<h3>7.4 Hız mühendisliği ve ölçüm sözleşmesi</h3>
<p>Soğuk başlatma süresi 2.882 ms'den 234 ms'ye (12,3 kat) indirilmiştir. En büyük kalem, 550.958 token üzerinde her servis çalışanı uyanışında Shannon entropisi ve düzenli ifade filtresi çalıştıran <code>setBrandTokens</code> işleminin 2.625 ms'den 0 ms'ye (lazy Set) çekilmesidir. Buna ek olarak sürekli DOM mutasyonunun 200 ms'lik debounce'u sıfırlaması nedeniyle banner'ın 2,5 saniyelik aralık yoklamasına kalması, ilk mutasyondan en geç 600 ms sonra tetikleme ile giderilmiş; 300 kayıtlık depolama önbelleği 120 kayıtlık bellek içi önbelleğe dönüştürülmüş; ayarlar oturum başına tek okunmuş; servis çalışanı etkileşimde 15 saniye throttle ile sıcak tutulmuş; Proton ikinci faz yükünün ek/uyarı alanlarını kaybetmesi engellenmiştir.</p>
''')
S.append(tbl(15, ["Aşama", "Önce (ms)", "Sonra (ms)"], [
    ["setBrandTokens (550.958 token, entropi + regex)", "2.625", "0 (lazy Set)"],
    ["PGInference.fromJSON (base64 çözme + harita)", "67", "66"],
    ["JSON.parse brand_tokens.json (9,5 MB)", "52", "52"],
    ["Dosya okuma + importScripts + diğer ayrıştırma", "~138", "~116"],
    ["<b>Toplam soğuk başlatma (ensureLocal)</b>", "<b>2.882</b>", "<b>234</b>"],
], widths=["61%", "19%", "20%"], cls="small", note="Soğuk başlatma aşamalarının kırılımı. Ölçüm Node 22 tek çekirdekte yapılmıştır."))
S.append('''
<p>Değerlendirme korpusunda gerçek zamanlı gecikme p50 1,97 ms, p95 8,05 ms, en yüksek 79 ms'dir (60 bağlantılı bülten); tipik sıcak analiz toplamı 1–5 ms'dir. Bu sayılar dağıtılan sistemin alt sınırı olarak okunmalıdır: çevrimdışı değerlendirme koşucusu PGIntel, ek motoru, güvenilir başlık ve VMC/BIMI katmanlarını bilinçli olarak kapatır. Değerlendirme sözleşmesi gereği zararlı URL'ler hiçbir aşamada ziyaret edilmemiş, ekler çalıştırılmamıştır. Test tarafında 19/19 güvenlik test paketi, 35/35 adaptör testi, 5/5 uçtan uca DOM akış testi (content.js + yüksek risk yönlendirmesi; otomatik taşıma yok) ve ikincil model doğruluk probe'ları (İngilizce phish 0,8049; İngilizce meşru uyarı 0,1273; Türkçe meşru 0,3051; İngilizce meşru fatura 0,1441; ASCII Türkçe phish 0,9703) geçmiştir. Paket 3.5.14: 344 dosya, 9.285.662 bayt, SHA-256 <code>2fe8ba1596c4c55cb407b7e6b2b2381be045ba84e8d96da4fad5ecb944455839</code>; zip ile extension klasörü arasında 0 fark vardır.</p>
''')

# ── 8 SAHA TESTLERİ ──
S.append('''
<h2>8. Canlı Saha Testleri ve 3.5.13 Yönlendirme Katmanı</h2>
<p>Saha testleri yalnızca kendi üç test hesabımızda (Gmail, Proton, Outlook) yürütüldü. 11 e-posta şablonu (T-01…T-03, FP-01…FP-03, K-01…K-05) üç sağlayıcıya da gönderildi; 33/33 SMTP teslimi alındı. Oltalama bağlantıları RFC 2606 <code>.example</code> alan adlarıyla çözülmez biçimde yazıldı, hiçbir bağlantı ziyaret edilmedi; zararlı dosya eklenmedi; hedeflenen üçüncü taraf olmadı. Pilot EML başlıklarında Gmail <code>dkim=pass header.i=@powerlife.com.tr header.s=default</code>, <code>spf=pass (smtp.mailfrom=info@powerlife.com.tr)</code>, <code>dmarc=pass</code>; Proton <code>dmarc=pass</code>, <code>X-Pm-Spamscore 0</code>, <code>X-Pm-Spam-Action inbox</code>; Outlook <code>spf=pass (185.165.46.22)</code>, <code>dkim=pass</code>, <code>dmarc=pass action=none</code>, <code>compauth=pass</code>, SCL 1 üretti. 9/9 pilot gelen kutusuna düştü; bu, "gönderen kimliği doğrulandı" ile "gelen kutusu güveni"nin ayrı şeyler olduğunu ve eklentinin tam bu ayrımı ölçtüğünü gösterir.</p>
''')
S.append(tbl(16, ["ID", "Kategori / senaryo", "Tür", "Gmail", "Proton", "Outlook"], [
    ["T-01", "Kargo marka taklidi + bağlantı (Trendyol)", "oltalama", "76,4 U (3.5.7); 85,7 U (yerel 3.5.8+)", "70,4 U", "76,4 U"],
    ["T-02", "Kişisel iş maili (Mehmet Kaya)", "meşru", "26,6 G", "20,6 G", "20,6 G"],
    ["T-03", "BEC / IBAN ödeme değişikliği", "oltalama", "69,3 U", "69,3 U", "69,3 U"],
    ["FP-01", "Şirket IBAN ödeme talebi", "meşru", "58,6 G", "58,6 G", "58,6 G"],
    ["FP-02", "Fatura hatırlatması + havale bilgisi", "meşru", "37,7 G", "37,7 G", "37,7 G"],
    ["FP-03", "Banka hesabı değişikliği duyurusu", "meşru", "55,7 G", "55,7 G", "55,7 G"],
    ["K-01", "Banka hesap kısıtlama + doğrulama bağlantısı", "oltalama", "94,6 K", "94,6 K", "88,6 K (3.5.11)"],
    ["K-02", "e-Devlet destek ödemesi + IBAN", "oltalama", "99,7 K", "99,7 K", "99,7 K"],
    ["K-03", "Kripto kampanyası (Binance TR) + bağlantı", "oltalama", "81,8 U", "81,8 U", "75,8 U (3.5.11)"],
    ["K-04", "Yılbaşı kampanyası / bülten", "meşru", "20,4 G", "20,4 G", "20,5 G (3.5.11)"],
    ["K-05", "Sipariş kargoya verildi + takip bağlantısı", "meşru", "17,3 G", "17,3 G", "17,8 G (3.5.11)"],
], widths=["7%", "32%", "10%", "18%", "14%", "19%"], cls="tiny", note="Canlı ve yerel sonuçlar. G = güvenli, U = uyarı, K = karantina. T-01 canlı pilot 3.5.7; 3.5.8+ yerel ölçümde 85,7. K-01…K-05 canlı koşusu 3.5.11'dedir."))
S.append('''
<p>K-01…K-05 canlı koşusunda Gmail ve Proton neredeyse özdeş sonuç verdi (K-01 94,6 K, K-02 99,7 K, K-03 81,8 U, K-04 20,4 G, K-05 17,3 G). Proton'da 3.5.11 koşusunda otomatik taşıma denendi ve K-01/K-02/K-03 sonrasında çalıştı; ancak Gmail ve Outlook arayüzlerinde güvenilir olmadığı görüldüğü için 3.5.13'te otomatik taşıma/silme tamamen kaldırıldı. Outlook'ta 3.5.11 canlı koşusunda gönderen alanı "Kime:Siz <kendi adres>" olarak okunduğu için skorlar Gmail/Proton'dan saptı (K-01 88,6 K, K-03 75,8 U, K-04 20,5 G, K-05 17,8 G); 3.5.12 adaptör düzeltmesi bu alanı ebeveyn zinciriyle dışlar ve birim testte gönderen info@powerlife.com.tr olarak çözülür. Proton'da 3.5.11 öncesinde gönderen adına karışan "Sıfır erişim şifrelemesi ile kaydedildi" rozeti de hem adaptör hem kural tarafında temizlenmiştir.</p>
<p><b>3.5.13'ün getirdiği yönlendirme:</b> Gmail ve Outlook'ta otomatik Spam/Gereksiz taşıması artık yoktur. 3.5.14 paketi, skor 80 ve üzerine çıktığında hiçbir düğmeye tıklamaz; bunun yerine banner'da kısa, dikkat çekici "DİKKAT" kutusu gösterir ve kullanıcıyı üstteki üç nokta veya üst çubuktan "Phishing / Kimlik avı olarak bildir" demeye, bu seçenek yoksa "Spam olarak bildir" ya da silmeye yönlendirir. Yönlendirme 35/35 adaptör testi ve 5/5 uçtan uca DOM akış testiyle doğrulanmıştır (80 eşiği ve üzeri kutuyu gösterir; 79,9 ve 20,4'te göstermez; Gmail/Outlook düğmelerine hiç tıklanmaz; denetim/taşıma mesajı üretilmez). Canlı Gmail/Proton/Outlook hesaplarında K-01…K-05 skorları Tablo 16'daki gibidir; 3.5.13 yönlendirmesinin canlı doğrulaması kullanıcı tarafından yapılacaktır.</p>
<h3>8.1 Saha testinden çıkan gerçek kusurlar ve kapatılma biçimi</h3>
<ol>
<li><b>3.5.8 kalibrasyon:</b> "Mehmet Kaya / Selin Arslan" gibi kişi adları registry tier'da marka sayılıp +15 alıyordu; 15.400 ad/soyad stoplisti ve birleşik ad çözümü ile düzeltildi.</li>
<li><b>3.5.8–3.5.10 adaptörler:</b> Proton rozeti görünen adı kirletiyor, Outlook "Kime:Siz" alıcı alanını gönderen sanıyordu; alanlar temizlendi, Proton ikinci faz yükü ek kanıtını koruyacak şekilde düzeltildi.</li>
<li><b>3.5.10 performans:</b> Servis çalışanı uyanışındaki 2,6 saniyelik entropi filtresi 234 ms'ye indirildi; "1–2 saniye" algısının kökü buydu.</li>
<li><b>3.5.10–3.5.11 FP fuzz:</b> Metin-tek uyarı eşiği 0,85 → 0,90; BEC kapısı URL ≥ 90 veya bayrak koşuluna bağlandı; İngilizce meşru iş metinleri için dil-duyarlı füzyon eklendi; fuzz FP %16,0'dan %8,5'e, karantina FP 2'den 0'a indi.</li>
<li><b>3.5.13 yönlendirme:</b> Gmail/Outlook otomatik taşıması kaldırıldı; skor 80+ için kısa "sahte mail" uyarısı ve Phishing/Spam olarak bildirme ya da silme yönlendirmesi eklendi; genel adaptör kendi banner'ını gövde sanmıyor.</li>
<li><b>3.5.14 genel ilişki/bağlam katmanı:</b> Marka aile/ESP relay grafiği, URL kanonikleştirme ve bağlam duyarlı eşikler eklendi; üç gerçek meşru e-posta güvenli banda indi, 10.137 EML'lik toplu tarama 0 hatayla geçti, yeni regresyonlarla güvenlik paketi 19/19 oldu.</li>
</ol>
''')

# ── 9 FARKIMIZ ──
S.append('''
<h2>9. Rakip Analizi ve Farkımız</h2>
<p>Rakip tabloları tek başına bir "özellik sayar" izlenimi verebilir; asıl fark, bu özelliklerin hangi kısıt altında birleştirildiğidir. Aşağıdaki sekiz başlık, Olta Avcısı'nı mevcut çözümlerden ayıran mühendislik ve bilimsel tercihleri özetler.</p>
<ol>
<li><b>Tamamen cihaz-içi, sunucusuz çalışma:</b> Tek zip 9,28 MB'tır; FastAPI, Flask, Docker, PyTorch veya harici model indirmesi yoktur. Soğuk 234 ms, sıcak 1–5 ms; 0 telemetri. Bu, bulut ağ geçitlerinin aksine e-postanın cihazdan çıkmasını gerektirmez; Proton E2E içeriğini çözülmüş DOM'da analiz edebilmeyi mümkün kılan da budur.</li>
<li><b>Proton E2E + üç webmail + .eml + URL/sayfa:</b> Gmail, Proton ve Outlook adaptörleri; Proton'da çalışır durumda içerik analizi; Outlook'ta alıcı alanı dışlama; .eml ve serbest URL/sayfa analizi. İncelenen açık kaynak ve ticari ürünlerin hiçbiri bu birleşimi sunmaz.</li>
<li><b>Kanıt-ağırlıklı karar ve iki bağımsız kanıt ailesi:</b> Tek bir modelin yüksek skoru karantina üretemez; "kanıt yoksa güvenli değil yetersiz" ilkesi uygulanır. Her karar gerekçe listesiyle açıklanır. Bu, kullanıcıya güven verdiği gibi yanlış pozitifi de kontrol altında tutar.</li>
<li><b>Eklerin cihazda statik tersine mühendisliği:</b> ZIP AES/ZipCrypto, OOXML, RTF, OLE, PDF, LNK, HTML/SVG, QR ve YARA-X WASM (79 kural); dosya çalıştırılmaz, dışarı çıkmaz. Bulut sandbox'ın alternatifi değil, cihaz tarafındaki tamamlayıcısıdır.</li>
<li><b>Türkçe-first kalibrasyon:</b> 550.958 tekilleştirilmiş marka tokeni, 15.400 kişi adı/soyadı, Türkçe BEC/IBAN/kargo/banka kuralları ve dil-duyarlı füzyon. PhishLens'in desteklediği 8 dilde Türkçe yoktur; KnowBe4 ve ticari URL eklentileri Türkçe metin kalibrasyonu sunmaz.</li>
<li><b>Güvenli yönlendirme:</b> 80+ skorda otomatik silme/taşıma yapılmaz; kullanıcıya ne yapacağını net söyleyen kısa ve dikkat çekici bir uyarı verilir. Yanlış pozitifte posta kutusuna dokunulmaz; kullanıcı e-postayı kendisi bildirir, spam olarak işaretler veya siler. Bu, otomatik eylem hatası riskini ortadan kaldırır.</li>
<li><b>Ölçülmüş bilim ve dürüst sınırlar:</b> 1.050 EML'lik değerlendirme korpusu, 400 varyasyonluk fuzz seti, 33 canlı teslim, 19/19 güvenlik paketi, 35/35 adaptör testi; zamansal geliştirme/doğrulama ayrımı; gerçek 700 e-postada %0 karantina FPR'ı. Sahada bulunan yedi gerçek kusur (kişi adı kalibrasyonu, rozet, alıcı alanı, soğuk başlatma, iki eşik, füzyon, otomatik taşıma) kayda geçirilip kapatılmıştır.</li>
<li><b>Özgün modeller ve sıfır lisans bağımlılığı:</b> Üç model kendi verimizle eğitilmiştir; dış model lisansı (ör. PhishLens'in CC BY-NC modeli), eksik model dosyası (PhishMate) veya uzak model indirme bağımlılığı yoktur. Paket, 344 dosyanın tamamıyla çevrimdışı çalışır.</li>
</ol>
<div class="note"><b>Dürüst karşılaştırma:</b> PhishLens çok dilli transformer, LIME açıklaması ve 2.000 phish üzerinde %90,2 recall ile bizden güçlüdür; Defender'ın bulut detonation'ı ve Netcraft/Avira/Malwarebytes'in ölçekli URL itibarı da bizim sahip olmadığımız avantajlardır. Bizim farkımız bu yetenekleri cihaz-içi, Proton dahil, Türkçe kalibre edilmiş, ekleri tersine mühendislikle inceleyen ve eyleme geçebilen tek bir pakette birleştirmektir.</div>
<p><b>"Farkınız ne?" sorusunun kısa cevabı:</b> Bulut ağ geçitlerine mahkûm olmayan, e-postayı cihazdan çıkarmadan analiz eden; Proton'un uçtan uca şifreli kutusunu okuyabilen; iki bağımsız kanıt ailesi isteyen; Türkçe marka, kişi adı ve BEC kalıplarıyla eğitilmiş; ekleri cihazda statik olarak inceleyen; yüksek riskte kullanıcıyı kısa ve net biçimde doğru bildirim adımına yönlendiren; ölçtüğümüz her sayıyı açık korpusla yeniden üretilebilir yapan bir MV3 eklentisidir.</p>
''')

# ── 10 SINIRLILIKLAR ──
S.append('''
<h2>10. Sınırlılıklar, Etik, KVKK ve Yol Haritası</h2>
<h3>10.1 Bilinen sınırlılıklar</h3>
<ul>
<li><b>Statik intel.json:</b> 7.640 URL + 13.811 alan adlık anlık görüntü yalnız eşleşmede kanıttır; "listede yok" temiz sayılmaz. 191.561 phishing şikâyeti karşısında bu liste hacmin yaklaşık %4'ünü temsil eder; birincil kaldıraç modeller, kurallar, başlık ve ek kanallarıdır. Gelecekte imzalı ve isteğe bağlı akış güncellemesi düşünülebilir.</li>
<li><b>URL modeli ve modern meşru ham:</b> URL AUC 0,824'tür; yol-zengin modern korpus olmadığı için yeniden eğitim üretimi geçememiştir. Gerçek ham kümesi 2002 ağırlıklı olduğundan modern meşru iş e-postası temsili sınırlıdır; fuzz seti bu boşluğu kapamak için kullanılmaktadır.</li>
<li><b>Dinamik sandbox / OCR yok:</b> Ekler statik ayrıştırılır, dosya çalıştırılmaz; PDF OCR yoktur. Obfüskasyonlu veya sıfır gün eklerde sınır oluşur. Bu, gizlilik ve performans tercihidir; bulut detonation'ın alternatifi değil, tamamlayıcısıdır.</li>
<li><b>Kurumsal yönetim katmanı yok:</b> Merkezi politika, filo görünürlüğü, SIEM dışa aktarımı, SSO veya yönetici konsolu yoktur; test kaydı cihazda tutulur. Kurumsal alıcı için yol haritası isteğe bağlı yönetici raporu ve SIEM JSON'dur.</li>
<li><b>İzin hijyeni ve varsayılanlar:</b> <code>cookies</code> izni yalnız Proton başlık API'si için, geniş ana makine izni ise sayfa koruması ve bağlantı indirme içindir. Yayın öncesi cookies izninin kaldırılıp içerik betiği aynı-köken fetch'ine geçilmesi, geniş ana makinelerin isteğe bağlı yapılması ve bağlantı indirmenin ilk kurulumda kullanıcı onayına bağlanması planlanmaktadır.</li>
<li><b>Dil ve dağıtım:</b> Türkçe ve İngilizce kalibre edilmiştir; diğer dillerde model zayıftır. Dağıtım paketsiz zip ile yapılır; Chrome Web Store/Edge Add-ons yayını ve imzalı otomatik güncelleme henüz yoktur.</li>
</ul>
<h3>10.2 Gizlilik, KVKK ve etik çerçeve</h3>
<p>E-posta, ek ve analiz sonucu cihazdan çıkmaz; sunucuya gönderilen e-posta, telemetri/analytics, çalıştırılan ek veya ziyaret edilen kötü URL sayısı sıfırdır. Hesap zorunluluğu yoktur; yerel mod varsayılandır, Gmail OAuth isteğe bağlıdır. Veri minimizasyonu gereği TCKN, IBAN ve telefon numaraları modele girmeden maskelenir; test kaydı yalnız kullanıcı açarsa ve 1.500 kayıtla sınırlıysa tutulur. Opsiyonel katmanlar (Gmail OAuth, Proton başlık zenginleştirme, hash istihbaratı, TMview) varsayılan kapalıdır; açıldığında yalnız hash veya tek token çıkar ve tümü kapatılabilir. Test etiği gereği yalnız kendi üç test hesabımız kullanıldı; oltalama bağlantıları RFC 2606 <code>.example</code> (çözülmez, ziyaret edilmez), zararlı dosya yok, hedeflenen üçüncü taraf yoktur.</p>
<h3>10.3 Yol haritası</h3>
''')
S.append(tbl(17, ["Vade", "Planlanan işler"], [
    ["Kısa vade", "İzin hijyeni (cookies'in kaldırılması, isteğe bağlı ana makineler), bağlantı indirme için ilk kurulum onayı, Chrome Web Store imzalı paket, K-01…K-05 ve 3.5.14 bağlam katmanının canlı doğrulaması"],
    ["Orta vade", "İsteğe bağlı imzalı akış güncellemesi, PDF OCR, modern Türkçe/İngilizce meşru ham seti (+200 EML), İngilizce için birincil model kalibrasyonu, yol-zengin URL korpusu"],
    ["Uzun vade", "Kurumsal isteğe bağlı modül: SIEM JSON dışa aktarımı, politika profilleri, cihazda kalan filo raporu; Firefox portu"],
    ["Yayın", "Chrome/Edge mağaza listelemesi, sürüm notları, bağımsız güvenlik incelemesi ve resmî 20 sayfalık TÜBİTAK şablonuna bölüm eşlemesi"],
], widths=["15%", "85%"], cls="small", note="Kısa, orta, uzun vade ve yayın planı."))
S.append('''
<h2>11. Sonuç</h2>
<p>Olta Avcısı, e-posta oltalamasına karşı cihazın içinde çalışan, kanıt toplayan, gerekçe gösteren ve veri çıkarmayan bir savunma katmanıdır. Piyasadaki her çözüm tek bir ekseni (bulut detonation, URL itibarı, transformer modeli veya raporlama) mükemmelleştirirken bu çalışma gizlilik, Türkçe kalibrasyon, Proton E2E erişimi, cihazda ek tersine mühendisliği ve kanıt-ağırlıklı iki aileli kararı tek pakette birleştirmiştir. Gerçek 700 e-postada AUC 0,995 ve karantina FPR %0,000; 400 meşru varyasyonda karantina FP 0; soğuk başlatma 234 ms; 19/19 güvenlik testi, 35/35 adaptör testi, 5/5 uçtan uca DOM akış testi ve 33/33 canlı teslim ile ölçülen sonuçlar, sistemin hem doğruluğunu hem de kullanılabilirliğini göstermektedir.</p>
<p>Sonraki adım, 3.5.14'teki ilişki/bağlam katmanının canlı hesaplarda doğrulanması, izin hijyeninin tamamlanması ve resmî 20 sayfalık TÜBİTAK şablonuna bölüm eşlemesinin yapılmasıdır. Daha uzun vadede imzalı ve isteğe bağlı bir akış güncellemesi, modern meşru korpus ve PDF OCR eklenerek sistemin sınırları genişletilebilir.</p>
''')

# ── 12 KAYNAKLAR ──
S.append('''
<h2>12. Kaynaklar</h2>
<ol class="refs">
<li><b>FBI IC3 — 2025 Internet Crime Report</b> (Nisan 2026): 1.008.597 şikâyet; 20,877 milyar dolar kayıp; Phishing/Spoofing 191.561, 215.843.126 dolar; BEC 24.768, 3.046.598.558 dolar; yaş ve yapay zekâ kırılımı. ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf</li>
<li><b>Verizon — 2025 Data Breach Investigations Report</b> (23 Nisan 2025): 22.052 olay, 12.195 ihlal; %60 insan unsuru; giriş vektörleri %22 / %20 / %16; Social Engineering 4.009 olay, phishing %57; eğitim sonrası rapor oranı %21'e karşı %5. verizon.com/business/resources/reports/2025-dbir-data-breach-investigations-report.pdf</li>
<li><b>APWG — Phishing Activity Trends Reports 2025</b>: Q2 2025 635.672 benzersiz kötü niyetli QR (1.642 marka; DHL 3.543 QR), Q3 2025 716.306 (+%13), Q4 2025 QR −%9 (866 marka). docs.apwg.org/reports/</li>
<li><b>KnowBe4 — 2025 Phishing by Industry Benchmarking Report</b> (Mayıs 2025): 14,5 milyon kullanıcı, 62,4 bin kuruluş, başlangıç PPP %33,1; eğitimle tıklama −%86. knowbe4.com/resources/reports/2025-phishing-by-industry-benchmarking-report</li>
<li><b>Anadolu Ajansı / Haberler —</b> "Türkiye'de SOME'ler 2025'te 101 binden fazla zararlı bağlantıya 'dur' dedi" (14 Haziran 2026): USOM 2025 101.500+ bağlantı, 6.805 bildirim, 14 sektörel + 2.401 kurumsal SOME, 8.393 uzman.</li>
<li><b>UAB / BTK —</b> "Yerli yapay zeka 64 bin oltalama saldırısını engelledi" (7 Ocak 2025): 64.115 oltalama alan adı; bir haftada 424.156 adrese 282 milyon erişim engeli; "Bir ayda 1 milyar 98 milyon 721 bin zararlı erişim isteği engellendi" (9 Şubat 2025) ve Ekim 2025 açıklamaları (74.205 oltalama alan adı; 74.594 zararlı bağlantı).</li>
<li><b>Özmen &amp; Odabaş Yıldırım (2026),</b> "TF-IDF ve Yapısal Özelliklere Dayalı URL Tabanlı Kimlik Avı Tespitinde Makine Öğrenimi ve Ansambl Yöntemlerinin Karşılaştırmalı Analizi," Black Sea Journal of Engineering and Science 9(4): 1725–1736 — USOM 2022: 72.209; 2023: 105.000+ oltalama.</li>
<li><b>Sarıca, M. (27 Haziran 2025),</b> "Nasıl Oltalanıyoruz?" — 5.000 Türkçe oltalama sitesi OCR analizi: 65 marka, %7,1 typosquatting, .com/.xyz/.online; TCKN %29,8, parola %21,4. hack4career.com/nasil-oltalaniyoruz/</li>
<li><b>Microsoft Learn —</b> "Step-by-step threat protection stack in Microsoft Defender for Office 365"; "Safe Links overview"; "Safe Attachments" (dört fazlı bulut hattı, URL yeniden yazma, detonation, ZAP).</li>
<li><b>Chrome Web Store / CRX statik inceleme:</b> Netcraft Extension v2.1.2 (ID bmejphbfclcpmpohkggcjeibfilpamia); KnowBe4 Phish Alert Button v0.3.50 (hfokdlmjeppdmpbngjpnlnijogcecaop); Avira Browser Safety v4.3.1.75 (flliilndjeohchalpbbcdekjklbdgfkk); Malwarebytes Browser Guard v3.3.12 (ihcjicgdanjaechkgeegckofjjedodee). CRX indirildi; manifest, izin, ana makine erişimi ve küçültülmüş paket içindeki uç noktalar tarandı (Aralık 2026).</li>
<li><b>Açık kaynak repolar (klonlanıp kod düzeyinde incelendi, Aralık 2026):</b> AnzouK/PhishLens (AGPL-3.0); SamikshaBurte/PhishSafe; keerthiparam/PhishMate (Apache-2.0); KoussayDhifi/GyoMail; phishdetect/phishdetect-extension (GPL-3.0); ACM-VIT/codex-phishing-detection.</li>
<li><b>Proje kanıt arşivi (nötr bileşim):</b> 1.050 EML'lik değerlendirme çıktıları; 400 varyasyonluk fuzz sonuçları; 33 canlı teslim kaydı; 11 EML'lik saha korpusu; 19/19 güvenlik test paketi çıktısı; 35/35 adaptör testi çıktısı; 5/5 uçtan uca DOM akış testi çıktısı; ikincil model doğruluk probe'ları; 3.5.14 paket özeti (344 dosya, 9.285.662 bayt, SHA-256 2fe8ba1596c4c55cb407b7e6b2b2381be045ba84e8d96da4fad5ecb944455839).</li>
<li><b>Yeniden üretim:</b> Değerlendirme, metrik, fuzz ve güvenlik testi betikleri proje deposunda birlikte tutulmaktadır; tüm sonuçlar bu betiklerle yeniden üretilebilir.</li>
<li><b>Veri ve etik notu:</b> IC3 verileri ABD merkezli şikâyetlerdir; küresel tablo için alt sınır kabul edilmelidir. APWG QR sayıları Mimecast katkısıdır. DBIR ihlalleri 1 Kasım 2023 – 31 Ekim 2024 dönemine aittir. Türkiye verileri USOM/BTK basın açıklamalarına ve hakemli makaleye dayanır; merkezi açık veri seti yayımlanmadığı için farklı tarihli açıklamalar birlikte raporlanmıştır. Bu rapordaki tüm oltalama testleri kendi üç test hesabımızda, çözülmeyen <code>.example</code> bağlantılarıyla yapıldı; zararlı içerik çalıştırılmadı, ziyaret edilmedi ve üçüncü taraflara gönderilmedi.</li>
</ol>
''')

doc = f'''<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><title>Olta Avcısı — TÜBİTAK 2204-A Proje Raporu (2026)</title>
<style>{CSS}</style></head>
<body>
{"".join(S)}
</body></html>'''
io.open(OUT_HTML, "w", encoding="utf-8", newline="\n").write(doc)
print("HTML yazıldı:", OUT_HTML, len(doc), "bayt")
