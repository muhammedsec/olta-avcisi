# -*- coding: utf-8 -*-
"""build_basvuru_raporu.py — TÜBİTAK 2204-A Proje Yazım Şablonu (2026-2027) uyumlu basvuru_raporu.pdf HTML kaynağı."""
import io, os, sys, html, base64

sys.stdout.reconfigure(encoding="utf-8")
ROOT = r"C:\Users\pentester\Desktop\oltaavcisi"
OUT_HTML = os.path.join(ROOT, "tools", "basvuru_raporu.html")
ASSET = os.path.join(ROOT, "tools", "assets", "advice_banner.png")

def esc(s):
    return html.escape(str(s), quote=True)

def P(s, cls=""):
    return f'<p class="{cls}">{s}</p>' if cls else f'<p>{s}</p>'

def H2(s):
    return f'<h2>{s}</h2>'

def H3(s):
    return f'<h3>{s}</h3>'

def TBL(num, caption, headers, rows, widths=None, cls=""):
    cols = ""
    if widths:
        cols = "<colgroup>" + "".join(f'<col style="width:{w}">' for w in widths) + "</colgroup>"
    th = "".join(f"<th>{h}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return (f'<div class="tblwrap"><div class="tcap">Tablo {num}. {caption}</div>'
            f'<table class="tbl {cls}">{cols}<thead><tr>{th}</tr></thead><tbody>{body}</tbody></table></div>')

def FIG(num, inner, caption):
    return (f'<figure class="fig"><div class="figbox">{inner}</div>'
            f'<figcaption><span class="fcap">Şekil {num}.</span> {caption}</figcaption></figure>')

# ── Şekil 1: sade akış şeması (siyah-beyaz / gri) ──
def flow_svg():
    W, H = 760, 600
    p = [f'<svg viewBox="0 0 {W} {H}" width="100%" xmlns="http://www.w3.org/2000/svg" font-family="Times New Roman, Times, serif">']
    p.append('<defs><marker id="arr" markerWidth="8" markerHeight="8" refX="6.5" refY="4" orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="#111111"/></marker></defs>')
    def box(x, y, w, h, fill="#ffffff", stroke="#111111", rx=2, sw=1.0, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ''
        p.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" stroke="{stroke}" stroke-width="{sw}"{d}/>')
    def txt(x, y, s, size=10.2, fill="#111111", weight="normal", anchor="middle", style="normal"):
        p.append(f'<text x="{x}" y="{y}" font-size="{size}" fill="{fill}" font-weight="{weight}" text-anchor="{anchor}" font-style="{style}">{esc(s)}</text>')
    def arrow(x1, y1, x2, y2, w=1.2):
        p.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#111111" stroke-width="{w}" marker-end="url(#arr)"/>')

    ins = [("Gmail DOM", 8), ("Proton DOM", 194), ("Outlook DOM", 380), (".eml / URL / sayfa", 566)]
    for t, x in ins:
        box(x, 4, 186, 34, "#f2f2f2")
        txt(x + 93, 25, t, 11, "#111111", "bold")
        arrow(x + 93, 38, x + 93, 54)
    box(8, 56, 744, 42, "#e8e8e8")
    txt(380, 73, "İÇERİK BETİĞİ + ADAPTÖRLER", 11.3, "#111111", "bold")
    txt(380, 88, "Gönderen, konu, gövde, bağlantı çıkarımı · Proton rozet temizliği · Outlook alıcı alanı dışlama · WARMUP", 8.8)
    arrow(380, 98, 380, 112)
    box(8, 114, 744, 38)
    txt(380, 131, "SERVİS ÇALIŞANI — ANALYZE_MAIL / ensureLocal()", 11.0, "#111111", "bold")
    txt(380, 145, "9,28 MB tek paket · soğuk başlatma 234 ms (önce 2.882 ms) · 120 kayıtlık bellek önbelleği", 8.8)

    lanes = [
        ("1. METİN", ["mail_linear (310.594)", "TF-IDF + LinearSVC + Platt", "mail_aux (44.792)", "dil-duyarlı füzyon", "eşik 0,554 · Platt"], 8),
        ("2. URL", ["38 yapısal özellik", "PSL 6.871 kural", "LightGBM · 600 ağaç", "75.000 düğüm", "14 bayrak + sinyal"], 158),
        ("3. KURAL", ["13 BEC + 8 aciliyet", "display-brand · 56 marka", "550.958 marka tokeni", "15.400 kişi adı", "kişi adı istisnaları"], 308),
        ("4. BAŞLIK", ["SPF · DKIM · DMARC", "ARC + hizalama", "güvenilir alıcı kanıtı", "sahte 'auth pass' beyanı", "spoof → en az uyarı"], 458),
        ("5. EK", ["offscreen + Worker", "ZIP AES / ZipCrypto", "OOXML · RTF · OLE · PDF", "LNK · HTML · SVG · QR", "YARA-X WASM · 79 kural"], 608),
    ]
    for ttl, lines, x in lanes:
        w = 138
        arrow(x + w/2, 152, x + w/2, 168)
        box(x, 170, w, 108, "#fafafa")
        p.append(f'<rect x="{x}" y="170" width="{w}" height="19" fill="#333333"/>')
        txt(x + w/2, 183.5, ttl, 9.2, "#ffffff", "bold")
        for j, ln in enumerate(lines):
            txt(x + 7, 202 + j * 15.4, ln, 7.8, "#111111", "normal", "start")
        arrow(x + w/2, 278, x + w/2, 294)
    box(8, 296, 744, 58, "#e8e8e8")
    txt(380, 315, "KANIT-AĞIRLIKLI SKORLAMA VE İKİ BAĞIMSIZ KANIT AİLESİ KAPISI", 11.0, "#111111", "bold")
    txt(380, 332, "skor = 0,60 · metin_kanıtı + 0,30 · URL_ağırlığı + 0,10 · kural_ağırlığı", 9.4, "#111111", "bold")
    txt(380, 346, "kısa metin → prior'a çekme (k=40) · model tek başına karar veremez · kanıt yoksa 'güvenli' değil 'yetersiz'", 8.5)
    bands = [("YETERSİZ", "kanıt eksik", 8), ("GÜVENLİ", "skor < 65", 194), ("UYARI", "65–79", 380), ("KARANTİNA", "≥ 80 · iki kanıt ailesi", 566)]
    for ttl, sub, x in bands:
        box(x, 372, 186, 44, "#ffffff", "#111111", 2, 1.2)
        txt(x + 93, 390, ttl, 10.4, "#111111", "bold")
        txt(x + 93, 405, sub, 8.3)
        arrow(x + 93, 354, x + 93, 370)
    arrow(380, 417, 380, 432)
    box(8, 434, 744, 46, "#222222")
    txt(380, 452, "KARAR → BANNER + GEREKÇELER + YÖNLENDİRME", 10.8, "#ffffff", "bold")
    txt(380, 468, "80+ skorda otomatik silme/taşıma yok · kısa 'sahte mail' uyarısı · Phishing/Spam olarak bildir ya da sil yönlendirmesi", 8.2, "#f0f0f0")
    box(8, 498, 744, 46, "#ffffff", "#555555", 2, 0.9, "4,4")
    txt(380, 517, "CİHAZ SINIRI: e-posta, ek ve analiz sonucu cihazdan çıkmaz · 0 sunucu · 0 telemetri", 9.4, "#111111", "bold")
    txt(380, 533, "Ağ yalnız kullanıcı açarsa: Gmail OAuth, Proton başlık zenginleştirme, hash istihbaratı veya dosya bağlantısı indirme", 8.3)
    # alt boşluk azalt
    p.append('</svg>')
    return "".join(p)

CSS = r"""
@page { size: A4; }
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: #ffffff; color: #000000; }
body { font-family: "Times New Roman", Times, serif; font-size: 12pt; line-height: 1.15; text-align: justify; }
p { margin: 0 0 6pt 0; text-indent: 0.75cm; orphans: 2; widows: 2; }
p.field { margin: 0 0 3pt 0; text-indent: 0.75cm; }
p.noindent { text-indent: 0; }
h2 { font-family: "Times New Roman", Times, serif; font-size: 12pt; font-weight: 700; margin: 12pt 0 4pt 0; text-align: left; text-indent: 0; page-break-after: avoid; }
h3 { font-family: "Times New Roman", Times, serif; font-size: 12pt; font-weight: 700; font-style: italic; margin: 9pt 0 3pt 0; text-align: left; text-indent: 0; page-break-after: avoid; }
ul, ol { margin: 0 0 6pt 0; padding-left: 1.2cm; }
li { margin: 0 0 2pt 0; text-align: justify; }
b, strong { font-weight: 700; }
.tblwrap { margin: 6pt 0 10pt 0; page-break-inside: avoid; break-inside: avoid; }
.tcap { font-size: 10.5pt; text-align: center; margin-bottom: 3pt; text-indent: 0; line-height: 1.1; }
.tcap b, .fcap { font-weight: 700; }
table.tbl { width: 100%; border-collapse: collapse; font-family: "Times New Roman", Times, serif; font-size: 9.5pt; line-height: 1.1; margin: 0 auto; }
table.tbl th { border: 0.6pt solid #000000; padding: 2.5pt 3pt; vertical-align: middle; text-align: center; font-weight: 700; }
table.tbl td { border: 0.6pt solid #000000; padding: 2.2pt 3pt; vertical-align: top; text-align: left; }
table.tbl td.c, table.tbl th.c { text-align: center; }
table.tbl td.r { text-align: right; white-space: nowrap; }
table.tbl tr { page-break-inside: avoid; }
table.tbl.small { font-size: 8.7pt; }
table.tbl.tiny { font-size: 8.1pt; }
figure.fig { margin: 6pt 0 10pt 0; page-break-inside: avoid; break-inside: avoid; }
.figbox { text-align: center; }
.figbox svg { width: 100%; height: auto; }
.figbox img { width: 100%; max-width: 15.5cm; height: auto; border: 0.5pt solid #555555; }
figcaption { font-size: 10.5pt; line-height: 1.15; text-align: center; margin-top: 3pt; }
.eq { text-align: center; font-size: 12pt; margin: 4pt 0 6pt 0; text-indent: 0; font-style: italic; }
.refs { font-size: 11pt; line-height: 1.15; text-indent: 0; padding-left: 0.9cm; }
.refs li { margin-bottom: 4pt; text-align: left; }
.small { font-size: 10.5pt; }
.pagebreak { page-break-before: always; }
.nobreak { page-break-inside: avoid; }
"""

# ── Şekil 2: yönlendirme kutusu görseli (base64) ──
img_b64 = base64.b64encode(io.open(ASSET, "rb").read()).decode("ascii")

# ══════════════════════════ BELGE ══════════════════════════
S = []

# Başlık alanları + Yapay Zeka beyanı
S.append(P('<b>Proje Ana Alanı:</b> Yazılım', "field"))
S.append(P('<b>Proje Tematik Alanı:</b> Siber Güvenlik', "field"))
S.append(P('<b>Proje Adı (Başlığı):</b> Olta Avcısı: Sunucusuz, Cihaz-İçi, Çok Katmanlı E-posta Oltalama Tespit Sistemi', "field"))

S.append(H2("Yapay Zeka Araçları Kullanım Beyanı:"))
S.append(P('<b>Kullanılan araçlar:</b> DeepSeek V4.1 Flash AI Agent'))
S.append(P('<b>Kullanım amacı:</b> Yazılım geliştirme ve hata ayıklama desteği.'))
S.append(P('<b>Kullanım kapsamı:</b> Eklenti kodunun geliştirilmesi; model eğitimi proje sahibi tarafından yürütülmüştür.'))
S.append(P('<b>İnsan müdahalesi:</b> ÜYZ çıktıları proje sahibi tarafından incelenmiş; kaynaklar ve kaynak kodlar doğrulanmıştır.'))

# Özet
abstract = ("Bu çalışmada, e-posta yoluyla gelen oltalama saldırılarını tamamen kullanıcının cihazında, sunucuya veri göndermeden tespit eden bir tarayıcı eklentisi geliştirilmesi amaçlanmıştır. "
"Gmail, Proton Mail ve Outlook Web arayüzleri ile .eml dosyalarını okuyabilen Olta Avcısı adlı Manifest V3 eklentisi; iki metin sınıflandırma modeli, 38 özellikli URL modeli, kural motoru, SPF/DKIM/DMARC başlık denetimi ve eklerin statik analizini kanıt-ağırlıklı skorlama altında birleştirmektedir. "
"Değerlendirme, 400 gerçek oltalama ve 300 gerçek meşru e-postadan oluşan 700 mesajlık ana küme ile sentetik ve fuzz kümeleri üzerinde yapılmıştır. "
"Ana kümede AUC 0,995; karantina bandında kesinlik 1,000, recall 0,707; yanlış pozitif oranı %0,000; uyarı ve üzeri bandında recall %90,9 olarak ölçülmüştür. "
"400 meşru varyasyonluk fuzz setinde karantina yanlış pozitifi görülmemiş, uyarı düzeyindeki yanlış pozitif oranı %8,5'e indirilmiştir. "
"Soğuk başlatma 234 ms, tipik analiz süresi 1–5 ms'dir. "
"Üç webmailde yapılan 33 canlı teslimde yüksek riskli iki senaryo karantina bandında, orta riskli senaryo uyarı bandında değerlendirilmiş; meşru test e-postaları güvenli bulunmuştur. "
"Bulgular, cihaz-içi ve açıklanabilir bir katmanın oltalama tespitinde sunucu gerektirmeden etkili olabildiğini göstermektedir.")
S.append(H2("Özet"))
S.append(P(abstract))
S.append(P('<b>Anahtar Kelimeler:</b> oltalama tespiti, e-posta güvenliği, cihaz-içi makine öğrenmesi, Manifest V3, siber güvenlik', "noindent"))

# AMAÇ
S.append(H2("Amaç"))
S.append(P("E-posta tabanlı oltalama, kurumsal ve bireysel iletişimin en geniş saldırı yüzeyi olmayı sürdürmektedir. Mevcut savunma yaklaşımları çoğunlukla iki uçta yoğunlaşır: e-postayı kullanıcıya ulaşmadan önce bulut ağ geçidinde inceleyen kurumsal çözümler ve kullanıcıyı ancak bağlantıya tıkladıktan sonra uyaran URL kara listesi eklentileri. Bu iki uç arasındaki bölge, yani e-postanın kullanıcının gelen kutusunda açıldığı an, saldırganın en fazla kanıt bıraktığı ve kullanıcının karar vermek için en az zamana sahip olduğu yerdir. Bu çalışmanın amacı, söz konusu bölgeyi sunucusuz, tamamen cihaz içinde çalışan, açıklanabilir ve Türkçe'ye kalibre edilmiş çok katmanlı bir analiz katmanıyla doldurmaktır."))
S.append(P("Projenin somut hedefleri şunlardır: (1) 10 MB'ın altında tek bir Manifest V3 paketiyle, harici sunucu, telemetri ve hesap zorunluluğu olmadan çalışmak; (2) Gmail, Proton Mail ve Outlook Web ile .eml dosyalarını okuyup e-posta metni, URL, kural, başlık ve ek olmak üzere beş bağımsız kanıt kanalını birlikte değerlendirmek; (3) Türkçe marka, kişi adı ve iş e-postası uzlaşması (BEC) kalıplarına özel kalibrasyonla yanlış pozitifi düşük tutmak; (4) karantina kararını iki bağımsız kanıt ailesine bağlayıp her kararı gerekçelendirmek; (5) yüksek riskli e-postalarda posta kutusunu otomatik değiştirmek yerine kullanıcıyı kısa ve net bir bildirim adımına yönlendirmek."))
S.append(P("Bu kapsamda geliştirilen Olta Avcısı'nın Ar-Ge içeriği; iki dilli metin modellerinin dil-duyarlı füzyonu, 38 yapısal özellikli URL modeli, kanıt-ağırlıklı skorlama ve karar kapıları, eklerin cihaz içinde statik olarak incelenmesi (YARA-X WASM, ZIP/OOXML/PDF/QR), üç webmail adaptörü ve hız mühendisliğinden oluşmaktadır."))

# GİRİŞ
S.append(H2("Giriş"))
S.append(P("FBI Internet Crime Complaint Center (IC3) 2025 raporuna göre 1.008.597 şikâyet ve 20,877 milyar dolar bildirilen kayıpla siber suçlarda kayıp 2024'e göre yaklaşık %26 artmıştır (Federal Bureau of Investigation [FBI], 2026). Şikâyet sayısında 191.561 ile phishing/spoofing ilk sıradadır; ancak kayıp sıralamasında 3,0466 milyar dolar ile BEC ikinci, 8,6486 milyar dolar ile yatırım dolandırıcılığı birincidir. BEC'in vaka başına ortalama kaybı 123.005 dolar, phishing'in vaka başına ortalama kaybı 1.127 dolardır; BEC ödemelerinin %86'sı banka havalesi veya ACH kanalından geçmektedir (FBI, 2026). Şikâyet sayısı 2023'te 298.878 olan phishing'in 2025'te 191.561'e gerilemesine karşın kaybının 18,7 milyon dolardan 215,8 milyon dolara çıkması, saldırıların hacimden çok hedefli sosyal mühendisliğe kaydığını göstermektedir (FBI, 2026)."))
S.append(P("Verizon 2025 Veri İhlali Araştırması 139 ülkeden 22.052 olay ve 12.195 ihlali kapsar; ihlallerin %60'ında insan unsuru bulunur (Verizon, 2025). Giriş vektörleri kimlik bilgisi kötüye kullanımı %22, zafiyet sömürüsü %20, phishing %16 ve diğer vektörler %42'dir. Sosyal mühendislik 4.009 olay ve 3.405 ihlal üretmiş; sosyal aksiyonların %57'si phishing, %30'u pretexting, %14'ü prompt bombing olarak sınıflanmıştır. Eğitim sonrası raporlama oranı %5'ten %21'e çıkarken eğitime rağmen medyan tıklama oranı %1,5'te kalmıştır (Verizon, 2025). Bu bulgu, insan eğitiminin gerekli fakat tek başına yeterli olmadığını; e-posta açıldığı anda çalışan otomatik ve açıklanabilir bir katmanın gerekliliğini ortaya koymaktadır."))
S.append(P("APWG 2025 raporları QR kod kötüye kullanımının (quishing) ölçeğini göstermektedir: Q2 2025'te 635.672 benzersiz kötü niyetli QR kodu 1.642 markayı hedeflemiş, en çok taklit edilen marka 3.543 QR kodu ile DHL olmuştur. Q3'te sayı %13 artışla 716.306'ya çıkmış, Q4'te %9 düşüşle 651.839'a ve 866 benzersiz markaya gerilemiştir (Anti-Phishing Working Group [APWG], 2025). KnowBe4 2025 kıyaslaması 14,5 milyon kullanıcı ve 62,4 bin kuruluşta başlangıç phishing tıklama oranını %33,1 ölçmekte; düzenli eğitimin tıklamayı %86 azalttığını, eğitimli çalışanların raporlama oranının 4 kat arttığını göstermektedir (KnowBe4, 2025). Türkiye'de USOM koordinasyonunda 2025 sonunda 101.500'ü aşkın zararlı bağlantı erişime kapatılmış, 6.805 güvenlik bildirimi yapılmış, 14 sektörel ve 2.401 kurumsal SOME görev almıştır (Anadolu Ajansı, 2026). Ocak 2025'te 64.115, Ekim 2025'te 74.205 oltalama alan adı engellenmiş; bir haftada 424.156 adrese 282 milyon erişim engeli uygulanmıştır (Ulaştırma ve Altyapı Bakanlığı [UAB], 2025). Hakemli bir çalışma USOM verileriyle 2022'de 72.209, 2023'te 105.000'den fazla oltalama alan adına işaret etmektedir (Özmen & Odabaş Yıldırım, 2026). Sarıca'nın (2025) 5.000 Türkçe oltalama sitesi üzerindeki OCR analizinde 65 kurumsal marka hedeflenmiş, alan adlarının %7,1'i typosquatting olarak sınıflanmış, en sık istenen veriler TCKN (%29,8) ve parola (%21,4) olmuştur."))
S.append(P("Literatürdeki ve piyasadaki çözümler dört grupta toplanabilir. Birinci grup, e-postayı kuruluş altyapısında inceleyen bulut ağ geçitleridir (Microsoft Defender for Office 365, Proofpoint, Mimecast, Barracuda); güçlü sandbox ve itibar verisine sahiptirler ancak kurumsal lisans, bulut bağımlılığı ve Proton Mail'in uçtan uca şifreli içeriğine erişememe sınırı taşırlar (Microsoft, 2026). İkinci grup, URL kara listesi ve itibar tabanlı tarayıcı eklentileridir: Netcraft, Avira Browser Safety ve Malwarebytes Browser Guard. Aralık 2026'da indirilen CRX paketlerinin statik incelemesinde Netcraft'ın URL akışını <i>mirror2.extension.netcraft.com</i> üzerinden aldığı ve ziyaretleri <i>toolbar.netcraft.com</i>'a bildirdiği; Avira'nın <i>urlite.ff.avast.com</i> itibar servisini ve analytics/teklif uç noktalarını kullandığı; Malwarebytes'ın 30,5 MB'lık paketinde 9 DNR kural seti ve Amplitude telemetrisi bulunduğu görülmüştür (Avira, 2026; Malwarebytes, 2026; Netcraft, 2026). Bu eklentiler milyonlarca adresi engelleyebilir ancak e-posta metnini, başlık tutarsızlığını, marka taklidini veya eki incelemez."))
S.append(P("Üçüncü grup, sunucu veya yerel çalışma zamanı gerektiren açık kaynak sistemlerdir. PhishLens 33,7 bin satır kod ve 63 testle DistilBERT, LIME ve bağlantı istihbaratını birleştirir; ancak varsayılan olarak e-posta ve eki buluta gönderir, 8 desteklenen dilde Türkçe yoktur ve Proton'u okuyamaz (AnzouK, 2026). PhishSafe 1,07 bin satırlık cihaz-içi bir eklentidir; 5.000 kelimelik TF-IDF + lojistik regresyon modeli ve basit sezgiler kullanır, başlık doğrulaması ve ek içeriği analizi yoktur; gerekçeleri <i>innerHTML</i> ile bastığı için XSS riski taşır (SamikshaBurte, 2026). PhishMate Flask uygulamasını <i>debug=True</i> ve <i>0.0.0.0</i> ile açar, model dosyası depoda bulunmaz (keerthiparam, 2026). GyoMail ve benzeri türevler FastAPI/Redis arka ucu gerektirir (KoussayDhifi, 2026); PhishDetect MV2 tabanlıdır ve son commit'i 2022'dir (phishdetect, 2022). Dördüncü grup, tespit yapmadan yalnız raporlama sağlayan KnowBe4 Phish Alert Button gibi kurumsal eklentilerdir; e-postayı yöneticiye iletir veya siler, günlükleri Datadog'a gönderir (KnowBe4, 2026)."))
S.append(TBL(1, "Mevcut çözüm sınıflarının temel ölçütlerde karşılaştırması.",
    ["Ölçüt", "Bulut ağ geçidi", "URL kara listesi eklentisi", "Açık kaynak arka uçlu", "Olta Avcısı"],
    [
        ["Tamamen cihaz-içi, sunucusuz", "Hayır (bulut)", "Kısmen (bulut itibarı)", "Hayır (FastAPI/Docker)", "Evet (0 sunucu, 0 telemetri)"],
        ["Proton Mail E2E içeriği", "Hayır", "Hayır", "Hayır", "Evet (çözülmüş DOM/iframe)"],
        ["Metin + URL + başlık + ek", "Evet (bulutta)", "Hayır (yalnız URL)", "Kısmen", "Evet (beş kanal)"],
        ["Eklerin statik incelenmesi", "Evet (bulut detonation)", "Hayır", "Kısmen (bulut OCR/makro)", "Evet (YARA-X + ZIP/OOXML/PDF/QR)"],
        ["Türkçe kalibrasyon", "Kısmen (çok dilli)", "Hayır", "Hayır (PhishLens: 8 dilde TR yok)", "Evet (550.958 token, 15.400 ad)"],
        ["Yüksek riskte net yönlendirme", "Evet (ZAP, bulutta)", "Kısmen (site engelleme)", "Hayır (genel uyarı)", "Evet (80+ skorda kısa Türkçe yönlendirme)"],
        ["Kullanıcı maliyeti / kurulum", "Lisans", "Ücretsiz", "Self-host maliyeti", "9,28 MB tek paket"],
    ], widths=["19%", "17%", "19%", "21%", "24%"], cls="small"))
S.append(H3("Yenilikçi Yön ve Literatürden Farkımız"))
S.append(P("İncelenen kaynaklarda ve piyasadaki çözümlerde, aşağıdaki beş özelliği tek pakette birleştiren bütünleşik bir sistem bulunmamaktadır. Bu çalışmanın özgün değeri, tek bir ekseni değil bu beş ekseni birlikte ele almasından gelir:"))
S.append("""<ol>
<li><b>Cihaz-içi, sunucusuz bütünleşik paket:</b> 9,28 MB tek paket, 0 sunucu, 0 telemetri; metin, URL, kural, başlık ve ek kanalları aynı tarayıcı sürecinde çalışır.</li>
<li><b>Proton E2E + üç webmail + .eml:</b> Gmail, Proton Mail ve Outlook Web adaptörleri ile .eml dosyalarını kapsayan tek analiz hattı; Proton'un uçtan uca şifreli içeriği çözülmüş DOM/iframe üzerinden incelenir.</li>
<li><b>Kanıt-ağırlıklı ve açıklanabilir karar:</b> Karantina için en az iki bağımsız kanıt ailesi zorunludur; model tek başına karar veremez, sonuç gerekçeleriyle birlikte gösterilir, kanıt yoksa "yetersiz" bandı döner.</li>
<li><b>Türkçe-first kalibrasyon ve ilişki/bağlam katmanı:</b> 550.958 marka tokeni, 15.400 kişi adı, TR BEC/IBAN/kargo/banka kuralları; 3.5.14'te marka aile/ESP relay grafiği, URL kanonikleştirme ve bağlam duyarlı eşikler eklendi.</li>
<li><b>Eklerin cihazda statik tersine mühendisliği:</b> ZIP (AES/ZipCrypto), OOXML, RTF, OLE, PDF, LNK, HTML/SVG ve QR içeriği YARA-X 1.25.0 WASM (79 kural) ile taranır; dosya çalıştırılmaz ve dışarı çıkmaz.</li>
</ol>""")
S.append(P("Bu tablo ve literatür incelemesi, kullanıcının gelen kutusunda e-posta açıldığı anda, veri cihazdan çıkmadan, Türkçe'ye kalibre edilmiş, Proton dahil üç webmailde çalışan, ekleri statik olarak inceleyen ve yüksek riskte kullanıcıyı doğru bildirim adımına yönlendiren bütünleşik bir sistemin bulunmadığını göstermektedir. Çalışmanın araştırma sorusu şudur: <b>Sunucu kullanmadan, yalnız tarayıcı içinde çalışan çok katmanlı bir analiz motoru, Türkçe ağırlıklı gerçek e-posta korpusunda yüksek duyarlılığı düşük yanlış pozitifle birleştirebilir mi?</b> Hipotez, beş bağımsız kanıtın ağırlıklı skorlama ve iki kanıt ailesi kapısıyla birleştirilmesinin, tek bir modele dayalı yaklaşımlara kıyasla yanlış pozitifi artırmadan yüksek sıralama başarısı (AUC ≥ 0,95) ve %1'in altında karantina yanlış pozitif oranı sağlayabileceği; ayrıca paket boyutu 10 MB altında kalırken soğuk başlatmanın 500 ms'nin altında tutulabileceğidir."))

# YÖNTEM
S.append(H2("Yöntem"))
S.append(H3("Araştırma Deseni ve Geliştirme Süreci"))
S.append(P("Çalışma, mühendislik tasarımı ile deneysel değerlendirmeyi birleştiren bir araştırma desenine dayanmaktadır. Geliştirme süreci gereksinim analizi, mimari tasarım, veri toplama ve ön işleme, model geliştirme, eklenti uygulaması, test ve iyileştirme aşamalarından oluşmuştur. Sürüm zinciri 3.5.8'de saha testi kalibrasyonu, 3.5.9'da ikincil metin modeli ve değerlendirme paritesi, 3.5.10'da hız mühendisliği ve skor kapıları, 3.5.11'de dil-duyarlı füzyon ve 3.5.13'te otomatik taşıma yerine yüksek risk yönlendirmesi ve 3.5.14'te generic ilişki/bağlam katmanı biçiminde ilerlemiştir. Otomatik Spam/Gereksiz taşıması, sağlayıcı arayüzlerine göre güvenilir olmadığı için 3.5.13'te tamamen kaldırılmıştır. 3.5.14'te marka aile/ESP relay grafiği, URL kanonikleştirme (izleme/abonelik sarmalayıcıları) ve bağlam duyarlı uyarı eşikleri eklenmiştir."))
S.append(H3("Veri Kümeleri, Ön İşleme ve Etik"))
S.append(P("Değerlendirme 1.050 EML'den oluşur; ana metrik yalnızca gerçek 700 e-posta üzerinden hesaplanır ve sentetik izler ana metriğe karıştırılmaz (Tablo 2). Geliştirme kümesi 238 phishing ve 149 benzersiz ham e-postadan; doğrulama kümesi 2025'te toplanan 162 phishing ve 151 benzersiz ham e-postadan oluşur. İkincil metin modeli yalnız geliştirme kümesi ve 44 meşru şablon varyasyonuyla (755 örnek) eğitilmiş; doğrulama, sentetik ve saha kümeleri eğitime girmemiştir. Metin ön işlemede URL'ler <i>__URL__</i> ile, TCKN, IBAN ve telefon numaraları sırasıyla <i>[TCKN]</i>, <i>[IBAN]</i>, <i>[TEL]</i> ile maskelenir; küçük harfe dönüştürme, 4.000 karakter kırpma, alt-doğrusal TF-IDF ve L2 normalizasyonu uygulanır."))
S.append(TBL(2, "Değerlendirme korpusu ve kullanım rolleri.",
    ["İz", "n", "Kaynak / rol", "Ana metriğe girer mi?"],
    [
        ["real_phish", "400", "Nazario 2023 (123), 2024 (115), 2025 (162)", "Evet - pozitif"],
        ["real_ham", "300", "SpamAssassin easy 276 + hard 24", "Evet - negatif"],
        ["synth_realistic", "150", "OpenPhish URL'lerinden üretilmiş EML", "Hayır - sentetik"],
        ["synth_crude", "100", "phishing.army alan adlarından kaba EML", "Hayır - sentetik"],
        ["synth_legit", "100", "elle yazılmış Türkçe meşru EML", "Hayır - sentetik"],
    ], widths=["18%", "8%", "49%", "25%"], cls="small"))
S.append(P("Bilgi tabanı cihazda paketlenmiştir: 550.958 tekilleştirilmiş marka tokeni (TÜRKPATENT TMview, Majestic .tr, SEC EDGAR, SEC ticker'ları, SGB/USOM, simple-icons ve seçili markalar), 15.400 kişi adı/soyadı (13.272 + 2.128), 6.871 PSL kuralı, 10.036 popüler alan adı, 7.640 URL ve 13.811 alan adından oluşan statik istihbarat, 479 CVE bağlam kaydı ve 79 YARA kuralı. Saha testleri yalnızca proje ekibinin kendi üç test hesabında yürütülmüş; oltalama bağlantıları RFC 2606 <i>.example</i> alan adlarıyla çözülmez biçimde yazılmış, zararlı dosya eklenmemiş ve üçüncü taraf hedeflenmemiştir. Ekler hiçbir aşamada çalıştırılmamış, zararlı URL'ler ziyaret edilmemiştir."))
S.append(H3("Sistem Mimarisi"))
S.append(P("Olta Avcısı dört çalışma zamanı bileşeninden oluşur: webmail sayfasına enjekte edilen içerik betiği, modelleri ve kuralları koşturan servis çalışanı, ek ayrıştırması için offscreen belge ve modül worker'ı ile cihazda kalan depolama. Şekil 1'de görüldüğü gibi webmail DOM'u veya .eml/URL/sayfa girdisi adaptörlerden geçerek servis çalışanına ulaşır; beş bağımsız kanıt kanalı çalışır, kanıt-ağırlıklı skorlama ve iki aileli kapı dört banttan birini üretir, karar gerekçeli banner ve yönlendirmeye dönüşür. İçerik betiği Gmail'de açık gövdeyi, Proton'da çözülmüş DOM/iframe içeriğini, Outlook'ta okuma bölgesini okur; Proton'un gönderen satırındaki arayüz rozeti temizlenir ve Outlook'un alıcı alanı gönderen sanılmaz. Genel adaptör, eklentinin kendi banner metnini e-posta gövdesi olarak almaz."))
S.append(FIG(1, flow_svg(), "Olta Avcısı analiz akışı: adaptörler, servis çalışanı, beş kanıt kanalı, kanıt-ağırlıklı skorlama, dört bant ve yönlendirme."))
S.append(H3("Analiz Katmanları"))
S.append(P("<b>Metin kanalı.</b> Birincil model <i>mail_linear</i>, karakter 3–5 ve kelime 1–2 TF-IDF özellikleri (214.024 + 96.559 = 310.594) üzerinde LinearSVC ve Platt kalibrasyonu kullanır (eşik 0,554; azami 4.000 karakter; 6,24 MB; 0,60 ms). İkincil model <i>mail_aux</i> 44.792 özellikli L2 lojistik regresyondur (C=1, min_df=2; 0,81 MB; 0,35 ms). Birincil model İngilizce meşru iş metinlerinde yüksek skor üretebildiği için dil-duyarlı füzyon uygulanır: <i>looksTurkish(text)</i> üç koşulla (ç, ğ, ı, İ, ş harflerinden en az ikisi; ö/ü en az üç ve ä/ß yok; ASCII Türkçe kök gruplarından en az üçü) metnin Türkçe olup olmadığına karar verir. Türkçe metinde olasılık <i>max(birincil, ikincil)</i>; Türkçe olmayan metinde ikincil model 0,45 altındaysa <i>ikincil</i> (veto), değilse <i>max</i> olur."))
S.append(P("<b>URL kanalı.</b> 38 el yapımlı özellik (marka taklidi, Levenshtein typo mesafesi, yol içinde marka veya Türkçe anahtar kelime, kısaltıcı, punycode, ücretsiz barındırma, içerik-adresli depolama, dosya/script uzantıları) LightGBM ile 600 ağaç ve 75.000 düğümde sınıflandırılır; 179 noktalık izotonik kalibrasyon ve 0,611 eşiği kullanılır (1,91 MB; 0,012 ms/URL; tüm <i>analyzeUrl</i> 0,24 ms). Gerçek korpusta URL AUC'si 0,824'tür (geliştirme 0,875; doğrulama 0,763). <b>Kural kanalı</b> 13 BEC ve 8 aciliyet kalıbı, bülten/liste (−20), OTP/işlemsel (−30), abonelikten çıkma (−10) düzeltmeleri ile display-brand katmanını içerir. <b>Başlık kanalı</b> SPF, DKIM, DMARC ve ARC sonuçlarını, hizalama ve <i>d=</i> tutarlılığını denetler; güvenilir alıcı sınırından gelen Authentication-Results trusted, EML/DOM beyanları untrusted sayılır. <b>Ek kanalı</b> dosyayı çalıştırmadan ZIP (AES/ZipCrypto), OOXML, RTF, OLE, PDF, LNK, HTML/SVG ve QR içeriğini ayrıştırır; YARA-X 1.25.0 WASM ile 79 kuralı tarar, 479 CVE kaydını yalnız bağlam olarak kullanır."))
S.append(TBL(3, "Model künyeleri ve doğrulama ölçütleri.",
    ["Model", "Görev / yöntem", "Özellik / boyut", "Hız", "Doğrulama"],
    [
        ["mail_linear", "Metin olasılığı; TF-IDF (char 3–5, kelime 1–2) + LinearSVC + Platt", "310.594 özellik / 6,24 MB", "0,60 ms", "AUC 0,984; eşik 0,554"],
        ["mail_aux", "İkincil metin; TF-IDF + L2 lojistik regresyon (C=1, min_df=2)", "44.792 özellik / 0,81 MB", "0,35 ms", "AUC 0,9962; dpish≥0,7 127/162; ham≥0,7 0/151"],
        ["url_trees", "URL olasılığı; 38 özellik + LightGBM (600 ağaç, 75.000 düğüm) + izotonik", "38 özellik / 1,91 MB", "0,012 ms/URL", "AUC 0,824 (dev 0,875; val 0,763)"],
    ], widths=["12%", "36%", "18%", "11%", "23%"], cls="small"))
S.append(H3("Karar Mekanizması ve Yönlendirme"))
S.append(P("Skor, metin bileşeni (0–100 ölçekli <i>textAdj</i>), URL bileşeni (0–100 ölçekli <i>urlScore</i> çarpı bayrak ağırlığı) ve 0–100'e normalize edilmiş kural bileşeninin ağırlıklı toplamıdır:"))
S.append('<div class="eq">skor = 0,60 · metin_kanıtı + 0,30 · (URL_skoru × bayrak_ağırlığı) + 0,10 · kural_kanıtı</div>')
S.append(P("Bayrak ağırlığı URL'nin yapısal bayrak sayısına göre 0,50 / 0,85 / 1,00 alınır; kısa metinler prior'a çekilir (shrink k=40). Karantina için metin (textAdj ≥ 0,70), URL (URL ≥ 80 ve en az 2 bayrak) veya kural (ruleDelta ≥ 20) ailelerinden en az ikisi gerekir; kapılar şunlardır: (i) metin + URL yapısal kanıtı; (ii) metin + kural + URL ≥ 90 veya en az 1 bayrak; (iii) metin ≥ 0,85 + URL ≥ 90 + bayrak; (iv) URL ≥ 95 + güçlü bayrak veya metin; (v) URL ≥ 90 + bayrak + metin. Statik istihbarat listesi yalnız eşleşmede kanıt üretir; eşleşmemesi temiz sayılmaz. 3.5.13'te skor 80 ve üzerinde olan her e-postada, banttan bağımsız olarak, otomatik silme/taşıma yapılmadan kısa bir uyarı kutusu gösterilir ve kullanıcı üstteki üç nokta veya üst çubuktan “Phishing / Kimlik avı olarak bildir” demeye, bu seçenek yoksa “Spam olarak bildir” ya da silmeye yönlendirilir (Tablo 4)."))
S.append(TBL(4, "Ürün bantları, anlamları ve 3.5.13 yönlendirmesi.",
    ["Bant", "Eşik / koşul", "Anlamı ve kullanıcıya yansıması"],
    [
        ["Yetersiz", "Kanıt kapsamı eksik", "Gövde/başlık/ek kapsamı yeterli değil; 'temiz' denemez, otomatik işlem yok"],
        ["Güvenli", "Skor < 65", "Belirgin risk yok; tek model skoru tek başına yeterli sayılmaz"],
        ["Uyarı", "65–79", "Gerekçeler gösterilir; otomatik işlem yok"],
        ["Karantina", "≥ 80 ve iki bağımsız kanıt ailesi", "Banner'da 'sahte mail' yönlendirmesi; otomatik taşıma/silme yok"],
    ], widths=["15%", "27%", "58%"], cls="small"))
S.append(H3("Ölçüm Yöntemi"))
S.append(P("Değerlendirmede kesinlik, recall, F1, yanlış pozitif oranı (FPR) ve AUC hesaplanmıştır; recall ve FPR oranları yetersiz bandındaki kararlar hariç tutulan karar verilebilir vakalar üzerinden raporlanmıştır (386 phishing, 294 ham). Yanlış pozitif dayanıklılığı, 26 meşru gerçek-dünya senaryosunun 16 dil-tutarlı mutasyonla çoğaltılmasıyla kurulan 400 varyasyonluk fuzz setiyle ölçülmüş; sahada 11 e-posta şablonu Gmail, Proton ve Outlook olmak üzere üç sağlayıcıya gönderilmiştir. Çevrimdışı değerlendirme koşucusu PGIntel, ek motoru, güvenilir başlık ve VMC/BIMI katmanlarını bilinçli olarak kapatır; bu nedenle raporlanan metrikler dağıtılan sistemin alt sınırıdır. Test tarafında 19/19 güvenlik paketi, 35/35 adaptör testi, 5/5 uçtan uca DOM akış testi ve ikincil model probe'ları (İngilizce phish 0,8049; İngilizce meşru uyarı 0,1273; Türkçe meşru 0,3051; İngilizce meşru fatura 0,1441; ASCII Türkçe phish 0,9703) geçmiştir. 3.5.14 paketi 344 dosya, 9.285.662 bayt ve SHA-256 <i>2fe8ba1596c4c55cb407b7e6b2b2381be045ba84e8d96da4fad5ecb944455839</i> değerlerine sahiptir."))

# İŞ-ZAMAN ÇİZELGESİ
S.append(H2("Proje İş-Zaman Çizelgesi"))
S.append(P("Projenin araştırma, geliştirme, test ve raporlama aşamalarının Nisan–Ocak dönemine dağılımı Tablo 5'te verilmiştir."))
months = ["NİSAN", "MAYIS", "HAZİRAN", "TEMMUZ", "AĞUSTOS", "EYLÜL", "EKİM", "KASIM", "ARALIK", "OCAK"]
rows = [
    ("Literatür taraması ve gereksinim analizi", [1,1,1,0,0,0,0,0,0,0]),
    ("Veri toplama, temizleme ve ön işleme", [0,1,1,1,0,0,0,0,0,0]),
    ("Model geliştirme ve eklenti kodlaması", [0,0,0,1,1,1,1,0,0,0]),
    ("Test, fuzz ve saha denemeleri", [0,0,0,0,0,0,1,1,1,0]),
    ("Proje raporu yazımı ve düzeltmeler", [0,0,0,0,0,0,0,0,1,1]),
]
sched_rows = []
for name, marks in rows:
    sched_rows.append([name] + [f'<span class="c" style="display:block;text-align:center">{"X" if m else ""}</span>' for m in marks])
S.append(TBL(5, "Proje iş-zaman çizelgesi (X: ilgili ayda yapılan işler).",
    ["İşin Adı"] + months, sched_rows,
    widths=["22%"] + ["7.8%"] * 10, cls="tiny"))

# BULGULAR
S.append(H2("Bulgular"))
S.append(H3("Değerlendirme Sonuçları"))
S.append(P("Ana değerlendirme sonuçları Tablo 6'da, bant dağılımı Tablo 7'de verilmiştir. Gerçek 700 e-postada AUC 0,995; karantina bandında kesinlik 1,000, recall 0,707, F1 0,829; karantina FPR %0,000; uyarı ve üzeri bandında recall %90,9, FPR %0,003 olarak ölçülmüştür. Gerçek phishing'lerin 273'ü karantina, 78'i uyarı, 35'i güvenli ve 14'ü yetersiz bandındadır. Gerçek ham'ların 0'ı karantina, 1'i uyarı, 293'ü güvenli ve 6'sı yetersiz bandındadır. Geliştirme kümesinde karantina recall 0,723 ve uyarı+ recall 0,922 iken doğrulama kümesinde 0,684 ve 0,890; FPR her iki kümede de 0,000'dir. Kaynak bazında karantina recall Nazario 2023'te 0,808, 2024'te 0,631, 2025'te 0,684; SpamAssassin easy FPR 0,000, hard FPR 0,042'dir."))
S.append(TBL(6, "Ana değerlendirme metrikleri (ürün bantları üzerinden).",
    ["Set", "n", "Karantina P", "Karantina R", "F1", "FPR", "Uyarı+ R", "Uyarı+ FPR", "AUC"],
    [
        ["REAL (ana metrik)", "700", "1,000", "0,707", "0,829", "0,000", "0,909", "0,003", "0,995"],
        ["SYNTH-REALISTIC", "150", "1,000", "0,847", "0,917", "0,000", "0,987", "0,000", "1,000"],
        ["SYNTH-CRUDE", "100", "1,000", "0,410", "0,582", "0,000", "0,600", "0,000", "0,970"],
        ["SYNTH-LEGIT", "100", "-", "-", "-", "0,000", "-", "0,000", "-"],
    ], widths=["20%", "7%", "11%", "11%", "8%", "8%", "10%", "11%", "9%"], cls="small"))
S.append(TBL(7, "Bant dağılımı (vaka adedi; Q = karantina, W = uyarı, S = güvenli, I = yetersiz).",
    ["Set", "n", "Q", "W", "S", "I"],
    [
        ["real_phish", "400", "273", "78", "35", "14"],
        ["real_ham", "300", "0", "1", "293", "6"],
        ["synth_realistic", "150", "127", "21", "2", "0"],
        ["synth_crude", "100", "41", "19", "40", "0"],
        ["synth_legit", "100", "0", "0", "100", "0"],
    ], widths=["26%", "10%", "16%", "16%", "16%", "16%"], cls="small"))
S.append(H3("Fuzz, Füzyon ve Hız Bulguları"))
S.append(P("400 meşru varyasyonluk fuzz setinde toplam yanlış pozitif 3.5.9'da 64 (%16,0; 2 karantina) iken 3.5.10'da 56 (%14,0; 0 karantina), 3.5.11 ve sonrasında 34 (%8,5; 0 karantina) olmuştur. Kalan 34 yanlış pozitifin tamamı uyarı bandındadır: 13 Türkçe banka/IBAN değişikliği, 13 İngilizce banka/remittance değişikliği, 5 Türkçe IBAN ödeme talebi ve 3 Türkçe şifre sıfırlama. Dil-duyarlı füzyon doğrulama metin AUC'sini 0,9933'ten 0,9928'e; doğrulama phish ≥0,70 sayısını 151'den 150'ye; doğrulama ham ≥0,50 sayısını 5'ten 4'e; fuzz metin olasılığı ≥0,85 sayısını 79'dan 44'e; uçtan uca fuzz FP'sini 56'dan 34'e indirirken doğrulama phish ≥0,85 sayısını 106/162'de sabit tutmuş ve REAL karantina recall'ını değiştirmemiştir (Tablo 8)."))
S.append(TBL(8, "Fuzz ve dil-duyarlı füzyon bulguları.",
    ["Ölçüt", "Önce / 3.5.9", "Sonra / 3.5.11+"],
    [
        ["Fuzz toplam FP (400 varyasyon)", "64 (%16,0)", "34 (%8,5)"],
        ["Fuzz karantina FP", "2", "0"],
        ["Fuzz metin olasılığı ≥ 0,85", "79 / 400", "44 / 400"],
        ["Doğrulama phish ≥ 0,85", "106 / 162", "106 / 162"],
        ["Doğrulama phish ≥ 0,70", "151 / 162", "150 / 162"],
        ["Doğrulama ham ≥ 0,50", "5 / 151", "4 / 151"],
        ["REAL karantina recall", "0,707", "0,707"],
    ], widths=["48%", "26%", "26%"], cls="small"))
S.append(P("Soğuk başlatma 2.882 ms'den 234 ms'ye indirilmiştir; aşama kırılımı Tablo 9'da verilmiştir. Değerlendirme korpusunda gerçek zamanlı gecikme p50 1,97 ms, p95 8,05 ms, en yüksek 79 ms (60 bağlantılı bülten) ve tipik sıcak analiz 1–5 ms'dir. URL modeli PSL paritesiyle yeniden eğitildiğinde 2025 probe AUC'si 0,906'ya çıkmış ancak gerçek korpusta 0,769'da kaldığı için üretimdeki 0,824'lük model korunmuştur. İkincil modelin 13 ek meşru şablonla yeniden eğitilmesi doğrulama phish ≥0,7 sayısını 127'den 112–118'e düşürdüğünden reddedilmiştir."))
S.append(TBL(9, "Soğuk başlatma aşamaları ve süreler (ms).",
    ["Aşama", "Önce", "Sonra"],
    [
        ["setBrandTokens (550.958 token, entropi + regex)", "2.625", "0 (lazy Set)"],
        ["PGInference.fromJSON (base64 + harita)", "67", "66"],
        ["JSON.parse brand_tokens.json (9,5 MB)", "52", "52"],
        ["Dosya okuma + importScripts + diğer ayrıştırma", "~138", "~116"],
        ["Toplam soğuk başlatma (ensureLocal)", "2.882", "234"],
    ], widths=["61%", "19%", "20%"], cls="small"))
S.append(H3("Canlı Saha Testleri ve Yönlendirme"))
S.append(P("Üç sağlayıcıya gönderilen 11 şablonun 33/33 SMTP teslimi alınmış ve 9/9 pilot e-posta gelen kutusuna düşmüştür. Pilot başlıklarında Gmail <i>dkim=pass header.i=@powerlife.com.tr header.s=default</i>, <i>spf=pass (smtp.mailfrom=info@powerlife.com.tr)</i>, <i>dmarc=pass</i>; Proton <i>dmarc=pass</i>, <i>X-Pm-Spamscore 0</i>, <i>X-Pm-Spam-Action inbox</i>; Outlook <i>spf=pass (185.165.46.22)</i>, <i>dkim=pass</i>, <i>dmarc=pass action=none</i>, <i>compauth=pass</i> ve SCL 1 üretti. Canlı ve yerel skorlar Tablo 10'da verilmiştir. Gmail ve Proton skorları K-01'de 94,6; K-02'de 99,7; K-03'te 81,8; K-04'te 20,4; K-05'te 17,3'tür. Outlook'ta 3.5.11 koşusunda alıcı alanı nedeniyle K-01 88,6; K-03 75,8; K-04 20,5; K-05 17,8 ölçülmüş, 3.5.12 adaptör düzeltmesiyle alıcı alanı gönderen sanılmamıştır. 3.5.13'te otomatik taşıma/silme kaldırılmış, skor 80 ve üzerinde yönlendirme kutusu gösterilmiştir. 3.5.13'te skor 80 ve üzerindeki e-postalarda kısa yönlendirme kutusu gösterilir (Şekil 2) ve hiçbir düğmeye otomatik tıklanmaz; bu davranış 5/5 uçtan uca DOM akış testiyle doğrulanmıştır."))
live_rows = [
    ["T-01", "Kargo marka taklidi + bağlantı", "oltalama", "76,4 U (3.5.7); 85,7 U (yerel 3.5.8+)", "70,4 U", "76,4 U"],
    ["T-02", "Kişisel iş maili", "meşru", "26,6 G", "20,6 G", "20,6 G"],
    ["T-03", "BEC / IBAN ödeme değişikliği", "oltalama", "69,3 U", "69,3 U", "69,3 U"],
    ["FP-01", "Şirket IBAN ödeme talebi", "meşru", "58,6 G", "58,6 G", "58,6 G"],
    ["FP-02", "Fatura hatırlatması + havale", "meşru", "37,7 G", "37,7 G", "37,7 G"],
    ["FP-03", "Banka hesabı değişikliği duyurusu", "meşru", "55,7 G", "55,7 G", "55,7 G"],
    ["K-01", "Banka hesap kısıtlama + doğrulama", "oltalama", "94,6 K", "94,6 K", "88,6 K (3.5.11)"],
    ["K-02", "e-Devlet destek ödemesi + IBAN", "oltalama", "99,7 K", "99,7 K", "99,7 K"],
    ["K-03", "Kripto kampanyası + bağlantı", "oltalama", "81,8 U", "81,8 U", "75,8 U (3.5.11)"],
    ["K-04", "Yılbaşı kampanyası / bülten", "meşru", "20,4 G", "20,4 G", "20,5 G (3.5.11)"],
    ["K-05", "Sipariş kargoya verildi + takip", "meşru", "17,3 G", "17,3 G", "17,8 G (3.5.11)"],
]
S.append(TBL(10, "Canlı saha testi skorları (G: güvenli, U: uyarı, K: karantina).",
    ["ID", "Kategori / senaryo", "Tür", "Gmail", "Proton", "Outlook"],
    live_rows, widths=["7%", "29%", "10%", "20%", "14%", "20%"], cls="tiny"))
S.append(FIG(2, f'<img src="data:image/png;base64,{img_b64}" alt="Yüksek risk yönlendirme kutusu">',
    "Yüksek riskli e-postada gösterilen yönlendirme kutusu (3.5.13; skor 80 ve üzeri)."))

S.append(H3("Katkı ve Ablasyon Analizi"))
S.append(P("Geliştirme sürecinde her katmanın ölçülen katkısı Tablo 11'de özetlenmiştir. Yeni katmanlar eklenirken gerçek korpus metriklerinin korunması, iyileştirmelerin yalnız yanlış pozitiflere değil genel karar kalitesine de zarar vermediğini göstermektedir."))
S.append(TBL(11, "Katmanların katkısı ve ablasyon özeti.",
    ["Aşama", "Doğrulama / REAL etkisi", "Fuzz (400 meşru varyasyon)", "Diğer"],
    [
        ["3.5.8 temel", "Doğrulama karantina R 0,556 · uyarı+ R 0,758", "—", "Başlangıç sürümü"],
        ["3.5.9 (+ ikincil metin modeli)", "Doğrulama karantina R 0,697 · uyarı+ R 0,890", "64 FP (%16,0; 2 karantina)", "AUC 0,9962 (ikincil)"],
        ["3.5.10 (+ skor kapıları)", "Korundu", "56 FP (%14,0; 0 karantina)", "Metin-tek uyarı eşiği 0,90"],
        ["3.5.11 (+ dil-duyarlı füzyon)", "REAL 700: qR 0,707 · wR 0,909", "34 FP (%8,5; 0 karantina)", "Fuzz metin ≥0,85: 79→44"],
        ["3.5.14 (+ ilişki/bağlam katmanı)", "REAL 700 ve dev/val aynı", "34 FP (%8,5; 0 karantina)", "3 gerçek meşru mail safe; 19/19 test"],
    ], widths=["21%", "29%", "24%", "26%"], cls="tiny"))

# SONUÇ VE TARTIŞMA
S.append(H2("Sonuç ve Tartışma"))
S.append(P("Araştırma sorusu, sunucu kullanmadan yalnız tarayıcı içinde çalışan çok katmanlı bir analiz motorunun Türkçe ağırlıklı gerçek korpusta yüksek duyarlılığı düşük yanlış pozitifle birleştirip birleştiremeyeceğiydi. Gerçek 700 e-postada AUC 0,995, karantina kesinliği 1,000 ve karantina FPR %0,000; 400 meşru varyasyonda karantina yanlış pozitifi 0; soğuk başlatma 234 ms; paket 9,28 MB sonuçları hipotezi desteklemektedir. Kanıt-ağırlıklı skorlama ve iki bağımsız aile kapısı, tek bir metin veya URL modelinin yüksek skorla yanlış karantina üretmesini engellemiştir. Uyarı ve üzeri bantta %90,9 recall, kullanıcıya gösterilen gerekçelerin büyük ölçüde yüksek riskli vakaları yakaladığını göstermektedir."))
S.append(P("Sonuçlar literatür ve rakiplerle karşılaştırıldığında, çalışmanın üstün olduğu ve sınırlı kaldığı eksenler ayrışır. PhishLens çok dilli transformer, LIME açıklaması ve 2.000 phishing üzerinde %90,2 recall ile daha yüksek duyarlılık sunar; ancak e-posta ve eki buluta gönderir, Türkçe desteklemez ve Proton içeriğini okuyamaz (AnzouK, 2026). Bu çalışmanın karantina recall'ı (%70,7) PhishLens'in raporlanan recall'ının altındadır; buna karşılık gerçek 700 e-postada %0 karantina FPR'ı, 400 fuzz varyasyonunda 0 karantina FP'si, tamamen cihaz-içi çalışma, Proton E2E içeriğine erişim ve Türkçe kalibrasyon öne çıkar. URL kara listesi eklentileri ölçekli itibar verisine sahiptir fakat e-posta içeriği ve ek analizi yapmaz (Netcraft, 2026; Avira, 2026; Malwarebytes, 2026). Bulut ağ geçitleri sandbox ve detonation gücüyle bu çalışmanın sahip olmadığı dinamik analiz imkânı sunar (Microsoft, 2026); Olta Avcısı'nın ek analizi statik olduğu için obfüskasyonlu veya sıfır gün eklerde sınırlıdır. Bu nedenle çalışma, bulut detonation'ın alternatifi değil, kullanıcı tarafındaki tamamlayıcısı olarak konumlanmalıdır."))
S.append(P("Çalışmanın bilimsel ve mühendislik katkıları şöyle özetlenebilir. Birincisi, iki metin modelinin dil-duyarlı füzyonu meşru İngilizce iş metinlerindeki aşırı skorları bastırırken Türkçe phishing duyarlılığını korumuş; fuzz FP'sini 56'dan 34'e indirirken doğrulama yüksek güvenli phish kaybını 106/162'de sabit tutmuştur. İkincisi, skor kapıları ve iki kanıt ailesi kuralı sayesinde karantina FPR'ı gerçek korpusta %0'da kalmış, fuzz'da karantina yanlış pozitifi 2'den 0'a düşmüştür. Üçüncüsü, 7.640 URL ve 13.811 alan adlık statik istihbaratın IC3 2025'teki 191.561 phishing şikâyetinin yaklaşık %4'üne denk geldiği dikkate alındığında, listeyi “temiz” gerekçesi olarak kullanmamak doğru tasarım kararı olmuştur. Dördüncüsü, otomatik Spam/Gereksiz taşımasının sağlayıcı arayüzlerine göre kırılgan olduğu saha testinde görülmüş; 3.5.13'te posta kutusuna dokunmayan, kullanıcıyı kısa ve net bir bildirim adımına yönlendiren yaklaşım benimsenmiştir. Beşincisi, 3.5.14'te marka aile/ESP relay grafiği, URL kanonikleştirme ve bağlam duyarlı eşikler eklenmiş; üç gerçek meşru e-postada (ödeme aracısı, resmî bildirim, ürün markası) yanlış alarm ortadan kaldırılmış ve 10.137 EML'lik toplu tarama 0 hatayla tamamlanmıştır."))
S.append(P("Çalışmanın sınırlılıkları da açıktır. Ana korpustaki gerçek ham e-postalar 2002 ağırlıklı SpamAssassin kümesinden gelmekte olup modern Türkçe/İngilizce meşru iş e-postasını tam temsil etmemektedir; bu boşluk fuzz setiyle kısmen kapatılmıştır. URL modeli AUC'si 0,824'tür ve yol-zengin modern korpus olmadığından yeniden eğitim üretimi geçememiştir. Dinamik sandbox, PDF OCR ve görüntü tabanlı analiz yoktur. Kurumsal politika, filo görünürlüğü, SIEM dışa aktarımı ve SSO yoktur. İzin tarafında <i>cookies</i> yalnız Proton başlık API'si, geniş ana makine izni ise sayfa koruması ve bağlantı indirme için kullanılmakta olup yayın öncesinde daraltılması planlanmaktadır. Dil desteği Türkçe ve İngilizce ile sınırlıdır; Chrome Web Store/Edge mağaza yayını ve imzalı otomatik güncelleme henüz bulunmamaktadır. Saha testleri üç test hesabı ve 11 şablonla sınırlıdır; bu nedenle bulgular daha geniş kullanıcı grubuna genellenmeden önce genişletilmiş saha doğrulamasına ihtiyaç vardır. Çevrimdışı koşucunun bazı katmanları kapatması nedeniyle raporlanan metrikler dağıtılan sistemin alt sınırıdır."))

S.append(H3("Hata Analizi ve Kalan Riskler"))
S.append(P("Dürüst bir değerlendirme için kalan hata sınıfları ve bunlara yönelik planlar Tablo 12'de verilmiştir. Kalan yanlış pozitiflerin tamamı uyarı bandındadır; karantina bandında yanlış pozitif görülmemektedir."))
S.append(TBL(12, "Kalan hata sınıfları, nedenleri ve planlanan iyileştirmeler.",
    ["Hata sınıfı", "Gözlem", "Neden", "Plan"],
    [
        ["BEC/IBAN benzeri meşru finans mailleri", "34/400 fuzz varyasyonu (%8,5) uyarı; 0 karantina", "Meşru banka hesabı değişikliği dili, kural motorundaki BEC kalıplarıyla örtüşüyor", "Uyarı bandında temkinli bırakma; meşru finans bağlamı için ayrı kalibrasyon"],
        ["Banka değişikliği + ZIP uç örneği", "Tek uç örnekte 81,6 karantina", "BEC kuralı + arşiv eki + yüksek metin olasılığı birlikte tetikleniyor", "Meşru kurumsal finans akışı için bağlam kuralı; ek kanıt ağırlığının yeniden kalibrasyonu"],
        ["Resmî marka güvenlik/banka bildirimleri", "3.5.14 sonrası 59–72 uyarı; önce 85–93 karantina", "Metin modeli resmî güvenlik diline yüksek olasılık veriyor; resmî alan adı URL düzeltmesi karantinayı kaldırdı", "Resmî domain + aynı alan adı bağlamı için metin-tek uyarı eşiğinin genişletilmesi"],
        ["Marka grafiği kapsamı", "Çekirdek aile/relay listesi", "İlişki grafiği başlangıç veri kümesiyle sınırlı", "İmzalı ve sürümlü marka grafiği güncellemesi"],
        ["Toplu tarama etiketi", "10.137 EML, 0 hata; etiket yok", "Arşiv etiketsiz; içinde test/phishing örnekleri de var", "Modern, etiketli meşru iş e-postası dilimiyle ayrı FP ölçümü"],
    ], widths=["20%", "23%", "29%", "28%"], cls="tiny"))

S.append(H3("Yaygın Etki ve Kullanım Senaryoları"))
S.append(P("Olta Avcısı'nın hedef kullanıcıları; banka, kargo, e-Devlet ve kampanya bildirimlerini yoğun alan lise/üniversite öğrencileri, KOBİ çalışanları, gizliliğe duyarlı bireyler ve kurumsal destek masalarıdır. Sistemin yaygın etkisini artıran başlıca özellikler şunlardır: sunucu ve lisans maliyeti yoktur; 9,28 MB tek paket olarak kurulur; çevrimdışı çalışır; e-posta, ek ve analiz sonucu cihazdan çıkmaz. Bu yönüyle KVKK'da veri minimizasyonu ilkesine doğrudan hizmet eder ve okul laboratuvarları, KOBİ destek masaları ile yerel SOME farkındalık çalışmalarında düşük maliyetle kullanılabilir."))
S.append(P("Yayılım için izlenecek yol: (1) okul ve KOBİ ortamlarında 50–100 kullanıcılı pilot; (2) Chrome Web Store/Edge Add-ons üzerinden imzalı paket; (3) imzalı ve isteğe bağlı marka grafiği/istihbarat güncellemesi; (4) kurumsal kullanım için cihazda kalan test kayıtlarından isteğe bağlı SIEM JSON dışa aktarımı. Bu adımlar, sistemin sıfır sunucu ve sıfır telemetri mimarisini bozmadan yaygınlaşmasını sağlar."))

# ÖNERİLER
S.append(H2("Öneriler"))
S.append(P("Benzer çalışmalar yapacak araştırmacılara yönelik öneriler şunlardır: (1) değerlendirme kümelerini zamansal olarak ayırıp doğrulama setini eğitimden kesin olarak izole etmeli; sentetik izleri ana metrikten ayrı raporlamalıdır. (2) Modern Türkçe ve İngilizce meşru iş e-postalarından en az 200 yeni EML'lik bir set oluşturulmalı ve URL modeli yol-zengin korpusla yeniden eğitilmelidir. (3) Eklerde PDF OCR, görüntü tabanlı QR çözümü ve isteğe bağlı dinamik sandbox entegrasyonu araştırılmalı, ancak gizlilik sınırı korunmalıdır. (4) Statik istihbarat listesi yerine imzalı ve kullanıcı onaylı akış güncellemesi tasarlanmalı; liste dışılık asla temizlik kanıtı sayılmamalıdır. (5) Kurumsal kullanım için cihazda kalan test kayıtlarından SIEM JSON dışa aktarımı ve isteğe bağlı yönetici raporu geliştirilmeli; merkezi sunucu gerektirmeyen mimari korunmalıdır. (6) Kullanıcı arayüzü çalışmalarıyla 80 puanlık yönlendirme eşiği ve bildirim metinleri farklı kullanıcı gruplarında değerlendirilmeli; yanlış pozitifin kullanıcı güvenine etkisi ölçülmelidir. (7) Yayın öncesinde izin hijyeni tamamlanmalı, bağımsız güvenlik incelemesi yapılmalı ve mağaza paketi imzalanmalıdır. (8) Chrome dışı tarayıcılar için Firefox portu ve farklı diller için kalibrasyon araştırılmalıdır."))

# KAYNAKLAR (APA 7)
S.append(H2("Kaynaklar"))
refs = [
    "Anadolu Ajansı. (2026, 14 Haziran). <i>Türkiye'de SOME'ler 2025'te 101 binden fazla zararlı bağlantıya “dur” dedi</i>. https://www.aa.com.tr",
    "Anti-Phishing Working Group. (2025). <i>Phishing activity trends reports 2025</i>. https://docs.apwg.org/reports/",
    "AnzouK. (2026). <i>PhishLens</i> [Kaynak kodu]. GitHub. https://github.com/AnzouK/PhishLens",
    "Avira. (2026). <i>Avira Browser Safety</i> (Sürüm 4.3.1.75) [Chrome uzantısı]. Chrome Web Store. https://chromewebstore.google.com/detail/flliilndjeohchalpbbcdekjklbdgfkk",
    "Federal Bureau of Investigation. (2026). <i>2025 internet crime report</i>. Internet Crime Complaint Center. https://www.ic3.gov/AnnualReport/Reports/2025_IC3Report.pdf",
    "keerthiparam. (2026). <i>PhishMate</i> [Kaynak kodu]. GitHub. https://github.com/keerthiparam/PhishMate",
    "KnowBe4. (2025). <i>2025 phishing by industry benchmarking report</i>. https://www.knowbe4.com/resources/reports/2025-phishing-by-industry-benchmarking-report",
    "KnowBe4. (2026). <i>KnowBe4 Phish Alert Button</i> (Sürüm 0.3.50) [Chrome uzantısı]. Chrome Web Store. https://chromewebstore.google.com/detail/hfokdlmjeppdmpbngjpnlnijogcecaop",
    "KoussayDhifi. (2026). <i>GyoMail</i> [Kaynak kodu]. GitHub. https://github.com/KoussayDhifi/GyoMail",
    "Malwarebytes. (2026). <i>Malwarebytes Browser Guard</i> (Sürüm 3.3.12) [Chrome uzantısı]. Chrome Web Store. https://chromewebstore.google.com/detail/ihcjicgdanjaechkgeegckofjjedodee",
    "Microsoft. (2026). <i>Step-by-step threat protection stack in Microsoft Defender for Office 365</i>. Microsoft Learn. https://learn.microsoft.com/en-us/defender-office-365/step-by-step-threat-protection-stack",
    "Netcraft. (2026). <i>Netcraft Extension</i> (Sürüm 2.1.2) [Chrome uzantısı]. Chrome Web Store. https://chromewebstore.google.com/detail/bmejphbfclcpmpohkggcjeibfilpamia",
    "Özmen, Ü., &amp; Odabaş Yıldırım, E. (2026). TF-IDF ve yapısal özelliklere dayalı URL tabanlı kimlik avı tespitinde makine öğrenimi ve ansambl yöntemlerinin karşılaştırmalı analizi. <i>Black Sea Journal of Engineering and Science, 9</i>(4), 1725–1736. https://doi.org/10.34248/bsengineering.1839347",
    "phishdetect. (2022). <i>phishdetect-extension</i> [Kaynak kodu]. GitHub. https://github.com/phishdetect/phishdetect-extension",
    "SamikshaBurte. (2026). <i>PhishSafe</i> [Kaynak kodu]. GitHub. https://github.com/SamikshaBurte/PhishSafe",
    "Sarıca, M. (2025, 27 Haziran). <i>Nasıl oltalanıyoruz?</i> https://hack4career.com/nasil-oltalaniyoruz/",
    "Ulaştırma ve Altyapı Bakanlığı. (2025, 7 Ocak). <i>Yerli yapay zekâ 64 bin oltalama saldırısını engelledi</i> [Basın açıklaması]. https://www.uab.gov.tr",
    "Verizon. (2025). <i>2025 data breach investigations report</i>. https://www.verizon.com/business/resources/reports/2025-dbir-data-breach-investigations-report.pdf",
]
S.append('<ol class="refs">' + "".join(f"<li>{r}</li>" for r in refs) + "</ol>")

# EKLER
S.append('<div class="pagebreak"></div>')
S.append(H2("Ekler"))
S.append(H3("Ek 1. Kanıt Arşivi ve Yeniden Üretim"))
S.append(P("Proje kapsamında üretilen kanıt arşivi şu bileşenlerden oluşmaktadır: 1.050 EML'lik değerlendirme çıktıları; 400 varyasyonluk fuzz sonuçları; 33 canlı teslim kaydı; 11 EML'lik saha korpusu; 19/19 güvenlik test paketi çıktısı; 35/35 adaptör testi çıktısı; 5/5 uçtan uca DOM akış testi çıktısı; ikincil model doğruluk probe'ları; 3.5.14 paket özeti (344 dosya, 9.285.662 bayt, SHA-256 2fe8ba1596c4c55cb407b7e6b2b2381be045ba84e8d96da4fad5ecb944455839). Değerlendirme, metrik, fuzz ve güvenlik testi betikleri proje deposunda birlikte tutulmakta olup tüm sonuçlar bu betiklerle yeniden üretilebilir. Ham veri kümeleri (Nazario, SpamAssassin) açık kaynaklıdır; saha testi yalnızca proje ekibinin kendi üç test hesabında yürütülmüştür."))
S.append(H3("Ek 2. Kısaltmalar"))
S.append(P("AUC: Alıcı İşlem Karakteristiği Altında Kalan Alan; BEC: İş E-postası Uzlaşması; CRX: Chrome Eklenti Paketi; DKIM: DomainKeys Identified Mail; DMARC: Domain-based Message Authentication, Reporting and Conformance; EML: E-posta dosya biçimi; FP: Yanlış Pozitif; FPR: Yanlış Pozitif Oranı; MV3: Manifest V3; PSL: Public Suffix List; SPF: Sender Policy Framework; TF-IDF: Terim Sıklığı–Ters Belge Sıklığı; WASM: WebAssembly; YARA: Kötü amaçlı yazılım desen eşleştirme kural dili."))

doc = f'''<!doctype html>
<html lang="tr"><head><meta charset="utf-8"><title>Olta Avcısı — TÜBİTAK 2204-A Proje Raporu</title>
<style>{CSS}</style></head>
<body>
{"".join(S)}
</body></html>'''
io.open(OUT_HTML, "w", encoding="utf-8", newline="\n").write(doc)
print("HTML yazıldı:", OUT_HTML, len(doc), "bayt")
