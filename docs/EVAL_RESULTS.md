# Deneysel Değerlendirme — Olta Avcısı 3.5.11

Bu belge, oltalama tespit motorunun **etiketli bir korpus** üzerindeki ölçümünü,
ölçüm sırasında bulunan motor hatalarını ve her düzeltmenin ölçülen etkisini kaydeder.
Tüm sayılar `tools/eval/` altındaki betiklerle yeniden üretilebilir.

> **Güncel ölçüm (3.5.11):** §8 (ikincil model), §9 (hız / adaptör / FP fuzz) ve §10 (dil-duyarlı füzyon kalibrasyonu) bakın. §3–§7, 3.5.2 motorunun (tek metin modeli,
> PSL'siz harness) tarihsel kaydıdır; `results_352.jsonl` olarak saklanır. Güncel
> ana koşu `results.jsonl` + `REPORT.md` ve `metrics.json`'dır. 3.5.9'da eklenti
> canlıda PSL + kişi adı stoplist'i + ikincil metin modeli (`mail_aux.json`) ile
> çalıştığı için harness da aynı bileşenleri yükler (parite).

## 1. Korpus

| Track | n | Kaynak | Etiket |
|---|---|---|---|
| `real_phish` | 400 | Nazario phishing corpus (2023, 2024, 2025 mbox) | 1 |
| `real_ham` | 300 | SpamAssassin public corpus (easy_ham + hard_ham) | 0 |
| `synth_realistic` | 150 | OpenPhish feed URL'lerinden üretilmiş "sağlam" EML | 1 (sentetik) |
| `synth_crude` | 100 | phishing.army domainlerinden üretilmiş "dandık" EML | 1 (sentetik) |
| `synth_legit` | 100 | elle yazılmış Türkçe meşru EML | 0 (sentetik) |

- **Ana metrik yalnız `real_phish` + `real_ham` üzerinden raporlanır.**
  Sentetik örnekler ayrı kırılım olarak verilir; ana metriğe karıştırılmaz.
- Zararlı URL'ler hiçbir aşamada **ziyaret edilmedi**; yalnız metin olarak gömüldü.
- EML'ler normalize edilmeden, ham byte olarak motora verildi.
- Üretim: `python tools/eval/fetch_corpus.py` → `python tools/eval/build_corpus.py`
  (sabit seed `20261205`, tekrarlanabilir).

### 1.1 Geliştirme / doğrulama ayrımı

Kural ayarlarının aynı veri üzerinde yapılıp aynı veri üzerinde övülmesini önlemek için
gerçek veri ikiye ayrıldı:

| Küme | Bileşim |
|---|---|
| **Geliştirme** | Nazario 2023 + 2024 (238 phishing), SpamAssassin ham'ının yarısı (143) |
| **Doğrulama** | Nazario 2025 (162 phishing), SpamAssassin ham'ının diğer yarısı (157) |

Bu ayrım zamansaldır: doğrulama kümesindeki phishing 2025'te toplanmıştır, yani
geliştirme kümesinden **sonradır**. Ham tarafında zaman ayrımı yoktur (korpusun tamamı
2002–2003), bu yüzden ham yarısı deterministik olarak (`hash(id) % 2`) bölündü.

## 2. Harness ve ölçülen katmanlar

`node tools/eval/run_eval.js` her EML'i `PGEML.parse` → `PGPipeline.analyzeMail`
zincirinden geçirir; `results.jsonl`'e skor, bant, politika, metin/URL olasılıkları,
yapısal bayraklar, süre ve gerekçeleri yazar. `python tools/eval/metrics.py` bunu
metrik tablolarına çevirir.

**Karar sözleşmesi:** `insufficient` bir karar değildir — "kanıt yetersiz" demektir ve
confusion matrix'e girmez. Bu yüzden 400 gerçek phishing'in 17'si recall tabanından
düşülür (taban 383), 300 ham'ın 6'sı FPR tabanından düşülür (taban 294).

**Önemli kapsam sınırı:** Bu çevrimdışı harness beş kanıt ailesinden yalnız
**metin + URL + kural + başlık** katmanlarını çalıştırır. Şunlar devre dışıdır:

| Katman | Neden devre dışı |
|---|---|
| Yerel istihbarat listesi (`PGIntel`) | Korpusun pozitifleri OpenPhish URL'leri içeriyor; listeyi yüklemek **etiket sızıntısı** olurdu |
| Ek/attachment motoru (YARA, OOXML, arşiv) | Async worker + WASM; ayrı suite'te ölçülüyor (`SECURITY_RESULTS.md`) |
| Kimlik doğrulama (SPF/DKIM/DMARC) | EML içe aktarmada alıcı kanıtı yok; `auth.trusted = false` |
| VMC/BIMI, marka sahipliği | Çevrimdışı, imzalı sertifika kaydı gerektirir |

Yani aşağıdaki sayılar **dağıtılan sistemin alt sınırı**dır, üst sınırı değil.

## 3. Sonuçlar

### 3.1 Ana tablo

| Set | n | Karantina P | Karantina R | F1 | FPR | Uyarı+ R | Uyarı+ FPR | AUC |
|---|---|---|---|---|---|---|---|---|
| **REAL (ana metrik)** | 700 | **1.000** | **0.588** | **0.740** | **0.000** | **0.762** | **0.003** | **0.993** |
| SYNTH-REALISTIC | 250 | 1.000 | 0.867 | 0.929 | 0.000 | 0.993 | 0.000 | 1.000 |
| SYNTH-CRUDE | 200 | 1.000 | 0.410 | 0.582 | 0.000 | 0.600 | 0.000 | 0.976 |
| SYNTH-BİRLEŞİK | 350 | 1.000 | 0.684 | 0.812 | 0.000 | 0.836 | 0.000 | 0.990 |
| TÜMÜ | 1050 | 1.000 | 0.626 | 0.770 | 0.000 | 0.791 | 0.003 | 0.992 |

### 3.2 Bant dağılımı

| Track | n | quarantine | warning | safe | insufficient |
|---|---|---|---|---|---|
| real_phish | 400 | 225 | 67 | 91 | 17 |
| real_ham | 300 | 0 | 1 | 293 | 6 |
| synth_realistic | 150 | 130 | 19 | 1 | 0 |
| synth_crude | 100 | 41 | 19 | 40 | 0 |
| synth_legit | 100 | 0 | 0 | 100 | 0 |

### 3.3 Geliştirme / doğrulama

| Küme | Karantina P | Karantina R | F1 | FPR | Uyarı+ R | Uyarı+ FPR |
|---|---|---|---|---|---|---|
| Geliştirme (2023+2024) | 1.000 | 0.598 | 0.749 | 0.000 | 0.773 | 0.000 |
| Doğrulama (2025) | 1.000 | 0.571 | 0.727 | 0.000 | 0.747 | 0.007 |

İki küme arasındaki fark 2,7 puan; kural seti geliştirme kümesinde seçilip
doğrulama kümesinde sınandığında **anlamlı bir düşüş yok**. Bu, ayarların
2023–2024'e aşırı uyum (overfit) yapmadığının göstergesidir.

### 3.4 %95 güven aralıkları (bootstrap, 800 tekrar)

| Set | Karantina F1 | GA | Karantina R | GA |
|---|---|---|---|---|
| REAL | 0.740 | 0.702–0.779 | 0.588 | 0.542–0.638 |
| SYNTH-REALISTIC | 0.929 | 0.896–0.956 | 0.867 | 0.817–0.917 |
| SYNTH-CRUDE | 0.582 | 0.485–0.680 | 0.410 | 0.322–0.500 |

294 gerçek meşru mesajın 294'ünde karantina yok → **FPR < %1** (rule of three).
Uyarı bandında 1/294 → FPR %0,34 (GA %0–1,3).

### 3.5 Gecikme (Node 22, tek çekirdek, soğuk model yükleme hariç)

| Set | p50 | p95 | p99 | max |
|---|---|---|---|---|
| REAL | 2,4 ms | 9,9 ms | 30,0 ms | 70,1 ms |
| Sentetik (tümü) | 2,3 ms | 3,9 ms | 4,8 ms | 9,0 ms |

Model yükleme 68 ms (url_trees 1,96 MB + mail_linear 6,4 MB).
En yavaş üç vaka, her biri **60 link** içeren bültenlerdir (70,1 / 64,4 / 54,7 ms);
gecikme link sayısıyla doğrusal, tek mailde sabit maliyet yok.

### 3.6 Kaynak kırılımı

| Kaynak | n | Karantina R | Uyarı+ R | Uyarı+ FPR |
|---|---|---|---|---|
| nazario-2023 | 123 | 0.672 | 0.815 | — |
| nazario-2024 | 115 | 0.518 | 0.727 | — |
| nazario-2025 | 162 | 0.571 | 0.747 | — |
| spamassassin-easy | 276 | — | — | 0.000 |
| spamassassin-hard | 24 | — | — | 0.042 (1/24) |
| openphish (sentetik) | 150 | 0.867 | 0.993 | — |
| phishing.army (sentetik) | 100 | 0.410 | 0.600 | — |

Tek uyarı **hard_ham** kümesindedir (1/24) — yani "spam'e benzeyen ama meşru"
posta grubu. Kolay ham kümesinde (276 posta) tek bir uyarı bile yok. Karantina
bandında her iki ham kümesi de tamamen temiz (0/300). Bu, kalan yanlış alarmın
rastgele dağılmadığını, tam da beklenmesi gereken yerde durduğunu gösterir.

## 4. Bulunan motor hataları ve düzeltmeleri

Toplam **beş** hata bulundu. İlk ikisi `3.5.1`'de, son üçü `3.5.2`'de düzeltildi.

### 4.1 `display-name` marka taklidi kimlik kanıtı olmadan uygulanıyordu

`scoring.js` yorumu kuralın öncülünü açıkça yazıyor: *"auth PASS ama görünen ad
başka marka"*. Ancak bant tabanı, alıcı kanıtı **yokken** de uygulanıyordu.
EML içe aktarmada `auth.trusted = false` olduğu için kural her postada ateşledi.

İkinci kök neden: kural iki katmanlı. Elle seçilmiş 56 tüketici markası
(`ziraat`, `akbank`, `ptt`, `trendyol` …) ve 550.958 token'lık TÜRKPATENT/SEC
sicil havuzu. Sicil havuzunda **kişi adları ve genel kelimeler** var
(`owen`, `john`, `guardian`, `fark`, `boingboing`). Sonuç: "Owen Byrne" gibi
sıradan bir görünen ad marka taklidi sayıldı.

Düzeltme:
- `mail_rules.js` eşleşmenin katmanını döndürür: `display_brand_tier = "curated" | "registry"`.
- `scoring.js` bant tabanını yalnız şu koşulda uygular:
  `tier === "curated"` **veya** `headers.trusted === true` (alıcı kanıtı var).
- Sicil katmanı kanıt olarak kalır: `+15` kural deltası ve gerekçe metni üretir,
  tek başına bant yükseltmez.

### 4.2 Birleştirik marka indeksi ilk postada 3,5 s donma yapıyordu

`mail_rules.js` "RollicGames" gibi bitişik markaları yakalamak için 550k token
üzerinde 3 harflik önek indeksi kuruyordu. İndeks tembel (lazy) kurulduğu için
**ilk uygun postada 3.517 ms** bloklama ölçüldü (tarayıcıda UI donması).

Eşleşme kuralı zaten "token, birleştirilmiş adın **başında veya sonunda** olmalı"
şeklindeydi. Bu yüzden indeks gereksizdi: aynı kural, önek ve sonek adaylarını
doğrudan `Set.has` ile denetleyerek ≤ 2n aramayla (n ≈ 40) uygulanıyor.

Ölçüm: `analyzeMail` 3.556 ms → **35,6 ms** (aynı skor, aynı bant).

### 4.3 `has_at_sign` yanlış tanımlıydı — 79 sahte bayrak

`url_features.js` bayrağı `u.includes("@")` ile hesaplıyordu: URL'nin *herhangi*
bir yerindeki `@`. Oysa `@` hilesi yalnız **yetki (authority)** bileşeninde
anlamlıdır (`https://user:pass@host/`); fragment veya query'deki `@` tarayıcıyı
başka host'a götürmez.

Nazario korpusu anonimleştirme sırasında alıcı adresini fragment olarak ekliyor
(`.../index.html#jose@monkey.org`). Sonuç: kaçan 97 tek-bayraklı phishing'in
**79'unda tek bayrak bu yanlış `@` bayrağıydı**, yani bayrak sayısı hem güvenilmez
hem de yarım ağırlık vererek indirgeme hatasını maskeliyordu.

Düzeltme: `scoring.js` içine `authorityAtSign(url)` eklendi, `new URL().username`
üzerinden karar veriyor. **Model özelliği (`f.has_at_sign`) değişmedi** — o hâlâ
38 girdiden biri, dolayısıyla yeniden eğitim gerekmedi; yalnız kanıt listesi doğru
tanımla üretiliyor.

### 4.4 URL ağırlığı sert yarıya indirme yapıyordu

`scoring.js` bir URL'nin model skorunu `Math.min(1, bayrak_sayısı / 2)` ile
çarpıyordu. Sonuç: **tek** yapısal bayraklı 100 puanlık bir URL yarıya iniyor,
üstelik o tek bayrak çoğu zaman 4.3'teki yanlış `@` bayrağıydı.

Ölçüm (4.3 düzeltmesinden sonraki koşu): kaçan 160 gerçek phishing'in
**118'i (%74)** "URL modeli ≥ 80 ama yapısal bayrak < 2" grubundaydı.

Düzeltme: kademeli ağırlık.

| Yapısal bayrak | Ağırlık |
|---|---|
| 0 | 0,50 |
| 1 | 0,85 |
| 2+ | 1,00 |

Ayrıca bayraklar artık **eşit kanıt sayılmıyor**: `STRONG_FLAGS` kümesi
(IP, punycode, şüpheli TLD, marka taklidi, path'te marka, enjeksiyon yolu,
çalıştırılabilir/arşiv, yetki `@`, aşırı tire, içerik-adresli depolama) tek başına
karantina kapısını açabilir; "ücretsiz hosting", "subdomain'de marka",
"giriş/ödeme yolu" gibi zayıf bayraklar açamaz — bunlar meşru blog/SaaS
trafiğinde de görülür.

Ve modelin tek başına karar vermesini engelleyen iki yeni kapı eklendi:

```
urlScore ≥ 95  ve  (güçlü bayrak ≥ 1  veya  metin kanıtı ≥ 0,70)  →  karantina
urlScore ≥ 90  ve  bayrak ≥ 1  ve  metin kanıtı ≥ 0,70            →  karantina
```

`textAdj ≥ 0,70` eşiği uydurulmadı: `scoring.js` içinde `famText` zaten
"metin kanıt ailesi var" tanımı olarak `0,70` kullanıyor. Kapı, motorun kendi
tanımına bağlandı.

### 4.5 İçerik-adresli depolama alanları hiç bayrak üretmiyordu

`url_features.js`'teki `FREE_HOSTING` listesi `github.io`, `vercel.app`,
`pages.dev` gibi platformları kapsıyor ama **`ipfs.io`, `*.ipfs.dweb.link`,
`*.r2.dev`, `arweave.net` yok**. Oysa bunlar kimlik gerektirmeyen, anonim yayın
alanları ve korpusta yoğun kullanılıyor:

| Host | Gerçek phishing |
|---|---|
| `ipfs.io` | 21 |
| `*.r2.dev` | 15 |
| `*.ipfs.dweb.link` | 13 |
| `*.workers.dev` | 4 |
| `vercel.app` / `netlify.app` / `pages.dev` | 6 |
| `firebaseapp.com` | 1 |

Bu 60 URL'nin **hepsi** URL modelinden 100 puan aldı ama **hiçbiri** bayrak
üretmedi, dolayısıyla 4.4'teki indirgeme yüzünden yarı ağırlıkla değerlendirildi.

Düzeltme: `scoring.js` içine `BUCKET_HOSTS` + `isBucketHost()` eklendi ve
`"içerik-adresli depolama"` güçlü bayrak olarak tanımlandı. Yine **model girdisi
değil**, yalnız kanıt alanı — yeniden eğitim gerekmez.

Yan etki kontrolü: gerçek ham'da 0, sentetik meşru'da 0 isabet. Meşru bir IPFS
linki (`ipfs.io/ipfs/QmYwAP.../readme`) URL modelinden 10,5 aldığı için
`urlScore ≥ 95` kapısını açmıyor — karantinaya düşmüyor.

### 4.6 Düzeltmelerin ölçülen etkisi

| Metrik | 3.5.0 (düzeltme öncesi) | 3.5.1 | 3.5.2 |
|---|---|---|---|
| Gerçek ham → `warning` | 176/300 (%58,7) | 1/300 (%0,3) | **1/300 (%0,3)** |
| Gerçek ham → `quarantine` | 0/300 | 0/300 | 0/300 |
| Sentetik meşru → `warning` | 38/100 | 0/100 | **0/100** |
| Gerçek phishing → `quarantine` | %29,5 | %30,3 | **%58,8** |
| Gerçek phishing → `warning+` | %93,3 | %63,2 | **%76,2** |
| Karantina F1 | 0,455 | 0,465 | **0,740** |
| Karantina FPR | 0,000 | 0,000 | **0,000** |
| REAL AUC | 0,780 | 0,991 | **0,993** |
| En yavaş tek posta | 5.574 ms | 39,4 ms | 70,1 ms (60 linkli bülten) |

Bant dağılımının evrimi (gerçek phishing / gerçek ham):

| Aşama | phish: quar · warn · safe · insuf | ham: quar · warn · safe · insuf |
|---|---|---|
| 3.5.0 | 115 · 249 · 26 · 10 | 0 · 176 · 121 · 3 |
| 3.5.1 | 115 · 125 · 140 · 20 | 0 · 1 · 293 · 6 |
| 3.5.2 | **225 · 67 · 91 · 17** | **0 · 1 · 293 · 6** |

Okunuşu: 3.5.1 meşru postaları kurtardı ama karantina recall'ını yerinde bıraktı
(115 sabit). 3.5.2 karantina sayısını **ikiye katladı** (115 → 225) ve bunu
meşru tarafta **tek bir ek uyarı bile üretmeden** yaptı.

### 4.7 Regresyon

- `node tools/run_security_tests.mjs` → **17/17 suite PASS** (her düzeltmeden sonra).
- `security_scoring_test.js`'e eklenen yedi iddia (beş başlık):
  1. Fragment'taki `@` yapısal kanıt değildir; yetki bileşenindeki `@` kanıttır.
  2. `r2.dev` içerik-adresli depolama sayılır; sıradan URL hiç bayrak üretmez.
  3. URL modeli 100 olsa bile **tek başına** karantina üretmez.
  4. Aynı skor + bağımsız güçlü bayrak → karantina, skor ≥ 80.
  5. Sicil katmanı tek başına bant yükseltemez; güvenilir başlıkla uyarı tabanı korunur.

### 4.8 Senaryo probu

`node tools/eval/scenario_probe.js` 16 gerçek dünya URL'sini ölçer. Amaç, yeni
kapıların yaygın meşru desenleri yakalamadığını görmek:

| Senaryo | URL skoru | Beklenen | Sonuç |
|---|---|---|---|
| `akbank.com` resmî sayfa | 10,5 | meşru | ✓ |
| `akbank-23.com/giris` | 75,0 | phish | ✓ |
| `akbank-destek.vercel.app/hesap` | 100,0 | phish | ✓ |
| `ipfs.io/ipfs/QmX1Z…` (phishing) | 87,4 | phish | ✓ |
| `ipfs.io/ipfs/QmYwAP…` (meşru) | 10,5 | meşru | ✓ |
| `pub-260222….r2.dev/index.html` | 100,0 | phish | ✓ |
| `pub-abc123.r2.dev/assets/app.css` | 61,1 | meşru | ✓ |
| `trendyol.com/siparislerim` | 7,6 | meşru | ✓ |
| `185.62.190.44/admin/login.php` | 100,0 | phish | ✓ |
| `random-site.com/akbank/login` | 100,0 | phish | ✓ |
| `mail.google.com/mail/u/0/#inbox` | 5,7 | meşru | ✓ |
| `tubitak.gov.tr/tr/duyuru/2204-a` | 53,6 | meşru | ✓ |

İki "sapma" ölçüm hatasıydı, motor hatası değil: `docs.google.com` üzerinde
barındırılan phishing URL katmanında meşru Google Docs'tan **ayırt edilemez**
(19,1 / 19,1) — bu vakayı metin ve kural katmanı yakalar, URL katmanı yakalayamaz;
ve `xn--akbank-9zb.com` geçersiz punycode olduğu için tarayıcıda da çözülmez
(`invalid URL` doğru davranış).

## 5. Kalan zayıflık: gerçek phishing recall'ı

Karantinaya girmeyen 108 gerçek phishing'in dökümü:

| Neden | n | Pay |
|---|---|---|
| URL modeli ≥ 90 ama **hiç** yapısal bayrak yok | 63 | %58 |
| URL modeli < 90 ve bayrak yok | 40 | %37 |
| Bayrak var ama kapıyı açmıyor | 5 | %5 |
| Hiç link yok | 16 | %15 |
| `insufficient` (gövde okunamadı) | 17 | %16 |

(Satırlar örtüşür; bir vaka birden çok nedene girebilir.)

**Kalan darboğaz artık URL ağırlığı değil, kanıt yokluğu.** 63 vakanın tamamı
"model 90+ diyor, ama URL'de punycode/IP/marka/şüpheli TLD/kısaltıcı gibi hiçbir
yapısal iz yok ve metin modeli de ikna olmamış" durumunda. Örnekler:
`ldubsinvesting.com/more/baby/7nwdup`, `excellentorganicshop.com/cgibin/`,
`jon-team.afleq.com`. Bunlar gerçekten oltalama, ama motorun elinde iki bağımsız
kanıt ailesi yok — yalnız tek bir modelin "100" demesi var.

Bu noktada üç seçenek var ve üçü de bilinçli olarak **uygulanmadı**:

1. **Model skoruna tek başına güvenmek.** `urlScore ≥ 95` tek başına karantina
   yapılsaydı recall %74,0 olurdu — ama FPR **%11,0** (33/300). 2002 ham
   korpusunda 33 meşru mail 95+ puan alıyor (hepsi `http://`, URL modeli şemasız
   eski linkleri şişiriyor). "İki bağımsız kanıt ailesi" kuralı bu üründeki tek
   ciddi güvenlik iddiası; onu tek modelin lehine bozmak yanlış olurdu.
2. **"Popüler listede değil" sinyalini kanıt saymak.** 10.036 domainlik liste
   dışında olmak, ölçümde +31 TP / +1 FP veriyordu. Ama "bir listede yok" bir
   kanıt değil, bilgi eksikliğidir; listeyi büyütmek sinyali sessizce öldürür.
   Üstelik liste dışı olmak meşru küçük işletme postalarını da kapsar.
3. **Aynı test setinde eşik ayarlamak.** Yeni kapılar geliştirme kümesinde
   seçildi, doğrulama kümesinde sınandı (§3.3). Bu disiplin korundu.

Sentetik "dandık" kademede tablo farklı: kaçan 40 örneğin **tamamı tek linkli**
ve **tamamında metin olasılığı < 0,70** (çoğunda `textAdj ≈ 0,23`). Bu metinler
bilerek kısa, ASCII ve büyük harfli yazıldı — modelin eğitim dağılımının dışında.
Bu bir motor hatası değil, **sentetik verinin dağılım dışı olması**; gerçek
phishing'de karşılığı yok.

## 6. Sınırlılıklar

1. **Eğitim/test ayrımı yok.** Model dosyaları dağıtım paketinde, eğitim verisi ve
   betiği depoda değil. Test setinin eğitim verisiyle çakışmadığı **kanıtlanamaz**;
   yalnızca korpusun modellerden sonra toplandığı (2023–2025 mbox) söylenebilir.
2. **Korpus yaşı.** SpamAssassin negatifleri 2002–2003, Nazario 2023–2025.
   Negatiflerin çoğu İngilizce e-posta listesi trafiği; Türkçe kurumsal meşru
   posta temsili zayıf. `synth_legit` bunu kısmen kapatıyor ama o da elle yazıldı.
3. **Ham korpus `http://` ağırlıklı.** 2002 tarihli linkler URL modelinden şişik
   puan alıyor. Bu, FPR'ı olduğundan **kötü** gösteriyor (güvenli taraf), ama
   aynı etki karantina marjını da daraltıyor: en yüksek ham skoru 61,2, eşik 65 —
   yalnız 3,8 puan. Modern HTTPS trafiğinde bu marj daha geniş olmalı; bu
   ölçümle kanıtlanamaz.
4. **Sentetik pozitifler ana metriğe girmiyor.** OpenPhish URL'leri modelin
   eğitiminde geçmiş olabilir; bu yüzden %86,7 karantina recall'ı iyimser bir
   üst sınırdır.
5. **Üç kanıt ailesi çevrimdışı.** İstihbarat, ek ve kimlik doğrulama katmanları
   bu harness'te yok (§2). Sahada recall daha yüksek olmalı; bu ölçüm bunu göstermez.
6. **USOM feed'i erişilemedi.** `usom.gov.tr/url-list.txt` artık düz metin değil,
   Swagger UI HTML'i döndürüyor; alternatif endpoint bulunamadı. Bu yüzden USOM
   kaynaklı sentetik kademe üretilemedi.
7. **Tek geçiş.** Hiperparametre araması yok; 65/80 bantları ürün kararı olarak sabit.
8. **`has_at_sign` model girdisi hâlâ yanlış tanımlı.** Kanıt listesi düzeltildi
   (4.3) ama `url_features.js`'teki özellik `u.includes("@")` olarak duruyor,
   çünkü modelin 38 girdisinden biri ve tanımını değiştirmek **yeniden eğitim**
   gerektirir. Model bu özelliği fazla ateşliyor; etkisi ölçülmedi.

## 7. Yeniden üretim

```powershell
cd tools/eval
python fetch_corpus.py           # kamuya açık feed'ler + mbox arşivleri (~60 MB, _raw/)
python build_corpus.py           # 1050 EML + manifest.jsonl (seed 20261205)
node run_eval.js --out results.jsonl
python metrics.py                # REPORT.md + metrics.json
python final.py                  # geliştirme/doğrulama ayrımı
python causes.py                 # nedensel kırılım
python rest.py                   # kalan kaçışların dökümü
node scenario_probe.js           # 16 gerçek dünya senaryosu
```

`_raw/` ve `corpus/` türetilmiş veridir; depoya girmesi gerekmez.
Karşılaştırma için saklanan koşular: `results_before.jsonl` (3.5.0),
`results_fix1.jsonl` (3.5.1), `results.jsonl` (3.5.2).

## 8. 3.5.9 — ikincil metin modeli ve parite düzeltmeleri (güncel ölçüm)

### 8.1 Ne değişti

| Değişiklik | Dosya | Etki |
|---|---|---|
| İkincil metin modeli (`mail_aux.json`, 0.85 MB): TF-IDF word 1-2 + char_wb 3-5 → L2 lojistik regresyon; eğitim yalnız **geliştirme** kümesi (Nazario 2023-2024: 238 phish + SpamAssassin ham dev yarısı 149) + 44 genel meşru şablon (ağırlık 0.5). Doğrulama kümesi (Nazario 2025: 162 phish + ham val yarısı 151) ve sentetik track'ler eğitime girmedi. | `training/train_mail_aux.py`, `extension/models/mail_aux.json`, `lib/inference.js` | `text_prob = max(birincil, ikincil)`; birincil Türkçe/model korunur, klasik İngilizce phishing metni yakalanır. Doğrulama qR 0.556 → **0.697**, uyarı+ R 0.758 → **0.890**, metin AUC 0.981 → **0.993**, FPR 0.000 sabit. |
| Eval harness paritesi | `tools/eval/run_eval.js` | Canlı `background.js` gibi PSL, `tr_person_names.json`, işlev kelimeleri yüklenir; paketli aux modeli varsayılan (`--noaux` eski yol). |
| Deterministik ham ayrımı | `tools/eval/final.py` ve diğer eval betikleri | `hash(id)` (Python'da süreç başına rastgele) yerine md5 tabanlı ayrım; geliştirme/doğrulama tekrar üretilebilir. |
| `splitHost` PSL-dışı TLD düzeltmesi | `lib/url_features.js` | `.example` gibi PSL'de olmayan TLD'lerde domain son etiket (`example`) değil bir önceki etiket; marka taklidi özellikleri doğru hesaplanır. |
| Kişi adı joined stoplist'i | `lib/mail_rules.js` | `Mehmet Kaya` → `mehmetkaya`, `Selin Arslan` → `selinarslan` registry-tier marka eşleşmesi yapmaz; tüm token'lar kişi adı/işlev kelimesiyse registry katmanı atlanır. |

Eşikler, ağırlıklar ve karantina kapıları değişmedi (motor 3.5.2 ile aynı).

### 8.2 Doğrulama kümesi (temiz ölçüm: 2025 + ham yarısı)

Ham ayrımı md5 ile deterministik; `final.py results.jsonl` (karar verilen satırlar):

| Küme | n | Karantina P | Karantina R | F1 | FPR | Uyarı+ R | Uyarı+ FPR |
|---|---|---|---|---|---|---|---|
| Geliştirme (2023+2024, ham yarısı) | 376 | 1.000 | **0.745** | 0.854 | 0.000 | **0.939** | 0.000 |
| Doğrulama (2025, ham yarısı) | 304 | 1.000 | **0.697** | 0.821 | 0.000 | **0.890** | 0.007 |
| REAL (tümü) | 680 | 1.000 | 0.725 | 0.841 | 0.000 | 0.920 | 0.003 |

Not: Tüm-REAL satırı geliştirme kümesini de içerir; ikincil model geliştirme kümesinde eğitildiği için **yanlı (iyimser)** satırdır. Temiz tahmin doğrulama satırıdır.

Aynı deterministik ayrımla karşılaştırma:

| Aşama | Doğrulama qR | Doğrulama uyarı+ R | Doğrulama FPR | Doğrulama metin AUC |
|---|---|---|---|---|
| 3.5.2 yayın koşusu (`results_352.jsonl`, PSL'siz harness) | 0.571 | 0.747 | 0.000 | 0.981 |
| 3.5.8 parite (`results_parity.jsonl`: PSL + kişi adı, aux yok) | 0.556 | 0.758 | 0.000 | 0.981 |
| **3.5.9 (`results.jsonl`: + aux)** | **0.697** | **0.890** | **0.000** | **0.993** |

### 8.3 Tüm korpus (bilgi amaçlı; yanlı satır)

| Set | n | Karantina P | Karantina R | F1 | FPR | Uyarı+ R | Uyarı+ FPR | AUC |
|---|---|---|---|---|---|---|---|---|
| **REAL (tümü, yanlı)** | 700 | **1.000** | **0.725** | **0.841** | **0.000** | **0.920** | **0.003** | **0.995** |
| SYNTH-REALISTIC | 250 | 1.000 | 0.847 | 0.917 | 0.000 | 0.993 | 0.000 | 1.000 |
| SYNTH-CRUDE | 200 | 1.000 | 0.410 | 0.582 | 0.000 | 0.600 | 0.000 | 0.970 |
| SYNTH-BİRLEŞİK | 350 | 1.000 | 0.672 | 0.804 | 0.000 | 0.836 | 0.000 | 0.988 |
| TÜMÜ | 1050 | 1.000 | 0.704 | 0.827 | 0.000 | 0.887 | 0.003 | 0.985 |

Bant dağılımı (gerçek): phishing 400 → quarantine 280, warning 75, safe 31, insufficient 14; ham 300 → quarantine 0, warning 1, safe 293, insufficient 6. Sentetik meşru 100/100 safe (aux, meşru güvenlik uyarısı/bülten şablonlarını 0 FP ile geçti).

Kaynak bazında (tüm REAL, yanlı satır): nazario-2023 qR 0.833 / uyarı+ 0.958; nazario-2024 0.649 / 0.919; nazario-2025 0.697 / 0.890; SA-easy uyarı+ FPR 0.000; SA-hard 0.042 (1/24).

### 8.4 Gecikme (Node 22, tek çekirdek, aux dahil)

| Set | p50 | p95 | p99 | max |
|---|---|---|---|---|
| REAL | 1.55 ms | 5.57 ms | 14.06 ms | 24.4 ms |
| Sentetik (tümü) | 0.76–0.79 ms | 1.2 ms | 1.7 ms | 2.0 ms |

İzole ölçüm: birincil model 0.60 ms, ikincil model 0.35 ms, birleşik 1.01 ms (~1900 karakter); 600 karakterde birleşik 0.31 ms; URL modeli 0.012 ms/URL; `analyzeUrl` toplam 0.24 ms. İki metin modeli + URL modeli toplamı tipik bir postada **~1–2 ms**; en yavaş posta 24 ms (çok linkli bülten).

### 8.5 URL modeli yeniden eğitim denemesi (PSL paritesi)

Eğitim çıkarıcısı artık canlı gibi PSL yükler (`training/extract_features.cjs`); `features_psl.jsonl` ile 600 ağaçlık yeniden eğitim yapıldı (`training/models/url_trees_psl.json`, 71 ağaç, erken durdurma). Sonuç:

| Değerlendirme | Üretim `url_trees.json` | Yeniden eğitim (PSL parite) |
|---|---|---|
| URL probu, 2025 probe (PSL özellikleri; 1227 phish / 1133 ham) | 0.825 | **0.906** |
| E-posta düzeyi URL AUC, gerçek 700 (PSL özellikleri) | **0.824** | 0.769 |
| Uçtan uca karantina recall (gerçek 700) | **0.725 (aux ile)** | 0.467 (`results_pslmodel.jsonl`, aux'suz) |

Probe'da daha iyi görünse de gerçek e-posta korpusunda (path-zengin phishing linkleri + eski `http://` ham linkleri karışımı) üretim modelinin gerisinde kaldı → **üretim URL modeli korundu**. Bu, §6'daki "eğitim verisi yok" sınırlılığını doğruluyor. Model eğitim verisi olmadan URL modelini iyileştirmek yerine `scoring.js` kanıt katmanları (güçlü/zayıf bayraklar, kapılar) ve metin modeli güçlendirildi.

### 8.6 Yeniden üretim (3.5.9)

```powershell
cd tools/eval
node run_eval.js --out results.jsonl     # aux + PSL + kişi adı (canlı parite)
python metrics.py                        # REPORT.md + metrics.json
python final.py results.jsonl            # geliştirme/doğrulama (md5 ayrımı)
node run_eval.js --noaux --out results_noaux.jsonl   # aux'suz karşılaştırma

cd ../../training
node dump_mail_texts.cjs                 # korpus metinleri (PGEML.parse paritesi)
python train_mail_aux.py                 # mail_aux.json (val raporu + model)
```

`tools/aux_model_test.js` suite'e eklendi (18/18). Limitasyon: ikincil model yalnız İngilizce ağırlıklı geliştirme verisiyle eğitildi; Türkçe/BEC yakalamayı birincil model taşır, ikincil model `max()` ile yalnız yükseltir.


## 9. 3.5.10 — hız, adaptör ve FP fuzz düzeltmeleri (güncel)

### 9.1 1–2 saniyelik analiz gecikmesinin kök nedeni ve düzeltme

Canlı webmail raporunda analiz 1–2 s sürüyordu. Ölçüm (Node 22, `ensureLocal` adımları):

| Adım | Önce | Sonra |
|---|---|---|
| `PGMailRules.setBrandTokens` (550.958 token üzerinde Shannon entropy + regex filtresi) | **2.625 ms** | **0 ms** (lazy; varsayılan kapalı TMview katmanı ilk kullanımda kurar) |
| `PGInference.fromJSON` (b64 decode + harita) | 67 ms | 66 ms |
| `JSON.parse brand_tokens.json` (9,5 MB) | 52 ms | 52 ms |
| Dosya okuma + diğer parse'lar | ~80 ms | ~70 ms |
| **Toplam soğuk init** (`ensureLocal`) | **~2.882 ms** | **~234 ms** |

`ensureLocal()` her service worker uyanışında ilk analizden önce çalışıyor; `setBrandTokens` 550k token'da entropy hesaplıyordu (Set yalnız `brandCandidates` üyelik testi için gerekli). Ek düzeltmeler:

- **Kalıcı storage cache kaldırıldı:** `chrome.storage.local`'daki 300 kayıtlık `cache` her analizde okunup yazılıyordu (MB'lara çıkabiliyordu). Yerine bellek içi `MEM_CACHE` (120 kayıt, 10 dk TTL, `structuredClone`). Eski `cache` anahtarı onInstalled/onStartup'ta temizlenir.
- **settings tek okuma:** ANALYZE_MAIL handler'ı 3 ayrı `storage.local.get("settings")` yapıyordu → 1.
- **Debounce üst sınırı:** sürekli DOM mutasyonu (yüklenen ekler/uzantı düğümleri) 200 ms debounce'u sürekli sıfırlıyor, banner 2,5 sn'lik interval yoklamasına kalıyordu → ilk mutasyondan en geç 600 ms sonra analiz (40 ms bekleme).
- **Service worker sıcak tutma:** content.js `pointerdown`/`keydown`/`focus`/`visibilitychange` olaylarında 15 sn throttle ile `WARMUP` gönderir; MV3 SW boşta uyurken mail açılışında soğuk uyanma olmaz.

Sonuç: soğuk ilk analiz ~3 s → **~0,25 s (Node ölçümü)**; sıcak analiz motorda **~1–5 ms** (metin 2 model + URL + kural). Tarayıcıda ek DOM okuma / storage turları ile tipik toplam ~10–50 ms beklenir.

### 9.2 Canlı FP pilotundan gelen adaptör kusurları

| Kusur | Dosya | Düzeltme |
|---|---|---|
| Proton görünen adı: `"Sıfır erişim şifrelemesi ile kaydedildi Powerlife <info@...>"` — arayüz rozeti ada karışıyordu | `lib/adapters.js` (`cleanSenderName`) | Proton/şifreleme rozet ifadeleri (`Sıfır erişim şifrelemesi ile kaydedildi`, `Zero-access encryption`, …) görünen addan temizlenir |
| Outlook generic: `from = "Kime:Siz <kullanici@outlook.com>"` — alıcı ("Kime: Siz") alanı gönderen sanılıyordu | `lib/adapters.js` (`isRecipientField` + `resolveSender`/fallback) | `Kime:`/`To:`/`Alıcı:` ile başlayan alanlar gönderen havuzundan ve metin taramasından çıkarılır; alıcı adresi tek e-posta olsa bile `from`'a girmez |
| Proton faz-2 (header'lı yeniden analiz) payload'ı `attachments`/`native_warning` alanlarını düşürüyordu → ek kanıtıyla karantinaya giren mail faz-2'de güvenli görünebiliyordu | `content.js` | Faz-2 payload'ı faz-1'in ek/uyarı alanlarını korur |

Adapter testi 21 → **24** vaka.

### 9.3 FP fuzz (`tools/fp_fuzz.js`)

26 meşru gerçek-dünya senaryosu (TR+EN: şirket IBAN/ödeme talebi, fatura, sipariş, banka hareketi, OTP, e-Devlet, TÜBİTAK, kargo, toplantı, veli toplantısı, banka hesabı değişikliği, güvenlik uyarısı, bülten, ekstre…) × 16 dil-tutarlı mutasyon (acil, IBAN/hesap, ödeme talimatı, ekte, Drive linki, dosya linki, uzun imza, fiyat tablosu, resmî dil, alıntı, büyük harf başlık, USD fiyat, başvuru no…) = **400 varyasyon**.

**3.5.9 sonucu: 64/400 (%16,0) FP — 62 uyarı + 2 karantina.** Bulgular:

1. **Metin-tek uyarısı 0,85 eşiği:** 64 FP'nin 62'sinde `text_adjusted >= 0.85`; birincil metin modeli meşru iş metinlerinde (İngilizce fatura/sipariş/ekstre, Türkçe IBAN/ödeme) 0,82–0,99 veriyor; ikincil model aynı maillere 0,14–0,29 diyor. `max()` birleşimi birincil modelin bu eğilimini taşıyor.
2. **BEC karantina kapısı:** `famText && famRule && urlScore >= 50` kapısı, meşru IBAN/ödeme maili + Google Drive linki (URL modeli 72,5 puan, **0 bayrak**) kombinasyonunda karantina üretiyordu (2 vaka).
3. **Negatif kural bastırması:** DOM modunda `hdrOk` (güvenilir alıcı başlığı) olmadığı için `ruleDelta <= -15` (OTP/şifre sıfırlama/bülten) metin-tek uyarısını bastırmıyordu (4 vaka). Ancak bu koşulun `hdrOk`'suz gevşetilmesi `security_scoring_test.js`'teki güvenlik değişmezini kırdı (*untested auth pass + saldırganın eklediği negatif kural phishing'i safe yapmamalı*) → **geri alındı**; güvenlik kuralı korunur.

**Kabul edilen skor değişiklikleri (yalnız 2):**

| Değişiklik | Eski | Yeni |
|---|---|---|
| Metin-tek uyarı eşiği (`scoring.js`) | `textAdj >= 0.85` | `textAdj >= 0.90` |
| BEC karantina kapısı (`scoring.js`) | `famText && famRule && urlScore >= 50` | `famText && famRule && (urlScore >= 90 \|\| bestFlags.length >= 1)` |

**Etki:**

- Fuzz: **64 → 56 FP (%16,0 → %14,0)**, karantina FP **2 → 0**; kalan 56 FP'nin tamamı uyarı bandında (27 "tek güçlü sinyal", 28 "sınırlı kanıt", 1 kısa metin). Kalanların çoğu BEC dili taşıyan meşru "banka hesabı değişikliği" bildirimleri ve IBAN/aciliyet eklenmiş işlemsel mailler — uyarı bandı ödeme-değişikliği postalarında bilinçli temkin olarak kabul edildi.
- Eval (3.5.10 `results.jsonl`): REAL tümü qR 0.725 → **0.707** (karantinadan uyarıya düşen 7 phish bayraklı kalır; safe'e kaçan yok), wR 0.920 → **0.909**; val qR 0.697 → **0.684**, val wR 0,890 (aynı), FPR 0,000 (val uyarı FPR 0,007 aynı); AUC 0,995. Geliştirme qR 0,723 / wR 0,922; doğrulama qR 0,684 / wR 0,890.
- Karantina FP riskini (oto-Spam'e taşıma) kapatmak için karantina recall'dan ~1,8 puan (tümü) / 1,3 puan (val) verildi; bu 7 phish uyarı bandında kalmaya devam ediyor.

### 9.4 Yeniden üretim (3.5.10)

```powershell
node tools/fp_fuzz.js           # 400 varyasyon -> test-results/fp_fuzz_results.json
node tools/adapter_test.js       # 24 vaka
node tools/run_security_tests.mjs  # 18/18 suite
cd tools/eval; node run_eval.js --out results.jsonl; python metrics.py; python final.py results.jsonl
```

Sonraki model adımı (öneri): birincil metin modelinin İngilizce meşru iş metinlerindeki yüksek skorları için dil-duyarlı füzyon veya ikincil modeli genişletme; bu, eşik ayarından daha etkili olur.


## 10. 3.5.11 — dil-duyarlı füzyon (İngilizce metin modeli kalibrasyonu)

### 10.1 Sorun

§9.3 fuzz bulgusunun kökü: birincil metin modeli (`mail_linear`) meşru İngilizce iş metinlerini (fatura, sipariş, ekstre, bülten) 0.82–0.99 skorluyor; ikincil model (`mail_aux`, meşru şablonlarla eğitimli) aynı metinlere 0.14–0.39 veriyor. `text_prob = max(birincil, ikincil)` birleşimi birincil modelin bu yanılgısını taşıyordu; 3.5.10 fuzz'ındaki 56 FP'nin 50'sinde `aux < 0.5`, 63'ünde `base >= 0.85` idi.

### 10.2 Çözüm: dil-duyarlı füzyon (`lib/inference.js`)

`looksTurkish(text)` — Türkçe tespiti üç sinyalle yapılır:
1. Türkçeye özgü harfler (ç, ğ, ı, İ, ş) ≥ 2 (Almanca ä/ö/ü/ß ile karışmaması için ö/ü ayrı sayılır),
2. ö/ü ≥ 3 ve ä/ß yok,
3. Aksansız (ASCII) Türkçe için 32 kök grubundan (hesap, sifre, dogrula, musteri, odeme, siparis, fatura, kargo, banka, icin, tikla, …) ≥ 3 farklı grup.

Füzyon sözleşmesi (`mailProbability`):

| Metin | Kural |
|---|---|
| Türkçe | `max(birincil, ikincil)` — birincil model taşır (ASCII Türkçe phish dahil) |
| İngilizce / diğer, `aux < 0.45` | **`aux`** — birincil modelin yüksek skoru bastırılır (veto) |
| İngilizce / diğer, `aux >= 0.45` | `max(birincil, ikincil)` — ikincil zaten makul güven veriyor |

`mailProbabilityBase` / `mailProbabilityAux` debug fonksiyonları ve `PGInference.looksTurkish` dışa açıktır; ilk 6 probe `tools/aux_model_test.js` içinde sabit beklenen değerlerle doğrulanır (EN phish 0.8049, EN meşru güvenlik uyarısı 0.1273, TR meşru 0.3051, EN meşru fatura 0.1441, ASCII TR phish 0.9703).

### 10.3 Ölçüm

Metin çifti düzeyi (gerçek 700; TR tespiti `looksTurkish`):

| Küme | Ölçüt | Önce (max) | Sonra (füzyon) |
|---|---|---|---|
| Doğrulama (n=313) | AUC | 0.9933 | 0.9928 |
| | phish ≥ 0.70 | 151/162 | 150/162 |
| | phish ≥ 0.85 | 106/162 | **106/162** |
| | ham ≥ 0.50 / ≥ 0.70 | 5 / 2 | **4 / 2** |
| Fuzz 400 meşru varyasyon | text_prob ≥ 0.70 | 119 | **63** |
| | text_prob ≥ 0.85 | 79 | **44** |

Uçtan uca:

| Ölçüt | 3.5.10 | 3.5.11 |
|---|---|---|
| Eval REAL tümü — karantina recall | 0.707 | **0.707** |
| Eval REAL tümü — uyarı+ recall / FPR | 0.909 / 0.000 | **0.909 / 0.000** |
| Doğrulama — karantina recall / uyarı+ recall | 0.684 / 0.890 | **0.684 / 0.890** |
| Eval AUC | 0.995 | **0.995** |
| **Fuzz FP (400 meşru varyasyon)** | 56 (%14,0) | **34 (%8,5)** |
| Fuzz karantina FP | 0 | **0** |

Eval metrikleri birebir aynı kaldı (kayıp yok); fuzz FP %14 → %8,5. Kalan 34 FP'nin tamamı uyarı bandında: 13 `tr-iban-degisim` (meşru banka hesabı değişikliği bildirimi), 13 `en-legit-bank-change` (meşru banka/remittance bilgisi güncelleme, aux 0.77), 5 `tr-iban-odeme` (aciliyet/fiyat listesi eklenmiş), 3 `tr-sifre-sifirlama` (uzun ekli şifre sıfırlama; DOM'da güvenilir başlık yok). Bunlar ödeme/hesap değişikliği dili taşıyan meşru mailler; **uyarı bandında bırakmak bilinçli temkin** (karantina/oto-Spam yok).

### 10.4 Denenip reddedilen: ikincil modeli daha çok meşru şablonla yeniden eğitmek

9 EN + 4 TR meşru iş şablonu daha eklenip aux yeniden eğitildi (ağırlık 0.5/0.3/0.15): aux doğrulama `pos>=.7` 127 → 112–118'e düştü, uçtan uca doğrulama karantina recall 0.684 → 0.675; fuzz FP sayısı değişmedi (34). Bu yüzden orijinal aux modeli korundu; kalibrasyon füzyon katmanında yapıldı.

### 10.5 Yeniden üretim (3.5.11)

```powershell
node tools/aux_model_test.js      # füzyon sözleşmesi + parite + stoplist + splitHost
node tools/fp_fuzz.js             # 400 varyasyon -> 34 uyarı, 0 karantina
node tools/run_security_tests.mjs # 18/18 suite
cd tools/eval; node run_eval.js --out results.jsonl; python metrics.py; python final.py results.jsonl
```
