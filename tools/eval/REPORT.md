# Olta Avcısı — Deneysel Değerlendirme

**Korpus:** 1050 EML (650 pozitif / 400 negatif) · **Model:** mail_linear + mail_aux (maks birleşim) + url_trees (LightGBM) · **Karar:** ürün bantları (safe / warning / quarantine / insufficient)

## 1. Ana tablo

| Set | n | Karantina P | Karantina R | F1 | FPR | Uyarı+ R | Uyarı+ FPR | AUC |
|---|---|---|---|---|---|---|---|---|
| REAL (ana metrik) | 700 | 1.000 | 0.707 | 0.829 | 0.000 | 0.909 | 0.003 | 0.995 |
| SYNTH-REALISTIC | 250 | 1.000 | 0.847 | 0.917 | 0.000 | 0.987 | 0.000 | 1.000 |
| SYNTH-CRUDE | 200 | 1.000 | 0.410 | 0.582 | 0.000 | 0.600 | 0.000 | 0.980 |
| SYNTH-BIRLESIK | 350 | 1.000 | 0.672 | 0.804 | 0.000 | 0.832 | 0.000 | 0.992 |
| TUMU | 1050 | 1.000 | 0.693 | 0.819 | 0.000 | 0.879 | 0.003 | 0.986 |

## 2. Bant dağılımı

| Track | n | quarantine | warning | safe | insufficient |
|---|---|---|---|---|---|
| real_phish | 400 | 273 | 78 | 35 | 14 |
| real_ham | 300 | 0 | 1 | 293 | 6 |
| synth_realistic | 150 | 127 | 21 | 2 | 0 |
| synth_crude | 100 | 41 | 19 | 40 | 0 |
| synth_legit | 100 | 0 | 0 | 100 | 0 |

## 3. Kaynak bazında (gerçek veri)

| Kaynak | n | poz | Karantina R | Uyarı+ R | Uyarı+ FPR |
|---|---|---|---|---|---|
| handmade-tr | 100 | 0 | 0.000 | 0.000 | 0.000 |
| nazario-2023 | 123 | 123 | 0.808 | 0.950 | 0.000 |
| nazario-2024 | 115 | 115 | 0.631 | 0.892 | 0.000 |
| nazario-2025 | 162 | 162 | 0.684 | 0.890 | 0.000 |
| openphish | 150 | 150 | 0.847 | 0.987 | 0.000 |
| phishing.army | 100 | 100 | 0.410 | 0.600 | 0.000 |
| spamassassin-easy | 276 | 0 | 0.000 | 0.000 | 0.000 |
| spamassassin-hard | 24 | 0 | 0.000 | 0.000 | 0.042 |

## 4. Gecikme (Node, tek çekirdek)

| Set | p50 | p95 | p99 | max |
|---|---|---|---|---|
| REAL (ana metrik) | 1.97 ms | 7.99 ms | 28.4 ms | 79.1 ms |
| SYNTH-REALISTIC | 3.12 ms | 5.11 ms | 5.63 ms | 6.1 ms |
| SYNTH-CRUDE | 2.6 ms | 3.9 ms | 4.31 ms | 5.0 ms |
| SYNTH-BIRLESIK | 2.92 ms | 4.76 ms | 5.52 ms | 6.1 ms |
| TUMU | 2.49 ms | 6.87 ms | 19.55 ms | 79.1 ms |

## 5. Bootstrap %95 GA (karantina)

| Set | F1 | GA | Recall | GA | FPR | GA |
|---|---|---|---|---|---|---|
| REAL (ana metrik) | 0.829 | 0.799–0.858 | 0.707 | 0.664–0.751 | 0.000 | 0.000–0.000 |
| SYNTH-REALISTIC | 0.917 | 0.883–0.949 | 0.847 | 0.794–0.899 | 0.000 | 0.000–0.000 |
| SYNTH-CRUDE | 0.582 | 0.481–0.676 | 0.410 | 0.324–0.496 | 0.000 | 0.000–0.000 |
| SYNTH-BIRLESIK | 0.804 | 0.759–0.846 | 0.672 | 0.617–0.728 | 0.000 | 0.000–0.000 |
| TUMU | 0.819 | 0.793–0.844 | 0.693 | 0.655–0.731 | 0.000 | 0.000–0.000 |

## 6. Skor eşiği taraması (analitik)

| Eşik | TP | FP | FN | TN | Precision | Recall | F1 | FPR |
|---|---|---|---|---|---|---|---|---|
| 55 | 369 | 2 | 31 | 298 | 0.995 | 0.922 | 0.957 | 0.007 |
| 60 | 353 | 1 | 47 | 299 | 0.997 | 0.882 | 0.936 | 0.003 |
| 65 | 335 | 0 | 65 | 300 | 1.000 | 0.838 | 0.912 | 0.000 |
| 70 | 302 | 0 | 98 | 300 | 1.000 | 0.755 | 0.860 | 0.000 |
| 75 | 278 | 0 | 122 | 300 | 1.000 | 0.695 | 0.820 | 0.000 |
| 80 | 254 | 0 | 146 | 300 | 1.000 | 0.635 | 0.777 | 0.000 |
| 85 | 99 | 0 | 301 | 300 | 1.000 | 0.247 | 0.397 | 0.000 |
| 90 | 23 | 0 | 377 | 300 | 1.000 | 0.058 | 0.109 | 0.000 |

## 7. Teşhis

- Gerçek phishing'te uyarı altında kalan: **49/400** (bunun 14'i `insufficient`, 17'i linksiz)
- Gerçek ham'da uyarı alan: **1/300**, karantinaya düşen: **0**
- `display_brand_hit` : gerçek ham'da **171/300**, gerçek phishing'te **304/400**
- Bandı `warning` olup skoru 65'in altında olan: **20** (bant ile skor ayrışıyor)
- Sentetik dandik kaçan: **40/100**, bunların 10'sinde URL ≥90, 40'sinde tek link

### Gerçek phishing politikaları

- 112 × URL modeli çok yüksek + metin modeli kanıtı
- 72 × yüksek metin + yüksek URL + yapısal kanıt
- 52 × metin + güçlü kural + URL
- 50 × tek güçlü sinyal (uyarı)
- 36 × (yok)
- 24 × URL modeli çok yüksek + bağımsız yapısal kanıt

### Gerçek ham politikaları

- 293 × (yok)
- 6 × eksik ek analizi
- 1 × sınırlı kanıt (uyarı)

### En yavaş 3

- 79.1 ms · real_ham · links=60 · 
- 55.4 ms · real_ham · links=40 · 
- 43.9 ms · real_ham · links=19 · 
