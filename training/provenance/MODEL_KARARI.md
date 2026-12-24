# MODEL KARARI — Olta Avcısı

Bu belge, iki modelin (e-posta metni + URL) algoritma seçimini **ölçüme dayalı** olarak kaydeder.
Tüm sayılar bu depodaki betiklerle yeniden üretilebilir; hiçbiri "tahmin" değildir.

Son güncelleme: 03.11.2026

---

## 1. Karar (özet)

| Bileşen | Seçilen | Gerekçe (ölçüm) | Rakip durumu |
|---|---|---|---|
| **E-posta metni** | TF-IDF (char 3-5 + word 1-2) + **LinearSVC + Platt** (tek model) | Sızıntısız test PR-AUC **.9942**, recall **.9620** @ FPR **%1.12**, tahmin **0.573 ms** | LR .9796, ComplementNB .9138, SGD .9194; 3-fold CalibratedClassifierCV .9933 (daha yavaş, aynı kalite) |
| **URL** | **LightGBM** (38 özellik, izotonik kalibrasyon) | PR-AUC **.9984**, recall@FPR1% **.9895**, tek satır **~0.7 ms** | XGBoost .9985 / CatBoost .9985 (fark yok denecek kadar az), RF .9994 ama **24.9 ms** |

**Random Forest neden değil?** URL'de kalite farkı yok (PR-AUC .9994 vs .9995) ama tek örnek tahmini
**24.9 ms**; LightGBM aynı işi **~0.5-0.7 ms**'de yapıyor (≈40×). E-posta metninde ise yüksek boyutlu
seyrek TF-IDF üzerinde ağaç modelleri genelde doğrusal modellerin gerisinde kalır; bu projede
LinearSVC ölçülen en iyi metin modeli oldu.

**Neden ensemble değil?** LR+SVC soft-voting val PR-AUC'u **düşürdü** (.9931 < .9946). Kanıt yoksa
karmaşıklık eklenmedi.

---

## 2. Önce düzeltilen veri hataları

Bunlar düzeltilmeden alınan hiçbir skor "genelleme" sayılmaz.

| Hata | Kanıt | Düzeltme |
|---|---|---|
| URL eğitim/test sızıntısı | `build_url_dataset_v3tr.py:131` aynı `tr_test_doms[:600]` hem negatif eğitime hem teste; `:214` test export | v4/v4.1: grup = kayıtlı domain (typosquat'ta marka grubu), gruplar arası kesişim **0** (assert) |
| URL split URL-bazlı rastgele | aynı domainin path'leri iki tarafta | grup bazlı 70/15/15 |
| Mail split satır-bazlı | `train_v5.py:60` `train_test_split` | near-dup kümeleme (cosine ≥.85) + küme bazlı split, kesişim **0** |
| UCI gövdeleri base64 | 17/576 train, 8/248 holdout satırı `RGVhciBDw5xORVlU...` | base64 çözüldü (`maybe_b64`) |
| Path kısayolu ("/login = phishing") | v4 test: popüler path FPR **%26.4**, TR güvenilir path **%17.3** | v4.1 hard-negative (+100.420 örnek) |

---

## 3. E-posta modeli (v6) — sızıntısız kıyas

Split: train 7.573 / val 1.693 / test 1.632; küme kesişimi 0. Eşik val'de FPR≤1% kuralıyla seçildi.

| Model | Test PR-AUC | Recall | FPR | Not |
|---|---|---|---|---|
| **LinearSVC + Platt (tek model)** | **.9942** | **.9620** | **.0112** | **seçildi** (`models/mail_v6_best.pkl`) |
| LogisticRegression | .9796 | .8819 | .0104 | eski v5 yaklaşımı |
| ComplementNB | .9138 | .5443 | .0078 | zayıf |
| SGD (modified_huber) | .9194 | .0000 | .0000 | eşik dejeneresi, kullanılmaz |

Harici külliyat (domain shift; dürüstçe raporlanır):

| Test | PR-AUC | Recall | FPR |
|---|---|---|---|
| UCI Türkçe holdout (248) | .9648 | .8586 | .0537 |
| spam_eval (203) | .9604 | .8713 | .0980 |

Yorum: aynı dağılımda FPR %1, farklı külliyatta %5-10'a çıkıyor. Bu, model hatasından çok
**veri temsili** sorunudur (korpus İngilizce ağırlıklı; Türkçe gerçek veri ~3.000 satır).

---

## 4. URL modeli — iki veri sürümü

### 4.1 Kalite (v4: sızıntısız, hard-negative yok)

| Model | PR-AUC | Recall@FPR1% | FPR | Tek satır p50 |
|---|---|---|---|---|
| LightGBM | .9995 | .9950 | .0096 | 0.505 ms |
| XGBoost | .9995 | .9938 | .0090 | 0.609 ms |
| CatBoost | .9995 | .9942 | .0095 | **0.344 ms** |
| HistGradientBoosting | .9995 | .9948 | .0094 | 2.160 ms |
| RandomForest | .9994 | .9942 | .0095 | **24.955 ms** |

### 4.2 Ürün davranışı (v4.1: hard-negative'li) — asıl seçim

| Model | PR-AUC | Recall@FPR1% | FPR | p50 | Typosquat recall |
|---|---|---|---|---|---|
| **LightGBM** | .9984 | **.9895** | .0092 | 0.725 ms | **.8154** |
| XGBoost | .9985 | .9883 | .0083 | 0.648 ms | .8077 |
| CatBoost | .9985 | .9857 | .0067 | **0.262 ms** | .7577 |

Gerçekçi prior (%10 pozitif) ile: precision **.923**, recall **.9895**, FPR **.0092**.

### 4.3 Hard-negative'in etkisi (FPR, test)

| Dilim | v4 | v4.1 |
|---|---|---|
| hardneg-path (13.581 meşru URL) | — | **.002** |
| popular-paths | **.264** | **.027** |
| tr-trusted-paths (banka login vb.) | **.173** | **.000** |
| tr-legit | .115 | .061 |
| global-popular / tranco-tr | .000 | .000 |

Bedeli: typosquat recall **.948 → .815** (FPR@1% eşiğinde). Uyarı bandında (≥35) typosquat recall **.873**.

### 4.4 Ürün seviyesi (model + kural + istihbarat, 26.315 URL)

| Eşik | Recall | FPR |
|---|---|---|
| Uyarı (≥35) | **.984** | **.011** |
| Phishing (≥60) | .977 | .006 |
| Karantina (≥80) | .973 | .004 |

---

## 5. Ürün kararlarında değişenler

1. **Güvenilir domain ×0.6 indirimi kaldırıldı.** Model popüler domainleri ve gerçek path'lerini
   negatif olarak eğitiyor; kör çarpan ele geçirilmiş popüler sitelerdeki saldırıyı gizliyordu.
2. **Tracking host ×0.5 indirimi kaldırıldı**; yalnızca gerekçe olarak gösteriliyor.
3. **Skor = 100 × kalibre olasılık.** Kural motoru yalnızca sınırlı katkı (+8, kural ≥20 ise).
   Böylece "65/80 bandı" artık gerçekten %65/%80 risk demek.
4. **Füzyon tabanı (kanıt ezilmesin):** URL skoru ≥92 ise sonuç en az 82 (karantina), ≥80 ise en az
   68 (uyarı). Bu, held-out testte "URL=100 ama mail safe" hatasını kapattı.
5. **URL modeli kara kutu değil:** en etkili özellikler entropy %22.7, URL uzunluğu %15.7,
   domain uzunluğu %10.6, marka typo mesafesi %10.3, path uzunluğu %9.5.

---

## 6. Uçtan uca ölçümler

| Test | Sonuç | Gecikme |
|---|---|---|
| 50 URL (20 istihbarat + 10 sentetik + 20 meşru) | acc **%100**, 30/30 + 20/20 | p50 **0.95 ms**, max 1.95 ms, 50/50 <10 ms |
| 50 e-posta (URL gömülü) | acc **%100**, recall %100, FPR %0 | p50 **4.32 ms**, max 6.39 ms |
| 50 e-posta **held-out** (v6 test kümeleri, URL'ler istihbaratta yok) | acc **%98**, recall **%100**, FPR **%4** (1 uyarı, 0 karantina FP) | p50 **3.82 ms** |
| HTTP (curl, sıcak) | — | URL **1.5-2.3 ms**, mail **1.4-2.2 ms** |

Not: 50'lik setler geliştirme sırasında görüldü; **genelleme kanıtı** 3-4. bölümdeki donmuş
grup-split testleridir. Held-out e-posta seti bu ayrımı göstermek için eklendi.

---

## 7. Bilinen sınırlar (dürüst liste)

1. **URL test prevalansı gerçekçi değil** (%54-62 pozitif). Gerçek trafikte ~%1-10 beklenir; bu yüzden
   %10 prior ile ayrı precision/recall raporlandı.
2. **Typosquat kaçışları:** `milliyetonline.com.tr` gibi "marka + ek" domainler gerçek marka
   uzantılarından (ör. `milliyetemlak.com.tr`) yalnızca itibar/WHOIS ile ayırt edilebilir.
   Model bunları kaçırıyor; kural eklemek yerine itibar sağlayıcısı önerilir.
3. **Mail korpusu İngilizce ağırlıklı.** Türkçe gerçek veri yok (gönüllü toplama mümkün değil).
   Harici FPR %5-10 bunun sonucu.
4. **8 URL özelliği sabit** (sayfa içeriğinden geliyor, URL'den hesaplanamıyor):
   `has_password_field, has_form, suspicious_form_action, title_domain_mismatch, has_iframe,
   external_link_ratio, redirect_count, dead_link_ratio`. Temizlik adayı; model kalitesine katkısı 0.
5. **API anahtarı zorunlu sağlayıcılar kaldırıldı** (GSB, URLhaus). Yerel SGB/USOM + SGB domain + OpenPhish çalışıyor; `requires_api_key: false`.
6. **Gmail API/OAuth altyapısı hazır** (mock + google modu, PKCE); eklenti DOM ve API yollarını birlikte kullanıyor. Ayrıntı: docs/EKLENTI_VE_OAUTH.md
7. SGB domain listesi 9.979 / 477.729 (örneklem); periyodik yenileme yok.

---

## 8. Ne zaman yeniden değerlendirilir?

| Tetikleyici | Aksiyon |
|---|---|
| ≥2.000 etiketli gerçek Türkçe e-posta | Aynı grup-split ile yeniden eğit; BERTurk/çok dilli transformer ile kıyasla |
| Üretimde uyarı bandı FPR > %2 | FP'leri hard-negative olarak ekle, yeniden eğit (v5.1 yöntemi) |
| Gecikme bütçesi < 1 ms | CatBoost'a geç (0.26 ms) veya 8 sabit özelliği at |
| Typosquat kaçışları kritik | WHOIS/itibar sağlayıcısı ekle; kelime kuralı ekleme |
| Yeni URL özelliği | Önce mevcut 38'in sabitlerini temizle, sonra tek tek dene |

---

## 9. Yeniden üretim

```powershell
cd C:\Users\pentester\Desktop\tubitak-phishguard\data

# URL veri seti (sızıntısız + hard-negative)
python -X utf8 build_url_dataset_v4.py --v41

# Algoritma kıyası (LightGBM / XGBoost / CatBoost)
python -X utf8 train_url_v41_compare.py

# Ürün seviyesi donmuş test
$env:URL_DS="v41"; python -X utf8 eval_product_url_frozen.py

# E-posta modeli (base64 düzeltme + küme split + 4 model)
python -X utf8 train_mail_v6.py
python -X utf8 train_mail_v6_ensemble.py
python -X utf8 train_mail_v6_platt.py        # tek SVC + Platt (üretim modeli)

# Uçtan uca testler
python -X utf8 bench_urls_50.py
python -X utf8 bench_emails_50.py
python -X utf8 bench_emails_heldout.py

# Eklenti + OAuth testleri
cd ../server; python -X utf8 test_oauth_gmail.py
cd ../extension; node test_util.js
```

Artefaktlar: `models/url_v41_best.pkl`, `models/mail_v6_best.pkl`.
Metrikler: `data/url_v41_model_compare.json`, `url_v41_product_eval.json`,
`mail_v6_metrics.json`, `mail_v6_ensemble.json`, `bench_*.json`.