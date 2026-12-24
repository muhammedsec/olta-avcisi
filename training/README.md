# training/ — Model eğitim ve geliştirme dizini

URL ve metin modellerinin **veri → özellik → eğitim → dışa aktarım → ölçüm** zinciri burada tutulur.
Eklentinin çalışma zamanı (`extension/`) yalnızca **derlenmiş** model dosyalarını
(`extension/models/*.json`) okur; eğitim bu dizinde yapılır, sonuç oraya kopyalanır.

## Dizin yapısı

```
training/
  README.md                 bu dosya
  build_dataset.py          etiketli URL veri seti üret (phishing.army + openphish + popular + SA-ham)
  nazario_urls.py           Nazario mbox'larından URL çıkar (yıl etiketli, path-zengin gerçek phish)
  make_temporal.py          zamansal ayrımlı eğitim/prob seti üret
  extract_features.cjs      URL'leri 38 özellik vektörüne çevir (uzantıdaki url_features.js ÇAĞIRIR; PSL yükler)
  train_url.py              LightGBM eğit + izotonik kalibrasyon + url_trees.json dışa aktar
  compare_probe.py          eski/yeni modeli held-out Nazario 2025 probunda karşılaştır
  dump_mail_texts.cjs       EML korpusundan metin dökümü (PGEML.parse; aux eğitimi için)
  train_mail_aux.py         ikincil metin modeli (word 1-2 + char_wb 3-5 → lojistik regresyon) → mail_aux.json
  data/                     türetilmiş veri (tsv/jsonl) — depoya girmez
  models/                   deneysel model çıktıları (mail_aux.json, url_trees_*.json)
```

## Yeniden üretim

```powershell
cd training
python build_dataset.py                     # -> data/url_dataset.tsv
node extract_features.cjs                    # -> data/features.jsonl (PSL yüklü)
python train_url.py                          # -> models/url_trees.json

# zamansal ayrım (Nazario 2023+2024 ile eğit, 2025'i dışarıda tut):
python nazario_urls.py                       # -> data/nazario_urls.tsv
python make_temporal.py                      # -> train_temporal.tsv + probe_temporal.tsv
node extract_features.cjs data/train_temporal.tsv data/train_temporal_features.jsonl
node extract_features.cjs data/probe_temporal.tsv data/probe_temporal_features.jsonl
python train_url.py data/train_temporal_features.jsonl models/url_trees_temporal.json
python compare_probe.py                      # eski vs yeni -> held-out AUC

# ikincil metin modeli (3.5.9):
node dump_mail_texts.cjs                     # -> data/mail_texts.jsonl (1053 kayıt, PGEML.parse)
python train_mail_aux.py                     # -> models/mail_aux.json (val raporu basar)
Copy-Item models/mail_aux.json ..\extension\models\mail_aux.json -Force
```

## Önemli metodoloji

- **Özellik çıkarımı tek kaynak:** `extract_features.cjs` doğrudan
  `extension/lib/url_features.js`'i `require` eder ve `features()` çağırır. Eğitim ile çıkarım
  **birebir aynı** çıkarıcıyı kullanır; Python tarafında ayrı/paralel bir çıkarıcı YOKTUR
  (senkronizasyon hatası imkânsız).
- **PSL paritesi:** `extract_features.cjs` artık canlı `background.js` gibi `PGUrlFeatures.init(psl)`
  çağırır. Eski sürüm PSL'siz çıkarıyordu; canlı eklenti PSL'i yüklediği için 3.5.9 öncesinde
  train/serve skew vardı (`.com.tr`, `.co.uk` gibi çok etiketli son eklerde `sld()` farklı).
- **38 özellik sırası** `FEATURE_NAMES`'ten gelir; 8 tanesi (has_password_field, has_form,
  suspicious_form_action, title_domain_mismatch, has_iframe, external_link_ratio,
  redirect_count, dead_link_ratio) URL-tek başına analizde **daima 0**'dır.

## İkincil metin modeli (`mail_aux.json`, 3.5.9)

Birincil metin modeli (`extension/models/mail_linear.json`, 310.594 özellik, TF-IDF char_wb 3-5 +
word 1-2 → LinearSVC + Platt) Türkçe ve modern phishing'te çok güçlü (gerçek 700: AUC 0.984)
ama klasik İngilizce "password expires / mailbox quota" metinlerinde temkinli kalıyordu.
İkincil model, `PGEML.parse` metni üzerinde word(1,2)+char_wb(3,5) TF-IDF → L2 lojistik regresyon
(C=1, class_weight balanced, min_df=2) ile eğitilir:

- **Eğitim (yalnız geliştirme kümesi):** Nazario 2023-2024 238 phish + SpamAssassin ham dev yarısı
  (md5(id)%2==0, 149) + 44 genel meşru şablon (EN/TR; ağırlık 0.5) = 431 örnek.
- **Doğrulama (eğitime girmez):** Nazario 2025 162 phish + ham val yarısı 151.
- **Metin ön işleme:** URL'ler boşlukla değiştirilir, anonimleştirme token'ları (`monkey.org`, `jose`)
  temizlenir, küçük harf (TfidfVectorizer), 4000 karakter.
- **Birleşim (3.5.11 dil-duyarlı füzyon):** `PGInference.fromJSON(url, mail, aux)` → `mailProbability`
  Türkçe metinde `max(primary, aux)`; İngilizce/diğer metinde `aux < 0.45` ise `aux` (birincil
  modelin meşru İngilizce iş metni yanılgısını bastırır), `aux >= 0.45` ise `max(primary, aux)`.
  Türkçe tespiti `PGInference.looksTurkish` ile yapılır (Türkçe harfler / ASCII Türkçe kökler).
  `mailProbabilityBase` / `mailProbabilityAux` debug/test için ayrıdır.

Doğrulama sonuçları (deterministik md5 ayrımı):

| Ölçüt (val) | 3.5.8 (aux yok) | 3.5.9 (aux) |
|---|---|---|
| Metin AUC | 0.981 | **0.993** |
| Karantina recall | 0.556 | **0.697** |
| Uyarı+ recall | 0.758 | **0.890** |
| Karantina FPR | 0.000 | **0.000** |
| Gerçek ham'da uyarı | 1/151 | 1/151 |

Sentetik meşru (100) → 100/100 safe; sentetik realistic/crude değişmedi (aux Türkçe/URL-şablonu
metinlerini yükseltmiyor). Pilot T-01/T-03 (TR) değişmedi.

Python ↔ JS parite: `aux_model_test.js` sabit probe'larda `mailProbabilityBase/Aux` değerlerini
0.002 toleransla doğrular; `train_mail_aux.py` çıktısı ile `extension/models/mail_aux.json`
SHA-256 eşitliği test edilir.

## Deneysel bulgular (URL modeli)

URL modeli üç yolla yeniden eğitildi ve held-out **Nazario 2025** URL probunda
(1227 phish / 1133 SA-ham) ölçüldü:

| Model | Eğitim verisi | Probe URL AUC |
|---|---|---|
| **Üretim 3.5.14** | v4.1 veri seti (bkz. docs/MODEL_PROVENANCE.md) | 0.870 (PSL'siz) / 0.825 (PSL) |
| domain-only | phishing.army (60k) + popular + SA-ham | 0.905 (PSL'siz) / 0.875 (PSL) |
| temporal | + Nazario 2023-2024 URL'leri | 0.489 (ters korelasyon; https önyargısı) |
| PSL-parite yeniden eğitim (`url_trees_psl.json`, 71 ağaç) | `features_psl.jsonl` | **0.906 (PSL)** |

**Ancak uçtan uca gerçek e-posta korpusunda** üretim modelinin URL AUC'si 0.824 iken
yeniden eğitilen model 0.769'da kaldı (path-zengin 2023-2025 Nazario linkleri + eski `http://`
SA-ham linkleri karışımı; eski ham linkleri http olduğu için modeller 95-100 veriyor).
Probe, tüm URL'leri tek tek görürken e-posta düzeyinde `max(URL)` toplaması ham tarafta
tek bir yüksek linkin postayı yukarı çekmesine daha duyarlı. Bu yüzden **üretim
`url_trees.json` korundu** (3.5.9); iyileştirme URL modeli yerine ikincil metin modeli
ve kanıt katmanlarıyla yapıldı. Dürüst yeniden eğitim için path-zengin modern phishing
korsesi (daha fazla Nazario dönemi, USOM, büyük Tranco/Cisco top-1m) gerekir.

`domain-only` modelinin kendi held-out URL AUC'si eski modelden yüksek görünse de izotonik
kalibrasyonu farklı bir taban orana göre kurulduğu için `urlScore >= 90/95` eşikleri
Nazario'da daha az phish yakalar; uçtan uca karantina recall **0.573 → 0.397**'ye geriler.

## Borçlar / bilinenler

1. **`has_at_sign` model girdisi hâlâ yanlış** — `url_features.js`'te `u.includes("@")`.
   Doğrusu yetki bileşeni (`new URL().username/password`). Kanıt listesi tarafı
   (`scoring.js` `authorityAtSign`) 3.5.2'de düzeltildi; model girdisi ise **yeniden eğitim
   gerektirdiği için** üretim modelini geçemedi → geri alındı. Retrain bulunana kadar böyle.
2. **Eğitim verisi eksik** — gerçek kaldıraç: (a) yazarın orijinal eğitim verisi/betiği, ya da
   (b) path-zengin modern phishing korusu (USOM feed'i açılırsa TR phishing, Tranco/Cisco top-1m).
3. **İkincil metin modeli İngilizce ağırlıklıdır** — Türkçe/BEC yakalamayı birincil model taşır;
   aux `max()` ile yalnız yükseltir. Gelecekte TR geliştirme verisi toplanırsa aux genişletilebilir.

## Çıktıyı eklentiye taşıma

```powershell
# model geçtiğinde (compare_probe.py + uçtan uca eval sonrası):
Copy-Item training/models/url_trees.json extension/models/url_trees.json -Force
Copy-Item training/models/mail_aux.json extension/models/mail_aux.json -Force
```
Kanıt kalitesi için her zaman `tools/eval/run_eval.js` + `metrics.py` ve
`node tools/run_security_tests.mjs` ile doğrula.
