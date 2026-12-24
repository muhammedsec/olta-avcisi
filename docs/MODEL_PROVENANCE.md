# Model Eğitim ve Kalibrasyon Künyesi

Bu belge, Olta Avcısı'nın üç modelinin hangi veri kümeleriyle eğitildiğini, kalibrasyon ve eşik seçiminin hangi kümede yapıldığını ve değerlendirme korpusuyla ilişkisini belgeler. Kanıt betikleri ve logları `training/provenance/` altındadır.

## 1. mail_linear (birincil metin modeli)

- Üretim dosyası: `extension/models/mail_linear.json` (310.594 özellik; char_wb 3-5 + word 1-2 + 11 sayısal özellik; LinearSVC + Platt).
- Eğitim betiği: `training/provenance/train_mail_v6_platt.py` (veri yükleme ve özellikler `train_mail_v6.py` / `train_mail_v6_ensemble.py` içinde).
- Eğitim verisi: `train_v5.jsonl` - 10.941 ham kayıt, 3.213 pozitif. Kaynak dağılımı: propcontext 4.525, afcarl 2.372, synthetic 1.768, soc-faker 897, csv-tr 703, uci-tr 576, hardneg 100 (log: `training/provenance/mail_v6.log`).
- Temizlik ve split: tam kopya sonrası 10.898 kayıt; near-duplicate cosine >= 0,85 kümeleme; küme bazlı split (salt `mailv6-45`): train 7.573 (2.193 poz), val 1.693 (505 poz), test 1.632 (474 poz). Kümeler arası kesişim yoktur (assert).
- Kalibrasyon: LinearSVC (C=1, class_weight=balanced, max_iter=20.000) karar skorları üzerinde Platt kalibrasyonu val kümesinde `LogisticRegression` ile fit edildi.
- Eşik: val kümesinde recall@FPR<=%1 kuralıyla `0,5540328349` seçildi (`mail_v6_platt.json`).
- Test sonuçları: ROC-AUC 0,9974, PR-AUC 0,9942, recall 0,9620, FPR 0,0112; harici UCI holdout PR-AUC 0,970.
- Değerlendirme korpusu: REAL 700 (Nazario 2023-2025 + SpamAssassin ham) üzerinde `mail_linear` AUC 0,9843; alt kümelerde geliştirme 0,9900, doğrulama 0,9814.

## 2. url_trees (URL modeli)

- Üretim dosyası: `extension/models/url_trees.json` (38 özellik; LightGBM 600 ağaç, 75.000 düğüm; izotonik kalibrasyon; eşik 0,6111111111111112).
- Eğitim betiği: `training/provenance/train_url_v41_compare.py`; veri üretimi `training/provenance/build_url_dataset_v4.py --v41`; dışa aktarım `training/provenance/export_client_models.py`.
- Veri kümesi: `training/provenance/training_data/url_v41_grouped.npz`; gruplar kayıtlı domain (typosquat'ta marka grubu) bazlıdır, splitler arası grup kesişimi yoktur (`url_v41_meta.json`).
- Split: train 598.416 (322.491 poz, 435.424 grup), val 160.206 (94.995 poz, 93.422 grup), test 136.551 (73.653 poz, 93.282 grup).
- Train kaynak dağılımı: USOM 304.510, global-popular 136.019, labeled-dataset 79.108, hardneg-paths 61.458, hardneg-http 4.712, SGB 4.269, hardneg-tracking 2.717, tranco-tr 2.205, typosquat-synth 922, tr-trusted-paths 779, tr-legit 769, popular-paths 500, openphish-local 229, openphish 186, tr-brands 33.
- Kalibrasyon: LightGBM ham olasılıkları üzerinde izotonik regresyon val kümesinde fit edildi; eşik yine val üzerinde recall@FPR<=%1 kuralıyla `0,6111111` seçildi.
- Test sonuçları: ROC-AUC 0,9983, PR-AUC 0,9984, recall 0,9895, FPR 0,0092; %10 gerçekçi prior ile precision 0,923 (`url_v41_model_compare.json`).
- E-posta düzeyi değerlendirme: gerçek 700'de URL AUC 0,824 (geliştirme 0,875, doğrulama 0,763). Not: `openphish` gibi kaynaklar sentetik değerlendirme setlerinde de kullanıldığından, sentetik sonuçlar ana metrikten ayrı tutulmuştur; ana REAL metrik Nazario + SpamAssassin üzerindedir.

## 3. mail_aux (ikincil metin modeli)

- Üretim dosyası: `extension/models/mail_aux.json` (44.792 özellik; word 1-2 + char_wb 3-5 TF-IDF; L2 lojistik regresyon).
- Eğitim betiği: `training/train_mail_aux.py`.
- Eğitim: geliştirme kümesi (Nazario 2023-2024: 238 phishing + SpamAssassin ham dev yarısı 149) + 44 meşru şablonun 368 varyasyonu (ağırlık 0,5; toplam 755 örnek).
- Doğrulama: 2025 doğrulama kümesi (162 phishing + 151 ham); AUC 0,9962. Sentetik track'ler eğitime girmedi.
- Füzyon: Türkçe metinde `max(birincil, ikincil)`; İngilizce/diğer metinde `aux < 0,45` ise `aux` (veto), değilse `max`. Füzyon eşiği val gözlemleriyle kalibre edildi; bu nedenle ayrıca 2015-2022 Nazario unseen setiyle bağımsız kontrol yapıldı.

## 4. Değerlendirme verisi ve sürümler

- Ana değerlendirme `tools/eval/corpus/` (1.050 EML; REAL 700 = 400 Nazario phishing + 300 SpamAssassin ham; sentetikler ayrı raporlanır). Üretim kodunun değerlendirme sonuçları `tools/eval/results.jsonl` dosyasındadır.
- 3.5.14 değerlendirmesi: `v3.5.14` etiketi (commit `2746ce5fc00f40eea8a4664174595083de06e2cb`) ve `dist/OltaAvcisi-3.5.14-client.zip` (SHA-256 `2fe8ba1596c4c55cb407b7e6b2b2381be045ba84e8d96da4fad5ecb944455839`).
- 3.5.15 geliştirmesi: kısa gövde skorlaması kaldırılmış kod; `main` / `v3.5.15` etiketi.

## 5. Örtüşme denetimi (23 Aralık 2026)

- `train_v5.jsonl` (mail_linear eğitim metinleri) ile değerlendirme korpusu karşılaştırıldı (normalize metin + char_wb 3-5 TF-IDF cosine).
- `real_phish` (400): birebir kopya 0, cosine >= 0,85 yakın kopya 0 (ortalama en yüksek benzerlik 0,292).
- `real_ham` (300): birebir kopya 13, cosine >= 0,85 yakın kopya 82 (toplam 82/300 farklı ham mail afcarl kaynağıyla örtüşüyor; 13 birebir + 69 yalnızca yakın kopya).
- Bu nedenle 3.5.14 REAL sonuçlarının ham tarafı iyimser olabilir; phishing recall tarafında (real_phish) sızıntı bulgusu yoktur.
- Örtüşen 82 ham mail çıkarıldığında (temiz REAL: 618 mail; 386 karar verilebilir phishing + 213 karar verilebilir ham + 19 yetersiz (14 phishing, 5 ham)) 3.5.14 sonuçları: karantina P 1,000; qR 0,7073; F1 0,8285; karantina FPR 0,000; uyarı+ R 0,9093; uyarı+ FPR 0,0047; karar verilebilir 599 üzerinden AUC 0,9982 (tüm 700 üzerinden AUC 0,9948; örtüşme çıkarılınca temiz alt kümede AUC değişmedi).
- Güncel 3.5.15 temiz alt küme: 618 mail; 603 karar verilebilir; qR 0,7308; wR 0,9462; uyarı+ FPR 0,0047; karantina FPR 0,000; AUC 0,9992.
- Ayrıntılı hesap: `test-results/clean_eval_results_2026-12-23.json`.
- Unseen Nazario 2015-2022 kontrolü: 2.063 mesajda `train_v5.jsonl` ile birebir kopya 0; cosine >= 0,85 yalnızca 2 mesaj (yaklaşık %0,1). Bu sonuçlar raporda kullanılmadı; yalnızca dış kontrol olarak kaydedildi.

## 6. Eğitim verisi kopyaları

- mail_linear eğitim kayıtları: `training/provenance/training_data/train_v5.jsonl` (10.941 satır; text, label, source).
- Harici doğrulama: `training/provenance/training_data/uci_holdout.json`.
- URL modeli eğitim/val/test özellik matrisi: `training/provenance/training_data/url_v41_grouped.npz`.
- URL dilim özeti: `training/provenance/training_data/url_v41_slices.json`.
- Not: `mail_linear` ve `url_trees` ham kaynak arşivleri (boyut ve lisans nedeniyle) bu repoda tutulmamıştır; yeniden üretim için gereken betikler, split logları ve metrik dosyaları `training/provenance/` altındadır.


## 7. Değerlendirme sınırları ve şeffaflık notu

- REAL 700 içindeki geliştirme yarısı (238 Nazario 2023-2024 phishing + 149 SpamAssassin ham) `mail_aux` eğitiminde kullanıldı; bu nedenle ana REAL 700 satırı aux açısından kısmen eğitim içi değerlendirmedir. Daha temiz ölçüm 2025 doğrulama yarısıdır; ancak füzyon eşiği val gözlemleriyle kalibre edildiği için val da tamamen dokunulmamış değildir. Bağımsız zamansal kontrol 2015-2022 Nazario setidir.
- 3.5.14 unseen Nazario 2015-2022 (2.063 ayrıştırılan mesaj; 94 parse hatası, 6 klasör kaydı dışarıda): karantina recall 0,5271; uyarı+ recall 0,8776; safe FN 0,1224. 3.5.15 aynı set: karantina recall 0,5546; uyarı+ recall yaklaşık 0,930; safe FN yaklaşık 0,070. Bu sonuçlar raporda ana metrik olarak kullanılmadı; sınırlılık olarak raporlanmalıdır.
- Yetersiz bandı karar metriğinin dışındadır; tüm 400 phishing üzerinden 3.5.14 karantina recall 273/400 = 0,683 ve uyarı+ 351/400 = 0,878'dir. Raporlarda hem tüm set hem karar verilebilir set oranları ayrı ayrı verilmelidir.
- Çevrimdışı harness yalnız metin + URL + kural + başlık kanallarını çalıştırır; istihbarat listesi, ek motoru, güvenilir alıcı doğrulaması ve VMC/BIMI kapalıdır. Beş kanalın uçtan uca tümü ölçülmemiştir.
- Modern Türkçe meşru e-posta seti (izinli ve PII temizlenmiş) henüz yoktur; sentetik meşru set 100 elle yazılmış şablondan oluşur ve kısmen şablon ailesiyle örtüşür.
- Güvenlik notu: `autoFetchLinkContent` varsayılanı bu sürümde kapatıldı; link_fetch yönlendirmeleri artık istek öncesi doğrulanır. Buna rağmen host izinleri geniş tutulmaktadır; yayın öncesinde daraltılmalıdır.
