# Olta Avcısı — Realist Meşru (HAM) E-posta Benchmark Raporu

**Tarih:** 25 Aralık 2026  
**Kapsam:** 20 sentetik realist meşru e-posta (Türkçe ağırlıklı, modern iş/ tüketici/ kurumsal/ kamu senaryoları)  
**Kod tabanı:** `3.5.15` (main) — değerlendirme hem **EML import** (çevrimdışı harness paritesi) hem **trusted-auth** (Gmail API alıcı `Authentication-Results` yolu) modunda yapıldı.

---

## 1. Yönetici özeti

| Ölçüm | EML import (önce) | EML import (sonra) | Trusted-auth (önce) | Trusted-auth (sonra) |
|---|---:|---:|---:|---:|
| Güvenli (safe) | 17/20 (%85) | 17/20 (%85) | 17/20 (%85) | **19/20 (%95)** |
| Uyarı (warning) | 2 | 3 | 2 | 1 |
| Karantina (quarantine) | **1 (%5)** | **0** | **1 (%5)** | **0** |
| Uyarı+ (warning+quarantine) | 3/20 (%15) | 3/20 (%15) | 3/20 (%15) | **1/20 (%5)** |

Bu 20 e-posta, projenin önceki 100 meşru şablonluk `synth_legit` setinden daha zordur: gerçek marka alan adları, uzun token/JWT URL'ler, takip URL'leri, `List-Unsubscribe`, iletilmiş (Fwd) şifre sıfırlama, banka OTP/harcama, e-Arşiv fatura, B2B IBAN değişikliği, Microsoft Teams daveti ve e-Devlet bildirimi içerir.

**Benchmark üç gerçek kök-neden hatası ve iki önemli kırılganlık ortaya çıkardı:**

1. **Resmî gönderenlerde display-name marka taklidi yanlış pozitifi** (`Türkiye İş Bankası ↔ isbank.com.tr`, `e-Devlet ↔ turkiye.gov.tr`). Trusted Gmail modunda bu iki resmî gönderen, metin olasılığı %27–97 olsa ve SPF/DKIM/DMARC hizalı geçse bile `warning 65` alıyordu. Düzeltildi.
2. **Resmî `turkiye.gov.tr/edevlet-...` yolunun `path'te marka` sayılması.** URL modeli bu meşru URL'ye 99,9 ham skor veriyor; yol bayrağı da eklenince risk yanlış yükseliyordu. Düzeltildi.
3. **Aynı-domain + sıfır yapısal URL bayrağına rağmen ham URL modeli skoruyla karantina.** B2B tedarikçi faturası (`PAY-03`) URL modelinden 100/100 aldı; BEC kuralı +25 ile birleşince karantinaya düştü. Karantina, URL'nin *yapısal kanıtı olmadan* ham model skoruna dayanıyordu. Düzeltildi; e-posta artık **uyarı** bandında (BEC/IBAN değişikliği uyarısı korunuyor), karantinada değil.
4. **Doğrulanmış aynı-domain + güçlü yapısal bayrak yok politikası.** Alıcı kaynaklı SPF+DKIM+DMARC hizalı doğrulama + aynı kayıtlı domainde link + güçlü yapısal URL bayrağı yoksa karantina **uyarıya** indirilir (en fazla 79,9); otomatik `safe` verilmez (§5.7).

Düzeltmelerden sonra 20'lik sette **karantina 0/20**; trusted Gmail modunda uyarı+ 1/20 (yalnızca B2B “yeni IBAN” faturası; bunun uyarı olması bilinçli ve doğru). EML import modunda 2 şifre sıfırlama e-postası uyarı bandında kalıyor; bunun nedeni EML'in başlık doğrulama beyanlarını güvenilmez saymasıdır (tasarım gereği muhafazakâr).

**Set dışındaki tanı probe'u (PROBE-01):** popüler olmayan şirket alan adından *doğrudan* gelen uzun token URL'li şifre sıfırlama e-postası, trusted Gmail modunda artık **warning 79.9**; A-R güvenilmez EML import modunda muhafazakâr olarak **quarantine 80** kalıyor. Ayrıntı §6.1.

---

## 2. Korpus tasarımı

20 e-posta `make_corpus.py` ile üretildi; tümü sentetiktir, hiçbir alıcıya gönderilmedi, kişisel veri içermez (alıcı `example.com`, adlar kurgu, IBAN örnek/geçersiz). Gerçek marka alan adları yalnızca gerçekçi senaryo simülasyonu içindir. Her EML:

- gerçekçi `From/To/Subject/Date/Message-ID/Return-Path/Received/MIME` başlıkları,
- `Authentication-Results` (`mx.google.com; dkim=pass ... spf=pass ... dmarc=pass ...`) ve `DKIM-Signature`,
- çoğunlukla `multipart/alternative` (text/plain + HTML),
- gerçekçi Türkçe karakter kodlaması (quoted-printable/base64),
- gerçekçi uzun URL'ler (JWT/token query, takip parametreleri, `%40`/`%2F` encoded değerler)

içerir. `ev`/`Re:` benzeri hileli kısaltmalar kullanılmadı; amaç gerçek bir kullanıcı gelen kutusundaki meşru işlem e-postalarını zorlamaktı.

### Kategoriler ve e-postalar

| Kategori | Adet | E-postalar | Zorluk kaynağı |
|---|---:|---|---|
| Şifre sıfırlama / hesap erişimi | 4 | ACC-01 Google, ACC-02 Microsoft, ACC-03 Fwd kurumsal BT, ACC-04 Trendyol | Uzun AccountChooser/token URL, “şifre sıfırlama” ifadesi, `Fwd:` ile iletilen kurumsal SSO bağlantısı, popüler olmayan şirket domaini |
| E-posta doğrulama / OTP | 3 | VER-01 Getir, VER-02 Garanti BBVA OTP (linksiz/kısa), VER-03 Anadolu Üniversitesi aktivasyon | `doğrulama kodu`, `tek kullanımlık`, `/hesap/dogrulama` yolu, `.edu.tr` popüler olmayan domain, çok kısa gövde |
| Ödeme / fatura bildirimi | 4 | PAY-01 Trendyol e-Arşiv, PAY-02 Enerjisa elektrik, PAY-03 B2B tedarikçi IBAN değişikliği, PAY-04 Turkcell | Tutar/ödeme/fatura/son ödeme, `/fatura/odeme` yolu, BEC tetikleyicileri (`yeni IBAN`, `banka hesabımız değişti`, `ödeme talimatı`, `ekteki fatura`) |
| Uzun ama güvenli URL'ler | 3 | URL-01 LinkedIn takip + unsubscribe, URL-02 Google Docs paylaşımı, URL-03 Yurtiçi Kargo takip | 200+ karakter URL, `List-Unsubscribe`, klasik phishing şablonuna benzeyen “belge paylaşıldı” metni, takip/redirect yapısı |
| Banka işlem | 3 | BANK-01 Garanti kart harcama (linksiz/kısa), BANK-02 İş Bankası şifre sıfırlama, BANK-03 Stripe İngilizce makbuz | Kısa işlemsel gövde, “Türkiye İş Bankası” display adı, İngilizce dil füzyonu |
| Kurumsal İK / toplantı | 2 | CORP-01 maaş bordrosu, CORP-02 Teams toplantı daveti | Popüler olmayan şirket domaini, uzun SSO/Meetup URL, “parola”/“gizli” |
| Kamu / e-Devlet | 1 | GOV-01 e-Devlet başvuru sonucu | Resmî `turkiye.gov.tr` + `/edevlet-...` yolu + çok uzun token query |

Toplam: **20 e-posta**, 9 kategori. Manifest: `manifest.jsonl` (tüm etiketler `label=0`, `expected=safe`).

---

## 3. Değerlendirme yöntemi

İki mod çalıştırıldı; ikisi de aynı çekirdek modülleri (`util`, `url_features`, `mail_rules`, `headers`, `scoring`, `intel`, `inference`, `pipeline`, `eml`) ve aynı modelleri kullanır:

1. **EML import modu** (`node run_benchmark.js`): `tools/eval/run_eval.js` ile birebir aynı davranış. Ham `.eml` ayrıştırılır; `Authentication-Results` **güvenilmez beyan** sayılır (EML içe aktarımın güvenlik kuralı). Bu, mevcut 1.050 EML'lik `REAL/SYNTH` değerlendirmesiyle karşılaştırılabilir moddur.
2. **Trusted-auth modu** (`node run_benchmark.js --trusted-auth`): Gmail API'nin alıcı kaynaklı `Authentication-Results` yolunu modeller (`source="gmail-api"`, `header_list`; tek `mx.google.com; ...` A-R). Canlı Gmail kullanımına daha yakındır: SPF/DKIM/DMARC hizalıysa gönderen kimliği doğrulanmış kabul edilir. (Not: DOM adaptörleri bu güveni sağlamayabilir; o durumda davranış EML moduna yaklaşır.)

İstihbarat listesi her iki modda da boştur (`PGIntel.init({urls:[],domains:[]})`), yani `run_eval.js` paritesi korunmuştur. Ölçüm: `score`, `band` (`safe / warning / quarantine / insufficient`), `text_prob`, `url_score`, `rule_delta`, `url_flags`, `policy`.

Komutlar:

```powershell
cd test-results\realistic_legit_benchmark_2026-12-25
node run_benchmark.js
node run_benchmark.js --trusted-auth
```

Çıktılar: `results_*_before.jsonl`, `results_*_after.jsonl`, `summary_*_before.json`, `summary_*_after.json`.

---

## 4. Sonuçlar

### 4.1 Genel bant dağılımı

| Mod | Durum | safe | warning | quarantine | insufficient | Uyarı+ |
|---|---|---:|---:|---:|---:|---:|
| EML import | Önce (HEAD `1c442b1`) | 17 | 2 | 1 | 0 | 3/20 (%15) |
| EML import | Sonra (yama) | 17 | 3 | **0** | 0 | 3/20 (%15) |
| Trusted-auth | Önce | 17 | 2 | 1 | 0 | 3/20 (%15) |
| Trusted-auth | Sonra | **19** | 1 | **0** | 0 | **1/20 (%5)** |

### 4.2 E-posta bazında önce/sonra

Band ve skorlar (`safe 34` gibi); `pText`, `URL` ve `Kural` sonra sürümün EML değerleridir. `URL` popüler aynı-domain indirimi sonrası etkin skordur.

| ID | Kategori | EML önce | EML sonra | Trusted önce | Trusted sonra | pText | URL | Kural | Bayrak |
|---|---|---|---:|---:|---:|---:|---:|---:|---|
| ACC-01_google_password_reset | şifre sıfırlama | safe 43.5 | safe 43.5 | safe 34 | safe 34 | 0.601 | 49.8 | -25 | — |
| ACC-02_microsoft_password_reset | şifre sıfırlama | safe 51.8 | safe 51.8 | safe 34 | safe 34 | 0.614 | 100.0 | 0 | — |
| ACC-03_forwarded_it_reset | şifre sıfırlama (Fwd) | safe 35.9 | safe 35.9 | safe 34 | safe 34 | 0.348 | 100.0 | 0 | — |
| ACC-04_trendyol_password_reset | şifre sıfırlama | warning 62.5 | warning 62.5 | safe 34 | safe 34 | 0.951 | 36.5 | -25 | — |
| VER-01_getir_email_verification | e-posta doğrulama | safe 50.8 | safe 50.8 | safe 34 | safe 34 | 0.656 | 44.7 | -25 | giriş/ödeme yolu |
| VER-02_garanti_otp | e-posta doğrulama | safe 36.9 | safe 36.9 | safe 34 | safe 34 | 0.615 | 0.0 | -25 | — |
| VER-03_university_activation | e-posta doğrulama | safe 47.6 | safe 47.6 | safe 34 | safe 34 | 0.368 | 100.0 | 0 | giriş/ödeme yolu |
| PAY-01_trendyol_invoice | ödeme / fatura | safe 24.3 | safe 24.3 | safe 24.3 | safe 24.3 | 0.315 | 36.3 | 0 | — |
| PAY-02_enerjisa_bill | ödeme / fatura | safe 45.8 | safe 45.8 | safe 34 | safe 34 | 0.339 | 99.9 | 0 | giriş/ödeme yolu |
| PAY-03_b2b_invoice_iban | ödeme / fatura | **quarantine 68.4** | **warning 68.4** | **quarantine 68.4** | **warning 68.4** | 0.724 | 100.0 | +25 | — |
| PAY-04_turkcell_bill | ödeme / fatura | safe 25.2 | safe 25.2 | safe 25.2 | safe 25.2 | 0.308 | 44.7 | 0 | — |
| URL-01_linkedin_tracking | uzun güvenli URL | safe 23.1 | safe 23.1 | safe 23.1 | safe 23.1 | 0.264 | 48.9 | -25 | — |
| URL-02_google_docs_share | uzun güvenli URL | safe 54.6 | safe 54.6 | safe 34 | safe 34 | 0.784 | 50.0 | 0 | — |
| URL-03_yurticikargo_tracking | uzun güvenli URL | safe 21.9 | safe 21.9 | safe 21.9 | safe 21.9 | 0.247 | 47.5 | -25 | — |
| BANK-01_garanti_card_alert | banka işlem | safe 23.1 | safe 23.1 | safe 23.1 | safe 23.1 | 0.385 | 0.0 | 0 | — |
| BANK-02_isbank_password_reset | banka işlem | warning 64.7 | warning 64.7 | **warning 65** | **safe 34** | 0.970 | 43.7 | -25 | — |
| BANK-03_stripe_receipt_en | banka işlem | safe 58.3 | safe 58.3 | safe 34 | safe 34 | 0.848 | 49.4 | 0 | — |
| CORP-01_hr_payslip | kurumsal İK | safe 43.8 | safe 43.8 | safe 34 | safe 34 | 0.480 | 99.9 | 0 | — |
| CORP-02_teams_meeting | kurumsal toplantı | safe 33.5 | safe 33.5 | safe 33.5 | safe 33.5 | 0.322 | 94.9 | 0 | — |
| GOV-01_edevlet_result | kamu / e-Devlet | safe 35.1 | safe 23.0 | **warning 65** | **safe 23.0** | 0.272 | 44.7 | 0 | — |

### 4.3 Kategori özeti (sonra)

| Kategori | n | EML sonra | Trusted sonra |
|---|---:|---|---|
| Şifre sıfırlama (doğrudan + Fwd) | 4 | 3 safe + 1 warning (ACC-04) | 4 safe |
| E-posta doğrulama / OTP | 3 | 3 safe | 3 safe |
| Ödeme / fatura | 4 | 3 safe + 1 warning (PAY-03) | 3 safe + 1 warning (PAY-03) |
| Uzun güvenli URL | 3 | 3 safe | 3 safe |
| Banka işlem | 3 | 2 safe + 1 warning (BANK-02) | 3 safe |
| Kurumsal İK / toplantı | 2 | 2 safe | 2 safe |
| Kamu / e-Devlet | 1 | 1 safe | 1 safe |

---

## 5. Bulunan kök nedenler ve yapılan düzeltmeler

### 5.1 Resmî gönderenlerde display-name marka taklidi (kritik)

**Bulgu:** Trusted Gmail modunda:

- `BANK-02` (`Türkiye İş Bankası <bilgi@isbank.com.tr>`): `display_brand_hit=true`, `rule_delta=-15` (işlemsel -30, ama +15 marka cezası), bant `warning 65`, politika *“display-name marka taklidi — kimlik doğrulaması görünen markayı doğrulamıyor”*. Metin olasılığı %97, URL 43.7, sıfır URL bayrağı; SPF/DKIM/DMARC hizalı.
- `GOV-01` (`e-Devlet <bildirim@turkiye.gov.tr>`): `display_brand_hit=true`, `rule_delta=+15`, bant `warning 65`; metin olasılığı yalnızca **%27,2**, URL 50, sıfır gerçek risk; SPF/DKIM/DMARC hizalı. Yani içeriği tamamen temiz bir resmî e-Devlet bildirimi sırf görünen adı yüzünden uyarı alıyordu.

**Kök nedenler:**

1. `mail_rules.js` içindeki sicil katmanı, `Türkiye İş Bankası` görünen adının bitişik hâli `turkiyeisbankasi` içinden `isbankasi` token'ını buluyor; `officialFor("isbankasi")` yalnız `regSld` ile baştan eşleşmeye baktığı için `isbank` domainini resmî saymıyordu (`regSld = isbank`, token = `isbankasi`).
2. `e-Devlet` görünen adı `edevlet` bitişik token'ına dönüşüyor; sicilde `edevlet` var, ancak `BRAND_FAMILY_DOMAINS` içinde `edevlet → turkiye.gov.tr` eşlemesi yoktu.
3. `scoring.js` `dbFloor` kuralı, güvenilir alıcı başlığı varsa **sicil katmanı** dâhil her display-brand isabetini en az `warning 65`'e yükseltiyor. Bu, 550k token'lık sicil havuzundaki genel/coğrafi/kurumsal kelimelerde gereksiz uyarı üretiyor.

**Düzeltme (`extension/lib/mail_rules.js`):**

- `BRAND_FAMILY_DOMAINS`'e resmî kamu eşlemeleri eklendi: `edevlet → [turkiye.gov.tr, edevlet.gov.tr]`, `sgk → sgk.gov.tr`, `gib → gib.gov.tr`, `uyap → uyap.gov.tr`.
- `officialFor()`'a ters yön kuralı eklendi: sicil token'ı, kayıtlı alan adı SLD'sinin kısa (2–6 harf, yalnız harf) Türkçe ekli hâliyse resmî sayılır. `isbankasi = isbank + asi` → resmî. Rastgele saldırgan domainleri (`isbank-security.com` gibi) bu istisnadan yararlanamaz; `regSld` birebir token'ın başı değildir ve ek harf değildir.
- Bu düzeltme `BANK-02`'de `display_brand_hit`'i `false`, `rule_delta`'yı `-15 → -25` yaptı; trusted modda `warning 65 → safe 34`.
- `GOV-01`'de display-brand isabeti kalktı; trusted modda `warning 65 → safe 23`.

### 5.2 Resmî `turkiye.gov.tr/edevlet-...` yolunda `path'te marka` yanlış bayrağı

**Bulgu:** `GOV-01`'in URL'si `https://www.turkiye.gov.tr/edevlet-basvuru-sorgulama?...`; `url_features.js` `BRANDS` içindeki `edevlet` token'ını path'te görüp `path_brand_hit=1` veriyordu. Bu bayrak `scoring.js`'te güçlü bayrak (`path'te marka`) sayılıyor ve URL modeli zaten bu uzun URL'ye ~99,9 ham skor verdiği için gereksiz risk yükseltiyordu.

**Düzeltme (`extension/lib/url_features.js`):**

- `OFFICIAL_BRAND_DOMAINS` eşlemesi ve `isOfficialBrandHost()` yardımcısı eklendi; `path_brand_hit` ve `subdomain_brand_hit` hesaplarında resmî marka-domain eşleşmesi hariç tutuluyor. `PGMailRules.BRAND_FAMILY_DOMAINS` varsa oradan da okunur.
- Sonuç: resmî `turkiye.gov.tr/edevlet...` `path_brand_hit=0`; saldırgan `portal.example.com/edevlet-login` hâlâ `1`; sahte domainde `e-Devlet` display-brand hâlâ yakalanıyor (regresyon testi bunu doğruluyor).
- `GOV-01` EML skoru 35.1 → 23.0; trusted 65 → 23.0.

### 5.3 Ham URL model skorunun yapısal kanıt olmadan karantina açması

**Bulgu:** `PAY-03` (B2B tedarikçi faturası) içeriği:

> “Banka hesabımız değiştiği için … yeni IBAN numaramız … ödeme talimatımız … Ekteki faturayı kontrol edip ödeme talimatınızı güncellemenizi rica ederiz.”

Bu e-posta:
- gerçekten BEC/IBAN değişikliği riski taşıyan bir metin (dolayısıyla **uyarı** alması doğru),
- ancak URL'si kendi kurumsal alan adında (`portal.ornekfirma.com.tr`), **sıfır yapısal URL bayrağı** (IP, punycode, şüpheli TLD, marka taklidi, path kelimesi vb. yok),
- URL modeli yine de **100/100** veriyor (uzun token query + bilinmeyen domain),
- `rule_delta=+25` (BEC kuralı).

Önceki `scoring.js`:
```js
} else if (famText && famRule && (urlScore >= 90 || hasNonPathFlag)) {
  band = "quarantine";
}
```
URL'de hiçbir yapısal bayrak yokken `urlScore >= 90` karantinayı açıyordu (`urlScore=100`). Ayrıca bir sonraki `urlScore >= 95 && famText` dalı da aynı sorunu üretiyordu. Bu, “URL kanıtı yalnız yapısal kanıtla ağırlıklandırılır” ilkesiyle çelişiyordu.

**Düzeltme (`extension/lib/scoring.js`):**

- `sameSenderNoFlags`: bağlantının kayıtlı alan adı, gönderenin kayıtlı alan adıyla aynı **ve** yapısal URL bayrağı sayısı 0.
- `rawUrlQuarantineBlocked = sameSenderNoFlags && (famRule || ruleDelta <= -25)`.
- Quarantine dalları bu durumda ham URL model skorunu karantina kanıtı saymıyor:
  - `famText && famRule && (hasNonPathFlag || (urlScore >= 90 && !rawUrlQuarantineBlocked))`
  - `urlScore >= 95 && (nStrong >= 1 || (famText && !rawUrlQuarantineBlocked))`
- `PAY-03`: her iki modda `quarantine 68.4 → warning 68.4`, politika *“tek güçlü sinyal (uyarı)”*. BEC uyarısı kaybolmuyor; yalnızca aşırı karantina kalkıyor.
- Aynı-domain + sıfır bayrak + güçlü negatif işlemsel bağlam (`ruleDelta <= -25`) olan şifre sıfırlama/OTP e-postaları da ham URL modeliyle karantinaya düşmüyor; en fazla uyarı/safe oluyor (trusted modda karşı-kanıt ile safe).

### 5.4 Düzeltmelerin mevcut 1.050 EML değerlendirmesine etkisi

Aynı `tools/eval/run_eval.js` korpusu (1.050 EML) düzeltme öncesi ve sonrası çalıştırıldı:

| Set | Önce | Sonra | Değişim |
|---|---|---|---|
| REAL 700 (tüm) | 285 quarantine, 84 warning, 21 safe, 10 insufficient; qR 0,7308; wR 0,9462; AUC(decided) 0,9991 | **aynı** | yok |
| REAL 700 temiz (82 ham çıkarılmış, 618) | 285 quarantine, 85 warning, 233 safe, 15 insufficient; qR 0,7308; wR 0,9462 | **aynı** | yok |
| synth_realistic 150 | 129 quarantine, 20 warning, 1 safe; qR 0,8600; wR 0,9933 | 128 quarantine, 21 warning, 1 safe; qR 0,8533; wR 0,9933 | 1 e-posta quarantine→warning (skor 88,1; header-spoof uyarısı korunuyor) |
| synth_crude 100 | değişmedi | değişmedi | yok |
| synth_legit 100 | 100 safe | 100 safe | yok |

`synth_realistic`'teki tek fark `sr_0047`: From `hesap@turkiye.gov.tr` sahte bir e-Devlet phishing'i; daha önce hatalı `display-brand +15` sayesinde `rule_delta=25` olup `metin + güçlü kural + URL` dalından karantinaya düşüyordu. Artık `display-brand` yok (doğru: display, beyan edilen domainle aynı), `rule_delta=15`, bant `warning 88.1` ve politika *“başlık doğrulama hatası (spoof kanıtı)”*. Yani uyarı+ recall değişmedi (150/150), yalnızca bir örnek quarantine yerine yüksek skorlu warning oldu. Gerçek phishing (REAL 700) metrikleri hiç değişmedi.

### 5.5 Test doğrulaması

- `node tools/realistic_legit_regression_test.js`: **21 PASS / 0 FAIL** (güvenlik paketine dâhil edildi)
- `node tools/run_security_tests.mjs`: **20/20 passed**
- `headers_test.js`: 22/22; `pipeline_headers_test.js`: 8/8; `header_trust_test.js`: **17/17**; `security_scoring_test.js`: PASS; `relations_fp_test.js`: PASS; `url_defang_test.js`: 10/10; `aux_model_test.js`: PASS.

### 5.6 Ek gerçek-vaka düzeltmesi: Gmail A-R'de çoklu DKIM imzası (Hawk Host)

Kullanıcı tarafından iletilen gerçek bir Hawk Host e-posta doğrulama mesajının Gmail ham başlığında `Authentication-Results` iki `dkim=pass` satırı içeriyordu (`mandrillapp.com` + `hawkhost.com`). `headers.js` `receiverResult()` aynı yöntemin (`dkim`) ikinci kez geçmesini geçersiz sayıp tüm alıcı kanıtını `trusted=false` yapıyordu; oysa Gmail'de ESP + gönderen domaini için birden fazla DKIM imzası normaldir. `dkim` için çoklu kayıt kabul edildi; `spf/dmarc/arc` tekilliği korundu ve `pickAuth()` fail önceliği sayesinde `dkim=fail` + `dkim=pass` birlikte gelirse sonuç yine `false` kalıyor. Regresyon testleri eklendi (17/17).

Not: Bu düzeltme Hawk Host mesajında `header_trusted=true`, `SPF ✓ · DKIM ✓ · DMARC ✓ · hizalı · alıcı kanıtı` ve `rule_delta=-25` sağlar. Ek politika düzeltmesiyle (§5.7) aynı-domain + güçlü yapısal URL bayrağı olmayan doğrulanmış vakalar karantinaya değil uyarıya düşer; Hawk Host artık `warning 79.9` bandındadır. Ham EML import modunda (A-R güvenilmez) karantina muhafazakâr olarak korunur (`quarantine 82.4`).

### 5.7 Politika: doğrulanmış aynı-domain + güçlü yapısal bayrak yok → karantina değil uyarı

`scoring.js` içinde `verifiedSameDomainNoStrong` koşulu eklendi:

- `hdrOk` (alıcı kaynaklı SPF+DKIM+DMARC hizalı doğrulama),
- en riskli URL'nin kayıtlı alan adı = gönderenin kayıtlı alan adı (`sameSenderReg`),
- güçlü yapısal URL bayrağı yok (`nStrong === 0`; `giriş/ödeme yolu` gibi zayıf bayraklar serbest),
- istihbarat kaydı yok (`!intel`), display-name marka uyuşmazlığı yok (`!dbHit`).

Bu koşullarda başlangıçta `quarantine` olan bant `warning`'e indirilir, skor en fazla **79.9**'a sınırlanır ve politika `“alıcı doğrulandı + aynı domain + güçlü yapısal URL kanıtı yok (karantina → uyarı)”` olur. Sonraki `counterEvidence`/`hdrOk` bastırma adımları bu vakayı tekrar `safe`'e düşüremez; güçlü yapısal bayrak (ör. çalıştırılabilir dosya), intel veya ek riski varsa karantina korunur.

**Neden otomatik safe değil?** Saldırgan kendi domainini alıp SPF/DKIM/DMARC'ı kendi domaini için geçerli kılarak aynı `/verify/<token>` yapısını kurabilir; bu yüzden politika en fazla uyarı verir, `safe` vermez. Hawk Host (alıcı doğrulamalı) artık `warning 79.9`; EML import'ta `quarantine 82.4`.

---

## 6. Kalan kusurlar, sınırlılıklar ve dürüst yorum

### 6.1 Tanı probe'u: doğrudan kurumsal şifre sıfırlama (trusted uyarı, EML karantina)

20'lik resmî setin dışında, kök neden doğrulaması için `probes/PROBE-01_direct_corp_reset.eml` üretildi: popüler olmayan `ornekfirma.com.tr` alan adından, `Fwd` olmadan doğrudan gelen, aynı-domain uzun token URL'li şifre sıfırlama e-postası.

| Mod | Önce | Sonra | Skor | pText | URL | Kural | Bayrak |
|---|---|---|---:|---:|---:|---:|---|
| EML import | quarantine | **quarantine** | 80 | 0,9807 | 100,0 | 0 | — |
| Trusted-auth | quarantine | **warning** | 79,9 | 0,9807 | 100,0 | 0 | — |

Politika sonrası:
- Trusted Gmail modunda alıcı SPF+DKIM+DMARC hizalı doğrulanıyor, link aynı kayıtlı domainde ve güçlü yapısal URL bayrağı yok → karantina **warning 79,9**'a iniyor (§5.7).
- EML import modunda A-R güvenilmez sayıldığı için `hdrOk=false`; politika uygulanmıyor ve karantina muhafazakâr olarak korunuyor.
- `şifre sıfırlama` işlemsel negatif kuralı burada URL modeli 100 verdiği ve domain popüler olmadığı için uygulanmıyor (`rule_delta=0`); bu yüzden EML modunda karantina `urlScore >= 95 && famText` dalından geliyor.
- Otomatik `safe` verilmiyor: saldırgan kendi domainini alıp SPF/DKIM/DMARC'ı kendi domaini için geçerli kılıp aynı domainli uzun token URL'li “şifre sıfırlama” sayfası kurabilir. Uyarı bandı bu nedenle bilinçli taviz; gerçek ayrım için kurumsal domain allowlist'i/kişi grafiği gerekir.

### 6.2 EML import modunda 2 uyarı kalıyor (tasarım gereği muhafazakâr)

- `ACC-04` (Trendyol şifre sıfırlama): pText **0,9509**, kural -25, URL 36,5, 0 bayrak → `textAdj >= 0,95` eşiği nedeniyle `warning 62.5`.
- `BANK-02` (İş Bankası şifre sıfırlama): pText **0,9698**, kural -25, URL 43,7, 0 bayrak → `warning 64.7`.

EML import modunda `Authentication-Results` güvenilmez sayıldığı için `counterEvidence` (hdrOk şartı) devreye girmiyor; trusted Gmail modunda `ACC-04` ve `BANK-02` **safe 34** oluyor. Yani bu iki uyarı offline `.eml` analizinin muhafazakâr doğasının sonucudur; canlı Gmail yolunda görülmüyor. Yine de kullanıcı `.eml` dosyası içe aktarırsa yüksek metin benzerliği yüzünden “sınırlı kanıt (uyarı)” görebilir. Bu, auth beyanlarını güvenmeme ilkesinin bilinçli bedelidir.

### 6.3 URL modeli uzun token URL'lerde aşırı güvenli (yapısal kırılganlık)

20 e-postanın **7'sinde** etkin URL skoru ≥94,9:

| E-posta | Etkin URL skoru | URL bayrağı | Sonuç |
|---|---:|---|---|
| ACC-02 Microsoft | 100,0 | — | safe (pText düşük) |
| ACC-03 Fwd kurumsal | 100,0 | — | safe (pText düşük) |
| VER-03 Üniversite | 100,0 | giriş/ödeme yolu | safe (pText düşük) |
| PAY-02 Enerjisa | 99,9 | giriş/ödeme yolu | safe (pText düşük) |
| PAY-03 B2B fatura | 100,0 | — | **warning** (BEC kuralı; önce quarantine) |
| CORP-01 bordro | 99,9 | — | safe (pText düşük) |
| CORP-02 Teams | 94,9 | — | safe (pText düşük) |

Bunlardan **5'i sıfır URL bayrağıyla ≥94,9** alıyor. Yani URL modeli, bilinmeyen domainlerde uzun token/query gördüğünde neredeyse kesin “phishing” diyor. Popüler aynı-domain linklerde `analyzeUrls` skoru yarıya indirdiği için (Trendyol, İş Bankası, e-Devlet vb.) kurtuluyoruz; bilinmeyen kurumsal domainlerde bu indirim yok. Metin olasılığı yükseldiğinde (PAY-03'te %72,4) karantina riski doğuyor. Bu, model yeniden eğitilmeden tamamen çözülemez; yapılan scoring guard yalnız aynı-domain + sıfır bayrak + güçlü kural/negatif bağlam sınıfını kapatıyor.

### 6.4 Diğer sınırlılıklar

- Bu set **sentetiktir**; etiketler ve senaryolar aynı çalışma tarafından yazıldı, bağımsız gerçek kullanıcı gelen kutusu değildir. 20 örnek istatistiksel güç için küçüktür; oranlar (ör. %5) genellenemez.
- 2015–2022 unseen Nazario, 238 aux eğitim örtüşmesi, modern Türkçe meşru e-posta eksikliği ve canlı 3 sağlayıcı saha testi gibi açık konular bu benchmark kapsamında değildir; önceki belgelerdeki sınırlılıklar geçerlidir.
- Trusted-auth modu, Gmail API'nin `mx.google.com` alıcı başlığını doğruladığı varsayımına dayanır. DOM adaptörleri veya farklı sağlayıcılar bu yolu sağlamıyorsa davranış EML moduna (daha uyarıcı) yaklaşır.
- `PAY-03` trusted modda **warning** kalıyor; bu bir hata değil, IBAN değişikliği + “ödeme talimatı” + “ekteki fatura” ifadeleri için beklenen BEC uyarısıdır.
- `synth_realistic`'te 1 örnek quarantine→warning düştü; uyarı+ recall korunuyor, gerçek 700 metriği değişmiyor, ancak bu tür sentetik setlerde bant dağılımı ufak oynayabilir.

---

## 7. Sonuç

- **20 realist meşru e-postada karantina yanlış pozitifi:** önce **1/20 (%5)** → sonra **0/20**; trusted Gmail modunda uyarı+ **3/20 (%15) → 1/20 (%5)** (kalan tek uyarı bilinçli BEC/IBAN uyarısı).
- **Kritik resmî marka/görünen ad hataları** (`İş Bankası`, `e-Devlet`) düzeltildi; bunlar yalnız bu 20'lik sette değil, canlı Gmail'de her resmî banka/kamu e-postasını uyarıya düşürebilecek sistematik hatalardı.
- **“Yapısal kanıt yokken ham URL skoru karantina açamaz”** ilkesi aynı-domain + güçlü kural/negatif bağlam sınıfında uygulandı; gerçek 700 ölçümü bozulmadı.
- **Doğrulanmış aynı-domain + güçlü yapısal bayrak yok** politikası eklendi: hawkhost benzeri doğrulama e-postaları ve PROBE-01 trusted modda karantina yerine **warning 79,9**; EML import muhafazakâr olarak karantinada kalıyor. Otomatik `safe` bilinçli olarak verilmiyor.
- **Kalan en önemli kusur:** ham EML import'ta (A-R güvenilmez) popüler olmayan kurumsal domainden doğrudan gelen uzun token URL'li şifre sıfırlama e-postası hâlâ karantinada (PROBE-01) ve URL modeli uzun token URL'lerde aşırı güvenli.
- **Genel hüküm:** 20'lik realist set, projenin önceki 100 meşru şablonluk sete göre daha zorlayıcıdır ve 3 gerçek hata + 2 ek gerçek-vaka düzeltmesi (çoklu DKIM A-R, doğrulanmış aynı-domain karantina→uyarı politikası) çıkarmıştır; düzeltmelerden sonra popüler marka/kurumsal/kamu senaryolarında karantina FP'si yoktur. Ancak URL modelinin uzun token aşırı güveni nedeniyle “meşru e-posta FP'si tamamen çözüldü” denemez.
