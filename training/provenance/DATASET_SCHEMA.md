# DATASET ŞEMASI — Olta Avcısı E-posta Sınıflandırıcı

> Sürüm: v0.1 · Tarih: 02.11.2026 · İlke: **Train/serve parity** — eğitimdeki her alan, tahmin anında Gmail API'den üretilebilir olmalı.

---

## 1. Ana Dosyalar

| Dosya | Format | İçerik | Kullanım |
|---|---|---|---|
| `emails.jsonl` | JSON Lines, UTF-8 | 1 satır = 1 e-posta (ana şema) | Tek doğru kaynak (master) |
| `emails.parquet` | Parquet | `emails.jsonl` + türetilmiş sayısal sütunlar | Hızlı eğitim/değerlendirme |
| `links.jsonl` | JSON Lines | 1 satır = 1 URL (link modeli için ayrı set) | URL RandomForest eğitimi |
| `splits.json` | JSON | `{train: [id...], val: [...], test: [...]}` donmuş bölme | Tekrar üretilemez bölme |

JSONL seçilme nedeni: gövdede satır sonu/virgül/ünlem bol; CSV quoting hatalarıyla uğraşmamak için master JSONL, eğitimde pandas ile parquet/CSV'ye çevrilir.

---

## 2. Sütun Şeması (emails.jsonl)

### A) Yönetişim / kimlik (model GİRDİSİ DEĞİL)
| Sütun | Tip | Örnek | Not |
|---|---|---|---|
| `id` | string | `finans_0007` | Benzersiz |
| `dataset_version` | string | `v0.1` | Sürüm takibi |
| `source` | enum | `volunteer` / `own` / `llm` / `translate` / `enron` / `nazario` / `spamassassin` / `kaggle` | **Asla feature olmaz** (leakage) |
| `area` | enum/null | `finans`, `eticaret`, `egitim`, `kurumsal`, `devlet`, `sosyal`, `fatura` | Sadece analiz/denge için |
| `lang` | enum | `tr` / `en` | Per-dil metrik için |
| `collected_at` | ISO8601 | `2026-11-02` | |
| `annotator` | string/null | `hoca` / `ogrenci` | Gönüllü veride izlenebilirlik |
| `pii_masked` | bool | `true` | Anonimleştirme uygulandı mı |

### B) Etiket (hedef)
| Sütun | Tip | Değerler | Not |
|---|---|---|---|
| `label` | enum | `legit` / `phishing` / `spam` | **Ana hedef** |
| `is_malicious` | 0/1 | `label != legit` | Türetilmiş; ikili deneyler için |
| `phishing_type` | enum/null | `bank` `cargo` `gov` `edu` `social` `billing` `other` | Metadata; stratified analiz için, feature değil |

### C) Bölme
| Sütun | Tip | Not |
|---|---|---|
| `split` | enum | `train` / `val` / `test` — **dondurulur**, sonradan değişmez |
| `dup_group` | string | Near-duplicate kümesi; aynı grup tek split'te kalır (leakage önlemi) |

### D) İçerik (ham)
| Sütun | Tip | Örnek | Not |
|---|---|---|---|
| `subject` | string | `ACİL: Hesabınız askıya alındı` | Konu |
| `body_raw` | string | `(HTML→text öncesi arşiv)` | Arşiv; model görmez |
| `body_clean` | string | `Sayın müşterimiz ... __URL__ ... [IBAN] ...` | **Model girdisi**; HTML yok, URL→`__URL__`, PII→token |
| `from_display` | string/null | `Garanti BBVA Güvenlik` | Görünen ad |
| `from_addr` | string/null | `guvenlik@garanti-dogrulama.com` | Adres |
| `from_domain` | string/null | `garanti-dogrulama.com` | Türetilmiş |
| `reply_to` | string/null | `destek@baska-domain.com` | Uyuşmazlık sinyali |
| `return_path` | string/null | `bounce@baska-domain.com` | Envelope sender |
| `links` | string[] | `["https://garanti-dogrulama.com/giris"]` | Normalize edilmiş (defang çözülmüş) |
| `link_count` | int | `3` | Türetilmiş |
| `has_attachment` | bool | `false` | API'den |
| `received_at` | ISO8601/null | `2026-11-02T09:14:00+03:00` | Gönderim zamanı |

### E) Kimlik doğrulama (API'den, eksik olabilir)
| Sütun | Tip | Değerler |
|---|---|---|
| `auth_spf` | enum/null | `pass` / `fail` / `softfail` / `none` / `neutral` |
| `auth_dkim` | enum/null | `pass` / `fail` / `none` |
| `auth_dmarc` | enum/null | `pass` / `fail` / `none` |
| `has_auth_data` | bool | Header var mı (yoksa imputation değil, indicator) |

### F) Thread bağlamı
| Sütun | Tip | Not |
|---|---|---|
| `thread_length` | int/null | Thread'deki mesaj sayısı |
| `is_first_contact` | bool/null | `thread_length == 1` ise true |

### G) Türetilmiş sayısal özellikler (model girdisi — `features.py`'de tek fonksiyon)
| Sütun | Hesap |
|---|---|
| `word_count` | `body_clean.split()` |
| `char_count` | `len(body_clean)` |
| `uppercase_ratio` | Büyük harf / toplam harf |
| `exclamation_count` | `body_clean.count('!')` |
| `question_count` | `?` sayısı |
| `urgency_hits` | TR+EN aciliyet sözlüğü ("acil", "hemen", "24 saat", "askıya", "urgent"...) |
| `money_hits` | `TL`, `₺`, `$`, "ödeme", "tutar", "iade" |
| `iban_hits` | `[IBAN]` token sayısı |
| `tckn_hits` | `[TCKN]` token sayısı |
| `phone_hits` | `[TEL]` token sayısı |
| `url_in_body_count` | `__URL__` sayısı |
| `iban_valid_count` | mod-97 doğrulamasından geçen IBAN sayısı |
| `iban_invalid_count` | checksum'ı geçmeyen IBAN sayısı |
| `phone_type` | `mobile` / `landline` / `corporate_444_850` / `premium_900` / `foreign` / `none` |
| `phone_count` | Telefon sayısı |
| `tckn_valid` | TCKN checksum geçerli mi (0/1) |
| `generic_salutation` | "Sayın Müşterimiz" tipi selamlama var mı (0/1) |
| `turkish_char_ratio` | çğıöşü / toplam harf |
| `digit_ratio` | Rakam / toplam karakter |
| `avg_word_len` | Ortalama kelime uzunluğu |
| `has_reply_prefix` | Konu `Re:` / `Ynt:` ile başlıyor mu |

### H) Link modeli (links.jsonl — ayrı dosya)
| Sütun | Tip | Not |
|---|---|---|
| `url_id` | string | |
| `url` | string | normalize edilmiş |
| `url_label` | 0/1 | 1 = phishing |
| `domain`, `registered_domain`, `tld` | string | |
| `age_days` | int/null | WHOIS |
| `f0..f21` | float | Referans projedeki 22 URL özelliği |
| `source`, `split`, `dup_group` | | Email setiyle aynı disiplin |

---

## 3. Model Girdisi Nasıl Kurulur?

```python
# TEK kaynak: preprocess.py — eğitimde de, tahminde de AYNI fonksiyon
def build_text(row):
    return f"{row['subject']}\n{row['body_clean']}"

# TF-IDF: char_wb 3-5 + word 1-2, min_df=3, sublinear_tf=True
# Sayısal: yukarıdaki G grubu + auth bayrakları + thread + link özeti
# Model: hstack([tfidf_matrix, numeric_matrix]) -> LightGBM (kalibreli)
```

**Tahmin anında eklentiden gelen JSON birebir bu şemayı taşır:**
```json
{
  "subject": "...", "body_text": "...",
  "from": {"display": "...", "addr": "...", "domain": "..."},
  "reply_to": "...", "return_path": "...",
  "auth": {"spf": "fail", "dkim": "none", "dmarc": "fail"},
  "links": ["https://..."], "thread_length": 1,
  "received_at": "2026-11-02T09:14:00+03:00"
}
```
Eksik alanlar `null` + `has_*` indicator ile temsil edilir; 0 ile doldurulmaz.

---

## 4. Kritik Kurallar (bunlar atlanırsa CV skoru yalan olur)

1. **Leakage sütunları feature olmaz:** `source`, `area`, `annotator`, `dataset_version`, `collected_at`. Bunları koyarsan model "LLM maili mi gerçek mi" öğrenir, phishing öğrenmez.
2. **URL'ler gövdede `__URL__` olur.** URL sinyali ayrı link modelinde işlenir; böylece defang (`hxxps://...[.]`) ile gerçek link arasındaki format farkı metin modelini bozmaz.
3. **PII maskeleri token olarak KALIR** (`[IBAN]`, `[TCKN]`, `[TEL]`). Bunlar phishing'in en güçlü sinyalleridir ("IBAN'ınızı girin"), silinirse model kör kalır.
4. **Dedup:** `body_clean` üzerinde TF-IDF cosine ≥ 0.90 olan çiftler aynı `dup_group`'a; split grup bazlı yapılır. Aksi halde %98 doğruluk görürsün ama gerçekte %80'sin.
5. **Gerçek test seti ayrı:** Türkçe held-out test (≈200) hiçbir eğitimde/artırımda kullanılmaz; sentetik test ayrı raporlanır.
6. **Hard negative zorunlu:** İçinde link + aciliyet + para geçen ama meşru mailler (OTP, e-fatura, kargo bildirimi). Bunlar yoksa model "link var = phishing" kısayolunu öğrenir.
7. **Sınıf dengesi (train):** ~%45 legit / %35 phishing / %20 spam. Test setinde doğal dağılıma yakın + yeterli pozitif.
8. **Metin uzunluğu:** `build_text` çıktısı 2.000 karakterde kırpılır (TF-IDF için yeterli); `body_raw` arşivde tam kalır.

---

## 5. Önerilen Hacimler (v1.0 hedefi)

| Set | TR | EN | Toplam |
|---|---|---|---|
| train | ~1.000 | ~12.000 | ~13.000 |
| val | ~200 | ~2.000 | ~2.200 |
| test (TR gerçek held-out) | ~200 | — | ~200 |
| test (genel) | ~100 sentetik | ~1.500 | ~1.600 |
| **Toplam** | | | **~17.000** |

Link seti: mevcut URL verileri (phishUrls/düzgün) + sentetik mail linkleri ≈ 10.000+ URL.

---

## 6. Doğrulama Scripti (her batch'te zorunlu)

`validate_schema.py` şunları assert eder:
- [ ] Her satırda zorunlu alanlar var; `label` enum içinde
- [ ] `split` her satırda dolu ve `splits.json` ile tutarlı
- [ ] Aynı `dup_group` iki farklı split'te yok
- [ ] `body_clean` içinde `http`/`hxxp` **ham URL yok** (hepsi `__URL__`)
- [ ] PII regex taraması temiz (TCKN/IBAN/telefon/e-posta gerçek değil)
- [ ] Sınıf dağılımı hedef bandında
- [ ] `word_count ≥ 20`, `char_count ≤ 4.000`
- [ ] TR sette `turkish_char_ratio > 0` (ASCII istisnaları işaretli)
- [ ] Link dosyasında `url_label` dengeli ve `dup_group` ayrık

---

## 7. Örnek Satır (emails.jsonl)

```json
{"id":"finans_0007","dataset_version":"v0.1","source":"llm","area":"finans","lang":"tr",
 "collected_at":"2026-11-02","annotator":null,"pii_masked":true,
 "label":"phishing","is_malicious":1,"phishing_type":"bank",
 "split":"train","dup_group":"dg_0142",
 "subject":"ACİL: Hesabınız askıya alındı - 24 saat içinde doğrulayın",
 "body_raw":"...","body_clean":"Sayın müşterimiz, hesabınızda şüpheli işlemler tespit edildi. 24 saat içinde __URL__ adresinden doğrulama yapmanız gerekmektedir. IBAN bilginiz: [IBAN]",
 "from_display":"Garanti BBVA Güvenlik","from_addr":"guvenlik@garanti-dogrulama.com",
 "from_domain":"garanti-dogrulama.com","reply_to":null,"return_path":null,
 "links":["https://garanti-dogrulama.com/giris"],"link_count":1,"has_attachment":false,
 "received_at":"2026-11-02T09:14:00+03:00",
 "auth_spf":"fail","auth_dkim":"none","auth_dmarc":"fail","has_auth_data":true,
 "thread_length":1,"is_first_contact":true,
 "word_count":87,"char_count":512,"uppercase_ratio":0.04,"exclamation_count":1,
 "question_count":0,"urgency_hits":3,"money_hits":0,"iban_hits":1,"tckn_hits":0,
 "phone_hits":0,"url_in_body_count":1,"turkish_char_ratio":0.11,"digit_ratio":0.01,
 "avg_word_len":5.6,"has_reply_prefix":false}
```

---

## 8. PII Maskeleme Mantığı — "veri gider" değil, "kimlik gider, sinyal kalır"

### Temel mantık
Maskeleme **silme değildir**; kimlik taşıyan **değeri**, aynı **tipte bir token** ile değiştirmektir. Model gövdenin tamamını görür; sadece "kimin" bilgisi "ne türden" bilgisine dönüşür.

**Önce:**
> Sayın **Ayşe Demir**, hesabınız **0532 123 45 67** numaralı telefonla doğrulanacak. IBAN: **TR33 0006 1005 1978 6457 8413 26**. Hemen giriş yapın: hxxps://garanti-dogrulama[.]com

**Sonra:**
> Sayın **[AD]**, hesabınız **[TEL]** numaralı telefonla doğrulanacak. IBAN: **[IBAN]**. Hemen giriş yapın: hxxps://garanti-dogrulama[.]com

Phishing sinyali olan her şey yerinde: aciliyet, IBAN talebi, sahte domain. Sadece Ayşe Demir'in kimliği gitti.

### Ne maskelenir / ne KALIR
| Maskelenir (kimlik) | KALIR (sinyal — dokunulmaz) |
|---|---|
| TCKN → `[TCKN]` | Gövdenin tamamı, cümle yapısı |
| IBAN → `[IBAN]` | Marka adları (Garanti, PTT, e-Devlet) |
| Telefon → `[TEL]` | **Sahte phishing domainleri** (`garanti-dogrulama.com`) |
| E-posta yerel kısmı → `[MAIL]` (domain kalır) | Linkler, yollar, TLD |
| IP → `[IP]` | Tarih, saat, tutar (₺) |
| Kişi adı → `[AD]`, adres → `[ADRES]` (manuel) | Para/aciliyet/tehdit kalıpları |

### Neden bu ML için DAHA İYİ?
1. **Overfit/leakage önler:** Model "Ayşe Demir" veya tek bir IBAN'ı ezberleyemez; "IBAN isteniyor" örüntüsünü öğrenir.
2. **Genelleme artar:** Gerçek testte farklı isim/IBAN'lar gelecek; token'lı eğitim bu farkı yok eder.
3. **Sinyal açık hale gelir:** `iban_hits`, `tckn_hits`, `phone_hits` sayısal özellikleri doğrudan bu tokenlardan üretilir — maskeleme, özelliği **görünür** yapar.

### Nasıl maskelenir (mekanik)
- **Regex (otomatik):** TCKN, IBAN, telefon, e-posta, IP — `preprocess.py` içinde tek fonksiyon.
- **Manuel (v1):** kişi adı + açık adres — 1.000-2.000 mail için elle/yarı otomatik yeterli.
- **Deterministik:** aynı girdi → aynı çıktı; maskeler asla rastgele değil.
- `pii_masked: true` = "bu satırda maskeleme koştu" bayrağı; veri silindi anlamına gelmez.

### Kritik: aynı maskeleme TAHMİN ANINDA da çalışır
Model eğitimde `[IBAN]` görüyorsa, tahminde de görmeli:
```
Eklenti ham metni gönderir → sunucuda preprocess.py → [IBAN]/[TCKN]/[TEL] → model
```
Bu yüzden maskeleme bir "veri seti süsü" değil, **pipeline'ın parçasıdır**. Aksi halde train/serve uyumsuzluğu (gerçek mailde `TR33...` görüp şaşırma) oluşur.

### Ham veri nerede durur?
- `body_raw` yalnızca **yerel, şifreli arşivde** tutulur (denetim/gerektiğinde ibraz için); dataset'e, repoya, sunuma **girmez**.
- Gönüllü verisinde: ham kopya maskeleme sonrası silinir veya şifreli saklanır; gönüllüye bu bilgi formda yazılır (KVKK).

