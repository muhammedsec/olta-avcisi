# Olta Avcısı — 3.5.14 Kanal Ablasyonu ve Ek Deney Durumu (24 Aralık 2026)

## 1. Yöntem

- Değerlendirme kodu: `v3.5.14` etiketi (`2746ce5fc00f40eea8a4664174595083de06e2cb`), geçici worktree kopyası.
- Değerlendirme seti: `tools/eval/corpus/` 1.050 EML; ana metrik REAL 700 (400 phishing + 300 ham).
- Ablasyon seçenekleri worktree `pipeline.js` içinde eklendi:
  - `--nourl`: skorlamaya giren URL kanalı sıfırlandı (URL skoru 0, URL bayrağı yok, intel yok); kural motoru link listesini görmeye devam etti.
  - `--norule`: `mail_rules` delta'sı, display-brand, relay bağlamı sıfırlandı; başlık kanalı (SPF/DKIM/DMARC/ARC, spoof tabanı) açık kaldı.
  - `--noaux`: ikincil metin modeli (`mail_aux`) kapatıldı (mevcut `--noaux` davranışı).
- Tüm çalıştırmalar aynı 1.050 EML üzerinde, aynı sırayla, 3.5.14 kodunun kendi modelleriyle yapıldı.

## 2. Ana tablo (REAL 700; yetersizler karar metriklerinin dışında)

| Yapılandırma | Toplam | Karar verilebilir | Karantina P | Karantina R | Karantina F1 | Karantina FPR | Uyarı+ R | Uyarı+ FPR | AUC (karar) | AUC (700) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Tam sistem (3.5.14) | 700 | 680 | 1,000 | 0,707 | 0,829 | 0,000 | 0,909 | 0,003 | 0,9982 | 0,9948 |
| URL kanalı kapalı (`--nourl`) | 700 | 667 | - | 0,000 | 0,000 | 0,000 | 0,520 | 0,003 | 0,9948 | 0,9941 |
| Kural kanalı kapalı (`--norule`) | 700 | 676 | 1,000 | 0,709 | 0,830 | 0,000 | 0,890 | 0,003 | 0,9978 | 0,9917 |
| Aux model kapalı (`--noaux`) | 700 | 676 | 1,000 | 0,560 | 0,718 | 0,000 | 0,762 | 0,003 | 0,9946 | 0,9935 |

Bant dağılımları (REAL 700):

| Yapılandırma | Karantina | Uyarı | Güvenli | Yetersiz |
|---|---:|---:|---:|---:|
| Tam sistem | 273 | 79 | 328 | 20 |
| `--nourl` | 0 | 195 | 472 | 33 |
| `--norule` | 271 | 70 | 335 | 24 |
| `--noaux` | 214 | 78 | 384 | 24 |

## 3. Yorum

- **URL kanalı karantina için zorunlu:** Kapatıldığında iki bağımsız kanıt ailesi kapıları açılmıyor; karantina 0'a düşüyor, uyarı+ recall %90,9'dan %52,0'e iniyor. Modelin skor katkısı yanında karantina kapılarının yapısal olarak URL kanıtına bağlı olması da bu farkı büyütüyor.
- **Kural kanalı uyarı+ recall'a katkı veriyor:** Kapatıldığında karantina recall neredeyse aynı kalıyor (%70,7 → %70,9); uyarı+ recall %90,9 → %89,0 düşüyor. Kural kanalı ağırlıklı olarak sınır vakaları uyarı bandına taşıyor.
- **Aux modeli belirgin katkı sağlıyor:** Kapatıldığında karantina recall %70,7 → %56,0, uyarı+ recall %90,9 → %76,2 düşüyor; yani ikincil metin modeli özellikle İngilizce/klasik phishing desenlerinde ana metin modelinin açığını kapatıyor.
- **Yanlış pozitif disiplini korunuyor:** Tüm varyantlarda karantina FPR 0,000; uyarı+ FPR 0,003 seviyesinde kaldı. Ancak yetersiz sayısı değiştiği için karar verilebilir paydası varyantlar arasında farklıdır (667–680); bu, karşılaştırmada dikkate alınmalıdır.

## 4. Sonuç dosyaları

- `test-results/ablation_3.5.14_full.jsonl`
- `test-results/ablation_3.5.14_nourl.jsonl`
- `test-results/ablation_3.5.14_norule.jsonl`
- `test-results/ablation_3.5.14_noaux.jsonl`
- `test-results/ablation_3.5.14_summary.json`
- `test-results/field_test_3.5.14_local_scores.json`

## 5. Diğer hocа maddeleri — durum

- **Saha testi 3.5.14 tekrarı:** Canlı Gmail/Proton/Outlook hesaplarına erişim gerektirdiği için otomatik yapılamadı. 11 şablonun 3.5.14 koduyla yerel skorları `field_test_3.5.14_local_scores.json` dosyasına kaydedildi; üç sağlayıcıdaki canlı açma/skor notu kullanıcı tarafından tamamlanmalıdır.
- **Modern meşru 300 e-posta:** Kullanıcının/ailesinin posta kutusundan izinli, PII temizlenmiş veri gerektiriyor; bu oturumda erişilemediği için toplanmadı.
- **Ek ve başlık kanalları:** Yeni 50–100 dosyalık etiketli ek seti oluşturulmadı; mevcut güvenlik/ek test paketleri 19/19 geçmeye devam ediyor.
