# Gmail + Proton Mail Test Rehberi

Bu rehber, eklentiyi kurup iki webmailde uçtan uca test etmek için adım adım talimat ve
beklenen sonuçları içerir. Sürüm: eklenti 3.5.11 (Gmail + Proton adaptörleri). OAuth opsiyoneldir; DOM/`.eml` yolları oturumsuz çalışır.

---

## 0. Ön koşullar

1. **Sunucu gerekmez.** Analiz tamamen eklentinin içinde çalışır (modeller, PSL, istihbarat pakette).
   Gmail karantinası/toplu taraması için Google OAuth bağlantısı kullanılır (opsiyonel).
   Bağlantı kurulmadan da mail analizi ve uyarı bandı çalışır; OAuth yalnızca
   etiketleme ve toplu tarama içindir.

2. Eklentiyi yükle:
   - `chrome://extensions` → Geliştirici modu → **Load unpacked**
   - Klasör: `C:\Users\pentester\Desktop\oltaavcisi\extension`
   - Gmail ve Proton sekmelerini yenile (content script yüklensin).

3. Motor sağlığını doğrula:
   - Bir mail aç → banner ~1–2 sn içinde görünmeli.
   - Görünmezse: sayfada F12 → Console → `[Olta Avcısı]` satırlarına bak.

---

## 1. Gmail testi

| Adım | Beklenen |
|---|---|
| Gmail'de bir mail aç | ~1–2 sn içinde mailin üstünde banner |
| Banner başlığı | `Güvenli görünüyor` / `ŞÜPHELİ MAİL` / `OLTALAMA ŞÜPHESİ` + skor |
| Meta satırı | `Gmail · metin %X · link Y/100 · kural ±Z · model v6-svc_platt` |
| "Neden?" | Gerekçe listesi açılır (ör. "Domain'de tire var", "URL kanıtı güçlü") |
| "Kopyala" | JSON rapor panoya kopyalanır (test/rapor için) |
| Popup → Sayfa | `Gmail · konu N · gövde M · link K · karantina destekli` |
| Zararlı linkli mail | link skoru yüksek; bant uyarı/karantina |

**Karantina testi (Gmail + OAuth):**
1. Popup → **Bağlan** (mock modda anında bağlanır).
2. Zararlı mailde **Karantinaya al** → "Karantinaya alındı ✓".
3. Gmail'de `OltaAvcısı/Karantina` etiketi oluşur, mail gelen kutusundan çıkar.

---

## 2. Proton Mail testi

Proton uçtan uca şifreli: içerik yalnız tarayıcıda çözülür. Eklenti DOM/iframe üzerinden okur;
**hiçbir veri Proton'a veya başka yere gönderilmez**.

| Adım | Beklenen |
|---|---|
| `https://mail.proton.me` → giriş → bir mail aç | ~1–2 sn içinde banner |
| Meta satırı | `Proton Mail · metin %X · link Y/100 ...` |
| Popup → Sayfa | `Proton Mail · konu N · gövde M · link K` |
| "Karantinaya al" | **Görünmez** (Proton'da API yok); "Kopyala" vardır |
| "Gelen kutusunu tara" | "Proton'da toplu tarama yok..." uyarısı |

### Proton'da gövde okunamazsa
Proton, mail gövdesini `iframe` içinde gösterebilir. Eklenti sırayla dener:
1. `[data-testid="message-content"]` / `.message-content`
2. `iframe` → `contentDocument`
3. `iframe[srcdoc]` → ayrıştırma
Hepsi başarısızsa banner'da **"Not: gövde iframe'i okunamadı (sandbox kısıtı)"** yazar.

Bu durumda tanı için:
1. Proton sekmesinde **F12 → Console**.
2. `[Olta Avcısı]` satırını bul: `{adapter:"proton", subjectLen, bodyLen, links, warnings}`.
3. Bu satırı (içerik yok, yalnız uzunluklar) bana ilet; seçiciyi güncelleyelim.

---

## 3. Regresyon / uç durumlar

| Senaryo | Beklenen |
|---|---|
| Sunucu kapalı | Gri banner: "sunucuya ulaşılamadı" + **Tekrar dene** |
| Link içermeyen mail | Banner çıkar, link katkısı 0 |
| Çok uzun mail (>20k karakter) | Analiz çalışır (gövde 20k'ya kırpılır) |
| Mail listesi (mail açık değil) | Banner çıkmaz, hata yok |
| Sekme değiştirme (SPA) | Yeni mailde banner yenilenir |
| Gmail arayüz dili İngilizce | Seçiciler dilden bağımsız (`h2.hP`, `div.a3s`) |
| Proton arayüz dili İngilizce | `data-testid` seçicileri dilden bağımsız |

---

## 4. Otomatik testler (kod tarafı)

```powershell
cd C:\Users\pentester\Desktop\oltaavcisi

# Tüm güvenlik suite'leri
node tools/run_security_tests.mjs   # 17/17 PASS beklenir

# Adaptörler (jsdom): Gmail, Proton, iframe, genel, dayanıklılık
node tools/adapter_test.js

# Yardımcılar (yönlendirme çözme, link, bant, payload)
node extension/test_util.js
```

---

## 5. Bilinen sınırlar (bu sürüm)

1. **Analiz sunucusuz.** Model + 38 URL özelliği + kurallar + istihbarat tarayıcıda.
   Yerel köprü yalnız Gmail API (tarama/karantina) içindir; kapalıyken de analiz çalışır.
2. **Proton'da toplu tarama yok.** E2E şifreleme nedeniyle sunucu tarafı erişim yok; tek tek mail
   açıldığında analiz edilir.
3. **Proton'da karantina yok.** Etiketleme API'si yok; yalnız uyarı + rapor kopyalama.
4. **Proton iframe sandbox** bazı sürümlerde gövdeyi okutmayabilir; yukarıdaki tanı adımı.
5. Gmail karantinası için OAuth bağlantısı gerekir (Chrome/Edge'de `chrome.identity`; Brave/Arc'ta
   Ayarlar → Web OAuth Client ID). Bağlanmadan da analiz ve uyarı bandı çalışır.

---

## 6. Test kaydı şablonu

| Tarih | Webmail | Mail türü | Bant | Skor | Gövde okundu? | Not |
|---|---|---|---|---|---|---|
| | Gmail | meşru bülten | | | | |
| | Gmail | oltalama | | | | |
| | Proton | meşru | | | | |
| | Proton | oltalama | | | | |
| | Proton | iframe gövde | | | | |
