# Olta Avcısı

Olta Avcısı, e-posta ile gelen oltalama (phishing) ve zararlı yazılım teslim zincirini **cihaz üzerinde**, sunucuya veri göndermeden inceleyen bir Chromium (Manifest V3) eklentisidir.

- Gmail, Proton Mail ve Outlook Web arayüzleri ile `.eml`, URL ve ekleri tek analiz hattına alır.
- Metin, URL, kural, başlık ve ek olmak üzere beş kanıt kanalını kanıt-ağırlıklı skorlama ve iki bağımsız kanıt ailesi kuralıyla birleştirir.
- ZIP/OOXML, RTF, OLE/CFB, PDF, LNK, HTML/SVG ve QR içeriğini statik olarak ayrıştırır; dosyayı çalıştırmaz.
- E-posta içeriği, ekler ve analiz sonucu cihazdan çıkmaz; telemetri ve uzaktan model indirmesi yoktur.

## Rapor

- [Teknik rapor (HTML)](report.html)
- [Teknik rapor (PDF)](OltaAvcisi_Proje_Raporu_2026.pdf)

GitHub Pages: https://muhammedsec.github.io/olta-avcisi/

## Nasıl kullanılır?

### 1. İndirme

Eklenti paketini GitHub Releases sayfasından indirin:

- Sürüm sayfası: https://github.com/muhammedsec/olta-avcisi/releases/latest
- Doğrudan paket: https://github.com/muhammedsec/olta-avcisi/releases/download/v3.5.14/OltaAvcisi-3.5.14-client.zip

İndirdiğiniz `OltaAvcisi-3.5.14-client.zip` dosyasını bir klasöre çıkarın. Zip içinde `extension` klasörü bulunur.

### 2. Kurulum (Chrome / Edge)

1. Tarayıcıda `chrome://extensions` adresini açın (Edge için `edge://extensions`).
2. Sağ üstteki **Geliştirici modu** anahtarını açın.
3. **Paketlenmemiş öğe yükle** düğmesine tıklayın.
4. Zip'ten çıkardığınız klasördeki **`extension`** klasörünü seçin.
5. Eklenti listesinde **Olta Avcısı** görünür; simgesini araç çubuğuna sabitleyebilirsiniz.

### 3. Kullanım

1. Gmail, Proton Mail veya Outlook Web'de bir e-postayı açın.
2. Olta Avcısı e-postayı cihaz içinde analiz eder; sonuç e-postanın üstünde banner olarak gösterilir.
3. Banner'da skor, risk bandı (Güvenli / Uyarı / Karantina / Yetersiz) ve gerekçeler yer alır.
4. Araç çubuğundaki Olta Avcısı simgesine tıklayarak popup'tan da analiz yapabilir; `.eml` dosyası veya URL analiz edebilirsiniz.
5. Yüksek riskli e-postada otomatik silme/taşıma yapılmaz; banner sizi e-postayı **Phishing olarak bildirme** veya **Spam olarak bildirme/silme** adımına yönlendirir.

### 4. Kaldırma

1. Tarayıcıda `chrome://extensions` (Edge: `edge://extensions`) sayfasını açın.
2. **Olta Avcısı** kartındaki **Kaldır** düğmesine tıklayın.
3. Onaylayın; eklenti ve tarayıcıdaki yerel ayarları silinir.
4. İsterseniz indirdiğiniz zip dosyasını ve çıkardığınız klasörü de bilgisayarınızdan silebilirsiniz.

### 5. Güncelleme

Yeni sürüm çıktığında Releases sayfasından yeni zip dosyasını indirip çıkarın; `chrome://extensions` sayfasında Olta Avcısı kartındaki **Yenile** düğmesine tıklayın veya eklentiyi kaldırıp yeni `extension` klasörünü aynı adımlarla yeniden yükleyin.


## Model künyesi

- [Model eğitim ve kalibrasyon künyesi](docs/MODEL_PROVENANCE.md)
- Kanıt betikleri ve logları: 	raining/provenance/

## Proje yapısı

```
extension/      Eklenti kaynak kodu (MV3, cihaz-içi analiz)
tools/          Testler, değerlendirme betikleri ve rapor üreticileri
training/       Model eğitim ve veri hazırlama betikleri
docs/           Teknik dokümanlar
test-results/   Özet test ve değerlendirme kayıtları
report.html     Teknik rapor (HTML)
index.html      GitHub Pages giriş yönlendirmesi
```

## Test

Node.js 22+ ve Python 3.11+ gerekir.

```bash
cd tools
npm ci
cd ..
node tools/run_security_tests.mjs
node tools/fp_fuzz.js
```

Değerlendirme:

```bash
cd tools/eval
node run_eval.js --out results.jsonl
python final.py results.jsonl
```

Realist meşru (HAM) e-posta benchmark raporu (20 sentetik zor e-posta, önce/sonra):
[test-results/realistic_legit_benchmark_2026-12-25/REPORT.md](test-results/realistic_legit_benchmark_2026-12-25/REPORT.md)

## Gizlilik ve güvenlik

- E-posta gövdesi, başlıkları, bağlantıları ve ek baytları hiçbir sunucuya gönderilmez.
- Otomatik bağlantı indirme varsayılan olarak kapalıdır; kullanıcı açmadıkça mail açılışında üçüncü tarafa istek atılmaz.
- Eklenti hiçbir dosyayı çalıştırmaz, render etmez veya otomatik açmaz.
- Ham araştırma korpusları, test kimlik bilgileri ve gönderim kayıtları bu depoya dahil edilmez.
