# Chrome Web Store Yayın Güvenliği ve Gerekli Bilgiler

Bu belge, eklentiyi Chrome Web Store'da yayınlarken **ne sağlanmalı**, **ne asla pakete girmemeli**
ve **hangi Google/OAuth adımları** gerekir sorusunu yanıtlar.

---

## 1. Kısa cevap: sır yok

Chrome eklentisi + Gmail için doğru akışta **client secret üretilmez ve kullanılmaz**:

| Değer | Gizli mi? | Nerede durur |
|---|---|---|
| OAuth **client_id** | **Hayır** (herkese açık) | `manifest.json` → `oauth2.client_id` |
| OAuth **client_secret** | Gerekmiyor | **Hiçbir yerde** (eklenti istemcisinde yok) |
| Extension **public key** (`key`) | Hayır | `manifest.json` (ID sabitlemek için) |
| Extension **private key** (`.pem`) | **EVET** | Sadece kendi imzalı CRX için; repoya/pakete girmez |
| Gmail refresh/access token | **EVET** | Chrome yönetir; eklenti yalnız oturum bayrağı tutar |
| API anahtarları (SGB/URLhaus vb.) | — | **Kaldırıldı**; istihbarat paket içi |

Yani "secret sızmasın" derdi bu mimaride yok: **sır yok.** `client_id`'nin görünmesi normaldir;
Google onu herkese açık istemci kimliği olarak tasarlar.

> `launchWebAuthFlow` + web istemcisi kullanırsan Google token takasında `client_secret` ister.
> Onu eklentiye gömmek **gerçek** bir sızıntı olur. Bu yüzden bu yolu kullanmıyoruz.

---

## 2. Bana sağlaman gerekenler

| # | Bilgi | Nereden | Gizli mi |
|---|---|---|---|
| 1 | **OAuth Client ID** (`...apps.googleusercontent.com`) | Google Cloud → Credentials → OAuth client → tür: **Chrome extension** | Hayır |
| 2 | **Extension ID** (32 harf) veya ID'yi sabitleyen **public key** | `chrome://extensions` veya Web Store yayını sonrası | Hayır |
| 3 | Consent screen: uygulama adı, destek e-postası, gizlilik politikası URL'si, yetkili domain, logo | Google Cloud → OAuth consent screen | Hayır |
| 4 | Karar: **herkese açık API modu (CASA)** mi, **DOM-only yayın** mı? | Ürün kararı | — |
| 5 | Chrome Web Store geliştirici hesabı (tek seferlik ücret) | chromewebstore.google.com/devconsole | — |

**Gönderme:** client ID'yi yazabilirsin. **Gönderme:** client secret (yok), `.pem`, Gmail şifresi,
refresh token, herhangi bir API anahtarı.

---

## 3. Extension ID'yi sabitleme (önemli)

Yayınlanan eklentinin ID'si mağaza tarafından atanır ve **sabittir**. Geliştirme sırasında
"Load unpacked" ID'si makineden makineye değişir; OAuth istemcisi bozulur. Çözüm:

```powershell
# chrome://extensions → Pack extension → üretilen .crx/.pem
# .pem GİZLİ; manifest'e sadece public key girer:
python tools/set_extension_key.py "<PUBLIC_KEY_BASE64>"
```

Alternatif: yayından sonra mağaza ID'siyle OAuth istemcisini oluştur ve `set_oauth_client.py` ile
client_id'yi yaz.

---

## 4. Google tarafı adımlar

1. Google Cloud projesi → **Gmail API** etkinleştir.
2. OAuth consent screen:
   - User type: External
   - Scopes: `gmail.readonly`, `gmail.modify`
   - Test users: kendi hesabın (yayın öncesi)
3. Credentials → **OAuth client ID** → tür **Chrome extension** → Item ID = eklenti ID.
4. `python tools/set_oauth_client.py <CLIENT_ID>.apps.googleusercontent.com`
5. Eklentiyi yenile → popup → **Google ile giriş**.

### Yayın öncesi kritik uyarılar

| Konu | Gerçek |
|---|---|
| **Restricted scopes** | `gmail.readonly` ve `gmail.modify` restricted'dır; herkese açık kullanım için Google doğrulaması + **CASA** güvenlik değerlendirmesi (ücretli, yıllık, yetkili lab) gerekir |
| **Test modu** | 100 test kullanıcısı; refresh token'lar **7 günde** dolar (test kullanıcıları için) |
| **Doğrulama** | Gizlilik politikası (doğrulanmış domain), scope gerekçeleri, OAuth akışını gösteren video |
| **Marka** | Consent screen'de uygulama adı/logo doğrulanır |

### Önerilen yayın stratejisi

| Strateji | Artı | Eksi |
|---|---|---|
| **DOM-only yayın** (OAuth yok) | CASA yok, hemen yayın, tamamen yerel analiz | Toplu tarama/karantina yok |
| **API modu + CASA** | Tam Gmail entegrasyonu | Ücretli/uzun doğrulama |
| Hibrit: DOM varsayılan + API "gelişmiş" | Geniş kullanıcı + isteyene API | İki mod bakımı |

TÜBİTAK/demo için önerim: **DOM-only yayın**, API modunu test kullanıcılarıyla göster.

---

## 5. Pakete asla girmemesi gerekenler

- `client_secret`, `.pem` private key, refresh token, kullanıcı e-postası
- API anahtarları (bu projede kaldırıldı)
- Uzaktan kod/CDN (`eval`, `new Function`, remote script)
- `<all_urls>` veya gereksiz host izinleri
- Kullanıcı verisi/telemetri (bu projede yok)

## 6. Yayın öncesi güvenlik kontrol listesi

- [ ] MV3, `script-src 'self'`, uzaktan kod yok
- [ ] İzinler: `storage`, `alarms`, `activeTab`, `identity` — başka yok
- [ ] Host izinleri: yalnız Gmail/Proton + `gmail.googleapis.com` + `oauth2.googleapis.com`
- [ ] `oauth2.client_id` doğru, secret yok
- [ ] Mesaj doğrulama: `sender.id === chrome.runtime.id`, gövde sınırı
- [ ] Mail içeriği asla `innerHTML` ile render edilmiyor
- [ ] Ağ: yalnız Gmail API (kullanıcı onayıyla); başka dış çağrı yok
- [ ] Oturum yoksa analiz kapalı (`auth_required`)
- [ ] Çıkışta `removeCachedAuthToken` + yerel oturum siliniyor
- [ ] Gizlilik politikası: "mail içeriği cihazdan çıkmaz; Gmail verisi yalnız yerel analiz için okunur"
- [ ] Sürüm numarası artırıldı, değişiklik günlüğü hazır
- [ ] Store görselleri (128 ikon, ekran görüntüleri) ve tek amaç açıklaması

## 7. Veri akışı (gizlilik beyanı için)

```
Gmail/Proton DOM veya Gmail API
        │  (cihaz içi)
        ▼
Eklenti servis çalışanı → yerel modeller (paket içi) → skor
        │
        └─ Hiçbir mail içeriği sunucuya/üçüncü tarafa gönderilmez.
           Gmail API yalnız kullanıcı onayıyla, token Chrome'da.
```

## 8. Sürümleme ve imzalama

- Mağaza paketi Google tarafından imzalanır; `.pem` gerekmez.
- Kendi sunucundan CRX dağıtacaksan `.pem`'i çevrimdışı sakla; repoya koyma.
- Güncelleme yalnız mağaza üzerinden; uzaktan konfigürasyon yok.
