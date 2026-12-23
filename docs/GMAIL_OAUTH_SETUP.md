# Gmail OAuth kurulumu ve `Error 400: invalid_request`

Bu belge, OltaAvcısı'nın Gmail'e bağlanırken aldığı
`Access blocked: ... invalid request` / `Error 400: invalid_request`
hatasının nedenini ve iki çözüm yolunu açıklar.

## 1. Bu kurulumun kimlikleri

Bu klasördeki `extension/` yüklendiğinde Chrome'un ürettiği kimlik:

```text
Extension ID : embhgpmifnfkmgllckghnkmpdnodngde
Redirect URI : https://embhgpmifnfkmgllckghnkmpdnodngde.chromiumapp.org/
```

> Uzantıyı farklı bir klasörden yüklediyseniz ID değişir.
> Kesin değeri **Options → Redirect URI** alanından kopyalayın.
> `chrome://extensions` sayfasındaki **ID** ile de karşılaştırın.

## 2. Hata neden çıkıyor?

`loginGoogle()` önce Chrome'un yerel akışını dener:

```js
chrome.identity.getAuthToken({ interactive: true })
```

Bu, manifestteki `oauth2.client_id` ile çalışır. Başarısız olursa kod
`web_client_id` varsa `chrome.identity.launchWebAuthFlow` akışına düşer.
Google'ın hata sayfasının görünmesi, yerel akışın başarısız olduğunu ve
Web akışının da reddedildiğini gösterir.

En yaygın nedenler:

| Neden | Belirti |
|---|---|
| OAuth client türü **Web application**, ama `getAuthToken` kullanılıyor | Chrome Extension akışı `invalid_request` |
| OAuth client türü **Chrome Extension**, ama **Item ID** farklı | `invalid_request` / yetkisiz istemci |
| Web client'ta redirect URI kayıtlı değil | `redirect_uri_mismatch` veya `invalid_request` |
| Gmail API etkin değil | `access_denied` / API hatası |
| OAuth consent screen'de test kullanıcısı yok | `access_denied` |
| Web client ID, Chrome Extension client ID'siyle karıştırılmış | `invalid_request` |

## 3. Çözüm A — Chrome / Edge (önerilen)

Chrome'da `getAuthToken` kullanmak için **Chrome Extension** türünde OAuth
client gerekir.

1. Google Cloud Console → projeyi seç.
2. **APIs & Services → Library → Gmail API → Enable**.
3. **OAuth consent screen**:
   - User type: External (test için) veya Internal.
   - Publishing status: Testing.
   - **Test users**: `test-user@example.com` ekle.
   - Scopes: `gmail.readonly`, `gmail.modify` ekle.
4. **Credentials → Create credentials → OAuth client ID**:
   - Application type: **Chrome Extension**.
   - Item ID: `embhgpmifnfkmgllckghnkmpdnodngde`
     (Options'ta görünen ID; farklıysa onu kullan).
5. Oluşan client ID'yi kopyala.
6. `extension/manifest.json` içindeki `oauth2.client_id` değerini bununla değiştir.
7. Uzantıyı `chrome://extensions` üzerinden yeniden yükle.
8. Options → **Web OAuth Client ID** alanını **boşalt** (Chrome'da gerekmez).
9. **Google ile giriş** düğmesine bas.

Bu yolda `launchWebAuthFlow` kullanılmaz; Google'ın `invalid_request`
sayfası görünmemeli.

## 4. Çözüm B — Brave / Arc veya Web client

Chrome dışı tarayıcıda `getAuthToken` çalışmayabilir; Web application
client + PKCE gerekir.

1. Gmail API'yi etkinleştir; consent screen ve test kullanıcısını ayarla.
2. **Credentials → Create credentials → OAuth client ID**:
   - Application type: **Web application**.
   - Authorized redirect URIs:
     `https://embhgpmifnfkmgllckghnkmpdnodngde.chromiumapp.org/`
     (Options'taki Redirect URI'nin **birebir aynısı**, sonundaki `/` dahil).
3. Client ID'yi kopyala.
4. Uzantı Options → **Web OAuth Client ID** alanına yapıştır ve kaydet.
5. **Google ile giriş** düğmesine bas.

> Web client ile token exchange sırasında Google client_secret isteyebilir.
> Bu kod public client + PKCE akışını kullanır; client_secret istemez.
> Yine de `invalid_client` alırsanız Chrome Extension client (Çözüm A)
> veya masaüstü/installed-app client akışı gerekir.

## 5. Sık yapılan hatalar

- Manifestteki client ID'yi Options'taki Web client alanına yapıştırmak.
- Redirect URI'yi sonundaki `/` olmadan kaydetmek.
- Yanlış extension ID'siyle (ör. eski bir kopya) Chrome Extension client
  oluşturmak.
- OAuth consent screen'de test kullanıcısını eklemeyi unutmak.
- Gmail API'yi etkinleştirmemek.
- `gmail.modify` kısıtlı scope'unu consent screen'e eklememek.

## 6. Doğrulama

1. `chrome://extensions` → uzantı ID'si = yukarıdaki ID mi?
2. Options → Redirect URI = Google Console'daki URI mi?
3. Service worker konsolunda `getAuthToken failed:` mesajı var mı?
4. Giriş başarılıysa popup'ta e-posta adresi görünmeli.
5. Gmail'de bir test maili aç → `ANALYZE_MAIL` hatasız dönmeli.

## 7. Hâlâ `invalid_request` alırsanız

Şu üç bilgiyi not edin:

- `chrome://extensions` üzerindeki **gerçek extension ID**
- Google Cloud'daki **OAuth client türü** (Chrome Extension / Web application)
- **OAuth consent screen** durumu (Testing/Production, test kullanıcısı var mı)

Bu üçüyle sorun genellikle tek adımda çözülür.
