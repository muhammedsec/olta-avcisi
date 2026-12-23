# Gmail OAuth Kurulumu (opsiyonel oturum)

Eklenti analiz için oturum istemez; DOM, `.eml` ve URL yolları OAuth'suz çalışır. OAuth yalnız gelişmiş Gmail tarama/karantina içindir. İki mod var:

| Mod | Ne yapar | Ne gerekir |
|---|---|---|
| **Google** | Gerçek Gmail API: profil, listeleme, okuma, etiket/karantina | Google Cloud OAuth istemcisi (extension ID'ye bağlı) |
| **Demo** | Örnek 3 mail ile tüm akışı test eder | Hiçbir şey (ağ yok) |

---

## 1. Neden `chrome.identity.getAuthToken`?

Chrome eklentileri için doğru yöntem budur:
- Token'ı **Chrome yönetir**; client secret kodda tutulmaz (halka açık istemci).
- Yenileme otomatik; `removeCachedAuthToken` ile çıkış.
- `launchWebAuthFlow` + PKCE, web istemcisinde client_secret gerektirdiği için eklentiye uygun değildir.
- Kapsamlar: `gmail.readonly`, `gmail.modify`.

## 2. Adım adım

1. **Eklentiyi yükle:** `chrome://extensions` → Geliştirici modu → Load unpacked → `extension/`.
2. **Extension ID'yi kopyala** (32 harf, ör. `abcdefghijklmnop...`).
3. **Google Cloud Console** → yeni proje → **Gmail API**'yi etkinleştir.
4. **OAuth consent screen** → External → test kullanıcısı olarak kendi Gmail adresini ekle.
5. **Credentials → Create credentials → OAuth client ID** → tür: **Chrome extension**.
   - "Item ID" alanına eklenti ID'sini gir.
6. Client ID'yi manifest'e yaz:
   ```powershell
   python tools/set_oauth_client.py <CLIENT_ID>.apps.googleusercontent.com
   ```
   Bu, `manifest.json` içine şunu ekler:
   ```json
   "oauth2": {
     "client_id": "<CLIENT_ID>.apps.googleusercontent.com",
     "scopes": ["https://www.googleapis.com/auth/gmail.readonly",
                "https://www.googleapis.com/auth/gmail.modify"]
   }
   ```
7. `chrome://extensions` → eklentiyi **Yenile** → popup → **Google ile giriş**.

> **Not:** Chrome extension OAuth istemcisi, eklenti ID'sine bağlıdır. Eklentiyi başka bir klasörden yüklerseniz ID değişir; yeni ID ile yeni istemci gerekir.

## 3. Herkese açık yayın uyarısı

`gmail.readonly` ve `gmail.modify` **restricted scope**'tur. Chrome Web Store'da herkese açık yayın için
Google OAuth doğrulaması + **CASA güvenlik değerlendirmesi** gerekir (maliyetli/uzun).
Öneri:
- Kişisel/test kullanımı: 100 test kullanıcısı ile sorunsuz.
- Genel yayın: DOM modu (OAuth'suz) varsayılan; API modu "gelişmiş" olarak sunulur.

## 4. Oturum davranışı

- Giriş yapılmadan **analiz ve tarama kapalıdır** (`auth_required`).
- Google modunda token Chrome'da; eklenti `chrome.storage.local` içinde yalnız oturum bilgisini tutar.
- Çıkış: `removeCachedAuthToken` + yerel oturum kaydı silinir.
- 401'de token bir kez yenilenir ve istek tekrarlanır.

## 5. Demo modu

`Demo oturum` düğmesi:
- Ağ çağrısı yapmaz.
- 3 örnek mail (oltalama / meşru / BEC) üzerinden analiz, tarama ve karantina akışını gösterir.
- Gerçek Gmail verisine dokunmaz.

## 6. Sorun giderme

| Belirti | Neden | Çözüm |
|---|---|---|
| "client_id tanımlı değil" | manifest'te `oauth2` yok | `tools/set_oauth_client.py` çalıştır |
| "bad client id" | istemci türü/ID uyuşmuyor | Chrome extension türü + doğru item ID |
| "access blocked" | test kullanıcısı eklenmemiş | OAuth consent → test users |
| 403 quota | Gmail API kotası | istekleri azalt / batch |
