# E-posta tehdit kapsamı: 2010–2026 araştırma ve statik örnek kaydı

Araştırma tarihi: **27 Kasım 2026**. Bu belge seçilmiş, kaynak bağlantılı bir tehdit haritasıdır; yılların, ailelerin veya teslim yöntemlerinin tamamını kapsadığı iddia edilmez. Kaynakta anlatılan davranış, yerelde gözlenen baytlar ve ürünün test sonucu farklı kanıt türleridir. Bu çalışma **ana algılayıcı testlerini çalıştırmadı**; hiçbir tespit oranı, aile eşleşmesi veya uçtan uca koruma sonucu üretmedi.

## Teslim edilen örnekler ve kanıt sınırı

[Makine tarafından okunabilir manifest](../tools/security_corpus/manifest.json), tüm SHA-256 değerlerini, rapor/repository tarihlerini, tedarikçi etiketlerini, dosya boyutlarını ve başarısız sorguları içerir. Üç yeni örnek resmi **abuse.ch MalwareBazaar API** üzerinden alındı; her biri 10 MiB altında, toplam **5.335.885 bayt**, yalnız `tools/security_corpus/samples/<sha256>.bin` olarak saklandı. API'nin parola korumalı dış ZIP'i bellekte açıldı ve istenen üyenin SHA-256 değeri rapordaki değerle doğrulandı. İç arşivlerin yalnız dizini okundu; iç üyeler diske çıkarılmadı. `.bin` uzantısı içeriği zararsızlaştırmaz.

| Kayıt | Kampanya tarihi / kaynak | Yereldeki gerçek nesne | Rol ve sınır |
|---|---|---|---|
| `2026-ta4922-tax` | 28 Nisan 2026 rapor IoC ilk görülmesi; [Proofpoint, 20 Temmuz 2026][cruciferra] | 4.786.181 bayt ZIP; SHA-256 `3c181f642e24c28602a87be7f195e2f3d1ffa30b37e20f5121d99f88b22ab80e` | E-posta/PDF bağlantısından sonraki teslim konteyneri. ZIP dizini **340.131.840 bayt `Tax-Number52563.img`** gösteriyor: açılmadı, mount edilmedi. Proofpoint Cruciferra/AsyncRAT, repository **StormKitty** diyor. Genel EXE/DLL anlatısıyla IMG farkı korunuyor; aile doğrulaması yapılmadı. |
| `2026-guest-complaint` | 29 Haziran 2026; [Proofpoint][cruciferra] | 840 bayt ZIP; SHA-256 `3f31aee0948d16f8d64bf6bec69a4331099993e502b11bfc56b2c0112024489d` | ZIP dizininde 1.847 bayt `photo295825092412.lnk`: şikâyet/evidence bağlantısından sonraki **ilk LNK teslim aşaması**. Sonraki PowerShell → ikinci ZIP → Cruciferra → zgRAT rapor bilgisidir; bu son aşamaların baytları toplanmadı. Repository aile imzası `null`. |
| `2025-strelastealer-webdav` | DLL ilk görülmesi 23 Ocak 2025; [Unit 42, 10 Şubat 2025][strela] | 548.864 bayt PE/DLL; SHA-256 `f3677f29dee7338da89321564757caa15ce0c50f85540977b7470bf3a6ca0d2c` | **Son payload; e-posta eki değildir.** Kaynak zinciri e-posta ZIP → Almanca locale kontrol eden JS → aldatıcı PDF ve WebDAV DLL. İlk ZIP/JS için API `hash_not_found` döndürdü; DLL bunu ikame eden bir uçtan uca test sayılamaz. Repository etiketi StrelaStealer. |

Bunlar **üç farklı raporlanmış zincir**, **iki rapor kuruluşu**, **bir örnek tedarikçisi** sağlar. İki 2026 zinciri aynı Cruciferra hizmeti bağlamındadır; üç bağımsız aktör veya üç bağımsız kaynak iddiası yapılmaz. Üçünün de EML kopyası yoktur. Bu nedenle “üç bağımsız 2025/2026 tam e-posta teslim örneği test edildi” sonucu çıkarılamaz.

Mevcut kullanıcı dosyaları kopyalanmadı veya yüklenmedi. `HalkBank_03838_Dekont.js` SHA-256: `b5f75afad9af09efbb9a9782f332689a650921cb462365f2bca84a1c6efff579`; görev bağlamında XWorm/2026 olarak verilmiştir, bu araştırma yeniden aile ataması yapmaz. `RFQ-TM262581_HIDAYATH.docx` SHA-256: `314c4d7027d0f7c2de0ddca48ca51206a006e0f37d2aab87785edaee3074f5aa`, 5.486.665 bayt; kampanya tarihi/aile burada bağımsız doğrulanmadı. RFQ EML ve çıkartılmış öğeler üst oturumun inceleme/test kapsamındadır.

## Tarih doğruluğu ve erişim engelleri

- Proofpoint'in [2025 VenomRAT raporu][venom] Nisan 2025 TA2541 ve Ağustos 2025 TA558 e-posta → JS → PowerShell zincirlerini belgeliyor, ancak dosya hash listesi vermiyor. Bu kaynak araştırma kanıtıdır; alınmış örnek değildir.
- [Forcepoint satın alma siparişi/VHD raporu][vhd] ZIP → VHD → BAT → PowerShell → VenomRAT zincirini ve **SHA-1** IoC'lerini verir. BAT `ae467b8593e340194dc73dc3db6363c3e73ca970` için MalwareBazaar `get_info` sonucu **`hash_not_found`**; dosya indirilmedi. Sayfa “Last updated May 13, 2025” gösteriyor; arama dizini 13 Mart tarihini de gösterdiği için bunlar kesin saldırı günü sayılmamalıdır.
- Unit 42'nin `2e7686…efff88` JS, `0237c0…550ea1` ZIP ve alternatif `cc7737…af0429` DLL hash sorguları **`hash_not_found`** döndürdü. Tam değerler manifestte. Başka bir DLL (`0e8e0a…ab41c`) bulundu ama seçilmedi; rapor ilk görülmesi 27 Ocak, repository ilk görülmesi 19 Ocak 2025: farklı gözlem pencereleridir.
- [Cascading Shadows][cascade] 16 Nisan **2025'te yayımlanmış**, fakat kaynak özellikle **Aralık 2024** kampanyasını inceliyor. `f4625b…dbfdd` JSE ve `00dda3…62ac5` 7z bu nedenle 2025 kampanya setine katılmadı, indirilmedi.
- `pyzipper` kurulu değildi. Yeni paket kurulmadı; mevcut `Cryptodome` ile dış ZIP'in WinZip AES parolası/HMAC'i doğrulanıp sınırlı boyutta bellekte açıldı. Toplama aracı yalnız repository API'sine istek yaptı. Hiçbir C2, phishing sayfası veya gömülü bağlantı ziyaret edilmedi; örnek kodu çalıştırılmadı.

## 2010–2026: seçilmiş teslim değişimleri

Bu satırlar ilk icat tarihini veya tek baskın yöntemi belirtmez. Eski teknikler daha sonraki yıllarda da kullanılabilir; yayın tarihi ile saldırı tarihi ayrıca değerlendirilmelidir.

| Gözlem dönemi | Kaynakla belgelenmiş örnek | Statik istemci açısından çıkarım |
|---|---|---|
| 2010 | [“Here you have”, 9 Eylül 2010][2010]: PDF gibi görünen bağlantı → SCR; adres defterinden yayılma | Görünen bağlantı yazısı ve gerçek hedef ayrılmalı; tanıdık gönderici tek başına güven kanıtı değil. |
| 2011 | [RSA “2011 Recruitment Plan.xls”][2011]: Excel içine gömülü Flash/CVE-2011-0609 → Poison Ivy | Dosya türü ve ekli nesne incelemesi gerekir; yalnız makro aramak exploit belgesini kapsamaz. |
| 2013 | [US-CERT CryptoLocker, ilk yayın 5 Kasım 2013][2013]: kargo/işletme taklidi ekler; bazı vakalarda önceki botnet enfeksiyonundan sonradan teslim | Mailde görünen indirici ile nihai ransomware ayrılmalı; aynı aile her vakada e-postayla başlamaz. |
| 2015–2016 | [2015 BEC uyarısı][bec] ve [2016 Locky][locky]: parasal talep/satıcı hesabı değişikliği; ayrıca DOC makroları ve ZIP içindeki JS indiriciler | Ek veya URL olmadan da dolandırıcılık mümkündür. Makro/JS statik göstergesi dosyanın tüm ailesini belirlemez. |
| 2017–2018 | [Microsoft DDE advisory, Kasım 2017, Ocak 2018 güncellemesi][dde]: Office alanları üzerinden komut/uygulama etkileşimi | VBA bulunmaması temiz sonucuna yetmez; DDE alanları, OLE nesneleri ve dış ilişkiler ayrı inceleme alanlarıdır. |
| 2019–2020 | [TA542 2019][ta542] ve [CISA 2020][emotet]: çalınmış konuşma zincirine sahte yanıt, makrolu belge, parolalı ZIP | `Re:`/alıntı geçmişi otantiklik kanıtı değildir. Arşiv açılmadıysa kapsam dışı içerik açıkça raporlanmalı. |
| 2021 | [Microsoft HTML smuggling][html]: e-postada HTML eki veya bağlantı, JavaScript/Blob ile yerelde ISO/başka dosya oluşturma | Tek bir uzak kötü URL bulunması şart değildir; oluşturulan dosya örüntüleri statik incelenebilir, çalıştırma davranışı gözlenmiş sayılmaz. |
| 2022 | [Makroları varsayılan engelleme değişikliği][macros] ve [Follina][follina]: dış belge ilişkisi/protokol işleyici, makrosuz saldırı | DOCX “makrosuz” olabilir ve yine tehlikeli dış yüklemeye sahip olabilir. Güncel Office/Windows politikası statik mail skorundan bilinemez. |
| 2022 sonu–2023 | [Proofpoint OneNote][onenote]: `.one` ek/bağlantı, içine yerleştirilen dosya ve kullanıcı etkileşimi; [QR phishing][qr] | OneNote bileşik biçimi ve görsel QR URL'si ayrı parser ister. QR'nin varlığı tek başına kötü niyet kanıtı değildir. |
| 2024 | [Microsoft bulut dosya paylaşımı][cloud] ve [ClickFix][click2024]: gerçek SharePoint/OneDrive bildirimleri; sahte hata çözümüyle kullanıcıya komut çalıştırma | Meşru bulut alan adını izin listesine almak yetersiz; mail başlangıç sayfasından sonraki kimlik/komut davranışını görmeyebilir. |
| 2025 | [Unit 42 StrelaStealer][strela], [Proofpoint VenomRAT][venom], [Kaspersky SVG][svg], [Microsoft Storm-2372][device], [Proofpoint OAuth][oauth] | ZIP/JS/WebDAV, SVG/HTML, cihaz kodu ve OAuth/AiTM aynı “zararlı ek” sınıfına indirgenemez. Token saldırısında zararlı dosya olmayabilir. |
| 2026 | [Proofpoint Cruciferra][cruciferra]: vergi ZIP, SSA VHD, otel şikâyeti LNK; [Microsoft SharePoint/AiTM/BEC][aitm2026] | İlk taşıyıcı ile DLL side-loading, process ghosting, sürücü kötüye kullanımı veya token replay gibi sonraki davranışlar farklı gözlem noktaları gerektirir. |

## Gönderici kimliği: hangi iddia neyi kanıtlar?

| Sinyal | Statik olarak değerlendirilebilen | Çıkarılamayacak sonuç / meşru karşı örnek |
|---|---|---|
| Display name ve `From` | Marka/kişi adı ile gerçek adres, Unicode ve benzer alan adı uyuşmazlığı | Display name kriptografik kimlik değildir; farklı alan adı meşru hizmet sağlayıcı da olabilir. |
| `Reply-To` | Yanıtın `From` dışına yönelmesi | Destek/ticket servislerinde olağandır; tek başına saldırı kararı değildir. DMARC `Reply-To` adresini doğrulamaz. |
| SMTP envelope / `Return-Path` | Güvenilir teslim verisi varsa envelope ile görünen kimlik farkı | SPF esasen SMTP kimliğini kontrol eder; sırf farklı Return-Path olması spoof kanıtı değildir. Ham EML içindeki alanı teslim altyapısı kanıtından ayır. |
| `DKIM-Signature: d=` | İddia edilen imzacı alan adı ve imza parametreleri | İmzanın bulunması `dkim=pass` değildir; DNS anahtarı ve ham mesajla kriptografik doğrulama gerekir. Geçen DKIM de içerik güvenliği veya gönderen hesabın ele geçirilmediği anlamına gelmez. |
| `Authentication-Results` | Sonuçları ve hangi kimliği değerlendirdiğini ayrıştırma | [RFC 8601][ar] uyarınca güven sınırı şarttır. Saldırganın eklediği `mx.google.com; dkim=pass` metni güvenilir alıcı kanıtı oluşturmaz; yalnız authserv-id dizgesine bakmak yeterli değildir. |
| DMARC | Güvenilir sonuçta görünen From alanıyla SPF veya DKIM alanının hizası | Pass display-name, benzer alan adı, Reply-To, hesap ele geçirme veya içerik niyetini doğrulamaz. Fail ise yönlendirme/liste gibi meşru akışlarda da görülebilir. [RFC 9989, Mayıs 2026][dmarc] RFC 7489/9091'i yürürlükten kaldırır; çevrimdışı PSL sezgisini tam protokol doğrulaması diye sunma. |
| Ele geçirilmiş meşru hesap | E-posta içeriği, yeni talep, önceki yazışmaya göre anomali varsa ipucu | SPF/DKIM/DMARC geçebilir. Kesin hesap ele geçirme için oturum, tenant, mailbox rule ve gönderim telemetrisi gerekir. [NCSC-FI 2025][ncsc] gerçek hesaplarla yeniden dağıtımı belgeliyor. |
| Thread hijacking | References/In-Reply-To, alıntı metni ve beklenmeyen yeni ek/ödeme talebi | Bir zincir görünümü özgün kaynak veya fiilen ele geçirilmiş hesap kanıtı değildir; çalınan geçmiş sahte adresle de yeniden kullanılabilir. |

## Teslim yüzeyi ve görünürlük matrisi

Aşağıdaki “gerekli inceleme” mevcut uygulamada uygulanmış/test edilmiş özellik beyanı değildir. Bir satır ancak üst oturumun gerçek parser girişini ve sonucunu kaydettiği testle doğrulanabilir.

| Yüzey | Gerekli statik inceleme ve kontrol örneği | Statik istemcinin göremediği / bu korpusun açığı |
|---|---|---|
| Doğrudan EXE/DLL/SCR; JS/JSE/VBS/HTA/PS1; çift uzantı | MIME ve magic bytes, gerçek son uzantı, Unicode/RLO, bounded metin/obfuscation göstergeleri; meşru script/PE negatif kontrolleri | Çalıştırılabilir dosya her zaman malware değildir. HalkBank JS mevcut, yeni 2025 DLL yalnız final aşama; aile davranışı çalıştırılmadı. |
| ZIP/RAR/7z, iç içe veya parolalı arşiv | Üye listesi, şifre/boyut/derinlik/sıkıştırma oranı; eksik parola ve limit aşımı “inceleme eksik” | İçerik açılmadıysa temiz değil. Vergi ZIP'indeki 340 MB IMG özellikle kapsam dışıdır; sınırlı açma ve CRC/HMAC/hash doğrulaması gerekir. |
| Makro/OLE/DDE/OOXML dış şablon | VBA ve XLM, embedded OLE/Package, DDE alanları, `.rels` dış hedefleri, içerik türü uyuşmazlığı; normal imzalı makrolu belge ve meşru dış link karşı örnekleri | Harici kaynağı takip etmeden son yük bilinemez. OLE nesnesi tek başına exploit kanıtı değildir; RFQ belge ve EML kanıtı üst oturumda. |
| OneNote/CHM/LNK/ISO/IMG/VHD | Yerleşik dosya/ilişki/shortcut meta verisi ve arşivden taşınan gerçek tür | Disk mount veya kullanıcı tıklamasını simüle etmez. Yeni LNK konteyneri mevcut; OneNote/CHM/VHD baytları toplanmadı. |
| HTML/SVG smuggling | Script/event/foreignObject, data URI, Blob/download, form hedefleri; izinli logo ve normal SVG/HTML kontrolleri | DOM yürütmeden dinamik çözülmüş hedef/oluşturulmuş dosya gözlenmiş sayılmaz. Yeni SVG/HTML kampanya dosyası yok. |
| Görsel/PDF içindeki QR | CID/görsel/PDF kaynaklarından QR çözme ve çıkan URL'yi aynı URL zincirine alma; meşru ödeme/menü QR kontrolleri | Ham metinde URL olmaması kapsamı kapatmaz. QR çözümleme testi bu araştırmada yok; kullanıcı telefonda devam edebilir. |
| Bulut URL, kısaltıcı, yönlendirme, QR hedefi | Görünen link/gerçek href, encoded URL, tenant/path, mümkünse güvenilir offline intel; meşru SharePoint daveti kontrolü | Token/CAPTCHA/oturum/ülke bazlı yönlendirme ve sonradan değişen içerik burada görülmez. Bu çalışmada canlı hedefler takip edilmedi. |
| ClickFix | “doğrula/onar/güncelle” bağlamında terminal/Run/clipboard talimatları; meşru IT yardım metni kontrolü | Kullanıcının panoya kopyalaması veya komut çalıştırması endpoint olayıdır. Kelime eşleşmesi başarı veya enfeksiyon kanıtı değildir. |
| BEC, ek/URL olmadan | Yeni IBAN/ödeme değişikliği, aciliyet/gizlilik, yetki taklidi ve konuşma bağlamı; meşru fatura/IBAN değişiklik örneği | Mailden mali talebin gerçekliğini kesin doğrulayamaz; süreç doğrulaması ve ilişki geçmişi gerekir. “URL yok” temiz ölçütü değildir. |
| OAuth consent / device-code / AiTM | İzin kapsamı ve uygulama kimliği görünüyorsa inceleme, giriş kodu/meeting lure bağlamı; meşru cihaz yetkilendirmesi kontrolü | Meşru giriş alan adı kullanılabilir. Consent kaydı, token replay, MFA değişikliği ve oturum hırsızlığı mail statik analizinden kanıtlanmaz. |

## Statik eklenti için kanıt ve test sınırı

[Mevcut istemci mimarisi](CLIENT_SIDE_MIMARI.md) model/kuralları cihazda çalıştırmayı ve mail HTML'ini çalıştırmadan okumayı tarif ediyor. Bu araştırma uygulama kodunu denetlemedi; eski mimari belgelerindeki “tamamlandı” veya TODO maddelerinden bugünkü parser kapsamını çıkarmıyor. DOM'dan görülen mail ile ham MIME/EML aynı veri değildir: Bcc/envelope, güvenilir kimlik sonuçları, gömülü nesneler ve ek baytları DOM görünümünde bulunmayabilir. API metadatası da gerçek ek baytlarının alındığını tek başına kanıtlamaz.

Statik inceleme **risk göstergesi** üretebilir; Office'in child process oluşturması, script yürütülmesi, DLL side-loading, injection, kalıcılık, credential theft, C2 trafiği, sürücüyle EDR durdurma ve token/oturum tekrar kullanımı için endpoint/identity/network telemetrisi gerekir. Bu nedenle “XWorm'u durdurur”, “Cruciferra evasion'ını yakalar” veya “2010–2026 tüm mail malware'i kapsar” beyanları bu korpusla desteklenmez.

Üst oturumdaki test kaydı her specimen için **kullanılan giriş** (tam EML, ek baytı, yalnız isim/MIME veya final DLL), parser yolu, çıkarılan sinyaller, skor/karar, atlanan/limit aşan içerik ve test anındaki sürümü belirtmelidir. İncelenemeyen arşiv/biçim hata veya bilinmeyen olarak ayrılmalı; “güvenli” sayılmamalıdır. Rapor/tedarikçi aile etiketi beklenen algılayıcı cevabı olarak zorlanmamalıdır. Bu üç pozitif nesne, bağımsız negatif kontrol ve temsil edici örneklem olmadan doğruluk/FPR/recall hesabına temel değildir.

## Kaynaklar

[cruciferra]: https://www.proofpoint.com/us/blog/threat-insight/unpacking-cruciferra-analysis-sophisticated-crypter-service
[strela]: https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2025-02-10-IOCs-for-StrelaStealer-activity.txt
[venom]: https://www.proofpoint.com/us/blog/threat-insight/security-brief-venomrat-defanged
[vhd]: https://www.forcepoint.com/blog/x-labs/venomrat-malware-uses-virtual-hard-drives
[cascade]: https://unit42.paloaltonetworks.com/phishing-campaign-with-complex-attack-chain/
[2010]: https://www.computerworld.com/article/1524139/here-you-have-e-mail-worm-spreads-quickly.html
[2011]: https://threatpost.com/rsa-securid-attack-was-phishing-excel-spreadsheet-040111/75099/
[2013]: https://www.cisa.gov/news-events/alerts/2013/11/05/cryptolocker-ransomware-infections
[bec]: https://www.cisa.gov/news-events/alerts/2015/06/24/business-email-compromise-continues-swindle-and-defraud-us-businesses
[locky]: https://www.proofpoint.com/us/threat-insight/post/Dridex-Actors-Get-In-the-Ransomware-Game-With-Locky
[dde]: https://learn.microsoft.com/en-us/security-updates/securityadvisories/2017/4053440
[ta542]: https://www.proofpoint.com/us/threat-insight/post/threat-actor-profile-ta542-banker-malware-distribution-service
[emotet]: https://www.cisa.gov/ncas/alerts/aa20-280a
[html]: https://www.microsoft.com/en-us/security/blog/2021/11/11/html-smuggling-surges-highly-evasive-loader-technique-increasingly-used-in-banking-malware-targeted-attacks/
[macros]: https://techcommunity.microsoft.com/blog/microsoft_365blog/helping-users-stay-safe-blocking-internet-macros-by-default-in-office/3071805
[follina]: https://www.cert.europa.eu/publications/security-advisories/2022-039/pdf
[onenote]: https://www.proofpoint.com/us/blog/threat-insight/onenote-documents-increasingly-used-to-deliver-malware
[qr]: https://www.proofpoint.com/us/blog/email-and-cloud-threats/cybersecurity-stop-month-qr-code-phishing
[cloud]: https://www.microsoft.com/en-us/security/blog/2024/10/08/file-hosting-services-misused-for-identity-phishing
[click2024]: https://www.proofpoint.com/us/blog/threat-insight/security-brief-clickfix-social-engineering-technique-floods-threat-landscape
[svg]: https://securelist.com/svg-phishing/116256/
[device]: https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/
[oauth]: https://www.proofpoint.com/us/blog/threat-insight/microsoft-oauth-app-impersonation-campaign-leads-mfa-phishing
[aitm2026]: https://www.microsoft.com/en-us/security/blog/2026/01/21/multistage-aitm-phishing-bec-campaign-abusing-sharepoint
[ar]: https://www.rfc-editor.org/rfc/rfc8601
[dmarc]: https://www.rfc-editor.org/rfc/rfc9989
[ncsc]: https://kyberturvallisuuskeskus.fi/en/varoitus_1/2025

Ek 2025 bölgesel gözlem: [CERT-AGID 21–27 Haziran](https://cert-agid.gov.it/news/sintesi-riepilogativa-delle-campagne-malevole-nella-settimana-del-21-27-giugno/) ve [5–11 Temmuz](https://cert-agid.gov.it/news/sintesi-riepilogativa-delle-campagne-malevole-nella-settimana-del-5-11-luglio) özetleri; ele geçirilmiş PEC hesapları, JS, PowerShell, DOCX ve çeşitli arşivlerle e-posta dağıtımı. Bu genel özetlerden belirli yerel dosyaya aile/tarih eşleşmesi yapılmadı.
