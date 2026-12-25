// lib/scoring.js — Kanıt-ağırlıklı puanlama (domain allowlist/blocklist YOK)
// İlkeler:
//  1) Gövde uzunluğu (token sayısı) skor girdisi DEĞİLDİR: kısa ve uzun metin aynı ağırlıkla değerlendirilir.
//  2) URL skoru yalnız yapısal kanıt sayısıyla ağırlıklandırılır (uzunluk/derinlik tek başına kanıt değil).
//  3) Karantina için en az İKİ bağımsız kanıt ailesi gerekir (metin + URL veya istihbarat).
//  4) İstihbarat kaydı (SGB/OpenPhish) tek başına kanıttır; domain listeleri karar vermez.
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGScoring = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  const W_TEXT = 0.60;
  const W_URL = 0.30;
  const W_RULE = 0.10;

  const clamp = (x, a, b) => Math.max(a, Math.min(b, x));

  // Marka taklidi: "içinde marka geçiyor" yetmez. Token/typo/rakam eki ara.
  // Böylece paypalobjects.com, googleapis.com, amazonaws.com gibi resmî altyapı
  // domainleri elle allowlist'e eklenmeden yanlış işaretlenmez.
  function brandFlag(f, url) {
    if (!f || !f.has_brand_impersonation) return false;
    let host = "";
    try { host = new URL(url).hostname.toLowerCase(); } catch { return true; }
    const parts = host.replace(/^www\./, "").split(".").filter(Boolean);
    if (parts.length < 2) return true;
    let sldv = parts[parts.length - 2];
    if (parts.length >= 3 &&
        ["tr","uk","au","br","jp","kr"].includes(parts[parts.length - 1]) &&
        ["com","net","org","gov","edu","co","ac"].includes(parts[parts.length - 2])) {
      sldv = parts[parts.length - 3];
    }
    const brands = (root.PGUrlFeatures && root.PGUrlFeatures.BRANDS) || [];
    if (brands.some((b) => b && sldv === b)) return false;
    const tokens = sldv.split(/[^a-z0-9]+/).filter(Boolean);
    if (brands.some((b) => b && tokens.includes(b))) return true;
    if (brands.some((b) => b && b.length >= 5 && sldv.startsWith(b) &&
        /^[0-9]/.test(sldv.slice(b.length)))) return true;
    if (f.brand_typo_dist != null && f.brand_typo_dist <= 2) return true;
    return false;
  }

  // "@" hilesi yalnız yetki (authority) bileşeninde anlamlıdır: https://user:pass@host/
  // URL'nin herhangi bir yerindeki "@" (fragment, query, path) tarayıcıyı başka host'a
  // götürmez — kanıt değildir. Model özelliği (f.has_at_sign) değişmez; yalnız kanıt
  // listesi doğru tanımla üretilir. Aksi hâlde anonimleştirilmiş korpuslarda alıcı
  // adresi fragment olarak eklendiği için (#user@example.org) her URL bayrak alıyordu.
  function authorityAtSign(url) {
    try {
      const u = new URL(url);
      return u.username !== "" || u.password !== "";
    } catch {
      return false;
    }
  }

  // Bağımsız yapısal URL kanıtları (uzunluk/derinlik/path uzunluğu SAYILMAZ)
  // İçerik-adresli / kova (bucket) depolama: kimlik gerektirmeyen, anonim yayın
  // alanları. Zararlı sayfa barındırmada yoğun kullanılır (ipfs gateway'leri,
  // Cloudflare R2 public bucket'ları, Arweave). Bunlar FREE_HOSTING listesinde
  // yoktu; model girdisi DEĞİL, yalnız kanıt alanı olarak eklendi (yeniden eğitim
  // gerektirmez).
  const BUCKET_HOSTS = [
    "r2.dev", "ipfs.io", "dweb.link", "ipfs.tech", "arweave.net", "4everland.app",
    "nftstorage.link", "w3s.link", "cf-ipfs.com", "gateway.pinata.cloud",
  ];
  function isBucketHost(host) {
    return BUCKET_HOSTS.some((b) => host === b || host.endsWith("." + b));
  }

  function urlFlags(f, url) {
    if (!f) return [];
    const out = [];
    let host = "";
    try { host = new URL(url).hostname.toLowerCase(); } catch { host = ""; }
    if (f.has_ip) out.push("IP adresi");
    if (f.is_punycode) out.push("Punycode/IDN");
    if (f.has_suspicious_tld) out.push("şüpheli TLD");
    if (brandFlag(f, url)) out.push("marka taklidi");
    if (f.subdomain_brand_hit) out.push("subdomain'de marka");
    if (f.path_brand_hit) out.push("path'te marka");
    if (f.has_inj_path) out.push("enjeksiyon/panel yolu");
    if (f.has_exec_ext) out.push("çalıştırılabilir dosya");
    if (f.has_arch_ext) out.push("arşiv indirme");
    if (authorityAtSign(url)) out.push("@ işareti");
    if (f.has_free_hosting) out.push("ücretsiz hosting");
    if (isBucketHost(host)) out.push("içerik-adresli depolama");
    if (f.path_tr_kw) out.push("giriş/ödeme yolu");
    if (f.keyword_count >= 2) out.push("çoklu phishing kelimesi");
    if (f.hyphen_count >= 3) out.push("aşırı tire");
    return out;
  }

  // Kanıt kalitesi eşit değildir. "Ücretsiz hosting", "subdomain'de marka" gibi bayraklar
  // tek başına zayıftır (meşru blog/ SaaS trafiğinde de çıkar); IP, punycode, marka taklidi,
  // yol tabanlı marka, kısaltıcı hedefi, şüpheli TLD gibi bayraklar tek başına yüksek
  // kesinliklidir. Karantina kapısı bu ayrımı kullanır.
  const STRONG_FLAGS = new Set([
    "IP adresi", "Punycode/IDN", "şüpheli TLD", "marka taklidi", "path'te marka",
    "enjeksiyon/panel yolu", "çalıştırılabilir dosya", "arşiv indirme",
    "@ işareti", "aşırı tire", "içerik-adresli depolama",
  ]);
  const strongFlagCount = (flags) =>
    (flags || []).reduce((n, f) => n + (STRONG_FLAGS.has(f) || String(f).startsWith("sinyal:") ? 1 : 0), 0);

  function confidenceLabel(p) {
    if (p >= 0.85) return "yüksek";
    if (p >= 0.6) return "orta";
    return "düşük";
  }

  function urlRegisteredDomain(rawUrl) {
    try {
      const h = new URL(rawUrl).hostname.toLowerCase();
      return root.PGMailRules ? root.PGMailRules.registeredDomain(h) : h;
    } catch { return ""; }
  }

  /**
   * @param {object} o
   *  textProb   : metin modeli olasılığı (0-1)
   *  text       : analiz edilen metin (token sayısı için)
   *  ruleDelta  : e-posta kural deltası (-25..25)
   *  urls       : analyzeUrls çıktısı {urls:[{score, features, intel}], max_score, evidence}
   * @returns {{score,band,policy,reasons,components}}
   */
  function scoreMail(o) {
    const text = String(o.text || "");
    const tokens = text.split(/\s+/).filter(Boolean).length;
    const pText = clamp(Number(o.textProb) || 0, 0, 1);
    // Kısa gövde ayrık bir vektör değildir: insanlar birbirine kısa mesaj da yazar.
    // Model olasılığı gövde uzunluğundan bağımsız olarak aynı ağırlıkla kullanılır.
    const textAdj = pText;

    const urls = (o.urls && o.urls.urls) || [];
    // URL ağırlığı: model olasılığı tek başına tam ağırlık taşımaz; yapısal bayrak
    // modeli doğrular. 0 bayrak → yarım, 1 bayrak → %85, 2+ bayrak → tam ağırlık.
    // Eski sert eşik (bayrak<2 → yarıya indir) tek bayraklı güçlü URL'yi de sıfırlıyordu.
    const urlFactor = (n) => (n >= 2 ? 1 : n === 1 ? 0.85 : 0.5);
    let best = null, bestFlags = [];
    for (const u of urls) {
      if (u.score == null) continue;
      const fl = urlFlags(u.features, u.url);
      const sb = (root.PGUrlFeatures && root.PGUrlFeatures.signalBoost) ?
        root.PGUrlFeatures.signalBoost(u.url, u.features) : { pts: 0, reasons: [] };
      const sbPts = sb.pts || 0;
      if (sbPts > 0) for (const rr of sb.reasons) fl.push("sinyal: " + rr);
      const boosted = (u.score || 0) + (sbPts || 0);
      const weighted = boosted * urlFactor(fl.length);
      const bestWeighted = best ? best.score * urlFactor(bestFlags.length) : -1;
      if (weighted > bestWeighted) { best = u; bestFlags = fl; }
    }
    const urlScore = best ? best.score : 0;
    const intel = !!(o.urls && o.urls.evidence);
    const ruleDelta = clamp(Number(o.ruleDelta) || 0, -25, 25);
    const identity = clamp(Number(o.identity) || 0, 0, 1);
    const attRisk = clamp(Number(o.attachmentRisk) || 0, 0, 100);
    const attReasons = Array.isArray(o.attachmentReasons) ? o.attachmentReasons : [];
    const attStatus = o.attachmentStatus || "complete";
    const attIncomplete = attStatus !== "complete";
    const bodyIncomplete = o.bodyStatus && o.bodyStatus !== "complete";
    const attMalware = o.attachmentVerdict === "malicious";
    const hdr = o.headers || null;
    const hdrStrong = !!(hdr && hdr.available && hdr.strong);
    const nFlags = bestFlags.length;
    const nStrong = strongFlagCount(bestFlags);
    // Path anahtar kelimesi ("giriş/ödeme yolu") tek başına URL kanıtı değildir; ama ücretsiz
    // hosting gibi diğer tek bayraklar gate 4/5'te korunur (Samsung regresyon testi).
    const hasNonPathFlag = bestFlags.some((f) => f !== "giriş/ödeme yolu");
    const urlWeighted = (urlScore / 100) * urlFactor(nFlags) * 100;
    const reasons = [];          // erken tanımlı: band mantığı içinde reason push edilebilir

    let score = W_TEXT * textAdj * 100 + W_URL * urlWeighted +
      W_RULE * clamp(ruleDelta, 0, 25) / 25 * 100;
    if (intel) score = Math.max(score, 92);
    score = Math.round(clamp(score, 0, 100) * 10) / 10;

    const famText = textAdj >= 0.70;
    const famUrl = intel || (urlScore >= 80 && bestFlags.length >= 2);
    const famRule = ruleDelta >= 20;
    // Aynı gönderen alan adı + sıfır yapısal URL bayrağı: URL modelinin ham skoru (uzun token/
    // query nedeniyle 90–100 çıkabilir) tek başına karantina kanıtı sayılmaz. Güçlü BEC/işlem
    // kuralı veya güçlü negatif işlemsel bağlam varsa karantina yerine uyarı bandına düşer.
    const bestHostReg = best ? urlRegisteredDomain(best.effective_url || best.url) : "";
    const fromReg = o.mail_from_domain && root.PGMailRules
      ? root.PGMailRules.registeredDomain(o.mail_from_domain) : "";
    const sameSenderReg = !!(fromReg && bestHostReg && fromReg === bestHostReg);
    const sameSenderNoFlags = nFlags === 0 && sameSenderReg;
    const rawUrlQuarantineBlocked = sameSenderNoFlags && (famRule || ruleDelta <= -25);

    // ── F-GENEL yamalar (domain allowlist YOK, kanıt bazlı) ──
    const hdrOk = !!(hdr && hdr.trusted === true && hdr.available && hdr.auth.spf === true && hdr.auth.dkim === true &&
      (hdr.auth.dmarc === true || hdr.aligned) && !hdrStrong);
    const hdrNoAuth = !!(hdr && hdr.trusted === true && hdr.available && hdr.auth_all_none === true);
    const dbHit = !!o.display_brand_hit;   // görünen ad marka taşıyor ama auth farklı domain
    // Bant tabanı için kanıt koşulu: "kimlik doğrulaması görünen markayı doğrulamıyor"
    // iddiası ancak DOĞRULANMIŞ bir kimlik varsa (trusted başlıklar) ya da marka elle
    // seçilmiş 56 tüketici markasından biriyse geçerlidir. EML içe aktarmada auth yoktur;
    // 550k'lık sicil havuzu kişi adı/genel kelime de içerdiği için tek başına yetmez.
    const dbVerifiedContext = !!(hdr && hdr.trusted === true);
    const dbFloor = dbHit && (o.display_brand_tier === "curated" || dbVerifiedContext);
    // Politika (gerçek vaka: SaaS e-posta doğrulama): alıcı kaynaklı SPF+DKIM+DMARC hizalı
    // doğrulanmış + bağlantı gönderenle aynı kayıtlı domainde + güçlü yapısal URL bayrağı yok
    // ise karantina yerine uyarı bandı. Otomatik safe YAPILMAZ: saldırgan kendi domainini
    // aynı yapıyla kullanabilir; uyarı bandı kullanıcıyı bilgilendirmeye devam eder.
    const verifiedSameDomainNoStrong = !!(hdrOk && sameSenderReg && nStrong === 0 &&
      !intel && !dbHit);
    // Meşru bülten/bildirim bağlamı: aynı alan adından unsubscribe/preference URL'si + güçlü
    // negatif kural (list-unsubscribe/newsletter) + hiç yapısal URL bayrağı yoksa metin-tek
    // uyarı eşiği 0,95'e yükselir. Auth beyanına güvenmez; yalnız aynı domain ve URL yapısına bakar.
    const benignUnsub = (urls || []).some((u) => u && u.same_domain &&
      /\/unsubscribe|preferences?|opt-?out/i.test(String(u.effective_url || u.url || "")));
    const benignNegContext = !!(benignUnsub && ruleDelta <= -15 && !intel && !dbHit &&
      bestFlags.length === 0 && urlScore < 75);
    // ESP/ödeme relay'i (ör. Stripe→Abacus.AI): görünen markanın domaini Reply-To/linklerde
    // doğrulandıysa, güçlü URL/display kanıtı yokken metin-tek uyarı eşiği 0,95'e çıkar.
    const relayBenign = !!(o.relay_legit && !intel && !dbHit && bestFlags.length === 0 &&
      urlScore < 75 && ruleDelta <= 0);
    const archiveDownload = !!(best && (
      (best.features && best.features.has_arch_ext) ||
      /\.(zip|rar|7z|gz|tar|iso|img|lnk)(?:$|[?#])/i.test(best.url || "")
    ));

    let band = "safe";
    let policy = "";
    let downgradedScore = null;
    if (intel) {
      band = "quarantine"; policy = "istihbarat kaydı (kanıt)";
    } else if (dbFloor && famText && archiveDownload) {
      band = "quarantine";
      score = Math.max(score, 85);
      policy = "display-name marka taklidi + arşiv indirme + yüksek metin kanıtı";
    } else if (famText && famUrl) {
      band = "quarantine"; policy = "metin + URL yapısal kanıtı";
    } else if (famText && famRule && (hasNonPathFlag || (urlScore >= 90 && !rawUrlQuarantineBlocked))) {
      // 3.5.10 (FP fuzz): eski kapı urlScore >= 50 idi; meşru bir IBAN/ödeme maili + popüler
      // bir dosya linki (ör. drive.google.com, 72 puan, 0 bayrak) bu kapıyı açıp karantinaya
      // düşüyordu. Artık model skoru >= 90 veya en az bir yapısal URL bayrağı şart;
      // ayrıca aynı-domain + sıfır bayrakta ham model skoru karantina açamaz (rawUrlQuarantineBlocked).
      // 3.5.14: zayıf "giriş/ödeme yolu" path bayrağı tek başına URL kanıtı sayılmaz
      // (FP avı: Powerlife 69); ücretsiz hosting gibi diğer tek bayraklar korunur.
      band = "quarantine"; policy = "metin + güçlü kural + URL";
    } else if (famText && textAdj >= 0.85 && urlScore >= 90 && hasNonPathFlag) {
      // Samsung/ücretsiz-hosting vakası: metin kanıtı çok yüksek + URL neredeyse kesin +
      // en az bir yapısal bayrak. Tek başına zayıf path bayrağı karantina tabanı açmaz.
      band = "quarantine";
      score = Math.max(score, 85);
      policy = "yüksek metin + yüksek URL + yapısal kanıt";
    } else if (urlScore >= 95 && (nStrong >= 1 || (famText && !rawUrlQuarantineBlocked))) {
      // URL modeli neredeyse kesin + bağımsız bir doğrulama: ya yüksek kesinlikli
      // yapısal bayrak (punycode, marka taklidi, kısaltıcı hedefi, şüpheli TLD …)
      // ya da metin modelinin aynı yöndeki kanıtı. Model tek başına karar vermez;
      // aynı-domain + sıfır bayrakta güçlü kural/negatif bağlam varsa ham skor yetmez.
      band = "quarantine";
      score = Math.max(score, 80);
      policy = nStrong >= 1
        ? "URL modeli çok yüksek + bağımsız yapısal kanıt"
        : "URL modeli çok yüksek + metin modeli kanıtı";
    } else if (urlScore >= 90 && nFlags >= 1 && famText) {
      // 90-95 bandı: model + yapısal bayrak + metin kanıtı birlikte.
      band = "quarantine";
      score = Math.max(score, 80);
      policy = "URL modeli yüksek + yapısal kanıt + metin kanıtı";
    } else if (urlScore >= 95 && nFlags >= 3) {
      band = "quarantine"; policy = "çok güçlü URL yapısal kanıtı (3+)";
    } else if (score >= 65 || (famUrl && bestFlags.length >= 3)) {
      band = "warning"; policy = "tek güçlü sinyal (uyarı)";
    } else if ((textAdj >= ((benignNegContext || relayBenign || ruleDelta <= -15) ? 0.95 : 0.90)) || (urlScore >= 75 && bestFlags.length >= 2)) {
      // Güçlü negatif kural (bülten/OTP/işlemsel) varken metin-tek uyarı eşiği 0,95'e çıkar;
      // başlık doğrulaması olmasa da kısa işlemsel bildirimlerin FP'sini azaltır.
      band = "warning"; policy = "sınırlı kanıt (uyarı)";
    }

    if (band === "quarantine" && verifiedSameDomainNoStrong) {
      band = "warning";
      downgradedScore = Math.min(score, 79.9);
      score = downgradedScore;
      policy = "alıcı doğrulandı + aynı domain + güçlü yapısal URL kanıtı yok (karantina → uyarı)";
      reasons.push("karantina yerine uyarı: alıcı SPF+DKIM+DMARC hizalı doğrulandı, bağlantı aynı kayıtlı domainde ve güçlü yapısal URL bayrağı yok");
    }

    // Metin + kural birlikte: gövde uzunluğundan bağımsız olarak yüksek model olasılığı (>=0,80)
    // güçlü kural kanıtıyla (>=15) destekleniyor ve aynı-domain güvenilir link yoksa uyarı bandına çıkar.
    const sameDomainLink = !!(o.urls && Array.isArray(o.urls.urls) &&
      o.urls.urls.some((u) => u && u.same_domain === true));
    const textRuleCorroborated = pText >= 0.80 && ruleDelta >= 15 && !sameDomainLink;
    if (textRuleCorroborated && band === "safe") {
      band = "warning";
      score = Math.max(score, 65);
      policy = "yüksek metin + güçlü kural (aynı-domain link yok)";
    }

    // KİMLİK BASTIRMASI: VMC/BIMI ile marka doğrulandıysa ve URL'de yapısal kanıt yoksa,
    // metin modelinin OTP/İşlemsel yanlış pozitifi karantinaya/uyarıya dönüşmez.
    // display-brand uyuşmazlığı varsa bastırma YOK — görünen kimliği kimse doğrulamıyor.
    if (identity >= 0.5 && hdrOk && !intel && bestFlags.length < 2 && ruleDelta < 20 && !hdrStrong && !dbHit) {
      if (band !== "safe") {
        band = "safe";
        policy = "kimlik doğrulandı (VMC/BIMI) — metin şüphesi bastırıldı";
      }
      score = Math.min(score, 64);
    }

    // KARŞI-KANIT BASTIRMASI: mail_rules negatif desen kanıtı bulduysa (bülten/OTP/işlemsel,
    // doğrulanmış veya popüler gönderen + gönderen=link domain) metin modeli TEK BAŞINA
    // uyarı kararı üretemez. Spoof/header kanıtı (hdrStrong/hdrNoAuth) bu bastırmayı ezmez.
    // NOT (3.5.10): hdrOk koşulu kaldırılamaz — untrusted "auth pass" beyanı + içerikle
    // üretilebilen negatif kural (ör. "unsubscribe"/"doğrulama kodu") sahte indirgemeyi
    // tetikleyip phishing'i safe yapardı; security_scoring_test bu değişmezi korur.
    const counterEvidence = hdrOk && ruleDelta <= -15 && !intel && bestFlags.length < 2 &&
      !hdrStrong && !hdrNoAuth && !dbHit;
    if (counterEvidence && band !== "quarantine") {
      band = "safe";
      score = Math.min(score, 34);
      policy = "karşı-kanıt: bülten/işlemsel desen (gönderen=link domain, auth/popüler)";
    }

    // GÖNDEREN DOĞRULANDI: SPF+DKIM pass (+DMARC/alignment) — gönderen altyapısı kanıtlandı.
    // Metin modeli FP'si (OTP/bildirim) tek başına kanıt değildir.
    // KRİTİK istisna: görünen ad marka taşıyor ama auth FARKLI bir domain'e aitse
    // bu doğrulama GÖRÜNEN kimliği doğrulamaz — bastırma uygulanmaz (display-name spoof).
    if (hdrOk && !dbHit && !counterEvidence && !intel && bestFlags.length < 2 && ruleDelta <= 0 &&
        band !== "quarantine") {
      band = "safe";
      score = Math.min(score, 34);
      policy = "gönderen doğrulandı (SPF+DKIM+alignment) — metin şüphesi bastırıldı";
    }

    // Karantinadan uyarıya indirilen doğrulanmış aynı-domain vakası, sonraki bastırma
    // adımlarıyla tekrar safe'e düşürülmez (politika: en fazla uyarı).
    if (downgradedScore != null && band === "safe") {
      band = "warning";
      score = Math.max(score, downgradedScore);
      policy = "alıcı doğrulandı + aynı domain + güçlü yapısal URL kanıtı yok (karantina → uyarı)";
    }

    // DISPLAY-NAME MARKA SPOOF: auth PASS ama görünen ad başka marka — klasik Gmail-relay
    // brand-spoof. Kimlik doğrulaması GÖRÜNEN kimliği doğrulamıyor → en az uyarı.
    if (dbFloor && !intel) {
      band = band === "quarantine" ? "quarantine" : "warning";
      score = Math.max(score, 65);
      if (band !== "quarantine") {
        policy = "display-name marka taklidi — kimlik doğrulaması görünen markayı doğrulamıyor";
      }
      reasons.push(`Kimlik↔marka uyumsuzluğu: kimlik doğrulaması "${o.auth_domain || "?"}" doğruladı;` +
        ` görünen ad "${o.display_brand || "?"}" başka bir marka — gönderen kimliği görünen kimlik DEĞİL`);
    }

    // BAŞLIK/SPOOF POLİTİKASI 1: DMARC fail veya SPF+DKIM birlikte fail ise
    // metin modeli düşük kalsa bile sonuç en az uyarı; karantina varsa korunur.
    // display-name spoof uyarısı zaten varsa çift reason basma.
    if (hdrStrong) {
      band = band === "quarantine" ? "quarantine" : "warning";
      score = Math.max(score, 70);
      if (!dbHit) policy = "başlık doğrulama hatası (spoof kanıtı)";
    }

    // BAŞLIK/SPOOF POLİTİKASI 2: Authentication-Results VAR ama hiçbir kanal doğrulamamış
    // (tüm none) — spoof-generator profili. En az uyarı; ARC pass ile yönlendirme muaftır.
    if (hdrNoAuth && !counterEvidence && band !== "quarantine") {
      band = band === "warning" ? "warning" : "warning";
      score = Math.max(score, 60);
      policy = "kimlik doğrulaması hiç yok (SPF/DKIM/DMARC none) — gönderen doğrulanamadı";
    }

    // YETERSİZ KANIT: gövde okunamamış (çok kısa) + başlık yok + URL/kural kanıtı yok.
    // "Güvenli" damgası HAKSIZ ve yanlış yönlendirir — ayrı band ile dürüst raporla.
    // İstisna: tek self-link gönderen domainiyle aynı VE popüler/reşmi host ise
    // (kurumsal "Hesap hareketleriniz" tek satır mailleri) — insufficient sayılmaz.
    const senderSameAsUrl = !!(o.mail_from_domain &&
      (o.urls && o.urls.urls || []).some((u) => {
        const ud = root.PGMailRules.registeredDomain(
          (u.url || "").replace(/^[a-z]+:\/\//i, "").split("/")[0].toLowerCase());
        return ud && ud === root.PGMailRules.registeredDomain(o.mail_from_domain);
      }));
    const senderKnown = senderSameAsUrl && (o.mail_from_popular || o.identity >= 0.3);
    const insufficient = tokens < 15 && !(hdr && hdr.available) && !intel &&
      urlScore < 30 && ruleDelta <= 0 && !counterEvidence && !hdrOk && !senderKnown && attRisk < 60;
    if (insufficient && band === "safe") {
      band = "insufficient";
      policy = "yetersiz kanıt: gövde okunamadı + başlık yok — .eml analizi veya OAuth gerekli";
    }

    // EK KANITI: exploit/çalıştırılabilir ek tek başına kesin karantina gerekçesidir.
    // Tüm kimlik/karşı-kanıt bastırmalarından SONRA uygulanır; hiçbiri bu kanıtı ezemez.
    if (attRisk >= 85 || attMalware) {
      band = "quarantine";
      score = Math.max(score, attMalware ? 95 : attRisk);
      policy = attMalware ? "ek: doğrulanmış tespit kuralı eşleşmesi" : "ek politikası: yüksek riskli çalıştırılabilir/aktif içerik";
    } else if (attRisk >= 40 && (band === "safe" || band === "insufficient")) {
      band = "warning";
      score = Math.max(score, 65);
      policy = "ek: şüpheli gömülü içerik";
    }

    // Missing coverage is separate from the risk number, never a clean result.
    if (attIncomplete) {
      reasons.unshift("Ek taraması tamamlanmadı (" + attStatus + "); incelenmeyen içerik için güvenli kararı verilemez");
      if (band === "safe") {
        band = "insufficient";
        policy = "eksik ek analizi";
      }
    }
    if (bodyIncomplete) {
      reasons.unshift("E-posta gövdesi eksik okunabildi; analiz tamamlanmadı");
      if (band === "safe") { band = "insufficient"; policy = "eksik e-posta gövdesi"; }
    }
    if (attReasons.length) reasons.unshift(...attReasons.slice(0, 3));

    reasons.push(`metin olasılığı %${Math.round(pText * 100)} (${tokens} token; gövde uzunluğu skora girmez)`);
    if (hdr && hdr.available) {
      reasons.push(`başlık: ${hdr.summary}`);
      for (const r of hdr.reasons || []) reasons.push(r);
    }
    if (best) {
      reasons.push(`en riskli URL ${Math.round(urlScore)}/100; yapısal kanıt: ${bestFlags.length}` +
        (bestFlags.length ? ` (${bestFlags.join(", ")})` : ""));
    }
    if (intel) reasons.push("istihbarat kaydı: kesin kanıt");
    if (attRisk) {
      reasons.push(`ek riski ${Math.round(attRisk)}/100` +
        (attReasons.length ? `: ${attReasons[0]}` : ""));
    }
    if (ruleDelta) reasons.push(`e-posta kuralı ${ruleDelta > 0 ? "+" : ""}${ruleDelta}`);
    if (identity > 0) reasons.push(`kimlik güveni: ${Math.round(identity * 100)}%`);
    if (band !== "safe" && band !== "insufficient" && policy) {
      reasons.push(`karar gerekçesi: ${policy}`);
    }
    if (band === "insufficient") {
      reasons.push("yetersiz kanıt: gövde çok kısa ve başlık doğrulaması yok — .eml dosyası olarak analiz edin (Proton: İndir → .eml) veya sayfayı yenileyin");
    }
    if (dbHit) {
      reasons.push(`display-brand: auth="${o.auth_domain || "?"}" ↔ display="${o.display_brand || "?"}" — görünen kimliği hiçbir mekanizma doğrulamadı`);
    }
    if (band === "quarantine" && !intel) reasons.push(`karantina gerekçesi: ${policy}`);
    if (band === "safe" && (pText >= 0.8 || urlScore >= 80) && bestFlags.length < 2) {
      reasons.push("yüksek model skoru tek başına yeterli kanıt sayılmadı (çapraz doğrulama yok)");
    }

    return {
      score, band, policy, reasons, insufficient: band === "insufficient",
      components: {
        text_prob: Math.round(pText * 10000) / 10000,
        text_adjusted: Math.round(textAdj * 10000) / 10000,
        tokens,
        text_confidence: confidenceLabel(textAdj),
        url_score: urlScore,
        best_url: best ? best.url : null,
        url_score_raw: Math.max(...urls.map((u) => u.score || 0), 0),
        url_flags: bestFlags,
        intel, rule_delta: ruleDelta, identity, attachment_risk: attRisk,
        attachment_status: attStatus, attachment_verdict: o.attachmentVerdict || "unknown",
        headers: hdr && hdr.available ? {
          spf: hdr.auth.spf, dkim: hdr.auth.dkim, dmarc: hdr.auth.dmarc,
          aligned: hdr.aligned, strong: hdr.strong, summary: hdr.summary,
        } : null,
      },
    };
  }

  return { scoreMail, urlFlags };
});
