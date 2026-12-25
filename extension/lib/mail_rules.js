// lib/mail_rules.js — E-posta kuralları + kural motoru (Python portu)
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGMailRules = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  // ── F-brand: garbage token filtresi (entropy + minimum kalite) ──
  const _shannon = (s) => {
    if (!s) return 0;
    const freq = {};
    for (const c of s) freq[c] = (freq[c] || 0) + 1;
    const n = s.length;
    return -Object.values(freq).reduce((h, c) => { const p = c / n; return h + p * Math.log2(p); }, 0);
  };
  const isGarbageToken = (tok) => {
    if (tok.length < 3) return true;
    // entropy UZUNLUĞA GÖRE: kısa kelime (ptt, ibm, 3m) doğal düşük entropy'lidir
    const h = _shannon(tok);
    if (tok.length <= 5) {
      // entropy kontrolü YAPILMAZ — ptt/ibm/amd/visa gibi kısa gerçek kelimeler korunur
    } else if (tok.length <= 8) {
      if (h < 1.2) return true;
    } else {
      if (h < 2.0) return true;
    }
    if (/^(.)\1{3,}/.test(tok)) return true;
    return false;
  };

  // Birleştirik (concatenated) marka katmanı: 550k token'lık havuzda "RollicGames" gibi
  // bitişik yazılmış markaları yakalar. Eski uygulama 3-harf önek indeksi kuruyordu; indeks
  // ilk ateşlemede 550k token'ı tarayıp ~3.5 sn'lik tek seferlik donmaya yol açıyordu.
  // Eşleşme kuralı zaten "token joined'in BAŞINDA veya SONUNDA" olduğu için indekse gerek yok:
  // yalnız önek ve sonek adayları Set'te aranır (≤ 2n arama, n ≈ 40 → mikrosaniye).
  const joinedBrandMatch = (set, joined) => {
    const n = joined.length;
    if (n < 6) return null;
    // "Mehmet Kaya" → "mehmetkaya", "Selin Arslan" → "selinarslan": tamamen kişi
    // adı/soyadından oluşan birleşik ad marka token'ıyla eşleşmemeli (pilot FP).
    if (isPersonNameJoined(joined)) return null;
    for (let L = 6; L <= n; L++) {
      const pre = joined.slice(0, L);
      if (set.has(pre) && !isGarbageToken(pre) && !FUNCTIONAL.has(pre) && !isPersonName(pre) &&
          !isPersonNameJoined(pre)) return pre;
      const suf = joined.slice(n - L);
      if (set.has(suf) && !isGarbageToken(suf) && !FUNCTIONAL.has(suf) && !isPersonName(suf) &&
          !isPersonNameJoined(suf)) return suf;
    }
    return null;
  };

  const URGENCY = ["acil", "urgent", "hemen", "gizli", "son tarih", "24 saat", "bugün", "yarın"];
  const BEC = ["iban değiş", "iban bilgi", "iban numara", "yeni iban", "hesap numara", "hesap bilgi",
    "hesabımız değiş", "banka hesabımız", "ödeme talimatı", "havale talimat", "para transferi talimat",
    "tedarikçi ödeme bilgi", "cari hesap değiş"];

  const GAMBLING = ["win", "bet", "casino", "poker", "bahis", "kumar"];
  const TRUSTED_TLD = [".gov.tr", ".edu.tr", ".gov", ".edu", ".mil", ".gov.uk", ".ac.uk"];

  // ── İlişki grafiği (generic): ürün/ana şirket aileleri + ESP/ödeme relay'leri ──
  // Domain allowlist değil; "görünen marka hangi resmî domain ailesine ait?" sorusunu çözer.
  const BRAND_FAMILY_DOMAINS = {
    chatgpt: ["openai.com", "chatgpt.com"],
    openai: ["openai.com", "chatgpt.com"],
    gmail: ["google.com", "gmail.com"],
    google: ["google.com", "gmail.com", "youtube.com"],
    youtube: ["google.com", "youtube.com"],
    outlook: ["microsoft.com", "outlook.com", "live.com", "office.com", "office365.com"],
    microsoft: ["microsoft.com", "outlook.com", "live.com", "office.com", "office365.com"],
    apple: ["apple.com", "icloud.com"],
    icloud: ["apple.com", "icloud.com"],
    facebook: ["facebook.com", "meta.com", "fb.com"],
    instagram: ["instagram.com", "meta.com"],
    whatsapp: ["whatsapp.com", "meta.com"],
    linkedin: ["linkedin.com", "microsoft.com"],
    proton: ["proton.me", "protonmail.com"],
    protonmail: ["proton.me", "protonmail.com"],
    // Resmî kamu markaları: görünen ad ile alan adı aynı kuruma ait olabilir.
    // (Ör. "e-Devlet" ↔ turkiye.gov.tr; aksi hâlde sicil katmanı resmî göndereni
    // display-name spoof sanıp güvenilir alıcı başlığında gereksiz uyarı üretiyordu.)
    edevlet: ["turkiye.gov.tr", "edevlet.gov.tr"],
    sgk: ["sgk.gov.tr"],
    gib: ["gib.gov.tr"],
    uyap: ["uyap.gov.tr"],
  };
  // ESP / ödeme aracısı domainleri: marka adına işlem maili gönderirken From kendi domainidir.
  const RELAY_DOMAINS = new Set([
    "stripe.com", "amazonses.com", "sendgrid.net", "mailgun.org", "mcsv.net", "rsgsv.net",
    "salesforce.com", "hubspotemail.net", "mailchimp.com", "sparkpostmail.com",
    "mandrillapp.com", "mailjet.com", "postmarkapp.com", "sendinblue.com", "brevo.com",
    "constantcontact.com", "exacttarget.com", "createsend.com", "klaviyo.com",
    "customeriomail.com", "iterable.com", "braze.com", "bounce.stripe.com",
  ]);
  // Curated markada sözlük/kişi adı çakışması: yalnız marka bağlamı varsa spoof say.
  const COMMON_WORD_BRANDS = {
    garanti: /\b(bbva|banka|bankasi|bank|sigorta|emeklilik|kredi|kart|yatirim|finans|internet|mobil)\b/,
  };
  function registeredTLDOr(s) { return String(s || "").toLowerCase(); }

  const TR_MAP = { "ı": "i", "ş": "s", "ğ": "g", "ü": "u", "ö": "o", "ç": "c", "İ": "i", "Ş": "s", "Ğ": "g", "Ü": "u", "Ö": "o", "Ç": "c" };
  function trnorm(s) { return String(s || "").replace(/[ıİşŞğĞüÜöÖçÇ]/g, (c) => TR_MAP[c] || c); }

  // F-brand: genişletilebilir marka token seti (veri — build_brand_tokens.py üretir; kod değil)
  let BRAND_TOKENS = null;      // Set<string> — Majestic .tr SLD'leri + SGB hedefleri (5k+ TR markası)
  let BRAND_TOKEN_SOURCE = null;
  function setBrandTokens(arr) {
    // PERFORMANS (3.5.10): 550k token üzerinde Shannon entropy filtresi (isGarbageToken)
    // cold start'ta ~2,6 s sürüyordu; Set kurmak bile ~100 ms. BRAND_TOKENS yalnız
    // brandCandidates() (TMview canlı katman, varsayılan kapalı) için gerekli →
    // LAZY: kaynak dizi saklanır, Set ilk brandCandidates() çağrısında kurulur.
    BRAND_TOKEN_SOURCE = Array.isArray(arr) ? arr : [];
    BRAND_TOKENS = null;
    return { ok: true, count: BRAND_TOKEN_SOURCE.length };
  }
  function ensureBrandTokens() {
    if (BRAND_TOKENS) return BRAND_TOKENS;
    BRAND_TOKENS = new Set();
    for (const t of (BRAND_TOKEN_SOURCE || [])) {
      if (typeof t === "string" && t.length >= 3) BRAND_TOKENS.add(t);
    }
    return BRAND_TOKENS;
  }

  // ── Fonksiyonel-kelime seti: marka olmayan, işlev bildiren kelimeler (FP önleme).
  // build (_brand_sources_build.py → FP_KELIME) ile aynı liste; brand_tokens.json
  // meta.fonksiyonel_kelime_filtresi varsa onunla beslenir.
  const FUNCTIONAL_DEFAULT = ["destek", "bilgi", "uyari", "duyuru", "bildirim", "hesap", "giris", "sifre",
    "resmi", "guvenli", "dogrulama", "onay", "kayit", "basvuru", "musteri", "musterihi", "takip",
    "siparis", "teslimat", "fatura", "odeme", "iade", "kampanya", "indirim", "hediye", "cekilis",
    "uyelik", "uye", "abonelik", "hesabim", "sistem", "teknik", "eposta", "duyurular", "duyurulari",
    "bilgilendirme", "guncelleme", "onemli", "acil", "kargo", "aboneligim", "site", "web"];
  let FUNCTIONAL = new Set(FUNCTIONAL_DEFAULT);
  function setFunctionalWords(list) {
    if (Array.isArray(list) && list.length) FUNCTIONAL = new Set(list);
    return { ok: true, count: FUNCTIONAL.size };
  }

  // Kişi adı/soyadı stoplist'i (tr_person_names.json): 550k'lık Majestic .tr token havuzu
  // Mehmet/Selin/Kaya gibi yaygın adları da içeriyor; registry-tier display-name eşleşmesi
  // bu token'larda yanlış ateşliyordu (kişi adından mail → "display-name spoof +15").
  let PERSON_NAMES = new Set();
  function setPersonNames(list) {
    const arr = Array.isArray(list) ? list : [];
    PERSON_NAMES = new Set(arr.map((t) => trnorm(String(t || "")).toLowerCase().trim())
      .filter((t) => t.length >= 3 && /^[a-z]+$/.test(t)));
    return { ok: true, count: PERSON_NAMES.size };
  }
  const isPersonName = (t) => !!(t && PERSON_NAMES.has(t));
  // Birleşik yazılmış kişi adı: "mehmetkaya" = mehmet + kaya, "selinarslan" = selin + arslan.
  // Token'ın TAMAMI kişi adı/soyadı parçalarından bölünebiliyorsa kişi adıdır.
  function isPersonNameJoined(tok) {
    if (!tok || !PERSON_NAMES.size) return false;
    const n = String(tok).length;
    if (n < 6) return false;
    const dp = new Array(n + 1).fill(false);
    dp[0] = true;
    for (let i = 0; i < n; i++) {
      if (!dp[i]) continue;
      for (let L = 3; L <= 16 && i + L <= n; L++) {
        if (PERSON_NAMES.has(tok.slice(i, i + L))) dp[i + L] = true;
      }
    }
    return dp[n];
  }

  // From başlığından görünen ad çıkarımı (genel FP önlemi):
  // "@" içeren kısmı display ad sayma — çıplak adresi marka metni sanıp display-brand
  // ateşlemek, adresli normal maillerin tamamını FP yapar.
  //   "PTT Müşteri <a@b>" → "ptt müşteri" · "<a@b>" → "" · "a@b" → "" · "PTT Müşteri" → "ptt müşteri"
  const DISPLAY_UI_BADGE = /(?:sıfır erişim şifrelemesi ile kaydedildi|sifir erisim sifrelemesi ile kaydedildi|zero-access encryption|end-to-end encrypted|uçtan uca şifreli)/gi;
  function displayOf(fromHeader) {
    let display = decodeMimeWords(String(fromHeader || "").split("<")[0])
      .replace(DISPLAY_UI_BADGE, " ").replace(/\s+/g, " ").toLowerCase().trim();
    // EML'de görünen ad tırnakla gelebilir: "Abacus.AI" → abacus.ai
    display = display.replace(/^["'\u201c\u201d\u2018\u2019]+|["'\u201c\u201d\u2018\u2019]+$/g, "").trim();
    if (display.includes("@")) display = "";
    return display;
  }

  // ── Canlı marka sicili katmanı: görünen addan, LOKAL sette OLMAYAN marka adayları.
  // Gizlilik sınırı: yalnız TEK TOKEN gider — mail adresi, gövde, konu asla dışarı çıkmaz.
  function brandCandidates(fromHeader, maxN) {
    const display = displayOf(fromHeader);
    const toks = trnorm(display).replace(/[^a-z0-9]+/g, " ").split(/\s+/).filter(Boolean);
    const out = [];
    for (const t of toks) {
      if (out.length >= (maxN || 3)) break;
      if (t.length < 4 || isGarbageToken(t) || FUNCTIONAL.has(t) || isPersonName(t)) continue;
      if (/^[0-9]+$/.test(t)) continue;
      if (BRAND_TOKENS && BRAND_TOKENS.has(t)) continue;
      if (!BRAND_TOKENS && BRAND_TOKEN_SOURCE && BRAND_TOKEN_SOURCE.length && ensureBrandTokens().has(t)) continue;
      out.push(t);
    }
    return out;
  }

  function brands() {
    return (root.PGUrlFeatures && root.PGUrlFeatures.BRANDS) || [];
  }

  function cleanBody(body) {
    let b = String(body || "");
    b = b.replace(/hxxps?:\/\/[^\s]+/g, "__URL__");
    b = b.replace(/https?:\/\/[^\s]+/g, "__URL__");
    b = b.replace(/\s+/g, " ").trim();
    return b;
  }

  function maskPii(b) {
    let s = String(b || "");
    s = s.replace(/\b[1-9][0-9]{10}\b/g, "[TCKN]");
    s = s.replace(/\bTR[0-9]{2}\s?([0-9]{4}\s?){5}[0-9]{2}\b/g, "[IBAN]");
    s = s.replace(/\b(?:\+90|0)?\s?5[0-9]{2}\s?[0-9]{3}\s?[0-9]{2}\s?[0-9]{2}\b/g, "[TEL]");
    return s;
  }

  function domainOf(s) {
    const m = String(s || "").match(/@([\w.-]+)/);
    return m ? m[1].toLowerCase() : "";
  }

  // RFC 2047 encoded-word decoder (=?utf-8?Q?...?= / =?utf-8?B?...?=) — display-name
  // marka taramasının encoded From ile de çalışması için (genel, charset-agnostik).
  function decodeMimeWords(s) {
    return String(s || "")
      .replace(/\?=\s+=\?/g, "?=?")                       // ardışık encoded-word boşlukları
      .replace(/=\?([^?]+)\?([qQbB])\?([^?]*)\?=/g, (m, cs, enc, data) => {
        try {
          if (enc.toLowerCase() === "b") {
            const bin = (typeof atob === "function") ? atob(data) : Buffer.from(data, "base64").toString("binary");
            const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
            return new TextDecoder(cs).decode(bytes);
          }
          // Q encoding: _ = boşluk, =XX hex
          let out = data.replace(/_/g, " ").replace(/=([0-9A-Fa-f]{2})/g, (x, h) => String.fromCharCode(parseInt(h, 16)));
          if (/^utf-?8$/i.test(cs)) {
            try { out = decodeURIComponent(escape(out)); } catch { /* latin kalsın */ }
          } else {
            try { const bytes = Uint8Array.from(out, (c) => c.charCodeAt(0)); out = new TextDecoder(cs).decode(bytes); } catch { /* kalsın */ }
          }
          return out;
        } catch { return m; }
      });
  }

  // url_analyzer._registered_domain (basit ccTLD sezgisi — sunucuyla aynı)
  function registeredDomain(domain) {
    const d = String(domain || "").toLowerCase().replace(/^\.+|\.+$/g, "");
    const parts = d.split(".");
    if (parts.length >= 3 && ["tr","uk","au","br","jp","kr"].includes(parts[parts.length - 1]) &&
        ["com","net","org","gov","edu","co","ac"].includes(parts[parts.length - 2])) {
      return parts.slice(-3).join(".");
    }
    return parts.length >= 2 ? parts.slice(-2).join(".") : d;
  }

  function isTrustedDomain(domain) {
    const d = String(domain || "").toLowerCase();
    return TRUSTED_TLD.some((t) => d.endsWith(t));
  }

  function hostOf(url) {
    try {
      const u = /^https?:\/\//i.test(url) ? url : "https://" + url;
      return new URL(u).hostname.toLowerCase();
    } catch { return ""; }
  }

  // Referans kural motoru (tester.rule_score) — yalnızca +8 bonus için kullanılır
  function ruleScore(f, url) {
    const domain = hostOf(url);
    if (isTrustedDomain(domain)) return 0;
    let score = 0;
    if (!f.has_https) score += 20;
    if (f.has_at_sign) score += 25;
    if (f.has_ip) score += 20;
    if (f.hyphen_count >= 3) score += 15;
    else if (f.hyphen_count >= 2) score += 7;
    if (f.subdomain_count >= 3) score += 15;
    else if (f.subdomain_count >= 2) score += 5;
    if (f.keyword_count >= 3) score += 20;
    else if (f.keyword_count >= 1) score += 8;
    const sus = f.has_suspicious_tld;
    if (sus) score += 25;
    if (sus && f.digit_count >= 1) score += 8;
    const dl = domain.toLowerCase();
    const gamble = GAMBLING.some((kw) => new RegExp("(?<![a-z])" + kw + "(?![a-z])").test(dl));
    if (gamble && sus) score += 8;
    if (f.has_brand_impersonation) score += 20;
    if (f.has_free_hosting) score += 15;
    if (f.digit_count >= 5) score += 10;
    else if (f.digit_count >= 2) score += 4;
    if (f.url_length >= 100) score += 15;
    else if (f.url_length >= 75) score += 8;
    if (f.path_depth >= 5) score += 10;
    return Math.min(score, 100);
  }

  function emailRules(parsed, urlResult) {
    const text = ((parsed.subject || "") + " " + (parsed.body || "")).toLowerCase();
    const headers = {};
    for (const [k, v] of Object.entries(parsed.headers || {})) headers[String(k).toLowerCase()] = v;
    const fromDom = domainOf(parsed.from);
    const replyDom = domainOf(headers["reply-to"]);
    const auth = String(headers["authentication-results"] || "").toLowerCase();
    let delta = 0;
    let displayBrandHit = false;
    let displayBrand = null;
    // Eşleşmenin kaynağı: "curated" = elle seçilmiş 56 tüketici markası (kimlik kanıtı
    // olmadan da taklit iddiası taşır), "registry" = 550k'lık TÜRKPATENT/SEC token
    // havuzu (kişi adları ve genel kelimeler de içerir → tek başına bant tabanı kuramaz).
    let displayBrandTier = null;
    const reasons = [];

    if (headers["list-unsubscribe"] || ["bulk", "list"].includes(String(headers["precedence"] || "").toLowerCase())) {
      delta -= 20;
      reasons.push("Bülten/liste maili (List-Unsubscribe/Precedence) -20");
    }

    const transactional = ["verification code", "doğrulama kodu", "password was reset", "şifre sıfırlama",
      "if you did not", "kodu kimseyle paylaşmayın", "giriş kodu", "link verification", "tek kullanımlık"];
    if (transactional.some((k) => text.includes(k))) {
      const top = (urlResult && urlResult.top) || {};
      const urlScore = Number((urlResult && urlResult.max_score) || 0);
      const same = top.same_domain || !((urlResult && urlResult.urls) || []).length;
      let tracking = false;
      for (const r of (urlResult && urlResult.urls) || []) {
        const h = hostOf(r.url);
        const labels = h.split(".");
        if (labels.slice(0, -2).some((l) => ["cl","click","email","links","track","go","t","e","m","mail"].includes(l))) {
          tracking = true; break;
        }
      }
      if (same || tracking || urlScore < 70) {
        delta -= 30;
        reasons.push("İşlemsel/OTP maili (URL riski düşük) -30");
      }
    }

    if ((text.includes("unsubscribe") || text.includes("abonelikten çık")) && !headers["list-unsubscribe"]) {
      delta -= 10;
      reasons.push("Abonelikten çık metni -10");
    }

    // ── GENEL karşı-kanıt desenleri (domain allowlist YOK; kanıt bazlı) ──
    // ctx = { fromPopular, authOk } — pipeline'dan gelir (popülerlik zayıf kanıt, auth güçlü kanıt).
    const ctx = arguments.length > 2 ? (arguments[2] || {}) : {};
    const guard = ctx.fromPopular || ctx.authOk;
    const selfDomain = !!(fromDom && (urlResult && urlResult.urls || []).some((u) => {
      const h = hostOf(u.url || "");
      const rd = registeredDomain(h);
      return rd && rd === registeredDomain(fromDom);
    }));

    // 1) OTP/işlemsel kod deseni: gövde+konuda 4-8 haneli kod + kod fiili + link domaini = gönderen
    const otpGeneric = /\b\d{4,8}\b/.test(text) &&
      /(verification|doğrulama|code|kod|otp|one[- ]time|tek kullanımlık|sign[ -]?up|passcode)/i.test(text);
    let counterFired = false;
    if (otpGeneric && selfDomain && guard) {
      delta -= 30;
      counterFired = true;
      reasons.push("OTP/işlemsel kod deseni (gönderen=link domain, doğrulanmış/popüler gönderen) -30");
    }

    // 2) Bülten/bildirim deseni: unsubscribe mevcut + gönderen=link domain + aciliyet/BEC yok
    const newsletter = (headers["list-unsubscribe"] ||
      text.includes("unsubscribe") || text.includes("abonelikten çık")) &&
      selfDomain && !BEC.some((k) => text.includes(k)) && !URGENCY.some((k) => text.includes(k));
    if (newsletter && !counterFired && guard) {
      delta -= 20;
      counterFired = true;
      reasons.push("Bülten/bildirim deseni (gönderen=link domain, unsubscribe, aciliyet yok) -20");
    }

    if (BEC.some((k) => text.includes(k))) {
      if (URGENCY.some((k) => text.includes(k)) || text.includes("ekte")) {
        delta += 25;
        reasons.push("BEC/ödeme değişikliği + aciliyet +25");
      }
    }

    const subj = String(parsed.subject || "").toLowerCase().trim();
    if (subj.startsWith("fwd:") || subj.startsWith("fw:")) {
      const urlS = Number((urlResult && urlResult.max_score) || 0);
      if (urlS < 60 && !BEC.concat(URGENCY).some((k) => text.includes(k))) {
        delta -= 15;
        reasons.push("Fwd + düşük URL riski -15");
      }
    }

    let legitRelay = false;
    if (fromDom) {
      const registered = registeredDomain(fromDom);
      // RFC2047 çöz: "=?utf-8?Q?PTT_M=C3=BC...?=" → "PTT Müşteri Hizmetleri" (genel)
      const display = displayOf(parsed.from);
      const domLabels = registered.split(".");
      const dtoks = trnorm(display).replace(/[^a-z0-9]+/g, " ").split(/\s+/).filter(Boolean);
      const allPersonTokens = dtoks.length > 0 && dtoks.every((t) => isPersonName(t));
      // ── ESP/ödeme relay'i: From domain aracı (stripe.com vb.) ama görünen markanın domaini
      // Reply-To veya görünür linklerde var (Abacus.AI ↔ support@abacus.ai). Bu bir spoof değildir.
      if (RELAY_DOMAINS.has(registered)) {
        const replyReg = replyDom ? registeredDomain(replyDom) : "";
        const linkRegs = ((urlResult && urlResult.urls) || [])
          .map((u) => registeredDomain(hostOf(u.effective_url || u.url || "")))
          .filter(Boolean);
        const visible = new Set([display]);
        const brandSeen = (reg) => {
          const base = String(reg || "").split(".")[0];
          return !!reg && (display.includes(reg) || (base.length >= 3 && dtoks.includes(base)));
        };
        if ((replyReg && brandSeen(replyReg)) || linkRegs.some(brandSeen)) legitRelay = true;
      }
      // ── Resmi-domain teyidi: marka token'ı kayıtlı SLD'nin kendisi/bitişik harf uzantısıysa
      // (garantibbva = garanti+bbva) meşrudur; ayrıca ürün→ana şirket aileleri de resmî sayılır
      // (chatgpt → openai.com, gmail → google.com).
      const regSld = registered.split(".")[0];
      const officialFor = (tok) => {
        const fam = BRAND_FAMILY_DOMAINS[tok] || [];
        if (fam.includes(registered) || fam.includes(regSld)) return true;
        if (regSld === tok) return true;
        const rest = regSld.startsWith(tok) ? regSld.slice(tok.length) : null;
        if (rest && rest.length >= 3 && /^[a-z]+$/.test(rest)) return true;
        const pre = regSld.endsWith(tok) ? regSld.slice(0, regSld.length - tok.length) : null;
        if (pre && pre.length >= 3 && /^[a-z]+$/.test(pre)) return true;
        // Ters yön: sicil token'ı, kayıtlı alan adının Türkçe ek almış hâli olabilir.
        // Ör. "Türkiye İş Bankası" → isbankasi; kayıtlı SLD = isbank (resmî domain).
        // Yalnız kısa (2–6 harf) ve yalnız harflerden oluşan ek kabul edilir; böylece
        // "isbank" önekini taşıyan rastgele saldırgan domainleri (isbank-security vb.)
        // bu istisnadan yararlanamaz.
        const suffix = tok.startsWith(regSld) ? tok.slice(regSld.length) : null;
        if (suffix && suffix.length >= 2 && suffix.length <= 6 && /^[a-z]+$/.test(suffix)) return true;
        return false;
      };
      if (!legitRelay) {
        for (const b of brands()) {
          // kelime-sınırlı eşleşme: "ptt" "github" içinde yanlış ateşlemesin
          const re = new RegExp("(?<![a-z])" + b.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "(?![a-z])");
          if (b && b.length >= 3 && re.test(display) && !officialFor(b)) {
            // Kişi adı markayla çakışıyorsa (Aras Yılmaz / Aras Demir) ve tüm ad kişi adıysa spoof deme.
            if (isPersonName(b) && allPersonTokens) continue;
            // Sözlük kelimesi marka (garanti): yalnız marka bağlamında spoof say.
            if (COMMON_WORD_BRANDS[b] && !COMMON_WORD_BRANDS[b].test(display)) continue;
            delta += 15;
            reasons.push(`Görünen ad marka içeriyor ("${display.trim().slice(0, 40)}" → ${b}) ama kimlik doğrulaması ${registered} — display-name spoof +15`);
            displayBrandHit = true;
            displayBrandTier = "curated";
            displayBrand = display.trim().slice(0, 40);
            break;
          }
        }
      }
      // F-brand GENEL katman: hardcoded 54 marka DIŞINDAKI markalar — tr-norm token
      // eşleşmesiyle veri dosyasından (brand_tokens.json, ~550k token, tüm TLD'ler).
      // garbage filtresi: entropy < 2.2, aynı harf tekrarı, <4 karakter → elenir.
      // SELF-BRAND guard (v3.2.1): görünen ad gönderen domain'in KENDİ etiketini
      // taşıyorsa (PTT Posta ↔ ptt.gov.tr; Google ↔ accounts.google.com) meşrudur —
      // kendi markasını yazan gönderen "başka marka taklidi" değildir.
      const selfBranded = dtoks.some((t) => domLabels.includes(t));
      // Tüm token'lar kişi adı/soyadı veya işlev kelimesiyse (ör. "Mehmet Kaya",
      // "Selin Arslan — Destek") registry katmanı hiç çalışmaz: sicil havuzu kişi
      // adlarını da içerdiği için burada marka eşleşmesi aranmaz.
      const allPersonName = dtoks.length > 0 && dtoks.every((t) => isPersonName(t) || FUNCTIONAL.has(t));
      if (!legitRelay && !displayBrandHit && !selfBranded && !allPersonName && ctx.brandTokens && ctx.brandTokens.size) {
        // 1) kelime-bazlı: "arçelik müşteri hizmetleri" → "arcelik" token eşleşir
        for (const t of dtoks) {
          if (t.length >= 4 && !isGarbageToken(t) && !FUNCTIONAL.has(t) && !isPersonName(t) &&
              ctx.brandTokens.has(t) && !officialFor(t) &&
              !(COMMON_WORD_BRANDS[t] && !COMMON_WORD_BRANDS[t].test(display))) {
            delta += 15;
            displayBrandHit = true;
            displayBrandTier = displayBrandTier || "registry";
            displayBrand = display.trim().slice(0, 40);
            reasons.push(`Görünen ad marka içeriyor ("${displayBrand}" → ${t}) ama kimlik doğrulaması ${registered} — display-name spoof +15`);
            break;
          }
        }
        // 2) birleştirik-bazlı: "Rollic Games" -> "rollicgamesdestek" -> "rollicgames" substring
        //    (brand_tokens'ta bitişik yazılmış markalar için: RollicGames, GoodJobGames, Paribu)
        //    SINIR (v3.2.1): eşleşme joined'in BAŞI veya SONU olmalı — ortadaki rastgele
        //    alt-dizgiler ("hamme"⊆"muhammed") ateşlemez.
        if (!displayBrandHit) {
          const joined = trnorm(display).replace(/[^a-z0-9]/g, "");
          const tjoined = joinedBrandMatch(ctx.brandTokens, joined);
          if (tjoined && !officialFor(tjoined) &&
              !(COMMON_WORD_BRANDS[tjoined] && !COMMON_WORD_BRANDS[tjoined].test(display))) {
            delta += 15;
            displayBrandHit = true;
            displayBrandTier = displayBrandTier || "registry";
            displayBrand = display.trim().slice(0, 40);
            reasons.push(`Görünen ad marka içeriyor ("${displayBrand}" → ${tjoined}) ama kimlik doğrulaması ${registered} — display-name spoof +15`);
          }
        }
      }
    }

    if (!legitRelay && replyDom && fromDom && registeredDomain(replyDom) !== registeredDomain(fromDom)) {
      delta += 10;
      reasons.push("Reply-To farklı domain +10");
    }

    if (["spf=fail", "dkim=fail", "dmarc=fail"].some((x) => auth.includes(x))) {
      delta += 15;
      reasons.push("SPF/DKIM/DMARC fail +15");
    }

    delta = Math.max(-25, Math.min(25, delta));
    return { delta, reasons, from_domain: fromDom, display_brand_hit: displayBrandHit, display_brand: displayBrand, display_brand_tier: displayBrandTier, legit_relay: legitRelay };
  }

  return { cleanBody, maskPii, registeredDomain, ruleScore, emailRules, isTrustedDomain,
    BRAND_FAMILY_DOMAINS, RELAY_DOMAINS,
    URGENCY, BEC, _domainOf: domainOf, decodeMimeWords, setBrandTokens, setFunctionalWords, setPersonNames,
    brandCandidates, FUNCTIONAL_DEFAULT, trnorm };
});
