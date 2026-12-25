// lib/url_features.js — 38 URL özelliğinin tarayıcı portu (Python url_features_v3 birebir)
// PSL: PGUrlFeatures.init(pslText) ile bir kez yüklenir.
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGUrlFeatures = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  const BRANDS = ["garanti","garantibbva","ziraat","ziraatbank","isbank","akbank","yapikredi",
    "vakifbank","halkbank","qnb","denizbank","teb","ingbank","hsbc","odeabank",
    "papara","ininal","paycell","tosla","iyzico","trendyol","hepsiburada","n11",
    "amazon","sahibinden","getir","yemeksepeti","ptt","aras","araskargo","yurticikargo","mngkargo",
    "turkcell","vodafone","turktelekom","turkishairlines","pegasus","instagram",
    "facebook","whatsapp","netflix","spotify","google","gmail","microsoft","outlook",
    "apple","icloud","openai","chatgpt","github","binance","coinbase","edevlet","sgk","gib","uyap"];

  // Resmî marka→domain eşlemesi (path/subdomain marka bayrağının yanlış ateşlenmesini önler).
  // Ör. turkiye.gov.tr/edevlet-basvuru... resmî e-Devlet yoludur; "path'te marka" değildir.
  const OFFICIAL_BRAND_DOMAINS = {
    edevlet: ["turkiye.gov.tr", "edevlet.gov.tr"],
    sgk: ["sgk.gov.tr"],
    gib: ["gib.gov.tr"],
    uyap: ["uyap.gov.tr"],
  };

  const SHORTENERS = new Set(["bit.ly","tinyurl.com","goo.gl","t.co","ow.ly","is.gd","buff.ly","rebrand.ly",
    "cutt.ly","rb.gy","shorturl.at","tiny.cc","lnkd.in","t.ly","kisa.link","etk.link","kisalt.co",
    "s4w.in","qrc.sh"]);

  const PHISH_KEYWORDS = ["secure","verify","update","login","signin","account","bank","payment",
    "confirm","suspended","locked","alert","urgent","billing","credential",
    "giris","hesap","dogrula","askiya","sifre"];

  const SUSPICIOUS_TLDS = new Set([".xyz",".top",".click",".tk",".ml",".ga",".cf",".gq",
    ".sbs",".cfd",".cyou",".icu",".vip",".shop",".online",
    ".site",".live",".fun",".pw",".buzz",".monster",".work",
    ".party",".loan",".racing",".win",".bid",".review",
    ".life",".fyi",".bet",".casino",".poker",".adult"]);

  const BRAND_KEYWORDS = ["ziraat","garanti","akbank","isbank","halkbank","vakifbank","teb",
    "yapikredi","ptt","meb","turkcell","vodafone","turk","trendyol",
    "hepsiburada","n11","sahibinden","gittigidiyor","ciceksepeti",
    "paypal","amazon","google","apple","microsoft","netflix","facebook",
    "instagram","twitter","ebay","chase","wellsfargo","bankofamerica",
    "citibank","hsbc","barclays","visa","mastercard","steam","spotify",
    "dhl","fedex","ups","binance","coinbase","metamask","blockchain"];

  const FREE_HOSTING = new Set(["github.io","vercel.app","netlify.app","glitch.me","pages.dev",
    "repl.co","surge.sh","web.app","firebaseapp.com","amplifyapp.com",
    "azurewebsites.net","herokuapp.com","onrender.com","fly.dev",
    "railway.app","000webhostapp.com","weebly.com","wixsite.com",
    "blogspot.com","wordpress.com","sites.google.com"]);

  const REF_NAMES = ["has_https","has_at_sign","has_ip","hyphen_count","subdomain_count","digit_count",
    "keyword_count","special_char_count","url_length","domain_length","has_suspicious_tld",
    "path_depth","url_entropy","has_brand_impersonation","has_free_hosting",
    "has_password_field","has_form","suspicious_form_action","title_domain_mismatch",
    "has_iframe","external_link_ratio","redirect_count","dead_link_ratio"];

  const NEW_NAMES = ["path_len","query_len","has_exec_ext","has_arch_ext","has_script_ext",
    "has_inj_path","has_cms_path","path_brand_hit","path_tr_kw","short_alnum_seg",
    "has_query","is_punycode","is_shortener","subdomain_brand_hit","brand_typo_dist"];

  const FEATURE_NAMES = REF_NAMES.concat(NEW_NAMES);

  // ─────────────────────────── PSL ───────────────────────────
  let EXACT = new Set(), WILD = new Set(), EXC = new Set();
  let pslReady = false;

  function init(pslText) {
    EXACT = new Set(); WILD = new Set(); EXC = new Set();
    for (const raw of String(pslText || "").split("\n")) {
      const s = raw.trim().toLowerCase();
      if (!s || s.startsWith("//")) continue;
      if (s.startsWith("!")) EXC.add(s.slice(1));
      else if (s.startsWith("*.")) WILD.add(s.slice(2));
      else EXACT.add(s);
    }
    pslReady = true;
    return { exact: EXACT.size, wildcard: WILD.size, exception: EXC.size };
  }

  function isIPv4(h) {
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(h);
  }

  function splitHost(host) {
    host = String(host || "").toLowerCase().replace(/\.+$/, "");
    if (!host) return { sub: "", domain: "", suffix: "" };
    if (isIPv4(host)) return { sub: "", domain: host, suffix: "" };
    const labels = host.split(".").filter(Boolean);
    const n = labels.length;
    for (let i = 0; i < n; i++) {
      const rest = labels.slice(i).join(".");
      if (EXC.has(rest)) {
        return { sub: labels.slice(0, i).join("."), domain: labels[i] || "", suffix: labels.slice(i + 1).join(".") };
      }
      if (EXACT.has(rest)) {
        return { sub: labels.slice(0, Math.max(0, i - 1)).join("."), domain: labels[i - 1] || "", suffix: rest };
      }
      if (i + 1 < n && WILD.has(labels.slice(i + 1).join("."))) {
        return { sub: labels.slice(0, Math.max(0, i - 1)).join("."), domain: labels[i - 1] || "", suffix: rest };
      }
    }
    // PSL'de olmayan/rezerve TLD (ör. .example) veya tek etiketli host: son etiketi TLD say,
    // domain'i bir önceki etiket al. (Eski kod domain=son etiket → sld "example" oluyordu;
    // marka taklidi / typo özellikleri bu URL'lerde yanlış hesaplanıyordu.)
    const di = Math.max(0, n - 2);
    return { sub: labels.slice(0, di).join("."), domain: labels[di] || "", suffix: n >= 2 ? labels[n - 1] : "" };
  }

  function sld(host) { return splitHost(host).domain; }

  function registeredHost(host) {
    const hs = splitHost(host);
    return hs.suffix ? hs.domain + "." + hs.suffix : hs.domain;
  }

  function isOfficialBrandHost(brand, host) {
    const regHost = registeredHost(host);
    const fam = (root.PGMailRules && root.PGMailRules.BRAND_FAMILY_DOMAINS &&
      root.PGMailRules.BRAND_FAMILY_DOMAINS[brand]) || OFFICIAL_BRAND_DOMAINS[brand] || [];
    return fam.some((d) => d === regHost || d === host);
  }

  // ─────────────────────────── yardımcılar ───────────────────────────
  function entropy(s) {
    if (!s) return 0;
    const chars = Array.from(s);
    const freq = new Map();
    for (const c of chars) freq.set(c, (freq.get(c) || 0) + 1);
    let h = 0;
    for (const v of freq.values()) { const p = v / chars.length; h -= p * Math.log2(p); }
    return h;
  }

  function lev(a, b, bestSoFar) {
    const best = bestSoFar == null ? 99 : bestSoFar;
    if (Math.abs(a.length - b.length) >= best) return best;
    if (a === b) return 0;
    if (!a || !b) return Math.max(a.length, b.length);
    let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      const cur = [i];
      let rowMin = i;
      for (let j = 1; j <= b.length; j++) {
        const v = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] !== b[j - 1] ? 1 : 0));
        cur.push(v);
        if (v < rowMin) rowMin = v;
      }
      if (rowMin >= best) return best;
      prev = cur;
    }
    return prev[b.length];
  }

  function brandTypo(sldv) {
    let best = 99;
    for (const b of BRANDS) {
      if (b && b.length >= 6 && sldv) {
        const d = lev(sldv, b, best);
        if (d < best) { best = d; if (best === 0) break; }
      }
    }
    return best;
  }

  const TR_MAP = { "ı": "i", "ş": "s", "ğ": "g", "ü": "u", "ö": "o", "ç": "c" };
  function trNorm(s) { return String(s || "").replace(/[ışğüöç]/g, (c) => TR_MAP[c] || c); }

  function parseUrl(url) {
    // Defanged URL normalizasyonu: hxxp://, [.] , (.) , [@] gibi yazımlar.
    let u = String(url || "").trim()
      .replace(/hxxps:\/\//gi, "https://")
      .replace(/hxxp:\/\//gi, "http://")
      .replace(/\[\.\]|\(\.\)|\{\.\}/g, ".")
      .replace(/\[:\]/g, ":")
      .replace(/\[@\]/g, "@");
    if (!u) return null;
    if (!/^https?:\/\//i.test(u)) u = "https://" + u;
    try {
      const p = new URL(u);
      const host = (p.hostname || "").toLowerCase();
      if (!host || host.length < 3) return null;
      // Python urlparse: yol yoksa path="" ; JS pathname "/" döner → ham URL'den ayır
      const after = u.slice(u.indexOf("//") + 2);
      const first = after.search(/[/?#]/);
      const hasPath = first !== -1 && after[first] === "/";
      const path = hasPath ? (p.pathname || "/") : "";
      return { u, p, host, path, query: (p.search || "").replace(/^\?/, "") };
    } catch {
      return null;
    }
  }

  // ─────────────────────────── ana çıkarım ───────────────────────────
  function features(url) {
    const parsed = parseUrl(url);
    if (!parsed) return null;
    const { u, p, host, path, query } = parsed;
    const urlLower = u.toLowerCase();
    const pathLower = (path || "").toLowerCase();
    const domain = host;

    const f = {};
    f.has_https = p.protocol === "https:" ? 1 : 0;
    f.has_at_sign = u.includes("@") ? 1 : 0;
    f.has_ip = isIPv4(domain) ? 1 : 0;

    f.hyphen_count = Math.min((domain.match(/-/g) || []).length, 10);

    if (isIPv4(domain)) {
      f.subdomain_count = 0;
    } else {
      const sub = splitHost(domain).sub;
      const parts = sub.split(".").filter((x) => x && x.toLowerCase() !== "www");
      f.subdomain_count = Math.min(parts.length, 8);
    }

    f.digit_count = Math.min((domain.match(/\p{Nd}/gu) || []).length, 15);

    let kw = 0;
    for (const k of PHISH_KEYWORDS) {
      const re = new RegExp("(?<![a-z])" + k.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "(?![a-z])");
      if (re.test(domain)) kw++;
    }
    f.keyword_count = Math.min(kw, 10);

    f.special_char_count = Math.min((domain.match(/[^a-z0-9.\-_]/g) || []).length, 10);
    f.url_length = Math.min(Array.from(u).length, 200);
    f.domain_length = Math.min(Array.from(domain).length, 60);

    const labels = domain.split(".").filter(Boolean);
    const tld = labels.length ? "." + labels[labels.length - 1] : "";
    f.has_suspicious_tld = SUSPICIOUS_TLDS.has(tld) ? 1 : 0;
    f.path_depth = Math.min((path.match(/\//g) || []).length, 8);
    f.url_entropy = Math.min(Math.round(entropy(domain) * 10 * 100) / 100, 40);

    f.has_brand_impersonation = 0;
    for (const b of BRAND_KEYWORDS) {
      if (b && sld(domain).includes(b) && sld(domain) !== b) { f.has_brand_impersonation = 1; break; }
    }

    f.has_free_hosting = 0;
    for (const fh of FREE_HOSTING) {
      if (domain === fh || domain.endsWith("." + fh)) { f.has_free_hosting = 1; break; }
    }

    // DOM'dan gelen, URL'den hesaplanamayan özellikler
    for (const k of ["has_password_field","has_form","suspicious_form_action","title_domain_mismatch",
      "has_iframe","external_link_ratio","redirect_count","dead_link_ratio"]) f[k] = 0;

    // ── yeni özellikler ──
    f.path_len = Math.min(pathLower.length, 150);
    f.query_len = Math.min(query.length, 100);
    f.has_exec_ext = /\.(exe|apk|scr|msi|docm|xlsm|vbs)$/.test(pathLower) ? 1 : 0;
    f.has_arch_ext = /\.(zip|rar|7z|gz|tar)$/.test(pathLower) ? 1 : 0;
    f.has_script_ext = /\.(php|asp|aspx|cgi|jsp)$/.test(pathLower) ? 1 : 0;
    f.has_inj_path = /\/(inj|inject|panel|upload|uploader|cgi-bin|shell|backdoor|c99)(\/|\.|$)/.test(pathLower) ? 1 : 0;
    f.has_cms_path = (pathLower.includes("wp-") || pathLower.includes("db-config") ||
      pathLower.includes("db_template") || pathLower.includes("wordpress")) ? 1 : 0;
    f.has_query = query ? 1 : 0;
    f.is_punycode = domain.includes("xn--") ? 1 : 0;

    const hw = domain.startsWith("www.") ? domain.slice(4) : domain;
    f.is_shortener = (SHORTENERS.has(hw) || Array.from(SHORTENERS).some((s) => hw.endsWith("." + s))) ? 1 : 0;

    // path'te marka, domain'de değil
    let hit = 0;
    const sldv = sld(domain);
    if (!BRANDS.some((b) => b && sldv.includes(b))) {
      const np = trNorm(pathLower);
      if (BRANDS.some((b) => b && b.length >= 5 && np.includes(b) && !isOfficialBrandHost(b, domain))) hit = 1;
    }
    f.path_brand_hit = hit;

    f.path_tr_kw = /\/(giris|sifre|sifrele|odeme|hesap|dogrulama|guvenlik|kart|account|login|verify)(\/|\.|$)/.test(pathLower) ? 1 : 0;

    const seg = pathLower.replace(/\/+$/, "").split("/").pop() || "";
    f.short_alnum_seg = (seg.length >= 4 && seg.length <= 7 && /^[\p{L}\p{N}]+$/u.test(seg) &&
      /[a-z]/.test(seg) && /\d/.test(seg)) ? 1 : 0;

    // subdomain'de marka taklidi
    let subHit = 0;
    if (!BRANDS.some((b) => b && sldv.includes(b))) {
      const parts = domain.split(".");
      let subPart = parts.length >= 3 ? parts.slice(0, -2).join(".") : "";
      if (parts.length >= 3 && ["tr","uk","au","br","jp","kr"].includes(parts[parts.length - 1]) &&
          ["com","net","org","gov","edu","co","ac"].includes(parts[parts.length - 2])) {
        subPart = parts.length >= 4 ? parts.slice(0, -3).join(".") : "";
      }
      const subNorm = trNorm(subPart.replace(/[-._]/g, ""));
      if (BRANDS.some((b) => b && b.length >= 4 && subNorm.includes(b) && !isOfficialBrandHost(b, domain))) subHit = 1;
    }
    f.subdomain_brand_hit = subHit;

    f.brand_typo_dist = Math.min(brandTypo(sldv), 9);

    // ── features_v3: has_brand_impersonation'ı PSL tabanlı SLD ile düzelt ──
    const exactBrand = BRANDS.some((b) => b === sldv);
    const containsBrand = BRANDS.some((b) => b && b.length >= 4 && sldv.includes(b));
    f.has_brand_impersonation = (containsBrand && !exactBrand) ? 1 : 0;

    return f;
  }

  function extract(url) {
    const f = features(url);
    if (!f) return null;
    return Float32Array.from(FEATURE_NAMES.map((k) => f[k] || 0));
  }

  // ─── Olta Avcısı v2 sinyal katmanı (oltanom fuzzing kanıtı: T1-T23) ───
  const DDNS = new Set(["duckdns.org","dynv6.net","dynu.com","dynu.net","ddns.net","hopto.org",
    "zapto.org","servehttp.com","no-ip.biz","no-ip.org","noip.us","changeip.com","changeip.net",
    "dnsdynamic.org","entrydns.net","sitelutions.com","dnsexit.com"]);

  function signalBoost(url, f) {
    // Kanıt-ağırlıklı: yalnızca YÜKSELTİR, kategori damgalamaz (oltanom FP dersi)
    let host = "", path = "";
    try {
      const u = new URL(url.startsWith("http") ? url : "https://" + url);
      host = u.hostname.toLowerCase(); path = u.pathname || "";
    } catch (e) { return { pts: 0, reasons: [] }; }
    const full = (host + path).toLowerCase();
    const parts = host.split(".");
    let core = parts.length >= 2 ? parts.slice(0, -1).join(".") : host;
    if (parts.length >= 3 && ["tr","uk","au","br","jp","kr","cn"].includes(parts[parts.length-1]) &&
        ["com","net","org","gov","edu","co","ac"].includes(parts[parts.length-2])) {
      core = parts.slice(0, -2).join(".");
    }
    core = core.replace(/-/g, "");
    const tld = parts[parts.length-1] || "";
    const reasons = [];
    let pts = 0;
    const isShort = SHORTENERS.has(host);
    const isDDNS = [...DDNS].some((d) => host === d || host.endsWith("." + d));
    const ddnsSub = [...DDNS].some((d) => host.endsWith("." + d));
    const ugcHost = [...FREE_HOSTING].find((d) => host.endsWith("." + d));
    const numRot = /\d{2,6}$/.test(core) || /^\d{2,6}/.test(core);
    const riskTld = SUSPICIOUS_TLDS.has("." + tld);

    if (isDDNS) {
      if (ddnsSub) { pts += 35; reasons.push("dinamik DNS alt alan adı"); }
      else { pts += 15; reasons.push("dinamik DNS sağlayıcı kökü"); }
    }
    if (isShort && path.length > 1) { pts += 30; reasons.push("kısaltıcı + hedef path"); }
    if (ugcHost) {
      const corrob = (f && f.has_brand_impersonation) || (f && f.path_tr_kw) ||
        /(login|giris|verify|secure|account|signin|dogrula)/.test(full);
      if (corrob) { pts += 30; reasons.push("UGC platform + içerik korroborasyonu (" + ugcHost + ")"); }
      else reasons.push("UGC platform barınma (bilgi)");
    }
    if (riskTld && /(giris|guncel|kayit|bonus)/.test(full)) {
      pts += 18; reasons.push("riskli TLD + giriş keyword");
    }
    if (host.startsWith("xn--") || host.includes(".xn--")) { pts += 25; reasons.push("punycode/IDN"); }
    return { pts: Math.min(35, pts), reasons };
  }

  return {
    init, features, extract, FEATURE_NAMES, BRANDS, signalBoost,
    _pslReady: () => pslReady,
    _helpers: { splitHost, sld, entropy, lev, parseUrl },
  };
});
