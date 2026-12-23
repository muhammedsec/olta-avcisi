// lib/cloak.js — Ham HTML ↔ DOM karşılaştırması (reverse canonical / JS cloaking)
// Sayfa context'inde çalışır (DOMParser + fetch burada var).
// Not: Tarayıcı fetch'i User-Agent değiştiremez; bu modül Googlebot UA'sı yerine
// sunucunun ham HTML'i ile tarayıcının render ettiği DOM'u karşılaştırır.
// Bu, JS ile enjekte edilen gizli içerik / canonical değiştirme / içerik gizleme
// gibi cloaking türlerini yakalar.
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGCloak = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const CACHE = new Map();
  const TTL = 5 * 60 * 1000;
  const TIMEOUT = 3500;
  const MAX_HTML = 400000;

  function reg(host) {
    const p = String(host || "").toLowerCase().split(".").filter(Boolean);
    if (p.length >= 3 && ["tr", "uk", "au", "br", "jp", "kr"].includes(p[p.length - 1]) &&
        ["com", "net", "org", "gov", "edu", "co", "ac"].includes(p[p.length - 2])) {
      return p.slice(-3).join(".");
    }
    return p.length >= 2 ? p.slice(-2).join(".") : (p[0] || "");
  }

  function hostOf(url) {
    try { return new URL(url).hostname.toLowerCase(); } catch { return ""; }
  }

  function normText(s) {
    return String(s || "").replace(/\s+/g, " ").trim();
  }

  function tokens(s) {
    const arr = normText(s).toLowerCase()
      .replace(/[^\p{L}\p{N}\s]/gu, " ")
      .split(/\s+/)
      .filter((w) => w.length > 2);
    return new Set(arr.slice(0, 3000));
  }

  function jaccard(a, b) {
    if (!a.size || !b.size) return 0;
    let inter = 0;
    for (const x of a) if (b.has(x)) inter++;
    return inter / (a.size + b.size - inter);
  }

  function parseHtml(html, baseUrl) {
    if (typeof DOMParser === "undefined") return null;
    const doc = new DOMParser().parseFromString(String(html || ""), "text/html");
    let canonical = "";
    try {
      const el = doc.querySelector('link[rel="canonical"]');
      canonical = el ? new URL(el.getAttribute("href") || "", baseUrl).href : "";
    } catch { canonical = ""; }
    const title = normText((doc.querySelector("title") || {}).textContent || "");
    // Görünmeyen/çevre içerikleri çıkar: yoksa normal menü/footer yüzünden
    // ham metin ile DOM metni gereksiz yere farklı çıkar.
    for (const el of doc.querySelectorAll(
      'script,style,noscript,svg,template,nav,footer,aside,[hidden],[aria-hidden="true"],' +
      '[style*="display:none"],[style*="display: none"]')) {
      el.remove();
    }
    const text = normText(doc.body ? doc.body.textContent : "").slice(0, 20000);
    const links = Array.from(doc.querySelectorAll("a[href]")).slice(0, 200).map((a) => {
      try { return new URL(a.getAttribute("href") || "", baseUrl).href; } catch { return ""; }
    }).filter((u) => /^https?:/i.test(u));
    return { canonical, title, text, links };
  }

  async function fetchHtml(url) {
    if (typeof fetch === "undefined") return { error: "fetch yok" };
    const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), TIMEOUT) : null;
    try {
      const res = await fetch(url, {
        method: "GET",
        credentials: "omit",
        redirect: "follow",
        cache: "no-store",
        signal: ctrl ? ctrl.signal : undefined,
        headers: { "Accept": "text/html,application/xhtml+xml" },
      });
      if (!res || !res.ok) return { error: "HTTP " + ((res && res.status) || "?") };
      const ct = (res.headers && res.headers.get && res.headers.get("content-type")) || "";
      if (ct && !/text\/html|application\/xhtml/i.test(ct)) return { error: "HTML değil" };
      const html = await res.text();
      return { html: html.slice(0, MAX_HTML), finalUrl: res.url || url, redirected: !!res.redirected };
    } catch (e) {
      return { error: String((e && e.name === "AbortError") ? "zaman aşımı" : (e && e.message) || e).slice(0, 80) };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  async function analyze(url, domData) {
    const u = String(url || "");
    if (!/^https?:/i.test(u)) return { available: false, risk: 0, reasons: ["Sayfa URL'si geçersiz"] };
    const hit = CACHE.get(u);
    if (hit && Date.now() - hit.ts < TTL) return hit.val;

    const got = await fetchHtml(u);
    if (!got || !got.html) {
      const val = { available: false, risk: 0, reasons: [], error: (got && got.error) || "ham HTML alınamadı" };
      CACHE.set(u, { ts: Date.now(), val });
      return val;
    }

    const raw = parseHtml(got.html, got.finalUrl || u);
    if (!raw) {
      const val = { available: false, risk: 0, reasons: [], error: "DOMParser yok" };
      CACHE.set(u, { ts: Date.now(), val });
      return val;
    }

    const dom = {
      canonical: String((domData && domData.canonical) || ""),
      title: normText((domData && domData.title) || ""),
      text: normText((domData && domData.text) || ""),
      links: Array.isArray(domData && domData.links) ? domData.links : [],
    };

    const reasons = [];
    let risk = 0;

    // Fetch farklı bir URL'ye/yola yönlendiyse (login/consent/locale), metin karşılaştırması güvenilmez.
    const redirectHost = hostOf(got.finalUrl || u);
    const origHost = hostOf(u);
    const redirectedAway = !!got.redirected && redirectHost && origHost && reg(redirectHost) !== reg(origHost);
    let pathChanged = false;
    try {
      const a = new URL(u);
      const b = new URL(got.finalUrl || u);
      pathChanged = a.pathname.replace(/\/+$/, "") !== b.pathname.replace(/\/+$/, "");
    } catch { pathChanged = false; }
    let skipCompare = redirectedAway || (!!got.redirected && pathChanged);
    if (skipCompare) {
      reasons.push(`Ham istek farklı ${redirectedAway ? "domaine" : "yola"} yönlendi (${redirectHost}); içerik karşılaştırması atlandı`);
    }

    const sim = jaccard(tokens(raw.text), tokens(dom.text));

    // Anonim fetch oturum duvarına düşebilir (dashboard → login). Bu durumda içerik farkı cloaking değildir.
    const LOGIN_RE = /(sign in|log in|login|giriş yap|oturum aç|şifre|password)/i;
    if (!skipCompare && LOGIN_RE.test(raw.text) && !LOGIN_RE.test(dom.text) && raw.text.length < 4000) {
      skipCompare = true;
      reasons.push("Ham istek oturum/login sayfası döndürdü; içerik karşılaştırması atlandı");
    }

    if (!skipCompare) {
      if (raw.canonical && dom.canonical && raw.canonical !== dom.canonical) {
        risk += 35;
        reasons.push("Ham HTML canonical ile DOM canonical farklı (reverse canonical / JS müdahalesi)");
      } else if (raw.canonical && !dom.canonical) {
        risk += 10;
        reasons.push("Canonical yalnız ham HTML'de var (DOM'dan çıkarılmış)");
      }

      if (raw.title && dom.title && raw.title !== dom.title) {
        risk += 10;
        reasons.push(`Ham HTML başlığı DOM başlığından farklı ("${raw.title.slice(0, 60)}")`);
      }

      if (raw.text.length < 200 && dom.text.length > 400) {
        risk += 5;
        reasons.push("İçerik ağırlıklı JS ile oluşturulmuş (tek başına cloaking sayılmaz)");
      } else if (raw.text.length > 300 && dom.text.length > 300 && sim < 0.35) {
        risk += 40;
        reasons.push(`Ham HTML metni DOM ile çok farklı (benzerlik %${Math.round(sim * 100)}) — JS cloaking olabilir`);
      } else if (raw.text.length > 300 && dom.text.length > 300 && sim < 0.65) {
        risk += 20;
        reasons.push(`Ham HTML metni DOM ile kısmen farklı (benzerlik %${Math.round(sim * 100)})`);
      }

      const domLinks = new Set((dom.links || []).map(String));
      const rawExtra = (raw.links || []).filter((l) => !domLinks.has(l));
      if (raw.links.length >= 8 && rawExtra.length >= 5 &&
          rawExtra.length / raw.links.length >= 0.5) {
        risk += 20;
        reasons.push(`${rawExtra.length} link ham HTML'de var, DOM'da görünmüyor (gizli link / cloaking)`);
      }
    }

    risk = Math.min(100, risk);
    if (!reasons.length) reasons.push("Ham HTML ile DOM tutarlı; belirgin cloaking sinyali yok");

    const val = {
      available: true,
      risk,
      similarity: Math.round(sim * 100),
      reasons,
      raw_canonical: raw.canonical,
      dom_canonical: dom.canonical,
      raw_title: raw.title,
      dom_title: dom.title,
      fetched_url: got.finalUrl || u,
      redirected: !!got.redirected,
    };
    CACHE.set(u, { ts: Date.now(), val });
    if (CACHE.size > 300) {
      const oldest = [...CACHE.entries()].sort((a, b) => a[1].ts - b[1].ts)[0];
      if (oldest) CACHE.delete(oldest[0]);
    }
    return val;
  }

  return { analyze, parseHtml, jaccard, tokens };
});
