// lib/page_analysis.js — Sayfa/DOM risk analizi (canonical, form, iframe, gizli içerik, keyword stuffing)
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGPage = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  function reg(host) {
    const p = String(host || "").toLowerCase().split(".").filter(Boolean);
    if (p.length >= 3 && ["tr","uk","au","br","jp","kr"].includes(p[p.length - 1]) &&
        ["com","net","org","gov","edu","co","ac"].includes(p[p.length - 2])) {
      return p.slice(-3).join(".");
    }
    return p.length >= 2 ? p.slice(-2).join(".") : (p[0] || "");
  }

  function hostOf(url) {
    try { return new URL(url).hostname.toLowerCase(); } catch { return ""; }
  }

  function extract(doc, loc) {
    const href = (loc && loc.href) || "";
    const canonicalEl = doc.querySelector('link[rel="canonical"]');
    let canonical = "";
    try { canonical = canonicalEl ? new URL(canonicalEl.getAttribute("href") || "", href).href : ""; } catch { canonical = ""; }
    const metaRefresh = (doc.querySelector('meta[http-equiv="refresh"]') || {}).content || "";
    const robots = (doc.querySelector('meta[name="robots"]') || {}).content || "";
    const title = doc.title || "";

    const forms = Array.from(doc.querySelectorAll("form")).slice(0, 20).map((f) => {
      let action = "";
      try { action = new URL(f.getAttribute("action") || "", href).href; } catch { action = ""; }
      return { action, password: !!f.querySelector('input[type="password"]') };
    });
    const iframes = Array.from(doc.querySelectorAll("iframe")).slice(0, 20).map((f) => {
      let src = "";
      try { src = new URL(f.getAttribute("src") || "", href).href; } catch { src = ""; }
      let hidden = false;
      try {
        const st = (root.getComputedStyle ? root.getComputedStyle(f) : null);
        hidden = f.hidden || (st && (st.display === "none" || st.visibility === "hidden"));
      } catch { hidden = !!f.hidden; }
      return { src, hidden };
    });

    const scripts = Array.from(doc.querySelectorAll("script")).slice(0, 200);
    const inline = scripts.filter((s) => !s.src).map((s) => s.textContent || "").join("\n").slice(0, 20000);
    const obfuscated = /eval\s*\(|atob\s*\(|fromCharCode|unescape\s*\(|document\.write\s*\(/i.test(inline);
    const scriptSrc = scripts.filter((s) => s.src).map((s) => s.src);

    const bodyText = (doc.body ? doc.body.innerText || "" : "").slice(0, 20000);
    const hiddenText = Array.from(doc.querySelectorAll('[hidden],[style*="display:none"],[style*="display: none"]'))
      .slice(0, 30).map((e) => e.innerText || "").join(" ").slice(0, 2000);
    const links = Array.from(doc.querySelectorAll("a[href]")).slice(0, 200).map((a) => {
      try { return new URL(a.getAttribute("href") || "", href).href; } catch { return ""; }
    }).filter(Boolean);

    // keyword stuffing: en sık kelimenin oranı
    const words = bodyText.toLowerCase().split(/\s+/).filter((w) => w.length > 2).slice(0, 5000);
    const freq = new Map();
    for (const w of words) freq.set(w, (freq.get(w) || 0) + 1);
    let topWord = "", topCount = 0;
    for (const [w, c] of freq) if (c > topCount) { topWord = w; topCount = c; }
    const stuffing = words.length > 300 ? topCount / words.length : 0;

    return {
      url: href, host: hostOf(href), title, canonical, metaRefresh, robots,
      forms, iframes, scripts: scripts.length, scriptSrc: scriptSrc.slice(0, 20),
      obfuscated, text: bodyText, hiddenText, links,
      topWord, topCount, stuffing: Math.round(stuffing * 1000) / 1000,
    };
  }

  function analyze(data, urlScore) {
    const reasons = [];
    let risk = 0;
    const host = data.host || "";
    const canonHost = hostOf(data.canonical || "");

    if (data.canonical) {
      if (canonHost && reg(canonHost) !== reg(host)) {
        risk += 45;
        reasons.push(`Canonical farklı domaine işaret ediyor (${canonHost})`);
      } else if (canonHost && data.canonical !== data.url) {
        risk += 10;
        reasons.push("Canonical farklı bir yola işaret ediyor");
      }
    } else if (data.forms && data.forms.some((f) => f.password)) {
      risk += 10;
      reasons.push("Şifre formu var ama canonical yok");
    }

    if (data.metaRefresh) {
      const m = String(data.metaRefresh).match(/url\s*=\s*['"]?([^'";]+)/i);
      const target = m ? m[1] : "";
      const th = hostOf(target);
      if (th && reg(th) !== reg(host)) {
        risk += 35;
        reasons.push(`Meta refresh farklı domaine yönlendiriyor (${th})`);
      }
    }

    const passForms = (data.forms || []).filter((f) => f.password);
    const insecure = /^http:/i.test(data.url || "");
    if (passForms.length && insecure) {
      risk += 35;
      reasons.push("Şifre formu HTTP (şifresiz) sayfada");
    }
    if (passForms.some((f) => f.action && reg(hostOf(f.action)) !== reg(host))) {
      risk += 40;
      reasons.push("Şifre formu farklı domaine gönderiyor");
    }
    if ((data.forms || []).some((f) => f.action && reg(hostOf(f.action)) !== reg(host) && !f.password)) {
      risk += 15;
      reasons.push("Form farklı domaine gönderiyor");
    }
    if ((data.iframes || []).some((f) => f.hidden)) {
      risk += 20;
      reasons.push("Gizli iframe var");
    }
    if (data.obfuscated) {
      risk += 20;
      reasons.push("Şüpheli/obfüskatlı JavaScript");
    }
    if ((data.hiddenText || "").length > 50) {
      risk += 15;
      reasons.push("Gizli metin var (cloaking/SEO spam sinyali)");
    }
    if (data.stuffing >= 0.06) {
      risk += 10;
      reasons.push(`Anahtar kelime tekrarı yüksek (%${Math.round(data.stuffing * 100)}: ${data.topWord})`);
    }
    if (!data.title) {
      risk += 5;
      reasons.push("Sayfa başlığı yok");
    }
    risk = Math.min(100, risk);

    const base = Number(urlScore) || 0;
    // DOM riski çok yüksekse (canonical/form/iframe) URL modeli düşük olsa bile sayfa riskli sayılır.
    const score = Math.round(Math.min(100, Math.max(base, 0.35 * base + 0.65 * risk, risk >= 80 ? 75 : 0)));
    const band = score >= 70 ? "danger" : (score >= 40 ? "suspicious" : "safe");
    if (!reasons.length) reasons.push("Belirgin DOM risk sinyali yok");
    return { score, band, dom_risk: risk, url_score: base, reasons, canonical: data.canonical || "" };
  }

  return { extract, analyze, bandOf: (s) => (s >= 70 ? "danger" : s >= 40 ? "suspicious" : "safe") };
});
