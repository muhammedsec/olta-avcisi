// lib/util.js — Olta Avcısı TR ortak yardımcıları (DOM'suz; hem eklenti hem Node testinde çalışır)
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGUtil = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  /** Google/Facebook/Outlook yönlendirme sarmalını çözer. Çözülemezse girdiyi döndürür. */
  function unwrapRedirect(href, base) {
    try {
      const u = new URL(href, base || "https://mail.google.com");
      const host = u.hostname.toLowerCase();
      const isGoogle = /(^|\.)google\.[a-z.]+$/.test(host);
      if (isGoogle && u.pathname === "/url") {
        const q = u.searchParams.get("q") || u.searchParams.get("url");
        if (q) return decodeURIComponent(q);
      }
      if (host === "l.facebook.com" && u.pathname === "/l.php") {
        const q = u.searchParams.get("u");
        if (q) return decodeURIComponent(q);
      }
      if (/\.safelinks\.protection\.outlook\.com$/.test(host)) {
        const q = u.searchParams.get("url");
        if (q) return decodeURIComponent(q);
      }
      return href;
    } catch {
      return href;
    }
  }

  function uniq(arr) {
    return Array.from(new Set(arr));
  }

  /** anchor benzeri nesnelerden (veya {href} dizisinden) benzersiz http(s) linkleri çıkarır. */
  function extractLinks(anchors, base, limit) {
    const out = [];
    const seen = new Set();
    for (const a of anchors || []) {
      const raw = typeof a === "string" ? a : (a && (a.href || a.getAttribute?.("href")));
      if (!raw) continue;
      const url = unwrapRedirect(raw, base);
      if (!/^https?:\/\//i.test(url)) continue;
      if (seen.has(url)) continue;
      seen.add(url);
      out.push(url);
      if (limit && out.length >= limit) break;
    }
    return out;
  }

  /** İçerikten (metin) http(s) linklerini çıkarır. */
  function linksFromText(text, limit) {
    const m = String(text || "").match(/https?:\/\/[^\s<>"')\]]+/gi) || [];
    return uniq(m.map((s) => s.replace(/[.,;:!?]+$/, ""))).slice(0, limit || 40);
  }

  function hashKey(s) {
    let h = 2166136261;
    const str = String(s || "");
    for (let i = 0; i < str.length; i++) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return "k" + (h >>> 0).toString(36);
  }

  /** Sunucu bandı ile aynı eşikler: >=80 karantina, >=65 uyarı. */
  function bandFromScore(score) {
    const s = Number(score) || 0;
    if (s >= 80) return "quarantine";
    if (s >= 65) return "warning";
    return "safe";
  }

  function bandLabel(band) {
    return { quarantine: "OLTALAMA ŞÜPHESİ", warning: "ŞÜPHELİ MAİL", safe: "Güvenli görünüyor",
      insufficient: "YETERSİZ KANIT — karar verilemedi" }[band] || String(band || "");
  }

  function bandColor(band) {
    return { quarantine: "#dc3545", warning: "#fd7e14", safe: "#198754",
      insufficient: "#6c757d" }[band] || "#6c757d";
  }

  function truncate(s, n) {
    const t = String(s || "");
    return t.length > n ? t.slice(0, n - 1) + "…" : t;
  }

  function safeDomain(s) {
    const t = String(s || "");
    const m = t.match(/@([\w.-]+)/);
    return m ? m[1].toLowerCase() : "";
  }

  /** Analiz isteği için boyut sınırlı yük üretir (sunucu 4000 karaktere kırpıyor). */
  function buildPayload(mail, maxBody) {
    const m = mail || {};
    return {
      subject: truncate(m.subject || "", 400),
      from: truncate(m.from || "", 320),
      body: truncate(m.body || "", maxBody || 20000),
      links: (m.links || []).slice(0, 40),
      headers: m.headers || {},
      message_id: m.message_id || null,
      adapter: m.adapter || null,
      native_warning: m.native_warning || null,
      attachments: (m.attachments || []).slice(0, 30),
      attachmentCount: Number(m.attachmentCount) || 0,
      visibleAttachments: (m.visibleAttachments || []).slice(0, 30),
    };
  }

  return {
    unwrapRedirect, uniq, extractLinks, linksFromText, hashKey,
    bandFromScore, bandLabel, bandColor, truncate, safeDomain, buildPayload,
  };
});
