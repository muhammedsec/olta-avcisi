// lib/intel.js — Yerel tehdit istihbaratı (paket içi, ağ yok)
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGIntel = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  let URLS = new Set(), DOMAINS = new Set();

  function norm(u) {
    let s = String(u || "").trim().toLowerCase();
    s = s.replace(/hxxps:\/\//g, "https://").replace(/hxxp:\/\//g, "http://").replace(/\[\.\]/g, ".");
    if (s && !/^https?:\/\//.test(s)) s = "http://" + s;
    return s;
  }

  function hostOf(u) {
    try {
      const h = new URL(norm(u)).hostname.toLowerCase();
      return h.startsWith("www.") ? h.slice(4) : h;
    } catch { return ""; }
  }

  function init(data) {
    URLS = new Set(data.urls || []);
    DOMAINS = new Set(data.domains || []);
    return { urls: URLS.size, domains: DOMAINS.size };
  }

  function check(url) {
    const u = norm(url);
    if (!u) return { listed: false, sources: [] };
    if (URLS.has(u) || URLS.has(u.replace(/\/+$/, ""))) {
      return { listed: true, match: "exact", sources: ["Yerel istihbarat"] };
    }
    const h = hostOf(u);
    if (h && DOMAINS.has(h)) {
      return { listed: true, match: "host", sources: ["Yerel istihbarat"] };
    }
    return { listed: false, sources: [] };
  }

  return { init, check, _norm: norm, _host: hostOf };
});
