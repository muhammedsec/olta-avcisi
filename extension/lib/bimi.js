// lib/bimi.js — BIMI/VMC kimlik lookup: snapshot (yerel, ms) + canlı DoH (bilinmeyen)
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGBIMI = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  const DOH = "https://cloudflare-dns.com/dns-query";
  const SELECTORS = ["default", "selector1", "selector2", "bimi"];
  const TTL_MS = 10 * 60 * 1000;
  const cache = new Map();       // regDomain -> {ts, result}
  let SNAPSHOT = {};

  function registered(host) {
    const h = String(host || "").toLowerCase().replace(/\.+$/, "");
    if (!h) return "";
    if (root.PGMailRules && root.PGMailRules.registeredDomain) return root.PGMailRules.registeredDomain(h);
    const parts = h.split(".");
    if (parts.length >= 3 && ["tr","uk","au","br","jp","kr"].includes(parts[parts.length - 1]) &&
        ["com","net","org","gov","edu","co","ac"].includes(parts[parts.length - 2])) {
      return parts.slice(-3).join(".");
    }
    return parts.length >= 2 ? parts.slice(-2).join(".") : h;
  }

  function init(snapshot) {
    SNAPSHOT = (snapshot && snapshot.entries) || {};
    return { entries: Object.keys(SNAPSHOT).length };
  }

  function parseTxt(data) {
    // "v=BIMI1; ..." "a=..." → birleştir
    return String(data || "").replace(/"\s+"/g, "").replace(/"/g, "");
  }

  function parseBimi(rec) {
    if (!rec || !/v=BIMI1/i.test(rec)) return null;
    const out = {};
    for (const p of rec.split(";")) {
      const s = p.trim();
      if (s.startsWith("l=")) out.l = s.slice(2).trim();
      else if (s.startsWith("a=")) out.a = s.slice(2).trim();
    }
    return out;
  }

  async function dohTxt(name, timeoutMs) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeoutMs || 500);
    try {
      const url = DOH + "?name=" + encodeURIComponent(name) + "&type=TXT";
      const res = await fetch(url, { headers: { Accept: "application/dns-json" }, signal: ctrl.signal });
      if (!res.ok) return null;
      const j = await res.json();
      const ans = (j.Answer || []).filter((a) => a.type === 16);
      if (!ans.length) return null;
      return parseTxt(ans.map((a) => a.data).join(" "));
    } catch {
      return null;
    } finally {
      clearTimeout(t);
    }
  }

  async function liveLookup(reg) {
    // 1) default selector: adaylar paralel (en yaygın durum)
    const candidates = [reg, "mail." + reg, "email." + reg];
    const recs = await Promise.all(candidates.map((c) => dohTxt(`default._bimi.${c}`, 350)));
    for (let i = 0; i < candidates.length; i++) {
      const b = parseBimi(recs[i]);
      if (b) return { present: true, verified: false, source: candidates[i], selector: "default", record: recs[i], ...b };
    }
    // 2) diğer selector'lar: yalnız kök domain (nadir)
    for (const sel of ["selector1", "selector2"]) {
      const rec = await dohTxt(`${sel}._bimi.${reg}`, 350);
      const b = parseBimi(rec);
      if (b) return { present: true, verified: false, source: reg, selector: sel, record: rec, ...b };
    }
    return { present: false };
  }

  function snapshotLookup(host) {
    const reg = registered(host);
    const e = SNAPSHOT[reg];
    if (!e) return null;
    return {
      ...e, domain: reg, present: true, verified: true,
      legal_name: legalName(e.subject), country: countryOf(e.subject),
      san: e.san || [], logo_ok: !!e.logo_ok, san_ok: !!e.san_ok,
    };
  }

  async function lookup(host) {
    const reg = registered(host);
    if (!reg) return { domain: host, present: false };
    const hit = cache.get(reg);
    if (hit && Date.now() - hit.ts < TTL_MS) return hit.result;

    let result;
    if (SNAPSHOT[reg]) {
      const e = SNAPSHOT[reg];
      result = {
        domain: reg, present: true, verified: true, source: e.source_domain,
        selector: e.selector, record: e.record,
        legal_name: legalName(e.subject), country: countryOf(e.subject),
        san: e.san || [], logo_ok: !!e.logo_ok, san_ok: !!e.san_ok,
        not_after: e.not_after || "", vmc_url: e.vmc_url || "",
      };
    } else {
      result = await liveLookup(reg);
      result.domain = reg;
    }
    cache.set(reg, { ts: Date.now(), result });
    return result;
  }

  function countryOf(subject) {
    const m = String(subject || "").match(/\bC=([A-Z]{2})\b/);
    return m ? m[1] : "";
  }

  function legalName(subject) {
    const s = String(subject || "");
    const m = s.match(/O=([^,]+)/) || s.match(/CN=([^,]+)/);
    return m ? m[1].replace(/\\/g, "").trim() : "";
  }

  async function lookupMany(hosts) {
    const regs = Array.from(new Set((hosts || []).map(registered).filter(Boolean))).slice(0, 8);
    const out = {};
    await Promise.all(regs.map(async (r) => { out[r] = await lookup(r); }));
    return out;
  }

  return { init, lookup, lookupMany, snapshotLookup, registered, parseBimi, _snapshot: () => SNAPSHOT };
});
