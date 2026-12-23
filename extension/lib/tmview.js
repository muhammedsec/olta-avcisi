// lib/tmview.js — Canlı marka sicili doğrulama katmanı (TMview/TÜRKPATENT)
// Mimari: cache-first. 550k yerel token O(1); cache-miss'te İSTEĞE BAĞLI canlı doğrulama.
//   found  → overlay setiyle yeniden koştur: kimlik uyumsuzsa +15 (display-brand, resmi teyitli)
//   absent → bilgi notu, SKOR ETKİSİ YOK ("doğrulanamayan marka adı" ≠ marka taklidi)
//   challenge/error → backoff, cezasız (yanlış safe/yangın damgası yok)
// Gizlilik: yalnız ADAY TOKEN (tek kelime) gönderilir — mail adresi, gövde, konu asla çıkmaz.
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGTmView = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  const API = "https://www.tmdn.org/tmview/api/search/results";
  const CFG = {
    fetchFn: null, storage: null, now: () => Date.now(),
    minGapMs: 1200,        // istekler arası minimum boşluk (WAF nezaketi)
    maxCandidates: 3,      // mail başına en fazla sorgu
    backoffMs: 60_000,     // challenge sonrası sorgu duraklatma
    cacheTtlMs: 30 * 24 * 3600 * 1000,  // kalıcı cache TTL (sicil büyür → 30 günde tazelenir)
  };
  const mem = new Map();   // token -> {ts, state, mark?}
  let lastQ = 0, blockedUntil = 0, dirty = false, storageLoaded = false;

  const TR = { "ı": "i", "İ": "i", "ş": "s", "Ş": "s", "ğ": "g", "Ğ": "g", "ü": "u", "Ü": "u", "ö": "o", "Ö": "o", "ç": "c", "Ç": "c" };
  const slugWord = (s) => String(s || "").toLowerCase().replace(/[ıİşŞğĞüÜöÖçÇ]/g, (c) => TR[c] || c);
  const slug = (s) => slugWord(s).replace(/[^a-z0-9]/g, "");

  function init(o) {
    Object.assign(CFG, o || {});
    if (CFG.storage && !storageLoaded) {
      storageLoaded = true;
      try {
        CFG.storage.get("tmview_cache").then((st) => {
          for (const [k, v] of Object.entries((st && st.tmview_cache) || {})) mem.set(k, v);
        }).catch(() => {});
      } catch { /* storage yok (node testi) */ }
    }
  }

  function persist() {
    if (!CFG.storage || !dirty) return;
    dirty = false;
    const obj = {};
    for (const [k, v] of mem) obj[k] = v;
    try { CFG.storage.set({ tmview_cache: obj }).catch(() => {}); } catch { /* test */ }
  }

  function cached(token) {
    const c = mem.get(token);
    if (!c) return null;
    // challenge/error geçici: 5 dk; found/absent kalıcı: 30 gün
    const ttl = (c.state === "challenge" || c.state === "error") ? 5 * 60 * 1000 : CFG.cacheTtlMs;
    if (CFG.now() - c.ts > ttl) { mem.delete(token); return null; }
    return c;
  }

  // TMview cevabında token gerçekten "kelime" olarak geçiyor mu?
  // kelime-bazlı: "qsevenx" ∈ "Qsevenx Bilgi" | birleştirik: "tataryapi" ⊆ "tatar yapi"
  // SIRA KRİTİK: önce trnorm (ı→i), SONRA ayır — "yapı" split'te "yap"a bozulmasın
  function matchesToken(mark, token) {
    const parts = slugWord(String(mark.tmName || "")).split(/[^a-z0-9]+/).filter(Boolean);
    if (parts.includes(token)) return true;
    const joined = parts.join("");
    return token.length >= 6 && joined.includes(token);
  }

  async function lookup(token) {
    const hit = cached(token);
    if (hit) return { token, ...hit };
    if (CFG.now() < blockedUntil) return { token, state: "blocked" };
    const gap = CFG.now() - lastQ;
    if (gap >= 0 && gap < CFG.minGapMs) await new Promise((r) => setTimeout(r, CFG.minGapMs - gap));
    lastQ = CFG.now();
    let entry;
    try {
      const res = await CFG.fetchFn(API, {
        method: "POST",
        headers: {
          "Content-Type": "application/json; charset=utf-8", "Accept": "application/json",
          "Origin": "https://www.tmdn.org", "Referer": "https://www.tmdn.org/tmview/",
        },
        body: JSON.stringify({ tmStatus: ["Registered"], pageSize: 10, page: 1, basicSearch: token }),
      });
      const text = await res.text();
      if (res.status !== 200 || text.charAt(0) !== "{") {
        blockedUntil = CFG.now() + CFG.backoffMs;   // F5 challenge / HTML engel → 60 sn sorgu yok
        entry = { ts: CFG.now(), state: "challenge" };
      } else {
        const j = JSON.parse(text);
        const marks = (j.tradeMarks || []).map((m) => ({
          tmName: m.tmName || "", status: m.tradeMarkStatus || "",
          holder: (m.applicantName || []).map((a) => (a && typeof a === "object") ? (a.name || "") : String(a)).filter(Boolean).join("; "),
          office: m.tmOffice || "", st13: m.ST13 || "",
        }));
        const hitMark = marks.find((m) => m.tmName && matchesToken(m, token));
        entry = hitMark
          ? { ts: CFG.now(), state: "found", mark: hitMark }
          : { ts: CFG.now(), state: "absent" };
      }
    } catch (e) {
      entry = { ts: CFG.now(), state: "error" };   // offline / ağ hatası → cezasız
    }
    mem.set(token, entry);
    if (entry.state === "found" || entry.state === "absent") { dirty = true; persist(); }
    return { token, ...entry };
  }

  // ── Zenginleştirme: sync analiz sonucunu cache-miss adaylarıyla canlı doğrula.
  // Node testi ile eklenti AYNI kod yolunu kullanır (background sadece bunu çağırır).
  async function enrich(result, mail, opts) {
    const o = opts || {};
    if (!root.PGMailRules || !root.PGMailRules.brandCandidates || !root.PGPipeline) return result;
    if (result && result.display_brand_hit) return result;   // lokal zaten yakaladı → sorgu gerekmez
    const cands = root.PGMailRules.brandCandidates(mail && mail.from, CFG.maxCandidates);
    if (!cands.length) return result;
    const verdicts = [];
    for (const c of cands) verdicts.push(await lookup(c));
    const found = verdicts.filter((v) => v.state === "found");
    const absent = verdicts.filter((v) => v.state === "absent");
    const degraded = verdicts.filter((v) => v.state !== "found" && v.state !== "absent");
    const tmviewInfo = { queried: cands, confirmed: found.map((v) => v.token),
      absent: absent.map((v) => v.token), degraded: degraded.map((v) => v.state) };
    const reasons = [...(result.reasons || [])];
    if (absent.length) {
      reasons.push(`Görünen ad "${absent[0].token}" resmi marka sicilinde (TMview/TÜRKPATENT) tescilli değil — doğrulanamayan marka adı, skor etkisi yok`);
    }
    let out = { ...result, tmview: tmviewInfo, reasons };
    if (found.length && o.baseTokens) {
      const overlay = new Set(o.baseTokens);
      for (const v of found) overlay.add(v.token);
      const attachment = result ? { status: result.attachment_status || "partial", max_risk: result.attachment_risk,
        items: result.attachments || [], errors: result.attachment_errors || [], verdict: result.attachment_verdict,
        coverage: result.attachment_coverage, yara: result.yara, qr_urls: result.qr_urls || [], urls: result.attachment_urls || [],
        reasons: (result.reasons || []).filter((r) => /ek |YARA|tarama/i.test(r)) } : null;
      const r2 = root.PGPipeline.analyzeMail(mail, { identity: o.identity || 0, brandTokens: overlay, attachment });
      const rank = (r) => ({ safe: 0, insufficient: 1, warning: 2, quarantine: 3 })[r.band] ?? 1;
      if (r2 && (r2.rule_delta || 0) > (result.rule_delta || 0) && rank(r2) >= rank(result)) {
        out = { ...r2, tmview: tmviewInfo };
        out.reasons = [...(out.reasons || []), `Marka adı resmi sicilde teyit edildi (${found.map((v) => v.token).join(", ")}) — canlı sicil doğrulaması`];
      }
    }
    return out;
  }

  return { init, lookup, enrich, matchesToken, slug, _cfg: CFG, _mem: mem };
});
