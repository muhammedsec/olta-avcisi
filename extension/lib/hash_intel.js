// hash_intel.js — local hash reputation (abuse.ch MalwareBazaar + ThreatFox).
// No sample bytes leave the device; only the SHA-256 hash is sent.
(function (root) {
  "use strict";
  let CFG = null;
  const CACHE = new Map();

  async function load() {
    if (!CFG) {
      try {
        const res = await fetch(chrome.runtime.getURL("data/hash_intel.json"));
        CFG = await res.json();
      } catch {
        CFG = { mb_auth_key: "", timeout_ms: 1800, cache_ttl_ms: 120000 };
      }
    }
    // Anahtar pakete gömülmez; Ayarlar ekranından chrome.storage.local'a yazılır.
    // Her çağrıda yeniden okunur ki anahtar eklenince/cleared edilince SW yeniden başlamasın.
    try {
      const st = await chrome.storage.local.get("mb_auth_key");
      CFG.mb_auth_key = (st && st.mb_auth_key) || "";
    } catch { /* storage yok */ }
    return CFG;
  }

  async function postJson(url, body, headers, timeout) {
    const signal = typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
      ? AbortSignal.timeout(timeout) : null;
    const controller = signal ? null : new AbortController();
    const timer = signal ? null : setTimeout(() => controller.abort("timeout"), timeout);
    try {
      const res = await fetch(url, {
        method: "POST", signal: signal || controller.signal, redirect: "error",
        headers: { "Content-Type": "application/json", ...headers },
        body
      });
      const text = await res.text();
      let data = null;
      try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text.slice(0, 200) }; }
      if (!res.ok) return { status: "error", http: res.status, detail: data && data.error ? String(data.error).slice(0, 120) : "HTTP " + res.status };
      return { status: "ok", data };
    } catch (e) {
      return { status: e && (e.name === "AbortError" || e.name === "TimeoutError") ? "timeout" : "error", detail: String(e && e.message || e).slice(0, 120) };
    } finally { if (timer) clearTimeout(timer); }
  }

  function parseMb(raw) {
    if (!raw || raw.status !== "ok") return { status: raw ? raw.status : "error", detail: raw && raw.detail };
    const j = raw.data || {};
    if (j.query_status === "hash_not_found") return { status: "hash_not_found" };
    if (j.query_status === "ok" && Array.isArray(j.data) && j.data.length) {
      const d = j.data[0];
      return { status: "ok", signature: d.signature || null, tags: d.tags || [],
        first_seen: d.first_seen || null, file_name: d.file_name || null, file_type: d.file_type || null };
    }
    return { status: "error", detail: "unexpected MB response" };
  }

  function parseTf(raw) {
    if (!raw || raw.status !== "ok") return { status: raw ? raw.status : "error", detail: raw && raw.detail };
    const j = raw.data || {};
    if (j.query_status === "no_result") return { status: "no_result" };
    if (j.query_status === "ok" && Array.isArray(j.data) && j.data.length) {
      const d = j.data[0];
      return { status: "ok", malware: d.malware || null, threat_type: d.threat_type || null,
        tags: d.tags || [], first_seen: d.first_seen || null, confidence: d.confidence_level || null };
    }
    return { status: "error", detail: "unexpected ThreatFox response" };
  }

  // ---- Team Cymru (DNS-over-HTTPS; WHOIS port 43 tarayıcıdan yapılamaz) ----
  // MX/SHA256 -> "ilk32.son32.hash.cymru.com"; TXT "epoch AV%" ve A 127.0.0.2.
  // NXDOMAIN/NO_DATA "temiz" DEĞİLDİR: yalnız "Cymru kaydı yok" demektir.
  const CYMRU_CACHE = new Map();

  function cymruQName(h) {
    return h.length === 64 ? h.slice(0, 32) + "." + h.slice(32) + ".hash.cymru.com" : h + ".hash.cymru.com";
  }

  function parseCymruTxt(data) {
    const m = String(data || "").replace(/"/g, "").trim().match(/^(\d{9,})\s+(\d{1,3})$/);
    if (!m) return null;
    const epoch = Number(m[1]);
    return {
      epoch, detection_pct: Math.min(100, Number(m[2])),
      last_seen: new Date(epoch * 1000).toISOString()
    };
  }

  function cymruTtl(status) {
    if (status === "ok" || status === "not_found") return 600000;
    if (status === "timeout") return 0;          // soğuk başlangıçta hemen tekrar denenebilsin
    return 60000;
  }

  async function cymruAttempt(name, base, timeout) {
    const one = async (type) => {
      const signal = typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
        ? AbortSignal.timeout(timeout) : null;
      const controller = signal ? null : new AbortController();
      const timer = signal ? null : setTimeout(() => controller.abort("timeout"), timeout);
      try {
        const res = await fetch(base + "?name=" + encodeURIComponent(name) + "&type=" + type, {
          signal: signal || controller.signal, redirect: "error", cache: "no-store",
          headers: { Accept: "application/dns-json" }
        });
        if (!res.ok) return { status: "http_" + res.status };
        return { status: "ok", data: await res.json() };
      } catch (e) {
        return {
          status: e && (e.name === "AbortError" || e.name === "TimeoutError") ? "timeout" : "error",
          detail: String(e && e.message || e).slice(0, 100)
        };
      } finally { if (timer) clearTimeout(timer); }
    };
    const [txt, a] = await Promise.all([one("TXT"), one("A")]);
    if (txt.status !== "ok") {
      return { status: txt.status === "timeout" ? "timeout" : "error", detail: txt.detail };
    }
    const j = txt.data || {};
    const answers = Array.isArray(j.Answer) ? j.Answer : [];
    const rec = answers.map((x) => parseCymruTxt(x.data)).filter(Boolean)[0] || null;
    const aKnown = a.status === "ok" && Array.isArray(a.data && a.data.Answer) &&
      a.data.Answer.some((x) => String(x.data || "") === "127.0.0.2");
    if (rec) {
      return { status: "ok", detection_pct: rec.detection_pct, epoch: rec.epoch,
        last_seen: rec.last_seen, a_record: aKnown };
    }
    return { status: "not_found", dns: Number(j.Status) === 3 ? "NXDOMAIN" : "NO_DATA",
      note: "Cymru kaydı yok; temiz değil" };
  }

  async function cymruLookup(hash, cfg) {
    const h = String(hash || "").toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(h)) return { status: "invalid_hash" };
    const hit = CYMRU_CACHE.get(h);
    if (hit && Date.now() - hit.ts < cymruTtl(hit.value.status)) return hit.value;
    const base = (cfg && cfg.cymru_doh_url) || "https://dns.google/resolve";
    const timeout = Math.min(4000, Number(cfg && cfg.cymru_timeout_ms) || 2500);
    const name = cymruQName(h);
    let value = await cymruAttempt(name, base, timeout);
    // İlk DoH çağrısı soğuk Chromium ağ yığınında zaman aşımına düşebiliyor;
    // ikinci deneme aynı hostta ~50 ms'ye iniyor.
    if (value.status === "timeout") value = await cymruAttempt(name, base, timeout);
    if (value.status !== "timeout") CYMRU_CACHE.set(h, { ts: Date.now(), value });
    return value;
  }

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  // Cymru'yu ana sonucu bekletmeden başlat; 650 ms içinde dönerse sonuca işlenir,
  // dönmezse obje canlı kalır ve popup GET_HASH_INTEL ile güncellenmiş hali alır.
  function startCymru(h, cfg) {
    const obj = { status: "pending" };
    const done = cymruLookup(h, cfg)
      .then((c) => { Object.assign(obj, c); return obj; })
      .catch((e) => { Object.assign(obj, { status: "error", detail: String(e && e.message || e).slice(0, 100) }); return obj; });
    return { obj, done };
  }

  async function lookup(hash) {
    const h = String(hash || "").toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(h)) {
      return { sha256: h, mb: { status: "invalid_hash" }, tf: { status: "invalid_hash" },
        cymru: { status: "invalid_hash" }, elapsed_ms: 0 };
    }
    const cfg = await load();
    const now = Date.now();
    const hit = CACHE.get(h);
    if (hit && now - hit.ts < (cfg.cache_ttl_ms || 120000)) return hit.value;
    if (!cfg.mb_auth_key) {
      const cy = startCymru(h, cfg);
      await Promise.race([cy.done, sleep(650)]);
      return { sha256: h, mb: { status: "no_key" }, tf: { status: "no_key" }, cymru: cy.obj, elapsed_ms: 0 };
    }
    const timeout = Math.min(2200, Number(cfg.timeout_ms) || 1800);
    const started = Date.now();
    const mbBody = new URLSearchParams({ query: "get_info", hash: h }).toString();
    const tfBody = JSON.stringify({ query: "search_ioc", search_term: h });
    const headers = { "Auth-Key": cfg.mb_auth_key, "User-Agent": "OltaAvcisi/3.5.14" };
    const cy = startCymru(h, cfg);
    const [mbRaw, tfRaw] = await Promise.all([
      postJson(cfg.mb_url || "https://mb-api.abuse.ch/api/v1/", mbBody,
        { ...headers, "Content-Type": "application/x-www-form-urlencoded" }, timeout),
      postJson(cfg.tf_url || "https://threatfox-api.abuse.ch/api/v1/", tfBody, headers, Math.min(timeout, 1500))
    ]);
    await Promise.race([cy.done, sleep(650)]);
    const value = { sha256: h, mb: parseMb(mbRaw), tf: parseTf(tfRaw), cymru: cy.obj, elapsed_ms: Date.now() - started };
    CACHE.set(h, { ts: now, value });
    return value;
  }

  function peek(hash) {
    const hit = CACHE.get(String(hash || "").toLowerCase());
    return hit ? hit.value : null;
  }

  root.PGFetchIntel = { lookup, peek, cymru: cymruLookup, _load: load, _cache: CACHE, _cymruCache: CYMRU_CACHE };
})(globalThis);
