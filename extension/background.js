// background.js — OltaAvcısı service worker (MV3)
// Analiz tamamen yerel; Gmail işlemleri OAuth oturumu ile doğrudan Gmail API'den.
importScripts(
  "vendor/jsqr.js",
  "lib/util.js",
  "lib/eml.js",
  "lib/attachments.js",
  "lib/attachment_client.js",
  "lib/hash_intel.js",
  "lib/link_fetch.js",
  "lib/cve_context.js",
  "lib/page_analysis.js",
  "lib/bimi.js",
  "lib/identity.js",
  "lib/auth.js",
  "lib/gmail.js",
  "lib/proton_api.js",
  "lib/inference.js",
  "lib/url_features.js",
  "lib/intel.js",
  "lib/mail_rules.js",
  "lib/tmview.js",
  "lib/headers.js",
  "lib/scoring.js",
  "lib/pipeline.js"
);

const DEFAULTS = {
  autoScan: false,
  scanMinutes: 15,
  scanQuery: "is:unread in:inbox",
  scanMax: 10,
  autoQuarantine: false,
  autoQuarantineMode: "label",   // F-05: otomatik mod yalnız ETİKETLER; INBOX çıkarma = kullanıcı onaylı
  autoMoveSpam: false,           // 3.5.13: otomatik taşıma kaldırıldı; yüksek riskte banner yönlendirme gösterir
  autoFetchLinkContent: false,   // Varsayılan KAPALI: mail açılışında üçüncü tarafa otomatik istek atılmaz; kullanıcı açarsa indirilir (statik analiz; yürütülmez)
  testRecord: false,             // Canlı test kaydı: analiz sonuçlarını cihazda biriktir (varsayılan kapalı)
  tmviewLive: false,             // canlı marka sicili (TMview) — VARSAYILAN KAPALI: tamamen-lokal iddiası korunur
};

const CACHE_TTL = 10 * 60 * 1000;
const BAND_COLOR = { quarantine: "#dc3545", warning: "#fd7e14", insufficient: "#6c757d", safe: "#198754", error: "#6c757d" };

const LOCAL = { ready: false, loading: null, loadMs: 0, counts: {} };
const PAGE_CACHE = new Map();   // url -> {ts, result}
// 3.5.10: analiz sonucu önbelleği bellek içinde (120 kayıt, 10 dk TTL). Eski sürüm her
// analizde chrome.storage.local'daki 300 kayıtlık "cache" nesnesini okuyup yazıyordu;
// bu, büyük storage'larda gecikme ve kota yükü üretiyordu. Kalıcılık gerekmez, motor hızlı.
const MEM_CACHE = new Map();    // digest -> {ts, result}
const MEM_CACHE_MAX = 120;

async function settings() {
  const st = await chrome.storage.local.get("settings");
  return { ...DEFAULTS, ...(st.settings || {}) };
}

async function getJSONFile(path) {
  const res = await fetch(chrome.runtime.getURL(path));
  if (!res.ok) throw new Error(path + " yüklenemedi (HTTP " + res.status + ")");
  return res.json();
}

async function getTextFile(path) {
  const res = await fetch(chrome.runtime.getURL(path));
  if (!res.ok) throw new Error(path + " yüklenemedi (HTTP " + res.status + ")");
  return res.text();
}

  async function ensureLocal() {
  if (LOCAL.ready) return Promise.resolve(LOCAL);
  if (LOCAL.loading) return LOCAL.loading;
  LOCAL.loading = (async () => {
    const t0 = performance.now();
    const [urlModel, mailMeta, mailAux, psl, intel, popular, bimiSnap, brandTokens, attRules, yaraManifest, cveCatalog, personNames] = await Promise.all([
      getJSONFile("models/url_trees.json"),
      getJSONFile("models/mail_linear.json"),
      getJSONFile("models/mail_aux.json").catch(() => null),
      getTextFile("data/psl.txt"),
      getJSONFile("data/intel.json"),
      getJSONFile("data/popular.json"),
      getJSONFile("data/bimi_snapshot.json").catch(() => ({ entries: {} })),
      getJSONFile("data/brand_tokens.json").catch(() => ({ tr_tokens: [] })),
      getJSONFile("data/attachment_rules.json").catch(() => null),
      getJSONFile("data/yara_manifest.json").catch(() => ({ unavailable: true })),
      getJSONFile("data/cve_catalog.json").catch(() => ({ advisories: [] })),
      getJSONFile("data/tr_person_names.json").catch(() => null),
    ]);
    // Yetenek ağırlıkları veri dosyasından: kod değişmeden güncellenebilir.
    try { PGAttachments.init(attRules || undefined); } catch { /* varsayılan kurallar */ }
    LOCAL.securityVersion = JSON.stringify({ rules: attRules, yara: yaraManifest });
    PGCveContext.init(cveCatalog);
    PGBIMI.init(bimiSnap);
    // Marka allowlist'i yok: kimlik yalnız VMC/BIMI kanıtı ve header doğrulamasından gelir.
    PGIdentity.init({ brands: {} });
    PGUrlFeatures.init(psl);
    PGIntel.init(intel);
    const inf = PGInference.fromJSON(urlModel, mailMeta, mailAux || undefined);
    // F-brand taban seti: brand_tokens.json → Set (canlı sicil overlay'inin tabanı)
    const btSet = new Set((brandTokens.tokens || []).filter((t) => typeof t === "string"));
    PGPipeline.init({ inference: inf, popular, brandTokens: btSet });
    LOCAL.brandTokens = btSet;
    if (brandTokens && brandTokens.tokens) {
      try {
        const bt = PGMailRules.setBrandTokens(brandTokens.tokens);
        LOCAL.counts.brand_tokens = bt.count;
        if (brandTokens.meta && brandTokens.meta.fonksiyonel_kelime_filtresi) {
          PGMailRules.setFunctionalWords(brandTokens.meta.fonksiyonel_kelime_filtresi);
        }
      } catch { /* F-brand opsiyonel */ }
    }
    // Kişi adı/soyadı stoplist'i: registry-tier marka eşleşmesinde kişi adlarını dışla (FP önleme)
    if (personNames && (personNames.names || personNames.surnames)) {
      try {
        const pn = PGMailRules.setPersonNames((personNames.names || []).concat(personNames.surnames || []));
        LOCAL.counts.person_names = pn.count;
      } catch { /* opsiyonel */ }
    }
    // Canlı marka sicili katmanı (TMview): ayar açıkken cache-miss adayları doğrulanır
    try {
      PGTmView.init({ fetchFn: (u, o) => fetch(u, o), storage: chrome.storage.local });
    } catch { /* opsiyonel katman */ }
    LOCAL.ready = true;
    LOCAL.loadMs = Math.round(performance.now() - t0);
    LOCAL.counts = Object.assign(LOCAL.counts || {}, {
      url_trees: urlModel.n_trees, mail_features: mailMeta.n_features,
      mail_aux: !!(mailAux && mailAux.n_features),
      psl: psl.split("\n").length, intel_urls: (intel.urls || []).length,
      intel_domains: (intel.domains || []).length, popular: (popular || []).length,
    });
    return LOCAL;
  })();
  try { return await LOCAL.loading; }
  catch (e) { LOCAL.loading = null; throw e; }
}

async function analyzeMail(payload, force, identity) {
  if (JSON.stringify(payload).length > 48_000_000) throw new Error("E-posta analiz sınırı 48 MB; tarama yapılmadı");
  await ensureLocal();
  // Hash the complete input, including attachment bytes and installed engine/data versions.
  // The data itself is never persisted in the cache.
  const serialized = JSON.stringify({ mail: payload, identity: identity || 0,
    version: chrome.runtime.getManifest().version, security: LOCAL.securityVersion });
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(serialized));
  const key = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  const hit = MEM_CACHE.get(key);
  if (!force && hit && Date.now() - hit.ts < CACHE_TTL) {
    try { return structuredClone(hit.result); } catch { return hit.result; }
  }

  const att = await PGAttachmentClient.analyze(payload);
  const result = PGPipeline.analyzeMail(payload, { identity: identity || 0, attachment: att });
  result.cve_context = PGCveContext.forAttachments(result.attachments);

  if (att.status === "complete" && result.body_status === "complete") {
    try { MEM_CACHE.set(key, { result: structuredClone(result), ts: Date.now() }); }
    catch { MEM_CACHE.set(key, { result, ts: Date.now() }); }
    if (MEM_CACHE.size > MEM_CACHE_MAX) {
      const oldest = Array.from(MEM_CACHE.entries()).sort((a, b) => a[1].ts - b[1].ts)
        .slice(0, MEM_CACHE.size - MEM_CACHE_MAX);
      for (const [k] of oldest) MEM_CACHE.delete(k);
    }
  }
  return result;
}

function setBadge(tabId, band, score) {
  const color = BAND_COLOR[band] || BAND_COLOR.error;
  const text = score != null ? String(Math.round(score)) : "?";
  if (tabId) {
    chrome.action.setBadgeBackgroundColor({ tabId, color });
    chrome.action.setBadgeText({ tabId, text });
  } else {
    chrome.action.setBadgeBackgroundColor({ color });
    chrome.action.setBadgeText({ text });
  }
}

async function scanInbox(opts) {
  const s = await settings();
  const auth = await PGAuth.status();
  if (!auth.loggedIn) throw new Error("auth_required");
  if (!auth.api) throw new Error("local_mode_no_gmail");
  const q = (opts && opts.q) || s.scanQuery || DEFAULTS.scanQuery;
  const max = (opts && opts.max) || s.scanMax || 10;
  const listed = await PGGmail.list(q, max);
  const ids = (listed.messages || []).map((m) => m.id);
  const items = [];
  for (const id of ids) {
    try {
      const msg = await PGGmail.get(id);
      const mail = await PGGmail.prepareMail(msg);
      let identity = 0;
      try {
        const sd = String(mail.from || "").match(/@([\w.-]+)/);
        if (sd) {
          if (PGBIMI.snapshotLookup(sd[1])) identity = 1.0;
        }
      } catch { identity = 0; }
      const r = await analyzeMail({ ...mail, message_id: mail.id }, false, identity);
      items.push({
        id, subject: mail.subject, from: mail.from, date: mail.date,
        band: r.band, score: r.score, text_prob: r.text_prob, url_score: r.url_score,
        rule_delta: r.rule_delta, reasons: (r.reasons || []).slice(0, 6),
        top_url: r.top_url, label_ids: mail.label_ids,
        attachment_status: r.attachment_status, attachment_risk: r.attachment_risk,
        attachment_verdict: r.attachment_verdict,
      });
    } catch (e) {
      items.push({ id, error: String(e.message || e).slice(0, 120) });
    }
  }
  items.sort((a, b) => (b.score || 0) - (a.score || 0));
  const bad = items.filter((x) => x.band === "quarantine").length;
  // F-05: otomatik mod İKİ AŞAMALI — 1) sadece etiket ekle (INBOX'a dokunma),
  // 2) gelen kutusundan çıkarma yalnız kullanıcı onayıyla (APPROVE_HARD / UNDO_LABEL).
  // Hata yutulmaz: her işlem audit kaydına yazılır.
  const quarActions = [];
  if (s.autoQuarantine) {
    for (const it of items.filter((x) => x.band === "quarantine" && x.id)) {
      const audit = {
        ts: Date.now(), id: it.id, subject: (it.subject || "").slice(0, 120),
        score: it.score, band: it.band, model: "v4.1+mail_v6",
        action: "label", error: null,
      };
      try {
        const r = await PGGmail.quarantineLabel(it.id);
        audit.label_id = r.label_id;
      } catch (e) {
        audit.action = "label_failed";
        audit.error = String(e.message || e).slice(0, 140);
      }
      quarActions.push(audit);
    }
  }
  if (quarActions.length) {
    const st = await chrome.storage.local.get(["quarantine_audit"]);
    const audit = (st.quarantine_audit || []).concat(quarActions).slice(-200);
    await chrome.storage.local.set({ quarantine_audit: audit });
    const labeledN = quarActions.filter((q) => q.action === "label").length;
    const failedN = quarActions.filter((q) => q.action === "label_failed").length;
    try {
      chrome.notifications.create({
        type: "basic", iconUrl: "icons/icon128.png",
        title: "OltaAvcısı",
        message: `${labeledN} şüpheli mail etiketlendi${failedN ? ` · ${failedN} başarısız` : ""}`,
      });
    } catch { /* bildirim izni yoksa sessiz */ }
  }
  const out = { count: items.length, bad, items, label: PGGmail.LABEL, q, max,
    quarantine_actions: quarActions };
  await chrome.storage.local.set({ last_scan: { ts: Date.now(), ...out } });
  setBadge(null, bad ? "quarantine" : "safe", bad || null);
  return out;
}

async function ensurePageGuard() {
  const s = await settings();
  let has = false;
  try {
    has = await chrome.permissions.contains({ origins: ["http://*/*", "https://*/*"] });
  } catch { has = false; }
  let registered = [];
  try {
    registered = await chrome.scripting.getRegisteredContentScripts({ ids: ["olta-url-guard"] });
  } catch { registered = []; }
  const want = !!(s.urlAnalyzerEnabled && has);
  if (want && !registered.length) {
    try {
      await chrome.scripting.registerContentScripts([{
        id: "olta-url-guard",
        matches: ["http://*/*", "https://*/*"],
        js: ["lib/util.js", "lib/page_analysis.js", "lib/cloak.js", "page_guard.js"],
        runAt: "document_idle",
        persistAcrossSessions: true,
      }]);
    } catch { /* zaten kayıtlı olabilir */ }
  } else if (!want && registered.length) {
    try { await chrome.scripting.unregisterContentScripts({ ids: ["olta-url-guard"] }); } catch { /* yok */ }
  }
}

async function ensureAlarm() {
  const s = await settings();
  await chrome.alarms.clear("pgtr-scan");
  if (s.autoScan) {
    chrome.alarms.create("pgtr-scan", { periodInMinutes: Math.max(5, Number(s.scanMinutes) || 15) });
  }
}

chrome.runtime.onInstalled.addListener(async () => {
  const st = await chrome.storage.local.get("settings");
  if (!st.settings) await chrome.storage.local.set({ settings: DEFAULTS });
  await ensureAlarm();
  await ensurePageGuard();
  // 3.5.10: eski kalıcı analiz önbelleği (storage.local "cache", MB'lara çıkabiliyordu) kaldırıldı.
  try { await chrome.storage.local.remove("cache"); } catch { /* yok */ }
  ensureLocal().catch(() => {});
});

chrome.runtime.onStartup.addListener(() => {
  ensurePageGuard().catch(() => {});
  try { chrome.storage.local.remove("cache").catch(() => {}); } catch { /* yok */ }
});

chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== "pgtr-scan") return;
  try { await scanInbox(); } catch { /* oturum yok veya ağ hatası */ }
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.target === "olta-analysis") return false;
  const tabId = sender.tab ? sender.tab.id : msg.tabId;

  if (msg.type === "AUTH_STATUS") {
    PGAuth.status().then((s) => {
      const man = chrome.runtime.getManifest();
      const configured = !!(man.oauth2 && man.oauth2.client_id) || !!s.web_client;
      sendResponse({ ok: true, ...s, oauth_configured: configured });
    })
      .catch((e) => sendResponse({ ok: false, error: String(e).slice(0, 140) }));
    return true;
  }

  if (msg.type === "LOGIN_GOOGLE") {
    PGAuth.loginGoogle().then((s) => sendResponse({ ok: true, ...s }))
      .catch((e) => sendResponse({ ok: false, error: String(e.message || e).slice(0, 200) }));
    return true;
  }

  if (msg.type === "LOGIN_DEMO") {
    PGAuth.loginDemo().then((s) => sendResponse({ ok: true, ...s }))
      .catch((e) => sendResponse({ ok: false, error: String(e).slice(0, 140) }));
    return true;
  }

  if (msg.type === "LOGIN_LOCAL") {
    PGAuth.loginLocal().then((s) => sendResponse({ ok: true, ...s }))
      .catch((e) => sendResponse({ ok: false, error: String(e).slice(0, 140) }));
    return true;
  }

  if (msg.type === "LOGOUT") {
    PGAuth.logout().then((s) => sendResponse({ ok: true, ...s }))
      .catch((e) => sendResponse({ ok: false, error: String(e).slice(0, 140) }));
    return true;
  }

  if (msg.type === "LOCAL_STATUS") {
    ensureLocal()
      .then((st) => sendResponse({ ok: true, ready: st.ready, load_ms: st.loadMs, counts: st.counts,
        mail_model: "v6-svc_platt", url_model: "v4.1-grouped-LightGBM" }))
      .catch((e) => sendResponse({ ok: false, error: String(e.message || e).slice(0, 160) }));
    return true;
  }

  if (msg.type === "ANALYZE_MAIL") {
    (async () => {
      const tAna = Date.now();
      try {
        // HİBRİT: OAuth varsa Gmail API'den tam mesaj + ekler; yoksa DOM verisi kalır.
        let payload = { ...msg.payload };
        // A content script cannot establish receiver-side authentication provenance.
        payload.source = "dom";
        delete payload.header_provenance;
        delete payload.attachment;
        // Only claim an attachment gap when the DOM actually shows attachment signals.
        // A link-only email has no attachment to fetch; marking it partial would be misleading.
        const domAttachmentSignals = (payload.attachments || []).length > 0 ||
          Number(payload.attachmentCount) > 0 || (payload.visibleAttachments || []).length > 0;
        payload.attachment_input_status = domAttachmentSignals ? "partial" : "complete";
        payload.attachment_input_errors = domAttachmentSignals
          ? ["Sayfa görünümünde ekler görünüyor ancak ham baytlar alınamadı; tam tarama için Gmail bağlantısı veya EML gerekir"]
          : [];
        const authStatus = await PGAuth.status();
        if (authStatus.api && payload.message_id) {
          try {
            const full = await PGGmail.get(payload.message_id);
            const am = await PGGmail.prepareMail(full);
            payload = {
              ...payload,
              body: am.body || payload.body,
              from: am.from || payload.from,
              subject: am.subject || payload.subject,
              headers: am.headers || payload.headers || {},
              links: Array.from(new Set([...(payload.links || []), ...(am.links || [])])),
              attachments: am.attachments,
              attachment_input_status: am.attachment_input_status,
              attachment_input_errors: am.attachment_input_errors,
              source: am.source, header_list: am.header_list, header_provenance: am.header_provenance,
              body_input_status: am.body_input_status, body_input_errors: am.body_input_errors,
            };
          } catch (e) { payload.attachment_input_errors.push("Gmail tam mesajı alınamadı: " + String(e.message || e).slice(0, 100)); }
        }
        // DOM modunda hızlı kimlik: yalnız yerel VMC snapshot (ağ yok)
        let identity = 0;
        try {
          const senderDom = String(payload.from || "").match(/@([\w.-]+)/);
          if (senderDom) {
            const snap = PGBIMI.snapshotLookup(senderDom[1]);
            if (snap) identity = 1.0;
          }
        } catch { /* yok say */ }
        const cold_start = !LOCAL.ready;
        // 3.5.10: settings tek sefer okunur (önceki sürüm handler başına 3 ayrı storage get yapıyordu).
        const stg = await settings();
        const result0 = await analyzeMail(payload, !!msg.force, identity);
        // ── Canlı marka sicili katmanı (isteğe bağlı): cache-miss adaylarını TMview'da doğrula.
        // Kapalıysa/çevrimdışında hiçbir şey değişmez — yerel sonuç geçerli kalır.
        let result = result0;
        try {
          if (stg.tmviewLive && typeof PGTmView !== "undefined" && LOCAL.ready && LOCAL.brandTokens) {
            result = await PGTmView.enrich(result0, payload, { identity, baseTokens: LOCAL.brandTokens });
          }
        } catch { /* canlı katman hatası → yerel sonuç geçerli kalır */ }
        // ── Canlı test kaydı (opsiyonel; yalnız cihazda): faz-2 (header'lı) sonuç faz-1'i değiştirir.
        try {
          if (stg.testRecord) {
            const rkey = [payload.adapter || "", payload.subject || "", payload.from || ""].join("|");
            const rec = {
              ts: Date.now(), key: rkey,
              adapter: payload.adapter || null,
              subject: (payload.subject || "").slice(0, 200),
              from: (payload.from || "").slice(0, 200),
              band: result.band, score: result.score, policy: result.policy || null,
              text_prob: result.text_prob, url_score: result.url_score,
              rule_delta: result.rule_delta,
              latency_ms: Date.now() - tAna,
              cold_start,
              native_warning: payload.native_warning || null,
              display_brand_hit: !!(result.display_brand_hit),
              display_brand: result.display_brand || null,
              reasons: (result.reasons || []).slice(0, 4),
            };
            const stRec = await chrome.storage.local.get("test_records");
            const arr = Array.isArray(stRec.test_records) ? stRec.test_records : [];
            const idx = arr.map((r, i) => (r.key === rkey && Date.now() - r.ts < 300000 ? i : -1))
              .filter((i) => i >= 0).pop();
            if (idx != null) arr[idx] = rec; else arr.push(rec);
            while (arr.length > 1500) arr.shift();
            await chrome.storage.local.set({ test_records: arr });
          }
        } catch { /* kayıt hatası analizi etkilemez */ }
        setBadge(tabId, result.band, result.score);
        await chrome.storage.local.set({
          last_result: { ...result, subject: (payload.subject || "").slice(0, 160), ts: Date.now() },
        });
        sendResponse({ ok: true, result });
      } catch (e) {
        sendResponse({ ok: false, error: "Yerel motor hatası: " + String(e.message || e).slice(0, 160) });
      }
    })();
    return true;
  }

  if (msg.type === "GET_HASH_INTEL") {
    sendResponse({ ok: true, result: PGFetchIntel.peek(msg.hash) });
    return false;
  }

  if (msg.type === "FETCH_AND_ANALYZE_URL") {
    (async () => {
      try {
        await ensureLocal();
        const result = await PGFetchAnalyze.analyze(msg.url, { force: !!msg.force, password: msg.password });
        sendResponse({ ok: true, result });
      } catch (e) {
        sendResponse({ ok: false, error: String(e && e.message || e).slice(0, 200) });
      }
    })();
    return true;
  }

  if (msg.type === "ANALYZE_EML") {
    (async () => {
      try {
        await ensureLocal();
        if (typeof msg.raw !== "string" || msg.raw.length > 40_000_000) throw new Error("EML sınırı 40 MB; tarama yapılmadı");
        const parsed = PGEML.parse(msg.raw || "");
        // Kimlik taşıyan domainler: From, Return-Path, Reply-To, DKIM d=
        // Imported headers and BIMI DNS records do not verify the sender of this message.
        const id = { score: 0, level: "unverified", reasons: ["İçe aktarılan başlıkların kimliği doğrulanmadı"] };
        const result = await analyzeMail({ ...parsed, source: "eml" }, true, 0);
        sendResponse({
          ok: true,
          parsed: { subject: parsed.subject, from: parsed.from, domains: parsed.domains, auth: parsed.auth },
          identity: id, result,
        });
      } catch (e) {
        sendResponse({ ok: false, error: String(e.message || e).slice(0, 200) });
      }
    })();
    return true;
  }

  if (msg.type === "ANALYZE_PAGE") {
    (async () => {
      try {
        await ensureLocal();
        const data = msg.data || {};
        const url = String(data.url || "");
        if (!/^https?:/i.test(url)) { sendResponse({ ok: false, error: "geçersiz sayfa" }); return; }
        const hit = PAGE_CACHE.get(url);
        if (hit && !msg.cloak && Date.now() - hit.ts < 300000) { sendResponse({ ok: true, ...hit.result }); return; }
        const ua = PGPipeline.analyzeUrl(url);
        const pg = PGPage.analyze(data, ua.score);
        const cloak = msg.cloak && msg.cloak.available ? msg.cloak : null;
        if (cloak) {
          pg.cloak = cloak;
          for (const r of cloak.reasons || []) pg.reasons.push(r);
          if (cloak.risk >= 50) pg.score = Math.max(pg.score, 70);
          else if (cloak.risk > 0) pg.score = Math.min(100, pg.score + Math.round(cloak.risk * 0.25));
          pg.band = PGPage.bandOf(pg.score);
        }
        const result = {
          ...pg, url, title: data.title || "",
          url_score: ua.score, url_reasons: (ua.reasons || []).slice(0, 4),
          intel: ua.intel,
        };
        PAGE_CACHE.set(url, { ts: Date.now(), result });
        if (PAGE_CACHE.size > 500) {
          const oldest = [...PAGE_CACHE.entries()].sort((a, b) => a[1].ts - b[1].ts)[0];
          if (oldest) PAGE_CACHE.delete(oldest[0]);
        }
        sendResponse({ ok: true, ...result });
      } catch (e) {
        sendResponse({ ok: false, error: String(e.message || e).slice(0, 160) });
      }
    })();
    return true;
  }

  if (msg.type === "FETCH_PROTON_HEADERS") {
    // F-proton: HttpOnly AUTH cookies chrome.cookies ile okunur (content script göremez);
    // Proton iç API'sinden orijinal RFC822 header bloğu alınır ve parse edilerek döner.
    (async () => {
      try {
        const mid = String(msg.id || "");
        if (!/^[A-Za-z0-9_=-]{8,}$/.test(mid)) { sendResponse({ ok: false, error: "geçersiz id", stage: "id" }); return; }
        // 1) URL-tabanlı cookie çekimi (domain + path + secure tam eşleşir) — partitioned dahil değil
        let cookies = [];
        try {
          cookies = await chrome.cookies.getAll({ url: "https://mail.proton.me/api/mail/v4/messages" });
          if (!cookies.length) {
            cookies = await chrome.cookies.getAll({ domain: "proton.me" });
          }
        } catch (e) {
          sendResponse({ ok: false, error: "cookies API: " + String(e).slice(0, 100), stage: "cookies" });
          return;
        }
        const pairs = PGProtonAPI.authPairsFromCookies(cookies);
        if (!pairs.length) {
          // Son çare: HttpOnly partition keyli cookie'ler için partitionKey ile dene
          try {
            cookies = await chrome.cookies.getAll({ domain: "proton.me", partitionKey: { topLevelSite: "https://mail.proton.me" } });
            const p2 = PGProtonAPI.authPairsFromCookies(cookies);
            if (p2.length) pairs.push(...p2);
          } catch { /* opsiyonel */ }
        }
        if (!pairs.length) {
          sendResponse({ ok: false, error: "Proton session cookie bulunamadı (mail.proton.me'de oturum açık mı?)", stage: "cookies-empty" });
          return;
        }
        const headers = await PGProtonAPI.fetchHeaders(mid, pairs, msg.idType || "conversation");
        if (headers && Object.keys(headers).length > 3) {
          sendResponse({ ok: true, headers });
        } else {
          sendResponse({ ok: false, error: "Proton API header döndürmedi (id session'da bulunamadı veya API değişmiş)", stage: "api" });
        }
      } catch (e) {
        sendResponse({ ok: false, error: String(e.message || e).slice(0, 160), stage: "sw" });
      }
    })();
    return true;
  }

  if (msg.type === "MOVE_QUARANTINE") {
    // F-auto: oltalama bandı → uyarı beklemeden Spam/Çöp. Geri-al kaydı audit'te.
    (async () => {
      try {
        const dest = msg.dest === "trash" ? "trash" : "spam";
        const st = await chrome.storage.local.get(["quarantine_audit"]);
        const audit = st.quarantine_audit || [];
        let res, provider = "proton";
        if (msg.provider === "gmail") {
          provider = "gmail";
          res = await PGGmail.moveToSpam(msg.id);
          if (dest === "trash") res = await PGGmail.moveToTrash(msg.id);
        } else {
          // Proton: cookies → auth pairs → moveMessage
          let cookies = [];
          try { cookies = await chrome.cookies.getAll({ url: "https://mail.proton.me/api/mail/v4/messages" }); } catch { cookies = []; }
          if (!cookies.length) { try { cookies = await chrome.cookies.getAll({ domain: "proton.me" }); } catch { cookies = []; } }
          const pairs = PGProtonAPI.authPairsFromCookies(cookies);
          if (!pairs.length) throw new Error("Proton session bulunamadı");
          res = await PGProtonAPI.moveMessage(msg.id, pairs, dest);
        }
        if (!res || !res.ok) throw new Error((res && res.error) || "taşıma başarısız");
        audit.push({
          ts: Date.now(), id: msg.id, provider, dest, previous_labels: res.previous_labels || [],
          action: res.already ? "already_in_dest" : "moved", error: null,
        });
        await chrome.storage.local.set({ quarantine_audit: audit.slice(-200) });
        sendResponse({ ok: true, dest, previous_labels: res.previous_labels || [], already: !!res.already, provider });
      } catch (e) {
        sendResponse({ ok: false, error: String(e.message || e).slice(0, 160) });
      }
    })();
    return true;
  }

  if (msg.type === "AUDIT_DOM_MOVE") {
    // 3.5.12: Gmail/Outlook Web yerleşik Spam/Gereksiz düğmesiyle taşıma — cihazda audit kaydı.
    (async () => {
      try {
        const st = await chrome.storage.local.get(["quarantine_audit"]);
        const audit = Array.isArray(st.quarantine_audit) ? st.quarantine_audit : [];
        audit.push({ ts: Date.now(), id: null, provider: msg.provider || "dom", dest: "spam",
          subject: String(msg.subject || "").slice(0, 160), score: msg.score == null ? null : msg.score,
          band: "quarantine", model: "v4.1+mail_v6", action: "move_spam_dom",
          trigger: msg.action || "spam", error: null });
        await chrome.storage.local.set({ quarantine_audit: audit.slice(-200) });
        sendResponse({ ok: true });
      } catch (e) { sendResponse({ ok: false, error: String((e && e.message) || e).slice(0, 140) }); }
    })();
    return true;
  }

  if (msg.type === "UNDO_MOVE") {
    // F-auto geri al: Spam/Çöp'ten çıkarıp önceki label'lara iade
    (async () => {
      try {
        let res;
        if (msg.provider === "gmail") {
          res = await PGGmail.restoreLabels(msg.id, msg.previous_labels);
        } else {
          let cookies = [];
          try { cookies = await chrome.cookies.getAll({ url: "https://mail.proton.me/api/mail/v4/messages" }); } catch { cookies = []; }
          if (!cookies.length) { try { cookies = await chrome.cookies.getAll({ domain: "proton.me" }); } catch { cookies = []; } }
          const pairs = PGProtonAPI.authPairsFromCookies(cookies);
          if (!pairs.length) throw new Error("Proton session bulunamadı");
          res = await PGProtonAPI.restoreMessage(msg.id, pairs, msg.previous_labels);
        }
        if (!res || !res.ok) throw new Error((res && res.error) || "restore başarısız");
        const st = await chrome.storage.local.get(["quarantine_audit"]);
        const audit = st.quarantine_audit || [];
        audit.push({ ts: Date.now(), id: msg.id, action: "undo_move", error: null });
        await chrome.storage.local.set({ quarantine_audit: audit.slice(-200) });
        sendResponse({ ok: true });
      } catch (e) {
        sendResponse({ ok: false, error: String(e.message || e).slice(0, 160) });
      }
    })();
    return true;
  }

  if (msg.type === "WARMUP") {
    // F-perf: SW wake + model preload — content script inject anında çağrılır
    ensureLocal().then((st) => sendResponse({ ok: true, ready: st.ready, load_ms: st.loadMs }))
      .catch((e) => sendResponse({ ok: false, error: String(e).slice(0, 100) }));
    return true;
  }

  if (msg.type === "SCAN_INBOX") {
    scanInbox(msg).then((d) => sendResponse({ ok: true, ...d }))
      .catch((e) => sendResponse({ ok: false, error: String(e.message || e).slice(0, 160) }));
    return true;
  }

  if (msg.type === "QUARANTINE") {
    // Kullanıcı-initiated: tam karantina (etiket + INBOX çıkarma) — bilinçli tek tık.
    PGGmail.quarantineFull(msg.id, msg.label)
      .then((r) => sendResponse({ ok: true, ...r }))
      .catch((e) => sendResponse({ ok: false, error: String(e.message || e).slice(0, 160) }));
    return true;
  }

  if (msg.type === "QUARANTINE_LABEL") {
    // F-05: yumuşak (etiketle, gelen kutusunda bırak)
    PGGmail.quarantineLabel(msg.id, msg.label)
      .then((r) => sendResponse({ ok: true, ...r }))
      .catch((e) => sendResponse({ ok: false, error: String(e.message || e).slice(0, 160) }));
    return true;
  }

  if (msg.type === "PENDING_QUARANTINE") {
    chrome.storage.local.get(["quarantine_pending", "quarantine_audit"]).then((st) => {
      sendResponse({ ok: true, pending: st.quarantine_pending || [], audit: (st.quarantine_audit || []).slice(-20) });
    });
    return true;
  }

  if (msg.type === "APPROVE_HARD") {
    // F-05 ikinci aşama: onaylanınca gelen kutusundan çıkar + audit'e yaz
    (async () => {
      const st = await chrome.storage.local.get(["quarantine_pending", "quarantine_audit"]);
      const pending = st.quarantine_pending || [];
      const audit = st.quarantine_audit || [];
      const target = pending.find((p) => p.id === msg.id);
      try {
        await PGGmail.quarantineFull(msg.id, msg.label);
        const entry = { ts: Date.now(), id: msg.id, subject: target ? target.subject : "",
          score: target ? target.score : null, band: "quarantine",
          model: "v4.1+mail_v6", action: "inbox_removed", error: null };
        audit.push(entry);
        await chrome.storage.local.set({
          quarantine_audit: audit.slice(-200),
          quarantine_pending: pending.filter((p) => p.id !== msg.id),
        });
        sendResponse({ ok: true });
      } catch (e) {
        audit.push({ ts: Date.now(), id: msg.id, action: "hard_failed",
          error: String(e.message || e).slice(0, 140) });
        await chrome.storage.local.set({ quarantine_audit: audit.slice(-200) });
        sendResponse({ ok: false, error: String(e.message || e).slice(0, 160) });
      }
    })();
    return true;
  }

  if (msg.type === "UNDO_LABEL") {
    // F-05: geri al — etiketi kaldır (yanlış pozitif iadesi)
    (async () => {
      const st = await chrome.storage.local.get(["quarantine_pending", "quarantine_audit"]);
      const pending = st.quarantine_pending || [];
      const audit = st.quarantine_audit || [];
      try {
        await PGGmail.undoLabel(msg.id, msg.label);
        audit.push({ ts: Date.now(), id: msg.id, action: "undone", error: null });
        await chrome.storage.local.set({
          quarantine_audit: audit.slice(-200),
          quarantine_pending: pending.filter((p) => p.id !== msg.id),
        });
        sendResponse({ ok: true });
      } catch (e) {
        audit.push({ ts: Date.now(), id: msg.id, action: "undo_failed",
          error: String(e.message || e).slice(0, 140) });
        await chrome.storage.local.set({ quarantine_audit: audit.slice(-200) });
        sendResponse({ ok: false, error: String(e.message || e).slice(0, 160) });
      }
    })();
    return true;
  }

  if (msg.type === "OPEN_OPTIONS") {
    chrome.runtime.openOptionsPage();
    sendResponse({ ok: true });
    return false;
  }

  if (msg.type === "GET_SETTINGS") {
    settings().then((s) => sendResponse({ ok: true, settings: s }));
    return true;
  }

  if (msg.type === "SET_SETTINGS") {
    (async () => {
      const cur = await settings();
      const next = { ...cur, ...(msg.settings || {}) };
      await chrome.storage.local.set({ settings: next });
      await ensureAlarm();
      await ensurePageGuard();
      sendResponse({ ok: true, settings: next });
    })();
    return true;
  }

  return false;
});

// SW her açıldığında URL guard kaydını garantile
ensurePageGuard().catch(() => {});
