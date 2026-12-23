// lib/proton_api.js — Proton iç API köprüsü (BACKGROUND service worker'da çalışır).
// Proton API kimlik doğrulaması: AUTH-<uid> cookie + x-pm-uid header (UID cookie adından gelir).
// x-pm-appversion: web-mail@7.2.1 (API min-sürüm zorlar; 5003 gelirse patch sürümü otomatik artar).
// F-04 notu: background'da fetch → host_permissions (mail.proton.me) ile HttpOnly AUTH cookies
// otomatik eklenir; "Cookie" header'ı fetch spec'te forbidden olduğu için elle set edilmez.
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGProtonAPI = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  const HOST = "https://mail.proton.me";
  const BASE_APPVER = [7, 2, 1];            // bilinen-geçerli başlangıç sürümü
  const MAX_BUMP = 5;                        // 5003'te en fazla +5 patch dene
  const CACHE = new Map();                   // messageId -> {ts, headers}
  const TTL = 10 * 60 * 1000;
  let workingUid = null;                     // doğrulanmış UID (SW ömrü boyunca)

  function appver(bump) {
    return `web-mail@${BASE_APPVER[0]}.${BASE_APPVER[1]}.${BASE_APPVER[2] + (bump || 0)}`;
  }

  // chrome.cookies sonucundan AUTH-<uid> çiftlerini çıkar
  function authPairsFromCookies(cookies) {
    return (cookies || [])
      .filter((c) => c.name && c.name.startsWith("AUTH-"))
      .map((c) => ({ uid: c.name.slice(5), cookieName: c.name }));
  }

  async function apiGet(path, uid, bump) {
    const res = await fetch(HOST + path, {
      credentials: "include",                 // host_permissions: AUTH cookies otomatik eklenir
      headers: {
        "Accept": "application/json",
        "x-pm-uid": uid,
        "x-pm-appversion": appver(bump),
      },
    });
    let body = null;
    try { body = await res.json(); } catch { body = null; }
    return { status: res.status, body };
  }

  // F-auto: label/move mutasyonları (WebClients messages.ts ile birebir:
  // PUT /messages/label {LabelID, IDs} · PUT /messages/unlabel {LabelID, IDs})
  async function apiSend(method, path, uid, body, bump) {
    const res = await fetch(HOST + path, {
      method,
      credentials: "include",
      headers: {
        "Accept": "application/json",
        "Content-Type": "application/json",
        "x-pm-uid": uid,
        "x-pm-appversion": appver(bump || 0),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    let j = null;
    try { j = await res.json(); } catch { j = null; }
    return { status: res.status, body: j };
  }

  // ── F-auto: Oltalama bandı → Spam ("4") / Çöp ("3") taşıma + geri alma ──
  // Not: Proton server SPAM/TRASH etiketi eklerken INBOX'ı otomatik kaldırır (canlı doğrulandı).
  const PROTON_SPAM = "4";
  const PROTON_TRASH = "3";

  async function moveMessage(messageId, pairs, dest) {
    if (!messageId || !/^[A-Za-z0-9_=-]{8,}$/.test(messageId)) return { ok: false, error: "geçersiz id" };
    const destId = dest === "trash" ? PROTON_TRASH : PROTON_SPAM;
    const cacheKey = "move:" + messageId;
    const hit = CACHE.get(cacheKey);
    if (hit && Date.now() - hit.ts < TTL) return { ok: true, dest, previous_labels: hit.prev, cached: true };

    for (const p of (pairs || [])) {
      const uid = p.uid;
      for (let bump = 0; bump <= MAX_BUMP; bump++) {
        try {
          const dr = await apiGet(`/api/mail/v4/messages/${encodeURIComponent(messageId)}`, uid, bump);
          if (dr.status === 401 || dr.status === 403) break;                 // sıradaki UID
          if (dr.status === 400 && dr.body && dr.body.Code === 5003) continue;
          if (!(dr.status === 200 && dr.body && dr.body.Code === 1000)) break;
          workingUid = uid;
          const prev = (dr.body.Message || {}).LabelIDs || ["0"];
          if (prev.includes(destId)) return { ok: true, dest, previous_labels: prev, already: true };
          const r = await apiSend("PUT", "/api/mail/v4/messages/label", uid, { LabelID: destId, IDs: [messageId] }, bump);
          if (r.status === 200 && r.body && (r.body.Code === 1001 || r.body.Code === 1000)) {
            CACHE.set(cacheKey, { ts: Date.now(), prev });
            return { ok: true, dest, previous_labels: prev };
          }
          // 429 → bump; 400 → break
          if (r.status === 429) continue;
          break;
        } catch { break; }
      }
      if (workingUid) break;
    }
    return { ok: false, error: "Proton taşıma başarısız (session yok veya API değişmiş)" };
  }

  async function restoreMessage(messageId, pairs, previousLabels) {
    // SPAM ve TRASH etiketlerini kaldır + önceki mailbox label'larını geri koy
    for (const p of (pairs || [])) {
      const uid = p.uid;
      try {
        for (const bad of [PROTON_SPAM, PROTON_TRASH]) {
          await apiSend("PUT", "/api/mail/v4/messages/unlabel", uid, { LabelID: bad, IDs: [messageId] }, 0);
        }
        const keep = (previousLabels && previousLabels.length) ? previousLabels : ["0"];
        for (const L of keep) {
          if (L === PROTON_SPAM || L === PROTON_TRASH) continue;
          await apiSend("PUT", "/api/mail/v4/messages/label", uid, { LabelID: L, IDs: [messageId] }, 0);
        }
        return { ok: true, restored: keep };
      } catch { /* sıradaki UID */ }
    }
    return { ok: false, error: "restore başarısız" };
  }

  // Authentication-Results/Received-SPF/DKIM başlığı gerçekten var mı diye de bakar;
  // yoksa (internal mail) authAllNone YANLIŞ dönmeli — bunu headers.js'e iletiriz.
  // ─────────────── SW-session cache (SW sleep sonrası bile anında) ───────────────
  const PH_CACHE_KEY = "pg_ph_cache";
  async function phCacheGet(id) {
    try {
      const st = await chrome.storage.session.get([PH_CACHE_KEY]);
      const c = (st[PH_CACHE_KEY] || {})[id];
      if (c && Date.now() - c.ts < 10 * 60 * 1000) return c.headers;
    } catch { /* yok say */ }
    return null;
  }
  async function phCacheSet(id, headers) {
    try {
      const st = await chrome.storage.session.get([PH_CACHE_KEY]);
      const c = st[PH_CACHE_KEY] || {};
      c[id] = { ts: Date.now(), headers };
      await chrome.storage.session.set({ [PH_CACHE_KEY]: c });
    } catch { /* yok say */ }
  }

  async function rawHeaders(messageId, pairs, idType) {
    // workingUid varsa önce onu dene (rate-limit dostu); sonra diğerleri
    const ordered = workingUid
      ? [...pairs.filter((p) => p.uid === workingUid), ...pairs.filter((p) => p.uid !== workingUid)]
      : pairs;
    for (const p of ordered) {
      const uid = p.uid;
      for (let bump = 0; bump <= MAX_BUMP; bump++) {
        try {
          // idType="message" (DOM data-message-id) → doğrudan mesaj endpoint'i (1 çağrı);
          // "conversation" (URL) → önce mesaj dene, 2501'de conversation fallback (2 çağrı)
          let r = await apiGet(`/api/mail/v4/messages/${encodeURIComponent(messageId)}`, uid, bump);
          if (idType === "conversation" && r.status === 422 && r.body && r.body.Code === 2501) {
            r = await apiGet(`/api/mail/v4/conversations/${encodeURIComponent(messageId)}`, uid, bump);
            if (!(r.status === 200 && r.body && r.body.Code === 1000)) break;   // bu UID'de yok → sıradaki
            const msgs = r.body.Messages || [];
            if (!msgs.length) break;
            const mid = msgs[0].ID;
            r = await apiGet(`/api/mail/v4/messages/${encodeURIComponent(mid)}`, uid, bump);
            if (!(r.status === 200 && r.body && r.body.Code === 1000)) break;
          }
          if (r.status === 200 && r.body && r.body.Code === 1000) {
            workingUid = uid;
            const msg = r.body.Message || r.body;
            const raw = msg.Header || msg.MIMEHeaders || msg.Headers || "";
            if (raw && typeof raw === "string" && raw.length > 40) {
              CACHE.set(messageId, { ts: Date.now(), headers: raw });
              return { raw, uid, appver: appver(bump) };
            }
            return null;                       // 200 ama Header boşsa başka UID denemeye gerek yok
          }
          if (r.status === 400 && r.body && r.body.Code === 5002) break;   // sürüm biçimi hatalı → bump durdur
          if (r.status === 400 && r.body && r.body.Code === 5003) continue; // min sürüm altı → bump
          if (r.status === 401 || r.status === 403) break;                  // bu UID geçersiz → sıradaki
          if (r.status === 429) break;                                      // rate limit → çık
        } catch { break; }
      }
      if (workingUid) break;
    }
    return null;
  }

  // RFC822 header bloğu → object (folded lines dahil) — eml.js splitHeaders mantığıyla aynı
  function parseRawHeaders(raw) {
    const text = String(raw || "").replace(/\r\n/g, "\n");
    const idx = text.indexOf("\n\n");
    const head = idx === -1 ? text : text.slice(0, idx);
    const unfolded = head.replace(/\n[ \t]+/g, " ");
    const headers = {};
    for (const line of unfolded.split("\n")) {
      const i = line.indexOf(":");
      if (i === -1) continue;
      const k = line.slice(0, i).trim().toLowerCase();
      const v = line.slice(i + 1).trim();
      if (!k) continue;
      if (headers[k]) headers[k] += " " + v; else headers[k] = v;
    }
    return headers;
  }

  async function fetchHeaders(messageId, pairs, idType) {
    // Proton message ID'leri base64 padding içerebilir (==) → = de kabul et
    if (!messageId || typeof messageId !== "string" || !/^[A-Za-z0-9_=-]{8,}$/.test(messageId)) return null;
    const hit = CACHE.get(messageId);
    if (hit && Date.now() - hit.ts < TTL) return parseRawHeaders(hit.headers);
    const swHit = await phCacheGet(messageId);       // SW sleep sonrası bile sıcak
    if (swHit) { CACHE.set(messageId, { ts: Date.now(), headers: null }); return swHit; }
    const list = pairs && pairs.length ? pairs : [];
    if (!list.length) return null;
    const found = await rawHeaders(messageId, list, idType || "conversation");
    if (!found) return null;
    const parsed = parseRawHeaders(found.raw);
    await phCacheSet(messageId, parsed);
    return parsed;
  }
  return { fetchHeaders, authPairsFromCookies, parseRawHeaders, appver, moveMessage, restoreMessage,
    _cacheSize: () => CACHE.size, _workingUid: () => workingUid };
});
