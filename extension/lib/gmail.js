// lib/gmail.js — Gmail API istemcisi (oturum zorunlu) + demo verisi
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGGmail = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  const BASE = "https://gmail.googleapis.com/gmail/v1";
  const LABEL = "OltaAvcısı/Karantina";

  function b64url(s) {
    const utf8 = unescape(encodeURIComponent(s));
    return btoa(utf8).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function mode() {
    const st = await root.PGAuth.status();
    return st.loggedIn ? st.mode : null;
  }

  async function api(path, opts) {
    const t = await root.PGAuth.token(false);
    if (t === "demo-token") throw new Error("demo_mode");
    const doFetch = async (tok) => {
      const controller = new AbortController();
      let timer;
      const timeout = new Promise((_, reject) => {
        timer = setTimeout(() => { controller.abort(); reject(new Error("gmail_timeout")); }, 20000);
      });
      try {
        return await Promise.race([(async () => {
          const res = await fetch(BASE + path, {
            ...(opts || {}), signal: controller.signal, redirect: "error",
            headers: { "Content-Type": "application/json", ...(opts && opts.headers), Authorization: "Bearer " + tok },
          });
          // Bound encoded JSON as well as decoded MIME. Never follow a remote redirect.
          const cap = 48 * 1024 * 1024;
          if (Number(res.headers && res.headers.get("content-length")) > cap) {
            controller.abort();
            throw new Error("gmail_response_too_large");
          }
          let text;
          if (res.body && res.body.getReader) {
            const reader = res.body.getReader(), chunks = [];
            let size = 0;
            try {
              while (true) {
                const next = await reader.read();
                if (next.done) break;
                size += next.value.length;
                if (size > cap) throw new Error("gmail_response_too_large");
                chunks.push(next.value);
              }
            } catch (e) { controller.abort(); await reader.cancel().catch(() => {}); throw e; }
            const bytes = new Uint8Array(size);
            let offset = 0;
            for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
            text = new TextDecoder().decode(bytes);
          } else {
            text = await res.text();
            if (text.length > cap) throw new Error("gmail_response_too_large");
          }
          return { res, text };
        })(), timeout]);
      } finally { clearTimeout(timer); }
    };
    let result = await doFetch(t);
    if (result.res.status === 401) {
      await root.PGAuth.cacheTokenRemoved(t);
      result = await doFetch(await root.PGAuth.token(false));
    }
    const { res, text } = result;
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch { data = { raw: text }; }
    if (!res.ok) throw new Error((data && data.error && data.error.message) || ("HTTP " + res.status));
    return data;
  }

  // ───────────── demo verisi ─────────────
  function demoMessages() {
    const mk = (id, from, subject, body, labels) => ({
      id, threadId: "t-" + id, labelIds: labels, snippet: body.slice(0, 80),
      payload: {
        mimeType: "text/plain",
        headers: [{ name: "From", value: from }, { name: "Subject", value: subject },
          { name: "Date", value: new Date().toUTCString() }],
        body: { data: b64url(body) },
      },
    });
    return [
      mk("demo-1", "Garanti Guvenlik <guvenlik@garanti-dogrulama.xyz>",
        "Hesabiniz askiya alindi - hemen dogrulayin",
        "Hesabiniz 24 saat icinde kapatilacak. Giris: https://garanti-dogrulama.xyz/giris", ["INBOX", "UNREAD"]),
      mk("demo-2", "Trendyol <siparis@trendyol.com>", "Siparisiniz yola cikti",
        "Siparisiniz kargoda. Takip: https://www.trendyol.com/siparislerim", ["INBOX", "UNREAD"]),
      mk("demo-3", "Muhasebe <muhasebe@ornekfirma.com>", "IBAN degisikligi - acil",
        "Yeni IBAN bilgimiz asagidadir, bugun guncelleyin. TR00 0000 0000 0000 0000 0000 00", ["INBOX"]),
    ];
  }

  const MiB = 1024 * 1024;
  function limitsOf(opts) {
    const bounded = (n, fallback) => Number.isFinite(n) && n >= 0 ? Math.min(Math.floor(n), fallback) : fallback;
    return {
      maxAttachments: bounded(opts && opts.maxAttachments, 30),
      maxAttachmentBytes: bounded(opts && opts.maxAttachmentBytes, 16 * MiB),
      totalBytes: bounded(opts && opts.totalBytes, 32 * MiB),
      maxBodyBytes: 4 * MiB, maxDepth: 16, maxParts: 1000,
    };
  }

  function decodeBinary(data, maxBytes) {
    if (typeof data !== "string") throw new Error("missing_data");
    if (data.length > Math.ceil(maxBytes / 3) * 4 + 4) throw new Error("size_limit");
    const clean = data.replace(/-/g, "+").replace(/_/g, "/");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1 ||
        (clean.includes("=") && clean.length % 4 !== 0)) throw new Error("invalid_base64");
    let bin;
    try { bin = atob(clean); } catch { throw new Error("invalid_base64"); }
    if (btoa(bin).replace(/=+$/, "") !== clean.replace(/=+$/, "")) throw new Error("invalid_base64");
    if (bin.length > maxBytes) throw new Error("size_limit");
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return { bytes, data: btoa(bin), size: bytes.length };
  }

  function headersOf(part) {
    const out = {};
    for (const h of part.headers || []) {
      const key = String(h.name || "").toLowerCase();
      out[key] = out[key] ? out[key] + "\n" + (h.value || "") : h.value || "";
    }
    return out;
  }

  function entities(text) {
    return String(text).replace(/&(?:amp|quot|apos|lt|gt|nbsp|#\d+|#x[0-9a-f]+);/gi, (s) => {
      const key = s.slice(1, -1).toLowerCase();
      if (key[0] !== "#") return ({ amp: "&", quot: '"', apos: "'", lt: "<", gt: ">", nbsp: " " })[key];
      const n = key[1] === "x" ? parseInt(key.slice(2), 16) : Number(key.slice(1));
      return n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : "\ufffd";
    });
  }

  function collect(msg, opts) {
    const state = { limits: limitsOf(opts), attachments: [], bodies: [], errors: [], bodyErrors: [], count: 0, used: 0, bodyUsed: 0 };
    function visit(part, depth) {
      if (++state.count > state.limits.maxParts || depth > state.limits.maxDepth) {
        state.errors.push({ code: depth > state.limits.maxDepth ? "mime_depth_limit" : "mime_part_limit", partId: part.partId || "" });
        return;
      }
      const h = headersOf(part), body = part.body || {};
      const mime = String(part.mimeType || h["content-type"] || "text/plain").split(";")[0].trim().toLowerCase();
      const disposition = String(h["content-disposition"] || "");
      const filename = part.filename || ((disposition.match(/(?:^|;)\s*filename\s*=\s*(?:"([^"]*)"|([^;]+))/i) || []).slice(1).find(Boolean)) ||
        ((String(h["content-type"] || "").match(/;\s*name\s*=\s*(?:"([^"]*)"|([^;]+))/i) || []).slice(1).find(Boolean)) || "";
      const isAttachment = !!filename || /^attachment\b/i.test(disposition) ||
        (!mime.startsWith("multipart/") && mime !== "text/plain" && mime !== "text/html");
      if (isAttachment) {
        const item = { filename: filename || "(adsiz)", mime, size: Number(body.size) || 0,
          attachmentId: body.attachmentId || "", partId: part.partId || "", inline: /^inline\b/i.test(disposition) || !!h["content-id"],
          content_id: String(h["content-id"] || "").replace(/^<|>$/g, ""), disposition, status: "pending" };
        state.attachments.push(item);
        const index = state.attachments.length - 1;
        const fail = (code, detail) => {
          item.status = code; item.error = code;
          const error = { index, filename: item.filename, attachmentId: item.attachmentId, code };
          if (detail) error.detail = item.error_detail = String(detail).slice(0, 200);
          state.errors.push(error);
        };
        item._fail = fail;
        if (index >= state.limits.maxAttachments) fail("count_limit");
        else if (item.size > state.limits.maxAttachmentBytes) fail("size_limit");
        else if (Object.prototype.hasOwnProperty.call(body, "data")) accept(item, body.data);
        else if (!item.attachmentId) fail("missing_data");
        return; // Attachment filenames and text attachments are never body text.
      }
      if (mime.startsWith("multipart/")) {
        for (const child of part.parts || []) {
          if (state.count >= state.limits.maxParts) { state.errors.push({ code: "mime_part_limit" }); break; }
          visit(child, depth + 1);
        }
      } else if (mime === "text/plain" || mime === "text/html") {
        const entry = { mime, h, body, partId: part.partId || "" };
        state.bodies.push(entry);
        if (Object.prototype.hasOwnProperty.call(body, "data")) acceptBody(entry, body.data);
        else if (body.attachmentId) state.bodyErrors.push({ code: "not_downloaded", partId: entry.partId, pending: true });
        else if (Number(body.size) > 0) state.bodyErrors.push({ code: "missing_body_data", partId: entry.partId });
      }
    }
    function accept(item, data) {
      try {
        const decoded = decodeBinary(data, Math.min(state.limits.maxAttachmentBytes, state.limits.totalBytes - state.used));
        state.used += decoded.size;
        Object.assign(item, { data: decoded.data, size: decoded.size, status: "complete" });
      } catch (e) { item._fail(e.message); }
    }
    function acceptBody(entry, data) {
      try {
        const decoded = decodeBinary(data, state.limits.maxBodyBytes - state.bodyUsed);
        state.bodyUsed += decoded.size;
        const charset = (String(entry.h["content-type"] || "").match(/charset\s*=\s*["']?([^;\s"']+)/i) || [])[1] || "utf-8";
        try { entry.text = new TextDecoder(charset).decode(decoded.bytes); }
        catch { entry.text = new TextDecoder().decode(decoded.bytes); }
      } catch (e) { state.bodyErrors.push({ code: e.message, partId: entry.partId }); }
    }
    state.accept = accept;
    state.acceptBody = acceptBody;
    visit(msg.payload || {}, 0);
    return state;
  }

  function mailOf(msg, state) {
    const h = headersOf(msg.payload || {});
    const headerList = ((msg.payload || {}).headers || []).map((h) => ({ ...h }));
    const plain = state.bodies.filter((p) => p.mime === "text/plain").map((p) => p.text || "").join("\n");
    const html = state.bodies.filter((p) => p.mime === "text/html").map((p) => p.text || "").join("\n");
    const parsedBody = plain.trim() || entities(html.replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ").trim();
    // Retain the legacy snippet fallback only when it cannot hide an attachment or parse failure.
    const body = parsedBody || (!state.attachments.length && !state.errors.length && !state.bodyErrors.length
      ? String(msg.snippet || "").slice(0, state.limits.maxBodyBytes) : "");
    const links = new Set();
    const push = (u) => { u = entities(u).replace(/[.,;:!?]+$/, ""); if (/^https?:\/\//i.test(u) && links.size < 40) links.add(u); };
    for (const match of html.matchAll(/\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi)) push(match[1] || match[2] || match[3] || "");
    for (const u of (body.match(/https?:\/\/[^\s<>")\]]+/gi) || [])) push(u);
    const errors = state.errors.slice();
    const attachments = state.attachments.map((item, index) => {
      const { _fail, ...out } = item;
      if (out.status === "pending") errors.push({ index, filename: out.filename, attachmentId: out.attachmentId, code: "not_downloaded" });
      return out;
    });
    return {
      id: msg.id, thread_id: msg.threadId,
      subject: h.subject || "", from: h.from || "", date: h.date || "",
      body, links: Array.from(links), headers: h, raw_headers: headerList, header_list: headerList,
      source: "gmail-api", provenance: "gmail-api",
      header_provenance: { source: "gmail-api", authentication_validated: false },
      attachments, attachment_input_status: errors.length ? "partial" : "complete", attachment_input_errors: errors,
      body_input_status: state.bodyErrors.length || state.errors.some((e) => /^mime_/.test(e.code)) || state.bodies.some((p) => p.body.attachmentId && p.text === undefined) ? "partial" : "complete",
      body_input_errors: [...state.bodyErrors, ...state.errors.filter((e) => /^mime_/.test(e.code))], label_ids: msg.labelIds || [], snippet: msg.snippet || "",
    };
  }

  // Synchronous compatibility entrypoint: remote attachment metadata remains pending/partial.
  function toMail(msg, opts) { return mailOf(msg, collect(msg, opts)); }

  // Read-only enrichment. Limits may be lowered, never raised above 30 / 16 MiB / 32 MiB.
  // Binary `data` is regular base64; failed/skipped items retain metadata but have no `data`.
  async function prepareMail(msg, opts) {
    const state = collect(msg, opts);
    const download = (attachmentId) => api("/users/me/messages/" + encodeURIComponent(msg.id) + "/attachments/" + encodeURIComponent(attachmentId));
    for (const item of state.attachments) {
      if (item.status !== "pending") continue;
      if (item.size > state.limits.totalBytes - state.used) { item._fail("total_size_limit"); continue; }
      try {
        const result = await download(item.attachmentId);
        if (result && Number(result.size) > Math.min(state.limits.maxAttachmentBytes, state.limits.totalBytes - state.used)) item._fail("size_limit");
        else state.accept(item, result && result.data);
      } catch (e) { item._fail("download_failed", e.message || e); }
    }
    for (const entry of state.bodies) {
      if (!entry.body.attachmentId || Object.prototype.hasOwnProperty.call(entry.body, "data")) continue;
      state.bodyErrors = state.bodyErrors.filter((e) => !(e.pending && e.partId === entry.partId));
      if (Number(entry.body.size) > state.limits.maxBodyBytes - state.bodyUsed) {
        state.bodyErrors.push({ code: "body_size_limit", partId: entry.partId }); continue;
      }
      try { const result = await download(entry.body.attachmentId); state.acceptBody(entry, result && result.data); }
      catch (e) { state.bodyErrors.push({ code: "body_download_failed", partId: entry.partId, detail: String(e.message || e).slice(0, 200) }); }
    }
    return mailOf(msg, state);
  }

  // ───────────── genel API ─────────────
  async function profile() {
    if ((await mode()) === "demo") return { emailAddress: "demo@oltaavcisi.local" };
    return api("/users/me/profile");
  }

  async function list(q, maxResults) {
    if ((await mode()) === "demo") {
      const msgs = demoMessages();
      return { messages: msgs.map((m) => ({ id: m.id, threadId: m.threadId })) };
    }
    const params = new URLSearchParams({ maxResults: String(Math.min(50, maxResults || 10)) });
    if (q) params.set("q", q);
    return api("/users/me/messages?" + params.toString());
  }

  async function get(id) {
    if ((await mode()) === "demo") {
      const m = demoMessages().find((x) => x.id === id);
      if (!m) throw new Error("demo mesaj yok");
      return m;
    }
    return api("/users/me/messages/" + encodeURIComponent(id) + "?format=full");
  }

  async function labels() {
    if ((await mode()) === "demo") return { labels: [{ id: "Label_demo", name: LABEL }] };
    return api("/users/me/labels");
  }

  async function ensureLabel(name) {
    const wanted = name || LABEL;
    if ((await mode()) === "demo") return "Label_demo";
    const cur = await labels();
    const hit = (cur.labels || []).find((l) => l.name === wanted);
    if (hit) return hit.id;
    if (wanted.includes("/")) {
      const parent = wanted.split("/")[0];
      if (!(cur.labels || []).some((l) => l.name === parent)) {
        await api("/users/me/labels", { method: "POST", body: JSON.stringify({ name: parent, labelListVisibility: "labelShow", messageListVisibility: "show" }) });
      }
    }
    const created = await api("/users/me/labels", {
      method: "POST",
      body: JSON.stringify({ name: wanted, labelListVisibility: "labelShow", messageListVisibility: "show" }),
    });
    return created.id;
  }

  async function modify(id, addIds, removeIds) {
    if ((await mode()) === "demo") return { id, labelIds: addIds || [] };
    return api("/users/me/messages/" + encodeURIComponent(id) + "/modify", {
      method: "POST",
      body: JSON.stringify({ addLabelIds: addIds || [], removeLabelIds: removeIds || [] }),
    });
  }

  async function quarantineFull(id, label) {
    // İki aşamanın ikincisi: kullanıcının açık onayıyla INBOX/UNREAD kaldır
    const lid = await ensureLabel(label || LABEL);
    await modify(id, [lid], ["INBOX", "UNREAD"]);
    return { ok: true, label: label || LABEL, label_id: lid, removed_from_inbox: true };
  }

  // ── Auto-move (F-auto): oltalama bandı → doğrudan Spam / Çöp (kullanıcı isteği) ──
  async function prevLabelsOf(id) {
    if ((await mode()) === "demo") return ["INBOX"];
    try { const m = await get(id); return m.labelIds || ["INBOX"]; } catch { return ["INBOX"]; }
  }

  async function moveToSpam(id) {
    const prev = await prevLabelsOf(id);
    await modify(id, ["SPAM"], ["INBOX", "UNREAD"]);
    return { ok: true, dest: "spam", previous_labels: prev };
  }

  async function moveToTrash(id) {
    const prev = await prevLabelsOf(id);
    await modify(id, ["TRASH"], ["INBOX", "UNREAD"]);
    return { ok: true, dest: "trash", previous_labels: prev };
  }

  async function restoreLabels(id, prev) {
    // SPAM/TRASH/etiketimizi kaldır + önceki mailbox label'larını geri koy
    const remove = ["SPAM", "TRASH", LABEL];
    const keepPrev = (prev || ["INBOX"]).filter((l) => !remove.includes(l) || l === "INBOX");
    await modify(id, keepPrev.length ? keepPrev : ["INBOX"], remove);
    return { ok: true, restored: keepPrev };
  }

  async function quarantineLabel(id, label) {
    // F-05 yumuşak karantina: SADECE etiket ekle; INBOX/UNREAD'e dokunma
    const lid = await ensureLabel(label || LABEL);
    await modify(id, [lid], []);
    return { ok: true, label: label || LABEL, label_id: lid, soft: true };
  }

  async function undoLabel(id, label) {
    // Yanlış pozitif iadesi: etiketi kaldır
    const lid = await ensureLabel(label || LABEL);
    await modify(id, [], [lid]);
    return { ok: true, undone: true };
  }

  async function quarantine(id, label) {
    // Geriye dönük uyumluluk: tam karantina
    return quarantineFull(id, label);
  }

  return { profile, list, get, labels, ensureLabel, modify, quarantine, quarantineLabel,
    quarantineFull, undoLabel, moveToSpam, moveToTrash, restoreLabels, prevLabelsOf,
    toMail, prepareMail, demoMessages, LABEL };
});
