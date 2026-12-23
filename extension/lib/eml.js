// lib/eml.js — .eml (RFC822) ayrıştırıcı: iç içe multipart, QP/base64, domainler, linkler
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGEML = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";

  const MiB = 1024 * 1024;
  function bytesToStr(bytes, charset) {
    try { return new TextDecoder(charset || "utf-8").decode(new Uint8Array(bytes)); }
    catch { return new TextDecoder("utf-8").decode(new Uint8Array(bytes)); }
  }

  function decodeBody(body, encoding, charset, limit) {
    const enc = String(encoding || "").trim().toLowerCase();
    if (enc === "base64" || enc === "quoted-printable") return bytesToStr(decodeBytes(body, encoding, limit), charset);
    if (enc && !["7bit", "8bit", "binary"].includes(enc)) throw new Error("unsupported_transfer_encoding");
    if (new TextEncoder().encode(body).length > limit) throw new Error("body_size_limit");
    return body;
  }

  function decodeBytes(body, encoding, limit = 16 * MiB) {
    const enc = String(encoding || "").trim().toLowerCase();
    if (enc === "base64") {
      const clean = String(body || "").replace(/[\t\r\n ]+/g, "");
      if (clean.length > Math.ceil(limit / 3) * 4 + 4) throw new Error("size_limit");
      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1 ||
          (clean.includes("=") && clean.length % 4 !== 0)) throw new Error("invalid_base64");
      let bin;
      try { bin = atob(clean); } catch { throw new Error("invalid_base64"); }
      if (btoa(bin).replace(/=+$/, "") !== clean.replace(/=+$/, "")) throw new Error("invalid_base64");
      if (bin.length > limit) throw new Error("size_limit");
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    }
    if (enc === "quoted-printable") {
      const cleaned = String(body || "").replace(/=\r?\n/g, "");
      const out = [];
      for (let i = 0; i < cleaned.length; i++) {
        if (cleaned[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(cleaned.substr(i + 1, 2))) {
          out.push(parseInt(cleaned.substr(i + 1, 2), 16)); i += 2;
        } else out.push(cleaned.charCodeAt(i) & 0xff);
        if (out.length > limit) throw new Error("size_limit");
      }
      return new Uint8Array(out);
    }
    if (enc && !["7bit", "8bit", "binary"].includes(enc)) throw new Error("unsupported_transfer_encoding");
    if (body.length > limit) throw new Error("size_limit");
    const bytes = new Uint8Array(String(body || "").length);
    for (let i = 0; i < bytes.length; i++) bytes[i] = body.charCodeAt(i) & 0xff;
    return bytes;
  }

  function toBase64(bytes) {
    const chunks = [];
    for (let i = 0; i < bytes.length; i += 0x8000) chunks.push(String.fromCharCode(...bytes.subarray(i, i + 0x8000)));
    return btoa(chunks.join(""));
  }

  function decodeWords(value) {
    return String(value || "").replace(/(\?=)[ \t\r\n]+(?==\?)/g, "$1")
      .replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi, (word, charset, enc, data) => {
        try {
          const bytes = enc.toLowerCase() === "b" ? decodeBytes(data, "base64") : decodeBytes(data.replace(/_/g, " "), "quoted-printable");
          return bytesToStr(bytes, charset);
        } catch { return word; }
      });
  }

  function parameter(value, name) {
    const params = {};
    const re = /;\s*([^=;\s]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^;\r\n]*))/g;
    for (const m of String(value || "").matchAll(re)) params[m[1].toLowerCase()] = m[2] !== undefined ? m[2].replace(/\\(.)/g, "$1") : m[3].trim();
    const extended = (text) => {
      const m = text.match(/^([^']*)'[^']*'([\s\S]*)$/);
      const charset = m ? m[1] : "utf-8", encoded = m ? m[2] : text;
      const bytes = [];
      for (let i = 0; i < encoded.length; i++) {
        if (encoded[i] === "%" && /^[a-f0-9]{2}$/i.test(encoded.slice(i + 1, i + 3))) { bytes.push(parseInt(encoded.slice(i + 1, i + 3), 16)); i += 2; }
        else bytes.push(encoded.charCodeAt(i) & 255);
      }
      return bytesToStr(bytes, charset);
    };
    if (params[name + "*"] !== undefined) return extended(params[name + "*"]);
    if (params[name + "*0*"] !== undefined || params[name + "*0"] !== undefined) {
      let joined = "", encoded = false;
      for (let i = 0; i < 100; i++) {
        if (params[name + "*" + i + "*"] !== undefined) { joined += params[name + "*" + i + "*"]; encoded = true; }
        else if (params[name + "*" + i] !== undefined) joined += params[name + "*" + i];
        else break;
      }
      return encoded ? extended(joined) : decodeWords(joined);
    }
    return decodeWords(params[name] || "");
  }

  function filenameOf(headers) {
    return parameter(headers["content-disposition"], "filename") || parameter(headers["content-type"], "name");
  }

  function mediaType(headers) {
    return String(headers["content-type"] || "").split(";")[0].trim().toLowerCase();
  }

  function stripHtml(html) {
    return String(html || "")
      .replace(/<(script|style)[\s\S]*?<\/\1>/gi, " ")
      .replace(/<br\s*\/?>|<\/p>|<\/div>/gi, "\n")
      .replace(/<[^>]+>/g, " ")
      .replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'")
      .replace(/[ \t]+/g, " ").trim();
  }

  function splitHeaders(raw) {
    const text = String(raw || "");
    const separator = /\r?\n\r?\n/.exec(text);
    const head = separator ? text.slice(0, separator.index) : text;
    const body = separator ? text.slice(separator.index + separator[0].length) : "";
    const headers = {};
    const rawHeaders = [];
    for (const line of head.split(/\r?\n/)) {
      if (/^[ \t]/.test(line) && rawHeaders.length) {
        const last = rawHeaders[rawHeaders.length - 1];
        last.raw += "\n" + line;
        last.value += " " + line.trim();
        continue;
      }
      const i = line.indexOf(":");
      if (i <= 0) continue;
      rawHeaders.push({ name: line.slice(0, i).trim(), value: line.slice(i + 1).trim(), raw: line });
    }
    for (const h of rawHeaders) {
      const key = h.name.toLowerCase();
      // A newline keeps duplicated fields distinct in the compatibility map.
      headers[key] = headers[key] ? headers[key] + "\n" + h.value : h.value;
    }
    return { headers, body, rawHeaders, rawHeaderBlock: head };
  }

  function splitBoundary(body, boundary, maxParts, state) {
    const esc = String(boundary).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = new RegExp("^--" + esc + "(--)?[ \\t]*(?:\\r?\\n|$)", "gm");
    const chunks = [];
    let start = -1;
    for (const m of String(body).matchAll(re)) {
      if (start >= 0) {
        if (chunks.length >= maxParts) { state.errors.push({ code: "mime_part_limit" }); return chunks; }
        chunks.push(body.slice(start, m.index).replace(/\r?\n$/, ""));
      }
      if (m[1]) { start = -1; break; }
      start = m.index + m[0].length;
    }
    if (start >= 0) {
      if (chunks.length < maxParts) chunks.push(body.slice(start));
      else state.errors.push({ code: "mime_part_limit" });
    }
    return chunks;
  }

  function parsePart(headers, body, state, depth = 0) {
    const empty = { plain: "", html: "", attachments: [] };
    if (++state.count > 1000 || depth > 16) {
      state.errors.push({ code: depth > 16 ? "mime_depth_limit" : "mime_part_limit" });
      return empty;
    }
    const ct = String(headers["content-type"] || "text/plain");
    const fname = filenameOf(headers);
    const disp = String(headers["content-disposition"] || "");
    const mime = mediaType(headers) || "text/plain";
    const isAttachment = !!fname || /^attachment\b/i.test(disp) || (!mime.startsWith("multipart/") && mime !== "text/plain" && mime !== "text/html");
    if (isAttachment) {
      const item = { filename: fname || "(adsiz)", mime, size: null,
        inline: /^inline\b/i.test(disp) || !!headers["content-id"], content_id: String(headers["content-id"] || "").replace(/^<|>$/g, ""),
        disposition: disp, status: "pending" };
      const index = state.attachmentCount++;
      try {
        if (index >= state.maxAttachments) throw new Error("count_limit");
        const bytes = decodeBytes(body, headers["content-transfer-encoding"], Math.min(state.maxAttachmentBytes, state.totalBytes - state.used));
        state.used += bytes.length;
        Object.assign(item, { size: bytes.length, data: toBase64(bytes), status: "complete" });
      } catch (e) {
        item.status = e.message; item.error = e.message;
        state.errors.push({ index, filename: item.filename, code: e.message });
      }
      return { ...empty, attachments: [item] };
    }
    const boundary = parameter(ct, "boundary");
    if (mime.startsWith("multipart/")) {
      if (!boundary) { state.errors.push({ code: "missing_boundary" }); return empty; }
      const out = { plain: "", html: "", attachments: [] };
      const chunks = splitBoundary(body, boundary, Math.max(0, 1000 - state.count), state);
      if (!chunks.length) state.errors.push({ code: "missing_boundary_parts" });
      for (const part of chunks) {
        if (state.count >= 1000) { state.errors.push({ code: "mime_part_limit" }); break; }
        const { headers: ph, body: pb } = splitHeaders(part);
        const r = parsePart(ph, pb, state, depth + 1);
        out.plain += (out.plain ? "\n" : "") + r.plain;
        out.html += (out.html ? "\n" : "") + r.html;
        out.attachments.push(...(r.attachments || []));
      }
      return out;
    }
    try {
      const decoded = decodeBody(body, headers["content-transfer-encoding"], parameter(ct, "charset"), 4 * MiB - state.bodyUsed);
      const decodedSize = new TextEncoder().encode(decoded).length;
      if (decodedSize > 4 * MiB - state.bodyUsed) throw new Error("body_size_limit");
      state.bodyUsed += decodedSize;
      return { ...empty, plain: mime === "text/plain" ? decoded : "", html: mime === "text/html" ? decoded : "" };
    } catch (e) { state.bodyErrors.push({ code: e.message }); return empty; }
  }

  function domainsOfEmail(s) {
    const m = String(s || "").match(/@([A-Za-z0-9._-]+\.[A-Za-z]{2,})/);
    return m ? m[1].toLowerCase() : "";
  }

  function dkimDomains(headers) {
    const out = new Set();
    for (const m of String(headers["dkim-signature"] || "").matchAll(/\bd=([A-Za-z0-9._-]+\.[A-Za-z]{2,})/g)) out.add(m[1].toLowerCase());
    for (const m of String(headers["authentication-results"] || "").matchAll(/header\.i=@([A-Za-z0-9._-]+\.[A-Za-z]{2,})/g)) out.add(m[1].toLowerCase());
    return Array.from(out);
  }

  function authFlags(headers) {
    const auth = String(headers["authentication-results"] || "").toLowerCase();
    return {
      spf: /\bspf=pass\b/.test(auth),
      dkim: /\bdkim=pass\b/.test(auth),
      dmarc: /\bdmarc=pass\b/.test(auth),
      arc: /arc-(seal|message-signature)=pass|\barc=pass\b/.test(auth),
    };
  }

  function linksOf(text, html) {
    const out = [], seen = new Set();
    const push = (u) => {
      u = String(u || "").replace(/&amp;/gi, "&").replace(/&#(x[0-9a-f]+|\d+);/gi, (_, n) => {
        const code = n[0].toLowerCase() === "x" ? parseInt(n.slice(1), 16) : Number(n);
        return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "\ufffd";
      }).replace(/[.,;:!?]+$/, "");
      if (!/^https?:\/\//i.test(u) || seen.has(u) || out.length >= 60) return;
      seen.add(u); out.push(u);
    };
    for (const m of String(html || "").matchAll(/\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi)) push(m[1] || m[2] || m[3]);
    for (const m of String(text || "").matchAll(/https?:\/\/[^\s<>")\]]+/gi)) push(m[0]);
    return out.slice(0, 60);
  }

  function parse(raw, opts) {
    const { headers, body, rawHeaders, rawHeaderBlock } = splitHeaders(raw);
    const bounded = (n, fallback) => Number.isFinite(n) && n >= 0 ? Math.min(Math.floor(n), fallback) : fallback;
    const state = { count: 0, attachmentCount: 0, used: 0, bodyUsed: 0, errors: [], bodyErrors: [],
      maxAttachments: bounded(opts && opts.maxAttachments, 30),
      maxAttachmentBytes: bounded(opts && opts.maxAttachmentBytes, 16 * MiB), totalBytes: bounded(opts && opts.totalBytes, 32 * MiB) };
    const parts = parsePart(headers, body, state);
    const plainText = parts.plain.trim();
    const htmlText = stripHtml(parts.html);
    const textBody = plainText || htmlText;
    const from = decodeWords(headers["from"] || "");
    const returnPath = (headers["return-path"] || "").replace(/[<>]/g, "");
    const replyTo = decodeWords(headers["reply-to"] || "");
    const messageId = (headers["message-id"] || "").replace(/[<>]/g, "");
    const links = linksOf(textBody, parts.html);

    return {
      subject: decodeWords(headers["subject"] || ""),
      from,
      reply_to: replyTo,
      return_path: returnPath,
      message_id: messageId,
      date: headers["date"] || "",
      // Imported Authentication-Results are sender-controlled claims, not validation.
      auth: { spf: false, dkim: false, dmarc: false, arc: false, validated: false, source: "eml_import" },
      auth_claims: authFlags(headers),
      headers, raw_headers: rawHeaders, raw_header_block: rawHeaderBlock, header_list: rawHeaders,
      source: "eml", provenance: "eml-import",
      header_provenance: { source: "eml", authentication_validated: false },
      body: textBody,
      body_plain: plainText,
      body_html: htmlText,
      links,
      attachments: parts.attachments || [],
      attachment_input_status: state.errors.length ? "partial" : "complete", attachment_input_errors: state.errors,
      body_input_status: state.bodyErrors.length || state.errors.some((e) => /^(mime_|missing_boundary)/.test(e.code)) ? "partial" : "complete",
      body_input_errors: [...state.bodyErrors, ...state.errors.filter((e) => /^(mime_|missing_boundary)/.test(e.code))],
      domains: {
        from: domainsOfEmail(from),
        return_path: domainsOfEmail(returnPath),
        reply_to: domainsOfEmail(replyTo),
        dkim: dkimDomains(headers),
        message_id: messageId.includes("@") ? messageId.split("@").pop().toLowerCase() : "",
        links: Array.from(new Set(links.map((u) => {
          try { return new URL(u).hostname.toLowerCase(); } catch { return ""; }
        }).filter(Boolean))),
      },
    };
  }

  return { parse, _splitHeaders: splitHeaders, _stripHtml: stripHtml };
});
