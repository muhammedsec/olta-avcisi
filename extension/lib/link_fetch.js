// link_fetch.js — manual URL fetch + bounded static analysis (no execution, no render).
// Extension host permissions are required. Only the user-initiated URL is contacted.
(function (root) {
  "use strict";
  const MAX_BYTES = 20 * 1024 * 1024;
  const FETCH_TIMEOUT = 1600;
  const LOCAL_TIMEOUT = 1800;
  const INTEL_TIMEOUT = 1400;
  const CACHE = new Map();
  const CACHE_TTL = 120000;

  const EXEC_RE = /\.(exe|dll|scr|msi|com|pif|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|jar|apk)$/i;

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const timeoutValue = (ms, value) => sleep(ms).then(() => value);

  function isPrivateHost(host) {
    let h = String(host || "").toLowerCase().replace(/^\[|\]$/g, "");
    if (!h) return true;
    if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") ||
        h === "metadata.google.internal" || h === "metadata") return true;
    let m = h.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
    if (m) h = m[1];
    const ip = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ip) {
      const a = +ip[1], b = +ip[2];
      if (a === 0 || a === 10 || a === 127 || (a === 169 && b === 254) ||
          (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
          (a === 100 && b >= 64 && b <= 127) || a >= 224) return true;
    }
    if (h === "::" || h === "::1" || h === "0:0:0:0:0:0:0:1") return true;
    if (/^f[cd][0-9a-f]{0,2}:/.test(h) || /^fe[89ab][0-9a-f]?:/.test(h)) return true;
    return false;
  }

  function safeUrl(raw) {
    let u;
    try { u = new URL(String(raw || "").trim()); } catch { throw new Error("geçersiz URL"); }
    if (!/^https?:$/.test(u.protocol)) throw new Error("yalnız http/https");
    if (u.username || u.password) throw new Error("URL'de kimlik bilgisi var");
    if (isPrivateHost(u.hostname)) throw new Error("özel/yerel adres engellendi");
    if (u.href.length > 2048) throw new Error("URL çok uzun");
    return u;
  }

  function fileName(res, u) {
    const cd = res.headers.get("content-disposition") || "";
    let m = cd.match(/filename\*\s*=\s*UTF-8''([^;]+)/i);
    if (m) { try { return decodeURIComponent(m[1]).slice(0, 240); } catch { /* fall */ } }
    m = cd.match(/filename\s*=\s*"?([^";]+)"?/i);
    if (m) return m[1].trim().slice(0, 240);
    try {
      const name = decodeURIComponent((u.pathname.split("/").pop() || "").trim());
      if (name) return name.slice(0, 240);
    } catch { /* fall */ }
    return "download.bin";
  }

  async function fetchBytes(raw, timeoutMs) {
    const u = safeUrl(raw);
    const timeout = timeoutMs || FETCH_TIMEOUT;
    const nativeSignal = typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
      ? AbortSignal.timeout(timeout) : null;
    const controller = nativeSignal ? null : new AbortController();
    const timer = nativeSignal ? null : setTimeout(() => controller.abort("timeout"), timeout);
    const started = Date.now();
    try {
      let current = u;
      let res = null;
      for (let hop = 0; hop <= 3; hop++) {
        res = await fetch(current.href, {
          signal: nativeSignal || controller.signal, redirect: "manual", credentials: "omit",
          referrerPolicy: "no-referrer", cache: "no-store",
          headers: { Accept: "*/*" }
        });
        const here = new URL(res.url || current.href);
        if (isPrivateHost(here.hostname)) throw new Error("redirect özel/yerel adrese gitti");
        if ([301, 302, 303, 307, 308].includes(res.status)) {
          const loc = res.headers.get("location");
          if (!loc) throw new Error("redirect konumu yok");
          current = safeUrl(new URL(loc, current.href).href);
          continue;
        }
        break;
      }
      if (!res) throw new Error("istek yapılamadı");
      if ([301, 302, 303, 307, 308].includes(res.status)) throw new Error("çok fazla yönlendirme");
      const final = new URL(res.url || current.href);
      if (isPrivateHost(final.hostname)) throw new Error("redirect özel/yerel adrese gitti");
      if (!res.ok) return { status: "http_" + res.status, http: res.status, final_url: final.href,
        content_type: res.headers.get("content-type") || "", elapsed_ms: Date.now() - started };
      const len = Number(res.headers.get("content-length") || 0);
      if (len > MAX_BYTES) return { status: "too_large", http: res.status, size: len, final_url: final.href,
        content_type: res.headers.get("content-type") || "", elapsed_ms: Date.now() - started };
      if (!res.body || !res.body.getReader) {
        const buf = new Uint8Array(await res.arrayBuffer());
        if (buf.length > MAX_BYTES) return { status: "too_large", http: res.status, size: buf.length, final_url: final.href,
          content_type: res.headers.get("content-type") || "", elapsed_ms: Date.now() - started };
        return { status: "ok", http: res.status, bytes: buf, final_url: final.href,
          content_type: res.headers.get("content-type") || "", filename: fileName(res, final),
          elapsed_ms: Date.now() - started };
      }
      const reader = res.body.getReader();
      const chunks = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.length;
        if (total > MAX_BYTES) { try { await reader.cancel(); } catch {} throw new Error("20 MB sınırı aşıldı"); }
        chunks.push(value);
      }
      const bytes = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) { bytes.set(c, off); off += c.length; }
      return { status: "ok", http: res.status, bytes, final_url: final.href,
        content_type: res.headers.get("content-type") || "", filename: fileName(res, final),
        elapsed_ms: Date.now() - started };
    } catch (e) {
      return { status: e && (e.name === "AbortError" || e.name === "TimeoutError") ? "timeout" : "fetch_error",
        error: String(e && e.message || e).slice(0, 160), elapsed_ms: Date.now() - started };
    } finally { if (timer) clearTimeout(timer); }
  }

  function u16(b, p) { return (b[p] | b[p + 1] << 8) >>> 0; }
  function u32(b, p) { return (b[p] | b[p + 1] << 8 | b[p + 2] << 16 | b[p + 3] << 24) >>> 0; }

  async function sha256(bytes) {
    try {
      const digest = await crypto.subtle.digest("SHA-256", bytes);
      return Array.from(new Uint8Array(digest), (n) => n.toString(16).padStart(2, "0")).join("");
    } catch { return ""; }
  }

  async function inflateRaw(raw) {
    if (typeof DecompressionStream === "undefined") return null;
    try {
      const ds = new DecompressionStream("deflate-raw");
      const stream = new Blob([raw]).stream().pipeThrough(ds);
      return new Uint8Array(await new Response(stream).arrayBuffer());
    } catch { return null; }
  }


  function parseAesExtra(extra) {
    let p = 0;
    while (p + 4 <= extra.length) {
      const tag = u16(extra, p), len = u16(extra, p + 2);
      const v = extra.subarray(p + 4, p + 4 + len);
      if (tag === 0x9901 && v.length >= 7) return { version: u16(v, 0), vendor: String.fromCharCode(v[2], v[3]), strength: v[4], method: v[5] };
      p += 4 + len;
    }
    return null;
  }

  async function aesCtrDecrypt(cipher, key) {
    if (cipher.length > 4 * 1024 * 1024) return null;
    const aes = await crypto.subtle.importKey("raw", key, { name: "AES-CBC" }, false, ["encrypt"]);
    const zero = new Uint8Array(16);
    const out = new Uint8Array(cipher.length);
    for (let block = 0, off = 0; off < cipher.length; block++, off += 16) {
      const counter = new Uint8Array(16);
      let n = block + 1;
      counter[0] = n & 0xff; counter[1] = (n >>> 8) & 0xff; counter[2] = (n >>> 16) & 0xff; counter[3] = (n >>> 24) & 0xff;
      const enc = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-CBC", iv: zero }, aes, counter));
      for (let i = 0; i < 16 && off + i < cipher.length; i++) out[off + i] = cipher[off + i] ^ enc[i];
    }
    return out;
  }

  async function aesDecrypt(raw, strength, password) {
    const sizes = { 1: [16, 8], 2: [24, 12], 3: [32, 16] };
    const sz = sizes[strength];
    if (!sz) return null;
    const [keyLen, saltLen] = sz;
    if (raw.length < saltLen + 2 + 10) return null;
    const salt = raw.subarray(0, saltLen);
    const verifier = raw.subarray(saltLen, saltLen + 2);
    const auth = raw.subarray(raw.length - 10);
    const cipher = raw.subarray(saltLen + 2, raw.length - 10);
    try {
      const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
      const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 1000, hash: "SHA-1" }, base, (keyLen * 2 + 2) * 8));
      if (bits[2 * keyLen] !== verifier[0] || bits[2 * keyLen + 1] !== verifier[1]) return null;
      const hk = await crypto.subtle.importKey("raw", bits.subarray(keyLen, keyLen * 2), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
      const mac = new Uint8Array(await crypto.subtle.sign("HMAC", hk, cipher));
      for (let i = 0; i < 10; i++) if (mac[i] !== auth[i]) return null;
      return await aesCtrDecrypt(cipher, bits.subarray(0, keyLen));
    } catch { return null; }
  }

  function crc32Byte(crc, b) {
    crc ^= b;
    for (let k = 0; k < 8; k++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    return crc >>> 0;
  }

  function zipCryptoDecrypt(raw, password, crc) {
    if (raw.length < 13) return null;
    const pw = new TextEncoder().encode(password);
    const keys = [0x12345678, 0x23456789, 0x34567890];
    const update = (c) => {
      keys[0] = crc32Byte(keys[0], c);
      keys[1] = (keys[1] + (keys[0] & 0xff)) * 134775813 + 1 >>> 0;
      keys[2] = crc32Byte(keys[2], keys[1] >>> 24);
    };
    const decryptByte = () => {
      const t = (keys[2] | 2) >>> 0;
      return ((t * (t ^ 1)) >>> 8) & 0xff;
    };
    for (const b of pw) update(b);
    const header = new Uint8Array(12);
    for (let i = 0; i < 12; i++) { header[i] = raw[i] ^ decryptByte(); update(header[i]); }
    if (crc && ((crc >>> 24) & 0xff) !== header[11]) return null;
    const out = new Uint8Array(raw.length - 12);
    for (let i = 12; i < raw.length; i++) { const c = raw[i] ^ decryptByte(); update(c); out[i - 12] = c; }
    return out;
  }

  async function zipList(bytes, password, depth = 0) {
    if (bytes.length < 22) return { status: "unsupported", entries: [] };
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let eocd = -1;
    for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 66000); i--) {
      if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) return { status: "unsupported", entries: [] };
    const count = dv.getUint16(eocd + 10, true);
    let off = dv.getUint32(eocd + 16, true);
    const entries = [];
    let total = 0, truncated = false, encryptedCount = 0, wrong = 0;
    for (let n = 0; n < count && n < 16 && off + 46 <= bytes.length; n++) {
      if (dv.getUint32(off, true) !== 0x02014b50) break;
      const flags = dv.getUint16(off + 8, true), method = dv.getUint16(off + 10, true);
      const crc = dv.getUint32(off + 16, true);
      const csize = dv.getUint32(off + 20, true), usize = dv.getUint32(off + 24, true);
      const nlen = dv.getUint16(off + 28, true), elen = dv.getUint16(off + 30, true), clen = dv.getUint16(off + 32, true);
      const lho = dv.getUint32(off + 42, true);
      const extra = bytes.subarray(off + 46 + nlen, off + 46 + nlen + elen);
      const aes = parseAesExtra(extra);
      const actualMethod = aes ? aes.method : method;
      let name = "";
      try { name = new TextDecoder("utf-8").decode(bytes.subarray(off + 46, off + 46 + nlen)); }
      catch { name = String.fromCharCode(...bytes.subarray(off + 46, off + 46 + nlen)); }
      const item = { name: name.slice(0, 240), size: usize, method: actualMethod,
        encrypted: !!(flags & 1), aes: !!aes, status: "pending", sha256: "" };
      const next = off + 46 + nlen + elen + clen;
      if (csize === 0xffffffff || usize === 0xffffffff || lho === 0xffffffff) {
        item.status = "zip64"; entries.push(item); off = next; continue;
      }
      if (flags & 1 && !password) {
        item.status = "encrypted"; encryptedCount++; entries.push(item); off = next; continue;
      }
      try {
        const lp = lho;
        if (lp + 30 > bytes.length || u32(bytes, lp) !== 0x04034b50) throw new Error("local header");
        const ln = u16(bytes, lp + 26), le = u16(bytes, lp + 28), start = lp + 30 + ln + le;
        if (start + csize > bytes.length) throw new Error("bounds");
        const raw = bytes.subarray(start, start + csize);
        let payload = raw;
        if (flags & 1) {
          const dec = aes ? await aesDecrypt(raw, aes.strength, password) : zipCryptoDecrypt(raw, password, crc);
          if (!dec) { item.status = "wrong_password"; wrong++; entries.push(item); off = next; continue; }
          item.decrypted = true;
          payload = dec;
        }
        let data;
        if (actualMethod === 0) data = payload;
        else if (actualMethod === 8) data = await inflateRaw(payload);
        else throw new Error("method_" + actualMethod);
        if (!data) throw new Error("inflate");
        if (data.length > MAX_BYTES || total + data.length > MAX_BYTES) {
          item.status = "too_large"; truncated = true; entries.push(item); off = next; continue;
        }
        total += data.length;
        item.sha256 = await sha256(data);
        item.size = data.length;
        item.status = "ok";
        item.executable = EXEC_RE.test(item.name);
        entries.push(item);
        if (depth < 1 && data.length <= 8 * 1024 * 1024 &&
            (/\.zip$/i.test(item.name) || (data[0] === 0x50 && data[1] === 0x4b))) {
          const nested = await zipList(new Uint8Array(data), password, depth + 1);
          item.nested = nested;
          for (const ne of nested.entries) entries.push({ ...ne, name: item.name + "!" + ne.name, depth: depth + 1, nested: true });
        }
      } catch (e) { item.status = "error"; item.detail = String(e.message || e).slice(0, 80); entries.push(item); }
      off = next;
    }
    if (count > 16) truncated = true;
    const status = encryptedCount ? "encrypted" : wrong ? "wrong_password" : truncated ? "partial" : "complete";
    return { status, entries, truncated, count, encrypted: encryptedCount, wrong_password: wrong };
  }

  function htmlSignals(bytes) {
    const text = new TextDecoder("latin1").decode(bytes.subarray(0, Math.min(bytes.length, 1024 * 1024)));
    const low = text.toLowerCase();
    const password = /<input[^>]+type\s*=\s*["']?password/.test(low);
    const form = /<form\b/.test(low);
    const script = /<script\b/.test(low);
    const login = /(giriş|login|sign\s*in|şifre|password|hesap|account|doğrula|verify)/.test(low);
    const action = (low.match(/<form[^>]+action\s*=\s*["']([^"']+)/) || [])[1] || "";
    let risk = 0, type = "static";
    const indicators = [];
    if (password && form) { risk = 90; type = "credential_form"; indicators.push("password-form"); }
    else if (form && login) { risk = 75; type = "login_form"; indicators.push("login-form"); }
    else if (script) { risk = 45; type = "active"; indicators.push("script"); }
    if (/<iframe\b|<object\b|<embed\b/.test(low)) { risk = Math.max(risk, 45); type = type === "static" ? "active" : type; indicators.push("embedded"); }
    return { risk, type, indicators, action: action.slice(0, 200) };
  }

  function bandOf(risk, status) {
    if (risk >= 85) return "quarantine";
    if (risk >= 40) return "warning";
    if (status !== "complete") return "insufficient";
    return "safe";
  }

  async function analyze(rawUrl, opts) {
    const started = Date.now();
    const u = safeUrl(rawUrl);
    const cacheKey = u.href;
    const hit = CACHE.get(cacheKey);
    if (!opts || !opts.force) {
      if (hit && Date.now() - hit.ts < CACHE_TTL) return { ...hit.value, cached: true };
    }
    let fetched = await fetchBytes(u.href);
    if ((fetched.status === "timeout" || fetched.status === "fetch_error") && (!opts || !opts.noRetry)) {
      const retried = await fetchBytes(u.href, 4200);
      if (retried.status === "ok") { retried.retried = true; fetched = retried; }
    }
    if (fetched.status !== "ok") {
      const out = { url: u.href, status: fetched.status, band: "insufficient", score: null,
        fetch: fetched, elapsed_ms: Date.now() - started,
        policy: "URL içeriği alınamadı; temiz kararı verilemez" };
      return out;
    }
    const bytes = fetched.bytes;
    const digest = await sha256(bytes);
    const filename = fetched.filename || "download.bin";
    const mime = (fetched.content_type || "application/octet-stream").split(";")[0].trim().toLowerCase();
    const magic = PGAttachments._magic ? PGAttachments._magic(bytes) : "unknown";
    const intelP = PGFetchIntel.lookup(digest).catch(() => ({ mb: { status: "error" }, tf: { status: "error" } }));
    const isOoxml = /\.(docx|xlsx|pptx|docm|xlsm|pptm|dotx|dotm)$/i.test(filename);
    // Generic ZIP: list/hashes are enough; avoid double decompression. OOXML still needs the parser.
    const localP = (magic !== "zip" || isOoxml)
      ? PGAttachments.analyzeOne({ filename, mime, bytes }).catch((e) => ({
          status: "error", risk: null, reasons: [String(e.message || e)], capabilities: []
        }))
      : Promise.resolve({ status: "complete", risk: 0, reasons: [], capabilities: [] });
    let archiveP = Promise.resolve(null);
    if (magic === "zip" || /\.zip$/i.test(filename)) archiveP = zipList(bytes, opts && opts.password).catch(() => ({ status: "error", entries: [] }));
    const html = (magic === "html" || /html/.test(mime)) ? htmlSignals(bytes) : null;
    const [local, archive, intel] = await Promise.all([
      Promise.race([localP, timeoutValue(LOCAL_TIMEOUT, { timeout: true, status: "partial", risk: null, capabilities: [], reasons: [] })]),
      Promise.race([archiveP, timeoutValue(800, { status: "partial", entries: [], truncated: true })]),
      Promise.race([intelP, timeoutValue(1200, { mb: { status: "pending" }, tf: { status: "pending" }, pending: true })])
    ]);
    let entryIntel = [], entryIntelPending = false;
    const execEntries = (archive && archive.entries || []).filter((e) => e.executable && e.sha256).slice(0, 4);
    if (execEntries.length) {
      const lookups = await Promise.race([
        Promise.all(execEntries.map(async (e) => ({ name: e.name, sha256: e.sha256, ...(await PGFetchIntel.lookup(e.sha256).catch(() => ({}))) }))),
        timeoutValue(900, null)
      ]);
      if (lookups) {
        entryIntel = lookups;
        entryIntelPending = lookups.some((x) => x.cymru && x.cymru.status === "pending");
      } else entryIntelPending = true;
    }
    const localRisk = Number(local && local.risk) || 0;
    const htmlRisk = html ? html.risk : 0;
    const archiveRisk = archive && archive.entries.some((e) => e.executable) ? 90 :
      archive && archive.entries.some((e) => e.encrypted) ? 60 :
      archive && archive.status === "partial" ? 50 : 0;
    const mb = intel && intel.mb || { status: "error" };
    const tf = intel && intel.tf || { status: "error" };
    const cymru = intel && intel.cymru || { status: "error" };
    const cymruKnown = cymru.status === "ok";
    const intelPending = !!(intel && intel.pending) || mb.status === "pending" || tf.status === "pending" ||
      cymru.status === "pending";
    const known = mb.status === "ok" || tf.status === "ok" || cymruKnown;
    const entryKnown = entryIntel.some((x) => (x.mb && x.mb.status === "ok") ||
      (x.tf && x.tf.status === "ok") || (x.cymru && x.cymru.status === "ok"));
    const intelRisk = known || entryKnown ? 100 : intelPending ? 45 : mb.status === "hash_not_found" ? 55 : 60;
    const risk = Math.max(localRisk, htmlRisk, archiveRisk, intelRisk);
    let status = fetched.status === "ok" ? (local && local.status || "complete") : "partial";
    if (archive && archive.status !== "complete") status = "partial";
    if (local && local.timeout) status = "partial";
    if (intel && mb.status === "timeout") status = "partial";
    if (html && html.risk) status = "complete";
    const band = bandOf(risk, status);
    const policy = known ? ("hash intel: " + (mb.signature || tf.malware ||
        (cymruKnown ? "Cymru %" + cymru.detection_pct + " AV" : "bilinen zararlı"))) :
      entryKnown ? "arşiv girdisi hash intel eşleşmesi" :
      archive && archive.status === "encrypted" ? "şifreli arşiv; parola gerekli" :
      archive && archive.status === "wrong_password" ? "yanlış arşiv parolası" :
      archive && archive.entries.some((e) => e.executable) ? "arşiv içinde çalıştırılabilir öğe" :
      html && html.type === "credential_form" ? "HTML kimlik avı formu" :
      html && html.risk ? "HTML aktif içerik" :
      local && local.risk >= 85 ? "yerel yetenek politikası" :
      mb.status === "hash_not_found" ? "hash bilinmiyor; yerel analiz" :
      "doğrulanamadı; yerel analiz";
    const out = {
      url: u.href, final_url: fetched.final_url, http_status: fetched.http,
      fetch_status: fetched.status, content_type: mime, filename, size: bytes.length, sha256: digest,
      elapsed_ms: Date.now() - started, status, risk, score: risk, band, policy,
      local: { status: local && local.status, risk: localRisk, capabilities: local && local.capabilities || [], reasons: local && local.reasons || [] },
      archive: archive ? { status: archive.status, truncated: !!archive.truncated, entries: archive.entries } : null,
      entry_intel: entryIntel, entry_intel_pending: entryIntelPending,
      entry_hashes: execEntries.map((e) => ({ name: e.name, sha256: e.sha256 })),
      html, intel: { mb, tf, cymru }, intel_pending: intelPending,
      warnings: []
    };
    if (local && local.timeout) out.warnings.push("Yerel parser 1.8 sn içinde bitmedi; partial");
    if (archive && archive.truncated) out.warnings.push("Arşiv ilk 16 girdi/20 MB ile sınırlandı");
    if (mb.status === "timeout" || tf.status === "timeout") out.warnings.push("Hash istihbaratı zaman aşımına uğradı");
    if (cymru.status === "timeout") out.warnings.push("Cymru DoH zaman aşımı; 'kayıt yok' sayılmadı");
    if (cymru.status === "not_found") out.warnings.push("Cymru kaydı yok (temiz değil)");
    if (Date.now() - started > 3000) out.warnings.push("Toplam süre 3 sn'yi aştı");
    CACHE.set(cacheKey, { ts: Date.now(), value: out });
    return out;
  }

  root.PGFetchAnalyze = { analyze, _fetchBytes: fetchBytes, _zipList: zipList, _htmlSignals: htmlSignals, _safeUrl: safeUrl, _hash: sha256, _cache: CACHE };
})(globalThis);
