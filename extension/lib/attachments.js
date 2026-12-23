// Bounded, client-only attachment inspection. Never evaluates attachment content.
(function (root, factory) {
  const api = factory(root);
  if (typeof module === "object" && module.exports) module.exports = api;
  root.PGAttachments = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function (root) {
  "use strict";
  const ENGINE_VERSION = "3.0.0";
  const DEFAULT_RULES = {
    version: 3,
    weights: {
      exec_direct: 95, embedded_pe: 92, script_text: 70, macro: 90, macro_ext: 80,
      xlm_macro: 85, legacy_equation: 85, ole_package: 55, ole_package_exec: 88,
      ole2link: 75, embedded_ole: 35, ole_unknown_class: 25, ole_auto_update: 25,
      altchunk_active: 55, altchunk_opaque: 25, external_relationship: 30,
      remote_template: 75, dde: 75, field_include: 30, pdf_js: 70, pdf_openaction: 0,
      pdf_launch: 85, pdf_embedded: 55, pdf_xfa: 40, pdf_encrypted: 30,
      html_smuggling: 75, html_active: 55, lnk_exec: 85, lnk_remote: 45,
      iso_container: 60, onenote_embedded: 75, msi_package: 70, encrypted_archive: 40,
      archive_exec: 90, uninspected_archive: 45, double_extension: 45,
      rlo_filename: 50, type_mismatch: 60, rtf_objdata: 0, qr_url: 0, suspicious_url: 15,
    },
    floors: [
      { all: ["exec_direct"], min: 95 }, { all: ["embedded_pe"], min: 92 },
      { all: ["macro"], min: 90 }, { all: ["archive_exec"], min: 90 },
      { all: ["legacy_equation"], min: 85 }, { all: ["ole_package_exec"], min: 88 },
      { all: ["lnk_exec"], min: 85 }, { all: ["pdf_launch"], min: 85 },
      { all: ["altchunk_active", "embedded_ole"], min: 85 },
      { all: ["altchunk_active", "legacy_equation"], min: 90 },
      { all: ["rtf_objdata", "embedded_ole", "ole_auto_update"], min: 85 },
      { all: ["remote_template"], min: 75 }, { all: ["dde"], min: 75 },
      { all: ["html_smuggling"], min: 75 }, { all: ["onenote_embedded"], min: 75 },
    ],
    ole_classes: {
      legacy: ["equation.1", "equation.2", "equation.3", "mtef"],
      package: ["package", "ole10native"], link: ["ole2link", "ole2link.1"],
      script_host: ["microsoft scriptlet", "scriptlet", "html document", "microsoft html document", "microsoft web browser"],
      safe: ["word.document.8", "word.document.12", "excel.sheet.8", "excel.sheet.12",
        "powerpoint.slide.8", "powerpoint.slide.12", "visio.drawing", "acroexch.document"],
    },
    active_targets: ["rtf", "html", "htm", "mht", "mhtml", "xml", "svg"],
    script_exts: [".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1", ".bat", ".cmd"],
    exec_exts: [".exe", ".scr", ".msi", ".dll", ".com", ".pif", ".cpl", ".jar", ".apk"],
    container_exts: [".iso", ".img", ".vhd", ".vhdx", ".cab", ".one"],
    double_ext: [".pdf", ".doc", ".docx", ".txt", ".png", ".zip"],
    script_markers: ["powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32",
      "regsvr32", "certutil", "bitsadmin", "invoke-expression", "frombase64string",
      "createobject", "shell.application", "wscript.shell", "cmd.exe", "schtasks", "start-process"],
  };
  // Options may LOWER these hard ceilings, never raise them. All byte counts are actual bytes.
  const LIMITS = Object.freeze({ inputs: 30, inputBytes: 50_000_000, totalInputBytes: 100_000_000,
    entryBytes: 32_000_000, expandedBytes: 96_000_000, objects: 1000, depth: 5,
    rtfGroups: 256, textBytes: 4_000_000, urls: 100, imagePixels: 4_000_000 });
  let RULES = JSON.parse(JSON.stringify(DEFAULT_RULES)), SETS = null;
  const clamp = (x, a, b) => Math.max(a, Math.min(b, x));
  function init(rules) {
    RULES = rules && typeof rules === "object" ? {
      ...DEFAULT_RULES, ...rules,
      weights: { ...DEFAULT_RULES.weights, ...(rules.weights || {}) },
      ole_classes: { ...DEFAULT_RULES.ole_classes, ...(rules.ole_classes || {}) },
    } : JSON.parse(JSON.stringify(DEFAULT_RULES));
    const arr = (x) => (Array.isArray(x) ? x : []).map((v) => String(v).toLowerCase());
    SETS = { script: new Set(arr(RULES.script_exts)), exec: new Set(arr(RULES.exec_exts)),
      active: new Set(arr(RULES.active_targets).map((v) => v.startsWith(".") ? v : "." + v)) };
    return { version: RULES.version, engine_version: ENGINE_VERSION, weights: Object.keys(RULES.weights).length };
  }
  function sets() { if (!SETS) init(null); return SETS; }
  const extOf = (name) => (String(name || "").match(/(\.[A-Za-z0-9]{1,8})$/) || ["", ""])[1].toLowerCase();
  const u16 = (b, p) => (b[p] | b[p + 1] << 8) >>> 0;
  const u32 = (b, p) => (b[p] | b[p + 1] << 8 | b[p + 2] << 16 | b[p + 3] << 24) >>> 0;
  const u64 = (b, p) => u32(b, p) + u32(b, p + 4) * 4294967296;
  function latin1(b, max = b.length) {
    // ISO-8859-1 TextDecoder actually maps Windows-1252; binary syntax needs exact code units.
    let s = "";
    for (let i = 0, n = Math.min(b.length, max); i < n; i += 32768)
      s += String.fromCharCode.apply(null, b.subarray(i, Math.min(n, i + 32768)));
    return s;
  }
  function utf16le(b) { return new TextDecoder("utf-16le").decode(b); }
  function findBytes(b, needle, start = 0, end = b.length) {
    outer: for (let i = start; i <= Math.min(end, b.length) - needle.length; i++) {
      for (let j = 0; j < needle.length; j++) if (b[i + j] !== needle[j]) continue outer;
      return i;
    }
    return -1;
  }
  const CFB_MAGIC = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
  const isCfb = (b) => b.length >= 8 && findBytes(b, CFB_MAGIC, 0, 8) === 0;
  function validPe(b, start = 0) {
    if (start + 64 > b.length || b[start] !== 77 || b[start + 1] !== 90) return false;
    const p = start + u32(b, start + 60);
    if (p < start + 64 || p + 24 > b.length || u32(b, p) !== 0x4550) return false;
    const machine = u16(b, p + 4), sections = u16(b, p + 6), opt = u16(b, p + 20);
    if (![0x14c, 0x8664, 0x1c0, 0x1c4, 0xaa64, 0x200].includes(machine) ||
        !sections || sections > 96 || opt < 2 || p + 24 + opt + sections * 40 > b.length) return false;
    return [0x10b, 0x20b].includes(u16(b, p + 24));
  }
  function embeddedPe(b) {
    let p = 0;
    while ((p = findBytes(b, [77, 90], p)) >= 0) { if (validPe(b, p)) return p; p += 2; }
    return -1;
  }
  function magic(b) {
    if (validPe(b)) return "pe";
    if (b.length >= 4 && (u32(b, 0) === 0x04034b50 || u32(b, 0) === 0x06054b50)) return "zip";
    if (isCfb(b)) return "ole";
    if (b.length >= 4 && latin1(b.subarray(0, 4)) === "%PDF") return "pdf";
    if (/^\{\\rtf\d/i.test(latin1(b.subarray(0, 12)))) return "rtf";
    if (latin1(b.subarray(0, 4)) === "Rar!") return "rar";
    if (findBytes(b, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c], 0, 6) === 0) return "7z";
    if (b.length >= 76 && u32(b, 0) === 76 && findBytes(b,
      [1, 0x14, 2, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46], 4, 20) === 4) return "lnk";
    if (b.length > 0x8006 && latin1(b.subarray(0x8001, 0x8006)) === "CD001") return "iso";
    if (b.length >= 4 && u32(b, 0) === 0x7b5c52e4) return "onenote";
    const h = latin1(b.subarray(0, 512)).trim().toLowerCase();
    if (/^(?:<!doctype\s+html|<html\b)/.test(h) || h.includes("<html")) return "html";
    if (/^(?:<\?xml[^>]*>\s*)?<svg\b/.test(h)) return "svg";
    return "unknown";
  }
  function context(options = {}) {
    const limits = {};
    for (const [k, v] of Object.entries(LIMITS)) {
      const n = options.limits && options.limits[k];
      limits[k] = Number.isSafeInteger(n) && n >= 0 ? Math.min(v, n) : v;
    }
    return { limits, inputBytes: 0, expanded: 0, objects: 0,
      onArtifact: typeof options.onArtifact === "function" ? options.onArtifact : null,
      onEvidence: typeof options.onEvidence === "function" ? options.onEvidence : null };
  }
  function state(ctx) { return { ctx, errors: [], coverage: [], seen: new Set(), urls: new Set(),
    qr: new Set(), parsed: 0, inputBytes: 0, expandedStart: ctx.expanded, objectsStart: ctx.objects }; }
  function gap(s, path, code, message, status = "partial") {
    // Bound diagnostic growth too. Coalesce repeated parser messages at the same path.
    if (s.errors.some((e) => e.path === path && e.code === code)) return;
    if (s.errors.length >= 200) {
      if (!s.errors.some((e) => e.code === "diagnostic_limit"))
        s.errors.push({ path: "$", code: "diagnostic_limit", message: "Further diagnostics omitted", status: "partial" });
      return;
    }
    s.errors.push({ path, code, message, status });
  }
  function cover(s, path, kind, bytes, scope) {
    const c = { path, kind, bytes, scope, status: "complete" };
    s.coverage.push(c); return c;
  }
  function statusOf(s) {
    if (!s.errors.length) return "complete";
    if (!s.parsed && s.errors.every((e) => e.status === "error")) return "error";
    if (!s.parsed && s.errors.every((e) => e.status === "unsupported")) return "unsupported";
    return "partial";
  }
  function claimObject(s, path, depth) {
    if (depth > s.ctx.limits.depth) { gap(s, path, "depth_limit", "Container recursion depth reached"); return false; }
    if (s.ctx.objects >= s.ctx.limits.objects) { gap(s, path, "object_limit", "Total object limit reached"); return false; }
    s.ctx.objects++; return true;
  }
  function charge(s, path, n, entryTotal) {
    if (entryTotal > s.ctx.limits.entryBytes) { gap(s, path, "entry_byte_limit", "Actual expanded entry exceeds byte ceiling"); return false; }
    if (s.ctx.expanded + n > s.ctx.limits.expandedBytes) { gap(s, path, "expanded_byte_limit", "Total expanded byte ceiling reached"); return false; }
    s.ctx.expanded += n; return true;
  }
  function childPath(path, name, index) { return path + "!/" + index + ":" + encodeURIComponent(String(name).slice(0, 1024)); }
  function textOf(b, s, path, scope = "text") {
    if (b.length > s.ctx.limits.textBytes) gap(s, path, "text_byte_limit", scope + " inspected only to textBytes ceiling");
    return latin1(b, s.ctx.limits.textBytes);
  }
  function collectUrls(text, s, path) {
    const re = /(?:https?|hxxps?):\/\/[^\s"'<>\\)\]}]+/gi;
    let m;
    while ((m = re.exec(text))) {
      if (s.urls.size >= s.ctx.limits.urls) { gap(s, path, "url_limit", "URL output ceiling reached"); break; }
      const u = m[0].replace(/[.,;:!?]+$/, "").replace(/^hxxp/i, "http").replace(/\[\.\]/g, ".");
      if (u.length > 4096) gap(s, path, "url_length_limit", "Overlong URL omitted"); else s.urls.add(u);
    }
  }
  function Caps(onChange) {
    const map = new Map();
    const api = {
      add(id, ev) {
        if (!map.has(id)) map.set(id, { id, weight: clamp(Number(RULES.weights[id]) || 0, 0, 100), evidence: [] });
        const c = map.get(id);
        if (ev && c.evidence.length < 12 && !c.evidence.includes(ev)) c.evidence.push(String(ev).slice(0, 1200));
        if (onChange) onChange(api);
      },
      has: (id) => map.has(id), ids: () => new Set(map.keys()), list: () => [...map.values()],
      merge(other) { for (const c of other.list()) for (const e of c.evidence.length ? c.evidence : [null]) this.add(c.id, e); },
    };
    return api;
  }
  const GROUPS = {
    execution: ["exec_direct", "embedded_pe", "archive_exec", "ole_package_exec", "lnk_exec", "pdf_launch"],
    active_content: ["macro", "macro_ext", "xlm_macro", "script_text", "html_active", "html_smuggling", "pdf_js"],
    document_objects: ["legacy_equation", "ole_package", "ole2link", "embedded_ole", "ole_unknown_class",
      "ole_auto_update", "altchunk_active", "altchunk_opaque", "rtf_objdata", "pdf_embedded", "pdf_xfa", "onenote_embedded"],
    external_content: ["external_relationship", "remote_template", "dde", "field_include", "lnk_remote", "suspicious_url"],
    concealment: ["double_extension", "rlo_filename", "type_mismatch"],
    opaque_container: ["iso_container", "msi_package", "encrypted_archive", "uninspected_archive", "pdf_encrypted"],
  };
  function riskGroups(caps) {
    const out = [];
    for (const [id, members] of Object.entries(GROUPS)) {
      const found = caps.list().filter((c) => members.includes(c.id));
      if (found.length) out.push({ id, score: Math.max(...found.map((c) => c.weight)), capabilities: found.map((c) => c.id) });
    }
    return out;
  }
  function riskOf(caps) {
    // Ordinal capability policy score, NOT a probability or independent-event sum.
    let n = Math.max(0, ...caps.list().map((c) => c.weight));
    const ids = caps.ids();
    for (const f of RULES.floors || []) if (Array.isArray(f.all) && f.all.length && f.all.every((id) => ids.has(id)))
      n = Math.max(n, Number(f.min) || 0);
    return Math.round(clamp(n, 0, 100));
  }
  function nameCaps(name, caps) {
    if (/[\u202e\u202d\u2066-\u2069]/.test(name)) caps.add("rlo_filename", "Bidi filename controls: " + name);
    if (/\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|txt)\.(?:exe|scr|js|vbs|bat|cmd|ps1|hta|lnk)$/i.test(name))
      caps.add("double_extension", "Double extension: " + name);
  }
  const saneExec = (n) => sets().exec.has(extOf(n)) || sets().script.has(extOf(n));
  function oleClassCaps(cls, caps, label) {
    const c = String(cls).toLowerCase();
    if (!/^[\x20-\x7e]{2,96}$/.test(c)) return;
    for (const [group, id] of [["legacy", "legacy_equation"], ["package", "ole_package"], ["link", "ole2link"], ["script_host", "script_text"]])
      if (RULES.ole_classes[group].some((x) => c.includes(x))) { caps.add(id, label + ": " + cls); return; }
    if (!RULES.ole_classes.safe.some((x) => c.includes(x))) caps.add("ole_unknown_class", label + ": " + cls);
  }

  // ZIP: central directory is checked against local records, descriptors, actual size and CRC.
  const CRC_TABLE = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ c >>> 1 : c >>> 1; t[n] = c; }
    return t;
  })();
  function crc32(b) { let c = 0xffffffff; for (const v of b) c = CRC_TABLE[(c ^ v) & 255] ^ c >>> 8; return (c ^ 0xffffffff) >>> 0; }
  function zipEntries(b, s = state(context()), path = "$zip") {
    const bad = (code, msg) => gap(s, path, code, msg);
    if (b.length < 22) { bad("zip_directory", "Missing ZIP end record"); return null; }
    let end = -1;
    for (let p = b.length - 22, stop = Math.max(0, b.length - 65557); p >= stop; p--)
      if (u32(b, p) === 0x06054b50 && p + 22 + u16(b, p + 20) === b.length) { end = p; break; }
    if (end < 0) { bad("zip_directory", "Missing or ambiguous ZIP end record/trailing bytes"); return null; }
    const count = u16(b, end + 10), cdSize = u32(b, end + 12), cd = u32(b, end + 16);
    if (u16(b, end + 4) || u16(b, end + 6) || u16(b, end + 8) !== count) {
      gap(s, path, "zip_multidisk", "Split ZIP is unsupported", "unsupported"); return null;
    }
    if (count === 65535 || cdSize === 0xffffffff || cd === 0xffffffff) {
      gap(s, path, "zip64", "ZIP64 is unsupported", "unsupported"); return null;
    }
    if (cd + cdSize !== end) { bad("zip_directory_bounds", "Central directory bounds disagree with end record"); return null; }
    const out = [], names = new Set(); let p = cd;
    for (let i = 0; i < count; i++) {
      if (out.length >= s.ctx.limits.objects) { bad("object_limit", "ZIP directory entry ceiling reached"); break; }
      if (p + 46 > end || u32(b, p) !== 0x02014b50) { bad("zip_directory_entry", "Truncated/invalid central record"); break; }
      const nl = u16(b, p + 28), el = u16(b, p + 30), cl = u16(b, p + 32), next = p + 46 + nl + el + cl;
      if (next > cd + cdSize) { bad("zip_directory_entry", "Central variable fields out of bounds"); break; }
      const nameBytes = b.subarray(p + 46, p + 46 + nl);
      const name = new TextDecoder("utf-8").decode(nameBytes);
      const e = { name, nameBytes, flags: u16(b, p + 8), method: u16(b, p + 10), crc: u32(b, p + 16),
        csize: u32(b, p + 20), usize: u32(b, p + 24), lho: u32(b, p + 42), cd, index: i };
      if (names.has(name)) bad("zip_duplicate_name", "Duplicate archive name; all indexed copies inspected");
      names.add(name);
      if (/[\\\x00]/.test(name) || name.startsWith("/") || name.split("/").includes("..")) bad("zip_path", "Noncanonical archive path (never written to disk)");
      if (nl > 1024) bad("zip_name_limit", "Overlong archive name is truncated in artifact paths");
      if (!(e.flags & 0x800) && nameBytes.some((v) => v >= 128)) bad("zip_name_encoding", "Legacy non-ASCII ZIP filename encoding not interpreted");
      if (u16(b, p + 34)) bad("zip_multidisk", "Entry references another disk");
      if ([e.csize, e.usize, e.lho].includes(0xffffffff)) { e.skip = true; bad("zip64", "ZIP64 entry unsupported"); }
      out.push(e); p = next;
    }
    if (out.length === count && p !== cd + cdSize) bad("zip_directory_size", "Unparsed central directory bytes");
    Object.defineProperty(out, "directoryOffset", { value: cd });
    return out;
  }
  async function inflate(raw, format, s, path) {
    if (typeof root.DecompressionStream !== "function") { gap(s, path, "decompression_unavailable", "DecompressionStream unavailable", "unsupported"); return null; }
    let ds;
    try { ds = new root.DecompressionStream(format); }
    catch { gap(s, path, "decompression_unavailable", "Compression codec unavailable: " + format, "unsupported"); return null; }
    let reader, size = 0; const chunks = [];
    try {
      reader = new Blob([raw]).stream().pipeThrough(ds).getReader();
      while (true) {
        const r = await reader.read(); if (r.done) break;
        size += r.value.byteLength;
        if (!charge(s, path, r.value.byteLength, size)) { await reader.cancel().catch(() => {}); return null; }
        chunks.push(r.value);
      }
      const out = new Uint8Array(size); let p = 0;
      for (const c of chunks) { out.set(c, p); p += c.length; }
      return out;
    } catch (err) { gap(s, path, "decompression_error", "Invalid compressed stream: " + String(err.message || err).slice(0, 120)); return null; }
    finally { if (reader) reader.releaseLock(); }
  }
  async function readEntry(b, e, s = state(context()), path = "$zip-entry") {
    if (e.skip) return null;
    if (e.flags & (1 | 0x40)) { gap(s, path, "zip_encrypted", "Encrypted ZIP entry not decrypted", "unsupported"); return null; }
    const p = e.lho;
    if (p + 30 > e.cd || u32(b, p) !== 0x04034b50) { gap(s, path, "zip_local_header", "Missing/invalid local ZIP header"); return null; }
    const nl = u16(b, p + 26), el = u16(b, p + 28), start = p + 30 + nl + el, end = start + e.csize;
    if (start > e.cd || end > e.cd) { gap(s, path, "zip_entry_bounds", "ZIP compressed data out of bounds"); return null; }
    const localName = b.subarray(p + 30, p + 30 + nl);
    if (u16(b, p + 6) !== e.flags || u16(b, p + 8) !== e.method || nl !== e.nameBytes.length ||
        localName.some((v, i) => v !== e.nameBytes[i])) gap(s, path, "zip_local_mismatch", "Local/central names, flags or methods disagree");
    let recordEnd = end;
    if (!(e.flags & 8)) {
      if (u32(b, p + 14) !== e.crc || u32(b, p + 18) !== e.csize || u32(b, p + 22) !== e.usize)
        gap(s, path, "zip_local_mismatch", "Local/central CRC or sizes disagree");
    } else {
      const q = end + (u32(b, end) === 0x08074b50 ? 4 : 0);
      if (q + 12 > e.cd || u32(b, q) !== e.crc || u32(b, q + 4) !== e.csize || u32(b, q + 8) !== e.usize)
        gap(s, path, "zip_descriptor", "Missing or inconsistent ZIP data descriptor");
      else recordEnd = q + 12;
      if (u32(b, p + 14) && u32(b, p + 14) !== e.crc || u32(b, p + 18) && u32(b, p + 18) !== e.csize || u32(b, p + 22) && u32(b, p + 22) !== e.usize)
        gap(s, path, "zip_local_mismatch", "Nonzero local size/CRC fields conflict with data descriptor");
    }
    e.range = [p, recordEnd];
    if (e.flags & (0x10 | 0x20 | 0x2000)) { gap(s, path, "zip_flags", "Unsupported ZIP patched/enhanced/masked-header flags", "unsupported"); return null; }
    // The declared size is advisory. Actual bytes are checked while streaming.
    let data;
    const raw = b.subarray(start, end);
    if (e.method === 0) { if (!charge(s, path, raw.length, raw.length)) return null; data = raw; }
    else if (e.method === 8) data = await inflate(raw, "deflate-raw", s, path);
    else { gap(s, path, "zip_method", "Unsupported ZIP method " + e.method, "unsupported"); return null; }
    if (!data) return null;
    if (data.length !== e.usize) gap(s, path, "zip_size_mismatch", "Actual expanded size disagrees with directory");
    if (crc32(data) !== e.crc) gap(s, path, "zip_crc", "Expanded ZIP entry CRC mismatch");
    return data;
  }
  function resolveTarget(base, target) {
    const out = target.startsWith("/") ? [] : base.split("/").filter(Boolean);
    for (const p of target.replace(/\\/g, "/").split("/")) { if (p === "..") out.pop(); else if (p && p !== ".") out.push(p); }
    return out.join("/");
  }
  function xmlAttrs(tag) {
    const out = {};
    for (const m of tag.matchAll(/([\w:_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g))
      out[m[1].toLowerCase()] = (m[2] === undefined ? m[3] : m[2]).replace(/&(?:amp|quot|apos|lt|gt);/g,
        (x) => ({ "&amp;": "&", "&quot;": '"', "&apos;": "'", "&lt;": "<", "&gt;": ">" })[x]);
    return out;
  }
  function relsCaps(text, base, caps) {
    for (const m of text.matchAll(/<(?:\w+:)?Relationship\b[^>]*>/gi)) {
      const a = xmlAttrs(m[0]), type = (a.type || "").toLowerCase(), target = a.target || "", mode = (a.targetmode || "").toLowerCase();
      const resolved = resolveTarget(base, target);
      if (/\/(?:afchunk|altchunk)$/.test(type)) caps.add(sets().active.has(extOf(resolved)) ? "altchunk_active" : "altchunk_opaque", "altChunk -> " + resolved);
      if (type.includes("attachedtemplate") && mode === "external") caps.add("remote_template", "External template: " + target);
      if (/\/(?:oleobject|package|activex)$/.test(type)) caps.add("embedded_ole", "OOXML object relationship: " + target);
      if (type.includes("externallink") || mode === "external" && /^https?:/i.test(target)) caps.add("external_relationship", "External relationship: " + target);
    }
  }
  async function analyzeZip(b, s, path, depth, caps) {
    const startErrors = s.errors.length;
    const entries = zipEntries(b, s, path); if (!entries) return;
    const ooxml = entries.some((e) => e.name === "[Content_Types].xml") && entries.some((e) => /^(?:word|xl|ppt)\//i.test(e.name));
    const c = cover(s, path + "#directory", ooxml ? "ooxml" : "zip", b.length, "Central/local ZIP records, CRC and recursively inspected entries");
    const ranges = [];
    for (const e of entries) {
      const child = childPath(path, e.name, e.index), low = e.name.toLowerCase();
      if (e.flags & (1 | 0x40)) caps.add("encrypted_archive", "Encrypted ZIP entry: " + e.name);
      if (saneExec(e.name)) caps.add("archive_exec", "Executable capability by archive filename: " + e.name);
      if (/\.(?:iso|img|vhd|vhdx)$/i.test(e.name)) caps.add("iso_container", "Disk-image container declared in archive: " + e.name);
      if (ooxml && /(?:vbaproject\.bin|vbadata\.xml)$/.test(low)) caps.add("macro", "VBA project: " + e.name);
      if (ooxml && /^xl\/(?:macrosheets|dialogsheets)\//.test(low)) caps.add("xlm_macro", "Excel macro/dialog sheet: " + e.name);
      if (s.ctx.objects >= s.ctx.limits.objects) { gap(s, child, "object_limit", "Remaining ZIP entries omitted"); break; }
      if (depth + 1 > s.ctx.limits.depth) { gap(s, child, "depth_limit", "Remaining ZIP entry bodies omitted"); break; }
      if (e.usize > s.ctx.limits.entryBytes) {
        gap(s, child, "entry_byte_limit", "Declared expanded entry exceeds byte ceiling; not decompressed");
        cover(s, child, "zip-entry", 0, "Declared oversized entry; content not inspected").status = "partial";
        continue;
      }
      const data = await readEntry(b, e, s, child);
      if (e.range) {
        if (ranges.some((r) => e.range[0] < r[1] && e.range[1] > r[0])) gap(s, child, "zip_overlap", "Overlapping local ZIP records");
        ranges.push(e.range);
      }
      if (!data) {
        cover(s, child, "zip-entry", 0, "Entry content unavailable; see extraction diagnostic").status = "partial";
        continue;
      }
      // Directory records have no child content. They are still validated above.
      if (e.name.endsWith("/") && !data.length) continue;
      if (ooxml && /(?:\.rels|\.xml)$/.test(low)) {
        const text = textOf(data, s, child, "OOXML XML");
        if (/<!DOCTYPE|<!ENTITY/i.test(text)) gap(s, child, "xml_entities", "DTD/entity expansion intentionally unsupported");
        if (/\.rels$/.test(low)) relsCaps(text, e.name.includes("/_rels/") ? e.name.split("/_rels/")[0] : "", caps);
        if (low === "word/settings.xml" && /updateFields\b[^>]*\b(?:\w+:)?val\s*=\s*["'](?:true|1)["']/i.test(text)) caps.add("ole_auto_update", "OOXML updateFields=true");
        if (low === "word/document.xml" && /<(?:\w+:)?altChunk\b/.test(text)) caps.add("altchunk_opaque", "OOXML altChunk element");
        if (/\b(?:DDEAUTO|DDE)\b/.test(text)) caps.add("dde", "OOXML DDE field token");
      }
      await scan(data, e.name, "", depth + 1, s, child, caps, ooxml && /\/(?:embeddings|activex)\//.test(low) ? "embedded" : "archive");
    }
    // Account for bytes outside indexed records as well (hidden local records, stubs,
    // archive padding). This prevents an unindexed payload from receiving complete.
    if (ranges.length === entries.length) {
      let end = 0;
      for (const range of ranges.sort((a, b) => a[0] - b[0])) {
        if (range[0] !== end) gap(s, path, "zip_unindexed_data", "Unindexed/overlapping bytes between local ZIP records");
        end = Math.max(end, range[1]);
      }
      if (end !== entries.directoryOffset) gap(s, path, "zip_unindexed_data", "Unindexed bytes before ZIP central directory");
    }
    if (startErrors !== s.errors.length) c.status = "partial";
  }

  // CFB walks validate sector indices, cycles, lengths and allocation budgets.
  async function analyzeCfb(b, s, path, depth, caps) {
    const malformed = (msg) => gap(s, path, "cfb_structure", msg);
    if (b.length < 512 || u16(b, 28) !== 0xfffe || ![9, 12].includes(u16(b, 30)) || u16(b, 32) !== 6) { malformed("Invalid CFB header/sector sizes"); return; }
    const shift = u16(b, 30), secSize = 1 << shift, sectors = Math.floor(b.length / secSize) - 1;
    if (u16(b, 26) !== (shift === 9 ? 3 : 4)) malformed("CFB version/sector size mismatch");
    if (b.length % secSize) malformed("Truncated CFB sector");
    const sector = (n) => {
      if (n >= sectors) { malformed("CFB sector out of bounds"); return null; }
      return b.subarray((n + 1) * secSize, (n + 2) * secSize);
    };
    const difat = [], seenDif = new Set();
    for (let i = 0; i < 109; i++) { const n = u32(b, 76 + i * 4); if (n < 0xfffffffa) difat.push(n); }
    let ds = u32(b, 68), difCount = 0;
    while (ds < 0xfffffffa) {
      if (seenDif.has(ds) || difCount++ >= Math.min(sectors, u32(b, 72))) { malformed("CFB DIFAT cycle/count mismatch"); break; }
      seenDif.add(ds); const sec = sector(ds); if (!sec) break;
      for (let i = 0; i < secSize / 4 - 1; i++) {
        const n = u32(sec, i * 4); if (n < 0xfffffffa) difat.push(n);
        if (difat.length > sectors) { malformed("Excess CFB DIFAT entries"); break; }
      }
      if (difat.length > sectors) break;
      ds = u32(sec, secSize - 4);
    }
    const nf = u32(b, 44), fat = [], seenFat = new Set();
    if (nf > sectors || difat.length !== nf) malformed("CFB FAT count mismatch");
    for (const n of difat.slice(0, Math.min(nf, sectors))) {
      if (seenFat.has(n)) { malformed("Repeated FAT sector"); continue; } seenFat.add(n);
      const sec = sector(n); if (!sec) continue;
      for (let i = 0; i < secSize && fat.length < sectors; i += 4) fat.push(u32(sec, i));
      if (fat.length >= sectors) {
        if (nf > Math.ceil(sectors / (secSize / 4))) malformed("Excess CFB FAT allocation records ignored");
        break;
      }
    }
    if (!fat.length) { malformed("CFB has no readable FAT"); return; }
    function chain(start, table, max) {
      const out = [], seen = new Set(); let n = start;
      while (n !== 0xfffffffe) {
        if (n >= table.length || n >= max || seen.has(n)) { malformed("CFB chain cycle/invalid link"); break; }
        seen.add(n); out.push(n); n = table[n];
      }
      return out;
    }
    function read(start, size, table = fat, mini = null, label = path) {
      const unit = mini ? 64 : secSize, indexes = chain(start, table, mini ? Math.ceil(mini.length / 64) : sectors);
      const available = indexes.length * unit, n = size === null ? available : size;
      if (!Number.isSafeInteger(n) || n < 0 || n > available) { malformed("CFB stream size exceeds sector chain"); return null; }
      if (!charge(s, label, n, n)) return null;
      const out = new Uint8Array(n); let p = 0;
      for (const idx of indexes) {
        const src = mini ? mini.subarray(idx * 64, idx * 64 + 64) : sector(idx);
        if (!src) return null;
        const take = Math.min(n - p, src.length); out.set(src.subarray(0, take), p); p += take;
        if (p === n) break;
      }
      if (p !== n) { malformed("Short CFB stream"); return null; }
      return out;
    }
    const dir = read(u32(b, 48), null); if (!dir) return;
    const entries = [];
    for (let p = 0; p + 128 <= dir.length; p += 128) {
      const type = dir[p + 66]; if (!type) continue;
      if (entries.length >= s.ctx.limits.objects) { gap(s, path, "object_limit", "CFB directory ceiling reached"); break; }
      const nl = u16(dir, p + 64);
      if (![1, 2, 5].includes(type) || nl < 2 || nl > 64 || nl % 2) { malformed("Invalid CFB directory record"); continue; }
      entries.push({ type, name: utf16le(dir.subarray(p, p + nl - 2)), start: u32(dir, p + 116), size: shift === 12 ? u64(dir, p + 120) : u32(dir, p + 120) });
    }
    const rt = entries.find((e) => e.type === 5);
    if (!rt) malformed("CFB root entry missing");
    let mini = null, mf = [];
    const needsMini = entries.some((e) => e.type === 2 && e.size > 0 && e.size < 4096);
    if (u32(b, 56) !== 4096) malformed("Invalid CFB mini stream cutoff");
    if (needsMini && rt) {
      mini = read(rt.start, rt.size);
      const d = read(u32(b, 60), Math.min(u32(b, 64), sectors) * secSize);
      if (d) for (let p = 0; p + 4 <= d.length; p += 4) mf.push(u32(d, p));
    }
    for (let i = 0; i < entries.length; i++) {
      const e = entries[i], low = e.name.toLowerCase(); if (e.type !== 2) continue;
      const child = childPath(path, e.name, i);
      if (/vbaproject|_vba_project|^vba$/.test(low)) caps.add("macro", "CFB VBA-related stream: " + e.name);
      if (low.includes("equation native")) caps.add("legacy_equation", "Equation Native stream");
      if (/ole10native|^package$/.test(low)) caps.add("ole_package", "CFB package stream: " + e.name);
      if (low.includes("ole2link")) caps.add("ole2link", "CFB OLE2Link stream");
      if (low.includes("encryptedpackage")) { caps.add("encrypted_archive", "Encrypted Office package"); gap(s, child, "office_encrypted", "Encrypted Office stream not decrypted", "unsupported"); }
      if (s.ctx.objects >= s.ctx.limits.objects) { gap(s, child, "object_limit", "Remaining CFB streams omitted"); break; }
      if (depth + 1 > s.ctx.limits.depth) { gap(s, child, "depth_limit", "Remaining CFB streams omitted"); break; }
      let data;
      if (!e.size) data = new Uint8Array(0);
      else if (e.size < 4096) {
        if (!mini || !mf.length) { malformed("Missing CFB mini stream/FAT"); continue; }
        data = read(e.start, e.size, mf, mini, child);
      } else data = read(e.start, e.size, fat, null, child);
      if (!data) continue;
      if (/ole10native|^package$/.test(low)) {
        const m = latin1(data, 4096).match(/[\w .-]{1,120}\.(?:exe|scr|dll|vbs|js|ps1|bat|cmd|hta|lnk|msi)\b/i);
        if (m) caps.add("ole_package_exec", "Package filename capability: " + m[0]);
      }
      await scan(data, e.name, "", depth + 1, s, child, caps, "cfb_stream");
    }
    // VBA decompression/p-code, native Office binary records are not semantically interpreted.
    gap(s, path, "cfb_semantics", "CFB streams extracted; Office binary/VBA semantics not fully parsed");
  }

  // Linear RTF state tokenizer. Numeric parameters, control names and ignored destinations
  // never enter objdata. Binary runs and escaped character bytes are handled explicitly.
  function tokenizeRtf(b, s, path, caps) {
    const objects = [], stack = [];
    let st = { dest: "", ignored: false, star: false, fresh: true, obj: null, cls: null, inObject: false }, text = "", textCount = 0;
    const hex = (v) => v >= 48 && v <= 57 ? v - 48 : v >= 65 && v <= 70 ? v - 55 : v >= 97 && v <= 102 ? v - 87 : -1;
    const knownIgnored = new Set(["fonttbl", "colortbl", "stylesheet", "info", "pict", "shppict", "nonshppict", "themedata", "datastore", "xmlnstbl", "listtable", "listoverridetable"]);
    const knownDest = new Set(["objdata", "objclass", "object", "field", "fldinst", "fldrslt", "result"]);
    function objectByte(o, v) {
      if (o.limited) return;
      if (!charge(s, o.path, 1, o.size + 1)) { o.limited = true; return; }
      if (o.size % 4096 === 0) o.parts.push(new Uint8Array(Math.min(4096, s.ctx.limits.entryBytes - o.size)));
      o.parts[o.parts.length - 1][o.size % 4096] = v; o.size++;
    }
    function literal(v, binary = false) {
      if (st.ignored) return;
      if (st.obj) {
        const o = st.obj;
        if (binary) { if (o.half !== -1) { gap(s, o.path, "rtf_hex", "Odd objdata nibble before binary run"); o.half = -1; } objectByte(o, v); }
        else {
          const n = hex(v);
          if (n >= 0) { if (o.half < 0) o.half = n; else { objectByte(o, o.half * 16 + n); o.half = -1; } }
          else if (![9, 10, 13, 32].includes(v)) gap(s, o.path, "rtf_hex", "Nonhex objdata character ignored");
        }
      } else if (st.cls) { if (st.cls.text.length < 256) st.cls.text += String.fromCharCode(v); }
      else if (textCount++ < s.ctx.limits.textBytes) text += String.fromCharCode(v);
    }
    for (let i = 0; i < b.length;) {
      const v = b[i++];
      if (v === 123) {
        if (stack.length >= s.ctx.limits.rtfGroups) { gap(s, path, "rtf_group_limit", "RTF group nesting ceiling reached"); break; }
        stack.push(st); st = { ...st, fresh: true, star: false }; continue;
      }
      if (v === 125) {
        if (!stack.length) { gap(s, path, "rtf_groups", "Unmatched RTF closing brace"); continue; }
        st = stack.pop(); continue;
      }
      if (v !== 92) { if (![9, 10, 13, 32].includes(v)) st.fresh = false; literal(v); continue; }
      if (i >= b.length) { gap(s, path, "rtf_control", "Truncated RTF escape"); break; }
      const ch = b[i++];
      if (ch === 123 || ch === 125 || ch === 92) { literal(ch); st.fresh = false; continue; }
      if (ch === 39) {
        const hi = hex(b[i]), lo = hex(b[i + 1]); i += 2;
        if (hi < 0 || lo < 0) gap(s, path, "rtf_escape", "Malformed RTF hex character escape"); else literal(hi * 16 + lo);
        continue;
      }
      if (ch === 42) { st.star = true; continue; }
      const alpha = (x) => x >= 65 && x <= 90 || x >= 97 && x <= 122;
      if (!alpha(ch)) continue;
      const start = i - 1; while (i < b.length && alpha(b[i])) i++;
      const word = latin1(b.subarray(start, Math.min(i, start + 64))).toLowerCase();
      let neg = false, num = 0, digits = 0;
      if (b[i] === 45) { neg = true; i++; }
      while (i < b.length && b[i] >= 48 && b[i] <= 57) { if (digits < 10) num = num * 10 + b[i] - 48; digits++; i++; }
      if (b[i] === 32) i++;
      if (neg) num = -num;
      if (st.fresh && (knownIgnored.has(word) || st.star && !knownDest.has(word))) st.ignored = true;
      st.fresh = false; st.star = false;
      if (word === "bin") {
        if (!digits || digits > 9 || num < 0 || num > b.length - i) { gap(s, path, "rtf_bin", "Invalid/truncated RTF binary run"); break; }
        for (let k = 0; k < num; k++) literal(b[i + k], true);
        i += num; continue;
      }
      // Malformed RTF in the wild hides real object groups under a stylesheet/shape
      // destination. Recover only an explicit object group, never arbitrary objdata in
      // an ignored destination. This forensic ambiguity always lowers coverage status.
      if (word === "object") {
        if (st.ignored) gap(s, path, "rtf_hidden_object", "Object group recovered from nominally ignored destination; reader interpretations may differ");
        st.ignored = false; st.inObject = true;
      }
      if (st.inObject && st.ignored && ["objdata", "objupdate", "objautlink", "objlink"].includes(word)) {
        gap(s, path, "rtf_hidden_object", "Object controls recovered from ignored shape destination; interpretation ambiguous");
        if (word === "objdata") st.ignored = false;
        else if (word === "objupdate") caps.add("ole_auto_update", "RTF object update control in ambiguous destination");
        else caps.add("ole2link", "RTF object link control in ambiguous destination");
      }
      if (st.ignored) continue;
      if (word === "objdata") {
        caps.add("rtf_objdata", "RTF objdata destination");
        if (objects.length >= Math.max(0, s.ctx.limits.objects - s.ctx.objects)) { gap(s, path, "object_limit", "RTF object ceiling reached"); break; }
        const o = { path: childPath(path, "objdata", objects.length), parts: [], size: 0, half: -1, limited: false };
        objects.push(o); st.obj = o; st.dest = word;
      } else if (word === "objclass") {
        if (objects.length >= Math.max(0, s.ctx.limits.objects - s.ctx.objects)) { gap(s, path, "object_limit", "RTF class/object ceiling reached"); break; }
        st.cls = { text: "" }; objects.push({ classOnly: st.cls });
      }
      else if (word === "objupdate") caps.add("ole_auto_update", "RTF objupdate control");
      else if (word === "objautlink" || word === "objlink") caps.add("ole2link", "RTF linked object control");
      else if (word === "u" && (st.obj || st.cls)) gap(s, path, "rtf_unicode_destination", "Unicode fallback in object destination not interpreted");
    }
    if (stack.length) gap(s, path, "rtf_groups", "Unclosed or truncated RTF groups");
    if (textCount > s.ctx.limits.textBytes) gap(s, path, "text_byte_limit", "RTF visible text extraction capped");
    collectUrls(text, s, path);
    if (/\bDDEAUTO\b|\bDDE\b/i.test(text)) caps.add("dde", "RTF field DDE token");
    if (/\bINCLUDETEXT\b|\bINCLUDEPICTURE\b/i.test(text)) caps.add("field_include", "RTF include field token");
    const out = [];
    for (const o of objects) {
      if (o.classOnly) { oleClassCaps(o.classOnly.text.trim(), caps, "RTF objclass"); continue; }
      if (o.half >= 0) gap(s, o.path, "rtf_hex", "Odd trailing objdata nibble");
      const data = new Uint8Array(o.size); let p = 0;
      for (const a of o.parts) { const n = Math.min(a.length, o.size - p); data.set(a.subarray(0, n), p); p += n; }
      if (!o.size) gap(s, o.path, "rtf_empty_objdata", "RTF object destination yielded no bytes");
      out.push({ bytes: data, path: o.path });
    }
    return out;
  }
  function ole1Info(b) {
    // OLE1 header: version, format, counted class string, topic/item strings, native size.
    if (b.length < 12 || ![0x500, 0x501].includes(u32(b, 0)) || ![1, 2].includes(u32(b, 4))) return null;
    let p = 8; const strings = [];
    for (let i = 0; i < 3; i++) {
      if (p + 4 > b.length) return { invalid: true };
      const n = u32(b, p); p += 4;
      if (n > b.length - p || i === 0 && n > 256) return { invalid: true };
      strings.push(latin1(b.subarray(p, p + Math.min(n, 256))).replace(/\x00+$/, "")); p += n;
    }
    if (u32(b, 4) === 1) return { cls: strings[0], link: true };
    if (p + 4 > b.length) return { cls: strings[0], invalid: true };
    const n = u32(b, p); p += 4;
    return { cls: strings[0], invalid: n > b.length - p, data: b.subarray(p, Math.min(b.length, p + n)), tail: p + n < b.length };
  }
  async function analyzeRtf(b, s, path, depth, caps) {
    const objects = tokenizeRtf(b, s, path, caps);
    for (const o of objects) {
      if (o.bytes.length) caps.add("embedded_ole", "RTF object data: " + o.bytes.length + " decoded bytes");
      await scan(o.bytes, "objdata.bin", "", depth + 1, s, o.path, caps, "rtf_object");
    }
  }

  function analyzeHtml(b, s, path, caps) {
    const text = textOf(b, s, path, "HTML"), scripts = [];
    for (const m of text.matchAll(/<script\b[^>]*>([\s\S]*?)(?:<\/script\s*>|$)/gi)) scripts.push(m[1]);
    if (scripts.length || /\bon(?:load|error|click|mouseover)\s*=|javascript:/i.test(text)) caps.add("html_active", "HTML script/event capability");
    if (/<(?:iframe|object|embed)\b|http-equiv\s*=\s*["']?refresh/i.test(text)) caps.add("html_active", "HTML frame/object/redirect capability");
    const js = scripts.join("\n");
    const decode = /\batob\s*\(|\bfromBase64String\s*\(|\bUint8Array\s*\(/i.test(js);
    const blob = /\bnew\s+Blob\s*\(/i.test(js);
    const delivery = /\bcreateObjectURL\s*\(|\bmsSave(?:OrOpen)?Blob\s*\(|\.download\s*=|\.click\s*\(/i.test(js);
    if (decode && blob && delivery) caps.add("html_smuggling", "Correlated script decode + Blob + file-delivery primitives (static heuristic)");
    // Base64 images and mere atob demonstrations are not smuggling evidence.
    if (scripts.length) gap(s, path, "html_dynamic_semantics", "Script capability detected; dynamic/obfuscated JS not evaluated");
    collectUrls(text, s, path);
  }
  function pdfNames(text) {
    // Strip strings/comments before recognizing name tokens. Do not match names in prose.
    let out = "", depth = 0, hex = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (depth) { if (c === "\\") i++; else if (c === "(") depth++; else if (c === ")") depth--; continue; }
      if (hex) { if (c === ">") hex = false; continue; }
      if (c === "%") { while (i < text.length && text[i] !== "\n" && text[i] !== "\r") i++; out += " "; continue; }
      if (c === "(") { depth = 1; out += " "; continue; }
      if (c === "<" && text[i + 1] !== "<") { hex = true; out += " "; continue; }
      if (c === "<" && text[i + 1] === "<") { out += "<<"; i++; continue; }
      out += c;
    }
    return out.replace(/#([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
  }
  function pdfCaps(text, caps) {
    const names = pdfNames(text), has = (v) => new RegExp("/" + v + "(?=[\\s/<>\\[\\](){}%]|$)").test(names);
    if (has("JavaScript") || has("JS")) caps.add("pdf_js", "PDF JavaScript name/action capability");
    // OpenAction may be a normal destination array or GoTo. Only Launch/JS earns execution risk.
    if (has("Launch")) caps.add("pdf_launch", "PDF Launch action capability");
    if (has("EmbeddedFile") || has("RichMedia")) caps.add("pdf_embedded", "PDF embedded file/media capability");
    if (has("XFA")) caps.add("pdf_xfa", "PDF XFA capability");
    if (has("Encrypt")) caps.add("pdf_encrypted", "PDF encryption dictionary");
    return names;
  }
  async function analyzePdf(b, s, path, depth, caps) {
    const text = textOf(b, s, path, "PDF syntax");
    collectUrls(text, s, path);
    pdfCaps(text, caps);
    let pos = 0, n = 0;
    while (pos < text.length) {
      const m = /\bstream(?:\r\n|\n|\r)/g; m.lastIndex = pos; const hit = m.exec(text); if (!hit) break;
      const start = m.lastIndex, end = text.indexOf("endstream", start);
      if (end < 0) { gap(s, path, "pdf_stream_bounds", "Unterminated PDF stream"); break; }
      const child = childPath(path, "pdf-stream", n++);
      if (s.ctx.objects >= s.ctx.limits.objects || depth + 1 > s.ctx.limits.depth) { gap(s, child, "pdf_stream_limit", "PDF object/depth ceiling reached"); break; }
      const dictStart = text.lastIndexOf("<<", hit.index), dict = text.slice(Math.max(0, dictStart), hit.index), names = pdfNames(dict);
      const lm = /\/Length\s+(\d+)(?![\d])\b/.exec(names);
      let stop = end;
      if (lm && !new RegExp("/Length\\s+" + lm[1] + "\\s+\\d+\\s+R\\b").test(names)) {
        stop = start + Number(lm[1]);
        if (stop > end || !/^\s*$/.test(text.slice(stop, end))) { gap(s, child, "pdf_stream_length", "PDF stream length/end marker disagreement"); stop = end; }
      } else gap(s, child, "pdf_indirect_length", "Indirect/missing PDF stream length; delimiter extraction is heuristic");
      let data = b.subarray(start, stop);
      const filters = [...names.matchAll(/\/(?:FlateDecode|ASCIIHexDecode|ASCII85Decode|LZWDecode|RunLengthDecode|DCTDecode|JPXDecode|CCITTFaxDecode|JBIG2Decode|Crypt)\b/g)];
      if (/\/Filter\b/.test(names)) {
        if (filters.length === 1 && filters[0][0] === "/FlateDecode" && !/\/DecodeParms\b/.test(names)) data = await inflate(data, "deflate", s, child);
        else { gap(s, child, "pdf_filter", "PDF filter chain/parameters unsupported", "unsupported"); data = null; }
      } else if (!charge(s, child, data.length, data.length)) data = null;
      if (data) { pdfCaps(textOf(data, s, child, "Decoded PDF stream"), caps); await scan(data, "pdf-stream.bin", "", depth + 1, s, child, caps, "pdf_stream"); }
      pos = end + 9;
    }
    if (caps.has("pdf_encrypted")) gap(s, path, "pdf_encrypted", "Encrypted PDF content not decrypted", "unsupported");
    if (/\/ObjStm\b|\/XRef\b/.test(pdfNames(text))) gap(s, path, "pdf_object_resolution", "Compressed PDF object/xref streams inspected lexically; reference graph not fully resolved");
    if (!/%%EOF\s*$/.test(text)) gap(s, path, "pdf_structure", "PDF EOF missing or beyond text inspection ceiling");
    // A supported ordinary PDF can complete this bounded inspection profile. Scope
    // explicitly avoids claiming a renderer, a full reference graph or behavioral proof.
    cover(s, path + "#pdf-profile", "pdf", Math.min(b.length, s.ctx.limits.textBytes),
      "PDF name/action tokens and bounded plain/Flate streams; no rendering, JS execution, signature or full reference-graph validation");
  }
  function imageDimensions(b, ext) {
    if (ext === ".png" && b.length >= 24 && u32(b, 0) === 0x474e5089) {
      const v = new DataView(b.buffer, b.byteOffset, b.byteLength); return [v.getUint32(16), v.getUint32(20)];
    }
    if (ext === ".gif" && b.length >= 10) return [u16(b, 6), u16(b, 8)];
    if ([".jpg", ".jpeg"].includes(ext) && b[0] === 255 && b[1] === 216) {
      for (let p = 2; p + 4 < b.length;) {
        if (b[p++] !== 255) break;
        const mark = b[p++]; if (mark === 216 || mark === 217) continue;
        const n = b[p] * 256 + b[p + 1]; if (n < 2 || p + n > b.length) break;
        if ([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf].includes(mark) && n >= 7)
          return [b[p + 5] * 256 + b[p + 6], b[p + 3] * 256 + b[p + 4]];
        p += n;
      }
    }
    return null;
  }
  async function decodeQr(b, name, mime, s, path, caps) {
    if (typeof root.jsQR !== "function" || typeof root.createImageBitmap !== "function" || typeof root.OffscreenCanvas !== "function") {
      gap(s, path, "qr_unavailable", "QR decoder/image APIs unavailable", "unsupported"); return;
    }
    const dim = imageDimensions(b, extOf(name));
    if (!dim || !dim[0] || !dim[1] || dim[0] * dim[1] > s.ctx.limits.imagePixels) {
      gap(s, path, "image_pixel_limit", "Image dimensions unsupported or exceed pixel ceiling"); return;
    }
    let bmp;
    try {
      bmp = await root.createImageBitmap(new Blob([b], { type: mime || "image/" + extOf(name).slice(1) }));
      if (bmp.width * bmp.height > s.ctx.limits.imagePixels) { gap(s, path, "image_pixel_limit", "Decoded image exceeds pixel ceiling"); return; }
      const cv = new root.OffscreenCanvas(bmp.width, bmp.height), ctx = cv.getContext("2d");
      ctx.drawImage(bmp, 0, 0); const img = ctx.getImageData(0, 0, bmp.width, bmp.height);
      const res = root.jsQR(img.data, bmp.width, bmp.height, { inversionAttempts: "attemptBoth" });
      if (res && res.data && /^https?:\/\//i.test(res.data) && res.data.length <= 4096) { s.qr.add(res.data); caps.add("qr_url", "QR URL"); }
      cover(s, path + "#qr", "qr", b.length, "One QR decode over first image frame");
      s.parsed++;
      if ([".gif", ".tif", ".tiff", ".webp"].includes(extOf(name))) gap(s, path, "image_frames", "Additional image frames are not inspected");
    } catch (err) { gap(s, path, "qr_decode", "Image/QR decode failed: " + String(err.message || err).slice(0, 100)); }
    finally { if (bmp) bmp.close(); }
  }

  async function scan(b, name, mime, depth, s, path, caps, role = "raw") {
    if (!claimObject(s, path, depth)) return;
    if (s.seen.has(path)) return; s.seen.add(path);
    const startErrors = s.errors.length, mg = magic(b), ext = extOf(name);
    const cov = cover(s, path, mg === "unknown" ? ext || role : mg, b.length, "Static capability inspection; no content execution");
    if (s.ctx.onArtifact) {
      try { await s.ctx.onArtifact({ bytes: b, path, kind: mg === "unknown" ? role : mg }); }
      catch (err) { gap(s, path, "artifact_hook", "Artifact scanner failed: " + String(err.message || err).slice(0, 160)); }
    }
    nameCaps(name, caps);
    if (saneExec(name)) caps.add("exec_direct", "Executable/script filename capability: " + name);
    if (mg === "pe") caps.add(depth ? "embedded_pe" : "exec_direct", "Validated DOS/PE/COFF/optional/section headers: " + path);
    if (ext === ".pdf" && mg !== "pdf" || /\.(?:docx|xlsx|pptx|docm|xlsm|pptm)$/.test(ext) && mg !== "zip") caps.add("type_mismatch", "Filename/content mismatch: " + name + " / " + mg);
    if (mg === "pe" && /\.(?:jpe?g|png|gif|webp)$/.test(ext)) caps.add("type_mismatch", "Image filename contains validated PE");
    try {
      if (mg === "zip") { s.parsed++; await analyzeZip(b, s, path, depth, caps); }
      else if (mg === "rtf") { s.parsed++; await analyzeRtf(b, s, path, depth, caps); }
      else if (mg === "ole") { s.parsed++; await analyzeCfb(b, s, path, depth, caps); }
      else if (mg === "pdf") { s.parsed++; await analyzePdf(b, s, path, depth, caps); }
      else if (["html", "svg"].includes(mg) || [".html", ".htm", ".svg"].includes(ext)) { s.parsed++; analyzeHtml(b, s, path, caps); }
      else if (mg === "lnk" || ext === ".lnk") {
        s.parsed++; const txt = textOf(b, s, path, "LNK strings"), both = (txt + "\n" + utf16le(b.subarray(0, s.ctx.limits.textBytes))).toLowerCase();
        const hit = RULES.script_markers.find((m) => both.includes(m)); if (hit) caps.add("lnk_exec", "LNK command string: " + hit);
        if (/https?:\/\/|\\\\[a-z0-9_.-]+\\/i.test(both)) caps.add("lnk_remote", "LNK remote target string");
        collectUrls(both, s, path); gap(s, path, "lnk_semantics", "LNK strings inspected; Shell Link target blocks not fully resolved");
      } else if (mg === "pe" || sets().script.has(ext)) {
        s.parsed++; collectUrls(textOf(b, s, path), s, path);
        gap(s, path, mg === "pe" ? "executable_semantics" : "script_semantics", "Dangerous capability by policy; executable behavior not established or evaluated");
      } else {
        const ole = ole1Info(b);
        if (ole) {
          s.parsed++; oleClassCaps(ole.cls || "", caps, "OLE1 class");
          if (ole.link) caps.add("ole2link", "OLE1 linked object");
          if (ole.invalid) gap(s, path, "ole1_structure", "Truncated or invalid OLE1 header/native size");
          if (ole.data && charge(s, path, ole.data.length, ole.data.length)) await scan(ole.data, "native.bin", "", depth + 1, s, childPath(path, "native", 0), caps, "ole_native");
          if (ole.tail) gap(s, path, "ole1_presentation", "OLE1 trailing presentation data not separately decoded");
        } else if (/\.(?:png|jpe?g|gif|bmp|webp|tiff?)$/.test(ext) || /^image\//.test(mime)) {
          await decodeQr(b, name, mime, s, path, caps);
        } else if (["rar", "7z", "iso", "onenote"].includes(mg) || /\.(?:rar|7z|cab|tar|gz|bz2|xz|iso|img|vhdx?|one|zip|docx|xlsx|pptx|doc|xls|ppt|rtf)$/.test(ext)) {
          const id = mg === "iso" || /\.(?:iso|img|vhdx?)$/.test(ext) ? "iso_container" : mg === "onenote" || ext === ".one" ? "onenote_embedded" : "uninspected_archive";
          caps.add(id, "Uninspected container format: " + (mg === "unknown" ? ext : mg));
          if (embeddedPe(b) >= 0) caps.add("embedded_pe", "Validated embedded PE in opaque container");
          gap(s, path, "unsupported_container", "Container content not decoded: " + (mg === "unknown" ? ext : mg), "unsupported");
        } else if (/\.(?:txt|csv|xml|json|md|log|rels)$/.test(ext) || /^text\//.test(mime)) {
          s.parsed++; const txt = textOf(b, s, path); collectUrls(txt, s, path);
          if (/<!DOCTYPE|<!ENTITY/i.test(txt)) gap(s, path, "xml_entities", "XML entity expansion intentionally unsupported");
          // Mentioning PowerShell in educational text is not an executable capability.
        } else if (role === "pdf_stream") {
          s.parsed++; collectUrls(textOf(b, s, path, "PDF decoded stream"), s, path);
          if (embeddedPe(b) >= 0) caps.add("embedded_pe", "Validated embedded PE in PDF stream");
        } else if (["cfb_stream", "rtf_object", "ole_native", "embedded"].includes(role)) {
          if (embeddedPe(b) >= 0) caps.add("embedded_pe", "Validated embedded PE in extracted object");
          const idx = findBytes(b, CFB_MAGIC);
          if (idx > 0 && charge(s, path, b.length - idx, b.length - idx)) {
            caps.add("embedded_ole", "CFB header inside extracted object");
            await scan(b.subarray(idx), "embedded.ole", "", depth + 1, s, childPath(path, "embedded.ole", idx), caps, "embedded");
          }
          collectUrls(textOf(b, s, path), s, path);
          gap(s, path, "opaque_object", "Extracted binary object scanned for headers/URLs; internal semantics unknown", "unsupported");
        } else gap(s, path, "unsupported_format", "No static parser for this attachment format", "unsupported");
      }
    } catch (err) { gap(s, path, "parser_error", "Static parser failed: " + String(err.message || err).slice(0, 160)); }
    if (s.errors.length > startErrors) cov.status = s.parsed ? "partial" : statusOf(s);
  }
  function decodeInput(a, s, path) {
    if (!a || typeof a !== "object") { gap(s, path, "input_missing", "Attachment object missing", "error"); return null; }
    if (a.bytes instanceof Uint8Array) {
      if (a.bytes.length > s.ctx.limits.inputBytes || s.ctx.inputBytes + a.bytes.length > s.ctx.limits.totalInputBytes) { gap(s, path, "input_byte_limit", "Input byte ceiling reached"); return null; }
      s.ctx.inputBytes += a.bytes.length; return a.bytes;
    }
    const value = a.data === undefined ? a.data_b64 : a.data;
    if (typeof value !== "string") { gap(s, path, "base64_missing", "Attachment base64 content missing", "error"); return null; }
    // Also bound encoded allocation, including whitespace, before copying/decoding.
    if (value.length > Math.ceil(s.ctx.limits.inputBytes / 3) * 4 + 8192) { gap(s, path, "input_byte_limit", "Encoded input exceeds ceiling"); return null; }
    const clean = value.replace(/[\t\r\n ]/g, "");
    let pad = 0, invalid = false;
    for (let i = 0; i < clean.length; i++) {
      const c = clean.charCodeAt(i);
      if (c === 61) pad++;
      else if (pad || !(c >= 65 && c <= 90 || c >= 97 && c <= 122 || c >= 48 && c <= 57 || c === 43 || c === 47)) { invalid = true; break; }
    }
    if (invalid || pad > 2 || clean.length % 4 === 1 || pad && clean.length % 4 !== 0) { gap(s, path, "base64_invalid", "Malformed base64 input", "error"); return null; }
    const size = Math.floor(clean.length * 3 / 4) - pad;
    if (size > s.ctx.limits.inputBytes || s.ctx.inputBytes + size > s.ctx.limits.totalInputBytes) { gap(s, path, "input_byte_limit", "Decoded input exceeds byte ceiling"); return null; }
    try {
      const bin = root.atob(clean), data = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) data[i] = bin.charCodeAt(i);
      s.ctx.inputBytes += data.length; return data;
    } catch { gap(s, path, "base64_invalid", "Base64 decoder rejected input", "error"); return null; }
  }
  async function sha256(b, s, path) {
    if (!root.crypto || !root.crypto.subtle) { gap(s, path, "hash_unavailable", "SHA-256 API unavailable"); return ""; }
    try { const h = new Uint8Array(await root.crypto.subtle.digest("SHA-256", b)); return [...h].map((v) => v.toString(16).padStart(2, "0")).join(""); }
    catch { gap(s, path, "hash_error", "SHA-256 failed"); return ""; }
  }
  async function one(a, ctx, index) {
    const s = state(ctx), name = Array.from(String(a && a.filename || "(adsiz)").toWellFormed()).slice(0, 1024).join(""), mime = String(a && a.mime || "application/octet-stream").slice(0, 256);
    const caps = Caps(ctx.onEvidence ? (current) => {
      try { ctx.onEvidence({filename:name,risk:riskOf(current),capabilities:current.list(),status:"partial"}); }
      catch (e) { gap(s,"$"+index,"evidence_hook",String(e.message || e)); }
    } : null);
    const path = "$" + index + ":" + encodeURIComponent(name), data = decodeInput(a, s, path);
    let hash = "", kind = extOf(name) || "unknown";
    if (data) { s.inputBytes = data.length; kind = magic(data); hash = await sha256(data, s, path); await scan(data, name, mime, 0, s, path, caps); }
    else cover(s, path, kind, 0, "Input content unavailable or rejected before decoding").status = statusOf(s);
    const list = caps.list();
    const inspectionStatus = statusOf(s);
    const observedRisk = riskOf(caps);
    return { filename: name, mime, size: data ? data.length : 0, sha256: hash, kind,
      engine_version: ENGINE_VERSION, status: inspectionStatus, errors: s.errors, coverage: s.coverage,
      counters: { input_bytes: s.inputBytes, expanded_bytes: ctx.expanded - s.expandedStart, objects: ctx.objects - s.objectsStart },
      risk: !observedRisk && (inspectionStatus === "error" || inspectionStatus === "unsupported") ? null : observedRisk,
      risk_model: "ordinal-capability-policy", risk_groups: riskGroups(caps),
      capabilities: list, indicators: list.map((c) => c.id), reasons: [...new Set(list.flatMap((c) => c.evidence))],
      urls: [...s.urls], qr_urls: [...s.qr] };
  }
  async function analyzeOne(a, options = {}) { return one(a, context(options), 0); }
  async function analyzeAll(list, options = {}) {
    const ctx = context(options), items = [], errors = [], coverage = [], reasons = [], urls = new Set(), qr = new Set(), caps = Caps();
    if (!Array.isArray(list)) errors.push({ path: "$", code: "input_list", message: "Attachment list must be an array", status: "error" });
    else {
      for (let i = 0; i < Math.min(list.length, ctx.limits.inputs); i++) {
        const item = await one(list[i], ctx, i); items.push(item); errors.push(...item.errors); coverage.push(...item.coverage);
        reasons.push(...item.reasons.map((r) => item.filename + ": " + r));
        for (const c of item.capabilities) for (const e of c.evidence) caps.add(c.id, e);
        for (const u of item.urls) urls.add(u); for (const u of item.qr_urls) qr.add(u);
        if (typeof options.onProgress === "function") {
          try { await options.onProgress({ items: [...items], max_risk: Math.max(0, ...items.map(i => i.risk)),
            reasons: [...reasons], errors: [...errors], urls: [...urls], qr_urls: [...qr], status: "partial" }); }
          catch (e) { errors.push({path:"$",code:"progress_hook",message:String(e.message || e),status:"partial"}); }
        }
      }
      if (list.length > ctx.limits.inputs) errors.push({ path: "$", code: "input_count_limit", message: (list.length - ctx.limits.inputs) + " attachment(s) omitted by input count ceiling", status: "partial" });
    }
    let status = "complete";
    if (errors.length) status = !items.length && errors.every((e) => e.status === "error") ? "error" :
      items.length && items.every((i) => i.status === "error") && errors.every((e) => e.status === "error") ? "error" :
      items.length && items.every((i) => i.status === "unsupported") && errors.every((e) => e.status === "unsupported") ? "unsupported" : "partial";
    return { engine_version: ENGINE_VERSION, status, errors, coverage, limits: ctx.limits,
      counters: { inputs_requested: Array.isArray(list) ? list.length : 0, inputs_scanned: items.length, input_bytes: ctx.inputBytes, expanded_bytes: ctx.expanded, objects: ctx.objects },
      max_risk: (status === "error" || status === "unsupported") && !items.some(i => i.risk > 0) ? null : Math.max(0, ...items.map((i) => i.risk)),
      risk: (status === "error" || status === "unsupported") && !items.some(i => i.risk > 0) ? null : Math.max(0, ...items.map((i) => i.risk)),
      risk_model: "ordinal-capability-policy", capabilities: caps.list(), items, reasons, urls: [...urls], qr_urls: [...qr] };
  }
  return { init, analyzeOne, analyzeAll, engine_version: ENGINE_VERSION, limits: LIMITS,
    _magic: magic, _validPe: validPe, _zipEntries: zipEntries, _readEntry: readEntry,
    _riskOf: riskOf, _rules: () => RULES, _crc32: crc32 };
});
