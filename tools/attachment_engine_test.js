/* Inert static-parser regression fixtures. Never evaluates attachment content.
 * node tools/attachment_engine_test.js [--rfq [directory]]
 */
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const zlib = require("node:zlib");
const engine = require("../extension/lib/attachments.js");
const rules = require("../extension/data/attachment_rules.json");
const b = (v) => Buffer.isBuffer(v) ? v : Buffer.from(v, "latin1");
function attachment(filename, bytes) { return { filename, data: b(bytes).toString("base64") }; }
function zip(files, opts = {}) {
  const local = [], central = []; let offset = 0;
  for (const file of files) {
    const name = Buffer.from(file.name), data = b(file.data), method = file.method || 0;
    const compressed = method === 8 ? zlib.deflateRawSync(data) : data;
    const flags = file.flags || 0, crc = file.crc === undefined ? engine._crc32(data) : file.crc;
    const usize = file.usize === undefined ? data.length : file.usize;
    const lh = Buffer.alloc(30), cd = Buffer.alloc(46);
    lh.writeUInt32LE(0x04034b50); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(flags, 6); lh.writeUInt16LE(method, 8);
    lh.writeUInt32LE(crc, 14); lh.writeUInt32LE(compressed.length, 18); lh.writeUInt32LE(usize, 22); lh.writeUInt16LE(name.length, 26);
    cd.writeUInt32LE(0x02014b50); cd.writeUInt16LE(20, 4); cd.writeUInt16LE(20, 6); cd.writeUInt16LE(flags, 8); cd.writeUInt16LE(method, 10);
    cd.writeUInt32LE(crc, 16); cd.writeUInt32LE(compressed.length, 20); cd.writeUInt32LE(usize, 24); cd.writeUInt16LE(name.length, 28); cd.writeUInt32LE(offset, 42);
    if (file.localMethod !== undefined) lh.writeUInt16LE(file.localMethod, 8);
    if (file.localCrc !== undefined) lh.writeUInt32LE(file.localCrc, 14);
    const descriptor = flags & 8 ? Buffer.alloc(16) : Buffer.alloc(0);
    if (descriptor.length) { descriptor.writeUInt32LE(0x08074b50); descriptor.writeUInt32LE(crc, 4); descriptor.writeUInt32LE(compressed.length, 8); descriptor.writeUInt32LE(usize, 12); }
    local.push(lh, name, compressed, descriptor); central.push(cd, name);
    offset += lh.length + name.length + compressed.length + descriptor.length;
  }
  if (opts.unindexed) { const extra = Buffer.from("INERT"); local.push(extra); offset += extra.length; }
  const directory = Buffer.concat(central), end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50); end.writeUInt16LE(files.length, 8); end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(directory.length, 12); end.writeUInt32LE(offset, 16);
  if (opts.badDirectory) end.writeUInt32LE(offset + 1, 16);
  return Buffer.concat([...local, directory, end]);
}
function inertPe() {
  const out = Buffer.alloc(512); out.write("MZ"); out.writeUInt32LE(128, 60); out.write("PE\0\0", 128);
  out.writeUInt16LE(0x14c, 132); out.writeUInt16LE(1, 134); out.writeUInt16LE(224, 148); out.writeUInt16LE(0x10b, 152);
  return out; // Header-only inert bytes, never executable code.
}
function ole1(cls, data) {
  const name = Buffer.from(cls + "\0"), header = Buffer.alloc(12), tail = Buffer.alloc(12);
  header.writeUInt32LE(0x501); header.writeUInt32LE(2, 4); header.writeUInt32LE(name.length, 8);
  tail.writeUInt32LE(data.length, 8); return Buffer.concat([header, name, tail, data]);
}
function cfbFixture(cycle = false) {
  // Header + FAT + one directory + one 4096-byte regular stream.
  const out = Buffer.alloc(512 * 11), END = 0xfffffffe, FREE = 0xffffffff;
  Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]).copy(out);
  out.writeUInt16LE(3, 26); out.writeUInt16LE(0xfffe, 28); out.writeUInt16LE(9, 30); out.writeUInt16LE(6, 32);
  out.writeUInt32LE(1, 44); out.writeUInt32LE(1, 48); out.writeUInt32LE(4096, 56);
  out.writeUInt32LE(END, 60); out.writeUInt32LE(END, 68);
  for (let p = 76; p < 512; p += 4) out.writeUInt32LE(FREE, p); out.writeUInt32LE(0, 76);
  for (let p = 512; p < 1024; p += 4) out.writeUInt32LE(FREE, p);
  out.writeUInt32LE(0xfffffffd, 512); out.writeUInt32LE(cycle ? 1 : END, 516);
  for (let n = 2; n <= 9; n++) out.writeUInt32LE(n === 9 ? END : n + 1, 512 + n * 4);
  function entry(off, name, type, start, size) {
    Buffer.from(name + "\0", "utf16le").copy(out, off); out.writeUInt16LE((name.length + 1) * 2, off + 64);
    out[off + 66] = type; out.writeUInt32LE(start, off + 116); out.writeUInt32LE(size, off + 120);
  }
  entry(1024, "Root Entry", 5, END, 0); entry(1152, "inert.txt", 2, 2, 4096);
  out.write("Inert CFB text fixture", 1536); return out;
}
const hasError = (r, code) => r.errors.some((e) => e.code === code);
let count = 0;
async function test(name, fn) { await fn(); count++; console.log("PASS", name); }
async function main() {
  await test("first call initializes extension sets correctly", async () => {
    const r = await engine.analyzeOne(attachment("inert.js", "// inert fixture"));
    assert(r.indicators.includes("exec_direct")); assert.equal(r.risk, 95);
  });
  engine.init(rules);
  await test("stable empty-list and plain-text schema", async () => {
    const empty = await engine.analyzeAll([]); assert.equal(empty.status, "complete"); assert.equal(empty.risk, 0);
    const r = await engine.analyzeAll([attachment("hello.txt", "Hello https://example.test/path")]);
    assert.equal(r.status, "complete"); assert.equal(r.max_risk, 0); assert.equal(r.engine_version, "3.0.0");
    assert.deepEqual(r.urls, ["https://example.test/path"]); assert(r.items[0].sha256.length === 64);
    for (const key of ["errors", "coverage", "capabilities", "items", "urls", "qr_urls"]) assert(Array.isArray(r[key]));
  });
  await test("missing, malformed and omitted base64 never clean", async () => {
    for (const input of [{ filename: "missing.txt" }, { filename: "bad.txt", data: "!!!!" }, null]) {
      const r = await engine.analyzeOne(input); assert.equal(r.status, "error"); assert(r.errors.length);
    }
    const mixed = await engine.analyzeAll([attachment("ok.txt", "safe"), { filename: "missing" }]);
    assert.equal(mixed.status, "partial"); assert.equal(mixed.items.length, 2);
    const countLimit = await engine.analyzeAll([attachment("a.txt", "a"), attachment("b.txt", "b")], { limits: { inputs: 1 } });
    assert(hasError(countLimit, "input_count_limit")); assert.equal(countLimit.status, "partial");
    assert.equal((await engine.analyzeAll(null)).status, "error");
    assert.equal((await engine.analyzeOne(attachment("empty.txt", ""))).status, "complete");
  });
  await test("input and total-input ceilings visible before decode", async () => {
    const r = await engine.analyzeOne(attachment("big.txt", "12345"), { limits: { inputBytes: 4 } }); assert(hasError(r, "input_byte_limit"));
    const all = await engine.analyzeAll([attachment("a.txt", "123"), attachment("b.txt", "123")], { limits: { totalInputBytes: 5 } });
    assert(hasError(all, "input_byte_limit")); assert.equal(all.counters.input_bytes, 3);
    const lowered = await engine.analyzeAll([], { limits: { inputBytes: Number.MAX_SAFE_INTEGER } });
    assert.equal(lowered.limits.inputBytes, engine.limits.inputBytes);
  });
  await test("educational TXT and base64 image HTML avoid false alarms", async () => {
    const txt = await engine.analyzeOne(attachment("lesson.txt", "PowerShell and Invoke-Expression are discussed in this tutorial."));
    assert.equal(txt.risk, 0); assert(!txt.indicators.includes("script_text"));
    const html = await engine.analyzeOne(attachment("logo.html", '<html><img src="data:image/png;base64,' + "A".repeat(12000) + '"></html>'));
    assert.equal(html.risk, 0); assert(!html.indicators.includes("html_smuggling"));
    const demo = await engine.analyzeOne(attachment("lesson.html", "<html><script>const example=atob('aGk=');</script></html>"));
    assert(!demo.indicators.includes("html_smuggling")); assert(demo.indicators.includes("html_active"));
    const delivery = await engine.analyzeOne(attachment("delivery.html", "<html><script>atob('aGk='); new Blob([]); URL.createObjectURL(x);</script></html>"));
    assert(delivery.indicators.includes("html_smuggling")); assert.equal(delivery.risk, 75);
  });
  await test("PE validation rejects MZ alone and accepts coherent headers", async () => {
    const mz = Buffer.from("MZ harmless marker only"); assert.equal(engine._magic(mz), "unknown");
    assert.equal(engine._magic(inertPe()), "pe");
    const r = await engine.analyzeOne(attachment("inert.rtf", "{\\rtf1{\\object{\\*\\objdata " + mz.toString("hex") + "}}}"));
    assert(!r.indicators.includes("embedded_pe"));
    const yes = await engine.analyzeOne(attachment("inert.rtf", "{\\rtf1{\\object{\\*\\objdata " + inertPe().toString("hex") + "}}}"));
    assert(yes.indicators.includes("embedded_pe"));
  });
  await test("ZIP store/deflate, CRC, descriptor and local consistency", async () => {
    for (const method of [0, 8]) {
      const r = await engine.analyzeOne(attachment("ok.zip", zip([{ name: "ok.txt", data: "safe", method }])));
      assert.equal(r.status, "complete", JSON.stringify(r.errors));
    }
    const desc = await engine.analyzeOne(attachment("desc.zip", zip([{ name: "ok.txt", data: "safe", flags: 8, method: 8 }])));
    assert.equal(desc.status, "complete", JSON.stringify(desc.errors));
    for (const [file, code] of [[{ crc: 0 }, "zip_crc"], [{ localMethod: 8 }, "zip_local_mismatch"], [{ usize: 1 }, "zip_size_mismatch"]]) {
      const r = await engine.analyzeOne(attachment("bad.zip", zip([{ name: "ok.txt", data: "safe", ...file }])));
      assert(hasError(r, code)); assert.equal(r.status, "partial");
    }
    const directory = await engine.analyzeOne(attachment("bad.zip", zip([], { badDirectory: true })));
    assert(hasError(directory, "zip_directory_bounds"));
    const unindexed = await engine.analyzeOne(attachment("hidden.zip", zip([{ name: "ok.txt", data: "safe" }], { unindexed: true })));
    assert(hasError(unindexed, "zip_unindexed_data")); assert.equal(unindexed.status, "partial");
    const empty = await engine.analyzeOne(attachment("empty.zip", zip([]))); assert.equal(empty.status, "complete");
    const unsupported = await engine.analyzeOne(attachment("method.zip", zip([{ name: "x.txt", data: "safe", method: 99 }])));
    assert(hasError(unsupported, "zip_method"));
    const encrypted = await engine.analyzeOne(attachment("locked.zip", zip([{ name: "secret.txt", data: "safe", flags: 1 }])));
    assert(hasError(encrypted, "zip_encrypted")); assert.equal(encrypted.status, "partial");
  });
  await test("actual streaming expansion cap defeats understated usize", async () => {
    const bytes = zip([{ name: "large.txt", data: Buffer.alloc(500000, 65), method: 8, usize: 1 }]);
    const r = await engine.analyzeOne(attachment("large.zip", bytes), { limits: { entryBytes: 1024 } });
    assert(hasError(r, "entry_byte_limit")); assert.equal(r.status, "partial");
    assert(r.counters.expanded_bytes <= 1024); assert(r.coverage.filter((c) => c.path.includes("large.txt")).every((c) => c.bytes === 0 && c.status === "partial"));
    const total = await engine.analyzeOne(attachment("total.zip", zip([{ name: "a.txt", data: "123456" }, { name: "b.txt", data: "123456" }])), { limits: { expandedBytes: 8 } });
    assert(hasError(total, "expanded_byte_limit")); assert(total.counters.expanded_bytes <= 8);
  });
  await test("nested generic ZIP reaches common children; hook once per path", async () => {
    const nested = zip([{ name: "child.zip", data: zip([{ name: "inert.html", data: "<html><script>/* inert */</script>https://nested.test/</html>" }, { name: "inert.pdf", data: "%PDF-1.7\n1 0 obj << /S /JavaScript /JS (inert) >> endobj\n%%EOF" }]) }]);
    const seen = []; const r = await engine.analyzeOne(attachment("outer.zip", nested), { onArtifact: async (artifact) => seen.push(artifact) });
    assert.equal(seen.length, 4); assert.equal(new Set(seen.map((a) => a.path)).size, 4);
    assert(r.indicators.includes("html_active")); assert(r.indicators.includes("pdf_js")); assert(r.urls.includes("https://nested.test/"));
    const limited = await engine.analyzeOne(attachment("outer.zip", nested), { limits: { depth: 1 } }); assert(hasError(limited, "depth_limit"));
    const objects = await engine.analyzeOne(attachment("outer.zip", nested), { limits: { objects: 1 } }); assert(hasError(objects, "object_limit"));
    const hookError = await engine.analyzeOne(attachment("ok.txt", "safe"), { onArtifact: async () => { throw Error("inert failure"); } });
    assert.equal(hookError.status, "partial"); assert(hasError(hookError, "artifact_hook"));
  });
  await test("OOXML relationships and embedded child traversal", async () => {
    const rtf = "{\\rtf1{\\object\\objupdate{\\*\\objdata " + ole1("Equation.3", Buffer.from("inert native")).toString("hex") + "}}}";
    const docx = zip([{ name: "[Content_Types].xml", data: "<Types/>" }, { name: "word/document.xml", data: "<w:document><w:altChunk/></w:document>" },
      { name: "word/_rels/document.xml.rels", data: "<Relationships><Relationship Type='http://example.test/aFChunk' Target='chunk.rtf'/></Relationships>" },
      { name: "word/chunk.rtf", data: rtf }]);
    const r = await engine.analyzeOne(attachment("inert.docx", docx));
    assert(r.indicators.includes("altchunk_active")); assert(r.indicators.includes("legacy_equation")); assert(r.risk >= 85);
    assert(r.coverage.some((c) => c.kind === "ooxml"));
  });
  await test("RTF numeric controls, escaped braces, ignored destinations and bin", async () => {
    const payload = ole1("Equation.3", Buffer.from("inert")), hex = payload.toString("hex");
    const text = "{\\rtf1\\{literal\\}{\\*\\ignored \\objupdate \\objdata 4d5a}{\\object\\objupdate{\\*\\objdata999999999999999999 " + hex.slice(0, 10) + "\\foo-123 " + hex.slice(10) + "}}}";
    const seen = []; const r = await engine.analyzeOne(attachment("inert.rtf", text), { onArtifact: async (a) => seen.push(a) });
    const obj = seen.find((a) => a.path.includes("objdata")); assert(obj); assert.deepEqual(Buffer.from(obj.bytes), payload);
    assert(r.indicators.includes("legacy_equation")); assert(r.risk >= 85);
    const ignored = await engine.analyzeOne(attachment("ignored.rtf", "{\\rtf1{\\*\\ignored \\objdata 4d5a \\objupdate}}"));
    assert.equal(ignored.risk, 0); assert(!ignored.indicators.includes("rtf_objdata"));
    const binary = Buffer.concat([Buffer.from("{\\rtf1{\\object{\\*\\objdata\\bin" + payload.length + " "), payload, Buffer.from("}}}")]);
    const binSeen = []; const bin = await engine.analyzeOne(attachment("binary.rtf", binary), { onArtifact: async (a) => binSeen.push(a) });
    assert(bin.indicators.includes("legacy_equation")); assert.deepEqual(Buffer.from(binSeen.find((a) => a.path.includes("objdata")).bytes), payload);
    const malformed = await engine.analyzeOne(attachment("bad.rtf", "{\\rtf1{\\*\\objdata 123")); assert.equal(malformed.status, "partial"); assert(hasError(malformed, "rtf_groups"));
    const capped = await engine.analyzeOne(attachment("cap.rtf", text), { limits: { entryBytes: 3 } }); assert(hasError(capped, "entry_byte_limit"));
  });
  await test("PDF normal OpenAction destination does not imply execution", async () => {
    const destination = "%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction [2 0 R /Fit] >> endobj\n%%EOF";
    const r = await engine.analyzeOne(attachment("destination.pdf", destination)); assert.equal(r.risk, 0); assert(!r.indicators.includes("pdf_openaction")); assert.equal(r.status, "complete");
    const literal = await engine.analyzeOne(attachment("literal.pdf", "%PDF-1.7\n(educational /Launch /JavaScript text)\n%%EOF")); assert.equal(literal.risk, 0);
    const launch = await engine.analyzeOne(attachment("launch.pdf", "%PDF-1.7\n<< /S /L#61unch >>\n%%EOF")); assert(launch.indicators.includes("pdf_launch"));
    const payload = Buffer.from("<< /S /JavaScript /JS (inert) >>"), stream = zlib.deflateSync(payload);
    const pdf = Buffer.concat([Buffer.from("%PDF-1.7\n1 0 obj << /Type /ObjStm /Length " + stream.length + " /Filter /FlateDecode >>\nstream\n"), stream, Buffer.from("\nendstream\nendobj\n%%EOF")]);
    const seen = []; const decoded = await engine.analyzeOne(attachment("stream.pdf", pdf), { onArtifact: async (a) => seen.push(a) });
    assert(decoded.indicators.includes("pdf_js")); assert(seen.some((a) => Buffer.from(a.bytes).equals(payload)));
    const capped = await engine.analyzeOne(attachment("stream.pdf", pdf), { limits: { entryBytes: 5 } }); assert(hasError(capped, "entry_byte_limit"));
  });
  await test("CFB stream extraction and cyclic chain diagnostics", async () => {
    const seen = []; const r = await engine.analyzeOne(attachment("inert.ole", cfbFixture()), { onArtifact: async (a) => seen.push(a) });
    assert.equal(seen.length, 2, JSON.stringify(r.errors)); assert(hasError(r, "cfb_semantics"));
    const cycle = await engine.analyzeOne(attachment("cycle.ole", cfbFixture(true))); assert(hasError(cycle, "cfb_structure"));
  });
  await test("risk is grouped ordinal capability score, not probability", async () => {
    const r = await engine.analyzeOne(attachment("many.html", "<html><script>atob('aGk=');new Blob([]);URL.createObjectURL(x);</script></html>"));
    assert.equal(r.risk, 75); const g = r.risk_groups.find((g) => g.id === "active_content"); assert.equal(g.score, 75); assert.equal(g.capabilities.length, 2);
    const opaque = await engine.analyzeOne(attachment("inert.7z", Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])));
    assert.equal(opaque.status, "unsupported");
  });
  await test("unsupported and failing codecs are explicit coverage gaps", async () => {
    const codec = globalThis.DecompressionStream;
    try {
      globalThis.DecompressionStream = undefined;
      const r = await engine.analyzeOne(attachment("compressed.zip", zip([{ name: "a.txt", data: "safe", method: 8 }])));
      assert(hasError(r, "decompression_unavailable")); assert.equal(r.status, "partial");
      assert(r.coverage.some((c) => c.scope.includes("unavailable")));
    } finally { globalThis.DecompressionStream = codec; }
    const bytes = zip([{ name: "a.txt", data: "safe", method: 8 }]); bytes.fill(255, 35, 40);
    const corrupt = await engine.analyzeOne(attachment("corrupt.zip", bytes));
    assert(hasError(corrupt, "decompression_error"));
    const missing = await engine.analyzeOne({ filename: "missing.txt" });
    assert.equal(missing.coverage.length, 1); assert.equal(missing.coverage[0].status, "error");
  });
  await test("QR pixel checks happen before decoding and bitmaps always close", async () => {
    const saved = { qr: globalThis.jsQR, bitmap: globalThis.createImageBitmap, canvas: globalThis.OffscreenCanvas };
    const png = Buffer.alloc(24); png.writeUInt32LE(0x474e5089); png.writeUInt32BE(10, 16); png.writeUInt32BE(10, 20);
    let decoded = 0, closed = 0;
    try {
      globalThis.createImageBitmap = async () => { decoded++; return { width: 10, height: 10, close() { closed++; } }; };
      globalThis.OffscreenCanvas = class { getContext() { return { drawImage() {}, getImageData() { return { data: new Uint8ClampedArray(400) }; } }; } };
      globalThis.jsQR = () => ({ data: "https://qr.test/" });
      const r = await engine.analyzeOne(attachment("inert.png", png)); assert.deepEqual(r.qr_urls, ["https://qr.test/"]); assert.equal(closed, 1);
      png.writeUInt32BE(1000000, 16);
      const big = await engine.analyzeOne(attachment("large.png", png)); assert(hasError(big, "image_pixel_limit")); assert.equal(decoded, 1);
      png.writeUInt32BE(10, 16); globalThis.jsQR = () => { throw Error("fixture"); };
      const failed = await engine.analyzeOne(attachment("inert.png", png)); assert(hasError(failed, "qr_decode")); assert.equal(closed, 2);
    } finally { globalThis.jsQR = saved.qr; globalThis.createImageBitmap = saved.bitmap; globalThis.OffscreenCanvas = saved.canvas; }
  });
  await test("malformed format prefixes return bounded diagnostics without throwing", async () => {
    for (const [filename, bytes] of [["bad.zip", Buffer.from("PK\x03\x04")], ["bad.ole", Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])],
      ["bad.rtf", Buffer.from("{\\rtf1{\\*\\objdata\\bin9999999999999 x")], ["bad.pdf", Buffer.from("%PDF-1.7\n<<>> stream\nunterminated")]]) {
      const r = await engine.analyzeOne(attachment(filename, bytes)); assert.notEqual(r.status, "complete", filename); assert(r.errors.length); assert(r.errors.length <= 201);
    }
    const rtf = "{\\rtf1" + "{\\objclass equation.3}".repeat(100) + "}";
    const r = await engine.analyzeOne(attachment("classes.rtf", rtf), { limits: { objects: 3 } }); assert(hasError(r, "object_limit"));
  });
  const arg = process.argv.indexOf("--rfq");
  if (arg >= 0) {
    const directory = process.argv[arg + 1] || "C:/Users/pentester/AppData/Local/Temp/opencode/rfq_attach";
    for (const filename of ["ecti.rtf", "RFQ-TM262581_HIDAYATH.docx"]) await test("optional static RFQ: " + filename, async () => {
      const bytes = fs.readFileSync(path.join(directory, filename)); let artifacts = 0;
      const start = Date.now(), r = await engine.analyzeOne({ filename, bytes }, { onArtifact: async () => { artifacts++; } });
      console.log(JSON.stringify({ filename, status: r.status, risk: r.risk, indicators: r.indicators, counters: r.counters,
        artifacts, ms: Date.now() - start, error_codes: [...new Set(r.errors.map((e) => e.code))] }));
      assert(r.risk >= 85, "RFQ must retain structural high-risk evidence");
    });
  }
  console.log("Passed " + count + " attachment engine tests.");
}
main().catch((err) => { console.error(err); process.exitCode = 1; });
