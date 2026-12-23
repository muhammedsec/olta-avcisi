// Deterministic static regression: no attachment is evaluated or opened by its associated app.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import { deflateRawSync } from "node:zlib";
import assert from "node:assert/strict";
const require = createRequire(import.meta.url);
const ROOT = path.resolve(import.meta.dirname, "..");
require("../extension/lib/attachments.js");
require("../extension/lib/eml.js");
require("../extension/lib/url_features.js");
require("../extension/lib/intel.js");
require("../extension/lib/mail_rules.js");
require("../extension/lib/headers.js");
require("../extension/lib/scoring.js");
require("../extension/lib/pipeline.js");
PGAttachments.init(JSON.parse(fs.readFileSync(path.join(ROOT, "extension/data/attachment_rules.json"))));
PGUrlFeatures.init(fs.readFileSync(path.join(ROOT, "extension/data/psl.txt"), "utf8"));
PGIntel.init({ urls: [], domains: [] });
PGPipeline.init({ inference: { mailProbability: () => 0.01, urlProbability: () => 0.01 }, popular: [] });

function crc32(bytes) { let c = ~0; for (const b of bytes) { c ^= b; for (let k=0;k<8;k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1)); } return ~c >>> 0; }
function zip(files) {
  const locals=[], centrals=[]; let offset=0;
  for (const [name, value] of Object.entries(files)) {
    const nb=Buffer.from(name), bytes=Buffer.from(value), compressed=deflateRawSync(bytes), crc=crc32(bytes);
    const lh=Buffer.alloc(30); lh.writeUInt32LE(0x04034b50); lh.writeUInt16LE(20,4); lh.writeUInt16LE(8,8);
    lh.writeUInt32LE(crc,14); lh.writeUInt32LE(compressed.length,18); lh.writeUInt32LE(bytes.length,22); lh.writeUInt16LE(nb.length,26);
    locals.push(Buffer.concat([lh,nb,compressed]));
    const ch=Buffer.alloc(46); ch.writeUInt32LE(0x02014b50); ch.writeUInt16LE(20,4); ch.writeUInt16LE(20,6); ch.writeUInt16LE(8,10);
    ch.writeUInt32LE(crc,16); ch.writeUInt32LE(compressed.length,20); ch.writeUInt32LE(bytes.length,24); ch.writeUInt16LE(nb.length,28); ch.writeUInt32LE(offset,42);
    centrals.push(Buffer.concat([ch,nb])); offset += lh.length + nb.length + compressed.length;
  }
  const central=Buffer.concat(centrals), end=Buffer.alloc(22), count=centrals.length;
  end.writeUInt32LE(0x06054b50); end.writeUInt16LE(count,8); end.writeUInt16LE(count,10); end.writeUInt32LE(central.length,12); end.writeUInt32LE(offset,16);
  return Buffer.concat([...locals,central,end]);
}
function eml(filename, bytes, mime="application/octet-stream") {
  return "From: Test Fixture <test@example.org>\r\nSubject: Statik teslim zinciri testi\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=olta-test\r\n\r\n" +
    "--olta-test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + "Bu etkisiz bir test belgesidir. ".repeat(20) +
    "\r\n--olta-test\r\nContent-Type: " + mime + '\r\nContent-Disposition: attachment; filename="' + filename +
    '"\r\nContent-Transfer-Encoding: base64\r\n\r\n' + bytes.toString("base64").match(/.{1,76}/g).join("\r\n") + "\r\n--olta-test--\r\n";
}
const results=[];
async function check(name, fn) { const start=performance.now(); await fn(); results.push({ name, pass:true, ms:Math.round(performance.now()-start) }); }

const cleanDoc = zip({ "[Content_Types].xml": '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
  "word/document.xml": '<w:document xmlns:w="urn:test"><w:body><w:p>Toplanti notlari</w:p></w:body></w:document>' });
const tests = [
  ["plain DOCX", "notes.docx", cleanDoc],
  ["PowerShell education TXT", "egitim.txt", Buffer.from("Bu belgede PowerShell kullaniminin tarihi anlatilir.")],
  ["base64 image HTML report", "report.html", Buffer.from('<!doctype html><html><body><img src="data:image/png;base64,'+"A".repeat(9000)+'"></body></html>')]
];
for (const [name, filename, bytes] of tests) await check(name, async () => {
  const parsed=PGEML.parse(eml(filename,bytes)); const att=await PGAttachments.analyzeAll(parsed.attachments);
  const r=PGPipeline.analyzeMail(parsed,{attachment:att}); assert.notEqual(r.band,"quarantine"); assert.ok(att.max_risk < 60, JSON.stringify(att));
});

// Three newly generated inert transport fixtures: no downloader, shellcode, persistence or exfiltration.
const synthetic = [
  {name:"inert nested archive/script extension",filename:"documents.zip",bytes:zip({"notlar.zip":zip({"belge.vbs":"' INERT TEST FIXTURE. No executable statements.\r\n"})}),expected:85},
  {name:"inert remote-template relationship",filename:"template.docx",bytes:zip({"[Content_Types].xml":"<Types/>","word/document.xml":"<document/>",
    "word/_rels/settings.xml.rels":'<Relationships><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://example.invalid/inert.dotm" TargetMode="External"/></Relationships>'}),expected:60},
  {name:"inert active SVG",filename:"notice.svg",bytes:Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>/* INERT TEST ONLY: no code */</script><text>Test</text></svg>'),expected:40}
];
for (const s of synthetic) await check(s.name,async()=>{
  const parsed=PGEML.parse(eml(s.filename,s.bytes)); const att=await PGAttachments.analyzeAll(parsed.attachments);
  assert.ok(att.max_risk>=s.expected,JSON.stringify(att)); const r=PGPipeline.analyzeMail(parsed,{attachment:att}); assert.notEqual(r.band,"safe");
  results.push({name:s.name+" evidence", sha256:crypto.createHash("sha256").update(s.bytes).digest("hex"),risk:att.max_risk,band:r.band,type:"inert transport fixture; not malware"});
});
await check("missing bytes never clean", async()=>{
  const att=await PGAttachments.analyzeAll([{filename:"missing.docx",size:123, status:"error"}]);
  assert.notEqual(att.status,"complete"); assert.notEqual(PGPipeline.analyzeMail({body:"Merhaba ".repeat(30)},{attachment:att}).band,"safe");
});
await check("real benign PDF: benign.pdf",async()=>{
  const bytes=fs.readFileSync(path.join(ROOT,"tools","fixtures","benign.pdf"));
  const r=await PGAttachments.analyzeOne({filename:"benign.pdf",mime:"application/pdf",data:bytes.toString("base64")});
  assert.ok((r.risk||0)<85,JSON.stringify(r)); results.push({name:"benign.pdf",risk:r.risk,status:r.status,sha256:crypto.createHash("sha256").update(bytes).digest("hex")});
});
for(const [filename,bytes] of [
 ["notes.xlsx",zip({"[Content_Types].xml":"<Types/>","xl/workbook.xml":"<workbook/>","xl/worksheets/sheet1.xml":"<worksheet/>"})],
 ["slides.pptx",zip({"[Content_Types].xml":"<Types/>","ppt/presentation.xml":"<presentation/>","ppt/slides/slide1.xml":"<slide/>"})],
 ["logo.svg",Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><rect width="20" height="20" fill="blue"/></svg>')]
]) await check("additional benign format "+filename,async()=>{
 const r=await PGAttachments.analyzeOne({filename,data:bytes.toString("base64")});
 assert.ok(r.risk<40,JSON.stringify(r));
});
const rfq="C:/Users/pentester/Downloads/Request for Quotation from HIDAYATH RFQ-TM 26 2581.eml";
if(fs.existsSync(rfq)) await check("real RFQ EML static regression",async()=>{
  const parsed=PGEML.parse(fs.readFileSync(rfq,"latin1")); const att=await PGAttachments.analyzeAll(parsed.attachments);
  const r=PGPipeline.analyzeMail(parsed,{attachment:att}); assert.equal(r.band,"quarantine"); assert.ok(att.max_risk>=85);
  results.push({name:"RFQ evidence",risk:att.max_risk,status:att.status,band:r.band,files:att.items.map(x=>({filename:x.filename,risk:x.risk,status:x.status}))});
});
const report=path.join(ROOT,"tools/security_corpus/regression_results.json"); fs.mkdirSync(path.dirname(report),{recursive:true});
fs.writeFileSync(report,JSON.stringify({generated_at:new Date().toISOString(),scope:"static regression; no malware execution; not population accuracy",results},null,2));
console.log("PASS "+results.filter(r=>r.pass).length+" static corpus checks; "+report);
