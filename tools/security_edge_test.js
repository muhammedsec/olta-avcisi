const assert=require("node:assert/strict");
const fs=require("node:fs");
const vm=require("node:vm");
const E=require("../extension/lib/eml.js");
const T=require("../extension/lib/tmview.js");
const Attachments=require("../extension/lib/attachments.js");
(async()=>{
  const many='MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=x\r\n\r\n'+
    ('--x\r\nContent-Type: text/plain\r\n\r\na\r\n').repeat(100000)+'--x--\r\n';
  const parsed=E.parse(many);
  assert.equal(parsed.attachment_input_status,"partial");
  assert.ok(parsed.attachment_input_errors.some(e=>e.code==="mime_part_limit"));
  global.PGMailRules={brandCandidates:()=>["brand"]};
  T._mem.set("brand",{ts:Date.now(),state:"found",mark:{tmName:"Brand"}});
  let given;
  global.PGPipeline={analyzeMail:(mail,opts)=>{given=opts.attachment;return {band:"warning",score:70,rule_delta:25,reasons:[]};}};
  const initial={band:"quarantine",score:95,rule_delta:0,reasons:[],attachment_status:"complete",
    attachment_risk:0,attachment_urls:["https://evidence.invalid/"],attachments:[],attachment_verdict:"unknown"};
  const enriched=await T.enrich(initial,{from:"Brand <x@example.org>"},{baseTokens:new Set()});
  assert.deepEqual(given.urls,initial.attachment_urls);
  assert.equal(enriched.band,"quarantine","optional enrichment cannot downgrade");
  const content=fs.readFileSync(require("node:path").join(__dirname,"../extension/content.js"),"utf8");
  const key=content.slice(content.indexOf("  function visibleAttachmentSignals"),content.indexOf("  function removeBanner"));
  const ctx={U:{hashKey:s=>s},document:{querySelectorAll:()=>[]}};
  vm.runInNewContext(key+";globalThis.key=keyOf",ctx);
  assert.notEqual(ctx.key({messageId:"A",body:"same"}),ctx.key({messageId:"B",body:"same"}));
  assert.notEqual(ctx.key({messageId:"A",body:"same",attachments:[{filename:"a"}]}),ctx.key({messageId:"A",body:"same",attachments:[{filename:"b"}]}));
  const progress=[];
  const unicode=await Attachments.analyzeAll([{filename:"first.js",data:Buffer.from("// inert comment").toString("base64")},
    {filename:"a".repeat(1023)+"😀.txt",data:Buffer.from("plain").toString("base64")}],{onEvidence:i=>progress.push(i.risk)});
  assert.ok(progress.includes(95));
  assert.equal(unicode.max_risk,95);
  assert.equal(unicode.items.length,2);
  console.log("PASS boundary budget, preserved enrichment evidence, SPA message/attachment identity");
})();
