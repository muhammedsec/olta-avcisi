"use strict";
const vm = require("node:vm");
const fs = require("node:fs");
const assert = require("node:assert/strict");
let listener, tick, terminated=0, active=0, maximum=0, workers=[];
const context = {
  console,
  chrome: { runtime: { id:"test-extension", onMessage: { addListener: (f)=>listener=f } } },
  Worker: class {
    constructor(){ workers.push(this); active++; maximum=Math.max(maximum,active); }
    postMessage(){}
    terminate(){ terminated++; active--; }
  },
  setTimeout: (f,ms)=>{ assert.equal(ms,25000); tick=f; return 1; }, clearTimeout:()=>{}
};
vm.runInNewContext(fs.readFileSync(require("node:path").join(__dirname,"../extension/analysis_host.js"),"utf8"),context);
(async()=>{
  let result;
  assert.equal(listener({target:"olta-analysis",type:"SCAN_ATTACHMENTS",attachments:[]},{id:"test-extension"},r=>result=r),true);
  await new Promise(resolve=>setImmediate(resolve));
  assert.ok(tick); tick();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(terminated,1); assert.equal(active,0); assert.equal(maximum,1);
  assert.equal(result.result.status,"error"); assert.equal(result.result.max_risk,null);
  assert.match(result.result.reasons[0],/tamamlanmadı/);
  let second;
  listener({target:"olta-analysis",type:"SCAN_ATTACHMENTS",attachments:[]},{id:"test-extension"},r=>second=r);
  await new Promise(resolve=>setImmediate(resolve));
  workers[1].onmessage({data:{progress:true,result:{status:"partial",max_risk:95,items:[{risk:95}],errors:[],reasons:["dangerous first attachment"],urls:[],qr_urls:[]}}});
  tick();
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(second.result.status,"partial");
  assert.equal(second.result.max_risk,95,"timeout cannot erase a detected first attachment");
  assert.equal(second.result.items.length,1);
  let third;
  listener({target:"olta-analysis",type:"SCAN_ATTACHMENTS",attachments:[]},{id:"test-extension"},r=>third=r);
  await new Promise(resolve=>setImmediate(resolve));
  workers[2].onmessage({data:{progress:true,result:{status:"partial",max_risk:95,items:[{risk:95}],errors:[],reasons:["positive"],urls:[],qr_urls:[]}}});
  workers[2].onmessage({data:{status:"error",max_risk:null,items:[],errors:["later parser failure"],reasons:[],urls:[],qr_urls:[]}});
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(third.result.max_risk,95,"final errors preserve previous evidence too");
  assert.equal(third.result.items.length,1);
  assert.equal(listener({target:"olta-analysis",type:"SCAN_ATTACHMENTS"},{id:"different-extension"},()=>{}),false);
  console.log("PASS Worker watchdog terminates stalled analyzer, preserves positive progress; unauthorized sender ignored");
})();
