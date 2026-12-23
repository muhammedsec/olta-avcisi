import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { createRequire } from "node:module";
import { createYaraEngine } from "../extension/lib/yara_engine.mjs";
const require=createRequire(import.meta.url);
require("../extension/lib/attachments.js");
require("../extension/lib/eml.js");
require("../extension/lib/url_features.js");
require("../extension/lib/intel.js");
require("../extension/lib/mail_rules.js");
require("../extension/lib/headers.js");
require("../extension/lib/scoring.js");
require("../extension/lib/pipeline.js");
const root=path.resolve(import.meta.dirname,"..");
const base=path.join(root,"tools/security_corpus");
const corpus=JSON.parse(fs.readFileSync(path.join(base,"manifest.json")));
const engine=createYaraEngine({loadAsset:async name=>new Uint8Array(fs.readFileSync(path.join(root,"extension",name)))});
PGAttachments.init(JSON.parse(fs.readFileSync(path.join(root,"extension/data/attachment_rules.json"))));
PGUrlFeatures.init(fs.readFileSync(path.join(root,"extension/data/psl.txt"),"utf8"));
PGIntel.init({urls:[],domains:[]});
PGPipeline.init({inference:{mailProbability:()=>0.01,urlProbability:()=>0.01},popular:[]});
const state=await engine.initialize();
if(state.status!=="ready") throw Error(JSON.stringify(state));
const results=[];
for(const s of corpus.samples){
 const bytes=fs.readFileSync(path.join(base,s.path));
 const sha=crypto.createHash("sha256").update(bytes).digest("hex");
 if(sha!==s.sha256)throw Error("Corpus hash mismatch: "+s.id);
 const scans=[]; const start=performance.now();
 const filename=s.original_name||"specimen.bin";
 const raw='From: Fixture <fixture@example.org>\r\nSubject: Static corpus test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=static-corpus\r\n\r\n--static-corpus\r\nContent-Type: text/plain\r\n\r\n'+
  'Neutral automated test message. '.repeat(20)+'\r\n--static-corpus\r\nContent-Disposition: attachment; filename="'+filename+'"\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\n'+
  bytes.toString('base64').match(/.{1,76}/g).join('\r\n')+'\r\n--static-corpus--\r\n';
 const mail=PGEML.parse(raw);
 const r=await PGAttachments.analyzeAll(mail.attachments,{
   onArtifact:async ({bytes,path,kind})=>scans.push(await engine.scanArtifact(bytes,{path,kind}))
 });
 const verdict=PGPipeline.analyzeMail(mail,{attachment:r});
 const out={id:s.id,sha256:sha,role:s.role,campaign_date:s.campaign_date,report_url:s.report_url,
  risk:r.max_risk,status:r.status,mail_band:verdict.band,mail_score:verdict.score,capabilities:r.items.map(i=>i.capabilities),errors:r.errors,
  yara:scans.map(x=>({path:x.path,status:x.status,matches:x.matches})),elapsed_ms:Math.round(performance.now()-start),
  qualification:"static bytes only; supplier family labels are not detector findings; incomplete analysis is not a clean result"};
 if(verdict.band==='safe') throw Error('Known campaign sample must never be represented as clean: '+s.id);
 results.push(out);console.log(JSON.stringify({id:s.id,risk:r.max_risk,status:r.status,mail_band:verdict.band,yara_matches:scans.flatMap(x=>x.matches||[]).map(m=>m.identifier)}));
}
await engine.dispose();
fs.writeFileSync(path.join(base,"campaign_results.json"),JSON.stringify({generated_at:new Date().toISOString(),results},null,2));
