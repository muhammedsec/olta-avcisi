import { spawnSync } from "node:child_process";
import path from "node:path";
const cwd=path.resolve(import.meta.dirname,"..");
const cases=[
 ["node",["tools/security_scoring_test.js"]],
 ["node",["tools/relations_fp_test.js"]],
 ["node",["tools/worker_timeout_test.js"]],
 ["node",["tools/security_edge_test.js"]],
 ["node",["tools/link_fetch_test.js"]],
 ["node",["tools/mail_ingestion_test.js"]],
 ["node",["tools/header_trust_test.js"]],
 ["node",["tools/attachment_engine_test.js"]],
 ["node",["tools/yara_test.mjs"]],
 ["node",["tools/security_regression.mjs"]],
 ["node",["tools/campaign_static_test.mjs"]],
 ["node",["tools/headers_test.js"]],
 ["node",["tools/pipeline_headers_test.js"]],
 ["node",["tools/update_cve_catalog.mjs"]],
 ["node",["tools/aux_model_test.js"]],
 ["node",["tools/adapter_test.js"]],
 ["node",["tools/eml_test.js"]],
 ["node",["tools/url_defang_test.js"]],
 ["node",["tools/realistic_legit_regression_test.js"]],
 ["python",["tools/browser_security_test.py"]]
];
let failures=0;
for(const [command,args] of cases){
 console.log("\nRUN "+command+" "+args.join(" "));
 const r=spawnSync(command,args,{cwd,encoding:"utf8",timeout:180000,env:{...process.env,PYTHONIOENCODING:"utf-8"}});
 if(r.stdout) process.stdout.write(r.stdout);
 if(r.stderr) process.stderr.write(r.stderr);
 if(r.status!==0){failures++;console.error("FAIL "+args[0]+": "+(r.error?.message||r.status));}
}
console.log("\nSecurity suites: "+(cases.length-failures)+"/"+cases.length+" passed");
process.exitCode=failures?1:0;
