// Build-time enrichment only. A CVE catalog is not a file vulnerability detector.
import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
const ROOT = path.resolve(import.meta.dirname, "..");
const DEST = path.join(ROOT,"extension/data/cve_catalog.json");
const SOURCE = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json";
const digest = b => crypto.createHash("sha256").update(b).digest("hex");
function validate(data) {
  if(data.schema_version!==1 || data.source.url!==SOURCE || !/^[a-f0-9]{64}$/.test(data.source.sha256) ||
    !Array.isArray(data.advisories) || data.advisories.length>2000) throw Error("Invalid CVE catalog");
  for(const item of data.advisories) if(!/^CVE-\d{4}-\d{4,}$/.test(item.id) || !item.title || item.confirmed!==false) throw Error("Invalid advisory");
  return data;
}
if(process.argv.includes("--refresh")) {
  const response=await fetch(SOURCE,{redirect:"error",signal:AbortSignal.timeout(20000)});
  if(!response.ok) throw Error("KEV HTTP "+response.status);
  const chunks=[]; let total=0;
  for await(const chunk of response.body){total+=chunk.length;if(total>8_000_000)throw Error("KEV catalog size limit");chunks.push(chunk);}
  const bytes=Buffer.concat(chunks); const source=JSON.parse(bytes);
  if(!Array.isArray(source.vulnerabilities)) throw Error("Invalid upstream catalog");
  const advisories=source.vulnerabilities.filter(v=>/Microsoft|Adobe|WinRAR|7-Zip|LibreOffice|Foxit/i.test(v.vendorProject+" "+v.product))
    .map(v=>({id:v.cveID,title:v.vulnerabilityName,vendor:v.vendorProject,product:v.product,description:v.shortDescription,
      required_action:v.requiredAction,date_added:v.dateAdded,notes:v.notes,confirmed:false,evidence_level:"catalog_metadata_only"}));
  const catalog=validate({schema_version:1,generated_at:new Date().toISOString(),license:"CC0-1.0",source:{url:SOURCE,sha256:digest(bytes),
    catalog_version:source.catalogVersion,date_released:source.dateReleased},advisories});
  await fs.mkdir(path.dirname(DEST),{recursive:true});
  try{await fs.copyFile(DEST,DEST+"."+Date.now()+".bak");}catch(e){if(e.code!=="ENOENT")throw e;}
  const staging=DEST+"."+process.pid+".tmp";
  await fs.writeFile(staging,JSON.stringify(catalog,null,2));
  await fs.rename(staging,DEST);
  console.log("Updated local KEV metadata: "+advisories.length+" advisories; no sample verdicts generated");
} else {
  const catalog=validate(JSON.parse(await fs.readFile(DEST,"utf8")));
  console.log("PASS local CVE catalog: "+catalog.advisories.length+" metadata records, version "+catalog.source.catalog_version);
}
