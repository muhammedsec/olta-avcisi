import "../vendor/jsqr.js";
import "../lib/attachments.js";
import * as Yara from "../lib/yara_engine.mjs";

const stringifyError = (e) => typeof e === "string" ? e : (e.message || e.reason || JSON.stringify(e));
self.onmessage = async ({ data: job }) => {
  const yara = { status: "complete", matches: [], errors: [], artifacts: 0 };
  let result;
  try {
    const response = await fetch(new URL("../data/attachment_rules.json", import.meta.url));
    if (!response.ok) throw new Error("Ek kural dosyası okunamadı");
    PGAttachments.init(await response.json());
    try {
      const state = await Yara.initialize();
      yara.engine = state.engine;
      yara.version = state.version;
      yara.bundleVersion = state.bundleVersion;
      yara.ruleCount = state.ruleCount;
      if (state.status !== "ready") {
        yara.status = "error";
        yara.errors.push(...(state.errors || ["YARA hazır değil"]).map(stringifyError));
      }
    }
    catch (e) { yara.status = "error"; yara.errors.push("YARA başlatılamadı: " + stringifyError(e)); }
    const onArtifact = async ({ bytes, path, kind }) => {
      if (yara.status === "error") return;
      const scan = await Yara.scanArtifact(bytes, { path, kind });
      yara.artifacts++;
      if (scan.status !== "complete" && scan.status !== "ok") {
        yara.status = "partial";
        yara.errors.push(...(scan.errors || ["YARA taraması eksik: " + path]).map(stringifyError));
      }
      for (const match of scan.matches || []) yara.matches.push({ ...match, path });
      if (yara.matches.some(m => m.verdict === "malicious")) self.postMessage({
        progress: true, result: { status: "partial", max_risk: 95, verdict: "malicious", items: [],
          yara, reasons: ["Yerel YARA tespiti; kalan içerik taranıyor"], errors: [], urls: [], qr_urls: [] }
      });
    };
    result = await PGAttachments.analyzeAll(job.attachments, { onArtifact,
      onEvidence: (item) => {
        if (item.risk >= 85) self.postMessage({progress:true,result:{status:"partial",max_risk:item.risk,
          items:[item],yara,errors:[],reasons:[item.filename+": yüksek riskli özellik bulundu"],urls:[],qr_urls:[]}});
      },
      onProgress: async (partial) => self.postMessage({ progress: true, result: { ...partial, yara } })
    });
    if (!yara.artifacts && yara.status !== "error") {
      yara.status = "partial";
      yara.errors.push("YARA'ya taranabilir nesne iletilmedi");
    }
    result.yara = yara;
    result.errors = [...(result.errors || []), ...(job.input_errors || []), ...yara.errors];
    if ((job.input_status && job.input_status !== "complete") || yara.status !== "complete") {
      if (result.status === "complete") result.status = "partial";
    }
    const confirmed = yara.matches.filter((m) => m.verdict === "malicious" ||
      (m.confidence === "high" && m.type === "detection"));
    result.verdict = confirmed.length ? "malicious" :
      ((result.max_risk || 0) >= 85 ? "dangerous_capability" : "unknown");
    if (confirmed.length) result.max_risk = Math.max(result.max_risk || 0, 95);
    result.reasons = [
      ...yara.matches.slice(0, 8).map((m) => "Yerel YARA: " + (m.identifier || m.rule || m.name) + " (" + m.path + ") — " +
        (m.attribution || m.author || m.source?.name || "yerel kural")),
      ...(result.reasons || []), ...result.errors.map(stringifyError)
    ];
    await Yara.dispose();
  } catch (e) {
    result = { status: "error", max_risk: null, verdict: "unknown", items: [], urls: [], qr_urls: [],
      errors: [stringifyError(e)], reasons: ["Ek analizi tamamlanmadı: " + stringifyError(e)], yara };
  }
  self.postMessage(result);
};
