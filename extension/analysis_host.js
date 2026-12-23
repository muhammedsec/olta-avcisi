"use strict";
// No document content or attachments are rendered. A stuck parser is terminated from this document.
let queue = Promise.resolve();
let pending = 0;
function scan(job) {
  return new Promise((resolve) => {
    let worker;
    let timer;
    let partial;
    function finish(result) { clearTimeout(timer); if (worker) worker.terminate(); resolve({ result }); }
    function fail(message) { finish({ ...partial, status: partial ? "partial" : "error",
      max_risk: partial ? partial.max_risk : null, items: partial ? partial.items : [],
      errors: [...(partial?.errors || []), message], reasons: [...(partial?.reasons || []), message],
      urls: partial?.urls || [], qr_urls: partial?.qr_urls || [] }); }
    try {
      worker = new Worker("workers/attachment_worker.mjs", { type: "module" });
      timer = setTimeout(() => fail("Ek analizi 25 saniye süre sınırını aştı; tarama tamamlanmadı"), 25000);
      worker.onmessage = (e) => {
        if (e.data.progress) {
          const next = e.data.result;
          // A later progress event must not erase already established positives.
          partial = { ...next, max_risk: Math.max(partial?.max_risk || 0, next.max_risk || 0),
            verdict: partial?.verdict === "malicious" ? "malicious" : next.verdict };
        } else {
          const final = e.data;
          if (partial) {
            final.max_risk = Math.max(partial.max_risk || 0, final.max_risk || 0);
            if (partial.verdict === "malicious") final.verdict = "malicious";
            if ((!final.items || !final.items.length) && partial.items) final.items = partial.items;
            if (final.status !== "complete") {
              final.errors = [...(partial.errors || []), ...(final.errors || [])];
              final.reasons = [...(partial.reasons || []), ...(final.reasons || [])];
              final.urls = [...new Set([...(partial.urls || []), ...(final.urls || [])])];
              final.qr_urls = [...new Set([...(partial.qr_urls || []), ...(final.qr_urls || [])])];
            }
            if (!final.yara && partial.yara) final.yara = partial.yara;
          }
          finish(final);
        }
      };
      worker.onerror = (e) => { e.preventDefault(); fail("Ek Worker hatası: " + e.message); };
      worker.postMessage(job);
    } catch (e) { fail("Worker başlatılamadı: " + e.message); }
  });
}
chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (message.target !== "olta-analysis" || message.type !== "SCAN_ATTACHMENTS" || sender.id !== chrome.runtime.id) return false;
  if (pending >= 4) {
    respond({ result: { status: "error", max_risk: null, items: [], errors: ["Yerel analiz kuyruğu dolu"], reasons: ["Tarama tamamlanmadı"], urls: [], qr_urls: [] } });
    return false;
  }
  pending++;
  const run = queue.then(() => scan(message));
  queue = run.catch(() => {}).finally(() => pending--);
  run.then(respond);
  return true;
});
