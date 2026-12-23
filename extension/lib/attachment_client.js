// Local offscreen document owns the disposable analysis Worker (MV3 SW has no Worker API).
(function (root) {
  "use strict";
  let creating;
  async function ensureDocument() {
    const url = chrome.runtime.getURL("analysis.html");
    if ((await chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"], documentUrls: [url] })).length) return;
    if (!creating) creating = chrome.offscreen.createDocument({
      url: "analysis.html", reasons: ["WORKERS"], justification: "Analyze attachments locally in a bounded disposable Worker."
    }).finally(() => { creating = null; });
    await creating;
  }
  function failure(message) {
    return { status: "error", max_risk: null, items: [], reasons: [message], errors: [message], urls: [], qr_urls: [] };
  }
  async function analyze(mail) {
    const attachments = mail.attachments || [];
    if (!attachments.length) return {
      status: mail.attachment_input_status || "complete",
      max_risk: mail.attachment_input_status && mail.attachment_input_status !== "complete" ? null : 0, items: [],
      errors: mail.attachment_input_errors || [], reasons: [], urls: [], qr_urls: []
    };
    try {
      await ensureDocument();
      const result = await chrome.runtime.sendMessage({
        target: "olta-analysis", type: "SCAN_ATTACHMENTS", attachments,
        input_status: mail.attachment_input_status || "complete", input_errors: mail.attachment_input_errors || []
      });
      return result && result.result ? result.result : failure("Yerel ek motoru yanıt vermedi");
    } catch (e) { return failure("Yerel ek analizi: " + String(e.message || e).slice(0, 160)); }
  }
  root.PGAttachmentClient = { analyze };
})(globalThis);
