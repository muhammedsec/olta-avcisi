// popup.js — OltaAvcısı: mail/sayfa analizi, tarama filtreleri, EML, oturum.
const $ = (id) => document.getElementById(id);
const U = window.PGUtil;
const MAIL_HOSTS = /mail\.google\.com|mail\.proton\.me|mail\.protonmail\.com/;

let auth = { loggedIn: false, api: false };
let fetchPoll = null;
let entryPoll = null;

// F-05 iki aşama UI: etiketlenmiş mailleri onayla / geri al
async function loadPending() {
  const box = $("pending-box");
  if (!box) return;
  let r = null;
  try { r = await chrome.runtime.sendMessage({ type: "PENDING_QUARANTINE" }); } catch { r = null; }
  const pending = (r && r.pending) || [];
  if (!pending.length) { box.classList.add("hidden"); return; }
  box.classList.remove("hidden");
  $("pending-meta").textContent = `${pending.length} mail etiketlendi`;
  const ul = $("pending-list");
  ul.innerHTML = "";
  for (const p of pending) {
    const li = document.createElement("li");
    li.className = "scan-item";
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.style.background = U.bandColor("quarantine");
    chip.textContent = Math.round(p.score || 0);
    const txt = document.createElement("span");
    txt.className = "scan-subject";
    txt.textContent = U.truncate(p.subject || "(konu yok)", 40);
    const ok = document.createElement("button");
    ok.className = "small";
    ok.textContent = "INBOX'tan çıkar";
    ok.addEventListener("click", async () => {
      ok.disabled = true;
      const r2 = await chrome.runtime.sendMessage({ type: "APPROVE_HARD", id: p.id });
      if (r2 && r2.ok) { li.remove(); } else { ok.disabled = false; ok.textContent = "Hata"; }
      if (!ul.children.length) box.classList.add("hidden");
    });
    const no = document.createElement("button");
    no.className = "small secondary";
    no.textContent = "Geri al";
    no.addEventListener("click", async () => {
      no.disabled = true;
      const r2 = await chrome.runtime.sendMessage({ type: "UNDO_LABEL", id: p.id });
      if (r2 && r2.ok) { li.remove(); } else { no.disabled = false; no.textContent = "Hata"; }
      if (!ul.children.length) box.classList.add("hidden");
    });
    li.appendChild(chip);
    li.appendChild(txt);
    li.appendChild(ok);
    li.appendChild(no);
    ul.appendChild(li);
  }
}

function setDot(ok) {
  $("dot").className = "dot " + (ok ? "on" : "off");
  $("dot").title = ok ? "Yerel motor hazır" : "Yerel motor yükleniyor";
}

function renderAuth(a) {
  auth = a || { loggedIn: false, api: false, oauth_configured: false };
  const on = !!auth.loggedIn;
  const api = !!auth.api;
  const configured = !!auth.oauth_configured;

  $("auth-row").classList.toggle("hidden", !(configured || on));
  $("auth-status").textContent = on
    ? (auth.mode === "google" ? `Bağlı: ${auth.email || "Google hesabı"}`
      : auth.mode === "google-web" ? `Bağlı (Web): ${auth.email || "Google"}`
        : "Gelişmiş oturum açık")
    : "Gmail API bağlı değil";
  $("auth-status").className = on ? "muted ok" : "muted";

  $("login-google").classList.toggle("hidden", on);
  $("logout").classList.toggle("hidden", !on);
  $("scan-btn").classList.toggle("hidden", !(on && api));
  $("scan-settings").classList.toggle("hidden", !(on && api));
  $("analyze-btn").disabled = false;
  $("scan-btn").disabled = !(on && api);
}

async function refreshStatus() {
  let local = { ok: false };
  try { local = await chrome.runtime.sendMessage({ type: "LOCAL_STATUS" }); } catch { local = { ok: false }; }
  if (local && local.ok) {
    $("server-status").textContent = `Yerel motor hazır · ${local.mail_model} (${local.load_ms} ms)`;
    $("server-status").style.color = "#198754";
  } else {
    $("server-status").textContent = "Yerel motor yükleniyor…";
    $("server-status").style.color = "#b36b00";
  }
  setDot(!!(local && local.ok));
  try {
    const a = await chrome.runtime.sendMessage({ type: "AUTH_STATUS" });
    renderAuth(a && a.ok ? a : { loggedIn: false, api: false });
  } catch { renderAuth({ loggedIn: false, api: false }); }
}

function renderIdentity(id) {
  const el = $("identity-line");
  if (!el) return;
  if (!id) { el.textContent = ""; return; }
  const parts = [`Kimlik: ${id.label} (${Math.round((id.score || 0) * 100)}%)`];
  if (id.entity) parts.push(id.entity);
  const bimi = (id.details && id.details.bimi) || [];
  if (bimi.length) parts.push(bimi.map((b) => `${b.domain}: ${b.verified ? "VMC ✓" : b.present ? "BIMI" : "yok"}`).join(" · "));
  el.textContent = parts.join(" — ");
  el.style.color = id.score >= 0.5 ? "#198754" : "#6b7684";
}

function renderResult(r) {
  if (!r || r.score == null) return;
  $("result-box").classList.remove("hidden");
  $("hint").classList.add("hidden");
  const band = $("band");
  band.textContent = `${U.bandLabel(r.band)} — Skor: ${Math.round(r.score)}/100`;
  band.style.background = U.bandColor(r.band);
  const comp = r._debug || {};
  const tp = comp.text_adjusted != null ? Math.round(comp.text_adjusted * 100)
    : (r.text_prob != null ? Math.round(r.text_prob * 100) : "?");
  $("score-line").textContent =
    `metin kanıtı %${tp} · link ${Math.round(r.url_score || 0)}/100 · ek taraması: ${r.attachment_status || "bilinmiyor"}`;
  const ul = $("reasons");
  ul.innerHTML = "";
  const reasons = Array.from(new Set((r.attachment_errors || []).concat(r.reasons || [], r.url_reasons || [])));
  (reasons.length ? reasons : ["Belirgin risk sinyali yok."]).slice(0, 8).forEach((x) => {
    const li = document.createElement("li");
    li.textContent = x;
    ul.appendChild(li);
  });
  $("top-url").textContent = r.top_url ? "En riskli link: " + U.truncate(r.top_url, 70) : "";
  $("top-url").title = r.top_url || "";
  if (r.top_url && /^https?:/i.test(r.top_url) && $("fetch-url")) $("fetch-url").value = r.top_url;
  renderHeaders(r.headers);
  renderIdentity(r.identity_obj);
}

function renderHeaders(h) {
  const el = $("headers-line");
  if (!el) return;
  if (!h || !h.available) {
    el.textContent = "Başlık doğrulaması: DOM modunda başlık yok (OAuth veya .eml gerekir)";
    el.style.color = "#6b7684";
    return;
  }
  const m = (v) => (v === true ? "✓" : v === false ? "✗" : "?");
  el.textContent = `Başlık: SPF ${m(h.auth.spf)} · DKIM ${m(h.auth.dkim)} · DMARC ${m(h.auth.dmarc)}` +
    (h.trusted ? " · alıcı sonucu" : " · doğrulanmamış başlık beyanı") +
    (h.aligned ? " · hizalı" : " · hizalama yok") +
    (h.strong ? " · spoof kanıtı" : "");
  el.style.color = h.strong ? "#b42318" : (h.trusted && h.auth.dmarc === true && h.aligned ? "#198754" : "#8a5a00");
}

function renderPage(r) {
  if (!r || r.score == null) return;
  $("result-box").classList.remove("hidden");
  $("hint").classList.add("hidden");
  const labels = { danger: "YÜKSEK RİSKLİ SİTE", suspicious: "ŞÜPHELİ SİTE", safe: "Güvenli görünüyor" };
  const colors = { danger: "#dc3545", suspicious: "#fd7e14", safe: "#198754" };
  const band = $("band");
  band.textContent = `${labels[r.band] || r.band} — Site riski: ${Math.round(r.score)}/100`;
  band.style.background = colors[r.band] || "#6c757d";
  $("score-line").textContent =
    `URL modeli ${Math.round(r.url_score || 0)}/100 · DOM riski ${Math.round(r.dom_risk || 0)}/100` +
    (r.title ? ` · ${U.truncate(r.title, 40)}` : "");
  const ul = $("reasons");
  ul.innerHTML = "";
  Array.from(new Set((r.reasons || []).concat(r.url_reasons || []))).slice(0, 8).forEach((x) => {
    const li = document.createElement("li");
    li.textContent = x;
    ul.appendChild(li);
  });
  $("top-url").textContent = r.url || "";
  $("top-url").title = r.url || "";
  $("headers-line").textContent = r.cloak
    ? `Ham HTML karşılaştırması: benzerlik %${r.cloak.similarity != null ? r.cloak.similarity : "?"}`
    : "Başlık doğrulaması: sayfa analizinde mail başlığı yok";
  $("headers-line").style.color = "#6b7684";
  $("identity-line").textContent = "";
}

const scanState = { items: [], bad: 0, page: 0, pageSize: 5 };

function renderScanPage() {
  const items = scanState.items;
  const size = scanState.pageSize;
  const pages = Math.max(1, Math.ceil(items.length / size));
  if (scanState.page >= pages) scanState.page = pages - 1;
  if (scanState.page < 0) scanState.page = 0;
  const start = scanState.page * size;
  const slice = items.slice(start, start + size);

  $("scan-title").textContent = `Tarama sonucu (${items.length})`;
  $("scan-meta").textContent =
    `${items.length} mail · ${scanState.bad} şüpheli · sayfa ${scanState.page + 1}/${pages}`;
  const ul = $("scan-list");
  ul.innerHTML = "";
  slice.forEach((it) => {
    const li = document.createElement("li");
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.style.background = U.bandColor(it.band);
    chip.textContent = Math.round(it.score || 0);
    const txt = document.createElement("span");
    txt.className = "scan-subject";
    txt.textContent = U.truncate(it.subject || "(konu yok)", 52);
    li.appendChild(chip);
    li.appendChild(txt);
    if (it.id) {
      li.title = "Gmail'de aç";
      li.classList.add("clickable");
      li.addEventListener("click", () => {
        chrome.tabs.create({ url: "https://mail.google.com/mail/u/0/#all/" + encodeURIComponent(it.id) });
      });
    }
    ul.appendChild(li);
  });

  const pager = $("scan-pager");
  pager.classList.toggle("hidden", items.length <= size);
  $("scan-page-info").textContent = items.length
    ? `${start + 1}-${Math.min(start + size, items.length)} / ${items.length}`
    : "0 / 0";
  $("scan-prev").disabled = scanState.page <= 0;
  $("scan-next").disabled = scanState.page >= pages - 1;
}

function renderScan(scan) {
  if (!scan || !scan.items) return;
  scanState.items = scan.items;
  scanState.bad = scan.bad || 0;
  scanState.page = 0;
  $("scan-box").classList.remove("hidden");
  renderScanPage();
  // F-05: tarama sonrası iki-aşama onay listesi tazele
  loadPending();
}

$("scan-prev").addEventListener("click", () => {
  if (scanState.page > 0) { scanState.page--; renderScanPage(); }
});
$("scan-next").addEventListener("click", () => {
  const pages = Math.max(1, Math.ceil(scanState.items.length / scanState.pageSize));
  if (scanState.page < pages - 1) { scanState.page++; renderScanPage(); }
});

async function loadLast() {
  const st = await chrome.storage.local.get(["last_result", "last_scan"]);
  if (st.last_result && Date.now() - (st.last_result.ts || 0) < 30 * 60 * 1000) renderResult(st.last_result);
  if (st.last_scan) renderScan(st.last_scan);
}

async function refreshAdapter() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const url = (tab && tab.url) || "";
    if (!MAIL_HOSTS.test(url)) {
      $("adapter-status").textContent = "Web sayfası — 'Bu sayfayı analiz et'";
      return;
    }
    const r = await chrome.tabs.sendMessage(tab.id, { type: "WHOAMI" });
    if (!r || !r.ok) {
      $("adapter-status").textContent = "Mail okunamadı (sayfayı yenileyin)";
      $("adapter-status").style.color = "#b42318";
      return;
    }
    const bits = [`${r.adapterLabel}`, `konu ${r.subjectLen}`, `gövde ${r.bodyLen}`, `link ${r.links}`];
    $("adapter-status").textContent = bits.join(" · ");
    $("adapter-status").style.color = r.warnings && r.warnings.length ? "#8a5a00" : "#198754";
    $("adapter-status").title = (r.warnings || []).join("; ");
  } catch {
    $("adapter-status").textContent = "Adaptör bilgisi alınamadı";
  }
}

function buildScanQuery() {
  const type = $("scan-filter").value;
  const text = $("scan-text").value.trim();
  const n = Math.max(1, Math.min(50, Number($("scan-n").value) || 10));
  const from = $("scan-from").value;
  const to = $("scan-to").value;
  let q = "in:inbox";
  let max = n;
  if (type === "unread") { q += " is:unread"; max = 10; }
  else if (type === "lastN") { q += ""; max = n; }
  else if (type === "subject") { if (text) q += ` subject:(${text})`; max = n; }
  else if (type === "body") { if (text) q += ` (${text})`; max = n; }
  else if (type === "date") {
    if (from) q += ` after:${from.replace(/-/g, "/")}`;
    if (to) q += ` before:${to.replace(/-/g, "/")}`;
    max = n;
  }
  return { q: q.trim(), max };
}

function toggleScanFields() {
  const t = $("scan-filter").value;
  $("scan-text-wrap").classList.toggle("hidden", !(t === "subject" || t === "body"));
  $("scan-n-wrap").classList.toggle("hidden", t === "unread");
  $("scan-from-wrap").classList.toggle("hidden", t !== "date");
  $("scan-to-wrap").classList.toggle("hidden", t !== "date");
}

$("scan-filter").addEventListener("change", toggleScanFields);
toggleScanFields();

$("login-google").addEventListener("click", async () => {
  $("login-google").disabled = true;
  $("login-google").textContent = "Giriş…";
  try {
    const r = await chrome.runtime.sendMessage({ type: "LOGIN_GOOGLE" });
    if (!r || !r.ok) {
      const e = (r && r.error) || "";
      $("auth-status").textContent = (e.includes("web_client_id_missing") || e.includes("chrome_identity_failed"))
        ? "Brave/Arc: Ayarlar → Web OAuth Client ID girin"
        : "Google girişi başarısız: " + (e || "client ID yok");
      $("auth-status").style.color = "#b42318";
    }
  } finally {
    $("login-google").disabled = false;
    $("login-google").textContent = "Google ile bağlan";
    refreshStatus();
  }
});

$("logout").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "LOGOUT" });
  refreshStatus();
});

$("analyze-btn").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab) return;
  const url = tab.url || "";
  $("analyze-btn").disabled = true;
  $("analyze-btn").textContent = "Analiz ediliyor…";
  try {
    if (MAIL_HOSTS.test(url)) {
      const resp = await chrome.tabs.sendMessage(tab.id, { type: "ANALYZE_CURRENT" });
      if (resp && resp.ok && resp.result) renderResult(resp.result);
      else {
        $("hint").classList.remove("hidden");
        $("hint").textContent = "Analiz alınamadı. Mail açık mı?";
      }
    } else if (/^https?:/i.test(url)) {
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        files: ["lib/util.js", "lib/page_analysis.js", "lib/cloak.js"],
      });
      const [res] = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: () => (window.PGPage ? window.PGPage.extract(document, location) : null),
      });
      const data = res && res.result;
      if (!data) throw new Error("sayfa okunamadı");
      let cloak = null;
      try {
        const [cres] = await chrome.scripting.executeScript({
          target: { tabId: tab.id },
          func: (u, d) => (window.PGCloak ? window.PGCloak.analyze(u, d) : null),
          args: [data.url, data],
        });
        cloak = (cres && cres.result) || null;
      } catch { cloak = null; }
      const r = await chrome.runtime.sendMessage({ type: "ANALYZE_PAGE", data, cloak });
      if (r && r.ok) renderPage(r);
      else throw new Error((r && r.error) || "analiz hatası");
    } else {
      $("hint").classList.remove("hidden");
      $("hint").textContent = "Bu sayfa analiz edilemiyor (chrome:// veya mağaza sayfası).";
    }
  } catch (e) {
    $("hint").classList.remove("hidden");
    $("hint").textContent = "Sayfa analizi başarısız: " + String(e.message || e).slice(0, 120);
  } finally {
    $("analyze-btn").disabled = false;
    $("analyze-btn").textContent = "Bu sayfayı analiz et";
  }
});

$("scan-btn").addEventListener("click", async () => {
  if (!auth.loggedIn) return;
  if (!auth.api) {
    $("hint").classList.remove("hidden");
    $("hint").textContent = "Gelişmiş tarama için Google ile bağlanın.";
    return;
  }
  const { q, max } = buildScanQuery();
  $("scan-btn").disabled = true;
  $("scan-btn").textContent = "Taranıyor…";
  try {
    const r = await chrome.runtime.sendMessage({ type: "SCAN_INBOX", q, max });
    if (r && r.ok) renderScan({ items: r.items, bad: r.bad });
    else {
      $("hint").classList.remove("hidden");
      $("hint").textContent = (r && r.error) || "Tarama başarısız";
    }
  } finally {
    $("scan-btn").disabled = !auth.loggedIn || !auth.api;
    $("scan-btn").textContent = "Gelen kutusunu tara";
  }
});

$("eml-btn").addEventListener("click", () => $("eml-file").click());

$("eml-file").addEventListener("change", async (e) => {
  const file = e.target.files && e.target.files[0];
  if (!file) return;
  $("eml-btn").disabled = true;
  $("eml-btn").textContent = "Analiz ediliyor…";
  try {
    if (file.size > 40_000_000) throw new Error("EML sınırı 40 MB");
    // Preserve 8-bit MIME attachment bytes; each text part decodes its own charset.
    const bytes = new Uint8Array(await file.arrayBuffer());
    let raw = "";
    for (let i = 0; i < bytes.length; i += 32768) raw += String.fromCharCode(...bytes.subarray(i, i + 32768));
    const r = await chrome.runtime.sendMessage({ type: "ANALYZE_EML", raw });
    if (!r || !r.ok) {
      $("hint").classList.remove("hidden");
      $("hint").textContent = "EML analiz hatası: " + ((r && r.error) || "bilinmeyen");
      return;
    }
    renderResult({ ...r.result, identity_obj: r.identity });
    $("hint").classList.remove("hidden");
    $("hint").textContent = "EML: " + (r.parsed.subject || "(konu yok)").slice(0, 60);
  } catch (err) {
    $("hint").classList.remove("hidden");
    $("hint").textContent = "EML okunamadı: " + String(err).slice(0, 120);
  } finally {
    $("eml-btn").disabled = false;
    $("eml-btn").textContent = "EML dosyası analiz et";
    e.target.value = "";
  }
});

$("home-link").addEventListener("click", (e) => {
  e.preventDefault();
  chrome.runtime.openOptionsPage();
});

$("guide-link").addEventListener("click", (e) => {
  e.preventDefault();
  chrome.tabs.create({ url: chrome.runtime.getURL("guide.html") });
});

$("diag-link").addEventListener("click", async (e) => {
  e.preventDefault();
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab) return;
    let r = null;
    if (MAIL_HOSTS.test(tab.url || "")) {
      r = await chrome.tabs.sendMessage(tab.id, { type: "DIAGNOSE" });
    } else {
      await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        files: ["lib/util.js", "lib/page_analysis.js"],
      });
      const [res] = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: () => {
          const d = { url: location.href, title: document.title };
          if (window.PGPage) {
            const p = window.PGPage.extract(document, location);
            d.canonical = p.canonical;
            d.forms = p.forms.length;
            d.iframes = p.iframes.length;
            d.obfuscated = p.obfuscated;
          }
          return d;
        },
      });
      r = { ok: true, diag: res && res.result };
    }
    if (!r || !r.ok) { $("adapter-status").textContent = "Tanı alınamadı"; return; }
    const txt = JSON.stringify(r.diag, null, 2);
    await navigator.clipboard.writeText(txt);
    $("adapter-status").textContent = "Tanı panoya kopyalandı — bana gönderebilirsin";
    $("adapter-status").style.color = "#198754";
    $("adapter-status").title = txt;
  } catch {
    $("adapter-status").textContent = "Tanı alınamadı";
  }
});

$("fetch-btn").addEventListener("click", async () => {
  const url = ($("fetch-url").value || "").trim();
  const out = $("fetch-result");
  if (!/^https?:\/\//i.test(url)) {
    out.classList.remove("hidden");
    out.textContent = "http/https URL gir.";
    return;
  }
  const btn = $("fetch-btn");
  btn.disabled = true;
  btn.textContent = "İndiriliyor…";
  out.classList.remove("hidden");
  out.textContent = "İndiriliyor ve analiz ediliyor (maks. 20 MB / 3 sn hedef)…";
  try {
    const r = await chrome.runtime.sendMessage({ type: "FETCH_AND_ANALYZE_URL", url, password: ($("zip-password").value || "") });
    if (!r || !r.ok) {
      out.textContent = "Hata: " + ((r && r.error) || "bilinmeyen");
      out.style.borderLeft = "4px solid #a61b29";
      return;
    }
    const x = r.result;
    const mb = (x.intel && x.intel.mb) || {};
    const tf = (x.intel && x.intel.tf) || {};
    const cymru = (x.intel && x.intel.cymru) || {};
    const lines = [
      `${U.bandLabel(x.band)} · ${x.score == null ? "—" : Math.round(x.score)}/100 · ${x.status} · ${x.elapsed_ms} ms`,
      `URL: ${x.final_url || x.url}`,
      `HTTP ${x.http_status || "?"} · ${x.content_type || "?"} · ${x.size} B`,
      `SHA-256: ${x.sha256 || "?"}`,
      `MalwareBazaar: ${mb.status === "no_key" ? "anahtar yok (Ayarlar)" : (mb.status || "?")}${mb.signature ? " · " + mb.signature : ""}${mb.tags && mb.tags.length ? " · " + mb.tags.join(",") : ""}`,
      `ThreatFox: ${tf.status === "no_key" ? "anahtar yok (Ayarlar)" : (tf.status || "?")}${tf.malware ? " · " + tf.malware : ""}`,
      `Cymru: ${cymru.status === "ok" ? "bilinen · AV %" + cymru.detection_pct : cymru.status === "not_found" ? "kayıt yok (temiz değil)" : (cymru.status || "?")}`,
      ...((x.entry_intel && x.entry_intel.length) ? [`Girdi MB: ` + x.entry_intel.map((e) => `${e.name}: ${(e.mb && e.mb.status) || "?"}${e.mb && e.mb.signature ? " · " + e.mb.signature : ""}${e.mb && e.mb.tags && e.mb.tags.length ? " · " + e.mb.tags.join(",") : ""}`).join(" · ")] : []),
      `Politika: ${x.policy || ""}`,
      `Yerel: ${(x.local && x.local.status) || "—"} · risk ${x.local && x.local.risk != null ? x.local.risk : "—"}` +
        ((x.local && x.local.capabilities && x.local.capabilities.length) ? " · " + x.local.capabilities.map((c) => c.id).slice(0, 6).join(",") : "")
    ];
    if (x.html && x.html.risk) lines.push(`HTML: ${x.html.indicators.join(", ")} (${x.html.risk})`);
    if (x.archive && x.archive.entries && x.archive.entries.length) {
      lines.push(`Arşiv (${x.archive.status}): ` + x.archive.entries.slice(0, 6).map((e) => `${e.name} [${e.status}${e.executable ? ", exe" : ""}]`).join(" · "));
    }
    if (x.warnings && x.warnings.length) lines.push("Uyarı: " + x.warnings.join(" · "));
    out.textContent = lines.join("\n");
    out.style.borderLeft = "4px solid " + U.bandColor(x.band);
    if (fetchPoll) { clearInterval(fetchPoll); fetchPoll = null; }
    if (entryPoll) { clearInterval(entryPoll); entryPoll = null; }
    if (x.intel_pending && x.sha256) {
      let n = 0;
      fetchPoll = setInterval(async () => {
        if (++n > 12) { clearInterval(fetchPoll); fetchPoll = null; return; }
        try {
          const q = await chrome.runtime.sendMessage({ type: "GET_HASH_INTEL", hash: x.sha256 });
          if (!q || !q.ok || !q.result) return;
          const cyPending = q.result.cymru && q.result.cymru.status === "pending";
          if (cyPending) return;   // Cymru arka planda; poll devam etsin
          clearInterval(fetchPoll); fetchPoll = null;
          const mb2 = q.result.mb || {}, tf2 = q.result.tf || {}, cy2 = q.result.cymru || {};
          const known2 = mb2.status === "ok" || tf2.status === "ok" || cy2.status === "ok";
          out.textContent += `\nGÜNCELLENDİ — MB: ${mb2.status || "?"}` +
            (mb2.signature ? " · " + mb2.signature : "") +
            (mb2.tags && mb2.tags.length ? " · " + mb2.tags.join(",") : "") +
            ` · ThreatFox: ${tf2.status || "?"}` + (tf2.malware ? " · " + tf2.malware : "") +
            ` · Cymru: ${cy2.status === "ok" ? "AV %" + cy2.detection_pct : (cy2.status || "?")}` +
            (known2 ? " · KARANTİNA 100/100" : "");
          if (known2) out.style.borderLeft = "4px solid #a61b29";
        } catch { /* poll tekrar dener */ }
      }, 800);
    }
    if (x.entry_intel_pending && x.entry_hashes && x.entry_hashes.length) {
      let en = 0;
      entryPoll = setInterval(async () => {
        if (++en > 14) { clearInterval(entryPoll); entryPoll = null; return; }
        const found = [];
        for (const h of x.entry_hashes) {
          try {
            const q = await chrome.runtime.sendMessage({ type: "GET_HASH_INTEL", hash: h.sha256 });
            if (q && q.ok && q.result) found.push({ name: h.name, sha256: h.sha256, ...q.result });
          } catch { /* devam */ }
        }
        if (!found.length) return;
        const knownEntry = found.some((e) => (e.mb && e.mb.status === "ok") || (e.tf && e.tf.status === "ok") || (e.cymru && e.cymru.status === "ok"));
        out.textContent += `\nGirdi MB: ` + found.map((e) => `${e.name}: ${(e.mb && e.mb.status) || "?"}${e.mb && e.mb.signature ? " · " + e.mb.signature : ""}${e.mb && e.mb.tags && e.mb.tags.length ? " · " + e.mb.tags.join(",") : ""}${e.cymru && e.cymru.status === "ok" ? " · Cymru AV %" + e.cymru.detection_pct : ""}`).join(" · ");
        if (knownEntry) {
          out.textContent += " · GİRDİ KARANTİNA 100/100";
          out.style.borderLeft = "4px solid #a61b29";
        }
        const anyPending = found.some((e) => e.cymru && e.cymru.status === "pending");
        if (((found.length >= x.entry_hashes.length && !anyPending) || knownEntry)) { clearInterval(entryPoll); entryPoll = null; }
      }, 800);
    }
  } catch (e) {
    out.textContent = "Hata: " + String(e.message || e).slice(0, 180);
    out.style.borderLeft = "4px solid #a61b29";
  } finally {
    btn.disabled = false;
    btn.textContent = "İndir";
  }
});

refreshStatus();
loadLast();
loadPending();
refreshAdapter();
